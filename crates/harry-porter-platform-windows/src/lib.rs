//! Windows-native discovery and process-control adapters.
//!
//! The netstat2 crate is used only for structured socket enumeration and the
//! sysinfo crate is used only for process metadata. The rest of Harry Porter
//! consumes normalized core traits, so either dependency can be replaced with
//! a direct native fallback after the discovery spike measures its gaps.

use harry_porter_core::{
    ListenerEndpoint, ProcessControlError, ProcessController, ProcessInspectionBatch,
    ProcessInspectionError, ProcessInspector, ProcessMetadata, ProcessSignalOutcome,
    SocketScanError, SocketScanner, StableProcessTarget, TerminationKind,
};

#[cfg(windows)]
use std::collections::BTreeMap;

#[cfg(windows)]
use harry_porter_core::{
    normalize_listener_endpoints, redaction::redact_command_line, OwnerScope, Platform,
    ProcessAccess, ProcessField, ProcessIdentity,
};

#[derive(Debug, Default)]
pub struct WindowsPlatformAdapter;

impl SocketScanner for WindowsPlatformAdapter {
    fn enumerate_listening_tcp(&self) -> Result<Vec<ListenerEndpoint>, SocketScanError> {
        #[cfg(windows)]
        {
            enumerate_windows_sockets()
        }

        #[cfg(not(windows))]
        {
            Err(SocketScanError::Unsupported)
        }
    }
}

impl ProcessInspector for WindowsPlatformAdapter {
    fn inspect(&self, pid: u32) -> Result<ProcessMetadata, ProcessInspectionError> {
        #[cfg(windows)]
        {
            let mut results = inspect_windows_processes(&[pid]);
            match results.remove(&pid) {
                Some(result) => result,
                None => Err(ProcessInspectionError::Backend),
            }
        }

        #[cfg(not(windows))]
        {
            let _ = pid;
            Err(ProcessInspectionError::Unsupported)
        }
    }

    fn inspect_many(&self, pids: &[u32]) -> ProcessInspectionBatch {
        #[cfg(windows)]
        {
            inspect_windows_processes(pids)
        }

        #[cfg(not(windows))]
        {
            pids.iter()
                .copied()
                .map(|pid| (pid, Err(ProcessInspectionError::Unsupported)))
                .collect()
        }
    }
}

impl ProcessController for WindowsPlatformAdapter {
    fn terminate(
        &self,
        target: &StableProcessTarget,
        kind: TerminationKind,
    ) -> Result<ProcessSignalOutcome, ProcessControlError> {
        #[cfg(windows)]
        {
            terminate_windows_process(target, kind)
        }

        #[cfg(not(windows))]
        {
            let _ = (target, kind);
            Err(ProcessControlError::Unsupported)
        }
    }
}

#[cfg(windows)]
fn enumerate_windows_sockets() -> Result<Vec<ListenerEndpoint>, SocketScanError> {
    use netstat2::{
        get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState,
    };

    let address_families = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let sockets =
        get_sockets_info(address_families, ProtocolFlags::TCP).map_err(map_netstat_error)?;
    let endpoints = sockets
        .into_iter()
        .filter_map(|socket| match socket.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) if tcp.state == TcpState::Listen => Some(
                ListenerEndpoint::new(tcp.local_addr, tcp.local_port, socket.associated_pids),
            ),
            ProtocolSocketInfo::Tcp(_) | ProtocolSocketInfo::Udp(_) => None,
        })
        .collect::<Vec<_>>();

    Ok(normalize_listener_endpoints(endpoints))
}

#[cfg(windows)]
fn map_netstat_error(error: netstat2::error::Error) -> SocketScanError {
    use netstat2::error::Error;

    match error {
        Error::OsError(error)
        | Error::FailedToListProcesses(error)
        | Error::FailedToQueryFileDescriptors(error)
            if error.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            SocketScanError::PermissionDenied
        }
        Error::FailedToGetTcpTable(code) | Error::FailedToGetUdpTable(code) if code == 5 => {
            SocketScanError::PermissionDenied
        }
        Error::UnsupportedSocketFamily(_) => SocketScanError::Unsupported,
        _ => SocketScanError::Backend,
    }
}

#[cfg(windows)]
fn inspect_windows_processes(
    pids: &[u32],
) -> BTreeMap<u32, Result<ProcessMetadata, ProcessInspectionError>> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

    if pids.is_empty() {
        return BTreeMap::new();
    }
    let requested = pids
        .iter()
        .copied()
        .map(|pid| Pid::from(pid as usize))
        .collect::<Vec<_>>();
    let mut refresh_pids = requested.clone();
    if let Ok(current_pid) = sysinfo::get_current_pid() {
        if !refresh_pids.contains(&current_pid) {
            refresh_pids.push(current_pid);
        }
    }
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&refresh_pids),
        true,
        ProcessRefreshKind::nothing()
            .with_user(UpdateKind::Always)
            .with_cwd(UpdateKind::Always)
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::Always)
            .without_tasks(),
    );
    pids.iter()
        .copied()
        .map(|pid| (pid, inspect_windows_process(&system, pid)))
        .collect()
}

#[cfg(windows)]
fn terminate_windows_process(
    target: &StableProcessTarget,
    kind: TerminationKind,
) -> Result<ProcessSignalOutcome, ProcessControlError> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

    if kind == TerminationKind::Graceful {
        // Windows has no safe general-purpose equivalent of SIGTERM for an
        // arbitrary console process. CTRL events may affect an entire console
        // group, so Harry Porter never guesses here.
        return Ok(ProcessSignalOutcome::Unsupported);
    }

    let pid = Pid::from(target.pid() as usize);
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().without_tasks(),
    );
    let process = system
        .process(pid)
        .ok_or(ProcessControlError::ProcessGone)?;
    if process.start_time() != target.start_time() {
        return Err(ProcessControlError::IdentityChanged);
    }
    if process.kill() {
        Ok(ProcessSignalOutcome::Sent)
    } else {
        Err(ProcessControlError::PermissionDenied)
    }
}

#[cfg(windows)]
fn inspect_windows_process(
    system: &sysinfo::System,
    pid: u32,
) -> Result<ProcessMetadata, ProcessInspectionError> {
    use sysinfo::Pid;

    let process = system
        .process(Pid::from(pid as usize))
        .ok_or(ProcessInspectionError::MetadataUnavailable)?;
    let start_time = (process.start_time() > 0).then_some(process.start_time());
    let identity = ProcessIdentity::new(pid, start_time, Platform::Windows);
    let executable_path = process
        .exe()
        .map(|path| path.to_string_lossy().into_owned());
    let display_name = optional_text(process.name());
    let command_line = redact_command_line(process.cmd());
    let working_directory = process
        .cwd()
        .map(|path| path.to_string_lossy().into_owned());
    let parent_pid = process.parent();
    let parent_identity = parent_pid.and_then(|parent_pid| {
        system.process(parent_pid).map(|parent| {
            ProcessIdentity::new(
                parent_pid.as_u32(),
                (parent.start_time() > 0).then_some(parent.start_time()),
                Platform::Windows,
            )
        })
    });
    let mut unavailable_fields = Vec::new();
    if start_time.is_none() {
        unavailable_fields.push(ProcessField::StartTime);
    }
    if executable_path.is_none() {
        unavailable_fields.push(ProcessField::ExecutablePath);
    }
    if display_name.is_none() {
        unavailable_fields.push(ProcessField::DisplayName);
    }
    if command_line.is_none() {
        unavailable_fields.push(ProcessField::CommandLine);
    }
    if working_directory.is_none() {
        unavailable_fields.push(ProcessField::WorkingDirectory);
    }
    if parent_pid.is_some() && parent_identity.is_none() {
        unavailable_fields.push(ProcessField::ParentIdentity);
    }
    let owner_scope = classify_owner_scope(system, process);
    let access = if unavailable_fields.is_empty() {
        ProcessAccess::Complete
    } else {
        // sysinfo exposes field absence but does not prove that the OS denied
        // access. Keep that distinction explicit instead of guessing Denied.
        ProcessAccess::Partial
    };

    Ok(ProcessMetadata {
        identity,
        executable_path,
        display_name,
        command_line,
        working_directory,
        parent_identity,
        owner_scope,
        access,
        unavailable_fields,
    })
}

#[cfg(windows)]
fn classify_owner_scope(system: &sysinfo::System, process: &sysinfo::Process) -> OwnerScope {
    let current_user_id = sysinfo::get_current_pid()
        .ok()
        .and_then(|current_pid| system.process(current_pid))
        .and_then(|current_process| current_process.user_id());

    match (process.user_id(), current_user_id) {
        (Some(owner), Some(current)) if owner == current => OwnerScope::CurrentUser,
        (Some(_), Some(_)) => OwnerScope::OtherUser,
        _ => OwnerScope::Unknown,
    }
}

#[cfg(windows)]
fn optional_text(value: &std::ffi::OsStr) -> Option<String> {
    let value = value.to_string_lossy().into_owned();
    (!value.is_empty()).then_some(value)
}
