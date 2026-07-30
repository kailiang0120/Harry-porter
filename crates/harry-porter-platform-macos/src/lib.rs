//! macOS-native discovery and process-control adapters.
//!
//! The generic library is kept behind the platform contract while this spike
//! measures which process fields need a future libproc fallback. No shell
//! output is parsed here.

use harry_porter_core::{
    ListenerEndpoint, ProcessControlError, ProcessController, ProcessInspectionBatch,
    ProcessInspectionError, ProcessInspector, ProcessMetadata, ProcessSignalOutcome,
    SocketScanError, SocketScanner, StableProcessTarget, TerminationKind,
};

#[cfg(target_os = "macos")]
use std::collections::BTreeMap;

#[cfg(target_os = "macos")]
use harry_porter_core::{
    normalize_listener_endpoints, redaction::redact_command_line, OwnerScope, Platform,
    ProcessAccess, ProcessField, ProcessIdentity,
};

#[derive(Debug, Default)]
pub struct MacosPlatformAdapter;

impl SocketScanner for MacosPlatformAdapter {
    fn enumerate_listening_tcp(&self) -> Result<Vec<ListenerEndpoint>, SocketScanError> {
        #[cfg(target_os = "macos")]
        {
            enumerate_macos_sockets()
        }

        #[cfg(not(target_os = "macos"))]
        {
            Err(SocketScanError::Unsupported)
        }
    }
}

impl ProcessInspector for MacosPlatformAdapter {
    fn inspect(&self, pid: u32) -> Result<ProcessMetadata, ProcessInspectionError> {
        #[cfg(target_os = "macos")]
        {
            let mut results = inspect_macos_processes(&[pid]);
            match results.remove(&pid) {
                Some(result) => result,
                None => Err(ProcessInspectionError::Backend),
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = pid;
            Err(ProcessInspectionError::Unsupported)
        }
    }

    fn inspect_many(&self, pids: &[u32]) -> ProcessInspectionBatch {
        #[cfg(target_os = "macos")]
        {
            inspect_macos_processes(pids)
        }

        #[cfg(not(target_os = "macos"))]
        {
            pids.iter()
                .copied()
                .map(|pid| (pid, Err(ProcessInspectionError::Unsupported)))
                .collect()
        }
    }
}

impl ProcessController for MacosPlatformAdapter {
    fn terminate(
        &self,
        target: &StableProcessTarget,
        kind: TerminationKind,
    ) -> Result<ProcessSignalOutcome, ProcessControlError> {
        #[cfg(target_os = "macos")]
        {
            terminate_macos_process(target, kind)
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = (target, kind);
            Err(ProcessControlError::Unsupported)
        }
    }
}

#[cfg(target_os = "macos")]
fn enumerate_macos_sockets() -> Result<Vec<ListenerEndpoint>, SocketScanError> {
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

#[cfg(target_os = "macos")]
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
        Error::UnsupportedSocketFamily(_) => SocketScanError::Unsupported,
        _ => SocketScanError::Backend,
    }
}

#[cfg(target_os = "macos")]
fn inspect_macos_processes(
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
        .map(|pid| (pid, inspect_macos_process(&system, pid)))
        .collect()
}

#[cfg(target_os = "macos")]
fn terminate_macos_process(
    target: &StableProcessTarget,
    kind: TerminationKind,
) -> Result<ProcessSignalOutcome, ProcessControlError> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, Signal, System};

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
    let signal = match kind {
        TerminationKind::Graceful => Signal::Term,
        TerminationKind::Force => Signal::Kill,
    };
    match process.kill_with(signal) {
        Some(true) => Ok(ProcessSignalOutcome::Sent),
        Some(false) => Err(ProcessControlError::PermissionDenied),
        None => Ok(ProcessSignalOutcome::Unsupported),
    }
}

#[cfg(target_os = "macos")]
fn inspect_macos_process(
    system: &sysinfo::System,
    pid: u32,
) -> Result<ProcessMetadata, ProcessInspectionError> {
    use sysinfo::Pid;

    let process = system
        .process(Pid::from(pid as usize))
        .ok_or(ProcessInspectionError::MetadataUnavailable)?;
    let start_time = (process.start_time() > 0).then_some(process.start_time());
    let identity = ProcessIdentity::new(pid, start_time, Platform::Macos);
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
                Platform::Macos,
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

#[cfg(target_os = "macos")]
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

#[cfg(target_os = "macos")]
fn optional_text(value: &std::ffi::OsStr) -> Option<String> {
    let value = value.to_string_lossy().into_owned();
    (!value.is_empty()).then_some(value)
}
