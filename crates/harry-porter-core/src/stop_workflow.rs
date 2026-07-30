use crate::{
    assess_listener,
    ports::{
        Clock, ProcessControlError, ProcessController, ProcessInspectionError, ProcessInspector,
        ProcessSignalOutcome, SocketScanError, SocketScanner, TerminationKind,
    },
    DiscoverySnapshot, ListenerCategory, ListenerEndpoint, ListenerRecord, Platform,
    ProcessIdentity, StableProcessTarget, StableProcessTargetError,
};
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex, MutexGuard,
};
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;

const CONFIRMATION_LIFETIME_MS: u64 = 30_000;
const FORCE_CONTEXT_LIFETIME_MS: u64 = 60_000;
const VERIFICATION_TIMEOUT: Duration = Duration::from_secs(2);
const VERIFICATION_INTERVAL: Duration = Duration::from_millis(75);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfirmationToken {
    id: u64,
    expires_at_unix_ms: u64,
    kind: TerminationKind,
}

impl ConfirmationToken {
    #[must_use]
    pub const fn expires_at_unix_ms(self) -> u64 {
        self.expires_at_unix_ms
    }

    #[must_use]
    pub const fn kind(self) -> TerminationKind {
        self.kind
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForceStopContext {
    id: u64,
    expires_at_unix_ms: u64,
}

impl ForceStopContext {
    #[must_use]
    pub const fn expires_at_unix_ms(self) -> u64 {
        self.expires_at_unix_ms
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StopConfirmation {
    pub token: ConfirmationToken,
    pub server_label: String,
    pub endpoint: ListenerEndpoint,
    pub consequence: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StopOutcome {
    VerifiedStopped {
        kind: TerminationKind,
        message: String,
    },
    AlreadyStopped {
        message: String,
    },
    PortReused {
        message: String,
    },
    ForceAvailable {
        context: ForceStopContext,
        message: String,
    },
    StillRunning {
        message: String,
    },
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum StopWorkflowError {
    #[error("the listener is no longer present")]
    ListenerNotFound,
    #[error("the listener is not classified as a development server")]
    NotDevelopmentServer,
    #[error("the listener is protected")]
    ProtectedListener,
    #[error("the listener lacks a stable current-user process identity")]
    UnstableOrUnverifiedOwner,
    #[error("the confirmation token is invalid or was already used")]
    InvalidConfirmation,
    #[error("the confirmation token expired")]
    ConfirmationExpired,
    #[error("the force-stop context is invalid or was already used")]
    InvalidForceContext,
    #[error("the force-stop context expired")]
    ForceContextExpired,
    #[error("the PID now belongs to another process")]
    IdentityChanged,
    #[error("the port now belongs to another process")]
    PortOwnerChanged,
    #[error("the target is no longer eligible for process control")]
    TargetNoLongerEligible,
    #[error("permission was denied")]
    PermissionDenied,
    #[error("the requested operation is unsupported")]
    Unsupported,
    #[error("the operating-system adapter failed")]
    Backend,
}

impl StopWorkflowError {
    #[must_use]
    pub const fn user_message(&self) -> &'static str {
        match self {
            Self::ListenerNotFound => "This port is no longer present. Refresh the list.",
            Self::NotDevelopmentServer => {
                "Harry Porter cannot confirm that this is a development server."
            }
            Self::ProtectedListener => {
                "This system or infrastructure service is protected from termination."
            }
            Self::UnstableOrUnverifiedOwner => {
                "The process identity or owner could not be verified safely."
            }
            Self::InvalidConfirmation | Self::ConfirmationExpired => {
                "The confirmation is no longer valid. Review the port again."
            }
            Self::InvalidForceContext | Self::ForceContextExpired => {
                "The force-stop review is no longer valid. Start the stop workflow again."
            }
            Self::IdentityChanged | Self::PortOwnerChanged => {
                "The process using this port changed, so nothing was terminated."
            }
            Self::TargetNoLongerEligible => {
                "The process is no longer eligible for termination, so nothing was changed."
            }
            Self::PermissionDenied => {
                "Windows denied this action. Harry Porter will not request blanket administrator access."
            }
            Self::Unsupported => "This stop action is not supported on the current platform.",
            Self::Backend => "The operating system could not complete this action.",
        }
    }
}

pub struct StopService {
    scanner: Arc<dyn SocketScanner>,
    inspector: Arc<dyn ProcessInspector>,
    controller: Arc<dyn ProcessController>,
    clock: Arc<dyn Clock>,
    next_id: AtomicU64,
    state: Mutex<WorkflowState>,
    timing: StopTiming,
}

#[derive(Default)]
struct WorkflowState {
    confirmations: BTreeMap<u64, PendingAction>,
    force_contexts: BTreeMap<u64, PendingAction>,
}

#[derive(Clone)]
struct PendingAction {
    target: StableProcessTarget,
    endpoint: ListenerEndpoint,
    server_label: String,
    kind: TerminationKind,
    expires_at_unix_ms: u64,
}

#[derive(Clone, Copy)]
struct StopTiming {
    confirmation_lifetime_ms: u64,
    force_context_lifetime_ms: u64,
    verification_timeout: Duration,
    verification_interval: Duration,
}

impl Default for StopTiming {
    fn default() -> Self {
        Self {
            confirmation_lifetime_ms: CONFIRMATION_LIFETIME_MS,
            force_context_lifetime_ms: FORCE_CONTEXT_LIFETIME_MS,
            verification_timeout: VERIFICATION_TIMEOUT,
            verification_interval: VERIFICATION_INTERVAL,
        }
    }
}

impl StopService {
    #[must_use]
    pub fn new(
        scanner: Arc<dyn SocketScanner>,
        inspector: Arc<dyn ProcessInspector>,
        controller: Arc<dyn ProcessController>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            scanner,
            inspector,
            controller,
            clock,
            next_id: AtomicU64::new(1),
            state: Mutex::new(WorkflowState::default()),
            timing: StopTiming::default(),
        }
    }

    pub fn preview_stop(
        &self,
        snapshot: &DiscoverySnapshot,
        listener_id: &str,
    ) -> Result<StopConfirmation, StopWorkflowError> {
        let listener = snapshot
            .listeners
            .iter()
            .find(|listener| listener.id == listener_id)
            .ok_or(StopWorkflowError::ListenerNotFound)?;
        let assessment = assess_listener(listener);
        match assessment.category {
            ListenerCategory::Protected => return Err(StopWorkflowError::ProtectedListener),
            ListenerCategory::Unknown => return Err(StopWorkflowError::NotDevelopmentServer),
            ListenerCategory::Development => {}
        }
        if !assessment.stop_eligible {
            return Err(StopWorkflowError::UnstableOrUnverifiedOwner);
        }
        let owner = listener
            .owner
            .as_ref()
            .ok_or(StopWorkflowError::UnstableOrUnverifiedOwner)?;
        let target =
            StableProcessTarget::try_from(&owner.identity).map_err(map_stable_target_error)?;
        let owned_listener_count = snapshot
            .listeners
            .iter()
            .filter(|candidate| {
                candidate
                    .owner
                    .as_ref()
                    .is_some_and(|candidate_owner| candidate_owner.identity == owner.identity)
            })
            .count();
        let kind = match target.platform() {
            Platform::Windows => TerminationKind::Force,
            Platform::Macos => TerminationKind::Graceful,
            Platform::Unknown => return Err(StopWorkflowError::UnstableOrUnverifiedOwner),
        };
        let consequence = match (kind, owned_listener_count) {
            (TerminationKind::Force, count) if count > 1 => format!(
                "Force stop ends this process immediately, may close all {count} ports it owns, and may lose unsaved work."
            ),
            (TerminationKind::Force, _) => {
                "Force stop ends this process immediately and may lose unsaved work.".to_owned()
            }
            (TerminationKind::Graceful, count) if count > 1 => format!(
                "Stopping this process may close all {count} ports it currently owns."
            ),
            (TerminationKind::Graceful, _) => {
                "Stopping this process will close this development port.".to_owned()
            }
        };

        Ok(self.issue_confirmation(
            target,
            listener.endpoint.clone(),
            assessment.label,
            consequence,
            kind,
        ))
    }

    pub fn preview_force(
        &self,
        context: ForceStopContext,
    ) -> Result<StopConfirmation, StopWorkflowError> {
        let now = self.clock.now_unix_millis();
        let pending = recover_state(self.state.lock())
            .force_contexts
            .remove(&context.id)
            .ok_or(StopWorkflowError::InvalidForceContext)?;
        if now > pending.expires_at_unix_ms {
            return Err(StopWorkflowError::ForceContextExpired);
        }

        Ok(self.issue_confirmation(
            pending.target,
            pending.endpoint,
            pending.server_label,
            "Force stop ends the process immediately and may lose unsaved work.".to_owned(),
            TerminationKind::Force,
        ))
    }

    pub fn confirm(&self, token: ConfirmationToken) -> Result<StopOutcome, StopWorkflowError> {
        let now = self.clock.now_unix_millis();
        let pending = recover_state(self.state.lock())
            .confirmations
            .remove(&token.id)
            .ok_or(StopWorkflowError::InvalidConfirmation)?;
        if pending.kind != token.kind {
            return Err(StopWorkflowError::InvalidConfirmation);
        }
        if now > pending.expires_at_unix_ms {
            return Err(StopWorkflowError::ConfirmationExpired);
        }

        match self.revalidate(&pending)? {
            TargetPresence::Gone => {
                return Ok(StopOutcome::AlreadyStopped {
                    message: format!(
                        "Port {} was already free; no process was terminated.",
                        pending.endpoint.port
                    ),
                });
            }
            TargetPresence::Owned => {}
        }

        let signal = self
            .controller
            .terminate(&pending.target, pending.kind)
            .map_err(map_process_control_error)?;
        if signal == ProcessSignalOutcome::Unsupported {
            return if pending.kind == TerminationKind::Graceful {
                Ok(self.issue_force_context(
                    pending,
                    "This platform could not safely complete the graceful stop. Review force stop if you still want to end the server.",
                ))
            } else {
                Err(StopWorkflowError::Unsupported)
            };
        }

        match self.wait_for_endpoint_change(&pending)? {
            EndpointAfterSignal::Gone => Ok(StopOutcome::VerifiedStopped {
                kind: pending.kind,
                message: format!(
                    "{} stopped and port {} is now free.",
                    pending.server_label, pending.endpoint.port
                ),
            }),
            EndpointAfterSignal::Reused => Ok(StopOutcome::PortReused {
                message: format!(
                    "{} no longer owns port {}, but another process started using it.",
                    pending.server_label, pending.endpoint.port
                ),
            }),
            EndpointAfterSignal::StillOwned if pending.kind == TerminationKind::Graceful => {
                Ok(self.issue_force_context(
                    pending,
                    "The server is still listening after the graceful stop request. Review force stop to continue.",
                ))
            }
            EndpointAfterSignal::StillOwned => Ok(StopOutcome::StillRunning {
                message: format!(
                    "{} is still using port {}. The force-stop request did not complete.",
                    pending.server_label, pending.endpoint.port
                ),
            }),
        }
    }

    fn issue_confirmation(
        &self,
        target: StableProcessTarget,
        endpoint: ListenerEndpoint,
        server_label: String,
        consequence: String,
        kind: TerminationKind,
    ) -> StopConfirmation {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let expires_at_unix_ms = self
            .clock
            .now_unix_millis()
            .saturating_add(self.timing.confirmation_lifetime_ms);
        let token = ConfirmationToken {
            id,
            expires_at_unix_ms,
            kind,
        };
        recover_state(self.state.lock()).confirmations.insert(
            id,
            PendingAction {
                target,
                endpoint: endpoint.clone(),
                server_label: server_label.clone(),
                kind,
                expires_at_unix_ms,
            },
        );
        StopConfirmation {
            token,
            server_label,
            endpoint,
            consequence,
        }
    }

    fn issue_force_context(&self, mut pending: PendingAction, message: &str) -> StopOutcome {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let expires_at_unix_ms = self
            .clock
            .now_unix_millis()
            .saturating_add(self.timing.force_context_lifetime_ms);
        pending.kind = TerminationKind::Force;
        pending.expires_at_unix_ms = expires_at_unix_ms;
        recover_state(self.state.lock())
            .force_contexts
            .insert(id, pending);
        StopOutcome::ForceAvailable {
            context: ForceStopContext {
                id,
                expires_at_unix_ms,
            },
            message: message.to_owned(),
        }
    }

    fn revalidate(&self, pending: &PendingAction) -> Result<TargetPresence, StopWorkflowError> {
        let endpoints = self
            .scanner
            .enumerate_listening_tcp()
            .map_err(map_socket_error)?;
        let Some(endpoint) = endpoints
            .iter()
            .find(|endpoint| same_endpoint(endpoint, &pending.endpoint))
        else {
            return Ok(TargetPresence::Gone);
        };
        if !endpoint.owning_pids.contains(&pending.target.pid()) {
            return Err(StopWorkflowError::PortOwnerChanged);
        }

        let metadata = self
            .inspector
            .inspect(pending.target.pid())
            .map_err(map_process_inspection_error)?;
        if !same_identity(&metadata.identity, &pending.target) {
            return Err(StopWorkflowError::IdentityChanged);
        }
        let record = ListenerRecord {
            id: "revalidated-target".to_owned(),
            endpoint: endpoint.clone(),
            owner: Some(metadata.clone()),
            owner_candidates: vec![metadata],
        };
        if !assess_listener(&record).stop_eligible {
            return Err(StopWorkflowError::TargetNoLongerEligible);
        }
        Ok(TargetPresence::Owned)
    }

    fn wait_for_endpoint_change(
        &self,
        pending: &PendingAction,
    ) -> Result<EndpointAfterSignal, StopWorkflowError> {
        let deadline = Instant::now() + self.timing.verification_timeout;
        loop {
            let endpoints = self
                .scanner
                .enumerate_listening_tcp()
                .map_err(map_socket_error)?;
            let state = match endpoints
                .iter()
                .find(|endpoint| same_endpoint(endpoint, &pending.endpoint))
            {
                None => EndpointAfterSignal::Gone,
                Some(endpoint) if endpoint.owning_pids.contains(&pending.target.pid()) => {
                    EndpointAfterSignal::StillOwned
                }
                Some(_) => EndpointAfterSignal::Reused,
            };
            if state != EndpointAfterSignal::StillOwned || Instant::now() >= deadline {
                return Ok(state);
            }
            thread::sleep(self.timing.verification_interval);
        }
    }

    #[cfg(test)]
    fn with_test_timing(mut self) -> Self {
        self.timing = StopTiming {
            confirmation_lifetime_ms: 30,
            force_context_lifetime_ms: 60,
            verification_timeout: Duration::ZERO,
            verification_interval: Duration::ZERO,
        };
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TargetPresence {
    Gone,
    Owned,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EndpointAfterSignal {
    Gone,
    Reused,
    StillOwned,
}

fn same_endpoint(left: &ListenerEndpoint, right: &ListenerEndpoint) -> bool {
    left.protocol == right.protocol
        && left.address_family == right.address_family
        && left.bind_address == right.bind_address
        && left.port == right.port
}

fn same_identity(identity: &ProcessIdentity, target: &StableProcessTarget) -> bool {
    identity.pid == target.pid()
        && identity.start_time == Some(target.start_time())
        && identity.platform == target.platform()
}

fn recover_state(
    result: std::sync::LockResult<MutexGuard<'_, WorkflowState>>,
) -> MutexGuard<'_, WorkflowState> {
    match result {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn map_stable_target_error(error: StableProcessTargetError) -> StopWorkflowError {
    match error {
        StableProcessTargetError::MissingStartTime
        | StableProcessTargetError::UnsupportedPlatform => {
            StopWorkflowError::UnstableOrUnverifiedOwner
        }
    }
}

fn map_socket_error(error: SocketScanError) -> StopWorkflowError {
    match error {
        SocketScanError::PermissionDenied => StopWorkflowError::PermissionDenied,
        SocketScanError::Unsupported => StopWorkflowError::Unsupported,
        SocketScanError::Backend => StopWorkflowError::Backend,
    }
}

fn map_process_inspection_error(error: ProcessInspectionError) -> StopWorkflowError {
    match error {
        ProcessInspectionError::ProcessGone => StopWorkflowError::ListenerNotFound,
        ProcessInspectionError::PermissionDenied => StopWorkflowError::PermissionDenied,
        ProcessInspectionError::Unsupported => StopWorkflowError::Unsupported,
        ProcessInspectionError::MetadataUnavailable | ProcessInspectionError::Backend => {
            StopWorkflowError::Backend
        }
    }
}

fn map_process_control_error(error: ProcessControlError) -> StopWorkflowError {
    match error {
        ProcessControlError::ProcessGone => StopWorkflowError::ListenerNotFound,
        ProcessControlError::IdentityChanged => StopWorkflowError::IdentityChanged,
        ProcessControlError::PermissionDenied => StopWorkflowError::PermissionDenied,
        ProcessControlError::Unsupported => StopWorkflowError::Unsupported,
        ProcessControlError::Backend => StopWorkflowError::Backend,
    }
}

#[cfg(test)]
mod tests {
    use super::{ForceStopContext, StopOutcome, StopService, StopWorkflowError, TerminationKind};
    use crate::{
        ports::{
            Clock, ProcessControlError, ProcessController, ProcessInspectionError,
            ProcessInspector, ProcessSignalOutcome, SocketScanError, SocketScanner,
        },
        DiscoverySnapshot, ListenerEndpoint, ListenerRecord, OwnerScope, Platform, ProcessAccess,
        ProcessIdentity, ProcessMetadata, ScanOutcome, StableProcessTarget,
    };
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    };

    struct FakeClock(AtomicU64);

    impl FakeClock {
        fn new(now: u64) -> Self {
            Self(AtomicU64::new(now))
        }

        fn set(&self, now: u64) {
            self.0.store(now, Ordering::Relaxed);
        }
    }

    impl Clock for FakeClock {
        fn now_unix_millis(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    struct FakePlatform {
        endpoint: Mutex<Option<ListenerEndpoint>>,
        process: Mutex<ProcessMetadata>,
        signal_outcome: Mutex<ProcessSignalOutcome>,
        signal_kinds: Mutex<Vec<TerminationKind>>,
        remove_endpoint_on_signal: Mutex<bool>,
    }

    impl SocketScanner for FakePlatform {
        fn enumerate_listening_tcp(&self) -> Result<Vec<ListenerEndpoint>, SocketScanError> {
            Ok(self
                .endpoint
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
                .into_iter()
                .collect())
        }
    }

    impl ProcessInspector for FakePlatform {
        fn inspect(&self, _pid: u32) -> Result<ProcessMetadata, ProcessInspectionError> {
            Ok(self
                .process
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone())
        }
    }

    impl ProcessController for FakePlatform {
        fn terminate(
            &self,
            _target: &StableProcessTarget,
            kind: TerminationKind,
        ) -> Result<ProcessSignalOutcome, ProcessControlError> {
            self.signal_kinds
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(kind);
            let outcome = *self
                .signal_outcome
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let remove_endpoint = *self
                .remove_endpoint_on_signal
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if outcome == ProcessSignalOutcome::Sent && remove_endpoint {
                *self
                    .endpoint
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
            }
            Ok(outcome)
        }
    }

    fn process(
        start_time: u64,
        name: &str,
        owner_scope: OwnerScope,
        platform: Platform,
    ) -> ProcessMetadata {
        ProcessMetadata {
            identity: ProcessIdentity::new(42, Some(start_time), platform),
            executable_path: None,
            display_name: Some(name.to_owned()),
            command_line: Some(format!("{name} dev")),
            working_directory: None,
            parent_identity: None,
            owner_scope,
            access: ProcessAccess::Partial,
            unavailable_fields: Vec::new(),
        }
    }

    fn fixture(
        name: &str,
        owner_scope: OwnerScope,
    ) -> (
        Arc<FakePlatform>,
        Arc<FakeClock>,
        DiscoverySnapshot,
        StopService,
    ) {
        fixture_on(name, owner_scope, Platform::Windows)
    }

    fn fixture_on(
        name: &str,
        owner_scope: OwnerScope,
        target_platform: Platform,
    ) -> (
        Arc<FakePlatform>,
        Arc<FakeClock>,
        DiscoverySnapshot,
        StopService,
    ) {
        let endpoint = ListenerEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43123, vec![42]);
        let process = process(55, name, owner_scope, target_platform);
        let listener = ListenerRecord {
            id: "fixture-listener".to_owned(),
            endpoint: endpoint.clone(),
            owner: Some(process.clone()),
            owner_candidates: vec![process.clone()],
        };
        let snapshot = DiscoverySnapshot {
            version: 1,
            captured_at_unix_ms: 1,
            platform: target_platform,
            scan_outcome: ScanOutcome::Complete,
            listeners: vec![listener],
            processes: vec![process.clone()],
            warnings: Vec::new(),
        };
        let platform = Arc::new(FakePlatform {
            endpoint: Mutex::new(Some(endpoint)),
            process: Mutex::new(process),
            signal_outcome: Mutex::new(ProcessSignalOutcome::Sent),
            signal_kinds: Mutex::new(Vec::new()),
            remove_endpoint_on_signal: Mutex::new(true),
        });
        let clock = Arc::new(FakeClock::new(1_000));
        let service = StopService::new(
            Arc::clone(&platform) as Arc<dyn SocketScanner>,
            Arc::clone(&platform) as Arc<dyn ProcessInspector>,
            Arc::clone(&platform) as Arc<dyn ProcessController>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        )
        .with_test_timing();
        (platform, clock, snapshot, service)
    }

    #[test]
    fn windows_stop_is_force_confirmed_and_verifies_the_listener_disappeared() {
        let (platform, _clock, snapshot, service) = fixture("node.exe", OwnerScope::CurrentUser);
        let preview = service
            .preview_stop(&snapshot, "fixture-listener")
            .expect("development listener should be eligible");
        assert_eq!(preview.token.kind(), TerminationKind::Force);
        assert!(preview.consequence.contains("unsaved work"));
        assert!(platform
            .signal_kinds
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty());
        assert!(platform
            .endpoint
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some());

        let outcome = service
            .confirm(preview.token)
            .expect("the fake platform should stop");
        assert!(matches!(
            outcome,
            StopOutcome::VerifiedStopped {
                kind: TerminationKind::Force,
                ..
            }
        ));
        assert_eq!(
            *platform
                .signal_kinds
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            vec![TerminationKind::Force]
        );
        assert_eq!(
            service.confirm(preview.token),
            Err(StopWorkflowError::InvalidConfirmation)
        );
    }

    #[test]
    fn cancels_when_the_pid_identity_or_port_owner_changes() {
        let (platform, _clock, snapshot, service) = fixture("node.exe", OwnerScope::CurrentUser);
        let preview = service
            .preview_stop(&snapshot, "fixture-listener")
            .expect("preview");
        platform
            .process
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .identity = ProcessIdentity::new(42, Some(99), Platform::Windows);
        assert_eq!(
            service.confirm(preview.token),
            Err(StopWorkflowError::IdentityChanged)
        );

        let (platform, _clock, snapshot, service) = fixture("node.exe", OwnerScope::CurrentUser);
        let preview = service
            .preview_stop(&snapshot, "fixture-listener")
            .expect("preview");
        platform
            .endpoint
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_mut()
            .expect("fixture endpoint")
            .owning_pids = vec![77];
        assert_eq!(
            service.confirm(preview.token),
            Err(StopWorkflowError::PortOwnerChanged)
        );
    }

    #[test]
    fn force_signal_is_not_reported_as_success_while_the_port_is_still_owned() {
        let (platform, _clock, snapshot, service) = fixture("node.exe", OwnerScope::CurrentUser);
        *platform
            .remove_endpoint_on_signal
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = false;
        let preview = service
            .preview_stop(&snapshot, "fixture-listener")
            .expect("preview");

        assert!(matches!(
            service.confirm(preview.token),
            Ok(StopOutcome::StillRunning { .. })
        ));
        assert!(platform
            .endpoint
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some());
    }

    #[test]
    fn expired_confirmation_never_reaches_process_control() {
        let (platform, clock, snapshot, service) = fixture("node.exe", OwnerScope::CurrentUser);
        let preview = service
            .preview_stop(&snapshot, "fixture-listener")
            .expect("preview");
        clock.set(preview.token.expires_at_unix_ms() + 1);

        assert_eq!(
            service.confirm(preview.token),
            Err(StopWorkflowError::ConfirmationExpired)
        );
        assert!(platform
            .endpoint
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some());
    }

    #[test]
    fn force_stop_requires_its_own_preview_and_confirmation() {
        let (platform, _clock, snapshot, service) =
            fixture_on("node.exe", OwnerScope::CurrentUser, Platform::Macos);
        *platform
            .signal_outcome
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = ProcessSignalOutcome::Unsupported;
        let graceful = service
            .preview_stop(&snapshot, "fixture-listener")
            .expect("preview");
        assert_eq!(graceful.token.kind(), TerminationKind::Graceful);
        let context = match service.confirm(graceful.token).expect("force option") {
            StopOutcome::ForceAvailable { context, .. } => context,
            outcome => panic!("expected force option, got {outcome:?}"),
        };

        assert_eq!(
            service.preview_force(ForceStopContext {
                id: context.id + 1,
                expires_at_unix_ms: context.expires_at_unix_ms,
            }),
            Err(StopWorkflowError::InvalidForceContext)
        );
        let force = service
            .preview_force(context)
            .expect("force preview should be issued once");
        assert_eq!(force.token.kind(), TerminationKind::Force);
        *platform
            .signal_outcome
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = ProcessSignalOutcome::Sent;
        assert!(matches!(
            service.confirm(force.token),
            Ok(StopOutcome::VerifiedStopped {
                kind: TerminationKind::Force,
                ..
            })
        ));
    }

    #[test]
    fn refuses_unknown_and_protected_listeners() {
        let (_platform, _clock, snapshot, service) =
            fixture("custom-server.exe", OwnerScope::CurrentUser);
        assert_eq!(
            service.preview_stop(&snapshot, "fixture-listener"),
            Err(StopWorkflowError::NotDevelopmentServer)
        );

        let (_platform, _clock, snapshot, service) = fixture("svchost.exe", OwnerScope::System);
        assert_eq!(
            service.preview_stop(&snapshot, "fixture-listener"),
            Err(StopWorkflowError::ProtectedListener)
        );
    }
}
