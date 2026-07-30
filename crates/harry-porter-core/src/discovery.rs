use crate::{
    normalize_listener_endpoints,
    ports::{Clock, ProcessInspectionError, ProcessInspector, SocketScanError, SocketScanner},
    DiscoverySnapshot, ListenerRecord, Platform, ProcessAccess, ProcessMetadata, ScanOutcome,
    ScanWarning, ScanWarningCode,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Condvar, Mutex, MutexGuard,
};

pub struct DiscoveryService {
    scanner: Arc<dyn SocketScanner>,
    inspector: Arc<dyn ProcessInspector>,
    clock: Arc<dyn Clock>,
    next_version: AtomicU64,
    scan_state: Mutex<ScanState>,
    scan_wakeup: Condvar,
}

#[derive(Default)]
struct ScanState {
    in_flight: bool,
    last_snapshot: Option<DiscoverySnapshot>,
}

impl DiscoveryService {
    #[must_use]
    pub fn new(
        scanner: Arc<dyn SocketScanner>,
        inspector: Arc<dyn ProcessInspector>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            scanner,
            inspector,
            clock,
            next_version: AtomicU64::new(1),
            scan_state: Mutex::new(ScanState::default()),
            scan_wakeup: Condvar::new(),
        }
    }

    #[must_use]
    pub fn scan(&self) -> DiscoverySnapshot {
        let mut state = recover_lock(self.scan_state.lock());
        if state.in_flight {
            // Once an initial snapshot exists, callers that arrive while a
            // refresh is in progress get the last verified result immediately.
            // This keeps repeated refresh requests from accumulating blocking
            // native worker tasks. The first snapshot still has one shared
            // wait path because there is no verified result to return yet.
            if let Some(snapshot) = state.last_snapshot.clone() {
                return snapshot;
            }

            loop {
                state = recover_wait(self.scan_wakeup.wait(state));
                if !state.in_flight {
                    if let Some(snapshot) = state.last_snapshot.clone() {
                        return snapshot;
                    }
                    break;
                }
            }
        }
        state.in_flight = true;
        drop(state);

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.scan_once()));
        match result {
            Ok(snapshot) => {
                let mut state = recover_lock(self.scan_state.lock());
                state.last_snapshot = Some(snapshot.clone());
                state.in_flight = false;
                self.scan_wakeup.notify_all();
                snapshot
            }
            Err(payload) => {
                let mut state = recover_lock(self.scan_state.lock());
                state.in_flight = false;
                self.scan_wakeup.notify_all();
                std::panic::resume_unwind(payload);
            }
        }
    }

    #[must_use]
    pub fn latest_verified_snapshot(&self) -> Option<DiscoverySnapshot> {
        recover_lock(self.scan_state.lock()).last_snapshot.clone()
    }

    fn scan_once(&self) -> DiscoverySnapshot {
        let version = self.next_version.fetch_add(1, Ordering::Relaxed);
        let mut warnings = Vec::new();
        let (endpoints, mut scan_outcome) = match self.scanner.enumerate_listening_tcp() {
            Ok(endpoints) => (
                normalize_listener_endpoints(endpoints),
                ScanOutcome::Complete,
            ),
            Err(error) => {
                warnings.push(socket_warning(error.clone()));
                (Vec::new(), socket_outcome(error))
            }
        };

        let process_ids = endpoints
            .iter()
            .flat_map(|endpoint| endpoint.owning_pids.iter().copied())
            .collect::<BTreeSet<_>>();
        let requested_pids = process_ids.iter().copied().collect::<Vec<_>>();
        let mut inspections = if requested_pids.is_empty() {
            BTreeMap::new()
        } else {
            self.inspector.inspect_many(&requested_pids)
        };
        let mut processes = BTreeMap::<u32, ProcessMetadata>::new();

        for pid in process_ids {
            let inspection = inspections
                .remove(&pid)
                .unwrap_or(Err(ProcessInspectionError::Backend));
            match inspection {
                Ok(metadata) => {
                    match metadata.access {
                        ProcessAccess::Complete => {}
                        ProcessAccess::Partial => {
                            warnings.push(ScanWarning {
                                code: ScanWarningCode::PartialMetadata,
                                message: "Some details for this process were unavailable."
                                    .to_owned(),
                                pid: Some(pid),
                                unavailable_fields: metadata.unavailable_fields.clone(),
                            });
                            scan_outcome = merge_outcomes(scan_outcome, ScanOutcome::Partial);
                        }
                        ProcessAccess::Denied => {
                            warnings.push(ScanWarning {
                                code: ScanWarningCode::PermissionDenied,
                                message:
                                    "The operating system denied process details for one listener."
                                        .to_owned(),
                                pid: Some(pid),
                                unavailable_fields: metadata.unavailable_fields.clone(),
                            });
                            scan_outcome = merge_outcomes(scan_outcome, ScanOutcome::Denied);
                        }
                        ProcessAccess::Unsupported => {
                            warnings.push(ScanWarning {
                                code: ScanWarningCode::Unsupported,
                                message:
                                    "This platform does not expose all requested process details."
                                        .to_owned(),
                                pid: Some(pid),
                                unavailable_fields: metadata.unavailable_fields.clone(),
                            });
                            scan_outcome = merge_outcomes(scan_outcome, ScanOutcome::Unsupported);
                        }
                    }

                    if !metadata.has_stable_identity() {
                        warnings.push(ScanWarning {
                            code: ScanWarningCode::UnstableIdentity,
                            message: "The operating system did not provide a validated start-time marker, so this PID is not a stable process identity."
                                .to_owned(),
                            pid: Some(pid),
                            unavailable_fields: vec![crate::ProcessField::StartTime],
                        });
                        scan_outcome = merge_outcomes(scan_outcome, ScanOutcome::Partial);
                    }
                    processes.insert(pid, metadata);
                }
                Err(error) => {
                    scan_outcome = merge_outcomes(scan_outcome, process_outcome(error.clone()));
                    warnings.push(process_warning(pid, error));
                }
            }
        }

        let process_values = processes.values().cloned().collect::<Vec<_>>();
        let listeners = endpoints
            .into_iter()
            .map(|endpoint| {
                let owner_candidates = endpoint
                    .owning_pids
                    .iter()
                    .filter_map(|pid| processes.get(pid).cloned())
                    .collect::<Vec<_>>();
                let owner = if endpoint.owning_pids.len() == 1 && owner_candidates.len() == 1 {
                    Some(owner_candidates[0].clone())
                } else {
                    None
                };
                let id = endpoint.listener_id_for_snapshot(
                    version,
                    owner.as_ref().map(|metadata| &metadata.identity),
                );
                ListenerRecord {
                    id,
                    endpoint,
                    owner,
                    owner_candidates,
                }
            })
            .collect::<Vec<_>>();

        DiscoverySnapshot {
            version,
            captured_at_unix_ms: self.clock.now_unix_millis(),
            platform: Platform::current(),
            scan_outcome,
            listeners,
            processes: process_values,
            warnings,
        }
    }
}

fn recover_lock<'a>(
    result: std::sync::LockResult<MutexGuard<'a, ScanState>>,
) -> MutexGuard<'a, ScanState> {
    match result {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn recover_wait<'a>(
    result: std::sync::LockResult<MutexGuard<'a, ScanState>>,
) -> MutexGuard<'a, ScanState> {
    recover_lock(result)
}

fn merge_outcomes(left: ScanOutcome, right: ScanOutcome) -> ScanOutcome {
    if outcome_rank(left) >= outcome_rank(right) {
        left
    } else {
        right
    }
}

fn outcome_rank(outcome: ScanOutcome) -> u8 {
    match outcome {
        ScanOutcome::Complete => 0,
        ScanOutcome::Partial => 1,
        ScanOutcome::Unsupported => 2,
        ScanOutcome::Denied => 3,
        ScanOutcome::Failed => 4,
    }
}

fn socket_warning(error: SocketScanError) -> ScanWarning {
    let (code, message) = match error {
        SocketScanError::PermissionDenied => (
            ScanWarningCode::PermissionDenied,
            "Harry Porter could not inspect every listening endpoint because the operating system denied access."
                .to_owned(),
        ),
        SocketScanError::Unsupported => (
            ScanWarningCode::Unsupported,
            "Structured socket discovery is not available on this platform.".to_owned(),
        ),
        SocketScanError::Backend => (
            ScanWarningCode::SocketEnumeration,
            "Harry Porter could not read the operating system's listening endpoint table."
                .to_owned(),
        ),
    };
    ScanWarning {
        code,
        message,
        pid: None,
        unavailable_fields: Vec::new(),
    }
}

fn socket_outcome(error: SocketScanError) -> ScanOutcome {
    match error {
        SocketScanError::PermissionDenied => ScanOutcome::Denied,
        SocketScanError::Unsupported => ScanOutcome::Unsupported,
        SocketScanError::Backend => ScanOutcome::Failed,
    }
}

fn process_outcome(error: ProcessInspectionError) -> ScanOutcome {
    match error {
        ProcessInspectionError::ProcessGone
        | ProcessInspectionError::MetadataUnavailable
        | ProcessInspectionError::Backend => ScanOutcome::Partial,
        ProcessInspectionError::PermissionDenied => ScanOutcome::Denied,
        ProcessInspectionError::Unsupported => ScanOutcome::Unsupported,
    }
}

fn process_warning(pid: u32, error: ProcessInspectionError) -> ScanWarning {
    let (code, message) = match error {
        ProcessInspectionError::ProcessGone => (
            ScanWarningCode::ProcessGone,
            "A process ended while Harry Porter was reading the snapshot.".to_owned(),
        ),
        ProcessInspectionError::MetadataUnavailable => (
            ScanWarningCode::PartialMetadata,
            "Process details were unavailable; the process may have ended or access may be limited."
                .to_owned(),
        ),
        ProcessInspectionError::PermissionDenied => (
            ScanWarningCode::PermissionDenied,
            "The operating system limited details for one listening process.".to_owned(),
        ),
        ProcessInspectionError::Unsupported => (
            ScanWarningCode::Unsupported,
            "This platform does not expose the requested process details.".to_owned(),
        ),
        ProcessInspectionError::Backend => (
            ScanWarningCode::PartialMetadata,
            "Some process details could not be read for this snapshot.".to_owned(),
        ),
    };
    ScanWarning {
        code,
        message,
        pid: Some(pid),
        unavailable_fields: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::DiscoveryService;
    use crate::{
        ports::{Clock, ProcessInspectionError, ProcessInspector, SocketScanError, SocketScanner},
        ListenerEndpoint, OwnerScope, Platform, ProcessAccess, ProcessIdentity, ProcessMetadata,
    };
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc, Barrier,
    };
    use std::thread;
    use std::time::Duration;

    struct FakeClock;

    impl Clock for FakeClock {
        fn now_unix_millis(&self) -> u64 {
            1234
        }
    }

    struct FakeScanner {
        endpoints: Vec<ListenerEndpoint>,
        error: Option<SocketScanError>,
    }

    impl SocketScanner for FakeScanner {
        fn enumerate_listening_tcp(&self) -> Result<Vec<ListenerEndpoint>, SocketScanError> {
            self.error
                .clone()
                .map_or_else(|| Ok(self.endpoints.clone()), Err)
        }
    }

    struct FakeInspector {
        process: ProcessMetadata,
        missing_pid: Option<u32>,
    }

    impl ProcessInspector for FakeInspector {
        fn inspect(&self, pid: u32) -> Result<ProcessMetadata, ProcessInspectionError> {
            if self.missing_pid == Some(pid) {
                return Err(ProcessInspectionError::ProcessGone);
            }
            let mut process = self.process.clone();
            process.identity.pid = pid;
            Ok(process)
        }
    }

    struct BatchInspector {
        process: ProcessMetadata,
        batch_calls: Arc<AtomicUsize>,
        single_calls: Arc<AtomicUsize>,
    }

    impl BatchInspector {
        fn result_for(&self, pid: u32) -> Result<ProcessMetadata, ProcessInspectionError> {
            let mut process = self.process.clone();
            process.identity.pid = pid;
            Ok(process)
        }
    }

    impl ProcessInspector for BatchInspector {
        fn inspect(&self, pid: u32) -> Result<ProcessMetadata, ProcessInspectionError> {
            self.single_calls.fetch_add(1, Ordering::Relaxed);
            self.result_for(pid)
        }

        fn inspect_many(
            &self,
            pids: &[u32],
        ) -> BTreeMap<u32, Result<ProcessMetadata, ProcessInspectionError>> {
            self.batch_calls.fetch_add(1, Ordering::Relaxed);
            pids.iter()
                .copied()
                .map(|pid| (pid, self.result_for(pid)))
                .collect()
        }
    }

    struct BlockingScanner {
        calls: Arc<AtomicUsize>,
        started: mpsc::Sender<()>,
        release: Arc<Barrier>,
    }

    impl SocketScanner for BlockingScanner {
        fn enumerate_listening_tcp(&self) -> Result<Vec<ListenerEndpoint>, SocketScanError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let _ = self.started.send(());
            self.release.wait();
            Ok(Vec::new())
        }
    }

    struct BlockingAfterFirstScanner {
        calls: Arc<AtomicUsize>,
        started: mpsc::Sender<()>,
        release: Arc<Barrier>,
    }

    impl SocketScanner for BlockingAfterFirstScanner {
        fn enumerate_listening_tcp(&self) -> Result<Vec<ListenerEndpoint>, SocketScanError> {
            let call = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
            if call == 2 {
                let _ = self.started.send(());
                self.release.wait();
            }
            Ok(Vec::new())
        }
    }

    struct UnavailableInspector;

    impl ProcessInspector for UnavailableInspector {
        fn inspect(&self, _pid: u32) -> Result<ProcessMetadata, ProcessInspectionError> {
            Err(ProcessInspectionError::MetadataUnavailable)
        }
    }

    fn process(pid: u32) -> ProcessMetadata {
        ProcessMetadata {
            identity: ProcessIdentity::new(pid, Some(55), Platform::Windows),
            executable_path: Some("C:\\fixtures\\server.exe".to_owned()),
            display_name: Some("fixture-server".to_owned()),
            command_line: Some("fixture-server --port 43123".to_owned()),
            working_directory: Some("C:\\fixtures".to_owned()),
            parent_identity: None,
            owner_scope: OwnerScope::CurrentUser,
            access: ProcessAccess::Complete,
            unavailable_fields: Vec::new(),
        }
    }

    #[test]
    fn preserves_ipv4_and_ipv6_as_distinct_records() {
        let scanner = FakeScanner {
            endpoints: vec![
                ListenerEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43123, vec![7]),
                ListenerEndpoint::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 43123, vec![7]),
            ],
            error: None,
        };
        let service = DiscoveryService::new(
            Arc::new(scanner),
            Arc::new(FakeInspector {
                process: process(7),
                missing_pid: None,
            }),
            Arc::new(FakeClock),
        );

        let snapshot = service.scan();

        assert_eq!(snapshot.listeners.len(), 2);
        assert_ne!(snapshot.listeners[0].id, snapshot.listeners[1].id);
        assert_eq!(snapshot.captured_at_unix_ms, 1234);
        assert_eq!(snapshot.scan_outcome, crate::ScanOutcome::Complete);
    }

    #[test]
    fn returns_partial_snapshot_when_process_exits_during_scan() {
        let scanner = FakeScanner {
            endpoints: vec![ListenerEndpoint::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                43123,
                vec![7, 8],
            )],
            error: None,
        };
        let service = DiscoveryService::new(
            Arc::new(scanner),
            Arc::new(FakeInspector {
                process: process(7),
                missing_pid: Some(8),
            }),
            Arc::new(FakeClock),
        );

        let snapshot = service.scan();

        assert_eq!(snapshot.listeners.len(), 1);
        assert!(snapshot.listeners[0].owner.is_none());
        assert_eq!(snapshot.listeners[0].owner_candidates.len(), 1);
        assert!(snapshot
            .warnings
            .iter()
            .any(|warning| warning.code == crate::ScanWarningCode::ProcessGone));
        assert_eq!(snapshot.scan_outcome, crate::ScanOutcome::Partial);
    }

    #[test]
    fn snapshot_versions_increase_even_when_socket_scan_fails() {
        let service = DiscoveryService::new(
            Arc::new(FakeScanner {
                endpoints: Vec::new(),
                error: Some(SocketScanError::Backend),
            }),
            Arc::new(FakeInspector {
                process: process(7),
                missing_pid: None,
            }),
            Arc::new(FakeClock),
        );

        let first = service.scan();
        let second = service.scan();

        assert_eq!(first.version, 1);
        assert_eq!(second.version, 2);
        assert_eq!(first.listeners.len(), 0);
        assert_eq!(first.warnings.len(), 1);
        assert_eq!(first.scan_outcome, crate::ScanOutcome::Failed);
    }

    #[test]
    fn records_permission_limited_process_metadata_without_dropping_listener() {
        let scanner = FakeScanner {
            endpoints: vec![ListenerEndpoint::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                43123,
                vec![7],
            )],
            error: None,
        };
        let mut denied = process(7);
        denied.access = ProcessAccess::Denied;
        let service = DiscoveryService::new(
            Arc::new(scanner),
            Arc::new(FakeInspector {
                process: denied,
                missing_pid: None,
            }),
            Arc::new(FakeClock),
        );

        let snapshot = service.scan();

        assert_eq!(snapshot.listeners.len(), 1);
        assert!(snapshot.listeners[0].owner.is_some());
        assert!(snapshot
            .warnings
            .iter()
            .any(|warning| warning.code == crate::ScanWarningCode::PermissionDenied));
        assert_eq!(snapshot.scan_outcome, crate::ScanOutcome::Denied);
    }

    #[test]
    fn does_not_present_a_zero_start_marker_as_stable() {
        let scanner = FakeScanner {
            endpoints: vec![ListenerEndpoint::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                43123,
                vec![7],
            )],
            error: None,
        };
        let mut process = process(7);
        process.identity = ProcessIdentity::new(7, Some(0), Platform::Windows);
        let service = DiscoveryService::new(
            Arc::new(scanner),
            Arc::new(FakeInspector {
                process,
                missing_pid: None,
            }),
            Arc::new(FakeClock),
        );

        let snapshot = service.scan();

        assert!(snapshot.listeners[0].owner.is_some());
        assert!(!snapshot.listeners[0]
            .owner
            .as_ref()
            .expect("the only metadata candidate should remain visible")
            .has_stable_identity());
        assert!(snapshot
            .warnings
            .iter()
            .any(|warning| warning.code == crate::ScanWarningCode::UnstableIdentity));
        assert_eq!(snapshot.scan_outcome, crate::ScanOutcome::Partial);
    }

    #[test]
    fn uses_one_batch_inspection_boundary_per_snapshot() {
        let batch_calls = Arc::new(AtomicUsize::new(0));
        let single_calls = Arc::new(AtomicUsize::new(0));
        let service = DiscoveryService::new(
            Arc::new(FakeScanner {
                endpoints: vec![ListenerEndpoint::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    43123,
                    vec![7, 8],
                )],
                error: None,
            }),
            Arc::new(BatchInspector {
                process: process(7),
                batch_calls: Arc::clone(&batch_calls),
                single_calls: Arc::clone(&single_calls),
            }),
            Arc::new(FakeClock),
        );

        assert!(service.latest_verified_snapshot().is_none());
        let snapshot = service.scan();

        assert_eq!(snapshot.processes.len(), 2);
        assert_eq!(batch_calls.load(Ordering::Relaxed), 1);
        assert_eq!(single_calls.load(Ordering::Relaxed), 0);
        assert_eq!(service.latest_verified_snapshot(), Some(snapshot));
    }

    #[test]
    fn does_not_label_unconfirmed_process_metadata_as_process_exit() {
        let service = DiscoveryService::new(
            Arc::new(FakeScanner {
                endpoints: vec![ListenerEndpoint::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    43123,
                    vec![7],
                )],
                error: None,
            }),
            Arc::new(UnavailableInspector),
            Arc::new(FakeClock),
        );

        let snapshot = service.scan();

        assert_eq!(snapshot.scan_outcome, crate::ScanOutcome::Partial);
        assert!(snapshot
            .warnings
            .iter()
            .any(|warning| warning.code == crate::ScanWarningCode::PartialMetadata));
        assert!(!snapshot
            .warnings
            .iter()
            .any(|warning| warning.code == crate::ScanWarningCode::ProcessGone));
    }

    #[test]
    fn coalesces_overlapping_scans_into_one_native_snapshot() {
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Barrier::new(2));
        let (started, started_receiver) = mpsc::channel();
        let service = Arc::new(DiscoveryService::new(
            Arc::new(BlockingScanner {
                calls: Arc::clone(&calls),
                started,
                release: Arc::clone(&release),
            }),
            Arc::new(FakeInspector {
                process: process(7),
                missing_pid: None,
            }),
            Arc::new(FakeClock),
        ));

        let first_service = Arc::clone(&service);
        let first = thread::spawn(move || first_service.scan());
        started_receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("the first scan should reach the native scanner");

        let second_service = Arc::clone(&service);
        let second = thread::spawn(move || second_service.scan());
        thread::sleep(Duration::from_millis(25));
        release.wait();

        let first_snapshot = first.join().expect("the first scan should complete");
        let second_snapshot = second.join().expect("the second scan should complete");

        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(first_snapshot.version, second_snapshot.version);
    }

    #[test]
    fn returns_last_verified_snapshot_without_accumulating_refresh_waiters() {
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Barrier::new(2));
        let (started, started_receiver) = mpsc::channel();
        let service = Arc::new(DiscoveryService::new(
            Arc::new(BlockingAfterFirstScanner {
                calls: Arc::clone(&calls),
                started,
                release: Arc::clone(&release),
            }),
            Arc::new(FakeInspector {
                process: process(7),
                missing_pid: None,
            }),
            Arc::new(FakeClock),
        ));

        let first_snapshot = service.scan();
        let refresh_service = Arc::clone(&service);
        let refresh = thread::spawn(move || refresh_service.scan());
        started_receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("the refresh should reach the native scanner");

        let (completed, completed_receiver) = mpsc::channel();
        let callers = (0..16)
            .map(|_| {
                let caller_service = Arc::clone(&service);
                let completed = completed.clone();
                thread::spawn(move || {
                    let snapshot = caller_service.scan();
                    completed
                        .send(snapshot)
                        .expect("the test receiver is alive");
                })
            })
            .collect::<Vec<_>>();
        drop(completed);

        let mut completed_count = 0;
        for _ in 0..callers.len() {
            match completed_receiver.recv_timeout(Duration::from_millis(500)) {
                Ok(snapshot) => {
                    completed_count += 1;
                    assert_eq!(snapshot.version, first_snapshot.version);
                }
                Err(_) => break,
            }
        }

        release.wait();
        let refreshed_snapshot = refresh.join().expect("the refresh should complete");
        for caller in callers {
            caller.join().expect("the caller should complete");
        }

        assert_eq!(completed_count, 16);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert_eq!(refreshed_snapshot.version, first_snapshot.version + 1);
    }
}
