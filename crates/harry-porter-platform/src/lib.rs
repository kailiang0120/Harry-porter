//! Shared adapter helpers.
//!
//! Operating-system calls remain in the Windows and macOS crates. The fakes
//! here are intentionally small and deterministic so domain contract tests do
//! not need a real process table.

use harry_porter_core::{
    normalize_listener_endpoints, ListenerEndpoint, ProcessInspectionError, ProcessInspector,
    ProcessMetadata, SocketScanError, SocketScanner,
};
use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
pub struct FakeSocketScanner {
    endpoints: Vec<ListenerEndpoint>,
    error: Option<SocketScanError>,
}

impl FakeSocketScanner {
    #[must_use]
    pub fn new(endpoints: Vec<ListenerEndpoint>) -> Self {
        Self {
            endpoints,
            error: None,
        }
    }

    #[must_use]
    pub fn failing(error: SocketScanError) -> Self {
        Self {
            endpoints: Vec::new(),
            error: Some(error),
        }
    }
}

impl SocketScanner for FakeSocketScanner {
    fn enumerate_listening_tcp(&self) -> Result<Vec<ListenerEndpoint>, SocketScanError> {
        self.error.clone().map_or_else(
            || Ok(normalize_listener_endpoints(self.endpoints.clone())),
            Err,
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct FakeProcessInspector {
    processes: HashMap<u32, ProcessMetadata>,
    errors: HashMap<u32, ProcessInspectionError>,
}

impl FakeProcessInspector {
    #[must_use]
    pub fn new(processes: HashMap<u32, ProcessMetadata>) -> Self {
        Self {
            processes,
            errors: HashMap::new(),
        }
    }

    #[must_use]
    pub fn with_error(mut self, pid: u32, error: ProcessInspectionError) -> Self {
        self.errors.insert(pid, error);
        self
    }
}

impl ProcessInspector for FakeProcessInspector {
    fn inspect(&self, pid: u32) -> Result<ProcessMetadata, ProcessInspectionError> {
        if let Some(error) = self.errors.get(&pid) {
            return Err(error.clone());
        }
        self.processes
            .get(&pid)
            .cloned()
            .ok_or(ProcessInspectionError::ProcessGone)
    }
}

#[cfg(test)]
mod tests {
    use super::{FakeProcessInspector, FakeSocketScanner};
    use harry_porter_core::{
        AddressFamily, ListenerEndpoint, ListenerState, ProcessInspectionError, ProcessInspector,
        Protocol, SocketScanError, SocketScanner,
    };
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn fake_socket_scanner_preserves_normalized_endpoint_fields() {
        let endpoint = ListenerEndpoint {
            protocol: Protocol::Tcp,
            address_family: AddressFamily::Ipv4,
            bind_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 43123,
            state: ListenerState::Listening,
            owning_pids: vec![99],
            network_exposed: false,
        };

        let scanner = FakeSocketScanner::new(vec![endpoint.clone()]);

        assert_eq!(
            scanner
                .enumerate_listening_tcp()
                .expect("fake scanner should not fail"),
            vec![endpoint]
        );
        assert_eq!(
            FakeSocketScanner::failing(SocketScanError::PermissionDenied)
                .enumerate_listening_tcp()
                .expect_err("configured failure should be returned"),
            SocketScanError::PermissionDenied
        );
    }

    #[test]
    fn fake_process_inspector_can_model_process_churn() {
        let inspector =
            FakeProcessInspector::default().with_error(99, ProcessInspectionError::ProcessGone);

        assert_eq!(
            inspector
                .inspect(99)
                .expect_err("configured failure should be returned"),
            ProcessInspectionError::ProcessGone
        );
    }
}
