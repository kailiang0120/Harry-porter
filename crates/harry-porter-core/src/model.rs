use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Windows,
    Macos,
    Unknown,
}

impl Platform {
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }

        #[cfg(target_os = "macos")]
        {
            Self::Macos
        }

        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            Self::Unknown
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

impl From<IpAddr> for AddressFamily {
    fn from(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::Ipv4,
            IpAddr::V6(_) => Self::Ipv6,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerState {
    Listening,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_time: Option<u64>,
    pub platform: Platform,
}

impl ProcessIdentity {
    #[must_use]
    pub const fn new(pid: u32, start_time: Option<u64>, platform: Platform) -> Self {
        Self {
            pid,
            start_time: match start_time {
                Some(marker) if marker > 0 => Some(marker),
                _ => None,
            },
            platform,
        }
    }

    #[must_use]
    pub const fn is_stable(&self) -> bool {
        self.start_time.is_some()
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessAccess {
    Complete,
    Partial,
    Denied,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessField {
    StartTime,
    ExecutablePath,
    DisplayName,
    CommandLine,
    WorkingDirectory,
    ParentIdentity,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerScope {
    CurrentUser,
    OtherUser,
    System,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessMetadata {
    pub identity: ProcessIdentity,
    pub executable_path: Option<String>,
    pub display_name: Option<String>,
    pub command_line: Option<String>,
    pub working_directory: Option<String>,
    pub parent_identity: Option<ProcessIdentity>,
    pub owner_scope: OwnerScope,
    pub access: ProcessAccess,
    pub unavailable_fields: Vec<ProcessField>,
}

impl ProcessMetadata {
    #[must_use]
    pub fn has_stable_identity(&self) -> bool {
        self.identity.is_stable()
    }

    #[must_use]
    pub fn is_safe_to_display_command_line(&self) -> bool {
        self.command_line.is_some() && self.access != ProcessAccess::Denied
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListenerEndpoint {
    pub protocol: Protocol,
    pub address_family: AddressFamily,
    pub bind_address: IpAddr,
    pub port: u16,
    pub state: ListenerState,
    pub owning_pids: Vec<u32>,
    pub network_exposed: bool,
}

impl ListenerEndpoint {
    #[must_use]
    pub fn new(bind_address: IpAddr, port: u16, owning_pids: Vec<u32>) -> Self {
        Self {
            protocol: Protocol::Tcp,
            address_family: AddressFamily::from(bind_address),
            bind_address,
            port,
            state: ListenerState::Listening,
            owning_pids,
            network_exposed: !bind_address.is_loopback(),
        }
        .normalized()
    }

    #[must_use]
    pub fn normalized(mut self) -> Self {
        self.address_family = AddressFamily::from(self.bind_address);
        self.network_exposed = !self.bind_address.is_loopback();
        self.owning_pids.sort_unstable();
        self.owning_pids.dedup();
        self
    }

    #[must_use]
    pub fn is_loopback(&self) -> bool {
        self.bind_address.is_loopback()
    }

    #[must_use]
    pub fn is_network_exposed(&self) -> bool {
        self.network_exposed
    }

    #[must_use]
    pub fn endpoint_key(&self) -> String {
        format!(
            "tcp/{:?}/{}/{}",
            self.address_family, self.bind_address, self.port
        )
    }

    #[must_use]
    pub fn listener_id(&self, owner: Option<&ProcessIdentity>) -> String {
        let owner_key = owner
            .filter(|identity| identity.is_stable())
            .map(|identity| {
                format!(
                    "{:?}/{}/{}",
                    identity.platform,
                    identity.pid,
                    identity.start_time.unwrap_or_default()
                )
            })
            .unwrap_or_else(|| {
                self.owning_pids
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            });
        format!("{}#{}", self.endpoint_key(), owner_key)
    }

    /// Returns the display identity used when a snapshot lacks a stable
    /// process marker.
    ///
    /// A stable process keeps the same ID across refreshes. Without a
    /// validated start marker, the snapshot version is part of the fallback
    /// so PID reuse cannot make the UI preserve disclosure state for a
    /// different process. This ID is display-only and is never an action
    /// authorization token.
    #[must_use]
    pub fn listener_id_for_snapshot(
        &self,
        snapshot_version: u64,
        owner: Option<&ProcessIdentity>,
    ) -> String {
        let owner_key = owner
            .filter(|identity| identity.is_stable())
            .map(|identity| {
                format!(
                    "{:?}/{}/{}",
                    identity.platform,
                    identity.pid,
                    identity.start_time.unwrap_or_default()
                )
            })
            .unwrap_or_else(|| {
                format!(
                    "snapshot/{}/{}",
                    snapshot_version,
                    self.owning_pids
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                )
            });
        format!("{}#{}", self.endpoint_key(), owner_key)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListenerRecord {
    pub id: String,
    pub endpoint: ListenerEndpoint,
    pub owner: Option<ProcessMetadata>,
    pub owner_candidates: Vec<ProcessMetadata>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanWarningCode {
    SocketEnumeration,
    ProcessGone,
    PermissionDenied,
    Unsupported,
    PartialMetadata,
    UnstableIdentity,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanOutcome {
    Complete,
    Partial,
    Denied,
    Unsupported,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanWarning {
    pub code: ScanWarningCode,
    pub message: String,
    pub pid: Option<u32>,
    pub unavailable_fields: Vec<ProcessField>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoverySnapshot {
    pub version: u64,
    pub captured_at_unix_ms: u64,
    pub platform: Platform,
    pub scan_outcome: ScanOutcome,
    pub listeners: Vec<ListenerRecord>,
    pub processes: Vec<ProcessMetadata>,
    pub warnings: Vec<ScanWarning>,
}

#[cfg(test)]
mod tests {
    use super::{ListenerEndpoint, Platform, ProcessIdentity};
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn wire_fields_use_stable_camel_case_names() {
        let identity = ProcessIdentity::new(42, Some(123), Platform::Windows);
        let value = serde_json::to_value(identity).expect("identity should serialize");

        assert_eq!(value["pid"], 42);
        assert_eq!(value["startTime"], 123);
        assert_eq!(value["platform"], "windows");
    }

    #[test]
    fn invalid_start_markers_are_serialized_as_unavailable() {
        let identity = ProcessIdentity::new(42, Some(0), Platform::Windows);
        let value = serde_json::to_value(identity).expect("identity should serialize");

        assert_eq!(value["startTime"], serde_json::Value::Null);
    }

    #[test]
    fn derives_network_exposure_from_the_bind_address() {
        let local = ListenerEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43123, Vec::new());
        let wildcard = ListenerEndpoint::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 43123, Vec::new());

        assert!(!local.network_exposed);
        assert!(wildcard.network_exposed);
    }

    #[test]
    fn scopes_unstable_display_ids_to_the_snapshot() {
        let endpoint = ListenerEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43123, vec![7]);
        let first = endpoint.listener_id_for_snapshot(1, None);
        let second = endpoint.listener_id_for_snapshot(2, None);

        assert_ne!(first, second);
        assert!(first.contains("snapshot/1/7"));
    }

    #[test]
    fn keeps_stable_display_ids_across_snapshots() {
        let endpoint = ListenerEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43123, vec![7]);
        let identity = ProcessIdentity::new(7, Some(55), Platform::Windows);

        assert_eq!(
            endpoint.listener_id_for_snapshot(1, Some(&identity)),
            endpoint.listener_id_for_snapshot(2, Some(&identity))
        );
    }
}
