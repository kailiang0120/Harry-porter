use crate::{ListenerEndpoint, ProcessMetadata, StableProcessTarget};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub trait SocketScanner: Send + Sync {
    fn enumerate_listening_tcp(&self) -> Result<Vec<ListenerEndpoint>, SocketScanError>;
}

pub type ProcessInspectionBatch = BTreeMap<u32, Result<ProcessMetadata, ProcessInspectionError>>;

pub trait ProcessInspector: Send + Sync {
    fn inspect(&self, pid: u32) -> Result<ProcessMetadata, ProcessInspectionError>;

    /// Inspects a set of unique process IDs from one platform snapshot.
    ///
    /// The default implementation preserves compatibility for small fakes and
    /// adapters that do not have a batch primitive yet. Native adapters should
    /// override this method so one process table refresh is shared by every
    /// requested PID. Every requested PID has an entry, including individual
    /// errors, so one inaccessible process cannot discard the rest of a scan.
    fn inspect_many(&self, pids: &[u32]) -> ProcessInspectionBatch {
        BTreeSet::from_iter(pids.iter().copied())
            .into_iter()
            .map(|pid| (pid, self.inspect(pid)))
            .collect()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminationKind {
    Graceful,
    Force,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessSignalOutcome {
    Sent,
    Unsupported,
}

pub trait ProcessController: Send + Sync {
    /// Requests termination only after independently checking that the PID still
    /// has the target's start-time marker.
    fn terminate(
        &self,
        target: &StableProcessTarget,
        kind: TerminationKind,
    ) -> Result<ProcessSignalOutcome, ProcessControlError>;
}

pub trait Clock: Send + Sync {
    fn now_unix_millis(&self) -> u64;
}

#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_millis(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0)
    }
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum SocketScanError {
    #[error("permission was denied while enumerating listening TCP endpoints")]
    PermissionDenied,
    #[error("the current platform does not support structured socket discovery")]
    Unsupported,
    #[error("the socket discovery backend failed")]
    Backend,
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum ProcessInspectionError {
    #[error("the process exited before its metadata could be read")]
    ProcessGone,
    #[error("process metadata was unavailable and its exit could not be confirmed")]
    MetadataUnavailable,
    #[error("permission was denied while reading process metadata")]
    PermissionDenied,
    #[error("the current platform does not support this process metadata")]
    Unsupported,
    #[error("the process metadata backend failed")]
    Backend,
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum ProcessControlError {
    #[error("the process ended before termination was requested")]
    ProcessGone,
    #[error("the PID now belongs to a different process")]
    IdentityChanged,
    #[error("permission was denied while requesting termination")]
    PermissionDenied,
    #[error("this termination mode is unsupported on the current platform")]
    Unsupported,
    #[error("the process-control backend failed")]
    Backend,
}
