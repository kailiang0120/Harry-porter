//! Platform-independent domain types and use cases for Harry Porter.
//!
//! This crate deliberately contains no tray, windowing, or operating-system API
//! dependencies. Native adapters implement the traits in the ports module.

mod classification;
mod discovery;
mod model;
mod normalization;
pub mod ports;
mod process_target;
pub mod redaction;
mod stop_workflow;

pub use classification::{
    assess_listener, ClassificationEvidence, ListenerAssessment, ListenerCategory,
};
pub use discovery::DiscoveryService;
pub use model::{
    AddressFamily, DiscoverySnapshot, ListenerEndpoint, ListenerRecord, ListenerState, OwnerScope,
    Platform, ProcessAccess, ProcessField, ProcessIdentity, ProcessMetadata, Protocol, ScanOutcome,
    ScanWarning, ScanWarningCode,
};
pub use normalization::normalize_listener_endpoints;
pub use ports::{
    Clock, ProcessControlError, ProcessController, ProcessInspectionBatch, ProcessInspectionError,
    ProcessInspector, ProcessSignalOutcome, SocketScanError, SocketScanner, SystemClock,
    TerminationKind,
};
pub use process_target::{StableProcessTarget, StableProcessTargetError};
pub use stop_workflow::{
    ConfirmationToken, ForceStopContext, StopConfirmation, StopOutcome, StopService,
    StopWorkflowError,
};
