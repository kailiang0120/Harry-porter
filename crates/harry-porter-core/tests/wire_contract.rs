use harry_porter_core::{
    DiscoverySnapshot, ListenerEndpoint, ListenerRecord, OwnerScope, Platform, ProcessAccess,
    ProcessField, ProcessIdentity, ProcessMetadata, ScanOutcome, ScanWarning, ScanWarningCode,
};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn full_discovery_snapshot_wire_contract_is_stable() {
    let metadata = ProcessMetadata {
        identity: ProcessIdentity::new(42, Some(123), Platform::Windows),
        executable_path: Some("fixture-server.exe".to_owned()),
        display_name: Some("Fixture server".to_owned()),
        command_line: Some("fixture-server --port <redacted>".to_owned()),
        working_directory: None,
        parent_identity: None,
        owner_scope: OwnerScope::Unknown,
        access: ProcessAccess::Partial,
        unavailable_fields: vec![ProcessField::WorkingDirectory],
    };
    let endpoint = ListenerEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43123, vec![42]);
    let snapshot = DiscoverySnapshot {
        version: 7,
        captured_at_unix_ms: 1_234,
        platform: Platform::Windows,
        scan_outcome: ScanOutcome::Partial,
        listeners: vec![ListenerRecord {
            id: "fixture-listener".to_owned(),
            endpoint,
            owner: Some(metadata.clone()),
            owner_candidates: vec![metadata.clone()],
        }],
        processes: vec![metadata],
        warnings: vec![ScanWarning {
            code: ScanWarningCode::PartialMetadata,
            message: "Some details for this process were unavailable.".to_owned(),
            pid: Some(42),
            unavailable_fields: vec![ProcessField::WorkingDirectory],
        }],
    };

    let actual = serde_json::to_value(snapshot).expect("snapshot should serialize");
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/discovery_snapshot.json"))
            .expect("contract fixture should be valid JSON");

    assert_eq!(actual, expected);
}
