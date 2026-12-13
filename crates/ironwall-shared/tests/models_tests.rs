#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::str::FromStr;

use ironwall_shared::models::{
    AgentConfirmRequest, AgentManifest, AgentTelemetryReport, ApplyMode, ConfirmStatus, IpFamily,
    KernelEvent, KernelEventKind, SetDelta, SetKind, SetName, SignedConfigBundle,
};

#[test]
fn set_name_serde_and_metadata_roundtrip() {
    let cases = [
        (SetName::PublicTcpPorts, "public_tcp_ports", SetKind::Port),
        (SetName::PublicUdpPorts, "public_udp_ports", SetKind::Port),
        (SetName::StaffIps, "staff_ips", SetKind::Ipv4),
        (SetName::StaffIpv6, "staff_ipv6", SetKind::Ipv6),
        (SetName::OfficeIps, "office_ips", SetKind::Ipv4),
        (SetName::OfficeIpv6, "office_ipv6", SetKind::Ipv6),
        (SetName::BastionIps, "bastion_ips", SetKind::Ipv4),
        (SetName::BastionIpv6, "bastion_ipv6", SetKind::Ipv6),
        (SetName::MonitoringIps, "monitoring_ips", SetKind::Ipv4),
        (SetName::MonitoringIpv6, "monitoring_ipv6", SetKind::Ipv6),
        (SetName::MetricsTcpPorts, "metrics_tcp_ports", SetKind::Port),
        (
            SetName::InternalClientIps,
            "internal_client_ips",
            SetKind::Ipv4,
        ),
        (
            SetName::InternalClientIpv6,
            "internal_client_ipv6",
            SetKind::Ipv6,
        ),
        (
            SetName::InternalTcpPorts,
            "internal_tcp_ports",
            SetKind::Port,
        ),
        (SetName::TrapTcpPorts, "trap_tcp_ports", SetKind::Port),
        (SetName::KnockAllowedIps, "knock_allowed_ips", SetKind::Ipv4),
        (
            SetName::KnockAllowedIpv6,
            "knock_allowed_ipv6",
            SetKind::Ipv6,
        ),
        (SetName::BannedIps, "banned_ips", SetKind::Ipv4),
        (SetName::BannedIpv6, "banned_ipv6", SetKind::Ipv6),
    ];

    for (variant, expected_name, expected_kind) in cases {
        assert_eq!(variant.as_nft_name(), expected_name);
        assert_eq!(variant.to_string(), expected_name);
        assert_eq!(variant.set_kind(), expected_kind);
        assert_eq!(SetName::from_str(expected_name).unwrap(), variant);

        let json = serde_json::to_string(&variant).unwrap();
        assert_eq!(json, format!("\"{expected_name}\""));
        let decoded: SetName = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, variant);
    }
}

#[test]
fn set_name_rejects_unknown_or_malicious_names() {
    assert!(SetName::from_str("unknown_set").is_err());
    assert!(SetName::from_str("staff_ips; flush ruleset").is_err());
    assert!(serde_json::from_str::<SetName>("\"staff_ips\\n\"").is_err());
}

#[test]
fn ip_family_serde_roundtrip() {
    assert_eq!(serde_json::to_string(&IpFamily::Ipv4).unwrap(), "\"ipv4\"");
    assert_eq!(serde_json::to_string(&IpFamily::Ipv6).unwrap(), "\"ipv6\"");
    assert_eq!(
        serde_json::from_str::<IpFamily>("\"ipv4\"").unwrap(),
        IpFamily::Ipv4
    );
    assert_eq!(
        serde_json::from_str::<IpFamily>("\"ipv6\"").unwrap(),
        IpFamily::Ipv6
    );
}

#[test]
fn agent_manifest_serde_roundtrip() {
    let manifest = AgentManifest {
        revision: 42,
        config_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .to_string(),
        apply_mode: ApplyMode::FullReload,
        issued_at: 1_765_620_000,
    };

    let json = serde_json::to_string(&manifest).unwrap();
    let decoded: AgentManifest = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, manifest);
}

#[test]
fn signed_config_bundle_and_set_delta_serde_roundtrip() {
    let bundle = SignedConfigBundle {
        revision: 7,
        config_sha256: "abc123".to_string(),
        apply_mode: ApplyMode::SetDelta,
        nftables_conf: None,
        deltas: vec![SetDelta {
            set_name: SetName::StaffIps,
            add: vec!["203.0.113.10".to_string()],
            remove: vec!["198.51.100.5".to_string()],
        }],
        issued_at: 1_765_620_100,
        signature_hex: "deadbeef".to_string(),
    };

    let json = serde_json::to_string(&bundle).unwrap();
    let decoded: SignedConfigBundle = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, bundle);
}

#[test]
fn agent_confirm_request_serde_roundtrip() {
    let ok_req = AgentConfirmRequest {
        revision: 7,
        config_sha256: "abc123".to_string(),
        status: ConfirmStatus::Applied,
        error_message: None,
    };
    let ok_json = serde_json::to_string(&ok_req).unwrap();
    assert_eq!(
        serde_json::from_str::<AgentConfirmRequest>(&ok_json).unwrap(),
        ok_req
    );

    let rb_req = AgentConfirmRequest {
        revision: 8,
        config_sha256: "def456".to_string(),
        status: ConfirmStatus::RolledBack,
        error_message: Some("confirm timeout after 30s".to_string()),
    };
    let rb_json = serde_json::to_string(&rb_req).unwrap();
    assert_eq!(
        serde_json::from_str::<AgentConfirmRequest>(&rb_json).unwrap(),
        rb_req
    );
}

#[test]
fn agent_telemetry_report_serde_roundtrip() {
    let report = AgentTelemetryReport {
        active_revision: 7,
        banned_ips: vec!["192.0.2.99".to_string()],
        banned_ipv6: vec!["2001:db8::dead".to_string()],
        knock_allowed_ips: vec!["203.0.113.10".to_string()],
        knock_allowed_ipv6: vec![],
        kernel_events: vec![KernelEvent {
            kind: KernelEventKind::InternalDeny,
            source_ip: "10.10.9.9".to_string(),
            dest_port: Some(5432),
            observed_at: 1_765_620_200,
            raw_line: Some("nft-internal-deny: SRC=10.10.9.9 DPT=5432".to_string()),
        }],
        reported_at: 1_765_620_250,
    };

    let json = serde_json::to_string(&report).unwrap();
    let decoded: AgentTelemetryReport = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, report);
}
