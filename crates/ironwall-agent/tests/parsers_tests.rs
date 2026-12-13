#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironwall_agent::logs::parse_journalctl_json_lines;
use ironwall_agent::nft::{build_rollback_snapshot, parse_nft_set_elements};
use ironwall_shared::models::{KernelEventKind, SetName};

#[test]
fn parses_nft_json_output_for_banned_and_knock_allowed_sets() {
    let fixture = r#"{
        "nftables": [
            {"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
            {
                "set": {
                    "family": "inet",
                    "name": "banned_ips",
                    "table": "filter",
                    "type": "ipv4_addr",
                    "elem": [
                        {"elem": {"val": "192.0.2.99", "timeout": 480, "expires": 420}},
                        "198.51.100.7"
                    ]
                }
            }
        ]
    }"#;

    let ips = parse_nft_set_elements(fixture, SetName::BannedIps).unwrap();
    assert_eq!(
        ips,
        vec!["192.0.2.99".to_string(), "198.51.100.7".to_string()]
    );

    // Empty set (no `elem` field)
    let empty_fixture = r#"{
        "nftables": [
            {"set": {"family": "inet", "name": "knock_allowed_ips", "table": "filter"}}
        ]
    }"#;
    let empty_ips = parse_nft_set_elements(empty_fixture, SetName::KnockAllowedIps).unwrap();
    assert!(empty_ips.is_empty());
}

#[test]
fn build_rollback_snapshot_prepends_flush_ruleset_without_duplication() {
    let raw_ruleset = "table inet filter {\n\tchain input {\n\t\tpolicy accept;\n\t}\n}\n";
    let snapshot = build_rollback_snapshot(raw_ruleset);
    assert!(
        snapshot.starts_with("flush ruleset\n"),
        "snapshot must start with flush ruleset for atomic rollback"
    );
    assert!(snapshot.contains("table inet filter {"));

    // Idempotent if flush ruleset is already present
    let already_flushed = "flush ruleset\ntable inet filter {}\n";
    assert_eq!(build_rollback_snapshot(already_flushed), already_flushed);

    // Empty ruleset still emits flush ruleset to clear broken rules on rollback
    assert_eq!(build_rollback_snapshot("   \n"), "flush ruleset\n");
}

#[test]
fn parses_journalctl_kernel_json_lines_for_ironwall_events() {
    let jsonl = concat!(
        r#"{"__REALTIME_TIMESTAMP":"1765640001000000","MESSAGE":"kernel: nft-internal-deny: IN=eth0 SRC=10.10.9.9 DST=10.10.1.5 PROTO=TCP SPT=51234 DPT=5432 "}"#,
        "\n",
        r#"{"__REALTIME_TIMESTAMP":"1765640002000000","MESSAGE":"nft-trap-ban: IN=eth0 SRC=192.0.2.77 DST=203.0.113.1 PROTO=TCP DPT=23 "}"#,
        "\n",
        r#"{"__REALTIME_TIMESTAMP":"1765640003000000","MESSAGE":"nft-knock-ok: IN=eth0 SRC=203.0.113.10 DST=203.0.113.1 PROTO=TCP DPT=2222 "}"#,
        "\n",
        r#"{"__REALTIME_TIMESTAMP":"1765640004000000","MESSAGE":"unrelated kernel message"}"#,
        "\n"
    );

    let events = parse_journalctl_json_lines(jsonl);
    assert_eq!(events.len(), 3);

    assert_eq!(events[0].kind, KernelEventKind::InternalDeny);
    assert_eq!(events[0].source_ip, "10.10.9.9");
    assert_eq!(events[0].dest_port, Some(5432));
    assert_eq!(events[0].observed_at, 1_765_640_001);

    assert_eq!(events[1].kind, KernelEventKind::TrapBan);
    assert_eq!(events[1].source_ip, "192.0.2.77");
    assert_eq!(events[1].dest_port, Some(23));

    assert_eq!(events[2].kind, KernelEventKind::KnockOk);
    assert_eq!(events[2].source_ip, "203.0.113.10");
    assert_eq!(events[2].dest_port, Some(2222));
}
