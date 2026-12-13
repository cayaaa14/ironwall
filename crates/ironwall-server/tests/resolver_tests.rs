#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironwall_server::resolver::{
    resolve_server_sets, EntryAction, EntryScope, LogicalSet, ScopedSetEntry,
};
use ironwall_shared::models::SetName;

#[test]
fn merges_global_group_server_includes_and_deduplicates() {
    let entries = vec![
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::Staff,
            value: "203.0.113.10".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Group(1),
            set: LogicalSet::Staff,
            value: "203.0.113.10".to_string(), // duplicate of global
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Group(1),
            set: LogicalSet::Staff,
            value: "192.168.10.0/24".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Server(99),
            set: LogicalSet::Staff,
            value: "198.51.100.25".to_string(),
            action: EntryAction::Include,
        },
    ];

    let resolved = resolve_server_sets(&entries).unwrap();
    assert_eq!(
        resolved.elements(SetName::StaffIps),
        vec![
            "192.168.10.0/24".to_string(),
            "198.51.100.25".to_string(),
            "203.0.113.10".to_string(),
        ]
    );
}

#[test]
fn applies_per_server_exclude_over_global_and_group_includes() {
    let entries = vec![
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::PublicTcpPorts,
            value: "80".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::PublicTcpPorts,
            value: "443".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Group(2),
            set: LogicalSet::PublicTcpPorts,
            value: "8080".to_string(),
            action: EntryAction::Include,
        },
        // Server excludes port 80 and 8080
        ScopedSetEntry {
            scope: EntryScope::Server(10),
            set: LogicalSet::PublicTcpPorts,
            value: "80".to_string(),
            action: EntryAction::Exclude,
        },
        ScopedSetEntry {
            scope: EntryScope::Server(10),
            set: LogicalSet::PublicTcpPorts,
            value: "8080".to_string(),
            action: EntryAction::Exclude,
        },
    ];

    let resolved = resolve_server_sets(&entries).unwrap();
    assert_eq!(
        resolved.elements(SetName::PublicTcpPorts),
        vec!["443".to_string()]
    );
}

#[test]
fn auto_splits_ipv4_and_ipv6_and_deduplicates_canonical_forms() {
    let entries = vec![
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::Staff,
            value: "203.0.113.10".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::Staff,
            value: "2001:0db8::0001".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Group(1),
            set: LogicalSet::Staff,
            value: "2001:db8::1".to_string(), // canonical duplicate
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Group(1),
            set: LogicalSet::Office,
            value: "2001:db8:1::/48".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Server(1),
            set: LogicalSet::Monitoring,
            value: "10.10.20.5".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Server(1),
            set: LogicalSet::InternalClient,
            value: "fd00:10::/64".to_string(),
            action: EntryAction::Include,
        },
    ];

    let resolved = resolve_server_sets(&entries).unwrap();
    assert_eq!(
        resolved.elements(SetName::StaffIps),
        vec!["203.0.113.10".to_string()]
    );
    assert_eq!(
        resolved.elements(SetName::StaffIpv6),
        vec!["2001:db8::1".to_string()]
    );
    assert_eq!(
        resolved.elements(SetName::OfficeIpv6),
        vec!["2001:db8:1::/48".to_string()]
    );
    assert_eq!(
        resolved.elements(SetName::MonitoringIps),
        vec!["10.10.20.5".to_string()]
    );
    assert_eq!(
        resolved.elements(SetName::InternalClientIpv6),
        vec!["fd00:10::/64".to_string()]
    );
}

#[test]
fn rejects_invalid_or_injection_entry_values() {
    let entries = vec![ScopedSetEntry {
        scope: EntryScope::Global,
        set: LogicalSet::Staff,
        value: "203.0.113.10; flush ruleset".to_string(),
        action: EntryAction::Include,
    }];

    assert!(resolve_server_sets(&entries).is_err());
}
