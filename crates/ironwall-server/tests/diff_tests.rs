#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironwall_server::diff::{compute_change_plan, ChangePlan, FirewallState};
use ironwall_server::generator::ServerConfigProfile;
use ironwall_server::resolver::{
    resolve_server_sets, EntryAction, EntryScope, LogicalSet, ScopedSetEntry,
};
use ironwall_shared::models::{SetDelta, SetName};

#[test]
fn identical_states_produce_no_change() {
    let entries = vec![ScopedSetEntry {
        scope: EntryScope::Global,
        set: LogicalSet::Staff,
        value: "203.0.113.10".to_string(),
        action: EntryAction::Include,
    }];
    let state = FirewallState {
        profile: ServerConfigProfile::default(),
        sets: resolve_server_sets(&entries).unwrap(),
    };

    assert_eq!(compute_change_plan(&state, &state), ChangePlan::NoChange);
}

#[test]
fn set_only_changes_produce_set_deltas_without_full_reload() {
    let prev_entries = vec![
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::Staff,
            value: "203.0.113.10".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::Staff,
            value: "198.51.100.5".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Group(1),
            set: LogicalSet::PublicTcpPorts,
            value: "80".to_string(),
            action: EntryAction::Include,
        },
    ];

    let next_entries = vec![
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::Staff,
            value: "203.0.113.10".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::Staff,
            value: "192.0.2.44".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Group(1),
            set: LogicalSet::PublicTcpPorts,
            value: "80".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Group(1),
            set: LogicalSet::PublicTcpPorts,
            value: "443".to_string(),
            action: EntryAction::Include,
        },
    ];

    let prev = FirewallState {
        profile: ServerConfigProfile::default(),
        sets: resolve_server_sets(&prev_entries).unwrap(),
    };
    let next = FirewallState {
        profile: ServerConfigProfile::default(),
        sets: resolve_server_sets(&next_entries).unwrap(),
    };

    let plan = compute_change_plan(&prev, &next);
    assert_eq!(
        plan,
        ChangePlan::SetDelta(vec![
            SetDelta {
                set_name: SetName::PublicTcpPorts,
                add: vec!["443".to_string()],
                remove: vec![],
            },
            SetDelta {
                set_name: SetName::StaffIps,
                add: vec!["192.0.2.44".to_string()],
                remove: vec!["198.51.100.5".to_string()],
            },
        ])
    );
}

#[test]
fn changing_define_port_forces_full_reload() {
    let empty = resolve_server_sets(&[]).unwrap();
    let prev = FirewallState {
        profile: ServerConfigProfile::default(),
        sets: empty.clone(),
    };
    let next = FirewallState {
        profile: ServerConfigProfile {
            ssh_port: 2200,
            ..ServerConfigProfile::default()
        },
        sets: empty,
    };

    assert_eq!(compute_change_plan(&prev, &next), ChangePlan::FullReload);
}

#[test]
fn toggling_feature_flag_forces_full_reload() {
    let empty = resolve_server_sets(&[]).unwrap();
    let prev = FirewallState {
        profile: ServerConfigProfile::default(),
        sets: empty.clone(),
    };
    let next = FirewallState {
        profile: ServerConfigProfile {
            enable_public_udp: true,
            ..ServerConfigProfile::default()
        },
        sets: empty,
    };

    assert_eq!(compute_change_plan(&prev, &next), ChangePlan::FullReload);
}
