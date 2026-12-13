use std::collections::BTreeSet;

use ironwall_shared::models::SetDelta;

use crate::generator::ServerConfigProfile;
use crate::resolver::{ResolvedSets, MANAGED_SETS};

/// Complete firewall desired state for a single server at a given revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallState {
    pub profile: ServerConfigProfile,
    pub sets: ResolvedSets,
}

/// Strategy determined by comparing two consecutive [`FirewallState`] revisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangePlan {
    NoChange,
    SetDelta(Vec<SetDelta>),
    FullReload,
}

/// Compares `previous` and `next` server firewall states:
/// - Returns [`ChangePlan::FullReload`] if any `define` port or feature flag changed.
/// - Returns [`ChangePlan::SetDelta`] with minimal per-set `add`/`remove` lists if only set elements changed.
/// - Returns [`ChangePlan::NoChange`] if both profile and sets are identical.
pub fn compute_change_plan(previous: &FirewallState, next: &FirewallState) -> ChangePlan {
    if previous.profile != next.profile {
        return ChangePlan::FullReload;
    }

    let empty = BTreeSet::new();
    let mut deltas = Vec::new();

    for &set_name in MANAGED_SETS {
        let prev_elems = previous.sets.element_set(set_name).unwrap_or(&empty);
        let next_elems = next.sets.element_set(set_name).unwrap_or(&empty);

        let add: Vec<String> = next_elems.difference(prev_elems).cloned().collect();
        let remove: Vec<String> = prev_elems.difference(next_elems).cloned().collect();

        if !add.is_empty() || !remove.is_empty() {
            deltas.push(SetDelta {
                set_name,
                add,
                remove,
            });
        }
    }

    if deltas.is_empty() {
        ChangePlan::NoChange
    } else {
        ChangePlan::SetDelta(deltas)
    }
}
