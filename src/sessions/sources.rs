//! What a captured session inherits from the request that produced it
//! (docs/sessions.md, "Sessions and approval").
//!
//! A session is whatever the login gave back: for a write credential it **is**
//! write access. So a session remembers the items of its request that needed
//! approval (its *source items*): each with the reasons it needed approval
//! and the longest grant it allowed. Using `{{session:NAME}}` later goes
//! through the approval gate for those items, exactly as if the request used
//! them.
//!
//! The reasons are the **union** of the stored ones and what the item and the
//! key's policy say now, and the cap is the **smaller** of the stored one and
//! the item's now: a session never needs less approval than when it was
//! captured. A session whose source item is gone, unbound, no longer visible
//! to the key or replaced by another item is dropped ([`inherit`] reports it;
//! [`prune`] drops them when the vault changes).
//!
//! That last rule holds for **every** credential the capturing request used,
//! not only those that needed approval ([`BoundItem`]): a session never
//! outlives the credential it was captured with.
//!
//! Nothing here holds or shows a value: item names, ids, reasons and minutes.

use chrono::Utc;
use reqwest::Url;
use std::collections::BTreeMap;

use super::{DeleteCause, Origin};
use crate::approvals::{Reasons, SessionVia};
use crate::policy::KeyPolicy;
use crate::proxy::substitute::{credential_allows, HostRules};
use crate::state::AppState;
use crate::vault::model::ItemKind;
use crate::vault::CredentialMap;

/// One approval-required item of the request that captured a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalSource {
    /// The credential's name.
    pub item: String,
    /// The vault item behind the name when the session was captured: an item
    /// replaced under the same name is not the source any more.
    pub item_id: String,
    /// Why it needed approval then.
    pub reasons: Reasons,
    /// The longest grant it allowed then, in minutes (`0`: every use).
    pub cap: u32,
}

/// One credential of the request that captured a session, approval or not:
/// the name, and the vault item behind it then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundItem {
    pub item: String,
    pub item_id: String,
}

/// Whether a credential the session was captured with can still be used for
/// it: it is there under its name, unique, the same item, without master
/// password re-prompt, available to the key and (with host binding on) bound
/// to the session's origin.
pub fn bound_usable(
    credentials: &CredentialMap,
    policy: &KeyPolicy,
    rules: HostRules,
    target: &Url,
    bound: &BoundItem,
) -> bool {
    match credentials.get(&bound.item).map(Vec::as_slice) {
        Some([one]) if one.id == bound.item_id => {
            !one.reprompt
                && one.kind != ItemKind::SshKey
                && policy.allows_credential(&bound.item)
                && (!rules.enforce_hosts || credential_allows(&one.uris, target).is_ok())
        }
        _ => false,
    }
}

/// A session and one of its sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSource {
    pub session: String,
    pub source: ApprovalSource,
    /// The capture of the session these sources were read from: a session
    /// replaced since is a different one, whatever its sources.
    pub revision: u64,
}

/// The capture revision of `session` among `sources` (they all share it).
pub fn revision_of(sources: &[SessionSource], session: &str) -> Option<u64> {
    sources
        .iter()
        .find(|s| s.session == session)
        .map(|s| s.revision)
}

/// What a request's sessions add to what it needs approval for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inherited {
    /// ApprovalSource item -> what the session needs of it now.
    pub items: BTreeMap<String, InheritedItem>,
    /// Which session each item came in through, for the prompt.
    pub via: Vec<SessionVia>,
}

/// One source item as it stands now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InheritedItem {
    pub id: String,
    /// Stored reasons united with the current ones.
    pub reasons: Reasons,
    /// The smaller of the stored cap and the current one.
    pub cap: u32,
    /// The item's `ferrowarden_windows` now: a session is used within them,
    /// as the item would be.
    pub windows: crate::windows::ItemWindows,
}

/// The sources as the vault and the key's policy say now. `Err` holds the
/// sessions whose source can no longer be used (the caller drops them): the
/// item is gone, ambiguous, replaced, not visible to the key, not bound to the
/// target, or asks for the master password again.
pub fn inherit(
    credentials: &CredentialMap,
    policy: &KeyPolicy,
    rules: HostRules,
    global_max: u32,
    target: &Url,
    sources: &[SessionSource],
) -> Result<Inherited, Vec<String>> {
    let mut out = Inherited::default();
    let mut dropped = Vec::new();
    for s in sources {
        let item = &s.source.item;
        let entry = match credentials.get(item).map(Vec::as_slice) {
            Some([one]) if one.id == s.source.item_id => one,
            _ => {
                dropped.push(s.session.clone());
                continue;
            }
        };
        let usable = !entry.reprompt
            && entry.kind != ItemKind::SshKey
            && policy.allows_credential(item)
            && (!rules.enforce_hosts || credential_allows(&entry.uris, target).is_ok());
        if !usable {
            dropped.push(s.session.clone());
            continue;
        }
        let now = Reasons {
            vault_field: entry.approval_required,
            key_policy: policy.requires_approval(item),
            every_use: false,
        };
        let cap = s.source.cap.min(entry.approval_cap.effective(global_max));
        let slot = out.items.entry(item.clone()).or_insert(InheritedItem {
            id: entry.id.clone(),
            reasons: Reasons::default(),
            cap,
            windows: entry.windows,
        });
        slot.reasons = union(slot.reasons, union(s.source.reasons, now));
        slot.cap = slot.cap.min(cap);
        out.via.push(SessionVia {
            session: s.session.clone(),
            item: item.clone(),
        });
    }
    if dropped.is_empty() {
        Ok(out)
    } else {
        dropped.sort();
        dropped.dedup();
        Err(dropped)
    }
}

fn union(a: Reasons, b: Reasons) -> Reasons {
    Reasons {
        vault_field: a.vault_field || b.vault_field,
        key_policy: a.key_policy || b.key_policy,
        every_use: a.every_use || b.every_use,
    }
}

/// The distinct item names of `sources`, sorted.
pub fn source_names(sources: &[ApprovalSource]) -> Vec<String> {
    let mut names: Vec<String> = sources.iter().map(|s| s.item.clone()).collect();
    names.sort();
    names.dedup();
    names
}

impl Origin {
    /// A URL with this origin, for the host binding check.
    pub fn to_url(&self) -> Option<Url> {
        Url::parse(&format!("{}://{}/", self.scheme(), self.host_label())).ok()
    }
}

/// Drop every session whose source credential can no longer be used, under
/// the credential map as it is now: called after the vault was synced, so a
/// session never outlives its source being allowed (a field removed or added
/// is covered at use, by the union of reasons; a credential that is gone,
/// replaced, unbound from the session's host, hidden from the key or made
/// re-prompt is dropped here, whether or not it ever needed approval).
/// Records each as a `session_delete` with the cause `source_changed`.
pub async fn prune(state: &AppState) {
    let snapshot = state.sessions.snapshot_sources();
    if snapshot.is_empty() {
        return;
    }
    let global = state.config.approval.max_grant_minutes;
    let rules = HostRules::of(&state.config);
    let mut doomed = Vec::new();
    {
        let credentials = state.credentials.read().await;
        for snap in snapshot {
            let live = state.live_key(&snap.key_id).await;
            let ok = match (live, snap.origin.to_url()) {
                (Some(key), Some(target)) => {
                    snap.bound
                        .iter()
                        .all(|b| bound_usable(&credentials, &key.policy, rules, &target, b))
                        && snap.sources.iter().all(|source| {
                            let one = [SessionSource {
                                session: snap.name.clone(),
                                source: source.clone(),
                                revision: snap.revision,
                            }];
                            inherit(&credentials, &key.policy, rules, global, &target, &one).is_ok()
                        })
                }
                _ => false,
            };
            if !ok {
                doomed.push(snap);
            }
        }
    }
    for snap in doomed {
        // Only the capture that was checked: one that replaced it since has
        // not been judged.
        if let Some(removed) =
            state
                .sessions
                .remove_if_revision(&snap.key_id, &snap.name, snap.revision, Utc::now())
        {
            super::emit_deleted(state, &removed, DeleteCause::SourceChange);
        }
    }
}
