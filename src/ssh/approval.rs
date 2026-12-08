//! Whether a matched SSH request would be held for a person's approval
//! (docs/design/ssh-v0.5.0.md, "Rules and profiles" and "Approvals"),
//! issue #19.
//!
//! This is the **decision** and nothing else: a pure function of what the
//! rule says (read or write), what the agent key's policy says about each
//! credential the request uses, and whether each credential's vault item
//! carries `ferrowarden_approval`. The hold itself (an approval kind, its
//! store, the prompts to approvers) is not built yet, and a matched request
//! still ends in `ssh_not_available` whatever this says. `POST /v1/ssh/exec`
//! records the decision in the request's event so that the operator can
//! see, before the hold exists, which requests it would have held and why.
//!
//! A request needs approval when **any** of these holds:
//!
//! * its rule is a write (a rule is a write unless the operator marked it
//!   `kind = "read"`): a write rule is held whatever credentials it uses;
//! * a credential it uses needs approval, for the reasons every credential
//!   has ([`Reasons`]): the vault item carries `ferrowarden_approval`, or the
//!   agent key's `approval` patterns match the item's name. The credentials
//!   are the target's key item, the items in the request's stdin, and the
//!   items in the `env` of the rule's profile.
//!
//! So **a read rule on a write target is held**, as the design says ("a read
//! rule that uses a write credential, or runs on a write target, is held
//! too, as for HTTP"): the target's key item is the target's class
//! ([`crate::vault::ssh_key::KeyClass`]: a key item with
//! `ferrowarden_approval` is a write key), so a read rule on it is held
//! through the key item's `vault_field` reason. Neither source can exempt an
//! item from the other ([`crate::approvals::required_items`]).

use std::collections::BTreeMap;

use serde_json::Value;

use super::rules::Kind;
use crate::approvals::{needs, required_items, ApprovalNeed};
use crate::events::schema::{MAX_CREDENTIAL_LABELS, MAX_FIELD_CHARS};
use crate::events::truncate;
use crate::policy::KeyPolicy;

/// What the decision for a request is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// The rule that matched is a write.
    pub write_rule: bool,
    /// The credentials that need approval, sorted by item name, each with
    /// its reasons. Empty when none does.
    pub needs: Vec<ApprovalNeed>,
}

impl Decision {
    /// Would the request be held for approval?
    pub fn required(&self) -> bool {
        self.write_rule || !self.needs.is_empty()
    }

    /// The credentials as the events write them (`{ "credential": ...,
    /// "reasons": [...] }` for each), bounded twice: at most
    /// [`MAX_CREDENTIAL_LABELS`] entries, as an event's credential list is,
    /// each name cut to [`MAX_FIELD_CHARS`], and at most `budget` bytes of
    /// JSON for the whole list (a name of 128 characters can be 768 bytes
    /// once escaped, so the count alone does not bound the size). The
    /// caller gives what is left of one syslog datagram, so that the event
    /// fits one however many items stdin names and however long their
    /// names are. Entries are taken in order (sorted by item name) until
    /// the next would not fit; the second value is how many were left out.
    /// [`Decision::required`] and `write_rule` are of the whole decision,
    /// never of this list.
    pub fn needs_json(&self, budget: usize) -> (Vec<Value>, usize) {
        // `[` and `]`, then each entry and the comma before all but the first.
        let mut used = 2;
        let mut shown = Vec::new();
        for n in self.needs.iter().take(MAX_CREDENTIAL_LABELS) {
            let mut v = n.to_json();
            v["credential"] = Value::from(truncate(&n.item, MAX_FIELD_CHARS));
            let len = v.to_string().len() + usize::from(!shown.is_empty());
            if used + len > budget {
                break;
            }
            used += len;
            shown.push(v);
        }
        let omitted = self.needs.len() - shown.len();
        (shown, omitted)
    }
}

/// Decide for a request whose rule is of `kind`, under the agent key's
/// `policy`. `vault_field` maps **every** credential of the request (the key
/// item, the items of stdin, the items of the profile) to whether its vault
/// item carries the `ferrowarden_approval` field, as the credential map
/// says; the map alone is read, no value is fetched.
pub fn decide(kind: Kind, policy: &KeyPolicy, vault_field: &BTreeMap<String, bool>) -> Decision {
    Decision {
        write_rule: kind == Kind::Write,
        needs: needs(&required_items(policy, vault_field)),
    }
}

#[cfg(test)]
mod tests;
