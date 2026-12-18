//! The plans a target's commands made, kept so that an approval can bind to
//! one (docs/design/ssh-v0.5.0.md, "Approving a plan"), issue #99.
//!
//! A rule with `makes_bind_file` writes a file (a Terraform plan, say). When
//! such a run ends well, the wrapper returns the SHA-384 of the file, and the
//! run path hands the outcome to [`PlanStore::record`]: the hash, and the
//! run's stdout as it is returned (already scrubbed, as `terraform show`
//! prints it), cut to [`MAX_PLAN_OUTPUT`]. A request that matches a rule with
//! `bind_file` is then held for a one-shot approval that binds to the
//! **latest** record of that file ([`PlanStore::latest`]); with none, it is
//! refused (`ssh_no_plan`). The agent never sends a hash.
//!
//! **The key is the host, the port and the path**, not the target: the plan
//! is made on a read target and applied on a write target of the same host,
//! which share one plans directory. A record also keeps the name and version
//! of the target whose run made it, and a lookup ignores a record whose target
//! no longer exists or has changed (a changed rule or key may mean another
//! command wrote the file): the request is then refused as having no plan.
//!
//! A record also names the **agent key whose run made it** (its id and
//! name, never its token), and the approval of an apply shows it: the key
//! that asks to apply a plan need not be the key that made it, and the
//! person who approves sees both. A plan made by another key is not refused.
//!
//! Records are held in memory only. A restart empties the store, and the
//! agent runs the plan again. No more than [`MAX_PLANS`] are kept; one more
//! evicts the oldest. Nothing here keeps stderr, argv or anything the run did
//! not return.

use std::collections::HashMap;
use std::sync::Mutex;

use chrono::{DateTime, Utc};

use super::exec::ExecOutcome;
use super::frame::SHA384_LEN;
use super::rules::RuleMatch;
use super::targets::Target;

/// The most text of a plan's output that is kept: 64 KiB.
pub const MAX_PLAN_OUTPUT: usize = 64 * 1024;
/// The most records the store holds. One more evicts the oldest.
pub const MAX_PLANS: usize = 1024;

/// What was kept of the output of the run that made a plan.
#[derive(Clone, PartialEq, Eq)]
pub enum PlanOutput {
    /// The run's stdout as text, at most [`MAX_PLAN_OUTPUT`] bytes, cut at a
    /// character boundary. `cut` is whether it was cut.
    Text { text: String, cut: bool },
    /// The run wrote nothing to stdout.
    Empty,
    /// The stdout was not text (it was sent as base64): nothing is kept.
    Binary,
}

impl PlanOutput {
    /// Keeps `stdout`, the body as the run returned it. `run_cut`: the run
    /// already cut its output at its cap, so what is kept is not all of it.
    fn of(stdout: &super::exec::Stream, run_cut: bool) -> Self {
        if stdout.base64 {
            return Self::Binary;
        }
        if stdout.body.is_empty() {
            return Self::Empty;
        }
        if stdout.body.len() <= MAX_PLAN_OUTPUT {
            return Self::Text {
                text: stdout.body.clone(),
                cut: run_cut,
            };
        }
        let mut end = MAX_PLAN_OUTPUT;
        while !stdout.body.is_char_boundary(end) {
            end -= 1;
        }
        Self::Text {
            text: stdout.body[..end].to_string(),
            cut: true,
        }
    }
}

// The text is not printed, as for every value the run returned: only its
// length is.
impl std::fmt::Debug for PlanOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text { text, cut } => f
                .debug_struct("Text")
                .field("len", &text.len())
                .field("cut", cut)
                .finish(),
            Self::Empty => f.write_str("Empty"),
            Self::Binary => f.write_str("Binary"),
        }
    }
}

/// The agent key whose run made a plan: its id and its name, as events and
/// the approval pages name a key. Never its token or the token's hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MadeWith {
    pub key_id: String,
    pub key_name: String,
}

impl MadeWith {
    pub fn of(key: &crate::state::AgentKey) -> Self {
        Self {
            key_id: key.id.clone(),
            key_name: key.name.clone(),
        }
    }
}

/// One recorded plan.
#[derive(Clone, PartialEq, Eq)]
pub struct PlanRecord {
    /// The SHA-384 of the plan file, as the wrapper hashed it.
    pub sha384: [u8; SHA384_LEN],
    /// The name of the target whose run made it.
    pub target: String,
    /// The version of that target ([`Target::version`]) when it ran.
    pub target_version: String,
    /// The agent key whose run made it.
    pub made_with: MadeWith,
    pub made_at: DateTime<Utc>,
    /// What the run printed, for the person who approves.
    pub output: PlanOutput,
}

impl std::fmt::Debug for PlanRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanRecord")
            .field("sha384", &crate::digest::hex(&self.sha384))
            .field("target", &self.target)
            .field("target_version", &self.target_version)
            .field("made_with", &self.made_with)
            .field("made_at", &self.made_at)
            .field("output", &self.output)
            .finish()
    }
}

/// The host, the port and the path of a plan file.
type Key = (String, u16, String);

/// The plans recorded, in memory only.
#[derive(Debug, Default)]
pub struct PlanStore {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    records: HashMap<Key, PlanRecord>,
}

impl PlanStore {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic while holding the lock cannot leave a record half made.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records the plan a finished run made, if it made one: the rule has a
    /// `makes_bind_file` and the wrapper returned the hash of the file.
    /// `made_with` is the agent key whose request ran. Any
    /// earlier record of the same host, port and path is replaced. At
    /// [`MAX_PLANS`] records, the oldest goes.
    pub fn record(
        &self,
        target: &Target,
        rule: &RuleMatch,
        outcome: &ExecOutcome,
        made_with: &MadeWith,
        now: DateTime<Utc>,
    ) {
        let (Some(path), Some(sha384)) = (&rule.makes_bind_file, outcome.bind_file_sha384) else {
            return;
        };
        let record = PlanRecord {
            sha384,
            target: target.name.clone(),
            target_version: target.version(),
            made_with: made_with.clone(),
            made_at: now,
            output: PlanOutput::of(&outcome.stdout, outcome.truncated),
        };
        let key = (target.host.clone(), target.port, path.clone());
        let mut inner = self.lock();
        inner.records.insert(key, record);
        if inner.records.len() > MAX_PLANS {
            let oldest = inner
                .records
                .iter()
                .min_by_key(|(_, r)| r.made_at)
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                inner.records.remove(&oldest);
            }
        }
    }

    /// The latest plan recorded for this host, port and path, if the target
    /// that made it still exists as it was: `live_version` gives the version
    /// of the live target of a name, or `None` when there is none. A record
    /// whose target is gone or has changed is dropped, and `None` is
    /// returned.
    pub fn latest(
        &self,
        host: &str,
        port: u16,
        path: &str,
        live_version: impl Fn(&str) -> Option<String>,
    ) -> Option<PlanRecord> {
        let key = (host.to_string(), port, path.to_string());
        let found = self.lock().records.get(&key).cloned()?;
        // The lookup of the live target is made outside the lock.
        if live_version(&found.target).as_deref() == Some(found.target_version.as_str()) {
            return Some(found);
        }
        let mut inner = self.lock();
        if inner.records.get(&key) == Some(&found) {
            inner.records.remove(&key);
        }
        None
    }

    /// How many records are held.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().records.len()
    }
}

#[cfg(test)]
mod tests;
