//! What Ferrowarden sends to `ferrowarden-compose` and what comes back (#98;
//! docs/ferrowarden-compose.md, docs/design/ssh-v0.5.0.md, "Runtime access is
//! root on its host").
//!
//! * [`HostLists`] makes the list of protected paths that goes with every
//!   ticket. The helper works from the operator's paths, and it cannot take
//!   them from the run user, so each ticket is bound to a list. The list is
//!   that of the **host**: the patterns of every target with the same host
//!   name, since what a read target protects must not be mounted by a project
//!   that a write target brings up.
//! * Its revisions only grow, so that a list that is overtaken by a newer one
//!   on its way is not taken for news. They are kept in memory and start from
//!   the clock (milliseconds), so a restart goes on above where it was; should
//!   the clock have been set back, the host says `list_not_adopted` and the
//!   next one is higher.
//! * It also keeps how the last recheck of each target went
//!   ([`crate::api::ssh_compose`] makes them).
//! * [`Answer`] reads the helper's answer.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use aws_lc_rs::signature::PqdsaKeyPair;
use chrono::{DateTime, Utc};
use rand::RngExt;
use serde_json::{json, Value};

use super::compose_ticket::{Action, ComposeTicket, MAX_LIST};
use super::frame::{Compose, MAX_PROTECTED};
use super::targets::{StoreError, Target, TargetStore};

/// How long a ticket is valid, from the moment it is made: the wait for the
/// run user's lock and for the helper's own has to fit in it.
const TICKET_SECS: u64 = 300;

/// The protected paths of a host, as one ticket brings them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostList {
    pub json: Vec<u8>,
    pub sha384: [u8; 48],
    pub rev: u64,
}

/// Why there is no list to send.
#[derive(Debug)]
pub enum ListError {
    Store(StoreError),
    /// The targets of the host have more patterns than the helper takes.
    TooMany,
}

/// What a recheck was made for: the list, and the host it went to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub host: String,
    pub port: u16,
    pub sha384: [u8; 48],
}

impl Checked {
    pub fn of(target: &Target, list: &HostList) -> Self {
        Self {
            host: target.host.to_ascii_lowercase(),
            port: target.port,
            sha384: list.sha384,
        }
    }

    /// For a target whose list could not be made.
    pub fn no_list(target: &Target) -> Self {
        Self {
            host: target.host.to_ascii_lowercase(),
            port: target.port,
            sha384: [0; 48],
        }
    }
}

/// The last list made for a target.
struct Rev {
    sha384: [u8; 48],
    rev: u64,
    /// How many lists in a row the host did not take: the next revision
    /// goes up by a second, doubled for each.
    refused: u32,
}

/// How the last recheck of a target went.
#[derive(Debug, Clone)]
pub struct Recheck {
    what: Checked,
    /// `None`: the host has the list and every project passed or was removed.
    failed: Option<String>,
    at: DateTime<Utc>,
    /// How many have failed in a row.
    failures: u32,
    /// The change of the targets it was made after.
    change: u64,
}

/// The lists of every target, and how their rechecks went.
#[derive(Default)]
pub struct HostLists {
    /// Target name -> the last list made for it and its revision.
    revs: Mutex<HashMap<String, Rev>>,
    rechecks: Mutex<HashMap<String, Recheck>>,
    /// Targets that lost their last rule that changes a project, with the
    /// change that did it: each gets a recheck made after that change.
    retiring: Mutex<HashMap<String, u64>>,
    /// Target name -> how many lists were sent to its host. Locked before
    /// `rechecks` wherever both are.
    sends: Mutex<HashMap<String, u64>>,
    /// Counts the changes to the targets.
    changes: AtomicU64,
    wake: tokio::sync::Notify,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether a rule of the target changes a Compose project: such a target has
/// the helper on its host.
pub fn has_helper(target: &Target) -> bool {
    target.disabled.is_none()
        && target
            .rules
            .iter()
            .any(|r| r.compose.as_ref().is_some_and(|c| c.change.is_some()))
}

impl HostLists {
    /// The list for `target` as the store has the targets now, with its
    /// revision. The store is read while the revisions are locked: of two
    /// callers, the one with the higher revision has read the later state.
    pub fn current(&self, store: &TargetStore, target: &Target) -> Result<HostList, ListError> {
        let mut revs = lock(&self.revs);
        let all = store.list().map_err(ListError::Store)?;
        let paths: BTreeSet<String> = all
            .iter()
            .filter(|t| t.host.eq_ignore_ascii_case(&target.host))
            .flat_map(Target::protected_path_lines)
            .collect();
        let count = paths.len();
        let json = json!({ "protected": paths }).to_string().into_bytes();
        if count > MAX_PROTECTED || json.len() as u64 > MAX_LIST {
            return Err(ListError::TooMany);
        }
        let sha384 = crate::digest::sha384(&json);
        let now = u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0);
        let held = revs.entry(target.name.clone()).or_insert(Rev {
            sha384: [0; 48],
            rev: 0,
            refused: 0,
        });
        if held.rev == 0 {
            held.rev = now;
        } else if held.sha384 != sha384 {
            let step = 1000u64 << held.refused.min(40);
            held.rev = now.max(held.rev.saturating_add(step));
        }
        held.sha384 = sha384;
        Ok(HostList {
            json,
            sha384,
            rev: held.rev,
        })
    }

    /// The host holds another list under this revision or a higher one: the
    /// next list gets a new revision, even when it says the same. The host
    /// does not say which revision it has (it may be one of before a restart
    /// and a clock that was ahead), so each refusal in a row doubles the step.
    pub fn not_adopted(&self, target: &str) {
        if let Some(held) = lock(&self.revs).get_mut(target) {
            held.sha384 = [0; 48];
            held.refused = held.refused.saturating_add(1);
        }
    }

    /// The host took the list of `target`.
    pub fn adopted(&self, target: &str) {
        if let Some(held) = lock(&self.revs).get_mut(target) {
            held.refused = 0;
        }
    }

    /// A target was made, changed or removed: the rechecks are looked at again.
    pub fn targets_changed(&self) {
        self.changes.fetch_add(1, Ordering::SeqCst);
        self.wake.notify_one();
    }

    /// The change that a look at the targets from now on has seen.
    pub fn change(&self) -> u64 {
        self.changes.load(Ordering::SeqCst)
    }

    /// Resolves once [`Self::targets_changed`] was called since the last time.
    pub async fn changed(&self) {
        self.wake.notified().await;
    }

    /// Whether `target` is due a recheck for `what`, seen after `change`: it
    /// has had none, or that one was for something else, or it failed and its
    /// wait is over (one minute, doubled with every failure, at most an hour).
    pub fn due(&self, target: &str, what: &Checked, change: u64, now: DateTime<Utc>) -> bool {
        let mut rechecks = lock(&self.rechecks);
        let Some(last) = rechecks.get_mut(target) else {
            return true;
        };
        if last.what != *what {
            return true;
        }
        last.change = change;
        let wait = 60i64 << last.failures.saturating_sub(1).min(6);
        last.failed.is_some() && now >= last.at + chrono::Duration::seconds(wait.min(3600))
    }

    /// The host took the list sent as `send` (from [`Self::sending`]), and its
    /// projects were checked against it. Counted only when no other list was
    /// sent since: the host may hold that one, whatever its answer was. Gives
    /// whether it was counted.
    pub fn confirmed(&self, target: &str, what: Checked, change: u64, send: u64) -> bool {
        self.adopted(target);
        let sends = lock(&self.sends);
        if sends.get(target).copied().unwrap_or(0) != send {
            return false;
        }
        let done = Recheck {
            what,
            failed: None,
            at: Utc::now(),
            failures: 0,
            change,
        };
        lock(&self.rechecks).insert(target.to_string(), done);
        true
    }

    /// A recheck that did not do it. Gives whether this is news: the first
    /// failure for `what`, or another reason than the last one.
    pub fn failed(&self, target: &str, what: Checked, change: u64, why: &str) -> bool {
        let mut rechecks = lock(&self.rechecks);
        let before = rechecks.get(target).filter(|r| r.what == what);
        let news = before.is_none_or(|r| r.failed.as_deref() != Some(why));
        let failures = before.map_or(0, |r| r.failures) + 1;
        let failed = Recheck {
            what,
            failed: Some(why.to_string()),
            at: Utc::now(),
            failures,
            change,
        };
        rechecks.insert(target.to_string(), failed);
        news
    }

    /// A recheck that could not be tried, for a reason on this side: the host
    /// was asked nothing, so the wait does not grow. Gives whether this is
    /// news, as [`Self::failed`].
    pub fn blocked(&self, target: &str, what: Checked, change: u64, why: &str) -> bool {
        let news = self.failed(target, what, change, why);
        if let Some(last) = lock(&self.rechecks).get_mut(target) {
            last.failures = 0;
        }
        news
    }

    /// Whether `target` is to be rechecked: it has the helper, or it had it
    /// and its host has not yet confirmed the list of after that change (a
    /// change that took away the last such rule and protected a path at once
    /// still reaches the host).
    pub fn wanted(&self, target: &Target) -> bool {
        has_helper(target)
            || (target.disabled.is_none() && lock(&self.retiring).contains_key(&target.name))
    }

    /// A change is about to take away the last rule of `target` that changes
    /// a project. Called before the change is counted, so a recheck that
    /// covers it is one made after a higher [`Self::change`].
    pub fn retire(&self, target: &str) {
        lock(&self.retiring).insert(target.to_string(), self.change());
    }

    /// A target that has no helper any more gets no more rechecks once its
    /// host holds the list of now: the last recheck went through for `what`,
    /// the list as it is at `change`, and no target has changed since.
    pub fn done_with(&self, target: &Target, what: &Checked, change: u64) {
        if has_helper(target) || change != self.change() {
            return;
        }
        let mut retiring = lock(&self.retiring);
        let mut rechecks = lock(&self.rechecks);
        let held = rechecks
            .get(&target.name)
            .is_some_and(|r| r.failed.is_none() && r.what == *what);
        // A retirement recorded at `change` or later is one this list may
        // not cover (see `retire`): it stays.
        let covered = retiring.get(&target.name).is_some_and(|at| *at < change);
        if held && covered {
            retiring.remove(&target.name);
            rechecks.remove(&target.name);
        }
    }

    /// A list goes to the host of `target` with a call whose answer may never
    /// come: a success of another list is no longer the host's state, and
    /// one of a call sent before this one is not counted. Gives the number
    /// that [`Self::confirmed`] takes.
    pub fn sending(&self, target: &str, what: &Checked) -> u64 {
        let mut sends = lock(&self.sends);
        let send = sends.entry(target.to_string()).or_insert(0);
        *send += 1;
        if let Some(last) = lock(&self.rechecks).get_mut(target) {
            if last.what != *what {
                last.what.sha384 = [0; 48];
            }
        }
        *send
    }

    /// Forgets the rechecks of targets that are gone or need none.
    /// `targets` are the names of every target, read after [`Self::change`]
    /// said `seen`: a recheck owed since then is kept, whatever the list.
    pub fn keep_rechecks(&self, targets: &[&str], seen: u64) {
        let mut retiring = lock(&self.retiring);
        retiring.retain(|name, at| targets.contains(&name.as_str()) || *at >= seen);
        lock(&self.rechecks)
            .retain(|name, _| retiring.contains_key(name) || targets.contains(&name.as_str()));
        // Kept for a target that is there: a call of it may be under way.
        lock(&self.sends).retain(|name, _| targets.contains(&name.as_str()));
    }

    /// What the admin API says of the target's recheck; nothing for a target
    /// without the helper. `pending` until one was made for the targets as
    /// they are now.
    pub fn view(&self, target: &Target) -> Option<Value> {
        if !self.wanted(target) {
            return None;
        }
        let rechecks = lock(&self.rechecks);
        let last = rechecks.get(&target.name);
        Some(match last.filter(|r| r.change == self.change()) {
            None => json!({ "state": "pending" }),
            Some(Recheck {
                failed: None, at, ..
            }) => json!({ "state": "done", "at": at }),
            Some(Recheck {
                failed: Some(why),
                at,
                ..
            }) => json!({ "state": "failed", "reason": why, "at": at }),
        })
    }
}

/// The call as the wrapper gets it, with its ticket. `project` is there for
/// every action but a recheck, `approval_id` for every action but a recheck
/// and a status.
pub fn signed_call(
    target: &Target,
    action: Action,
    project: Option<&str>,
    approval_id: Option<String>,
    list: HostList,
    key: &PqdsaKeyPair,
) -> Compose {
    let now = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
    let ticket = ComposeTicket {
        target: target.name.clone(),
        // What write-file puts in an install ticket's `target` and `port`, so
        // a file it wrote is recorded under the same values the helper looks
        // for, and the helper finds them among the installer's `target` lines.
        host: target.host.clone(),
        port: target.port,
        action,
        project: project.map(str::to_owned),
        list_sha384: list.sha384,
        list_size: list.json.len() as u64,
        list_rev: list.rev,
        ticket_id: rand::rng().random(),
        not_before: now,
        expires: now + TICKET_SECS,
        approval_id,
    };
    Compose {
        action: action.as_str().to_string(),
        project: project.map(str::to_owned),
        ticket: ticket.encode_signed(key),
        list: list.json,
    }
}

/// The helper's answer, as far as Ferrowarden acts on it.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    /// `None` for `ok`, else the reason it refused with.
    pub refused: Option<String>,
    /// The containers a recheck removed, as `project/service`.
    pub removed: Vec<String>,
}

impl Answer {
    /// Reads the output of a call; `None` when it is not an answer. The
    /// wrapper has checked its form, but the wrapper is on the host: nothing
    /// is taken from a line that does not look as it should.
    pub fn parse(output: &str) -> Option<Self> {
        let word = |w: &&str| {
            (1..=128).contains(&w.len())
                && w.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-?".contains(&b))
        };
        let mut lines = output.lines();
        let first = lines.next()?;
        let refused = match first.strip_prefix("refused ") {
            Some(reason) if word(&reason) => Some(reason.to_string()),
            None if first == "ok" => None,
            _ => return None,
        };
        let removed = lines
            .filter_map(|line| line.strip_prefix("removed "))
            .filter_map(|names| names.split_once(' '))
            .filter(|(project, service)| word(project) && word(service))
            .map(|(project, service)| format!("{project}/{service}"))
            .collect();
        Some(Self { refused, removed })
    }
}

#[cfg(test)]
mod tests;
