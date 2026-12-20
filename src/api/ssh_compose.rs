//! Calls of `ferrowarden-compose`, the root helper that runs registered
//! Compose projects on a host (#98, docs/ferrowarden-compose.md): what
//! `POST /v1/ssh/exec` does for a rule that names it, and the rechecks
//! Ferrowarden makes by itself.
//!
//! **A call of an agent** is a command like any other until it runs: the same
//! checks, the same rules, the same hold for approval ([`super::ssh_exec`]).
//! What differs is the run. The wrapper starts no program as the run user; it
//! hands the helper the call, a ticket for exactly this project and action
//! that names the approval, and the host's protected paths, to which the
//! ticket is bound.
//!
//! **A recheck** brings a host the protected paths when they change. The
//! helper then removes the containers that should no longer run: those with a
//! path mounted that is protected now. It is sent for every target with a rule
//! that changes a Compose project, after every change to a target (a path
//! protected on one target is protected on its host), and once after a start,
//! since the configuration file may have changed. The change itself does not
//! wait for it, and is not undone when the host cannot be reached: a path is
//! better protected in Ferrowarden alone than nowhere. Until the recheck has
//! worked it is tried again, and the target's `compose_recheck` says so.
//!
//! Nobody approves a recheck, and the time windows of the target's key do not
//! apply to it: it follows from a change the operator made, it can only take
//! containers away, and there is nothing an agent can do to bring it about or
//! to choose what is in it. It does need the vault unlocked, for the key.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::sync::{watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

use super::ssh_exec::{approval_fields, fetch_key_error, find_target};
use crate::error::{FerroError, FerroResult};
use crate::events::{Action, Reason, SecurityEvent};
use crate::journal::Effect;
use crate::ssh::compose::{signed_call, Answer, Checked, HostList, ListError};
use crate::ssh::compose_ticket;
use crate::ssh::exec::{run_guarded, ExecError, ExecOutcome, ExecRequest, Options};
use crate::ssh::frame::{Compose, ExitStatus};
use crate::ssh::rules::ComposeCall;
use crate::ssh::targets::{self, Target};
use crate::state::AppState;
use crate::vault::ssh_key::{ssh_key, KeyClass};

/// How long a change to a project may take when the request does not say: what
/// the helper gives itself (`CALL_MAX_SECS` in `src/compose/run.rs`).
pub(super) const CHANGE_TIMEOUT_SECS: u64 = 1800;
/// How long a recheck may take. It may wait for a call that holds the helper's
/// lock; a longer wait is tried again later.
const RECHECK_TIMEOUT: Duration = Duration::from_secs(180);
/// How often the targets are looked at with nothing to prompt it.
const TICK: Duration = Duration::from_secs(60);
/// The most hosts that are asked at once, so one that does not answer does not
/// hold up the rest.
const AT_ONCE: usize = 4;
/// The most removed containers an event names.
const MAX_REMOVED: usize = 20;
/// The helper's word for a list that is not newer than the one it has.
const NOT_ADOPTED: &str = "list_not_adopted";

/// The most output a call of the helper may bring back: its whole answer.
pub(super) fn max_answer(state: &AppState) -> usize {
    state
        .config
        .max_response_bytes
        .max(crate::ssh::frame::MAX_COMPOSE_ANSWER + 1024)
}

/// Whether Ferrowarden can make a ticket for `target`, asked before a person
/// is.
pub(super) async fn ready(state: &Arc<AppState>, target: &Target) -> FerroResult<()> {
    if state.install_key().is_none() {
        return Err(no_key());
    }
    host_list(state, target, FerroError::SshComposeUnavailable)
        .await
        .map(|_| ())
}

fn no_key() -> FerroError {
    FerroError::SshComposeUnavailable(
        "Ferrowarden has no key to sign tickets with (the install key)".to_string(),
    )
}

/// The protected paths of the target's host as they are now. `unavailable`
/// makes the error for a list no helper would take.
pub(super) async fn host_list(
    state: &Arc<AppState>,
    target: &Target,
    unavailable: fn(String) -> FerroError,
) -> FerroResult<HostList> {
    let (lists, target) = (state.ssh_compose.clone(), target.clone());
    targets::blocking(&state.ssh_targets, move |s| Ok(lists.current(s, &target)))
        .await
        .unwrap_or_else(|e| Err(ListError::Store(e)))
        .map_err(|e| match e {
            ListError::Store(e) => super::ssh_targets::api_error(e),
            ListError::TooMany => unavailable(
                "the targets of this host have too many protected paths together".to_string(),
            ),
        })
}

/// A list sent with the call of an agent.
pub(super) struct Sent {
    list: HostList,
    /// The change to the targets it was made after.
    change: u64,
    /// The number [`HostLists::sending`] gave it.
    send: u64,
}

/// The call of a matched rule as the wrapper gets it, and the list that goes
/// with it, with the change to the targets it was made after.
///
/// A `status` has a ticket too, so that the run of one target cannot read a
/// project registered only for another: nobody approves it, and the helper
/// neither spends it nor takes its list, so nothing is noted of the list (no
/// [`Sent`]). It needs the install key, as any ticket does.
pub(super) async fn call(
    state: &Arc<AppState>,
    target: &Target,
    call: &ComposeCall,
    approval_id: Option<String>,
) -> FerroResult<(Compose, Option<Sent>)> {
    let Some(action) = call.change else {
        let key = state.install_key().ok_or_else(no_key)?;
        let list = host_list(state, target, FerroError::SshComposeUnavailable).await?;
        let status = signed_call(
            target,
            compose_ticket::Action::Status,
            Some(call.project.as_str()),
            None,
            list,
            key.pair(),
        );
        return Ok((status, None));
    };
    // A change is a write rule, which is always held, so it has its approval.
    let approval_id = approval_id
        .ok_or_else(|| FerroError::Internal("a change to a project has no approval".to_string()))?;
    let key = state.install_key().ok_or_else(no_key)?;
    let change = state.ssh_compose.change();
    let list = host_list(state, target, FerroError::SshComposeUnavailable).await?;
    // From now on the host may hold this list whatever the answer is.
    let send = state
        .ssh_compose
        .sending(&target.name, &Checked::of(target, &list));
    let project = Some(call.project.as_str());
    let signed = signed_call(
        target,
        action,
        project,
        Some(approval_id),
        list.clone(),
        key.pair(),
    );
    Ok((signed, Some(Sent { list, change, send })))
}

/// What the run said, and the helper's answer in it. A refusal of the helper
/// is an answer (exit code 1, and its reason in the output); no answer is an
/// error, since the project may have changed all the same.
fn read(
    result: Result<ExecOutcome, ExecError>,
    target: &Target,
) -> FerroResult<(ExecOutcome, Answer)> {
    let unknown =
        |why: &str| FerroError::SshComposeUnknown(format!("{why}, SSH target {}", target.name));
    let outcome = match result {
        Ok(o) if o.timed_out => return Err(unknown("the call timed out")),
        Ok(o) if o.truncated || o.withheld => {
            return Err(unknown("the answer of the host was not whole"))
        }
        Ok(o) => o,
        Err(ExecError::Refused { reason, .. }) if reason == "compose_unavailable" => {
            return Err(unknown(
                "the helper is missing, sudo refused it, or it ended without an answer",
            ))
        }
        Err(ExecError::Timeout { .. }) => return Err(unknown("the call timed out")),
        Err(ExecError::Channel(_)) => return Err(unknown("the connection was lost")),
        Err(ExecError::Protocol(_)) => return Err(unknown("the answer of the host was not valid")),
        Err(other) => return Err(FerroError::from(other)),
    };
    // The exit code and the first line say the same, or it is no answer.
    match (Answer::parse(&outcome.stdout.body), outcome.exit) {
        (Some(answer), Some(ExitStatus::Code(code)))
            if code == u8::from(answer.refused.is_some()) =>
        {
            Ok((outcome, answer))
        }
        _ => Err(unknown("the answer of the host was not valid")),
    }
}

/// [`read`] for the call of an agent. It also notes what the answer says of
/// the list that was sent: a change that went through was checked against it,
/// so it stands for a recheck.
pub(super) fn answer(
    state: &AppState,
    target: &Target,
    sent: Option<Sent>,
    result: Result<ExecOutcome, ExecError>,
) -> FerroResult<(ExecOutcome, Answer)> {
    let (outcome, answer) = read(result, target)?;
    if let Some(Sent { list, change, send }) = sent {
        match answer.refused.as_deref() {
            None => {
                let what = Checked::of(target, &list);
                state
                    .ssh_compose
                    .confirmed(&target.name, what, change, send);
            }
            Some(NOT_ADOPTED) => state.ssh_compose.not_adopted(&target.name),
            Some(_) => {}
        }
    }
    Ok((outcome, answer))
}

/// What the helper answered, for an event: its fixed words and the names of
/// what it removed, which are the operator's.
pub(super) fn with_answer(event: SecurityEvent, answer: &Answer) -> SecurityEvent {
    let event = event.detail_str("compose_result", answer.refused.as_deref().unwrap_or("ok"));
    if answer.removed.is_empty() {
        return event;
    }
    let named = &answer.removed[..answer.removed.len().min(MAX_REMOVED)];
    event
        .detail("compose_removed", named)
        .detail("compose_removed_count", answer.removed.len())
}

/// Starts the task that makes the rechecks. It ends when `stop` says true.
pub fn spawn(state: Arc<AppState>, mut stop: watch::Receiver<bool>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut rechecks = Rechecks::default();
        while !*stop.borrow() {
            rechecks.start(&state, &stop).await;
            tokio::select! {
                _ = stop.wait_for(|stopped| *stopped) => {}
                () = state.ssh_compose.changed() => {}
                () = rechecks.one_ended() => {}
                () = tokio::time::sleep(TICK) => {}
            }
        }
        // Each sees the stop, gives up and writes its outcome.
        rechecks.all_ended().await;
    })
}

/// The rechecks that are running: at most one for each target, so a host that
/// does not answer holds up no other and is not asked twice at once.
pub(super) struct Rechecks {
    tasks: JoinSet<()>,
    targets: HashMap<tokio::task::Id, String>,
    slots: Arc<Semaphore>,
}

impl Default for Rechecks {
    fn default() -> Self {
        Self {
            tasks: JoinSet::new(),
            targets: HashMap::new(),
            slots: Arc::new(Semaphore::new(AT_ONCE)),
        }
    }
}

impl Rechecks {
    /// Starts the recheck of every target that is due one and has none
    /// running. (One that has is looked at again when that ends.)
    pub(super) async fn start(&mut self, state: &Arc<AppState>, stop: &watch::Receiver<bool>) {
        // Read before the targets are: what is recorded after this is not
        // pruned on what this look saw.
        let seen = state.ssh_compose.change();
        let all = match targets::blocking(&state.ssh_targets, |s| s.list()).await {
            Ok(all) => all,
            Err(e) => {
                // It says why in the log; the next look tries again.
                let _ = super::ssh_targets::api_error(e);
                return;
            }
        };
        let lists = &state.ssh_compose;
        let existing: Vec<&str> = all.iter().map(|t| t.name.as_str()).collect();
        lists.keep_rechecks(&existing, seen);
        let helpers: Vec<Target> = all.iter().filter(|t| lists.wanted(t)).cloned().collect();
        for target in helpers {
            if self.targets.values().any(|name| *name == target.name) {
                continue;
            }
            // Only what is due gets a task: the end of one brings the next
            // look, so a task for nothing would go round for ever.
            if due(state, &target.name).await.is_none() {
                continue;
            }
            let name = target.name.clone();
            let (state, stop, slots) = (state.clone(), stop.clone(), self.slots.clone());
            let task = self.tasks.spawn(async move {
                // It is never closed.
                let _slot = slots.acquire().await;
                recheck(&state, &name, stop).await;
            });
            self.targets.insert(task.id(), target.name);
        }
    }

    /// Resolves when one has ended; never when none runs.
    async fn one_ended(&mut self) {
        match self.tasks.join_next_with_id().await {
            Some(Ok((id, ()))) => self.targets.remove(&id),
            Some(Err(e)) => self.targets.remove(&e.id()),
            None => std::future::pending().await,
        };
    }

    pub(super) async fn all_ended(&mut self) {
        while !self.tasks.is_empty() {
            self.one_ended().await;
        }
    }
}

/// What a recheck is made with.
struct Due {
    target: Target,
    list: HostList,
    what: Checked,
    /// The change to the targets that was the last one when it was made.
    change: u64,
}

/// The recheck that the target `name` is due now, if it is due one.
async fn due(state: &Arc<AppState>, name: &str) -> Option<Due> {
    // Read before the target is: a change after this is seen next time.
    let change = state.ssh_compose.change();
    let wanted = name.to_string();
    let target = targets::blocking(&state.ssh_targets, move |s| s.get(&wanted))
        .await
        .ok()
        .filter(|t| state.ssh_compose.wanted(t))?;
    let list = match host_list(state, &target, FerroError::SshComposeUnavailable).await {
        Ok(list) => list,
        Err(e) => {
            let (what, why) = (Checked::no_list(&target), Reason::from(&e).as_str());
            if state.ssh_compose.blocked(name, what, change, why) {
                // Nothing was sent, so nothing is journalled; the stream
                // hears of it, once for each reason.
                tracing::warn!(target = %name, "No Compose recheck: {e}");
                let event = SecurityEvent::new(Action::SshComposeRecheck)
                    .credentials(std::slice::from_ref(&target.key))
                    .detail_str("target", name)
                    .detail_str("target_version", &target.version());
                state.events.emit(event.failed_with(&e));
            }
            return None;
        }
    };
    let what = Checked::of(&target, &list);
    if !state.ssh_compose.due(name, &what, change, Utc::now()) {
        // The host has this list: a target that lost its helper is done.
        state.ssh_compose.done_with(&target, &what, change);
        return None;
    }
    if state.is_locked().await {
        state
            .ssh_compose
            .blocked(name, what, change, "vault_locked");
        return None;
    }
    Some(Due {
        target,
        list,
        what,
        change,
    })
}

/// One recheck, if `name` is still due one.
async fn recheck(state: &Arc<AppState>, name: &str, stop: watch::Receiver<bool>) {
    if *stop.borrow() {
        return;
    }
    let Some(Due {
        target,
        list,
        what,
        change,
    }) = due(state, name).await
    else {
        return;
    };
    let target = &target;
    let event = SecurityEvent::new(Action::SshComposeRecheck)
        .credentials(std::slice::from_ref(&target.key))
        .detail_str("target", &target.name)
        .detail_str("target_version", &target.version())
        .detail("list_rev", list.rev);
    // It only takes containers away, so it is made even when the journal
    // cannot be written.
    let op = match state.journal.intent(Effect::Reduces, &event).await {
        Ok(op) => Some(op),
        Err(e) => {
            tracing::error!(target = %target.name, "A Compose recheck could not be recorded: {e}");
            None
        }
    };
    let send = state.ssh_compose.sending(&target.name, &what);
    let result = send_recheck(state, target, list, stop).await;
    let (event, news) = match result {
        Ok(answer) => {
            let event = with_answer(event, &answer);
            match answer.refused {
                None => {
                    let ssh_compose = &state.ssh_compose;
                    if ssh_compose.confirmed(&target.name, what.clone(), change, send) {
                        ssh_compose.done_with(target, &what, change);
                    }
                    (event, true)
                }
                Some(why) => {
                    if why == NOT_ADOPTED {
                        state.ssh_compose.not_adopted(&target.name);
                    }
                    let refused = FerroError::SshFailed(format!(
                        "ferrowarden-compose refused the recheck on SSH target {} ({why})",
                        target.name
                    ));
                    let news = state.ssh_compose.failed(&target.name, what, change, &why);
                    // What it removed is news whatever the reason.
                    (
                        event.failed_with(&refused),
                        news || !answer.removed.is_empty(),
                    )
                }
            }
        }
        Err(e) => {
            let why = Reason::from(&e).as_str();
            let news = state.ssh_compose.failed(&target.name, what, change, why);
            if news {
                tracing::warn!(target = %target.name, "A Compose recheck failed: {e}");
            }
            (event.failed_with(&e), news)
        }
    };
    // The journal has every attempt; the stream hears of it when it is news.
    state.journal.finish(op, &event).await;
    if news {
        state.events.emit(event);
    }
}

async fn send_recheck(
    state: &Arc<AppState>,
    target: &Target,
    list: HostList,
    mut stop: watch::Receiver<bool>,
) -> FerroResult<Answer> {
    let install_key = state.install_key().ok_or_else(no_key)?;
    let none = BTreeSet::new();
    let fields = approval_fields(state, target, &none, None, &[], None).await?;
    if fields.key_class != Some(KeyClass::Write) {
        return Err(FerroError::SshRuleNeedsWriteKey(target.name.clone()));
    }
    let key = ssh_key(&*state.vault, &fields.keys, &target.key)
        .await
        .map_err(|e| fetch_key_error(e, &format!("the key of SSH target {}", target.name)))?;
    // With the written paths of the host, as every request to it.
    let current = find_target(state, &target.name).await?;
    if current.version() != target.version() {
        return Err(FerroError::SshTargetChanged);
    }
    let action = compose_ticket::Action::Recheck;
    let request = ExecRequest::compose(signed_call(
        &current,
        action,
        None,
        None,
        list,
        install_key.pair(),
    ));
    let options = Options::new(
        state.config.crypto.ssh(),
        RECHECK_TIMEOUT,
        max_answer(state),
    );
    let nothing = || -> crate::ssh::exec::GuardFuture<'_> { Box::pin(async { Ok(()) }) };
    let result = tokio::select! {
        result = run_guarded(&current, &key, request, &[], &options, &nothing) => result,
        _ = stop.wait_for(|stopped| *stopped) => return Err(FerroError::ShuttingDown),
    };
    read(result, &current).map(|(_, answer)| answer)
}
