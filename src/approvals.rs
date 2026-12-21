//! Human approval of sensitive credentials (docs/approvals.md).
//!
//! A credential can be marked as needing approval, by the vault item (the
//! reserved `ferrowarden_approval` field) or by the agent key's policy (its
//! `approval` pattern list); either source is enough, and neither can switch
//! the other off. A forward request that uses such a credential is **held**
//! before any value is fetched or any connection is opened. A human decides in
//! the admin web UI or with the admin API; the agent's key can never decide.
//!
//! What this module holds:
//!
//! * the store ([`ApprovalStore`]): pending approvals, grants and denials in
//!   memory only (a restart empties it), keyed by (agent key, vault item,
//!   [`Scope`]: a target origin, or an SSH target and profile), with the limits that keep an agent from flooding the
//!   operator;
//! * the gate ([`gate`]), which `POST /v1/forward` runs after every other
//!   check and before the first value is fetched: grant, denial, reuse of an
//!   open approval or a new prompt, then the hold;
//! * the lifecycle: the periodic sweep and the places that clear approvals
//!   (key revoke, policy change, vault lock), modelled on `sessions`;
//! * the events (never a value).
//!
//! **Two kinds of approval** share the store, the limits, the hold-then-retry
//! flow and the decision routes:
//!
//! * `forward`: a request that uses a credential that needs approval. Approving
//!   it gives a **grant** for a chosen number of minutes (key, items, origin).
//!   An item is a vault item under its name ([`Limits::ids`]): another item
//!   that gets the name is not covered.
//! * `create`: a request to **create** a credential (`POST /v1/credentials`).
//!   It is approved for **exactly one operation**, identified by a fingerprint
//!   of the key, the name, the username, the URIs, the generation options and
//!   the approval flag. The approval is consumed by the first request that
//!   matches it (the one that is waiting, or the first retry within
//!   `approval.pending_ttl_secs`); it never becomes a timed grant.
//!
//! * `rotate`: a request to **rotate** a credential's password
//!   (`POST /v1/credentials/{name}/rotate`). Exactly like `create`: one
//!   operation, identified by a fingerprint of the key, the item, its name and
//!   the generation options, consumed by the first request that matches. It
//!   covers starting the rotation; committing or aborting it needs no second
//!   approval.
//!
//! * a forward request that needs approval **for every use**: an item whose
//!   `ferrowarden_approval_max_minutes` is `0`. The same one-shot approval as a
//!   card (kind `forward`, `max_minutes` 0): it covers exactly that request,
//!   is identified by a fingerprint of it, and makes no grant.
//!
//! * `ssh_exec`: a request to run a command on an **SSH target**
//!   (`POST /v1/ssh/exec`, issue #19), held when its rule is a write or a
//!   credential it uses needs approval. It has two shapes. A **write rule**,
//!   or a credential whose cap is `0` (every use needs approval), is
//!   approved for **exactly that request**: the approval is identified by a
//!   fingerprint of the key, the target (and its version), the rule, the
//!   argv and stdin as sent, the effective timeout and the credentials, and
//!   is used up by it ([`SshDetail::argv`] is what the approver sees). A rule
//!   with `bind_file` (#99) is always a write, so always a one-shot, and its
//!   fingerprint also covers the SHA-384 of the latest recorded plan of that
//!   file: the approver sees the plan's hash and output
//!   ([`SshDetail::plan`], on the surfaces of the argv only), and a plan
//!   recorded after the approval is another fingerprint. Any
//!   other request (a read rule held only by its credentials) gets a
//!   **grant** like a forward does, for minutes up to the cap, covering this
//!   key and these credentials on this target at this version with this
//!   profile ([`Scope::Ssh`]): **any read rule** of the target that runs with
//!   that profile and needs only those credentials, not only the rule shown.
//!   A request that passes the gate is run; the run uses up a one-shot
//!   approval and leaves a grant live.
//!
//! * `card_use`: a forward request that uses a **payment card** (only possible
//!   when `vault.allow_cards` is on). **Every single use** of a card needs a
//!   human's approval of that exact request, whatever the key's policy or the
//!   item's fields say, and nothing can switch that off. The approval is
//!   identified by a fingerprint of the request exactly as the agent sent it
//!   (key, method, URL, headers, body, the card items) and is consumed by the
//!   first request that matches: it never becomes a grant, and a second
//!   identical request needs a new approval. Grants never cover a card.
//!
//! **Sessions** (`sessions::sources`): a request that uses `{{session:NAME}}`
//! needs approval for the items the session was captured from, as if it used
//! them. **Caps** ([`Limits`]): an approval is never longer than the smallest
//! `ferrowarden_approval_max_minutes` among the items it covers.
//!
//! Decisions (approve, deny, revoke a grant) are made by
//! `api::approval_service`, which only the admin API and the admin UI call.
//! No agent route reaches them.

mod shown;
pub use shown::{visible, RequestShown, ShownText};

use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use chrono_tz::Tz;
use serde_json::{json, Value};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::watch;

use crate::config::ApprovalConfig;
use crate::error::{FerroError, FerroResult};
use crate::events::sinks::{EVENT_RESERVE, MAX_UDP_DATAGRAM};
use crate::events::{truncate, Action, SecurityEvent};
use crate::middleware::request_context::RequestContext;
use crate::policy::KeyPolicy;
use crate::proxy::url_shape::Marked;
use crate::sessions::Origin;
use crate::ssh::plans::{MadeWith, PlanOutput};
use crate::state::{AgentKey, AppState};

/// How often expired approvals, grants and denials are swept.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
/// The prompt-rate window of `approval.max_requests_per_key_per_hour`.
const PROMPT_WINDOW: ChronoDuration = ChronoDuration::hours(1);
/// Longest path (without query) recorded in an event and shown in a prompt.
pub const MAX_PATH_CHARS: usize = 200;
/// Longest request URL kept with a pending approval.
const MAX_URL_CHARS: usize = 2048;
/// Longest method kept with a pending approval.
const MAX_METHOD_CHARS: usize = 16;

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// A random, URL-safe id of 144 bits from the operating system. `None` only
/// if the OS RNG fails; the caller then fails the operation.
pub fn new_id() -> Option<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let mut bytes = [0u8; 18];
    getrandom::fill(&mut bytes).ok()?;
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

/// The secret in the link of an approval prompt: 256 random bits, URL-safe,
/// from the operating system.
///
/// It is made when the approval is opened and handed out **once**, to the code
/// that writes the prompt for the approver. The approval keeps only its
/// SHA-384 digest ([`link_digest`]), in memory. It is in no view, no listing, no
/// event, no log line and no `Debug` output, and it is wiped when dropped.
pub struct LinkToken(zeroize::Zeroizing<String>);

impl LinkToken {
    /// A new token and its digest. `None` only if the OS RNG fails.
    fn generate() -> Option<(Self, crate::digest::Digest)> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *bytes).ok()?;
        let token = zeroize::Zeroizing::new(URL_SAFE_NO_PAD.encode(*bytes));
        let digest = link_digest(&token);
        Some((Self(token), digest))
    }

    /// The token, to be put into the link of the prompt and nowhere else.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for LinkToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinkToken(<redacted>)")
    }
}

/// The longest link token that is looked at: a token is 43 characters.
const MAX_LINK_TOKEN_CHARS: usize = 64;

/// Is `token` shaped like a link token: short, and URL-safe characters only?
/// Checked before a query value is hashed, compared, or put into a redirect.
pub fn valid_link_token_shape(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_LINK_TOKEN_CHARS
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The SHA-384 digest a pending approval keeps of its link token.
fn link_digest(token: &str) -> crate::digest::Digest {
    crate::digest::sha384(token.as_bytes())
}

/// Is `id` shaped like an id [`new_id`] makes? Checked before a path segment
/// is looked up, so nothing else is ever compared or echoed.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

// ── Why a credential needs approval ───────────────────────────────────────────

/// The sources that make one credential need approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Reasons {
    /// The vault item carries a `ferrowarden_approval` field.
    pub vault_field: bool,
    /// The agent key's `approval` patterns match the item name.
    pub key_policy: bool,
    /// Every single use needs approval: the item is a payment card (nothing
    /// can switch that off), or, in the policy preview, its approval cap is 0.
    pub every_use: bool,
}

impl Reasons {
    pub fn any(self) -> bool {
        self.vault_field || self.key_policy || self.every_use
    }

    /// The fixed codes: `vault_field`, `key_policy`, `every_use`.
    pub fn names(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.vault_field {
            out.push("vault_field");
        }
        if self.key_policy {
            out.push("key_policy");
        }
        if self.every_use {
            out.push("every_use");
        }
        out
    }
}

/// One credential (vault item name) that needs approval, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalNeed {
    pub item: String,
    pub reasons: Reasons,
}

impl ApprovalNeed {
    /// `{ "credential": "...", "reasons": ["vault_field", "key_policy"] }`.
    pub fn to_json(&self) -> Value {
        json!({ "credential": self.item, "reasons": self.reasons.names() })
    }
}

/// The items of a request that need approval, with the reasons. Empty: no
/// gate.
pub type Required = BTreeMap<String, Reasons>;

/// Combine the two sources. `vault_field` maps every item name of the request
/// to whether its vault item carries the field. Either source is enough, and
/// neither can exempt an item from the other.
pub fn required_items(policy: &KeyPolicy, vault_field: &BTreeMap<String, bool>) -> Required {
    vault_field
        .iter()
        .filter_map(|(item, field)| {
            let reasons = Reasons {
                vault_field: *field,
                key_policy: policy.requires_approval(item),
                every_use: false,
            };
            reasons.any().then(|| (item.clone(), reasons))
        })
        .collect()
}

/// `needs` with the card items of a request added: each needs approval on
/// **every use**, whatever else is said about it.
pub fn needs_with_cards(required: &Required, cards: &CardDetail) -> Vec<ApprovalNeed> {
    let mut all: Required = required.clone();
    for item in cards.uses.keys() {
        all.entry(item.clone()).or_default().every_use = true;
    }
    needs(&all)
}

/// [`Required`] as a sorted list.
pub fn needs(required: &Required) -> Vec<ApprovalNeed> {
    required
        .iter()
        .map(|(item, reasons)| ApprovalNeed {
            item: item.clone(),
            reasons: *reasons,
        })
        .collect()
}

/// A session a request uses and the item it came from (docs/sessions.md): the
/// prompt says "session `NAME`, from `ITEM`".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionVia {
    pub session: String,
    pub item: String,
}

impl SessionVia {
    pub fn to_json(&self) -> Value {
        json!({ "session": self.session, "credential": self.item })
    }
}

/// What limits, explains and identifies the approval of one request, besides
/// the reasons: each item's cap, the sessions the request uses, and the vault
/// item behind each name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Limits {
    /// Item -> the longest grant it allows, in minutes (`0`: every use needs
    /// its own approval). An item not listed has no cap of its own.
    pub caps: BTreeMap<String, u32>,
    /// The sessions the request uses whose source items need approval.
    pub via: Vec<SessionVia>,
    /// Item name -> the id of the vault item behind it when the request was
    /// checked. A grant covers that item under that name: another item given
    /// the same name (the first deleted, say) needs an approval of its own.
    pub ids: BTreeMap<String, String>,
}

impl Limits {
    /// The cap of `item` under the global maximum `global_max`.
    pub fn cap_of(&self, item: &str, global_max: u32) -> u32 {
        self.caps
            .get(item)
            .map_or(global_max, |cap| (*cap).min(global_max))
    }

    /// The effective maximum of an approval covering `items`: the smallest
    /// cap among them, never more than `global_max`, and the item that set it
    /// (`None` when no item is stricter than the global maximum).
    pub fn effective<'a>(
        &self,
        items: impl IntoIterator<Item = &'a str>,
        global_max: u32,
    ) -> (u32, Option<String>) {
        let mut best = (global_max, None);
        for item in items {
            let cap = self.cap_of(item, global_max);
            if cap < best.0 {
                best = (cap, Some(item.to_string()));
            }
        }
        best
    }

    /// Does one of `required` allow no grant at all (every use needs its own
    /// approval)?
    pub fn every_use(&self, required: &Required, global_max: u32) -> bool {
        required
            .keys()
            .any(|item| self.cap_of(item, global_max) == 0)
    }
}

/// What a request needs approval for: the items of its own placeholders (the
/// vault field, the key policy) united with the source items of the sessions
/// it uses, and the caps and sessions that go with them.
///
/// For a source item that is also used directly, the reasons are united and
/// the smaller cap wins.
pub fn requirements(
    policy: &KeyPolicy,
    plan: &crate::proxy::CredentialPlan,
    inherited: &crate::sessions::Inherited,
    global_max: u32,
) -> (Required, Limits) {
    let mut required = required_items(policy, &plan.approval_fields());
    let mut caps = plan.approval_caps(global_max);
    let mut ids = plan.item_ids();
    for (item, inh) in &inherited.items {
        ids.entry(item.clone()).or_insert_with(|| inh.id.clone());
        let reasons = required.entry(item.clone()).or_default();
        reasons.vault_field |= inh.reasons.vault_field;
        reasons.key_policy |= inh.reasons.key_policy;
        reasons.every_use |= inh.reasons.every_use;
        caps.entry(item.clone())
            .and_modify(|c| *c = (*c).min(inh.cap))
            .or_insert(inh.cap);
    }
    (
        required,
        Limits {
            caps,
            via: inherited.via.clone(),
            ids,
        },
    )
}

/// The source items of a new session: the items of the request that needed
/// approval, each with its reasons, its vault item id and its cap. Empty when
/// the request needed none.
pub fn session_sources(
    required: &Required,
    limits: &Limits,
    item_ids: &BTreeMap<String, String>,
    inherited: &crate::sessions::Inherited,
    global_max: u32,
) -> Vec<crate::sessions::ApprovalSource> {
    required
        .iter()
        .filter(|(_, reasons)| reasons.any())
        .filter_map(|(item, reasons)| {
            let id = item_ids
                .get(item)
                .or_else(|| inherited.items.get(item).map(|i| &i.id))?;
            Some(crate::sessions::ApprovalSource {
                item: item.clone(),
                item_id: id.clone(),
                reasons: *reasons,
                cap: limits.cap_of(item, global_max),
            })
        })
        .collect()
}

// ── Scope ─────────────────────────────────────────────────────────────────────

/// Where a grant or a denial applies, besides the agent key and the
/// credential: an HTTP target's origin, or an SSH target with the profile the
/// command runs with. A grant of one kind never covers the other, and an SSH
/// grant for one profile never covers another profile of the same target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// A forward to this origin.
    Http(Origin),
    /// A command on this SSH target (its name) as it stood at `target_version`,
    /// run with this profile (`None`: the rule names none). The version is part
    /// of the scope so that a grant opened or approved for a target that has
    /// since changed never covers the changed target, even when its approval
    /// was opened in the instant between the change and the clearing of the
    /// target's approvals.
    Ssh {
        target: String,
        target_version: String,
        profile: Option<String>,
    },
}

impl Scope {
    /// The SSH target's name and version, for an SSH scope.
    fn ssh_target(&self) -> Option<(&str, &str)> {
        match self {
            Scope::Ssh {
                target,
                target_version,
                ..
            } => Some((target, target_version)),
            Scope::Http(_) => None,
        }
    }
}

/// The most arguments of a one-shot SSH command shown to the approver.
pub const MAX_SHOWN_ARGS: usize = 64;
/// The most characters of one argument shown to the approver.
pub const MAX_SHOWN_ARG_CHARS: usize = 256;

/// The argv of a one-shot SSH command as the approver sees it: at most
/// [`MAX_SHOWN_ARGS`] arguments, each cut to [`MAX_SHOWN_ARG_CHARS`]
/// characters, which of them were cut, and how many were left out whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownArgv {
    pub args: Vec<String>,
    /// The places (from 0, in `args`) of the arguments that were cut short:
    /// their text shown is a prefix of what the agent sent, so an approver
    /// must not take it for the whole argument.
    pub truncated: Vec<usize>,
    /// Arguments after the last one shown.
    pub omitted: usize,
}

impl ShownArgv {
    /// The argv as the agent sent it (placeholders are refused in argv, so
    /// there are none to show), cut for display, with characters that would
    /// hide or reorder text written as their codes ([`visible`]).
    pub fn new(argv: &[String]) -> Self {
        let mut truncated = Vec::new();
        let args = argv
            .iter()
            .take(MAX_SHOWN_ARGS)
            .enumerate()
            .map(|(i, a)| {
                let shown = truncate(a, MAX_SHOWN_ARG_CHARS);
                if shown.len() < a.len() {
                    truncated.push(i);
                }
                visible(&shown)
            })
            .collect();
        Self {
            args,
            truncated,
            omitted: argv.len().saturating_sub(MAX_SHOWN_ARGS),
        }
    }
}

/// The plan a one-shot approval of a `bind_file` rule is bound to, as the
/// approver sees it (issue #99): the recorded plan's hash, where and when it
/// was made, and what the run that made it printed (already scrubbed and
/// capped by the record, [`crate::ssh::plans`]), and the agent key whose run
/// made it, which need not be the key that asks to apply it.
///
/// It is shown on the surfaces where `argv` is shown, and nowhere else: the
/// output can hold anything the plan prints, and `path` is the operator's
/// text, as `rule` is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanShown {
    /// The rule's `bind_file`: the path the wrapper checks and copies.
    pub path: String,
    /// The SHA-384 of the plan file, in lower-case hex: the file the
    /// approval is for.
    pub sha384: String,
    /// The name of the target whose run made the plan.
    pub made_by: String,
    /// The agent key whose run made the plan: its id and name.
    pub made_with: MadeWith,
    pub made_at: DateTime<Utc>,
    pub output: PlanOutput,
}

impl PlanShown {
    /// The JSON of the admin API (`plan` of an approval's `ssh`).
    fn to_json(&self) -> Value {
        let output = match &self.output {
            PlanOutput::Text { text, cut } => json!({ "kind": "text", "text": text, "cut": cut }),
            PlanOutput::Empty => json!({ "kind": "empty" }),
            PlanOutput::Binary => json!({ "kind": "binary" }),
        };
        json!({
            "path": self.path,
            "sha384": self.sha384,
            "made_by": self.made_by,
            "made_with_key": { "id": self.made_with.key_id, "name": self.made_with.key_name },
            "made_at": rfc3339(self.made_at),
            "output": output,
        })
    }
}

/// What the human decides on when an SSH command waits for approval.
///
/// **`argv` is present only for a one-shot.** A one-shot approves exactly this
/// command, so the human has to see it. A grant covers any command the read
/// rule matches, so it shows the rule, not one argv. Where `argv` may appear:
/// the pending view of the admin API, the admin UI approval page and the page
/// behind a notification link (all behind the admin key, a sign-in or the
/// link's token). **Never** in an event, the notifier's text, a metric or a
/// log: an argument can hold a secret Ferrowarden cannot recognise, and the
/// audit log has no place for one. `rule` (the operator's rule text, which can
/// hold a literal argument) is kept to the same surfaces; events and the
/// notifier name the rule by its index and program only. `plan` follows the
/// same rule as `argv`: a one-shot of a `bind_file` rule only, on the same
/// surfaces and nowhere else (the event holds the plan's hash and never its
/// output).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshDetail {
    /// The target's name.
    pub target: String,
    /// The target's version when the request was matched.
    pub target_version: String,
    /// The target's host, port and user: where the command would run.
    pub host: String,
    pub port: u16,
    pub user: String,
    /// The place of the matching rule in the target's list, from 0.
    pub rule_index: usize,
    /// The rule as the operator wrote it.
    pub rule: String,
    pub write_rule: bool,
    /// The program as the **rule** names it, never `argv[0]` as sent.
    pub program: String,
    /// The profile the rule names, if it names one.
    pub profile: Option<String>,
    /// How many arguments followed the program.
    pub arg_count: usize,
    /// The length of the stdin template as sent (`0`: none).
    pub stdin_bytes: usize,
    /// The command as sent: a one-shot only.
    pub argv: Option<ShownArgv>,
    /// The stdin template as sent, with its placeholders: a one-shot only.
    pub stdin: Option<ShownText>,
    /// The plan the approval is bound to: a one-shot of a `bind_file` rule
    /// only.
    pub plan: Option<PlanShown>,
    /// Set for `POST /v1/ssh/write-file`: the approval is for writing one
    /// file, not for running a command (`rule_index` is 0, `rule` empty and
    /// `program` `write-file`, and there is no argv). Always a one-shot.
    pub write_file: Option<WriteFileShown>,
}

/// What an approver sees of a write-file request (issue #18): where the file
/// goes, who gets it, and the template as the agent sent it: the
/// `{{vault:...}}` placeholders are there, and never a value. Shown on the
/// surfaces where `argv` is shown, and in no event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteFileShown {
    /// The absolute path the file is written to.
    pub path: String,
    /// `0600`, or `0640` when the path's `write_paths` entry has a group.
    pub mode: &'static str,
    /// The group of the file: none means `root:root`.
    pub group: Option<String>,
    /// The whole template as sent: an approver must be able to read all of
    /// what they approve, so it is never cut (it is at most 1 MiB, which the
    /// request was already held to).
    pub template: String,
    /// The length of the template as sent, in bytes.
    pub template_bytes: usize,
    /// The names of the credentials the template uses (not the target's key).
    pub credentials: Vec<String>,
}

impl WriteFileShown {
    /// The JSON of the admin API (`write_file` of an approval's `ssh`).
    fn to_json(&self) -> Value {
        json!({
            "path": self.path,
            "mode": self.mode,
            "group": self.group,
            "template": self.template,
            "template_bytes": self.template_bytes,
            "credentials": self.credentials,
        })
    }
}

impl SshDetail {
    /// The same without the argv and the plan: what a grant keeps. A
    /// write-file detail is never part of a grant, so it is kept whole.
    pub fn without_argv(&self) -> Self {
        Self {
            argv: None,
            stdin: None,
            plan: None,
            ..self.clone()
        }
    }

    /// The scope a grant for this command would have.
    pub fn scope(&self) -> Scope {
        Scope::Ssh {
            target: self.target.clone(),
            target_version: self.target_version.clone(),
            profile: self.profile.clone(),
        }
    }

    /// The JSON of the admin API (`ssh` of an approval or a grant).
    pub fn to_json(&self) -> Value {
        let mut body = json!({
            "target": self.target,
            "target_version": self.target_version,
            "host": self.host,
            "port": self.port,
            "user": self.user,
            "rule_index": self.rule_index,
            "rule": self.rule,
            "write_rule": self.write_rule,
            "program": self.program,
            "profile": self.profile,
            "arg_count": self.arg_count,
            "stdin_bytes": self.stdin_bytes,
        });
        if let Some(argv) = &self.argv {
            body["argv"] = json!({
                "args": argv.args,
                "truncated": argv.truncated,
                "omitted": argv.omitted,
            });
        }
        if let Some(stdin) = &self.stdin {
            body["stdin"] = stdin.to_json();
        }
        if let Some(plan) = &self.plan {
            body["plan"] = plan.to_json();
        }
        if let Some(shown) = &self.write_file {
            body["write_file"] = shown.to_json();
        }
        body
    }
}

// ── Kinds ─────────────────────────────────────────────────────────────────────

/// What an approval is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalKind {
    /// Using a credential that needs approval; approving gives a grant.
    Forward,
    /// Creating a credential; approving allows exactly one operation.
    Create,
    /// Starting the rotation of a credential's password; approving allows
    /// exactly one operation.
    Rotate,
    /// One forward request that uses a payment card; approving allows exactly
    /// that request, once.
    CardUse,
    /// A command on an SSH target (`POST /v1/ssh/exec`). A write rule, or a
    /// credential that needs approval for every use, makes this a one-shot
    /// (exactly that request, used up by it); otherwise approving gives a
    /// grant for this key, these credentials, this target and this profile.
    SshExec,
}

impl ApprovalKind {
    /// The value of `kind` in events and the admin API: `forward`, `create`,
    /// `rotate`, `card_use`, `ssh_exec`.
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovalKind::Forward => "forward",
            ApprovalKind::Create => "create",
            ApprovalKind::Rotate => "rotate",
            ApprovalKind::CardUse => "card_use",
            ApprovalKind::SshExec => "ssh_exec",
        }
    }
}

/// What a `card_use` approval is asked for: which card items the request
/// uses, and which of their values. Names of values (`number`, `code`, ...),
/// never a value, and never a digit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardDetail {
    /// Card item name -> the values the request uses, sorted.
    pub uses: BTreeMap<String, Vec<String>>,
    /// The other credentials the request uses (names, sorted). The one
    /// approval decides the whole request, so the human is told of them; they
    /// get no approval or grant of their own.
    pub others: Vec<String>,
}

impl CardDetail {
    /// Built from the plan's `card_uses` and the names of its other items.
    pub fn new(
        uses: &BTreeMap<String, std::collections::BTreeSet<String>>,
        others: &std::collections::BTreeSet<String>,
    ) -> Self {
        Self {
            uses: uses
                .iter()
                .map(|(item, values)| (item.clone(), values.iter().cloned().collect()))
                .collect(),
            others: others.iter().cloned().collect(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "credentials": self
                .uses
                .iter()
                .map(|(item, values)| json!({ "credential": item, "values": values }))
                .collect::<Vec<_>>(),
            "also_uses": self.others,
            "covers": "this one request",
        })
    }
}

/// What a `rotate` approval is asked for: everything the human decides on.
/// There is no value, because none has been generated yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotateDetail {
    pub name: String,
    /// The managed collection the item is in (its name).
    pub collection: String,
    /// `alphanumeric`, `ascii`, `hex` or `base64url`.
    pub charset: String,
    pub length: u32,
}

impl RotateDetail {
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "collection": self.collection,
            "generate": { "charset": self.charset, "length": self.length },
        })
    }
}

/// What a `create` approval is asked for: everything the human decides on.
/// There is no value, because none has been generated yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateDetail {
    pub name: String,
    pub username: Option<String>,
    /// Sorted.
    pub uris: Vec<String>,
    /// `alphanumeric`, `ascii`, `hex` or `base64url`.
    pub charset: String,
    pub length: u32,
    /// The new item will itself need approval whenever it is used.
    pub approval_required: bool,
    /// The managed collection the item will be written to (its name).
    pub collection: String,
}

impl CreateDetail {
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "username": self.username,
            "uris": self.uris,
            "generate": { "charset": self.charset, "length": self.length },
            "approval_required": self.approval_required,
            "collection": self.collection,
        })
    }
}

// ── Views ─────────────────────────────────────────────────────────────────────

/// What became of a pending approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Pending,
    Approved,
    Denied,
    /// The approval ran out (its time to live) and was removed.
    Expired,
    /// The agent key was revoked or its policy changed: every approval of
    /// the key was removed, and the request that waited on it must be
    /// authenticated again.
    KeyChanged,
    /// The vault was locked: every approval was removed.
    VaultLocked,
    /// The SSH target the approval was for changed or was deleted: the
    /// request that waited on it must be sent again, and the approval's id is
    /// of no use to anyone (it was removed).
    Superseded,
}

/// One pending approval, as the UI, the admin API and the events show it.
/// Holds the request as the agent sent it: placeholders, never values.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingView {
    pub id: String,
    pub kind: ApprovalKind,
    pub key_id: String,
    pub key_name: String,
    /// For a `create`: the one credential name.
    pub items: Vec<ApprovalNeed>,
    /// What a `create` approval is for (`None` otherwise).
    pub create: Option<CreateDetail>,
    /// What a `rotate` approval is for (`None` otherwise).
    pub rotate: Option<RotateDetail>,
    /// What a `card_use` approval is for (`None` otherwise).
    pub card: Option<CardDetail>,
    /// What an `ssh_exec` approval is for (`None` otherwise). Its `argv` is
    /// set only for a one-shot.
    pub ssh: Option<SshDetail>,
    /// The whole request as the agent sent it, for a forward that the approval
    /// lets through once (`None` for a grant, which covers any request, and
    /// for every other kind).
    pub request: Option<RequestShown>,
    pub method: String,
    pub scheme: String,
    /// Host, with `:port` when it is not the scheme's default. For an
    /// `ssh_exec`: the target's name (`scheme` is `ssh`).
    pub host: String,
    pub port: u16,
    /// The URL as the agent sent it (truncated).
    pub url: String,
    pub request_id: String,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    /// The longest grant this approval may give, in minutes: the smallest cap
    /// among its items, at most `approval.max_grant_minutes`. `0`: it covers
    /// one request or operation only (every create, rotate and card use, and
    /// a forward with an item that needs approval for every use).
    pub max_minutes: u32,
    /// The item whose cap set `max_minutes`, when it is below the global
    /// maximum.
    pub max_item: Option<String>,
    /// How the page names the row that owns `max_item`'s cap, for an SSH
    /// one-shot: the row's own label, which tells apart the target's key from
    /// a placeholder of the same name (`NAME (target key)`). For the pages
    /// only: the API and the events keep the item's name (`max_item`).
    pub max_item_label: Option<String>,
    /// The sessions the request uses whose source items need approval.
    pub via: Vec<SessionVia>,
    /// "Not before": the time the approver chose for the approved request to
    /// run from. Always `None` while the approval is pending (it is chosen
    /// with the decision); set on the view that a decision returns.
    pub not_before: Option<DateTime<Utc>>,
}

impl PendingView {
    /// Approving makes no grant: it covers one request or operation.
    pub fn is_one_shot(&self) -> bool {
        self.max_minutes == 0
    }

    pub fn item_names(&self) -> Vec<&str> {
        self.items.iter().map(|n| n.item.as_str()).collect()
    }

    /// The path of the URL, without query or fragment, cut to
    /// [`MAX_PATH_CHARS`].
    pub fn path(&self) -> String {
        path_of(&self.url)
    }

    pub fn to_json(&self) -> Value {
        let mut body = json!({
            "id": self.id,
            "kind": self.kind.as_str(),
            "key": { "id": self.key_id, "name": self.key_name },
            "credentials": self.items.iter().map(ApprovalNeed::to_json).collect::<Vec<_>>(),
            "request_id": self.request_id,
            "created_at": rfc3339(self.created),
            "expires_at": rfc3339(self.expires),
            "not_before": self.not_before.map(rfc3339),
        });
        // An SSH command has no HTTP origin, method or URL: it shows `ssh`.
        if let Some(ssh) = &self.ssh {
            body["ssh"] = ssh.to_json();
            body["max_minutes"] = json!(self.max_minutes);
            body["max_minutes_credential"] = json!(self.max_item);
            body["one_shot"] = json!(self.is_one_shot());
            return body;
        }
        if let Some(request) = &self.request {
            body["request"] = request.to_json();
        }
        match (&self.create, &self.rotate, &self.card) {
            // A create or a rotation has no method, origin or URL: it is not
            // a request to a target.
            (Some(create), _, _) => body["create"] = create.to_json(),
            (None, Some(rotate), _) => body["rotate"] = rotate.to_json(),
            // The query of a card use is in `request` alone, and not here: it
            // can hold anything the agent put there.
            (None, None, Some(card)) => {
                body["card_use"] = card.to_json();
                body["method"] = json!(self.method);
                body["origin"] =
                    json!({ "scheme": self.scheme, "host": self.host, "port": self.port });
                body["path"] = json!(self.path());
            }
            (None, None, None) => {
                body["method"] = json!(self.method);
                body["origin"] =
                    json!({ "scheme": self.scheme, "host": self.host, "port": self.port });
                body["url"] = json!(self.url);
                body["max_minutes"] = json!(self.max_minutes);
                body["max_minutes_credential"] = json!(self.max_item);
                body["one_shot"] = json!(self.is_one_shot());
                if !self.via.is_empty() {
                    body["sessions"] =
                        Value::Array(self.via.iter().map(SessionVia::to_json).collect());
                }
            }
        }
        body
    }
}

/// The path of `url` **as it is sent** (see [`crate::proxy::url_shape`]),
/// placeholders as written, without query and fragment, cut to
/// [`MAX_PATH_CHARS`] characters. A URL that does not parse is refused by the
/// forwarder; it shows as `/`.
pub fn path_of(url: &str) -> String {
    let path = Marked::parse(url).map_or_else(|| "/".to_string(), |m| m.path());
    truncate(&path, MAX_PATH_CHARS)
}

/// The whole of `url` **as it is sent**, placeholders as written. A URL that
/// does not parse is refused by the forwarder; it is shown as written.
fn whole_url_as_sent(url: &str) -> String {
    Marked::parse(url).map_or_else(|| url.to_string(), |m| m.display())
}

/// [`whole_url_as_sent`], cut to [`MAX_URL_CHARS`] characters.
pub fn url_as_sent(url: &str) -> String {
    truncate(&whole_url_as_sent(url), MAX_URL_CHARS)
}

/// One live grant, as the UI and the admin API show it.
#[derive(Debug, Clone, PartialEq)]
pub struct GrantView {
    pub id: String,
    pub approval_id: String,
    pub key_id: String,
    pub key_name: String,
    pub items: Vec<String>,
    /// The id of the vault item behind each of `items`, in the same order: the
    /// grant covers these items, not any item that has the name later.
    pub item_ids: Vec<String>,
    /// `ssh` for an SSH grant.
    pub scheme: String,
    /// For an SSH grant: the target's name.
    pub host: String,
    pub port: u16,
    /// What an SSH grant covers: the target, the rule it was asked for and
    /// the profile. Never an argv.
    pub ssh: Option<SshDetail>,
    pub approver: String,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    /// The grant does not cover requests before this time, and its minutes
    /// count from it (`expires` is `not_before` plus the minutes). `None`: it
    /// is live from `created`.
    pub not_before: Option<DateTime<Utc>>,
}

impl GrantView {
    /// An SSH grant shows `ssh` **instead of** `origin`.
    pub fn to_json(&self) -> Value {
        let mut body = json!({
            "id": self.id,
            "approval_id": self.approval_id,
            "key": { "id": self.key_id, "name": self.key_name },
            "credentials": self.items,
            "item_ids": self.item_ids,
            "approver": self.approver,
            "created_at": rfc3339(self.created),
            "expires_at": rfc3339(self.expires),
            "not_before": self.not_before.map(rfc3339),
        });
        match &self.ssh {
            Some(ssh) => body["ssh"] = ssh.to_json(),
            None => {
                body["origin"] =
                    json!({ "scheme": self.scheme, "host": self.host, "port": self.port });
            }
        }
        body
    }
}

/// Who decided, and through which door: what the store records with a
/// decision so that the requests it lets through can name it.
#[derive(Debug, Clone, Copy)]
pub struct Decider<'a> {
    /// The approver's name, as `approval_granted` records it.
    pub approver: &'a str,
    /// `api`, `ui` or `link`: the door the decision came through.
    pub via: &'a str,
}

/// The human decision an action got through the approval gate on: what the
/// event of the action names, so that "who approved this" is answered by the
/// event itself. Taken from the decision when it is used, so that a grant
/// that is revoked afterwards still shows. Never a code, a link token or a
/// value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedBy {
    /// The approval that was decided.
    pub approval_id: String,
    /// The grant it made. `None` for an approval of one operation (a create,
    /// a rotation, a card use, or a forward that needs approval for every
    /// use): it makes no grant.
    pub grant_id: Option<String>,
    /// The approver, as `approval_granted` records it.
    pub approver: String,
    /// `api`, `ui` or `link`.
    pub via: String,
    /// The "not before" the approver set, when they did.
    pub not_before: Option<DateTime<Utc>>,
}

impl ApprovedBy {
    fn to_json(&self) -> Value {
        let mut body = json!({
            "approval_id": self.approval_id,
            "approver": self.approver,
            "via": self.via,
        });
        if let Some(grant) = &self.grant_id {
            body["grant_id"] = json!(grant);
        }
        if let Some(nb) = self.not_before {
            body["not_before"] = json!(rfc3339(nb));
        }
        body
    }
}

/// Add the decisions an action got through the gate on to its event. None:
/// the event is unchanged. One (the usual case): `approval_id`, `grant_id`
/// (when it made a grant), `approver` and `via`, the names `approval_granted`
/// uses. Several (a request whose items were approved by different
/// decisions): the same fields of each, as objects in `approvals`.
pub fn name_approvals(event: SecurityEvent, by: &[ApprovedBy]) -> SecurityEvent {
    match by {
        [] => event,
        [one] => {
            let event = event.detail("approval_id", one.approval_id.as_str());
            let event = match &one.grant_id {
                Some(grant) => event.detail("grant_id", grant.as_str()),
                None => event,
            };
            let event = match one.not_before {
                Some(nb) => event.detail("not_before", rfc3339(nb)),
                None => event,
            };
            event
                .detail_str("approver", &one.approver)
                .detail("via", one.via.as_str())
        }
        many => event.detail(
            "approvals",
            Value::Array(many.iter().map(ApprovedBy::to_json).collect()),
        ),
    }
}

/// [`name_approvals`] for an event that has to fit a size: when several
/// decisions are named, the `approvals` array lists them in order while it
/// stays within `budget` bytes of JSON, and `approvals_omitted` says how many
/// were left out (absent when none was). One decision (or none) is named as
/// [`name_approvals`] names it, whatever the budget: it is small and fixed.
pub fn name_approvals_within(
    event: SecurityEvent,
    by: &[ApprovedBy],
    budget: usize,
) -> SecurityEvent {
    let [_, _, ..] = by else {
        return name_approvals(event, by);
    };
    // `[` and `]`, then each entry and the comma before all but the first.
    let mut used = 2;
    let mut shown = Vec::new();
    for entry in by {
        let entry = entry.to_json();
        let len = entry.to_string().len() + usize::from(!shown.is_empty());
        if used + len > budget {
            break;
        }
        used += len;
        shown.push(entry);
    }
    let omitted = by.len() - shown.len();
    let event = event.detail("approvals", Value::Array(shown));
    if omitted > 0 {
        event.detail("approvals_omitted", omitted)
    } else {
        event
    }
}

// ── The store ─────────────────────────────────────────────────────────────────

struct Pending {
    view: PendingView,
    /// Where a grant given for it would apply: the origin of a forward, or
    /// the target and profile of an SSH command that is not a one-shot (`None`
    /// for a one-shot operation, which makes no grant).
    scope: Option<Scope>,
    /// The fingerprint of the one operation a create, rotate or card-use
    /// approval covers.
    fingerprint: Option<String>,
    /// For an approval that gives a grant: item name -> the id of the vault
    /// item the request was checked with. The grant covers these items, and a
    /// request for another item under one of the names does not reuse this
    /// approval. Empty for a one-shot (its fingerprint names the ids).
    item_ids: BTreeMap<String, String>,
    /// SHA-384 of the token in the link of the prompt (never the token). The
    /// page behind the link needs the token as well as the id.
    link_digest: crate::digest::Digest,
    tx: watch::Sender<Decision>,
}

struct Grant {
    view: GrantView,
    /// The names in `view.items`, each with the id of the vault item behind
    /// it, for a lookup that does not scan them (a request can name thousands
    /// of credentials, and each is looked up under the store's lock). A grant
    /// covers a name only while the name is that item.
    covers: HashMap<String, String>,
    scope: Scope,
    /// `api`, `ui` or `link`: the door the approval came through.
    via: String,
}

impl Grant {
    fn approved_by(&self) -> ApprovedBy {
        ApprovedBy {
            approval_id: self.view.approval_id.clone(),
            grant_id: Some(self.view.id.clone()),
            approver: self.view.approver.clone(),
            via: self.via.clone(),
            not_before: self.view.not_before,
        }
    }
}

struct Denial {
    key_id: String,
    /// A credential name, or `create:<fingerprint>` for a create.
    item: String,
    /// `None` for a one-shot operation.
    scope: Option<Scope>,
    until: DateTime<Utc>,
}

/// A create approval that was approved and has not been used yet: the one
/// operation it covers, until `until`.
struct ApprovedCreate {
    key_id: String,
    fingerprint: String,
    /// The SSH target and version of an `ssh_exec` one-shot: retiring that
    /// version of the target clears the approval too.
    ssh: Option<(String, String)>,
    /// What was approved, to record its removal when it is cleared unused.
    view: PendingView,
    until: DateTime<Utc>,
    /// The decision, for the event of the operation that uses it up.
    by: ApprovedBy,
    /// The approval is not usable before this time ("not before"); `until`
    /// counts from it.
    not_before: Option<DateTime<Utc>>,
}

#[derive(Default)]
struct Inner {
    pending: HashMap<String, Pending>,
    grants: HashMap<String, Grant>,
    /// Approved creates waiting for their request; consumed once.
    approved_creates: Vec<ApprovedCreate>,
    denials: Vec<Denial>,
    /// When each key's prompts were created, for the hourly limit (sliding
    /// window: a prompt counts for one hour).
    prompts: HashMap<String, VecDeque<DateTime<Utc>>>,
    /// Held requests per key.
    waiters: HashMap<String, usize>,
    /// The version each SSH target has now (name -> version). Set when the
    /// store starts and by every settlement of a target change
    /// ([`ApprovalStore::ssh_target_changed`]); a deleted target has no entry.
    /// One entry per target, whatever the number of changes: nothing expires
    /// and nothing is evicted. A request for any other version of a target is
    /// refused ([`Check::Superseded`]).
    live_targets: HashMap<String, String>,
    /// The SSH targets whose change is being made now: from before the target
    /// store changes until the change is settled ([`TransitionMark`]). While
    /// a target is here, every version of it is stale, because the store may
    /// already show a version that [`live_targets`](Self::live_targets) does
    /// not know yet.
    changing_targets: HashSet<String>,
    /// How many times each key's approvals were cleared (revoked, policy
    /// changed): see [`Gens`]. A key never cleared is not here (generation 0).
    key_gens: HashMap<String, u64>,
    /// How many times every approval was cleared (the vault locked).
    vault_gen: u64,
}

/// The mark of an SSH target that is being changed
/// ([`ApprovalStore::ssh_target_in_transition`]). Dropping it clears the mark
/// on every path: after the settlement (which has cleared it already), after a
/// change that failed, or when the thread unwinds.
#[must_use = "the mark is cleared when it is dropped"]
pub struct TransitionMark {
    store: Arc<ApprovalStore>,
    name: String,
}

impl Drop for TransitionMark {
    fn drop(&mut self) {
        self.store.lock().changing_targets.remove(&self.name);
    }
}

/// The lifecycle of what a request was authenticated against: how many times
/// its key's approvals were cleared (the key revoked, or its policy changed)
/// and how many times all approvals were (the vault locked).
///
/// A request captures both **when it authenticates** (under the lock the key
/// ring is read with, `AppState::authenticate`), before it checks anything
/// else, and every path of the store that opens an approval, reuses one or
/// answers [`Check::Granted`] compares them under the store's own lock, the one
/// the clearing takes. A request whose snapshot of the key or of the vault was
/// taken before a clear can therefore not open an approval after it: it gets
/// [`Check::KeyChanged`] or [`Check::VaultLocked`] and nothing is opened or
/// counted. The entries of the key ring carry the default (`0`, `0`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Gens {
    pub key: u64,
    pub vault: u64,
}

/// Pending approvals, grants and denials of every agent key. In memory only:
/// nothing is written to disk and a restart empties it. Never holds a value.
pub struct ApprovalStore {
    inner: Mutex<Inner>,
    shutdown: watch::Sender<bool>,
    /// "No notifier is configured" was noted (the warning is due or logged).
    warned_no_notifier: AtomicBool,
    /// The warning has been noted and not logged yet: logged by the gate
    /// ([`ApprovalStore::log_due_warning`]) once the store's lock is
    /// released. Nothing logs while the lock is held.
    warn_due: AtomicBool,
}

impl Default for ApprovalStore {
    fn default() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            shutdown: watch::channel(false).0,
            warned_no_notifier: AtomicBool::new(false),
            warn_due: AtomicBool::new(false),
        }
    }
}

/// Counts only: no key, credential or id.
impl std::fmt::Debug for ApprovalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.lock();
        f.debug_struct("ApprovalStore")
            .field("pending", &inner.pending.len())
            .field("grants", &inner.grants.len())
            .finish_non_exhaustive()
    }
}

/// The request an approval is asked for.
pub struct AskFor<'a> {
    pub key_id: &'a str,
    /// The key's and the vault's lifecycle when the request authenticated.
    pub gens: Gens,
    pub key_name: &'a str,
    pub origin: &'a Origin,
    pub method: &'a str,
    /// The URL as the agent sent it.
    pub url: &'a str,
    pub request_id: &'a str,
    /// The caps of the request's items and the sessions it uses.
    pub limits: &'a Limits,
}

/// The SSH command an approval is asked for.
pub struct SshAsk<'a> {
    pub key_id: &'a str,
    /// The key's and the vault's lifecycle when the request authenticated.
    pub gens: Gens,
    pub key_name: &'a str,
    pub request_id: &'a str,
    /// What the human decides on: the target, the rule, the profile.
    pub detail: &'a SshDetail,
    /// The caps of the request's credentials.
    pub limits: &'a Limits,
}

/// The SSH command that needs a one-shot approval, as an approval is asked
/// for it.
pub struct SshOnceAsk<'a> {
    pub key_id: &'a str,
    /// The key's and the vault's lifecycle when the request authenticated.
    pub gens: Gens,
    pub key_name: &'a str,
    pub request_id: &'a str,
    /// Identifies this one request (`ssh::approval::fingerprint`).
    pub fingerprint: &'a str,
    /// What the human decides on, with the argv.
    pub detail: &'a SshDetail,
    /// Every credential of the request (the target's key item, those of stdin
    /// and of the profile), with the reasons of those that need approval.
    pub items: Vec<ApprovalNeed>,
    /// The credentials that need approval, each as `(label, item)`: the
    /// label is the row's own name (what `items` lists), the item is the
    /// vault item's name, which is what the caps are keyed by (not by a label
    /// with a selector).
    pub cap_rows: Vec<(&'a str, &'a str)>,
    pub limits: &'a Limits,
    pub global_max: u32,
}

/// The create request an approval is asked for.
pub struct CreateAsk<'a> {
    pub key_id: &'a str,
    /// The key's and the vault's lifecycle when the request authenticated.
    pub gens: Gens,
    pub key_name: &'a str,
    pub request_id: &'a str,
    /// Identifies this one operation (see `create::CreateRequest::fingerprint`).
    pub fingerprint: &'a str,
    pub detail: &'a CreateDetail,
}

/// The rotate request an approval is asked for.
pub struct RotateAsk<'a> {
    pub key_id: &'a str,
    /// The key's and the vault's lifecycle when the request authenticated.
    pub gens: Gens,
    pub key_name: &'a str,
    pub request_id: &'a str,
    /// Identifies this one operation (see `rotate::RotateRequest::fingerprint`).
    pub fingerprint: &'a str,
    pub detail: &'a RotateDetail,
}

/// The request a card-use gate decides on.
pub struct CardRequest<'a> {
    /// Identifies this one request (see `card_use::fingerprint`).
    pub fingerprint: &'a str,
    pub detail: &'a CardDetail,
    pub method: &'a str,
    /// The URL as the agent sent it.
    pub url: &'a str,
    pub origin: &'a Origin,
    /// The request as the approver sees it.
    pub shown: &'a RequestShown,
}

/// The card-use request an approval is asked for.
pub struct CardAsk<'a> {
    pub key_id: &'a str,
    /// The key's and the vault's lifecycle when the request authenticated.
    pub gens: Gens,
    pub key_name: &'a str,
    pub request_id: &'a str,
    /// Identifies this one request (see `card_use::fingerprint`).
    pub fingerprint: &'a str,
    pub origin: &'a Origin,
    pub method: &'a str,
    /// The URL as the agent sent it (placeholders, never values).
    pub url: &'a str,
    pub detail: &'a CardDetail,
    /// The request as the approver sees it.
    pub shown: &'a RequestShown,
}

/// What a check does when it opens a new approval: record `approval_requested`
/// and tell the notifier ([`announce`]). It is called **while the store's lock
/// is held**, right after the approval is inserted, so that no clear can come
/// between the two: whatever removes the approval runs after its announcement
/// and records `approval_expired` after `approval_requested`, and the prompt
/// is never queued for an approval that is gone already. (Delivery comes
/// later: the sender checks that the approval is still open before each
/// attempt and skips it if not, but that check is not atomic with the send,
/// so a prompt can still go out for an approval removed in between.) That is
/// only possible
/// because it never blocks: it writes the event to the ring buffer, hands it
/// to bounded queues with `try_send` and logs one warning, and it never takes
/// the store's lock again.
pub type Announce<'a> = &'a (dyn Fn(&PendingView, &LinkToken) + 'a);

/// An announcement that tells nobody (tests of the store itself). It notes
/// the link token of every approval it is called for, which is how a test
/// learns that a check opened a new approval and what its link is
/// ([`take_opened`]): the check itself returns neither.
#[cfg(test)]
pub(crate) fn quiet(view: &PendingView, link: &LinkToken) {
    opened_links()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(view.id.clone(), LinkToken(link.0.clone()));
}

/// The link tokens [`quiet`] noted, by approval id (ids are random, so the
/// tests that run at the same time never mix them up).
#[cfg(test)]
fn opened_links() -> &'static Mutex<HashMap<String, LinkToken>> {
    static OPENED: std::sync::OnceLock<Mutex<HashMap<String, LinkToken>>> =
        std::sync::OnceLock::new();
    OPENED.get_or_init(Mutex::default)
}

/// The link token of approval `id` if [`quiet`] announced it and no earlier
/// call took it: `Some` once for every approval a check opened, `None` for
/// one it reused.
#[cfg(test)]
pub(crate) fn take_opened(id: &str) -> Option<LinkToken> {
    opened_links()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(id)
}

/// What a one-shot kind (create, rotate, card use) is asked for.
struct OneShot<'a> {
    key_id: &'a str,
    gens: Gens,
    key_name: &'a str,
    request_id: &'a str,
    fingerprint: &'a str,
    kind: ApprovalKind,
    items: Vec<ApprovalNeed>,
    create: Option<CreateDetail>,
    rotate: Option<RotateDetail>,
    card: Option<CardDetail>,
    /// The request a card use is for: method, origin and URL.
    target: Option<(&'a str, &'a Origin, &'a str)>,
    /// The SSH command an `ssh_exec` approval is for.
    ssh: Option<SshDetail>,
    /// The forward request as the approver sees it.
    request: Option<RequestShown>,
    /// The item that allows no grant (a forward for every use), and the
    /// sessions the request uses.
    max_item: Option<String>,
    /// The page's name for the row of `max_item` (see [`PendingView::max_item_label`]).
    max_item_label: Option<String>,
    via: Vec<SessionVia>,
}

/// What [`ApprovalStore::check_scoped`] decides for: a request that a grant
/// can cover, in the [`Scope`] it is made in.
struct GrantAsk<'a> {
    key_id: &'a str,
    gens: Gens,
    key_name: &'a str,
    scope: &'a Scope,
    /// A forward's method and URL (empty for an SSH command).
    method: &'a str,
    url: &'a str,
    request_id: &'a str,
    limits: &'a Limits,
    /// The SSH command (`Some` exactly for [`Scope::Ssh`]).
    ssh: Option<&'a SshDetail>,
}

/// The forward request that needs approval for every use, as an approval is
/// asked for it.
pub struct OnceAsk<'a> {
    pub key_id: &'a str,
    /// The key's and the vault's lifecycle when the request authenticated.
    pub gens: Gens,
    pub key_name: &'a str,
    pub request_id: &'a str,
    /// Identifies this one request (see `card_use::once_fingerprint`).
    pub fingerprint: &'a str,
    pub origin: &'a Origin,
    pub method: &'a str,
    /// The URL as the agent sent it (placeholders, never values).
    pub url: &'a str,
    pub required: &'a Required,
    pub limits: &'a Limits,
    pub global_max: u32,
    /// The request as the approver sees it.
    pub shown: &'a RequestShown,
}

/// The request a forward gate for every use decides on.
pub struct OnceRequest<'a> {
    pub fingerprint: &'a str,
    pub required: &'a Required,
    pub limits: &'a Limits,
    pub method: &'a str,
    pub url: &'a str,
    pub origin: &'a Origin,
    /// The request as the approver sees it.
    pub shown: &'a RequestShown,
}

/// A held request counts against its key's `max_waiters_per_key` until this
/// is dropped (the answer, a timeout, or the client going away).
pub struct WaiterGuard {
    store: Arc<ApprovalStore>,
    key_id: String,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        let mut inner = self.store.lock();
        if let Some(n) = inner.waiters.get_mut(&self.key_id) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                inner.waiters.remove(&self.key_id);
            }
        }
    }
}

/// What the gate has to do for one request. `G` is what a grant carries:
/// for a forward, the decisions behind every required item's grant
/// (`Vec<ApprovedBy>`); for one operation (create, rotate, card use, a
/// one-shot forward), the one decision that approved it, so an approved
/// operation without its decision cannot be represented.
pub enum Check<G = Vec<ApprovedBy>> {
    /// Every required item has a live grant (or, for one operation, the
    /// operation was approved already and is used up now): the decisions
    /// that gave them.
    Granted(G),
    /// A required item was denied recently.
    Denied,
    /// Too many open approvals, or too many prompts this hour.
    LimitReached,
    /// An approval is open, but this request is not held (the key has too
    /// many held requests). A new prompt for it was announced inside the
    /// check ([`Announce`]), with its link: the check returns neither.
    Pending { view: PendingView },
    /// The SSH target version the request was checked against is no longer
    /// the target's (it changed or was deleted): nothing was opened, counted
    /// or asked, and the request must be sent again.
    Superseded,
    /// The request was approved **for a later time** ("not before"): nothing
    /// is run, opened, counted or asked until `runs_after`, and the agent
    /// retries then. `approval_id` is the approval that was given.
    NotYet {
        approval_id: String,
        runs_after: DateTime<Utc>,
    },
    /// The agent key was revoked or its policy changed after the request
    /// authenticated ([`Gens`]): nothing was opened, counted or asked, and the
    /// request must be sent again (a revoked key then fails to authenticate).
    KeyChanged,
    /// The vault was locked after the request authenticated ([`Gens`]):
    /// nothing was opened, counted or asked.
    VaultLocked,
    /// An approval is open; hold the request until it is decided.
    Wait {
        view: PendingView,
        rx: watch::Receiver<Decision>,
        guard: WaiterGuard,
    },
}

/// Why a request woken by an approval may not use it: what it was checked
/// against changed while it waited, after the approval was given.
#[derive(Debug, PartialEq, Eq)]
pub enum Stale {
    /// The SSH target version the approval was for is not the target's live
    /// one (it changed, or the target was deleted) any more.
    Target,
    /// The agent key was revoked or its policy changed: a grant or one-shot
    /// found now was given against the new policy, not the one this request
    /// was checked with.
    Key,
    /// The vault was locked (and perhaps unlocked again) since the request
    /// was authenticated.
    Vault,
}

impl Stale {
    /// The refusal the agent gets for it.
    fn error(self) -> FerroError {
        match self {
            Stale::Target => FerroError::SshTargetSuperseded,
            Stale::Key => FerroError::AgentKeyChanged,
            Stale::Vault => FerroError::VaultLocked,
        }
    }
}

/// What an approval that was given gives a request that comes for it.
#[derive(Debug, PartialEq, Eq)]
pub enum Use<T> {
    /// Usable now: the decisions it rests on.
    Ready(T),
    /// Given, but "not before" a later time: the request is not run, and the
    /// approval is kept for it.
    NotYet {
        approval_id: String,
        runs_after: DateTime<Utc>,
    },
    /// There is none (or it is not usable): the request asks as one that
    /// arrives now.
    Missing,
}

/// The approval is not pending (decided, expired or cleared): 409.
#[derive(Debug, PartialEq, Eq)]
pub struct NotPending;

/// Why [`ApprovalStore::approve`] gave no grant.
#[derive(Debug, PartialEq, Eq)]
pub enum ApproveError {
    /// The approval is not pending, or is not one that gives a grant.
    NotPending,
    /// The grant is longer than the items allow; the approval stays open.
    TooLong { max: u32 },
}

/// Approvals and grants removed together (a key revoked or changed, the vault
/// locked), for the events that record them.
#[derive(Debug, Default)]
pub struct Cleared {
    pub pending: Vec<PendingView>,
    pub grants: Vec<GrantView>,
    /// Approvals that were approved for one operation and not used yet.
    pub approved: Vec<PendingView>,
    /// When they were removed, read under the store's lock: a grant whose
    /// minutes had run out by then had expired. `None`: nothing was.
    pub at: Option<DateTime<Utc>>,
}

/// What a sweep removed.
#[derive(Debug, Default)]
pub struct Swept {
    pub expired: Vec<PendingView>,
    /// Approved one-shots that nobody used before they ran out.
    pub approved: Vec<PendingView>,
    pub grants: Vec<GrantView>,
}

impl ApprovalStore {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A poisoned lock only means another thread panicked mid-update; the
        // maps are still structurally valid.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Decide what a request needs: a grant, a refusal, or a hold on an
    /// approval that is open (found, or newly created and counted against the
    /// limits). `now` is the clock.
    pub fn check(
        self: &Arc<Self>,
        ask: &AskFor<'_>,
        required: &Required,
        cfg: &ApprovalConfig,
        now: DateTime<Utc>,
        announce: Announce<'_>,
    ) -> FerroResult<Check> {
        let scope = Scope::Http(ask.origin.clone());
        self.check_scoped(
            &GrantAsk {
                key_id: ask.key_id,
                gens: ask.gens,
                key_name: ask.key_name,
                scope: &scope,
                method: ask.method,
                url: ask.url,
                request_id: ask.request_id,
                limits: ask.limits,
                ssh: None,
            },
            required,
            cfg,
            now,
            announce,
        )
    }

    /// The same for an **SSH command that a grant can cover** (a read rule
    /// held only because of its credentials): the grant covers this key and
    /// these credentials on this target with this profile ([`Scope::Ssh`]).
    /// The algorithm is [`check`](Self::check)'s, the same one, with another
    /// scope. A command that needs a one-shot approval goes to
    /// [`check_ssh_once`](Self::check_ssh_once) instead.
    pub fn check_ssh(
        self: &Arc<Self>,
        ask: &SshAsk<'_>,
        required: &Required,
        cfg: &ApprovalConfig,
        now: DateTime<Utc>,
        announce: Announce<'_>,
    ) -> FerroResult<Check> {
        let scope = ask.detail.scope();
        self.check_scoped(
            &GrantAsk {
                key_id: ask.key_id,
                gens: ask.gens,
                key_name: ask.key_name,
                scope: &scope,
                method: "",
                url: "",
                request_id: ask.request_id,
                limits: ask.limits,
                ssh: Some(ask.detail),
            },
            required,
            cfg,
            now,
            announce,
        )
    }

    /// The one algorithm behind [`check`](Self::check) and
    /// [`check_ssh`](Self::check_ssh): which items have a live grant in the
    /// scope, a recent denial, an open approval to reuse, or a new prompt.
    fn check_scoped(
        self: &Arc<Self>,
        ask: &GrantAsk<'_>,
        required: &Required,
        cfg: &ApprovalConfig,
        now: DateTime<Utc>,
        announce: Announce<'_>,
    ) -> FerroResult<Check> {
        let kind = match ask.scope {
            Scope::Http(_) => ApprovalKind::Forward,
            Scope::Ssh { .. } => ApprovalKind::SshExec,
        };
        let mut guard = self.lock();
        // Plain `&mut` so that the borrow checker sees the fields as disjoint.
        let inner: &mut Inner = &mut guard;

        // 0. A request whose key or vault was cleared since it authenticated
        // gets nothing either (see [`Gens`]): no grant, no prompt, no count.
        if let Some(stale) = inner.stale(ask.key_id, ask.gens) {
            return Ok(stale);
        }

        // 0. An SSH target version that is not the target's live one gets nothing: no grant,
        // no prompt, no count. Read under the lock that retiring takes, so
        // that a request holding an old snapshot either got in before (and
        // is cleared with the rest) or is turned away here.
        if let Scope::Ssh {
            target,
            target_version,
            ..
        } = ask.scope
        {
            if inner.is_stale(target, target_version) {
                return Ok(Check::Superseded);
            }
        }

        // Every item is known by its vault item: a grant covers an item, not
        // a name. One without an id cannot be covered or asked about.
        if let Some(item) = required
            .keys()
            .find(|item| !ask.limits.ids.contains_key(*item))
        {
            return Err(FerroError::Internal(format!(
                "no vault item id for credential {item}, which needs approval"
            )));
        }
        let id_of = |item: &str| ask.limits.ids.get(item).map_or("", String::as_str);

        // 1. Items without a live grant. None: the request may go on.
        let mut covered = Vec::new();
        let mut needed: Vec<&String> = Vec::new();
        for item in required.keys() {
            match inner.grant_for(ask.key_id, ask.scope, item, id_of(item), now) {
                Some(grant) => covered.push(grant.approved_by()),
                None => needed.push(item),
            }
        }
        if needed.is_empty() {
            return Ok(Check::Granted(distinct(covered)));
        }

        // 1b. A recent denial of any of them stands (before a grant that starts
        // later is looked at: the person said no).
        if needed
            .iter()
            .any(|item| inner.is_denied(ask.key_id, Some(ask.scope), item, now))
        {
            return Ok(Check::Denied);
        }

        // 2. A grant that was given "not before" a later time covers an item
        // from then on: until then the request is not run and nobody is asked
        // again (the approval was given). Several: the latest of their starts.
        if let Some((approval_id, runs_after)) = needed
            .iter()
            .filter_map(|item| inner.waiting_grant(ask.key_id, ask.scope, item, id_of(item), now))
            .max_by_key(|(_, start)| *start)
        {
            return Ok(Check::NotYet {
                approval_id,
                runs_after,
            });
        }

        // The longest grant covering these items, and what set it.
        let (max_minutes, max_item) = ask.limits.effective(
            needed.iter().map(|item| item.as_str()),
            cfg.max_grant_minutes,
        );

        // 3. An open approval for exactly this key, scope and item set (the
        // same vault items under the same names).
        let ids: BTreeMap<String, String> = needed
            .iter()
            .map(|item| ((*item).clone(), id_of(item).to_string()))
            .collect();
        let found = inner
            .pending
            .values_mut()
            .find(|p| {
                p.view.kind == kind
                    && p.fingerprint.is_none()
                    && p.view.key_id == ask.key_id
                    && p.scope.as_ref() == Some(ask.scope)
                    && p.view.expires > now
                    && p.view.items.len() == needed.len()
                    && p.view
                        .items
                        .iter()
                        .zip(&needed)
                        .all(|(n, item)| n.item == **item)
                    && p.item_ids == ids
            })
            .map(|p| {
                // A cap that came down since the prompt opened applies to it
                // too (never the other way round), and a session that came
                // in through another request is shown.
                if max_minutes < p.view.max_minutes {
                    p.view.max_minutes = max_minutes;
                    p.view.max_item = max_item.clone();
                }
                for via in &ask.limits.via {
                    if !p.view.via.contains(via) {
                        p.view.via.push(via.clone());
                    }
                }
                (p.view.clone(), p.tx.subscribe())
            });
        let (view, rx) = match found {
            Some((view, rx)) => (view, rx),
            None => {
                // 4. A new one, within the limits.
                if !inner.within_limits(ask.key_id, cfg, now) {
                    return Ok(Check::LimitReached);
                }
                let id = new_id()
                    .ok_or_else(|| FerroError::Internal("no random id for an approval".into()))?;
                let (link, link_digest) = LinkToken::generate().ok_or_else(|| {
                    FerroError::Internal("no random link token for an approval".into())
                })?;
                inner
                    .prompts
                    .entry(ask.key_id.to_string())
                    .or_default()
                    .push_back(now);
                let ttl = ChronoDuration::seconds(i64::try_from(cfg.pending_ttl_secs).unwrap_or(0));
                let (scheme, host, port) = match (ask.scope, ask.ssh) {
                    (Scope::Http(origin), _) => (
                        origin.scheme().to_string(),
                        origin.host_label(),
                        origin.port(),
                    ),
                    // An SSH command has no origin: `host` is the target.
                    (Scope::Ssh { target, .. }, ssh) => {
                        ("ssh".to_string(), target.clone(), ssh.map_or(0, |s| s.port))
                    }
                };
                let view = PendingView {
                    id: id.clone(),
                    kind,
                    key_id: ask.key_id.to_string(),
                    key_name: ask.key_name.to_string(),
                    items: needed
                        .iter()
                        .map(|item| ApprovalNeed {
                            item: (*item).clone(),
                            reasons: required[*item],
                        })
                        .collect(),
                    create: None,
                    rotate: None,
                    card: None,
                    ssh: ask.ssh.map(SshDetail::without_argv),
                    request: None,
                    method: truncate(ask.method, MAX_METHOD_CHARS),
                    scheme,
                    host,
                    port,
                    url: url_as_sent(ask.url),
                    request_id: truncate(ask.request_id, 64),
                    created: now,
                    expires: now + ttl,
                    max_minutes,
                    max_item,
                    max_item_label: None,
                    via: ask.limits.via.clone(),
                    not_before: None,
                };
                let (tx, rx) = watch::channel(Decision::Pending);
                inner.pending.insert(
                    id,
                    Pending {
                        view: view.clone(),
                        scope: Some(ask.scope.clone()),
                        fingerprint: None,
                        item_ids: ids,
                        link_digest,
                        tx,
                    },
                );
                // Announced under the lock the approval was inserted under.
                announce(&view, &link);
                (view, rx)
            }
        };
        Ok(self.hold(inner, ask.key_id, view, rx, cfg))
    }

    /// The same for a **create**: an approved operation that matches is used
    /// up (once), a recent denial of it stands, an open approval for the same
    /// operation is reused, and otherwise a new one is opened within the
    /// limits (the same per-key limits as forwards).
    pub fn check_create(
        self: &Arc<Self>,
        ask: &CreateAsk<'_>,
        cfg: &ApprovalConfig,
        now: DateTime<Utc>,
        announce: Announce<'_>,
    ) -> FerroResult<Check<ApprovedBy>> {
        let one = OneShot {
            key_id: ask.key_id,
            gens: ask.gens,
            key_name: ask.key_name,
            request_id: ask.request_id,
            fingerprint: ask.fingerprint,
            kind: ApprovalKind::Create,
            items: vec![ApprovalNeed {
                item: ask.detail.name.clone(),
                reasons: Reasons::default(),
            }],
            create: Some(ask.detail.clone()),
            rotate: None,
            card: None,
            ssh: None,
            request: None,
            target: None,
            max_item: None,
            max_item_label: None,
            via: Vec::new(),
        };
        self.check_one_shot(&one, cfg, now, announce)
    }

    /// The same for a **rotation** (starting it): the same one-shot approval,
    /// the same limits and the same denial cooldown.
    pub fn check_rotate(
        self: &Arc<Self>,
        ask: &RotateAsk<'_>,
        cfg: &ApprovalConfig,
        now: DateTime<Utc>,
        announce: Announce<'_>,
    ) -> FerroResult<Check<ApprovedBy>> {
        let one = OneShot {
            key_id: ask.key_id,
            gens: ask.gens,
            key_name: ask.key_name,
            request_id: ask.request_id,
            fingerprint: ask.fingerprint,
            kind: ApprovalKind::Rotate,
            items: vec![ApprovalNeed {
                item: ask.detail.name.clone(),
                reasons: Reasons::default(),
            }],
            create: None,
            rotate: Some(ask.detail.clone()),
            card: None,
            ssh: None,
            request: None,
            target: None,
            max_item: None,
            max_item_label: None,
            via: Vec::new(),
        };
        self.check_one_shot(&one, cfg, now, announce)
    }

    /// The same for **one forward request that uses a card**: the same
    /// one-shot approval, the same limits and the same denial cooldown. An
    /// approved request is used up by the first request that matches; no
    /// grant is ever made, and no existing grant is looked at.
    pub fn check_card_use(
        self: &Arc<Self>,
        ask: &CardAsk<'_>,
        cfg: &ApprovalConfig,
        now: DateTime<Utc>,
        announce: Announce<'_>,
    ) -> FerroResult<Check<ApprovedBy>> {
        let one = OneShot {
            key_id: ask.key_id,
            gens: ask.gens,
            key_name: ask.key_name,
            request_id: ask.request_id,
            fingerprint: ask.fingerprint,
            kind: ApprovalKind::CardUse,
            items: ask
                .detail
                .uses
                .keys()
                .map(|item| ApprovalNeed {
                    item: item.clone(),
                    reasons: Reasons {
                        every_use: true,
                        ..Reasons::default()
                    },
                })
                .collect(),
            create: None,
            rotate: None,
            card: Some(ask.detail.clone()),
            ssh: None,
            request: Some(ask.shown.clone()),
            target: Some((ask.method, ask.origin, ask.url)),
            max_item: None,
            max_item_label: None,
            via: Vec::new(),
        };
        self.check_one_shot(&one, cfg, now, announce)
    }

    /// The same for **one forward request that needs approval for every
    /// use** (an item whose cap is `0`, here or in a session's source): the
    /// same one-shot approval as a card, with the same limits and the same
    /// denial cooldown. No grant is made, and no existing grant is looked at.
    pub fn check_forward_once(
        self: &Arc<Self>,
        ask: &OnceAsk<'_>,
        cfg: &ApprovalConfig,
        now: DateTime<Utc>,
        announce: Announce<'_>,
    ) -> FerroResult<Check<ApprovedBy>> {
        let (_, max_item) = ask
            .limits
            .effective(ask.required.keys().map(String::as_str), ask.global_max);
        let one = OneShot {
            key_id: ask.key_id,
            gens: ask.gens,
            key_name: ask.key_name,
            request_id: ask.request_id,
            fingerprint: ask.fingerprint,
            kind: ApprovalKind::Forward,
            items: needs(ask.required),
            create: None,
            rotate: None,
            card: None,
            ssh: None,
            request: Some(ask.shown.clone()),
            target: Some((ask.method, ask.origin, ask.url)),
            max_item,
            max_item_label: None,
            via: ask.limits.via.clone(),
        };
        self.check_one_shot(&one, cfg, now, announce)
    }

    /// The same for **one SSH command that needs approval of that exact
    /// command**: a write rule, or a credential whose cap is `0`. The same
    /// one-shot approval as a card, with the same limits and the same denial
    /// cooldown. No grant is made, and no existing grant is looked at.
    pub fn check_ssh_once(
        self: &Arc<Self>,
        ask: &SshOnceAsk<'_>,
        cfg: &ApprovalConfig,
        now: DateTime<Utc>,
        announce: Announce<'_>,
    ) -> FerroResult<Check<ApprovedBy>> {
        // A credential is named as the reason every use needs approval only
        // when its own cap is `0`: a command that is a one-shot because of
        // its write rule, with credentials whose caps are above zero, has the
        // rule as its reason and no credential.
        let (cap, max_item) = ask
            .limits
            .effective(ask.cap_rows.iter().map(|(_, item)| *item), ask.global_max);
        let max_item = max_item.filter(|_| cap == 0);
        // The row that owns that cap, by its own label: the target's key and
        // a placeholder can be the same item, and the page must say which
        // one it means. Rows of one item have one cap, and `effective` takes
        // the first of them, so this is the same row.
        let max_item_label = max_item.as_deref().and_then(|name| {
            ask.cap_rows
                .iter()
                .find(|(_, item)| *item == name)
                .map(|(label, _)| (*label).to_string())
        });
        let one = OneShot {
            key_id: ask.key_id,
            gens: ask.gens,
            key_name: ask.key_name,
            request_id: ask.request_id,
            fingerprint: ask.fingerprint,
            kind: ApprovalKind::SshExec,
            items: ask.items.clone(),
            create: None,
            rotate: None,
            card: None,
            ssh: Some(ask.detail.clone()),
            request: None,
            target: None,
            max_item,
            max_item_label,
            via: Vec::new(),
        };
        self.check_one_shot(&one, cfg, now, announce)
    }

    fn check_one_shot(
        self: &Arc<Self>,
        ask: &OneShot<'_>,
        cfg: &ApprovalConfig,
        now: DateTime<Utc>,
        announce: Announce<'_>,
    ) -> FerroResult<Check<ApprovedBy>> {
        let mut guard = self.lock();
        let inner: &mut Inner = &mut guard;

        // 0. A key or vault cleared since the request authenticated, and a
        // stale SSH target version, get nothing (see `check_scoped`).
        if let Some(stale) = inner.stale(ask.key_id, ask.gens) {
            return Ok(stale);
        }
        if let Some(ssh) = &ask.ssh {
            if inner.is_stale(&ssh.target, &ssh.target_version) {
                return Ok(Check::Superseded);
            }
        }

        // 1. Approved already, and not used yet: used now, unless it was
        // approved for a later time: then the request waits for it.
        match inner.consume_create(ask.key_id, ask.fingerprint, now) {
            Use::Ready(by) => return Ok(Check::Granted(by)),
            Use::NotYet {
                approval_id,
                runs_after,
            } => {
                return Ok(Check::NotYet {
                    approval_id,
                    runs_after,
                })
            }
            Use::Missing => {}
        }
        // 2. A recent denial of this operation stands.
        let denial_item = create_denial_item(ask.fingerprint);
        if inner.is_denied(ask.key_id, None, &denial_item, now) {
            return Ok(Check::Denied);
        }
        // 3. An open approval for exactly this operation.
        let found = inner
            .pending
            .values()
            .find(|p| {
                p.view.kind == ask.kind
                    && p.view.key_id == ask.key_id
                    && p.fingerprint.as_deref() == Some(ask.fingerprint)
                    && p.view.expires > now
            })
            .map(|p| (p.view.clone(), p.tx.subscribe()));
        let (view, rx) = match found {
            Some((view, rx)) => (view, rx),
            None => {
                // 4. A new one, within the limits.
                if !inner.within_limits(ask.key_id, cfg, now) {
                    return Ok(Check::LimitReached);
                }
                let id = new_id()
                    .ok_or_else(|| FerroError::Internal("no random id for an approval".into()))?;
                let (link, link_digest) = LinkToken::generate().ok_or_else(|| {
                    FerroError::Internal("no random link token for an approval".into())
                })?;
                inner
                    .prompts
                    .entry(ask.key_id.to_string())
                    .or_default()
                    .push_back(now);
                let ttl = ChronoDuration::seconds(i64::try_from(cfg.pending_ttl_secs).unwrap_or(0));
                let view = PendingView {
                    id: id.clone(),
                    kind: ask.kind,
                    key_id: ask.key_id.to_string(),
                    key_name: ask.key_name.to_string(),
                    items: ask.items.clone(),
                    create: ask.create.clone(),
                    rotate: ask.rotate.clone(),
                    card: ask.card.clone(),
                    ssh: ask.ssh.clone(),
                    request: ask.request.clone(),
                    method: ask
                        .target
                        .map(|(m, _, _)| truncate(m, MAX_METHOD_CHARS))
                        .unwrap_or_default(),
                    scheme: ask
                        .target
                        .map(|(_, o, _)| o.scheme().to_string())
                        .unwrap_or_default(),
                    host: ask
                        .target
                        .map(|(_, o, _)| o.host_label())
                        .unwrap_or_default(),
                    port: ask.target.map(|(_, o, _)| o.port()).unwrap_or(0),
                    url: ask
                        .target
                        .map(|(_, _, u)| url_as_sent(u))
                        .unwrap_or_default(),
                    request_id: truncate(ask.request_id, 64),
                    created: now,
                    expires: now + ttl,
                    max_minutes: 0,
                    max_item: ask.max_item.clone(),
                    max_item_label: ask.max_item_label.clone(),
                    via: ask.via.clone(),
                    not_before: None,
                };
                // An SSH command has no origin: `host` is the target.
                let mut view = view;
                if let Some(ssh) = &ask.ssh {
                    view.scheme = "ssh".to_string();
                    view.host = ssh.target.clone();
                    view.port = ssh.port;
                }
                let (tx, rx) = watch::channel(Decision::Pending);
                inner.pending.insert(
                    id,
                    Pending {
                        view: view.clone(),
                        scope: None,
                        fingerprint: Some(ask.fingerprint.to_string()),
                        item_ids: BTreeMap::new(),
                        link_digest,
                        tx,
                    },
                );
                // Announced under the lock the approval was inserted under.
                announce(&view, &link);
                (view, rx)
            }
        };
        Ok(self.hold(inner, ask.key_id, view, rx, cfg))
    }

    /// Hold the request, unless the key already has too many held.
    fn hold<G>(
        self: &Arc<Self>,
        inner: &mut Inner,
        key_id: &str,
        view: PendingView,
        rx: watch::Receiver<Decision>,
        cfg: &ApprovalConfig,
    ) -> Check<G> {
        let held = inner.waiters.get(key_id).copied().unwrap_or(0);
        if held >= cfg.max_waiters_per_key {
            return Check::Pending { view };
        }
        *inner.waiters.entry(key_id.to_string()).or_default() += 1;
        Check::Wait {
            view,
            rx,
            guard: WaiterGuard {
                store: self.clone(),
                key_id: key_id.to_string(),
            },
        }
    }

    /// Use up the approved create that matches, if there is one (the tests'
    /// way to be the request that uses it; a woken request goes through
    /// [`consume_woken`](Self::consume_woken)).
    #[cfg(test)]
    pub fn consume_create(
        &self,
        key_id: &str,
        fingerprint: &str,
        now: DateTime<Utc>,
    ) -> Option<ApprovedBy> {
        match self.lock().consume_create(key_id, fingerprint, now) {
            Use::Ready(by) => Some(by),
            _ => None,
        }
    }

    /// The kind of an open approval, if `id` is one.
    #[cfg(test)]
    pub fn kind_of(&self, id: &str, now: DateTime<Utc>) -> Option<ApprovalKind> {
        self.lock()
            .pending
            .get(id)
            .filter(|p| p.view.expires > now)
            .map(|p| p.view.kind)
    }

    /// The grants that cover every one of `required` for the key in `scope`
    /// (taken together, under one lock): `Ok(None)` when an item has no live
    /// grant, and [`Stale`] when the key or the vault was cleared since `gens`
    /// was captured, or the scope is an SSH target version that is not the
    /// live one. All read under the same lock as the lookup, so a request
    /// woken by an approval is never let through by a grant given after a
    /// clear it did not see, and one whose approval a target change removed
    /// is told the target changed, not that the approval is still pending.
    ///
    /// `ids` names the vault item behind each of `required`: a grant covers
    /// that item under that name, and an item without an id is not covered.
    pub fn covering_grants(
        &self,
        key_id: &str,
        gens: Gens,
        scope: &Scope,
        (required, ids): (&Required, &BTreeMap<String, String>),
        now: DateTime<Utc>,
    ) -> Result<Use<Vec<ApprovedBy>>, Stale> {
        let inner = self.lock();
        inner.stale_on_wake(key_id, gens, scope.ssh_target())?;
        let mut by = Vec::new();
        let mut uncovered = Vec::new();
        for item in required.keys() {
            let found = ids
                .get(item)
                .and_then(|id| inner.grant_for(key_id, scope, item, id, now));
            match found {
                Some(grant) => by.push(grant.approved_by()),
                None => uncovered.push(item),
            }
        }
        if uncovered.is_empty() {
            return Ok(Use::Ready(distinct(by)));
        }
        // A live denial of an uncovered item comes first: it is missing, so
        // the caller's fallback tells the denial, not "come back later".
        if uncovered
            .iter()
            .any(|item| inner.is_denied(key_id, Some(scope), item, now))
        {
            return Ok(Use::Missing);
        }
        // An item whose grant starts later: the request waits for it. Only
        // the items that are not covered now count: a later grant for an
        // item that is covered already is of no use to this request.
        Ok(uncovered
            .into_iter()
            .filter_map(|item| {
                let id = ids.get(item)?;
                inner.waiting_grant(key_id, scope, item, id, now)
            })
            .max_by_key(|(_, start)| *start)
            .map_or(Use::Missing, |(approval_id, runs_after)| Use::NotYet {
                approval_id,
                runs_after,
            }))
    }

    /// [`covering_grants`](Self::covering_grants) without the stale-target
    /// answer (`None` for it too), for the tests that look at grants alone.
    #[cfg(test)]
    pub fn grants_covering(
        &self,
        key_id: &str,
        scope: &Scope,
        (required, ids): (&Required, &BTreeMap<String, String>),
        now: DateTime<Utc>,
    ) -> Option<Vec<ApprovedBy>> {
        let gens = self.generations(key_id);
        match self.covering_grants(key_id, gens, scope, (required, ids), now) {
            Ok(Use::Ready(by)) => Some(by),
            _ => None,
        }
    }

    /// [`consume_create`](Self::consume_create) for a request woken by the
    /// approval of an operation on `ssh` (the SSH target and version, `None`
    /// for another kind): the key's and the vault's generations and the
    /// target's live version are read under the same lock as the consumption,
    /// so a one-shot approved after a clear this request did not see is never
    /// used by it, and one that a target change removed is reported as
    /// [`Stale::Target`] and not as merely missing.
    pub fn consume_woken(
        &self,
        key_id: &str,
        gens: Gens,
        fingerprint: &str,
        ssh: Option<(&str, &str)>,
        now: DateTime<Utc>,
    ) -> Result<Use<ApprovedBy>, Stale> {
        let mut inner = self.lock();
        inner.stale_on_wake(key_id, gens, ssh)?;
        Ok(inner.consume_create(key_id, fingerprint, now))
    }

    /// [`approve_not_before`](Self::approve_not_before) with no "not before":
    /// the grant is live at once (the tests' way to approve).
    #[cfg(test)]
    pub fn approve(
        &self,
        id: &str,
        grant_id: String,
        minutes: u32,
        by: &Decider<'_>,
        now: DateTime<Utc>,
    ) -> Result<(PendingView, GrantView), ApproveError> {
        self.approve_not_before(id, grant_id, minutes, None, by, now)
    }

    /// Approve `id`: a grant of `minutes` for every item of the approval,
    /// which replaces any denial of them, and the held requests are woken.
    /// `grant_id` is a fresh id for the grant. With `not_before` (a time after
    /// `now`, already checked against the limits) the grant starts then: its
    /// minutes count from it, and until then a request it covers is not run.
    pub fn approve_not_before(
        &self,
        id: &str,
        grant_id: String,
        minutes: u32,
        not_before: Option<DateTime<Utc>>,
        by: &Decider<'_>,
        now: DateTime<Utc>,
    ) -> Result<(PendingView, GrantView), ApproveError> {
        let mut inner = self.lock();
        // Only a forward or SSH approval with a grant gives one: a create, a
        // card use, a forward for every use or an SSH one-shot is approved
        // with `approve_create`.
        let Entry::Occupied(slot) = inner.pending.entry(id.to_string()) else {
            return Err(ApproveError::NotPending);
        };
        let open = slot.get();
        let scope = match &open.scope {
            Some(scope)
                if open.view.expires > now
                    && matches!(
                        open.view.kind,
                        ApprovalKind::Forward | ApprovalKind::SshExec
                    )
                    && open.fingerprint.is_none() =>
            {
                scope.clone()
            }
            _ => return Err(ApproveError::NotPending),
        };
        // The length is the approver's choice, up to the most the items allow:
        // never silently cut, and refused while the approval stays open.
        let max = open.view.max_minutes;
        if minutes > max {
            return Err(ApproveError::TooLong { max });
        }
        let mut pending = slot.remove();
        // Its minutes count from the time it starts: "not before", else now.
        let not_before = not_before.filter(|nb| *nb > now);
        let start = not_before.unwrap_or(now);
        pending.view.not_before = not_before;
        let view = &pending.view;
        let grant = GrantView {
            id: grant_id,
            approval_id: view.id.clone(),
            key_id: view.key_id.clone(),
            key_name: view.key_name.clone(),
            items: view.items.iter().map(|n| n.item.clone()).collect(),
            item_ids: view
                .items
                .iter()
                .map(|n| pending.item_ids.get(&n.item).cloned().unwrap_or_default())
                .collect(),
            scheme: view.scheme.clone(),
            host: view.host.clone(),
            port: view.port,
            ssh: view.ssh.as_ref().map(SshDetail::without_argv),
            approver: truncate(by.approver, 128),
            created: now,
            expires: start + ChronoDuration::minutes(i64::from(minutes)),
            not_before,
        };
        inner.denials.retain(|d| {
            !(d.key_id == view.key_id && d.scope == pending.scope && grant.items.contains(&d.item))
        });
        inner.grants.insert(
            grant.id.clone(),
            Grant {
                covers: grant
                    .items
                    .iter()
                    .cloned()
                    .zip(grant.item_ids.iter().cloned())
                    .collect(),
                view: grant.clone(),
                scope,
                via: by.via.to_string(),
            },
        );
        let _ = pending.tx.send(Decision::Approved);
        Ok((pending.view, grant))
    }

    /// [`approve_create_not_before`](Self::approve_create_not_before) with no
    /// "not before" (the tests' way to approve one operation).
    #[cfg(test)]
    pub fn approve_create(
        &self,
        id: &str,
        ttl: Duration,
        by: &Decider<'_>,
        now: DateTime<Utc>,
    ) -> Result<PendingView, NotPending> {
        self.approve_create_not_before(id, ttl, None, by, now)
    }

    /// Approve the create, rotate, card-use, every-use forward or `ssh_exec`
    /// one-shot approval `id`: **one** operation, the one it was
    /// opened for, may now proceed. It replaces any denial of it, wakes the
    /// held requests, and is kept for `ttl` for a retry to use; the first
    /// request that matches uses it up. It never becomes a grant. With
    /// `not_before` (a time after `now`, already checked) it is not used
    /// before then, and `ttl` counts from it.
    pub fn approve_create_not_before(
        &self,
        id: &str,
        ttl: Duration,
        not_before: Option<DateTime<Utc>>,
        by: &Decider<'_>,
        now: DateTime<Utc>,
    ) -> Result<PendingView, NotPending> {
        let mut inner = self.lock();
        let Entry::Occupied(slot) = inner.pending.entry(id.to_string()) else {
            return Err(NotPending);
        };
        let open = slot.get();
        let fingerprint = match &open.fingerprint {
            Some(fingerprint)
                if open.view.expires > now
                    && matches!(
                        open.view.kind,
                        ApprovalKind::Create
                            | ApprovalKind::Rotate
                            | ApprovalKind::CardUse
                            | ApprovalKind::Forward
                            | ApprovalKind::SshExec
                    ) =>
            {
                fingerprint.clone()
            }
            _ => return Err(NotPending),
        };
        let mut pending = slot.remove();
        // Kept unused until "not before" and then as long as an approval
        // usually is.
        let not_before = not_before.filter(|nb| *nb > now);
        let start = not_before.unwrap_or(now);
        pending.view.not_before = not_before;
        let denial_item = create_denial_item(&fingerprint);
        inner
            .denials
            .retain(|d| !(d.key_id == pending.view.key_id && d.item == denial_item));
        inner.approved_creates.push(ApprovedCreate {
            key_id: pending.view.key_id.clone(),
            fingerprint,
            ssh: pending
                .view
                .ssh
                .as_ref()
                .map(|s| (s.target.clone(), s.target_version.clone())),
            view: PendingView {
                ssh: pending.view.ssh.as_ref().map(SshDetail::without_argv),
                request: None,
                ..pending.view.clone()
            },
            until: start + ChronoDuration::from_std(ttl).unwrap_or(ChronoDuration::zero()),
            by: ApprovedBy {
                approval_id: pending.view.id.clone(),
                grant_id: None,
                approver: truncate(by.approver, 128),
                via: by.via.to_string(),
                not_before,
            },
            not_before,
        });
        let _ = pending.tx.send(Decision::Approved);
        Ok(pending.view)
    }

    /// Deny `id`: its items are refused for the key and scope for `ttl`, and
    /// the held requests are woken.
    pub fn deny(
        &self,
        id: &str,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<PendingView, NotPending> {
        let mut inner = self.lock();
        let Entry::Occupied(slot) = inner.pending.entry(id.to_string()) else {
            return Err(NotPending);
        };
        if slot.get().view.expires <= now {
            return Err(NotPending);
        }
        let pending = slot.remove();
        let until = now + ChronoDuration::from_std(ttl).unwrap_or(ChronoDuration::zero());
        match &pending.fingerprint {
            // A create: the one operation is refused for a while.
            Some(fingerprint) => inner.denials.push(Denial {
                key_id: pending.view.key_id.clone(),
                item: create_denial_item(fingerprint),
                scope: None,
                until,
            }),
            None => {
                for need in &pending.view.items {
                    inner.denials.push(Denial {
                        key_id: pending.view.key_id.clone(),
                        item: need.item.clone(),
                        scope: pending.scope.clone(),
                        until,
                    });
                }
            }
        }
        let _ = pending.tx.send(Decision::Denied);
        Ok(pending.view)
    }

    /// End a live grant early.
    pub fn revoke_grant(&self, id: &str, now: DateTime<Utc>) -> Result<GrantView, NotPending> {
        let mut inner = self.lock();
        if !inner.grants.get(id).is_some_and(|g| g.view.expires > now) {
            return Err(NotPending);
        }
        inner.grants.remove(id).map(|g| g.view).ok_or(NotPending)
    }

    /// Open approvals (oldest first) and live grants (soonest to expire first).
    pub fn list(&self, now: DateTime<Utc>) -> (Vec<PendingView>, Vec<GrantView>) {
        let inner = self.lock();
        let mut pending: Vec<PendingView> = inner
            .pending
            .values()
            .filter(|p| p.view.expires > now)
            .map(|p| p.view.clone())
            .collect();
        pending.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        let mut grants: Vec<GrantView> = inner
            .grants
            .values()
            .filter(|g| g.view.expires > now)
            .map(|g| g.view.clone())
            .collect();
        grants.sort_by(|a, b| (a.expires, &a.id).cmp(&(b.expires, &b.id)));
        (pending, grants)
    }

    /// One open approval.
    pub fn get(&self, id: &str, now: DateTime<Utc>) -> Option<PendingView> {
        self.lock()
            .pending
            .get(id)
            .filter(|p| p.view.expires > now)
            .map(|p| p.view.clone())
    }

    /// The open approval `id`, if `token` is the token of its prompt's link.
    /// The page behind a notification link uses this and nothing else: an
    /// unknown id, an expired approval, a missing or a wrong token all give
    /// `None`, and nothing tells them apart. The token's SHA-384 digest is
    /// compared with the stored one in constant time, and the same work is
    /// done whether or not the id exists.
    pub fn get_with_link(&self, id: &str, token: &str, now: DateTime<Utc>) -> Option<PendingView> {
        use subtle::ConstantTimeEq;
        if !valid_link_token_shape(token) {
            return None;
        }
        let given = link_digest(token);
        let inner = self.lock();
        let found = inner.pending.get(id).filter(|p| p.view.expires > now);
        let stored = found.map_or([0u8; crate::digest::LEN], |p| p.link_digest);
        let same = bool::from(given.as_slice().ct_eq(stored.as_slice()));
        found.filter(|_| same).map(|p| p.view.clone())
    }

    /// Test hook: move every "not before" (and the end that counts from it)
    /// of the grants and approved one-shots `by` earlier, as if that much time
    /// had passed since they were approved. The tests that check what happens
    /// once the time has come use it instead of waiting for it.
    #[cfg(test)]
    pub fn rewind_not_before(&self, by: chrono::Duration) {
        let mut inner = self.lock();
        let back = |t: &mut Option<DateTime<Utc>>| *t = t.map(|t| t - by);
        for g in inner.grants.values_mut() {
            back(&mut g.view.not_before);
            g.view.expires -= by;
        }
        for a in &mut inner.approved_creates {
            back(&mut a.not_before);
            back(&mut a.by.not_before);
            back(&mut a.view.not_before);
            a.until -= by;
        }
    }

    /// How many approvals are open and how many grants are live (the metrics
    /// gauges).
    pub fn counts(&self, now: DateTime<Utc>) -> (usize, usize) {
        let inner = self.lock();
        (
            inner
                .pending
                .values()
                .filter(|p| p.view.expires > now)
                .count(),
            inner
                .grants
                .values()
                .filter(|g| g.view.expires > now)
                .count(),
        )
    }

    /// The key's and the vault's lifecycle now ([`Gens`]).
    pub fn generations(&self, key_id: &str) -> Gens {
        self.lock().gens(key_id)
    }

    /// Remove every approval, grant and denial of one key (SSH ones too), and
    /// count the clearing, in one step: a request that authenticated before it
    /// is refused by [`Check::KeyChanged`].
    pub fn clear_key(&self, key_id: &str) -> Cleared {
        let mut inner = self.lock();
        let gen = inner.key_gens.entry(key_id.to_string()).or_insert(0);
        *gen = gen.wrapping_add(1);
        Self::drain_locked(&mut inner, Decision::KeyChanged, |o| o.key_id == key_id)
    }

    /// Remove every approval, grant and denial of every key (SSH ones too),
    /// and count the clearing, in one step: a request that authenticated
    /// before it is refused by [`Check::VaultLocked`].
    pub fn clear_all(&self) -> Cleared {
        let mut inner = self.lock();
        inner.vault_gen = inner.vault_gen.wrapping_add(1);
        Self::drain_locked(&mut inner, Decision::VaultLocked, |_| true)
    }

    /// An SSH target was made, changed or deleted: `retired` is the version
    /// it no longer has (`None` for a new target), `current` the version it
    /// has now (`None` for a deleted one).
    ///
    /// All of it happens under one lock, so a request is either cleared with
    /// the rest or turned away by [`Check::Superseded`]:
    ///
    /// * `current` is recorded as the target's live version (`None`: the
    ///   target has none). A request for any other version of the target is
    ///   stale, however long it was delayed: it is compared with the live
    ///   version, not with a record of past ones.
    /// * `retired` is `Some(v)` and not `current`: every approval, grant,
    ///   denial and approved one-shot not yet used **of exactly that version
    ///   of that target** is removed (the held requests are woken with
    ///   [`Decision::Superseded`]). Entries of any other version stay.
    ///
    /// Callers settle one change at a time, in commit order
    /// (`TargetStore::mutation_order`).
    pub fn ssh_target_changed(
        &self,
        name: &str,
        retired: Option<&str>,
        current: Option<&str>,
    ) -> Cleared {
        let mut inner = self.lock();
        // The change is settled: the live version below is the answer again.
        inner.changing_targets.remove(name);
        match current {
            Some(version) => {
                inner
                    .live_targets
                    .insert(name.to_string(), version.to_string());
            }
            None => {
                inner.live_targets.remove(name);
            }
        }
        match retired.filter(|v| Some(*v) != current) {
            Some(version) => Self::drain_locked(&mut inner, Decision::Superseded, |o| {
                o.ssh == Some((name, version))
            }),
            None => Cleared::default(),
        }
    }

    /// Mark the SSH target `name` as being changed, before the target store
    /// is: until the mark is dropped (or the change is settled by
    /// [`ssh_target_changed`](Self::ssh_target_changed)) every check, wake-up
    /// and consumption for any version of the target is refused as
    /// [`Check::Superseded`] / [`Stale::Target`]. The target store publishes
    /// the new version before the settlement records it as live, and a
    /// request checked against the retired version in between would get
    /// through without it. A mutation that fails leaves the live version as
    /// it was: dropping the mark is all that happens then.
    ///
    /// Callers mark one change at a time (`TargetStore::mutation_order`).
    pub fn ssh_target_in_transition(self: &Arc<Self>, name: &str) -> TransitionMark {
        self.lock().changing_targets.insert(name.to_string());
        TransitionMark {
            store: self.clone(),
            name: name.to_string(),
        }
    }

    /// Record the version each SSH target has now, before any request is
    /// served (a target not recorded has no live version: every request for
    /// it is refused as [`Check::Superseded`]).
    pub fn register_targets<'a>(&self, targets: impl IntoIterator<Item = (&'a str, String)>) {
        let mut inner = self.lock();
        for (name, version) in targets {
            inner.live_targets.insert(name.to_string(), version);
        }
    }

    /// How many requests are held on an approval now, over all keys.
    #[cfg(test)]
    pub fn held_requests(&self) -> usize {
        self.lock().waiters.values().sum()
    }

    /// How many SSH targets have a live version on record.
    #[cfg(test)]
    pub fn live_target_count(&self) -> usize {
        self.lock().live_targets.len()
    }

    /// Remove what `pick` says is its owner's (waking the held requests with
    /// `wake`), under the lock the caller holds.
    fn drain_locked(
        inner: &mut Inner,
        wake: Decision,
        pick: impl Fn(&Owner<'_>) -> bool,
    ) -> Cleared {
        let ids: Vec<String> = inner
            .pending
            .iter()
            .filter(|(_, p)| {
                pick(&Owner {
                    key_id: &p.view.key_id,
                    ssh: p
                        .view
                        .ssh
                        .as_ref()
                        .map(|s| (s.target.as_str(), s.target_version.as_str())),
                })
            })
            .map(|(id, _)| id.clone())
            .collect();
        let mut cleared = Cleared {
            at: Some(Utc::now()),
            ..Cleared::default()
        };
        for id in ids {
            if let Some(p) = inner.pending.remove(&id) {
                let _ = p.tx.send(wake);
                cleared.pending.push(p.view);
            }
        }
        let grant_ids: Vec<String> = inner
            .grants
            .iter()
            .filter(|(_, g)| {
                pick(&Owner {
                    key_id: &g.view.key_id,
                    ssh: g.scope.ssh_target(),
                })
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in grant_ids {
            if let Some(g) = inner.grants.remove(&id) {
                cleared.grants.push(g.view);
            }
        }
        inner.denials.retain(|d| {
            !pick(&Owner {
                key_id: &d.key_id,
                ssh: d.scope.as_ref().and_then(Scope::ssh_target),
            })
        });
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut inner.approved_creates)
            .into_iter()
            .partition(|a| {
                pick(&Owner {
                    key_id: &a.key_id,
                    ssh: a.ssh.as_ref().map(|(t, v)| (t.as_str(), v.as_str())),
                })
            });
        inner.approved_creates = kept;
        cleared.approved = gone.into_iter().map(|a| a.view).collect();
        cleared
            .approved
            .sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        cleared
            .pending
            .sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        cleared.grants.sort_by(|a, b| a.id.cmp(&b.id));
        cleared
    }

    /// Remove what has expired: open approvals (their held requests are
    /// woken), grants, denials and old prompt records.
    pub fn sweep(&self, now: DateTime<Utc>) -> Swept {
        let mut inner = self.lock();
        let mut swept = Swept::default();
        let ids: Vec<String> = inner
            .pending
            .iter()
            .filter(|(_, p)| p.view.expires <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            if let Some(p) = inner.pending.remove(&id) {
                let _ = p.tx.send(Decision::Expired);
                swept.expired.push(p.view);
            }
        }
        let grant_ids: Vec<String> = inner
            .grants
            .iter()
            .filter(|(_, g)| g.view.expires <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in grant_ids {
            if let Some(g) = inner.grants.remove(&id) {
                swept.grants.push(g.view);
            }
        }
        inner.denials.retain(|d| d.until > now);
        // An approved one-shot that ran out unused is recorded as an expiry
        // (#136), as it is when it is cleared: every approval can be followed
        // to its end.
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut inner.approved_creates)
            .into_iter()
            .partition(|a| a.until <= now);
        inner.approved_creates = kept;
        swept.approved = gone.into_iter().map(|a| a.view).collect();
        swept
            .approved
            .sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        inner.prompts.retain(|_, q| {
            while q.front().is_some_and(|t| *t <= now - PROMPT_WINDOW) {
                q.pop_front();
            }
            !q.is_empty()
        });
        swept
            .expired
            .sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        swept.grants.sort_by(|a, b| a.id.cmp(&b.id));
        swept
    }

    /// The process is stopping: wake every held request, which answers
    /// `approval_pending` (the approval itself is not decided).
    pub fn shutdown(&self) {
        let _ = self.shutdown.send(true);
    }

    /// Note, once, that nobody will hear about an approval: the warning is
    /// due. An atomic flip only, so it may run under the store's lock; it
    /// never logs ([`log_due_warning`](Self::log_due_warning) does, after the
    /// lock is released).
    fn note_no_notifier_once(&self) {
        if !self.warned_no_notifier.swap(true, Ordering::Relaxed) {
            self.warn_due.store(true, Ordering::Relaxed);
        }
    }

    /// Log the warning [`note_no_notifier_once`](Self::note_no_notifier_once)
    /// made due, if one is. Called by the gates after every call into the
    /// store, never while its lock is held.
    fn log_due_warning(&self) {
        if self.warn_due.swap(false, Ordering::Relaxed) {
            tracing::warn!(
                "An approval is waiting but no notifier is configured: nobody is told. \
                 Decide in the admin UI (Approvals) or with the admin API, or set up a notifier \
                 (docs/notifications.md)."
            );
        }
    }
}

/// Whose an entry of the store is, for the places that clear entries.
struct Owner<'a> {
    key_id: &'a str,
    /// The SSH target and target version of an SSH entry.
    ssh: Option<(&'a str, &'a str)>,
}

impl Inner {
    /// The live grant that covers `item`, while the name is the vault item
    /// `item_id`, for the key in `scope`: when several do, the one that lasts
    /// longest (then the smaller id), so that the same request always names
    /// the same grant.
    fn grant_for(
        &self,
        key_id: &str,
        scope: &Scope,
        item: &str,
        item_id: &str,
        now: DateTime<Utc>,
    ) -> Option<&Grant> {
        self.grants
            .values()
            .filter(|g| {
                g.view.key_id == key_id
                    && g.scope == *scope
                    && g.view.expires > now
                    && g.view.not_before.is_none_or(|nb| nb <= now)
                    && g.covers.get(item).is_some_and(|id| id == item_id)
            })
            .max_by(|a, b| {
                (a.view.expires, std::cmp::Reverse(&a.view.id))
                    .cmp(&(b.view.expires, std::cmp::Reverse(&b.view.id)))
            })
    }

    /// The grant that covers `item` (the vault item `item_id`) for the key in
    /// `scope` but does not start until later ("not before"): its approval and
    /// its start. When several, the one that starts first.
    fn waiting_grant(
        &self,
        key_id: &str,
        scope: &Scope,
        item: &str,
        item_id: &str,
        now: DateTime<Utc>,
    ) -> Option<(String, DateTime<Utc>)> {
        self.grants
            .values()
            .filter(|g| {
                g.view.key_id == key_id
                    && g.scope == *scope
                    && g.view.expires > now
                    && g.covers.get(item).is_some_and(|id| id == item_id)
            })
            .filter_map(|g| {
                g.view
                    .not_before
                    .filter(|nb| *nb > now)
                    .map(|nb| (g.view.approval_id.clone(), nb))
            })
            .min_by(|a, b| (a.1, &a.0).cmp(&(b.1, &b.0)))
    }

    fn gens(&self, key_id: &str) -> Gens {
        Gens {
            key: self.key_gens.get(key_id).copied().unwrap_or(0),
            vault: self.vault_gen,
        }
    }

    /// `Some` refusal when the key or the vault was cleared after `gens` was
    /// captured: [`Check::VaultLocked`] or [`Check::KeyChanged`].
    fn stale<G>(&self, key_id: &str, gens: Gens) -> Option<Check<G>> {
        if self.vault_gen != gens.vault {
            Some(Check::VaultLocked)
        } else if self.key_gens.get(key_id).copied().unwrap_or(0) != gens.key {
            Some(Check::KeyChanged)
        } else {
            None
        }
    }

    /// What changed since a woken request was checked: the vault, the key, or
    /// the SSH target version (`ssh`), in that order.
    fn stale_on_wake(
        &self,
        key_id: &str,
        gens: Gens,
        ssh: Option<(&str, &str)>,
    ) -> Result<(), Stale> {
        match self.stale::<()>(key_id, gens) {
            Some(Check::VaultLocked) => return Err(Stale::Vault),
            Some(_) => return Err(Stale::Key),
            None => {}
        }
        match ssh {
            Some((target, version)) if self.is_stale(target, version) => Err(Stale::Target),
            _ => Ok(()),
        }
    }

    /// Is this version of the SSH target not the one it has now (it changed,
    /// or the target was deleted or is unknown, or it is being changed right
    /// now)?
    fn is_stale(&self, target: &str, version: &str) -> bool {
        self.changing_targets.contains(target)
            || self.live_targets.get(target).map(String::as_str) != Some(version)
    }

    fn is_denied(
        &self,
        key_id: &str,
        scope: Option<&Scope>,
        item: &str,
        now: DateTime<Utc>,
    ) -> bool {
        self.denials.iter().any(|d| {
            d.key_id == key_id && d.scope.as_ref() == scope && d.item == item && d.until > now
        })
    }

    /// May the key open one more approval? Not when it has too many open, or
    /// has caused too many prompts in the last hour (shared by both kinds).
    /// Does not record the prompt: the caller does that when it opens one.
    fn within_limits(&mut self, key_id: &str, cfg: &ApprovalConfig, now: DateTime<Utc>) -> bool {
        let open = self
            .pending
            .values()
            .filter(|p| p.view.key_id == key_id && p.view.expires > now)
            .count();
        if open >= cfg.max_pending_per_key {
            return false;
        }
        let prompts = self.prompts.entry(key_id.to_string()).or_default();
        while prompts.front().is_some_and(|t| *t <= now - PROMPT_WINDOW) {
            prompts.pop_front();
        }
        prompts.len() < cfg.max_requests_per_key_per_hour
    }

    /// Remove (and report) one live approved create of this key and
    /// operation.
    fn consume_create(
        &mut self,
        key_id: &str,
        fingerprint: &str,
        now: DateTime<Utc>,
    ) -> Use<ApprovedBy> {
        // An expired entry is never used: it is passed over here and left for
        // the sweep, which removes it and records its expiry.
        let Some(i) = self
            .approved_creates
            .iter()
            .position(|a| a.until > now && a.key_id == key_id && a.fingerprint == fingerprint)
        else {
            return Use::Missing;
        };
        // Approved for a later time: kept, and not used until then.
        if let Some(nb) = self.approved_creates[i].not_before.filter(|nb| *nb > now) {
            return Use::NotYet {
                approval_id: self.approved_creates[i].by.approval_id.clone(),
                runs_after: nb,
            };
        }
        Use::Ready(self.approved_creates.remove(i).by)
    }
}

/// The decisions of `by`, each once (two items can have one grant), in a
/// fixed order so that the same request always names them the same way.
fn distinct(mut by: Vec<ApprovedBy>) -> Vec<ApprovedBy> {
    by.sort_by(|a, b| (&a.approval_id, &a.grant_id).cmp(&(&b.approval_id, &b.grant_id)));
    by.dedup();
    by
}

/// The `item` of a create's denial record: the operation's fingerprint, marked
/// so that it can never equal a credential name.
fn create_denial_item(fingerprint: &str) -> String {
    format!("create:{fingerprint}")
}

// ── The gate ──────────────────────────────────────────────────────────────────

/// How a request that needed approval got through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateResult {
    /// Every item already had a live grant.
    GrantedByGrant,
    /// The request was held and approved while it waited.
    ApprovedWhileWaiting,
    /// The request used a payment card, and a human approved this exact
    /// request (it was held, or retried after the approval). Used up.
    CardUse,
    /// An item of the request needs approval for every use, and a human
    /// approved this exact request (it was held, or retried after the
    /// approval). Used up.
    OneShot,
}

impl GateResult {
    /// The value of the `approval` detail on a `forward` event and of the
    /// `result` label of `ferrowarden_forward_approval_total`.
    pub fn as_str(self) -> &'static str {
        match self {
            GateResult::GrantedByGrant => "granted_by_grant",
            GateResult::ApprovedWhileWaiting => "approved_while_waiting",
            GateResult::CardUse => "card_use",
            GateResult::OneShot => "one_shot",
        }
    }
}

/// A forward request that got through the gate: how, and on whose decisions.
#[derive(Debug)]
pub struct Passed {
    pub result: GateResult,
    pub by: Vec<ApprovedBy>,
}

/// What the approval gate did for one forward request, for its `forward`
/// event: how the request got through it (`None`: it did not, or it did not
/// run), and whether the request used a payment card (so the gate was a
/// card's).
#[derive(Debug, Default)]
pub struct GateTrace {
    pub passed: Option<GateResult>,
    /// The decisions it got through on: set together with `passed`.
    pub by: Vec<ApprovedBy>,
    pub card: bool,
    /// The gate refused because the vault was locked after the request
    /// authenticated ([`Check::VaultLocked`]): the handler answers `503` and
    /// does not lock (or unlock) the vault itself.
    pub vault_changed: bool,
    /// The items the request's sessions inherit approval from (names).
    pub session_items: Vec<String>,
    /// The items the request's new sessions inherit approval from (names).
    pub capture_items: Vec<String>,
    /// How many redaction rules (`ferrowarden_redact`) applied to the answer:
    /// a number, never a rule.
    pub redact_rules: usize,
    /// The request was about to go out with a credential or a session in it:
    /// its event goes in the audit journal, whatever the target answered.
    pub credential_sent: bool,
}

/// The `approval` detail of a `forward` event that was stopped by the gate, or
/// `None` for an error that is not the gate's.
pub fn refusal_result(error: &FerroError) -> Option<&'static str> {
    match error {
        FerroError::ApprovalPending { .. } => Some("pending"),
        FerroError::ApprovalDenied => Some("denied"),
        FerroError::ApprovalLimitReached => Some("limit_reached"),
        _ => None,
    }
}

enum Waited {
    Decision(Decision),
    Timeout,
    Shutdown,
    /// The client of the held request went away (middleware::run_to_end).
    ClientGone,
}

async fn wait_for_decision(
    mut rx: watch::Receiver<Decision>,
    mut shutdown: watch::Receiver<bool>,
    wait: Duration,
) -> Waited {
    tokio::select! {
        // Polled in the order written. A client that went away comes first:
        // a request nobody waits for is not sent, even when its approval came
        // in the same instant (the approval stays, for the retry). Then a
        // decision that is ready together with the timeout (or the shutdown)
        // wins, so that an approval given in the last instant of the wait is
        // used and not answered `pending`.
        biased;
        () = crate::middleware::run_to_end::client_gone() => Waited::ClientGone,
        // `Err`: the approval was dropped without a decision.
        r = rx.wait_for(|d| *d != Decision::Pending) => {
            Waited::Decision(r.map_or(Decision::Expired, |d| *d))
        }
        _ = shutdown.wait_for(|s| *s) => Waited::Shutdown,
        _ = tokio::time::sleep(wait) => Waited::Timeout,
    }
}

/// The approval gate of `POST /v1/forward`. Runs after every other check and
/// before any value is fetched or any connection is opened.
///
/// `required` is the set of items of the request that need approval (never
/// empty here). Returns how the request got through and on which decisions
/// ([`Passed`]), or the refusal: `approval_denied`, `approval_pending` (with the id to approve) or
/// `approval_limit_reached`. No lock is held while the request waits.
pub async fn gate(
    state: &Arc<AppState>,
    agent: &AgentKey,
    ctx: &RequestContext,
    method: &str,
    url: &str,
    origin: &Origin,
    (required, limits): (&Required, &Limits),
) -> FerroResult<Passed> {
    let ask = AskFor {
        key_id: &agent.id,
        gens: agent.gens,
        key_name: &agent.name,
        origin,
        method,
        url,
        request_id: &ctx.request_id,
        limits,
    };
    let opened = |view: &PendingView, token: &LinkToken| announce(state, ctx, view, token);
    let run = || {
        checked(state, || {
            state
                .approvals
                .check(&ask, required, &state.config.approval, Utc::now(), &opened)
        })
    };
    gate_grant(
        state,
        agent,
        &Scope::Http(origin.clone()),
        (required, &limits.ids),
        run,
    )
    .await
}

/// Run a call into the approval store, then log what it made due. The store
/// calls the announcement under its lock, where nothing may log: the warning
/// that nobody is told is only noted there, and written here, after the lock
/// is released.
fn checked<T>(state: &AppState, call: impl FnOnce() -> T) -> T {
    let out = call();
    state.approvals.log_due_warning();
    out
}

/// What a check that does not hold the request answers: the decision that
/// lets it through, or the refusal. An approval opened (or found) that the
/// request is not held on is answered `approval_pending` with its id.
fn settle<G>(check: Check<G>, tz: Tz) -> FerroResult<G> {
    match check {
        Check::Granted(by) => Ok(by),
        Check::Denied => Err(FerroError::ApprovalDenied),
        Check::LimitReached => Err(FerroError::ApprovalLimitReached),
        Check::Superseded => Err(FerroError::SshTargetSuperseded),
        Check::KeyChanged => Err(FerroError::AgentKeyChanged),
        Check::VaultLocked => Err(FerroError::VaultLocked),
        Check::NotYet {
            approval_id,
            runs_after,
        } => Err(not_yet(approval_id, runs_after, tz)),
        Check::Pending { view, .. } | Check::Wait { view, .. } => {
            Err(FerroError::ApprovalPending {
                id: view.id,
                runs_after: None,
            })
        }
    }
}

/// The answer for a request whose approval was given "not before" a later
/// time: `approval_pending` with `runs_after`, in the configured zone.
fn not_yet(approval_id: String, runs_after: DateTime<Utc>, tz: Tz) -> FerroError {
    FerroError::ApprovalPending {
        id: approval_id,
        runs_after: Some(crate::windows::in_zone(tz, runs_after)),
    }
}

/// What happens after the store has decided for a request a grant can cover:
/// the grant, the refusal, or the hold and the re-check once approved. Shared
/// by [`gate`] (a forward) and [`gate_ssh`] (an SSH command), which differ
/// only in the [`Scope`].
///
/// `run` asks the store. It is called again, without waiting, whenever the
/// approval the request held on is gone and the request was not told why
/// (it expired, or the grant it was approved with was revoked or ran out
/// before the request used it): the request is then asked like one that
/// arrives now, and gets the answer the check gives, never the id of an
/// approval that no longer exists.
async fn gate_grant(
    state: &Arc<AppState>,
    agent: &AgentKey,
    scope: &Scope,
    required: (&Required, &BTreeMap<String, String>),
    run: impl Fn() -> FerroResult<Check>,
) -> FerroResult<Passed> {
    let cfg = &state.config.approval;
    let store = &state.approvals;
    let tz = cfg.zone();
    let granted = |by| Passed {
        result: GateResult::GrantedByGrant,
        by,
    };
    // The prompt of a new approval went out inside the check, under the
    // store's lock ([`Announce`]).
    let (view, rx, guard) = match run()? {
        Check::Wait {
            view, rx, guard, ..
        } => (view, rx, guard),
        other => return settle(other, tz).map(granted),
    };
    let waited = wait_for_decision(
        rx,
        store.shutdown.subscribe(),
        Duration::from_secs(cfg.wait_secs),
    )
    .await;
    drop(guard);
    match waited {
        Waited::Decision(Decision::Approved) => {
            // Re-check: the grant may have been revoked, or cleared by a key
            // change, in the instant since it was made. The target version
            // being stale is read under the same lock: retirement removes the
            // grant, and then the answer is that the target changed, not that
            // the approval is pending.
            match store.covering_grants(&agent.id, agent.gens, scope, required, Utc::now()) {
                Ok(Use::Ready(by)) => Ok(Passed {
                    result: GateResult::ApprovedWhileWaiting,
                    by,
                }),
                // Approved for a later time: the request is released now and
                // told when to come back.
                Ok(Use::NotYet {
                    approval_id,
                    runs_after,
                }) => Err(not_yet(approval_id, runs_after, tz)),
                // The grant is gone again (revoked, or it ran out): the
                // approval it came from is used up, so the request asks anew.
                Ok(Use::Missing) => settle(run()?, tz).map(granted),
                Err(stale) => Err(stale.error()),
            }
        }
        Waited::Decision(Decision::Denied) => Err(FerroError::ApprovalDenied),
        // Cleared under the held request: its approval is gone, so no id is
        // offered to approve.
        Waited::Decision(Decision::Superseded) => Err(FerroError::SshTargetSuperseded),
        Waited::Decision(Decision::KeyChanged) => Err(FerroError::AgentKeyChanged),
        Waited::Decision(Decision::VaultLocked) => Err(FerroError::VaultLocked),
        // Ran out and removed: asked again, as a request that arrives now.
        Waited::Decision(Decision::Expired) => settle(run()?, tz).map(granted),
        // The wait ended with the approval undecided: the agent retries the
        // same request, on the same approval, if it is still open; if it was
        // removed meanwhile the request is asked again.
        Waited::Decision(Decision::Pending) | Waited::Timeout => {
            if store.get(&view.id, Utc::now()).is_some() {
                Err(FerroError::ApprovalPending {
                    id: view.id,
                    runs_after: None,
                })
            } else {
                settle(run()?, tz).map(granted)
            }
        }
        // The process is stopping: nothing is asked again (no prompt, no
        // lock, no vault call). An approval that is still open keeps its id;
        // otherwise the request is told to retry once Ferrowarden is back.
        Waited::Shutdown => still_open_or_shutting_down(store, view.id),
        Waited::ClientGone => Err(client_left(view.id)),
    }
}

/// The answer of a request whose wait ended because the process is stopping:
/// `approval_pending` with the id while the approval is open, otherwise a
/// retryable [`FerroError::ShuttingDown`] without an approval id.
/// A held request whose client went away: it ends here, before anything is
/// fetched or sent, and its approval stays for the agent's retry (open, or
/// approved in the same instant: then the retry finds the grant or the
/// approved one-shot). The answer is `approval_pending`, as for a wait that
/// ran out; nobody reads it but the event.
fn client_left(id: String) -> FerroError {
    FerroError::ApprovalPending {
        id,
        runs_after: None,
    }
}

fn still_open_or_shutting_down<T>(store: &ApprovalStore, id: String) -> FerroResult<T> {
    if store.get(&id, Utc::now()).is_some() {
        Err(FerroError::ApprovalPending {
            id,
            runs_after: None,
        })
    } else {
        Err(FerroError::ShuttingDown)
    }
}

/// The approval gate of `POST /v1/credentials`. Runs after every other check
/// and **before anything is generated or written**: the request is held, and
/// only a human's approval of exactly this operation lets it go on.
///
/// Returns the decision when the operation was approved (and the approval
/// is used up), or the refusal: `approval_denied`, `approval_pending` (with the
/// id to approve) or `approval_limit_reached`. No lock is held while the
/// request waits.
///
/// `prerequisites` re-checks what makes the create impossible (the name is
/// taken, the collection is not the one the fingerprint was made for): it
/// runs under the lock before the first check, and again whenever this
/// request is asked anew (it lost its approval to an identical one, or the
/// approval expired), and its error is the answer: the winner may have
/// created the credential already and a new approval could never be used. The returned
/// guard is the lock that serializes creates and rotations, held from the
/// moment the approval is used up, so that the loser's re-check sees what the
/// winner wrote.
pub async fn gate_create<PF>(
    state: &Arc<AppState>,
    agent: &AgentKey,
    ctx: &RequestContext,
    fingerprint: &str,
    detail: &CreateDetail,
    prerequisites: impl Fn() -> PF,
) -> FerroResult<(ApprovedBy, OneAtATime)>
where
    PF: std::future::Future<Output = FerroResult<()>>,
{
    let ask = CreateAsk {
        key_id: &agent.id,
        gens: agent.gens,
        key_name: &agent.name,
        request_id: &ctx.request_id,
        fingerprint,
        detail,
    };
    let opened = |view: &PendingView, token: &LinkToken| announce(state, ctx, view, token);
    let run = || {
        checked(state, || {
            state
                .approvals
                .check_create(&ask, &state.config.approval, Utc::now(), &opened)
        })
    };
    gate_one_shot(
        state,
        agent,
        fingerprint,
        None,
        || state.create_lock.clone().lock_owned(),
        prerequisites,
        run,
    )
    .await
}

/// The approval gate of `POST /v1/credentials/{name}/rotate`: the same as
/// [`gate_create`], for starting a rotation. Runs before anything is
/// generated or written. Committing and aborting do not come here: the
/// approval of the start covered the rotation.
///
/// `prerequisites` and the returned guard are those of [`gate_create`]; here
/// the prerequisite is that no rotation of the item is pending.
pub async fn gate_rotate<PF>(
    state: &Arc<AppState>,
    agent: &AgentKey,
    ctx: &RequestContext,
    fingerprint: &str,
    detail: &RotateDetail,
    prerequisites: impl Fn() -> PF,
) -> FerroResult<(ApprovedBy, OneAtATime)>
where
    PF: std::future::Future<Output = FerroResult<()>>,
{
    let ask = RotateAsk {
        key_id: &agent.id,
        gens: agent.gens,
        key_name: &agent.name,
        request_id: &ctx.request_id,
        fingerprint,
        detail,
    };
    let opened = |view: &PendingView, token: &LinkToken| announce(state, ctx, view, token);
    let run = || {
        checked(state, || {
            state
                .approvals
                .check_rotate(&ask, &state.config.approval, Utc::now(), &opened)
        })
    };
    gate_one_shot(
        state,
        agent,
        fingerprint,
        None,
        || state.create_lock.clone().lock_owned(),
        prerequisites,
        run,
    )
    .await
}

/// The approval gate of a forward request that uses a payment card. Runs
/// after every other check and **before any value is fetched or any
/// connection is opened**: the request is held, and only a human's approval of
/// exactly this request lets it go on. No grant is made or consulted: the
/// approval is used up by the request it was given for.
///
/// Returns the decision when the request was approved (and the approval is
/// used up), or the refusal: `approval_denied`, `approval_pending` (with the id to
/// approve) or `approval_limit_reached`. No lock is held while the request
/// waits.
pub async fn gate_card_use(
    state: &Arc<AppState>,
    agent: &AgentKey,
    ctx: &RequestContext,
    request: &CardRequest<'_>,
) -> FerroResult<ApprovedBy> {
    let fingerprint = request.fingerprint;
    let ask = CardAsk {
        key_id: &agent.id,
        gens: agent.gens,
        key_name: &agent.name,
        request_id: &ctx.request_id,
        fingerprint,
        origin: request.origin,
        method: request.method,
        url: request.url,
        detail: request.detail,
        shown: request.shown,
    };
    let opened = |view: &PendingView, token: &LinkToken| announce(state, ctx, view, token);
    let run = || {
        checked(state, || {
            state
                .approvals
                .check_card_use(&ask, &state.config.approval, Utc::now(), &opened)
        })
    };
    gate_reopening(state, agent, fingerprint, None, run).await
}

/// The approval gate of a forward request with an item that needs approval
/// for every use (`ferrowarden_approval_max_minutes` of `0`, on the item or on
/// a session's source). Runs after every other check and **before any value is
/// fetched or any connection is opened**, like [`gate_card_use`]: the request
/// is held, and only a human's approval of exactly this request lets it go on.
/// No grant is made or consulted: the approval is used up by the request it
/// was given for.
pub async fn gate_forward_once(
    state: &Arc<AppState>,
    agent: &AgentKey,
    ctx: &RequestContext,
    request: &OnceRequest<'_>,
) -> FerroResult<ApprovedBy> {
    let ask = OnceAsk {
        key_id: &agent.id,
        gens: agent.gens,
        key_name: &agent.name,
        request_id: &ctx.request_id,
        fingerprint: request.fingerprint,
        origin: request.origin,
        method: request.method,
        url: request.url,
        required: request.required,
        limits: request.limits,
        global_max: state.config.approval.max_grant_minutes,
        shown: request.shown,
    };
    let opened = |view: &PendingView, token: &LinkToken| announce(state, ctx, view, token);
    let run = || {
        checked(state, || {
            state
                .approvals
                .check_forward_once(&ask, &state.config.approval, Utc::now(), &opened)
        })
    };
    gate_reopening(state, agent, request.fingerprint, None, run).await
}

/// The SSH command a gate decides on.
pub struct SshGateRequest<'a> {
    /// What the human decides on. Its `argv` is present exactly when the
    /// approval is a one-shot ([`SshGateRequest::one_shot`]).
    pub detail: &'a SshDetail,
    /// Identifies this one request (`ssh::approval::fingerprint`).
    pub fingerprint: &'a str,
    /// The credentials that need approval, with the reasons.
    pub required: &'a Required,
    /// Every credential of the request, each as `(label, item)`: the label
    /// is how it is named (`item`, or `item:username` for a placeholder with
    /// a selector), the item is the vault item's name, which is what the
    /// reasons and the caps are keyed by. The one-shot lists them all.
    pub credentials: &'a [(String, String)],
    pub limits: &'a Limits,
}

/// Does an SSH command need the approval of exactly this request (used up by
/// it, never a grant)? A write rule does, and so does a credential whose cap
/// is `0` (every use needs approval). The one place that decides the shape:
/// the handler builds the prompt by it and [`gate_ssh`] gates by it.
pub fn ssh_one_shot(
    write_rule: bool,
    required: &Required,
    limits: &Limits,
    global_max: u32,
) -> bool {
    write_rule || limits.every_use(required, global_max)
}

/// The approval gate of `POST /v1/ssh/exec`. Runs after every other check and
/// **before anything is fetched or any connection is opened**, like [`gate`]
/// and [`gate_card_use`]: the request is held, and only a person's approval
/// lets it go on.
///
/// Two shapes (see the module comment): a write rule or a credential that
/// needs approval for every use is a one-shot, approved for exactly this
/// request and used up by it; any other request gets a grant for this key,
/// these credentials, this target and this profile. Returns how the request
/// got through and on which decision, or the refusal: `approval_denied`,
/// `approval_pending` (with the id to approve) or `approval_limit_reached`.
/// No lock is held while the request waits.
pub async fn gate_ssh(
    state: &Arc<AppState>,
    agent: &AgentKey,
    ctx: &RequestContext,
    request: &SshGateRequest<'_>,
) -> FerroResult<Passed> {
    let cfg = &state.config.approval;
    let global = cfg.max_grant_minutes;
    if ssh_one_shot(
        request.detail.write_rule,
        request.required,
        request.limits,
        global,
    ) {
        // Listed by label, with the reasons of the item behind it: a
        // placeholder `registry:username` is `registry`'s approval.
        let items = request
            .credentials
            .iter()
            .map(|(label, item)| ApprovalNeed {
                item: label.clone(),
                reasons: request.required.get(item).copied().unwrap_or_default(),
            })
            .collect();
        let ask = SshOnceAsk {
            key_id: &agent.id,
            gens: agent.gens,
            key_name: &agent.name,
            request_id: &ctx.request_id,
            fingerprint: request.fingerprint,
            detail: request.detail,
            items,
            // Only the credentials that need approval: a cap decides for
            // those, and a free credential's cap (`0` or not) decides nothing.
            cap_rows: request
                .credentials
                .iter()
                .map(|(label, item)| (label.as_str(), item.as_str()))
                .filter(|(_, item)| request.required.contains_key(*item))
                .collect(),
            limits: request.limits,
            global_max: global,
        };
        let opened = |view: &PendingView, token: &LinkToken| announce(state, ctx, view, token);
        let run = || {
            checked(state, || {
                state
                    .approvals
                    .check_ssh_once(&ask, cfg, Utc::now(), &opened)
            })
        };
        let ssh = Some((
            request.detail.target.as_str(),
            request.detail.target_version.as_str(),
        ));
        let by = gate_reopening(state, agent, request.fingerprint, ssh, run).await?;
        return Ok(Passed {
            result: GateResult::OneShot,
            by: vec![by],
        });
    }
    let ask = SshAsk {
        key_id: &agent.id,
        gens: agent.gens,
        key_name: &agent.name,
        request_id: &ctx.request_id,
        detail: request.detail,
        limits: request.limits,
    };
    let opened = |view: &PendingView, token: &LinkToken| announce(state, ctx, view, token);
    let run = || {
        checked(state, || {
            state
                .approvals
                .check_ssh(&ask, request.required, cfg, Utc::now(), &opened)
        })
    };
    gate_grant(
        state,
        agent,
        &request.detail.scope(),
        (request.required, &request.limits.ids),
        run,
    )
    .await
}

/// Keeps the answer of a prerequisite, and notes in `found` that it was the
/// vault being locked. A [`FerroError::VaultLocked`] that comes out of a gate
/// is the gate's own (the vault was locked and unlocked since the request
/// authenticated, so nothing is relocked) unless a prerequisite raised it:
/// that one found the backend locked, and the caller says so
/// (`AppState::set_locked`) like any other request does.
pub fn note_lock_found<T>(found: &AtomicBool, result: FerroResult<T>) -> FerroResult<T> {
    if matches!(result, Err(FerroError::VaultLocked)) {
        found.store(true, Ordering::SeqCst);
    }
    result
}

/// The lock that serializes the creation of credentials and the starting of
/// rotations, held by a request from the moment its approval is used up
/// ([`gate_create`], [`gate_rotate`]).
pub type OneAtATime = tokio::sync::OwnedMutexGuard<()>;

/// [`gate_one_shot`] for the kinds that need nothing of the request when
/// their approval is lost to an identical one: they are asked again.
async fn gate_reopening(
    state: &Arc<AppState>,
    agent: &AgentKey,
    fingerprint: &str,
    ssh: Option<(&str, &str)>,
    run: impl Fn() -> FerroResult<Check<ApprovedBy>>,
) -> FerroResult<ApprovedBy> {
    gate_one_shot(
        state,
        agent,
        fingerprint,
        ssh,
        || std::future::ready(()),
        || std::future::ready(Ok(())),
        run,
    )
    .await
    .map(|(by, ())| by)
}

/// What happens for a one-shot operation: `run` asks the store (and opens the
/// approval, announced under the store's lock), and the request is held until
/// it is decided.
///
/// `run` is called again, without waiting, when the approval the request held
/// on is gone and the request was not told why, so that it is asked like any
/// other request and never answered with the id of an approval that no longer
/// exists:
///
/// * it was woken by an approval that another request (an identical retry)
///   used up first, after `prerequisites` was checked: that is for an
///   operation that can no longer be done once the winner did it (a create
///   whose name is taken, a rotation already started), and its error is then
///   the answer. The others pass `|| Ok(())`;
/// * it expired, or was removed without a decision.
///
/// The answer is what the check gives: a new approval within the limits,
/// announced as usual (`approval_pending` with the **new** id),
/// `approval_limit_reached`, `approval_denied`. An approval that is still
/// open when the wait ends keeps its id.
///
/// `hold` takes the lock the operation runs under, before the approval is
/// used up: the loser of two identical requests then runs its prerequisites
/// after the winner has finished. Its guard is returned with the decision.
async fn gate_one_shot<H, HF, PF>(
    state: &Arc<AppState>,
    agent: &AgentKey,
    fingerprint: &str,
    // The SSH target and version of an `ssh_exec` one-shot.
    ssh: Option<(&str, &str)>,
    hold: impl Fn() -> HF,
    prerequisites: impl Fn() -> PF,
    run: impl Fn() -> FerroResult<Check<ApprovedBy>>,
) -> FerroResult<(ApprovedBy, H)>
where
    HF: std::future::Future<Output = H>,
    PF: std::future::Future<Output = FerroResult<()>>,
{
    let cfg = &state.config.approval;
    let store = &state.approvals;
    let tz = cfg.zone();
    // The request asks again (it holds no lock yet). The caller's lock is
    // taken before the check, so an approved operation is used up only by
    // a request that holds it: a request that loses the race finds the
    // winner's work done when it checks the prerequisites.
    let again = || async {
        let held = hold().await;
        // The operation may have been done meanwhile by a request that used
        // the approval: then that is the answer, not a new approval that
        // could never be used.
        prerequisites().await?;
        let by = settle(run()?, tz)?;
        FerroResult::Ok((by, held))
    };
    // The prompt of a new approval went out inside the check, under the
    // store's lock ([`Announce`]). The caller's lock is held for the check
    // only: never while the request waits for a person. What makes the
    // operation impossible is checked under it first, so that a request that
    // cannot be done opens no prompt (the name may have been taken since the
    // handler looked).
    let held = hold().await;
    prerequisites().await?;
    let (view, rx, guard) = match run()? {
        Check::Wait {
            view, rx, guard, ..
        } => {
            drop(held);
            (view, rx, guard)
        }
        other => {
            let by = settle(other, tz)?;
            return Ok((by, held));
        }
    };
    let waited = wait_for_decision(
        rx,
        store.shutdown.subscribe(),
        Duration::from_secs(cfg.wait_secs),
    )
    .await;
    drop(guard);
    match waited {
        Waited::Decision(Decision::Approved) => {
            // The approval is for one operation: whoever gets to it first
            // uses it up. If the key was changed in the instant since, this
            // one asks again. An SSH one-shot whose target version stopped
            // being the live one meanwhile (the retirement removed the
            // approval) is told so, read under the same lock as the
            // consumption.
            let held = hold().await;
            match store.consume_woken(&agent.id, agent.gens, fingerprint, ssh, Utc::now()) {
                Ok(Use::Ready(by)) => Ok((by, held)),
                // Approved for a later time: the request is released now and
                // told when to come back; the approval is kept for it.
                Ok(Use::NotYet {
                    approval_id,
                    runs_after,
                }) => Err(not_yet(approval_id, runs_after, tz)),
                // Another request (an identical one) used it up first, and
                // nothing is stale: if the operation cannot be done any more
                // that is the answer, otherwise this one is asked again, as
                // a request that arrives now.
                Ok(Use::Missing) => {
                    prerequisites().await?;
                    settle(run()?, tz).map(|by| (by, held))
                }
                Err(stale) => Err(stale.error()),
            }
        }
        Waited::Decision(Decision::Denied) => Err(FerroError::ApprovalDenied),
        Waited::Decision(Decision::Superseded) => Err(FerroError::SshTargetSuperseded),
        Waited::Decision(Decision::KeyChanged) => Err(FerroError::AgentKeyChanged),
        Waited::Decision(Decision::VaultLocked) => Err(FerroError::VaultLocked),
        Waited::Decision(Decision::Expired) => again().await,
        Waited::Decision(Decision::Pending) | Waited::Timeout => {
            if store.get(&view.id, Utc::now()).is_some() {
                Err(FerroError::ApprovalPending {
                    id: view.id,
                    runs_after: None,
                })
            } else {
                again().await
            }
        }
        // The process is stopping: see `gate_grant`.
        Waited::Shutdown => still_open_or_shutting_down(store, view.id),
        Waited::ClientGone => Err(client_left(view.id)),
    }
}

/// A new approval was opened: record `approval_requested` and, once, warn when
/// nobody will be told. The notifier turns the event into the prompt; it gets
/// the link, which carries the approval's own token, in a copy of the event
/// that no sink, buffer or metric ever sees ([`EventLog::emit_with_link`]).
///
/// Runs under the approval store's lock, so it never logs: the warning is
/// only noted as due, and the gate logs it once the store call returns
/// ([`checked`]).
fn announce(state: &AppState, ctx: &RequestContext, view: &PendingView, token: &LinkToken) {
    if !state.notify.snapshot().enabled() {
        state.approvals.note_no_notifier_once();
    }
    let link = state.config.ui.approval_link(&view.id, token.as_str());
    let event = requested_event(ctx, view);
    // The journal's record, like every sink's, is without the link. A note
    // never logs, so it may be made under the lock.
    state.journal.note(&event);
    state.events.emit_with_link(event, link);
}

// ── Events ────────────────────────────────────────────────────────────────────

/// The `reasons` of an approval event: item -> why it needs approval. Listed
/// in order while the object stays within `budget` bytes of JSON; the second
/// value is how many items were left out. The names are the agent's or the
/// operator's and can be long (128 characters of four bytes each is 512
/// bytes, and an item can be named in both `credentials` and here), so the
/// count alone does not bound the event.
fn reasons_within(items: &[ApprovalNeed], budget: usize) -> (Value, usize) {
    // `{` and `}`, then each entry and the comma before all but the first.
    let mut used = 2;
    let mut shown = serde_json::Map::new();
    for n in items {
        let names = json!(n.reasons.names());
        // `"name":[...]`: the name as JSON, the colon, the array.
        let len = Value::String(n.item.clone()).to_string().len()
            + 1
            + names.to_string().len()
            + usize::from(!shown.is_empty());
        if used + len > budget {
            break;
        }
        used += len;
        shown.insert(n.item.clone(), names);
    }
    let omitted = items.len() - shown.len();
    (Value::Object(shown), omitted)
}

/// `event` with the `reasons` of `items`, bounded by what is left of one UDP
/// datagram once the rest of the event and the syslog envelope are counted
/// ([`EVENT_RESERVE`]), and `reasons_omitted` (a count) when any were left
/// out. Last, after every other member is set, so that the rest is counted.
fn with_reasons(event: SecurityEvent, items: &[ApprovalNeed]) -> SecurityEvent {
    let so_far = serde_json::to_string(&event).map_or(usize::MAX, |s| s.len());
    let budget = MAX_UDP_DATAGRAM.saturating_sub(so_far.saturating_add(EVENT_RESERVE));
    let (reasons, omitted) = reasons_within(items, budget);
    let event = event.detail("reasons", reasons);
    if omitted > 0 {
        event.detail("reasons_omitted", omitted)
    } else {
        event
    }
}

/// `approval_requested`: key, items and why, method, host, path (no query),
/// approval id and expiry. Never a value, and never the link: the link carries
/// the approval's token, and only the notifier's copy of the event has it
/// ([`announce`]).
pub fn requested_event(ctx: &RequestContext, v: &PendingView) -> SecurityEvent {
    let mut event = SecurityEvent::new(Action::ApprovalRequested)
        .request(ctx)
        .key_named(&v.key_id, &v.key_name)
        .credentials(v.item_names())
        .detail("kind", v.kind.as_str())
        .detail("approval_id", v.id.as_str())
        .detail("expires_at", rfc3339(v.expires));
    // An SSH command: the target, which rule (its place and program, never
    // its text, which can hold a literal argument), the profile, and whether
    // approving covers this one command. Never the argv, the host or the user.
    if let Some(ssh) = &v.ssh {
        let mut event = event
            .detail_str("target", crate::ssh::targets::name_for_event(&ssh.target))
            .detail("rule_index", ssh.rule_index)
            .detail_str("rule_program", &ssh.program)
            .detail("write_rule", ssh.write_rule)
            .detail("max_minutes", v.max_minutes)
            .detail("one_shot", v.is_one_shot());
        // A file to write: said so, and nothing of it (the path and the
        // template are for the approver's page).
        if ssh.write_file.is_some() {
            event = event.detail("write_file", true);
        }
        if let Some(profile) = &ssh.profile {
            event = event.detail_str("profile", profile);
        }
        if let Some(item) = &v.max_item {
            event = event.detail_str("max_minutes_credential", item);
        }
        return with_reasons(event, &v.items);
    }
    event = match (&v.create, &v.rotate, &v.card) {
        // A create asks about what will be made: no request to a target.
        (Some(create), _, _) => event.detail("create", create.to_json()),
        (None, Some(rotate), _) => event.detail("rotate", rotate.to_json()),
        // A card use: the card items and which of their values, the target's
        // host and path (no query). Names only: never a value or a digit.
        (None, None, Some(card)) => event
            .method(&v.method)
            .detail("card_use", card.to_json())
            .detail("host", v.host.as_str())
            .detail("path", v.path()),
        (None, None, None) => {
            let mut event = event
                .method(&v.method)
                .url(&v.url)
                .detail("host", v.host.as_str())
                .detail("path", v.path())
                .detail("max_minutes", v.max_minutes)
                .detail("one_shot", v.is_one_shot());
            if let Some(item) = &v.max_item {
                event = event.detail_str("max_minutes_credential", item);
            }
            if !v.via.is_empty() {
                event = event.detail(
                    "sessions",
                    Value::Array(v.via.iter().map(SessionVia::to_json).collect()),
                );
            }
            with_reasons(event, &v.items)
        }
    };
    event
}

/// `approval_expired`, with the cause: `timeout`, `key_revoke`,
/// `key_policy_change`, `vault_lock`, `ssh_target_change` or
/// `ssh_target_delete`.
pub fn expired_event(v: &PendingView, cause: &'static str) -> SecurityEvent {
    SecurityEvent::new(Action::ApprovalExpired)
        .key_named(&v.key_id, &v.key_name)
        .credentials(v.item_names())
        .detail("kind", v.kind.as_str())
        .detail("approval_id", v.id.as_str())
        .detail("host", v.host.as_str())
        .detail("cause", cause)
}

// ── Lifecycle ─────────────────────────────────────────────────────────────────

/// Why approvals were cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearCause {
    KeyRevoke,
    KeyPolicyChange,
    VaultLock,
    /// An SSH target was changed (its version is not the one approved).
    SshTargetChange,
    /// An SSH target was deleted.
    SshTargetDelete,
}

impl ClearCause {
    pub fn as_str(self) -> &'static str {
        match self {
            ClearCause::KeyRevoke => "key_revoke",
            ClearCause::KeyPolicyChange => "key_policy_change",
            ClearCause::VaultLock => "vault_lock",
            ClearCause::SshTargetChange => "ssh_target_change",
            ClearCause::SshTargetDelete => "ssh_target_delete",
        }
    }
}

fn grant_event(action: Action, g: &GrantView) -> SecurityEvent {
    SecurityEvent::new(action)
        .key_named(&g.key_id, &g.key_name)
        .credentials(&g.items)
        .detail("item_ids", g.item_ids.clone())
        .detail("grant_id", g.id.as_str())
        .detail("approval_id", g.approval_id.as_str())
        .detail("host", g.host.as_str())
}

/// What ended a grant that a clear removed: the clear, unless its minutes
/// had run out before and the sweep had not come by yet.
fn cleared_grant_event(
    g: &GrantView,
    cause: ClearCause,
    removed: Option<DateTime<Utc>>,
) -> SecurityEvent {
    if removed.is_some_and(|at| g.expires <= at) {
        return grant_event(Action::GrantExpired, g);
    }
    grant_event(Action::GrantRevoked, g).detail("cause", cause.as_str())
}

fn record_cleared(state: &AppState, cleared: Cleared, cause: ClearCause) {
    for v in &cleared.pending {
        state.emit_noted(expired_event(v, cause.as_str()));
    }
    // An approved one-shot nobody used: its removal is recorded like a
    // pending approval's, so that every approval can be followed to its end.
    for v in &cleared.approved {
        state.emit_noted(expired_event(v, cause.as_str()));
    }
    for g in &cleared.grants {
        state.emit_noted(cleared_grant_event(g, cause, cleared.at));
    }
}

/// Remove every approval and grant of a key (revoked, or its policy changed)
/// and record each.
pub fn clear_key(state: &AppState, key_id: &str, cause: ClearCause) {
    record_cleared(state, state.approvals.clear_key(key_id), cause);
}

/// An SSH target was made, changed or deleted: `retired` is the version it no
/// longer has, `current` the one it has now ([`ApprovalStore::ssh_target_changed`]).
/// The retired version's approvals and grants (of every key, and only that
/// version's) are removed and each is recorded with `cause`; a grant's `host`
/// detail is the target's name. `current` becomes the target's live version:
/// a request for any other version is refused, however long it was delayed.
pub fn ssh_target_changed(
    state: &AppState,
    name: &str,
    retired: Option<&str>,
    current: Option<&str>,
    cause: ClearCause,
) {
    let cleared = state.approvals.ssh_target_changed(name, retired, current);
    record_cleared(state, cleared, cause);
}

/// Remove every approval and grant of every key (the vault was locked) and
/// record each.
pub fn clear_all(state: &AppState, cause: ClearCause) {
    record_cleared(state, state.approvals.clear_all(), cause);
}

/// Remove what has expired and record it (`approval_expired` with cause
/// `timeout`, `grant_expired`).
pub fn sweep_once(state: &AppState, now: DateTime<Utc>) {
    let swept = state.approvals.sweep(now);
    for v in swept.expired.iter().chain(&swept.approved) {
        state.emit_noted(expired_event(v, "timeout"));
    }
    for g in &swept.grants {
        state.emit_noted(grant_event(Action::GrantExpired, g));
    }
}

/// Start the periodic sweep. Expired entries are already treated as absent
/// when looked up; the sweep frees them, wakes held requests and records the
/// expiry.
pub fn spawn_sweeper(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
        ticker.tick().await; // fires immediately; there is nothing to sweep yet
        loop {
            ticker.tick().await;
            sweep_once(&state, Utc::now());
        }
    });
}

#[cfg(test)]
mod tests;
