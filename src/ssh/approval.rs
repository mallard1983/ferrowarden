//! Whether a matched SSH request would be held for a person's approval
//! (docs/design/ssh-v0.5.0.md, "Rules and profiles" and "Approvals"),
//! issue #19.
//!
//! The **decision** is a pure function of what the rule says (read or
//! write), what the agent key's policy says about each credential the request
//! uses, and whether each credential's vault item carries
//! `ferrowarden_approval`. `POST /v1/ssh/exec` records it in the request's
//! event and, when it says the request needs approval, holds the request at
//! the approval gate ([`crate::approvals::gate_ssh`], kind `ssh_exec`) before
//! anything else. A request that passes the gate (or needed none) is run; a
//! one-shot approval is used up by the request that passes the gate with it,
//! whatever the run then does (a grant is not).
//!
//! This module also makes what the gate needs of a request: the
//! [`SshDetail`] a human decides on ([`detail`]) and the fingerprint of a
//! one-shot approval ([`fingerprint`]).
//!
//! A request that matches a rule with `bind_file` (issue #99) is a one-shot
//! bound to the **latest recorded plan** of that file ([`super::plans`]): the
//! plan's SHA-384 is part of the fingerprint, and the approver sees the plan's
//! hash and output ([`PlanShown`]). A new plan has another hash, so it is
//! another fingerprint and asks again.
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

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use super::plans::PlanRecord;
use super::rules::{Kind, RuleMatch};
use super::targets::Target;
use crate::approvals::{
    needs, required_items, ApprovalNeed, PlanShown, ShownArgv, ShownText, SshDetail, WriteFileShown,
};
use crate::error::FerroResult;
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
/// says; the map alone is read, no value is fetched. `cards` are the card
/// items of stdin and of the profile: each needs approval on **every use**
/// (the reason `every_use`), whatever else is said about it, as for a forward.
pub fn decide(
    kind: Kind,
    policy: &KeyPolicy,
    vault_field: &BTreeMap<String, bool>,
    cards: &BTreeSet<String>,
) -> Decision {
    let mut required = required_items(policy, vault_field);
    for item in cards {
        required.entry(item.clone()).or_default().every_use = true;
    }
    Decision {
        write_rule: kind == Kind::Write,
        needs: needs(&required),
    }
}

/// What the human decides on for a matched request.
///
/// `argv` is shown for a **one-shot** only: it approves exactly this command,
/// so the person has to see it. A grant covers any command the read rule
/// matches, so it shows the rule and not one argv (see [`SshDetail`] for where
/// the argv may and may not appear). `rule` names the program as the **rule**
/// writes it, never `argv[0]` as sent. `plan` is the plan a `bind_file` rule's
/// request is bound to, shown with the argv and on the same surfaces: for a
/// one-shot only, as `stdin` is.
pub fn detail(
    target: &Target,
    rule: &RuleMatch,
    argv: &[String],
    stdin: Option<&str>,
    one_shot: bool,
    plan: Option<&PlanRecord>,
) -> SshDetail {
    SshDetail {
        target: target.name.clone(),
        target_version: target.version(),
        host: target.host.clone(),
        port: target.port,
        user: target.user.clone(),
        rule_index: rule.index,
        rule: rule.allow.clone(),
        write_rule: rule.kind == Kind::Write,
        program: rule.program.clone(),
        profile: rule.profile.clone(),
        arg_count: argv.len().saturating_sub(1),
        stdin_bytes: stdin.map_or(0, str::len),
        argv: one_shot.then(|| ShownArgv::new(argv)),
        stdin: stdin
            .filter(|text| one_shot && !text.is_empty())
            .map(ShownText::new),
        plan: plan
            .zip(rule.bind_file.as_deref())
            .filter(|_| one_shot)
            .map(|(record, path)| PlanShown {
                path: path.to_string(),
                sha384: crate::digest::hex(&record.sha384),
                made_by: record.target.clone(),
                made_with: record.made_with.clone(),
                made_at: record.made_at,
                output: record.output.clone(),
            }),
        write_file: None,
    }
}

/// What the fingerprint of a one-shot approval is made of, in a fixed order.
#[derive(Serialize)]
struct Canonical<'a> {
    /// Keeps this fingerprint apart from every other kind's.
    kind: &'static str,
    key: &'a str,
    target: &'a str,
    target_version: &'a str,
    rule: usize,
    profile: Option<&'a str>,
    argv: &'a [String],
    stdin: Option<&'a str>,
    /// The timeout the command would run with, in seconds: the default
    /// applied, so that leaving it out is the same as asking for the default.
    timeout_secs: u64,
    /// Sorted names of every credential of the request.
    credentials: &'a [String],
    /// Name -> vault item id: an item replaced under the same name is not the
    /// one a person approved.
    items: &'a BTreeMap<String, String>,
    /// The SHA-384 (lower-case hex) of the plan a `bind_file` rule's request
    /// is bound to: a new plan is not the one a person approved. Left out of
    /// the fingerprint when there is none, so that every other request keeps
    /// the fingerprint it had.
    #[serde(skip_serializing_if = "Option::is_none")]
    bind_file_sha384: Option<&'a str>,
}

/// The request a one-shot approval is for, as the agent sent it.
pub struct FingerprintOf<'a> {
    /// The agent key's id.
    pub key: &'a str,
    pub target: &'a str,
    /// [`Target::version`].
    pub target_version: &'a str,
    /// The place of the matching rule.
    pub rule: usize,
    pub profile: Option<&'a str>,
    pub argv: &'a [String],
    /// The stdin template as sent (placeholders unreplaced), if any.
    pub stdin: Option<&'a str>,
    /// The effective, validated timeout in seconds (the default when the
    /// request left it out): a command approved to run for 120 seconds is not
    /// the same command asked to run for an hour.
    pub timeout_secs: u64,
    /// Every credential name of the request; sorted here.
    pub credentials: &'a [String],
    /// Name -> vault item id, for every credential of the request.
    pub items: &'a BTreeMap<String, String>,
    /// The hash of the recorded plan the request is bound to, in lower-case
    /// hex: set for a rule with `bind_file`, `None` otherwise.
    pub bind_file_sha384: Option<&'a str>,
}

/// The fingerprint (SHA-384, hex) of a one-shot SSH approval: the key, the
/// target and its version, the rule, the profile, the argv and stdin exactly as
/// sent, the effective timeout, the credentials and, for a rule with
/// `bind_file`, the hash of the plan. Any change to one of them (a target that
/// was changed has another version, a new plan another hash) gives another
/// fingerprint, so an approval covers only the command, and the plan, the
/// person saw. It holds the argv's text and is
/// never shown, logged or recorded: a hash only.
pub fn fingerprint(of: &FingerprintOf<'_>) -> FerroResult<String> {
    let mut credentials = of.credentials.to_vec();
    credentials.sort();
    credentials.dedup();
    crate::card_use::digest_of(&Canonical {
        kind: "ssh_exec",
        key: of.key,
        target: of.target,
        target_version: of.target_version,
        rule: of.rule,
        profile: of.profile,
        argv: of.argv,
        stdin: of.stdin,
        timeout_secs: of.timeout_secs,
        credentials: &credentials,
        items: of.items,
        bind_file_sha384: of.bind_file_sha384,
    })
}

/// What the human decides on for a write-file request (issue #18): the
/// target, the path and who gets the file, and the whole template as sent, never
/// cut: an approver reads all of what they approve. It is a one-shot always. `rule_index` is 0,
/// `rule` empty and `program` `write-file`: no rule matched, and none is
/// consulted. `credentials` are the names the template uses.
pub fn file_detail(
    target: &Target,
    path: &str,
    group: Option<&str>,
    template: &str,
    credentials: &[String],
) -> SshDetail {
    SshDetail {
        target: target.name.clone(),
        target_version: target.version(),
        host: target.host.clone(),
        port: target.port,
        user: target.user.clone(),
        rule_index: 0,
        rule: String::new(),
        write_rule: true,
        program: "write-file".to_string(),
        profile: None,
        arg_count: 0,
        stdin_bytes: 0,
        argv: None,
        plan: None,
        stdin: None,
        write_file: Some(WriteFileShown {
            path: path.to_string(),
            mode: file_mode(group),
            group: group.map(str::to_string),
            template: template.to_string(),
            template_bytes: template.len(),
            credentials: credentials.to_vec(),
        }),
    }
}

/// The mode a written file has: `0600`, or `0640` when it has a group.
pub fn file_mode(group: Option<&str>) -> &'static str {
    if group.is_some() {
        "0640"
    } else {
        "0600"
    }
}

/// The request a one-shot write-file approval is for, as the agent sent it.
pub struct FileFingerprintOf<'a> {
    /// The agent key's id.
    pub key: &'a str,
    pub target: &'a str,
    /// [`Target::version`].
    pub target_version: &'a str,
    pub path: &'a str,
    pub group: Option<&'a str>,
    /// SHA-384 of the template as sent, in lower-case hex.
    pub template_sha384: &'a str,
    /// Every credential name of the request; sorted here.
    pub credentials: &'a [String],
    /// Name -> vault item id, for every credential of the request.
    pub items: &'a BTreeMap<String, String>,
}

#[derive(Serialize)]
struct CanonicalFile<'a> {
    /// Keeps this fingerprint apart from every other kind's.
    kind: &'static str,
    key: &'a str,
    target: &'a str,
    target_version: &'a str,
    path: &'a str,
    group: Option<&'a str>,
    template_sha384: &'a str,
    credentials: &'a [String],
    items: &'a BTreeMap<String, String>,
}

/// The fingerprint (SHA-384, hex) of a one-shot write-file approval: the key,
/// the target and its version, the path, the group, the hash of the template
/// and the credentials with the items behind them. Another path, group,
/// template, target version or item is another fingerprint, so an approval
/// covers only the file the person saw. It is a hash, never shown or logged.
pub fn file_fingerprint(of: &FileFingerprintOf<'_>) -> FerroResult<String> {
    let mut credentials = of.credentials.to_vec();
    credentials.sort();
    credentials.dedup();
    crate::card_use::digest_of(&CanonicalFile {
        kind: "ssh_write_file",
        key: of.key,
        target: of.target,
        target_version: of.target_version,
        path: of.path,
        group: of.group,
        template_sha384: of.template_sha384,
        credentials: &credentials,
        items: of.items,
    })
}

#[cfg(test)]
mod tests;
