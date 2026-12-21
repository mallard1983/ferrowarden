//! Building the request of a run from what the handler has settled
//! (docs/design/ssh-v0.5.0.md, "Rules and profiles" and "Getting secrets to
//! the far side"), issue #17.
//!
//! By the time a request is built, the rule has matched, the plan (if the
//! rule has one) is bound, the approval gate has been passed and every value
//! is fetched. This module only puts those together as the
//! [`ExecRequest`] that [`super::exec::run_guarded`] sends, and says which values the
//! output is scrubbed of. It makes no connection and reads nothing from the
//! vault, so it is tested without either.
//!
//! * `env` is the profile's `env` with each `{{vault:...}}` placeholder
//!   replaced (the same replacement as stdin), then the literals of
//!   `pin_env.set`. `pin_env.unset` puts nothing on the wire: the wrapper
//!   clears its environment and sets only its own variables and the
//!   request's (docs/ferrowarden-exec.md, step 14), so a variable that is
//!   not sent is not there.
//! * `reads` is a read rule's own paths, or the profile's `cwd` when the rule
//!   names none, on a target whose key is a read key. A target with a write
//!   key lists none, whatever the rule says: a read rule on a write target is
//!   held for approval like a write and is not confined by what it reads. A
//!   write rule on a read key is refused here, before any connection: a read
//!   target's run has nothing to be checked against.
//! * `bind_file` carries the SHA-384 of the plan record the request was bound
//!   to **before** the gate, never one looked up again afterwards: a plan
//!   recorded while the request was held must not take the place of the one
//!   the person approved.

use zeroize::Zeroizing;

use super::exec::{scrub_forms, ExecRequest};
use super::frame::{BindFile, EnvVar, Prepare, SHA384_LEN};
use super::profiles::ExecProfile;
use super::rules::{Kind, Rule};
use crate::error::FerroError;
use crate::proxy::placeholder::{self, Collected};
use crate::proxy::substitute::{substitute_str, Budget, ResolvedValues, SessionValues};
use crate::vault::ssh_key::KeyClass;

/// What a run is made of, once the request has been checked and approved.
pub struct RunInputs<'a> {
    /// The command, as the agent sent it.
    pub argv: Vec<Vec<u8>>,
    /// Stdin with its placeholders replaced, and the values that went into it
    /// ([`super::exec::substitute_stdin`]).
    pub stdin: super::exec::Stdin,
    /// The rule the command matched.
    pub rule: &'a Rule,
    /// The rule's profile, if it names one.
    pub profile: Option<&'a ExecProfile>,
    /// Whether the target's key is a read key or a write key: the side of the
    /// read/write split the wrapper confines the run by.
    pub class: KeyClass,
    /// Every value the request's placeholders resolved to.
    pub values: &'a ResolvedValues,
    /// The SHA-384 of the plan record the request was bound to, for a rule
    /// with `bind_file`.
    pub plan_sha384: Option<[u8; SHA384_LEN]>,
    /// The private key of the profile's `git_key` item.
    pub git_key: Option<Zeroizing<Vec<u8>>>,
    /// What is left of the run's substitution budget after stdin
    /// ([`super::exec::run_budget`]): the environment's values are taken from
    /// it, before they are allocated.
    pub budget: &'a mut Budget,
}

/// The request to send, and every value of it that the output is scrubbed of:
/// those of stdin and those substituted into the environment, in the forms
/// [`super::exec::secrets_of`] takes. (The git key is added to them by
/// [`super::exec::run_guarded`].) The values of `pin_env.set` are literals an
/// operator wrote, not secrets.
pub fn build(inputs: RunInputs<'_>) -> Result<(ExecRequest, Vec<Zeroizing<String>>), FerroError> {
    let RunInputs {
        argv,
        stdin: (stdin, mut scrub),
        rule,
        profile,
        class,
        values,
        plan_sha384,
        git_key,
        budget,
    } = inputs;

    let mut env = Vec::new();
    if let Some(profile) = profile {
        for (name, template) in profile.env() {
            let mut used = Collected::default();
            placeholder::collect(template, &mut used)?;
            // A placeholder with no value would go to the program as the
            // text of the placeholder: the caller must have resolved them all.
            if let Some(missing) = used.vault.iter().find(|p| !values.contains_key(*p)) {
                return Err(FerroError::CredentialNotFound(missing.label()));
            }
            for p in &used.vault {
                scrub_forms(&values[p], &mut scrub);
            }
            let mut value = substitute_str(template, values, &SessionValues::new(), budget)?;
            // Moved, not copied: the bytes stay in the one buffer that is wiped.
            env.push(EnvVar {
                name: name.clone().into_bytes(),
                value: Zeroizing::new(std::mem::take(&mut *value).into_bytes()),
            });
        }
        env.extend(
            profile
                .pin_env_set()
                .iter()
                .map(|(name, value)| EnvVar::new(name.as_bytes(), value.as_bytes())),
        );
    }
    // The same value reached by two variables is scrubbed once. (Compared in
    // place: a set of copies would leave values unwiped.)
    let mut unique: Vec<Zeroizing<String>> = Vec::with_capacity(scrub.len());
    for value in scrub {
        if !unique.iter().any(|u| u.as_str() == value.as_str()) {
            unique.push(value);
        }
    }
    let scrub = unique;

    let cwd = profile.and_then(ExecProfile::cwd);
    let reads = match (class, rule.kind, &rule.reads) {
        (KeyClass::Write, _, _) => Vec::new(),
        (KeyClass::Read, Kind::Write, _) => {
            // The handler refuses a write rule on a read key before the gate.
            return Err(FerroError::Internal(
                "a write rule reached the run on a read key".to_string(),
            ));
        }
        (KeyClass::Read, Kind::Read, Some(paths)) => {
            paths.iter().map(|p| p.as_bytes().to_vec()).collect()
        }
        (KeyClass::Read, Kind::Read, None) => {
            cwd.map(|c| c.as_bytes().to_vec()).into_iter().collect()
        }
    };
    let bind_file = match (&rule.bind_file, plan_sha384) {
        (Some(path), Some(sha384)) => Some(BindFile {
            path: path.as_bytes().to_vec(),
            sha384,
        }),
        (None, _) => None,
        // The handler refuses a request with no plan before the gate.
        (Some(_), None) => {
            return Err(FerroError::Internal(
                "a rule with bind_file reached the run with no plan".to_string(),
            ))
        }
    };
    let request = ExecRequest {
        argv,
        cwd: cwd.map(|c| c.as_bytes().to_vec()),
        env,
        stdin,
        reads,
        prepare: rule
            .prepare
            .iter()
            .map(|p| Prepare {
                argv: p.argv.iter().map(|a| a.as_bytes().to_vec()).collect(),
                may_connect: p.may_connect,
            })
            .collect(),
        bind_file,
        makes_bind_file: rule.makes_bind_file.as_ref().map(|p| p.as_bytes().to_vec()),
        git_key,
        install: None,
        compose: None,
        root_read: None,
    };
    Ok((request, scrub))
}

#[cfg(test)]
mod tests;
