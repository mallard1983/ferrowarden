//! Admin UI sign-in through the KV store (OpenBao, HashiCorp Vault): userpass
//! login, login MFA (one TOTP method), and the sentinel authorization.
//!
//! The counterpart of `vw_login.rs`, with the same rule: **the store's
//! responses never leave this module** except as a small closed enum. A
//! response is parsed into a minimal struct; nothing it says reaches a page, an
//! event or a log.
//!
//! What this client never does: send `X-Vault-Token` with Ferrowarden's own
//! token (its calls carry no token, or the signing-in user's token, which is
//! revoked as soon as the authorization is known), and keep a user's token. The
//! token is in a `Zeroizing<String>` that the caller owns for as long as one
//! sign-in takes.
//!
//! The calls (OpenBao and HashiCorp Vault have the same ones):
//!
//! - `POST v1/auth/<mount>/login/<username>` (Userpass auth method (API));
//! - `POST v1/sys/mfa/validate` (Login MFA (API)): no token;
//! - `POST v1/sys/capabilities-self` (System backend), with the user's token;
//! - `POST v1/auth/token/revoke-self` (Token auth method (API)), with it.

use std::collections::BTreeMap;

use reqwest::Method;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::config::{KvConfig, UiConfig};
use crate::vault::kv::api::{encode_path, Api, ApiError, Obj, MAX_SMALL_BODY};

/// The longest username accepted.
const MAX_USERNAME_LEN: usize = 64;

/// The secret the sentinel names: a user who may `update` it may administer
/// Ferrowarden. Under the KV mount and prefix, so the policy that grants it
/// can be written next to the one that grants the reading.
pub const SENTINEL_NAME: &str = ".ferrowarden-admin";

/// May this be a username? 1 to 64 characters from `[A-Za-z0-9._@-]`, and not
/// `.` or `..` (a path segment that a URL would resolve). Checked before any
/// upstream call or hash, whatever the method.
pub fn valid_username(name: &str) -> bool {
    (1..=MAX_USERNAME_LEN).contains(&name.len())
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'))
}

/// Why a call did not give an answer the sign-in can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvError {
    /// `400` or `403`: the password (or the code) is not accepted.
    InvalidCredentials,
    /// `429`.
    RateLimited,
    /// Anything else: the store is down, answered with something else, or the
    /// answer is not of the documented shape.
    Upstream,
}

/// A login that needs a TOTP code before it gives a token.
pub struct MfaChallenge {
    /// The id the validation call takes (a secret: it is the half of a sign-in).
    pub request_id: Zeroizing<String>,
    /// The one TOTP method the login needs.
    pub method_id: String,
}

/// What a userpass login led to.
pub enum Login {
    /// A token and no MFA step.
    Token(Zeroizing<String>),
    /// The password was right; a TOTP code is needed.
    Mfa(MfaChallenge),
    /// The password was right, and the login needs a second factor that the
    /// UI cannot complete (not TOTP, or more than one method).
    NoSupportedFactor,
}

// ── Response parsing ──────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct LoginEnvelope {
    auth: Option<Obj<AuthBody>>,
}

#[derive(Deserialize)]
struct AuthBody {
    #[serde(default)]
    client_token: Option<Zeroizing<String>>,
    #[serde(default)]
    mfa_requirement: Option<Obj<MfaRequirement>>,
}

#[derive(Deserialize)]
struct MfaRequirement {
    mfa_request_id: Zeroizing<String>,
    #[serde(default)]
    mfa_constraints: BTreeMap<String, Obj<Constraint>>,
}

#[derive(Deserialize)]
struct Constraint {
    #[serde(default)]
    any: Vec<ConstraintMethod>,
}

/// One method of an enforcement's `any` list.
#[derive(Deserialize)]
struct ConstraintMethod {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    id: String,
}

/// The one TOTP method Ferrowarden can complete, or `None`. Exactly one
/// enforcement may apply, and its `any` list must hold exactly one TOTP method.
/// With two enforcements the store validates the code once per enforcement
/// (OpenBao marks a TOTP code used on the first check and rejects the replay on
/// the second), so even two enforcements on the same method cannot be completed
/// with one code and are refused.
fn single_totp_method(constraints: &BTreeMap<String, Obj<Constraint>>) -> Option<String> {
    let mut all = constraints.values();
    let (Some(Obj(constraint)), None) = (all.next(), all.next()) else {
        return None;
    };
    let mut ids: Vec<&str> = constraint
        .any
        .iter()
        .filter(|m| m.kind == "totp" && !m.id.is_empty())
        .map(|m| m.id.as_str())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    match ids.as_slice() {
        [only] => Some((*only).to_string()),
        _ => None,
    }
}

/// Turn the answer of a login (or of an MFA validation) into what it is. Pure,
/// so it can be tested exhaustively.
pub fn classify_login(status: u16, body: &[u8]) -> Result<Login, KvError> {
    match status {
        200 => {}
        400 | 403 => return Err(KvError::InvalidCredentials),
        429 => return Err(KvError::RateLimited),
        _ => return Err(KvError::Upstream),
    }
    let envelope: LoginEnvelope = serde_json::from_slice(body).map_err(|_| KvError::Upstream)?;
    let Some(Obj(auth)) = envelope.auth else {
        return Err(KvError::Upstream);
    };
    if let Some(Obj(mfa)) = auth.mfa_requirement {
        if mfa.mfa_request_id.is_empty() {
            return Err(KvError::Upstream);
        }
        return Ok(match single_totp_method(&mfa.mfa_constraints) {
            Some(method_id) => Login::Mfa(MfaChallenge {
                request_id: mfa.mfa_request_id,
                method_id,
            }),
            None => Login::NoSupportedFactor,
        });
    }
    match auth.client_token {
        Some(token) if !token.is_empty() => Ok(Login::Token(token)),
        _ => Err(KvError::Upstream),
    }
}

fn from_api(error: ApiError) -> KvError {
    match error {
        ApiError::RateLimited => KvError::RateLimited,
        _ => KvError::Upstream,
    }
}

// ── Client ────────────────────────────────────────────────────────────────────

pub struct KvLogin {
    api: Api,
    /// The userpass mount, without slashes.
    mount: String,
    /// `<kv mount>/data/<prefix>.ferrowarden-admin`: the path the sentinel
    /// check asks about.
    sentinel: String,
    /// `ui.kv_require_mfa`.
    pub require_mfa: bool,
}

impl KvLogin {
    /// Build the client from the configuration of a KV backend. The same TLS
    /// client as the backend's (`Api::new`): its CA is the only trust anchor,
    /// no proxy, no redirects, certificate verification never off.
    pub fn new(kv: &KvConfig, ui: &UiConfig, profile: crate::tls::Profile) -> Result<Self, String> {
        let api = Api::new(kv.address(), &kv.ca_file, kv.namespace(), profile)?;
        Ok(Self {
            api,
            mount: ui.kv_login_mount(),
            sentinel: format!("{}/data/{}{SENTINEL_NAME}", kv.mount(), kv.prefix()),
            require_mfa: ui.kv_require_mfa,
        })
    }

    /// `POST auth/<mount>/login/<username>`. No token. `username` must have
    /// passed [`valid_username`].
    pub async fn login(&self, username: &str, password: &str) -> Result<Login, KvError> {
        // Written straight from the string into a wiped buffer (no JSON value
        // in between); the HTTP stack is handed that buffer.
        #[derive(serde::Serialize)]
        struct Body<'a> {
            password: &'a str,
        }
        let payload = crate::secret_buf::json_bytes(&Body { password }, 2 * password.len() + 64)
            .map_err(|_| KvError::Upstream)?;
        let path = format!(
            "auth/{}/login/{}",
            encode_path(&self.mount),
            encode_path(username)
        );
        let (status, body) = Api::send_raw(
            self.api
                .request(Method::POST, &path, None)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(crate::secret_buf::body(payload)),
            MAX_SMALL_BODY,
        )
        .await
        .map_err(from_api)?;
        debug_status("userpass login", status);
        classify_login(status, &body)
    }

    /// `POST sys/mfa/validate` with the TOTP `code` of `method_id`. No token:
    /// the request id is what ties the call to the login. Gives the token the
    /// login was waiting for.
    pub async fn validate(
        &self,
        request_id: &str,
        method_id: &str,
        code: &str,
    ) -> Result<Zeroizing<String>, KvError> {
        #[derive(serde::Serialize)]
        struct Body<'a> {
            mfa_request_id: &'a str,
            mfa_payload: std::collections::BTreeMap<&'a str, [&'a str; 1]>,
        }
        let payload = crate::secret_buf::json_bytes(
            &Body {
                mfa_request_id: request_id,
                mfa_payload: std::collections::BTreeMap::from([(method_id, [code])]),
            },
            2 * (request_id.len() + method_id.len() + code.len()) + 128,
        )
        .map_err(|_| KvError::Upstream)?;
        let (status, body) = Api::send_raw(
            self.api
                .request(Method::POST, "sys/mfa/validate", None)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(crate::secret_buf::body(payload)),
            MAX_SMALL_BODY,
        )
        .await
        .map_err(from_api)?;
        debug_status("MFA validation", status);
        match classify_login(status, &body)? {
            Login::Token(token) => Ok(token),
            // The server asking for the second factor again, or answering
            // without a token, is not a completed sign-in.
            Login::Mfa(_) | Login::NoSupportedFactor => Err(KvError::InvalidCredentials),
        }
    }

    /// May the owner of `token` administer Ferrowarden? `POST
    /// sys/capabilities-self` for the sentinel path, with the user's token:
    /// `update` (or `root`) is the grant. A token that cannot even ask is not
    /// authorized.
    pub async fn authorized(&self, token: &str) -> Result<bool, KvError> {
        match self
            .api
            .capabilities(token, std::slice::from_ref(&self.sentinel))
            .await
        {
            Ok(caps) => Ok(caps
                .first()
                .is_some_and(|c| c.iter().any(|c| c == "update" || c == "root"))),
            Err(ApiError::Forbidden) => Ok(false),
            Err(e) => Err(from_api(e)),
        }
    }

    /// `POST auth/token/revoke-self` with the user's token. `true` when the
    /// store says it is revoked.
    pub async fn revoke(&self, token: &str) -> bool {
        let sent = Api::send_raw(
            self.api
                .request(Method::POST, "auth/token/revoke-self", Some(token))
                .json(&serde_json::json!({})),
            MAX_SMALL_BODY,
        )
        .await;
        matches!(sent, Ok((200 | 204, _)))
    }
}

/// The status of a refused call, at debug level: never a body, a username or a
/// token.
fn debug_status(call: &str, status: u16) {
    if status != 200 {
        tracing::debug!(status, "the KV store refused the sign-in call ({call})");
    }
}

#[cfg(test)]
mod tests;
