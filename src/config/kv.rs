//! `[vault.kv]`: the settings of the KV backend (docs/kv-backend.md).
//!
//! Nothing here is a secret. The role ID, the secret ID and the token are
//! read from the files named here when the backend signs in, held in
//! `Zeroizing` buffers, and never put in the configuration, the environment,
//! a log line or an event.

use serde::Deserialize;

use crate::error::{FerroError, FerroResult};

/// The KV v2 mount unless `vault.kv.mount` says another.
pub const DEFAULT_KV_MOUNT: &str = "secret";

/// The longest `vault.kv.namespace`, in bytes.
const MAX_NAMESPACE_LEN: usize = 256;

/// How Ferrowarden signs in to the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KvAuth {
    /// AppRole: a role ID and a secret ID from files. Ferrowarden logs in
    /// again when the token cannot be renewed any more. Recommended.
    #[default]
    AppRole,
    /// A token from a file. It is renewed while it can be; when it cannot,
    /// the backend is locked, because a static token cannot be replaced.
    Token,
}

impl KvAuth {
    /// The name in the configuration, the `startup` event and the status.
    pub fn as_str(self) -> &'static str {
        match self {
            KvAuth::AppRole => "approle",
            KvAuth::Token => "token",
        }
    }
}

impl<'de> Deserialize<'de> for KvAuth {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "approle" => Ok(KvAuth::AppRole),
            "token" => Ok(KvAuth::Token),
            other => Err(serde::de::Error::custom(format!(
                "unknown vault.kv.auth {other:?}: the values are \"approle\" and \"token\""
            ))),
        }
    }
}

/// Settings of the KV backend. `[vault.kv]` in the TOML file,
/// `FERROWARDEN_VAULT__KV__*` in the environment.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(default)]
pub struct KvConfig {
    /// Base URL of the OpenBao or HashiCorp Vault server, for example
    /// `https://openbao.internal:8200`. `https://` only: a plain `http://`
    /// address is refused, loopback included.
    pub address: String,
    /// PEM file with the CA that signed the server's certificate. When set,
    /// it is the **only** trust anchor for this connection (the public roots
    /// are not used). Empty: the public roots.
    pub ca_file: String,
    /// The KV version 2 mount. Default `secret`.
    pub mount: String,
    /// Only secrets under this path are visible to Ferrowarden. Empty: the
    /// whole mount. A trailing `/` is added when it is missing.
    pub prefix: String,
    /// Sent as `X-Vault-Namespace` when set (OpenBao and Vault Enterprise
    /// namespaces).
    pub namespace: String,
    /// `approle` (default) or `token`.
    pub auth: KvAuth,
    /// `auth = "approle"`: the file holding the role ID.
    pub role_id_file: String,
    /// `auth = "approle"`: the file holding the secret ID.
    pub secret_id_file: String,
    /// `auth = "token"`: the file holding the token.
    pub token_file: String,
    /// Where creating and rotating credentials is allowed (it must be under
    /// `prefix`, and not the prefix itself). Unset: creating and rotating are
    /// off and the token needs no write capability. Set: Ferrowarden writes
    /// only under it, with check-and-set, and the token needs `create`,
    /// `update` and `read` on its data and `read`, `list` and `patch` on its
    /// metadata; any capability beyond those (`delete`, say) is refused unless
    /// `allow_extra_privilege` is set (docs/kv-backend.md).
    pub managed_prefix: String,
    /// Start although the token can do more than it needs: more than `read`
    /// and `list` under the prefix, and, under `managed_prefix`, more than the
    /// write capabilities above (`patch`, `sudo`, `root`, and so on).
    /// Default `false`: such a token is refused at startup.
    pub allow_extra_privilege: bool,
}

impl Default for KvConfig {
    fn default() -> Self {
        Self {
            address: String::new(),
            ca_file: String::new(),
            mount: DEFAULT_KV_MOUNT.to_string(),
            prefix: String::new(),
            namespace: String::new(),
            auth: KvAuth::default(),
            role_id_file: String::new(),
            secret_id_file: String::new(),
            token_file: String::new(),
            managed_prefix: String::new(),
            allow_extra_privilege: false,
        }
    }
}

/// A mount, or a path under it, as the URL path it becomes: segments of
/// letters, digits, `_`, `.` and `-`, joined by single `/`, never `.` or `..`.
/// Anything else (an empty segment, a control character, `%`, `?`, `#`, `\`, a
/// space) is refused instead of being cleaned up, so that what the operator
/// wrote is what is asked of the server.
fn segments_ok(path: &str) -> bool {
    path.split('/').all(|s| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    })
}

/// The mount without surrounding slashes. Errors name the setting.
pub fn normalize_mount(raw: &str) -> FerroResult<String> {
    let mount = raw.trim().trim_matches('/');
    if mount.is_empty() || !segments_ok(mount) {
        return Err(FerroError::Config(format!(
            "vault.kv.mount {raw:?} is invalid: use a mount path of letters, digits, '_', '.' and '-', \
             without '..' or empty parts (for example \"secret\")"
        )));
    }
    Ok(mount.to_string())
}

/// The mount of the userpass auth method the admin UI signs in through
/// (`ui.kv_login_mount`), without surrounding slashes. The same path rules as
/// `vault.kv.mount`; the error names the setting.
pub fn normalize_login_mount(raw: &str) -> FerroResult<String> {
    let mount = raw.trim().trim_matches('/');
    if mount.is_empty() || !segments_ok(mount) {
        return Err(FerroError::Config(format!(
            "ui.kv_login_mount {raw:?} is invalid: use an auth mount path of letters, digits, '_', '.' \
             and '-', without '..' or empty parts (for example \"userpass\")"
        )));
    }
    Ok(mount.to_string())
}

/// A prefix as a path with a trailing `/` (`agents/`), or empty for the whole
/// mount. `name` is the setting's name for the message.
pub fn normalize_prefix(name: &str, raw: &str) -> FerroResult<String> {
    let prefix = raw.trim().trim_matches('/');
    if prefix.is_empty() {
        return Ok(String::new());
    }
    if !segments_ok(prefix) {
        return Err(FerroError::Config(format!(
            "{name} {raw:?} is invalid: use a path of letters, digits, '_', '.' and '-', \
             without '..' or empty parts (for example \"agents/\")"
        )));
    }
    Ok(format!("{prefix}/"))
}

impl KvConfig {
    /// The mount, normalised. Only call it on a validated configuration.
    pub fn mount(&self) -> String {
        normalize_mount(&self.mount).unwrap_or_else(|_| DEFAULT_KV_MOUNT.to_string())
    }

    /// The prefix, normalised (`agents/`, or empty). Only call it on a
    /// validated configuration.
    pub fn prefix(&self) -> String {
        normalize_prefix("vault.kv.prefix", &self.prefix).unwrap_or_default()
    }

    /// The managed prefix, normalised (`agents/managed/`), or empty when
    /// creating and rotating are off. Only call it on a validated
    /// configuration.
    pub fn managed_prefix(&self) -> String {
        normalize_prefix("vault.kv.managed_prefix", &self.managed_prefix).unwrap_or_default()
    }

    /// The namespace as sent, or `None`.
    pub fn namespace(&self) -> Option<&str> {
        Some(self.namespace.trim()).filter(|n| !n.is_empty())
    }

    /// The address without surrounding space or a trailing `/`.
    pub fn address(&self) -> &str {
        self.address.trim().trim_end_matches('/')
    }

    /// Check the settings. Returns warnings for settings that are set and
    /// ignored; an error for one that makes the backend unusable.
    pub(crate) fn validate(&self) -> FerroResult<Vec<String>> {
        let err = |m: String| Err(FerroError::Config(m));
        let mut warnings = Vec::new();

        let address = self.address.trim();
        if address.is_empty() {
            return err(
                "vault.backend = \"kv\" needs vault.kv.address (FERROWARDEN_VAULT__KV__ADDRESS), \
                 for example https://openbao.internal:8200. See docs/kv-backend.md"
                    .to_string(),
            );
        }
        // The address can carry a credential in its user info; it is never
        // echoed, whatever is wrong with it.
        let Ok(url) = reqwest::Url::parse(address) else {
            return err("vault.kv.address is not a URL".to_string());
        };
        if url.scheme() != "https" {
            return err(
                "vault.kv.address must be an https:// URL: a plain http:// address is refused, \
                 because the token and every secret would cross the network in clear text"
                    .to_string(),
            );
        }
        // An https URL always has a host once it parses (WHATWG URL rules,
        // pinned by `http_urls_always_have_a_host` in the config tests).
        if !url.username().is_empty() || url.password().is_some() {
            return err("vault.kv.address must not contain a user name or password".to_string());
        }
        if url.query().is_some() || url.fragment().is_some() {
            return err(
                "vault.kv.address must be a plain base URL (no query or fragment)".to_string(),
            );
        }

        normalize_mount(&self.mount)?;
        let prefix = normalize_prefix("vault.kv.prefix", &self.prefix)?;

        let namespace = self.namespace.trim();
        if namespace.len() > MAX_NAMESPACE_LEN || !namespace.bytes().all(|b| b.is_ascii_graphic()) {
            return err(format!(
                "vault.kv.namespace must be at most {MAX_NAMESPACE_LEN} printable ASCII characters \
                 without spaces"
            ));
        }

        match self.auth {
            KvAuth::AppRole => {
                if self.role_id_file.trim().is_empty() || self.secret_id_file.trim().is_empty() {
                    return err(
                        "vault.kv.auth = \"approle\" needs vault.kv.role_id_file and \
                         vault.kv.secret_id_file (FERROWARDEN_VAULT__KV__ROLE_ID_FILE and \
                         FERROWARDEN_VAULT__KV__SECRET_ID_FILE)"
                            .to_string(),
                    );
                }
                if !self.token_file.trim().is_empty() {
                    warnings.push(
                        "vault.kv.token_file is ignored: vault.kv.auth is \"approle\"".to_string(),
                    );
                }
            }
            KvAuth::Token => {
                if self.token_file.trim().is_empty() {
                    return err("vault.kv.auth = \"token\" needs vault.kv.token_file \
                         (FERROWARDEN_VAULT__KV__TOKEN_FILE)"
                        .to_string());
                }
                if !self.role_id_file.trim().is_empty() || !self.secret_id_file.trim().is_empty() {
                    warnings.push(
                        "vault.kv.role_id_file and vault.kv.secret_id_file are ignored: \
                         vault.kv.auth is \"token\""
                            .to_string(),
                    );
                }
            }
        }

        let managed = normalize_prefix("vault.kv.managed_prefix", &self.managed_prefix)?;
        if !managed.is_empty() {
            if !managed.starts_with(&prefix) {
                return err(format!(
                    "vault.kv.managed_prefix must be under vault.kv.prefix ({}), so that what \
                     Ferrowarden may write is always something it can read",
                    if prefix.is_empty() {
                        "the whole mount"
                    } else {
                        &prefix
                    }
                ));
            }
            if managed == prefix {
                return err(
                    "vault.kv.managed_prefix must be a folder below vault.kv.prefix, not \
                     the prefix itself: what Ferrowarden may write is kept apart from what it \
                     only reads"
                        .to_string(),
                );
            }
        }
        if self.allow_extra_privilege {
            warnings.push(
                "vault.kv.allow_extra_privilege = true: the token may be allowed more than reading \
                 and listing under the prefix, and Ferrowarden will start anyway"
                    .to_string(),
            );
        }
        Ok(warnings)
    }
}

#[cfg(test)]
mod tests;
