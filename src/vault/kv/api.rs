//! The slice of the HTTP API of OpenBao and HashiCorp Vault that the KV
//! backend uses. Written from the published API documentation, with no
//! client library and no code taken from one:
//!
//! - AppRole login: `POST /v1/auth/approle/login`
//!   (Vault: "AppRole auth method (API)"; OpenBao: the same path);
//! - the token: `POST /v1/auth/token/renew-self`,
//!   `GET /v1/auth/token/lookup-self` and `POST /v1/auth/token/revoke-self`
//!   ("Token auth method (API)");
//! - `POST /v1/sys/capabilities-self`, `GET /v1/sys/health`,
//!   `GET /v1/sys/seal-status` and `GET /v1/sys/internal/ui/mounts/:path`
//!   ("System backend" pages);
//! - KV version 2: `GET /v1/:mount/metadata/:path?list=true`,
//!   `GET /v1/:mount/metadata/:path` and `GET /v1/:mount/data/:path`
//!   ("KV secrets engine, version 2 (API)"), and for the managed prefix the
//!   writes: `POST :mount/data/:path` with `options.cas`, `PATCH :mount/metadata/:path`
//!   (merge patch of the custom metadata) and `GET :mount/data/:path?version=N`.
//!
//! The HTTP client is locked down like the native backend's: no proxy (vault
//! traffic never goes through `HTTP(S)_PROXY`), **no redirects** (a standby
//! node's `307` would send the token to a host the operator did not name),
//! timeouts, a cap on every response body, and certificate verification that
//! is never switched off. When `vault.kv.ca_file` is set it is the only trust
//! anchor.
//!
//! Responses are parsed strictly: a body that is not the documented shape is
//! [`ApiError::BadResponse`], never a guess. An error carries a fixed
//! category and nothing from the server, and nothing here logs a token, a
//! value or a path.

use std::time::Duration;

use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{redirect::Policy, Client, Method, StatusCode};
use serde::Deserialize;
use zeroize::Zeroizing;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Login, renewal, capabilities and health answers are a few KiB.
pub(crate) const MAX_SMALL_BODY: usize = 256 * 1024;
/// A listing of one folder.
const MAX_LIST_BODY: usize = 4 * 1024 * 1024;
/// One secret's metadata (its versions included).
const MAX_METADATA_BODY: usize = 1024 * 1024;
/// One secret's data. KV's own limit per value is 512 KiB.
const MAX_DATA_BODY: usize = 2 * 1024 * 1024;
/// More names than this in one folder is refused, not held in memory.
pub const MAX_LIST_KEYS: usize = 10_000;

const TOKEN_HEADER: &str = "x-vault-token";
const NAMESPACE_HEADER: &str = "x-vault-namespace";
/// Documented for every request: the server refuses it from a browser-style
/// forged request, and it says what the client is.
const REQUEST_HEADER: &str = "x-vault-request";

/// Why a request did not produce a usable answer. Never carries anything
/// from the server's response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiError {
    /// `401` or `403`: the token (or the policy) does not allow it.
    Forbidden,
    /// `400`: the request was refused. On login: the role ID or secret ID is
    /// not accepted.
    Rejected,
    /// `404`: no such secret, mount or version.
    NotFound,
    /// A write with `options.cas` that the secret's current version did not
    /// match (`400`, "check-and-set parameter did not match"): somebody else
    /// changed the secret. Only writes answer it.
    Conflict,
    /// `429`.
    RateLimited,
    /// A network error, a timeout, a redirect, a sealed or standby server or
    /// any other status.
    Unavailable,
    /// A body that is too large, not JSON, or not the documented shape.
    BadResponse,
}

/// What a login or a renewal grants.
pub struct TokenGrant {
    pub token: Zeroizing<String>,
    /// The token's lease, in seconds. `0`: it does not expire.
    pub lease_secs: u64,
    pub renewable: bool,
}

impl std::fmt::Debug for TokenGrant {
    // Never the token.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenGrant")
            .field("lease_secs", &self.lease_secs)
            .field("renewable", &self.renewable)
            .finish_non_exhaustive()
    }
}

/// `GET auth/token/lookup-self`: how long a token has left.
#[derive(Debug, PartialEq, Eq)]
pub struct TokenInfo {
    /// Seconds left. `0`: it does not expire.
    pub ttl_secs: u64,
    pub renewable: bool,
}

/// What `GET sys/internal/ui/mounts/:mount` says about a mount.
#[derive(Debug, PartialEq, Eq)]
pub struct MountInfo {
    /// The engine type: `kv` (or the older name, `generic`).
    pub kind: String,
    /// `options.version`: `2` for KV v2; `None` for a version 1 mount, whose
    /// options are empty.
    pub version: Option<String>,
    /// The mount's path with its trailing `/`.
    pub path: String,
}

/// What `GET sys/health` says. Only what tells the two servers apart.
#[derive(Debug, PartialEq, Eq)]
pub struct Health {
    pub sealed: bool,
    /// The answer has a member that only HashiCorp Vault sends:
    /// `enterprise` or `echo_duration_ms`. OpenBao has no enterprise edition
    /// and sends neither. (`performance_standby` says nothing: OpenBao 2.5
    /// sends it too.)
    pub vault_members: bool,
}

/// What `GET sys/seal-status` says about who built the server: HashiCorp
/// Vault reports a `build_date`, OpenBao a `commit_date`.
#[derive(Debug, PartialEq, Eq)]
pub struct SealStatus {
    pub build_date: bool,
    pub commit_date: bool,
}

/// One version of a secret, as its metadata lists it.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct VersionInfo {
    pub created_time: String,
    /// Empty while the version is live. A time: the version was deleted then
    /// (or is scheduled to be: `delete_version_after`).
    #[serde(default)]
    pub deletion_time: String,
    #[serde(default)]
    pub destroyed: bool,
}

/// `GET :mount/metadata/:path`, the fields the backend reads. No value is in
/// it.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct SecretMetadata {
    /// When the secret (its metadata entry) was made: the same across its
    /// versions, new when the metadata is deleted and the secret written
    /// again. Vault and OpenBao always send it; empty when an answer leaves it
    /// out, which the sync takes for malformed metadata.
    #[serde(default)]
    pub created_time: String,
    pub current_version: u64,
    #[serde(default)]
    pub custom_metadata: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    pub updated_time: Option<String>,
    /// Version number (as text) to its state.
    pub versions: std::collections::BTreeMap<String, VersionInfo>,
}

impl SecretMetadata {
    /// The state of the current version, or `None` when there is none (a
    /// metadata entry that has no version yet).
    pub fn current(&self) -> Option<&VersionInfo> {
        self.versions.get(&self.current_version.to_string())
    }
}

/// A JSON **object** read as `T`. A derived struct also reads a JSON array
/// (field by field, in order), so a body that is the wrong kind of value
/// would be taken for the right one: this takes only an object.
pub(crate) struct Obj<T>(pub T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Obj<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for V<T> {
            type Value = Obj<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Obj<T>, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(Obj)
            }
        }
        d.deserialize_map(V(std::marker::PhantomData))
    }
}

/// `deserialize_with` for a member that must be an object.
pub(crate) fn obj<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Obj::<T>::deserialize(d).map(|o| o.0)
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
struct Envelope<T> {
    #[serde(deserialize_with = "obj")]
    data: T,
}

#[derive(Deserialize)]
struct AuthEnvelope {
    #[serde(deserialize_with = "obj")]
    auth: AuthBody,
}

#[derive(Deserialize)]
struct AuthBody {
    client_token: Zeroizing<String>,
    lease_duration: u64,
    renewable: bool,
}

#[derive(Deserialize)]
struct LookupBody {
    ttl: u64,
    /// Absent (not `false`) for a root token.
    #[serde(default)]
    renewable: bool,
    /// When the token ends; `null` for one that never does. A token can have
    /// `ttl: 0` and still end at this time.
    #[serde(default)]
    expire_time: Option<String>,
}

#[derive(Deserialize)]
struct MountBody {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    options: Option<std::collections::BTreeMap<String, String>>,
    path: String,
}

/// The answer to a data write: the version it made.
#[derive(Deserialize)]
struct WrittenBody {
    version: u64,
}

#[derive(Deserialize)]
struct ListBody {
    keys: Vec<String>,
}

#[derive(Deserialize)]
struct HealthBody {
    sealed: bool,
    #[serde(default)]
    enterprise: Option<bool>,
    #[serde(default)]
    echo_duration_ms: Option<serde_json::Number>,
}

#[derive(Deserialize)]
struct SealBody {
    #[serde(default)]
    build_date: Option<String>,
    #[serde(default)]
    commit_date: Option<String>,
}

/// The API client: one per backend, built once (a clone shares its
/// connections: a detached revocation uses one).
#[derive(Clone)]
pub struct Api {
    client: Client,
    /// What follows `https://` in the address (`host:port`, with no trailing
    /// `/`). The scheme is not stored: `request` writes it as a literal, so
    /// that no request can be built for anything but https.
    authority: String,
    namespace: Option<HeaderValue>,
}

/// A secret path as URL path segments: each segment percent-encoded, so no
/// character of a name can change which path is asked for.
pub fn encode_path(path: &str) -> String {
    path.split('/')
        .map(|s| urlencoding::encode(s).into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

impl Api {
    /// Build the HTTP client. `address` must be `https://`; `ca_file`, when it
    /// is not empty, is the only trust anchor.
    pub fn new(
        address: &str,
        ca_file: &str,
        namespace: Option<&str>,
        profile: crate::tls::Profile,
    ) -> Result<Self, String> {
        let Some(authority) = address
            .trim()
            .trim_end_matches('/')
            .strip_prefix("https://")
        else {
            return Err("vault.kv.address must be an https:// URL".to_string());
        };
        // The operator's CA, when set, is the whole trust: a server
        // certificate from a public CA is not accepted for this connection.
        let roots = if ca_file.trim().is_empty() {
            crate::tls::public_roots()
        } else {
            let certs = crate::tls::load_pem_certs(
                std::path::Path::new(ca_file.trim()),
                "vault.kv.ca_file",
            )?;
            crate::tls::roots_of(&certs)?
        };
        let tls = crate::tls::client_config(profile, crate::tls::Class::Vault, roots)?;
        let client = crate::tls::http_client(&tls)
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(Policy::none())
            .no_proxy()
            .build()
            .map_err(|_| "cannot build the KV HTTP client".to_string())?;
        let namespace = namespace
            .map(|n| {
                HeaderValue::from_str(n)
                    .map_err(|_| "vault.kv.namespace is not a valid header value".to_string())
            })
            .transpose()?;
        Ok(Self {
            client,
            authority: authority.to_string(),
            namespace,
        })
    }

    #[cfg(test)]
    pub(super) fn base(&self) -> String {
        format!("https://{}", self.authority)
    }

    /// A request to `/v1/<path>`, with the headers every call carries (and the
    /// token, when one is given). The admin UI's sign-in builds its own calls
    /// on it, without Ferrowarden's token (`ui::kv_login`).
    pub(crate) fn request(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let mut rb = self
            .client
            .request(method, format!("https://{}/v1/{path}", self.authority))
            .header(HeaderName::from_static(REQUEST_HEADER), "true");
        if let Some(ns) = &self.namespace {
            rb = rb.header(HeaderName::from_static(NAMESPACE_HEADER), ns.clone());
        }
        if let Some(token) = token {
            // A token is not a valid header value only when the file holds
            // something else: the request then goes without it and is
            // refused, which is the right outcome.
            if let Ok(mut value) = HeaderValue::from_str(token) {
                value.set_sensitive(true);
                rb = rb.header(HeaderName::from_static(TOKEN_HEADER), value);
            }
        }
        rb
    }

    /// Send a request and hand back its status, for a caller that reads the
    /// status itself (a sign-in tells a wrong password from a server that is
    /// down). The body is read, up to `limit` bytes, for a `200` only: every
    /// other status comes back with an empty body, unread.
    pub(crate) async fn send_raw(
        rb: reqwest::RequestBuilder,
        limit: usize,
    ) -> Result<(u16, Zeroizing<Vec<u8>>), ApiError> {
        let resp = rb.send().await.map_err(|_| ApiError::Unavailable)?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Ok((status, Zeroizing::new(Vec::new())));
        }
        Ok((status, Self::read_body(resp, limit).await?))
    }

    /// Read a response body up to `limit` bytes into a buffer that is wiped
    /// when dropped.
    async fn read_body(
        mut resp: reqwest::Response,
        limit: usize,
    ) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        if resp
            .content_length()
            .is_some_and(|n| usize::try_from(n).map_or(true, |n| n > limit))
        {
            return Err(ApiError::BadResponse);
        }
        let mut out = Zeroizing::new(Vec::new());
        while let Some(chunk) = resp.chunk().await.map_err(|_| ApiError::Unavailable)? {
            if out.len() + chunk.len() > limit {
                return Err(ApiError::BadResponse);
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    fn classify(status: StatusCode) -> Result<(), ApiError> {
        match status.as_u16() {
            200..=299 => Ok(()),
            400 => Err(ApiError::Rejected),
            401 | 403 => Err(ApiError::Forbidden),
            404 => Err(ApiError::NotFound),
            429 => Err(ApiError::RateLimited),
            _ => Err(ApiError::Unavailable),
        }
    }

    /// Send, check the status and read the body.
    async fn call(
        rb: reqwest::RequestBuilder,
        limit: usize,
    ) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        let resp = rb.send().await.map_err(|_| ApiError::Unavailable)?;
        Self::classify(resp.status())?;
        Self::read_body(resp, limit).await
    }

    /// Send a write and read its answer. A `400` is told apart: a
    /// check-and-set mismatch is [`ApiError::Conflict`] (the secret was
    /// changed by someone else, and nothing was written), any other `400` is
    /// [`ApiError::Rejected`]. The error body is looked at for that and never
    /// kept.
    async fn call_write(
        rb: reqwest::RequestBuilder,
        limit: usize,
    ) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        let resp = rb.send().await.map_err(|_| ApiError::Unavailable)?;
        if resp.status() == StatusCode::BAD_REQUEST {
            let body = Self::read_body(resp, MAX_SMALL_BODY)
                .await
                .unwrap_or_default();
            return Err(
                if String::from_utf8_lossy(&body).contains("check-and-set") {
                    ApiError::Conflict
                } else {
                    ApiError::Rejected
                },
            );
        }
        Self::classify(resp.status())?;
        Self::read_body(resp, limit).await
    }

    /// The body as `T`: a JSON object, never an array.
    fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
        serde_json::from_slice::<Obj<T>>(body)
            .map(|o| o.0)
            .map_err(|_| ApiError::BadResponse)
    }

    fn grant(body: &[u8]) -> Result<TokenGrant, ApiError> {
        let AuthEnvelope { auth } = Self::parse(body)?;
        if auth.client_token.is_empty() {
            return Err(ApiError::BadResponse);
        }
        Ok(TokenGrant {
            token: auth.client_token,
            lease_secs: auth.lease_duration,
            renewable: auth.renewable,
        })
    }

    // ── Server and mount ──────────────────────────────────────────────────────

    /// `GET sys/health`: needs no token. It answers `429`, `472`, `473`,
    /// `501` or `503` for a standby, a replica, an uninitialised or a sealed
    /// server, with the same body, so the status is not looked at: a body of
    /// the documented shape is the answer.
    pub async fn health(&self) -> Result<Health, ApiError> {
        let resp = self
            .request(
                Method::GET,
                "sys/health?standbyok=true&perfstandbyok=true",
                None,
            )
            .send()
            .await
            .map_err(|_| ApiError::Unavailable)?;
        if resp.status().is_redirection() {
            return Err(ApiError::Unavailable);
        }
        let body = Self::read_body(resp, MAX_SMALL_BODY).await?;
        let h: HealthBody = Self::parse(&body)?;
        Ok(Health {
            sealed: h.sealed,
            vault_members: h.enterprise.is_some() || h.echo_duration_ms.is_some(),
        })
    }

    /// `GET sys/seal-status`: needs no token.
    pub async fn seal_status(&self) -> Result<SealStatus, ApiError> {
        let body = Self::call(
            self.request(Method::GET, "sys/seal-status", None),
            MAX_SMALL_BODY,
        )
        .await?;
        let s: SealBody = Self::parse(&body)?;
        Ok(SealStatus {
            build_date: s.build_date.is_some(),
            commit_date: s.commit_date.is_some(),
        })
    }

    /// `GET sys/internal/ui/mounts/:mount`: the type and options of a mount.
    /// Any token that can reach something under the mount may read it.
    pub async fn mount_info(&self, token: &str, mount: &str) -> Result<MountInfo, ApiError> {
        let body = Self::call(
            self.request(
                Method::GET,
                &format!("sys/internal/ui/mounts/{}", encode_path(mount)),
                Some(token),
            ),
            MAX_SMALL_BODY,
        )
        .await?;
        let Envelope { data }: Envelope<MountBody> = Self::parse(&body)?;
        Ok(MountInfo {
            kind: data.kind,
            version: data.options.and_then(|o| o.get("version").cloned()),
            path: data.path,
        })
    }

    /// `POST sys/capabilities-self` for `paths`: what the token may do on
    /// each, in the order asked. A path the answer does not list is an error.
    pub async fn capabilities(
        &self,
        token: &str,
        paths: &[String],
    ) -> Result<Vec<Vec<String>>, ApiError> {
        let body = Self::call(
            self.request(Method::POST, "sys/capabilities-self", Some(token))
                .json(&serde_json::json!({ "paths": paths })),
            MAX_SMALL_BODY,
        )
        .await?;
        let Envelope { data }: Envelope<std::collections::BTreeMap<String, serde_json::Value>> =
            Self::parse(&body)?;
        paths
            .iter()
            .map(|p| {
                let caps = data
                    .get(p)
                    .and_then(|v| v.as_array())
                    .ok_or(ApiError::BadResponse)?;
                caps.iter()
                    .map(|c| c.as_str().map(str::to_string).ok_or(ApiError::BadResponse))
                    .collect()
            })
            .collect()
    }

    // ── Token ─────────────────────────────────────────────────────────────────

    /// `POST auth/approle/login`. The body is written straight from the two
    /// strings into a buffer that is wiped on drop (no intermediate JSON
    /// value), and the HTTP stack is handed that very buffer. The bytes it
    /// writes to the socket are its own copy, which cannot be wiped from here
    /// (docs/kv-backend.md lists it among the limits).
    pub async fn approle_login(
        &self,
        role_id: &str,
        secret_id: &str,
    ) -> Result<TokenGrant, ApiError> {
        #[derive(serde::Serialize)]
        struct Login<'a> {
            role_id: &'a str,
            secret_id: &'a str,
        }
        let payload = crate::secret_buf::json_bytes(
            &Login { role_id, secret_id },
            2 * (role_id.len() + secret_id.len()) + 64,
        )
        .map_err(|_| ApiError::BadResponse)?;
        let body = Self::call(
            self.request(Method::POST, "auth/approle/login", None)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(crate::secret_buf::body(payload)),
            MAX_SMALL_BODY,
        )
        .await?;
        Self::grant(&body)
    }

    /// `POST auth/token/renew-self`.
    pub async fn renew_self(&self, token: &str) -> Result<TokenGrant, ApiError> {
        let body = Self::call(
            self.request(Method::POST, "auth/token/renew-self", Some(token))
                .json(&serde_json::json!({})),
            MAX_SMALL_BODY,
        )
        .await?;
        Self::grant(&body)
    }

    /// `POST auth/token/revoke-self`: end the token now, on the server. The
    /// token stops working at once, and so does everything it created.
    pub async fn revoke_self(&self, token: &str) -> Result<(), ApiError> {
        Self::call(
            self.request(Method::POST, "auth/token/revoke-self", Some(token)),
            MAX_SMALL_BODY,
        )
        .await
        .map(|_| ())
    }

    /// `GET auth/token/lookup-self`: the token's remaining lifetime, and
    /// whether the server still knows it at all.
    pub async fn lookup_self(&self, token: &str) -> Result<TokenInfo, ApiError> {
        let body = Self::call(
            self.request(Method::GET, "auth/token/lookup-self", Some(token)),
            MAX_SMALL_BODY,
        )
        .await?;
        let Envelope { data }: Envelope<LookupBody> = Self::parse(&body)?;
        let ttl_secs = match (
            data.ttl,
            data.expire_time.as_deref().filter(|t| !t.is_empty()),
        ) {
            (ttl, _) if ttl > 0 => ttl,
            // No end at all.
            (_, None) => 0,
            // `ttl: 0` and an end: a finite token, with what is left of it. One
            // with nothing left is not a token to use.
            (_, Some(at)) => {
                let at =
                    chrono::DateTime::parse_from_rfc3339(at).map_err(|_| ApiError::BadResponse)?;
                let left = at
                    .with_timezone(&chrono::Utc)
                    .signed_duration_since(chrono::Utc::now())
                    .num_seconds();
                u64::try_from(left)
                    .ok()
                    .filter(|l| *l > 0)
                    .ok_or(ApiError::Forbidden)?
            }
        };
        Ok(TokenInfo {
            ttl_secs,
            renewable: data.renewable,
        })
    }

    // ── KV version 2 ──────────────────────────────────────────────────────────

    /// The names directly under `path` of `mount` (`path` is empty or ends in
    /// `/`). A name that ends in `/` is a folder. Nothing there is not an
    /// error: Vault answers `404` for an empty listing.
    pub async fn list(
        &self,
        token: &str,
        mount: &str,
        path: &str,
    ) -> Result<Vec<String>, ApiError> {
        let url = format!(
            "{}/metadata/{}?list=true",
            encode_path(mount),
            if path.is_empty() {
                String::new()
            } else {
                format!("{}/", encode_path(path.trim_end_matches('/')))
            }
        );
        match Self::call(self.request(Method::GET, &url, Some(token)), MAX_LIST_BODY).await {
            Ok(body) => {
                let Envelope { data }: Envelope<ListBody> = Self::parse(&body)?;
                if data.keys.len() > MAX_LIST_KEYS {
                    return Err(ApiError::BadResponse);
                }
                Ok(data.keys)
            }
            Err(ApiError::NotFound) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    /// `GET :mount/metadata/:path`.
    pub async fn metadata(
        &self,
        token: &str,
        mount: &str,
        path: &str,
    ) -> Result<SecretMetadata, ApiError> {
        let body = Self::call(
            self.request(
                Method::GET,
                &format!("{}/metadata/{}", encode_path(mount), encode_path(path)),
                Some(token),
            ),
            MAX_METADATA_BODY,
        )
        .await?;
        let Envelope { data }: Envelope<SecretMetadata> = Self::parse(&body)?;
        Ok(data)
    }

    /// `GET :mount/data/:path`: the raw response, in a buffer that is wiped
    /// on drop. `NotFound` also covers a deleted or destroyed current version.
    pub async fn data(
        &self,
        token: &str,
        mount: &str,
        path: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        Self::call(
            self.request(
                Method::GET,
                &format!("{}/data/{}", encode_path(mount), encode_path(path)),
                Some(token),
            ),
            MAX_DATA_BODY,
        )
        .await
    }

    /// `GET :mount/data/:path?version=N`: one older (or the current) version,
    /// the raw response in a buffer that is wiped on drop. `NotFound` also
    /// covers a version that was deleted or destroyed.
    pub async fn data_version(
        &self,
        token: &str,
        mount: &str,
        path: &str,
        version: u64,
    ) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        Self::call(
            self.request(
                Method::GET,
                &format!(
                    "{}/data/{}?version={version}",
                    encode_path(mount),
                    encode_path(path)
                ),
                Some(token),
            ),
            MAX_DATA_BODY,
        )
        .await
    }

    /// `POST :mount/data/:path`: write a new version. `body` is the whole
    /// request (`{"options": {"cas": N}, "data": {...}}`), built by the caller
    /// in a buffer that is wiped on drop; the HTTP stack needs its own copy of
    /// the bytes to send, and that copy cannot be wiped from here (the same
    /// limit as the AppRole login, docs/kv-backend.md). Returns the version
    /// that was written.
    pub async fn write_data(
        &self,
        token: &str,
        mount: &str,
        path: &str,
        body: &[u8],
    ) -> Result<u64, ApiError> {
        let answer = Self::call_write(
            self.request(
                Method::POST,
                &format!("{}/data/{}", encode_path(mount), encode_path(path)),
                Some(token),
            )
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(crate::secret_buf::body(Zeroizing::new(body.to_vec()))),
            MAX_SMALL_BODY,
        )
        .await?;
        let Envelope { data }: Envelope<WrittenBody> = Self::parse(&answer)?;
        Ok(data.version)
    }

    /// `PATCH :mount/metadata/:path` with `application/merge-patch+json`:
    /// set the given `custom_metadata` keys and keep the others. `body` is
    /// `{"custom_metadata": {...}}`.
    pub async fn patch_metadata(
        &self,
        token: &str,
        mount: &str,
        path: &str,
        body: &[u8],
    ) -> Result<(), ApiError> {
        Self::call_write(
            self.request(
                Method::PATCH,
                &format!("{}/metadata/{}", encode_path(mount), encode_path(path)),
                Some(token),
            )
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/merge-patch+json",
            )
            .body(crate::secret_buf::body(Zeroizing::new(body.to_vec()))),
            MAX_SMALL_BODY,
        )
        .await
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests;
