use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use reqwest::header::HeaderMap;
use reqwest::{Method, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::error::Error as StdError;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

use crate::error::{FerroError, FerroResult};
use crate::net::{BlockedTarget, TargetPolicy};
use crate::proxy::placeholder::{collect_json, scan, Collected};
use crate::proxy::scrub::{
    cards, name_holds_secret, scrub_bytes_with, scrub_json_body, scrub_response_with, ScrubSet,
};
use crate::redact::RedactSet;

/// A header map whose values are zeroed on drop.
/// Zeroizing<HashMap<_,_>> is not possible because HashMap doesn't implement
/// Zeroize — instead we hold values as individual Zeroizing<String> entries.
pub type ZeroizingHeaders = HashMap<String, Zeroizing<String>>;

/// The inner request the agent wants forwarded, with placeholders in place of
/// real credential values. Ferrowarden substitutes credentials before sending.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// A JSON string is sent as-is (raw text body). Any other JSON value is
    /// serialized and sent as JSON.
    pub body: Option<Value>,
}

impl ProxyRequest {
    /// The method, upper-cased. Only meaningful after [`validate`](Self::validate).
    pub fn normalized_method(&self) -> String {
        self.method.to_ascii_uppercase()
    }

    /// Reject requests that are ambiguous even though they parsed: header names
    /// that differ only by case are distinct JSON keys but the same HTTP header,
    /// so the agent could be stacking values the target resolves differently.
    pub fn validate(&self) -> FerroResult<()> {
        // Only the standard methods are forwarded, whatever the key's policy.
        crate::policy::normalize_method(&self.method)?;
        self.check_header_size()?;
        let mut seen = std::collections::HashSet::new();
        for name in self.headers.keys() {
            if !seen.insert(name.to_ascii_lowercase()) {
                return Err(FerroError::InvalidRequest(format!(
                    "header {:?} appears more than once (header names are case-insensitive)",
                    name.chars().take(64).collect::<String>()
                )));
            }
        }
        Ok(())
    }
}

/// The most the names and values of a forwarded request's headers may add up
/// to, in bytes: 64 KiB. A request body may be 2 MiB, and a header value of
/// that size would make the scan for Ferrowarden credentials (every encoding
/// of two keys, slid over every byte of every value) very slow on an async
/// worker. Real headers are a few hundred bytes.
pub const MAX_HEADER_BYTES: usize = 64 * 1024;

impl ProxyRequest {
    /// Refuse a request whose header names and values together are longer than
    /// [`MAX_HEADER_BYTES`] (`400`, `invalid_request`). Run before anything
    /// reads the values. The answer says the size and the limit, never a header.
    pub fn check_header_size(&self) -> FerroResult<()> {
        let total = self.headers.iter().fold(0usize, |sum, (k, v)| {
            sum.saturating_add(k.len()).saturating_add(v.len())
        });
        if total > MAX_HEADER_BYTES {
            return Err(FerroError::InvalidRequest(format!(
                "the headers of the forwarded request add up to {total} bytes (names and values); the most is {MAX_HEADER_BYTES}"
            )));
        }
        Ok(())
    }
}

/// Header names that carry a Ferrowarden credential. They belong on the outer
/// request, never on the one forwarded to a target.
const FERROWARDEN_AUTH_HEADERS: [&str; 2] = ["x-agent-key", "x-admin-key"];

/// Header names that name the host a request is for, or a path to rewrite. The
/// host comes from the URL alone: it is what the credential's hosts were
/// checked against, and a proxy in front of the target would route by these
/// instead (docs/security.md, property 13).
const ROUTING_HEADERS: [&str; 5] = [
    "host",
    "x-forwarded-host",
    "forwarded",
    "x-original-url",
    "x-rewrite-url",
];

/// Header names that tell a target to treat the request as another method. The
/// method comes from the request alone: it is what the key's policy and the
/// approval looked at.
const METHOD_HEADERS: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

impl ProxyRequest {
    /// Refuse a request that sets a header which could send it to another
    /// virtual host than the URL's: `Host`, `X-Forwarded-Host`, `Forwarded`,
    /// `X-Original-URL` or `X-Rewrite-URL`; or one that names another method:
    /// `X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override`. Any
    /// case, and with `_` for `-`, which many servers read as the same name.
    /// Only the name goes into the error.
    pub fn check_no_routing_headers(&self) -> FerroResult<()> {
        for name in self.headers.keys() {
            let read_as = name.to_ascii_lowercase().replace('_', "-");
            let why = if ROUTING_HEADERS.contains(&read_as.as_str()) {
                "the host comes from the URL alone"
            } else if METHOD_HEADERS.contains(&read_as.as_str()) {
                "the method comes from the request's `method` alone"
            } else {
                continue;
            };
            return Err(FerroError::ForbiddenHeader(format!(
                "header {:?} is not allowed on a forwarded request: {why}",
                name.chars().take(64).collect::<String>()
            )));
        }
        Ok(())
    }

    /// Refuse a request whose headers are, or carry, a Ferrowarden credential
    /// (docs/security.md, property 9): a header named `X-Agent-Key` or
    /// `X-Admin-Key` (any case), or a value that contains one of `secrets`
    /// (the calling key's token, the admin key), as it is or in one of the
    /// encodings the response scrubber knows, or inside `Authorization: Basic`.
    ///
    /// Values are compared in constant time over every window of the value, so
    /// the time says nothing about how much of a secret a guess matched. Only
    /// the header's name goes into the error, never a value.
    pub fn check_no_ferrowarden_credentials(&self, secrets: &[&str]) -> FerroResult<()> {
        // The scan is slow in the size of the headers: never over more than
        // the limit, whatever called it.
        self.check_header_size()?;
        let variants: Vec<Zeroizing<String>> = secrets
            .iter()
            .flat_map(|s| crate::proxy::scrub::variants(s))
            .collect();
        for (name, value) in &self.headers {
            let refuse = || {
                FerroError::ForbiddenHeader(format!(
                    "header {:?} is, or carries, a Ferrowarden credential; it belongs on the request to Ferrowarden, not on the forwarded one",
                    name.chars().take(64).collect::<String>()
                ))
            };
            let lower = name.to_ascii_lowercase();
            let mut hit = FERROWARDEN_AUTH_HEADERS.contains(&lower.as_str());
            hit |= variants.iter().fold(false, |acc, v| {
                acc | contains_ct(value.as_bytes(), v.as_bytes())
            });
            if let Some(basic) = value
                .trim_start()
                .get(..6)
                .filter(|p| p.eq_ignore_ascii_case("basic "))
                .map(|_| value.trim_start()[6..].trim())
            {
                // Padded or not, standard or URL-safe: the first alphabet
                // that decodes it.
                let decoded = [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD]
                    .iter()
                    .find_map(|engine| engine.decode(basic).ok());
                if let Some(decoded) = decoded {
                    let decoded = Zeroizing::new(decoded);
                    hit |= variants
                        .iter()
                        .fold(false, |acc, v| acc | contains_ct(&decoded, v.as_bytes()));
                }
            }
            if hit {
                return Err(refuse());
            }
        }
        Ok(())
    }
}

/// Whether `needle` occurs in `haystack`, without stopping at the first match
/// or at a mismatch inside a window.
fn contains_ct(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let mut found = 0u8;
    for window in haystack.windows(needle.len()) {
        let diff = window
            .iter()
            .zip(needle)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        found |= (diff == 0) as u8;
    }
    found != 0
}

/// The response returned to the agent after scrubbing.
#[derive(Debug, Serialize)]
pub struct ProxyResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: String,
    /// "utf8" when `body` is the text of the response, "base64" when the
    /// response was not valid UTF-8 and `body` is its base64 encoding.
    pub body_encoding: &'static str,
    /// Size of the upstream response body before scrubbing and encoding, for
    /// the `http.response.body.bytes` event field and the response-size
    /// metric. Never sent to the agent.
    #[serde(skip)]
    pub upstream_bytes: usize,
    /// What became of each `capture` entry of the request, in request order.
    /// Left out when the request had none. Never holds a value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub captures: Option<Vec<crate::sessions::CaptureResult>>,
    /// What the TLS handshake with the target negotiated, for the `tls`
    /// fields of the `forward` event; `None` for plain HTTP. Never sent to
    /// the agent.
    #[serde(skip)]
    pub tls: Option<crate::tls::Negotiated>,
}

/// Limits applied to one forwarded request.
pub struct ForwardLimits {
    pub timeout: Duration,
    pub max_response_bytes: usize,
    /// The TLS configuration of the request: the public roots and
    /// `forward_ca_file`, with the `forward` crypto profile.
    pub tls: Arc<rustls::ClientConfig>,
}

/// What the target answered, before anything is removed from it. Held only
/// inside Ferrowarden: capture reads it, then [`render_response`] scrubs it.
/// The body is wiped on drop.
pub struct UpstreamResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Zeroizing<Vec<u8>>,
    /// What the TLS handshake negotiated; `None` for plain HTTP. Each request
    /// has a client of its own, so its connection is new and the handshake
    /// is this request's.
    pub tls: Option<crate::tls::Negotiated>,
}

impl UpstreamResponse {
    /// Whether the body arrived in a content coding (`Content-Encoding` other
    /// than `identity`, a list included). Such a body cannot be scrubbed, or
    /// read for a capture, because a secret in it does not appear as its own
    /// bytes. Ferrowarden asks for `identity` and does not decode, so this is
    /// a target that ignores the request.
    pub fn is_content_encoded(&self) -> bool {
        self.headers
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter()
            .any(|v| match v.to_str() {
                Ok(text) => text
                    .split(',')
                    .map(str::trim)
                    .any(|c| !c.is_empty() && !c.eq_ignore_ascii_case("identity")),
                Err(_) => true,
            })
    }
}

/// Request headers an agent may not set on the forwarded request, because
/// Ferrowarden sets them itself or because they would let a secret past the
/// scrubber (docs/security.md, properties 8 and 20): `Accept-Encoding` (the
/// request always says `identity`, so the answer is not compressed) and
/// `Range` / `If-Range` (a range could return a secret in slices that each
/// escape an exact-value match). They are dropped, not refused.
fn is_dropped_request_header(lower: &str) -> bool {
    matches!(lower, "accept-encoding" | "range" | "if-range")
}

/// Which of a request's headers are sent on. The Ferrowarden-internal ones
/// (`x-fw-*`) are not, nor the hop-by-hop ones (this is an ordinary forward,
/// not a tunnel): the fixed ones, and any the request's `Connection` header
/// names; nor those of [`is_dropped_request_header`].
struct SentHeaders {
    nominated: Vec<String>,
}

impl SentHeaders {
    fn of(substituted: &ZeroizingHeaders) -> Self {
        Self {
            nominated: connection_nominated(
                substituted
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
                    .map(|(_, v)| v.as_str()),
            ),
        }
    }

    fn sends(&self, name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        !(lower.starts_with("x-fw-")
            || is_hop_by_hop(&lower)
            || is_dropped_request_header(&lower)
            || self.nominated.contains(&lower))
    }
}

/// Whether a part of `req` that reaches the target has a placeholder in it,
/// so that a credential goes out. A header that is not sent on does not
/// count, nor does the URL's fragment. `substituted` is the headers as
/// [`send_request`] gets them.
pub fn sends_a_credential(req: &ProxyRequest, substituted: &ZeroizingHeaders) -> bool {
    // What cannot be read counts: a record too many, not one too few.
    let holds = |text: &str| scan(text).map_or(true, |found| !found.is_empty());
    let sent = SentHeaders::of(substituted);
    let in_headers = req
        .headers
        .iter()
        .any(|(name, value)| sent.sends(name) && holds(value));
    let in_body = req.body.as_ref().is_some_and(|body| {
        let mut found = Collected::default();
        collect_json(body, &mut found).is_err()
            || !found.vault.is_empty()
            || !found.sessions.is_empty()
    });
    // The first placeholder of the URL is sent unless the fragment has begun
    // before it. A `#` inside a placeholder is part of its name.
    let in_url = scan(&req.url).map_or(true, |found| {
        found
            .first()
            .is_some_and(|first| !req.url[..first.start].contains('#'))
    });
    in_headers || in_body || in_url
}

/// Send a fully-substituted request to its target and read the whole answer.
///
/// `target` is the parsed URL with credentials already substituted; it has
/// been checked against the target policy for scheme and IP-literal hosts.
/// Name-based hosts are checked at DNS resolution time by the policy resolver.
pub async fn send_request(
    method: &str,
    target: &Url,
    substituted_headers: ZeroizingHeaders,
    substituted_body: Option<Zeroizing<String>>,
    policy: &Arc<TargetPolicy>,
    limits: &ForwardLimits,
) -> FerroResult<UpstreamResponse> {
    let method = Method::from_bytes(method.to_uppercase().as_bytes())
        .map_err(|_| FerroError::InvalidTargetUrl(format!("Invalid HTTP method: {}", method)))?;

    let port = target
        .port_or_known_default()
        .ok_or_else(|| FerroError::InvalidTargetUrl("Target URL has no port".to_string()))?;

    let client = crate::tls::http_client(&limits.tls)
        .timeout(limits.timeout)
        // Do not follow redirects — the agent should see the real response,
        // and a redirect must not carry credentials to another host.
        .redirect(reqwest::redirect::Policy::none())
        // Ignore HTTP(S)_PROXY: a proxy would resolve the target itself and
        // bypass the policy resolver.
        .no_proxy()
        .dns_resolver(policy.resolver(port))
        .build()
        .map_err(|_| FerroError::Internal("failed to build HTTP client".to_string()))?;

    let mut req = client.request(method, target.clone());

    // Apply substituted headers, `Authorization` with the real credential
    // value among them. The Ferrowarden agent key header is never forwarded:
    // it only exists on the outer request.
    let sent_headers = SentHeaders::of(&substituted_headers);
    for (key, value) in substituted_headers {
        if !sent_headers.sends(&key) {
            continue;
        }
        // The value itself goes to the HTTP library, not a copy of it: the
        // library wipes it when it lets go (the bytes it writes to the socket
        // are its own, see `crate::secret_buf`).
        let name = reqwest::header::HeaderName::from_bytes(key.as_bytes())
            .map_err(|_| FerroError::ForwardFailed(INVALID_HEADERS.to_string()))?;
        let value = crate::secret_buf::header_value(value)
            .map_err(|_| FerroError::ForwardFailed(INVALID_HEADERS.to_string()))?;
        req = req.header(name, value);
    }

    // Always ask for the body as it is: a compressed one cannot be scrubbed.
    req = req.header(
        reqwest::header::ACCEPT_ENCODING,
        reqwest::header::HeaderValue::from_static("identity"),
    );

    if let Some(body) = substituted_body {
        let mut body = body;
        let bytes = Zeroizing::new(std::mem::take(&mut *body).into_bytes());
        req = req.body(crate::secret_buf::body(bytes));
    }

    let (sent, tls) = crate::tls::observe(req.send()).await;
    let mut resp = sent.map_err(|e| map_send_error(&e))?;

    let status = resp.status().as_u16();

    if let Some(len) = resp.content_length() {
        if len > limits.max_response_bytes as u64 {
            return Err(FerroError::ResponseTooLarge(limits.max_response_bytes));
        }
    }

    let headers = resp.headers().clone();

    // Read the body in chunks so an oversized response is rejected without
    // being buffered in full.
    // The buffer is a wiping one: the body can hold an echoed credential or a
    // login token, and growth must not leave the old block unwiped. It starts
    // at the declared length (already checked against the limit), or a small
    // block when the target gave none.
    let hint = resp
        .content_length()
        .map_or(8 * 1024, |len| len as usize)
        // A declared length is only a claim: reserve at most 64 KiB up front,
        // and let the (wiping) buffer grow as bytes actually arrive.
        .min(64 * 1024)
        .min(limits.max_response_bytes);
    let mut raw = crate::secret_buf::WipingBuf::with_capacity(hint);
    let mut total = 0usize;
    while let Some(chunk) = resp.chunk().await.map_err(|e| map_send_error(&e))? {
        total += chunk.len();
        if total > limits.max_response_bytes {
            return Err(FerroError::ResponseTooLarge(limits.max_response_bytes));
        }
        // Writing to the buffer cannot fail.
        let _ = io::Write::write_all(&mut raw, &chunk);
    }

    Ok(UpstreamResponse {
        status,
        headers,
        body: raw.into_inner(),
        tls,
    })
}

/// Turn the target's answer into the response the agent gets: hop-by-hop
/// headers dropped, and `secrets` removed (every encoding of each, replaced
/// with the text it carries) from header values, the body and any error.
///
/// `card` is set when the request used a payment card: the answer is then
/// also scrubbed of the shapes a card's security code and number come back
/// in (`proxy::scrub::cards`), which exact-value scrubbing cannot cover.
/// The body returned in place of a non-text response to a request that used
/// a payment card.
pub const CARD_BINARY_WITHHELD: &str =
    "[WITHHELD: a response that is not text is not returned for a request that used a payment card]";

/// The body returned in place of a response that arrived in a content coding
/// (`Content-Encoding` other than `identity`).
pub const ENCODED_BODY_WITHHELD: &str =
    "[WITHHELD: the target compressed this response, and a compressed body cannot be checked for secrets]";

/// The body returned in place of a text response that holds the name of a
/// `json_fields` rule but cannot be read as JSON: a false positive is
/// preferred to a leak.
pub const REDACT_UNREADABLE_WITHHELD: &str =
    "[WITHHELD: the response holds the name of a field a redaction rule of a credential the request used names, and cannot be read as JSON to redact it]";

/// The body returned in place of a response that is not text, when a
/// redaction rule of a credential the request used would change it: it cannot
/// be edited in place.
pub const REDACT_BINARY_WITHHELD: &str =
    "[WITHHELD: the response is not text, and a redaction rule of a credential the request used matches it]";

/// What joins the values of a header that was sent more than once: a comma,
/// as RFC 9110 section 5.3 allows. A `Set-Cookie` can hold a comma itself
/// (`Expires`), so its values are one to a line; no header value can hold a
/// line break.
fn repeated_separator(lower_name: &str) -> &'static str {
    if lower_name == "set-cookie" {
        "\n"
    } else {
        ", "
    }
}

/// The token of the `Authorization: Basic` header that the HTTP client makes
/// of the user and password in `url`, when it has either: the value goes out
/// in that form, so it can come back in it.
pub fn basic_token(url: &Url) -> Option<Zeroizing<String>> {
    let decoded = |part: &str| {
        urlencoding::decode(part)
            .ok()
            .map(|text| Zeroizing::new(text.into_owned()))
    };
    let user = decoded(url.username())?;
    let password = url.password().and_then(decoded);
    if user.is_empty() && password.is_none() {
        return None;
    }
    let pair = Zeroizing::new(format!(
        "{}:{}",
        user.as_str(),
        password.as_ref().map_or("", |p| p.as_str())
    ));
    Some(Zeroizing::new(STANDARD.encode(pair.as_bytes())))
}

/// The body returned in place of an answer that could not be checked in time
/// ([`crate::proxy::scrub::pool`]).
pub const UNCHECKED_WITHHELD: &str =
    "[WITHHELD: the response could not be checked for credentials in time]";

/// [`render_response`] away from the threads that serve requests, with a time
/// limit. An answer that is not checked by then is withheld, headers too;
/// its status is returned, since the request was sent.
pub async fn render_response_bounded(
    up: UpstreamResponse,
    secrets: ScrubSet,
    card: bool,
    redact: RedactSet,
) -> ProxyResponse {
    let (status, upstream_bytes, tls) = (up.status, up.body.len(), up.tls);
    crate::proxy::scrub::pool::run(move || render_response(&up, &secrets, card, &redact))
        .await
        .unwrap_or_else(|| ProxyResponse {
            status,
            headers: HashMap::new(),
            body: UNCHECKED_WITHHELD.to_string(),
            body_encoding: "utf8",
            upstream_bytes,
            captures: None,
            tls,
        })
}

/// [`render_response`] takes `redact`, the rules ([`crate::redact`]) of every
/// credential the request used (a session's sources included) that remove
/// what exact-value scrubbing cannot know: they run after it and the general
/// patterns, on the body and on header values. A header whose name a pattern
/// matches is left out, as one whose name holds a secret is.
pub fn render_response(
    up: &UpstreamResponse,
    secrets: &ScrubSet,
    card: bool,
    redact: &RedactSet,
) -> ProxyResponse {
    let encoded = up.is_content_encoded();
    // Collect response headers — filter out transfer-encoding and similar
    // hop-by-hop headers that shouldn't be proxied (the fixed ones and any
    // the `Connection` header names) — and scrub every value. A header whose
    // *name* holds a secret (or, for a card forward, a card shape) is left
    // out whole: a name can't be redacted without making another header.
    let nominated = connection_nominated(
        up.headers
            .get_all(reqwest::header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok()),
    );
    let mut resp_headers: HashMap<String, String> = HashMap::new();
    for (name, value) in up
        .headers
        .iter()
        .filter(|(name, _)| {
            let name = name.as_str();
            !(is_hop_by_hop(name)
                || name == "content-length"
                // The body is withheld when it is encoded, so the header that
                // says how to decode it goes too.
                || (encoded && name == "content-encoding")
                || nominated.iter().any(|n| n == name))
        })
        .filter(|(name, _)| {
            let name = name.as_str();
            !name_holds_secret(name, secrets)
                && !(card && cards::scrub_text(name) != name)
                && !redact.matches(name)
        })
        .filter_map(|(name, value)| {
            value.to_str().ok().map(|v| {
                // A value the patterns take too long to read is not returned.
                let scrubbed = redact
                    .redact_patterns(&scrub_response_with(v, secrets))
                    .unwrap_or_else(|| crate::proxy::scrub::REDACTED.to_string());
                (
                    name.to_string(),
                    if card {
                        cards::scrub_text(&scrubbed)
                    } else {
                        scrubbed
                    },
                )
            })
        })
    {
        // A header the target sent more than once keeps every value.
        match resp_headers.entry(name) {
            Entry::Vacant(free) => {
                free.insert(value);
            }
            Entry::Occupied(mut sent) => {
                let between = repeated_separator(sent.key());
                let all = sent.get_mut();
                all.push_str(between);
                all.push_str(&value);
            }
        }
    }

    for (name, shown) in &mut resp_headers {
        let sent: Vec<&str> = up
            .headers
            .get_all(name.as_str())
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        if sent.len() < 2 {
            continue;
        }
        // Each value was checked on its own; joined, they can make a secret
        // or a shape that a pattern finds and that no one of them holds.
        let between = repeated_separator(name);
        // The steps each value went through, card numbers and codes too.
        let checked = |text: &str| {
            redact
                .redact_patterns(&scrub_response_with(text, secrets))
                .map(|done| if card { cards::scrub_text(&done) } else { done })
        };
        let alone: Option<Vec<String>> = sent.iter().map(|v| checked(v)).collect();
        let joined = checked(&sent.join(between));
        if secrets.is_made_by_joining(&sent, between)
            || alone.is_none()
            || joined != alone.map(|a| a.join(between))
        {
            *shown = crate::proxy::scrub::REDACTED.to_string();
        }
    }

    let (body, body_encoding) = match std::str::from_utf8(&up.body) {
        _ if encoded => (ENCODED_BODY_WITHHELD.to_string(), "utf8"),
        Ok(text) => {
            // The members named by the rules are found in the body as the
            // target sent it: scrubbing a value can rename a member.
            let masked = if redact.is_empty() {
                Some(text.to_string())
            } else {
                redact.redact_json(text)
            }
            .map(Zeroizing::new);
            let redacted = masked.and_then(|masked| {
                let scrubbed = scrub_json_body(&masked, secrets);
                if redact.is_empty() {
                    Some(scrubbed)
                } else {
                    redact.redact_patterns(&scrubbed)
                }
            });
            match redacted {
                None => (REDACT_UNREADABLE_WITHHELD.to_string(), "utf8"),
                Some(scrubbed) => (
                    if card {
                        cards::scrub_body(&scrubbed)
                    } else {
                        scrubbed
                    },
                    "utf8",
                ),
            }
        }
        // A body that is not text can't be checked for a security code or a
        // card number in every encoding it might use: in answer to a request
        // that used a card, it is withheld.
        Err(_) if card => (CARD_BINARY_WITHHELD.to_string(), "utf8"),
        Err(_) => {
            let scrubbed = Zeroizing::new(scrub_bytes_with(&up.body, secrets));
            // The rules read text: they are tried on the text the bytes make
            // (a byte that is not UTF-8 becomes a replacement character, and
            // an ASCII secret is not touched by that), and a body one of them
            // would change is withheld.
            let text = Zeroizing::new(String::from_utf8_lossy(&scrubbed).into_owned());
            // And on the text of the bytes as they arrived: scrubbing can
            // rename a member there too.
            let original = Zeroizing::new(String::from_utf8_lossy(&up.body).into_owned());
            if !redact.is_empty() && (redact.would_change(&text) || redact.would_change(&original))
            {
                (REDACT_BINARY_WITHHELD.to_string(), "utf8")
            } else {
                (STANDARD.encode(&*scrubbed), "base64")
            }
        }
    };

    ProxyResponse {
        status: up.status,
        headers: resp_headers,
        body,
        body_encoding,
        upstream_bytes: up.body.len(),
        captures: None,
        tls: up.tls,
    }
}

/// The hop-by-hop headers of RFC 9110 section 7.6.1 (lower case): meaningful
/// for one connection only, never forwarded in either direction.
fn is_hop_by_hop(lower: &str) -> bool {
    matches!(
        lower,
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// The header names (lower case) that `Connection` header values nominate as
/// hop-by-hop.
fn connection_nominated<'a>(values: impl Iterator<Item = &'a str>) -> Vec<String> {
    values
        .flat_map(|v| v.split(','))
        .map(|n| n.trim().to_ascii_lowercase())
        .filter(|n| !n.is_empty())
        .collect()
}

/// Map a reqwest error to a FerroError without ever including the URL: the
/// URL has credentials substituted into it, and reqwest's Display output
/// includes it ("error sending request for url (...)").
const INVALID_HEADERS: &str = "invalid request (check header names and values)";

fn map_send_error(e: &reqwest::Error) -> FerroError {
    let mut source: Option<&(dyn StdError + 'static)> = e.source();
    while let Some(err) = source {
        if let Some(blocked) = err.downcast_ref::<BlockedTarget>() {
            return FerroError::TargetBlocked(blocked.0.clone());
        }
        source = err.source();
    }
    let msg = if e.is_timeout() {
        "request to target timed out"
    } else if e.is_connect() {
        "could not connect to target"
    } else if e.is_body() || e.is_decode() {
        "failed to read target response"
    } else if e.is_builder() {
        "invalid request (check header names and values)"
    } else {
        "request to target failed"
    };
    tracing::debug!(error = %e.without_url_ref(), "forward error");
    FerroError::ForwardFailed(msg.to_string())
}

/// reqwest's `without_url` consumes the error; this helper formats a
/// borrowed error without its URL for debug logging.
trait WithoutUrlRef {
    fn without_url_ref(&self) -> String;
}

impl WithoutUrlRef for reqwest::Error {
    fn without_url_ref(&self) -> String {
        let mut parts = Vec::new();
        let mut source: Option<&(dyn StdError + 'static)> = self.source();
        while let Some(err) = source {
            parts.push(err.to_string());
            source = err.source();
        }
        if parts.is_empty() {
            "unknown error".to_string()
        } else {
            parts.join(": ")
        }
    }
}

#[cfg(test)]
mod tests;
