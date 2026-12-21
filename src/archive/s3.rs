//! The S3 calls the archive makes: `PutObject` of a new object (the writer),
//! and `ListObjectsV2` and `GetObject` (the review tool, with the reader's own
//! credentials), signed with AWS Signature Version 4 in the `Authorization`
//! header. Written here (checked against AWS's signing test suite) rather than
//! taken from an SDK, to keep the dependencies small (issue #35).
//!
//! The upload can only add: `If-None-Match: *` makes the store refuse a key
//! that already exists, so even credentials that allow overwriting cannot be
//! used through Ferrowarden to replace a segment. The body's SHA-256 goes in
//! `x-amz-checksum-sha256`, which the store checks before it keeps the
//! object, and in the signature. With Object Lock, the object is kept in
//! compliance mode until its retention date, which nobody can shorten.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, SecondsFormat, Utc};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;
use std::fmt;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

use crate::digest::hex;

/// Environment variables the writer's credentials come from; each also has a
/// `_FILE` variant naming a file that holds the value.
pub const ENV_ACCESS_KEY_ID: &str = "FERROWARDEN_AUDIT_S3_ACCESS_KEY_ID";
pub const ENV_SECRET_ACCESS_KEY: &str = "FERROWARDEN_AUDIT_S3_SECRET_ACCESS_KEY";

/// The access key id and its secret. The secret is wiped when dropped and
/// never printed.
#[derive(Clone)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[redacted]")
            .finish()
    }
}

/// One request to sign. `path` is the canonical URI (already encoded) and
/// `query` the canonical query string (pairs sorted and encoded); `headers`
/// must include `host` and `x-amz-date`, and every one of them is signed.
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [(String, String)],
    /// The hex SHA-256 of the body.
    pub payload_hash: &'a str,
}

/// The value of the `Authorization` header for `request`, made at `at`.
pub fn authorization(
    request: &Request<'_>,
    credentials: &Credentials,
    region: &str,
    service: &str,
    at: DateTime<Utc>,
) -> String {
    let mut headers: Vec<(String, String)> = request
        .headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), canonical_value(v)))
        .collect();
    headers.sort();
    let signed = headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let mut canonical = format!("{}\n{}\n{}\n", request.method, request.path, request.query);
    for (k, v) in &headers {
        canonical.push_str(k);
        canonical.push(':');
        canonical.push_str(v);
        canonical.push('\n');
    }
    canonical.push('\n');
    canonical.push_str(&signed);
    canonical.push('\n');
    canonical.push_str(request.payload_hash);

    let date = at.format("%Y%m%d").to_string();
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        amz_date(at),
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let mut key = hmac(
        format!("AWS4{}", credentials.secret_access_key.as_str()).as_bytes(),
        date.as_bytes(),
    );
    for part in [region, service, "aws4_request"] {
        key = hmac(&key, part.as_bytes());
    }
    let signature = hex(&hmac(&key, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
        credentials.access_key_id
    )
}

/// `x-amz-date`'s form: `20150830T123600Z`.
pub fn amz_date(at: DateTime<Utc>) -> String {
    at.format("%Y%m%dT%H%M%SZ").to_string()
}

/// A header value as SigV4 signs it: trimmed, inner runs of spaces as one.
fn canonical_value(v: &str) -> String {
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn hmac(key: &[u8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    mac.update(data);
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

/// SigV4's URI encoding of an object key: every byte but the unreserved
/// ones and `/` as `%XX`. S3 encodes the path once.
pub fn encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// SigV4's URI encoding of a query name or value: every byte but the
/// unreserved ones as `%XX` (so `/` is `%2F`, unlike in a path).
pub fn encode_query_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The canonical query string of `pairs`: names and values encoded, sorted by
/// name and then value. The URL sent carries exactly this string, so what is
/// signed is what the store reads.
pub fn canonical_query(pairs: &[(&str, &str)]) -> String {
    let mut encoded: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| (encode_query_component(k), encode_query_component(v)))
        .collect();
    encoded.sort();
    encoded
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// The hex SHA-256 of nothing, the payload hash of a request with no body.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Where the bucket is and how to sign for it.
#[derive(Debug, Clone)]
pub struct Bucket {
    /// `https://host[:port]`, no path.
    pub endpoint: reqwest::Url,
    pub region: String,
    pub name: String,
    /// `https://host/bucket/key` (true) or `https://bucket.host/key`.
    pub path_style: bool,
}

/// What became of an upload.
#[derive(Debug, PartialEq, Eq)]
pub enum Put {
    /// Stored now.
    Stored,
    /// An object is already under the key (412): Ferrowarden made it on an
    /// earlier try whose answer it did not get (the key holds the hash of
    /// what is in it, so it is the same segment). Nothing was replaced.
    AlreadyThere,
}

/// Why an upload failed. Carries the status and S3's error code, never a
/// header or the body sent.
#[derive(Debug)]
pub struct StoreError(pub String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The HTTPS client for the store: trusts the public roots and, if given,
/// the CA in `ca_file`; no redirects, no proxy; TLS settings of the
/// archive's class under `profile`. The store's certificate is always
/// verified.
pub fn https_client(
    ca_file: Option<&Path>,
    profile: crate::tls::Profile,
) -> Result<reqwest::Client, String> {
    let mut roots = crate::tls::public_roots();
    if let Some(ca) = ca_file {
        let certs = crate::tls::load_pem_certs(ca, "audit.s3.ca_file")?;
        crate::tls::add_roots(&mut roots, &certs)
            .map_err(|_| "audit.s3.ca_file holds a certificate that cannot be a CA")?;
    }
    let tls = crate::tls::client_config(profile, crate::tls::Class::Archive, roots)?;
    crate::tls::http_client(&tls)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(30))
        .no_proxy()
        .user_agent(concat!("ferrowarden/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| "cannot build the audit archive's HTTP client".to_string())
}

/// One object in a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub key: String,
    pub size: u64,
}

/// The most of one listing page that is read.
const LIST_PAGE_LIMIT: usize = 8 * 1024 * 1024;
/// The most pages and objects one listing follows.
const LIST_MAX_PAGES: usize = 100_000;
const LIST_MAX_OBJECTS: usize = 5_000_000;

/// The client: a bucket, credentials, and an HTTPS client that verifies the
/// store's certificate.
pub struct Client {
    pub bucket: Bucket,
    pub credentials: Credentials,
    pub http: reqwest::Client,
}

/// Object Lock's retention for one upload.
#[derive(Debug, Clone, Copy)]
pub struct Retention {
    pub until: DateTime<Utc>,
}

impl Client {
    /// Upload `body` under `key` if nothing is there yet.
    pub async fn put_new(
        &self,
        key: &str,
        body: Vec<u8>,
        retention: Option<Retention>,
        timeout: Duration,
    ) -> Result<Put, StoreError> {
        let (url, host, path) = self.locate(key)?;
        let at = Utc::now();
        let sha = Sha256::digest(&body);
        let mut headers: Vec<(String, String)> = vec![
            ("host".into(), host),
            ("x-amz-date".into(), amz_date(at)),
            ("x-amz-content-sha256".into(), hex(&sha)),
            ("x-amz-checksum-sha256".into(), STANDARD.encode(sha)),
            // AWS asks for an integrity header on uploads under Object
            // Lock: Content-MD5, or a checksum named here.
            ("x-amz-sdk-checksum-algorithm".into(), "SHA256".into()),
            ("if-none-match".into(), "*".into()),
            ("content-type".into(), "application/octet-stream".into()),
            ("content-length".into(), body.len().to_string()),
        ];
        if let Some(r) = retention {
            headers.push(("x-amz-object-lock-mode".into(), "COMPLIANCE".into()));
            headers.push((
                "x-amz-object-lock-retain-until-date".into(),
                r.until.to_rfc3339_opts(SecondsFormat::Secs, true),
            ));
        }
        let auth = authorization(
            &Request {
                method: "PUT",
                path: &path,
                query: "",
                headers: &headers,
                payload_hash: &hex(&sha),
            },
            &self.credentials,
            &self.bucket.region,
            "s3",
            at,
        );
        let mut req = self.http.put(url).timeout(timeout).body(body);
        // reqwest sets `host` and `content-length` itself, to the values
        // signed above.
        for (k, v) in headers
            .iter()
            .filter(|(k, _)| k != "host" && k != "content-length")
        {
            req = req.header(k.as_str(), v.as_str());
        }
        let resp = req
            .header("authorization", auth)
            .send()
            .await
            .map_err(|e| StoreError(describe_send_error(&e)))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(Put::Stored);
        }
        if status == reqwest::StatusCode::PRECONDITION_FAILED {
            return Ok(Put::AlreadyThere);
        }
        // S3's error body is XML with a <Code>; only the code is kept (the
        // message may echo request details).
        let text = read_capped(resp, ERROR_BODY_LIMIT).await;
        let code = xml_code(&text).unwrap_or("no error code");
        Err(StoreError(format!("the store answered {status} ({code})")))
    }

    /// Every object under `prefix` (`ListObjectsV2`, following the
    /// continuation tokens). A page that says it is cut short without giving
    /// a token, or a token seen before, is an error, so a misbehaving store
    /// cannot make this loop or return a listing it did not finish.
    pub async fn list(&self, prefix: &str, timeout: Duration) -> Result<Vec<Object>, StoreError> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        let mut seen: HashSet<String> = HashSet::new();
        for _ in 0..LIST_MAX_PAGES {
            let mut pairs = vec![("list-type", "2"), ("prefix", prefix)];
            if let Some(t) = &token {
                pairs.push(("continuation-token", t.as_str()));
            }
            let resp = self
                .signed_get("", &canonical_query(&pairs), &[], timeout)
                .await?;
            let body = read_ok_body(resp, LIST_PAGE_LIMIT).await?;
            let page = parse_list(&body)?;
            out.extend(page.objects);
            if out.len() > LIST_MAX_OBJECTS {
                return Err(StoreError("the listing holds too many objects".to_string()));
            }
            if !page.truncated {
                return Ok(out);
            }
            let next = page.next.filter(|t| !t.is_empty()).ok_or_else(|| {
                StoreError("the listing is cut short but gives no continuation token".to_string())
            })?;
            if !seen.insert(next.clone()) {
                return Err(StoreError(
                    "the listing repeats a continuation token".to_string(),
                ));
            }
            token = Some(next);
        }
        Err(StoreError("the listing has too many pages".to_string()))
    }

    /// The object under `key`, at most `max_bytes` long (a longer one is an
    /// error, not cut short). If the store gives a SHA-256 checksum with it,
    /// the body must match.
    pub async fn get(
        &self,
        key: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, StoreError> {
        let resp = self
            .signed_get(
                key,
                "",
                &[("x-amz-checksum-mode".to_string(), "ENABLED".to_string())],
                timeout,
            )
            .await?;
        let checksum = resp
            .headers()
            .get("x-amz-checksum-sha256")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        // A multipart object's checksum covers its parts, not the whole.
        let composite = resp
            .headers()
            .get("x-amz-checksum-type")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"COMPOSITE"));
        let body = read_ok_body_bytes(resp, max_bytes).await?;
        if let Some(want) = checksum.filter(|_| !composite) {
            if STANDARD.encode(Sha256::digest(&body)) != want {
                return Err(StoreError(
                    "the object does not match the checksum the store gave".to_string(),
                ));
            }
        }
        Ok(body)
    }

    /// A signed `GET` of `key` (empty: the bucket) with the canonical
    /// `query`, answered 2xx; any other status is an error with the code.
    async fn signed_get(
        &self,
        key: &str,
        query: &str,
        extra: &[(String, String)],
        timeout: Duration,
    ) -> Result<reqwest::Response, StoreError> {
        let (mut url, host, path) = self.locate(key)?;
        if !query.is_empty() {
            url.set_query(Some(query));
        }
        let at = Utc::now();
        let mut headers: Vec<(String, String)> = vec![
            ("host".into(), host),
            ("x-amz-date".into(), amz_date(at)),
            ("x-amz-content-sha256".into(), EMPTY_SHA256.into()),
        ];
        headers.extend(extra.iter().cloned());
        let auth = authorization(
            &Request {
                method: "GET",
                path: &path,
                query,
                headers: &headers,
                payload_hash: EMPTY_SHA256,
            },
            &self.credentials,
            &self.bucket.region,
            "s3",
            at,
        );
        let mut req = self.http.get(url).timeout(timeout);
        for (k, v) in headers.iter().filter(|(k, _)| k != "host") {
            req = req.header(k.as_str(), v.as_str());
        }
        let resp = req
            .header("authorization", auth)
            .send()
            .await
            .map_err(|e| StoreError(describe_send_error(&e)))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let text = read_capped(resp, ERROR_BODY_LIMIT).await;
        let code = xml_code(&text).unwrap_or("no error code");
        Err(StoreError(format!("the store answered {status} ({code})")))
    }

    /// The URL, the `host` header and the canonical path of `key`.
    fn locate(&self, key: &str) -> Result<(reqwest::Url, String, String), StoreError> {
        let b = &self.bucket;
        let host = b
            .endpoint
            .host_str()
            .ok_or_else(|| StoreError("the endpoint has no host".to_string()))?;
        let host = match b.endpoint.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        let (host, path) = if b.path_style {
            (host, format!("/{}/{key}", b.name))
        } else {
            (format!("{}.{host}", b.name), format!("/{key}"))
        };
        let path = encode_path(&path);
        let url = reqwest::Url::parse(&format!("https://{host}{path}"))
            .map_err(|_| StoreError("the object URL could not be formed".to_string()))?;
        Ok((url, host, path))
    }
}

/// A send error without the URL in it (reqwest's own message has it, and the
/// URL is not secret but long); the kind is enough to act on.
fn describe_send_error(e: &reqwest::Error) -> String {
    let kind = if e.is_timeout() {
        "timed out"
    } else if e.is_connect() {
        "could not connect"
    } else if e.is_request() {
        "the request failed"
    } else {
        "failed"
    };
    let mut source = std::error::Error::source(e);
    let mut detail = String::new();
    while let Some(s) = source {
        detail = s.to_string();
        source = s.source();
    }
    if detail.is_empty() {
        format!("the request {kind}")
    } else {
        format!("the request {kind}: {detail}")
    }
}

/// The `<Code>` of an S3 error document, if it is a plain word.
fn xml_code(body: &str) -> Option<&str> {
    let start = body.find("<Code>")? + "<Code>".len();
    let len = body[start..].find("</Code>")?;
    let code = &body[start..start + len];
    (code.len() <= 64 && code.bytes().all(|b| b.is_ascii_alphanumeric())).then_some(code)
}

#[cfg(test)]
mod tests;

/// The most of an error answer's body that is read: S3's error XML is a few
/// hundred bytes, and only its `<Code>` is kept.
const ERROR_BODY_LIMIT: usize = 8 * 1024;

/// The body of `resp` as text, reading at most `limit` bytes (the rest is
/// dropped with the connection). A read that fails gives what was read.
async fn read_capped(mut resp: reqwest::Response, limit: usize) -> String {
    let mut body = Vec::new();
    while body.len() < limit {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let take = chunk.len().min(limit - body.len());
                body.extend_from_slice(&chunk[..take]);
            }
            Ok(None) | Err(_) => break,
        }
    }
    String::from_utf8_lossy(&body).into_owned()
}

/// The body of a 2xx answer, at most `limit` bytes; a longer one is an error
/// (never a cut-short body).
async fn read_ok_body_bytes(
    mut resp: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, StoreError> {
    let too_big = || {
        StoreError(format!(
            "the answer is longer than the {limit} bytes allowed"
        ))
    };
    if resp.content_length().is_some_and(|n| n > limit as u64) {
        return Err(too_big());
    }
    let mut body = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > limit {
                    return Err(too_big());
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(body),
            Err(e) => return Err(StoreError(describe_send_error(&e))),
        }
    }
}

async fn read_ok_body(resp: reqwest::Response, limit: usize) -> Result<String, StoreError> {
    String::from_utf8(read_ok_body_bytes(resp, limit).await?)
        .map_err(|_| StoreError("the listing is not UTF-8".to_string()))
}

/// One page of a `ListObjectsV2` answer.
struct Page {
    objects: Vec<Object>,
    truncated: bool,
    next: Option<String>,
}

/// The longest text kept for one element (a key is at most 1024 bytes).
const XML_TEXT_LIMIT: usize = 8 * 1024;

/// Read a `ListBucketResult`: the `Contents` (`Key`, `Size`), `IsTruncated`
/// and `NextContinuationToken`. Entities in keys are resolved by the parser;
/// anything it cannot resolve is an error.
fn parse_list(xml: &str) -> Result<Page, StoreError> {
    use quick_xml::events::Event;
    let bad = |what: &str| StoreError(format!("the listing could not be read ({what})"));
    let mut reader = quick_xml::Reader::from_str(xml);
    let mut path: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut page = Page {
        objects: Vec::new(),
        truncated: false,
        next: None,
    };
    let (mut key, mut size): (Option<String>, Option<u64>) = (None, None);
    // `IsTruncated` decides whether to go on: it must be there, once.
    let mut truncated: Option<bool> = None;
    loop {
        match reader.read_event().map_err(|_| bad("not valid XML"))? {
            Event::Start(e) => {
                if path.len() >= 6 {
                    return Err(bad("nested too deep"));
                }
                path.push(e.local_name().as_ref().to_string());
                if path[0] != "ListBucketResult" {
                    return Err(bad("not a listing"));
                }
                text.clear();
            }
            Event::Text(t) => {
                text.push_str(&t.xml10_content());
            }
            Event::CData(t) => {
                text.push_str(&t);
            }
            Event::GeneralRef(r) => match r.resolve_char_ref().map_err(|_| bad("bad reference"))? {
                Some(c) => text.push(c),
                None => text.push(match &*r {
                    "amp" => '&',
                    "lt" => '<',
                    "gt" => '>',
                    "quot" => '"',
                    "apos" => '\'',
                    _ => return Err(bad("unknown entity")),
                }),
            },
            Event::End(_) => {
                let names: Vec<&str> = path.iter().map(String::as_str).collect();
                match names.as_slice() {
                    ["ListBucketResult", "Contents", "Key"] => key = Some(text.clone()),
                    ["ListBucketResult", "Contents", "Size"] => {
                        size = Some(text.trim().parse().map_err(|_| bad("bad size"))?);
                    }
                    ["ListBucketResult", "Contents"] => {
                        let (Some(key), Some(size)) = (key.take(), size.take()) else {
                            return Err(bad("an entry lacks its key or size"));
                        };
                        page.objects.push(Object { key, size });
                    }
                    ["ListBucketResult", "IsTruncated"] => {
                        let value = match text.trim() {
                            "true" => true,
                            "false" => false,
                            _ => return Err(bad("bad IsTruncated")),
                        };
                        if truncated.replace(value).is_some() {
                            return Err(bad("IsTruncated given twice"));
                        }
                    }
                    ["ListBucketResult", "NextContinuationToken"] => page.next = Some(text.clone()),
                    _ => {}
                }
                path.pop();
                text.clear();
            }
            Event::Eof => break,
            _ => {}
        }
        if text.len() > XML_TEXT_LIMIT {
            return Err(bad("text too long"));
        }
    }
    if !path.is_empty() || reader.buffer_position() == 0 {
        return Err(bad("incomplete"));
    }
    page.truncated = truncated.ok_or_else(|| bad("no IsTruncated"))?;
    Ok(page)
}
