//! The one S3 call the archive makes: `PutObject` of a new object, signed
//! with AWS Signature Version 4 in the `Authorization` header. Written here
//! (some 150 lines, checked against AWS's signing test suite) rather than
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
use std::fmt;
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
    /// earlier try whose answer it did not get. Nothing was replaced.
    AlreadyThere,
}

/// Why an upload failed. Carries the status and S3's error code, never a
/// header or the body sent.
#[derive(Debug)]
pub struct PutError(pub String);

impl fmt::Display for PutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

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
    ) -> Result<Put, PutError> {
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
            .map_err(|e| PutError(describe_send_error(&e)))?;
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
        Err(PutError(format!("the store answered {status} ({code})")))
    }

    /// The URL, the `host` header and the canonical path of `key`.
    fn locate(&self, key: &str) -> Result<(reqwest::Url, String, String), PutError> {
        let b = &self.bucket;
        let host = b
            .endpoint
            .host_str()
            .ok_or_else(|| PutError("the endpoint has no host".to_string()))?;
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
            .map_err(|_| PutError("the object URL could not be formed".to_string()))?;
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
        format!("the upload {kind}")
    } else {
        format!("the upload {kind}: {detail}")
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
