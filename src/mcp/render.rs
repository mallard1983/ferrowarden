//! Plain-text renderings of Ferrowarden's answers, and the error mapping.
//!
//! The structured content of a result carries the data; the text is for
//! harnesses that show only text. Nothing here sees the agent key or the base
//! URL: the one place where text from Ferrowarden's error body is used goes
//! through [`super::client::Redactor`] first.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use base64::Engine as _;
use serde_json::Value;

/// The text rendering of one result is cut off at this many bytes. The
/// structured content is not cut: Ferrowarden already caps response size.
pub const MAX_TEXT_BYTES: usize = 100 * 1024;

/// The most characters of Ferrowarden's own `error` message that are shown.
const MAX_ERROR_MESSAGE_CHARS: usize = 500;

/// Cut `text` to at most `max` bytes on a character boundary and say so.
pub fn truncate_text(text: String, max: usize) -> String {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let total = text.len();
    let mut out = text[..end].to_string();
    let _ = write!(
        out,
        "\n[truncated: showing the first {end} of {total} bytes; the structured content holds the full response]"
    );
    out
}

/// One credential entry of `GET /v1/credentials?detail=true`, as text.
fn push_credential(out: &mut String, entry: &Value) {
    let Some(obj) = entry.as_object() else {
        // A plain name (when the server ignored detail=true).
        if let Some(name) = entry.as_str() {
            let _ = writeln!(out, "- {name}");
        }
        return;
    };
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("(unnamed)");
    match obj.get("type").and_then(Value::as_str) {
        Some(kind) => {
            let _ = writeln!(out, "- {name} ({kind})");
        }
        None => {
            let _ = writeln!(out, "- {name}");
        }
    }
    // A card: its value placeholders, and that every use needs approval.
    if let Some(card) = obj.get("card").and_then(Value::as_object) {
        for (label, p) in card {
            if let Some(p) = p.as_str() {
                let _ = writeln!(out, "    card {label}: {p}");
            }
        }
    }
    if obj.get("approval").and_then(Value::as_str) == Some("every_use") {
        let _ = writeln!(
            out,
            "    approval: a human must approve every single use of this card (if the answer is approval_pending, ask the user to approve it and retry the identical request once; any other answer means the request ran: do not send it again)"
        );
    }
    for (label, key) in [
        ("password", "placeholder"),
        ("username", "username"),
        ("totp", "totp"),
        ("notes", "notes"),
    ] {
        if let Some(p) = obj.get(key).and_then(Value::as_str) {
            let _ = writeln!(out, "    {label}: {p}");
        }
    }
    if let Some(fields) = obj.get("fields").and_then(Value::as_object) {
        for (field, p) in fields {
            if let Some(p) = p.as_str() {
                let _ = writeln!(out, "    field {field:?}: {p}");
            }
        }
    }
    if let Some(unavailable) = obj.get("unavailable_fields").and_then(Value::as_object) {
        for (field, why) in unavailable {
            if let Some(why) = why.as_str() {
                let _ = writeln!(out, "    field {field:?} is not available: {why}");
            }
        }
    }
    // When the credential has to be rotated (its vault item says so).
    if let Some(date) = obj.get("due_date").and_then(Value::as_str) {
        let flag = |key: &str| obj.get(key).and_then(Value::as_bool) == Some(true);
        let _ = if flag("rotation_overdue") {
            writeln!(out, "    rotation: OVERDUE, it was due {date}")
        } else if flag("rotation_due") {
            writeln!(out, "    rotation: due {date}")
        } else {
            writeln!(out, "    rotation: due {date} (not yet)")
        };
    }
    if let Some(why) = obj.get("unavailable").and_then(Value::as_str) {
        let _ = writeln!(out, "    not available: {why}");
    }
    if let Some(hosts) = obj.get("bound_to").and_then(Value::as_array) {
        let hosts: Vec<&str> = hosts.iter().filter_map(Value::as_str).collect();
        if hosts.is_empty() {
            let _ = writeln!(out, "    bound to: no host (it cannot be sent anywhere)");
        } else {
            let _ = writeln!(out, "    bound to: {}", hosts.join(", "));
        }
    }
}

/// Text for the `list_credentials` result. `entries` is the JSON array.
pub fn credentials_text(entries: &[Value]) -> String {
    if entries.is_empty() {
        return "This agent key may use no credentials (the list is empty). \
                If you expected some, tell the user."
            .to_string();
    }
    let mut out = format!(
        "{} credential{} available to this agent key. Copy the placeholders exactly; \
         a credential is only sent to the hosts listed under \"bound to\".\n",
        entries.len(),
        if entries.len() == 1 { "" } else { "s" }
    );
    for entry in entries {
        push_credential(&mut out, entry);
    }
    truncate_text(out, MAX_TEXT_BYTES)
}

/// What a forwarded request came back with.
#[derive(Debug)]
pub struct ForwardedResponse {
    pub status: u64,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub body_encoding: String,
    /// What each `capture` entry of the request did, as lines of text:
    /// `NAME: captured (expires ...)` or `NAME: not_found`.
    pub captures: Vec<String>,
}

impl ForwardedResponse {
    /// Read Ferrowarden's `ProxyResponse` JSON. `None` if it does not have
    /// the documented shape.
    pub fn from_value(value: &Value) -> Option<Self> {
        let obj = value.as_object()?;
        let status = obj.get("status")?.as_u64()?;
        if !(100..=599).contains(&status) {
            return None;
        }
        let headers = obj
            .get("headers")?
            .as_object()?
            .iter()
            .map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
            .collect::<Option<BTreeMap<_, _>>>()?;
        let body = obj.get("body")?.as_str()?.to_string();
        let body_encoding = obj.get("body_encoding")?.as_str()?.to_string();
        // Optional; an entry that does not have the documented shape is left out.
        let captures = obj
            .get("captures")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|c| {
                let name = c.get("as")?.as_str()?;
                let status = c.get("status")?.as_str()?;
                Some(match c.get("expires_at").and_then(Value::as_str) {
                    Some(at) => format!("{name}: {status} (expires {at})"),
                    None => format!("{name}: {status}"),
                })
            })
            .collect();
        Some(Self {
            status,
            headers,
            body,
            body_encoding,
            captures,
        })
    }

    /// Status line, response headers, a blank line, then the body. A base64
    /// body is summarised, not printed.
    pub fn text(&self) -> String {
        let mut out = format!(
            "HTTP {} (the target's response; Ferrowarden forwarded the request)\n",
            self.status
        );
        for (name, value) in &self.headers {
            let _ = writeln!(out, "{name}: {value}");
        }
        out.push('\n');
        if self.body_encoding == "base64" {
            match base64::engine::general_purpose::STANDARD.decode(self.body.as_bytes()) {
                Ok(bytes) => {
                    let _ = write!(
                        out,
                        "[binary response body, {} bytes; the structured content has it as base64]",
                        bytes.len()
                    );
                }
                Err(_) => out.push_str("[binary response body (base64)]"),
            }
        } else if self.body.is_empty() {
            out.push_str("[empty body]");
        } else {
            out.push_str(&self.body);
        }
        if !self.captures.is_empty() {
            out.push_str("\n\nCaptured sessions (use them as {{session:NAME}}):");
            for line in &self.captures {
                let _ = write!(out, "\n- {line}");
            }
        }
        truncate_text(out, MAX_TEXT_BYTES)
    }
}

/// A short reason phrase for the statuses Ferrowarden itself returns.
fn reason(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

/// The stable codes, besides those of an approval, that ask something else of
/// the agent than their status does.
const CODES: [&str; 4] = [
    "outside_window",
    "key_changed",
    "journal_unavailable",
    "shutting_down",
];

/// The code in Ferrowarden's error body when it is one of [`CODES`]. Any
/// other is not returned, so nothing else from the body is echoed as a code.
pub fn error_code(body: &[u8]) -> Option<&'static str> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let code = value.get("code")?.as_str()?;
    CODES.into_iter().find(|known| *known == code)
}

/// The `runs_after` of an error body: when the request may run. Only a time
/// is returned, written again from what was read.
pub fn runs_after(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let time = chrono::DateTime::parse_from_rfc3339(value.get("runs_after")?.as_str()?).ok()?;
    Some(time.to_rfc3339_opts(chrono::SecondsFormat::Secs, false))
}

/// One line of guidance for an answer that came from Ferrowarden itself (not
/// from the target the request was forwarded to). The code says more than the
/// status, where there is one.
pub fn guidance(
    status: u16,
    code: Option<&str>,
    runs_after: Option<&str>,
    retry_after_secs: Option<u64>,
) -> String {
    match code {
        Some("outside_window") => {
            return match runs_after {
                Some(t) => format!(
                    "This request may only run at certain times, and nothing was sent. Retry the \
                     same request after {t}; until then, tell the user."
                ),
                None => "This request may only run at certain times, none of which is near. \
                         Nothing was sent. Do not retry; tell the user."
                    .to_string(),
            }
        }
        Some("key_changed") => {
            return "This agent key's policy was changed, or the key was revoked, while the \
                    request was being handled, and nothing was sent. Retry the same request once; \
                    if it is refused, tell the user."
                .to_string()
        }
        Some("journal_unavailable") => {
            return "Ferrowarden cannot write its audit journal, so it refuses requests. This is \
                    for the operator to fix: tell the user, and do not keep retrying."
                .to_string()
        }
        Some("shutting_down") => {
            return "Ferrowarden is stopping, and nothing was sent. Retry the same request in a \
                    minute or two; tell the user if it does not come back."
                .to_string()
        }
        _ => {}
    }
    match status {
        400 => "Ferrowarden rejected the request as malformed. Fix the request (method, url, \
                headers, body) before trying again; do not resend it unchanged."
            .to_string(),
        401 => "The agent key is missing, invalid or revoked. Retrying will not help; \
                tell the user."
            .to_string(),
        403 => "This request is not allowed for this agent key or target. Do not retry it with \
                other credentials, hosts or methods; tell the user what was refused."
            .to_string(),
        404 => "A credential that passed the earlier checks was not found in the vault. \
                Call list_credentials, and tell the user if it is still missing."
            .to_string(),
        409 => "The request conflicts with how things are now: a name matches more than one \
                vault item or field, or something changed meanwhile. The message says which. \
                Tell the user; do not guess which item is meant."
            .to_string(),
        422 => "A placeholder is malformed or names a credential or field that does not exist. \
                Call list_credentials and copy a ready-made placeholder exactly."
            .to_string(),
        429 => match retry_after_secs {
            Some(secs) => format!("Rate limited. Wait {secs} seconds before the next call."),
            None => "Rate limited. Wait a little before the next call.".to_string(),
        },
        502 => "Ferrowarden could not get an answer from the target (it timed out, refused the \
                connection or sent more than the size limit). This is not a policy refusal; \
                tell the user if it keeps happening."
            .to_string(),
        503 => "Ferrowarden cannot serve requests now, most often because the vault is locked; \
                the message says why. Tell the user; calls will fail until that is put right."
            .to_string(),
        s if (300..400).contains(&s) => {
            "Ferrowarden answered with a redirect. FERROWARDEN_URL may point at the wrong \
             address (a reverse proxy, or a missing or wrong api_prefix); tell the user."
                .to_string()
        }
        _ => "Ferrowarden returned an unexpected error. Tell the user.".to_string(),
    }
}

/// Pull the `error` message out of Ferrowarden's error body, shortened and
/// without control characters. `None` if the body is not Ferrowarden's JSON
/// error shape (a reverse proxy's HTML page, for example, is not echoed).
pub fn error_message(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let message = value.get("error")?.as_str()?;
    let cleaned: String = message
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_ERROR_MESSAGE_CHARS)
        .collect();
    let cleaned = cleaned.trim();
    (!cleaned.is_empty()).then(|| cleaned.to_string())
}

/// The stable code of an approval answer (`approval_pending`,
/// `approval_denied` or `approval_limit_reached`) in Ferrowarden's error body,
/// or `None` for any other body. Only these three known codes are returned,
/// so nothing else from the body is ever echoed as a code.
pub fn approval_code(body: &[u8]) -> Option<&'static str> {
    let value: Value = serde_json::from_slice(body).ok()?;
    match value.get("code")?.as_str()? {
        "approval_pending" => Some("approval_pending"),
        "approval_denied" => Some("approval_denied"),
        "approval_limit_reached" => Some("approval_limit_reached"),
        _ => None,
    }
}

/// The `approval_id` of an `approval_pending` body, if it is the short
/// URL-safe token Ferrowarden makes (anything else is not echoed).
pub fn approval_id(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let id = value.get("approval_id")?.as_str()?;
    (!id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    .then(|| id.to_string())
}

/// What the agent does about an approval answer.
pub fn approval_guidance(
    code: &str,
    approval_id: Option<&str>,
    runs_after: Option<&str>,
) -> String {
    match (code, runs_after) {
        ("approval_pending", Some(t)) => format!(
            "An approval for this request starts at {t}, and nothing was sent. Retry the same \
             request unchanged after then, and follow what that answer says (a credential \
             the approval does not cover may still need one)."
        ),
        ("approval_pending", None) => {
            let which = match approval_id {
                Some(id) => format!(" (approval id {id})"),
                None => String::new(),
            };
            format!(
                "This credential needs a human's approval, and nobody has decided yet{which}. \
                 Ask your human to approve it in the Ferrowarden admin UI, on its Approvals page, \
                 then retry the same request unchanged. Do not try other credentials, hosts or \
                 methods to get around it."
            )
        }
        ("approval_denied", _) => "A human denied this request. Stop: do not retry it, and do not \
                              look for another way to use the credential. Tell the user what \
                              was refused."
            .to_string(),
        _ => "This agent key has too many approval requests open or made recently. Do not retry \
              now: tell the user, and wait for the open ones to be decided or to expire."
            .to_string(),
    }
}

/// The text of a tool error for an approval answer from Ferrowarden: the
/// status, the message, the ids and what to do about it.
pub fn approval_error_text(
    status: u16,
    code: &str,
    message: Option<&str>,
    request_id: Option<&str>,
    approval_id: Option<&str>,
    runs_after: Option<&str>,
) -> String {
    let phrase = reason(status);
    let mut out = format!("Ferrowarden did not send the request: HTTP {status} {phrase}, {code}.");
    match message {
        Some(m) => {
            let _ = write!(out, "\nMessage: {m}");
        }
        None => out.push_str("\nMessage: (none)"),
    }
    if let Some(id) = approval_id {
        let _ = write!(out, "\nApproval ID: {id}");
    }
    if let Some(id) = request_id {
        let _ = write!(out, "\nRequest ID: {id}");
    }
    let _ = write!(
        out,
        "\n{}",
        approval_guidance(code, approval_id, runs_after)
    );
    out
}

/// The text of a tool error for an error answer from Ferrowarden.
pub fn ferrowarden_error_text(
    status: u16,
    code: Option<&str>,
    message: Option<&str>,
    request_id: Option<&str>,
    runs_after: Option<&str>,
    retry_after_secs: Option<u64>,
) -> String {
    let phrase = reason(status);
    let mut out = if phrase.is_empty() {
        format!("Ferrowarden refused or failed the call: HTTP {status}.")
    } else {
        format!("Ferrowarden refused or failed the call: HTTP {status} {phrase}.")
    };
    if let Some(code) = code {
        let _ = write!(out, "\nCode: {code}");
    }
    match message {
        Some(m) => {
            let _ = write!(out, "\nMessage: {m}");
        }
        None => out.push_str("\nMessage: (none)"),
    }
    if let Some(id) = request_id {
        let _ = write!(out, "\nRequest ID: {id}");
    }
    let _ = write!(
        out,
        "\n{}",
        guidance(status, code, runs_after, retry_after_secs)
    );
    out
}

#[cfg(test)]
mod tests;
