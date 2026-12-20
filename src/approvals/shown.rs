//! What an approver is shown of a request that one approval lets through: the
//! whole request as the agent wrote it, with placeholders and never a value.
//!
//! It is kept to the surfaces where an SSH command's `argv` is shown (the
//! admin API, the approval page and the page behind a notification link), and
//! is in no event, notification, metric or log: the agent can have put
//! anything in it, a secret of its own included.

use serde_json::{json, Value};

use crate::proxy::forward::ProxyRequest;
use crate::sessions::CaptureSpec;

/// The most bytes of one text shown to the approver. A longer one is marked
/// as cut, with its length and its hash.
pub const MAX_SHOWN_TEXT_BYTES: usize = 16 * 1024;

/// A text the agent wrote, as the approver sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownText {
    /// The text, or its beginning when `cut`.
    pub text: String,
    /// The length of the whole text, in bytes.
    pub bytes: usize,
    pub cut: bool,
    /// The SHA-384 of the whole text, in lower-case hex.
    pub sha384: String,
}

impl ShownText {
    pub fn new(text: &str) -> Self {
        let mut end = text.len().min(MAX_SHOWN_TEXT_BYTES);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        Self {
            text: visible(&text[..end]),
            bytes: text.len(),
            cut: end < text.len(),
            sha384: crate::digest::sha384_hex(text.as_bytes()),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "text": self.text,
            "bytes": self.bytes,
            "cut": self.cut,
            "sha384": self.sha384,
        })
    }
}

/// `text` with every character that shows nothing, or changes how the text
/// around it is shown, written as its code (`\u{202e}`): a request could
/// otherwise read as another one than it is. Line breaks and tabs stay.
pub fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let hidden = (c.is_control() && c != '\n' && c != '\t')
            || matches!(c,
                '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
                | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}');
        if hidden {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// A value the request asks Ferrowarden to keep from the answer, as a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownCapture {
    pub from: String,
    pub name: String,
}

/// One forward request, as the approver sees it. Its method is on the
/// approval itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestShown {
    pub url: ShownText,
    /// Every header, by name. They are never cut: together they are at most
    /// 64 KiB, which the request was already held to.
    pub headers: Vec<(String, String)>,
    /// A body that is a JSON value is written over several lines, for reading.
    pub body: Option<ShownText>,
    pub captures: Vec<ShownCapture>,
}

impl RequestShown {
    pub fn new(req: &ProxyRequest, capture: Option<&[CaptureSpec]>) -> Self {
        let mut headers: Vec<(String, String)> = req
            .headers
            .iter()
            .map(|(name, value)| (visible(name), visible(value)))
            .collect();
        headers.sort_unstable();
        let body = match &req.body {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => Some(ShownText::new(text)),
            // Writing a JSON value as text cannot fail.
            Some(json) => Some(ShownText::new(&format!("{json:#}"))),
        };
        Self {
            url: ShownText::new(&super::whole_url_as_sent(&req.url)),
            headers,
            body,
            captures: capture
                .unwrap_or_default()
                .iter()
                .map(|c| ShownCapture {
                    from: visible(&c.from),
                    name: visible(&c.name),
                })
                .collect(),
        }
    }

    /// The JSON of the admin API (`request` of an approval).
    pub fn to_json(&self) -> Value {
        json!({
            "url": self.url.to_json(),
            "headers": self.headers.iter()
                .map(|(name, value)| json!({ "name": name, "value": value }))
                .collect::<Vec<_>>(),
            "body": self.body.as_ref().map(ShownText::to_json),
            "capture": self.captures.iter()
                .map(|c| json!({ "from": c.from, "as": c.name }))
                .collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(body: Value) -> ProxyRequest {
        serde_json::from_value(json!({
            "method": "POST",
            "url": "https://h.example/a?b={{vault:x}}",
            "headers": { "X-B": "2", "Authorization": "Bearer {{vault:x}}" },
            "body": body,
        }))
        .unwrap()
    }

    #[test]
    fn everything_the_agent_wrote_is_shown_with_its_placeholders() {
        let capture: Vec<CaptureSpec> =
            serde_json::from_value(json!([{ "from": "json:/t", "as": "tok" }])).unwrap();
        let shown = RequestShown::new(&request(json!({ "a": "{{vault:x}}" })), Some(&capture));
        assert!(shown.url.text.ends_with("/a?b={{vault:x}}"));
        assert_eq!(
            shown.headers,
            [
                ("Authorization".into(), "Bearer {{vault:x}}".into()),
                ("X-B".into(), "2".into())
            ]
        );
        let body = shown.body.unwrap();
        assert_eq!(body.text, "{\n  \"a\": \"{{vault:x}}\"\n}");
        assert!(!body.cut);
        assert_eq!(
            (
                shown.captures[0].from.as_str(),
                shown.captures[0].name.as_str()
            ),
            ("json:/t", "tok")
        );
        // A body sent as text is shown as it is, and none as none.
        let text = RequestShown::new(&request(json!("a=1&b={{vault:x}}")), None);
        assert_eq!(text.body.unwrap().text, "a=1&b={{vault:x}}");
        assert_eq!(RequestShown::new(&request(Value::Null), None).body, None);
    }

    #[test]
    fn a_long_text_is_cut_between_characters_and_says_so() {
        let whole = format!("{}é and the end", "a".repeat(MAX_SHOWN_TEXT_BYTES - 1));
        let shown = ShownText::new(&whole);
        assert!(shown.cut);
        assert_eq!(shown.text, "a".repeat(MAX_SHOWN_TEXT_BYTES - 1));
        assert_eq!(shown.bytes, whole.len());
        assert_eq!(shown.sha384, crate::digest::sha384_hex(whole.as_bytes()));
        let fits = ShownText::new(&"a".repeat(MAX_SHOWN_TEXT_BYTES));
        assert!(!fits.cut);
    }

    #[test]
    fn characters_that_hide_or_reorder_text_are_shown_by_their_code() {
        let shown = ShownText::new("a\u{202e}b\u{200b}c\u{0}\td\r\n\u{e0041}é");
        assert_eq!(
            shown.text,
            "a\\u{202e}b\\u{200b}c\\u{0}\td\\u{d}\n\\u{e0041}é"
        );
    }
}
