//! Identifying one forward request that uses a payment card, for the human's
//! approval of it (docs/approvals.md, "Cards: every use").
//!
//! A card is used with the approval of exactly one request. The approval is
//! kept against a **fingerprint of the request exactly as the agent sent it**:
//! so that what the human decided on is what is sent, the agent cannot swap in
//! a different request (another URL, header, body or card) under an approval
//! it was given for a harmless-looking one, and an approval cannot be reused
//! for a later request that happens to look the same to a person.
//!
//! The fingerprint is a SHA-384 over the agent key's id, the method, the full
//! URL before substitution, the header names and values before substitution
//! (sorted by name), the body before substitution, the `capture` entries, and
//! the card items the request uses with the values it uses, and the vault
//! item id behind every name the request uses (an item replaced under the
//! same name is not the one the human approved). It is computed
//! from the request as sent, so it holds placeholders, never a card value, and
//! it is itself never shown: the human sees the key, the card and the whole
//! request it was made from (`approvals::RequestShown`).

use serde::Serialize;
use serde_json::Value;

use crate::approvals::CardDetail;
use crate::error::{FerroError, FerroResult};
use crate::proxy::forward::ProxyRequest;
use crate::sessions::CaptureSpec;

/// What a fingerprint is made of, in a fixed order.
#[derive(Serialize)]
struct Canonical<'a> {
    /// Keeps this fingerprint apart from every other kind's.
    purpose: &'static str,
    agent: &'a str,
    method: &'a str,
    url: &'a str,
    /// Sorted by name, then value.
    headers: Vec<(&'a str, &'a str)>,
    body: Option<&'a Value>,
    /// `capture` entries in the order sent: where from, as which name, for how
    /// long.
    capture: Vec<(&'a str, &'a str, Option<u64>)>,
    /// Card item -> the values used.
    cards: Vec<(&'a str, &'a [String])>,
    /// The other items the request uses.
    others: &'a [String],
    /// Name -> vault item id, for every item the request uses.
    items: &'a std::collections::BTreeMap<String, String>,
    /// Session name -> the item it came from, for every session the request
    /// uses (the approval covers those items too).
    sessions: &'a [(String, String)],
}

/// The fingerprint of `req` as `agent_id` sent it, using the card items and
/// values of `cards`. Any change to the key, the method, the URL, a header
/// (name or value), the body, a capture entry or the cards gives another one.
/// Fails (the request is then refused) rather than ever returning a
/// fingerprint that is the same for different requests.
pub fn fingerprint(
    agent_id: &str,
    req: &ProxyRequest,
    capture: Option<&[CaptureSpec]>,
    cards: &CardDetail,
    item_ids: &std::collections::BTreeMap<String, String>,
    sessions: &[(String, String)],
) -> FerroResult<String> {
    fingerprint_of(
        "card_use", agent_id, req, capture, cards, item_ids, sessions,
    )
}

/// The fingerprint of a request that needs approval for every use but uses no
/// card (an item whose `ferrowarden_approval_max_minutes` is `0`, here or in a
/// session's source): made like a card's, and kept apart from it.
pub fn once_fingerprint(
    agent_id: &str,
    req: &ProxyRequest,
    capture: Option<&[CaptureSpec]>,
    others: &CardDetail,
    item_ids: &std::collections::BTreeMap<String, String>,
    sessions: &[(String, String)],
) -> FerroResult<String> {
    fingerprint_of(
        "forward_once",
        agent_id,
        req,
        capture,
        others,
        item_ids,
        sessions,
    )
}

fn fingerprint_of(
    purpose: &'static str,
    agent_id: &str,
    req: &ProxyRequest,
    capture: Option<&[CaptureSpec]>,
    cards: &CardDetail,
    item_ids: &std::collections::BTreeMap<String, String>,
    sessions: &[(String, String)],
) -> FerroResult<String> {
    let mut headers: Vec<(&str, &str)> = req
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    headers.sort_unstable();
    let canonical = Canonical {
        purpose,
        agent: agent_id,
        method: &req.method,
        url: &req.url,
        headers,
        body: req.body.as_ref().filter(|b| !b.is_null()),
        capture: capture
            .unwrap_or_default()
            .iter()
            .map(|c| (c.from.as_str(), c.name.as_str(), c.ttl_secs))
            .collect(),
        cards: cards
            .uses
            .iter()
            .map(|(item, values)| (item.as_str(), values.as_slice()))
            .collect(),
        others: &cards.others,
        items: item_ids,
        sessions,
    };
    digest_of(&canonical)
}

/// The SHA-384 (hex) of the canonical JSON of `canonical`: the members of a
/// struct in the order they are declared, so the same request always gives the
/// same text. Every kind of approval that is identified by a fingerprint
/// makes it here (an SSH command's is `ssh::approval::fingerprint`). Fails
/// rather than ever returning a fingerprint that is the same for different
/// requests.
pub fn digest_of(canonical: &impl Serialize) -> FerroResult<String> {
    let text = serde_json::to_string(canonical).map_err(|_| {
        FerroError::Internal("a request that needs approval could not be identified".to_string())
    })?;
    Ok(crate::digest::sha384_hex(text.as_bytes()))
}

#[cfg(test)]
mod tests;
