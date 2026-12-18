use reqwest::Url;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{FerroError, FerroResult};
use crate::proxy::placeholder::{scan, Placeholder, Selector, Token};
use crate::vault::model::{
    ApprovalCap, CardValue, CredentialEntry, FieldKind, FieldLookup, ItemKind,
};
use crate::vault::{Builtin, CredentialMap, ItemAccess, Vault};

/// A resolved placeholder value. `scrub` says whether exact-value scrubbing
/// applies: false for usernames, TOTP codes, boolean fields, and a card's
/// security code, expiry and brand, which are low-entropy or not secret and
/// would corrupt responses if redacted (for a card, the response is scrubbed
/// of their usual shapes instead: see `proxy::scrub`). `card_number` marks a
/// card number, which is also scrubbed in its other written forms.
pub struct Resolved {
    pub value: Zeroizing<String>,
    pub scrub: bool,
    pub card_number: bool,
}

/// Never prints the value.
impl std::fmt::Debug for Resolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolved")
            .field("value", &"<redacted>")
            .field("scrub", &self.scrub)
            .field("card_number", &self.card_number)
            .finish()
    }
}

/// Resolved values for one request, keyed by placeholder. Every value is
/// Zeroizing and wiped when the map is dropped.
pub type ResolvedValues = BTreeMap<Placeholder, Resolved>;

/// Check whether a credential bound to `uris` may be sent to `target`.
///
/// A URI matches when its host equals the target host (case-insensitive, one
/// trailing dot ignored), its scheme matches, and its port matches when the
/// URI writes one (or states a scheme, which implies the scheme's default
/// port). A URI without a scheme (`api.example.com`) stands for `https`: it
/// never matches an `http` target, so sending a credential over `http` takes
/// a URI that says `http://` on purpose.
pub fn credential_allows(uris: &[String], target: &Url) -> Result<(), String> {
    if uris.is_empty() {
        return Err(
            "the vault item has no URIs; add the target's URL to the item (or a ferrowarden_uris field) to allow it"
                .to_string(),
        );
    }
    let target_host = normalize_host(target.host_str().unwrap_or_default());
    let target_port = target.port_or_known_default();

    for raw in uris {
        let raw = raw.trim();
        let explicit_scheme = raw.contains("://");
        let parsed = if explicit_scheme {
            Url::parse(raw)
        } else {
            Url::parse(&format!("https://{raw}"))
        };
        let Ok(uri) = parsed else { continue };
        let Some(host) = uri.host_str() else { continue };
        if normalize_host(host) != target_host {
            continue;
        }
        // Without a scheme the URI was parsed as `https://...`.
        if uri.scheme() != target.scheme() {
            continue;
        }
        // `Url` drops a port equal to the scheme's default, so whether the
        // URI wrote one is read from its text: `shop.example:443` restricts
        // the port as much as `shop.example:8443` does.
        if (explicit_scheme || writes_port(raw)) && uri.port_or_known_default() != target_port {
            continue;
        }
        return Ok(());
    }
    Err("the target does not match any URI on the vault item".to_string())
}

/// Does a URI without a scheme write a port (`host:port`, `[v6]:port`)?
fn writes_port(raw: &str) -> bool {
    let authority = raw.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    match host_port.rfind(']') {
        Some(end) => host_port[end + 1..].starts_with(':'),
        None => host_port.contains(':'),
    }
}

fn normalize_host(h: &str) -> String {
    h.trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// How a credential's target is checked against its vault item.
#[derive(Debug, Clone, Copy)]
pub struct HostRules {
    /// `enforce_credential_hosts`: the target must match one of the item's
    /// URIs.
    pub enforce_hosts: bool,
    /// `allow_http_credentials`: a credential may be sent over `http`.
    pub allow_http: bool,
}

impl HostRules {
    pub fn of(config: &crate::config::Config) -> Self {
        Self {
            enforce_hosts: config.enforce_credential_hosts,
            allow_http: config.allow_http_credentials,
        }
    }
}

/// Why an SSH key item is refused as a placeholder. Also the reason the
/// credential listing gives for it.
pub const SSH_KEY_NOT_A_PLACEHOLDER: &str =
    "an SSH key is only used by an SSH target, never as a {{vault:...}} placeholder";

/// What to fetch for a validated placeholder.
#[derive(Debug)]
enum Fetch {
    Builtin(Builtin),
    Field(String),
}

/// How a response is scrubbed of a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Scrub {
    /// Exact-value scrubbing applies.
    exact: bool,
    /// A card number: also scrubbed in its other written forms.
    card_number: bool,
}

impl Scrub {
    const YES: Scrub = Scrub {
        exact: true,
        card_number: false,
    };
    const NO: Scrub = Scrub {
        exact: false,
        card_number: false,
    };
}

impl From<bool> for Scrub {
    fn from(exact: bool) -> Self {
        if exact {
            Scrub::YES
        } else {
            Scrub::NO
        }
    }
}

/// Validate a placeholder against the cached item metadata (no vault call).
fn plan(p: &Placeholder, entry: &CredentialEntry) -> FerroResult<(Fetch, Scrub)> {
    let unknown = || FerroError::UnknownPlaceholder(p.label());
    let login = entry.kind == ItemKind::Login;
    let card = entry.kind == ItemKind::Card;
    match &p.selector {
        Selector::Password if login && entry.has_password => {
            Ok((Fetch::Builtin(Builtin::Password), Scrub::YES))
        }
        Selector::Username if login && entry.has_username => {
            Ok((Fetch::Builtin(Builtin::Username), Scrub::NO))
        }
        Selector::Totp if login && entry.has_totp => Ok((Fetch::Builtin(Builtin::Totp), Scrub::NO)),
        Selector::Notes if entry.has_notes => Ok((Fetch::Builtin(Builtin::Notes), Scrub::YES)),
        // The values of a card, only on a card item that holds them. The
        // number is scrubbed in every form it is written in. The code and
        // the expiry are too short to scrub by value without shredding
        // responses (`scrub::MIN_SCRUB_LEN`), and the brand is not secret:
        // a forward that uses a card has its response scrubbed of their
        // usual shapes instead. The cardholder's name is personal data: it
        // is scrubbed like a password.
        Selector::Card(value) if card && entry.card.has(*value) => Ok((
            Fetch::Builtin(Builtin::Card(*value)),
            match value {
                CardValue::Number => Scrub {
                    exact: true,
                    card_number: true,
                },
                CardValue::Cardholder => Scrub::YES,
                CardValue::Code | CardValue::ExpMonth | CardValue::ExpYear | CardValue::Brand => {
                    Scrub::NO
                }
            },
        )),
        // Only while a rotation is pending, and for a login: the same value
        // class as the password, so it is scrubbed like it. Host binding,
        // credential scope and approval are those of the item, checked by the
        // caller for every placeholder alike.
        Selector::Next if login && entry.has_next => {
            Ok((Fetch::Builtin(Builtin::Next), Scrub::YES))
        }
        Selector::Field(name) => match entry.field(name) {
            FieldLookup::Missing => Err(unknown()),
            FieldLookup::Duplicate => Err(FerroError::AmbiguousField {
                item: p.item.clone(),
                field: name.clone(),
            }),
            FieldLookup::Unique(f) => {
                let scrub = match f.kind {
                    FieldKind::Text | FieldKind::Hidden | FieldKind::LinkedPassword => true,
                    FieldKind::Boolean | FieldKind::LinkedUsername => false,
                    FieldKind::LinkedOther => return Err(unknown()),
                };
                if matches!(
                    f.kind,
                    FieldKind::LinkedUsername | FieldKind::LinkedPassword
                ) && !login
                {
                    return Err(unknown());
                }
                Ok((Fetch::Field(name.clone()), Scrub::from(scrub)))
            }
        },
        _ => Err(unknown()),
    }
}

/// The outcome of the check phase: every placeholder validated, and what to
/// fetch for each. Holds no values.
#[derive(Debug)]
pub struct CredentialPlan {
    items: Vec<PlannedItem>,
}

impl CredentialPlan {
    /// Every item name the plan uses, and whether its vault item carries the
    /// reserved `ferrowarden_approval` field (the vault's half of "needs
    /// approval"; the key policy is the other half).
    pub fn approval_fields(&self) -> BTreeMap<String, bool> {
        let mut out = BTreeMap::new();
        for item in &self.items {
            let flag = out.entry(item.placeholder.item.clone()).or_insert(false);
            *flag |= item.approval_field;
        }
        out
    }

    /// For every item name the plan uses, the longest grant its vault item
    /// allows under the global maximum `global_max`, in minutes (`0`: every
    /// use needs its own approval). From the item's
    /// `ferrowarden_approval_max_minutes`; an unreadable or out-of-range value
    /// is `0`. Whether the item needs approval at all is
    /// [`approval_fields`](Self::approval_fields)' business.
    pub fn approval_caps(&self, global_max: u32) -> BTreeMap<String, u32> {
        let mut out = BTreeMap::new();
        for item in &self.items {
            let cap = item.approval_cap.effective(global_max);
            out.entry(item.placeholder.item.clone())
                .and_modify(|c: &mut u32| *c = (*c).min(cap))
                .or_insert(cap);
        }
        out
    }

    /// For every item name the plan uses, its vault item's
    /// `ferrowarden_windows` (an unreadable field is [`ItemWindows::Invalid`],
    /// which refuses the request).
    pub fn item_windows(&self) -> BTreeMap<String, crate::windows::ItemWindows> {
        self.items
            .iter()
            .map(|i| (i.placeholder.item.clone(), i.windows))
            .collect()
    }

    /// For every item name the plan uses, its vault item's
    /// `ferrowarden_redact` (an unreadable field is
    /// [`crate::redact::ItemRedact::Invalid`], which refuses the request).
    pub fn item_redact(&self) -> BTreeMap<String, crate::redact::ItemRedact> {
        self.items
            .iter()
            .map(|i| (i.placeholder.item.clone(), i.redact.clone()))
            .collect()
    }

    /// The vault item id behind each name the request uses. A card approval
    /// is bound to these, so an item replaced under the same name is not the
    /// one a human approved.
    pub fn item_ids(&self) -> BTreeMap<String, String> {
        self.items
            .iter()
            .map(|i| (i.placeholder.item.clone(), i.id.clone()))
            .collect()
    }

    /// The names of the items the request uses that are not cards.
    pub fn other_items(&self) -> BTreeSet<String> {
        self.items
            .iter()
            .filter(|i| !i.card)
            .map(|i| i.placeholder.item.clone())
            .collect()
    }

    /// The card items the request uses, each with the values it uses (as the
    /// placeholder writes them: `number`, `code`, `notes`, `field:X`). Empty
    /// when no placeholder is on a card item. Names only; never a value.
    pub fn card_uses(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for item in self.items.iter().filter(|i| i.card) {
            out.entry(item.placeholder.item.clone())
                .or_default()
                .extend(item.placeholder.selector.text());
        }
        out
    }
}

#[derive(Debug)]
struct PlannedItem {
    placeholder: Placeholder,
    id: String,
    fetch: Fetch,
    scrub: Scrub,
    /// The vault item is a card: every use needs a human's approval.
    card: bool,
    /// The vault item has a `ferrowarden_approval` field.
    approval_field: bool,
    /// The item's `ferrowarden_approval_max_minutes`.
    approval_cap: ApprovalCap,
    /// The item's `ferrowarden_windows`.
    windows: crate::windows::ItemWindows,
    /// The item's `ferrowarden_redact`.
    redact: crate::redact::ItemRedact,
    /// The item's URIs, which the request's host binding was checked
    /// against (a forward's host, an SSH target's `ssh://<name>`).
    uris: Vec<String>,
}

/// The vault item of placeholder `p` and what to fetch for it: the item is
/// there, one only, without master password re-prompt, not an SSH key, and
/// holds the value the placeholder selects. `host` is only named in the
/// refusal of an SSH key.
fn entry_and_fetch<'a>(
    p: &Placeholder,
    credentials: &'a CredentialMap,
    host: &str,
) -> FerroResult<(&'a CredentialEntry, Fetch, Scrub)> {
    let entries = credentials
        .get(&p.item)
        .ok_or_else(|| FerroError::UnknownPlaceholder(p.label()))?;
    let entry = match entries.as_slice() {
        [one] => one,
        [] => return Err(FerroError::UnknownPlaceholder(p.label())),
        _ => return Err(FerroError::AmbiguousCredential(p.item.clone())),
    };
    if entry.reprompt {
        return Err(FerroError::RepromptRequired(p.item.clone()));
    }
    // An SSH key is for the SSH client only. No selector of it is ever
    // valid, notes and custom fields included, and the refusal comes
    // before `plan` looks at any of them, so it holds whatever else the
    // item holds, and before any value is fetched.
    if entry.kind == ItemKind::SshKey {
        return Err(FerroError::CredentialHostNotAllowed {
            name: p.label(),
            host: host.to_string(),
            reason: SSH_KEY_NOT_A_PLACEHOLDER.to_string(),
        });
    }
    let (fetch, scrub) = plan(p, entry)?;
    Ok((entry, fetch, scrub))
}

/// Check phase for the placeholders of an SSH run (stdin and the environment
/// of a profile): each item is there, one only, without re-prompt, not an SSH
/// key, and holds the value selected. There is no URL to check here: the
/// binding of an agent-supplied placeholder (stdin, a `write-file`'s content)
/// to `ssh://<target>` is checked by the caller under the same read of the
/// map, and a profile's items are the operator's choice. Pure, like
/// [`check_credentials`].
pub fn check_credentials_for_ssh(
    placeholders: &BTreeSet<Placeholder>,
    credentials: &CredentialMap,
    host: &str,
) -> FerroResult<CredentialPlan> {
    let mut items = Vec::with_capacity(placeholders.len());
    for p in placeholders {
        let (entry, fetch, scrub) = entry_and_fetch(p, credentials, host)?;
        items.push(PlannedItem {
            placeholder: p.clone(),
            id: entry.id.clone(),
            fetch,
            scrub,
            card: entry.kind == ItemKind::Card,
            approval_field: entry.approval_required,
            approval_cap: entry.approval_cap,
            windows: entry.windows,
            redact: entry.redact.clone(),
            uris: entry.uris.clone(),
        });
    }
    Ok(CredentialPlan { items })
}

/// Check phase: validate every placeholder for a request to `target` against
/// the cached item metadata. Pure: no vault access and no I/O, so `/v1/forward`
/// and the policy preview run exactly the same checks.
///
/// Fails if an item is unknown or ambiguous, has master password re-prompt
/// enabled, lacks the selected value or field, or (when `enforce_hosts` is
/// set) is not bound to the target host.
pub fn check_credentials(
    placeholders: &BTreeSet<Placeholder>,
    credentials: &CredentialMap,
    target: &Url,
    rules: HostRules,
) -> FerroResult<CredentialPlan> {
    let enforce_hosts = rules.enforce_hosts;
    let host = target.host_str().unwrap_or_default();
    let mut items = Vec::with_capacity(placeholders.len());
    for p in placeholders {
        let (entry, fetch, scrub) = entry_and_fetch(p, credentials, host)?;
        let card = entry.kind == ItemKind::Card;
        // A card value crosses the network only encrypted, whatever the
        // binding says (one without a scheme matches `http` too) and even
        // with host enforcement off.
        if card && target.scheme() != "https" {
            return Err(FerroError::CredentialHostNotAllowed {
                name: p.label(),
                host: target.host_str().unwrap_or_default().to_string(),
                reason: "a payment card is only sent over https".to_string(),
            });
        }
        // Any other credential crosses the network in clear text only when
        // the operator allowed it at startup, and (with host binding on)
        // only to a URI that says `http://`.
        if target.scheme() != "https" && !rules.allow_http {
            return Err(FerroError::CredentialHostNotAllowed {
                name: p.label(),
                host: target.host_str().unwrap_or_default().to_string(),
                reason: "credentials are only sent over https (allow_http_credentials is off)"
                    .to_string(),
            });
        }
        if enforce_hosts {
            credential_allows(&entry.uris, target).map_err(|reason| {
                FerroError::CredentialHostNotAllowed {
                    name: p.label(),
                    host: target.host_str().unwrap_or_default().to_string(),
                    reason,
                }
            })?;
        }
        items.push(PlannedItem {
            placeholder: p.clone(),
            id: entry.id.clone(),
            fetch,
            scrub,
            card,
            approval_field: entry.approval_required,
            approval_cap: entry.approval_cap,
            windows: entry.windows,
            redact: entry.redact.clone(),
            uris: entry.uris.clone(),
        });
    }
    Ok(CredentialPlan { items })
}

/// Fetch phase: get the values a validated plan calls for from the vault.
pub async fn fetch_credentials<V: Vault + ?Sized>(
    plan: &CredentialPlan,
    vault: &V,
) -> FerroResult<ResolvedValues> {
    let mut values = ResolvedValues::new();
    for item in &plan.items {
        let label = item.placeholder.label();
        let read = match &item.fetch {
            Fetch::Builtin(which) => vault.read_value(*which, &item.id, &label).await?,
            Fetch::Field(name) => vault.read_field(&item.id, name, &label).await?,
        };
        // The request was checked against the credential map, which a sync
        // publishes only after the backend's copy has changed: an item that
        // came to need approval (or got another cap, or lost the need), or
        // whose URIs changed (no longer bound to the forward's host or the SSH
        // target), in between is the backend's news, not the map's. The value
        // goes nowhere unless the item is, in the very read that returned it,
        // what the request was checked against; the caller refreshes the map.
        // URIs are compared as a set: the order an item holds them in binds
        // nothing.
        let checked = ItemAccess {
            approval_required: item.approval_field,
            approval_cap: item.approval_cap,
            windows: item.windows,
            redact: item.redact.clone(),
            uris: sorted(&item.uris),
        };
        let found = ItemAccess {
            uris: sorted(&read.access.uris),
            ..read.access.clone()
        };
        if found != checked {
            tracing::warn!(
                reason = "binding_or_approval_changed",
                "An item's host binding or approval setting changed since the credential map was published; the request is refused"
            );
            return Err(FerroError::CredentialChanged(label));
        }
        let value = read.value;
        values.insert(
            item.placeholder.clone(),
            Resolved {
                value,
                scrub: item.scrub.exact,
                card_number: item.scrub.card_number,
            },
        );
    }
    Ok(values)
}

fn sorted(uris: &[String]) -> Vec<String> {
    let mut out = uris.to_vec();
    out.sort();
    out
}

/// The values of the captured sessions a request uses, by session name. Every
/// value is Zeroizing and wiped when the map is dropped.
pub type SessionValues = BTreeMap<String, Zeroizing<String>>;

/// The most text a forward's substitutions may make in all (its URL, its
/// headers and every string of its body): eight times the 2 MiB a request
/// body may have. A placeholder is short and a value may be long, so a body
/// that repeats one could otherwise ask for far more memory than it is.
pub const FORWARD_SUBSTITUTED_MAX: usize = 16 * 1024 * 1024;

/// How much substituted text one request may still make. Every
/// [`substitute_str`] of the request takes its result's length from the same
/// budget, **before** anything is allocated, so a request whose placeholders
/// would expand past it is refused without the memory being asked for.
#[derive(Debug)]
pub struct Budget {
    left: usize,
}

impl Budget {
    pub fn new(max: usize) -> Self {
        Self { left: max }
    }
}

/// Replace every placeholder in `input` with its resolved value. Placeholders
/// not in `values` or `sessions` are left untouched (callers resolve every
/// placeholder first, and malformed ones are rejected before substitution).
///
/// The result's length is computed first, with checked arithmetic, and taken
/// from `budget`: a result that does not fit is `InvalidRequest`, and nothing
/// is allocated for it.
pub fn substitute_str(
    input: &str,
    values: &ResolvedValues,
    sessions: &SessionValues,
    budget: &mut Budget,
) -> FerroResult<Zeroizing<String>> {
    let occurrences = scan(input).unwrap_or_default();
    let value_of = |token: &Token| match token {
        Token::Vault(p) => values.get(p).map(|r| r.value.as_str()),
        Token::Session(name) => sessions.get(name).map(|v| v.as_str()),
    };
    // Room for the whole result up front: a string that grew by reallocation
    // would leave the old block, holding part of a value, unwiped.
    let too_large = || {
        FerroError::InvalidRequest(
            "the request is too large once its placeholders are replaced by their values"
                .to_string(),
        )
    };
    let mut capacity = input.len();
    for occ in &occurrences {
        if let Some(v) = value_of(&occ.token) {
            // The placeholder is part of `input`, so the subtraction cannot
            // go below zero; the addition is what a long value repeated
            // many times could overflow.
            capacity = (capacity - (occ.end - occ.start))
                .checked_add(v.len())
                .ok_or_else(too_large)?;
        }
    }
    budget.left = budget.left.checked_sub(capacity).ok_or_else(too_large)?;
    let mut result = Zeroizing::new(String::with_capacity(capacity));
    let mut last_end = 0;
    for occ in occurrences {
        let value = value_of(&occ.token);
        if let Some(value) = value {
            result.push_str(&input[last_end..occ.start]);
            result.push_str(value);
            last_end = occ.end;
        }
    }
    result.push_str(&input[last_end..]);
    Ok(result)
}

/// Substitute placeholders inside every string (keys and values) of a JSON
/// value. Substituting into the parsed structure, rather than the serialized
/// text, means credential values containing `"` or `\` are escaped correctly
/// and cannot alter the JSON structure. The caller must pass the result to
/// [`zeroize_json`] once it is no longer needed.
pub fn substitute_json(
    value: &Value,
    values: &ResolvedValues,
    sessions: &SessionValues,
    budget: &mut Budget,
) -> FerroResult<Value> {
    Ok(match value {
        Value::String(s) => Value::String(substitute_str(s, values, sessions, budget)?.to_string()),
        Value::Array(items) => {
            // Built in place, so that a refusal part-way (the budget ran out)
            // wipes what was already substituted.
            let mut out = Vec::with_capacity(items.len());
            for v in items {
                match substitute_json(v, values, sessions, budget) {
                    Ok(v) => out.push(v),
                    Err(e) => {
                        zeroize_json(&mut Value::Array(out));
                        return Err(e);
                    }
                }
            }
            Value::Array(out)
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let member = substitute_str(k, values, sessions, budget).and_then(|name| {
                    substitute_json(v, values, sessions, budget).map(|v| (name.to_string(), v))
                });
                let (name, v) = match member {
                    Ok(member) => member,
                    Err(e) => {
                        zeroize_json(&mut Value::Object(out));
                        return Err(e);
                    }
                };
                // Two members whose names become the same: one would be lost
                // without a word. The name is not repeated in the error, since
                // it may now hold a credential.
                if out.contains_key(&name) {
                    let mut built = Value::Object(out);
                    zeroize_json(&mut built);
                    let mut name = name;
                    name.zeroize();
                    let mut v = v;
                    zeroize_json(&mut v);
                    return Err(FerroError::InvalidRequest(
                        "two JSON member names in the body are the same after substitution"
                            .to_string(),
                    ));
                }
                out.insert(name, v);
            }
            Value::Object(out)
        }
        other => other.clone(),
    })
}

/// Wipe every string in a JSON value (keys and values).
pub fn zeroize_json(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(zeroize_json),
        Value::Object(map) => {
            for (mut k, mut v) in std::mem::take(map) {
                k.zeroize();
                zeroize_json(&mut v);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests;
