use super::*;

/// Host rules for a test: plain http not allowed.
fn rules(enforce_hosts: bool) -> HostRules {
    HostRules {
        enforce_hosts,
        allow_http: false,
    }
}
use crate::vault::model::FieldInfo;
use serde_json::json;

/// [`substitute_str`] on a budget no test reaches.
fn sub_str(input: &str, values: &ResolvedValues, sessions: &SessionValues) -> Zeroizing<String> {
    substitute_str(
        input,
        values,
        sessions,
        &mut Budget::new(FORWARD_SUBSTITUTED_MAX),
    )
    .unwrap()
}

/// [`substitute_json`] on a budget no test reaches.
fn sub_json(
    value: &Value,
    values: &ResolvedValues,
    sessions: &SessionValues,
) -> FerroResult<Value> {
    substitute_json(
        value,
        values,
        sessions,
        &mut Budget::new(FORWARD_SUBSTITUTED_MAX),
    )
}

/// Check then fetch, as the forward path does: fails before fetching any
/// value if any check fails.
async fn resolve_credentials<V: Vault + ?Sized>(
    placeholders: &BTreeSet<Placeholder>,
    credentials: &CredentialMap,
    target: &Url,
    enforce_hosts: bool,
    vault: &V,
) -> FerroResult<ResolvedValues> {
    let rules = HostRules {
        enforce_hosts,
        allow_http: false,
    };
    let plan = check_credentials(placeholders, credentials, target, rules)?;
    fetch_credentials(&plan, vault).await
}

fn ph(item: &str, selector: Selector) -> Placeholder {
    Placeholder {
        item: item.to_string(),
        selector,
    }
}

fn values(pairs: &[(Placeholder, &str)]) -> ResolvedValues {
    pairs
        .iter()
        .map(|(p, v)| {
            (
                p.clone(),
                Resolved {
                    value: Zeroizing::new(v.to_string()),
                    scrub: true,
                    card_number: false,
                },
            )
        })
        .collect()
}

fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}

#[test]
fn substitute_str_replaces_all_occurrences_and_selectors() {
    let v = values(&[
        (ph("t", Selector::Password), "SECRET"),
        (ph("a b", Selector::Username), "USER"),
    ]);
    let out = sub_str(
        "a {{vault:t}} b {{vault:t:password}} u={{vault:'a b':username}}",
        &v,
        &SessionValues::new(),
    );
    assert_eq!(out.as_str(), "a SECRET b SECRET u=USER");
}

#[test]
fn substitute_json_escapes_special_characters() {
    let v = values(&[(ph("pw", Selector::Password), r#"pa"ss\word"#)]);
    let mut out = sub_json(
        &json!({"password": "{{vault:pw}}", "n": 5}),
        &v,
        &SessionValues::new(),
    )
    .unwrap();
    let text = serde_json::to_string(&out).unwrap();
    let reparsed: Value = serde_json::from_str(&text).expect("still valid JSON");
    assert_eq!(reparsed["password"], r#"pa"ss\word"#);
    assert_eq!(reparsed.as_object().unwrap().len(), 2, "no injected keys");
    zeroize_json(&mut out);
}

#[test]
fn substitute_no_placeholders_returns_input() {
    let out = sub_str(
        "no placeholders here",
        &ResolvedValues::new(),
        &SessionValues::new(),
    );
    assert_eq!(out.as_str(), "no placeholders here");
}

#[test]
fn sessions_are_substituted_next_to_vault_values_in_strings_and_json() {
    let v = values(&[(ph("t", Selector::Password), "SECRET")]);
    let mut sessions = SessionValues::new();
    sessions.insert("login".to_string(), Zeroizing::new("tok\"en".to_string()));
    let out = sub_str(
        "{{vault:t}}/{{session:login}}/{{session:other}}",
        &v,
        &sessions,
    );
    // A session that is not in the map is left as it is (the caller checks first).
    assert_eq!(out.as_str(), "SECRET/tok\"en/{{session:other}}");

    let mut out = sub_json(
        &json!({"{{session:login}}": "Bearer {{session:login}}"}),
        &v,
        &sessions,
    )
    .unwrap();
    let text = serde_json::to_string(&out).unwrap();
    let reparsed: Value = serde_json::from_str(&text).expect("still valid JSON");
    assert_eq!(reparsed["tok\"en"], "Bearer tok\"en");
    zeroize_json(&mut out);

    // Two names that become the same are refused, without either name.
    let mut sessions = SessionValues::new();
    sessions.insert("login".to_string(), Zeroizing::new("token".to_string()));
    let e = sub_json(&json!({"{{session:login}}": 1, "token": 2}), &v, &sessions).unwrap_err();
    assert!(
        matches!(&e, FerroError::InvalidRequest(m) if !m.contains("token")),
        "{e}"
    );
}

#[test]
fn host_binding_matches_host_scheme_and_port() {
    let uris = vec!["https://api.example.com".to_string()];
    assert!(credential_allows(&uris, &url("https://API.example.com/v1")).is_ok());
    assert!(
        credential_allows(&uris, &url("http://api.example.com/v1")).is_err(),
        "scheme downgrade"
    );
    assert!(
        credential_allows(&uris, &url("https://api.example.com:8443/")).is_err(),
        "other port"
    );
    assert!(credential_allows(&uris, &url("https://evil.example.com/")).is_err());
    assert!(credential_allows(&uris, &url("https://api.example.com.evil.net/")).is_err());
}

#[test]
fn host_binding_without_scheme_means_https_on_any_port() {
    let uris = vec!["nas.lan".to_string()];
    assert!(credential_allows(&uris, &url("https://nas.lan/x")).is_ok());
    assert!(credential_allows(&uris, &url("https://nas.lan:5001/x")).is_ok());
    // Plain http takes a URI that says http:// on purpose.
    assert!(credential_allows(&uris, &url("http://nas.lan:5000/x")).is_err());
    assert!(credential_allows(&uris, &url("http://nas.lan/x")).is_err());
    let http = vec!["http://nas.lan:5000".to_string()];
    assert!(credential_allows(&http, &url("http://nas.lan:5000/x")).is_ok());
}

#[test]
fn a_port_written_without_a_scheme_restricts_the_port_even_the_default_one() {
    let uris = vec!["shop.example:443".to_string()];
    assert!(credential_allows(&uris, &url("https://shop.example/")).is_ok());
    assert!(credential_allows(&uris, &url("https://shop.example:443/")).is_ok());
    assert!(credential_allows(&uris, &url("https://shop.example:8443/")).is_err());
    assert!(credential_allows(&uris, &url("http://shop.example/")).is_err());
    let uris = vec!["shop.example:8443/pay".to_string()];
    assert!(credential_allows(&uris, &url("https://shop.example:8443/")).is_ok());
    assert!(credential_allows(&uris, &url("https://shop.example/")).is_err());
    let v6 = vec!["[::1]:8443".to_string()];
    assert!(credential_allows(&v6, &url("https://[::1]:8443/")).is_ok());
    assert!(credential_allows(&v6, &url("https://[::1]/")).is_err());
    let v6_any = vec!["[::1]".to_string()];
    assert!(credential_allows(&v6_any, &url("https://[::1]:9000/")).is_ok());
    // A trailing dot names the same host.
    let dotted = vec!["shop.example.".to_string()];
    assert!(credential_allows(&dotted, &url("https://shop.example/")).is_ok());
    assert!(credential_allows(&uris, &url("https://shop.example.:8443/")).is_ok());
}

#[test]
fn a_credential_goes_over_http_only_when_the_operator_allows_it() {
    let mut creds = CredentialMap::new();
    creds.insert(
        "nas".into(),
        vec![CredentialEntry::login("n1", &["http://nas.lan:5000"])],
    );
    let check = |target: &str, rules: HostRules| {
        check_credentials(
            &BTreeSet::from([ph("nas", Selector::Password)]),
            &creds,
            &url(target),
            rules,
        )
    };
    let off = HostRules {
        enforce_hosts: true,
        allow_http: false,
    };
    // Off (the default): refused, even with host binding off.
    for rules in [
        off,
        HostRules {
            enforce_hosts: false,
            ..off
        },
    ] {
        match check("http://nas.lan:5000/login", rules) {
            Err(FerroError::CredentialHostNotAllowed { reason, .. }) => {
                assert!(reason.contains("allow_http_credentials"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
    }
    let on = HostRules {
        allow_http: true,
        ..off
    };
    assert!(check("http://nas.lan:5000/login", on).is_ok());
}

#[test]
fn host_binding_explicit_port() {
    let uris = vec!["http://mock-api:7777".to_string()];
    assert!(credential_allows(&uris, &url("http://mock-api:7777/a")).is_ok());
    assert!(credential_allows(&uris, &url("http://mock-api/a")).is_err());
}

#[test]
fn host_binding_requires_uris() {
    assert!(credential_allows(&[], &url("https://a.example/")).is_err());
}

fn rich_login() -> CredentialEntry {
    let mut e = CredentialEntry::login("9", &["https://a.example"]);
    e.has_username = true;
    e.has_notes = true;
    e.fields = vec![
        FieldInfo {
            name: "api key".into(),
            kind: FieldKind::Hidden,
        },
        FieldInfo {
            name: "flag".into(),
            kind: FieldKind::Boolean,
        },
        FieldInfo {
            name: "lu".into(),
            kind: FieldKind::LinkedUsername,
        },
        FieldInfo {
            name: "card".into(),
            kind: FieldKind::LinkedOther,
        },
        FieldInfo {
            name: "dup".into(),
            kind: FieldKind::Text,
        },
        FieldInfo {
            name: "dup".into(),
            kind: FieldKind::Text,
        },
    ];
    e
}

#[test]
fn plan_selectors_and_scrub_rules() {
    let e = rich_login();
    let scrub = |s: Selector| plan(&ph("x", s), &e).map(|(_, scrub)| scrub.exact);
    assert!(scrub(Selector::Password).unwrap());
    assert!(!scrub(Selector::Username).unwrap());
    assert!(scrub(Selector::Notes).unwrap());
    assert!(scrub(Selector::Field("api key".into())).unwrap());
    assert!(!scrub(Selector::Field("flag".into())).unwrap());
    assert!(!scrub(Selector::Field("lu".into())).unwrap());
    assert!(
        matches!(
            scrub(Selector::Totp),
            Err(FerroError::UnknownPlaceholder(_))
        ),
        "no totp on item"
    );
    assert!(matches!(
        scrub(Selector::Field("card".into())),
        Err(FerroError::UnknownPlaceholder(_))
    ));
    assert!(matches!(
        scrub(Selector::Field("missing".into())),
        Err(FerroError::UnknownPlaceholder(_))
    ));
    assert!(matches!(
        scrub(Selector::Field("dup".into())),
        Err(FerroError::AmbiguousField { .. })
    ));
}

#[test]
fn plan_secure_note_has_no_login_values() {
    let mut n = CredentialEntry::login("7", &["https://n.example"]);
    n.kind = ItemKind::SecureNote;
    n.has_password = false;
    n.has_notes = true;
    n.fields = vec![FieldInfo {
        name: "token".into(),
        kind: FieldKind::Hidden,
    }];
    assert!(plan(&ph("n", Selector::Notes), &n).is_ok());
    assert!(plan(&ph("n", Selector::Field("token".into())), &n).is_ok());
    assert!(matches!(
        plan(&ph("n", Selector::Password), &n),
        Err(FerroError::UnknownPlaceholder(_))
    ));
    assert!(matches!(
        plan(&ph("n", Selector::Username), &n),
        Err(FerroError::UnknownPlaceholder(_))
    ));
}

#[tokio::test]
async fn resolve_rejects_before_fetching() {
    // The fake vault fails every value read with VaultUnavailable, so any
    // fetch attempt would show up as that error.
    let vault = crate::vault::fake::FakeVault::default();
    let mut creds = CredentialMap::new();
    creds.insert(
        "dup".into(),
        vec![
            CredentialEntry::login("1", &[]),
            CredentialEntry::login("2", &[]),
        ],
    );
    creds.insert(
        "bound".into(),
        vec![CredentialEntry::login("3", &["https://a.example"])],
    );
    let mut rp = CredentialEntry::login("4", &["https://b.example"]);
    rp.reprompt = true;
    creds.insert("guarded".into(), vec![rp]);
    let target = url("https://b.example/");
    let set = |p: Placeholder| BTreeSet::from([p]);

    let err = resolve_credentials(
        &set(ph("missing", Selector::Password)),
        &creds,
        &target,
        true,
        &vault,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, FerroError::UnknownPlaceholder(_)));

    let err = resolve_credentials(
        &set(ph("dup", Selector::Password)),
        &creds,
        &target,
        true,
        &vault,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, FerroError::AmbiguousCredential(_)));

    let err = resolve_credentials(
        &set(ph("guarded", Selector::Password)),
        &creds,
        &target,
        true,
        &vault,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, FerroError::RepromptRequired(_)));

    let err = resolve_credentials(
        &set(ph("bound", Selector::Password)),
        &creds,
        &target,
        true,
        &vault,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, FerroError::CredentialHostNotAllowed { .. }));

    // With enforcement off the binding is skipped and the fetch is attempted.
    let err = resolve_credentials(
        &set(ph("bound", Selector::Password)),
        &creds,
        &target,
        false,
        &vault,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, FerroError::VaultUnavailable));
}

#[test]
fn check_phase_needs_no_vault_and_matches_resolve_errors() {
    let mut creds = CredentialMap::new();
    creds.insert(
        "ok".into(),
        vec![CredentialEntry::login("1", &["https://b.example"])],
    );
    creds.insert(
        "dup".into(),
        vec![
            CredentialEntry::login("2", &[]),
            CredentialEntry::login("3", &[]),
        ],
    );
    let mut rp = CredentialEntry::login("4", &["https://b.example"]);
    rp.reprompt = true;
    creds.insert("guarded".into(), vec![rp]);
    let target = url("https://b.example/");
    let check = |p: Placeholder| {
        check_credentials(&BTreeSet::from([p]), &creds, &target, rules(true)).map(|_| ())
    };

    assert!(check(ph("ok", Selector::Password)).is_ok());
    assert!(matches!(
        check(ph("missing", Selector::Password)),
        Err(FerroError::UnknownPlaceholder(_))
    ));
    assert!(matches!(
        check(ph("ok", Selector::Username)),
        Err(FerroError::UnknownPlaceholder(_))
    ));
    assert!(matches!(
        check(ph("dup", Selector::Password)),
        Err(FerroError::AmbiguousCredential(_))
    ));
    assert!(matches!(
        check(ph("guarded", Selector::Password)),
        Err(FerroError::RepromptRequired(_))
    ));
    let other = url("https://evil.example/");
    assert!(matches!(
        check_credentials(
            &BTreeSet::from([ph("ok", Selector::Password)]),
            &creds,
            &other,
            rules(true)
        ),
        Err(FerroError::CredentialHostNotAllowed { .. })
    ));
    // Binding enforcement off: the check passes.
    assert!(check_credentials(
        &BTreeSet::from([ph("ok", Selector::Password)]),
        &creds,
        &other,
        rules(false)
    )
    .is_ok());
}

#[test]
fn next_resolves_only_while_a_rotation_is_pending_and_is_scrubbed_like_the_password() {
    let mut e = CredentialEntry::login("1", &["https://a.example"]);
    // No rotation pending: the ordinary unknown-placeholder error.
    assert!(matches!(
        plan(&ph("svc", Selector::Next), &e),
        Err(FerroError::UnknownPlaceholder(_))
    ));
    e.has_next = true;
    let (fetch, scrub) = plan(&ph("svc", Selector::Next), &e).unwrap();
    assert!(matches!(fetch, Fetch::Builtin(Builtin::Next)));
    assert!(scrub.exact, "scrubbed from responses");
    // The password is still the password.
    assert!(matches!(
        plan(&ph("svc", Selector::Password), &e).unwrap().0,
        Fetch::Builtin(Builtin::Password)
    ));
    // The reserved field is not offered as a custom field.
    assert!(matches!(
        plan(&ph("svc", Selector::Field("ferrowarden_next".into())), &e),
        Err(FerroError::UnknownPlaceholder(_))
    ));
    // Not on a secure note.
    e.kind = ItemKind::SecureNote;
    assert!(plan(&ph("svc", Selector::Next), &e).is_err());
}

#[test]
fn next_has_the_host_binding_and_the_reprompt_rule_of_the_item() {
    let mut e = CredentialEntry::login("1", &["https://a.example"]);
    e.has_next = true;
    let creds: CredentialMap = [("svc".to_string(), vec![e.clone()])].into();
    let set: BTreeSet<Placeholder> = [ph("svc", Selector::Next)].into();
    assert!(check_credentials(&set, &creds, &url("https://a.example/x"), rules(true)).is_ok());
    let err =
        check_credentials(&set, &creds, &url("https://evil.example/x"), rules(true)).unwrap_err();
    assert!(matches!(err, FerroError::CredentialHostNotAllowed { .. }));
    e.reprompt = true;
    let creds: CredentialMap = [("svc".to_string(), vec![e])].into();
    assert!(matches!(
        check_credentials(&set, &creds, &url("https://a.example/x"), rules(true)),
        Err(FerroError::RepromptRequired(_))
    ));
}

#[test]
fn an_item_that_needs_approval_needs_it_for_next_too() {
    let mut e = CredentialEntry::login("1", &["https://a.example"]);
    e.has_next = true;
    e.approval_required = true;
    let creds: CredentialMap = [("svc".to_string(), vec![e])].into();
    let set: BTreeSet<Placeholder> = [ph("svc", Selector::Next)].into();
    let plan = check_credentials(&set, &creds, &url("https://a.example/x"), rules(true)).unwrap();
    assert_eq!(plan.approval_fields().get("svc"), Some(&true));
}

#[tokio::test]
async fn next_is_substituted_with_its_own_value_and_the_password_with_its() {
    let vault = crate::vault::fake::FakeVault::default();
    let e = {
        let mut e = CredentialEntry::login("id-1", &["https://a.example"]);
        e.has_next = true;
        e
    };
    let (current, pending) = (
        crate::test_values::random_secret(),
        crate::test_values::random_secret(),
    );
    vault.set_password("id-1", &current);
    vault.set_next("id-1", &pending);
    let creds: CredentialMap = [("svc".to_string(), vec![e])].into();
    vault.show(&creds);
    let set: BTreeSet<Placeholder> =
        [ph("svc", Selector::Password), ph("svc", Selector::Next)].into();
    let values = resolve_credentials(&set, &creds, &url("https://a.example/"), true, &vault)
        .await
        .unwrap();
    let out = sub_str(
        "old={{vault:svc}} new={{vault:svc:next}}",
        &values,
        &SessionValues::new(),
    );
    assert_eq!(out.as_str(), format!("old={current} new={pending}"));
    assert!(values.values().all(|r| r.scrub));
}

// ── Cards ─────────────────────────────────────────────────────────────────────

fn card_credentials(name: &str, entry: CredentialEntry) -> CredentialMap {
    CredentialMap::from([(name.to_string(), vec![entry])])
}

fn card_placeholders(selectors: &[Selector]) -> BTreeSet<Placeholder> {
    selectors.iter().map(|s| ph("Visa", s.clone())).collect()
}

#[test]
fn a_card_resolves_its_values_and_scrubs_the_number_in_every_form() {
    use crate::vault::model::CardValue;
    let e = CredentialEntry::card("c1", &["https://shop.example"]);
    let scrub = |v: CardValue| plan(&ph("Visa", Selector::Card(v)), &e).map(|(_, s)| s);
    let number = scrub(CardValue::Number).unwrap();
    assert!(number.exact && number.card_number);
    // The cardholder's name is personal: scrubbed like a password.
    let holder = scrub(CardValue::Cardholder).unwrap();
    assert!(holder.exact && !holder.card_number);
    // Too short or not secret: marked unscrubbed, like a TOTP code.
    for v in [
        CardValue::Code,
        CardValue::ExpMonth,
        CardValue::ExpYear,
        CardValue::Brand,
    ] {
        let s = scrub(v).unwrap();
        assert!(!s.exact && !s.card_number, "{}", v.as_str());
    }
    // Every value is a built-in fetch of the card.
    for v in CardValue::ALL {
        let (fetch, _) = plan(&ph("Visa", Selector::Card(v)), &e).unwrap();
        assert!(matches!(fetch, Fetch::Builtin(Builtin::Card(got)) if got == v));
    }
    // Notes and fields work on a card as on any item.
    let mut with_notes = e.clone();
    with_notes.has_notes = true;
    assert!(plan(&ph("Visa", Selector::Notes), &with_notes).is_ok());
}

#[test]
fn the_password_selector_and_login_selectors_are_unknown_on_a_card() {
    let mut e = CredentialEntry::card("c1", &["https://shop.example"]);
    // Even if the entry somehow said it has these.
    e.has_password = true;
    e.has_username = true;
    e.has_totp = true;
    e.has_next = true;
    for s in [
        Selector::Password,
        Selector::Username,
        Selector::Totp,
        Selector::Next,
    ] {
        assert!(
            matches!(
                plan(&ph("Visa", s.clone()), &e),
                Err(FerroError::UnknownPlaceholder(_))
            ),
            "{s:?}"
        );
    }
    // A value the card does not hold.
    let mut partial = CredentialEntry::card("c1", &["https://shop.example"]);
    partial.card.code = false;
    partial.card.brand = false;
    use crate::vault::model::CardValue;
    assert!(plan(&ph("Visa", Selector::Card(CardValue::Number)), &partial).is_ok());
    for v in [CardValue::Code, CardValue::Brand] {
        assert!(matches!(
            plan(&ph("Visa", Selector::Card(v)), &partial),
            Err(FerroError::UnknownPlaceholder(_))
        ));
    }
    // And a card selector on a login or a note is unknown too.
    let login = CredentialEntry::login("1", &["https://a.example"]);
    assert!(matches!(
        plan(&ph("x", Selector::Card(CardValue::Number)), &login),
        Err(FerroError::UnknownPlaceholder(_))
    ));
}

#[test]
fn a_card_is_host_bound_like_a_note() {
    let creds = card_credentials(
        "Visa",
        CredentialEntry::card("c1", &["https://shop.example"]),
    );
    let used = card_placeholders(&[Selector::Card(crate::vault::model::CardValue::Number)]);
    assert!(
        check_credentials(&used, &creds, &url("https://shop.example/pay"), rules(true)).is_ok()
    );
    assert!(matches!(
        check_credentials(
            &used,
            &creds,
            &url("https://other.example/pay"),
            rules(true)
        ),
        Err(FerroError::CredentialHostNotAllowed { .. })
    ));
    // A card with no URIs (it cannot get here from the vault) goes nowhere.
    let unbound = card_credentials("Visa", CredentialEntry::card("c1", &[]));
    assert!(matches!(
        check_credentials(
            &used,
            &unbound,
            &url("https://shop.example/pay"),
            rules(true)
        ),
        Err(FerroError::CredentialHostNotAllowed { .. })
    ));
}

#[test]
fn the_plan_names_the_card_items_the_values_used_and_the_other_items() {
    use crate::vault::model::CardValue;
    let mut creds = card_credentials(
        "Visa",
        CredentialEntry::card("c1", &["https://shop.example"]),
    );
    creds.insert(
        "plain".into(),
        vec![CredentialEntry::login("l1", &["https://shop.example"])],
    );
    let mut used = card_placeholders(&[
        Selector::Card(CardValue::Number),
        Selector::Card(CardValue::Code),
    ]);
    used.insert(ph("plain", Selector::Password));
    let plan =
        check_credentials(&used, &creds, &url("https://shop.example/pay"), rules(true)).unwrap();
    let uses = plan.card_uses();
    assert_eq!(uses.len(), 1);
    assert_eq!(
        uses["Visa"].iter().map(String::as_str).collect::<Vec<_>>(),
        ["code", "number"]
    );
    assert_eq!(
        plan.other_items().into_iter().collect::<Vec<_>>(),
        ["plain"]
    );

    // No card: nothing.
    let only: BTreeSet<_> = [ph("plain", Selector::Password)].into();
    let plan =
        check_credentials(&only, &creds, &url("https://shop.example/pay"), rules(true)).unwrap();
    assert!(plan.card_uses().is_empty());
}

#[tokio::test]
async fn a_card_value_is_fetched_with_its_scrub_class() {
    use crate::vault::fake::FakeVault;
    use crate::vault::model::CardValue;
    let vault = FakeVault::default();
    let number = crate::test_values::random_card_number();
    let code = crate::test_values::random_card_code();
    vault.set_value("c1", "number", &number);
    vault.set_value("c1", "code", &code);
    let creds = card_credentials(
        "Visa",
        CredentialEntry::card("c1", &["https://shop.example"]),
    );
    vault.show(&creds);
    let used = card_placeholders(&[
        Selector::Card(CardValue::Number),
        Selector::Card(CardValue::Code),
    ]);
    let got = resolve_credentials(
        &used,
        &creds,
        &url("https://shop.example/pay"),
        true,
        &vault,
    )
    .await
    .unwrap();
    let n = &got[&ph("Visa", Selector::Card(CardValue::Number))];
    assert_eq!(n.value.as_str(), number);
    assert!(n.scrub && n.card_number);
    let c = &got[&ph("Visa", Selector::Card(CardValue::Code))];
    assert_eq!(c.value.as_str(), code);
    assert!(!c.scrub && !c.card_number);
    // The debug output of a resolved value never shows it.
    let text = format!("{n:?}{c:?}");
    assert!(!text.contains(&number) && !text.contains(&code));
}

#[test]
fn a_card_is_only_sent_over_https_whatever_its_binding_says() {
    use crate::vault::model::CardValue;
    // A binding without a scheme matches http too; for a card it does not.
    let mut creds = CredentialMap::new();
    let mut card = CredentialEntry::card("c1", &["shop.example"]);
    card.has_notes = true;
    creds.insert("Visa".into(), vec![card]);
    let mut login = CredentialEntry::login("l1", &["shop.example"]);
    login.has_notes = true;
    creds.insert("login".into(), vec![login]);
    let check = |item: &str, selector: Selector, target: &str, enforce: bool| {
        check_credentials(
            &BTreeSet::from([ph(item, selector)]),
            &creds,
            &url(target),
            rules(enforce),
        )
    };
    for enforce in [true, false] {
        for selector in [Selector::Card(CardValue::Number), Selector::Notes] {
            match check("Visa", selector.clone(), "http://shop.example/pay", enforce) {
                Err(FerroError::CredentialHostNotAllowed { reason, .. }) => {
                    assert!(reason.contains("only sent over https"), "{reason}")
                }
                other => panic!("{selector:?}, enforce {enforce}: {other:?}"),
            }
            assert!(check("Visa", selector, "https://shop.example/pay", enforce).is_ok());
        }
    }
    // Other items keep their binding's rules: a URI without a scheme means
    // https.
    assert!(check("login", Selector::Notes, "https://shop.example/", true).is_ok());
    assert!(check("login", Selector::Notes, "http://shop.example/", true).is_err());
}

#[test]
fn a_substituted_string_is_built_without_growing() {
    // A value longer than its placeholder: the result must be allocated once,
    // at its final size, so that no earlier block holding part of a value is
    // left behind unwiped.
    let long = crate::test_values::random_secret().repeat(20);
    let v = values(&[(ph("t", Selector::Password), long.as_str())]);
    let out = sub_str("Bearer {{vault:t}}!", &v, &SessionValues::new());
    assert!(out.as_str() == format!("Bearer {long}!"));
    assert_eq!(out.capacity(), out.len());
}

#[test]
fn a_linked_field_on_an_item_that_is_not_a_login_is_unknown() {
    // A linked field reads the login's own username or password: with no
    // login there is nothing for it to link to.
    let mut n = CredentialEntry::login("7", &["https://n.example"]);
    n.kind = ItemKind::SecureNote;
    n.has_password = false;
    n.fields = vec![
        FieldInfo {
            name: "lu".into(),
            kind: FieldKind::LinkedUsername,
        },
        FieldInfo {
            name: "lp".into(),
            kind: FieldKind::LinkedPassword,
        },
    ];
    for name in ["lu", "lp"] {
        assert!(
            matches!(
                plan(&ph("n", Selector::Field(name.into())), &n),
                Err(FerroError::UnknownPlaceholder(_))
            ),
            "{name}"
        );
    }
    // On a login the same fields are fine.
    let mut login = CredentialEntry::login("9", &["https://a.example"]);
    login.fields = n.fields.clone();
    for name in ["lu", "lp"] {
        assert!(plan(&ph("n", Selector::Field(name.into())), &login).is_ok());
    }
}

#[test]
fn an_item_name_with_no_entries_is_unknown() {
    // A map that names the item but holds nothing for it (a sync that
    // dropped the last entry): the same answer as no such item.
    let credentials = CredentialMap::from([("gone".to_string(), Vec::new())]);
    let placeholders = BTreeSet::from([ph("gone", Selector::Password)]);
    let err = check_credentials(
        &placeholders,
        &credentials,
        &url("https://a.example/"),
        rules(true),
    )
    .expect_err("an item with no entry must be refused");
    assert!(matches!(err, FerroError::UnknownPlaceholder(_)), "{err:?}");
}

#[test]
fn placeholders_are_substituted_inside_arrays_at_any_depth() {
    let v = values(&[(ph("pw", Selector::Password), r#"pa"ss\word"#)]);
    let mut out = sub_json(
        &json!({"list": ["{{vault:pw}}", ["x-{{vault:pw}}", 3], {"k": "{{vault:pw}}"}], "n": null}),
        &v,
        &SessionValues::new(),
    )
    .unwrap();
    assert_eq!(
        out,
        json!({"list": [r#"pa"ss\word"#, [r#"x-pa"ss\word"#, 3], {"k": r#"pa"ss\word"#}], "n": null})
    );
    zeroize_json(&mut out);
}

#[test]
fn a_name_clash_inside_an_array_is_still_refused() {
    let v = values(&[(ph("n", Selector::Username), "same")]);
    let err = sub_json(
        &json!([{"same": 1, "{{vault:n:username}}": 2}]),
        &v,
        &SessionValues::new(),
    )
    .unwrap_err();
    assert!(matches!(err, FerroError::InvalidRequest(_)), "{err:?}");
}

// ── What a fetch checks, and what substitution may take ──────────────────────

/// A sync replaces the backend's copy before it publishes the credential map:
/// a request checked against the old map while its item came to need
/// approval gets no value, and the caller is told to refresh.
#[tokio::test]
async fn a_value_whose_item_came_to_need_approval_after_the_check_is_not_returned() {
    use crate::vault::fake::FakeVault;
    let vault = FakeVault::default();
    let id = vault.add_item_with("svc", |_| {});
    vault.set_password(&id, &crate::test_values::random_secret());
    let creds = vault.list_credentials().await.unwrap().map;
    let set: BTreeSet<Placeholder> = [ph("svc", Selector::Password)].into();
    let plan = check_credentials(&set, &creds, &url("https://a.example/"), rules(true)).unwrap();
    assert_eq!(plan.approval_fields().get("svc"), Some(&false));

    // Unchanged: the value is returned.
    assert!(fetch_credentials(&plan, &vault).await.is_ok());

    // Changed in the backend, the map not yet published: refused.
    vault.edit_item(&id, |e| e.approval_required = true);
    let err = fetch_credentials(&plan, &vault).await.unwrap_err();
    assert!(matches!(err, FerroError::CredentialChanged(_)), "{err:?}");

    // A cap that changed is a change too.
    vault.edit_item(&id, |e| {
        e.approval_required = false;
        e.approval_cap = crate::vault::model::ApprovalCap::Minutes(5);
    });
    let err = fetch_credentials(&plan, &vault).await.unwrap_err();
    assert!(matches!(err, FerroError::CredentialChanged(_)), "{err:?}");
}

/// The host binding is checked against the map, the value read from the
/// backend: an item whose URIs changed in between (a sync not yet published,
/// an edit) gets no value, whether or not the new URIs would still allow the
/// host. The order the item holds them in is not a change.
#[tokio::test]
async fn a_value_whose_items_uris_changed_after_the_check_is_not_returned() {
    use crate::vault::fake::FakeVault;
    let vault = FakeVault::default();
    let id = vault.add_item_with("svc", |e| {
        e.uris = vec!["https://a.example".into(), "https://b.example".into()];
    });
    vault.set_password(&id, &crate::test_values::random_secret());
    let creds = vault.list_credentials().await.unwrap().map;
    let set: BTreeSet<Placeholder> = [ph("svc", Selector::Password)].into();
    let plan = check_credentials(&set, &creds, &url("https://a.example/"), rules(true)).unwrap();
    assert!(fetch_credentials(&plan, &vault).await.is_ok());

    // The same URIs in another order: the same binding.
    vault.edit_item(&id, |e| e.uris.reverse());
    assert!(fetch_credentials(&plan, &vault).await.is_ok());

    // No longer bound to the host the request was checked for: refused.
    vault.edit_item(&id, |e| e.uris = vec!["https://b.example".into()]);
    let err = fetch_credentials(&plan, &vault).await.unwrap_err();
    assert!(matches!(err, FerroError::CredentialChanged(_)), "{err:?}");

    // A URI added is a change too: the request is checked again.
    vault.edit_item(&id, |e| {
        e.uris = vec![
            "https://a.example".into(),
            "https://b.example".into(),
            "https://c.example".into(),
        ];
    });
    let err = fetch_credentials(&plan, &vault).await.unwrap_err();
    assert!(matches!(err, FerroError::CredentialChanged(_)), "{err:?}");
}

fn long_value(len: usize) -> ResolvedValues {
    values(&[(ph("x", Selector::Password), &"v".repeat(len))])
}

/// A short text that repeats a long value would ask for far more memory than
/// it is: the length is taken from the budget before anything is allocated.
#[test]
fn a_substitution_past_its_budget_is_refused_before_it_is_allocated() {
    let values = long_value(4096);
    let input = "{{vault:x}}".repeat(1000); // 11 000 bytes in, 4 096 000 out
    let mut budget = Budget::new(1024 * 1024);
    let err = substitute_str(&input, &values, &SessionValues::new(), &mut budget).unwrap_err();
    assert!(matches!(err, FerroError::InvalidRequest(_)), "{err:?}");

    // Within the budget it is substituted as before, and takes its length.
    let mut budget = Budget::new(8192);
    let out = substitute_str("a{{vault:x}}b", &values, &SessionValues::new(), &mut budget).unwrap();
    assert_eq!(out.len(), 4098);
    assert_eq!(out.as_str(), format!("a{}b", "v".repeat(4096)));
    // What is left is shared by the next substitution of the same request.
    let err =
        substitute_str("{{vault:x}}", &values, &SessionValues::new(), &mut budget).unwrap_err();
    assert!(matches!(err, FerroError::InvalidRequest(_)), "{err:?}");
}

/// The strings of a JSON body draw on one budget: many small strings that
/// each fit are refused together.
#[test]
fn a_json_body_shares_one_budget_across_its_strings() {
    let values = long_value(1000);
    let body = json!({"a": "{{vault:x}}", "b": ["{{vault:x}}", "{{vault:x}}"]});
    let mut budget = Budget::new(2500);
    let err = substitute_json(&body, &values, &SessionValues::new(), &mut budget).unwrap_err();
    assert!(matches!(err, FerroError::InvalidRequest(_)), "{err:?}");

    let mut budget = Budget::new(4000);
    let mut out = substitute_json(&body, &values, &SessionValues::new(), &mut budget).unwrap();
    assert_eq!(out["b"][1].as_str().map(str::len), Some(1000));
    zeroize_json(&mut out);
}
