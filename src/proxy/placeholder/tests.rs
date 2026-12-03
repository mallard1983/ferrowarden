use super::*;

fn one(s: &str) -> Placeholder {
    let occ = scan(s).unwrap();
    assert_eq!(occ.len(), 1, "{s}");
    match &occ[0].token {
        Token::Vault(p) => p.clone(),
        other => panic!("{s}: expected a vault placeholder, got {other:?}"),
    }
}

fn session(s: &str) -> String {
    let occ = scan(s).unwrap();
    assert_eq!(occ.len(), 1, "{s}");
    match &occ[0].token {
        Token::Session(name) => name.clone(),
        other => panic!("{s}: expected a session, got {other:?}"),
    }
}

fn ph(item: &str, selector: Selector) -> Placeholder {
    Placeholder {
        item: item.to_string(),
        selector,
    }
}

#[test]
fn plain_password_placeholder_is_unchanged_from_0_1() {
    assert_eq!(
        one("{{vault:proxmox_token}}"),
        ph("proxmox_token", Selector::Password)
    );
    assert_eq!(
        one("{{vault:service.account.password}}"),
        ph("service.account.password", Selector::Password)
    );
}

#[test]
fn selectors() {
    assert_eq!(one("{{vault:x:password}}"), ph("x", Selector::Password));
    assert_eq!(one("{{vault:x:username}}"), ph("x", Selector::Username));
    assert_eq!(one("{{vault:x:totp}}"), ph("x", Selector::Totp));
    assert_eq!(one("{{vault:x:notes}}"), ph("x", Selector::Notes));
    assert_eq!(
        one("{{vault:x:field:api_key}}"),
        ph("x", Selector::Field("api_key".into()))
    );
}

#[test]
fn quoted_names_allow_any_characters() {
    assert_eq!(
        one("{{vault:'Proxmox (prod)'}}"),
        ph("Proxmox (prod)", Selector::Password)
    );
    assert_eq!(
        one("{{vault:'a: b }} c':field:'key:with:colons'}}"),
        ph("a: b }} c", Selector::Field("key:with:colons".into()))
    );
    assert_eq!(
        one(r"{{vault:'it\'s':username}}"),
        ph("it's", Selector::Username)
    );
    assert_eq!(
        one(r"{{vault:'back\\slash'}}"),
        ph(r"back\slash", Selector::Password)
    );
    assert_eq!(
        one("{{vault:'ünïcödé 名前'}}"),
        ph("ünïcödé 名前", Selector::Password)
    );
}

#[test]
fn spans_and_multiple_occurrences() {
    let s = "Bearer {{vault:a}} and {{vault:'b c':username}}!";
    let occ = scan(s).unwrap();
    assert_eq!(occ.len(), 2);
    assert_eq!(&s[occ[0].start..occ[0].end], "{{vault:a}}");
    assert_eq!(&s[occ[1].start..occ[1].end], "{{vault:'b c':username}}");
}

#[test]
fn adjacent_placeholders() {
    let occ = scan("{{vault:a}}{{vault:b}}").unwrap();
    assert_eq!(occ.len(), 2);
}

#[test]
fn no_placeholders() {
    assert!(scan("plain {{other}} text {vault:x}").unwrap().is_empty());
}

#[test]
fn malformed_placeholders_are_errors() {
    for bad in [
        "{{vault:}}",
        "{{vault:a b}}",
        "{{vault:a",
        "{{vault:'unterminated}}",
        "{{vault:''}}",
        "{{vault:a:}}",
        "{{vault:a:bogus}}",
        "{{vault:a:field}}",
        "{{vault:a:field:}}",
        r"{{vault:'bad \n escape'}}",
        "{{vault:a}x",
    ] {
        let err = scan(bad).unwrap_err();
        assert!(
            matches!(err, FerroError::MalformedPlaceholder(_)),
            "{bad} -> {err:?}"
        );
    }
}

#[test]
fn render_round_trips() {
    for p in [
        ph("simple", Selector::Password),
        ph("Proxmox (prod)", Selector::Username),
        ph("it's \\ odd", Selector::Field("api secret".into())),
        ph("x", Selector::Field("key:with:colons".into())),
        ph("x", Selector::Totp),
        ph("x", Selector::Notes),
    ] {
        assert_eq!(one(&p.render()), p, "{}", p.render());
    }
}

#[test]
fn rendering() {
    assert_eq!(ph("tok", Selector::Password).render(), "{{vault:tok}}");
    assert_eq!(
        ph("a b", Selector::Username).render(),
        "{{vault:'a b':username}}"
    );
    assert_eq!(
        ph("x", Selector::Field("api secret".into())).render(),
        "{{vault:x:field:'api secret'}}"
    );
    assert_eq!(quote_if_needed("it's"), r"'it\'s'");
}

#[test]
fn collect_json_includes_keys_and_rejects_malformed() {
    let mut out = Collected::default();
    collect_json(
        &serde_json::json!({"{{vault:k}}": ["{{vault:'v w':notes}}", 1]}),
        &mut out,
    )
    .unwrap();
    assert!(out.vault.contains(&ph("k", Selector::Password)));
    assert!(out.vault.contains(&ph("v w", Selector::Notes)));
    assert!(out.sessions.is_empty());
    let err = collect_json(
        &serde_json::json!({"a": "{{vault:bad name}}"}),
        &mut Collected::default(),
    )
    .unwrap_err();
    assert!(matches!(err, FerroError::MalformedPlaceholder(_)));
}

// ── Session placeholders ──────────────────────────────────────────────────────

#[test]
fn a_session_placeholder_parses_to_its_name() {
    assert_eq!(session("{{session:portainer}}"), "portainer");
    assert_eq!(session("{{session:a.b-c_D9}}"), "a.b-c_D9");
    assert_eq!(
        session(&format!("{{{{session:{}}}}}", "x".repeat(64))).len(),
        64
    );
}

#[test]
fn session_and_vault_placeholders_are_found_in_position_order() {
    let s = "u={{vault:a:username}} t={{session:tok}} p={{vault:'b c'}}{{session:two}}";
    let occ = scan(s).unwrap();
    let tokens: Vec<Token> = occ.iter().map(|o| o.token.clone()).collect();
    assert_eq!(
        tokens,
        [
            Token::Vault(ph("a", Selector::Username)),
            Token::Session("tok".into()),
            Token::Vault(ph("b c", Selector::Password)),
            Token::Session("two".into()),
        ]
    );
    assert_eq!(&s[occ[1].start..occ[1].end], "{{session:tok}}");
    assert_eq!(&s[occ[3].start..occ[3].end], "{{session:two}}");
    assert!(occ.windows(2).all(|w| w[0].end <= w[1].start));
}

#[test]
fn a_quoted_vault_name_may_contain_the_session_prefix() {
    // The vault name is consumed whole, so what is inside it is not a session.
    let occ = scan("{{vault:'x {{session:y}} z'}}").unwrap();
    assert_eq!(occ.len(), 1);
    assert!(matches!(&occ[0].token, Token::Vault(p) if p.item == "x {{session:y}} z"));
}

#[test]
fn malformed_session_placeholders_are_errors() {
    let too_long = format!("{{{{session:{}}}}}", "x".repeat(65));
    for bad in [
        "{{session:}}",
        "{{session:a b}}",
        "{{session:a",
        "{{session:'quoted'}}",
        "{{session:a:b}}",
        "{{session:a}x",
        "{{session:ä}}",
        "{{session:{{vault:x}}}}",
        too_long.as_str(),
    ] {
        let err = scan(bad).unwrap_err();
        assert!(
            matches!(err, FerroError::MalformedPlaceholder(_)),
            "{bad} -> {err:?}"
        );
    }
}

#[test]
fn near_misses_are_not_placeholders() {
    // Only the exact prefixes start a placeholder.
    assert!(
        scan("{{Session:x}} {{ session:x}} {session:x} {{sessions:x}}")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn collect_splits_vault_placeholders_and_sessions() {
    let mut out = Collected::default();
    collect_json(
        &serde_json::json!({"{{session:k}}": ["{{vault:v}}", "{{session:a}} {{session:a}}", 1]}),
        &mut out,
    )
    .unwrap();
    assert_eq!(out.vault.len(), 1);
    assert_eq!(out.sessions.iter().cloned().collect::<Vec<_>>(), ["a", "k"]);
}

#[test]
fn session_names() {
    assert!(is_session_name("portainer"));
    assert!(is_session_name(&"x".repeat(64)));
    assert!(!is_session_name(""));
    assert!(!is_session_name(&"x".repeat(65)));
    assert!(!is_session_name("a b"));
    assert!(!is_session_name("a{{b"));
    assert!(!is_session_name("é"));
}

#[test]
fn the_next_selector_parses_renders_and_round_trips() {
    assert_eq!(
        one("{{vault:svc:next}}"),
        ph("svc", Selector::Next),
        "plain name"
    );
    assert_eq!(
        one("{{vault:'Service (prod)':next}}"),
        ph("Service (prod)", Selector::Next)
    );
    for name in ["svc", "Service (prod) 'x'", "a/b"] {
        let p = ph(name, Selector::Next);
        assert_eq!(one(&p.render()), p, "{name}");
    }
    assert_eq!(ph("svc", Selector::Next).render(), "{{vault:svc:next}}");
    // `next` is not a field name, and nothing after it is accepted.
    assert!(scan("{{vault:svc:next:x}}").is_err());
    assert!(
        scan("{{vault:svc:Next}}").is_err(),
        "selectors are lower case"
    );
    assert!(scan("{{vault:svc:nexts}}").is_err());
    // It is a distinct placeholder from the password.
    assert_ne!(ph("svc", Selector::Next), ph("svc", Selector::Password));
}

#[test]
fn card_selectors_parse_and_render_back() {
    use crate::vault::model::CardValue;
    for (text, value) in [
        ("number", CardValue::Number),
        ("code", CardValue::Code),
        ("exp_month", CardValue::ExpMonth),
        ("exp_year", CardValue::ExpYear),
        ("cardholder", CardValue::Cardholder),
        ("brand", CardValue::Brand),
    ] {
        let p = one(&format!("{{{{vault:Visa:{text}}}}}"));
        assert_eq!(p, ph("Visa", Selector::Card(value)), "{text}");
        assert_eq!(p.label(), format!("Visa:{text}"));
        assert_eq!(p.render(), format!("{{{{vault:Visa:{text}}}}}"));
        // A quoted name, too.
        let q = one(&format!("{{{{vault:'My card (work)':{text}}}}}"));
        assert_eq!(q.item, "My card (work)");
        assert_eq!(scan(&q.render()).unwrap().len(), 1);
    }
    // Existing labels are unchanged.
    assert_eq!(ph("x", Selector::Password).label(), "x");
    assert_eq!(ph("x", Selector::Notes).label(), "x:notes");
    assert_eq!(ph("x", Selector::Field("f".into())).label(), "x:field:f");
}

#[test]
fn unknown_card_like_selectors_are_errors() {
    for text in [
        "{{vault:Visa:Number}}",
        "{{vault:Visa:exp}}",
        "{{vault:Visa:exp_month2}}",
        "{{vault:Visa:exp-month}}",
        "{{vault:Visa:cvv}}",
        "{{vault:Visa:pan}}",
        "{{vault:Visa:number:x}}",
        "{{vault:Visa:_}}",
    ] {
        assert!(
            matches!(scan(text), Err(FerroError::MalformedPlaceholder(_))),
            "{text}"
        );
    }
}

#[test]
fn selector_text_names_a_value_never_holds_one() {
    use crate::vault::model::CardValue;
    assert_eq!(Selector::Password.text(), None);
    assert_eq!(
        Selector::Card(CardValue::Code).text().as_deref(),
        Some("code")
    );
    assert_eq!(Selector::Notes.text().as_deref(), Some("notes"));
    assert_eq!(
        Selector::Field("my field".into()).text().as_deref(),
        Some("field:'my field'")
    );
}

#[test]
fn many_tokens_are_found_without_rescanning_the_input() {
    // Vault tokens only (the old search looked for a session prefix to the end
    // of the input for every one of them), with unrelated braces between.
    let n = 20_000;
    let input: String = (0..n)
        .map(|i| format!("{{{{ x {{{{vault:i{i}}}}}"))
        .collect();
    let started = std::time::Instant::now();
    let occ = scan(&input).unwrap();
    assert_eq!(occ.len(), n);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "scanning must be linear"
    );
    assert!(matches!(&occ[n - 1].token, Token::Vault(p) if p.item == format!("i{}", n - 1)));
    assert!(occ.windows(2).all(|w| w[0].end <= w[1].start));
}

#[test]
fn a_brace_pair_before_a_placeholder_does_not_hide_it() {
    // "{{{{vault:a}}" is a lone "{{" and then a placeholder.
    let s = "{{{{vault:a}} and {{ alone";
    let occ = scan(s).unwrap();
    assert_eq!(occ.len(), 1);
    assert_eq!(&s[occ[0].start..occ[0].end], "{{vault:a}}");
}

#[test]
fn every_selector_has_its_own_text_and_it_parses_back() {
    for (selector, text) in [
        (Selector::Username, "username"),
        (Selector::Totp, "totp"),
        (Selector::Notes, "notes"),
        (Selector::Next, "next"),
    ] {
        assert_eq!(selector.text().as_deref(), Some(text));
        assert_eq!(one(&format!("{{{{vault:x:{text}}}}}")), ph("x", selector));
    }
}

#[test]
fn a_quoted_name_that_ends_on_a_backslash_is_malformed() {
    for bad in [
        r"{{vault:'abc\",
        r"{{vault:x:field:'abc\",
        r"{{vault:'abc\}}",
    ] {
        let err = scan(bad).unwrap_err();
        assert!(
            matches!(err, FerroError::MalformedPlaceholder(_)),
            "{bad} -> {err:?}"
        );
    }
}
