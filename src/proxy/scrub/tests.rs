use super::*;

#[test]
fn test_scrub_bearer() {
    let body = r#"{"token": "Bearer eyJhbGciOiJIUzI1NiJ9.test.sig"}"#;
    let scrubbed = scrub_response(body, &[]);
    assert!(!scrubbed.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert!(scrubbed.contains("[REDACTED]"));
}

#[test]
fn test_scrub_api_key_field() {
    let body = r#"{"api_key": "sk-abcdef1234567890abcdef"}"#;
    let scrubbed = scrub_response(body, &[]);
    assert!(!scrubbed.contains("sk-abcdef1234567890abcdef"));
    assert!(scrubbed.contains("[REDACTED]"));
}

#[test]
fn test_scrub_basic_auth_url() {
    let body = r#"connect to https://admin:supersecret@192.168.1.1/api"#;
    let scrubbed = scrub_response(body, &[]);
    assert!(!scrubbed.contains("supersecret"));
    assert!(scrubbed.contains("[REDACTED]@"));
}

#[test]
fn test_no_false_positive_on_clean_body() {
    let body = r#"{"status": "ok", "nodes": ["sg1", "sg2"]}"#;
    assert_eq!(scrub_response(body, &[]), body);
}

#[test]
fn exact_value_echo_is_scrubbed_in_any_field() {
    let secret = "zq-9f8e7d6c5b4a";
    let body =
        format!(r#"{{"headers": {{"X-Whatever": "{secret}"}}, "args": {{"q": "{secret}"}}}}"#);
    let scrubbed = scrub_response(&body, &[secret]);
    assert!(!scrubbed.contains(secret));
    assert_eq!(scrubbed.matches(REDACTED).count(), 2);
}

#[test]
fn encoded_echoes_are_scrubbed() {
    let secret = "p@ss w/rd\"+ok";
    let json_escaped = r#"p@ss w/rd\"+ok"#;
    let body = format!(
        "json={json_escaped} url={} b64={} b64url={}",
        urlencoding::encode(secret),
        STANDARD.encode(secret),
        URL_SAFE_NO_PAD.encode(secret),
    );
    let scrubbed = scrub_response(&body, &[secret]);
    assert!(!scrubbed.contains(json_escaped));
    assert!(!scrubbed.contains(&*urlencoding::encode(secret)));
    assert!(!scrubbed.contains(&STANDARD_NO_PAD.encode(secret)));
    assert!(!scrubbed.contains(&URL_SAFE_NO_PAD.encode(secret)));
}

#[test]
fn short_values_are_not_scrubbed() {
    assert_eq!(scrub_response("abc abc", &["abc"]), "abc abc");
}

#[test]
fn binary_body_is_scrubbed() {
    let mut body = vec![0xff, 0xfe];
    body.extend_from_slice(b"SECRETVALUE");
    body.push(0x00);
    let out = scrub_bytes(&body, &["SECRETVALUE"]);
    assert!(!out.windows(11).any(|w| w == b"SECRETVALUE"));
    assert!(out
        .windows(REDACTED.len())
        .any(|w| w == REDACTED.as_bytes()));
}

// ── Secrets with their own replacement (captured sessions) ────────────────────

fn captured<'a>(value: &'a str, name: &'a str) -> Secret<'a> {
    Secret {
        value,
        replacement: name,
    }
}

#[test]
fn a_secret_can_carry_its_own_replacement_text() {
    let token = "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjF9.c2lnbmF0dXJl";
    let body = format!(
        r#"{{"a":"{token}","b":"{}","c":"{}","d":"{}","e":"{}"}}"#,
        urlencoding::encode(token),
        STANDARD.encode(token),
        URL_SAFE_NO_PAD.encode(token),
        STANDARD_NO_PAD.encode(token),
    );
    let out = scrub_response_with(&body, &[captured(token, "[CAPTURED:portainer]")]);
    assert_eq!(
        out.matches("[CAPTURED:portainer]").count(),
        5,
        "the scrubbed output is wrong (not printed: it may hold the secret)"
    );
    assert!(!out.contains(REDACTED));
    assert!(!out.contains("eyJhbGci"));
    // Header values go through the same function.
    assert_eq!(
        scrub_response_with(token, &[captured(token, "[CAPTURED:x]")]),
        "[CAPTURED:x]"
    );
}

#[test]
fn replacements_are_chosen_per_secret() {
    let body = "first=aaaa-1111 second=bbbb-2222 third=cccc-3333";
    let out = scrub_response_with(
        body,
        &[
            captured("aaaa-1111", "[CAPTURED:one]"),
            captured("bbbb-2222", REDACTED),
            Secret::redacted("cccc-3333"),
        ],
    );
    assert_eq!(
        out,
        "first=[CAPTURED:one] second=[REDACTED] third=[REDACTED]"
    );
}

#[test]
fn a_custom_replacement_applies_to_binary_bodies_too() {
    let mut body = vec![0xff, 0xfe];
    body.extend_from_slice(b"SESSIONTOKEN");
    let out = scrub_bytes_with(&body, &[captured("SESSIONTOKEN", "[CAPTURED:s]")]);
    assert_eq!(out, [&[0xff, 0xfe][..], b"[CAPTURED:s]"].concat());
}

#[test]
fn a_short_session_value_cannot_be_scrubbed() {
    // Why the capture refuses to store anything under 4 characters.
    assert_eq!(
        scrub_response_with("abc abc", &[captured("abc", "[CAPTURED:x]")]),
        "abc abc"
    );
}

#[test]
fn a_replacement_is_not_scrubbed_again_by_the_generic_patterns() {
    // `Bearer [CAPTURED:x]` is not a bearer-shaped token, so it survives as is.
    let out = scrub_response_with(
        "Authorization: Bearer tok-0123456789",
        &[captured("tok-0123456789", "[CAPTURED:x]")],
    );
    assert_eq!(out, "Authorization: Bearer [CAPTURED:x]");
}

// ── JSON escapes the text match does not know, and the order across secrets ───

fn uescape(s: &str) -> String {
    s.chars()
        .map(|c| format!("{}{:04x}", r"\u", c as u32))
        .collect()
}

#[test]
fn lower_case_percent_encoding_is_scrubbed() {
    let secret = "ab/cd+ef=gh-1234";
    let lower = urlencoding::encode(secret).to_lowercase();
    assert!(lower.contains("%2f"));
    let out = scrub_response(&format!("x={lower}"), &[secret]);
    assert_eq!(out, format!("x={REDACTED}"));
}

#[test]
fn json_escaped_slash_is_scrubbed_by_the_structural_fallback() {
    let secret = "abc/def+ghi/jkl==";
    let body = format!(r#"{{"token": "{}", "n": 1}}"#, secret.replace('/', r"\/"));
    let out = scrub_json_body(&body, &[Secret::redacted(secret)]);
    assert!(
        !out.contains("abc"),
        "the scrubbed output is wrong (not printed: it may hold the secret)"
    );
    let v: Value = serde_json::from_str(&out).unwrap();
    assert!(
        v["token"] == REDACTED,
        "not redacted (the value is not printed)"
    );
    assert_eq!(v["n"], 1);
}

#[test]
fn ampersand_and_angle_escapes_are_scrubbed() {
    let secret = "a&b<c>d-12345";
    let body = r#"{"t":"a\u0026b\u003cc\u003ed-12345"}"#;
    let out = scrub_json_body(body, &[captured(secret, "[CAPTURED:x]")]);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["t"], "[CAPTURED:x]");
}

#[test]
fn a_token_written_fully_as_unicode_escapes_is_scrubbed() {
    let secret = "plain-token-12345";
    let body = format!(r#"{{"t":"{}"}}"#, uescape(secret));
    let out = scrub_json_body(&body, &[Secret::redacted(secret)]);
    assert!(
        !out.contains("0070"),
        "the scrubbed output is wrong (not printed: it may hold the secret)"
    );
    let v: Value = serde_json::from_str(&out).unwrap();
    assert!(
        v["t"] == REDACTED,
        "not redacted (the value is not printed)"
    );
}

#[test]
fn escaped_secrets_in_nested_keys_and_arrays_are_scrubbed() {
    let secret = "k/e/y-value-1";
    let esc = secret.replace('/', r"\/");
    let body = format!(r#"{{"a":[{{"{esc}":"v"}},["x {esc} y"]]}}"#);
    let out = scrub_json_body(&body, &[Secret::redacted(secret)]);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["a"][0][REDACTED], "v");
    assert_eq!(v["a"][1][0], format!("x {REDACTED} y"));
}

#[test]
fn a_body_without_such_escapes_is_returned_unchanged() {
    let secret = "secret-value-99";
    let body = "{\n  \"a\": 1,\n  \"b\":   [\"x\", \"y/z\"]  \n}";
    assert_eq!(scrub_json_body(body, &[Secret::redacted(secret)]), body);
    // An exact echo keeps the formatting too: only the value is replaced.
    let body = format!("{{ \"a\" :  \"{secret}\" }}");
    assert_eq!(
        scrub_json_body(&body, &[Secret::redacted(secret)]),
        format!("{{ \"a\" :  \"{REDACTED}\" }}")
    );
    // Not JSON: the text pass only.
    assert_eq!(
        scrub_json_body(&format!("plain {secret}"), &[Secret::redacted(secret)]),
        format!("plain {REDACTED}")
    );
}

#[test]
fn a_shorter_secret_inside_a_longer_one_does_not_break_the_longer_match() {
    let long = "prefix-SHORTTOKEN-suffix";
    let short = "SHORTTOKEN";
    let body = format!("a {long} b {short} c");
    // The shorter secret is listed first.
    let out = scrub_response_with(
        &body,
        &[captured(short, "[CAPTURED:s]"), Secret::redacted(long)],
    );
    assert_eq!(out, format!("a {REDACTED} b [CAPTURED:s] c"));
    let bytes = scrub_bytes_with(
        body.as_bytes(),
        &[captured(short, "[CAPTURED:s]"), Secret::redacted(long)],
    );
    assert_eq!(bytes, format!("a {REDACTED} b [CAPTURED:s] c").into_bytes());
}

#[test]
fn a_secret_starting_with_an_escaped_slash_leaves_valid_json() {
    // `\/abc` matched as `/abc` would leave a stray backslash; the body must
    // still be JSON, with the value replaced.
    let token = "/abcd+efgh";
    let body = r#"{"token": "\/abcd+efgh", "ok": true}"#;
    let label = "[CAPTURED:php]".to_string();
    let secrets = [Secret {
        value: token,
        replacement: &label,
    }];
    let out = scrub_json_body(body, &secrets);
    let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
    assert!(
        v["token"] == "[CAPTURED:php]",
        "not redacted (the value is not printed)"
    );
    assert_eq!(v["ok"], true);
}

#[test]
fn php_escaped_random_tokens_are_always_replaced_in_valid_json() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let label = "[CAPTURED:php]".to_string();
    for _ in 0..5000 {
        let mut b = [0u8; 36];
        getrandom::fill(&mut b).unwrap();
        let token = STANDARD.encode(b);
        let body = format!("{{\"token\": \"{token}\", \"ok\": true}}").replace('/', r"\/");
        let secrets = [Secret {
            value: &token,
            replacement: &label,
        }];
        let out = scrub_json_body(&body, &secrets);
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
        assert!(
            v["token"] == "[CAPTURED:php]",
            "not redacted (the value is not printed)"
        );
    }
}

// ── JSON bodies: by structure, never broken ──────────────────────────────────

fn parses(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap_or_else(|e| {
        panic!("not JSON ({e}); the text is not printed: it may hold the secret")
    })
}

#[test]
fn a_secret_that_comes_back_as_a_json_number_is_removed() {
    // A JSON number has no leading zero: draw until the first digit isn't.
    let secret = std::iter::repeat_with(|| crate::test_values::random_digits(12))
        .find(|d| !d.starts_with('0'))
        .unwrap();
    let body = format!(r#"{{"pin": {secret}, "n": 7}}"#);
    let out = scrub_json_body(&body, &[Secret::redacted(&secret)]);
    assert!(
        !out.contains(&secret),
        "the scrubbed output is wrong (not printed: it may hold the secret)"
    );
    let v = parses(&out);
    assert!(
        v["pin"] == REDACTED,
        "not redacted (the value is not printed)"
    );
    assert_eq!(v["n"], 7);
}

#[test]
fn a_secret_in_an_earlier_duplicate_member_is_removed() {
    let secret = crate::test_values::random_secret();
    // The earlier member writes the value with \u escapes, which the text
    // match does not know; a parsed value keeps only the later member.
    let escaped: String = secret
        .chars()
        .map(|c| format!("\\u{:04x}", c as u32))
        .collect();
    let body = format!(r#"{{"t": "{escaped}", "t": "harmless"}}"#);
    let out = scrub_json_body(&body, &[Secret::redacted(&secret)]);
    assert!(
        !out.contains(&escaped) && !out.contains(&secret),
        "the scrubbed output is wrong (not printed: it may hold the secret)"
    );
    parses(&out);
}

#[test]
fn a_credential_member_is_removed_whole_and_the_json_stays_valid() {
    // No exact secret at all: the generic shape still applies, by member.
    let value = format!("{}\\\"tail", crate::test_values::random_secret());
    let body = format!(r#"{{"password": "{value}", "user": "bob"}}"#);
    let out = scrub_json_body(&body, &[]);
    let v = parses(&out);
    assert!(
        v["password"] == REDACTED,
        "not redacted (the value is not printed)"
    );
    assert_eq!(v["user"], "bob");
    assert!(
        !out.contains("tail"),
        "the scrubbed output is wrong (not printed: it may hold the secret)"
    );
    // A short value or another member name is left alone.
    let calm = r#"{"password": "short", "passwords_count": "12345678901"}"#;
    assert_eq!(scrub_json_body(calm, &[]), calm);
}

#[test]
fn two_member_names_that_scrub_alike_keep_both_members() {
    let secret = crate::test_values::random_secret();
    let body = format!(r#"{{"{secret}": 1, "[REDACTED]": 2}}"#);
    let out = scrub_json_body(&body, &[Secret::redacted(&secret)]);
    assert!(
        !out.contains(&secret),
        "the scrubbed output is wrong (not printed: it may hold the secret)"
    );
    let v = parses(&out);
    let values: Vec<i64> = v
        .as_object()
        .unwrap()
        .values()
        .map(|x| x.as_i64().unwrap())
        .collect();
    assert_eq!(
        values.len(),
        2,
        "the scrubbed output is wrong (not printed: it may hold the secret)"
    );
}

#[test]
fn a_secret_spread_across_json_tokens_is_still_removed() {
    // Not inside any one string: only the text that is returned holds it.
    let secret = r#"ab","cd"#;
    let body = r#"["ab","cd"]"#;
    let out = scrub_json_body(body, &[Secret::redacted(secret)]);
    assert!(
        !out.contains(secret),
        "the scrubbed output is wrong (not printed: it may hold the secret)"
    );
}

#[test]
fn a_duplicate_nested_under_a_credential_member_is_found() {
    let secret = crate::test_values::random_secret();
    let escaped: String = secret
        .chars()
        .map(|c| format!("\\u{:04x}", c as u32))
        .collect();
    let body = format!(r#"{{"password": {{"x": "{escaped}", "x": "ok"}}}}"#);
    let out = scrub_json_body(&body, &[Secret::redacted(&secret)]);
    assert!(
        !out.contains(&escaped) && !out.contains(&secret),
        "the scrubbed output is wrong (not printed: it may hold the secret)"
    );
    parses(&out);
}

#[test]
fn a_secret_across_a_quote_withholds_the_body_and_keeps_it_json() {
    let secret = r#"long-secret","#;
    let body = r#"["long-secret","tail"]"#;
    let out = scrub_json_body(body, &[Secret::redacted(secret)]);
    assert!(
        !out.contains("long-secret"),
        "the scrubbed output is wrong (not printed: it may hold the secret)"
    );
    assert_eq!(
        parses(&out),
        serde_json::Value::String(JSON_WITHHELD.into())
    );
}

#[test]
fn a_header_name_is_matched_whatever_its_case() {
    let secret = crate::test_values::random_secret().to_ascii_uppercase();
    let lowered = format!("x-{}", secret.to_ascii_lowercase());
    assert!(name_holds_secret(&lowered, &[Secret::redacted(&secret)]));
    assert!(!name_holds_secret("x-other", &[Secret::redacted(&secret)]));
}

#[test]
fn a_negative_number_that_is_a_secret_is_removed() {
    // A negative JSON number is read as a signed integer, a different walk
    // from the unsigned one.
    let digits = std::iter::repeat_with(|| crate::test_values::random_digits(12))
        .find(|d| !d.starts_with('0'))
        .unwrap();
    let secret = format!("-{digits}");
    let body = format!(r#"{{"pin": {secret}, "n": -7, "ok": true}}"#);
    let out = scrub_json_body(&body, &[Secret::redacted(&secret)]);
    assert!(
        !out.contains(&digits),
        "the scrubbed output is wrong (not printed: it may hold the secret)"
    );
    let v = parses(&out);
    assert!(
        v["pin"] == REDACTED,
        "not redacted (the value is not printed)"
    );
    assert_eq!(v["n"], -7);
    // With nothing to remove, a negative number leaves the body as it is.
    let calm = r#"{"n": -7}"#;
    assert_eq!(scrub_json_body(calm, &[Secret::redacted(&digits)]), calm);
}

#[test]
fn a_secret_across_tokens_next_to_a_credential_member_is_replaced_in_a_body_that_stays_json() {
    // The first replacement leaves a credential member to remove, so the body
    // is scrubbed by structure; written again, the value is still there
    // across two tokens, and replacing it leaves valid JSON.
    let secret = r#"ab","cd"#;
    let body = r#"["ab","cd", {"password": "a-long-enough-credential"}]"#;
    let out = scrub_json_body(body, &[Secret::redacted(secret)]);
    assert!(
        !out.contains(secret) && !out.contains("a-long-enough-credential"),
        "the scrubbed output is wrong (not printed: it may hold the secret)"
    );
    let v = parses(&out);
    assert_eq!(v[1]["password"], REDACTED);
    assert_eq!(v[0], REDACTED);
    assert_ne!(v, serde_json::Value::String(JSON_WITHHELD.into()));
}

#[test]
fn the_json_walker_names_what_it_expects() {
    // The text serde builds an error from.
    let walker = NeedsScrub {
        needles: &[],
        no_duplicates: false,
        under_credential: false,
    };
    let expected: &dyn serde::de::Expected = &walker;
    assert_eq!(expected.to_string(), "JSON");
}
