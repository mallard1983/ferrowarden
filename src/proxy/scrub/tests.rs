use super::*;

// The functions under test, given the secrets themselves.
fn scrub_response_with(body: &str, secrets: &[Secret<'_>]) -> String {
    super::scrub_response_with(body, &ScrubSet::new(secrets))
}
fn scrub_json_body(body: &str, secrets: &[Secret<'_>]) -> String {
    super::scrub_json_body(body, &ScrubSet::new(secrets))
}
fn scrub_bytes_with(body: &[u8], secrets: &[Secret<'_>]) -> Vec<u8> {
    super::scrub_bytes_with(body, &ScrubSet::new(secrets))
}
fn name_holds_secret(name: &str, secrets: &[Secret<'_>]) -> bool {
    super::name_holds_secret(name, &ScrubSet::new(secrets))
}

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

/// A number serde_json cannot hold exactly: its parsed form has lost digits,
/// and only the text as the target wrote it shows the secret.
fn assert_inexact_number_is_redacted(secret: &str, kept: &str) {
    let body = format!(r#"{{"id": {secret}, "a": [1, {secret}], "s": "{{\"x\": 1}}", "n": 7}}"#);
    let out = scrub_json_body(&body, &[Secret::redacted(secret)]);
    let v = parses(&out);
    assert!(
        v["id"] == REDACTED && v["a"][1] == REDACTED,
        "not redacted (the value is not printed)"
    );
    assert!(
        !out.contains(kept),
        "the scrubbed output keeps digits of the secret (not printed)"
    );
    assert_eq!(v["a"][0], 1);
    assert_eq!(v["s"], r#"{"x": 1}"#);
    assert_eq!(v["n"], 7);
}

#[test]
fn a_secret_echoed_as_a_big_integer_number_is_redacted() {
    // 24 digits: more than a u64 holds, so serde_json reads an f64.
    let secret = std::iter::repeat_with(|| crate::test_values::random_digits(24))
        .find(|d| !d.starts_with('0'))
        .unwrap();
    assert_inexact_number_is_redacted(&secret, &secret[1..12]);
}

#[test]
fn a_secret_echoed_as_a_long_decimal_number_is_redacted() {
    let digits = std::iter::repeat_with(|| crate::test_values::random_digits(20))
        .find(|d| !d.starts_with('0'))
        .unwrap();
    let secret = format!("{}.{}", &digits[..1], &digits[1..]);
    assert_inexact_number_is_redacted(&secret, &digits[1..12]);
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
        set: &ScrubSet::new(&[]),
        no_duplicates: false,
        under_credential: false,
    };
    let expected: &dyn serde::de::Expected = &walker;
    assert_eq!(expected.to_string(), "JSON");
}

// ── The cost and the size of a scrubbed answer ───────────────────────────────

/// An object with many names that scrub to the same text, as the target or
/// the agent may choose. Trying every number again for every member took time
/// that grew with the square of their number: minutes for this one.
#[test]
fn many_names_that_scrub_alike_take_time_in_step_with_their_number() {
    let secret = crate::test_values::random_secret();
    let members: Vec<String> = (0..20_000)
        // One value, escaped in a way the text match does not know and with
        // the number where the scrubber removes it.
        .map(|n| format!("\"Bearer {n:08}\":{n}"))
        .chain([format!("\"x\":\"{}\"", uescape(&secret))])
        .collect();
    let body = format!("{{{}}}", members.join(","));
    let started = std::time::Instant::now();
    let out = scrub_json_body(&body, &[Secret::redacted(&secret)]);
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    let out: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&out).unwrap();
    assert_eq!(out.len(), 20_001, "every member is kept");
    assert!(out.contains_key("Bearer [REDACTED] (20000)"));

    let cards: Vec<String> = (0..20_000)
        .map(|n| format!("\"{}cvv={n}\":1", "4111111111111111 "))
        .collect();
    let started = std::time::Instant::now();
    let out = cards::scrub_body(&format!("{{{}}}", cards.join(",")));
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    let out: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&out).unwrap();
    assert_eq!(out.len(), 20_000);
}

/// A name that is taken by a member of the answer itself is not used twice.
#[test]
fn a_numbered_name_never_replaces_a_member_that_has_it() {
    let mut map = serde_json::Map::new();
    for name in ["a", "a (2)", "a (4)"] {
        map.insert(name.to_string(), serde_json::Value::Null);
    }
    let mut names = FreeNames::default();
    for expected in ["a (3)", "a (5)", "a (6)"] {
        let name = names.take(&map, "a".to_string());
        assert_eq!(name, expected);
        map.insert(name, serde_json::Value::Null);
    }
}

/// The agent chooses the names of its sessions, and a target it controls the
/// values: values that are parts of the names were replaced again in every
/// replacement, and the answer grew by a factor with each of them.
#[test]
fn what_replaced_a_value_is_not_replaced_again() {
    let label = format!("[CAPTURED:{}]", "A".repeat(64));
    let values: Vec<String> = (4..12).map(|n| "A".repeat(n)).collect();
    let secrets: Vec<Secret<'_>> = values.iter().map(|v| captured(v, &label)).collect();
    for body in ["AAAA", "AAAA and AAAAAAA"] {
        let parts = body.split(" and ").count();
        let expected = vec![label.as_str(); parts].join(" and ");
        assert_eq!(scrub_response_with(body, &secrets), expected);
        assert_eq!(
            scrub_bytes_with(body.as_bytes(), &secrets),
            expected.as_bytes()
        );
    }
}

/// Two values that overlap in the answer go together: whichever was replaced
/// first left a part of the other.
#[test]
fn values_that_overlap_are_removed_whole() {
    let secrets = [
        captured("abcdefgh", "[CAPTURED:x]"),
        Secret::redacted("ghij12"),
        Secret::redacted("12klmn"),
    ];
    assert_eq!(
        scrub_response_with("<abcdefghij12klmn> ghij12", &secrets),
        "<[CAPTURED:x]> [REDACTED]"
    );
}

// ── The forms a value is sent in ─────────────────────────────────────────────

/// What the URL parser makes of a value is what the target sees, and not what
/// escaping every reserved character makes of it.
#[test]
fn a_value_comes_out_in_the_form_the_url_parser_gave_it() {
    let secret = "p\"a s{s}<w>'o`r&d|^%é=+1";
    let url = reqwest::Url::parse(&format!("http://h/a/{secret}/b?k={secret}&z=1")).unwrap();
    let path = url.path_segments().unwrap().nth(1).unwrap().to_string();
    let query = url.query().unwrap().to_string();
    let query = query[2..query.len() - 4].to_string();
    assert_ne!(path, query);
    let form: String = form_urlencoded::byte_serialize(secret.as_bytes()).collect();
    for sent in [path, query, form] {
        for echoed in [sent.clone(), lower_percent_hex(&sent)] {
            let out = scrub_response(&format!("GET <{echoed}> HTTP/1.1"), &[secret]);
            assert_eq!(out, format!("GET <{REDACTED}> HTTP/1.1"), "{echoed}");
        }
    }
    // A value that holds an escape, as the target reads it.
    let out = scrub_response("you sent ab/cd ef!", &["ab%2Fcd%20ef"]);
    assert_eq!(out, format!("you sent {REDACTED}!"));
}

/// A part of a URL that a value would end, or that is nothing but dots, gives
/// no short or empty form that would remove ordinary text.
#[test]
fn no_form_is_empty_or_shorter_than_the_limit() {
    for value in [
        "/../..",
        "....",
        "    ",
        "%20%20%20%20",
        "\t\n\t\n",
        "?#?#",
        "%41%41%41%41",
    ] {
        for form in variants(value) {
            assert!(form.chars().count() >= MIN_SCRUB_LEN);
        }
    }
}

/// A value whose URL-decoded form is a word that a credential shape needs
/// (`Bearer`) takes that shape apart when it is replaced: what the shape held
/// is still removed.
#[test]
fn a_shape_that_replacing_a_value_takes_apart_is_still_removed() {
    let token = crate::test_values::random_secret();
    let out = scrub_response(
        &format!("Authorization: Bearer {token}"),
        &["%42%65%61%72%65%72"],
    );
    assert!(!out.contains(&token), "the token is left: {out}");
    // A shape that no value touched is replaced as before.
    let out = scrub_response(&format!("Authorization: Bearer {token}"), &["unrelated"]);
    assert_eq!(out, "Authorization: Bearer [REDACTED]");
}

/// A value whose decoded form is `password` renames a member when it is
/// replaced: the member's value is removed by the name it came with.
#[test]
fn a_member_that_a_replacement_renames_is_judged_by_its_own_name() {
    let value = crate::test_values::random_secret();
    let out = scrub_json_body(
        &format!(r#"{{"password":"{value}"}}"#),
        &[Secret::redacted("%70%61%73%73%77%6F%72%64")],
    );
    assert!(!out.contains(&value), "the value is left: {out}");
}

/// Two values where one is the other URL-encoded (a cookie that holds a
/// ticket): the ticket is named as itself whatever their order.
#[test]
fn a_value_is_named_as_itself_before_another_value_whose_decoded_form_it_is() {
    let ticket = format!(
        "PVE:user@pam:{}",
        crate::test_values::random_secret().to_uppercase()
    );
    let cookie: String = urlencoding::encode(&ticket).into_owned();
    let body = format!(r#"{{"ticket":"{ticket}"}}"#);
    for order in [[&cookie, &ticket], [&ticket, &cookie]] {
        let secrets: Vec<Secret<'_>> = order
            .iter()
            .map(|v| Secret {
                value: v,
                replacement: if **v == ticket {
                    "[CAPTURED:ticket]"
                } else {
                    "[CAPTURED:cookie]"
                },
            })
            .collect();
        let out = scrub_json_body(&body, &secrets);
        assert_eq!(out, r#"{"ticket":"[CAPTURED:ticket]"}"#);
    }
}

/// A value whose decoded form is the front of a credential shape (`Bearer
/// abcd` of `Bearer abcdLONGTOKEN`): the whole of what the shape holds goes.
#[test]
fn a_value_that_covers_the_front_of_a_shape_takes_all_of_it() {
    let token = crate::test_values::random_secret();
    let secret = format!("Bearer%20{}", &token[..8]);
    let out = scrub_response(&format!("Authorization: Bearer {token}"), &[&secret]);
    assert!(!out.contains(&token[8..]), "the rest is left: {out}");
    // A token that is a value itself keeps the word before it.
    let out = scrub_response(&format!("Authorization: Bearer {token}"), &[&token]);
    assert_eq!(out, "Authorization: Bearer [REDACTED]");
}

/// A form found again where it overlaps itself: nothing of the second is
/// left.
#[test]
fn a_value_that_overlaps_itself_is_removed_whole() {
    let half = &crate::test_values::random_secret()[..6];
    let secret = format!("{half}{half}");
    let out = scrub_response(&format!("<{half}{half}{half}>"), &[&secret]);
    assert_eq!(out, "<[REDACTED]>");
}

/// Many values and many shapes in one body: each shape is judged by the one
/// span that can hold it, with the same result as looking at all of them.
#[test]
fn many_values_and_shapes_in_one_body_are_each_replaced() {
    let secret = crate::test_values::random_secret();
    let token = crate::test_values::random_secret();
    let body = format!("{secret} Bearer {token}\n").repeat(2000);
    let out = scrub_response(&body, &[&secret]);
    assert_eq!(out, "[REDACTED] Bearer [REDACTED]\n".repeat(2000));
}

/// A text of one repeated character holds a place of a short value at every
/// character: they are joined as they are found, into one.
#[test]
fn places_that_overlap_are_joined_as_they_are_found() {
    let spans = places(&b"a".repeat(100_000), b"aaaa", 0).expect("one span");
    assert_eq!(spans.len(), 1);
    assert_eq!((spans[0].start, spans[0].end), (0, 100_000));
}

/// Places found by the linear search are the places there are: each start of
/// a short needle in made-up texts, checked against a plain search.
#[test]
fn places_are_every_start_of_the_needle() {
    let texts: [&[u8]; 5] = [
        b"abababab",
        b"aabaabaaab",
        b"xyzabcabcabx",
        b"aaaa",
        b"abcab",
    ];
    let needles: [&[u8]; 5] = [b"abab", b"aab", b"abcab", b"a", b"aaa"];
    for text in texts {
        for needle in needles {
            let mut want: Vec<(usize, usize)> = Vec::new();
            for s in (0..=text.len().saturating_sub(needle.len()))
                .filter(|&s| text[s..].starts_with(needle))
            {
                let e = s + needle.len();
                match want.last_mut() {
                    Some(last) if s < last.1 => last.1 = e,
                    _ => want.push((s, e)),
                }
            }
            let got: Vec<(usize, usize)> = places(text, needle, 0)
                .expect("a few")
                .iter()
                .map(|s| (s.start, s.end))
                .collect();
            assert_eq!(got, want, "{:?} in {:?}", needle, text);
        }
    }
}

/// A long needle of one repeated character in a longer text of it: one
/// span, found without checking the needle again at every place.
#[test]
fn a_long_repeated_needle_is_found_once_across_the_text() {
    let spans = places(&b"a".repeat(1 << 20), &b"a".repeat(1 << 19), 0).expect("one span");
    assert_eq!(spans.len(), 1);
    assert_eq!((spans[0].start, spans[0].end), (0, 1 << 20));
}

/// A session whose name is its value decoded (`%61%62%63%64` named `abcd`):
/// its marker holds the name, and is not replaced again by the last pass
/// over the JSON.
#[test]
fn a_marker_that_holds_a_form_of_its_value_is_not_replaced_again() {
    let name = crate::test_values::random_secret()[..8].to_string();
    let value: String = name.bytes().map(|b| format!("%{b:02x}")).collect();
    let marker = format!("[CAPTURED:{name}]");
    let session = Secret {
        value: &value,
        replacement: &marker,
    };
    let out = scrub_json_body(&format!("{{\"t\":\"{value}\",\"n\":1}}"), &[session]);
    let out: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(out, serde_json::json!({ "t": marker, "n": 1 }));
}

/// A shape that what another one replaces overlaps is replaced too: the
/// `Bearer` value a value of the request starts reaches into an
/// `API_TOKEN=` that holds the target's own token.
#[test]
fn a_shape_reached_through_another_shape_is_removed_too() {
    let secret = crate::test_values::random_secret();
    let token = crate::test_values::random_secret().to_uppercase();
    let out = scrub_response(
        &format!("Bearer {secret}PVEAPIToken={token} and more"),
        &[&secret],
    );
    assert!(
        out == "Bearer [REDACTED] and more",
        "the token or a part of it came back"
    );
}

/// Shapes that overlap one another with no value of the request in them:
/// one pattern's replacement does not take the other apart.
#[test]
fn shapes_that_overlap_one_another_are_removed_together() {
    let token = crate::test_values::random_secret().to_uppercase();
    let out = scrub_response(&format!("Bearer PVEAPIToken={token} and more"), &[]);
    assert!(
        out == "Bearer [REDACTED] and more",
        "the token or a part of it came back"
    );
    // One alone keeps what it keeps.
    let out = scrub_response(&format!("x PVEAPIToken={token} y"), &[]);
    assert!(out == "x PVEAPIToken=[REDACTED] y", "the token came back");
}

/// A text with more places to replace than are kept is replaced whole, so
/// scrubbing it does not take many times its size; one with as many as are
/// kept is replaced place by place.
#[test]
fn a_text_with_too_many_places_is_replaced_whole() {
    let secret = crate::test_values::random_secret();
    let many = |n: usize| vec![secret.as_str(); n].join(",");
    let out = scrub_response(&many(super::MOST_PLACES + 1), &[&secret]);
    assert!(out == "[REDACTED]", "it was not replaced whole");
    let out = scrub_response(&many(super::MOST_PLACES), &[&secret]);
    assert!(
        out == vec!["[REDACTED]"; super::MOST_PLACES].join(","),
        "it was not replaced place by place"
    );
    // The same for shapes, which no value of the request holds.
    let token = crate::test_values::random_secret();
    let shapes = vec![format!("Bearer {token}"); super::MOST_PLACES + 1].join(" ");
    assert!(
        scrub_response(&shapes, &[&secret]) == "[REDACTED]",
        "the shapes were not replaced whole"
    );
}

#[test]
fn a_secret_that_runs_from_a_number_into_the_text_around_it_is_removed_whole() {
    let digits = std::iter::repeat_with(|| crate::test_values::random_digits(8))
        .find(|d| !d.starts_with('0'))
        .unwrap();
    let left = crate::test_values::random_secret();
    let right = crate::test_values::random_secret();
    let long = format!(r#"{left}",{digits},"{right}"#);
    let body = format!(r#"["{left}",{digits},"{right}"]"#);
    let out = scrub_json_body(&body, &[Secret::redacted(&digits), Secret::redacted(&long)]);
    assert!(
        !out.contains(&left) && !out.contains(&right) && !out.contains(&digits),
        "a part of the longer secret is left (not printed: it may hold a secret)"
    );
    parses(&out);
}

#[test]
fn a_secret_from_a_number_into_text_that_cannot_be_replaced_in_place_is_withheld() {
    let digits = std::iter::repeat_with(|| crate::test_values::random_digits(8))
        .find(|d| !d.starts_with('0'))
        .unwrap();
    let right = crate::test_values::random_secret();
    // Replacing it in place leaves a broken string: the body is withheld.
    let crossing = format!(r#"{digits},"{}"#, &right[..6]);
    let body = format!(r#"[{digits},"{right}"]"#);
    let out = scrub_json_body(&body, &[Secret::redacted(&crossing)]);
    assert!(
        !out.contains(&digits) && !out.contains(&right[..6]),
        "a part of the secret is left (not printed: it may hold a secret)"
    );
    parses(&out);
}

#[test]
fn a_number_secret_gets_its_label_once_even_when_the_label_holds_another_secret() {
    let digits = std::iter::repeat_with(|| crate::test_values::random_digits(24))
        .find(|d| !d.starts_with('0'))
        .unwrap();
    let name = crate::test_values::random_secret();
    let label = format!("[CAPTURED:{name}]");
    let body = format!(r#"{{"n": {digits}}}"#);
    let out = scrub_json_body(
        &body,
        &[
            Secret {
                value: &digits,
                replacement: &label,
            },
            Secret::redacted(&name),
        ],
    );
    let v = parses(&out);
    assert!(
        v["n"] == label.as_str(),
        "the label was not kept as configured"
    );
}

#[test]
fn many_numbers_that_each_hold_a_secret_are_quoted_in_one_pass() {
    let digits = std::iter::repeat_with(|| crate::test_values::random_digits(24))
        .find(|d| !d.starts_with('0'))
        .unwrap();
    let body = format!("[{}]", vec![digits.as_str(); 60_000].join(","));
    let started = std::time::Instant::now();
    let out = scrub_json_body(&body, &[Secret::redacted(&digits)]);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "scrubbing took too long"
    );
    assert!(
        !out.contains(&digits[..12]),
        "digits of the secret are left (not printed)"
    );
}

#[test]
fn a_number_session_value_inside_its_own_label_is_labelled_once() {
    let digits = std::iter::repeat_with(|| crate::test_values::random_digits(24))
        .find(|d| !d.starts_with('0'))
        .unwrap();
    let label = format!("[CAPTURED:s{digits}]");
    for body in [
        format!(r#"{{"n": {digits}}}"#),
        format!(r#"{{"n": "{digits}"}}"#),
    ] {
        let out = scrub_json_body(
            &body,
            &[Secret {
                value: &digits,
                replacement: &label,
            }],
        );
        let v = parses(&out);
        assert!(v["n"] == label.as_str(), "the label was not put in once");
    }
}

#[test]
fn the_quoted_copy_is_made_at_its_final_size() {
    let digits = std::iter::repeat_with(|| crate::test_values::random_digits(24))
        .find(|d| !d.starts_with('0'))
        .unwrap();
    let body = format!(r#"{{"a": {digits}, "b": [{digits}, 7, {digits}], "c": "x"}}"#);
    let secrets = [Secret::redacted(&digits)];
    let set = ScrubSet::new(&secrets);
    match super::quote_secret_numbers(&body, &set) {
        super::Quoted::Changed(out) => {
            assert_eq!(out.len(), body.len() + 6);
            assert_eq!(
                out.capacity(),
                out.len(),
                "the copy grew, or was made too big"
            );
        }
        _ => panic!("the numbers were not quoted"),
    }
}
