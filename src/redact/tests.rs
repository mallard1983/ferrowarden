use super::*;
use crate::test_values::random_secret;

fn spec(json_fields: &[&str], patterns: &[&str]) -> RedactSpec {
    RedactSpec {
        json_fields: json_fields.iter().map(ToString::to_string).collect(),
        patterns: patterns.iter().map(ToString::to_string).collect(),
    }
}

fn rules(json_fields: &[&str], patterns: &[&str]) -> RedactSet {
    spec(json_fields, patterns)
        .compile()
        .expect("rules compile")
}

/// `"[REDACTED]"`, as a member's value is replaced.
const MASK: &str = "\"[REDACTED]\"";

// ── json_fields ───────────────────────────────────────────────────────────────

#[test]
fn a_member_is_replaced_at_every_depth_in_objects_and_arrays() {
    let secret = random_secret();
    let body = format!(
        r#"{{"a":{{"b":[{{"apiKey":"{secret}"}},{{"c":{{"apiKey":"{secret}"}}}}]}},"apiKey":"{secret}"}}"#
    );
    let out = rules(&["apiKey"], &[]).redact_text(&body);
    assert_eq!(
        out,
        format!(
            r#"{{"a":{{"b":[{{"apiKey":{MASK}}},{{"c":{{"apiKey":{MASK}}}}}]}},"apiKey":{MASK}}}"#
        )
    );
    assert!(!out.contains(&secret));
}

#[test]
fn every_duplicate_of_a_member_is_replaced_not_only_the_last() {
    let (a, b) = (random_secret(), random_secret());
    let body = format!(r#"{{"token":"{a}","other":1,"token":"{b}","token":null}}"#);
    let out = rules(&["token"], &[]).redact_text(&body);
    assert_eq!(
        out,
        format!(r#"{{"token":{MASK},"other":1,"token":{MASK},"token":{MASK}}}"#)
    );
}

#[test]
fn the_value_is_replaced_whatever_its_type() {
    let out = rules(&["k"], &[]).redact_text(
        r#"{"a":{"k":12.5e3},"b":{"k":true},"c":{"k":null},"d":{"k":["x",{"y":"z"}]},"e":{"k":{"n":{"k":"inner"}}},"f":{"k":-0}}"#,
    );
    assert_eq!(
        out,
        format!(
            r#"{{"a":{{"k":{MASK}}},"b":{{"k":{MASK}}},"c":{{"k":{MASK}}},"d":{{"k":{MASK}}},"e":{{"k":{MASK}}},"f":{{"k":{MASK}}}}}"#
        )
    );
}

#[test]
fn everything_else_in_the_body_keeps_its_exact_bytes() {
    let secret = random_secret();
    let body = format!("  {{\n\t\"a\" : [ 1 , 2.50 , \"x\\u00e9\" ] ,\n  \"secret\" :  \"{secret}\"  ,\n \"big\": 123456789012345678901234567890 }}\n");
    let out = rules(&["secret"], &[]).redact_text(&body);
    assert_eq!(
        out,
        format!(
            "  {{\n\t\"a\" : [ 1 , 2.50 , \"x\\u00e9\" ] ,\n  \"secret\" :  {MASK}  ,\n \"big\": 123456789012345678901234567890 }}\n"
        )
    );
}

#[test]
fn names_match_without_regard_to_ascii_case_and_after_their_escapes_are_read() {
    let r = rules(&["apiKey"], &[]);
    assert_eq!(
        r.redact_text(r#"{"APIKEY":"a","apikey":"b","apiKey":"c","apiKey":"d"}"#),
        format!(r#"{{"APIKEY":{MASK},"apikey":{MASK},"apiKey":{MASK},"apiKey":{MASK}}}"#)
    );
    // Another name is left alone, as is a name that merely contains it.
    let other = r#"{"apiKeys":"a","my_apiKey":"b","key":"c"}"#;
    assert_eq!(r.redact_text(other), other);
}

#[test]
fn a_member_inside_a_replaced_value_goes_with_it() {
    let out = rules(&["outer", "inner"], &[])
        .redact_text(r#"{"outer":{"inner":"x","n":[{"inner":1}]},"inner":2}"#);
    assert_eq!(out, format!(r#"{{"outer":{MASK},"inner":{MASK}}}"#));
}

#[test]
fn nesting_is_not_limited() {
    // Far deeper than the 128 levels a parsed value allows.
    let depth = 5000;
    let secret = random_secret();
    let body = format!(
        "{}{{\"token\":\"{secret}\"}}{}",
        "[".repeat(depth),
        "]".repeat(depth)
    );
    let out = rules(&["token"], &[]).redact_text(&body);
    assert!(!out.contains(&secret));
    assert!(out.contains(&format!("\"token\":{MASK}")));
}

#[test]
fn a_lone_surrogate_escape_in_a_name_is_still_json() {
    let out = rules(&["k"], &[]).redact_text(r#"{"\ud800":1,"k":"v"}"#);
    assert_eq!(out, format!(r#"{{"\ud800":1,"k":{MASK}}}"#));
    // A surrogate pair is the one character.
    let out = rules(&["\u{1F511}"], &[]).redact_text(r#"{"🔑":"v"}"#);
    assert_eq!(out, format!(r#"{{"🔑":{MASK}}}"#));
}

#[test]
fn text_that_is_not_json_is_withheld_when_it_holds_a_field_name() {
    let r = rules(&["token"], &[]);
    for text in [
        "token=abc",
        r#"{"token":"abc""#,
        r#"{"token":"abc"} trailing"#,
        r#"{"token":abc}"#,
        r#"{"token":"abc",}"#,
        r#"{token:"abc"}"#,
        r#"["token":"abc"]"#,
        r#"{"token":01}"#,
        r#"{"token":"a<TAB>"}"#.replace("<TAB>", "\t").as_str(),
        r#"{"token":"\x"}"#,
        // The name written as an escape in text no scan can read.
        r#"{"\u0074oken":"abc"#,
        r#"x {"TOKEN" "#,
    ] {
        assert_eq!(r.redact_members(text), None, "{text:?}");
        assert_eq!(r.redact_body(text), None, "{text:?}");
    }
    // Text that holds no name is not JSON and has nothing to withhold.
    for text in ["", "   ", "plain words", r#"{"a":"b""#] {
        assert_eq!(r.redact_members(text), None, "{text:?}");
        assert_eq!(r.redact_body(text).as_deref(), Some(text), "{text:?}");
    }
}

#[test]
fn a_byte_order_mark_and_several_values_are_scanned() {
    let r = rules(&["apiKey"], &[]);
    assert_eq!(
        r.redact_text("\u{feff}{\"apiKey\":\"x\"}"),
        format!("\u{feff}{{\"apiKey\":{MASK}}}")
    );
    assert_eq!(
        r.redact_text("{\"apiKey\":\"x\"}\n{\"apiKey\":\"y\",\"k\":1}\n"),
        format!("{{\"apiKey\":{MASK}}}\n{{\"apiKey\":{MASK},\"k\":1}}\n")
    );
    assert_eq!(
        r.redact_text("{\"a\":1}{\"apiKey\":[1]} [{\"apiKey\":2}] 3"),
        format!("{{\"a\":1}}{{\"apiKey\":{MASK}}} [{{\"apiKey\":{MASK}}}] 3")
    );
}

#[test]
fn would_change_sees_an_escaped_name() {
    let r = rules(&["initCode"], &[]);
    assert!(r.would_change("\u{fffd}{\"init\\u0043ode\":\"v\"}"));
    assert!(r.would_change("\u{fffd}{\"\\u0069nitcode\":1}"));
    assert!(!r.would_change("\u{fffd}{\"other\":1}"));
}

#[test]
fn a_json_value_that_is_not_an_object_is_read_too() {
    let r = rules(&["token"], &[]);
    assert_eq!(r.redact_text("[]"), "[]");
    assert_eq!(r.redact_text("\"token\""), "\"token\"");
    assert_eq!(r.redact_text("12"), "12");
    assert_eq!(
        r.redact_text(r#"[{"token":1},[{"token":[]}]]"#),
        format!(r#"[{{"token":{MASK}}},[{{"token":{MASK}}}]]"#)
    );
}

// ── patterns ──────────────────────────────────────────────────────────────────

#[test]
fn every_match_of_a_pattern_is_replaced() {
    let token = format!("ghp_{}{}", random_secret(), &random_secret()[..4]);
    let r = rules(&[], &["ghp_[A-Za-z0-9]{36}", r"sk-[a-z]+"]);
    let text = format!("first {token}, again {token}\nsk-abc and sk-xyz");
    assert_eq!(
        r.redact_patterns(&text).as_deref(),
        Some("first [REDACTED], again [REDACTED]\n[REDACTED] and [REDACTED]")
    );
    assert!(r.matches(&text));
    assert!(!r.matches("nothing here"));
}

#[test]
fn a_replacement_is_the_literal_text_whatever_the_pattern_captures() {
    let r = rules(&[], &["(secret)-(\\d+)"]);
    assert_eq!(
        r.redact_patterns("secret-42").as_deref(),
        Some("[REDACTED]")
    );
}

#[test]
fn patterns_run_on_the_json_text_after_the_members_so_json_stays_json() {
    let r = rules(&["token"], &["tok_[a-z]+"]);
    let out = r.redact_text(r#"{"token":"tok_abc","note":"see tok_def"}"#);
    assert_eq!(
        out,
        format!(r#"{{"token":{MASK},"note":"see [REDACTED]"}}"#)
    );
    assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
}

#[test]
fn a_set_with_no_rules_changes_nothing() {
    let r = RedactSet::default();
    assert!(r.is_empty());
    assert_eq!(r.rule_count(), 0);
    assert_eq!(r.redact_text(r#"{"a":1}"#), r#"{"a":1}"#);
    assert!(!r.would_change("anything"));
}

#[test]
fn would_change_sees_a_pattern_and_a_member() {
    let r = rules(&["token"], &["tok_[a-z]+"]);
    assert!(r.would_change("tok_abc"));
    assert!(r.would_change(r#"{"token":1}"#));
    assert!(!r.would_change(r#"{"other":1}"#));
    assert!(!r.would_change("plain"));
    // The name of a member rule anywhere in the text counts, in any case.
    assert!(r.would_change("a TOKEN b"));
}

// ── Limits ────────────────────────────────────────────────────────────────────

#[test]
fn sixteen_rules_are_allowed_and_seventeen_are_not() {
    let names: Vec<String> = (0..8).map(|i| format!("n{i}")).collect();
    let pats: Vec<String> = (0..8).map(|i| format!("p{i}x")).collect();
    let ok = RedactSpec {
        json_fields: names.clone(),
        patterns: pats.clone(),
    };
    assert_eq!(ok.compile().unwrap().rule_count(), 16);
    let mut over = ok.clone();
    over.patterns.push("extra".to_string());
    let err = over.compile().unwrap_err();
    assert!(err.contains("17"), "{err}");
    // Either list alone counts too.
    let many = RedactSpec {
        json_fields: (0..17).map(|i| format!("n{i}")).collect(),
        patterns: Vec::new(),
    };
    assert!(many.compile().is_err());
}

#[test]
fn a_rule_of_256_characters_is_allowed_and_one_of_257_is_not() {
    let ok = "a".repeat(256);
    let long = "a".repeat(257);
    assert!(spec(&[&ok], &[&ok]).compile().is_ok());
    let err = spec(&[&long], &[]).compile().unwrap_err();
    assert!(
        err.contains("json_fields[0]") && err.contains("256"),
        "{err}"
    );
    let err = spec(&[], &["x", &long]).compile().unwrap_err();
    assert!(err.contains("patterns[1]"), "{err}");
    // Characters, not bytes.
    let wide = "é".repeat(256);
    assert!(spec(&[&wide], &[]).compile().is_ok());
}

#[test]
fn an_empty_rule_is_refused() {
    assert!(spec(&[""], &[]).compile().unwrap_err().contains("empty"));
    assert!(spec(&[], &[""]).compile().unwrap_err().contains("empty"));
}

#[test]
fn a_pattern_that_does_not_compile_is_refused_without_echoing_it() {
    let bad = format!("({})[", random_secret());
    let err = spec(&[], &[&bad]).compile().unwrap_err();
    assert!(err.contains("patterns[0]"), "{err}");
    assert!(!err.contains(&bad[1..10]), "the pattern is not repeated");
}

#[test]
fn a_huge_repetition_is_refused_by_the_size_limit() {
    let err = spec(&[], &["(?:[a-z]{1000}){1000}"]).compile().unwrap_err();
    assert!(err.contains("size"), "{err}");
    let err = spec(&[], &[r"\p{L}{1000}"]).compile().unwrap_err();
    assert!(err.contains("size"), "{err}");
}

#[test]
fn a_pattern_that_can_match_the_empty_text_is_refused() {
    for p in [
        "a*",
        "x?",
        "^$",
        "(?:)",
        r"\b|a",
        r"(?m:$)\b",
        r"\B",
        "(?m:^)|x",
        "(?:a|)b?",
        "a{0}",
        r"(?:\bx)?",
    ] {
        let err = spec(&[], &[p]).compile().unwrap_err();
        assert!(err.contains("empty text"), "{p}: {err}");
    }
    // A pattern that always takes a character is fine, assertions or not.
    for p in [r"\bfoo\b", "tok_[0-9a-f]+", "(?m:^)x", "a+$"] {
        assert!(spec(&[], &[p]).compile().is_ok(), "{p}");
    }
}

#[test]
fn the_spec_refuses_unknown_members_and_leaves_out_empty_lists() {
    assert!(serde_json::from_str::<RedactSpec>(r#"{"json_field":["a"]}"#).is_err());
    let s = RedactSpec::default();
    assert!(s.is_empty());
    assert_eq!(serde_json::to_string(&s).unwrap(), "{}");
    assert_eq!(
        serde_json::to_string(&spec(&["a"], &[])).unwrap(),
        r#"{"json_fields":["a"]}"#
    );
}

// ── The item field ────────────────────────────────────────────────────────────

#[test]
fn an_item_field_is_a_json_object_with_json_fields_and_patterns() {
    let field = r#"{"json_fields":["apiKey"],"patterns":["ghp_[A-Za-z0-9]{36}"]}"#;
    let item = ItemRedact::parse(field);
    let set = item.rules().expect("readable");
    assert_eq!(set.rule_count(), 2);
    assert!(!item.is_invalid());
    // Either list alone is fine, and white space is.
    assert!(ItemRedact::parse(r#"{"patterns":["x+"]}"#)
        .rules()
        .is_some());
    assert!(ItemRedact::parse(" {\n \"json_fields\" : [\"a\"] }\n")
        .rules()
        .is_some());
    // Reading the same text twice gives equal items (an unchanged field is
    // not a change).
    assert_eq!(ItemRedact::parse(field), ItemRedact::parse(field));
    assert_ne!(
        ItemRedact::parse(field),
        ItemRedact::parse(r#"{"json_fields":["b"]}"#)
    );
}

#[test]
fn a_field_that_cannot_be_used_makes_the_item_invalid() {
    let long = "a".repeat(257);
    let over: Vec<String> = (0..17).map(|i| format!("\"n{i}\"")).collect();
    for value in [
        "",
        "   ",
        "{}",
        r#"{"json_fields":[],"patterns":[]}"#,
        "not json",
        r#"["apiKey"]"#,
        r#"{"json_fields":"apiKey"}"#,
        r#"{"json_fields":[1]}"#,
        r#"{"fields":["apiKey"]}"#,
        r#"{"json_fields":["a"],"json_fields":["b"]}"#,
        r#"{"patterns":["("]}"#,
        r#"{"patterns":[""]}"#,
        r#"{"patterns":["a*"]}"#,
        &format!(r#"{{"patterns":["{long}"]}}"#),
        &format!(r#"{{"json_fields":[{}]}}"#, over.join(",")),
    ] {
        assert!(ItemRedact::parse(value).is_invalid(), "{value:?}");
        assert!(ItemRedact::parse(value).rules().is_none(), "{value:?}");
    }
}

#[test]
fn a_second_field_makes_the_item_invalid() {
    let one = r#"{"json_fields":["a"]}"#;
    let item = ItemRedact::Absent.again(one);
    assert!(item.rules().is_some());
    assert!(item.again(one).is_invalid());
    assert!(ItemRedact::Invalid.again(one).is_invalid());
}

#[test]
fn check_item_names_what_it_refuses_and_nothing_else() {
    assert!(check_item("credential a", &ItemRedact::Absent).is_ok());
    assert!(check_item(
        "credential a",
        &ItemRedact::parse(r#"{"json_fields":["a"]}"#)
    )
    .is_ok());
    let err = check_item("credential a", &ItemRedact::Invalid).unwrap_err();
    assert_eq!(err.approval_code(), Some("credential_redact_invalid"));
    assert!(err.to_string().contains("credential a"));
}

#[test]
fn the_rules_of_several_sources_all_apply_each_once() {
    let a = rules(&["x", "y"], &["p+"]);
    let b = rules(&["y", "z"], &["p+", "q+"]);
    let all = RedactSet::union([&a, &b]);
    assert_eq!(all.rule_count(), 3 + 2);
    assert_eq!(
        all.redact_patterns("ppp qq").as_deref(),
        Some("[REDACTED] [REDACTED]")
    );
    assert_eq!(
        all.redact_text(r#"{"x":1,"y":2,"z":3}"#),
        format!(r#"{{"x":{MASK},"y":{MASK},"z":{MASK}}}"#)
    );
    assert!(RedactSet::union([]).is_empty());
}

#[test]
fn the_field_name_is_matched_trimmed_and_in_any_letter_case() {
    assert!(is_redact_field_name("ferrowarden_redact"));
    assert!(is_redact_field_name("  FerroWarden_Redact "));
    assert!(!is_redact_field_name("ferrowarden_redacted"));
}

#[test]
fn every_pattern_reads_the_text_as_it_was_given() {
    // Applied one after the other, the first would take the context the
    // second needs and leave the value behind.
    let r = rules(&[], &["prefix", "prefix [a-z]+"]);
    assert_eq!(
        r.redact_patterns("x prefix sensitivevalue y").as_deref(),
        Some("x [REDACTED] y")
    );
    // The order of the rules makes no difference.
    let r = rules(&[], &["prefix [a-z]+", "prefix"]);
    assert_eq!(
        r.redact_patterns("x prefix sensitivevalue y").as_deref(),
        Some("x [REDACTED] y")
    );
    // Overlaps from one rule and from two, and disjoint ones as before.
    let r = rules(&[], &["abc", "bcd", "x"]);
    assert_eq!(
        r.redact_patterns("abcd x abc").as_deref(),
        Some("[REDACTED] [REDACTED] [REDACTED]")
    );
}

#[test]
fn a_pattern_that_cannot_be_read_in_time_withholds_the_text() {
    // A character at a time, each looking to the end of the text: time that
    // grows with the square of the text.
    let r = rules(&[], &[".*[^A-Z]|[A-Z]"]);
    let text = "A".repeat(1 << 20);
    let started = std::time::Instant::now();
    assert_eq!(
        r.redact_patterns_within(&text, std::time::Duration::from_millis(200)),
        None
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(30));
    // The same set reads a short text.
    assert_eq!(
        r.redact_patterns("AB").as_deref(),
        Some("[REDACTED][REDACTED]")
    );
}

#[test]
fn sixteen_patterns_read_a_large_text_inside_the_budget() {
    let patterns: Vec<String> = (0..16).map(|i| format!("tok{i:x}_[0-9a-f]+")).collect();
    let refs: Vec<&str> = patterns.iter().map(String::as_str).collect();
    let r = rules(&[], &refs);
    let unit = "line of log text tok3_deadbeef and more\n";
    let text = unit.repeat((4 << 20) / unit.len());
    let started = std::time::Instant::now();
    let out = r.redact_patterns(&text).expect("inside the budget");
    println!("16 rules on 4 MiB: {:?}", started.elapsed());
    assert!(out.contains("[REDACTED]") && !out.contains("tok3_"));
}

/// `redact_body` for the tests that read a text that is JSON: `redact_text`.
trait Text {
    fn redact_text(&self, text: &str) -> String;
}

impl Text for RedactSet {
    fn redact_text(&self, text: &str) -> String {
        self.redact_body(text).expect("the text is readable")
    }
}

#[test]
fn text_with_more_matches_than_may_be_held_is_withheld() {
    let set = spec(&[], &["x"]).compile().unwrap();
    let dense = "x".repeat(MAX_SPANS + 1);
    assert_eq!(set.redact_patterns(&dense), None);
    // Exactly the limit is still redacted, match by match.
    let at_limit = "x ".repeat(MAX_SPANS);
    let out = set.redact_patterns(&at_limit).unwrap();
    assert!(!out.contains('x'));
    // Below it, with a tiny limit, the bound is what refuses.
    assert_eq!(
        set.redact_patterns_bounded("x x x", std::time::Duration::from_secs(5), 2),
        None
    );
}
