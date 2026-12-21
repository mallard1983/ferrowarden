use super::*;
use crate::proxy::scrub::{scrub_response_with, Secret};
use crate::test_values::{card_number_where, random_card_number, random_digits};
use serde_json::json;

/// `digits` in groups of `size`, joined by `sep`.
fn grouped(digits: &str, size: usize, sep: char) -> String {
    digits
        .as_bytes()
        .chunks(size)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(&sep.to_string())
}

fn forms_of(stored: &str) -> Vec<String> {
    card_number_forms(stored)
        .iter()
        .map(|f| f.as_str().to_string())
        .collect()
}

/// A body scrubbed the way a card forward scrubs it: exact forms first.
fn exact(body: &str, stored: &str) -> String {
    let forms = card_number_forms(stored);
    let secrets: Vec<Secret<'_>> = forms.iter().map(|f| Secret::redacted(f.as_str())).collect();
    scrub_response_with(body, &crate::proxy::scrub::ScrubSet::new(&secrets))
}

// ── Luhn and the shape of a card number ──────────────────────────────────────

#[test]
fn generated_numbers_pass_the_luhn_check_and_any_single_wrong_digit_fails() {
    for len in [13, 15, 16, 19] {
        let pan = card_number_where(len, |n| n.starts_with("4"));
        assert_eq!(pan.len(), len);
        assert!(luhn_valid(pan.as_bytes()));
        for i in 0..len {
            let mut bytes = pan.clone().into_bytes();
            bytes[i] = if bytes[i] == b'9' { b'0' } else { bytes[i] + 1 };
            assert!(!luhn_valid(&bytes), "one wrong digit at {i} is caught");
        }
    }
    assert!(!luhn_valid(b""));
    assert!(!luhn_valid(b"12ab"));
}

#[test]
fn only_numbers_that_start_like_a_card_and_have_the_length_of_one_are_taken_for_one() {
    for prefix in ["2", "3", "4", "5", "6", "81"] {
        assert!(looks_like_card_number(
            card_number_where(16, |n| n.starts_with(prefix)).as_bytes()
        ));
    }
    // Not an issuer's first digit: the numbers of a millisecond clock, of a
    // nanosecond clock, and most numeric ids.
    for prefix in ["1", "7", "9", "80"] {
        assert!(!looks_like_card_number(
            card_number_where(16, |n| n.starts_with(prefix)).as_bytes()
        ));
    }
    // The wrong length.
    assert!(!looks_like_card_number(
        card_number_where(12, |n| n.starts_with("4")).as_bytes()
    ));
    assert!(!looks_like_card_number(
        card_number_where(20, |n| n.starts_with("4")).as_bytes()
    ));
    for len in [13, 14, 15, 16, 17, 18, 19] {
        assert!(looks_like_card_number(
            card_number_where(len, |n| n.starts_with("5")).as_bytes()
        ));
    }
}

// ── The forms of a number, for exact scrubbing ───────────────────────────────

#[test]
fn a_number_is_scrubbed_as_stored_as_digits_and_in_groups_with_spaces_dashes_and_pluses() {
    let pan = random_card_number();
    let forms = forms_of(&pan);
    for want in [
        pan.clone(),
        grouped(&pan, 4, ' '),
        grouped(&pan, 4, '-'),
        grouped(&pan, 4, '+'),
    ] {
        assert!(forms.contains(&want), "a form is missing");
    }
}

#[test]
fn a_stored_number_with_separators_is_also_scrubbed_as_bare_digits_and_in_other_layouts() {
    let pan = random_card_number();
    let stored = grouped(&pan, 4, ' ');
    let forms = forms_of(&stored);
    assert!(forms.contains(&stored));
    assert!(forms.contains(&pan), "digits only");
    assert!(forms.contains(&grouped(&pan, 4, '-')));
    let stored = grouped(&pan, 4, '-');
    let forms = forms_of(&stored);
    assert!(forms.contains(&pan));
    assert!(forms.contains(&grouped(&pan, 4, ' ')));
}

#[test]
fn an_amex_style_number_is_also_scrubbed_as_four_six_five() {
    let pan = card_number_where(15, |n| n.starts_with("37"));
    let amex = |sep: char| format!("{}{sep}{}{sep}{}", &pan[..4], &pan[4..10], &pan[10..]);
    let forms = forms_of(&pan);
    for sep in [' ', '-'] {
        assert!(forms.contains(&amex(sep)), "4-6-5 with {sep:?}");
    }
    assert!(forms.contains(&grouped(&pan, 4, ' ')), "4-4-4-3 too");
}

#[test]
fn every_written_form_of_the_number_is_removed_from_a_response() {
    let pan = random_card_number();
    let echoes = [
        pan.clone(),
        grouped(&pan, 4, ' '),
        grouped(&pan, 4, '-'),
        grouped(&pan, 4, '+'),
        urlencoding::encode(&grouped(&pan, 4, ' ')).into_owned(),
    ];
    for echo in echoes {
        let body = format!(r#"{{"echo": "{echo}", "other": "kept"}}"#);
        let out = exact(&body, &pan);
        assert!(!out.contains(&pan), "digits are gone");
        assert!(!out.contains(&echo), "the written form is gone");
        assert!(out.contains("[REDACTED]") && out.contains("kept"));
    }
    // Each variant of the exact value: JSON-escaped and base64.
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &pan);
    let out = exact(&format!("token={b64}"), &pan);
    assert!(!out.contains(&b64));
}

#[test]
fn an_amex_number_is_removed_in_both_layouts_from_a_response() {
    let pan = card_number_where(15, |n| n.starts_with("34"));
    let four_six_five = format!("{} {} {}", &pan[..4], &pan[4..10], &pan[10..]);
    let dashed = four_six_five.replace(' ', "-");
    for echo in [four_six_five, dashed, grouped(&pan, 4, ' ')] {
        let out = exact(&format!("card {echo} ok"), &pan);
        assert!(!out.contains(&echo), "the form is gone");
        assert!(out.starts_with("card ") && out.ends_with(" ok"));
    }
}

#[test]
fn a_value_that_is_not_a_number_still_gets_its_exact_form() {
    let odd = format!("not-a-number-{}", random_digits(2));
    let forms = forms_of(&odd);
    assert_eq!(forms, vec![odd]);
}

// ── The shapes a response is scrubbed of ─────────────────────────────────────

fn spaced(pan: &str) -> String {
    grouped(pan, 4, ' ')
}

#[test]
fn card_number_like_sequences_are_redacted_whatever_they_are_written_like() {
    let pan = random_card_number();
    for written in [pan.clone(), spaced(&pan), grouped(&pan, 4, '-')] {
        let body = format!("paid with {written} today");
        let out = scrub_text(&body);
        assert_eq!(out, "paid with [REDACTED] today");
    }
    // Amex: 4-6-5.
    let amex = card_number_where(15, |n| n.starts_with("37"));
    let written = format!("{} {} {}", &amex[..4], &amex[4..10], &amex[10..]);
    assert_eq!(scrub_text(&format!("<{written}>")), "<[REDACTED]>");
    // Each length from 13 to 19.
    for len in 13..=19 {
        let pan = card_number_where(len, |n| n.starts_with("5"));
        assert_eq!(scrub_text(&pan), "[REDACTED]", "{len} digits");
    }
}

#[test]
fn a_number_next_to_other_digit_groups_is_still_found() {
    let pan = random_card_number();
    let date = "20240115";
    for body in [
        format!("{date} {pan}"),
        format!("{date}-{pan}"),
        format!("{pan} {date}"),
        format!("{date} {} {date}", spaced(&pan)),
    ] {
        let out = scrub_text(&body);
        assert!(out.contains("[REDACTED]"), "found in a chain");
        assert!(out.contains(date), "the date is left alone");
        assert!(!out.contains(&pan[..8]), "no part of the number is left");
    }
}

#[test]
fn digit_runs_that_are_not_card_numbers_are_left_alone() {
    // Not Luhn valid: a 16-digit run with its last digit changed.
    let pan = random_card_number();
    let mut bad = pan.clone().into_bytes();
    bad[15] = if bad[15] == b'9' { b'0' } else { bad[15] + 1 };
    let bad = String::from_utf8(bad).unwrap();
    let samples = [
        bad.clone(),
        spaced(&bad),
        // Timestamps: seconds, milliseconds (Luhn valid ones included: they
        // start with 1) and nanoseconds.
        "1700000000".to_string(),
        card_number_where(13, |n| n.starts_with("1")),
        card_number_where(19, |n| n.starts_with("1")),
        // Ids and versions.
        "123e4567-e89b-12d3-a456-426614174000".to_string(),
        format!("id{pan}"),
        format!("{pan}x"),
        format!("{pan}_1"),
        format!("{pan}{pan}"),
        card_number_where(12, |n| n.starts_with("4")),
        card_number_where(20, |n| n.starts_with("4")),
        format!("order {} shipped", random_digits(11)),
        "2024-01-15 10:20:30".to_string(),
        "1.2.3.4".to_string(),
        "0.000000000000000001".to_string(),
    ];
    for sample in samples {
        assert_eq!(scrub_text(&sample), sample, "left alone");
    }
}

#[test]
fn separators_other_than_one_space_or_dash_do_not_join_groups() {
    let pan = random_card_number();
    let split = format!(
        "{}  {}  {}  {}",
        &pan[..4],
        &pan[4..8],
        &pan[8..12],
        &pan[12..]
    );
    assert_eq!(scrub_text(&split), split, "two spaces end a group");
    let dotted = grouped(&pan, 4, '.');
    assert_eq!(scrub_text(&dotted), dotted);
    let slashed = grouped(&pan, 4, '/');
    assert_eq!(scrub_text(&slashed), slashed);
}

#[test]
fn a_security_code_written_as_a_parameter_is_redacted() {
    for name in [
        "cvv",
        "CVV",
        "cvv2",
        "cvc",
        "cvc2",
        "security_code",
        "card-code",
    ] {
        let out = scrub_text(&format!("a=1&{name}=123&b=2"));
        assert_eq!(out, format!("a=1&{name}=[REDACTED]&b=2"), "{name}");
    }
    // Other parameters, and words that merely contain the letters.
    let kept = "code=123&decode=1&cvvx=9&accvv=7";
    assert_eq!(scrub_text(kept), kept);
}

// ── JSON ─────────────────────────────────────────────────────────────────────

fn scrub_json(value: serde_json::Value) -> serde_json::Value {
    serde_json::from_str(&scrub_body(&value.to_string())).unwrap()
}

#[test]
fn json_members_named_like_a_security_code_are_redacted_and_the_rest_is_kept() {
    for name in [
        "cvv",
        "CVV",
        "cvv2",
        "cvc",
        "cvc2",
        "security_code",
        "securityCode",
        "card_code",
        "cardCode",
    ] {
        let out = scrub_json(json!({ name: "123", "amount": 5, "currency": "EUR" }));
        assert_eq!(out[name], "[REDACTED]", "{name}");
        assert_eq!(out["amount"], 5);
        assert_eq!(out["currency"], "EUR");
        // Whatever its type.
        let out = scrub_json(json!({ name: 123 }));
        assert_eq!(out[name], "[REDACTED]", "{name} as a number");
    }
}

#[test]
fn a_code_member_is_redacted_only_next_to_a_card_number_member() {
    let pan = random_card_number();
    let out = scrub_json(json!({ "card": { "number": pan, "code": "4321" } }));
    assert_eq!(out["card"]["code"], "[REDACTED]");
    assert_eq!(out["card"]["number"], "[REDACTED]", "the number too");
    for number_member in ["card_number", "cardNumber", "cc_number", "pan", "PAN"] {
        let out = scrub_json(json!({ number_member: "x", "code": 77 }));
        assert_eq!(out["code"], "[REDACTED]", "{number_member}");
    }
    // A bare `number` counts when it is as long as a card number.
    let out = scrub_json(json!({ "number": pan, "code": "4321" }));
    assert_eq!(out["code"], "[REDACTED]");
}

#[test]
fn a_code_member_elsewhere_is_left_alone() {
    for value in [
        json!({ "code": 404, "message": "not found" }),
        json!({ "status": { "code": 200 }, "card": { "number": 7 } }),
        json!({ "number": 7, "code": 404 }),
        json!({ "number": "12", "code": "AB" }),
        json!({ "items": [{ "code": "x1" }, { "code": "x2" }], "pan": "x" }),
        json!({ "error": { "code": "E1", "detail": "nope" } }),
        json!({ "country_code": "NL", "postcode": "1234AB" }),
    ] {
        let text = value.to_string();
        // Only the last has a `pan`, and a `code` that is not beside it.
        let out = scrub_body(&text);
        assert_eq!(out, text, "unchanged: {text}");
    }
}

#[test]
fn a_numeric_json_card_number_is_redacted_as_a_string_and_the_json_stays_valid() {
    let pan: u64 = random_card_number().parse().unwrap();
    let body = format!(r#"{{"card": {pan}, "n": 5, "id": 1700000000000}}"#);
    let out = scrub_body(&body);
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("still JSON");
    assert!(
        parsed["card"] == "[REDACTED]",
        "not redacted (the value is not printed)"
    );
    assert_eq!(parsed["n"], 5);
    assert_eq!(parsed["id"], 1_700_000_000_000_u64);
}

#[test]
fn numbers_inside_json_strings_and_keys_are_redacted() {
    let pan = random_card_number();
    let out = scrub_json(json!({
        "message": format!("charged {}", spaced(&pan)),
        "list": [pan.clone()],
        pan.clone(): true,
        "fine": "unchanged",
    }));
    let text = out.to_string();
    assert!(!text.contains(&pan[..8]));
    assert_eq!(out["fine"], "unchanged");
    assert_eq!(out["message"], "charged [REDACTED]");
}

#[test]
fn a_json_body_with_nothing_to_remove_keeps_its_exact_bytes() {
    let body = "{ \"a\" :   1,\n  \"b\": [1,2,  3], \"code\": 200 }";
    assert_eq!(scrub_body(body), body);
    let plain = "just text, 12345";
    assert_eq!(scrub_body(plain), plain);
}

#[test]
fn a_body_that_is_not_json_is_scrubbed_as_text() {
    let pan = random_card_number();
    let body = format!("card={pan}&cvv=999&amount=5");
    assert_eq!(scrub_body(&body), "card=[REDACTED]&cvv=[REDACTED]&amount=5");
}

#[test]
fn a_code_inside_json_that_a_target_echoes_as_one_string_is_redacted() {
    let inner = serde_json::json!({"card": "x", "cvv": "4821", "n": 5}).to_string();
    let echoed = serde_json::json!({"data": inner, "ok": true}).to_string();
    let out = scrub_body(&echoed);
    assert!(!out.contains("4821"));
    let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(parsed["data"].as_str().unwrap().contains("[REDACTED]"));
    assert_eq!(parsed["ok"], true);
    // And in text that is not JSON.
    assert_eq!(
        scrub_text(r#"sent {"CVC": 123, "a": 1}"#),
        r#"sent {"CVC": "[REDACTED]", "a": 1}"#
    );
    let calm = r#"{"code": "x", "cvvx": "1"} "mycvv": 5"#;
    assert_eq!(scrub_text(calm), calm);
}

#[test]
fn a_card_number_written_as_a_decimal_is_removed_whole_and_the_json_stays_valid() {
    let pan = random_card_number();
    let body = format!(r#"{{"n": {pan}.0, "m": {pan}e0, "ok": 1.5}}"#);
    let out = scrub_body(&body);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_else(|e| {
        panic!("not JSON ({e}); the text is not printed: it may hold a card number")
    });
    assert!(
        v["n"] == REDACTED,
        "not redacted (the value is not printed)"
    );
    assert!(
        v["m"] == REDACTED,
        "not redacted (the value is not printed)"
    );
    assert_eq!(v["ok"], 1.5);
    assert!(!out.contains(&pan));
}

#[test]
fn a_redacted_card_number_key_never_overwrites_another_member() {
    let pan = random_card_number();
    let body = format!(r#"{{"{pan}": "a", "[REDACTED]": "b"}}"#);
    let out = scrub_body(&body);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let mut values: Vec<&str> = v
        .as_object()
        .unwrap()
        .values()
        .map(|x| x.as_str().unwrap())
        .collect();
    values.sort_unstable();
    assert!(
        values == ["a", "b"],
        "a member was lost or overwritten (not printed)"
    );
    assert!(!out.contains(&pan));
}

#[test]
fn every_renamed_card_number_key_keeps_its_member_and_has_its_value_scrubbed() {
    let (one, two, inside) = (
        random_card_number(),
        random_card_number(),
        random_card_number(),
    );
    let out = scrub_json(json!({
        one.clone(): format!("paid with {inside}"),
        two.clone(): {"cvv": random_digits(3)},
        "[REDACTED]": "kept",
    }));
    let map = out.as_object().unwrap();
    assert_eq!(map.len(), 3, "a member was lost or overwritten");
    assert_eq!(map["[REDACTED]"], "kept");
    let text = out.to_string();
    for pan in [&one, &two, &inside] {
        assert!(!text.contains(pan.as_str()), "a card number was left");
    }
    assert!(text.contains("paid with [REDACTED]"));
    assert!(text.contains(r#"{"cvv":"[REDACTED]"}"#));
}

#[test]
fn expiry_members_are_removed_from_a_card_response() {
    let body =
        r#"{"card": {"exp_month": "11", "expYear": 2031, "Expiry": "11/31"}, "month": "11"}"#;
    let v: serde_json::Value = serde_json::from_str(&scrub_body(body)).unwrap();
    for name in ["exp_month", "expYear", "Expiry"] {
        assert_eq!(v["card"][name], REDACTED, "{name}");
    }
    // An unrelated member is left alone.
    assert_eq!(v["month"], "11");
}

#[test]
fn a_chain_of_groups_is_followed_no_further_than_a_card_number_can_be_long() {
    // Single digits, one space apart: far more groups than any card number.
    let text = "7 ".repeat(40);
    let groups = chain(text.as_bytes(), 0);
    assert_eq!(groups.len(), MAX_GROUPS);
    // Such a run is not a card number written in groups, whatever its length.
    assert!(redact_pans(text.as_bytes()).is_none());
}

#[test]
fn a_number_member_that_is_not_text_or_a_number_does_not_make_a_card() {
    // `number` counts only when its value has the digits of a card number.
    for value in [json!(null), json!(true), json!([1, 2]), json!({"a": 1})] {
        let body = json!({ "number": value, "code": "4321" });
        let text = body.to_string();
        assert_eq!(scrub_body(&text), text, "unchanged: {text}");
    }
}

#[test]
fn a_code_that_is_already_redacted_is_left_as_it_is() {
    // The exact-value scrub runs first and may have replaced the code.
    let pan = random_card_number();
    let out = scrub_json(json!({ "card_number": pan, "code": REDACTED, "cvv": REDACTED }));
    assert_eq!(out["code"], REDACTED);
    assert_eq!(out["cvv"], REDACTED);
    assert_eq!(out["card_number"], REDACTED);
}
