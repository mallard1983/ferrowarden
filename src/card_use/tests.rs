use super::*;

/// The vault item ids the test request uses.
fn ids() -> std::collections::BTreeMap<String, String> {
    std::collections::BTreeMap::from([("Visa".to_string(), "c1".to_string())])
}
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};

fn request() -> ProxyRequest {
    ProxyRequest {
        method: "POST".into(),
        url: "https://shop.example/pay?order=7".into(),
        headers: HashMap::from([
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-Trace".to_string(), "one".to_string()),
        ]),
        body: Some(json!({
            "card": "{{vault:Visa:number}}",
            "cvv": "{{vault:Visa:code}}",
            "amount": 5
        })),
    }
}

fn cards(values: &[&str]) -> CardDetail {
    let uses: BTreeMap<String, BTreeSet<String>> = BTreeMap::from([(
        "Visa".to_string(),
        values.iter().map(|v| v.to_string()).collect(),
    )]);
    CardDetail::new(&uses, &BTreeSet::new())
}

fn print(req: &ProxyRequest) -> String {
    fingerprint("key-1", req, None, &cards(&["number", "code"]), &ids(), &[]).unwrap()
}

#[test]
fn a_fingerprint_is_96_hex_digits_and_the_same_request_gives_the_same_one() {
    let a = print(&request());
    assert_eq!(a.len(), 96);
    assert!(a
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert_eq!(
        a,
        print(&request()),
        "the same request, the same fingerprint"
    );
}

#[test]
fn the_order_headers_were_written_in_does_not_matter() {
    let mut other = request();
    other.headers = HashMap::from([
        ("X-Trace".to_string(), "one".to_string()),
        ("Content-Type".to_string(), "application/json".to_string()),
    ]);
    assert_eq!(print(&request()), print(&other));
}

#[test]
fn any_change_to_the_request_gives_another_fingerprint() {
    let base = print(&request());
    let mut seen = BTreeSet::from([base.clone()]);
    let mut changed = |edit: &dyn Fn(&mut ProxyRequest)| {
        let mut r = request();
        edit(&mut r);
        let p = print(&r);
        assert_ne!(p, base, "a change is noticed");
        assert!(seen.insert(p), "and each change differs from the others");
    };
    changed(&|r| r.method = "PUT".into());
    changed(&|r| r.method = "post".into());
    changed(&|r| r.url = "https://shop.example/pay?order=8".into());
    changed(&|r| r.url = "https://shop.example/pay".into());
    changed(&|r| r.url = "https://other.example/pay?order=7".into());
    changed(&|r| r.url = "http://shop.example/pay?order=7".into());
    changed(&|r| {
        r.headers.insert("X-Trace".into(), "two".into());
    });
    changed(&|r| {
        r.headers.insert("X-Extra".into(), "1".into());
    });
    changed(&|r| {
        r.headers.remove("X-Trace");
    });
    changed(&|r| {
        // The same value under another name.
        r.headers.remove("X-Trace");
        r.headers.insert("X-Other".into(), "one".into());
    });
    changed(&|r| r.body = Some(json!({ "amount": 6 })));
    changed(&|r| r.body = Some(json!("raw text")));
    changed(&|r| r.body = None);
    changed(&|r| {
        r.body = Some(json!({
            "card": "{{vault:Visa:number}}",
            "cvv": "{{vault:Visa:code}}",
            "amount": 5,
            "extra": true
        }));
    });
}

#[test]
fn a_different_key_card_or_value_set_is_another_request() {
    let req = request();
    let base = fingerprint(
        "key-1",
        &req,
        None,
        &cards(&["number", "code"]),
        &ids(),
        &[],
    )
    .unwrap();
    assert_ne!(
        base,
        fingerprint(
            "key-2",
            &req,
            None,
            &cards(&["number", "code"]),
            &ids(),
            &[]
        )
        .unwrap()
    );
    assert_ne!(
        base,
        fingerprint("key-1", &req, None, &cards(&["number"]), &ids(), &[]).unwrap()
    );
    let other: BTreeMap<String, BTreeSet<String>> = BTreeMap::from([(
        "Mastercard".to_string(),
        BTreeSet::from(["number".to_string(), "code".to_string()]),
    )]);
    assert_ne!(
        base,
        fingerprint(
            "key-1",
            &req,
            None,
            &CardDetail::new(&other, &BTreeSet::new()),
            &ids(),
            &[]
        )
        .unwrap()
    );
    // Using another credential as well is another request.
    let mut with_other = cards(&["number", "code"]);
    with_other.others = vec!["ordinary".to_string()];
    assert_ne!(
        base,
        fingerprint("key-1", &req, None, &with_other, &ids(), &[]).unwrap()
    );
}

#[test]
fn capture_entries_are_part_of_the_request() {
    let req = request();
    let spec = |from: &str, name: &str, ttl: Option<u64>| CaptureSpec {
        from: from.into(),
        name: name.into(),
        ttl_secs: ttl,
    };
    let c = cards(&["number"]);
    let none = fingerprint("k", &req, None, &c, &ids(), &[]).unwrap();
    assert_eq!(
        none,
        fingerprint("k", &req, Some(&[]), &c, &ids(), &[]).unwrap()
    );
    let one = [spec("json:/token", "tok", None)];
    let with = fingerprint("k", &req, Some(&one), &c, &ids(), &[]).unwrap();
    assert_ne!(none, with);
    for other in [
        [spec("json:/other", "tok", None)],
        [spec("json:/token", "tok2", None)],
        [spec("json:/token", "tok", Some(60))],
    ] {
        assert_ne!(
            with,
            fingerprint("k", &req, Some(&other), &c, &ids(), &[]).unwrap()
        );
    }
}

#[test]
fn no_body_and_a_null_body_are_the_same_request() {
    let mut a = request();
    a.body = None;
    let mut b = request();
    b.body = Some(Value::Null);
    assert_eq!(print(&a), print(&b), "both are sent without a body");
}

#[test]
fn the_fingerprint_is_not_made_of_text_that_could_be_confused() {
    // Values that would run together if joined without structure.
    let mut a = request();
    a.url = "https://shop.example/a".into();
    a.headers = HashMap::from([("X".to_string(), "b".to_string())]);
    let mut b = request();
    b.url = "https://shop.example/a".into();
    b.headers = HashMap::from([("Xb".to_string(), String::new())]);
    assert_ne!(print(&a), print(&b));
}

#[test]
fn the_vault_item_behind_a_card_name_is_part_of_the_request() {
    let req = request();
    let c = cards(&["number", "code"]);
    let base = fingerprint("key-1", &req, None, &c, &ids(), &[]).unwrap();
    // The same name, another vault item: not what the human approved.
    let replaced = BTreeMap::from([("Visa".to_string(), "c2".to_string())]);
    assert_ne!(
        base,
        fingerprint("key-1", &req, None, &c, &replaced, &[]).unwrap()
    );
}
