use super::*;
use crate::test_values::random_secret;
use serde_json::Value;

// Known-answer vectors from AWS's SigV4 test suite, in testdata/sigv4.json
// (not in the source): the suite's example credentials, its requests, and the
// signature each must get.
fn vectors() -> Value {
    serde_json::from_str(include_str!("testdata/sigv4.json")).unwrap()
}

#[test]
fn signatures_match_the_aws_signing_test_suite() {
    let v = vectors();
    let credentials = Credentials {
        access_key_id: v["access_key_id"].as_str().unwrap().to_string(),
        secret_access_key: Zeroizing::new(v["secret_access_key"].as_str().unwrap().to_string()),
    };
    let at: DateTime<Utc> = v["timestamp"].as_str().unwrap().parse().unwrap();
    let (region, service) = (
        v["region"].as_str().unwrap(),
        v["service"].as_str().unwrap(),
    );
    let all = v["vectors"].as_array().unwrap();
    assert_eq!(all.len(), 6);
    for t in all {
        let name = t["name"].as_str().unwrap();
        let mut headers: Vec<(String, String)> = t["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| {
                (
                    h[0].as_str().unwrap().to_string(),
                    h[1].as_str().unwrap().to_string(),
                )
            })
            .collect();
        headers.push(("X-Amz-Date".to_string(), amz_date(at)));
        let auth = authorization(
            &Request {
                method: t["method"].as_str().unwrap(),
                path: t["path"].as_str().unwrap(),
                query: t["query"].as_str().unwrap(),
                headers: &headers,
                payload_hash: t["payload_hash"].as_str().unwrap(),
            },
            &credentials,
            region,
            service,
            at,
        );
        let want = t["signature"].as_str().unwrap();
        assert!(auth.ends_with(&format!("Signature={want}")), "{name}");
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential="), "{name}");
    }
}

#[test]
fn object_keys_are_encoded_once_and_slashes_kept() {
    assert_eq!(
        encode_path(
            "/b/ferrowarden/journal/ab12/2026/12/16/segment-00000000000000000007.jsonl.age"
        ),
        "/b/ferrowarden/journal/ab12/2026/12/16/segment-00000000000000000007.jsonl.age"
    );
    assert_eq!(encode_path("/a b/c+d$"), "/a%20b/c%2Bd%24");
}

fn client(path_style: bool) -> Client {
    Client {
        bucket: Bucket {
            endpoint: reqwest::Url::parse("https://s3.example.test:9000").unwrap(),
            region: "us-east-1".to_string(),
            name: "audit".to_string(),
            path_style,
        },
        credentials: Credentials {
            access_key_id: "writer".to_string(),
            secret_access_key: Zeroizing::new(random_secret()),
        },
        http: crate::test_tls::public_client(),
    }
}

#[test]
fn path_style_puts_the_bucket_in_the_path_and_virtual_hosts_in_the_host() {
    let (url, host, path) = client(true).locate("p/k.age").unwrap();
    assert_eq!(url.as_str(), "https://s3.example.test:9000/audit/p/k.age");
    assert_eq!(
        (host.as_str(), path.as_str()),
        ("s3.example.test:9000", "/audit/p/k.age")
    );
    let (url, host, path) = client(false).locate("p/k.age").unwrap();
    assert_eq!(url.as_str(), "https://audit.s3.example.test:9000/p/k.age");
    assert_eq!(
        (host.as_str(), path.as_str()),
        ("audit.s3.example.test:9000", "/p/k.age")
    );
}

#[test]
fn the_secret_never_prints() {
    let c = client(true);
    let shown = format!("{:?}", c.credentials);
    assert!(!shown.contains(c.credentials.secret_access_key.as_str()));
    assert!(shown.contains("[redacted]"));
}

#[test]
fn only_a_plain_error_code_is_kept_from_an_error_body() {
    assert_eq!(
        xml_code(
            "<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code><Message>x</Message></Error>"
        ),
        Some("AccessDenied")
    );
    assert_eq!(xml_code("<Error><Code>a b<x></Code></Error>"), None);
    assert_eq!(xml_code("nothing"), None);
}
