use super::*;
use crate::test_tls::{serve_replies, Received, Reply};
use crate::test_values::random_secret;
use serde_json::Value;
use std::sync::{Arc, Mutex};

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
    assert_eq!(all.len(), 8);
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
        // Where the suite gives the query as sent, the canonical builder must
        // make the suite's canonical query from it.
        if let Some(pairs) = t.get("pairs") {
            let pairs: Vec<(&str, &str)> = pairs
                .as_array()
                .unwrap()
                .iter()
                .map(|p| (p[0].as_str().unwrap(), p[1].as_str().unwrap()))
                .collect();
            assert_eq!(
                canonical_query(&pairs),
                t["query"].as_str().unwrap(),
                "{name}"
            );
        }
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

#[test]
fn query_components_encode_everything_but_the_unreserved() {
    assert_eq!(
        encode_query_component("a/b c+d=e&f~g-h_i.j"),
        "a%2Fb%20c%2Bd%3De%26f~g-h_i.j"
    );
    assert_eq!(
        canonical_query(&[("prefix", "x/y"), ("list-type", "2"), ("Prefix", "z")]),
        "Prefix=z&list-type=2&prefix=x%2Fy"
    );
}

/// A fake store for the reads: every request is kept; `reply(n, request)`
/// answers the n-th.
struct Fake {
    got: Arc<Mutex<Vec<Received>>>,
    client: Client,
    _dir: tempfile::TempDir,
}

async fn fake(reply: impl Fn(usize, &Received) -> Reply + Send + Sync + 'static) -> Fake {
    let got: Arc<Mutex<Vec<Received>>> = Arc::default();
    let server = serve_replies(Arc::new({
        let got = got.clone();
        move |r: &Received| {
            let mut got = got.lock().unwrap();
            got.push(r.clone());
            reply(got.len() - 1, r)
        }
    }))
    .await;
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, &server.ca_pem).unwrap();
    let mut c = client(true);
    c.bucket.endpoint =
        reqwest::Url::parse(&format!("https://localhost:{}", server.addr.port())).unwrap();
    c.http = https_client(Some(&ca), crate::tls::Profile::Compatible).unwrap();
    Fake {
        got,
        client: c,
        _dir: dir,
    }
}

fn ok(body: impl Into<Vec<u8>>) -> Reply {
    Reply {
        status: 200,
        body: body.into(),
        ..Reply::default()
    }
}

fn page(truncated: bool, token: Option<&str>, keys: &[(&str, u64)]) -> String {
    let mut x = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>audit</Name><IsTruncated>{truncated}</IsTruncated>");
    if let Some(t) = token {
        x.push_str(&format!(
            "<NextContinuationToken>{t}</NextContinuationToken>"
        ));
    }
    for (k, n) in keys {
        x.push_str(&format!("<Contents><Key>{k}</Key><Size>{n}</Size><StorageClass>STANDARD</StorageClass></Contents>"));
    }
    x.push_str("</ListBucketResult>");
    x
}

/// The request's signature is the one the client's credentials make over
/// what was actually sent: the query in the URL is the query that was signed.
fn assert_signed(c: &Client, r: &Received) {
    let auth = r.header("authorization").unwrap();
    let signed = auth
        .split("SignedHeaders=")
        .nth(1)
        .unwrap()
        .split(',')
        .next()
        .unwrap();
    let headers: Vec<(String, String)> = signed
        .split(';')
        .map(|n| (n.to_string(), r.header(n).unwrap().to_string()))
        .collect();
    let at =
        chrono::NaiveDateTime::parse_from_str(r.header("x-amz-date").unwrap(), "%Y%m%dT%H%M%SZ")
            .unwrap()
            .and_utc();
    let again = authorization(
        &Request {
            method: &r.method,
            path: &r.path,
            query: &r.query,
            headers: &headers,
            payload_hash: r.header("x-amz-content-sha256").unwrap(),
        },
        &c.credentials,
        &c.bucket.region,
        "s3",
        at,
    );
    assert_eq!(auth, again, "the signature does not match the request sent");
}

#[tokio::test]
async fn list_follows_the_continuation_token_and_signs_the_query_sent() {
    let f = fake(|n, _| {
        if n == 0 {
            ok(page(true, Some("tok/+=1"), &[("p/one", 5), ("p/two", 0)]))
        } else {
            ok(page(false, None, &[("p/three", 7)]))
        }
    })
    .await;
    let got = f
        .client
        .list("p/ x", Duration::from_secs(10))
        .await
        .unwrap();
    let keys: Vec<(&str, u64)> = got.iter().map(|o| (o.key.as_str(), o.size)).collect();
    assert_eq!(keys, [("p/one", 5), ("p/two", 0), ("p/three", 7)]);
    let reqs = f.got.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[0].path, "/audit/");
    assert_eq!(reqs[0].query, "list-type=2&prefix=p%2F%20x");
    assert_eq!(
        reqs[1].query,
        "continuation-token=tok%2F%2B%3D1&list-type=2&prefix=p%2F%20x"
    );
    for r in &reqs {
        assert_signed(&f.client, r);
    }
}

#[tokio::test]
async fn list_keys_come_back_unescaped() {
    let f = fake(|_, _| {
        ok(page(
            false,
            None,
            &[
                ("a&amp;b &lt;c&gt; &quot;d&quot; &apos;e&apos;", 1),
                ("sp ace/ü/&#x4E2D;&#20013;", 2),
                ("<![CDATA[x&y]]>", 3),
            ],
        ))
    })
    .await;
    let got = f.client.list("", Duration::from_secs(10)).await.unwrap();
    let keys: Vec<&str> = got.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(keys, ["a&b <c> \"d\" 'e'", "sp ace/ü/中中", "x&y"]);
    assert_eq!(f.got.lock().unwrap()[0].query, "list-type=2&prefix=");
}

#[test]
fn an_unknown_entity_or_a_foreign_document_is_refused() {
    assert!(parse_list(
        "<ListBucketResult><Contents><Key>&nope;</Key><Size>1</Size></Contents></ListBucketResult>"
    )
    .is_err());
    assert!(parse_list("<Error><Code>X</Code></Error>").is_err());
    assert!(
        parse_list("<ListBucketResult><Contents><Key>a</Key></Contents></ListBucketResult>")
            .is_err()
    );
    assert!(parse_list("<ListBucketResult><IsTruncated>true</IsTruncated>").is_err());
    assert!(parse_list("").is_err());
    // IsTruncated decides whether to go on: missing or twice is refused.
    assert!(parse_list("<ListBucketResult></ListBucketResult>").is_err());
    assert!(parse_list(
        "<ListBucketResult><IsTruncated>true</IsTruncated><IsTruncated>false</IsTruncated></ListBucketResult>"
    )
    .is_err());
    assert!(
        !parse_list("<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>")
            .unwrap()
            .truncated
    );
}

#[tokio::test]
async fn list_refuses_a_truncated_page_without_a_token_and_a_repeated_token() {
    let f = fake(|_, _| ok(page(true, None, &[("k", 1)]))).await;
    let e = f
        .client
        .list("", Duration::from_secs(10))
        .await
        .unwrap_err();
    assert!(e.0.contains("continuation token"), "{e}");
    let f = fake(|_, _| ok(page(true, Some("same"), &[("k", 1)]))).await;
    let e = f
        .client
        .list("", Duration::from_secs(10))
        .await
        .unwrap_err();
    assert!(e.0.contains("repeats"), "{e}");
    assert_eq!(f.got.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn an_error_answer_gives_the_status_and_the_code_only() {
    let f = fake(|_, _| Reply {
        status: 403,
        body: b"<Error><Code>AccessDenied</Code><Message>secret detail</Message></Error>".to_vec(),
        ..Reply::default()
    })
    .await;
    let e = f
        .client
        .list("", Duration::from_secs(10))
        .await
        .unwrap_err();
    assert_eq!(e.0, "the store answered 403 Forbidden (AccessDenied)");
    let e = f
        .client
        .get("k", 100, Duration::from_secs(10))
        .await
        .unwrap_err();
    assert_eq!(e.0, "the store answered 403 Forbidden (AccessDenied)");
}

fn with_checksum(body: &[u8], sum: Option<String>) -> Reply {
    Reply {
        status: 200,
        headers: sum
            .map(|s| ("x-amz-checksum-sha256".to_string(), s))
            .into_iter()
            .collect(),
        body: body.to_vec(),
    }
}

#[tokio::test]
async fn get_verifies_the_checksum_when_the_store_gives_one() {
    let body = b"sealed segment".to_vec();
    let good = STANDARD.encode(Sha256::digest(&body));
    let bad = STANDARD.encode(Sha256::digest(b"something else"));
    let f = fake({
        let (body, good, bad) = (body.clone(), good, bad);
        move |n, _| match n {
            0 => with_checksum(&body, Some(good.clone())),
            1 => with_checksum(&body, Some(bad.clone())),
            _ => with_checksum(&body, None),
        }
    })
    .await;
    let t = Duration::from_secs(10);
    assert_eq!(f.client.get("p/k é.age", 1000, t).await.unwrap(), body);
    let e = f.client.get("p/k.age", 1000, t).await.unwrap_err();
    assert!(e.0.contains("checksum"), "{e}");
    assert_eq!(f.client.get("p/k.age", 1000, t).await.unwrap(), body);
    let reqs = f.got.lock().unwrap().clone();
    assert_eq!(reqs[0].path, "/audit/p/k%20%C3%A9.age");
    assert_eq!(reqs[0].header("x-amz-checksum-mode"), Some("ENABLED"));
    for r in &reqs {
        assert_signed(&f.client, r);
        assert_eq!(r.header("x-amz-content-sha256"), Some(EMPTY_SHA256));
    }
}

#[tokio::test]
async fn get_over_the_cap_is_an_error_not_a_cut_short_body() {
    let f = fake(|_, _| ok(vec![7u8; 101])).await;
    let t = Duration::from_secs(10);
    let e = f.client.get("k", 100, t).await.unwrap_err();
    assert!(e.0.contains("longer than"), "{e}");
    assert_eq!(f.client.get("k", 101, t).await.unwrap().len(), 101);
}
