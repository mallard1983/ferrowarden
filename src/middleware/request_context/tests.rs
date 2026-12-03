use super::*;
use axum::{body::Body, http::Request as HttpRequest, middleware, routing::get, Router};
use tower::ServiceExt;

fn app(trusted: Vec<Cidr>) -> Router {
    Router::new()
        .route(
            "/ip",
            get(|ctx: RequestContext| async move { ctx.client_ip.to_string() }),
        )
        .layer(middleware::from_fn_with_state(
            TrustedProxies(Arc::new(trusted)),
            request_context,
        ))
}

#[tokio::test]
async fn sets_a_fresh_uuid_v7_and_ignores_incoming_header() {
    let resp = app(vec![])
        .oneshot(
            HttpRequest::get("/ip")
                .header("x-request-id", "attacker-chosen")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let id = resp.headers()["x-request-id"].to_str().unwrap();
    assert_ne!(id, "attacker-chosen");
    let parsed = Uuid::parse_str(id).unwrap();
    assert_eq!(parsed.get_version_num(), 7);
}

#[tokio::test]
async fn header_is_set_even_on_404() {
    let resp = app(vec![])
        .oneshot(HttpRequest::get("/nope").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    assert!(resp.headers().contains_key("x-request-id"));
}

/// The client IP the app records for a request from `peer` (none: no
/// ConnectInfo) with these `X-Forwarded-For` fields.
async fn client_ip_for(trusted: &str, peer: Option<&str>, xff: &[&str]) -> String {
    let trusted = if trusted.is_empty() {
        vec![]
    } else {
        vec![Cidr::parse(trusted).unwrap()]
    };
    let mut req = HttpRequest::get("/ip");
    for v in xff {
        req = req.header("x-forwarded-for", *v);
    }
    let mut req = req.body(Body::empty()).unwrap();
    if let Some(peer) = peer {
        let addr: SocketAddr = format!("{peer}:5000").parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
    }
    let resp = app(trusted).oneshot(req).await.unwrap();
    let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

#[tokio::test]
async fn client_ip_uses_xff_only_from_trusted_peer() {
    // An untrusted peer: its own address.
    assert_eq!(
        client_ip_for("", Some("10.0.0.5"), &["9.9.9.9"]).await,
        "10.0.0.5"
    );
    // A trusted proxy: the client it names.
    assert_eq!(
        client_ip_for("10.0.0.5", Some("10.0.0.5"), &["9.9.9.9"]).await,
        "9.9.9.9"
    );
    // No known peer is never trusted, even when loopback is.
    assert_eq!(
        client_ip_for("127.0.0.1", None, &["9.9.9.9"]).await,
        "127.0.0.1"
    );
}

#[tokio::test]
async fn xff_is_read_across_every_field_in_order() {
    // The proxy appended the verified client in a second field.
    assert_eq!(
        client_ip_for("10.0.0.5", Some("10.0.0.5"), &["1.1.1.1", "8.8.8.8"]).await,
        "8.8.8.8"
    );
    // A malformed field stops the walk; nothing less trusted is used.
    assert_eq!(
        client_ip_for(
            "10.0.0.0/8",
            Some("10.0.0.5"),
            &["1.1.1.1", "junk, 10.0.0.7"]
        )
        .await,
        "10.0.0.7"
    );
}

#[tokio::test]
async fn a_handler_without_the_layer_gets_a_loopback_context() {
    // The extractor falls back to a detached context rather than failing.
    let app = Router::new().route(
        "/ip",
        get(|ctx: RequestContext| async move { format!("{} {}", ctx.client_ip, ctx.peer_ip) }),
    );
    let resp = app
        .oneshot(HttpRequest::get("/ip").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    assert_eq!(&body[..], b"127.0.0.1 127.0.0.1");
}
