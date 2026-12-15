use super::*;

use std::sync::atomic::AtomicBool;

use axum::body::Body;
use axum::routing::get;
use axum::{middleware, Router};
use tower::ServiceExt;

/// A router whose one route waits for `release`, then sets `done`.
fn router(in_flight: Arc<InFlight>, release: Arc<Notify>, done: Arc<AtomicBool>) -> Router {
    Router::new()
        .route(
            "/",
            get(move || {
                let (release, done) = (release.clone(), done.clone());
                async move {
                    release.notified().await;
                    done.store(true, Ordering::SeqCst);
                    "ok"
                }
            }),
        )
        .route(
            "/panic",
            get(|| async {
                if true {
                    panic!("handler failed");
                }
                "never"
            }),
        )
        .layer(middleware::from_fn_with_state(in_flight, run_to_end))
}

fn request(path: &str) -> Request {
    Request::builder().uri(path).body(Body::empty()).unwrap()
}

#[tokio::test]
async fn a_request_whose_client_went_away_still_runs_to_its_end() {
    let in_flight = Arc::new(InFlight::default());
    let release = Arc::new(Notify::new());
    let done = Arc::new(AtomicBool::new(false));
    let app = router(in_flight.clone(), release.clone(), done.clone());

    // The client gives up while the handler waits: its future is dropped.
    let call = app.oneshot(request("/"));
    let gave_up = tokio::time::timeout(Duration::from_millis(50), call).await;
    assert!(gave_up.is_err(), "the handler was still waiting");
    assert_eq!(
        in_flight.running(),
        1,
        "the request goes on without its client"
    );

    // The handler is released and gets to its end.
    release.notify_one();
    assert_eq!(in_flight.wait_idle(Duration::from_secs(5)).await, 0);
    assert!(
        done.load(Ordering::SeqCst),
        "the handler ran after the client left"
    );
}

#[tokio::test]
async fn the_stop_waits_for_running_requests_and_counts_those_it_cuts() {
    let in_flight = Arc::new(InFlight::default());
    let release = Arc::new(Notify::new());
    let done = Arc::new(AtomicBool::new(false));
    let app = router(in_flight.clone(), release.clone(), done.clone());
    assert_eq!(in_flight.wait_idle(Duration::from_millis(1)).await, 0);

    let call = tokio::spawn(app.oneshot(request("/")));
    // Wait until the request is in its task.
    while in_flight.running() == 0 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        in_flight.wait_idle(Duration::from_millis(50)).await,
        1,
        "one request is still running at the end of the wait"
    );

    release.notify_one();
    assert_eq!(in_flight.wait_idle(Duration::from_secs(5)).await, 0);
    let answer = call.await.unwrap().unwrap();
    assert_eq!(answer.status(), axum::http::StatusCode::OK);
}

#[tokio::test]
async fn a_handler_that_panics_is_answered_500_and_leaves_no_count() {
    let in_flight = Arc::new(InFlight::default());
    let app = router(
        in_flight.clone(),
        Arc::new(Notify::new()),
        Arc::new(AtomicBool::new(false)),
    );
    let answer = app.oneshot(request("/panic")).await.unwrap();
    assert_eq!(
        answer.status(),
        axum::http::StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(in_flight.running(), 0);
}
