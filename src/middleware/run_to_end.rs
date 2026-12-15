//! Every request runs to its end, whatever its client does (#136).
//!
//! A handler is a future that the HTTP server drops when the client goes
//! away, and a dropped future stops at the `.await` it was waiting on. A
//! handler that has saved a change (a key, a credential, an unlock, an
//! approver) or started something on a target (a forward, an SSH command) and
//! is dropped before it writes the event leaves a change nobody can see in
//! the event stream. So this layer runs the rest of the stack in a task of
//! its own and waits for it: the client going away drops only the wait, and
//! the task goes on to its answer and its event. The answer itself goes
//! nowhere, which is what the client asked for by leaving.
//!
//! Running to the end is for what a request does once it has started to
//! act. A request **held waiting for an approval** has done nothing yet, and
//! one whose client left must not go on when the approval comes: it would
//! send what nobody waits for, and the agent's retry would send it again.
//! So the task is told when its client went away ([`client_gone`]), and the
//! approval wait ends then, leaving the approval open for the retry. (A
//! write-file runs in a task it spawns, which is not told: a write is
//! approved one at a time, for exactly that file, and runs once approved.)
//!
//! The tasks are counted in [`InFlight`], and the start waits for them, for a
//! bounded time, before it writes `shutdown` and flushes the sinks
//! ([`InFlight::wait_idle`]). One cut off by that bound is counted in the
//! `shutdown` event, so a lost event is never a silent one.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tokio::sync::{watch, Notify};

tokio::task_local! {
    /// Set to true when the client of the request this task runs went away.
    static CLIENT_GONE: watch::Receiver<bool>;
}

/// Ends when the client of the request the current task runs has gone away.
/// Never ends outside a request (a test, a background task).
pub async fn client_gone() {
    match CLIENT_GONE.try_with(watch::Receiver::clone) {
        // `Err`: the request's wait is gone without a word, which is the
        // client going away too.
        Ok(mut gone) => {
            let _ = gone.wait_for(|gone| *gone).await;
        }
        Err(_) => std::future::pending().await,
    }
}

/// Runs `f` as the task of a request whose client has already gone away.
#[cfg(test)]
pub async fn as_request_whose_client_left<F: std::future::Future>(f: F) -> F::Output {
    let (_tx, rx) = watch::channel(true);
    CLIENT_GONE.scope(rx, f).await
}

/// Tells the request's task that its client went away, when the wait for the
/// task is dropped before the task ended.
struct OnClientGone(watch::Sender<bool>);

impl Drop for OnClientGone {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

/// The requests whose task has not ended yet.
#[derive(Debug, Default)]
pub struct InFlight {
    count: AtomicUsize,
    idle: Notify,
}

/// One request's place in [`InFlight`], given back when its task ends, also
/// when the task panics (the guard is dropped while unwinding).
struct Running(Arc<InFlight>);

impl Drop for Running {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

impl InFlight {
    fn enter(self: &Arc<Self>) -> Running {
        self.count.fetch_add(1, Ordering::AcqRel);
        Running(self.clone())
    }

    /// How many requests are still running.
    pub fn running(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    /// Waits until no request is running, or `limit` has passed. Returns how
    /// many were still running at the end (0: every one ended).
    pub async fn wait_idle(&self, limit: Duration) -> usize {
        let wait = async {
            loop {
                // Registered before the count is read, so an end between the
                // read and the wait is not missed.
                let idle = self.idle.notified();
                if self.running() == 0 {
                    return;
                }
                idle.await;
            }
        };
        let _ = tokio::time::timeout(limit, wait).await;
        self.running()
    }
}

/// The layer: `middleware::from_fn_with_state(in_flight, run_to_end)`.
pub async fn run_to_end(
    State(in_flight): State<Arc<InFlight>>,
    request: Request,
    next: Next,
) -> Response {
    let running = in_flight.enter();
    let (gone_tx, gone_rx) = watch::channel(false);
    let task = tokio::spawn(CLIENT_GONE.scope(gone_rx, async move {
        let _running = running;
        next.run(request).await
    }));
    // Dropped with this future: a client that leaves drops it while the task
    // runs, an answered request after the task ended (and then nobody reads
    // it).
    let _gone = OnClientGone(gone_tx);
    match task.await {
        Ok(response) => response,
        // A handler that panicked: the task ended abnormally. The answer is
        // the one an unexpected error gets, with nothing of the panic in it.
        Err(_) => crate::error::FerroError::Internal(
            "the request ended abnormally".to_string(),
        )
        .into_response(),
    }
}

#[cfg(test)]
mod tests;
