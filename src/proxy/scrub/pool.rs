//! Where an answer is scrubbed: on a blocking thread, a few at a time, with a
//! time limit. Scrubbing reads the whole answer several times; on the threads
//! that serve requests, a large one would hold up every other request.

use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::Semaphore;

/// How long an answer may wait for its turn and be scrubbed, together. An
/// answer of the default size limit takes a small part of it.
const LIMIT: Duration = Duration::from_secs(30);

/// As many at a time as there are processors.
fn slots() -> &'static Arc<Semaphore> {
    static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SLOTS.get_or_init(|| {
        let n = std::thread::available_parallelism().map_or(1, |n| n.get());
        Arc::new(Semaphore::new(n))
    })
}

/// What `work` returns, or `None` when the time was up or it failed: the
/// caller then withholds the answer, which has not been checked.
pub async fn run<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    run_in(slots(), LIMIT, work).await
}

async fn run_in<T: Send + 'static>(
    slots: &Arc<Semaphore>,
    limit: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let done = tokio::time::timeout(limit, async {
        let slot = slots.clone().acquire_owned().await.ok()?;
        // The slot goes with the work: work that runs on after the limit still
        // counts as one of the few.
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            work()
        })
        .await
        .ok()
    })
    .await;
    let done = done.ok().flatten();
    if done.is_none() {
        tracing::warn!("an answer could not be scrubbed in time and was withheld");
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn work_past_the_limit_is_given_up_and_keeps_its_slot_until_it_ends() {
        let slots = Arc::new(Semaphore::new(1));
        let (release, held) = std::sync::mpsc::channel::<()>();
        let short = Duration::from_millis(50);
        let slow = run_in(&slots, short, move || held.recv().is_ok()).await;
        assert_eq!(slow, None);
        // Its slot is still taken, so nothing else starts.
        assert_eq!(run_in(&slots, short, || 1).await, None);
        release.send(()).unwrap();
        assert_eq!(run_in(&slots, Duration::from_secs(20), || 2).await, Some(2));
    }

    #[tokio::test]
    async fn work_that_panics_gives_nothing() {
        let slots = Arc::new(Semaphore::new(1));
        let limit = Duration::from_secs(20);
        let out: Option<()> = run_in(&slots, limit, || panic!("a test panic")).await;
        assert_eq!(out, None);
        assert_eq!(run_in(&slots, limit, || 3).await, Some(3));
    }
}
