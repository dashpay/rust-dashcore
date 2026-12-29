//! The client ends its run when its chain goes back to an earlier start for a wallet, and has to run
//! again.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use tokio::sync::Notify;

/// The runs that ended this way and are not made up for.
#[derive(Default)]
pub struct Reruns {
    owed: AtomicU32,
    asked: Notify,
}

impl Reruns {
    pub fn ask(&self) {
        self.owed.fetch_add(1, Ordering::SeqCst);
        self.wake();
    }

    /// How many runs are asked for, with the one under way.
    pub fn owed(&self) -> u32 {
        self.owed.load(Ordering::SeqCst)
    }

    /// Makes [`serve`](Self::serve) look again.
    pub fn wake(&self) {
        self.asked.notify_one();
    }

    /// Runs `again` once for each time asked, until `stopping`. A run under way is waited for.
    pub async fn serve<F: Future<Output = ()>>(
        &self,
        stopping: &AtomicBool,
        again: impl Fn() -> F,
    ) {
        while !stopping.load(Ordering::SeqCst) {
            if self.owed() == 0 {
                self.asked.notified().await;
                continue;
            }
            again().await;
            self.owed.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each request gets its run, also one that comes during another, and a stop ends the wait but
    /// not a run under way.
    #[tokio::test]
    async fn each_request_gets_a_run_until_the_stop() {
        let (reruns, stopping) = (Reruns::default(), AtomicBool::new(false));
        let (runs, ended) = (AtomicU32::new(0), AtomicU32::new(0));
        let again = || async {
            let run = runs.fetch_add(1, Ordering::SeqCst) + 1;
            assert!(reruns.owed() > 0);
            if run == 1 {
                reruns.ask();
            }
            tokio::task::yield_now().await;
            if run == 3 {
                stopping.store(true, Ordering::SeqCst);
                reruns.ask();
                tokio::task::yield_now().await;
            }
            ended.fetch_add(1, Ordering::SeqCst);
        };
        let asks = async {
            reruns.ask();
            while ended.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
            assert_eq!(reruns.owed(), 0);
            reruns.ask();
        };
        tokio::join!(reruns.serve(&stopping, again), asks);
        assert_eq!((runs.into_inner(), ended.into_inner(), reruns.owed()), (3, 3, 1));

        let (reruns, stopping) = (Reruns::default(), AtomicBool::new(false));
        let stop = async {
            tokio::task::yield_now().await;
            stopping.store(true, Ordering::SeqCst);
            reruns.wake();
        };
        tokio::join!(reruns.serve(&stopping, || async { unreachable!() }), stop);
    }
}
