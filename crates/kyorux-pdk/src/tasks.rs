//! Register futures synchronously during revision construction, before a
//! runtime necessarily exists. Only the published revision is polled.
use futures_util::future::BoxFuture;
use std::{collections::HashMap, sync::Mutex, time::Duration};
use tokio::task::JoinSet;

#[derive(Default)]
pub struct RevisionTasks {
    pending: Mutex<Vec<BoxFuture<'static, ()>>>,
    pub(crate) queues: HashMap<String, crate::queue::BatchQueue>,
}

impl RevisionTasks {
    pub fn spawn(&mut self, future: impl Future<Output = ()> + Send + 'static) {
        self.pending.get_mut().unwrap().push(Box::pin(future));
    }

    /// The first invocation follows one full period. Calls never overlap.
    pub fn interval<F, Fut>(&mut self, period: Duration, mut run: F) -> crate::PdkResult<()>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        if period.is_zero() {
            return Err(crate::PdkError::Internal("zero timer interval".into()));
        }
        self.spawn(async move {
            let mut ticks = tokio::time::interval(period);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticks.tick().await;
            loop {
                ticks.tick().await;
                run().await;
            }
        });
        Ok(())
    }

    pub fn start(&self, jobs: &mut JoinSet<()>) {
        for job in self.pending.lock().unwrap().drain(..) {
            jobs.spawn(job);
        }
    }
}
