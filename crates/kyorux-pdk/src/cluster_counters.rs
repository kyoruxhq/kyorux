use std::sync::Arc;

use async_trait::async_trait;

use crate::PdkResult;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClusterTable {
    RateLimiting,
    ResponseRateLimiting,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClusterPeriod {
    pub name: String,
    /// Window start in Unix seconds.
    pub start: i64,
    /// Row lifetime in seconds. Kong's response-ratelimiting table has none.
    pub ttl: i64,
}

/// Rows charged together, one per period.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ClusterCounter {
    pub table: ClusterTable,
    pub periods: Vec<ClusterPeriod>,
    pub identifier: String,
    pub service_id: String,
    pub route_id: String,
}

/// Counters in the database shared by a cluster, for Kong's `cluster` policy.
#[async_trait]
pub trait ClusterCounters: Send + Sync {
    /// Values in the order of `counter.periods`. Absent and expired rows count as zero.
    async fn read(&self, counter: &ClusterCounter) -> PdkResult<Vec<i64>>;

    /// Queues an increment of every period without waiting for the database.
    fn increment(self: Arc<Self>, counter: ClusterCounter, value: f64);
}
