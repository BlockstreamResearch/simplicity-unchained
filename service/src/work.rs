//! Admission control for CPU work: a few concurrent slots, a short queue and deadlines.

use std::{sync::Arc, time::Duration};

use axum::{
    Json,
    extract::{FromRequestParts, Request, State},
    http::{StatusCode, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::handlers::SignerState;

pub(crate) const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// About three times what the heaviest admissible request needs: 32 confidential Liquid
/// inputs and outputs, with a policy at the execution cost limit. It stays below
/// `QUEUE_TIMEOUT`, so that a queued request outlasts a job that runs until the deadline.
pub(crate) const DEFAULT_WORKER_TIMEOUT: Duration = Duration::from_millis(900);
/// Keeps the request deadline within the server's connection timeout.
pub(crate) const MAX_WORKER_TIMEOUT: Duration = Duration::from_secs(5);
/// Time allowed for receiving the request body.
const BODY_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest wait for a slot. Waiting requests are served in order.
const QUEUE_TIMEOUT: Duration = Duration::from_secs(1);
const QUEUED_JOBS_PER_SLOT: usize = 4;

/// The CPU slots shared by all requests, and the queue in front of them.
#[derive(Clone, Debug)]
pub(crate) struct WorkPool {
    #[cfg(test)]
    size: usize,
    slots: Arc<Semaphore>,
    /// One permit for each running or queued job.
    admission: Arc<Semaphore>,
    worker_timeout: Duration,
}

impl WorkPool {
    pub(crate) fn new(size: usize, worker_timeout: Duration) -> Self {
        Self {
            #[cfg(test)]
            size,
            slots: Arc::new(Semaphore::new(size)),
            admission: Arc::new(Semaphore::new(size * (1 + QUEUED_JOBS_PER_SLOT))),
            worker_timeout,
        }
    }

    /// One slot per available CPU, but at least two so that one slow job blocks nobody.
    pub(crate) fn default_size() -> usize {
        std::thread::available_parallelism().map_or(2, |cpus| cpus.get().max(2))
    }

    /// Covers receiving the body, queueing, the worker and, for `sign`, signing.
    pub(crate) fn request_timeout(&self) -> Duration {
        BODY_TIMEOUT + QUEUE_TIMEOUT + self.worker_timeout * 2
    }

    /// Waits briefly for a slot. Call it only once the whole request has been received:
    /// a client that stalls its upload must not occupy a slot.
    pub(crate) async fn acquire(&self) -> Result<WorkPermit, WorkError> {
        let admission = Arc::clone(&self.admission)
            .try_acquire_owned()
            .map_err(|_| WorkError::Busy)?;
        let slot = tokio::time::timeout(QUEUE_TIMEOUT, Arc::clone(&self.slots).acquire_owned())
            .await
            .map_err(|_| WorkError::Busy)?
            .expect("the slot semaphore is never closed");
        Ok(WorkPermit {
            _slot: slot,
            _admission: admission,
            timeout: self.worker_timeout,
        })
    }
}

/// A CPU slot, held until this is dropped.
pub(crate) struct WorkPermit {
    _slot: OwnedSemaphorePermit,
    _admission: OwnedSemaphorePermit,
    timeout: Duration,
}

/// Rejects a request before its body is read while the queue is full, without joining it.
pub(crate) struct WorkAvailable;

pub(crate) async fn request_deadline(
    State(timeout): State<Duration>,
    request: Request,
    next: Next,
) -> Response {
    match tokio::time::timeout(timeout, next.run(request)).await {
        Ok(response) => response,
        Err(_) => WorkError::TimedOut.into_response(),
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum WorkError {
    #[error("every CPU slot and queue place is taken")]
    Busy,
    #[error("CPU work exceeded the response deadline")]
    TimedOut,
    /// Caused by the submitted program, so it is the client's error.
    #[error("worker stopped by the submitted program: {0}")]
    ProgramCrashed(String),
    #[error("CPU worker failed: {0}")]
    WorkerFailed(String),
}

impl IntoResponse for WorkError {
    fn into_response(self) -> Response {
        let (status, message, code) = match &self {
            Self::Busy => (
                StatusCode::SERVICE_UNAVAILABLE,
                "Service busy; retry later",
                "busy",
            ),
            Self::TimedOut => (
                StatusCode::GATEWAY_TIMEOUT,
                "Request processing timed out",
                "timeout",
            ),
            Self::ProgramCrashed(_) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Program exceeds the stack or memory available for decoding it",
                "resource_limit",
            ),
            Self::WorkerFailed(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Request processing failed",
                "internal_error",
            ),
        };
        // Clients can cause everything except a worker failure at will.
        if matches!(self, Self::WorkerFailed(_)) {
            log::error!("[{}] {self}", status.as_u16());
        } else {
            log::warn!("[{}] {self}", status.as_u16());
        }
        (status, Json(json!({ "error": message, "code": code }))).into_response()
    }
}

impl FromRequestParts<SignerState> for WorkPermit {
    type Rejection = WorkError;

    async fn from_request_parts(
        _parts: &mut Parts,
        state: &SignerState,
    ) -> Result<Self, Self::Rejection> {
        state.work.acquire().await
    }
}

impl FromRequestParts<SignerState> for WorkAvailable {
    type Rejection = WorkError;

    async fn from_request_parts(
        _parts: &mut Parts,
        state: &SignerState,
    ) -> Result<Self, Self::Rejection> {
        match state.work.admission.available_permits() {
            0 => Err(WorkError::Busy),
            _ => Ok(Self),
        }
    }
}

impl WorkPermit {
    /// Runs trusted work in this process. It cannot be stopped, so a job that outlives the
    /// deadline keeps its slot until it exits.
    pub(crate) async fn run<T: Send + 'static>(
        self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, WorkError> {
        let timeout = self.timeout;
        let mut task = tokio::task::spawn_blocking(move || {
            let _permit = self;
            job()
        });
        match tokio::time::timeout(timeout, &mut task).await {
            Ok(result) => result.map_err(|error| WorkError::WorkerFailed(error.to_string())),
            Err(_) => {
                task.abort();
                Err(WorkError::TimedOut)
            }
        }
    }

    /// Runs work that stops when its future is dropped, so the slot is always returned.
    pub(crate) async fn run_process<T>(
        &self,
        process: impl Future<Output = Result<T, WorkError>>,
    ) -> Result<T, WorkError> {
        tokio::time::timeout(self.timeout, process)
            .await
            .unwrap_or(Err(WorkError::TimedOut))
    }
}

#[cfg(test)]
impl WorkPool {
    /// Debug builds verify Liquid proofs far more slowly than the default deadline allows.
    pub(crate) fn for_tests() -> Self {
        Self::new(2, MAX_WORKER_TIMEOUT)
    }

    pub(crate) fn assert_idle(&self) {
        assert_eq!(self.slots.available_permits(), self.size);
        assert_eq!(
            self.admission.available_permits(),
            self.size * (1 + QUEUED_JOBS_PER_SLOT)
        );
    }

    /// Takes every slot and queue place until the result is dropped.
    pub(crate) fn fill(&self) -> [OwnedSemaphorePermit; 2] {
        [&self.slots, &self.admission].map(|semaphore| {
            let permits = semaphore.available_permits().try_into().unwrap();
            Arc::clone(semaphore)
                .try_acquire_many_owned(permits)
                .unwrap()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use tokio::sync::oneshot;

    #[tokio::test(start_paused = true)]
    async fn jobs_queue_briefly_and_excess_jobs_are_rejected() {
        let pool = WorkPool::new(1, MAX_WORKER_TIMEOUT);
        let running = pool.acquire().await.unwrap();
        let queued: Vec<_> = (0..QUEUED_JOBS_PER_SLOT)
            .map(|_| {
                let pool = pool.clone();
                tokio::spawn(async move { pool.acquire().await })
            })
            .collect();
        tokio::time::sleep(QUEUE_TIMEOUT / 2).await;
        // The queue is full, so another job is rejected without waiting.
        let started = tokio::time::Instant::now();
        assert!(matches!(pool.acquire().await, Err(WorkError::Busy)));
        assert_eq!(started.elapsed(), Duration::ZERO);

        drop(running);
        let mut results = queued.into_iter();
        let first = results.next().unwrap().await.unwrap();
        assert!(first.is_ok(), "the oldest queued job gets the free slot");
        for job in results {
            assert!(matches!(job.await.unwrap(), Err(WorkError::Busy)));
        }
        drop(first);
        pool.assert_idle();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocking_job_does_not_block_the_async_worker() {
        let pool = WorkPool::new(1, MAX_WORKER_TIMEOUT);
        let permit = pool.acquire().await.unwrap();
        let (started, ready) = oneshot::channel();
        let (release, wait) = mpsc::channel();
        let job = tokio::spawn(permit.run(move || {
            started.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(2)).unwrap();
            42
        }));
        tokio::time::timeout(Duration::from_secs(1), ready)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pool.slots.available_permits(), 0);
        tokio::time::timeout(Duration::from_millis(100), tokio::task::yield_now())
            .await
            .unwrap();
        release.send(()).unwrap();
        assert_eq!(job.await.unwrap().unwrap(), 42);
        pool.assert_idle();
    }

    #[tokio::test]
    async fn timeout_and_request_cancellation_keep_running_work_admitted() {
        for cancel in [false, true] {
            let pool = WorkPool::new(1, Duration::from_millis(100));
            let permit = pool.acquire().await.unwrap();
            let (started, ready) = oneshot::channel();
            let (release, wait) = mpsc::channel();
            let job = tokio::spawn(permit.run(move || {
                started.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(2)).unwrap();
            }));
            tokio::time::timeout(Duration::from_secs(1), ready)
                .await
                .unwrap()
                .unwrap();
            if cancel {
                job.abort();
                assert!(job.await.unwrap_err().is_cancelled());
            } else {
                let error = job.await.unwrap().unwrap_err();
                assert_eq!(error.into_response().status(), StatusCode::GATEWAY_TIMEOUT);
            }
            assert_eq!(pool.slots.available_permits(), 0);
            release.send(()).unwrap();
            // A finished job returns its slot first and its queue place right after.
            let places = (1 + QUEUED_JOBS_PER_SLOT) as u32;
            let all = pool.admission.acquire_many(places);
            let all = tokio::time::timeout(Duration::from_secs(1), all).await;
            drop(all.unwrap().unwrap());
            pool.assert_idle();
        }
    }

    #[tokio::test]
    async fn stopped_process_work_returns_its_slot_at_the_deadline() {
        let pool = WorkPool::new(1, Duration::from_millis(50));
        let permit = pool.acquire().await.unwrap();
        let result = permit
            .run_process(std::future::pending::<Result<(), _>>())
            .await;
        assert!(matches!(result, Err(WorkError::TimedOut)));
        drop(permit);
        pool.assert_idle();
    }

    #[tokio::test]
    async fn worker_failure_is_reported_and_releases_slot() {
        let pool = WorkPool::new(1, MAX_WORKER_TIMEOUT);
        let error = pool
            .acquire()
            .await
            .unwrap()
            .run(|| panic!("test worker failure"))
            .await
            .unwrap_err();
        assert!(matches!(error, WorkError::WorkerFailed(_)));
        assert_eq!(
            error.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        pool.assert_idle();
    }
}
