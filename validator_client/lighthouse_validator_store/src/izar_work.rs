//! Admission of the CPU work on post-quantum keys.
//!
//! Expanding a leanXMSS key or one of its trees takes most of a second of one CPU, and a
//! signature some tens of milliseconds, so none of it runs on the async executor. Every job
//! holds a permit of a CPU budget for as long as it runs on its blocking thread.
//!
//! Jobs are of two classes. Live jobs sign for a duty and take a CPU permit alone. Maintenance
//! jobs prepare keys ahead of their use and first pass a gate that admits one of them at a
//! time, so however many keys are waiting to be prepared, they queue at the gate and not in
//! front of a duty.
//!
//! A maintenance job takes the gate before its CPU permit, and nothing else is locked while
//! either is awaited.

use std::sync::Arc;
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};

/// What a job on a post-quantum key is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WorkClass {
    /// Signs or reveals for a duty of the current slot.
    Live,
    /// Expands keys and trees when they are loaded, before the validator has a duty.
    Preparation,
    /// Keeps keys and trees ready in the background.
    Maintenance,
}

impl WorkClass {
    /// The label of the class in metrics.
    pub(super) fn label(self) -> &'static str {
        match self {
            WorkClass::Live => "live",
            WorkClass::Preparation => "preparation",
            WorkClass::Maintenance => "maintenance",
        }
    }
}

/// The permits of an admitted job, released when the job drops them. A job keeps them on its
/// blocking thread, so that dropping the future that awaits the job does not release them
/// while the job still runs.
pub(super) struct WorkPermit {
    _cpu: OwnedSemaphorePermit,
    _maintenance: Option<OwnedSemaphorePermit>,
}

pub(super) struct Work {
    cpu: Arc<Semaphore>,
    maintenance: Arc<Semaphore>,
}

impl Work {
    /// A budget of `workers` CPUs, at least one.
    pub(super) fn new(workers: usize) -> Self {
        Self {
            cpu: Arc::new(Semaphore::new(workers.max(1))),
            maintenance: Arc::new(Semaphore::new(1)),
        }
    }

    /// Wait until a job of `class` may run.
    ///
    /// Returns an error only if a semaphore is closed, which this type never does.
    pub(super) async fn admit(&self, class: WorkClass) -> Result<WorkPermit, AcquireError> {
        let maintenance = match class {
            WorkClass::Maintenance => Some(self.maintenance.clone().acquire_owned().await?),
            WorkClass::Live | WorkClass::Preparation => None,
        };
        Ok(WorkPermit {
            _cpu: self.cpu.clone().acquire_owned().await?,
            _maintenance: maintenance,
        })
    }
}

/// Counts a job as running in `IZAR_KEY_WORK_RUNNING` for as long as it lives. A job keeps it on
/// its blocking thread, as it does its `WorkPermit`.
pub(super) struct Running(WorkClass);

impl Running {
    pub(super) fn new(class: WorkClass) -> Self {
        validator_metrics::inc_gauge_vec(
            &validator_metrics::IZAR_KEY_WORK_RUNNING,
            &[class.label()],
        );
        Self(class)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        validator_metrics::dec_gauge_vec(
            &validator_metrics::IZAR_KEY_WORK_RUNNING,
            &[self.0.label()],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn maintenance_leaves_live_capacity_and_keeps_total_bound() {
        let work = Work::new(8);
        let maintenance = work.admit(WorkClass::Maintenance).await.unwrap();
        // A second maintenance job waits at the gate, whatever CPUs are free.
        assert!(work.maintenance.clone().try_acquire_owned().is_err());
        let mut live = Vec::new();
        for _ in 0..7 {
            live.push(work.cpu.clone().try_acquire_owned().unwrap());
        }
        // The maintenance job counts against the CPU budget.
        assert!(work.cpu.clone().try_acquire_owned().is_err());

        drop(maintenance);
        let next = work.admit(WorkClass::Maintenance).await.unwrap();
        assert!(work.cpu.clone().try_acquire_owned().is_err());
        drop((live, next));
        assert_eq!(work.cpu.available_permits(), 8);
        assert_eq!(work.maintenance.available_permits(), 1);
    }

    #[tokio::test]
    async fn live_and_preparation_jobs_pass_the_maintenance_gate() {
        let work = Work::new(2);
        let maintenance = work.admit(WorkClass::Maintenance).await.unwrap();
        let live = work.admit(WorkClass::Live).await.unwrap();
        assert_eq!(work.cpu.available_permits(), 0);
        drop(live);
        let preparation = work.admit(WorkClass::Preparation).await.unwrap();
        assert_eq!(work.cpu.available_permits(), 0);
        drop((maintenance, preparation));
        assert_eq!(work.cpu.available_permits(), 2);
    }

    #[tokio::test]
    async fn a_dropped_waiter_does_not_release_the_permits_of_a_running_job() {
        let work = Arc::new(Work::new(2));
        let permit = work.admit(WorkClass::Maintenance).await.unwrap();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
        let waiter = tokio::spawn(async move {
            tokio::task::spawn_blocking(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                drop(permit);
                finished_tx.send(()).unwrap();
            })
            .await
            .unwrap();
        });
        entered_rx.await.unwrap();
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        // The job still runs: the gate stays closed and one CPU stays taken.
        assert!(work.maintenance.clone().try_acquire_owned().is_err());
        assert_eq!(work.cpu.available_permits(), 1);

        release_tx.send(()).unwrap();
        finished_rx.await.unwrap();
        assert_eq!(work.maintenance.available_permits(), 1);
        assert_eq!(work.cpu.available_permits(), 2);
    }

    #[test]
    fn a_budget_has_at_least_one_cpu() {
        assert_eq!(Work::new(0).cpu.available_permits(), 1);
    }
}
