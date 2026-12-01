//! VC CPU admission and deduplicated VRF preparation ordering.
//!
//! Maintenance obtains its one-job gate before the shared CPU budget. No key/map lock is held
//! while waiting for either permit. Live signing bypasses the maintenance gate, so hundreds of
//! registered VRF keys cannot become hundreds of FIFO CPU waiters ahead of a duty.
use bls::PublicKeyBytes;
use parking_lot::Mutex;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use types::{Epoch, Slot};

#[derive(Clone, Copy)]
struct Pending {
    order: u64,
    urgent: Option<Slot>,
    retry_at: Slot,
}

#[derive(Default)]
struct Queue {
    pending: HashMap<PublicKeyBytes, Pending>,
    hints: HashMap<Epoch, Vec<(Slot, PublicKeyBytes)>>,
    next_order: u64,
}

pub(super) struct Work {
    pub cpu: Arc<Semaphore>,
    pub maintenance: Arc<Semaphore>,
    pub changed: Notify,
    queue: Mutex<Queue>,
}

/// Lives in the blocking closure, so a cancelled waiter cannot lower the running gauge early.
pub(super) struct Running(pub &'static str);
impl Running {
    pub fn new(class: &'static str) -> Self {
        validator_metrics::inc_gauge_vec(&validator_metrics::PQ_KEY_WORK_RUNNING, &[class]);
        Self(class)
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        validator_metrics::dec_gauge_vec(&validator_metrics::PQ_KEY_WORK_RUNNING, &[self.0]);
    }
}

impl Work {
    pub fn new(workers: usize) -> Self {
        Self {
            cpu: Arc::new(Semaphore::new(workers.max(1))),
            maintenance: Arc::new(Semaphore::new(1)),
            changed: Notify::new(),
            queue: Mutex::new(Queue::default()),
        }
    }

    pub fn enqueue(&self, key: PublicKeyBytes, urgent: Option<Slot>, retry_at: Slot) {
        let mut queue = self.queue.lock();
        let order = queue.next_order;
        queue.next_order = order.saturating_add(1);
        let entry = queue.pending.entry(key).or_insert(Pending {
            order,
            urgent,
            retry_at,
        });
        if let Some(slot) = urgent {
            entry.urgent = Some(entry.urgent.map_or(slot, |old| old.min(slot)));
            entry.retry_at = entry.retry_at.min(slot);
        }
        validator_metrics::set_gauge(
            &validator_metrics::PQ_VRF_PENDING_KEYS,
            queue.pending.len() as i64,
        );
        drop(queue);
        self.changed.notify_waiters();
    }

    pub fn hints(&self, epoch: Epoch, duties: Vec<(Slot, PublicKeyBytes)>, current: Epoch) {
        let mut queue = self.queue.lock();
        queue.hints.retain(|epoch, _| {
            *epoch >= current && epoch.as_u64() <= current.as_u64().saturating_add(1)
        });
        if epoch >= current && epoch.as_u64() <= current.as_u64().saturating_add(1) {
            queue.hints.insert(epoch, duties);
        }
        drop(queue);
        self.changed.notify_waiters();
    }

    /// One coordinator per class calls this. Entries are metadata only, bounded by local keys.
    pub fn take(
        &self,
        urgent: bool,
        slot: Slot,
        speculative: bool,
    ) -> Option<(PublicKeyBytes, Option<Slot>)> {
        let mut queue = self.queue.lock();
        for pending in queue.pending.values_mut() {
            if pending.urgent.is_some_and(|due| due < slot) {
                pending.urgent = None;
            }
        }
        let key = queue
            .pending
            .iter()
            .filter_map(|(key, pending)| {
                if pending.retry_at > slot || pending.urgent.is_some() != urgent {
                    return None;
                }
                let proposal = queue
                    .hints
                    .values()
                    .flatten()
                    .filter_map(|(due, pubkey)| (*pubkey == *key && *due >= slot).then_some(*due))
                    .min();
                if !urgent && !speculative && proposal.is_none() {
                    return None;
                }
                Some((
                    *key,
                    (
                        pending.urgent.or(proposal).unwrap_or(Slot::new(u64::MAX)),
                        pending.order,
                    ),
                ))
            })
            .min_by_key(|(_, priority)| *priority)
            .map(|(key, _)| key)?;
        let pending = queue.pending.remove(&key)?;
        validator_metrics::set_gauge(
            &validator_metrics::PQ_VRF_PENDING_KEYS,
            queue.pending.len() as i64,
        );
        Some((key, pending.urgent))
    }

    pub fn is_proposer(&self, key: &PublicKeyBytes, slot: Slot, epoch: Epoch) -> Option<bool> {
        self.queue.lock().hints.get(&epoch).map(|duties| {
            duties
                .iter()
                .any(|(due, pubkey)| *due == slot && pubkey == key)
        })
    }

    pub async fn idle(&self) {
        // The timer also advances retry/expiry decisions, and avoids depending on notification
        // delivery between a queue check and waiter registration.
        tokio::select! {
            _ = self.changed.notified() => {},
            _ = tokio::time::sleep(Duration::from_secs(1)) => {},
        }
    }

    pub async fn maintenance_permit(&self) -> Result<OwnedSemaphorePermit, ()> {
        self.maintenance
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(n: u16) -> PublicKeyBytes {
        let mut bytes = [0; 48];
        bytes[..2].copy_from_slice(&n.to_le_bytes());
        PublicKeyBytes::deserialize(&bytes).unwrap()
    }

    #[tokio::test]
    async fn maintenance_leaves_live_capacity_and_keeps_total_bound() {
        let work = Work::new(8);
        let maintenance = work.maintenance_permit().await.unwrap();
        let background_cpu = work.cpu.clone().acquire_owned().await.unwrap();
        assert!(work.maintenance.clone().try_acquire_owned().is_err());
        let mut live = Vec::new();
        for _ in 0..7 {
            live.push(work.cpu.clone().try_acquire_owned().unwrap());
        }
        assert!(work.cpu.clone().try_acquire_owned().is_err());
        drop((maintenance, background_cpu));
        let next = work.maintenance_permit().await.unwrap();
        assert!(work.cpu.clone().try_acquire_owned().is_ok());
        drop((live, next));
    }

    #[tokio::test]
    async fn cancelled_waiter_does_not_release_running_cpu_or_maintenance() {
        let work = Arc::new(Work::new(2));
        let maintenance = work.maintenance_permit().await.unwrap();
        let cpu = work.cpu.clone().acquire_owned().await.unwrap();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
        let waiter = tokio::spawn(async move {
            tokio::task::spawn_blocking(move || {
                let permits = (maintenance, cpu);
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                drop(permits);
                finished_tx.send(()).unwrap();
            })
            .await
            .unwrap();
        });
        entered_rx.await.unwrap();
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        assert!(work.maintenance.clone().try_acquire_owned().is_err());
        let live = work.cpu.clone().try_acquire_owned().unwrap();
        assert!(work.cpu.clone().try_acquire_owned().is_err());
        release_tx.send(()).unwrap();
        finished_rx.await.unwrap();
        assert!(work.maintenance.clone().try_acquire_owned().is_ok());
        assert!(work.cpu.clone().try_acquire_owned().is_ok());
        drop(live);
    }

    #[test]
    fn priorities_deduplicate_and_expired_urgent_work_becomes_background() {
        let work = Work::new(8);
        for n in 0..500 {
            work.enqueue(key(n), None, Slot::new(0));
        }
        for _ in 0..500 {
            work.enqueue(key(199), Some(Slot::new(10)), Slot::new(0));
        }
        assert_eq!(work.queue.lock().pending.len(), 500);
        assert_eq!(
            work.take(true, Slot::new(10), true),
            Some((key(199), Some(Slot::new(10))))
        );
        work.hints(
            Epoch::new(0),
            vec![(Slot::new(12), key(190))],
            Epoch::new(0),
        );
        assert_eq!(
            work.take(false, Slot::new(10), true),
            Some((key(190), None))
        );
        work.enqueue(key(199), Some(Slot::new(10)), Slot::new(0));
        assert_eq!(work.take(true, Slot::new(11), true), None);
        assert_eq!(work.take(false, Slot::new(11), true), Some((key(0), None)));
    }

    #[test]
    fn replaced_hints_and_single_core_policy() {
        let work = Work::new(1);
        work.enqueue(key(1), None, Slot::new(0));
        work.enqueue(key(2), None, Slot::new(0));
        assert_eq!(work.take(false, Slot::new(1), false), None);
        work.hints(Epoch::new(0), vec![(Slot::new(5), key(1))], Epoch::new(0));
        work.hints(Epoch::new(0), vec![(Slot::new(6), key(2))], Epoch::new(0));
        assert_eq!(work.take(false, Slot::new(1), false), Some((key(2), None)));
    }
}
