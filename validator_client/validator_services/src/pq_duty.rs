//! Deadline cancellation for local PQ duties.
use parking_lot::Mutex;
use slot_clock::SlotClock;
use std::future::Future;
use tokio::time::{Instant, timeout_at};
use validator_store::{DutyValidity, Error};

/// One guard per routine. Once invalid, retries cannot revive it after a clock adjustment.
/// The monotonic deadline bounds waits; fresh wall-clock reads catch forward clock jumps.
pub(crate) struct PqDuty {
    validity: Option<DutyValidity>,
    kind: &'static str,
    deadline: Option<Instant>,
    failure: Mutex<Option<Error<()>>>,
}

impl PqDuty {
    pub(crate) fn new(
        enabled: bool,
        validity: DutyValidity,
        clock: &impl SlotClock,
        kind: &'static str,
    ) -> Self {
        let (deadline, failure) = if enabled {
            match validity.remaining::<()>(clock).and_then(|remaining| {
                Instant::now()
                    .checked_add(remaining)
                    .ok_or_else(|| Error::Middleware("Duty deadline overflow".into()))
            }) {
                Ok(deadline) => (Some(deadline), None),
                Err(error) => (None, Some(error)),
            }
        } else {
            (None, None)
        };
        if matches!(failure, Some(Error::ExpiredDuty { .. })) {
            validator_metrics::inc_counter_vec(
                &validator_metrics::PQ_EXPIRED_DUTIES_TOTAL,
                &[kind, "publication"],
            );
        }
        Self {
            kind,
            validity: enabled.then_some(validity),
            deadline,
            failure: Mutex::new(failure),
        }
    }

    fn expire(&self, clock: &impl SlotClock) -> Error<()> {
        let mut failure = self.failure.lock();
        failure
            .get_or_insert_with(|| {
                validator_metrics::inc_counter_vec(
                    &validator_metrics::PQ_EXPIRED_DUTIES_TOTAL,
                    &[self.kind, "publication"],
                );
                Error::ExpiredDuty {
                    slot: self.validity.map(DutyValidity::slot).unwrap_or_default(),
                    current_slot: clock.now().unwrap_or_default(),
                    deadline: self.validity.and_then(|validity| validity.deadline(clock)),
                }
            })
            .clone()
    }

    pub(crate) fn check(&self, clock: &impl SlotClock) -> Result<(), Error<()>> {
        let Some(validity) = self.validity else {
            return Ok(());
        };
        {
            let mut failure = self.failure.lock();
            if let Some(error) = failure.as_ref() {
                return Err(error.clone());
            }
            if let Err(error) = validity.check(clock) {
                if matches!(error, Error::ExpiredDuty { .. }) {
                    validator_metrics::inc_counter_vec(
                        &validator_metrics::PQ_EXPIRED_DUTIES_TOTAL,
                        &[self.kind, "publication"],
                    );
                }
                *failure = Some(error.clone());
                return Err(error);
            }
        }
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(self.expire(clock));
        }
        Ok(())
    }

    /// Use for signing/dependency waits, not HTTP publication: submitted requests may complete
    /// after expiry and their outcome must not be misreported as definitively unpublished.
    pub(crate) async fn wait<F: Future>(
        &self,
        clock: &impl SlotClock,
        future: F,
    ) -> Result<F::Output, Error<()>> {
        self.check(clock)?;
        let result = if let Some(deadline) = self.deadline {
            timeout_at(deadline, future)
                .await
                .map_err(|_| self.expire(clock))?
        } else {
            future.await
        };
        self.check(clock)?;
        Ok(result)
    }
}

/// Use the actual local admission deadline as the terminal point in measurement.
pub(crate) fn terminal_reason<E>(
    error: &Error<E>,
) -> Option<(&'static str, &'static str, Option<std::time::Duration>)> {
    Some(match error {
        Error::ExpiredDuty { deadline, .. } => ("missed_deadline", "deadline", Some((*deadline)?)),
        Error::GreaterThanCurrentSlot { .. } => ("cancelled", "other", None),
        _ => ("failed", "other", None),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use slot_clock::ManualSlotClock;
    use std::time::Duration;
    use types::{EthSpec, Slot};

    fn clock() -> ManualSlotClock {
        ManualSlotClock::new(Slot::new(0), Duration::ZERO, Duration::from_secs(12))
    }

    #[test]
    fn expired_duty_reports_policy_slot_end_not_publication_target() {
        let clock = clock();
        let error: Error<()> = Error::ExpiredDuty {
            slot: Slot::new(2),
            current_slot: Slot::new(5),
            deadline: DutyValidity::CurrentSlot(Slot::new(2)).deadline(&clock),
        };
        let terminal = terminal_reason(&error).unwrap();
        assert_eq!(
            terminal,
            ("missed_deadline", "deadline", Some(Duration::from_secs(36)))
        );
        // The error can be observed much later, but the original slot-end bound stays unchanged.
        clock.set_current_time(Duration::from_secs(120));
        assert_eq!(terminal_reason(&error), Some(terminal));
    }

    #[tokio::test]
    async fn signing_wait_expires_without_publishing() {
        tokio::time::pause();
        let clock = clock();
        let duty = PqDuty::new(
            true,
            DutyValidity::CurrentSlot(Slot::new(0)),
            &clock,
            "block",
        );
        let wait = duty.wait(&clock, std::future::pending::<()>());
        tokio::pin!(wait);
        assert!(matches!(wait.await, Err(Error::ExpiredDuty { .. })));
        // Even if wall time stays behind the monotonic timeout, publication cannot restart.
        assert!(matches!(duty.check(&clock), Err(Error::ExpiredDuty { .. })));
    }

    #[tokio::test]
    async fn committee_publication_allows_next_slot_until_the_explicit_deadline() {
        let clock = clock();
        let spec = types::MainnetEthSpec::default_spec();
        let slot = Slot::new(2);
        let validity = DutyValidity::pq_aggregate::<()>(slot, &spec, &clock).unwrap();
        assert!(matches!(
            validity.check::<()>(&clock),
            Err(Error::GreaterThanCurrentSlot { .. })
        ));
        clock.set_current_time(Duration::from_secs(32));
        let duty = PqDuty::new(true, validity, &clock, "aggregate");
        let result = duty
            .wait(&clock, async {
                clock.set_current_time(Duration::from_secs(42));
                "previous-slot proof"
            })
            .await;
        assert_eq!(result.unwrap(), "previous-slot proof");
        assert!(duty.check(&clock).is_ok());

        clock.set_current_time(Duration::from_secs(45));
        let expired = duty.check(&clock).unwrap_err();
        assert_eq!(
            terminal_reason(&expired),
            Some(("missed_deadline", "deadline", Some(Duration::from_secs(45))))
        );
        assert!(
            matches!(expired, Error::ExpiredDuty { slot: expired_slot, .. } if expired_slot == slot)
        );
    }

    #[tokio::test]
    async fn clock_advance_during_signing_blocks_submission() {
        let clock = clock();
        let duty = PqDuty::new(
            true,
            DutyValidity::CurrentSlot(Slot::new(0)),
            &clock,
            "block",
        );
        let result = duty
            .wait(&clock, async {
                clock.advance_time(Duration::from_secs(12));
            })
            .await;
        assert!(matches!(result, Err(Error::ExpiredDuty { .. })));
        clock.set_current_time(Duration::ZERO);
        assert!(matches!(duty.check(&clock), Err(Error::ExpiredDuty { .. })));
    }

    #[tokio::test]
    async fn current_slot_and_future_preferences_work_but_future_duties_do_not() {
        let clock = clock();
        let current = PqDuty::new(
            true,
            DutyValidity::CurrentSlot(Slot::new(0)),
            &clock,
            "block",
        );
        assert_eq!(current.wait(&clock, async { 42 }).await.unwrap(), 42);
        let preferences = PqDuty::new(
            true,
            DutyValidity::ThroughSlot(Slot::new(2)),
            &clock,
            "block",
        );
        assert!(preferences.check(&clock).is_ok());
        let future = PqDuty::new(
            true,
            DutyValidity::CurrentSlot(Slot::new(2)),
            &clock,
            "block",
        );
        assert!(matches!(
            future.check(&clock),
            Err(Error::GreaterThanCurrentSlot { .. })
        ));
        let legacy = PqDuty::new(
            false,
            DutyValidity::CurrentSlot(Slot::new(2)),
            &clock,
            "block",
        );
        assert!(legacy.check(&clock).is_ok());
    }
}
