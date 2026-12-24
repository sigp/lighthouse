use slot_clock::SlotClock;
use std::{future::Future, sync::OnceLock, time::Duration};
use tokio::time::{Instant, timeout_at};
use types::Slot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IzarDutyError {
    ClockUnavailable,
    Future { slot: Slot },
    Expired { slot: Slot, deadline: Duration },
}

/// A local Orbit duty is admitted during its slot. Its due time is a scheduling target, and
/// network gossip and block inclusion have their own validity windows.
///
/// A monotonic deadline bounds waits even if the wall clock goes backwards. Re-reading the
/// wall clock at each admission boundary catches forward jumps. An observed failure is final
/// for this attempt, including its fallbacks.
#[derive(Default)]
pub struct IzarDuty {
    window: Option<Window>,
    failure: OnceLock<IzarDutyError>,
}

struct Window {
    slot: Slot,
    start: Duration,
    end: Duration,
    deadline: Instant,
}

impl IzarDuty {
    pub fn new(enabled: bool, slot: Slot, clock: &impl SlotClock) -> Result<Self, IzarDutyError> {
        if !enabled {
            return Ok(Self::default());
        }
        let start = clock
            .start_of(slot)
            .ok_or(IzarDutyError::ClockUnavailable)?;
        let end = start
            .checked_add(clock.slot_duration())
            .ok_or(IzarDutyError::ClockUnavailable)?;
        let now = clock
            .now_duration()
            .ok_or(IzarDutyError::ClockUnavailable)?;
        if now < start {
            return Err(IzarDutyError::Future { slot });
        }
        if now >= end {
            return Err(IzarDutyError::Expired {
                slot,
                deadline: end,
            });
        }
        let deadline = Instant::now()
            .checked_add(end.saturating_sub(now))
            .ok_or(IzarDutyError::ClockUnavailable)?;
        Ok(Self {
            window: Some(Window {
                slot,
                start,
                end,
                deadline,
            }),
            failure: OnceLock::new(),
        })
    }

    fn fail(&self, error: IzarDutyError) -> IzarDutyError {
        *self.failure.get_or_init(|| error)
    }

    pub fn check(&self, clock: &impl SlotClock) -> Result<(), IzarDutyError> {
        let Some(window) = &self.window else {
            return Ok(());
        };
        if let Some(error) = self.failure.get() {
            return Err(*error);
        }
        let now = clock
            .now_duration()
            .ok_or_else(|| self.fail(IzarDutyError::ClockUnavailable))?;
        if now >= window.end || Instant::now() >= window.deadline {
            return Err(self.fail(IzarDutyError::Expired {
                slot: window.slot,
                deadline: window.end,
            }));
        }
        if now < window.start {
            return Err(self.fail(IzarDutyError::Future { slot: window.slot }));
        }
        Ok(())
    }

    /// Bound preparation and signing waits. Publication callers should check immediately
    /// before each request, then keep awaiting that request to preserve its outcome.
    pub async fn wait<F: Future>(
        &self,
        clock: &impl SlotClock,
        future: F,
    ) -> Result<F::Output, IzarDutyError> {
        self.check(clock)?;
        let value = if let Some(window) = &self.window {
            timeout_at(window.deadline, future).await.map_err(|_| {
                self.fail(IzarDutyError::Expired {
                    slot: window.slot,
                    deadline: window.end,
                })
            })?
        } else {
            future.await
        };
        self.check(clock)?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use slot_clock::ManualSlotClock;

    #[tokio::test]
    async fn a_stalled_dependency_expires_even_if_wall_time_stays_in_the_slot() {
        let clock = ManualSlotClock::new(Slot::new(0), Duration::ZERO, Duration::from_millis(20));
        let slot = Slot::new(5);
        clock.set_slot(slot.as_u64());
        let duty = IzarDuty::new(true, slot, &clock).unwrap();
        let expired = IzarDutyError::Expired {
            slot,
            deadline: Duration::from_millis(120),
        };
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            duty.wait(&clock, std::future::pending::<()>()),
        )
        .await;
        assert_eq!(result.unwrap(), Err(expired));
        assert_eq!(clock.now(), Some(slot));
        assert_eq!(duty.check(&clock), Err(expired));
    }

    #[test]
    fn a_forward_clock_jump_cannot_be_revived_by_a_rollback() {
        let clock = ManualSlotClock::new(Slot::new(0), Duration::ZERO, Duration::from_secs(12));
        let slot = Slot::new(5);
        clock.set_slot(slot.as_u64());
        let duty = IzarDuty::new(true, slot, &clock).unwrap();
        clock.set_current_time(Duration::from_secs(71));
        assert_eq!(duty.check(&clock), Ok(()));
        clock.advance_slot();
        let expired = IzarDutyError::Expired {
            slot,
            deadline: Duration::from_secs(72),
        };
        assert_eq!(duty.check(&clock), Err(expired));
        clock.set_slot(slot.as_u64());
        assert_eq!(duty.check(&clock), Err(expired));
    }
}
