//! The wall clock of the core, which does not follow a long step ahead at once.
//!
//! The time of the fork choice store never goes back (`on_tick` of the spec runs only for a later
//! time). So if the system clock steps ahead by mistake and is then corrected, a store that followed
//! it stays ahead until the real time is there. [`steady`] compares each read with the monotonic
//! clock. A step ahead of more than [`MAX_CLOCK_STEP`] is logged as an error, and for
//! [`CLOCK_STEP_HOLD`] the clock goes on from its time before the step. A correction in that time
//! changes nothing for the store. After it the step is taken: it can be right, as after a suspend of
//! the host or for a clock that was behind.
//!
//! A step back is taken at once, because the store waits for it. The first read is taken as it is.

use crate::verify::client::UnixClock;
use ipc::hello::system_ms;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The longest step ahead that the core follows at once \[est\]: two slots of 12 s.
const MAX_CLOCK_STEP: Duration = Duration::from_secs(24);

/// How long a longer step must last \[est\]: the default shortest poll interval of NTP (RFC 5905,
/// 2^6 s), so a time source can correct it.
const CLOCK_STEP_HOLD: Duration = Duration::from_secs(64);

/// The system clock in Unix milliseconds, 0 before 1970, with the rules of the module docs.
pub(super) fn steady() -> UnixClock {
    let start = Instant::now();
    let steady = Mutex::new(Steady::default());
    Arc::new(move || {
        let mut steady = steady.lock().unwrap_or_else(PoisonError::into_inner);
        steady.read(start.elapsed(), system_ms())
    })
}

/// What the last reads gave. The monotonic times count from one start.
#[derive(Debug, Default)]
struct Steady {
    /// The last read of the wall clock that was taken, and its monotonic time.
    taken: Option<(Duration, u128)>,
    /// The monotonic time of the first read after a long step ahead.
    stepped: Option<Duration>,
}

impl Steady {
    /// The time at the monotonic time `at`, when the wall clock says `wall`.
    fn read(&mut self, at: Duration, wall: u128) -> u128 {
        if let Some((before, time)) = self.taken {
            let expected = time + at.saturating_sub(before).as_millis();
            let step_ms = wall.saturating_sub(expected);
            if step_ms > MAX_CLOCK_STEP.as_millis() {
                if self.stepped.is_none() {
                    tracing::error!(
                        %step_ms,
                        "the system clock stepped ahead: the chain core does not follow it yet. \
                         Check the time source of the host"
                    );
                }
                let since = *self.stepped.get_or_insert(at);
                if at.saturating_sub(since) < CLOCK_STEP_HOLD {
                    return expected;
                }
                tracing::error!(%step_ms, "the system clock stays ahead: the chain core follows it");
            } else if self.stepped.is_some() {
                tracing::info!("the step of the system clock is corrected");
            }
        }
        self.stepped = None;
        self.taken = Some((at, wall));
        wall
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: u128 = 1_700_000_000_000;
    const HOUR: u128 = 3_600_000;

    /// Reads `clock` at second `at`, with the wall clock `ahead` ms ahead. How far ahead the result is.
    fn read(clock: &mut Steady, at: u64, ahead: u128) -> u128 {
        let at = Duration::from_secs(at);
        let real = START + at.as_millis();
        clock.read(at, real + ahead) - real
    }

    #[test]
    fn a_step_ahead_that_is_corrected_does_not_count() {
        let mut clock = Steady::default();
        assert_eq!(read(&mut clock, 0, 0), 0);
        for at in [12, 24, 60] {
            assert_eq!(read(&mut clock, at, HOUR), 0, "at {at} s");
        }
        assert_eq!(read(&mut clock, 72, 0), 0);
        // The next step has the whole time again.
        assert_eq!(read(&mut clock, 100, HOUR), 0);
        assert_eq!(read(&mut clock, 163, HOUR), 0);
        assert_eq!(read(&mut clock, 164, HOUR), HOUR);
    }

    #[test]
    fn a_step_ahead_that_stays_is_taken() {
        let mut clock = Steady::default();
        assert_eq!(read(&mut clock, 0, 0), 0);
        assert_eq!(read(&mut clock, 12, HOUR), 0);
        assert_eq!(read(&mut clock, 75, HOUR), 0);
        assert_eq!(read(&mut clock, 76, HOUR), HOUR);
        assert_eq!(read(&mut clock, 77, HOUR), HOUR);
    }

    /// The core does not read the clock at each moment. Time that passed is no step.
    #[test]
    fn a_short_step_a_step_back_and_a_long_pause_are_taken_at_once() {
        let mut clock = Steady::default();
        let longest = MAX_CLOCK_STEP.as_millis();
        assert_eq!(read(&mut clock, 0, HOUR), HOUR, "the first read");
        assert_eq!(read(&mut clock, 1, 0), 0, "back");
        assert_eq!(read(&mut clock, 2, longest), longest);
        assert_eq!(read(&mut clock, 2, 2 * longest + 1), longest);
        assert_eq!(read(&mut clock, 90_000, longest), longest);
    }
}
