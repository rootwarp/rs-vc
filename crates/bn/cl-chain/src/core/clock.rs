//! The wall clock of the core, which does not follow a long step ahead at once. Our Status and the
//! range of slots that we serve use it too ([`steady_ms`]), so they agree with the head. So does the
//! column fetch, for its window and for its wait for gossip.
//!
//! The time of the fork choice store never goes back (`on_tick` of the spec runs only for a later
//! time). So if the system clock steps ahead by mistake and is then corrected, a store that followed
//! it stays ahead until the real time is there. [`steady`] compares each read with the monotonic
//! clock. In each [`CLOCK_STEP_HOLD`] it gains at most [`MAX_CLOCK_STEP`] on that clock, in one step or
//! in more. A step past that is logged as an error, and for [`CLOCK_STEP_HOLD`] the clock goes on from
//! its time before the step. A correction in that time changes nothing for the store. After it the
//! step is taken: it can be right, as after a suspend of the host or for a clock that was behind. But
//! if the system clock steps on by more than [`MAX_CLOCK_STEP`] in that time, the time starts again.
//!
//! A step back is taken at once, because the store waits for it. The first read is taken as it is.

use crate::verify::client::UnixClock;
use ipc::hello::system_ms;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The longest step ahead that the core follows at once, and the most that its steps in one
/// [`CLOCK_STEP_HOLD`] add up to \[est\]: two slots of 12 s.
const MAX_CLOCK_STEP: Duration = Duration::from_secs(24);

/// How long a longer step must last \[est\]: the default shortest poll interval of NTP (RFC 5905,
/// 2^6 s), so a time source can correct it.
const CLOCK_STEP_HOLD: Duration = Duration::from_secs(64);

/// The system clock in Unix milliseconds, 0 before 1970, with the rules of the module docs. There is
/// one for the process, so each reader gets the same time.
pub(crate) fn steady() -> UnixClock {
    static CLOCK: LazyLock<UnixClock> = LazyLock::new(|| {
        let start = Instant::now();
        let steady = Mutex::new(Steady::default());
        Arc::new(move || {
            let mut steady = steady.lock().unwrap_or_else(PoisonError::into_inner);
            steady.read(start.elapsed(), system_ms())
        })
    });
    Arc::clone(&CLOCK)
}

/// The time of [`steady`] now.
pub(crate) fn steady_ms() -> u128 {
    steady()()
}

/// What the last reads gave. The monotonic times count from one start. A lead is how far the wall
/// clock is ahead of the monotonic one, in milliseconds.
#[derive(Debug, Default)]
struct Steady {
    taken: Option<Taken>,
    /// The monotonic time of the first read after a long step ahead, and its lead.
    stepped: Option<(Duration, i128)>,
}

/// The lead that the clock follows.
#[derive(Debug, Clone, Copy)]
struct Taken {
    lead: i128,
    /// The least lead since `since`, and in the [`CLOCK_STEP_HOLD`] or more before it.
    least: [i128; 2],
    since: Duration,
}

impl Steady {
    /// The time at the monotonic time `at`, when the wall clock says `wall`.
    fn read(&mut self, at: Duration, wall: u128) -> u128 {
        let longest = signed(MAX_CLOCK_STEP.as_millis());
        let now = signed(at.as_millis());
        let lead = signed(wall) - now;
        let Some(taken) = &mut self.taken else {
            self.follow(at, lead);
            return wall;
        };
        taken.pass_to(at);
        let step_ms = lead - taken.lead;
        if lead - taken.least[0].min(taken.least[1]) <= longest {
            taken.lead = lead;
            taken.least[0] = taken.least[0].min(lead);
            if self.stepped.take().is_some() {
                tracing::info!("cl-chain follows the system clock again");
            }
            return wall;
        }
        let held = u128::try_from(taken.lead + now).unwrap_or(0);
        match self.stepped {
            Some((since, first)) if lead - first <= longest => {
                if at.saturating_sub(since) < CLOCK_STEP_HOLD {
                    return held;
                }
            }
            _ => {
                tracing::error!(
                    %step_ms,
                    "the system clock stepped ahead: cl-chain does not follow it yet. Check the time \
                     source of the host"
                );
                self.stepped = Some((at, lead));
                return held;
            }
        }
        tracing::error!(%step_ms, "the system clock stays ahead: cl-chain follows it");
        self.follow(at, lead);
        wall
    }

    /// Takes `lead`, whatever was before.
    fn follow(&mut self, at: Duration, lead: i128) {
        self.stepped = None;
        self.taken = Some(Taken {
            lead,
            least: [lead; 2],
            since: at,
        });
    }
}

impl Taken {
    /// Forgets the least lead of the time that is over at `at`.
    fn pass_to(&mut self, at: Duration) {
        let passed = at.saturating_sub(self.since);
        if passed >= CLOCK_STEP_HOLD {
            let last = passed < 2 * CLOCK_STEP_HOLD;
            self.least = [self.lead, if last { self.least[0] } else { self.lead }];
            self.since = at;
        }
    }
}

fn signed(ms: u128) -> i128 {
    i128::try_from(ms).unwrap_or(i128::MAX)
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

    /// The steps of one [`CLOCK_STEP_HOLD`] count together, and a later one starts from the last.
    #[test]
    fn short_steps_add_up() {
        let mut clock = Steady::default();
        assert_eq!(read(&mut clock, 0, 0), 0);
        assert_eq!(read(&mut clock, 10, 20_000), 20_000);
        assert_eq!(read(&mut clock, 20, 24_000), 24_000);
        assert_eq!(read(&mut clock, 63, 24_001), 24_000);
        assert_eq!(read(&mut clock, 70, 24_000), 24_000);
        assert_eq!(read(&mut clock, 133, 24_001), 24_000, "64 s and more");
        assert_eq!(read(&mut clock, 134, 48_000), 48_000);
    }

    /// A clock that steps on and on is not followed.
    #[test]
    fn a_step_that_grows_has_the_whole_time_again() {
        let mut clock = Steady::default();
        assert_eq!(read(&mut clock, 0, 0), 0);
        for n in 1..=100 {
            let ahead = u128::from(n) * 20_000;
            assert_eq!(read(&mut clock, n * 10, ahead), 20_000, "only the first");
        }
    }
}
