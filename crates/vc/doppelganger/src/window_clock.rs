//! The age of a completed window at the release of an import hold.
//!
//! [`std::time::Instant`] stops while the computer sleeps, and another client
//! can sign in that time. Thus the age comes from a clock that goes on in
//! sleep. The wall clock is a second opinion. An age that cannot be known
//! counts as too long.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustix::time::{clock_gettime_dynamic, DynamicClockId};

use crate::MAX_HOLD_RELEASE_DELAY;

/// The monotonic clock that goes on while the computer sleeps. `None` on a
/// system for which no such clock is known.
#[cfg(target_os = "linux")]
const SLEEP_AWARE_CLOCK: Option<DynamicClockId<'static>> = Some(DynamicClockId::Boottime);
#[cfg(target_os = "macos")]
const SLEEP_AWARE_CLOCK: Option<DynamicClockId<'static>> =
    Some(DynamicClockId::Known(rustix::time::ClockId::Monotonic));
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const SLEEP_AWARE_CLOCK: Option<DynamicClockId<'static>> = None;

/// One reading of both clocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockReading {
    /// Monotonic, with the time that the computer slept.
    pub monotonic: Duration,
    /// Time since the Unix epoch.
    pub wall: Duration,
}

impl ClockReading {
    /// `None` when one of the clocks cannot be read.
    pub(crate) fn now() -> Option<Self> {
        let monotonic = clock_gettime_dynamic(SLEEP_AWARE_CLOCK?).ok()?;
        Some(Self {
            monotonic: Duration::try_from(monotonic).ok()?,
            wall: SystemTime::now().duration_since(UNIX_EPOCH).ok()?,
        })
    }
}

/// How long ago a window completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowAge {
    /// A reading is missing, or the monotonic clock went back.
    Unknown,
    Known {
        elapsed: Duration,
        /// How far the wall clock moved. `None`: it stepped back.
        wall_moved: Option<Duration>,
    },
}

impl WindowAge {
    pub(crate) fn between(completed: Option<ClockReading>, now: Option<ClockReading>) -> Self {
        let (Some(completed), Some(now)) = (completed, now) else {
            return Self::Unknown;
        };
        match now.monotonic.checked_sub(completed.monotonic) {
            Some(elapsed) => {
                Self::Known { elapsed, wall_moved: now.wall.checked_sub(completed.wall) }
            }
            None => Self::Unknown,
        }
    }

    /// `false` only when both clocks show at most [`MAX_HOLD_RELEASE_DELAY`].
    pub(crate) fn is_too_long(&self) -> bool {
        match self {
            Self::Unknown => true,
            Self::Known { elapsed, wall_moved } => {
                *elapsed > MAX_HOLD_RELEASE_DELAY
                    || wall_moved.is_none_or(|moved| moved > MAX_HOLD_RELEASE_DELAY)
            }
        }
    }
}

impl fmt::Display for WindowAge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => f.write_str("not known"),
            Self::Known { elapsed, wall_moved: Some(moved) } => {
                write!(f, "{elapsed:?} (wall clock: {moved:?})")
            }
            Self::Known { elapsed, wall_moved: None } => {
                write!(f, "{elapsed:?} (wall clock: stepped back)")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reading `monotonic_ms` and `wall_ms` after the end of the window.
    fn after_window(monotonic_ms: i64, wall_ms: i64) -> Option<ClockReading> {
        let at = |base: i64, ms| Duration::from_millis(u64::try_from(base + ms).expect("time"));
        Some(ClockReading {
            monotonic: at(1_000_000_000, monotonic_ms),
            wall: at(1_800_000_000_000, wall_ms),
        })
    }

    #[test]
    fn an_age_is_too_long_when_one_clock_says_so_or_cannot_say() {
        const TWO_HOURS: i64 = 7_200_000;
        let completed = after_window(0, 0);
        for (now, too_long, text) in [
            (after_window(10_000, 10_000), false, "10s (wall clock: 10s)"),
            (after_window(60_000, 60_000), false, "60s (wall clock: 60s)"),
            (after_window(60_001, 10_000), true, "60.001s (wall clock: 10s)"),
            (after_window(10_000, 60_001), true, "10s (wall clock: 60.001s)"),
            (after_window(TWO_HOURS, TWO_HOURS), true, "7200s (wall clock: 7200s)"),
            (after_window(10_000, -1), true, "10s (wall clock: stepped back)"),
            (after_window(-1, 10_000), true, "not known"),
            (None, true, "not known"),
        ] {
            let age = WindowAge::between(completed, now);
            assert_eq!((age.is_too_long(), age.to_string().as_str()), (too_long, text), "{now:?}");
        }
        assert!(WindowAge::between(None, completed).is_too_long());
    }

    /// No test can let the computer sleep, so this pins the clock itself.
    #[test]
    fn the_clock_goes_on_while_the_computer_sleeps() {
        #[cfg(target_os = "linux")]
        assert!(matches!(SLEEP_AWARE_CLOCK, Some(DynamicClockId::Boottime)));
        #[cfg(target_os = "macos")]
        assert!(matches!(
            SLEEP_AWARE_CLOCK,
            Some(DynamicClockId::Known(rustix::time::ClockId::Monotonic))
        ));
        let first = ClockReading::now().expect("this system has the clock");
        let second = ClockReading::now().expect("this system has the clock");
        assert!(second.monotonic >= first.monotonic);
    }
}
