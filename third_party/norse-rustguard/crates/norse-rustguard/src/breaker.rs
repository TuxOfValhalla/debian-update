//! Breakers: how many failures switch a feature off, and how it comes back.

use std::collections::VecDeque;
use std::time::Duration;

/// "For the rest of this run": a window or wait that never ends.
///
/// ```
/// use norse_rustguard::{Breaker, SESSION};
///
/// // Three failures at any time in this run switch the feature off.
/// let breaker = Breaker::off_for_session().trips_after(3, SESSION);
/// assert_eq!(breaker.within, SESSION);
/// ```
pub const SESSION: Duration = Duration::MAX;

/// How a feature that a breaker switched off comes back.
///
/// ```
/// use norse_rustguard::{Breaker, ReEnable};
/// use std::time::Duration;
///
/// let manual = Breaker::off_for_session().reenable(ReEnable::Manual);
/// let backoff = Breaker::off_for_session().reenable(ReEnable::After {
///     first: Duration::from_secs(10),
///     max: Duration::from_secs(80),
///     max_tries: 3,
/// });
/// assert_eq!(manual.reenable, ReEnable::Manual);
/// assert_ne!(backoff, manual);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReEnable {
    /// Stays off for the rest of this run; [`Feature::reset`](crate::Feature::reset) cannot bring it back.
    Never,
    /// Stays off for the rest of this run, then starts on again (the default).
    /// [`Feature::reset`](crate::Feature::reset) brings it back sooner.
    OnRestart,
    /// Comes back after `first`, then waits twice as long after each new trip (at most `max`). After
    /// `max_tries` returns it stays off for the rest of this run.
    After {
        /// The first wait.
        first: Duration,
        /// The longest wait.
        max: Duration,
        /// How many times it may come back in one run.
        max_tries: u32,
    },
    /// Stays off until the program calls [`Feature::reset`](crate::Feature::reset).
    Manual,
}

/// When a feature is switched off after failures.
///
/// Without a breaker, errors are only counted and logged; a panic still switches the feature off for
/// the rest of the run, because shared state may be broken after a panic.
///
/// ```
/// use norse_rustguard::{Breaker, GuardBuilder};
/// use std::time::Duration;
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-breaker");
/// let guard = GuardBuilder::new("demo")
/// #   .state_dir(&dir)
///     .start_detached();
/// let sound = guard
///     .feature("sound", "Plays a click when a screenshot is taken")
///     .breaker(Breaker::off_for_session().trips_after(2, Duration::from_secs(60)))
///     .register();
/// for _ in 0..2 {
///     let _ = sound.try_run(|| Err::<(), _>("no sound player was found"));
/// }
/// assert!(!sound.is_enabled()); // two failures within a minute: off for the rest of this run
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Breaker {
    /// Number of failures (errors or panics) that switch the feature off.
    pub trips_after: u32,
    /// The failures must happen within this window ([`SESSION`] = any time in this run).
    pub within: Duration,
    /// How the feature comes back.
    pub reenable: ReEnable,
    /// Write a crash-journal marker around every [`Feature::run`](crate::Feature::run), so that a crash
    /// in native code (segfault, abort) starts the feature switched off next time. Costs a small file
    /// write per call; [`Feature::enter_native`](crate::Feature::enter_native) does the same for a
    /// narrower part.
    pub remember_crashes: bool,
}

impl Breaker {
    /// The first failure switches the feature off for the rest of this run.
    pub fn off_for_session() -> Self {
        Breaker {
            trips_after: 1,
            within: SESSION,
            reenable: ReEnable::OnRestart,
            remember_crashes: false,
        }
    }

    /// The first failure switches the feature off; it comes back after `first`, then after twice as
    /// long (at most eight times `first`), three times in one run.
    pub fn retry_after(first: Duration) -> Self {
        Breaker {
            trips_after: 1,
            within: SESSION,
            reenable: ReEnable::After {
                first,
                max: first.saturating_mul(8),
                max_tries: 3,
            },
            remember_crashes: false,
        }
    }

    /// Trips after `n` failures within `within`.
    #[must_use]
    pub fn trips_after(mut self, n: u32, within: Duration) -> Self {
        self.trips_after = n.max(1);
        self.within = within;
        self
    }

    /// Sets how the feature comes back.
    #[must_use]
    pub fn reenable(mut self, reenable: ReEnable) -> Self {
        self.reenable = reenable;
        self
    }

    /// Journals every run, so a crash in native code starts the feature switched off next time.
    #[must_use]
    pub fn remember_crashes(mut self) -> Self {
        self.remember_crashes = true;
        self
    }
}

/// Run-time counters of one breaker.
#[derive(Debug, Default)]
pub(crate) struct BreakerState {
    failures: VecDeque<u64>,
    tries: u32,
}

/// What happens after a trip.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Trip {
    /// Off; comes back at this monotonic time (ms).
    RetryAt(u64),
    /// Off for this run (reset may bring it back).
    Session,
    /// Off for this run, reset cannot bring it back.
    Permanent,
    /// Off until reset.
    Manual,
}

impl BreakerState {
    /// Counts one failure at `now_ms`. Returns the trip when the breaker opens.
    pub(crate) fn record_failure(&mut self, cfg: &Breaker, now_ms: u64) -> Option<Trip> {
        self.failures.push_back(now_ms);
        if cfg.within != SESSION {
            let window = u64::try_from(cfg.within.as_millis()).unwrap_or(u64::MAX);
            while let Some(&t) = self.failures.front() {
                if now_ms.saturating_sub(t) > window {
                    self.failures.pop_front();
                } else {
                    break;
                }
            }
        }
        let limit = cfg.trips_after.max(1) as usize;
        while self.failures.len() > limit {
            self.failures.pop_front();
        }
        if self.failures.len() < limit {
            return None;
        }
        self.failures.clear();
        Some(match cfg.reenable {
            ReEnable::Never => Trip::Permanent,
            ReEnable::OnRestart => Trip::Session,
            ReEnable::Manual => Trip::Manual,
            ReEnable::After {
                first,
                max,
                max_tries,
            } => {
                if self.tries >= max_tries {
                    Trip::Session
                } else {
                    let wait = first.saturating_mul(1u32 << self.tries.min(20)).min(max);
                    self.tries += 1;
                    let ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
                    Trip::RetryAt(now_ms.saturating_add(ms.max(1)))
                }
            }
        })
    }
}
