//! The shared state of one feature: what keeps it from being on, its breaker, and how a change is
//! stored, logged and announced. The public handle is [`Feature`](crate::Feature) in `feature.rs`.

use crate::Text;
use crate::breaker::{Breaker, BreakerState, Trip};
use crate::budget::{Budget, Watch};
use crate::error::Refused;
use crate::facts::{Known, Require};
use crate::guard::Inner;
use crate::json::Value;
use crate::recorder::{Category, Level, Record};
use crate::state::{Criticality, FeatureId, State};
use crate::verdict::Until;
use std::panic::Location;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};

/// Why a breaker holds the feature off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BreakerOff {
    /// Back on at this monotonic time; `None` = not by itself.
    pub(crate) until_ms: Option<u64>,
    /// `reset()` cannot bring it back.
    pub(crate) permanent: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct HoldBlock {
    pub(crate) by: &'static str,
    pub(crate) until: Until,
    pub(crate) deadline_ms: Option<u64>,
}

/// Everything that keeps a feature from being plainly `On`.
#[derive(Clone, Debug, Default)]
pub(crate) struct Blockers {
    pub(crate) breaker: Option<BreakerOff>,
    pub(crate) veto: bool,
    pub(crate) crash: bool,
    pub(crate) env_off: bool,
    pub(crate) req_unmet: bool,
    pub(crate) holds: Vec<HoldBlock>,
    /// The step on the feature's ladder (0 = none).
    pub(crate) reduced: u8,
    /// Paused by a budget above its hard limit, or by critical memory pressure.
    pub(crate) budget_pause: bool,
    /// Switched off by a budget above its hard limit (`AtHard::Off`).
    pub(crate) budget_off: bool,
    /// A watched thread of the feature stopped beating.
    pub(crate) stalled: bool,
}

impl Blockers {
    fn state(&self) -> State {
        if self.breaker.is_some()
            || self.veto
            || self.crash
            || self.env_off
            || self.req_unmet
            || self.budget_off
        {
            State::Off
        } else if !self.holds.is_empty() || self.budget_pause || self.stalled {
            State::Paused
        } else if self.reduced > 0 {
            State::Reduced(self.reduced)
        } else {
            State::On
        }
    }

    fn next_deadline(&self) -> u64 {
        let b = self.breaker.and_then(|b| b.until_ms);
        let h = self.holds.iter().filter_map(|h| h.deadline_ms).min();
        match (b, h) {
            (Some(a), Some(b)) => a.min(b),
            (a, b) => a.or(b).unwrap_or(0),
        }
    }
}

pub(crate) type Listener = Arc<dyn Fn(State) + Send + Sync>;

#[derive(Default)]
pub(crate) struct CellMut {
    pub(crate) b: Blockers,
    pub(crate) breaker: BreakerState,
    pub(crate) errors: u64,
    pub(crate) panics: u64,
    pub(crate) reason: Option<String>,
    pub(crate) listeners: Vec<Listener>,
    pub(crate) native_depth: u32,
    pub(crate) last_error_record_ms: u64,
    pub(crate) suppressed_errors: u64,
    /// The level of the feature's own budget.
    pub(crate) watch: Watch,
    /// A slow `on_change` listener was already reported.
    pub(crate) slow_reported: bool,
    /// The class from a `Require::known_good` matrix, when the feature has one.
    pub(crate) known: Option<Known>,
    /// The INFO record about an untested combination was written (cleared when the class changes).
    pub(crate) untested_announced: bool,
}

/// An `on_change` listener slower than this is reported by `doctor()` (debug builds only).
pub(crate) const SLOW_LISTENER_MS: u64 = 10;

/// What caused a change, and how to write it down.
pub(crate) struct Change {
    pub(crate) cause: &'static str,
    pub(crate) sentence: Option<String>,
    /// Level of the record when the feature goes off (default VETO).
    pub(crate) off_level: Level,
    /// No record (the cause already wrote one).
    pub(crate) quiet: bool,
}

impl Change {
    pub(crate) fn new(cause: &'static str, sentence: impl Into<Option<String>>) -> Self {
        Change {
            cause,
            sentence: sentence.into(),
            off_level: Level::Veto,
            quiet: false,
        }
    }

    pub(crate) fn info(mut self) -> Self {
        self.off_level = Level::Info;
        self
    }

    pub(crate) fn off_level(mut self, lvl: Level) -> Self {
        self.off_level = lvl;
        self
    }

    pub(crate) fn quiet(mut self) -> Self {
        self.quiet = true;
        self
    }
}

/// The shared part of a feature.
pub(crate) struct Cell {
    pub(crate) id: FeatureId,
    pub(crate) explain: Text,
    pub(crate) criticality: Criticality,
    pub(crate) breaker: Option<Breaker>,
    pub(crate) require: Option<Require>,
    pub(crate) budget: Option<Budget>,
    /// Names of the `Reduced(n)` steps (step `n` is `ladder[n - 1]`).
    pub(crate) ladder: &'static [&'static str],
    pub(crate) state: AtomicU16,
    pub(crate) wake_at: AtomicU64,
    pub(crate) reserved: AtomicU64,
    /// Every `run` keeps a crash-journal marker (a `Yellow` combination of `Require::known_good`).
    pub(crate) journal_runs: AtomicBool,
    pub(crate) m: Mutex<CellMut>,
    /// The guard the feature was registered with.
    pub(crate) guard: Weak<Inner>,
    /// Set once when a feature registered before the program started its guard is bound to it.
    pub(crate) bound: OnceLock<Weak<Inner>>,
    /// The feature belongs to a guard that does nothing (until it is bound).
    pub(crate) noop: AtomicBool,
    /// When it was registered (monotonic ms of its guard).
    pub(crate) registered_ms: AtomicU64,
    /// The program has looked at the feature (only tracked by `is_enabled` in debug builds).
    pub(crate) checked: AtomicBool,
    pub(crate) location: &'static Location<'static>,
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Like [`lock`], but gives up after `wait` and returns `None`. For the panic hook: it must never hang
/// on a lock that its own thread (the one that panicked) or a stuck thread holds.
pub(crate) fn lock_within<T>(m: &Mutex<T>, wait: std::time::Duration) -> Option<MutexGuard<'_, T>> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        match m.try_lock() {
            Ok(g) => return Some(g),
            Err(std::sync::TryLockError::Poisoned(p)) => return Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_micros(50));
            }
        }
    }
}

impl Cell {
    pub(crate) fn state(&self) -> State {
        State::decode(self.state.load(Relaxed))
    }

    pub(crate) fn is_essential(&self) -> bool {
        self.criticality == Criticality::Essential
    }

    /// The guard this feature belongs to now.
    pub(crate) fn inner(&self) -> Option<Arc<Inner>> {
        self.bound.get().unwrap_or(&self.guard).upgrade()
    }

    pub(crate) fn is_noop(&self) -> bool {
        self.noop.load(Ordering::Acquire)
    }

    pub(crate) fn mark_checked(&self) {
        if !self.checked.load(Relaxed) {
            self.checked.store(true, Relaxed);
        }
    }

    /// The name of ladder step `n`, when the feature has one.
    pub(crate) fn step_name(&self, n: u8) -> Option<&'static str> {
        (n > 0)
            .then(|| self.ladder.get(usize::from(n) - 1).copied())
            .flatten()
    }

    /// The state after releasing timed waits that are due (does not count as a check by the program).
    pub(crate) fn current(&self) -> State {
        if self.wake_at.load(Relaxed) != 0 {
            self.wake_if_due();
        }
        self.state()
    }

    fn now(&self) -> Option<(Arc<Inner>, u64)> {
        let g = self.inner()?;
        let now = g.sys.clock.mono_ms();
        Some((g, now))
    }

    /// Changes the blockers. When the state changes: stores it, writes one record (synchronously) and
    /// calls the listeners. Returns the new state when it changed.
    pub(crate) fn change(&self, f: impl FnOnce(&mut CellMut), how: Change) -> Option<State> {
        let (old, new, listeners) = {
            let mut m = lock(&self.m);
            let old = self.state();
            f(&mut m);
            let new = m.b.state();
            self.wake_at.store(m.b.next_deadline(), Relaxed);
            if new == old {
                // Same state: a changed requirement keeps its newest explanation; nothing is written.
                if new != State::On
                    && how.cause == "requirement"
                    && m.b.req_unmet
                    && let Some(s) = how.sentence
                {
                    m.reason = Some(s);
                }
                return None;
            }
            self.state.store(new.encode(), Relaxed);
            m.reason = if new == State::On {
                None
            } else {
                how.sentence.clone().or_else(|| m.reason.take())
            };
            (old, new, m.listeners.clone())
        };
        let g = self.inner();
        let text = || {
            let given = match new {
                State::On => None,
                _ => how.sentence.clone(),
            };
            given.unwrap_or_else(|| match new {
                State::On => format!("\"{}\" is on again.", self.id),
                _ => format!("\"{}\" is now {new}.", self.id),
            })
        };
        if !how.quiet
            && let Some(g) = &g
        {
            let (lvl, ev) = match new {
                State::Off => (how.off_level, "feature.off"),
                State::Paused => (Level::Hold, "feature.hold"),
                State::Reduced(_) => (Level::Warn, "feature.reduced"),
                State::On => (Level::Info, "feature.on"),
            };
            let msg = text();
            let mut rec = self.record(lvl, ev, msg);
            rec.d = Some(
                Value::object()
                    .with("cause", how.cause)
                    .with("from", old.to_string()),
            );
            g.record_sync(rec);
        }
        // Also as a `tracing` event, when the program has a subscriber (also for quiet changes,
        // whose record was written by the check that caused them).
        #[cfg(feature = "tracing")]
        if g.is_some() {
            let state = match new {
                State::Reduced(n) => self
                    .step_name(n)
                    .map_or_else(|| new.to_string(), |step| format!("Reduced({step})")),
                _ => new.to_string(),
            };
            crate::tracing::emit::state_change(
                new != State::On,
                self.id.0,
                &state,
                how.cause,
                &text(),
            );
        }
        for l in listeners {
            match &g {
                // Debug builds time every listener: a slow one blocks the thread that changed the state.
                Some(g) if cfg!(debug_assertions) => {
                    let t0 = g.sys.clock.mono_ms();
                    l(new);
                    let took = g.sys.clock.mono_ms().saturating_sub(t0);
                    if took >= SLOW_LISTENER_MS
                        && !std::mem::replace(&mut lock(&self.m).slow_reported, true)
                    {
                        g.finding(
                            crate::FindingLevel::Warn,
                            format!(
                                "The on_change callback of \"{}\" took {took} ms; it runs on the thread that changed the state, so it must return quickly.",
                                self.id
                            ),
                            Some("Move slow work out of on_change, for example by sending a message to your own thread."),
                        );
                    }
                }
                _ => l(new),
            }
        }
        Some(new)
    }

    pub(crate) fn record(&self, lvl: Level, ev: &str, msg: String) -> Record {
        let mut rec = Record::new(Category::FEATURE, lvl, ev, msg);
        rec.feat = Some(self.id.0.to_string());
        rec.scope = Some(self.id.0.to_string());
        rec
    }

    /// Releases blockers whose time is up. Returns whether the feature is enabled afterwards.
    #[cold]
    pub(crate) fn wake_if_due(&self) -> bool {
        let at = self.wake_at.load(Relaxed);
        if at != 0
            && let Some((_, now)) = self.now()
            && now >= at
        {
            self.change(
                |m| {
                    if m.b
                        .breaker
                        .and_then(|b| b.until_ms)
                        .is_some_and(|t| t <= now)
                    {
                        m.b.breaker = None;
                    }
                    m.b.holds.retain(|h| h.deadline_ms.is_none_or(|t| t > now));
                },
                Change::new("timer", None),
            );
        }
        self.state().is_enabled()
    }

    pub(crate) fn refused(&self) -> Refused {
        let state = self.state();
        let reason = lock(&self.m).reason.clone();
        let sentence = match (state, reason) {
            (_, Some(r)) => r,
            (State::Paused, None) => format!("\"{}\" is paused for a while.", self.id),
            _ => format!("\"{}\" is switched off.", self.id),
        };
        Refused {
            feature: self.id,
            sentence: sentence.into(),
        }
    }

    pub(crate) fn panicked(&self) -> Refused {
        Refused {
            feature: self.id,
            sentence: format!("\"{}\" stopped with an internal error, so it is switched off for the rest of this run.", self.id)
                .into(),
        }
    }

    /// A panic inside `run` was caught.
    pub(crate) fn on_panic(&self, message: String) {
        let Some((g, now)) = self.now() else { return };
        lock(&self.m).panics += 1;
        if self.is_essential() {
            let mut rec = self.record(
                Level::Warn,
                "feature.kept",
                format!(
                    "\"{}\" hit an internal error but stays on because the program needs it.",
                    self.id
                ),
            );
            rec.d = Some(
                Value::object()
                    .with("cause", "panic")
                    .with("message", message),
            );
            g.record_sync(rec);
            return;
        }
        let trip = self.breaker.map(|cfg| {
            let mut m = lock(&self.m);
            let mut cfg = cfg;
            cfg.trips_after = 1; // a panic always trips: shared state may be broken
            m.breaker.record_failure(&cfg, now)
        });
        let off = match trip.flatten() {
            Some(Trip::RetryAt(t)) => BreakerOff {
                until_ms: Some(t),
                permanent: false,
            },
            Some(Trip::Permanent) => BreakerOff {
                until_ms: None,
                permanent: true,
            },
            _ => BreakerOff {
                until_ms: None,
                permanent: false,
            },
        };
        let sentence = match off.until_ms {
            Some(t) => format!(
                "\"{}\" stopped with an internal error, so it is switched off for {} and will then be tried again.",
                self.id,
                human_ms(t.saturating_sub(now))
            ),
            None => self.panicked().sentence.into_owned(),
        };
        self.change(|m| m.b.breaker = Some(off), Change::new("panic", sentence));
        g.dispatch_internal(crate::Event::FeatureFailed(self.id));
    }

    /// An error was reported (by `try_run` or `fail`).
    pub(crate) fn on_error(&self, text: String) {
        let Some((g, now)) = self.now() else { return };
        let (trip, rec) = {
            let mut m = lock(&self.m);
            m.errors += 1;
            let trip = match self.breaker {
                Some(cfg) => m.breaker.record_failure(&cfg, now),
                None => None,
            };
            // At most one error record per second per feature; the rest are counted.
            let rec = if m.last_error_record_ms == 0
                || now.saturating_sub(m.last_error_record_ms) >= 1000
            {
                m.last_error_record_ms = now;
                let skipped = std::mem::take(&mut m.suppressed_errors);
                let mut rec = self.record(
                    Level::Warn,
                    "feature.error",
                    format!("\"{}\" reported an error: {text}", self.id),
                );
                let mut d = Value::object().with("errors", m.errors);
                if skipped > 0 {
                    d.insert("not_logged", skipped);
                }
                rec.d = Some(d);
                Some(rec)
            } else {
                m.suppressed_errors += 1;
                None
            };
            (trip, rec)
        };
        if let Some(rec) = rec {
            g.record_queued(rec);
        }
        if let Some(trip) = trip {
            let n = self.breaker.map_or(1, |b| b.trips_after);
            if self.is_essential() {
                let rec = self.record(
                    Level::Warn,
                    "feature.kept",
                    format!(
                        "\"{}\" failed {n} times but stays on because the program needs it.",
                        self.id
                    ),
                );
                g.record_sync(rec);
            } else {
                let times = if n == 1 {
                    "once".to_string()
                } else {
                    format!("{n} times")
                };
                let (off, sentence) = match trip {
                    Trip::RetryAt(t) => (
                        BreakerOff {
                            until_ms: Some(t),
                            permanent: false,
                        },
                        format!(
                            "\"{}\" failed {times}, so it is switched off for {} and will then be tried again.",
                            self.id,
                            human_ms(t.saturating_sub(now))
                        ),
                    ),
                    Trip::Manual => (
                        BreakerOff {
                            until_ms: None,
                            permanent: false,
                        },
                        format!(
                            "\"{}\" failed {times}, so it is switched off until it is reset.",
                            self.id
                        ),
                    ),
                    Trip::Permanent | Trip::Session => (
                        BreakerOff {
                            until_ms: None,
                            permanent: trip == Trip::Permanent,
                        },
                        format!(
                            "\"{}\" failed {times}, so it is switched off for the rest of this run.",
                            self.id
                        ),
                    ),
                };
                self.change(
                    |m| m.b.breaker = Some(off),
                    Change::new("breaker", sentence),
                );
            }
        }
        g.dispatch_internal(crate::Event::FeatureFailed(self.id));
    }
}

fn human_ms(ms: u64) -> String {
    let s = ms.div_ceil(1000);
    match s {
        0..=1 => "1 second".into(),
        2..=119 => format!("{s} seconds"),
        _ => format!("{} minutes", s.div_ceil(60)),
    }
}
