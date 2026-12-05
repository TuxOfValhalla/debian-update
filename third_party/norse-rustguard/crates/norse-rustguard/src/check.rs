//! Checks and guards.
//!
//! A [`Check`] looks at a [`Snapshot`] when an [`Event`] happens and returns a
//! [`Verdict`](crate::Verdict). The set of checks is closed when the guard is built: checks added with
//! [`GuardBuilder::guard`](crate::GuardBuilder::guard) may hold or veto; checks added with
//! [`GuardBuilder::check`](crate::GuardBuilder::check) only give notes (their holds and vetoes are
//! reported as notes, rule R3). Membership is decided by how a check was added, never by its name.

use crate::facts::Fact;
use crate::pressure::Pressure;
use crate::sampler::Sample;
use crate::state::{FeatureId, State};
use crate::verdict::Verdict;

/// What happened.
///
/// ```
/// use norse_rustguard::{Event, EventKind, Guard};
///
/// // An event of the program's own, for the checks that want EventKind::App.
/// let report = Guard::current().dispatch(Event::App("settings.changed"));
/// assert!(report.is_quiet());
/// assert_eq!(Event::App("settings.changed").kind(), EventKind::App);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The guard started.
    Startup,
    /// A periodic or manual tick ([`Guard::tick_now`](crate::Guard::tick_now)).
    Tick,
    /// A feature failed (an error or a panic).
    FeatureFailed(FeatureId),
    /// The computer's memory pressure changed to this level (sent by the sampler).
    Pressure(Pressure),
    /// An event of the program's own, sent with [`Guard::dispatch`](crate::Guard::dispatch).
    App(&'static str),
}

/// The kind of an [`Event`], without its data; checks subscribe to kinds.
///
/// ```
/// use norse_rustguard::{Check, Event, EventKind, Snapshot, Verdict};
///
/// struct OnlyOnPressure;
///
/// impl Check for OnlyOnPressure {
///     fn name(&self) -> &'static str {
///         "only-on-pressure"
///     }
///     fn on(&self) -> &'static [EventKind] {
///         &[EventKind::Pressure] // the default is Startup and Tick
///     }
///     fn assess(&self, event: &Event, _: &Snapshot) -> Verdict {
///         Verdict::note(format!("The memory pressure changed: {event:?}."))
///     }
/// }
/// # let _ = OnlyOnPressure.name();
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// [`Event::Startup`]
    Startup,
    /// [`Event::Tick`]
    Tick,
    /// [`Event::FeatureFailed`]
    FeatureFailed,
    /// [`Event::Pressure`]
    Pressure,
    /// [`Event::App`]
    App,
}

impl Event {
    /// The kind of this event.
    pub fn kind(&self) -> EventKind {
        match self {
            Event::Startup => EventKind::Startup,
            Event::Tick => EventKind::Tick,
            Event::FeatureFailed(_) => EventKind::FeatureFailed,
            Event::Pressure(_) => EventKind::Pressure,
            Event::App(_) => EventKind::App,
        }
    }
}

/// What a check can see: the facts, the state of every feature and the latest measurements.
///
/// ```
/// use norse_rustguard::{Check, Event, GuardBuilder, Snapshot, Verdict};
///
/// struct LowMemoryNote;
///
/// impl Check for LowMemoryNote {
///     fn name(&self) -> &'static str {
///         "low-memory"
///     }
///     fn assess(&self, _: &Event, snapshot: &Snapshot) -> Verdict {
///         match snapshot.sample().and_then(|s| s.mem_available_percent()) {
///             Some(free) if free < 10 => Verdict::note(format!("Only {free} % of memory is free.")),
///             _ => Verdict::Pass,
///         }
///     }
/// }
///
/// let _builder = GuardBuilder::new("demo").check(LowMemoryNote); // notes only
/// ```
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub(crate) facts: Vec<Fact>,
    pub(crate) features: Vec<(FeatureId, State)>,
    pub(crate) sample: Option<Sample>,
    pub(crate) pressure: Pressure,
}

impl Snapshot {
    /// The newest fact with this key.
    pub fn fact(&self, key: &str) -> Option<&Fact> {
        self.facts.iter().rev().find(|f| f.key == key)
    }

    /// All facts, oldest first.
    pub fn facts(&self) -> &[Fact] {
        &self.facts
    }

    /// The state of a feature, when it is registered.
    pub fn state(&self, id: &str) -> Option<State> {
        self.features
            .iter()
            .find(|(f, _)| f.0 == id)
            .map(|(_, s)| *s)
    }

    /// Every registered feature with its state.
    pub fn features(&self) -> &[(FeatureId, State)] {
        &self.features
    }

    /// The latest measurements, when the sampler has run.
    pub fn sample(&self) -> Option<&Sample> {
        self.sample.as_ref()
    }

    /// The computer's memory pressure as of the latest sample.
    pub fn pressure(&self) -> Pressure {
        self.pressure
    }
}

/// A check. It must be quick and must not block: it runs on the thread that caused the event. A panic
/// inside `assess` is caught and reported as a note (rule R5).
///
/// ```
/// use norse_rustguard::{Check, Event, EventKind, GuardBuilder, Scope, Snapshot, Verdict};
///
/// /// Switches direct capture off when the display server does not offer it.
/// struct CaptureCheck;
///
/// impl Check for CaptureCheck {
///     fn name(&self) -> &'static str {
///         "capture-check"
///     }
///     fn on(&self) -> &'static [EventKind] {
///         &[EventKind::App]
///     }
///     fn assess(&self, _: &Event, snapshot: &Snapshot) -> Verdict {
///         match snapshot.fact("wayland.screencopy") {
///             Some(f) if f.is_true() => Verdict::Pass,
///             _ => Verdict::veto(Scope::feature("capture.direct"), "Direct capture is not offered here."),
///         }
///     }
/// }
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-check");
/// let guard = GuardBuilder::new("demo")
///     .guard(CaptureCheck) // a guard may hold or veto; .check() would only give notes
/// #   .state_dir(&dir)
///     .start_detached();
/// let direct = guard.feature("capture.direct", "Takes screenshots directly").register();
/// let report = guard.dispatch(Event::App("display.changed"));
/// assert!(report.is_stopped("capture.direct"));
/// assert!(!direct.is_enabled());
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
pub trait Check: Send + Sync {
    /// A short, stable name (shown in records).
    fn name(&self) -> &'static str;

    /// The events this check wants. Default: start and ticks.
    fn on(&self) -> &'static [EventKind] {
        &[EventKind::Startup, EventKind::Tick]
    }

    /// Looks at the snapshot and gives a verdict.
    fn assess(&self, event: &Event, snapshot: &Snapshot) -> Verdict;
}

pub(crate) struct Entry {
    pub(crate) check: Box<dyn Check>,
    pub(crate) is_guard: bool,
}

/// The closed set of checks of one guard.
#[derive(Default)]
pub(crate) struct GuardSet {
    pub(crate) entries: Vec<Entry>,
}

impl GuardSet {
    pub(crate) fn add(&mut self, check: Box<dyn Check>, is_guard: bool) {
        self.entries.push(Entry { check, is_guard });
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
