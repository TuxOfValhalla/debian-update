//! Features: named parts of the program with a state, a one-sentence explanation and rules.

use crate::Text;
use crate::breaker::{Breaker, BreakerState};
use crate::budget::Budget;
use crate::cell::{Cell, CellMut, Change, lock};
use crate::error::{Failed, Refused};
use crate::facts::Require;
use crate::guard::Guard;
use crate::json::Value;
use crate::panic;
use crate::recorder::{Category, Level};
use crate::state::{Criticality, FeatureId, State};
use crate::verdict::Until;
use std::panic::{AssertUnwindSafe, Location, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};

/// A named part of the program. Cheap to clone; all clones share one state.
///
/// ```
/// use norse_rustguard::{GuardBuilder, State};
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-feature");
/// let guard = GuardBuilder::new("demo")
/// #   .state_dir(&dir)
///     .start_detached();
/// let sound = guard.feature("sound", "Plays a click when a screenshot is taken").register();
/// if sound.is_enabled() {
///     let _ = sound.run(|| { /* play the click */ });
/// }
/// let thumbs = guard.feature("thumbs", "Makes small previews").register();
/// assert!(thumbs.run(|| panic!("broken file")).is_err()); // caught and logged
/// assert_eq!(thumbs.state(), State::Off); // off for the rest of this run
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[derive(Clone)]
pub struct Feature {
    pub(crate) cell: Arc<Cell>,
}

impl std::fmt::Debug for Feature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Feature")
            .field("id", &self.cell.id)
            .field("state", &self.cell.state())
            .finish()
    }
}

enum Stop {
    Refused(Refused),
    Panicked(Refused),
}

impl Feature {
    /// The name.
    pub fn id(&self) -> FeatureId {
        self.cell.id
    }

    /// The one-sentence explanation.
    pub fn explain(&self) -> &str {
        &self.cell.explain
    }

    /// True when the feature may run (`On` or `Reduced`). One relaxed atomic load and no allocation
    /// while the feature is on; a timed wait that has run out is noticed here too.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        if cfg!(debug_assertions) {
            // Debug builds only: lets doctor() find features that are registered but never checked.
            self.cell.mark_checked();
        }
        let v = self.cell.state.load(Relaxed);
        if v == State::ON || v >= State::REDUCED_BASE {
            return true;
        }
        self.cell.wake_if_due()
    }

    /// The current state.
    pub fn state(&self) -> State {
        self.cell.mark_checked();
        self.cell.current()
    }

    /// The name of the current ladder step (see [`FeatureBuilder::ladder`]) while the feature is
    /// `Reduced`, for example `Some("no-blur")`.
    pub fn step_name(&self) -> Option<&'static str> {
        match self.cell.state() {
            State::Reduced(n) => self.cell.step_name(n),
            _ => None,
        }
    }

    /// Why the feature is not on, in one sentence (`None` when it is on).
    pub fn reason(&self) -> Option<String> {
        lock(&self.cell.m).reason.clone()
    }

    /// Runs `f` when the feature is enabled. A panic inside `f` is caught: the feature is switched off
    /// for the rest of this run (shared state may be broken) and `Err(Refused)` says so in one sentence.
    ///
    /// `f` need not be `UnwindSafe`; after a panic the feature stays off, which is what protects the
    /// program from state the panic left half-changed.
    pub fn run<R>(&self, f: impl FnOnce() -> R) -> Result<R, Refused> {
        match self.run_inner(f) {
            Ok(r) => Ok(r),
            Err(Stop::Refused(r) | Stop::Panicked(r)) => Err(r),
        }
    }

    /// Like [`run`](Self::run) for a closure that returns a `Result`. An `Err` is counted against the
    /// breaker (and logged, at most once a second), then returned in [`Failed::Error`].
    pub fn try_run<R, E: std::fmt::Display>(
        &self,
        f: impl FnOnce() -> Result<R, E>,
    ) -> Result<R, Failed<E>> {
        match self.run_inner(f) {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => {
                if !self.cell.is_noop() {
                    self.cell.on_error(e.to_string());
                }
                Err(Failed::Error(e))
            }
            Err(Stop::Refused(r)) => Err(Failed::Refused(r)),
            Err(Stop::Panicked(r)) => Err(Failed::Panicked(r)),
        }
    }

    fn run_inner<R>(&self, f: impl FnOnce() -> R) -> Result<R, Stop> {
        let c = &self.cell;
        if c.is_noop() {
            return Ok(f());
        }
        c.mark_checked();
        if !self.is_enabled() {
            return Err(Stop::Refused(c.refused()));
        }
        let _current = panic::Enter::new(c);
        let _native = (c.breaker.is_some_and(|b| b.remember_crashes)
            || c.journal_runs.load(Relaxed))
        .then(|| self.enter_native());
        match catch_unwind(AssertUnwindSafe(f)) {
            Ok(r) => Ok(r),
            Err(payload) => {
                c.on_panic(panic::payload_text(payload.as_ref()));
                Err(Stop::Panicked(c.panicked()))
            }
        }
    }

    /// Reports a failure that happened outside [`try_run`](Self::try_run); it counts against the breaker.
    pub fn fail(&self, err: &(dyn std::error::Error + 'static)) {
        if !self.cell.is_noop() {
            self.cell.on_error(err.to_string());
        }
    }

    /// Calls `f` with the new state after every change, on the thread that made the change. It must
    /// be quick and must not call back into this feature's `on_change`.
    ///
    /// Changes made by the sampler (budgets, ladder, stalled threads) arrive on RustGuard's sampler
    /// thread. Debug builds time every call, and `doctor()` reports one that takes 10 ms or more.
    pub fn on_change(&self, f: impl Fn(State) + Send + Sync + 'static) {
        // Kept also for a feature of a guard that does nothing yet: it may be bound to the real
        // guard when the program starts it.
        lock(&self.cell.m).listeners.push(Arc::new(f));
    }

    /// Brings the feature back after a breaker trip (unless the breaker says `Never`), a veto or a
    /// manual hold. Does not override the `RUSTGUARD` setting, a crash journal entry or an unmet
    /// requirement.
    pub fn reset(&self) {
        self.cell.change(
            |m| {
                if m.b.breaker.is_some_and(|b| !b.permanent) {
                    m.b.breaker = None;
                }
                m.breaker = BreakerState::default();
                m.b.veto = false;
                m.b.holds.retain(|h| h.until != Until::Manual);
            },
            Change::new("reset", None),
        );
    }

    /// Reserves `bytes` before a large allocation. Refused, with one sentence, when the feature is not
    /// enabled or the reservation would cross the feature's hard budget. The bytes count until the
    /// lease is dropped.
    pub fn reserve(&self, bytes: u64) -> Result<MemLease, Refused> {
        let c = &self.cell;
        c.mark_checked();
        if !self.is_enabled() {
            return Err(c.refused());
        }
        if let Some(g) = c.inner()
            && let Some(sentence) = g.refuse_process_reservation(c, bytes)
        {
            return Err(Refused {
                feature: c.id,
                sentence: sentence.into(),
            });
        }
        let budget = c.budget.filter(|b| b.resource == crate::Resource::Reserved);
        let hard = budget.map_or(u64::MAX, |b| b.hard);
        let mut cur = c.reserved.load(Relaxed);
        loop {
            let next = cur.saturating_add(bytes);
            if next > hard {
                let sentence = format!(
                    "\"{}\" needs more memory than its limit allows, so this step was skipped.",
                    c.id
                );
                if let Some(g) = c.inner() {
                    let mut rec = c.record(Level::Warn, "budget.hard", sentence.clone());
                    rec.cat = Category::MEMORY;
                    rec.d = Some(
                        Value::object()
                            .with("asked", bytes)
                            .with("reserved", cur)
                            .with("hard", hard),
                    );
                    g.record_queued(rec);
                }
                return Err(Refused {
                    feature: c.id,
                    sentence: sentence.into(),
                });
            }
            match c
                .reserved
                .compare_exchange_weak(cur, next, Relaxed, Relaxed)
            {
                Ok(_) => {
                    if let Some(b) = budget
                        && cur <= b.soft
                        && next > b.soft
                        && let Some(g) = c.inner()
                    {
                        let mut rec = c.record(
                            Level::Info,
                            "budget.soft",
                            format!("\"{}\" has reserved more memory than its soft limit.", c.id),
                        );
                        rec.cat = Category::MEMORY;
                        rec.d = Some(Value::object().with("reserved", next).with("soft", b.soft));
                        g.record_queued(rec);
                    }
                    return Ok(MemLease {
                        cell: Arc::clone(c),
                        bytes,
                    });
                }
                Err(now) => cur = now,
            }
        }
    }

    /// Bytes currently reserved by this feature.
    pub fn reserved(&self) -> u64 {
        self.cell.reserved.load(Relaxed)
    }

    /// Marks that the program is about to run native code for this feature (C libraries, drivers).
    /// While the returned scope lives, a marker file exists; if the process dies (segfault, abort,
    /// out-of-memory kill) the marker stays, and the next start switches the feature off with one
    /// sentence. Scopes may nest and may be held by several threads.
    #[must_use = "the marker is removed when the scope is dropped"]
    pub fn enter_native(&self) -> NativeScope {
        let c = &self.cell;
        c.mark_checked();
        let Some(g) = c.inner().filter(|_| !c.is_noop()) else {
            return NativeScope { cell: None };
        };
        let Some(journal) = &g.journal else {
            return NativeScope { cell: None };
        };
        let mut m = lock(&c.m);
        if m.native_depth == 0 {
            let _ = journal.mark(c.id.0, g.sys.clock.unix_ms());
        }
        m.native_depth += 1;
        NativeScope {
            cell: Some(Arc::clone(c)),
        }
    }

    /// For tests and tools: the guard this feature belongs to, when it still exists.
    pub fn guard(&self) -> Option<Guard> {
        self.cell.inner().map(Guard::from_inner)
    }
}

/// A memory reservation; the bytes are given back when it is dropped.
///
/// ```
/// use norse_rustguard::{Budget, GuardBuilder};
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-mem-lease");
/// let guard = GuardBuilder::new("demo")
/// #   .state_dir(&dir)
///     .start_detached();
/// let images = guard
///     .feature("images", "Keeps decoded pictures in memory")
///     .budget(Budget::reserved_mib(256, 512))
///     .register();
/// let lease = images.reserve(10 << 20)?; // before the allocation
/// let buffer = vec![0u8; lease.bytes() as usize];
/// assert_eq!(images.reserved(), 10 << 20);
/// drop((buffer, lease));
/// assert_eq!(images.reserved(), 0);
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use = "the reservation ends when the lease is dropped"]
pub struct MemLease {
    cell: Arc<Cell>,
    bytes: u64,
}

impl MemLease {
    /// The reserved bytes.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl std::fmt::Debug for MemLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemLease")
            .field("feature", &self.cell.id)
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl Drop for MemLease {
    fn drop(&mut self) {
        self.cell.reserved.fetch_sub(self.bytes, Relaxed);
    }
}

/// While this lives, the crash journal holds a marker for the feature (see [`Feature::enter_native`]).
///
/// ```
/// use norse_rustguard::GuardBuilder;
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-native-scope");
/// let guard = GuardBuilder::new("demo")
/// #   .state_dir(&dir)
///     .start_detached();
/// let decoder = guard.feature("decoder", "Decodes pictures with a C library").register();
/// {
///     let _native = decoder.enter_native(); // a marker in the crash journal while the C code runs
///     // decode_with_the_c_library(...);
/// } // the marker is gone: a crash after this point is not blamed on the decoder
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[derive(Debug)]
pub struct NativeScope {
    cell: Option<Arc<Cell>>,
}

impl std::fmt::Debug for Cell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cell").field("id", &self.id).finish()
    }
}

impl Drop for NativeScope {
    fn drop(&mut self) {
        let Some(c) = self.cell.take() else { return };
        let mut m = lock(&c.m);
        m.native_depth = m.native_depth.saturating_sub(1);
        if m.native_depth == 0
            && let Some(g) = c.inner()
            && let Some(j) = &g.journal
        {
            j.unmark(c.id.0);
        }
    }
}

/// Sets up a feature; finish with [`register`](Self::register).
///
/// ```
/// use norse_rustguard::{Breaker, Budget, GuardBuilder, State};
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-feature-builder");
/// let guard = GuardBuilder::new("demo")
/// #   .state_dir(&dir)
///     .start_detached();
/// let glass = guard
///     .feature("ui.glass", "Draws the frosted-glass effect")
///     .ladder(&["no-blur", "no-glass"])
///     .budget(Budget::reserved_mib(256, 512))
///     .breaker(Breaker::off_for_session())
///     .register();
/// assert_eq!(glass.state(), State::On);
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[must_use = "a feature exists only after register()"]
pub struct FeatureBuilder<'g> {
    pub(crate) guard: &'g Guard,
    pub(crate) id: &'static str,
    pub(crate) explain: Text,
    pub(crate) criticality: Criticality,
    pub(crate) breaker: Option<Breaker>,
    pub(crate) require: Option<Require>,
    pub(crate) budget: Option<Budget>,
    pub(crate) ladder: &'static [&'static str],
}

impl FeatureBuilder<'_> {
    /// The program needs this feature: it is never switched off automatically (problems are reported,
    /// and it may only be held for a while).
    pub fn essential(mut self) -> Self {
        self.criticality = Criticality::Essential;
        self
    }

    /// Sets the criticality.
    pub fn criticality(mut self, c: Criticality) -> Self {
        self.criticality = c;
        self
    }

    /// A requirement on facts; while it is not met the feature is off, with one sentence.
    pub fn requires(mut self, r: Require) -> Self {
        self.require = Some(match self.require.take() {
            Some(old) => old.and(r),
            None => r,
        });
        self
    }

    /// When failures switch the feature off and how it comes back.
    pub fn breaker(mut self, b: Breaker) -> Self {
        self.breaker = Some(b);
        self
    }

    /// A budget for this feature only. On [`Resource::Reserved`](crate::Resource::Reserved) it limits
    /// [`Feature::reserve`] of this feature; on a measured resource (memory, processor time, threads,
    /// open files, a custom value) it steps this feature down its ladder above the soft limit and
    /// pauses it above the hard limit. Setting one starts the sampler.
    pub fn budget(mut self, b: Budget) -> Self {
        self.budget = Some(b);
        self
    }

    /// Named steps of reduced quality or size, mildest first, for example
    /// `&["no-blur", "single-buffer"]`. Under memory (or other) pressure RustGuard moves the feature to
    /// `Reduced(1)`, then `Reduced(2)`, one step at a time, and back up when the pressure is gone. The
    /// program carries out each step: it reads [`Feature::state`] or [`Feature::step_name`], or
    /// listens with [`Feature::on_change`]. At most 255 steps are used.
    pub fn ladder(mut self, steps: &'static [&'static str]) -> Self {
        self.ladder = &steps[..steps.len().min(255)];
        self
    }

    /// Registers the feature. Registering the same name twice returns the first feature (and
    /// `doctor()` reports it with the place of the second call).
    #[track_caller]
    pub fn register(self) -> Feature {
        let location = Location::caller();
        let g = self.guard;
        let cell = Cell {
            id: FeatureId(self.id),
            explain: self.explain,
            criticality: self.criticality,
            breaker: self.breaker,
            require: self.require,
            budget: self.budget,
            ladder: self.ladder,
            state: AtomicU16::new(State::ON),
            wake_at: AtomicU64::new(0),
            reserved: AtomicU64::new(0),
            journal_runs: AtomicBool::new(false),
            m: Mutex::new(CellMut::default()),
            guard: Arc::downgrade(&g.inner),
            bound: OnceLock::new(),
            noop: AtomicBool::new(g.inner.is_noop()),
            registered_ms: AtomicU64::new(g.inner.sys.clock.mono_ms()),
            checked: AtomicBool::new(false),
            location,
        };
        g.inner.register(cell)
    }
}
