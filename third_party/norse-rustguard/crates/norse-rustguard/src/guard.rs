//! The guard: one per program, owns the recorder, the crash journal, the checks and the features.
//! The builder and the profiles are in `builder.rs`.

use crate::Text;
use crate::builder::Profile;
use crate::cell::{Cell, Change, HoldBlock, lock};
use crate::check::{Event, GuardSet, Snapshot};
use crate::doctor::{Finding, FindingLevel};
use crate::engine::{Engine, ResConfig};
use crate::env::Overrides;
use crate::facts::{Cx, Fact, Known, Source, Why};
use crate::feature::{Feature, FeatureBuilder};
use crate::journal::{Crash, Journal, slot_id};
use crate::json::Value;
use crate::recorder::writer::Writer;
use crate::recorder::{Category, Level, Record};
use crate::state::{Criticality, State};
use crate::sys::Sys;
use crate::verdict::{EventReport, Hold, Scope, Until, Verdict, Veto};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

/// How a guard is attached to the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// The process default ([`Guard::current`] returns it); may own the panic hook.
    Default,
    /// A separate guard: no process default, no panic hook.
    Detached,
    /// Does nothing: every feature is on and nothing is written.
    NoOp,
}

#[derive(Default)]
pub(crate) struct Active {
    pub(crate) holds: Vec<(&'static str, Hold)>,
    vetoes: Vec<(&'static str, Veto)>,
}

pub(crate) struct Inner {
    pub(crate) app: String,
    pub(crate) version: String,
    pub(crate) profile: Profile,
    pub(crate) mode: Mode,
    pub(crate) noop_reason: &'static str,
    pub(crate) sys: Sys,
    pub(crate) state_dir: Option<PathBuf>,
    pub(crate) writer: Option<Writer>,
    pub(crate) journal: Option<Journal>,
    pub(crate) checks: GuardSet,
    pub(crate) features: Mutex<Vec<Arc<Cell>>>,
    pub(crate) facts: Mutex<Vec<Fact>>,
    pub(crate) findings: Mutex<Vec<Finding>>,
    /// The program's own findings, by key (`Guard::set_finding`, fedora-update V-7).
    pub(crate) app_findings: Mutex<Vec<(&'static str, Finding)>>,
    pub(crate) overrides: Overrides,
    pub(crate) crashed: Mutex<Vec<Crash>>,
    pub(crate) active: Mutex<Active>,
    pub(crate) owns_panic_hook: bool,
    /// [`GuardBuilder::as_application`](crate::GuardBuilder::as_application) was called.
    pub(crate) as_application: bool,
    /// [`GuardBuilder::allow_untested`](crate::GuardBuilder::allow_untested): `Unknown` runs as `Yellow`.
    pub(crate) allow_untested: bool,
    /// This guard, for starting the sampler thread.
    pub(crate) me: Weak<Inner>,
    pub(crate) res: ResConfig,
    pub(crate) engine: Mutex<Engine>,
    /// Some budget (or hold) needs measurements: every tick samples.
    pub(crate) sampling: AtomicBool,
    pub(crate) sampler_thread: AtomicBool,
    pub(crate) beats: Mutex<Vec<crate::thread::Watched>>,
    /// Only the guard of [`Guard::current`] before a program started one: what libraries registered
    /// and logged, waiting to be bound to the real guard.
    pub(crate) pending: Option<Mutex<Pending>>,
}

/// Features and records a library gave [`Guard::current`] before the program started its guard.
#[derive(Default)]
pub(crate) struct Pending {
    cells: Vec<Arc<Cell>>,
    /// Each record with "write it synchronously".
    records: Vec<(Record, bool)>,
    dropped: u64,
}

#[cfg(all(test, rustguard_repo_tests))]
impl Inner {
    /// Features and records waiting for the program's guard.
    pub(crate) fn pending_counts(&self) -> (usize, usize) {
        self.pending.as_ref().map_or((0, 0), |p| {
            let p = lock(p);
            (p.cells.len(), p.records.len())
        })
    }
}

/// At most this many records are kept for a guard that is not started yet.
const PENDING_RECORDS: usize = 64;

pub(crate) static DEFAULT: OnceLock<Guard> = OnceLock::new();
static NOOP: OnceLock<Guard> = OnceLock::new();
pub(crate) static CLAIMED: AtomicBool = AtomicBool::new(false);

/// The process default guard, when one was started.
pub(crate) fn default_inner() -> Option<Arc<Inner>> {
    DEFAULT.get().map(|g| Arc::clone(&g.inner))
}

impl Inner {
    pub(crate) fn noop(
        me: Weak<Inner>,
        app: String,
        version: String,
        reason: &'static str,
        overrides: Overrides,
    ) -> Self {
        Inner {
            app,
            version,
            profile: Profile::default(),
            mode: Mode::NoOp,
            noop_reason: reason,
            sys: Sys::real(),
            state_dir: None,
            writer: None,
            journal: None,
            checks: GuardSet::default(),
            features: Mutex::new(Vec::new()),
            facts: Mutex::new(Vec::new()),
            findings: Mutex::new(Vec::new()),
            app_findings: Mutex::new(Vec::new()),
            overrides,
            crashed: Mutex::new(Vec::new()),
            active: Mutex::new(Active::default()),
            owns_panic_hook: false,
            as_application: false,
            allow_untested: false,
            me,
            res: ResConfig::default(),
            engine: Mutex::new(Engine::default()),
            sampling: AtomicBool::new(false),
            sampler_thread: AtomicBool::new(false),
            beats: Mutex::new(Vec::new()),
            pending: None,
        }
    }

    pub(crate) fn is_noop(&self) -> bool {
        self.mode == Mode::NoOp
    }

    /// Writes now (state changes, holds, vetoes, panics).
    pub(crate) fn record_sync(&self, rec: Record) {
        if let Some(w) = &self.writer {
            w.write_sync(rec);
        }
    }

    /// Writes a panic record now, from the panic hook: never waits for a lock longer than
    /// [`PANIC_LOCK_WAIT`](crate::recorder::writer::PANIC_LOCK_WAIT) (see `Writer::write_from_panic_hook`).
    pub(crate) fn record_panic(&self, rec: Record) {
        if let Some(w) = &self.writer {
            w.write_from_panic_hook(rec);
        }
    }

    /// Writes several records now, in their order, in one write.
    pub(crate) fn record_sync_all(&self, recs: Vec<Record>) {
        if let Some(w) = &self.writer {
            w.write_sync_all(recs);
        }
    }

    /// Queues the record (never blocks).
    pub(crate) fn record_queued(&self, rec: Record) {
        if let Some(w) = &self.writer {
            w.enqueue(rec);
        }
    }

    pub(crate) fn finding(
        &self,
        level: FindingLevel,
        sentence: impl Into<Text>,
        fix: Option<&'static str>,
    ) {
        lock(&self.findings).push(Finding {
            level,
            sentence: sentence.into(),
            fix: fix.map(Text::from),
        });
    }

    fn snapshot(&self) -> Snapshot {
        let (sample, pressure) = {
            let e = lock(&self.engine);
            (e.last, e.pressure)
        };
        Snapshot {
            facts: lock(&self.facts).clone(),
            features: lock(&self.features)
                .iter()
                .map(|c| (c.id, c.state()))
                .collect(),
            sample,
            pressure,
        }
    }

    /// One round of housekeeping (see [`Guard::tick_now`]); the sampler thread calls it every period.
    pub(crate) fn tick(&self) -> EventReport {
        for c in self.cells() {
            let _ = c.current();
        }
        if self.sampling.load(Ordering::SeqCst) {
            self.sample_tick();
        }
        self.check_stalls();
        let report = self.dispatch_internal(Event::Tick);
        if let Some(w) = &self.writer {
            w.maintain_once();
        }
        report
    }

    /// A copy of the feature list, so no lock is held while features change (listeners may call back).
    pub(crate) fn cells(&self) -> Vec<Arc<Cell>> {
        lock(&self.features).clone()
    }

    fn cells_in(&self, scope: &Scope) -> Vec<Arc<Cell>> {
        lock(&self.features)
            .iter()
            .filter(|c| scope.matches(c.id.0))
            .cloned()
            .collect()
    }

    /// Registers a feature and applies everything already known about it.
    pub(crate) fn register(self: &Arc<Self>, mut cell: Cell) -> Feature {
        if let Some(p) = &self.pending {
            let mut p = lock(p);
            if let Some(d) = default_inner() {
                // The program has started its guard since this handle was taken: register there.
                drop(p);
                cell.guard = Arc::downgrade(&d);
                cell.noop = AtomicBool::new(false);
                cell.registered_ms = d.sys.clock.mono_ms().into();
                return d.register(cell);
            }
            if let Some(e) = p.cells.iter().find(|c| c.id == cell.id) {
                return Feature {
                    cell: Arc::clone(e),
                };
            }
            let cell = Arc::new(cell);
            p.cells.push(Arc::clone(&cell));
            return Feature { cell };
        }
        if self.is_noop() {
            return Feature {
                cell: Arc::new(cell),
            };
        }
        self.adopt(Arc::new(cell))
    }

    /// Adds a feature to this guard and applies everything already known about it.
    fn adopt(self: &Arc<Self>, cell: Arc<Cell>) -> Feature {
        let cell = {
            let mut all = lock(&self.features);
            if let Some(existing) = all.iter().find(|c| c.id == cell.id).cloned() {
                drop(all);
                let (first, again) = (existing.location, cell.location);
                self.finding(
                    FindingLevel::Warn,
                    format!(
                        "The feature \"{}\" is registered twice ({}:{} and {}:{}); the second call returns the first feature.",
                        cell.id,
                        first.file(),
                        first.line(),
                        again.file(),
                        again.line()
                    ),
                    Some("Register each feature once and pass the Feature around."),
                );
                return Feature { cell: existing };
            }
            all.push(Arc::clone(&cell));
            cell
        };
        if cell
            .budget
            .is_some_and(|b| b.resource != crate::Resource::Reserved)
        {
            self.enable_sampling();
        }
        if cell.is_essential() && cell.breaker.is_some() {
            self.finding(
                FindingLevel::Info,
                format!("\"{}\" is essential, so its breaker only reports failures and never switches it off.", cell.id),
                None,
            );
        }
        // 1. The RUSTGUARD setting.
        if self.overrides.switches_off(cell.id.0) {
            cell.change(
                |m| m.b.env_off = true,
                Change::new(
                    "override",
                    format!("\"{}\" is switched off by the RUSTGUARD setting.", cell.id),
                )
                .info(),
            );
        }
        // 2. The crash journal.
        let crashed = {
            let mut c = lock(&self.crashed);
            c.iter()
                .position(|x| x.feature == slot_id(cell.id.0))
                .map(|i| c.remove(i))
        };
        if crashed.is_some() {
            if cell.is_essential() {
                let rec = cell.record(
                    Level::Warn,
                    "feature.kept",
                    format!("\"{}\" stopped the program last time but stays on because the program needs it.", cell.id),
                );
                self.record_sync(rec);
            } else {
                cell.change(
                    |m| m.b.crash = true,
                    Change::new(
                        "crash-journal",
                        format!("\"{}\" stopped the program last time, so it is switched off for this run.", cell.id),
                    ),
                );
            }
        }
        // 3. Requirements.
        self.evaluate_requirement(&cell);
        // 4. Holds and vetoes that guards gave before the feature existed.
        let (holds, vetoes) = {
            let a = lock(&self.active);
            (a.holds.clone(), a.vetoes.clone())
        };
        for (by, h) in holds
            .iter()
            .filter(|(_, h)| h.scope.iter().any(|s| s.matches(cell.id.0)))
        {
            self.apply_hold(&cell, by, h, false);
        }
        for (_, v) in vetoes.iter().filter(|(_, v)| v.scope.matches(cell.id.0)) {
            self.apply_veto(&cell, v, false);
        }
        Feature { cell }
    }

    fn evaluate_requirement(&self, cell: &Arc<Cell>) {
        let Some(req) = &cell.require else { return };
        let facts = lock(&self.facts).clone();
        let cx = Cx {
            facts: &facts,
            allow_untested: self.allow_untested,
            crashed: lock(&cell.m).b.crash,
        };
        let mut known = None;
        let result = req.assess(&cx, &mut known);
        // The class of a `known_good` requirement: an untested combination runs with the crash journal.
        let untested = known.as_ref().is_some_and(Known::untested);
        cell.journal_runs
            .store(untested, std::sync::atomic::Ordering::Relaxed);
        let announced = {
            let mut m = lock(&cell.m);
            if !untested {
                m.untested_announced = false;
            }
            m.known = known.clone();
            m.untested_announced
        };
        match result {
            Ok(()) => {
                cell.change(|m| m.b.req_unmet = false, Change::new("requirement", None));
            }
            Err(why) => {
                let sentence = match why {
                    Why::Sentence(s) => s,
                    Why::Words(w) => format!("\"{}\" is switched off because {w}.", cell.id),
                };
                cell.change(
                    |m| m.b.req_unmet = true,
                    Change::new("requirement", sentence).info(),
                );
            }
        }
        // Once per change into an untested combination, while it runs: one INFO record.
        if let Some(k) = known.filter(|k| k.untested() && !k.demoted && !announced)
            && cell.state().is_enabled()
        {
            lock(&cell.m).untested_announced = true;
            let msg = if k.allowed {
                format!(
                    "\"{}\" has not been tested on this system and runs because the program allows it; if it crashes, it starts switched off next time.",
                    cell.id
                )
            } else {
                format!(
                    "\"{}\" has not been tested on this system; it runs, and if it crashes, it starts switched off next time.",
                    cell.id
                )
            };
            let mut rec = cell.record(Level::Info, "feature.untested", msg);
            let mut d = Value::object()
                .with("class", k.c.class.as_str())
                .with("why", k.c.why.as_str());
            if let Some(row) = k.c.row {
                d.insert("row", row as u64);
            }
            if k.allowed {
                d.insert("allowed", true);
            }
            rec.d = Some(d);
            self.record_queued(rec);
        }
    }

    fn apply_hold(&self, cell: &Arc<Cell>, by: &'static str, h: &Hold, quiet: bool) {
        if cell.is_essential() && h.until == Until::Restart {
            return; // an essential feature is only held for a while
        }
        if matches!(h.until, Until::PressureBelow(_)) {
            self.enable_sampling();
        }
        let now = self.sys.clock.mono_ms();
        let deadline = match h.until {
            Until::Duration(d) => {
                Some(now.saturating_add(u64::try_from(d.as_millis()).unwrap_or(u64::MAX)))
            }
            _ => None,
        };
        let mut how = Change::new("hold", h.text());
        if quiet {
            how = how.quiet();
        }
        cell.change(
            |m| {
                m.b.holds.retain(|x| x.by != by);
                m.b.holds.push(HoldBlock {
                    by,
                    until: h.until,
                    deadline_ms: deadline,
                });
            },
            how,
        );
    }

    fn apply_veto(&self, cell: &Arc<Cell>, v: &Veto, quiet: bool) {
        if cell.is_essential() {
            let rec = cell.record(
                Level::Warn,
                "feature.kept",
                format!(
                    "{} \"{}\" stays on because the program needs it.",
                    v.msg, cell.id
                ),
            );
            self.record_sync(rec);
            return;
        }
        let mut how = Change::new("veto", v.msg.to_string());
        if quiet {
            how = how.quiet();
        }
        cell.change(|m| m.b.veto = true, how);
    }

    /// Runs every check that wants this event and applies the guard verdicts.
    pub(crate) fn dispatch_internal(&self, event: Event) -> EventReport {
        let mut report = EventReport::default();
        if self.checks.is_empty() || self.is_noop() {
            return report;
        }
        let snap = self.snapshot();
        for entry in self
            .checks
            .entries
            .iter()
            .filter(|e| e.check.on().contains(&event.kind()))
        {
            let name = entry.check.name();
            let verdict = catch_unwind(AssertUnwindSafe(|| entry.check.assess(&event, &snap)))
                .unwrap_or_else(|_| {
                    Verdict::note(format!("The check {name} stopped with an internal error."))
                })
                .from_source(entry.is_guard);
            self.apply_verdict(name, entry.is_guard, &verdict);
            report.verdicts.push((name, verdict));
        }
        report
    }

    fn apply_verdict(&self, name: &'static str, is_guard: bool, verdict: &Verdict) {
        // A guard that no longer holds releases its holds that last until the check passes.
        if is_guard && !matches!(verdict, Verdict::Hold(_)) {
            let had = {
                let mut a = lock(&self.active);
                let before = a.holds.len();
                a.holds
                    .retain(|(by, h)| !(*by == name && h.until == Until::CheckPasses));
                before != a.holds.len()
            };
            if had {
                for c in self.cells() {
                    c.change(
                        |m| {
                            m.b.holds
                                .retain(|h| !(h.by == name && h.until == Until::CheckPasses))
                        },
                        Change::new("hold-released", None),
                    );
                }
            }
        }
        match verdict {
            Verdict::Pass => {}
            Verdict::Note(msg) => {
                let mut rec =
                    Record::new(Category::SYSTEM, Level::Info, "check.note", msg.to_string());
                rec.d = Some(Value::object().with("check", name));
                self.record_queued(rec);
            }
            Verdict::Hold(h) => {
                let is_new = {
                    let mut a = lock(&self.active);
                    let same = a.holds.iter().any(|(by, x)| *by == name && x == h);
                    a.holds.retain(|(by, _)| *by != name);
                    a.holds.push((name, h.clone()));
                    !same
                };
                if is_new {
                    let scopes: Vec<&str> = h.scope.iter().map(Scope::as_str).collect();
                    let mut rec =
                        Record::new(Category::FEATURE, Level::Hold, "check.hold", h.text());
                    rec.scope = Some(scopes.join(", "));
                    let mut d = Value::object().with("check", name);
                    if let Until::Duration(t) = h.until {
                        d.insert("seconds", t.as_secs());
                    }
                    rec.d = Some(d);
                    self.record_sync(rec);
                }
                for s in &h.scope {
                    for c in self.cells_in(s) {
                        self.apply_hold(&c, name, h, true);
                    }
                }
            }
            Verdict::Veto(v) => {
                let is_new = {
                    let mut a = lock(&self.active);
                    let same = a.vetoes.iter().any(|(by, x)| *by == name && x == v);
                    if !same {
                        a.vetoes.push((name, v.clone()));
                    }
                    !same
                };
                if is_new {
                    let mut rec = Record::new(
                        Category::FEATURE,
                        Level::Veto,
                        "check.veto",
                        v.msg.to_string(),
                    );
                    rec.scope = Some(v.scope.as_str().to_string());
                    rec.d = Some(Value::object().with("check", name));
                    self.record_sync(rec);
                }
                for c in self.cells_in(&v.scope) {
                    self.apply_veto(&c, v, true);
                }
            }
        }
    }
}

/// Makes `inner` the process default (the caller won [`CLAIMED`], so this is the only one).
///
/// Records a library gave [`Guard::current`] before the start are written first: synchronously, in
/// their order and in one write, while the waiting list is locked. A record written after the start
/// (through the new default, or through an old [`Guard::current`] handle, which takes the same lock)
/// therefore never lands in the file before them, even when it is an important record that is written
/// at once while ordinary ones wait in the queue.
pub(crate) fn publish_default(inner: &Arc<Inner>) {
    let pending = NOOP.get().and_then(|n| n.inner.pending.as_ref());
    let mut held = pending.map(lock);
    if let Some(p) = held.as_mut() {
        let records = std::mem::take(&mut p.records);
        inner.record_sync_all(records.into_iter().map(|(r, _)| r).collect());
    }
    let _ = DEFAULT.set(Guard {
        inner: Arc::clone(inner),
        flush_on_drop: false,
    });
    drop(held);
}

/// Binds what libraries gave [`Guard::current`] before the program started its guard to `default`
/// (the features and facts; the records were written by [`publish_default`]).
pub(crate) fn bind_pending(default: &Arc<Inner>) {
    let Some(noop) = NOOP.get() else { return };
    let Some(p) = &noop.inner.pending else { return };
    let (cells, records, dropped) = {
        let mut p = lock(p);
        (
            std::mem::take(&mut p.cells),
            std::mem::take(&mut p.records),
            std::mem::take(&mut p.dropped),
        )
    };
    {
        let early = lock(&noop.inner.facts).clone();
        let mut facts = lock(&default.facts);
        for f in early {
            if !facts.iter().any(|x| x.key == f.key) {
                facts.push(f);
            }
        }
    }
    let now = default.sys.clock.mono_ms();
    for c in cells {
        let _ = c.bound.set(Arc::downgrade(default));
        c.registered_ms.store(now, Ordering::Relaxed);
        c.noop.store(false, Ordering::Release);
        let _ = default.adopt(c);
    }
    // Only records that arrived while `publish_default` ran (the waiting guard was made in that moment).
    default.record_sync_all(records.into_iter().map(|(r, _)| r).collect());
    if dropped > 0 {
        let mut rec = Record::new(
            Category::SYSTEM,
            Level::Warn,
            "recorder.dropped",
            format!("{dropped} log records written before the guard started were left out."),
        );
        rec.d = Some(Value::object().with("dropped", dropped));
        default.record_queued(rec);
    }
}

/// The guard of a program. Cheap to clone; clones share everything.
///
/// The guard returned by `start()` (and `init!()`) writes out queued records when it is dropped, so
/// keep it alive in `main` with `let _guard = ...`. Important records never wait for that.
///
/// ```
/// use norse_rustguard::GuardBuilder;
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-guard");
/// // In main() this is usually `let guard = norse_rustguard::init!();`.
/// let guard = GuardBuilder::new("demo")
/// #   .state_dir(&dir)
///     .start_detached();
/// let sound = guard.feature("sound", "Plays a click").register();
/// guard.note("app.started", "The program started.");
/// assert!(sound.is_enabled());
/// println!("{}", guard.describe());
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
///
/// A library never starts a guard; it uses the program's:
///
/// ```
/// let guard = norse_rustguard::Guard::current(); // does nothing when the program started none
/// let cache = guard.feature("thumbs.cache", "Keeps recent thumbnails in memory").register();
/// assert!(cache.is_enabled());
/// ```
#[must_use = "keep the guard alive (let _guard = ...) so queued records are written at the end"]
pub struct Guard {
    pub(crate) inner: Arc<Inner>,
    pub(crate) flush_on_drop: bool,
}

impl Clone for Guard {
    fn clone(&self) -> Self {
        Guard {
            inner: Arc::clone(&self.inner),
            flush_on_drop: false,
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if self.flush_on_drop {
            self.flush();
        }
    }
}

impl std::fmt::Debug for Guard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guard")
            .field("app", &self.inner.app)
            .field("mode", &self.inner.mode)
            .finish()
    }
}

impl Guard {
    pub(crate) fn from_inner(inner: Arc<Inner>) -> Guard {
        Guard {
            inner,
            flush_on_drop: false,
        }
    }

    /// The process default guard, or a guard that does nothing (every feature on, nothing written)
    /// when the program did not start one. Libraries use this; they never start a guard themselves.
    pub fn current() -> Guard {
        if let Some(g) = DEFAULT.get() {
            return g.clone();
        }
        NOOP.get_or_init(|| Guard {
            inner: Arc::new_cyclic(|me| Inner {
                pending: Some(Mutex::new(Pending::default())),
                ..Inner::noop(
                    me.clone(),
                    String::new(),
                    String::new(),
                    "no guard was started",
                    Overrides::default(),
                )
            }),
            flush_on_drop: false,
        })
        .clone()
    }

    /// Starts describing a feature. The explanation is one sentence a user understands, for example
    /// `"Plays a click when a screenshot is taken"`.
    pub fn feature(&self, id: &'static str, explain: impl Into<Text>) -> FeatureBuilder<'_> {
        FeatureBuilder {
            guard: self,
            id,
            explain: explain.into(),
            criticality: Criticality::Optional,
            breaker: None,
            require: None,
            budget: None,
            ladder: &[],
        }
    }

    /// The default guard when this handle is the waiting [`Guard::current`] and the program has
    /// started its guard since.
    fn started(&self) -> Option<Arc<Inner>> {
        self.inner.pending.as_ref().and_then(|_| default_inner())
    }

    /// Sets a fact (replacing an older value of the same key) and re-checks every requirement.
    pub fn fact(&self, key: &'static str, value: impl Into<Text>, source: Source) {
        if let Some(d) = self.started() {
            return Guard::from_inner(d).fact(key, value, source);
        }
        if self.inner.is_noop() {
            if self.inner.pending.is_some() {
                // Kept until the program starts its guard.
                let mut facts = lock(&self.inner.facts);
                facts.retain(|f| f.key != key);
                facts.push(Fact {
                    key,
                    value: value.into(),
                    source,
                });
            }
            return;
        }
        {
            let mut facts = lock(&self.inner.facts);
            facts.retain(|f| f.key != key);
            facts.push(Fact {
                key,
                value: value.into(),
                source,
            });
        }
        let cells = lock(&self.inner.features).clone();
        for c in cells.iter().filter(|c| c.require.is_some()) {
            self.inner.evaluate_requirement(c);
        }
    }

    /// Sets several facts at once (each replaces an older value of the same key) and re-checks every
    /// requirement once, after the last one. Use it for the facts of a probe, so a feature does not go
    /// off and on again while they arrive one by one.
    ///
    /// ```
    /// use norse_rustguard::{Fact, Require, Source, GuardBuilder, testkit::FakeSystem};
    ///
    /// let fake = FakeSystem::new();
    /// let guard = GuardBuilder::new("demo").testkit(&fake).start_detached();
    /// let overlay = guard
    ///     .feature("overlay", "Draws the selection on top of every window")
    ///     .requires(Require::fact("wayland.zwlr_layer_shell_v1").and(Require::fact("wayland.wl_shm")))
    ///     .register();
    /// guard.add_facts([
    ///     Fact { key: "wayland.zwlr_layer_shell_v1", value: "5".into(), source: Source::Registry },
    ///     Fact { key: "wayland.wl_shm", value: "2".into(), source: Source::Registry },
    /// ]);
    /// assert!(overlay.is_enabled());
    /// assert_eq!(fake.records().iter().filter(|r| r.ev == "feature.on").count(), 1); // once, not per fact
    /// ```
    pub fn add_facts(&self, facts: impl IntoIterator<Item = Fact>) {
        if let Some(d) = self.started() {
            return Guard::from_inner(d).add_facts(facts);
        }
        if self.inner.is_noop() && self.inner.pending.is_none() {
            return;
        }
        {
            let mut all = lock(&self.inner.facts);
            for f in facts {
                all.retain(|x| x.key != f.key);
                all.push(f);
            }
        }
        if self.inner.is_noop() {
            return; // kept until the program starts its guard
        }
        let cells = lock(&self.inner.features).clone();
        for c in cells.iter().filter(|c| c.require.is_some()) {
            self.inner.evaluate_requirement(c);
        }
    }

    /// Sets a finding of the program's own (fedora-update V-7): something about the system the program
    /// runs on that is wrong, in one sentence with an optional fix. It is shown by [`Guard::doctor`]
    /// (and so by `--rustguard-doctor` and in the bug report) after RustGuard's own findings. `key`
    /// names it: setting the same key again replaces it, [`Guard::clear_finding`] removes it. Nothing
    /// is logged.
    ///
    /// ```
    /// use norse_rustguard::{FindingLevel, GuardBuilder, testkit::FakeSystem};
    ///
    /// let fake = FakeSystem::new();
    /// let guard = GuardBuilder::new("demo").testkit(&fake).start_detached();
    /// guard.set_finding("boot", FindingLevel::Warn, "/boot is read-only.", Some("Mount it read-write."));
    /// guard.set_finding("boot", FindingLevel::Warn, "/boot is full.", None);
    /// let found: Vec<String> = guard.doctor().iter().map(|f| f.to_string()).collect();
    /// assert!(found.contains(&"warning: /boot is full.".to_string()));
    /// assert!(!found.iter().any(|f| f.contains("read-only")));
    /// guard.clear_finding("boot");
    /// assert!(!guard.doctor().iter().any(|f| f.sentence.contains("/boot")));
    /// ```
    pub fn set_finding(
        &self,
        key: &'static str,
        level: FindingLevel,
        sentence: impl Into<Text>,
        fix: Option<&'static str>,
    ) {
        if let Some(d) = self.started() {
            return Guard::from_inner(d).set_finding(key, level, sentence, fix);
        }
        if self.inner.is_noop() {
            return;
        }
        let mut all = lock(&self.inner.app_findings);
        all.retain(|(k, _)| *k != key);
        all.push((
            key,
            Finding {
                level,
                sentence: sentence.into(),
                fix: fix.map(Text::from),
            },
        ));
    }

    /// Removes the program's own finding `key` ([`Guard::set_finding`]); nothing when there is none.
    pub fn clear_finding(&self, key: &'static str) {
        if let Some(d) = self.started() {
            return Guard::from_inner(d).clear_finding(key);
        }
        lock(&self.inner.app_findings).retain(|(k, _)| *k != key);
    }

    /// Every fact, oldest first, with its source (for a command-line tool, a report or a test).
    ///
    /// ```
    /// use norse_rustguard::{GuardBuilder, Source, testkit::FakeSystem};
    ///
    /// let fake = FakeSystem::new();
    /// let guard = GuardBuilder::new("demo").testkit(&fake).start_detached();
    /// guard.fact("desktop.session", "wayland", Source::Socket);
    /// for f in guard.facts() {
    ///     println!("{} = {} ({})", f.key, f.value, f.source); // desktop.session = wayland (socket)
    /// }
    /// assert_eq!(guard.facts().len(), 1);
    /// ```
    pub fn facts(&self) -> Vec<Fact> {
        match self.started() {
            Some(d) => lock(&d.facts).clone(),
            None => lock(&self.inner.facts).clone(),
        }
    }

    /// The current value of a fact.
    pub fn get_fact(&self, key: &str) -> Option<Fact> {
        lock(&self.inner.facts)
            .iter()
            .find(|f| f.key == key)
            .cloned()
    }

    /// Writes an INFO note from the program (category `APP`).
    pub fn note(&self, ev: &'static str, msg: impl Into<String>) {
        self.log(Category::APP, Level::Info, ev, msg);
    }

    /// Writes a WARN note from the program (category `APP`).
    pub fn warn(&self, ev: &'static str, msg: impl Into<String>) {
        self.log(Category::APP, Level::Warn, ev, msg);
    }

    /// Writes a record. `INFO` and `WARN` go through the queue; higher levels are written now, after
    /// the records queued before them (so the file keeps the order of your calls).
    ///
    /// Through [`Guard::current`] before the program started its guard, up to 64 records are kept
    /// (with their time) and written when it starts.
    pub fn log(&self, cat: Category, lvl: Level, ev: &'static str, msg: impl Into<String>) {
        self.write(Record::new(cat, lvl, ev, msg));
    }

    /// Writes a record you built, with the fields [`log`](Self::log) cannot set: the feature, the
    /// scope and extra data (see [`Record::with_feature`], [`Record::with_scope`],
    /// [`Record::with_data`]). Like `log`, `INFO` and `WARN` go through the queue and higher levels are
    /// written now. The time (unless set), program name, format version and process id are filled in,
    /// the text is redacted and the line is kept under [`MAX_RECORD_BYTES`](crate::recorder::MAX_RECORD_BYTES).
    /// Before the program started its guard it is kept like a `log` record.
    ///
    /// ```
    /// # let guard = norse_rustguard::Guard::current();
    /// use norse_rustguard::{Category, Level, Record, json::Value};
    ///
    /// guard.write(
    ///     Record::new(Category::APP, Level::Info, "capture.backend", "Screenshots use the portal.")
    ///         .with_feature("capture.portal")
    ///         .with_data(Value::object().with("backend", "portal")),
    /// );
    /// ```
    pub fn write(&self, rec: Record) {
        let now = rec.lvl >= Level::Hold;
        self.write_with(rec, now);
    }

    /// Like [`write`](Self::write), but always on this thread, at any level: when it returns, the
    /// record is in the log file, after the records queued before it (it waits at most 0.2 s for
    /// them; no [`flush`](Self::flush) needed). Use it for the few records that must survive a crash or `std::process::exit` right
    /// after. Before the program started its guard it is kept and written (synchronously) when the
    /// guard starts.
    pub fn write_now(&self, rec: Record) {
        self.write_with(rec, true);
    }

    fn write_with(&self, mut rec: Record, now: bool) {
        if let Some(d) = self.started() {
            return Guard::from_inner(d).write_with(rec, now);
        }
        if let Some(p) = &self.inner.pending {
            let mut p = lock(p);
            if let Some(d) = default_inner() {
                // The guard started between the check above and the lock: its kept records are
                // written, so this one goes after them.
                drop(p);
                return Guard::from_inner(d).write_with(rec, now);
            }
            if p.records.len() < PENDING_RECORDS {
                if rec.ts_ms == 0 {
                    rec.ts_ms = self.inner.sys.clock.unix_ms();
                }
                p.records.push((rec, now));
            } else {
                p.dropped += 1;
            }
            return;
        }
        if now {
            self.inner.record_sync(rec)
        } else {
            self.inner.record_queued(rec)
        }
    }

    /// Runs every check that wants this event and applies their verdicts.
    pub fn dispatch(&self, event: Event) -> EventReport {
        self.inner.dispatch_internal(event)
    }

    /// One round of housekeeping, now, on this thread: timed holds and retries that are due come back,
    /// the sampler measures (when a budget or hold needs it) and budgets, ladders and pressure holds
    /// are applied, watched threads are checked for stalls, checks get [`Event::Tick`], and the
    /// once-per-run log clean-up runs.
    ///
    /// The sampler thread does this every second (see
    /// [`GuardBuilder::sampler`](crate::GuardBuilder::sampler)); tests (the test kit starts no threads)
    /// and programs that switched the sampler off call it themselves.
    pub fn tick_now(&self) -> EventReport {
        self.inner.tick()
    }

    /// Reports a value the program measures itself, for budgets on
    /// [`Resource::Custom`](crate::Resource::Custom) with the same name (for example the length of a
    /// queue). Applied at the next tick.
    pub fn measure(&self, name: &'static str, value: u64) {
        if self.inner.is_noop() {
            return;
        }
        let mut e = lock(&self.inner.engine);
        match e.customs.iter_mut().find(|(k, _)| *k == name) {
            Some(slot) => slot.1 = value,
            None => e.customs.push((name, value)),
        }
    }

    /// The latest measurements, when the sampler has run.
    pub fn sample(&self) -> Option<crate::Sample> {
        lock(&self.inner.engine).last
    }

    /// How hard pressed the computer is for memory, as of the latest sample (`Calm` before the first).
    pub fn pressure(&self) -> crate::Pressure {
        lock(&self.inner.engine).pressure
    }

    /// Clears the crash-journal markers of the process `pid` (another instance of this program, using
    /// this guard's state folder), so ending it on purpose does not switch features off at its next
    /// start. Call it before you send the signal; see [`journal::forgive`](crate::journal::forgive),
    /// which does the same for the default folder without a guard. Returns how many markers were
    /// cleared; 0 for a guard that does nothing.
    pub fn forgive_pid(&self, pid: u32) -> std::io::Result<usize> {
        if let Some(d) = self.started() {
            return Guard::from_inner(d).forgive_pid(pid);
        }
        match &self.inner.journal {
            Some(j) => j.forgive(pid),
            None => Ok(0),
        }
    }

    /// Writes out queued records (waits at most two seconds). Not needed for important records.
    pub fn flush(&self) {
        if let Some(w) = &self.inner.writer {
            w.flush();
        }
    }

    /// The log file, when there is one.
    pub fn log_path(&self) -> Option<PathBuf> {
        self.inner
            .writer
            .as_ref()
            .and_then(|w| w.path().map(Path::to_path_buf))
    }

    /// The folder of the log and the crash journal.
    pub fn state_dir(&self) -> Option<&Path> {
        self.inner.state_dir.as_deref()
    }

    /// Every registered feature.
    pub fn features(&self) -> Vec<Feature> {
        lock(&self.inner.features)
            .iter()
            .map(|c| Feature {
                cell: Arc::clone(c),
            })
            .collect()
    }

    /// True for a guard that does nothing (`RUSTGUARD=off`, or [`Guard::current`] without a started guard).
    pub fn is_noop(&self) -> bool {
        self.inner.is_noop()
    }

    /// True for the process default guard.
    pub fn is_process_default(&self) -> bool {
        self.inner.mode == Mode::Default
    }

    /// Used by `init!()`: in debug builds, prints the warnings of `doctor()` to stderr (at most five
    /// lines, only when there are any; notes stay in `doctor()`).
    #[doc(hidden)]
    pub fn __after_init(&self, debug_build: bool) {
        if !debug_build {
            return;
        }
        let findings = self.doctor();
        for f in findings
            .iter()
            .filter(|f| f.level == FindingLevel::Warn)
            .take(5)
        {
            eprintln!("rustguard: {f}");
        }
    }
}

#[allow(dead_code)]
fn _assert_send_sync() {
    fn is<T: Send + Sync>() {}
    is::<Guard>();
    is::<Feature>();
    is::<State>();
}
