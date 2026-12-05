//! The resource engine: one sampling round, process and feature budgets with hysteresis, the ladder,
//! memory pressure and holds that last until the pressure is lower. Runs on the sampler thread (or in
//! `Guard::tick_now`); never holds its own lock while a feature changes (listeners may call back).

use crate::budget::{AtHard, Budget, Hysteresis, Resource, Watch};
use crate::cell::{Cell, Change, lock};
use crate::check::Event;
use crate::guard::Inner;
use crate::json::Value;
use crate::pressure::Pressure;
use crate::recorder::{Category, Level, Record};
use crate::sampler::{CgroupEvents, Sample, Sampler};
use crate::verdict::Until;
use std::sync::Arc;
use std::sync::atomic::Ordering::{Relaxed, SeqCst};
use std::time::Duration;

/// Sampler and budget settings, fixed when the guard starts.
#[derive(Clone, Debug)]
pub(crate) struct ResConfig {
    pub(crate) budgets: Vec<Budget>,
    /// `None` = no sampler thread (`sampler(Duration::ZERO)`).
    pub(crate) every: Option<Duration>,
    pub(crate) hysteresis: Hysteresis,
    pub(crate) system_pressure: bool,
}

impl Default for ResConfig {
    fn default() -> Self {
        ResConfig {
            budgets: Vec::new(),
            every: Some(Duration::from_secs(1)),
            hysteresis: Hysteresis::default(),
            system_pressure: true,
        }
    }
}

/// Run-time state of the engine.
#[derive(Default)]
pub(crate) struct Engine {
    pub(crate) sampler: Option<Sampler>,
    pub(crate) last: Option<Sample>,
    pub(crate) process: Vec<Watch>,
    pub(crate) pressure: Pressure,
    pub(crate) pressure_since: u64,
    prev_events: Option<CgroupEvents>,
    ladder_moved: Option<u64>,
    pub(crate) customs: Vec<(&'static str, u64)>,
    pub(crate) samples: u64,
}

impl Engine {
    pub(crate) fn sampler(&mut self, inner: &Inner) -> &mut Sampler {
        self.sampler
            .get_or_insert_with(|| Sampler::open(&inner.sys))
    }
}

fn value(
    r: Resource,
    s: &Sample,
    reserved: impl FnOnce() -> u64,
    customs: &[(&'static str, u64)],
) -> Option<u64> {
    match r {
        Resource::Rss => s.rss_bytes,
        Resource::CpuPercent => s.cpu_percent,
        Resource::Threads => s.threads,
        Resource::Fds => s.fds,
        Resource::Reserved => Some(reserved()),
        Resource::Custom(n) => customs.iter().find(|(k, _)| *k == n).map(|(_, v)| *v),
    }
}

/// Feature budgets on reservations are enforced by `reserve()` itself, not by the engine.
fn watched(b: &Budget) -> bool {
    b.resource != Resource::Reserved
}

/// What one feature should be, from the budgets and the pressure.
struct Want {
    cell: Arc<Cell>,
    /// Paused or switched off, with the sentence and the cause.
    hard: Option<(bool, String, &'static str)>,
    /// Why it should step down its ladder (`"to save memory"`).
    soft: Option<String>,
}

impl Inner {
    /// True when some budget needs the sampler.
    pub(crate) fn wants_fds(&self, cells: &[Arc<Cell>]) -> bool {
        self.res.budgets.iter().any(|b| b.resource == Resource::Fds)
            || cells
                .iter()
                .any(|c| c.budget.is_some_and(|b| b.resource == Resource::Fds))
    }

    /// Starts using the sampler: from now on every tick samples, and (in a real run) the sampler
    /// thread is started once.
    pub(crate) fn enable_sampling(&self) {
        self.sampling.store(true, SeqCst);
        self.ensure_ticks();
    }

    /// Starts the sampler thread once (real runs only), which calls `tick()` every period.
    pub(crate) fn ensure_ticks(&self) {
        let Some(every) = self.res.every else { return };
        if !self.sys.threads || self.sampler_thread.swap(true, SeqCst) {
            return;
        }
        let me = self.me.clone();
        let started = std::thread::Builder::new()
            .name("rustguard-sampler".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                loop {
                    std::thread::sleep(every);
                    let Some(inner) = me.upgrade() else { return };
                    let _ = inner.tick();
                }
            });
        if started.is_err() {
            self.sampler_thread.store(false, SeqCst);
        }
    }

    /// One sampling round: read, judge the pressure and the budgets, change features.
    pub(crate) fn sample_tick(&self) {
        let now = self.sys.clock.mono_ms();
        let h = self.res.hysteresis;
        let cells = self.cells();
        let want_fds = self.wants_fds(&cells);
        let total_reserved = || cells.iter().map(|c| c.reserved.load(Relaxed)).sum::<u64>();
        let mut records = Vec::new();
        let (sample, levels, pressure, changed, customs) = {
            let mut e = lock(&self.engine);
            let sample = e.sampler(self).sample(now, want_fds);
            e.samples += 1;
            let raw = Pressure::of(&sample, e.prev_events);
            if sample.cgroup_events.is_some() {
                e.prev_events = sample.cgroup_events;
            }
            let old = e.pressure;
            let mut changed = None;
            if raw > old || (raw < old && now.saturating_sub(e.pressure_since) >= h.dwell_ms) {
                e.pressure = raw;
                e.pressure_since = now;
                changed = Some((old, raw));
            }
            if e.process.len() != self.res.budgets.len() {
                e.process = vec![Watch::default(); self.res.budgets.len()];
            }
            let customs = e.customs.clone();
            for (i, b) in self.res.budgets.iter().enumerate() {
                if let Some(v) = value(b.resource, &sample, total_reserved, &customs)
                    && let Some((from, to)) = e.process[i].update(v, b, h, now)
                {
                    records.push(budget_record(b, from, to, v));
                }
            }
            e.last = Some(sample);
            (sample, e.process.clone(), e.pressure, changed, customs)
        };
        for r in records {
            if r.lvl >= Level::Hold {
                self.record_sync(r);
            } else {
                self.record_queued(r);
            }
        }
        if let Some((from, to)) = changed {
            if from >= Pressure::High || to >= Pressure::High {
                self.record_queued(pressure_record(from, to, &sample));
            }
            self.dispatch_internal(Event::Pressure(to));
        }
        self.apply_resources(now, &sample, &levels, pressure, &cells, &customs);
    }

    fn apply_resources(
        &self,
        now: u64,
        sample: &Sample,
        levels: &[Watch],
        pressure: Pressure,
        cells: &[Arc<Cell>],
        customs: &[(&'static str, u64)],
    ) {
        let h = self.res.hysteresis;
        let budgets = &self.res.budgets;
        let any_budget = !budgets.is_empty() || cells.iter().any(|c| c.budget.is_some());
        let sys_pressure = self.res.system_pressure && any_budget;
        let at = |lvl: u8| {
            budgets
                .iter()
                .zip(levels)
                .find(|(_, w)| w.level >= lvl)
                .map(|(b, _)| *b)
        };
        let (proc_hard, proc_soft) = (at(2), at(1));

        let mut wants = Vec::with_capacity(cells.len());
        for c in cells.iter().filter(|c| !c.is_noop()) {
            let optional = !c.is_essential();
            let own = c.budget.filter(watched);
            let own_level = match own {
                Some(b) => {
                    let v = value(b.resource, sample, || 0, customs);
                    let mut m = lock(&c.m);
                    if let Some(v) = v {
                        m.watch.update(v, &b, h, now);
                    }
                    m.watch.level
                }
                None => 0,
            };
            let hard = if let (true, Some(b)) = (optional, proc_hard) {
                let off = b.at_hard == AtHard::Off;
                Some((off, hard_sentence(c, b.resource, off, true), "budget"))
            } else if let (2, Some(b)) = (own_level, own) {
                let off = b.at_hard == AtHard::Off && optional;
                Some((off, hard_sentence(c, b.resource, off, false), "budget"))
            } else if optional && sys_pressure && pressure == Pressure::Critical {
                Some((
                    false,
                    format!(
                        "\"{}\" is paused because the computer is running out of memory.",
                        c.id
                    ),
                    "pressure",
                ))
            } else {
                None
            };
            let soft = if let (1.., Some(b)) = (own_level, own) {
                Some(format!("to save {}", b.resource.noun()))
            } else if let (true, Some(b)) = (optional, proc_soft) {
                Some(format!("to save {}", b.resource.noun()))
            } else if optional && sys_pressure && pressure >= Pressure::High {
                Some("because the computer is low on memory".to_string())
            } else {
                None
            };
            wants.push(Want {
                cell: Arc::clone(c),
                hard,
                soft,
            });
        }

        // 1. Pause or switch off above a hard limit; release below it.
        for w in &wants {
            let c = &w.cell;
            let (pause, off) = match &w.hard {
                Some((true, ..)) => (false, true),
                Some((false, ..)) => (true, false),
                None => (false, false),
            };
            let (cur, rung) = {
                let m = lock(&c.m);
                ((m.b.budget_pause, m.b.budget_off), m.b.reduced)
            };
            if cur == (pause, off) {
                continue;
            }
            let how = match &w.hard {
                Some((_, sentence, cause)) => Change::new(cause, sentence.clone()),
                None => Change::new(
                    "budget",
                    c.step_name(rung).map(|s| {
                        format!(
                            "\"{}\" runs again, still at step \"{s}\" of its ladder.",
                            c.id
                        )
                    }),
                ),
            };
            c.change(
                |m| {
                    m.b.budget_pause = pause;
                    m.b.budget_off = off;
                },
                how.off_level(Level::Warn),
            );
        }

        // 2. The ladder: one step (up or down, one feature) per hysteresis period.
        let due = {
            let e = lock(&self.engine);
            e.ladder_moved
                .is_none_or(|t| now.saturating_sub(t) >= h.dwell_ms)
        };
        if due && self.move_ladder(&wants) {
            lock(&self.engine).ladder_moved = Some(now);
        }

        // 3. Holds that last until the pressure is lower.
        let released = |u: &Until| matches!(u, Until::PressureBelow(l) if pressure < *l);
        lock(&self.active)
            .holds
            .retain(|(_, x)| !released(&x.until));
        for c in cells {
            let has = lock(&c.m).b.holds.iter().any(|x| released(&x.until));
            if has {
                c.change(
                    |m| m.b.holds.retain(|x| !released(&x.until)),
                    Change::new("pressure", None),
                );
            }
        }
    }

    /// Moves one feature one step. Returns true when something moved.
    fn move_ladder(&self, wants: &[Want]) -> bool {
        let rung = |c: &Cell| lock(&c.m).b.reduced;
        // Up: the feature holding the most reserved memory first, then the first registered.
        let up = wants
            .iter()
            .enumerate()
            .filter(|(_, w)| w.soft.is_some() && usize::from(rung(&w.cell)) < w.cell.ladder.len())
            .max_by_key(|(i, w)| (w.cell.reserved.load(Relaxed), std::cmp::Reverse(*i)));
        if let Some((_, w)) = up {
            let c = &w.cell;
            let next = rung(c) + 1;
            let name = c.step_name(next).unwrap_or_default();
            let why = w.soft.as_deref().unwrap_or_default();
            c.change(
                |m| m.b.reduced = next,
                Change::new(
                    "ladder",
                    format!("\"{}\" steps down to \"{name}\" {why}.", c.id),
                ),
            );
            return true;
        }
        // Down: the feature on the highest step first.
        let down = wants
            .iter()
            .filter(|w| w.soft.is_none() && rung(&w.cell) > 0)
            .max_by_key(|w| rung(&w.cell));
        if let Some(w) = down {
            let c = &w.cell;
            let next = rung(c) - 1;
            let sentence = c.step_name(next).map(|s| {
                format!(
                    "\"{}\" goes back to step \"{s}\" because there is room again.",
                    c.id
                )
            });
            c.change(|m| m.b.reduced = next, Change::new("ladder", sentence));
            return true;
        }
        false
    }

    /// A reservation that would take all features together over a process budget on reservations.
    pub(crate) fn refuse_process_reservation(&self, cell: &Cell, bytes: u64) -> Option<String> {
        let b = self
            .res
            .budgets
            .iter()
            .find(|b| b.resource == Resource::Reserved)?;
        let total: u64 = self.cells().iter().map(|c| c.reserved.load(Relaxed)).sum();
        if total.saturating_add(bytes) <= b.hard {
            return None;
        }
        let sentence = format!(
            "The program has reserved more memory than its limit allows, so this step of \"{}\" was skipped.",
            cell.id
        );
        let mut rec = cell.record(Level::Warn, "budget.hard", sentence.clone());
        rec.cat = Category::MEMORY;
        rec.d = Some(
            Value::object()
                .with("asked", bytes)
                .with("reserved", total)
                .with("hard", b.hard),
        );
        self.record_queued(rec);
        Some(sentence)
    }
}

fn hard_sentence(c: &Cell, r: Resource, off: bool, process: bool) -> String {
    let who = if process { "the program" } else { "it" };
    if off {
        format!(
            "\"{}\" is switched off until {who} uses less {}.",
            c.id,
            r.noun()
        )
    } else {
        format!(
            "\"{}\" is paused because {who} uses more {} than the limit allows.",
            c.id,
            r.noun()
        )
    }
}

fn budget_record(b: &Budget, from: u8, to: u8, v: u64) -> Record {
    let r = b.resource;
    let (lvl, ev, msg) = match to {
        2 => (
            Level::Hold,
            "budget.hard",
            format!(
                "The program uses more {} than its hard limit ({} of {}), so optional parts are held back.",
                r.noun(),
                r.show(v),
                r.show(b.hard)
            ),
        ),
        1 if from < 1 => (
            Level::Warn,
            "budget.soft",
            format!(
                "The program uses more {} than its soft limit ({} of {}), so optional parts step down.",
                r.noun(),
                r.show(v),
                r.show(b.soft)
            ),
        ),
        1 => (
            Level::Info,
            "budget.soft",
            format!(
                "The program's {} is back under the hard limit ({}).",
                r.noun(),
                r.show(v)
            ),
        ),
        _ => (
            Level::Info,
            "budget.ok",
            format!(
                "The program's {} is back under its limits ({}).",
                r.noun(),
                r.show(v)
            ),
        ),
    };
    let mut rec = Record::new(r.category(), lvl, ev, msg);
    rec.d = Some(
        Value::object()
            .with("resource", r.name())
            .with("value", v)
            .with("soft", b.soft)
            .with("hard", b.hard),
    );
    rec
}

/// Hundredths of a percent as a JSON number with two decimals.
fn percent(h: u32) -> Value {
    Value::Number(format!("{}.{:02}", h / 100, h % 100))
}

fn pressure_record(from: Pressure, to: Pressure, s: &Sample) -> Record {
    let (lvl, msg) = if to > from {
        (
            Level::Warn,
            format!(
                "The computer is short of memory (pressure {to}), so RustGuard holds back optional parts of programs that set a budget."
            ),
        )
    } else {
        (Level::Info, format!("Memory pressure has eased ({to})."))
    };
    let mut rec = Record::new(Category::MEMORY, lvl, "pressure", msg);
    let mut d = Value::object()
        .with("from", from.as_str())
        .with("to", to.as_str());
    if let Some(p) = s.mem_available_percent() {
        d.insert("mem_available_pct", p);
    }
    if let Some(psi) = s.psi_memory {
        d.insert("psi_some_avg10", percent(psi.some_avg10));
        if let Some(f) = psi.full_avg10 {
            d.insert("psi_full_avg10", percent(f));
        }
    }
    rec.d = Some(d);
    rec
}
