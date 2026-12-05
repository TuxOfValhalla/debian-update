//! `describe()`: what is on, off or reduced, and why, in plain text.

use crate::builder::Profile;
use crate::cell::lock;
use crate::guard::{Guard, Mode};
use crate::state::{Criticality, FeatureId, State};
use std::fmt;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// One feature in a [`Description`].
///
/// ```
/// use norse_rustguard::GuardBuilder;
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-feature-summary");
/// let guard = GuardBuilder::new("demo")
/// #   .state_dir(&dir)
///     .start_detached();
/// guard.feature("sound", "Plays a click").register();
/// for f in guard.describe().features {
///     println!("{:<10} {:<10} {}", f.id, f.state_text(), f.why);
/// }
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeatureSummary {
    /// The name.
    pub id: FeatureId,
    /// The state.
    pub state: State,
    /// The explanation when it is on, otherwise the reason it is not.
    pub why: String,
    /// Whether the program needs it.
    pub criticality: Criticality,
    /// The name of the ladder step while it is `Reduced`.
    pub step: Option<&'static str>,
    /// The class of the combination, when the feature has a
    /// [`Require::known_good`](crate::Require::known_good) requirement: for example
    /// `yellow: it has not been tested on this system`.
    pub class: Option<String>,
}

impl FeatureSummary {
    /// The state as shown: `Reduced(no-blur)` when the step has a name.
    pub fn state_text(&self) -> String {
        match (self.state, self.step) {
            (State::Reduced(_), Some(name)) => format!("Reduced({name})"),
            (s, _) => s.to_string(),
        }
    }
}

/// What the guard is doing. `Display` gives the text shown by tools and in reports.
///
/// ```
/// use norse_rustguard::GuardBuilder;
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-description");
/// let guard = GuardBuilder::new("demo")
/// #   .state_dir(&dir)
///     .start_detached();
/// guard.feature("sound", "Plays a click").register();
/// let d = guard.describe();
/// assert_eq!(d.features[0].id.as_str(), "sound");
/// println!("{d}"); // the text of --rustguard-features
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Description {
    /// Program name.
    pub app: String,
    /// Program version.
    pub version: String,
    /// The profile.
    pub profile: Profile,
    /// How the guard is attached, in a few words.
    pub mode: String,
    /// The log file (home folder shown as `~`), when there is one.
    pub log: Option<String>,
    /// Log size limit in bytes.
    pub log_max_bytes: u64,
    /// How long log records are kept; `None` when they are removed only by size (a
    /// [`Profile::Helper`] without limits of its own).
    pub log_retention: Option<Duration>,
    /// How panics are handled, in a few words.
    pub panics: String,
    /// The crash journal is active.
    pub crash_journal: bool,
    /// Every feature.
    pub features: Vec<FeatureSummary>,
    /// The `RUSTGUARD` setting, when set.
    pub overrides: Option<String>,
    /// What the sampler does, in a few words.
    pub sampler: String,
    /// Sources the sampler cannot read, when it is in use.
    pub missing_sources: Vec<&'static str>,
    /// One line per budget: what, now, the limits and the level.
    pub budgets: Vec<String>,
    /// The memory pressure, once the sampler has run.
    pub pressure: Option<String>,
    /// The optional Cargo features this copy of RustGuard was built with (`tracing`, `log`, `clap`).
    pub compiled_with: Vec<&'static str>,
}

/// The optional integrations compiled in (the test kit is not listed).
fn compiled_with() -> Vec<&'static str> {
    let mut v = Vec::new();
    if cfg!(feature = "tracing") {
        v.push("tracing");
    }
    if cfg!(feature = "log") {
        v.push("log");
    }
    if cfg!(feature = "clap") {
        v.push("clap");
    }
    v
}

fn size(bytes: u64) -> String {
    if bytes >= 1 << 20 && bytes.is_multiple_of(1 << 20) {
        format!("{} MiB", bytes >> 20)
    } else {
        format!("{} KiB", bytes.div_ceil(1024))
    }
}

fn days(d: Duration) -> String {
    let h = d.as_secs() / 3600;
    if h >= 48 && h.is_multiple_of(24) {
        format!("{} days", h / 24)
    } else {
        format!("{h} hours")
    }
}

impl fmt::Display for Description {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = if self.version.is_empty() {
            self.app.clone()
        } else {
            format!("{} {}", self.app, self.version)
        };
        writeln!(
            f,
            "{name} / Norse RustGuard {}, profile {}",
            crate::VERSION,
            self.profile.as_str()
        )?;
        writeln!(f, "Mode: {}", self.mode)?;
        match &self.log {
            Some(p) => writeln!(
                f,
                "Log: {p}, {}, {}",
                self.log_retention
                    .map_or_else(|| "no age limit".to_string(), days),
                size(self.log_max_bytes)
            )?,
            None => writeln!(f, "Log: off")?,
        }
        writeln!(f, "Panics: {}", self.panics)?;
        writeln!(
            f,
            "Crash journal: {}",
            if self.crash_journal { "on" } else { "off" }
        )?;
        writeln!(f, "Sampler: {}", self.sampler)?;
        if !self.missing_sources.is_empty() {
            writeln!(f, "Not readable here: {}", self.missing_sources.join(", "))?;
        }
        for b in &self.budgets {
            writeln!(f, "Budget: {b}")?;
        }
        if let Some(p) = &self.pressure {
            writeln!(f, "Pressure: {p}")?;
        }
        if self.features.is_empty() {
            writeln!(f, "Features: none registered")?;
        } else {
            writeln!(f, "Features:")?;
            let w_id = self
                .features
                .iter()
                .map(|s| s.id.0.len())
                .max()
                .unwrap_or(0);
            let states: Vec<String> = self
                .features
                .iter()
                .map(FeatureSummary::state_text)
                .collect();
            let w_st = states.iter().map(String::len).max().unwrap_or(0);
            for (s, st) in self.features.iter().zip(&states) {
                let ess = if s.criticality == Criticality::Essential {
                    " (essential)"
                } else {
                    ""
                };
                let class = s
                    .class
                    .as_ref()
                    .map_or_else(String::new, |c| format!(" [{c}]"));
                writeln!(f, "  {:<w_id$}  {st:<w_st$}  {}{ess}{class}", s.id.0, s.why)?;
            }
        }
        match &self.overrides {
            Some(o) => write!(f, "Overrides: RUSTGUARD={o}")?,
            None => write!(f, "Overrides: none (RUSTGUARD not set)")?,
        }
        if !self.compiled_with.is_empty() {
            write!(f, "\nCompiled with: {}", self.compiled_with.join(", "))?;
        }
        Ok(())
    }
}

impl Guard {
    /// What is on, off or reduced, and why.
    pub fn describe(&self) -> Description {
        let i = &self.inner;
        let redactor = i.sys.redactor();
        let mut mode = match i.mode {
            Mode::Default if i.owns_panic_hook => {
                "process default, panic hook installed".to_string()
            }
            Mode::Default => "process default, no panic hook".to_string(),
            Mode::Detached => "detached (not the process default, no panic hook)".to_string(),
            Mode::NoOp => format!("does nothing ({})", i.noop_reason),
        };
        if i.as_application && i.mode != Mode::NoOp {
            mode.push_str("; as_application() was called");
        }
        let panics = if i.mode == Mode::NoOp {
            "not handled".to_string()
        } else if cfg!(panic = "abort") {
            "logged; the program stops (panic = \"abort\")".to_string()
        } else {
            "caught inside run() and logged".to_string()
        };
        let features = i
            .cells()
            .iter()
            .map(|c| {
                let state = c.current();
                let why = match state {
                    State::On => c.explain.to_string(),
                    _ => lock(&c.m)
                        .reason
                        .clone()
                        .unwrap_or_else(|| c.explain.to_string()),
                };
                FeatureSummary {
                    id: c.id,
                    state,
                    why,
                    criticality: c.criticality,
                    step: match state {
                        State::Reduced(n) => c.step_name(n),
                        _ => None,
                    },
                    class: lock(&c.m).known.as_ref().map(crate::facts::Known::show),
                }
            })
            .collect();
        let sampling = i.sampling.load(Ordering::SeqCst);
        let watched = !lock(&i.beats).is_empty();
        let sampler = match (i.mode, i.res.every) {
            (Mode::NoOp, _) => "off".to_string(),
            (_, None) => {
                "off; budgets are checked only when the program calls tick_now()".to_string()
            }
            (_, Some(_)) if !i.sys.threads && (sampling || watched) => {
                if i.profile == Profile::Helper {
                    "runs on tick_now() only (helper profile: no threads)".to_string()
                } else {
                    "runs on tick_now() only (test kit)".to_string()
                }
            }
            (_, Some(every)) if sampling => {
                format!("every {}, because a budget needs it", seconds(every))
            }
            (_, Some(every)) if watched => {
                format!("every {}, because a thread is watched", seconds(every))
            }
            _ => "not running (no budget set)".to_string(),
        };
        let (missing_sources, last, pressure_now) = if sampling {
            let mut e = lock(&i.engine);
            let missing = e.sampler(i).missing().iter().map(|s| s.path()).collect();
            (missing, e.last, e.samples.gt(&0).then_some(e.pressure))
        } else {
            (Vec::new(), None, None)
        };
        let process_levels = lock(&i.engine).process.clone();
        let mut budgets = Vec::new();
        for (k, (owner, b)) in crate::doctor::all_budgets(i).into_iter().enumerate() {
            let r = b.resource;
            let (now, level) = match owner {
                None => {
                    let w = process_levels.get(k).copied().unwrap_or_default();
                    let now = if r == crate::Resource::Reserved {
                        Some(
                            i.cells()
                                .iter()
                                .map(|c| c.reserved.load(Ordering::Relaxed))
                                .sum(),
                        )
                    } else {
                        w.value
                    };
                    (now, w.level)
                }
                Some(id) => {
                    let w = i
                        .cells()
                        .iter()
                        .find(|c| c.id.0 == id)
                        .map(|c| lock(&c.m).watch)
                        .unwrap_or_default();
                    (w.value, w.level)
                }
            };
            let who = owner.map_or_else(|| "program".to_string(), |id| format!("\"{id}\""));
            let now = now.map_or_else(
                || "not measured yet".to_string(),
                |v| format!("{} now", r.show(v)),
            );
            let level = match level {
                2 => ", above the hard limit",
                1 => ", above the soft limit",
                _ => "",
            };
            budgets.push(format!(
                "{who} {}: {now}, soft {}, hard {}{level}",
                r.noun(),
                r.show(b.soft),
                r.show(b.hard)
            ));
        }
        let pressure = pressure_now.map(|p| match last.and_then(|s| s.mem_available_percent()) {
            Some(free) => format!("{p} ({free} % of memory free)"),
            None => p.to_string(),
        });
        let (log, max, keep) = match &i.writer {
            Some(w) => (
                w.path().map(|p| redactor.redact(&p.display().to_string())),
                w.max_bytes(),
                w.retention(),
            ),
            None => (None, 0, None),
        };
        Description {
            app: i.app.clone(),
            version: i.version.clone(),
            profile: i.profile,
            mode,
            log,
            log_max_bytes: max,
            log_retention: keep,
            panics,
            crash_journal: i.journal.is_some(),
            features,
            overrides: i.overrides.raw.clone(),
            sampler,
            missing_sources,
            budgets,
            pressure,
            compiled_with: compiled_with(),
        }
    }
}

fn seconds(d: Duration) -> String {
    let ms = d.as_millis();
    if ms.is_multiple_of(1000) {
        format!("{} s", ms / 1000)
    } else {
        format!("{ms} ms")
    }
}
