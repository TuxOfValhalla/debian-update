//! `doctor()`: what is missing or wrong in the set-up, each in one sentence with a fix.

use crate::Text;
use crate::budget::{Budget, Resource};
use crate::cell::lock;
use crate::guard::{Guard, Inner, Mode};
use crate::sampler::Src;
use std::fmt;
use std::sync::atomic::Ordering;

/// A feature registered this long ago and never checked is reported (debug builds only).
pub(crate) const NEVER_CHECKED_MS: u64 = 10_000;

/// How much a finding matters.
///
/// ```
/// use norse_rustguard::{FindingLevel, Guard};
///
/// let warnings = Guard::current()
///     .doctor()
///     .into_iter()
///     .filter(|f| f.level == FindingLevel::Warn)
///     .count();
/// println!("{warnings} problems in the set-up");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingLevel {
    /// Worth knowing.
    Info,
    /// Something does not work as intended.
    Warn,
}

/// One finding.
///
/// ```
/// for finding in norse_rustguard::Guard::current().doctor() {
///     println!("{finding}"); // the sentence, then the fix when there is one
/// }
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// How much it matters.
    pub level: FindingLevel,
    /// What is wrong, in one sentence.
    pub sentence: Text,
    /// What to do about it, in one sentence.
    pub fix: Option<Text>,
}

impl Finding {
    pub(crate) fn warn(sentence: impl Into<Text>, fix: Option<&'static str>) -> Self {
        Finding {
            level: FindingLevel::Warn,
            sentence: sentence.into(),
            fix: fix.map(Text::from),
        }
    }

    pub(crate) fn info(sentence: impl Into<Text>, fix: Option<&'static str>) -> Self {
        Finding {
            level: FindingLevel::Info,
            sentence: sentence.into(),
            fix: fix.map(Text::from),
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tag = match self.level {
            FindingLevel::Info => "note",
            FindingLevel::Warn => "warning",
        };
        write!(f, "{tag}: {}", self.sentence)?;
        if let Some(fix) = &self.fix {
            write!(f, " Fix: {fix}")?;
        }
        Ok(())
    }
}

impl Guard {
    /// Problems in the set-up, most important first. Empty when everything is fine.
    pub fn doctor(&self) -> Vec<Finding> {
        let i = &self.inner;
        let mut out: Vec<Finding> = Vec::new();
        if i.mode == Mode::NoOp {
            if i.noop_reason == "RUSTGUARD=off" {
                out.push(Finding::info(
                    "RUSTGUARD=off is set, so RustGuard does nothing: every feature is on and nothing is logged.",
                    Some("Unset RUSTGUARD to switch it back on."),
                ));
            }
            return out;
        }
        if cfg!(panic = "abort") {
            out.push(Finding::info(
                "Panics stop the program here (panic = \"abort\"), so RustGuard can log them but cannot catch them; a feature that panics starts switched off next time.",
                None,
            ));
        }
        if let Some(w) = &i.writer
            && w.failed()
            && let Some(p) = w.path()
        {
            let shown = i
                .sys
                .redactor()
                .redact(&p.parent().unwrap_or(p).display().to_string());
            out.push(Finding::warn(
                format!(
                    "The log could not be written to {shown}; RustGuard keeps running without it."
                ),
                Some("Check that the folder exists and belongs to this user."),
            ));
        }
        #[cfg(feature = "log")]
        if i.mode == Mode::Default && crate::log::level_too_low() {
            out.push(Finding::warn(
                "Warnings from libraries that use the log crate are not recorded, because log::max_level() is below WARN.",
                Some("Call log::set_max_level(log::LevelFilter::Warn), or a higher level, after installing the logger."),
            ));
        }
        out.extend(lock(&i.findings).iter().cloned());
        out.extend(resource_findings(i));
        // The program's own findings (fedora-update V-7) come after RustGuard's at the same level.
        out.extend(lock(&i.app_findings).iter().map(|(_, f)| f.clone()));
        out.sort_by_key(|f| std::cmp::Reverse(f.level));
        out
    }
}

/// Every budget of the guard: the process budgets, then the measured budgets of features.
pub(crate) fn all_budgets(i: &Inner) -> Vec<(Option<&'static str>, Budget)> {
    let mut out: Vec<(Option<&'static str>, Budget)> =
        i.res.budgets.iter().map(|b| (None, *b)).collect();
    for c in i.cells() {
        if let Some(b) = c.budget.filter(|b| b.resource != Resource::Reserved) {
            out.push((Some(c.id.0), b));
        }
    }
    out
}

/// One note per feature whose [`Require::known_good`](crate::Require::known_good) class is not green.
fn class_findings(i: &Inner) -> Vec<Finding> {
    use crate::matrix::Class;
    let mut out = Vec::new();
    for c in i.cells() {
        let Some(k) = lock(&c.m).known.clone() else {
            continue;
        };
        let (sentence, fix) = match k.c.class {
            Class::Green => continue,
            Class::Yellow => (
                format!(
                    "\"{}\" runs on a combination that has not been tested ({}).",
                    c.id,
                    k.show()
                ),
                Some(
                    "If it works well here, add this combination to the program's matrix as green.",
                ),
            ),
            Class::Unknown if k.allowed => (
                format!(
                    "\"{}\" runs on an unknown combination because the program allows untested ones ({}).",
                    c.id,
                    k.show()
                ),
                Some("If it works well here, add this combination to the program's matrix."),
            ),
            Class::Unknown => (
                format!(
                    "\"{}\" is off because this combination is not in the program's matrix as tested ({}).",
                    c.id,
                    k.show()
                ),
                Some(
                    "Add a row for this combination to the matrix, or let the user opt in with GuardBuilder::allow_untested(true).",
                ),
            ),
            Class::Red => (
                format!(
                    "\"{}\" is off because this combination is known not to work ({}).",
                    c.id,
                    k.show()
                ),
                None,
            ),
        };
        out.push(Finding::info(sentence, fix));
    }
    out
}

/// The source a measured resource needs.
fn source_of(r: Resource) -> Option<Src> {
    match r {
        Resource::Rss => Some(Src::Statm),
        Resource::CpuPercent | Resource::Threads => Some(Src::Stat),
        Resource::Fds => Some(Src::Fd),
        _ => None,
    }
}

/// Findings about features, budgets and the sampler (M3).
fn resource_findings(i: &Inner) -> Vec<Finding> {
    let mut out = Vec::new();
    let now = i.sys.clock.mono_ms();
    if cfg!(debug_assertions) {
        for c in i.cells() {
            let age = now.saturating_sub(c.registered_ms.load(Ordering::Relaxed));
            if !c.checked.load(Ordering::Relaxed) && age >= NEVER_CHECKED_MS {
                out.push(Finding::warn(
                    format!(
                        "The feature \"{}\" ({}:{}) is registered but the program never checked it, so switching it off would change nothing.",
                        c.id,
                        c.location.file(),
                        c.location.line()
                    ),
                    Some("Call is_enabled() or run() where the feature is used, or remove the registration."),
                ));
            }
        }
    }
    out.extend(class_findings(i));
    let budgets = all_budgets(i);
    if budgets.is_empty() && !i.sampling.load(Ordering::SeqCst) {
        return out;
    }
    if !budgets.is_empty() && i.res.every.is_none() {
        out.push(Finding::warn(
            "Budgets are set but the sampler is switched off, so they are checked only when the program calls tick_now().",
            Some("Remove .sampler(Duration::ZERO), or call guard.tick_now() from the program's own loop."),
        ));
    } else if !budgets.is_empty() && i.profile == crate::Profile::Helper {
        out.push(Finding::warn(
            "Budgets are set but the helper profile starts no threads, so they are checked only when the program calls tick_now().",
            Some("Call guard.tick_now() from the helper's own loop, or use another profile."),
        ));
    }
    let missing = {
        let mut e = lock(&i.engine);
        e.sampler(i).missing()
    };
    let mut reported: Vec<Src> = Vec::new();
    for (_, b) in &budgets {
        let Some(src) = source_of(b.resource) else {
            continue;
        };
        if missing.contains(&src) && !reported.contains(&src) {
            reported.push(src);
            out.push(Finding::warn(
                format!(
                    "The {} budget cannot be checked because {} cannot be read here, so it is ignored.",
                    b.resource.noun(),
                    src.path()
                ),
                Some("Run the program on Linux with /proc mounted, or remove the budget."),
            ));
        }
    }
    if missing.contains(&Src::PsiMemory) {
        out.push(Finding::info(
            "Memory pressure information (/proc/pressure) is not available here, so RustGuard judges the computer's memory from free memory alone.",
            Some("Nothing to do; a Linux kernel with pressure stall information (4.20 or newer) provides it."),
        ));
    }
    if missing.contains(&Src::CgroupCurrent) {
        out.push(Finding::info(
            "No control-group memory files can be read here, so a memory limit set by the system for this program is not watched.",
            Some("Nothing to do; it is read when the program runs in a cgroup v2 (for example as a systemd user service)."),
        ));
    }
    out
}
