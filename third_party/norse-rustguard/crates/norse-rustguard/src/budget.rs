//! Budgets: a soft and a hard limit on something the program uses.
//!
//! A budget set with [`GuardBuilder::process_budget`](crate::GuardBuilder::process_budget) watches the
//! whole program; crossing the soft limit steps optional features down their ladder
//! ([`FeatureBuilder::ladder`](crate::FeatureBuilder::ladder)), crossing the hard limit pauses them (or
//! switches them off, see [`Budget::off_at_hard`]). A budget set on a feature with
//! [`FeatureBuilder::budget`](crate::FeatureBuilder::budget) does the same for that feature only; an
//! essential feature is only ever paused. Limits are left with hysteresis: a level ends when the value
//! is below 85 % of its limit and the level has lasted at least 5 seconds (see
//! [`GuardBuilder::hysteresis`](crate::GuardBuilder::hysteresis)), so nothing flaps.
//!
//! RustGuard never ends the program and never forces memory to be freed: the program does the work
//! (it reads [`Feature::state`](crate::Feature::state) or listens with
//! [`Feature::on_change`](crate::Feature::on_change)).

use crate::recorder::Category;

/// What a budget counts.
///
/// ```
/// use norse_rustguard::{Budget, Resource};
///
/// assert_eq!(Budget::new(Resource::Threads, 64, 128), Budget::threads(64, 128));
/// assert_eq!(Resource::Rss.name(), "rss");
/// assert_eq!(Resource::Custom("queue_len").name(), "queue_len");
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resource {
    /// Memory the program uses (resident set size), in bytes. Needs `/proc/self/statm`.
    Rss,
    /// Bytes reserved with [`Feature::reserve`](crate::Feature::reserve) and not yet given back (for a
    /// process budget: by all features together).
    Reserved,
    /// Processor time in percent of one core (`150` = one and a half cores). Needs `/proc/self/stat`.
    CpuPercent,
    /// Threads of the program. Needs `/proc/self/stat`.
    Threads,
    /// Open files (file descriptors) of the program. Needs `/proc/self/fd`.
    Fds,
    /// A value the program measures itself and reports with [`Guard::measure`](crate::Guard::measure).
    Custom(&'static str),
}

impl Resource {
    /// A short name for records and tools: `rss`, `reserved`, `cpu`, `threads`, `fds`, or the custom name.
    pub fn name(self) -> &'static str {
        match self {
            Resource::Rss => "rss",
            Resource::Reserved => "reserved",
            Resource::CpuPercent => "cpu",
            Resource::Threads => "threads",
            Resource::Fds => "fds",
            Resource::Custom(n) => n,
        }
    }

    /// The words used in sentences: "memory", "processor time", ...
    pub(crate) fn noun(self) -> &'static str {
        match self {
            Resource::Rss => "memory",
            Resource::Reserved => "reserved memory",
            Resource::CpuPercent => "processor time",
            Resource::Threads => "threads",
            Resource::Fds => "open files",
            Resource::Custom(n) => n,
        }
    }

    pub(crate) fn category(self) -> Category {
        match self {
            Resource::Rss | Resource::Reserved => Category::MEMORY,
            Resource::CpuPercent => Category::CPU,
            Resource::Threads => Category::THREAD,
            Resource::Fds | Resource::Custom(_) => Category::SYSTEM,
        }
    }

    pub(crate) fn is_bytes(self) -> bool {
        matches!(self, Resource::Rss | Resource::Reserved)
    }

    /// A value with its unit: `812 MiB`, `140 %`, `37`.
    pub(crate) fn show(self, v: u64) -> String {
        if self.is_bytes() {
            if v >= 1 << 20 {
                format!("{} MiB", v >> 20)
            } else {
                format!("{} KiB", v.div_ceil(1024))
            }
        } else if self == Resource::CpuPercent {
            format!("{v} %")
        } else {
            v.to_string()
        }
    }
}

/// What happens to a feature above the hard limit.
///
/// ```
/// use norse_rustguard::{AtHard, Budget};
///
/// assert_eq!(Budget::rss_mib(512, 1024).at_hard, AtHard::Pause);
/// assert_eq!(Budget::rss_mib(512, 1024).off_at_hard().at_hard, AtHard::Off);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum AtHard {
    /// Paused until the value is low again (the default).
    #[default]
    Pause,
    /// Switched off until the value is low again. An essential feature is only paused.
    Off,
}

/// A soft and a hard limit. See the module documentation.
///
/// ```
/// use norse_rustguard::{Budget, GuardBuilder};
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-budget");
/// let guard = GuardBuilder::new("demo")
///     .process_budget(Budget::rss_mib(768, 1536)) // the whole program: soft 768 MiB, hard 1.5 GiB
/// #   .state_dir(&dir)
///     .start_detached();
/// let images = guard
///     .feature("images", "Keeps decoded pictures in memory")
///     .budget(Budget::reserved_mib(64, 128)) // this feature's reservations
///     .register();
/// assert!(images.reserve(256 << 20).is_err()); // over the hard limit: refused before allocating
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// What is counted.
    pub resource: Resource,
    /// The soft limit: optional features step down their ladder.
    pub soft: u64,
    /// The hard limit: optional features are paused (or switched off).
    pub hard: u64,
    /// What happens above the hard limit.
    pub at_hard: AtHard,
}

impl Budget {
    /// A budget on any resource. `soft` is lowered to `hard` when it is higher.
    pub fn new(resource: Resource, soft: u64, hard: u64) -> Self {
        Budget {
            resource,
            soft: soft.min(hard),
            hard,
            at_hard: AtHard::Pause,
        }
    }

    /// Memory the program uses, limits in MiB.
    pub fn rss_mib(soft: u64, hard: u64) -> Self {
        Self::rss_bytes(soft.saturating_mul(1 << 20), hard.saturating_mul(1 << 20))
    }

    /// Memory the program uses, limits in bytes.
    pub fn rss_bytes(soft: u64, hard: u64) -> Self {
        Self::new(Resource::Rss, soft, hard)
    }

    /// Reserved memory, limits in MiB.
    pub fn reserved_mib(soft: u64, hard: u64) -> Self {
        Self::reserved_bytes(soft.saturating_mul(1 << 20), hard.saturating_mul(1 << 20))
    }

    /// Reserved memory, limits in bytes.
    pub fn reserved_bytes(soft: u64, hard: u64) -> Self {
        Self::new(Resource::Reserved, soft, hard)
    }

    /// Processor time in percent of one core.
    pub fn cpu_percent(soft: u64, hard: u64) -> Self {
        Self::new(Resource::CpuPercent, soft, hard)
    }

    /// Number of threads.
    pub fn threads(soft: u64, hard: u64) -> Self {
        Self::new(Resource::Threads, soft, hard)
    }

    /// Number of open files.
    pub fn fds(soft: u64, hard: u64) -> Self {
        Self::new(Resource::Fds, soft, hard)
    }

    /// A value the program reports with [`Guard::measure`](crate::Guard::measure).
    pub fn custom(name: &'static str, soft: u64, hard: u64) -> Self {
        Self::new(Resource::Custom(name), soft, hard)
    }

    /// Above the hard limit, switch features off instead of pausing them.
    #[must_use]
    pub fn off_at_hard(mut self) -> Self {
        self.at_hard = AtHard::Off;
        self
    }
}

/// Hysteresis: a level is entered at 100 % of its limit and left below `exit_percent` of it, after
/// it has lasted at least `dwell_ms`. Going up is immediate (protection first).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Hysteresis {
    pub(crate) exit_percent: u64,
    pub(crate) dwell_ms: u64,
}

impl Default for Hysteresis {
    fn default() -> Self {
        Hysteresis {
            exit_percent: 85,
            dwell_ms: 5_000,
        }
    }
}

/// The level of one budget: 0 below soft, 1 above soft, 2 above hard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Watch {
    pub(crate) level: u8,
    pub(crate) since_ms: u64,
    pub(crate) value: Option<u64>,
}

impl Watch {
    /// Feeds a new value. Returns `(old, new)` when the level changed.
    pub(crate) fn update(
        &mut self,
        v: u64,
        b: &Budget,
        h: Hysteresis,
        now_ms: u64,
    ) -> Option<(u8, u8)> {
        self.value = Some(v);
        let up = if v >= b.hard {
            2
        } else if v >= b.soft {
            1
        } else {
            0
        };
        let old = self.level;
        if up > old {
            self.level = up;
            self.since_ms = now_ms;
            return Some((old, up));
        }
        let exit = |limit: u64| limit.saturating_mul(h.exit_percent) / 100;
        let stay = if v >= exit(b.hard) {
            2
        } else if v >= exit(b.soft) {
            1
        } else {
            0
        };
        let down = stay.min(old);
        if down < old && now_ms.saturating_sub(self.since_ms) >= h.dwell_ms {
            self.level = down;
            self.since_ms = now_ms;
            return Some((old, down));
        }
        None
    }
}
