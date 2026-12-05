//! How hard pressed the computer is for memory, in four levels, from a [`Sample`].
//!
//! The thresholds are defaults chosen for desktop programs (not measured on many machines):
//!
//! | Level | Free memory (`MemAvailable`) | PSI memory `avg10` | cgroup memory use | cgroup events since last sample |
//! |---|---|---|---|---|
//! | `Critical` | under 5 % | `full` 10 % or more | 95 % of `memory.max` or more | an out-of-memory kill |
//! | `High` | under 10 % | `some` 20 % or more, or `full` 2 % or more | 90 % or more | `high` or `max` grew |
//! | `Elevated` | under 20 % | `some` 5 % or more | 80 % or more | |
//! | `Calm` | otherwise, and when nothing can be read | | | |

use crate::sampler::{CgroupEvents, Sample};
use std::fmt;

/// How hard pressed the computer is for memory. Ordered: `Calm < Elevated < High < Critical`.
///
/// ```
/// use norse_rustguard::{Guard, Pressure};
///
/// assert!(Pressure::Calm < Pressure::Critical);
/// if Guard::current().pressure() >= Pressure::High {
///     // skip optional work until memory is less short
/// }
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Pressure {
    /// Nothing to worry about (also when nothing can be measured).
    #[default]
    Calm,
    /// Memory is getting short.
    Elevated,
    /// Memory is short; programs are waiting for it.
    High,
    /// The computer is close to running out of memory.
    Critical,
}

impl Pressure {
    /// Lower-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Pressure::Calm => "calm",
            Pressure::Elevated => "elevated",
            Pressure::High => "high",
            Pressure::Critical => "critical",
        }
    }

    /// The level that `sample` shows, given the cgroup events of the previous sample.
    pub(crate) fn of(sample: &Sample, previous: Option<CgroupEvents>) -> Pressure {
        let mut p = Pressure::Calm;
        let mut at_least = |l: Pressure| p = p.max(l);
        if let Some(free) = sample.mem_available_percent() {
            if free < 5 {
                at_least(Pressure::Critical);
            } else if free < 10 {
                at_least(Pressure::High);
            } else if free < 20 {
                at_least(Pressure::Elevated);
            }
        }
        if let Some(psi) = sample.psi_memory {
            let full = psi.full_avg10.unwrap_or(0);
            if full >= 1000 {
                at_least(Pressure::Critical);
            } else if psi.some_avg10 >= 2000 || full >= 200 {
                at_least(Pressure::High);
            } else if psi.some_avg10 >= 500 {
                at_least(Pressure::Elevated);
            }
        }
        if let Some(used) = sample.cgroup_memory_percent() {
            if used >= 95 {
                at_least(Pressure::Critical);
            } else if used >= 90 {
                at_least(Pressure::High);
            } else if used >= 80 {
                at_least(Pressure::Elevated);
            }
        }
        if let (Some(now), Some(before)) = (sample.cgroup_events, previous) {
            if now.oom_kill > before.oom_kill {
                at_least(Pressure::Critical);
            } else if now.high > before.high || now.max > before.max {
                at_least(Pressure::High);
            }
        }
        p
    }
}

impl fmt::Display for Pressure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
