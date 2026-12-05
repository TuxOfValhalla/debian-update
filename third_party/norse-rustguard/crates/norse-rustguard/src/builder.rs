//! Building a guard: profiles, the builder, and what `start()` does.

use crate::budget::{Budget, Hysteresis};
use crate::check::{Check, Event, GuardSet};
use crate::doctor::Finding;
use crate::engine::{Engine, ResConfig};
use crate::env::Overrides;
use crate::error::StartError;
use crate::guard::{Active, CLAIMED, Guard, Inner, Mode, bind_pending, publish_default};
use crate::journal::Journal;
use crate::recorder::writer::{Writer, WriterConfig};
use crate::recorder::{LOG_FILE, LogConfig, Target, file};
use crate::sys::Sys;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Default settings for a kind of program. Profiles choose defaults; Cargo features never change
/// behaviour.
///
/// ```
/// use norse_rustguard::{GuardBuilder, Profile};
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-profile");
/// let guard = GuardBuilder::new("myapp")
///     .profile(Profile::Desktop) // log kept 7 days, at most 4 MiB
/// #   .state_dir(&dir)
///     .start_detached();
/// assert_eq!(guard.describe().profile, Profile::Desktop);
/// assert_eq!(Profile::default(), Profile::Cli);
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Profile {
    /// Command-line tools (the default): log kept 7 days, at most 1 MiB.
    #[default]
    Cli,
    /// Desktop programs: log kept 7 days, at most 4 MiB.
    Desktop,
    /// Background services run by a user: log kept 14 days, at most 16 MiB.
    Service,
    /// Small, short-lived helper processes started by a bigger program (a capture helper, a `--kill`
    /// command, a hook): RustGuard starts **no thread** at all, every record is written at once on the
    /// calling thread, and the crash journal is on. Budgets are checked only when the helper calls
    /// [`Guard::tick_now`](crate::Guard::tick_now).
    ///
    /// The helper may share the log with its main program (same program name): each record is one
    /// write of one line with its own process id, and clean-up runs under the shared lock. So that a
    /// helper never removes records its main program still keeps, a helper removes nothing by age and
    /// shortens the log only when it grows past a coarse safety limit of 16 MiB (to half of that); the
    /// main program does the usual clean-up. A helper that should clean up like its main program says
    /// so with [`LogConfig::limits_of`](crate::LogConfig::limits_of).
    Helper,
}

/// Size limit of a [`Profile::Helper`] log that has no limits of its own: larger than the limit of
/// every other profile, so a helper never shortens a shared log further than its main program would.
pub(crate) const HELPER_SAFETY_BYTES: u64 = 16 << 20;

impl Profile {
    /// Lower-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Cli => "cli",
            Profile::Desktop => "desktop",
            Profile::Service => "service",
            Profile::Helper => "helper",
        }
    }

    /// RustGuard may start its own threads (the writer, the sampler) under this profile.
    fn uses_threads(self) -> bool {
        self != Profile::Helper
    }

    /// The log limits of this profile: the size cap in bytes and how long records are kept (`None`:
    /// records are never removed by age, only by size).
    pub(crate) fn log_limits(self) -> (u64, Option<Duration>) {
        let days = |d: u64| Some(Duration::from_secs(d * 24 * 3600));
        match self {
            Profile::Cli => (1 << 20, days(7)),
            Profile::Desktop => (4 << 20, days(7)),
            Profile::Service => (16 << 20, days(14)),
            Profile::Helper => (HELPER_SAFETY_BYTES, None),
        }
    }
}

/// Sets up a guard. Use `norse_rustguard::builder!()` to fill in the program name and version.
///
/// ```
/// use norse_rustguard::{Budget, GuardBuilder, Profile};
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-guard-builder");
/// let guard = GuardBuilder::new("myapp") // or norse_rustguard::builder!(): name and version from Cargo.toml
///     .version("1.2.0")
///     .profile(Profile::Desktop)
///     .process_budget(Budget::rss_mib(768, 1536))
/// #   .state_dir(&dir)
///     .start_detached(); // in main(): .start(), which also makes it the process default
/// assert_eq!(guard.describe().version, "1.2.0");
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[must_use = "a guard only exists after start()"]
pub struct GuardBuilder {
    app: String,
    version: String,
    profile: Option<Profile>,
    log: LogConfig,
    state_dir: Option<PathBuf>,
    checks: GuardSet,
    panic_hook: bool,
    env_overrides: bool,
    caller_is_binary: bool,
    as_application: bool,
    allow_untested: bool,
    sys: Option<Sys>,
    res: ResConfig,
    sampler_set: bool,
}

impl GuardBuilder {
    /// A builder for the program `app` (used in the log and as the state folder name).
    pub fn new(app: impl Into<String>) -> Self {
        GuardBuilder {
            app: app.into(),
            version: String::new(),
            profile: None,
            log: LogConfig::default(),
            state_dir: None,
            checks: GuardSet::default(),
            panic_hook: true,
            env_overrides: true,
            caller_is_binary: true,
            as_application: false,
            allow_untested: false,
            sys: None,
            res: ResConfig::default(),
            sampler_set: false,
        }
    }

    /// A budget for the whole program (memory, processor time, threads, open files, reservations or
    /// a value of its own). Above the soft limit optional features step down their ladder, one step at
    /// a time; above the hard limit they are paused (or switched off, [`Budget::off_at_hard`]).
    /// Essential features are left alone. Setting a budget starts the sampler (one thread, once a
    /// second) and makes RustGuard also react when the computer runs short of memory (see
    /// [`system_pressure`](Self::system_pressure)). May be called more than once.
    pub fn process_budget(mut self, b: Budget) -> Self {
        self.res.budgets.push(b);
        self
    }

    /// How often the sampler measures (default: every second). It runs only when a budget, a watched
    /// thread or a hold until the pressure is lower needs it, or when this is called.
    /// `Duration::ZERO` switches the sampler thread off: the program then calls
    /// [`Guard::tick_now`] itself.
    pub fn sampler(mut self, every: Duration) -> Self {
        self.res.every = (!every.is_zero()).then_some(every);
        self.sampler_set = !every.is_zero();
        self
    }

    /// Hysteresis of budgets and pressure (default: leave a level below 85 % of its limit, and only
    /// after it has lasted 5 seconds; at most one ladder step per 5 seconds).
    pub fn hysteresis(mut self, exit_percent: u8, dwell: Duration) -> Self {
        self.res.hysteresis = Hysteresis {
            exit_percent: u64::from(exit_percent.min(100)),
            dwell_ms: u64::try_from(dwell.as_millis()).unwrap_or(u64::MAX),
        };
        self
    }

    /// When a budget is set, also step down and pause optional features while the computer is short
    /// of memory (free memory, memory pressure, the cgroup's limit; see [`Pressure`](crate::Pressure)).
    /// Default: yes.
    pub fn system_pressure(mut self, on: bool) -> Self {
        self.res.system_pressure = on;
        self
    }

    /// The program version (shown in `describe()`).
    pub fn version(mut self, v: impl Into<String>) -> Self {
        self.version = v.into();
        self
    }

    /// Default settings for this kind of program.
    pub fn profile(mut self, p: Profile) -> Self {
        self.profile = Some(p);
        self
    }

    /// Where the log goes and how much is kept.
    pub fn log(mut self, cfg: LogConfig) -> Self {
        self.log = cfg;
        self
    }

    /// The folder for the log and the crash journal (default `$XDG_STATE_HOME/<app>`).
    pub fn state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(dir.into());
        self
    }

    /// Adds a guard: a check that may hold or veto. This is the only way to give a check that power.
    pub fn guard(mut self, check: impl Check + 'static) -> Self {
        self.checks.add(Box::new(check), true);
        self
    }

    /// Adds a check that only gives notes (its holds and vetoes are reported as notes).
    pub fn check(mut self, check: impl Check + 'static) -> Self {
        self.checks.add(Box::new(check), false);
        self
    }

    /// Install the panic hook when this becomes the process default (default: yes). The hook calls
    /// the hook that was installed before it.
    pub fn panic_hook(mut self, on: bool) -> Self {
        self.panic_hook = on;
        self
    }

    /// Read the `RUSTGUARD` environment variable (default: yes). It can only make things stricter.
    pub fn overrides_from_env(mut self, on: bool) -> Self {
        self.env_overrides = on;
        self
    }

    /// Used by `builder!()`: `Some(name)` when called from a binary, `None` from a library.
    #[doc(hidden)]
    pub fn __caller(mut self, bin_name: Option<&'static str>) -> Self {
        self.caller_is_binary = bin_name.is_some() || self.as_application;
        self
    }

    /// Says that this guard belongs to the application, even though `builder!()` is called from a
    /// library: use it when the program's engine lives in its own library crate and `main()` only calls
    /// into it. [`start`](Self::start) then makes this guard the process default with the panic hook,
    /// as from a binary. Only one guard per process can be the default; a second one stays detached and
    /// `doctor()` says so. Other libraries keep using [`Guard::current`](crate::Guard::current).
    ///
    /// ```no_run
    /// // In the engine library, called once by the program's main():
    /// pub fn start_engine() -> norse_rustguard::Guard {
    ///     norse_rustguard::builder!().as_application().start()
    /// }
    /// ```
    pub fn as_application(mut self) -> Self {
        self.as_application = true;
        self.caller_is_binary = true;
        self
    }

    /// Lets features with [`Require::known_good`](crate::Require::known_good) run on an `Unknown`
    /// combination as if it were `Yellow` (on, one INFO record, and a crash is remembered for the next
    /// start). A `Red` combination stays off. Default: no. Only the program decides this (for example
    /// from its own settings, after asking the user); the `RUSTGUARD` variable can never allow it.
    ///
    /// ```
    /// use norse_rustguard::{GuardBuilder, Matrix, Require, testkit::FakeSystem};
    ///
    /// let fake = FakeSystem::new();
    /// let user_said_try_it = true; // from the program's own settings
    /// let guard = GuardBuilder::new("demo")
    ///     .allow_untested(user_said_try_it)
    ///     .testkit(&fake)
    ///     .start_detached();
    /// let empty = Matrix::builder().build(); // nothing is known: every combination is unknown
    /// let direct = guard
    ///     .feature("capture.direct", "Takes screenshots directly from the compositor")
    ///     .requires(Require::known_good(&empty))
    ///     .register();
    /// assert!(direct.is_enabled());
    /// assert!(fake.records().iter().any(|r| r.ev == "feature.untested"));
    /// ```
    pub fn allow_untested(mut self, allow: bool) -> Self {
        self.allow_untested = allow;
        self
    }

    /// Runs the guard against a fake system: a temporary state folder, a manual clock, records kept in
    /// memory and no threads.
    #[cfg(any(test, feature = "testkit"))]
    #[cfg_attr(docsrs, doc(cfg(feature = "testkit")))]
    pub fn testkit(mut self, fake: &crate::testkit::FakeSystem) -> Self {
        self.sys = Some(fake.sys());
        self
    }

    /// Unit tests only: a test-kit system that may start threads (the sampler thread).
    #[cfg(all(test, rustguard_repo_tests))]
    pub(crate) fn testkit_with_threads(mut self, fake: &crate::testkit::FakeSystem) -> Self {
        let mut sys = fake.sys();
        sys.threads = true;
        self.sys = Some(sys);
        self
    }

    /// Starts the guard and makes it the process default with the panic hook. Never fails: when
    /// something is missing (for example the log folder cannot be written) it keeps running with less
    /// and says so in `describe()` and `doctor()`.
    pub fn start(self) -> Guard {
        self.build(true)
    }

    /// Like [`start`](Self::start), but fails when the state folder cannot be created or written.
    pub fn try_start(self) -> Result<Guard, StartError> {
        let sys = self.sys.clone().unwrap_or_else(Sys::real);
        if let Some(dir) = self.resolve_dir(&sys) {
            file::ensure_dir(&dir, sys.euid()).map_err(StartError::StateDir)?;
            let probe = dir.join(format!(".rustguard-probe-{}", std::process::id()));
            file::create_new(&probe).map_err(StartError::StateDir)?;
            let _ = std::fs::remove_file(&probe);
        }
        Ok(self.build(true))
    }

    /// Starts a separate guard: not the process default and without a panic hook. Useful in tests and
    /// for tools that run several guards.
    pub fn start_detached(self) -> Guard {
        self.build(false)
    }

    fn resolve_dir(&self, sys: &Sys) -> Option<PathBuf> {
        match &self.log.target {
            Target::Dir(d) => Some(d.clone()),
            _ => Some(
                self.state_dir
                    .clone()
                    .unwrap_or_else(|| sys.default_state_dir(&self.app)),
            ),
        }
    }

    fn build(self, attach: bool) -> Guard {
        let mut sys = self.sys.clone().unwrap_or_else(Sys::real);
        let profile = self.profile.unwrap_or_default();
        // Neither the writer thread nor the sampler thread is ever started under this profile.
        sys.threads &= profile.uses_threads();
        let overrides = if self.env_overrides {
            Overrides::parse(sys.env.get("RUSTGUARD"))
        } else {
            Overrides::default()
        };
        if overrides.all_off {
            return Guard {
                inner: Arc::new_cyclic(|me| {
                    Inner::noop(
                        me.clone(),
                        self.app,
                        self.version,
                        "RUSTGUARD=off",
                        overrides,
                    )
                }),
                flush_on_drop: false,
            };
        }
        let state_dir = self.resolve_dir(&sys);
        let uid = sys.euid();
        let log_path = match self.log.target {
            Target::Off => None,
            _ => state_dir.as_ref().map(|d| d.join(LOG_FILE)),
        };
        // Limits: set on the log config, else those of `LogConfig::limits_of`, else the profile's.
        let (max_bytes, retention) = self.log.limits.unwrap_or(profile).log_limits();
        let writer = Writer::new(WriterConfig {
            path: log_path,
            uid,
            max_bytes: self.log.max_bytes.unwrap_or(max_bytes),
            retention: self.log.retention.or(retention),
            app: self.app.clone(),
            redactor: sys.redactor(),
            clock: Arc::clone(&sys.clock),
            threads: sys.threads,
            capture: sys.capture.clone(),
        });
        if profile == Profile::Helper {
            // A helper has no writer thread to do the age check when idle: do it now, but only when
            // it has an age limit (`LogConfig::limits_of` or `retention`) and the oldest record is
            // past it (one short read otherwise).
            writer.maintain_if_old();
        }
        let journal = state_dir
            .as_ref()
            .map(|d| Journal::new(d.join("journal"), uid));
        let crashed = journal
            .as_ref()
            .map(|j| j.take_crashed(&sys))
            .unwrap_or_default();

        let mut findings = Vec::new();
        let mut mode = Mode::Detached;
        // A test-kit guard never becomes the process default: tests must not share global state.
        if attach && sys.capture.is_none() {
            if !self.caller_is_binary {
                findings.push(Finding::warn(
                    "init!() was called from a library, so this guard is not the process default and installs no panic hook.",
                    Some("Call init!() in the program's main(), or builder!().as_application().start() when the program's engine lives in a library; other libraries use Guard::current()."),
                ));
            } else if CLAIMED.swap(true, Ordering::SeqCst) {
                findings.push(Finding::warn(
                    "Another guard is already the process default, so this one installs no panic hook.",
                    Some("Start one guard per program and use Guard::current() elsewhere."),
                ));
            } else {
                mode = Mode::Default;
            }
        }
        let owns_panic_hook =
            mode == Mode::Default && self.panic_hook && !crate::panic::installed();
        for c in &crashed {
            findings.push(Finding::warn(
                format!(
                    "Last time \"{}\" stopped the program, so it starts switched off this time.",
                    c.feature
                ),
                None,
            ));
        }
        if !overrides.off.is_empty() {
            findings.push(Finding::info(
                format!("RUSTGUARD switches off: {}.", overrides.off.join(", ")),
                None,
            ));
        }
        if !overrides.ignored.is_empty() {
            findings.push(Finding::warn(
                format!(
                    "RUSTGUARD can only switch things off; this part was ignored: {}.",
                    overrides.ignored.join(", ")
                ),
                Some("Use RUSTGUARD=off or RUSTGUARD=\"<feature>=off,...\"."),
            ));
        }

        let sampling = !self.res.budgets.is_empty() || self.sampler_set;
        let inner = Arc::new_cyclic(|me| Inner {
            app: self.app,
            version: self.version,
            profile,
            mode,
            noop_reason: "",
            sys,
            state_dir,
            writer: Some(writer),
            journal,
            checks: self.checks,
            features: Mutex::new(Vec::new()),
            facts: Mutex::new(Vec::new()),
            findings: Mutex::new(findings),
            app_findings: Mutex::new(Vec::new()),
            overrides,
            crashed: Mutex::new(crashed),
            active: Mutex::new(Active::default()),
            owns_panic_hook,
            as_application: self.as_application,
            allow_untested: self.allow_untested,
            me: me.clone(),
            res: self.res,
            engine: Mutex::new(Engine::default()),
            sampling: AtomicBool::new(false),
            sampler_thread: AtomicBool::new(false),
            beats: Mutex::new(Vec::new()),
            pending: None,
        });
        if sampling {
            inner.enable_sampling();
        }
        if mode == Mode::Default {
            publish_default(&inner);
            if owns_panic_hook {
                crate::panic::install();
            }
            bind_pending(&inner);
        }
        inner.dispatch_internal(Event::Startup);
        Guard {
            inner,
            flush_on_drop: true,
        }
    }
}
