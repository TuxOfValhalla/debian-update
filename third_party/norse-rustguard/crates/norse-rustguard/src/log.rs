//! `log` bridge (Cargo feature `log`): warnings and errors of crates that use `log` go into the
//! RustGuard log (category `LIB`), at most 5 per minute per call site, like the `tracing` layer.
//!
//! ```
//! // With a logger of your own: everything still goes there, and warnings and errors also here.
//! // log::set_boxed_logger(Box::new(norse_rustguard::log::tee(Box::new(my_logger))))?;
//! // Without one:
//! // log::set_boxed_logger(Box::new(norse_rustguard::log::tee_only()))?;
//! log::set_max_level(log::LevelFilter::Warn); // at least WARN, or the warnings never arrive
//! ```

use crate::guard::Guard;
use crate::json::Value;
use crate::libmsg::{self, RateLimit};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};

/// A bridge was made (for the `doctor()` check of `log::max_level()`).
static MADE: AtomicBool = AtomicBool::new(false);

/// True when a bridge was made and `log::max_level()` would keep warnings from it.
pub(crate) fn level_too_low() -> bool {
    MADE.load(Ordering::Relaxed) && ::log::max_level() < ::log::LevelFilter::Warn
}

/// A `log::Log` that passes every record to the program's own logger (when there is one) and writes
/// warnings and errors into the RustGuard log.
///
/// ```
/// use norse_rustguard::{GuardBuilder, LogConfig, recorder::read_records};
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-log-tee");
/// let guard = GuardBuilder::new("demo").log(LogConfig::dir(&dir)).start_detached();
/// let tee = norse_rustguard::log::tee_only().guard(&guard); // this guard, not the process default
/// let record = log::Record::builder()
///     .level(log::Level::Error)
///     .target("db")
///     .args(format_args!("the connection was lost"))
///     .build();
/// log::Log::log(&tee, &record);
/// assert!(read_records(guard.log_path().unwrap())?.iter().any(|r| r.msg.contains("connection")));
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct Tee {
    inner: Option<Box<dyn ::log::Log>>,
    guard: Option<Guard>,
    limit: RateLimit,
}

impl std::fmt::Debug for Tee {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tee")
            .field("inner", &self.inner.is_some())
            .finish_non_exhaustive()
    }
}

/// Passes every record to `inner` and writes warnings and errors to the process default guard.
///
/// ```
/// struct Stderr;
///
/// impl log::Log for Stderr {
///     fn enabled(&self, _: &log::Metadata<'_>) -> bool {
///         true
///     }
///     fn log(&self, r: &log::Record<'_>) {
///         eprintln!("{} {}", r.level(), r.args());
///     }
///     fn flush(&self) {}
/// }
///
/// log::set_boxed_logger(Box::new(norse_rustguard::log::tee(Box::new(Stderr))))?;
/// log::set_max_level(log::LevelFilter::Info);
/// log::info!("only on stderr");
/// log::warn!("on stderr and in the RustGuard log");
/// # Ok::<(), log::SetLoggerError>(())
/// ```
pub fn tee(inner: Box<dyn ::log::Log>) -> Tee {
    MADE.store(true, Ordering::Relaxed);
    Tee {
        inner: Some(inner),
        guard: None,
        limit: RateLimit::default(),
    }
}

/// Only writes warnings and errors to the process default guard (for a program without a logger).
///
/// ```
/// log::set_boxed_logger(Box::new(norse_rustguard::log::tee_only()))?;
/// log::set_max_level(log::LevelFilter::Warn); // at least Warn, or the warnings never arrive
/// log::warn!("the cache folder is missing"); // goes into the RustGuard log
/// # Ok::<(), log::SetLoggerError>(())
/// ```
pub fn tee_only() -> Tee {
    MADE.store(true, Ordering::Relaxed);
    Tee {
        inner: None,
        guard: None,
        limit: RateLimit::default(),
    }
}

impl Tee {
    /// Writes to this guard instead of the process default (for example in a test).
    #[must_use]
    pub fn guard(mut self, guard: &Guard) -> Self {
        self.guard = Some(guard.clone());
        self
    }
}

fn ours(m: &::log::Metadata<'_>) -> bool {
    m.level() <= ::log::Level::Warn && !libmsg::is_ours(m.target())
}

impl ::log::Log for Tee {
    fn enabled(&self, m: &::log::Metadata<'_>) -> bool {
        ours(m) || self.inner.as_ref().is_some_and(|i| i.enabled(m))
    }

    fn log(&self, r: &::log::Record<'_>) {
        if let Some(i) = &self.inner {
            i.log(r);
        }
        if !ours(r.metadata()) {
            return;
        }
        let mut h = DefaultHasher::new();
        (r.target(), r.file(), r.line()).hash(&mut h);
        let mut data = Value::object();
        if let (Some(module), Some(line)) = (r.module_path(), r.line()) {
            data.insert("at", format!("{module}:{line}"));
        }
        let current;
        let guard = match &self.guard {
            Some(g) => g,
            None => {
                current = Guard::current();
                &current
            }
        };
        let error = r.level() == ::log::Level::Error;
        let msg = r.args().to_string();
        libmsg::write(guard, &self.limit, h.finish(), error, r.target(), msg, data);
    }

    fn flush(&self) {
        if let Some(i) = &self.inner {
            i.flush();
        }
    }
}
