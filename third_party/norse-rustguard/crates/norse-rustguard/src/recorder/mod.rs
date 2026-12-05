//! The flight recorder: one JSON object per line (JSONL), bounded, redacted, readable by people.
//!
//! A record looks like this (format `v1`; keys are the shared contract, readers ignore unknown keys):
//!
//! ```json
//! {"ts":"2026-11-01T12:03:04.512Z","app":"myapp","v":1,"pid":4242,"feat":"capture.direct","cat":"FEATURE","lvl":"VETO","ev":"feature.off","scope":"capture.direct","msg":"Direct capture stopped the program last time, so it is switched off for this run.","d":{"cause":"crash-journal"}}
//! ```
//!
//! Important records (a state change, a hold, a veto, a panic) are written synchronously with one
//! `write` on the caller's thread, so they survive `std::process::exit`. Everything else goes through a
//! bounded queue to a writer thread that is started on the first such record; a full queue never
//! blocks: the record is dropped and counted, and a summary record says how many were lost. An
//! important record first waits (briefly, with a deadline) until the records queued before it are
//! written, so the file keeps the order in which one process made its records.

mod contract;
pub(crate) mod file;
pub(crate) mod read;
mod redact;
mod rotate;
pub(crate) mod time;
pub(crate) mod writer;

pub use read::{parse_line, read_records};
pub use redact::{Redactor, sensitive};

use crate::Text;
use crate::json::{Value, write_str};
use std::borrow::Cow;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

/// The current record format version (`v`).
///
/// ```
/// use norse_rustguard::recorder::{FORMAT_VERSION, parse_line};
///
/// let line = r#"{"ts":"2026-11-01T12:03:04.512Z","app":"myapp","v":1,"cat":"APP","lvl":"INFO","msg":"Started."}"#;
/// assert_eq!(parse_line(line).unwrap().v, Some(FORMAT_VERSION));
/// ```
pub const FORMAT_VERSION: u64 = 1;

/// A record line is written with one `write` and stays under this size; a bigger record loses its
/// data first, then its message is shortened.
///
/// ```
/// use norse_rustguard::{Category, Level, Record, recorder::MAX_RECORD_BYTES};
///
/// let big = Record::new(Category::APP, Level::Info, "big", "x".repeat(10_000));
/// assert!(big.to_line().len() <= MAX_RECORD_BYTES);
/// ```
pub const MAX_RECORD_BYTES: usize = 4000;

/// How serious a record is.
///
/// ```
/// use norse_rustguard::Level;
///
/// assert!(Level::Warn < Level::Error);
/// assert_eq!(Level::parse("warning"), Some(Level::Warn));
/// assert_eq!(Level::Hold.to_string(), "HOLD");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Level {
    /// Something worth knowing; nothing is wrong.
    Info,
    /// Something is not as it should be.
    Warn,
    /// Part of the program is held back for a while.
    Hold,
    /// Something was repaired automatically.
    Rescue,
    /// Part of the program was switched off or stopped.
    Veto,
    /// Something failed.
    Error,
}

impl Level {
    /// The level as written in a record.
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Hold => "HOLD",
            Level::Rescue => "RESCUE",
            Level::Veto => "VETO",
            Level::Error => "ERROR",
        }
    }

    /// Reads a level, trimmed and case-insensitive, with the contract aliases (`WARNING`, `BLOCKED`, ...).
    pub fn parse(s: &str) -> Option<Level> {
        let t = s.trim().to_ascii_uppercase();
        Some(match t.as_str() {
            "INFO" => Level::Info,
            "WARN" | "WARNING" => Level::Warn,
            "HOLD" | "HELD" => Level::Hold,
            "RESCUE" | "HEALED" => Level::Rescue,
            "VETO" | "BLOCKED" => Level::Veto,
            "ERROR" | "ERR" | "FAIL" | "FAILED" => Level::Error,
            _ => return None,
        })
    }

    /// Reads a level; an unknown level is read as `WARN` (shown, never hidden).
    pub fn parse_or_warn(s: &str) -> Level {
        Self::parse(s).unwrap_or(Level::Warn)
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a record is about. Categories are open: programs may use their own (`Category::new("CAPTURE")`).
///
/// The constants below are the contract categories of the log format. A record keeps its category as
/// written; [`contract`](Category::contract) reads any other category as `SYSTEM`.
///
/// ```
/// use norse_rustguard::{Category, Guard, Level};
///
/// let capture = Category::new("CAPTURE"); // a category of your own
/// assert_eq!(capture.contract(), "SYSTEM"); // how a reader that knows only the contract sees it
/// assert_eq!(Category::MEMORY.contract(), "MEMORY");
/// Guard::current().log(capture, Level::Info, "capture.backend", "Screenshots use the portal.");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Category(Text);

impl Category {
    /// A feature changed state.
    pub const FEATURE: Category = Category::new("FEATURE");
    /// A panic.
    pub const PANIC: Category = Category::new("PANIC");
    /// Memory use and reservations.
    pub const MEMORY: Category = Category::new("MEMORY");
    /// Processor use.
    pub const CPU: Category = Category::new("CPU");
    /// Threads.
    pub const THREAD: Category = Category::new("THREAD");
    /// The environment (desktop, session, facts).
    pub const ENV: Category = Category::new("ENV");
    /// Messages from libraries.
    pub const LIB: Category = Category::new("LIB");
    /// RustGuard itself and everything else.
    pub const SYSTEM: Category = Category::new("SYSTEM");
    /// Notes from the program.
    pub const APP: Category = Category::new("APP");
    /// Settings and configuration files.
    pub const CONFIG: Category = Category::new("CONFIG");

    /// A category with this name (use upper case, for example `"CAPTURE"`).
    pub const fn new(name: &'static str) -> Self {
        Category(Cow::Borrowed(name))
    }

    /// The name as written in a record.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The category in the shared contract: `SYSTEM`, `APP`, `FEATURE`, `PANIC`, `MEMORY`, `CPU`,
    /// `THREAD`, `ENV`, `LIB` or `CONFIG` (trimmed, case-insensitive), and `SYSTEM` for any other.
    pub fn contract(&self) -> &'static str {
        contract::category(&self.0)
    }

    pub(crate) fn from_text(s: &str) -> Self {
        Category(Cow::Owned(s.trim().to_ascii_uppercase()))
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One record.
///
/// ```
/// use norse_rustguard::{Category, Level, Record, recorder::parse_line};
///
/// let rec = Record::new(Category::APP, Level::Warn, "save.slow", "Saving took 4 seconds.")
///     .with_feature("save");
/// let line = rec.to_line(); // one JSON line, as written to the log
/// assert!(line.contains(r#""lvl":"WARN""#));
/// assert_eq!(parse_line(&line).unwrap().feat.as_deref(), Some("save"));
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    /// Time in milliseconds since the Unix epoch (UTC).
    pub ts_ms: i64,
    /// The program that wrote it.
    pub app: Option<String>,
    /// Format version.
    pub v: Option<u64>,
    /// Process id of the writer.
    pub pid: Option<u32>,
    /// The feature it is about.
    pub feat: Option<String>,
    /// A transaction id, when the writer groups records.
    pub txid: Option<String>,
    /// Category, as written (upper case). Use [`Category::contract`] for the contract reading.
    pub cat: Category,
    /// Level.
    pub lvl: Level,
    /// A stable event id, for example `feature.off`.
    pub ev: String,
    /// The scope it applies to.
    pub scope: Option<String>,
    /// One sentence for a person.
    pub msg: String,
    /// Extra data.
    pub d: Option<Value>,
}

impl Record {
    /// A record with the required fields; time 0 and no optional fields.
    pub fn new(cat: Category, lvl: Level, ev: impl Into<String>, msg: impl Into<String>) -> Self {
        Record {
            ts_ms: 0,
            app: None,
            v: None,
            pid: None,
            feat: None,
            txid: None,
            cat,
            lvl,
            ev: ev.into(),
            scope: None,
            msg: msg.into(),
            d: None,
        }
    }

    /// The feature the record is about (`feat`).
    #[must_use]
    pub fn with_feature(mut self, id: impl Into<String>) -> Self {
        self.feat = Some(id.into());
        self
    }

    /// The scope the record applies to (`scope`), for example a feature group such as `capture.*`.
    #[must_use]
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Extra data (`d`), normally an object: `Value::object().with("backend", "portal")`. Strings in
    /// it are redacted like the message. When the line would grow past [`MAX_RECORD_BYTES`] the data
    /// is replaced by `{"truncated":true}`.
    #[must_use]
    pub fn with_data(mut self, d: Value) -> Self {
        self.d = Some(d);
        self
    }

    /// The time as RFC 3339 UTC with milliseconds.
    pub fn timestamp(&self) -> String {
        time::format_ms(self.ts_ms)
    }

    /// The contract category (see [`Category::contract`]).
    pub fn contract_category(&self) -> &'static str {
        self.cat.contract()
    }

    /// The JSONL line with its newline, at most [`MAX_RECORD_BYTES`] long.
    pub fn to_line(&self) -> String {
        let line = self.encode();
        if line.len() <= MAX_RECORD_BYTES {
            return line;
        }
        let mut r = self.clone();
        r.d = Some(Value::object().with("truncated", true));
        for s in [&mut r.scope, &mut r.feat, &mut r.txid, &mut r.app]
            .into_iter()
            .flatten()
        {
            truncate(s, 200);
        }
        if r.ev.len() > 200 {
            r.ev = "oversized".into();
        }
        truncate(&mut r.msg, 1000);
        let line = r.encode();
        if line.len() <= MAX_RECORD_BYTES {
            return line;
        }
        // Only escapes can still make it too long (for example a message of control characters).
        truncate(&mut r.msg, 200);
        r.encode()
    }

    fn encode(&self) -> String {
        let mut o = String::with_capacity(256);
        o.push_str("{\"ts\":");
        write_str(&mut o, &self.timestamp());
        let opt = |o: &mut String, k: &str, v: &Option<String>| {
            if let Some(v) = v {
                o.push_str(",\"");
                o.push_str(k);
                o.push_str("\":");
                write_str(o, v);
            }
        };
        opt(&mut o, "app", &self.app);
        if let Some(v) = self.v {
            o.push_str(&format!(",\"v\":{v}"));
        }
        if let Some(p) = self.pid {
            o.push_str(&format!(",\"pid\":{p}"));
        }
        opt(&mut o, "feat", &self.feat);
        opt(&mut o, "txid", &self.txid);
        o.push_str(",\"cat\":");
        write_str(&mut o, self.cat.as_str());
        o.push_str(",\"lvl\":");
        write_str(&mut o, self.lvl.as_str());
        if !self.ev.is_empty() {
            o.push_str(",\"ev\":");
            write_str(&mut o, &self.ev);
        }
        opt(&mut o, "scope", &self.scope);
        o.push_str(",\"msg\":");
        write_str(&mut o, &self.msg);
        if let Some(d) = &self.d {
            o.push_str(",\"d\":");
            d.write_to(&mut o);
        }
        o.push_str("}\n");
        o
    }

    /// Applies the redactor to the message, the scope and every string inside `d`.
    pub(crate) fn redact(&mut self, r: &Redactor) {
        self.msg = r.redact(&self.msg);
        if let Some(s) = &mut self.scope {
            *s = r.redact(s);
        }
        if let Some(d) = &mut self.d {
            d.map_strings(&|s| r.redact(s));
        }
    }
}

fn truncate(s: &mut String, max: usize) {
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Default,
    Dir(PathBuf),
    Off,
}

/// Where the log goes and how much is kept.
///
/// ```
/// use norse_rustguard::{GuardBuilder, LogConfig};
/// use std::time::Duration;
///
/// let month = Duration::from_secs(30 * 24 * 3600);
/// let _keep_more = GuardBuilder::new("myapp").log(LogConfig::xdg_state().max_bytes(8 << 20).retention(month));
/// let _no_file = GuardBuilder::new("myapp").log(LogConfig::off());
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogConfig {
    pub(crate) target: Target,
    pub(crate) max_bytes: Option<u64>,
    pub(crate) retention: Option<Duration>,
    /// The profile whose limits apply instead of the guard's own ([`LogConfig::limits_of`]).
    pub(crate) limits: Option<crate::Profile>,
}

impl Default for LogConfig {
    fn default() -> Self {
        LogConfig::xdg_state()
    }
}

impl LogConfig {
    /// `$XDG_STATE_HOME/<app>/rustguard.log` (normally `~/.local/state/<app>/rustguard.log`); the
    /// default. Size and retention come from the profile.
    pub fn xdg_state() -> Self {
        Self::with_target(Target::Default)
    }

    /// `<dir>/rustguard.log`. The crash journal is kept in the same folder.
    ///
    /// ```
    /// use norse_rustguard::{GuardBuilder, LogConfig};
    ///
    /// let dir = std::env::temp_dir().join("rustguard-doc-logconfig-dir");
    /// let guard = GuardBuilder::new("demo").log(LogConfig::dir(&dir)).start_detached();
    /// assert_eq!(guard.log_path(), Some(dir.join("rustguard.log")));
    /// ```
    pub fn dir(dir: impl Into<PathBuf>) -> Self {
        Self::with_target(Target::Dir(dir.into()))
    }

    /// No log file. The crash journal still works.
    pub fn off() -> Self {
        Self::with_target(Target::Off)
    }

    fn with_target(target: Target) -> Self {
        LogConfig {
            target,
            max_bytes: None,
            retention: None,
            limits: None,
        }
    }

    /// The log is shortened to half this size when it grows past it.
    #[must_use]
    pub fn max_bytes(mut self, bytes: u64) -> Self {
        self.max_bytes = Some(bytes.max(16 * 1024));
        self
    }

    /// Records older than this are removed (at most once per run, never at start; a
    /// [`Profile::Helper`](crate::Profile::Helper) checks at start).
    #[must_use]
    pub fn retention(mut self, keep: Duration) -> Self {
        self.retention = Some(keep);
        self
    }

    /// Uses the size limit and the retention of `profile` instead of those of the guard's own
    /// profile. For a helper process that shares its main program's log: with the main program's
    /// limits it cleans up exactly as the main program does, no more. [`max_bytes`](Self::max_bytes)
    /// and [`retention`](Self::retention) still win over it.
    ///
    /// ```
    /// use norse_rustguard::{GuardBuilder, LogConfig, Profile};
    /// use std::time::Duration;
    ///
    /// // A helper of a desktop program: same log folder, same limits (7 days, 4 MiB).
    /// let dir = std::env::temp_dir().join("rustguard-doc-limits-of");
    /// let helper = GuardBuilder::new("myapp")
    ///     .profile(Profile::Helper)
    ///     .log(LogConfig::dir(&dir).limits_of(Profile::Desktop))
    ///     .start_detached();
    /// let d = helper.describe();
    /// assert_eq!(d.log_max_bytes, 4 << 20);
    /// assert_eq!(d.log_retention, Some(Duration::from_secs(7 * 24 * 3600)));
    /// ```
    #[must_use]
    pub fn limits_of(mut self, profile: crate::Profile) -> Self {
        self.limits = Some(profile);
        self
    }
}

/// The file name of the log inside the state folder.
///
/// ```
/// use norse_rustguard::{GuardBuilder, LogConfig, recorder::LOG_FILE};
///
/// let dir = std::env::temp_dir().join("rustguard-doc-log-file");
/// let guard = GuardBuilder::new("demo").log(LogConfig::dir(&dir)).start_detached();
/// assert_eq!(guard.log_path(), Some(dir.join(LOG_FILE)));
/// ```
pub const LOG_FILE: &str = "rustguard.log";
