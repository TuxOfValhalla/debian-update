//! Command-line options every program gets for free: show the log, save a bug report, show the
//! features and the set-up, without writing a log reader of your own.
//!
//! ```no_run
//! # #![allow(clippy::needless_doctest_main)]
//! fn main() {
//!     let guard = norse_rustguard::init!();
//!     // ... register the features here, so --rustguard-features lists them
//!     let args: Vec<String> = std::env::args().collect();
//!     if let Some(code) = norse_rustguard::cli::handle(&guard, &args) {
//!         drop(guard); // writes queued records; std::process::exit skips destructors
//!         std::process::exit(code);
//!     }
//!     // ... the program itself
//! }
//! ```
//!
//! | Option | Prints |
//! |---|---|
//! | `--rustguard-log [--json] [--since 1h] [--cat X] [--level WARN] [--feature ID] [--tail N]` | the log, one record per line (time in UTC, level, scope, message) |
//! | `--rustguard-report [--since 1h]` | saves a bug report without personal details and prints where |
//! | `--rustguard-features` | every feature, whether it is on, and why ([`Guard::describe`]) |
//! | `--rustguard-doctor` | problems in the set-up ([`Guard::doctor`]) |
//! | `--rustguard-version` | the program and RustGuard versions |
//! | `--rustguard-help` | the options |
//!
//! The log options can also be written in one argument: `--rustguard-log=json,since=1h,tail=20`.
//! [`handle`] returns `None` when no `--rustguard-*` option is present (the program goes on), and
//! `Some(code)` when it handled one: 0 done, 2 wrong use (one sentence on stderr), 1 the log or the
//! report could not be read or written. Other arguments, also the program's own flags around ours,
//! are left alone; everything after `--` is never read. The prefix keeps the options apart from the
//! program's own `--log`; short names are opt-in with [`handle_aliased`].

use crate::guard::Guard;
use crate::logview::{self, Filter};
use crate::recorder::{Level, Redactor};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write};
use std::time::Duration;

/// One of the `--rustguard-*` options. Used to give them short names of your own
/// ([`handle_aliased`]).
///
/// ```
/// use norse_rustguard::cli::Command;
///
/// assert_eq!(Command::Log.flag(), "--rustguard-log");
/// assert_eq!(Command::ALL.len(), 6);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Command {
    /// `--rustguard-log`: the log, one record per line.
    Log,
    /// `--rustguard-report`: saves a bug report and prints where it is.
    Report,
    /// `--rustguard-features`: the features and the set-up.
    Features,
    /// `--rustguard-doctor`: problems in the set-up.
    Doctor,
    /// `--rustguard-version`: the versions.
    Version,
    /// `--rustguard-help`: the options.
    Help,
}

impl Command {
    /// Every option, in the order of the help text.
    pub const ALL: [Command; 6] = [
        Command::Log,
        Command::Report,
        Command::Features,
        Command::Doctor,
        Command::Version,
        Command::Help,
    ];

    /// The option as typed, for example `--rustguard-log`.
    pub fn flag(self) -> &'static str {
        match self {
            Command::Log => "--rustguard-log",
            Command::Report => "--rustguard-report",
            Command::Features => "--rustguard-features",
            Command::Doctor => "--rustguard-doctor",
            Command::Version => "--rustguard-version",
            Command::Help => "--rustguard-help",
        }
    }

    fn from_flag(s: &str) -> Option<Command> {
        Command::ALL.into_iter().find(|c| c.flag() == s)
    }
}

/// The prefix of every option.
const PREFIX: &str = "--rustguard-";

/// Handles a `--rustguard-*` option in `args` (normally `std::env::args()`; the program name may be
/// included). `None`: there is none, the program goes on. `Some(code)`: it was handled and printed;
/// end the program with `code` (see the module documentation). Never panics, also not on empty or
/// non-UTF-8 arguments (pass `std::env::args_os()` to keep those).
///
/// ```
/// let guard = norse_rustguard::Guard::current();
/// // No --rustguard-* option: None, and the program goes on with its own arguments.
/// let args = ["myapp", "--verbose", "photo.png"];
/// assert_eq!(norse_rustguard::cli::handle(&guard, &args), None);
/// ```
pub fn handle<S: AsRef<OsStr>>(guard: &Guard, args: &[S]) -> Option<i32> {
    handle_aliased(guard, args, &[])
}

/// Like [`handle`], with short names of your own for some options, for example
/// `&[("--log", Command::Log), ("--report", Command::Report)]`. A short name takes the same
/// options (`--log --since 1h`, `--log=json`).
///
/// ```
/// # let guard = norse_rustguard::Guard::current();
/// use norse_rustguard::cli::{self, Command};
///
/// let args = ["demo", "--verbose"];
/// assert_eq!(cli::handle_aliased(&guard, &args, &[("--log", Command::Log)]), None);
/// ```
pub fn handle_aliased<S: AsRef<OsStr>>(
    guard: &Guard,
    args: &[S],
    aliases: &[(&str, Command)],
) -> Option<i32> {
    let inv = parse(args, aliases)?;
    let stdout = io::stdout();
    let env = &guard.inner.sys.env;
    let color = stdout.is_terminal()
        && env.get("NO_COLOR").is_none_or(|v| v.is_empty())
        && env.get("TERM").is_none_or(|t| t != "dumb");
    let mut out = stdout.lock();
    let mut err = io::stderr().lock();
    Some(run(guard, inv, aliases, &mut out, &mut err, color))
}

/// Like [`handle_aliased`], but prints to `out` and `err` instead of stdout and stderr, never in
/// colour. For programs that show the text themselves (a window, a test).
///
/// ```
/// use norse_rustguard::{Guard, cli};
///
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// let args = ["myapp", "--rustguard-version"];
/// let code = cli::handle_to(&Guard::current(), &args, &[], &mut out, &mut err);
/// assert_eq!(code, Some(0));
/// assert!(String::from_utf8(out)?.contains("Norse RustGuard"));
/// # Ok::<(), std::string::FromUtf8Error>(())
/// ```
pub fn handle_to<S: AsRef<OsStr>>(
    guard: &Guard,
    args: &[S],
    aliases: &[(&str, Command)],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Option<i32> {
    let inv = parse(args, aliases)?;
    Some(run(guard, inv, aliases, out, err, false))
}

/// What was asked, or why it is wrong use.
type Invocation = Result<(Command, Opts), String>;

#[derive(Debug, Default, PartialEq, Eq)]
struct Opts {
    filter: Filter,
    json: bool,
}

/// `None` when no option of ours is present.
fn parse<S: AsRef<OsStr>>(args: &[S], aliases: &[(&str, Command)]) -> Option<Invocation> {
    let args: Vec<Option<&str>> = args
        .iter()
        .map(|a| a.as_ref().to_str())
        .take_while(|a| *a != Some("--"))
        .collect();
    let lookup = |s: &str| -> Option<(Command, Option<String>)> {
        let (name, value) = match s.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (s, None),
        };
        Command::from_flag(name)
            .or_else(|| {
                aliases
                    .iter()
                    .find(|(a, _)| !a.is_empty() && *a == name)
                    .map(|(_, c)| *c)
            })
            .map(|c| (c, value))
    };
    let mut found = None;
    for (k, a) in args.iter().enumerate() {
        let Some(a) = a else { continue };
        if let Some((cmd, value)) = lookup(a) {
            found = Some((k, cmd, value));
            break;
        }
        if a.starts_with(PREFIX) {
            let name = a.split_once('=').map_or(*a, |(n, _)| n);
            return Some(Err(format!(
                "{name} is not a RustGuard option; see --rustguard-help."
            )));
        }
    }
    let (at, cmd, value) = found?;
    let rest = &args[at + 1..];
    for a in rest.iter().flatten() {
        if lookup(a).is_some() || a.starts_with(PREFIX) {
            return Some(Err(format!(
                "Give one RustGuard option at a time (found {} and {}).",
                cmd.flag(),
                a.split_once('=').map_or(*a, |(n, _)| n)
            )));
        }
    }
    Some(parse_opts(cmd, value, rest).map(|o| (cmd, o)))
}

/// The options after the command: `--json`, `--since V`, `--cat V`, `--level V`, `--feature V`,
/// `--tail V` (also `--since=V`), or the list form `json,since=1h,...` given with `=` or as the next
/// argument. Unknown arguments belong to the program and are left alone.
fn parse_opts(cmd: Command, value: Option<String>, rest: &[Option<&str>]) -> Result<Opts, String> {
    let takes = |name: &str| match cmd {
        Command::Log => matches!(
            name,
            "json" | "since" | "cat" | "level" | "feature" | "tail"
        ),
        Command::Report => name == "since",
        _ => false,
    };
    let mut o = Opts::default();
    if let Some(list) = value {
        if !matches!(cmd, Command::Log | Command::Report) {
            return Err(format!("{} takes no value.", cmd.flag()));
        }
        apply_list(&mut o, cmd, &list, &takes)?;
    } else if let Some(Some(first)) = rest.first()
        && !first.starts_with('-')
        && matches!(cmd, Command::Log | Command::Report)
    {
        // The list form as a separate argument (this is how a clap value arrives). Anything else
        // there is the program's own argument.
        let mut probe = Opts::default();
        if apply_list(&mut probe, cmd, first, &takes).is_ok() {
            o = probe;
        }
    }
    let mut k = 0;
    while k < rest.len() {
        let Some(a) = rest[k] else {
            k += 1;
            continue;
        };
        k += 1;
        let Some(opt) = a.strip_prefix("--") else {
            continue;
        };
        let (name, inline) = match opt.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (opt, None),
        };
        if !takes(name) {
            continue;
        }
        if name == "json" {
            if inline.is_some() {
                return Err("--json takes no value.".into());
            }
            o.json = true;
            continue;
        }
        let v = match inline {
            Some(v) => v,
            None => match rest.get(k) {
                Some(Some(v)) if !v.starts_with("--") => {
                    k += 1;
                    *v
                }
                Some(None) => {
                    return Err(format!("The value after --{name} is not readable text."));
                }
                _ => return Err(format!("--{name} needs a value; see --rustguard-help.")),
            },
        };
        set(&mut o, name, v)?;
    }
    Ok(o)
}

fn apply_list(
    o: &mut Opts,
    cmd: Command,
    list: &str,
    takes: &dyn Fn(&str) -> bool,
) -> Result<(), String> {
    for item in list.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        let (name, v) = match item.split_once('=') {
            Some((n, v)) => (n.trim(), Some(v.trim())),
            None => (item, None),
        };
        if !takes(name) {
            return Err(format!(
                "{} does not know \"{item}\"; see --rustguard-help.",
                cmd.flag()
            ));
        }
        match (name, v) {
            ("json", None) => o.json = true,
            ("json", Some(_)) => return Err("json takes no value.".into()),
            (_, Some(v)) => set(o, name, v)?,
            (_, None) => return Err(format!("{name} needs a value, for example {name}=...")),
        }
    }
    Ok(())
}

fn set(o: &mut Opts, name: &str, v: &str) -> Result<(), String> {
    let f = &mut o.filter;
    match name {
        "since" => {
            f.since = Some(logview::parse_duration(v).ok_or_else(|| {
                format!("--since needs a period such as 30m, 1h or 2d, not \"{v}\".")
            })?);
        }
        "cat" => {
            for c in v.split(['+', ',']).map(str::trim).filter(|c| !c.is_empty()) {
                f.cats.push(c.to_ascii_uppercase());
            }
            if f.cats.is_empty() {
                return Err("--cat needs a category, for example MEMORY.".into());
            }
        }
        "level" => {
            f.level = Some(Level::parse(v).ok_or_else(|| {
                format!("--level needs INFO, WARN, HOLD, RESCUE, VETO or ERROR, not \"{v}\".")
            })?);
        }
        "feature" => {
            if v.trim().is_empty() {
                return Err("--feature needs a feature id, for example capture.direct.".into());
            }
            f.feature = Some(v.trim().to_string());
        }
        "tail" => {
            f.tail = Some(
                v.trim()
                    .parse()
                    .map_err(|_| format!("--tail needs a whole number, not \"{v}\"."))?,
            );
        }
        _ => {}
    }
    Ok(())
}

/// Runs the command. Errors are one sentence on `err`.
fn run(
    guard: &Guard,
    inv: Invocation,
    aliases: &[(&str, Command)],
    out: &mut dyn Write,
    err: &mut dyn Write,
    color: bool,
) -> i32 {
    let (cmd, opts) = match inv {
        Ok(x) => x,
        Err(msg) => {
            let _ = writeln!(err, "rustguard: {msg}");
            return 2;
        }
    };
    let i = &guard.inner;
    let text = match cmd {
        Command::Log => {
            guard.flush();
            let records = match logview::read_log(i) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    let _ = writeln!(
                        err,
                        "rustguard: This program keeps no RustGuard log, so there is nothing to show."
                    );
                    return 1;
                }
                Err(e) => {
                    let _ = writeln!(err, "rustguard: The log could not be read ({}).", e.kind());
                    return 1;
                }
            };
            let empty = records.is_empty();
            let shown = opts.filter.apply(records, i.sys.clock.unix_ms());
            if opts.json {
                shown.iter().map(|r| r.to_line()).collect()
            } else if shown.is_empty() {
                if empty {
                    "The log is empty: nothing has happened yet.\n".to_string()
                } else {
                    "No records match.\n".to_string()
                }
            } else {
                logview::render_lines(&shown, color)
            }
        }
        Command::Report => {
            let period = opts.filter.since.unwrap_or(Duration::from_secs(3600));
            match guard.report().recent(period).save() {
                // Only the home folder is shortened (`~/...` still works in a shell): with the user
                // name replaced, a path such as `/tmp/-home-<user>-x/...` could not be opened. This
                // line goes to the user's own terminal; the report itself is fully redacted.
                Ok(path) => format!(
                    "A report was saved to {}; attach it to your issue.\n",
                    Redactor::new(i.sys.env.get("HOME"), None, None)
                        .redact(&path.display().to_string())
                ),
                Err(e) => {
                    let _ = writeln!(err, "rustguard: The report could not be saved ({e}).");
                    return 1;
                }
            }
        }
        Command::Features => format!("{}\n", guard.describe()),
        Command::Doctor => {
            let findings = guard.doctor();
            if findings.is_empty() {
                "No problems found.\n".to_string()
            } else {
                findings.iter().map(|f| format!("{f}\n")).collect()
            }
        }
        Command::Version => {
            let name = match (i.app.is_empty(), i.version.is_empty()) {
                (true, _) => String::new(),
                (false, true) => format!("{} / ", i.app),
                (false, false) => format!("{} {} / ", i.app, i.version),
            };
            format!("{name}Norse RustGuard {}\n", crate::VERSION)
        }
        Command::Help => help(aliases),
    };
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => 0,
        // `program --rustguard-log | head`: the reader has what it wanted.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => 0,
        Err(_) => 1,
    }
}

fn help(aliases: &[(&str, Command)]) -> String {
    let mut s = String::from(
        "Norse RustGuard options (each prints something and ends the program):\n\
         \x20 --rustguard-log        Show the log, one record per line (time in UTC)\n\
         \x20     --json             as JSON lines instead\n\
         \x20     --since 1h         only this recent period (s, m, h or d)\n\
         \x20     --cat MEMORY       only these categories (comma-separated)\n\
         \x20     --level WARN       only this level and more serious ones\n\
         \x20     --feature ID       only records about this feature (ID.* for a group)\n\
         \x20     --tail 20          only the last 20 records\n\
         \x20 --rustguard-report     Save a bug report without personal details and say where it is\n\
         \x20     --since 1h         the period of records in it (default 1h)\n\
         \x20 --rustguard-features   Show every feature, whether it is on, and why\n\
         \x20 --rustguard-doctor     Show problems in how RustGuard is set up\n\
         \x20 --rustguard-version    Show the versions\n\
         \x20 --rustguard-help       Show this help\n\
         The log options also fit in one argument: --rustguard-log=json,since=1h,tail=20\n",
    );
    for (a, c) in aliases.iter().filter(|(a, _)| !a.is_empty()) {
        let _ = writeln!(s, "{a} is short for {}", c.flag());
    }
    s
}

#[cfg(feature = "clap")]
mod clap_args {
    use super::{Command, Guard};

    /// The `--rustguard-*` options for a program that parses its arguments with `clap` (Cargo feature
    /// `clap`). Put it in your own arguments with `#[command(flatten)]` and hand it to
    /// [`Args::handle`]; it accepts the same options as [`handle`](super::handle).
    ///
    /// ```
    /// use clap::Parser;
    ///
    /// #[derive(Parser)]
    /// struct Cli {
    ///     #[arg(long)]
    ///     verbose: bool,
    ///     #[command(flatten)]
    ///     rustguard: norse_rustguard::cli::Args,
    /// }
    ///
    /// let cli = Cli::parse_from(["demo", "--rustguard-log", "--tail", "5"]);
    /// assert_eq!(cli.rustguard.to_args(), ["--rustguard-log", "--tail", "5"]);
    /// ```
    #[non_exhaustive]
    #[derive(clap::Args, Clone, Debug, Default, PartialEq, Eq)]
    #[command(next_help_heading = "Diagnostics (Norse RustGuard)")]
    pub struct Args {
        /// Show the log, one record per line [options: --json --since 1h --cat X --level WARN --feature ID --tail N]
        #[arg(
            id = "rustguard_log",
            long = "rustguard-log",
            value_name = "OPTION",
            num_args = 0..,
            allow_hyphen_values = true
        )]
        pub log: Option<Vec<String>>,
        /// Save a bug report without personal details and say where it is [option: --since 1h]
        #[arg(
            id = "rustguard_report",
            long = "rustguard-report",
            value_name = "OPTION",
            num_args = 0..,
            allow_hyphen_values = true
        )]
        pub report: Option<Vec<String>>,
        /// Show every feature, whether it is on, and why
        #[arg(id = "rustguard_features", long = "rustguard-features")]
        pub features: bool,
        /// Show problems in how RustGuard is set up
        #[arg(id = "rustguard_doctor", long = "rustguard-doctor")]
        pub doctor: bool,
        /// Show the versions
        #[arg(id = "rustguard_version", long = "rustguard-version")]
        pub version: bool,
        /// Show the RustGuard options
        #[arg(id = "rustguard_help", long = "rustguard-help")]
        pub help: bool,
    }

    impl Args {
        /// The options as arguments for [`handle`](super::handle) (empty when none was given).
        pub fn to_args(&self) -> Vec<String> {
            let mut out = Vec::new();
            let mut push = |c: Command, values: &[String]| {
                out.push(c.flag().to_string());
                out.extend(values.iter().cloned());
            };
            if let Some(v) = &self.log {
                push(Command::Log, v);
            }
            if let Some(v) = &self.report {
                push(Command::Report, v);
            }
            for (on, c) in [
                (self.features, Command::Features),
                (self.doctor, Command::Doctor),
                (self.version, Command::Version),
                (self.help, Command::Help),
            ] {
                if on {
                    push(c, &[]);
                }
            }
            out
        }

        /// Runs the option that was given, like [`handle`](super::handle): `None` when none was.
        pub fn handle(&self, guard: &Guard) -> Option<i32> {
            super::handle(guard, &self.to_args())
        }

        /// Like [`handle`](Self::handle), printing to `out` and `err` (see
        /// [`handle_to`](super::handle_to)).
        pub fn handle_to(
            &self,
            guard: &Guard,
            out: &mut dyn std::io::Write,
            err: &mut dyn std::io::Write,
        ) -> Option<i32> {
            super::handle_to(guard, &self.to_args(), &[], out, err)
        }
    }
}

#[cfg(feature = "clap")]
#[cfg_attr(docsrs, doc(cfg(feature = "clap")))]
pub use clap_args::Args;
