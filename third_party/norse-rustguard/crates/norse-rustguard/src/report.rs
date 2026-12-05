//! The bug report: one plain-text file a user can attach to an issue, without personal details.

use crate::cell::lock;
use crate::guard::Guard;
use crate::logview;
use crate::recorder::{Category, Level, Record, file};
use crate::sys::sanitize;
use std::fmt::{self, Write as _};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A report is at most this many characters, so it fits in an issue on a code-hosting site.
///
/// ```
/// let text = norse_rustguard::Guard::current().report().render();
/// assert!(text.chars().count() <= norse_rustguard::MAX_REPORT_CHARS);
/// ```
pub const MAX_REPORT_CHARS: usize = 60_000;

/// The set-up part of a report is shortened past this many characters, so records always get room.
const MAX_HEADER_CHARS: usize = 30_000;

/// Room kept for the line that says what was left out.
const NOTE_ROOM: usize = 300;

/// [`Report::save`] always keeps this many of the program's newest reports...
const KEEP_REPORTS: usize = 10;
/// ...and removes older ones once they are older than this (30 days).
const REPORT_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);

/// A bug report, built with [`Guard::report`]. Nothing is sent anywhere: [`save`](Self::save) writes a
/// file and returns its path, [`render`](Self::render) (or `to_string()`) returns the text.
///
/// The report holds the program and RustGuard versions, the operating system and kernel, the set-up
/// ([`Guard::describe`]), the facts with their source, every feature with its state and explanation,
/// the findings of [`Guard::doctor`], a summary of the period, and then the records of that period as
/// JSON lines. Everything in it is redacted (home folders, the user name, the host name); it never
/// contains a machine id, a network address or a serial number. It stays under
/// [`MAX_REPORT_CHARS`]: when there are too many records, the oldest notes go first and holds, vetoes,
/// errors and panics last, and the top of the report says how many were left out.
///
/// ```no_run
/// # let guard = norse_rustguard::builder!().start();
/// use std::time::Duration;
///
/// let text = guard.report().recent(Duration::from_secs(3600)).to_string();
/// assert!(text.contains("Norse RustGuard"));
/// let path = guard.report().save()?; // <state folder>/reports/demo-report-<time>.txt, mode 0600
/// # assert!(path.exists());
/// # Ok::<(), std::io::Error>(())
/// ```
#[must_use = "a report does nothing until it is rendered or saved"]
#[derive(Clone, Debug)]
pub struct Report {
    guard: Guard,
    recent: Duration,
    max_chars: usize,
}

impl Guard {
    /// Starts a bug report of the last hour (see [`Report`]).
    pub fn report(&self) -> Report {
        Report {
            guard: self.clone(),
            recent: Duration::from_secs(3600),
            max_chars: MAX_REPORT_CHARS,
        }
    }
}

impl Report {
    /// The period whose records are included (default: one hour).
    pub fn recent(mut self, period: Duration) -> Self {
        self.recent = period;
        self
    }

    /// A smaller size limit (tests); never above [`MAX_REPORT_CHARS`].
    #[cfg(all(test, rustguard_repo_tests))]
    pub(crate) fn max_chars(mut self, n: usize) -> Self {
        self.max_chars = n.min(MAX_REPORT_CHARS);
        self
    }

    /// The report as text.
    pub fn render(&self) -> String {
        let g = &self.guard;
        let i = &g.inner;
        g.flush();
        let red = i.sys.redactor();
        let now = i.sys.clock.unix_ms();

        let (records, log_problem) = match logview::read_log(i) {
            Ok(Some(r)) => (r, None),
            Ok(None) => (Vec::new(), Some("RustGuard keeps no log here.".to_string())),
            Err(e) => (
                Vec::new(),
                Some(format!("The log could not be read ({}).", e.kind())),
            ),
        };
        let filter = logview::Filter {
            since: Some(self.recent),
            ..logview::Filter::default()
        };
        let records = filter.apply(records, now);

        let mut head = String::new();
        let name = match (i.app.is_empty(), i.version.is_empty()) {
            (true, _) => String::new(),
            (false, true) => format!("{} / ", i.app),
            (false, false) => format!("{} {} / ", i.app, i.version),
        };
        let _ = writeln!(head, "{name}Norse RustGuard {}", crate::VERSION);
        let _ = writeln!(head, "Created: {}", logview::short_time(now));
        let _ = writeln!(
            head,
            "System: {}, kernel {}",
            i.sys
                .os_name()
                .unwrap_or_else(|| "unknown system".to_string()),
            i.sys.kernel().unwrap_or_else(|| "unknown".to_string())
        );

        let mut body = String::new();
        let _ = writeln!(body, "\n--- set-up ---\n{}", g.describe());
        body.push_str("\n--- facts ---\n");
        let facts = lock(&i.facts).clone();
        if facts.is_empty() {
            body.push_str("none\n");
        }
        for f in facts {
            let _ = writeln!(body, "{} = {} ({})", f.key, f.value, f.source);
        }
        body.push_str("\n--- doctor ---\n");
        let findings = g.doctor();
        if findings.is_empty() {
            body.push_str("No problems found.\n");
        }
        for f in findings {
            let _ = writeln!(body, "{f}");
        }
        let _ = writeln!(
            body,
            "\n--- last {} ---\n{}",
            logview::period(self.recent),
            summary(&records)
        );
        if let Some(p) = log_problem {
            let _ = writeln!(body, "{p}");
        }
        let _ = writeln!(body, "\n--- records (JSON lines, oldest first) ---");

        // Everything is redacted before it is measured: redaction can change the length.
        let head = red.redact(&head);
        let mut body = red.redact(&body);
        let budget = self.max_chars.saturating_sub(NOTE_ROOM);
        let head_len = head.chars().count();
        let header_cap = (self.max_chars / 2).min(MAX_HEADER_CHARS);
        if head_len + body.chars().count() > header_cap {
            body = shorten_lines(&body, header_cap.saturating_sub(head_len));
        }
        let room = budget.saturating_sub(head_len + body.chars().count());

        let lines: Vec<String> = records.iter().map(|r| red.redact(&r.to_line())).collect();
        let (keep, cut) = fit(&records, &lines, room);

        let mut out = head;
        if cut.count > 0 {
            let _ = writeln!(
                out,
                "Left out: {} of {} records ({} characters), to keep the report under {} characters; the oldest notes went first, holds, vetoes, errors and panics last.",
                cut.count,
                records.len(),
                cut.chars,
                self.max_chars
            );
        }
        out.push_str(&body);
        for (line, k) in lines.iter().zip(&keep) {
            if *k {
                out.push_str(line);
            }
        }
        out
    }

    /// Writes the report to `<state folder>/reports/<app>-report-<time>.txt` (mode `0600`, the folder
    /// `0700`) and returns the path. Fails when the guard keeps no state folder (it does nothing) or
    /// the folder cannot be written.
    ///
    /// Old reports are cleaned up at the same time: the program's 10 newest reports are always kept,
    /// older ones are removed once they are more than 30 days old (by the time in their name). Only
    /// files named like the program's own reports are touched; links and other files are left alone.
    pub fn save(&self) -> io::Result<PathBuf> {
        let i = &self.guard.inner;
        let Some(state) = &i.state_dir else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "RustGuard keeps no state folder here, so there is nowhere to save a report",
            ));
        };
        let uid = i.sys.euid();
        let dir = state.join("reports");
        file::ensure_dir(state, uid)?;
        file::ensure_dir(&dir, uid)?;
        let text = self.render();
        let full = crate::recorder::time::format_ms(i.sys.clock.unix_ms());
        // 2026-11-01T12:03:04.512Z -> 20261101T120304Z
        let stamp: String = full[..19]
            .chars()
            .filter(|c| *c != '-' && *c != ':')
            .collect();
        let app = sanitize(if i.app.is_empty() { "app" } else { &i.app });
        for n in 0..100u32 {
            let name = if n == 0 {
                format!("{app}-report-{stamp}Z.txt")
            } else {
                format!("{app}-report-{stamp}Z-{n}.txt")
            };
            let path = dir.join(name);
            match file::create_new(&path) {
                Ok(mut f) => {
                    f.write_all(text.as_bytes())?;
                    prune_reports(&dir, &app, i.sys.clock.unix_ms());
                    return Ok(path);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "too many reports were saved in the same second",
        ))
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render())
    }
}

/// The time in a report name: `20261101T120304Z` (16 characters) in Unix milliseconds.
fn stamp_ms(stamp: &str) -> Option<i64> {
    let b = stamp.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
        return None;
    }
    let iso = format!(
        "{}-{}-{}T{}:{}:{}Z",
        stamp.get(0..4)?,
        stamp.get(4..6)?,
        stamp.get(6..8)?,
        stamp.get(9..11)?,
        stamp.get(11..13)?,
        stamp.get(13..15)?
    );
    crate::recorder::time::parse(&iso)
}

/// Removes the program's reports beyond the newest [`KEEP_REPORTS`] that are older than
/// [`REPORT_MAX_AGE`]. Only regular files named `<app>-report-<time>Z.txt` or `...Z-<n>.txt`; a
/// link is never followed or removed. Errors are ignored (a report that stays is harmless).
fn prune_reports(dir: &Path, app: &str, now_ms: i64) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let prefix = format!("{app}-report-");
    let mut found: Vec<(i64, String)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let rest = name.strip_prefix(&prefix)?.strip_suffix(".txt")?;
            let ts = stamp_ms(rest.get(..16)?)?;
            let tail = &rest[16..];
            let numbered = tail
                .strip_prefix('-')
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
            if !(tail.is_empty() || numbered) || !e.file_type().ok()?.is_file() {
                return None;
            }
            Some((ts, name))
        })
        .collect();
    found.sort_unstable_by(|a, b| b.cmp(a)); // newest first
    let max_age = i64::try_from(REPORT_MAX_AGE.as_millis()).unwrap_or(i64::MAX);
    let cutoff = now_ms.saturating_sub(max_age);
    for (ts, name) in found.into_iter().skip(KEEP_REPORTS) {
        if ts < cutoff {
            let _ = std::fs::remove_file(dir.join(name));
        }
    }
}

fn is_panic(r: &Record) -> bool {
    r.cat == Category::PANIC || r.ev == "panic"
}

/// Records that are kept to the last when the report must be cut.
fn is_important(r: &Record) -> bool {
    is_panic(r) || r.lvl >= Level::Hold
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// `12 records: 8 notes, 2 warnings, 1 hold, 0 vetoes, 0 errors, 1 panic`
fn summary(records: &[Record]) -> String {
    let count = |l: Level| records.iter().filter(|r| r.lvl == l).count();
    let panics = records.iter().filter(|r| is_panic(r)).count();
    let mut s = format!(
        "{}: {}, {}, {}, {}, {}, {}",
        plural(records.len(), "record", "records"),
        plural(count(Level::Info), "note", "notes"),
        plural(count(Level::Warn), "warning", "warnings"),
        plural(count(Level::Hold), "hold", "holds"),
        plural(count(Level::Veto), "veto", "vetoes"),
        plural(count(Level::Error), "error", "errors"),
        plural(panics, "panic", "panics"),
    );
    let rescues = count(Level::Rescue);
    if rescues > 0 {
        let _ = write!(s, ", {}", plural(rescues, "repair", "repairs"));
    }
    s
}

#[derive(Default)]
struct Cut {
    count: usize,
    chars: usize,
}

/// Which lines fit in `room` characters: INFO records go first (oldest first), then WARN, then the
/// important ones.
fn fit(records: &[Record], lines: &[String], room: usize) -> (Vec<bool>, Cut) {
    let lens: Vec<usize> = lines.iter().map(|l| l.chars().count()).collect();
    let mut total: usize = lens.iter().sum();
    let mut keep = vec![true; lines.len()];
    let mut cut = Cut::default();
    let class = |r: &Record| {
        if is_important(r) {
            2
        } else if r.lvl == Level::Info {
            0
        } else {
            1
        }
    };
    for c in 0..3 {
        for (k, r) in records.iter().enumerate() {
            if total <= room {
                return (keep, cut);
            }
            if class(r) == c {
                keep[k] = false;
                total -= lens[k];
                cut.count += 1;
                cut.chars += lens[k];
            }
        }
    }
    (keep, cut)
}

/// The first lines of `text` that fit in `max` characters, and one line that says the rest was left out.
fn shorten_lines(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    let mut lines = text.split_inclusive('\n');
    let mut left = 0;
    for line in lines.by_ref() {
        let n = line.chars().count();
        if used + n + 80 > max {
            left = 1;
            break;
        }
        used += n;
        out.push_str(line);
    }
    left += lines.count();
    if left > 0 {
        let _ = writeln!(out, "... {left} more lines of the set-up were left out.");
        out.push_str("\n--- records (JSON lines, oldest first) ---\n");
    }
    out
}
