//! Reading the guard's own log for people: filters and the one-line text form. Shared by the
//! command-line options (`cli`) and the report (`report`).

use crate::guard::Inner;
use crate::recorder::{Level, Record, file, read, time};
use std::fmt::Write as _;
use std::io;
use std::time::Duration;

/// Every record of the guard's log, oldest first. `Ok(None)` when the guard keeps no log; a log that
/// does not exist yet is empty (nothing has happened).
pub(crate) fn read_log(i: &Inner) -> io::Result<Option<Vec<Record>>> {
    let Some(path) = i.writer.as_ref().and_then(|w| w.path()) else {
        return Ok(None);
    };
    match file::open_read(path, i.sys.euid()) {
        Ok(f) => read::read_from(f).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Some(Vec::new())),
        Err(e) => Err(e),
    }
}

/// Which records to show.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Filter {
    pub(crate) since: Option<Duration>,
    /// Upper-case category names; empty = all.
    pub(crate) cats: Vec<String>,
    /// This level and more serious ones.
    pub(crate) level: Option<Level>,
    /// A feature id, or a group written `prefix.*`.
    pub(crate) feature: Option<String>,
    /// Only the last N (after the other filters).
    pub(crate) tail: Option<usize>,
}

impl Filter {
    fn matches(&self, r: &Record, now_ms: i64) -> bool {
        if let Some(d) = self.since {
            let from = now_ms.saturating_sub(i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
            if r.ts_ms < from {
                return false;
            }
        }
        if !self.cats.is_empty() && !self.cats.iter().any(|c| c == r.cat.as_str()) {
            return false;
        }
        if self.level.is_some_and(|l| r.lvl < l) {
            return false;
        }
        if let Some(f) = &self.feature {
            let hit = |id: &str| match f.strip_suffix(".*") {
                Some(prefix) => {
                    id == prefix || id.strip_prefix(prefix).is_some_and(|t| t.starts_with('.'))
                }
                None => id == f,
            };
            let in_scope = r
                .scope
                .as_deref()
                .is_some_and(|s| s.split(", ").any(|p| hit(p) || p == f));
            if !(r.feat.as_deref().is_some_and(hit) || in_scope) {
                return false;
            }
        }
        true
    }

    /// The records that pass, oldest first.
    pub(crate) fn apply(&self, records: Vec<Record>, now_ms: i64) -> Vec<Record> {
        let mut out: Vec<Record> = records
            .into_iter()
            .filter(|r| self.matches(r, now_ms))
            .collect();
        if let Some(n) = self.tail {
            let skip = out.len().saturating_sub(n);
            out.drain(..skip);
        }
        out
    }
}

/// Reads `1h`, `30m`, `2d`, `45s` (a whole number and one unit).
pub(crate) fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    let unit = s.chars().last()?;
    let n: u64 = s[..s.len() - unit.len_utf8()].parse().ok()?;
    let secs = match unit.to_ascii_lowercase() {
        's' => n,
        'm' => n.checked_mul(60)?,
        'h' => n.checked_mul(3600)?,
        'd' => n.checked_mul(86_400)?,
        _ => return None,
    };
    Some(Duration::from_secs(secs))
}

/// `1 hour`, `30 minutes`, `2 days`: the period in words.
pub(crate) fn period(d: Duration) -> String {
    let s = d.as_secs();
    let (n, unit) = if s >= 86_400 && s.is_multiple_of(86_400) {
        (s / 86_400, "day")
    } else if s >= 3600 && s.is_multiple_of(3600) {
        (s / 3600, "hour")
    } else if s >= 60 && s.is_multiple_of(60) {
        (s / 60, "minute")
    } else {
        (s, "second")
    };
    if n == 1 {
        format!("1 {unit}")
    } else {
        format!("{n} {unit}s")
    }
}

/// `2026-11-01 12:03:04Z`: UTC, to the second. The `Z` says it is not local time.
pub(crate) fn short_time(ts_ms: i64) -> String {
    let full = time::format_ms(ts_ms);
    // 2026-11-01T12:03:04.512Z
    format!("{} {}Z", &full[..10], &full[11..19])
}

/// What the scope column shows: the scope, else the feature, else the category.
fn scope_of(r: &Record) -> &str {
    r.scope
        .as_deref()
        .or(r.feat.as_deref())
        .unwrap_or_else(|| r.cat.as_str())
}

/// Control characters (line breaks, terminal escapes) become spaces, so one record is one line and a
/// log can never steer the terminal.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn paint(level: Level) -> &'static str {
    match level {
        Level::Info => "",
        Level::Warn => "\x1b[33m",
        Level::Hold => "\x1b[35m",
        Level::Rescue => "\x1b[32m",
        Level::Veto => "\x1b[31m",
        Level::Error => "\x1b[1;31m",
    }
}

/// At most this many characters of a panic message are shown in the text form.
const PANIC_TEXT_CHARS: usize = 200;

/// The panic message of a panic record (`d.message` of the `PANIC` record, or of a feature record
/// whose `d.cause` is `panic`), cleaned and shortened; `None` for other records.
fn panic_text(r: &Record) -> Option<String> {
    let d = r.d.as_ref()?;
    let is_panic = r.cat.as_str() == "PANIC"
        || r.ev == "panic"
        || d.get("cause").and_then(|c| c.as_str()) == Some("panic");
    let m = d.get("message")?.as_str()?.trim();
    if !is_panic || m.is_empty() {
        return None;
    }
    let mut t = clean(m);
    if let Some((cut, _)) = t.char_indices().nth(PANIC_TEXT_CHARS) {
        t.truncate(cut);
        t.push_str("...");
    }
    Some(t)
}

/// One line per record: time, level, process id (`-` when the record has none), scope, message, and
/// for a panic its message (`(panic: ...)`). Colour only when `color`.
pub(crate) fn render_lines(records: &[Record], color: bool) -> String {
    let scopes: Vec<String> = records.iter().map(|r| clean(scope_of(r))).collect();
    let width = scopes
        .iter()
        .map(|s| s.chars().count())
        .max()
        .unwrap_or(0)
        .min(28);
    let pids: Vec<String> = records
        .iter()
        .map(|r| r.pid.map_or_else(|| "-".to_string(), |p| p.to_string()))
        .collect();
    let pid_width = pids.iter().map(String::len).max().unwrap_or(1);
    let mut out = String::new();
    for ((r, scope), pid) in records.iter().zip(&scopes).zip(&pids) {
        let lvl = r.lvl.as_str();
        let time = short_time(r.ts_ms);
        if color {
            let on = paint(r.lvl);
            let off = if on.is_empty() { "" } else { "\x1b[0m" };
            let _ = write!(out, "\x1b[2m{time}\x1b[0m  {on}{lvl:<6}{off}");
        } else {
            let _ = write!(out, "{time}  {lvl:<6}");
        }
        let _ = write!(
            out,
            "  {pid:>pid_width$}  {scope:<width$}  {}",
            clean(&r.msg)
        );
        match panic_text(r) {
            Some(p) => {
                let _ = writeln!(out, " (panic: {p})");
            }
            None => out.push('\n'),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_and_periods() {
        assert_eq!(parse_duration("1h"), Some(Duration::from_secs(3600)));
        assert_eq!(parse_duration("30m"), Some(Duration::from_secs(1800)));
        assert_eq!(parse_duration("2d"), Some(Duration::from_secs(172_800)));
        assert_eq!(parse_duration(" 45s "), Some(Duration::from_secs(45)));
        for bad in [
            "",
            "h",
            "1",
            "1x",
            "-1h",
            "1.5h",
            "1hh",
            "99999999999999999999d",
            "1ø",
        ] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
        assert_eq!(period(Duration::from_secs(3600)), "1 hour");
        assert_eq!(period(Duration::from_secs(172_800)), "2 days");
        assert_eq!(period(Duration::from_secs(90)), "90 seconds");
        assert_eq!(short_time(1_793_534_400_512), "2026-11-01 12:00:00Z");
    }

    #[test]
    fn the_text_form_shows_the_process_id_and_the_panic_message() {
        use crate::json::Value;
        use crate::recorder::Category;
        let mut panic = Record::new(
            Category::PANIC,
            Level::Error,
            "panic",
            "\"sound\" hit an internal error (a panic).",
        )
        .with_feature("sound")
        .with_data(Value::object().with("message", "no speaker\nat all"));
        panic.ts_ms = 1_793_534_400_000;
        panic.pid = Some(4242);
        let mut off = Record::new(
            Category::FEATURE,
            Level::Veto,
            "feature.off",
            "\"sound\" is off.",
        )
        .with_feature("sound")
        .with_data(
            Value::object()
                .with("cause", "panic")
                .with("message", "x".repeat(300)),
        );
        off.ts_ms = 1_793_534_401_000;
        off.pid = Some(17);
        // Another writer without a pid, and a message that is not a panic's.
        let mut other = Record::new(Category::APP, Level::Info, "app.note", "Saved.")
            .with_data(Value::object().with("message", "not a panic"));
        other.ts_ms = 1_793_534_402_000;
        let text = render_lines(&[panic, off, other], false);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            "2026-11-01 12:00:00Z  ERROR   4242  sound  \"sound\" hit an internal error (a panic). (panic: no speaker at all)"
        );
        assert_eq!(
            lines[1],
            format!(
                "2026-11-01 12:00:01Z  VETO      17  sound  \"sound\" is off. (panic: {}...)",
                "x".repeat(200)
            )
        );
        assert_eq!(
            lines[2],
            "2026-11-01 12:00:02Z  INFO       -  APP    Saved."
        );
    }
}
