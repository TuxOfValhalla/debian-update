//! Progress events as JSON lines (D85): one [`Event`] per line, written by the helper and the CLI
//! run (`/run/debian-update/run.jsonl`, `docs/research/gui/README.md` §5.3) and read back by the
//! window, the tray and the MCP server.
//!
//! Written by hand on `serde_json::Value` (no derive, as `status.json`), so the format is ours and
//! does not move when a Rust type is renamed. Every event round-trips without loss
//! ([`decode`]`(`[`encode`]`(e)) == e`), also paths that are not UTF-8.
//!
//! The form:
//! * one object per line with `"v": 1` ([`VERSION`]) and `"type"` (snake case: `step_started`);
//! * enums with data are objects with their own `"type"`; enums without data are strings
//!   (`"apt"`, `"nothing_to_do"`); a word a newer debconf or dpkg uses that this version does not
//!   know is `{"other": "<word>"}`;
//! * `None` is `null`, numbers are JSON integers, paths are strings (or `{"bytes": [..]}` when not
//!   UTF-8).
//!
//! ```text
//! {"v":1,"type":"progress","phase":"install","percent":42}
//! {"v":1,"type":"question_asked","question":{"type":"conffile","path":"/etc/dutest.conf",...}}
//! ```

use crate::progress::{
    Answer, Bug, ConffileAnswer, DebconfKind, DebconfPriority, DebconfQuestion, End, Event,
    Failure, Note, Part, Phase, PkgAction, Plan, PlanRow, Question, RestartWhy, Signal, SkipReason,
    Step, StepId, Summary, Warning,
};
use serde_json::{Map, Value};
use std::ffi::OsString;
use std::fmt;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

/// The version of the line format. A reader refuses other versions.
pub const VERSION: u64 = 1;

/// A line that is not an event of this version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError(String);

impl JsonError {
    fn new(what: impl Into<String>) -> JsonError {
        JsonError(what.into())
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not a progress event: {}", self.0)
    }
}

impl std::error::Error for JsonError {}

type Obj = Map<String, Value>;
type R<T> = Result<T, JsonError>;

// ---- words: enums without data ------------------------------------------------------------------

/// One table per enum gives both directions, and the encoder's `match` is exhaustive, so a new
/// variant does not build until it has a word.
macro_rules! words {
    ($what:literal, $ty:ty, $enc:ident, $dec:ident, { $($v:path => $w:literal),+ $(,)? }) => {
        fn $enc(x: $ty) -> &'static str {
            match x { $($v => $w),+ }
        }
        fn $dec(s: &str) -> R<$ty> {
            match s {
                $($w => Ok($v),)+
                other => Err(JsonError::new(format!("unknown {} {other:?}", $what))),
            }
        }
    };
}

words!("part", Part, part_word, part_from, {
    Part::Apt => "apt", Part::Kernel => "kernel", Part::Held => "held",
    Part::Flatpak => "flatpak", Part::Snap => "snap", Part::AppImage => "app_image",
});
words!("skip reason", SkipReason, skip_word, skip_from, {
    SkipReason::NothingToDo => "nothing_to_do", SkipReason::Declined => "declined",
    SkipReason::GateClosed => "gate_closed", SkipReason::Stopped => "stopped",
    SkipReason::NotInstalled => "not_installed", SkipReason::Unchecked => "unchecked",
});
words!("signal", Signal, signal_word, signal_from, {
    Signal::Interrupt => "interrupt", Signal::Terminate => "terminate", Signal::Hangup => "hangup",
});
words!("phase", Phase, phase_word, phase_from, {
    Phase::Download => "download", Phase::Install => "install", Phase::Flatpak => "flatpak",
    Phase::Snap => "snap", Phase::AppImage => "app_image",
});
words!("priority", DebconfPriority, priority_word, priority_from, {
    DebconfPriority::Low => "low", DebconfPriority::Medium => "medium",
    DebconfPriority::High => "high", DebconfPriority::Critical => "critical",
});

// ---- small helpers -------------------------------------------------------------------------------

fn tagged(t: &str) -> Obj {
    let mut m = Map::new();
    m.insert("type".into(), Value::from(t));
    m
}

fn with(mut o: Obj, fields: Vec<(&str, Value)>) -> Value {
    for (k, v) in fields {
        o.insert(k.into(), v);
    }
    Value::Object(o)
}

fn t(name: &str) -> Value {
    Value::Object(tagged(name))
}

fn opt<T>(v: Option<T>, f: impl FnOnce(T) -> Value) -> Value {
    v.map_or(Value::Null, f)
}

fn path(p: &Path) -> Value {
    match p.to_str() {
        Some(s) => Value::from(s),
        None => {
            let mut m = Map::new();
            m.insert(
                "bytes".into(),
                Value::from(p.as_os_str().as_bytes().to_vec()),
            );
            Value::Object(m)
        }
    }
}

fn strings(v: &[String]) -> Value {
    Value::from(v.to_vec())
}

fn as_obj<'a>(v: &'a Value, what: &str) -> R<&'a Obj> {
    v.as_object()
        .ok_or_else(|| JsonError::new(format!("{what} is not an object")))
}

fn get<'a>(o: &'a Obj, k: &str) -> R<&'a Value> {
    o.get(k)
        .ok_or_else(|| JsonError::new(format!("field {k:?} is missing")))
}

fn kind(o: &Obj) -> R<&str> {
    get(o, "type")?
        .as_str()
        .ok_or_else(|| JsonError::new("\"type\" is not a string"))
}

fn text(o: &Obj, k: &str) -> R<String> {
    get(o, k)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| JsonError::new(format!("{k:?} is not a string")))
}

fn word<'a>(o: &'a Obj, k: &str) -> R<&'a str> {
    get(o, k)?
        .as_str()
        .ok_or_else(|| JsonError::new(format!("{k:?} is not a string")))
}

fn opt_text(o: &Obj, k: &str) -> R<Option<String>> {
    match get(o, k)? {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        _ => Err(JsonError::new(format!("{k:?} is not a string or null"))),
    }
}

fn number(v: &Value, k: &str) -> R<u64> {
    v.as_u64()
        .ok_or_else(|| JsonError::new(format!("{k:?} is not a whole number")))
}

fn int<T: TryFrom<u64>>(o: &Obj, k: &str) -> R<T> {
    T::try_from(number(get(o, k)?, k)?)
        .map_err(|_| JsonError::new(format!("{k:?} is out of range")))
}

fn opt_u64(o: &Obj, k: &str) -> R<Option<u64>> {
    match get(o, k)? {
        Value::Null => Ok(None),
        v => number(v, k).map(Some),
    }
}

fn flag(o: &Obj, k: &str) -> R<bool> {
    get(o, k)?
        .as_bool()
        .ok_or_else(|| JsonError::new(format!("{k:?} is not true or false")))
}

fn list<T>(o: &Obj, k: &str, f: impl Fn(&Value) -> R<T>) -> R<Vec<T>> {
    get(o, k)?
        .as_array()
        .ok_or_else(|| JsonError::new(format!("{k:?} is not a list")))?
        .iter()
        .map(f)
        .collect()
}

fn string_list(o: &Obj, k: &str) -> R<Vec<String>> {
    list(o, k, |v| {
        v.as_str()
            .map(str::to_owned)
            .ok_or_else(|| JsonError::new(format!("{k:?} holds a non-string")))
    })
}

fn path_of(v: &Value, k: &str) -> R<PathBuf> {
    match v {
        Value::String(s) => Ok(PathBuf::from(s)),
        Value::Object(m) => {
            let bytes = m
                .get("bytes")
                .and_then(Value::as_array)
                .ok_or_else(|| JsonError::new(format!("{k:?} is not a path")))?
                .iter()
                .map(|b| {
                    b.as_u64()
                        .and_then(|b| u8::try_from(b).ok())
                        .ok_or_else(|| JsonError::new(format!("{k:?} holds a non-byte")))
                })
                .collect::<R<Vec<u8>>>()?;
            Ok(PathBuf::from(OsString::from_vec(bytes)))
        }
        _ => Err(JsonError::new(format!("{k:?} is not a path"))),
    }
}

fn path_field(o: &Obj, k: &str) -> R<PathBuf> {
    path_of(get(o, k)?, k)
}

fn opt_path(o: &Obj, k: &str) -> R<Option<PathBuf>> {
    match get(o, k)? {
        Value::Null => Ok(None),
        v => path_of(v, k).map(Some),
    }
}

fn opt_step(o: &Obj, k: &str) -> R<Option<StepId>> {
    opt_u64(o, k)?
        .map(|n| {
            u32::try_from(n)
                .map(StepId)
                .map_err(|_| JsonError::new(format!("{k:?} is out of range")))
        })
        .transpose()
}

fn unknown(what: &str, k: &str) -> JsonError {
    JsonError::new(format!("unknown {what} {k:?}"))
}

// ---- the parts of an event -----------------------------------------------------------------------

fn step(s: &Step) -> Value {
    match s {
        Step::Check => t("check"),
        Step::Held => t("held"),
        Step::ListBugs => t("list_bugs"),
        Step::Download { packages, bytes } => with(
            tagged("download"),
            vec![
                ("packages", Value::from(*packages)),
                ("bytes", opt(*bytes, Value::from)),
            ],
        ),
        Step::ListChanges => t("list_changes"),
        Step::Apt { packages } => with(tagged("apt"), vec![("packages", Value::from(*packages))]),
        Step::Flatpak { refname } => with(
            tagged("flatpak"),
            vec![("ref", Value::from(refname.as_str()))],
        ),
        Step::Snap { name } => with(tagged("snap"), vec![("name", Value::from(name.as_str()))]),
        Step::AppImage { name } => with(
            tagged("app_image"),
            vec![("name", Value::from(name.as_str()))],
        ),
        Step::NeedRestart => t("need_restart"),
        Step::RestartServices { count } => with(
            tagged("restart_services"),
            vec![("count", Value::from(*count))],
        ),
        Step::Reboot => t("reboot"),
    }
}

fn step_from(v: &Value) -> R<Step> {
    let o = as_obj(v, "step")?;
    Ok(match kind(o)? {
        "check" => Step::Check,
        "held" => Step::Held,
        "list_bugs" => Step::ListBugs,
        "download" => Step::Download {
            packages: int(o, "packages")?,
            bytes: opt_u64(o, "bytes")?,
        },
        "list_changes" => Step::ListChanges,
        "apt" => Step::Apt {
            packages: int(o, "packages")?,
        },
        "flatpak" => Step::Flatpak {
            refname: text(o, "ref")?,
        },
        "snap" => Step::Snap {
            name: text(o, "name")?,
        },
        "app_image" => Step::AppImage {
            name: text(o, "name")?,
        },
        "need_restart" => Step::NeedRestart,
        "restart_services" => Step::RestartServices {
            count: int(o, "count")?,
        },
        "reboot" => Step::Reboot,
        k => return Err(unknown("step", k)),
    })
}

fn plan(p: &Plan) -> Value {
    let rows: Vec<Value> = p
        .rows
        .iter()
        .map(|r| {
            let mut m = Map::new();
            m.insert("part".into(), Value::from(part_word(r.part)));
            m.insert("count".into(), Value::from(r.count));
            m.insert("detail".into(), opt(r.detail.as_deref(), Value::from));
            Value::Object(m)
        })
        .collect();
    let off: Vec<Value> = p
        .switched_off
        .iter()
        .map(|x| Value::from(part_word(*x)))
        .collect();
    let mut m = Map::new();
    m.insert("rows".into(), Value::from(rows));
    m.insert("switched_off".into(), Value::from(off));
    Value::Object(m)
}

fn plan_from(v: &Value) -> R<Plan> {
    let o = as_obj(v, "plan")?;
    Ok(Plan {
        rows: list(o, "rows", |r| {
            let r = as_obj(r, "plan row")?;
            Ok(PlanRow {
                part: part_from(word(r, "part")?)?,
                count: int(r, "count")?,
                detail: opt_text(r, "detail")?,
            })
        })?,
        switched_off: list(o, "switched_off", |x| {
            part_from(
                x.as_str()
                    .ok_or_else(|| JsonError::new("a switched-off part is not a string"))?,
            )
        })?,
    })
}

fn debconf_kind(k: &DebconfKind) -> Value {
    match k {
        DebconfKind::Other(w) => {
            let mut m = Map::new();
            m.insert("other".into(), Value::from(w.as_str()));
            Value::Object(m)
        }
        known => Value::from(known.as_type()),
    }
}

fn debconf_kind_from(v: &Value) -> R<DebconfKind> {
    match v {
        Value::String(s) => match DebconfKind::from_type(s) {
            DebconfKind::Other(w) => Err(unknown("debconf type", &w)),
            k => Ok(k),
        },
        Value::Object(m) => match m.get("other").and_then(Value::as_str) {
            Some(w) => Ok(DebconfKind::Other(w.to_owned())),
            None => Err(JsonError::new("a debconf type without \"other\"")),
        },
        _ => Err(JsonError::new("a debconf type is not a string")),
    }
}

fn pkg_action(a: &PkgAction) -> Value {
    match a {
        PkgAction::Other(w) => {
            let mut m = Map::new();
            m.insert("other".into(), Value::from(w.as_str()));
            Value::Object(m)
        }
        known => Value::from(known.as_dpkg()),
    }
}

fn pkg_action_from(v: &Value) -> R<PkgAction> {
    match v {
        Value::String(s) => match PkgAction::from_dpkg(s) {
            PkgAction::Other(w) => Err(unknown("dpkg action", &w)),
            a => Ok(a),
        },
        Value::Object(m) => match m.get("other").and_then(Value::as_str) {
            Some(w) => Ok(PkgAction::Other(w.to_owned())),
            None => Err(JsonError::new("a dpkg action without \"other\"")),
        },
        _ => Err(JsonError::new("a dpkg action is not a string")),
    }
}

fn question(q: &Question) -> Value {
    match q {
        Question::Continue => t("continue"),
        Question::Part(p) => with(tagged("part"), vec![("part", Value::from(part_word(*p)))]),
        Question::Services { count } => {
            with(tagged("services"), vec![("count", Value::from(*count))])
        }
        Question::Restart => t("restart"),
        Question::Conffile {
            path: p,
            new_path,
            package,
            user_edited,
            dist_edited,
        } => with(
            tagged("conffile"),
            vec![
                ("path", path(p)),
                ("new_path", opt(new_path.as_deref(), path)),
                ("package", opt(package.as_deref(), Value::from)),
                ("user_edited", Value::from(*user_edited)),
                ("dist_edited", Value::from(*dist_edited)),
            ],
        ),
        Question::Debconf(d) => with(
            tagged("debconf"),
            vec![
                ("template", Value::from(d.template.as_str())),
                ("kind", debconf_kind(&d.kind)),
                ("priority", Value::from(priority_word(d.priority))),
                ("description", Value::from(d.description.as_str())),
                ("extended", Value::from(d.extended.as_str())),
                ("choices", strings(&d.choices)),
                ("default", opt(d.default.as_deref(), Value::from)),
            ],
        ),
    }
}

fn question_from(v: &Value) -> R<Question> {
    let o = as_obj(v, "question")?;
    Ok(match kind(o)? {
        "continue" => Question::Continue,
        "part" => Question::Part(part_from(word(o, "part")?)?),
        "services" => Question::Services {
            count: int(o, "count")?,
        },
        "restart" => Question::Restart,
        "conffile" => Question::Conffile {
            path: path_field(o, "path")?,
            new_path: opt_path(o, "new_path")?,
            package: opt_text(o, "package")?,
            user_edited: flag(o, "user_edited")?,
            dist_edited: flag(o, "dist_edited")?,
        },
        "debconf" => Question::Debconf(Box::new(DebconfQuestion {
            template: text(o, "template")?,
            kind: debconf_kind_from(get(o, "kind")?)?,
            priority: priority_from(word(o, "priority")?)?,
            description: text(o, "description")?,
            extended: text(o, "extended")?,
            choices: string_list(o, "choices")?,
            default: opt_text(o, "default")?,
        })),
        k => return Err(unknown("question", k)),
    })
}

fn answer(a: &Answer) -> Value {
    match a {
        Answer::Yes => t("yes"),
        Answer::No => t("no"),
        Answer::Choose => t("choose"),
        Answer::Choice(v) => with(tagged("choice"), vec![("numbers", Value::from(v.clone()))]),
        Answer::NoAnswer => t("no_answer"),
        Answer::Conffile(ConffileAnswer::Keep) => {
            with(tagged("conffile"), vec![("choice", Value::from("keep"))])
        }
        Answer::Conffile(ConffileAnswer::Replace { backup }) => with(
            tagged("conffile"),
            vec![
                ("choice", Value::from("replace")),
                ("backup", opt(backup.as_deref(), path)),
            ],
        ),
        Answer::Value(v) => with(tagged("value"), vec![("value", Value::from(v.as_str()))]),
        Answer::Default => t("default"),
    }
}

fn answer_from(v: &Value) -> R<Answer> {
    let o = as_obj(v, "answer")?;
    Ok(match kind(o)? {
        "yes" => Answer::Yes,
        "no" => Answer::No,
        "choose" => Answer::Choose,
        "choice" => Answer::Choice(list(o, "numbers", |n| {
            usize::try_from(number(n, "numbers")?)
                .map_err(|_| JsonError::new("a chosen number is out of range"))
        })?),
        "no_answer" => Answer::NoAnswer,
        "conffile" => Answer::Conffile(match word(o, "choice")? {
            "keep" => ConffileAnswer::Keep,
            "replace" => ConffileAnswer::Replace {
                backup: opt_path(o, "backup")?,
            },
            c => return Err(unknown("conffile choice", c)),
        }),
        "value" => Answer::Value(text(o, "value")?),
        "default" => Answer::Default,
        k => return Err(unknown("answer", k)),
    })
}

fn failure(f: &Failure) -> Value {
    match f {
        Failure::Generic => t("generic"),
        Failure::Log { path: p } => with(tagged("log"), vec![("path", path(p))]),
        Failure::LockBusy { holder } => with(
            tagged("lock_busy"),
            vec![("holder", opt(holder.as_deref(), Value::from))],
        ),
        Failure::AuthFailed => t("auth_failed"),
        Failure::DpkgInterrupted => t("dpkg_interrupted"),
        Failure::AptFailed => t("apt_failed"),
        Failure::DpkgAudit => t("dpkg_audit"),
        Failure::NoSpace {
            path: p,
            free,
            need,
        } => with(
            tagged("no_space"),
            vec![
                ("path", path(p)),
                ("free", Value::from(*free)),
                ("need", Value::from(*need)),
            ],
        ),
        Failure::OnBattery { percent } => with(
            tagged("on_battery"),
            vec![("percent", Value::from(*percent))],
        ),
    }
}

fn failure_from(v: &Value) -> R<Failure> {
    let o = as_obj(v, "failure")?;
    Ok(match kind(o)? {
        "generic" => Failure::Generic,
        "log" => Failure::Log {
            path: path_field(o, "path")?,
        },
        "lock_busy" => Failure::LockBusy {
            holder: opt_text(o, "holder")?,
        },
        "auth_failed" => Failure::AuthFailed,
        "dpkg_interrupted" => Failure::DpkgInterrupted,
        "apt_failed" => Failure::AptFailed,
        "dpkg_audit" => Failure::DpkgAudit,
        "no_space" => Failure::NoSpace {
            path: path_field(o, "path")?,
            free: int(o, "free")?,
            need: int(o, "need")?,
        },
        "on_battery" => Failure::OnBattery {
            percent: int(o, "percent")?,
        },
        k => return Err(unknown("failure", k)),
    })
}

fn note(n: &Note) -> Value {
    match n {
        Note::DpkgFinishing { signal } => with(
            tagged("dpkg_finishing"),
            vec![("signal", Value::from(signal_word(*signal)))],
        ),
        Note::Logout => t("logout"),
        Note::AppImageWaiting { name } => with(
            tagged("app_image_waiting"),
            vec![("name", Value::from(name.as_str()))],
        ),
        Note::DrillOpen => t("drill_open"),
        Note::PlanRefreshed => t("plan_refreshed"),
        Note::AppsRestart { apps } => with(tagged("apps_restart"), vec![("apps", strings(apps))]),
        Note::ServicesBadChoice => t("services_bad_choice"),
    }
}

fn note_from(v: &Value) -> R<Note> {
    let o = as_obj(v, "note")?;
    Ok(match kind(o)? {
        "dpkg_finishing" => Note::DpkgFinishing {
            signal: signal_from(word(o, "signal")?)?,
        },
        "logout" => Note::Logout,
        "app_image_waiting" => Note::AppImageWaiting {
            name: text(o, "name")?,
        },
        "drill_open" => Note::DrillOpen,
        "plan_refreshed" => Note::PlanRefreshed,
        "apps_restart" => Note::AppsRestart {
            apps: string_list(o, "apps")?,
        },
        "services_bad_choice" => Note::ServicesBadChoice,
        k => return Err(unknown("note", k)),
    })
}

fn warning(w: &Warning) -> Value {
    match w {
        Warning::RebootUnknown => t("reboot_unknown"),
        Warning::RestartFailed => t("restart_failed"),
        Warning::FuseMissing => t("fuse_missing"),
        Warning::DpkgInterrupted => t("dpkg_interrupted"),
        Warning::PlanChanged => t("plan_changed"),
        Warning::RunAsRoot => t("run_as_root"),
        Warning::RunBusy => t("run_busy"),
        Warning::DrillIgnored => t("drill_ignored"),
        Warning::PackageFailed { package, message } => with(
            tagged("package_failed"),
            vec![
                ("package", Value::from(package.as_str())),
                ("message", Value::from(message.as_str())),
            ],
        ),
        Warning::MediaChange { medium } => with(
            tagged("media_change"),
            vec![("medium", Value::from(medium.as_str()))],
        ),
    }
}

fn warning_from(v: &Value) -> R<Warning> {
    let o = as_obj(v, "warning")?;
    Ok(match kind(o)? {
        "reboot_unknown" => Warning::RebootUnknown,
        "restart_failed" => Warning::RestartFailed,
        "fuse_missing" => Warning::FuseMissing,
        "dpkg_interrupted" => Warning::DpkgInterrupted,
        "plan_changed" => Warning::PlanChanged,
        "run_as_root" => Warning::RunAsRoot,
        "run_busy" => Warning::RunBusy,
        "drill_ignored" => Warning::DrillIgnored,
        "package_failed" => Warning::PackageFailed {
            package: text(o, "package")?,
            message: text(o, "message")?,
        },
        "media_change" => Warning::MediaChange {
            medium: text(o, "medium")?,
        },
        k => return Err(unknown("warning", k)),
    })
}

fn bug(b: &Bug) -> Value {
    let mut m = Map::new();
    m.insert("package".into(), Value::from(b.package.as_str()));
    m.insert("number".into(), Value::from(b.number));
    m.insert("title".into(), Value::from(b.title.as_str()));
    Value::Object(m)
}

fn bug_from(v: &Value) -> R<Bug> {
    let o = as_obj(v, "bug")?;
    Ok(Bug {
        package: text(o, "package")?,
        number: int(o, "number")?,
        title: text(o, "title")?,
    })
}

fn restart_why(w: &RestartWhy) -> Value {
    match w {
        RestartWhy::Kernel { newest, running } => with(
            tagged("kernel"),
            vec![
                ("newest", Value::from(newest.as_str())),
                ("running", Value::from(running.as_str())),
            ],
        ),
        RestartWhy::Driver { version } => with(
            tagged("driver"),
            vec![("version", Value::from(version.as_str()))],
        ),
        RestartWhy::System { packages } => {
            with(tagged("system"), vec![("packages", strings(packages))])
        }
    }
}

fn restart_why_from(v: &Value) -> R<RestartWhy> {
    let o = as_obj(v, "restart reason")?;
    Ok(match kind(o)? {
        "kernel" => RestartWhy::Kernel {
            newest: text(o, "newest")?,
            running: text(o, "running")?,
        },
        "driver" => RestartWhy::Driver {
            version: text(o, "version")?,
        },
        "system" => RestartWhy::System {
            packages: string_list(o, "packages")?,
        },
        k => return Err(unknown("restart reason", k)),
    })
}

fn end(e: &End) -> Value {
    match e {
        End::Completed => t("completed"),
        End::NotComplete { log } => with(tagged("not_complete"), vec![("log", path(log))]),
        End::Stopped { signal, log } => with(
            tagged("stopped"),
            vec![
                ("signal", Value::from(signal_word(*signal))),
                ("log", path(log)),
            ],
        ),
        End::NothingChanged => t("nothing_changed"),
    }
}

fn end_from(v: &Value) -> R<End> {
    let o = as_obj(v, "end")?;
    Ok(match kind(o)? {
        "completed" => End::Completed,
        "not_complete" => End::NotComplete {
            log: path_field(o, "log")?,
        },
        "stopped" => End::Stopped {
            signal: signal_from(word(o, "signal")?)?,
            log: path_field(o, "log")?,
        },
        "nothing_changed" => End::NothingChanged,
        k => return Err(unknown("end", k)),
    })
}

fn summary(s: &Summary) -> Value {
    let mut m = Map::new();
    m.insert("end".into(), end(&s.end));
    m.insert("done".into(), Value::from(s.done));
    m.insert("failed".into(), Value::from(s.failed));
    m.insert("skipped".into(), Value::from(s.skipped));
    Value::Object(m)
}

fn summary_from(v: &Value) -> R<Summary> {
    let o = as_obj(v, "summary")?;
    Ok(Summary {
        end: end_from(get(o, "end")?)?,
        done: int(o, "done")?,
        failed: int(o, "failed")?,
        skipped: int(o, "skipped")?,
    })
}

// ---- events --------------------------------------------------------------------------------------

/// The event as a JSON object.
pub fn encode(e: &Event) -> Value {
    let id = |i: &StepId| Value::from(i.0);
    let step_ref = |s: &Option<StepId>| opt(s.as_ref(), id);
    let (name, fields): (&str, Vec<(&str, Value)>) = match e {
        Event::RunStarted => ("run_started", vec![]),
        Event::StepStarted { id: i, step: s } => {
            ("step_started", vec![("id", id(i)), ("step", step(s))])
        }
        Event::StepProgress { id: i, done, total } => (
            "step_progress",
            vec![
                ("id", id(i)),
                ("done", Value::from(*done)),
                ("total", opt(*total, Value::from)),
            ],
        ),
        Event::StepDone { id: i } => ("step_done", vec![("id", id(i))]),
        Event::StepFailed { id: i, why } => {
            ("step_failed", vec![("id", id(i)), ("why", failure(why))])
        }
        Event::Handover { id: i, locked } => (
            "handover",
            vec![("id", id(i)), ("locked", Value::from(*locked))],
        ),
        Event::StepSkipped {
            id: i,
            step: s,
            reason,
        } => (
            "step_skipped",
            vec![
                ("id", id(i)),
                ("step", step(s)),
                ("reason", Value::from(skip_word(*reason))),
            ],
        ),
        Event::Note { step: s, note: n } => {
            ("note", vec![("step", step_ref(s)), ("note", note(n))])
        }
        Event::Warning {
            step: s,
            warning: w,
        } => (
            "warning",
            vec![("step", step_ref(s)), ("warning", warning(w))],
        ),
        Event::PlanShown(p) => ("plan_shown", vec![("plan", plan(p))]),
        Event::BugsFound(b) => (
            "bugs_found",
            vec![("bugs", Value::from(b.iter().map(bug).collect::<Vec<_>>()))],
        ),
        Event::NewsShown { package, lines } => (
            "news_shown",
            vec![
                ("package", Value::from(package.as_str())),
                ("lines", strings(lines)),
            ],
        ),
        Event::ServicesListed { services, kept } => (
            "services_listed",
            vec![("services", strings(services)), ("kept", strings(kept))],
        ),
        Event::QuestionAsked(q) => ("question_asked", vec![("question", question(q))]),
        Event::QuestionAnswered {
            question: q,
            answer: a,
        } => (
            "question_answered",
            vec![("question", question(q)), ("answer", answer(a))],
        ),
        Event::RestartAdvice(w) => ("restart_advice", vec![("why", restart_why(w))]),
        Event::RunFinished(s) => ("run_finished", vec![("summary", summary(s))]),
        Event::Progress { phase, percent } => (
            "progress",
            vec![
                ("phase", Value::from(phase_word(*phase))),
                ("percent", Value::from(*percent)),
            ],
        ),
        Event::PackageAction { package, action } => (
            "package_action",
            vec![
                ("package", Value::from(package.as_str())),
                ("action", pkg_action(action)),
            ],
        ),
        Event::DownloadSpeed {
            bytes_per_sec,
            final_rate,
        } => (
            "download_speed",
            vec![
                ("bytes_per_sec", Value::from(*bytes_per_sec)),
                ("final_rate", Value::from(*final_rate)),
            ],
        ),
    };
    let mut o = Map::new();
    o.insert("v".into(), Value::from(VERSION));
    o.insert("type".into(), Value::from(name));
    with(o, fields)
}

/// The event of a JSON object written by [`encode`].
pub fn decode(v: &Value) -> Result<Event, JsonError> {
    let o = as_obj(v, "the line")?;
    match o.get("v").and_then(Value::as_u64) {
        Some(VERSION) => {}
        Some(other) => return Err(JsonError::new(format!("format version {other}"))),
        None => return Err(JsonError::new("no format version")),
    }
    let id = |k: &str| -> R<StepId> { int(o, k).map(StepId) };
    Ok(match kind(o)? {
        "run_started" => Event::RunStarted,
        "step_started" => Event::StepStarted {
            id: id("id")?,
            step: step_from(get(o, "step")?)?,
        },
        "step_progress" => Event::StepProgress {
            id: id("id")?,
            done: int(o, "done")?,
            total: opt_u64(o, "total")?,
        },
        "step_done" => Event::StepDone { id: id("id")? },
        "step_failed" => Event::StepFailed {
            id: id("id")?,
            why: failure_from(get(o, "why")?)?,
        },
        "handover" => Event::Handover {
            id: id("id")?,
            locked: flag(o, "locked")?,
        },
        "step_skipped" => Event::StepSkipped {
            id: id("id")?,
            step: step_from(get(o, "step")?)?,
            reason: skip_from(word(o, "reason")?)?,
        },
        "note" => Event::Note {
            step: opt_step(o, "step")?,
            note: note_from(get(o, "note")?)?,
        },
        "warning" => Event::Warning {
            step: opt_step(o, "step")?,
            warning: warning_from(get(o, "warning")?)?,
        },
        "plan_shown" => Event::PlanShown(plan_from(get(o, "plan")?)?),
        "bugs_found" => Event::BugsFound(list(o, "bugs", bug_from)?),
        "news_shown" => Event::NewsShown {
            package: text(o, "package")?,
            lines: string_list(o, "lines")?,
        },
        "services_listed" => Event::ServicesListed {
            services: string_list(o, "services")?,
            kept: string_list(o, "kept")?,
        },
        "question_asked" => Event::QuestionAsked(question_from(get(o, "question")?)?),
        "question_answered" => Event::QuestionAnswered {
            question: question_from(get(o, "question")?)?,
            answer: answer_from(get(o, "answer")?)?,
        },
        "restart_advice" => Event::RestartAdvice(restart_why_from(get(o, "why")?)?),
        "run_finished" => Event::RunFinished(summary_from(get(o, "summary")?)?),
        "progress" => Event::Progress {
            phase: phase_from(word(o, "phase")?)?,
            percent: int(o, "percent")?,
        },
        "package_action" => Event::PackageAction {
            package: text(o, "package")?,
            action: pkg_action_from(get(o, "action")?)?,
        },
        "download_speed" => Event::DownloadSpeed {
            bytes_per_sec: int(o, "bytes_per_sec")?,
            final_rate: flag(o, "final_rate")?,
        },
        k => return Err(unknown("event", k)),
    })
}

/// The event as one line of text, without the line break. JSON escapes every control character, so
/// the line never holds one.
pub fn to_line(e: &Event) -> String {
    encode(e).to_string()
}

/// The event of one line written by [`to_line`] (a line break at the end is allowed).
pub fn from_line(line: &str) -> Result<Event, JsonError> {
    let v: Value = serde_json::from_str(line.trim_end_matches(['\n', '\r']))
        .map_err(|e| JsonError::new(format!("not JSON: {e}")))?;
    decode(&v)
}

/// Writes events as JSON lines (the run journal, the helper's stdout).
pub struct JsonLines<W: std::io::Write>(pub W);

impl<W: std::io::Write> crate::progress::Sink for JsonLines<W> {
    fn event(&mut self, event: &Event) {
        // A broken journal must not stop an update (RG-26).
        let _ = writeln!(self.0, "{}", to_line(event));
        let _ = self.0.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::Sink;

    /// Every variant of every enum the line format has, so each case is written and read once.
    /// [`event_kind`] and the `match`es below do not build when a variant is added without a case.
    fn samples() -> Vec<Event> {
        let log = PathBuf::from("/home/user/.cache/debian-update/update-run.log");
        let mut v = vec![Event::RunStarted];
        let steps = [
            Step::Check,
            Step::Held,
            Step::ListBugs,
            Step::Download {
                packages: 7,
                bytes: Some(2_487_000),
            },
            Step::Download {
                packages: 1,
                bytes: None,
            },
            Step::ListChanges,
            Step::Apt { packages: 7 },
            Step::Flatpak {
                refname: "org.mozilla.firefox//stable".into(),
            },
            Step::Snap {
                name: "core22".into(),
            },
            Step::AppImage {
                name: "Obsidian".into(),
            },
            Step::NeedRestart,
            Step::RestartServices { count: 1 },
            Step::RestartServices { count: 3 },
            Step::Reboot,
        ];
        for (i, s) in steps.iter().enumerate() {
            let id = StepId(u32::try_from(i).unwrap_or(0));
            v.push(Event::StepStarted {
                id,
                step: s.clone(),
            });
            for r in [
                SkipReason::NothingToDo,
                SkipReason::Declined,
                SkipReason::GateClosed,
                SkipReason::Stopped,
                SkipReason::NotInstalled,
                SkipReason::Unchecked,
            ] {
                v.push(Event::StepSkipped {
                    id,
                    step: s.clone(),
                    reason: r,
                });
            }
        }
        v.push(Event::StepProgress {
            id: StepId(3),
            done: u64::MAX,
            total: None,
        });
        v.push(Event::StepProgress {
            id: StepId(u32::MAX),
            done: 3,
            total: Some(7),
        });
        v.push(Event::StepDone { id: StepId(1) });
        for why in [
            Failure::Generic,
            Failure::Log { path: log.clone() },
            Failure::LockBusy { holder: None },
            Failure::LockBusy {
                holder: Some("apt (pid 1234)".into()),
            },
            Failure::AuthFailed,
            Failure::DpkgInterrupted,
            Failure::AptFailed,
            Failure::DpkgAudit,
            Failure::NoSpace {
                path: "/var/cache/apt/archives".into(),
                free: 1,
                need: u64::MAX,
            },
            Failure::OnBattery { percent: 12 },
        ] {
            v.push(Event::StepFailed { id: StepId(2), why });
        }
        v.push(Event::Handover {
            id: StepId(4),
            locked: true,
        });
        v.push(Event::Handover {
            id: StepId(4),
            locked: false,
        });
        for (i, note) in [
            Note::DpkgFinishing {
                signal: Signal::Interrupt,
            },
            Note::DpkgFinishing {
                signal: Signal::Terminate,
            },
            Note::DpkgFinishing {
                signal: Signal::Hangup,
            },
            Note::Logout,
            Note::AppImageWaiting {
                name: "Krita".into(),
            },
            Note::DrillOpen,
            Note::PlanRefreshed,
            Note::AppsRestart {
                apps: vec!["firefox".into(), "thunderbird".into()],
            },
            Note::ServicesBadChoice,
        ]
        .into_iter()
        .enumerate()
        {
            let step = (i % 2 == 0).then_some(StepId(5));
            v.push(Event::Note { step, note });
        }
        for (i, warning) in [
            Warning::RebootUnknown,
            Warning::RestartFailed,
            Warning::FuseMissing,
            Warning::DpkgInterrupted,
            Warning::PlanChanged,
            Warning::RunAsRoot,
            Warning::RunBusy,
            Warning::DrillIgnored,
            Warning::PackageFailed {
                package: "dufail".into(),
                message: "installed dufail package post-installation script subprocess returned error exit status 1".into(),
            },
            Warning::MediaChange {
                medium: "Debian 13 DVD 1".into(),
            },
        ]
        .into_iter()
        .enumerate()
        {
            let step = (i % 2 == 1).then_some(StepId(6));
            v.push(Event::Warning { step, warning });
        }
        v.push(Event::PlanShown(Plan::default()));
        v.push(Event::PlanShown(Plan {
            rows: vec![
                PlanRow {
                    part: Part::Apt,
                    count: 7,
                    detail: None,
                },
                PlanRow {
                    part: Part::Kernel,
                    count: 1,
                    detail: Some("6.17.8-1".into()),
                },
                PlanRow {
                    part: Part::Held,
                    count: 2,
                    detail: None,
                },
                PlanRow {
                    part: Part::Flatpak,
                    count: 3,
                    detail: None,
                },
                PlanRow {
                    part: Part::Snap,
                    count: 1,
                    detail: None,
                },
            ],
            switched_off: vec![Part::AppImage, Part::Snap],
        }));
        v.push(Event::BugsFound(vec![]));
        v.push(Event::BugsFound(vec![Bug {
            package: "rspamd".into(),
            number: 1_120_000,
            title: "rspamd: \"quoted\" title".into(),
        }]));
        v.push(Event::NewsShown {
            package: "sudo".into(),
            lines: vec!["sudo (1.9.17p2-1) unstable".into(), String::new()],
        });
        v.push(Event::ServicesListed {
            services: vec!["cron.service".into()],
            kept: vec!["sddm.service".into()],
        });
        let debconf = DebconfQuestion {
            template: "dctest/colour".into(),
            kind: DebconfKind::Select,
            priority: DebconfPriority::High,
            description: "Hvilken farge skal dctest bruke?".into(),
            extended: "Linje en.\nLinje to.".into(),
            choices: vec!["rød".into(), "grønn".into(), "blå, mørk".into()],
            default: Some("grønn".into()),
        };
        let mut questions = vec![
            Question::Continue,
            Question::Services { count: 3 },
            Question::Restart,
            Question::Conffile {
                path: "/etc/dutest.conf".into(),
                new_path: Some("/etc/dutest.conf.dpkg-new".into()),
                package: Some("dutest".into()),
                user_edited: true,
                dist_edited: true,
            },
            Question::Conffile {
                path: "/etc/x".into(),
                new_path: None,
                package: None,
                user_edited: false,
                dist_edited: true,
            },
        ];
        for p in [
            Part::Apt,
            Part::Kernel,
            Part::Held,
            Part::Flatpak,
            Part::Snap,
            Part::AppImage,
        ] {
            questions.push(Question::Part(p));
        }
        for (kind, priority) in [
            (DebconfKind::Select, DebconfPriority::Low),
            (DebconfKind::Multiselect, DebconfPriority::Medium),
            (DebconfKind::Boolean, DebconfPriority::High),
            (DebconfKind::String, DebconfPriority::Critical),
            (DebconfKind::Password, DebconfPriority::High),
            (DebconfKind::Note, DebconfPriority::High),
            (DebconfKind::Text, DebconfPriority::High),
            (DebconfKind::Error, DebconfPriority::Critical),
            (DebconfKind::Other("title".into()), DebconfPriority::High),
            (DebconfKind::Other("select".into()), DebconfPriority::High),
        ] {
            questions.push(Question::Debconf(Box::new(DebconfQuestion {
                kind,
                priority,
                default: None,
                ..debconf.clone()
            })));
        }
        questions.push(Question::Debconf(Box::new(debconf)));
        let answers = [
            Answer::Yes,
            Answer::No,
            Answer::Choose,
            Answer::Choice(vec![]),
            Answer::Choice(vec![1, 3, usize::MAX]),
            Answer::NoAnswer,
            Answer::Conffile(ConffileAnswer::Keep),
            Answer::Conffile(ConffileAnswer::Replace { backup: None }),
            Answer::Conffile(ConffileAnswer::Replace {
                backup: Some("/var/backups/debian-update/dutest.conf".into()),
            }),
            Answer::Value("blå".into()),
            Answer::Default,
        ];
        for (i, q) in questions.into_iter().enumerate() {
            v.push(Event::QuestionAsked(q.clone()));
            v.push(Event::QuestionAnswered {
                question: q,
                answer: answers[i % answers.len()].clone(),
            });
        }
        for a in answers {
            v.push(Event::QuestionAnswered {
                question: Question::Continue,
                answer: a,
            });
        }
        for why in [
            RestartWhy::Kernel {
                newest: "6.17.8-amd64".into(),
                running: "6.17.7-amd64".into(),
            },
            RestartWhy::Driver {
                version: "580.95.05".into(),
            },
            RestartWhy::System { packages: vec![] },
            RestartWhy::System {
                packages: vec!["libc6".into(), "systemd".into()],
            },
        ] {
            v.push(Event::RestartAdvice(why));
        }
        for end in [
            End::Completed,
            End::NotComplete { log: log.clone() },
            End::Stopped {
                signal: Signal::Hangup,
                log: log.clone(),
            },
            End::NothingChanged,
        ] {
            v.push(Event::RunFinished(Summary {
                end,
                done: 5,
                failed: 1,
                skipped: usize::MAX,
            }));
        }
        for phase in Phase::ALL {
            v.push(Event::Progress { phase, percent: 0 });
            v.push(Event::Progress {
                phase,
                percent: 100,
            });
        }
        for action in [
            PkgAction::Install,
            PkgAction::Upgrade,
            PkgAction::Configure,
            PkgAction::Trigger,
            PkgAction::Remove,
            PkgAction::Purge,
            PkgAction::Other("disappear".into()),
            PkgAction::Other("upgrade".into()),
        ] {
            v.push(Event::PackageAction {
                package: "libcap2".into(),
                action,
            });
        }
        v.push(Event::DownloadSpeed {
            bytes_per_sec: 12_400_000,
            final_rate: false,
        });
        v.push(Event::DownloadSpeed {
            bytes_per_sec: 0,
            final_rate: true,
        });
        v
    }

    /// The name of each event variant; no wildcard, so a new event does not build without one.
    fn event_kind(e: &Event) -> &'static str {
        match e {
            Event::RunStarted => "run_started",
            Event::StepStarted { .. } => "step_started",
            Event::StepProgress { .. } => "step_progress",
            Event::StepDone { .. } => "step_done",
            Event::StepFailed { .. } => "step_failed",
            Event::Handover { .. } => "handover",
            Event::StepSkipped { .. } => "step_skipped",
            Event::Note { .. } => "note",
            Event::Warning { .. } => "warning",
            Event::PlanShown(_) => "plan_shown",
            Event::BugsFound(_) => "bugs_found",
            Event::NewsShown { .. } => "news_shown",
            Event::ServicesListed { .. } => "services_listed",
            Event::QuestionAsked(_) => "question_asked",
            Event::QuestionAnswered { .. } => "question_answered",
            Event::RestartAdvice(_) => "restart_advice",
            Event::RunFinished(_) => "run_finished",
            Event::Progress { .. } => "progress",
            Event::PackageAction { .. } => "package_action",
            Event::DownloadSpeed { .. } => "download_speed",
        }
    }

    const EVENT_KINDS: usize = 20;

    #[test]
    fn every_sample_round_trips_and_every_event_kind_is_sampled() {
        let mut kinds = std::collections::BTreeSet::new();
        for e in samples() {
            let line = to_line(&e);
            assert!(!line.contains('\n'), "{line}");
            assert_eq!(from_line(&line).as_ref(), Ok(&e), "{line}");
            assert_eq!(from_line(&format!("{line}\n")).as_ref(), Ok(&e));
            let v: Value = serde_json::from_str(&line).expect("json");
            assert_eq!(v["type"], Value::from(event_kind(&e)), "{line}");
            kinds.insert(event_kind(&e));
        }
        assert_eq!(kinds.len(), EVENT_KINDS, "{kinds:?}");
    }

    /// A tiny deterministic generator (no crate): strings with quotes, backslashes, control
    /// characters, non-ASCII and emoji, and numbers at the edges.
    struct Gen(u64);

    impl Gen {
        fn next(&mut self) -> u64 {
            // xorshift64*
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
        fn number(&mut self) -> u64 {
            match self.below(4) {
                0 => 0,
                1 => u64::MAX,
                _ => self.next() >> self.below(64),
            }
        }
        fn text(&mut self) -> String {
            const PARTS: [&str; 14] = [
                "a",
                "Z",
                " ",
                "\"",
                "\\",
                "\n",
                "\t",
                "\u{1}",
                "\u{7f}",
                "æøå",
                "ñ",
                "\u{1F525}",
                "/etc/",
                "{\"v\":1}",
            ];
            (0..self.below(12))
                .map(|_| PARTS[self.below(PARTS.len() as u64) as usize])
                .collect()
        }
        fn texts(&mut self) -> Vec<String> {
            (0..self.below(4)).map(|_| self.text()).collect()
        }
        fn path(&mut self) -> PathBuf {
            if self.below(5) == 0 {
                // Not UTF-8.
                PathBuf::from(OsString::from_vec(vec![b'/', 0xff, 0xfe, b'x']))
            } else {
                PathBuf::from(format!("/{}", self.text()))
            }
        }
        fn opt_text(&mut self) -> Option<String> {
            (self.below(2) == 0).then(|| self.text())
        }
    }

    /// The samples with every text, path and number replaced by generated ones.
    fn mutate(e: &Event, g: &mut Gen) -> Event {
        let mut e = e.clone();
        match &mut e {
            Event::StepStarted { id, step } | Event::StepSkipped { id, step, .. } => {
                id.0 = g.next() as u32;
                match step {
                    Step::Download { packages, bytes } => {
                        *packages = g.number() as usize;
                        *bytes = (g.below(2) == 0).then(|| g.number());
                    }
                    Step::Apt { packages } | Step::RestartServices { count: packages } => {
                        *packages = g.number() as usize
                    }
                    Step::Flatpak { refname: s }
                    | Step::Snap { name: s }
                    | Step::AppImage { name: s } => *s = g.text(),
                    _ => {}
                }
            }
            Event::StepProgress { done, total, .. } => {
                *done = g.number();
                *total = (g.below(2) == 0).then(|| g.number());
            }
            Event::StepFailed { why, .. } => match why {
                Failure::Log { path } => *path = g.path(),
                Failure::LockBusy { holder } => *holder = g.opt_text(),
                Failure::NoSpace { path, free, need } => {
                    *path = g.path();
                    *free = g.number();
                    *need = g.number();
                }
                Failure::OnBattery { percent } => *percent = g.next() as u8,
                _ => {}
            },
            Event::Note { note, .. } => match note {
                Note::AppImageWaiting { name } => *name = g.text(),
                Note::AppsRestart { apps } => *apps = g.texts(),
                _ => {}
            },
            Event::Warning { warning, .. } => match warning {
                Warning::PackageFailed { package, message } => {
                    *package = g.text();
                    *message = g.text();
                }
                Warning::MediaChange { medium } => *medium = g.text(),
                _ => {}
            },
            Event::PlanShown(p) => {
                for r in &mut p.rows {
                    r.count = g.number() as usize;
                    r.detail = g.opt_text();
                }
            }
            Event::BugsFound(b) => {
                for b in b {
                    b.package = g.text();
                    b.number = g.next() as u32;
                    b.title = g.text();
                }
            }
            Event::NewsShown { package, lines } => {
                *package = g.text();
                *lines = g.texts();
            }
            Event::ServicesListed { services, kept } => {
                *services = g.texts();
                *kept = g.texts();
            }
            Event::QuestionAsked(q) => mutate_question(q, g),
            Event::QuestionAnswered { question, answer } => {
                mutate_question(question, g);
                match answer {
                    Answer::Choice(v) => {
                        *v = (0..g.below(4)).map(|_| g.number() as usize).collect()
                    }
                    Answer::Value(v) => *v = g.text(),
                    Answer::Conffile(ConffileAnswer::Replace { backup }) => {
                        *backup = (g.below(2) == 0).then(|| g.path())
                    }
                    _ => {}
                }
            }
            Event::RestartAdvice(w) => match w {
                RestartWhy::Kernel { newest, running } => {
                    *newest = g.text();
                    *running = g.text();
                }
                RestartWhy::Driver { version } => *version = g.text(),
                RestartWhy::System { packages } => *packages = g.texts(),
            },
            Event::RunFinished(s) => {
                s.done = g.number() as usize;
                if let End::NotComplete { log } | End::Stopped { log, .. } = &mut s.end {
                    *log = g.path();
                }
            }
            Event::Progress { percent, .. } => *percent = g.next() as u8,
            Event::PackageAction { package, action } => {
                *package = g.text();
                if let PkgAction::Other(w) = action {
                    *w = g.text();
                }
            }
            Event::DownloadSpeed {
                bytes_per_sec,
                final_rate,
            } => {
                *bytes_per_sec = g.number();
                *final_rate = g.below(2) == 0;
            }
            _ => {}
        }
        e
    }

    fn mutate_question(q: &mut Question, g: &mut Gen) {
        match q {
            Question::Services { count } => *count = g.number() as usize,
            Question::Conffile {
                path,
                new_path,
                package,
                user_edited,
                dist_edited,
            } => {
                *path = g.path();
                *new_path = (g.below(2) == 0).then(|| g.path());
                *package = g.opt_text();
                *user_edited = g.below(2) == 0;
                *dist_edited = g.below(2) == 0;
            }
            Question::Debconf(d) => {
                d.template = g.text();
                d.description = g.text();
                d.extended = g.text();
                d.choices = g.texts();
                d.default = g.opt_text();
                if let DebconfKind::Other(w) = &mut d.kind {
                    *w = g.text();
                }
            }
            _ => {}
        }
    }

    #[test]
    fn generated_events_round_trip_without_loss() {
        let mut g = Gen(0x9E37_79B9_7F4A_7C15);
        let samples = samples();
        for _ in 0..200 {
            for s in &samples {
                let e = mutate(s, &mut g);
                let line = to_line(&e);
                assert!(!line.contains('\n') && !line.contains('\r'), "{line}");
                assert_eq!(from_line(&line), Ok(e), "{line}");
            }
        }
    }

    #[test]
    fn the_format_is_stable() {
        assert_eq!(
            to_line(&Event::Progress {
                phase: Phase::Install,
                percent: 42
            }),
            r#"{"percent":42,"phase":"install","type":"progress","v":1}"#
        );
        let q = Event::QuestionAsked(Question::Conffile {
            path: "/etc/dutest.conf".into(),
            new_path: Some("/etc/dutest.conf.dpkg-new".into()),
            package: Some("dutest".into()),
            user_edited: true,
            dist_edited: true,
        });
        assert_eq!(
            to_line(&q),
            r#"{"question":{"dist_edited":true,"new_path":"/etc/dutest.conf.dpkg-new","package":"dutest","path":"/etc/dutest.conf","type":"conffile","user_edited":true},"type":"question_asked","v":1}"#
        );
        assert_eq!(
            to_line(&Event::StepSkipped {
                id: StepId(3),
                step: Step::Download {
                    packages: 7,
                    bytes: None
                },
                reason: SkipReason::NothingToDo
            }),
            r#"{"id":3,"reason":"nothing_to_do","step":{"bytes":null,"packages":7,"type":"download"},"type":"step_skipped","v":1}"#
        );
        let odd = PathBuf::from(OsString::from_vec(vec![b'/', 0xff]));
        assert!(
            to_line(&Event::StepFailed {
                id: StepId(1),
                why: Failure::Log { path: odd }
            })
            .contains(r#""path":{"bytes":[47,255]}"#)
        );
    }

    #[test]
    fn bad_lines_are_refused_with_a_reason() {
        for (line, why) in [
            ("", "not JSON"),
            ("[]", "not an object"),
            (r#"{"type":"run_started"}"#, "no format version"),
            (r#"{"v":2,"type":"run_started"}"#, "format version 2"),
            (r#"{"v":1,"type":"teleport"}"#, "unknown event"),
            (r#"{"v":1,"type":"step_done"}"#, "\"id\" is missing"),
            (r#"{"v":1,"type":"step_done","id":-1}"#, "whole number"),
            (
                r#"{"v":1,"type":"step_done","id":4294967296}"#,
                "out of range",
            ),
            (
                r#"{"v":1,"type":"progress","phase":"warp","percent":1}"#,
                "unknown phase",
            ),
            (
                r#"{"v":1,"type":"progress","phase":"install","percent":256}"#,
                "out of range",
            ),
            (
                r#"{"v":1,"type":"package_action","package":"a","action":"select"}"#,
                "unknown dpkg action",
            ),
        ] {
            let e = from_line(line).expect_err(line);
            assert!(e.to_string().contains(why), "{line}: {e}");
        }
    }

    #[test]
    fn the_sink_writes_one_line_per_event() {
        let mut s = JsonLines(Vec::new());
        s.event(&Event::RunStarted);
        s.event(&Event::StepDone { id: StepId(2) });
        let text = String::from_utf8(s.0).expect("utf-8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(from_line(lines[1]), Ok(Event::StepDone { id: StepId(2) }));
    }
}
