//! Tests of M4a: `cli::handle` (every option against a fake log and a fake system) and the report.

use crate::cli::{self, Command};
use crate::testkit::FakeSystem;
use crate::*;
use std::ffi::OsString;
use std::time::Duration;

const MIN: Duration = Duration::from_secs(60);

/// A guard on a fake system with four records: 12:00 INFO, 12:10 WARN, 12:30 HOLD, 12:50 ERROR
/// (panic); the clock then stands at 13:00.
fn sample() -> (FakeSystem, Guard) {
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo")
        .version("1.2.0")
        .testkit(&fake)
        .start_detached();
    g.write_now(Record::new(
        Category::APP,
        Level::Info,
        "app.start",
        "Started.",
    ));
    fake.advance(10 * MIN);
    g.write_now(
        Record::new(
            Category::new("CAPTURE"),
            Level::Warn,
            "capture.slow",
            "Capture took 2 s.",
        )
        .with_feature("capture.direct"),
    );
    fake.advance(20 * MIN);
    g.write_now(
        Record::new(
            Category::MEMORY,
            Level::Hold,
            "budget.soft",
            "Memory is above the soft limit, so ui.glass waits.",
        )
        .with_scope("ui.glass"),
    );
    fake.advance(20 * MIN);
    g.write_now(
        Record::new(
            Category::PANIC,
            Level::Error,
            "panic",
            "A panic in sound: no speaker.",
        )
        .with_feature("sound"),
    );
    fake.advance(10 * MIN);
    (fake, g)
}

/// Runs the options; returns (code, stdout, stderr). `None` when they were not ours.
fn run(g: &Guard, args: &[&str]) -> Option<(i32, String, String)> {
    run_aliased(g, args, &[])
}

fn run_aliased(
    g: &Guard,
    args: &[&str],
    aliases: &[(&str, Command)],
) -> Option<(i32, String, String)> {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = cli::handle_to(g, args, aliases, &mut out, &mut err)?;
    Some((
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    ))
}

fn ok(g: &Guard, args: &[&str]) -> String {
    let (code, out, err) = run(g, args).expect("handled");
    assert_eq!((code, err.as_str()), (0, ""), "{args:?}");
    out
}

fn usage_error(g: &Guard, args: &[&str]) -> String {
    let (code, out, err) = run(g, args).expect("handled");
    assert_eq!((code, out.as_str()), (2, ""), "{args:?}");
    assert!(
        err.starts_with("rustguard: ") && err.ends_with('\n') && err.lines().count() == 1,
        "{err}"
    );
    err
}

/// The "Compiled with" line of `describe()` (with its newline), empty without optional features.
fn compiled() -> String {
    let on: Vec<&str> = [
        (cfg!(feature = "tracing"), "tracing"),
        (cfg!(feature = "log"), "log"),
        (cfg!(feature = "clap"), "clap"),
    ]
    .into_iter()
    .filter_map(|(on, name)| on.then_some(name))
    .collect();
    if on.is_empty() {
        String::new()
    } else {
        format!("Compiled with: {}\n", on.join(", "))
    }
}

// ---- A: cli::handle ------------------------------------------------------------------------

#[test]
fn log_golden() {
    let (_fake, g) = sample();
    let pid = std::process::id();
    assert_eq!(
        ok(&g, &["demo", "--rustguard-log"]),
        format!(
            "\
2026-11-01 12:00:00Z  INFO    {pid}  APP             Started.
2026-11-01 12:10:00Z  WARN    {pid}  capture.direct  Capture took 2 s.
2026-11-01 12:30:00Z  HOLD    {pid}  ui.glass        Memory is above the soft limit, so ui.glass waits.
2026-11-01 12:50:00Z  ERROR   {pid}  sound           A panic in sound: no speaker.
"
        )
    );
}

#[test]
fn log_json_golden() {
    let (_fake, g) = sample();
    let pid = std::process::id();
    assert_eq!(
        ok(&g, &["--rustguard-log", "--json", "--tail", "1"]),
        format!(
            "{{\"ts\":\"2026-11-01T12:50:00.000Z\",\"app\":\"demo\",\"v\":1,\"pid\":{pid},\"feat\":\"sound\",\"cat\":\"PANIC\",\"lvl\":\"ERROR\",\"ev\":\"panic\",\"msg\":\"A panic in sound: no speaker.\"}}\n"
        )
    );
}

fn events(out: &str) -> Vec<&str> {
    out.lines()
        .map(|l| l.split_whitespace().nth(4).unwrap_or(""))
        .collect()
}

#[test]
fn filters_select_the_right_records() {
    let (_fake, g) = sample();
    let pick = |args: &[&str]| -> Vec<String> {
        let mut a = vec!["demo", "--rustguard-log"];
        a.extend_from_slice(args);
        events(&ok(&g, &a)).iter().map(|s| s.to_string()).collect()
    };
    let scopes = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    // --since: 12:30 is exactly 30 minutes before 13:00 and stays in.
    assert_eq!(pick(&["--since", "30m"]), scopes(&["ui.glass", "sound"]));
    assert_eq!(pick(&["--since=11m"]), scopes(&["sound"]));
    assert_eq!(pick(&["--since", "2d"]).len(), 4);
    // --cat: case-insensitive, several.
    assert_eq!(pick(&["--cat", "memory"]), scopes(&["ui.glass"]));
    assert_eq!(pick(&["--cat", "APP,PANIC"]), scopes(&["APP", "sound"]));
    // --level: this level and more serious ones.
    assert_eq!(pick(&["--level", "HOLD"]), scopes(&["ui.glass", "sound"]));
    assert_eq!(pick(&["--level", "warning"]).len(), 3);
    // --feature: by feature or scope, and groups.
    assert_eq!(
        pick(&["--feature", "capture.direct"]),
        scopes(&["capture.direct"])
    );
    assert_eq!(
        pick(&["--feature", "capture.*"]),
        scopes(&["capture.direct"])
    );
    assert_eq!(pick(&["--feature", "ui.glass"]), scopes(&["ui.glass"]));
    assert_eq!(
        ok(&g, &["--rustguard-log", "--feature", "nope"]),
        "No records match.\n"
    );
    // --tail after the other filters.
    assert_eq!(pick(&["--tail", "2"]), scopes(&["ui.glass", "sound"]));
    assert_eq!(
        pick(&["--level", "WARN", "--tail", "1"]),
        scopes(&["sound"])
    );
    assert_eq!(
        ok(&g, &["--rustguard-log", "--tail", "0"]),
        "No records match.\n"
    );
    // The list form, with = or as the next argument, means the same.
    assert_eq!(
        ok(&g, &["--rustguard-log=json,level=hold,tail=1"]),
        ok(
            &g,
            &[
                "--rustguard-log",
                "--json",
                "--level",
                "HOLD",
                "--tail",
                "1"
            ]
        )
    );
    assert_eq!(
        ok(&g, &["--rustguard-log", "since=30m,cat=PANIC"]),
        ok(&g, &["--rustguard-log", "--since", "30m", "--cat", "PANIC"])
    );
}

#[test]
fn other_options_golden() {
    let (fake, g) = sample();
    assert_eq!(
        ok(&g, &["demo", "--rustguard-version"]),
        format!("demo 1.2.0 / Norse RustGuard {VERSION}\n")
    );
    assert_eq!(ok(&g, &["--rustguard-doctor"]), "No problems found.\n");
    let f = g
        .feature("ui.glass", "Draws the frosted-glass effect")
        .register();
    let _ = f.is_enabled();
    let root = fake.root().display().to_string();
    assert_eq!(
        ok(&g, &["--rustguard-features"]).replace(&root, "<root>"),
        format!(
            "\
demo 1.2.0 / Norse RustGuard {VERSION}, profile cli
Mode: detached (not the process default, no panic hook)
Log: <root>/state/demo/rustguard.log, 7 days, 1 MiB
Panics: caught inside run() and logged
Crash journal: on
Sampler: not running (no budget set)
Features:
  ui.glass  On  Draws the frosted-glass effect
Overrides: none (RUSTGUARD not set)
{}",
            compiled()
        )
    );
    let help = ok(&g, &["--rustguard-help"]);
    assert!(help.starts_with("Norse RustGuard options"));
    for c in Command::ALL {
        assert!(help.contains(c.flag()), "{c:?}");
    }
    assert!(
        help.lines().all(|l| l.chars().count() <= 100),
        "help lines stay short"
    );
}

#[test]
fn empty_log_and_a_guard_without_log() {
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo").testkit(&fake).start_detached();
    assert_eq!(
        ok(&g, &["--rustguard-log"]),
        "The log is empty: nothing has happened yet.\n"
    );
    assert_eq!(ok(&g, &["--rustguard-log", "--json"]), "");

    let off = FakeSystem::new().env("RUSTGUARD", "off");
    let g = GuardBuilder::new("demo")
        .version("2.0")
        .testkit(&off)
        .start_detached();
    let (code, out, err) = run(&g, &["--rustguard-log"]).unwrap();
    assert_eq!((code, out.as_str()), (1, ""));
    assert_eq!(
        err,
        "rustguard: This program keeps no RustGuard log, so there is nothing to show.\n"
    );
    let (code, _, err) = run(&g, &["--rustguard-report"]).unwrap();
    assert_eq!(code, 1);
    assert!(
        err.starts_with("rustguard: The report could not be saved ("),
        "{err}"
    );
    assert_eq!(
        ok(&g, &["--rustguard-version"]),
        format!("demo 2.0 / Norse RustGuard {VERSION}\n")
    );
    assert!(ok(&g, &["--rustguard-doctor"]).contains("RUSTGUARD=off"));
}

#[test]
fn foreign_arguments_are_not_ours() {
    let (_fake, g) = sample();
    for args in [
        &[][..],
        &["demo"],
        &[""],
        &[
            "demo",
            "",
            "--verbose",
            "-x",
            "--log",
            "--json",
            "--since",
            "1h",
        ],
        &["demo", "--rustguard"],
        &["demo", "-rustguard-log"],
        &["demo", "--", "--rustguard-log"],
        &["demo", "--", "--rustguard-nonsense"],
        &["demo", "rustguard-log"],
    ] {
        assert_eq!(run(&g, args), None, "{args:?}");
    }
    // Non-UTF-8 arguments (only on `args_os`) are never ours and never panic.
    use std::os::unix::ffi::OsStringExt;
    let bad = OsString::from_vec(vec![0xff, 0xfe, b'-']);
    let args = [OsString::from("demo"), bad.clone(), OsString::from("--x")];
    assert_eq!(
        cli::handle_to(&g, &args, &[], &mut Vec::new(), &mut Vec::new()),
        None
    );
    // Our option among the program's own and a non-UTF-8 one: handled.
    let args = [
        OsString::from("demo"),
        bad.clone(),
        OsString::from("--verbose"),
        OsString::from("--rustguard-version"),
        OsString::from("--color=never"),
        bad.clone(),
    ];
    assert_eq!(
        cli::handle_to(&g, &args, &[], &mut Vec::new(), &mut Vec::new()),
        Some(0)
    );
    // A non-UTF-8 value of one of our options is wrong use, not a panic.
    let args = [
        OsString::from("--rustguard-log"),
        OsString::from("--cat"),
        bad,
    ];
    let mut err = Vec::new();
    assert_eq!(
        cli::handle_to(&g, &args, &[], &mut Vec::new(), &mut err),
        Some(2)
    );
    assert!(
        String::from_utf8(err)
            .unwrap()
            .contains("not readable text")
    );
    // The program's flags around ours are left alone.
    let out = ok(
        &g,
        &[
            "demo",
            "--verbose",
            "--rustguard-log",
            "--frobnicate",
            "x",
            "--tail",
            "1",
        ],
    );
    assert_eq!(events(&out), ["sound"]);
}

#[test]
fn wrong_use_is_one_sentence_and_code_2() {
    let (_fake, g) = sample();
    assert!(
        usage_error(&g, &["--rustguard-logs"])
            .contains("--rustguard-logs is not a RustGuard option")
    );
    assert!(usage_error(&g, &["demo", "--rustguard-bogus=1"]).contains("--rustguard-bogus is not"));
    assert!(
        usage_error(&g, &["--rustguard-log", "--rustguard-report"])
            .contains("one RustGuard option at a time")
    );
    assert!(usage_error(&g, &["--rustguard-log", "--since", "soon"]).contains("30m, 1h or 2d"));
    assert!(usage_error(&g, &["--rustguard-log", "--since"]).contains("needs a value"));
    assert!(usage_error(&g, &["--rustguard-log", "--since", "--json"]).contains("needs a value"));
    assert!(usage_error(&g, &["--rustguard-log", "--level", "LOUD"]).contains("INFO, WARN"));
    assert!(usage_error(&g, &["--rustguard-log", "--tail", "-3"]).contains("whole number"));
    assert!(usage_error(&g, &["--rustguard-log", "--cat", ","]).contains("category"));
    assert!(usage_error(&g, &["--rustguard-log", "--json=yes"]).contains("no value"));
    assert!(usage_error(&g, &["--rustguard-log=jsn"]).contains("does not know \"jsn\""));
    assert!(usage_error(&g, &["--rustguard-log=since"]).contains("needs a value"));
    assert!(usage_error(&g, &["--rustguard-doctor=1"]).contains("takes no value"));
    assert!(usage_error(&g, &["--rustguard-report=json"]).contains("does not know"));
    // A word after --rustguard-log that is not an option list belongs to the program.
    assert_eq!(events(&ok(&g, &["--rustguard-log", "somefile"])).len(), 4);
}

#[test]
fn short_names_are_opt_in() {
    let (_fake, g) = sample();
    assert_eq!(run(&g, &["demo", "--log"]), None);
    let aliases = [("--log", Command::Log), ("--ver", Command::Version)];
    let (code, out, _) = run_aliased(&g, &["demo", "--log", "--tail", "1"], &aliases).unwrap();
    assert_eq!((code, events(&out)), (0, vec!["sound"]));
    assert_eq!(
        run_aliased(&g, &["--log=tail=1"], &aliases).unwrap().1,
        run_aliased(&g, &["--rustguard-log", "--tail", "1"], &[])
            .unwrap()
            .1
    );
    assert_eq!(run_aliased(&g, &["--ver"], &aliases).unwrap().0, 0);
    assert_eq!(run_aliased(&g, &["--logx"], &aliases), None);
    let help = run_aliased(&g, &["--rustguard-help"], &aliases).unwrap().1;
    assert!(help.contains("--log is short for --rustguard-log"));
    // An empty alias never matches.
    assert_eq!(run_aliased(&g, &[""], &[("", Command::Log)]), None);
}

#[test]
fn colour_only_when_asked_and_no_control_characters() {
    let (_fake, g) = sample();
    g.write_now(Record::new(
        Category::APP,
        Level::Warn,
        "evil",
        "line one\nline two \u{1b}[2J cleared",
    ));
    let out = ok(&g, &["--rustguard-log", "--tail", "1"]);
    assert!(!out.contains('\u{1b}'));
    assert_eq!(out.lines().count(), 1);
    assert!(out.ends_with("line one line two  [2J cleared\n"), "{out}");
    let recs = crate::logview::read_log(&g.inner).unwrap().unwrap();
    let painted = crate::logview::render_lines(&recs, true);
    assert!(painted.contains("\u{1b}[33mWARN"));
}

#[test]
fn report_option_saves_and_prints_one_sentence() {
    let (fake, g) = sample();
    let out = ok(&g, &["demo", "--rustguard-report", "--since", "2h"]);
    assert_eq!(out.lines().count(), 1);
    let path = out
        .strip_prefix("A report was saved to ")
        .and_then(|s| s.strip_suffix("; attach it to your issue.\n"))
        .expect(&out);
    let path = std::path::Path::new(path);
    assert!(path.starts_with(fake.state_dir("demo").join("reports")));
    assert_eq!(
        path.file_name().unwrap().to_str().unwrap(),
        "demo-report-20261101T130000Z.txt"
    );
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.contains("--- last 2 hours ---"));
    // A second one in the same second gets its own name.
    let again = g.report().save().unwrap();
    assert_ne!(again, path);
}

// ---- B: the report -------------------------------------------------------------------------

fn mode(p: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn report_golden() {
    let (fake, g) = sample();
    g.fact("desktop", "Hyprland", Source::Env);
    let glass = g
        .feature("ui.glass", "Draws the frosted-glass effect")
        .register();
    let _ = glass.is_enabled();
    let root = fake.root().display().to_string();
    let pid = std::process::id();
    let text = g.report().recent(Duration::from_secs(1800)).to_string();
    assert_eq!(
        text.replace(&root, "<root>"),
        format!(
            "\
demo 1.2.0 / Norse RustGuard {VERSION}
Created: 2026-11-01 13:00:00Z
System: Example Linux 1.0, kernel 6.1.0-example

--- set-up ---
demo 1.2.0 / Norse RustGuard {VERSION}, profile cli
Mode: detached (not the process default, no panic hook)
Log: <root>/state/demo/rustguard.log, 7 days, 1 MiB
Panics: caught inside run() and logged
Crash journal: on
Sampler: not running (no budget set)
Features:
  ui.glass  On  Draws the frosted-glass effect
Overrides: none (RUSTGUARD not set)
{}
--- facts ---
desktop = Hyprland (env)

--- doctor ---
No problems found.

--- last 30 minutes ---
2 records: 0 notes, 0 warnings, 1 hold, 0 vetoes, 1 error, 1 panic

--- records (JSON lines, oldest first) ---
{{\"ts\":\"2026-11-01T12:30:00.000Z\",\"app\":\"demo\",\"v\":1,\"pid\":{pid},\"cat\":\"MEMORY\",\"lvl\":\"HOLD\",\"ev\":\"budget.soft\",\"scope\":\"ui.glass\",\"msg\":\"Memory is above the soft limit, so ui.glass waits.\"}}
{{\"ts\":\"2026-11-01T12:50:00.000Z\",\"app\":\"demo\",\"v\":1,\"pid\":{pid},\"feat\":\"sound\",\"cat\":\"PANIC\",\"lvl\":\"ERROR\",\"ev\":\"panic\",\"msg\":\"A panic in sound: no speaker.\"}}
",
            compiled()
        )
    );
    assert_eq!(text, g.report().recent(Duration::from_secs(1800)).render());
}

#[test]
fn report_file_is_private() {
    let (fake, g) = sample();
    let path = g.report().save().unwrap();
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    assert_eq!(
        path.parent().unwrap(),
        fake.state_dir("demo").join("reports")
    );
    // A reports "folder" that is a symlink is refused.
    let fake2 = FakeSystem::new();
    let g2 = GuardBuilder::new("demo").testkit(&fake2).start_detached();
    let state = fake2.state_dir("demo");
    std::fs::create_dir_all(&state).unwrap();
    std::os::unix::fs::symlink(fake2.root(), state.join("reports")).unwrap();
    assert!(g2.report().save().is_err());
}

#[test]
fn the_whole_report_is_redacted() {
    let fake = FakeSystem::new();
    std::fs::write(
        fake.root().join("etc/machine-id"),
        "0123456789abcdef0123456789abcdef\n",
    )
    .unwrap();
    fake.set_os_release("PRETTY_NAME=\"Example on examplehost by exampleuser\"\n");
    let g = GuardBuilder::new("demo")
        .version("1.0")
        .testkit(&fake)
        .start_detached();
    let personal = "exampleuser saved /home/exampleuser/Pictures/a.png on examplehost";
    g.fact("save.folder", personal, Source::App);
    let f = g
        .feature(
            "save",
            format!("Saves screenshots to /home/exampleuser/Pictures ({personal})"),
        )
        .requires(Require::fact("never.there").because(format!("Not here: {personal}.")))
        .register();
    let _ = f.is_enabled();
    let other = g.feature("other", "Something else").register();
    let _ = other.run(|| panic!("failed at /home/exampleuser/src/main.rs for exampleuser"));
    g.note("app.saved", personal);
    g.write_now(
        Record::new(Category::APP, Level::Warn, "w", "w")
            .with_data(json::Value::object().with("path", "/Users/exampleuser/x")),
    );
    let text = g.report().to_string();
    for secret in [
        "exampleuser",
        "examplehost",
        "/home/",
        "/Users/",
        "0123456789abcdef",
    ] {
        assert!(!text.contains(secret), "{secret} in:\n{text}");
    }
    assert!(text.contains("<user> saved ~/Pictures/a.png on <host>"));
    assert!(text.contains("System: Example on <host> by <user>"));
    assert!(text.contains("panic"));
}

/// Cold test 2: the state folder lay in a folder named after a path (`-home-<name>-...`), outside the
/// home folder, and the user name stayed in the report's `Log:` line. A hyphen now ends a word.
#[test]
fn a_user_name_between_hyphens_never_reaches_the_report_or_the_log() {
    let fake = FakeSystem::new();
    let dir = fake.root().join("-home-exampleuser-x").join("state");
    let g = GuardBuilder::new("demo")
        .testkit(&fake)
        .log(LogConfig::dir(&dir))
        .start_detached();
    let log = g.log_path().expect("a log file");
    assert!(log.to_string_lossy().contains("-home-exampleuser-x"));
    g.write_now(Record::new(
        Category::APP,
        Level::Warn,
        "app.saved",
        format!("Saved to {} and my-exampleuser-project.", dir.display()),
    ));
    g.fact(
        "backup.folder",
        "/srv/a-exampleuser-b/exampleuser-photos",
        Source::App,
    );
    let report = g.report().to_string();
    let line = report
        .lines()
        .find(|l| l.trim_start().starts_with("Log:"))
        .unwrap_or_else(|| panic!("no Log: line in:\n{report}"));
    assert!(line.contains("-home-<user>-x"), "{line}");
    let file = std::fs::read_to_string(&log).unwrap();
    for (what, text) in [("report", &report), ("log", &file)] {
        assert!(
            !text.contains("exampleuser"),
            "user name in the {what}:\n{text}"
        );
    }
    assert!(file.contains("-home-<user>-x/state"), "{file}");
    assert!(file.contains("my-<user>-project"), "{file}");
    assert!(report.contains("/srv/a-<user>-b/<user>-photos"), "{report}");
    // The path printed by --rustguard-report is the real one, so the user can open the file.
    let out = ok(&g, &["demo", "--rustguard-report"]);
    let saved = out
        .strip_prefix("A report was saved to ")
        .and_then(|s| s.strip_suffix("; attach it to your issue.\n"))
        .expect(&out);
    let saved = std::fs::read_to_string(saved).expect("the printed path opens");
    assert!(!saved.contains("exampleuser"), "{saved}");
}

/// A log of `n` records written straight to the file: mostly INFO, every 100th WARN, and
/// one PANIC, VETO, HOLD and ERROR every 2 000 (the very oldest record is a panic).
fn big_log(fake: &FakeSystem, n: usize) -> i64 {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = fake.state_dir("demo");
    std::fs::create_dir_all(&dir).unwrap();
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(dir.join(crate::recorder::LOG_FILE))
        .unwrap();
    let start = 1_793_534_400_000i64; // 12:00
    let mut buf = String::new();
    for k in 0..n {
        let (cat, lvl, ev) = match k % 2000 {
            0 => (Category::PANIC, Level::Error, "panic"),
            500 => (Category::FEATURE, Level::Veto, "feature.off"),
            1000 => (Category::FEATURE, Level::Hold, "feature.hold"),
            1500 => (Category::SYSTEM, Level::Error, "system.error"),
            _ if k % 100 == 0 => (Category::APP, Level::Warn, "app.warn"),
            _ => (Category::APP, Level::Info, "app.note"),
        };
        let mut r = Record::new(
            cat,
            lvl,
            ev,
            format!("Record number {k} with some text to make it longer."),
        );
        r.ts_ms = start + i64::try_from(k).unwrap() * 300;
        r.app = Some("demo".into());
        buf.push_str(&r.to_line());
    }
    f.write_all(buf.as_bytes()).unwrap();
    start + i64::try_from(n).unwrap() * 300
}

#[test]
fn a_big_log_is_cut_to_size_and_keeps_the_important_records() {
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo")
        .log(LogConfig::xdg_state().max_bytes(64 << 20))
        .testkit(&fake)
        .start_detached();
    let end = big_log(&fake, 10_000);
    fake.advance(Duration::from_millis(
        u64::try_from(end - 1_793_534_400_000).unwrap(),
    ));
    let text = g.report().recent(Duration::from_secs(3600)).render();
    let chars = text.chars().count();
    assert!(chars <= MAX_REPORT_CHARS, "{chars}");
    assert!(
        chars > MAX_REPORT_CHARS - 5_000,
        "the room is used: {chars}"
    );
    let note = text.lines().nth(3).unwrap();
    assert!(note.starts_with("Left out: "), "{note}");
    assert!(note.contains(" of 10000 records"), "{note}");
    // Every important record survives, also the oldest one.
    for k in (0..10_000).filter(|k| k % 500 == 0) {
        assert!(
            text.contains(&format!("\"Record number {k} with")),
            "important record {k} was cut"
        );
    }
    // The newest notes stay, the oldest go first.
    assert!(text.contains("\"Record number 9999 with"));
    assert!(!text.contains("\"Record number 1 with"));
    // Notes go before warnings.
    let kept_warn = text.matches("app.warn").count();
    let kept_info = text.matches("app.note").count();
    assert!(kept_warn > 0 && kept_info > 0);
    let oldest_info = (1..10_000)
        .find(|k| {
            k % 100 != 0 && k % 500 != 0 && text.contains(&format!("\"Record number {k} with"))
        })
        .unwrap();
    let oldest_warn = (1..10_000)
        .find(|k| {
            k % 100 == 0 && k % 500 != 0 && text.contains(&format!("\"Record number {k} with"))
        })
        .unwrap();
    assert!(oldest_warn < oldest_info, "warnings outlive notes");
    // With very little room even important records are cut, oldest first.
    let small = g.report().max_chars(3_000).render();
    assert!(small.chars().count() <= 3_000);
    assert!(small.contains("\"Record number 9500 with"));
    assert!(!small.contains("\"Record number 0 with"));
}

#[test]
fn report_of_a_guard_that_does_nothing() {
    let off = FakeSystem::new().env("RUSTGUARD", "off");
    let g = GuardBuilder::new("demo").testkit(&off).start_detached();
    let text = g.report().render();
    assert!(text.contains("RustGuard keeps no log here."));
    assert!(g.report().save().is_err());
}

// ---- C: tracing and log --------------------------------------------------------------------

#[cfg(feature = "tracing")]
mod tracing_layer {
    use super::*;
    use ::tracing::field::{Field, Visit};
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

    fn lib(fake: &FakeSystem) -> Vec<Record> {
        fake.records()
            .into_iter()
            .filter(|r| r.cat == Category::LIB)
            .collect()
    }

    #[test]
    fn warnings_reach_the_log_info_does_not_and_the_rate_is_limited() {
        let fake = FakeSystem::new();
        let g = GuardBuilder::new("demo").testkit(&fake).start_detached();
        let sub = tracing_subscriber::registry().with(crate::tracing::layer_for(&g));
        ::tracing::subscriber::with_default(sub, || {
            ::tracing::info!(target: "otherlib", "connected");
            ::tracing::debug!(target: "otherlib", "details");
            ::tracing::warn!(
                target: "otherlib",
                output = "DP-1",
                tries = 3u64,
                "no screencopy protocol for /home/exampleuser/shot.png"
            );
            ::tracing::error!(target: "otherlib::io", "the device went away");
            ::tracing::warn!(target: "norse_rustguard", "our own event");
        });
        let recs = lib(&fake);
        assert_eq!(recs.len(), 2, "{recs:?}");
        let w = &recs[0];
        assert_eq!((w.lvl, w.ev.as_str()), (Level::Warn, "lib.warn"));
        assert_eq!(w.scope.as_deref(), Some("otherlib"));
        assert_eq!(w.msg, "no screencopy protocol for ~/shot.png");
        let d = w.d.as_ref().unwrap();
        assert_eq!(d.get("output").and_then(json::Value::as_str), Some("DP-1"));
        assert_eq!(d.get("tries").and_then(json::Value::as_u64), Some(3));
        assert!(d.get("at").and_then(json::Value::as_str).is_some());
        assert_eq!(
            (recs[1].lvl, recs[1].ev.as_str()),
            (Level::Error, "lib.error")
        );
        // In the file too.
        let file = crate::recorder::read_records(fake.log_path("demo")).unwrap();
        assert_eq!(file.iter().filter(|r| r.cat == Category::LIB).count(), 2);

        // Five per minute per call site; the next window says how many were left out.
        fake.clear_records();
        let layer = crate::tracing::layer_for(&g);
        let sub = tracing_subscriber::registry().with(layer);
        let d = ::tracing::Dispatch::new(sub);
        let burst = |n: usize| {
            ::tracing::dispatcher::with_default(&d, || {
                for k in 0..n {
                    ::tracing::warn!(target: "otherlib", "retry {k}");
                }
                ::tracing::warn!(target: "otherlib", "another call site");
            });
        };
        burst(8);
        assert_eq!(lib(&fake).len(), 6, "5 of 8 plus the other call site");
        fake.advance(Duration::from_secs(61));
        fake.clear_records();
        burst(1);
        let recs = lib(&fake);
        assert_eq!(recs.len(), 2);
        assert_eq!(
            recs[0]
                .d
                .as_ref()
                .unwrap()
                .get("suppressed")
                .and_then(json::Value::as_u64),
            Some(3)
        );
    }

    #[derive(Clone, Default)]
    struct Seen(Arc<Mutex<Vec<(::tracing::Level, String, String)>>>);

    struct Msg(String, String);
    impl Visit for Msg {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            match field.name() {
                "message" => self.0 = format!("{value:?}"),
                "feature" => self.1 = format!("{value:?}"),
                _ => {}
            }
        }
        fn record_str(&mut self, field: &Field, value: &str) {
            match field.name() {
                "message" => self.0 = value.to_string(),
                "feature" => self.1 = value.to_string(),
                _ => {}
            }
        }
    }

    impl<S: ::tracing::Subscriber> Layer<S> for Seen {
        fn on_event(&self, e: &::tracing::Event<'_>, _: Context<'_, S>) {
            if e.metadata().target() == "norse_rustguard" {
                let mut m = Msg(String::new(), String::new());
                e.record(&mut m);
                self.0
                    .lock()
                    .unwrap()
                    .push((*e.metadata().level(), m.1, m.0));
            }
        }
    }

    #[test]
    fn state_changes_become_tracing_events_and_do_not_loop_back() {
        let fake = FakeSystem::new();
        let g = GuardBuilder::new("demo").testkit(&fake).start_detached();
        let seen = Seen::default();
        let sub = tracing_subscriber::registry()
            .with(seen.clone())
            .with(crate::tracing::layer_for(&g));
        ::tracing::subscriber::with_default(sub, || {
            let f = g.feature("sound", "Plays a click").register();
            let _ = f.run(|| panic!("no speaker"));
            f.reset();
        });
        let seen = seen.0.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(seen[0].0, ::tracing::Level::WARN);
        assert_eq!(seen[0].1, "sound");
        assert!(seen[0].2.contains("sound"), "{}", seen[0].2);
        assert_eq!(
            (seen[1].0, seen[1].2.as_str()),
            (::tracing::Level::INFO, "\"sound\" is on again.")
        );
        assert!(fake.records().iter().all(|r| r.cat != Category::LIB));
        // Without a subscriber nothing happens (and nothing breaks).
        let f = g.feature("other", "Something").register();
        let _ = f.run(|| panic!("again"));
        assert!(!f.is_enabled());
    }
}

#[cfg(feature = "log")]
#[test]
fn the_log_bridge_records_warnings_and_passes_everything_on() {
    use ::log::Log;
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Count(std::sync::Arc<AtomicUsize>);
    impl Log for Count {
        fn enabled(&self, _: &::log::Metadata<'_>) -> bool {
            true
        }
        fn log(&self, _: &::log::Record<'_>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn flush(&self) {}
    }
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo").testkit(&fake).start_detached();
    let n = std::sync::Arc::new(AtomicUsize::new(0));
    let tee = crate::log::tee(Box::new(Count(n.clone()))).guard(&g);
    let send = |lvl: ::log::Level, target: &str, line: u32| {
        tee.log(
            &::log::Record::builder()
                .level(lvl)
                .target(target)
                .module_path(Some("somelib::disk"))
                .file(Some("src/disk.rs"))
                .line(Some(line))
                .args(format_args!("disk full at /home/exampleuser/data"))
                .build(),
        );
    };
    for _ in 0..7 {
        send(::log::Level::Warn, "somelib", 10);
    }
    send(::log::Level::Error, "somelib", 20);
    send(::log::Level::Info, "somelib", 30);
    send(::log::Level::Warn, "norse_rustguard", 40);
    assert_eq!(
        n.load(Ordering::SeqCst),
        10,
        "the program's logger gets everything"
    );
    let lib: Vec<Record> = fake
        .records()
        .into_iter()
        .filter(|r| r.cat == Category::LIB)
        .collect();
    assert_eq!(lib.len(), 6, "{lib:?}");
    assert_eq!(lib[0].msg, "disk full at ~/data");
    assert_eq!(lib[0].scope.as_deref(), Some("somelib"));
    assert_eq!(
        (lib[5].lvl, lib[5].ev.as_str()),
        (Level::Error, "lib.error")
    );
    let only = crate::log::tee_only().guard(&g);
    let m = ::log::MetadataBuilder::new()
        .level(::log::Level::Info)
        .target("x")
        .build();
    assert!(!only.enabled(&m));
    assert!(tee.enabled(&m));
}

// ---- D: clap -------------------------------------------------------------------------------

#[cfg(feature = "clap")]
#[test]
fn clap_flatten_parses_the_same_options() {
    use clap::Parser;

    /// A program with its own --log, --json and a positional argument.
    #[derive(Parser, Debug)]
    #[command(name = "demo")]
    struct Cli {
        #[arg(long)]
        verbose: bool,
        #[arg(long)]
        log: Option<String>,
        #[arg(long)]
        json: bool,
        input: Option<String>,
        #[command(flatten)]
        rustguard: cli::Args,
    }

    let (_fake, g) = sample();
    let via_clap = |args: &[&str]| {
        let mut argv = vec!["demo"];
        argv.extend_from_slice(args);
        let parsed = Cli::try_parse_from(&argv).expect("clap parses");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = parsed.rustguard.handle_to(&g, &mut out, &mut err);
        (code, String::from_utf8(out).unwrap(), parsed)
    };
    for args in [
        &["--rustguard-log"][..],
        &["--rustguard-log", "--json", "--tail", "1"],
        &["--rustguard-log", "--since", "30m", "--cat", "PANIC,MEMORY"],
        &["--rustguard-log=json,level=hold"],
        &["--rustguard-log", "since=11m"],
        &["--rustguard-features"],
        &["--rustguard-doctor"],
        &["--rustguard-version"],
        &["--rustguard-help"],
    ] {
        let (code, out, _) = via_clap(args);
        let direct = run(&g, args).unwrap();
        assert_eq!((code, out), (Some(direct.0), direct.1), "{args:?}");
    }
    // The program's own flags around ours.
    let (code, out, p) = via_clap(&["--verbose", "file.txt", "--rustguard-version"]);
    assert_eq!(code, Some(0));
    assert!(out.starts_with("demo 1.2.0 / Norse RustGuard"));
    assert!(p.verbose && p.input.as_deref() == Some("file.txt"));
    // No option of ours: None, and the program's --log and --json are its own.
    let (code, _, p) = via_clap(&["--log", "x", "--json"]);
    assert_eq!(code, None);
    assert_eq!((p.log.as_deref(), p.json), (Some("x"), true));
    assert!(p.rustguard.to_args().is_empty());
    assert_eq!(p.rustguard, cli::Args::default());
    // Wrong use is reported like the direct call.
    let (code, _, _) = via_clap(&["--rustguard-log", "--since", "soon"]);
    assert_eq!(code, Some(2));
}

// ---- round 2 (G): clean-up at start and of old reports ---------------------------------------

#[test]
fn a_helper_cleans_old_records_when_it_starts() {
    let fake = FakeSystem::new();
    let log = fake.log_path("demo");
    let main = GuardBuilder::new("demo")
        .profile(Profile::Desktop)
        .testkit(&fake)
        .start_detached();
    main.write_now(Record::new(Category::APP, Level::Info, "old", "Old."));
    fake.advance(Duration::from_secs(4 * 24 * 3600)); // past the helper's 3 days
    main.write_now(Record::new(Category::APP, Level::Info, "new", "New."));
    drop(main);

    // M4b: a helper only cleans by age when it has an age limit of its own (here 3 days).
    let three_days = || LogConfig::xdg_state().retention(Duration::from_secs(3 * 24 * 3600));
    let _helper = GuardBuilder::new("demo")
        .profile(Profile::Helper)
        .log(three_days())
        .testkit(&fake)
        .start_detached();
    // No tick_now, no write: the start itself removed the old record.
    let evs: Vec<String> = recorder::read_records(&log)
        .unwrap()
        .into_iter()
        .map(|r| r.ev)
        .collect();
    assert_eq!(evs, ["new"]);

    // When the oldest record is fresh, a helper start leaves the file as it is (no rewrite).
    let before = std::fs::read(&log).unwrap();
    let ino = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&log).unwrap());
    let _again = GuardBuilder::new("demo")
        .profile(Profile::Helper)
        .log(three_days())
        .testkit(&fake)
        .start_detached();
    assert_eq!(std::fs::read(&log).unwrap(), before);
    assert_eq!(
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&log).unwrap()),
        ino
    );
}

#[test]
fn other_profiles_do_not_clean_the_log_at_start() {
    let fake = FakeSystem::new();
    let log = fake.log_path("demo");
    let g = GuardBuilder::new("demo").testkit(&fake).start_detached();
    g.write_now(Record::new(Category::APP, Level::Info, "old", "Old."));
    drop(g);
    fake.advance(Duration::from_secs(30 * 24 * 3600));
    let g = GuardBuilder::new("demo").testkit(&fake).start_detached();
    assert_eq!(recorder::read_records(&log).unwrap().len(), 1, "start");
    g.tick_now();
    assert!(recorder::read_records(&log).unwrap().is_empty(), "tick");
}

#[test]
fn saving_a_report_removes_old_reports_but_keeps_the_newest_ten() {
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo").testkit(&fake).start_detached();
    let first = g.report().save().unwrap();
    let dir = first.parent().unwrap().to_path_buf();
    // Twelve reports, one a day, then a pause of 40 days.
    for _ in 0..11 {
        fake.advance(Duration::from_secs(24 * 3600));
        g.report().save().unwrap();
    }
    // Files that are not this program's reports are never touched.
    let foreign = [
        "other-report-20200101T000000Z.txt",
        "demo-report-20200101T000000Z.txt.bak",
        "demo-report-2020.txt",
        "notes.txt",
    ];
    for f in foreign {
        std::fs::write(dir.join(f), "x").unwrap();
    }
    std::os::unix::fs::symlink(
        dir.join("notes.txt"),
        dir.join("demo-report-20200101T000000Z-1.txt"),
    )
    .unwrap();
    let names = |d: &std::path::Path| -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.starts_with("demo-report-2026"))
            .collect();
        v.sort();
        v
    };
    assert_eq!(names(&dir).len(), 12, "nothing is older than 30 days yet");
    fake.advance(Duration::from_secs(40 * 24 * 3600));
    let last = g.report().save().unwrap();
    let kept = names(&dir);
    assert_eq!(kept.len(), 10, "{kept:?}");
    assert_eq!(
        kept.last().map(String::as_str),
        last.file_name().and_then(|n| n.to_str())
    );
    assert!(!dir.join(first.file_name().unwrap()).exists());
    for f in foreign {
        assert!(dir.join(f).exists(), "{f}");
    }
    assert!(
        std::fs::symlink_metadata(dir.join("demo-report-20200101T000000Z-1.txt")).is_ok(),
        "a link is left alone"
    );
}
