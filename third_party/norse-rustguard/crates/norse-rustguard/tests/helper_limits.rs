//! A helper process that shares its main program's log never removes records the main program still
//! keeps: without limits of its own it removes nothing by age and shortens the log only past 16 MiB;
//! with `LogConfig::limits_of` it cleans up exactly like the profile it names.
//!
//! The first test uses real processes (the main program here, the helper as a child process of this
//! test binary); the others use the test kit's manual clock.

use norse_rustguard::testkit::FakeSystem;
use norse_rustguard::{Category, Guard, GuardBuilder, Level, LogConfig, Profile, Record, recorder};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TEST: &str = "a_helper_process_never_removes_what_its_main_program_keeps";
const CHILD_DIR: &str = "NORSE_RUSTGUARD_HELPER_LIMITS_DIR";
const CHILD_MODE: &str = "NORSE_RUSTGUARD_HELPER_LIMITS_MODE";
const APP: &str = "helperlimits";
const DAY_MS: i64 = 24 * 3600 * 1000;

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "norse-rustguard-helper-limits-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn now_ms() -> i64 {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    i64::try_from(ms).unwrap()
}

fn record(ev: &str, ts_ms: i64) -> Record {
    let mut r = Record::new(Category::APP, Level::Info, ev, format!("Record {ev}."));
    r.ts_ms = ts_ms;
    r
}

fn events(log: &Path) -> Vec<String> {
    recorder::read_records(log)
        .unwrap()
        .into_iter()
        .map(|r| r.ev)
        .collect()
}

/// The helper: starts, writes one record, runs the housekeeping a helper may run, and ends.
fn run_helper(dir: &Path, mode: &str) {
    let log = match mode {
        "default" => LogConfig::dir(dir),
        "desktop" => LogConfig::dir(dir).limits_of(Profile::Desktop),
        "three-days" => LogConfig::dir(dir).retention(Duration::from_secs(3 * 24 * 3600)),
        other => panic!("unknown mode {other}"),
    };
    let g = GuardBuilder::new(APP)
        .profile(Profile::Helper)
        .log(log)
        .overrides_from_env(false)
        .start_detached();
    g.write_now(record(&format!("helper-{mode}"), 0));
    g.tick_now();
}

fn helper_process(dir: &Path, mode: &str) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST, "--test-threads=1"])
        .env(CHILD_DIR, dir)
        .env(CHILD_MODE, mode)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "the helper process failed");
}

#[test]
fn a_helper_process_never_removes_what_its_main_program_keeps() {
    if let (Some(dir), Some(mode)) = (std::env::var_os(CHILD_DIR), std::env::var(CHILD_MODE).ok()) {
        return run_helper(Path::new(&dir), &mode);
    }

    let dir = temp("procs");
    let log = dir.join(recorder::LOG_FILE);
    let main = GuardBuilder::new(APP)
        .profile(Profile::Desktop)
        .log(LogConfig::dir(&dir))
        .overrides_from_env(false)
        .start_detached();
    // The main program (7 days) wrote records 5 days ago and now.
    main.write_now(record("five-days-old", now_ms() - 5 * DAY_MS));
    main.write_now(record("fresh", 0));

    // A helper with default limits, then one with the main program's limits: nothing goes.
    helper_process(&dir, "default");
    helper_process(&dir, "desktop");
    assert_eq!(
        events(&log),
        ["five-days-old", "fresh", "helper-default", "helper-desktop"]
    );

    // Control: a helper with a 3-day limit of its own removes the old record (at start), so the
    // check above would have seen a removal.
    helper_process(&dir, "three-days");
    assert_eq!(
        events(&log),
        [
            "fresh",
            "helper-default",
            "helper-desktop",
            "helper-three-days"
        ]
    );
    drop(main);
    let _ = std::fs::remove_dir_all(&dir);
}

fn guard(fake: &FakeSystem, profile: Profile, log: LogConfig) -> Guard {
    GuardBuilder::new("demo")
        .profile(profile)
        .log(log)
        .testkit(fake)
        .start_detached()
}

#[test]
fn a_helper_after_a_desktop_program_keeps_five_day_old_records_on_start_and_tick() {
    let fake = FakeSystem::new();
    let log = fake.log_path("demo");
    let main = guard(&fake, Profile::Desktop, LogConfig::xdg_state());
    main.write_now(record("old", 0));
    drop(main);
    fake.advance(Duration::from_secs(5 * 24 * 3600));

    let helper = guard(&fake, Profile::Helper, LogConfig::xdg_state());
    helper.write_now(record("helper", 0));
    helper.tick_now();
    assert_eq!(events(&log), ["old", "helper"]);
    let d = helper.describe();
    assert_eq!((d.log_max_bytes, d.log_retention), (16 << 20, None));
    assert!(d.to_string().contains("no age limit, 16 MiB"), "{d}");
}

#[test]
fn limits_of_gives_a_helper_the_limits_of_that_profile() {
    let fake = FakeSystem::new();
    let log = fake.log_path("demo");
    let desktop = || LogConfig::xdg_state().limits_of(Profile::Desktop);
    let d = guard(&fake, Profile::Helper, desktop()).describe();
    assert_eq!(d.log_max_bytes, 4 << 20);
    assert_eq!(d.log_retention, Some(Duration::from_secs(7 * 24 * 3600)));
    assert!(d.to_string().contains("7 days, 4 MiB"), "{d}");

    // Same as the Desktop program: 5 days old stays, 8 days old goes (already at the helper's start).
    let main = guard(&fake, Profile::Desktop, LogConfig::xdg_state());
    main.write_now(record("eight-days-old", 0));
    fake.advance(Duration::from_secs(3 * 24 * 3600));
    main.write_now(record("five-days-old", 0));
    drop(main);
    fake.advance(Duration::from_secs(5 * 24 * 3600));
    let _helper = guard(&fake, Profile::Helper, desktop());
    assert_eq!(events(&log), ["five-days-old"]);

    // Explicit settings still win over the profile named.
    let d = guard(
        &fake,
        Profile::Helper,
        desktop()
            .max_bytes(2 << 20)
            .retention(Duration::from_secs(3600)),
    )
    .describe();
    assert_eq!(d.log_max_bytes, 2 << 20);
    assert_eq!(d.log_retention, Some(Duration::from_secs(3600)));
}

/// Appends `bytes` (rounded up to whole records) of valid records to the log.
fn grow(log: &Path, bytes: u64) {
    let line = record("filler", 1_793_534_400_000)
        .with_data(norse_rustguard::json::Value::object().with("pad", "x".repeat(3500)))
        .to_line();
    let n = bytes.div_ceil(line.len() as u64);
    let mut f = std::fs::OpenOptions::new().append(true).open(log).unwrap();
    f.write_all(line.repeat(n as usize).as_bytes()).unwrap();
}

#[test]
fn a_helper_alone_shortens_the_log_only_past_16_mib() {
    let fake = FakeSystem::new();
    let log = fake.log_path("demo");
    let helper = guard(&fake, Profile::Helper, LogConfig::xdg_state());
    helper.write_now(record("first", 0));

    // 15 MiB: nothing is removed.
    grow(&log, 15 << 20);
    helper.write_now(record("at-15-mib", 0));
    helper.tick_now();
    let size = std::fs::metadata(&log).unwrap().len();
    assert!(size > 15 << 20, "{size}");
    assert_eq!(events(&log).first().map(String::as_str), Some("first"));

    // Past 16 MiB: shortened to half of it, the newest records kept.
    grow(&log, 2 << 20);
    helper.write_now(record("past-16-mib", 0));
    let size = std::fs::metadata(&log).unwrap().len();
    assert!(size <= 8 << 20, "{size}");
    assert!(size > 7 << 20, "{size}");
    let evs = events(&log);
    assert_eq!(evs.last().map(String::as_str), Some("past-16-mib"));
    assert!(!evs.contains(&"first".to_string()));
}
