//! Tests of M3.5: `write`/`write_now` with structured fields, `forgive`, and `Profile::Helper`. Most
//! run on a fake system; the ones about threads and timing use a real writer in a temporary folder.

use crate::json::Value;
use crate::testkit::FakeSystem;
use crate::*;
use std::path::PathBuf;

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("norse-rustguard-m35-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// A guard with a real writer (threads allowed) that logs into `dir`.
fn real(app: &str, dir: &std::path::Path) -> GuardBuilder {
    GuardBuilder::new(app)
        .log(LogConfig::dir(dir))
        .overrides_from_env(false)
}

// ---- 3: write / write_now ------------------------------------------------------------------

#[test]
fn write_puts_feature_scope_and_data_in_the_file_and_the_reader_reads_them() {
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo").testkit(&fake).start_detached();
    g.write(
        Record::new(
            Category::new("CAPTURE"),
            Level::Info,
            "capture.backend",
            "Screenshots use the portal.",
        )
        .with_feature("capture.portal")
        .with_scope("capture.*")
        .with_data(
            Value::object()
                .with("backend", "portal")
                .with("saved_to", "/home/exampleuser/Pictures")
                .with("frames", 3u64),
        ),
    );
    let recs = recorder::read_records(fake.log_path("demo")).unwrap();
    assert_eq!(recs.len(), 1);
    let r = &recs[0];
    assert_eq!(r.ev, "capture.backend");
    assert_eq!(r.cat.as_str(), "CAPTURE");
    assert_eq!(r.feat.as_deref(), Some("capture.portal"));
    assert_eq!(r.scope.as_deref(), Some("capture.*"));
    assert_eq!(r.app.as_deref(), Some("demo"));
    assert_eq!(r.v, Some(1));
    assert_eq!(r.pid, Some(std::process::id()));
    assert_eq!(r.timestamp(), "2026-11-01T12:00:00.000Z");
    let d = r.d.as_ref().unwrap();
    assert_eq!(d.get("backend").and_then(Value::as_str), Some("portal"));
    assert_eq!(d.get("frames").and_then(Value::as_u64), Some(3));
    assert_eq!(
        d.get("saved_to").and_then(Value::as_str),
        Some("~/Pictures"),
        "strings in d are redacted"
    );
}

#[test]
fn write_keeps_a_time_set_by_the_caller_and_bounds_the_size() {
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo").testkit(&fake).start_detached();
    let mut rec = Record::new(Category::APP, Level::Warn, "big", "m".repeat(5000))
        .with_data(Value::object().with("blob", "x".repeat(5000)));
    rec.ts_ms = 1_000;
    g.write(rec);
    let text = std::fs::read_to_string(fake.log_path("demo")).unwrap();
    assert!(text.len() <= recorder::MAX_RECORD_BYTES);
    let r = recorder::parse_line(text.trim_end()).unwrap();
    assert_eq!(r.ts_ms, 1_000);
    assert_eq!(
        r.d.unwrap().get("truncated"),
        Some(&Value::Bool(true)),
        "the data goes first"
    );
}

#[test]
fn write_now_is_on_disk_without_flush_and_write_follows_the_level() {
    let dir = temp("write-now");
    let g = real("writenow", &dir).start_detached();
    let log = dir.join(recorder::LOG_FILE);
    g.write_now(
        Record::new(
            Category::APP,
            Level::Info,
            "app.saved",
            "The picture was saved.",
        )
        .with_feature("save"),
    );
    // No flush: the INFO record written with write_now is already in the file.
    let recs = recorder::read_records(&log).unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].feat.as_deref(), Some("save"));
    // write() of a HOLD record is written now as well (same routing as log()).
    g.write(Record::new(
        Category::APP,
        Level::Hold,
        "app.held",
        "Uploads wait for the network.",
    ));
    assert!(
        recorder::read_records(&log)
            .unwrap()
            .iter()
            .any(|r| r.ev == "app.held")
    );
    // write() of an INFO record goes through the queue; flush writes it out.
    g.write(Record::new(Category::APP, Level::Info, "app.queued", "q"));
    g.flush();
    assert!(
        recorder::read_records(&log)
            .unwrap()
            .iter()
            .any(|r| r.ev == "app.queued")
    );
    drop(g);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn write_on_a_guard_that_does_nothing_writes_nothing() {
    let fake = FakeSystem::new().env("RUSTGUARD", "off");
    let g = GuardBuilder::new("demo").testkit(&fake).start_detached();
    assert!(g.is_noop());
    g.write_now(Record::new(Category::APP, Level::Error, "x", "y"));
    g.write(Record::new(Category::APP, Level::Info, "x", "y"));
    assert!(!fake.log_path("demo").exists());
}

// ---- 8: forgive ----------------------------------------------------------------------------

#[test]
fn forgive_pid_clears_only_the_markers_of_that_process() {
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo").testkit(&fake).start_detached();
    let journal = fake.state_dir("demo").join("journal");
    // Two other instances, both inside native code (made-up process ids, not running).
    crate::journal::write_marker(&journal, 4_000_000_001, "capture.direct", 1);
    crate::journal::write_marker(&journal, 4_000_000_002, "audio.native", 1);
    assert_eq!(g.forgive_pid(4_000_000_001).unwrap(), 1);
    assert_eq!(fake.crash_markers("demo"), vec!["audio.native"]);
    assert_eq!(g.forgive_pid(4_000_000_001).unwrap(), 0, "nothing left");
    assert_eq!(g.forgive_pid(12_345).unwrap(), 0, "no journal for that one");
    drop(g);

    // Next start: the forgiven feature is on, the other one is off as before.
    let g = GuardBuilder::new("demo").testkit(&fake).start_detached();
    let direct = g.feature("capture.direct", "Captures directly").register();
    let audio = g.feature("audio.native", "Plays sound").register();
    assert_eq!(direct.state(), State::On);
    assert_eq!(audio.state(), State::Off);
}

#[test]
fn forgive_clears_older_marker_files_of_that_process_only() {
    let dir = temp("forgive-old");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("capture.direct.4000000001.native"),
        "capture.direct\n4000000001\n1\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("capture.direct.4000000002.native"),
        "capture.direct\n4000000002\n1\n",
    )
    .unwrap();
    assert_eq!(
        crate::journal::forgive_in(&dir, None, 4_000_000_001).unwrap(),
        1
    );
    assert!(!dir.join("capture.direct.4000000001.native").exists());
    assert!(dir.join("capture.direct.4000000002.native").exists());
    assert_eq!(
        crate::journal::forgive_in(&dir.join("missing"), None, 1).unwrap(),
        0
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn forgive_refuses_a_journal_that_is_a_symlink() {
    let dir = temp("forgive-link");
    std::fs::create_dir_all(&dir).unwrap();
    let elsewhere = dir.join("elsewhere");
    std::fs::write(&elsewhere, "+ untouched").unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.join("4000000001.journal")).unwrap();
    assert!(crate::journal::forgive_in(&dir, None, 4_000_000_001).is_err());
    assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "+ untouched");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn forgive_pid_on_a_guard_that_does_nothing_is_zero() {
    let fake = FakeSystem::new().env("RUSTGUARD", "off");
    let g = GuardBuilder::new("demo").testkit(&fake).start_detached();
    assert_eq!(g.forgive_pid(4_000_000_001).unwrap(), 0);
}

// ---- 9: Profile::Helper --------------------------------------------------------------------

#[test]
fn the_helper_profile_never_starts_a_thread_and_writes_everything_at_once() {
    let fake = FakeSystem::new();
    // A system that allows threads (as a real run), with a budget that would start the sampler.
    let g = GuardBuilder::new("helper")
        .profile(Profile::Helper)
        .process_budget(Budget::rss_mib(512, 1024))
        .testkit_with_threads(&fake)
        .start_detached();
    let w = g.inner.writer.as_ref().unwrap();
    assert!(!w.threaded(), "no writer thread");
    assert!(!g.inner.sys.threads);
    let f = g.feature("capture", "Captures the screen").register();
    g.note("helper.started", "The helper started.");
    assert_eq!(
        w.writes(),
        1,
        "the INFO note is written at once, not queued"
    );
    assert!(g.inner.sampling.load(std::sync::atomic::Ordering::SeqCst));
    assert!(
        !g.inner
            .sampler_thread
            .load(std::sync::atomic::Ordering::SeqCst),
        "no sampler thread although a budget is set"
    );
    g.tick_now(); // budgets are checked when the helper ticks
    assert!(g.sample().is_some());
    assert!(f.is_enabled());

    let d = g.describe();
    assert_eq!(d.profile, Profile::Helper);
    // M4b: a helper without limits of its own removes nothing by age and keeps up to 16 MiB.
    assert_eq!(d.log_max_bytes, 16 << 20);
    assert_eq!(d.log_retention, None);
    assert!(d.crash_journal);
    assert_eq!(
        d.sampler,
        "runs on tick_now() only (helper profile: no threads)"
    );
    let text = d.to_string();
    assert!(text.contains("profile helper"), "{text}");
    assert!(text.contains("no age limit, 16 MiB"), "{text}");
    let finding = g
        .doctor()
        .into_iter()
        .find(|f| f.sentence.contains("helper profile starts no threads"))
        .expect("budget finding");
    assert!(finding.fix.unwrap().contains("tick_now()"));
}

#[test]
fn other_profiles_still_use_the_writer_thread() {
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("cli")
        .testkit_with_threads(&fake)
        .start_detached();
    assert!(g.inner.writer.as_ref().unwrap().threaded());
    assert_eq!(Profile::Helper.as_str(), "helper");
}
