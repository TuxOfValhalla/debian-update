//! Tests of the core: features, breakers, panics, verdicts, recorder, journal (all on a fake system).

use crate::testkit::FakeSystem;
use crate::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

fn guard(fake: &FakeSystem) -> Guard {
    GuardBuilder::new("demo").testkit(fake).start_detached()
}

fn events(fake: &FakeSystem) -> Vec<String> {
    fake.records().iter().map(|r| r.ev.clone()).collect()
}

#[derive(Debug)]
struct E(&'static str);
impl std::fmt::Display for E {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for E {}

#[test]
fn a_new_feature_is_on_and_nothing_is_written() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let f = g.feature("sound", "Plays a click").register();
    assert!(f.is_enabled());
    assert_eq!(f.run(|| 7), Ok(7));
    assert_eq!(f.try_run(|| Ok::<_, E>(8)).ok(), Some(8));
    let _lease = f.reserve(1 << 20).expect("no budget, no limit");
    assert!(fake.records().is_empty());
    assert!(!fake.log_path("demo").exists());
    assert_eq!(g.inner.writer.as_ref().map(|w| w.writes()), Some(0));
    assert!(g.doctor().is_empty(), "{:?}", g.doctor());
}

#[test]
fn a_panic_in_run_is_caught_and_switches_the_feature_off() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let f = g.feature("sound", "Plays a click").register();
    let err = f.run(|| -> u32 { panic!("speaker gone") }).unwrap_err();
    assert_eq!(err.feature, FeatureId("sound"));
    assert!(
        err.sentence
            .contains("switched off for the rest of this run"),
        "{}",
        err.sentence
    );
    assert_eq!(f.state(), State::Off);
    assert!(!f.is_enabled());
    // Refused afterwards, with the same reason, and the closure does not run.
    let ran = AtomicUsize::new(0);
    let again = f.run(|| ran.fetch_add(1, Ordering::SeqCst)).unwrap_err();
    assert_eq!(ran.load(Ordering::SeqCst), 0);
    assert_eq!(again.sentence, err.sentence);
    // One synchronous record, readable from the file right away.
    let recs = recorder::read_records(fake.log_path("demo")).unwrap();
    assert_eq!(recs.len(), 1);
    let r = &recs[0];
    assert_eq!(
        (r.ev.as_str(), r.lvl, r.cat.as_str()),
        ("feature.off", Level::Veto, "FEATURE")
    );
    assert_eq!(r.feat.as_deref(), Some("sound"));
    assert_eq!(
        r.d.as_ref()
            .and_then(|d| d.get("cause"))
            .and_then(|c| c.as_str()),
        Some("panic")
    );
    assert_eq!((r.v, r.app.as_deref()), (Some(1), Some("demo")));
    assert_eq!(r.pid, Some(std::process::id()));
    assert_eq!(r.timestamp(), "2026-11-01T12:00:00.000Z");
}

#[test]
fn try_run_counts_errors_and_the_breaker_trips() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let f = g
        .feature("net", "Fetches thumbnails")
        .breaker(Breaker::off_for_session().trips_after(3, Duration::from_secs(60)))
        .register();
    for _ in 0..2 {
        assert!(matches!(
            f.try_run(|| Err::<(), _>(E("timeout"))),
            Err(Failed::Error(_))
        ));
        assert!(f.is_enabled());
    }
    // Old failures fall out of the window.
    fake.advance(Duration::from_secs(61));
    assert!(matches!(
        f.try_run(|| Err::<(), _>(E("timeout"))),
        Err(Failed::Error(_))
    ));
    assert!(f.is_enabled());
    f.fail(&E("timeout"));
    f.fail(&E("timeout"));
    assert_eq!(f.state(), State::Off);
    assert!(matches!(
        f.try_run(|| Ok::<_, E>(())),
        Err(Failed::Refused(_))
    ));
    assert!(f.reason().unwrap().contains("failed 3 times"));
    // Error records are limited to one per second: t=0 and t=61, plus one feature.off.
    let ev = events(&fake);
    assert_eq!(
        ev.iter().filter(|e| *e == "feature.error").count(),
        2,
        "{ev:?}"
    );
    assert_eq!(ev.iter().filter(|e| *e == "feature.off").count(), 1);
    // reset brings it back (OnRestart).
    f.reset();
    assert!(f.is_enabled());
    assert_eq!(events(&fake).last().map(String::as_str), Some("feature.on"));
}

#[test]
fn retry_after_comes_back_by_itself_and_gives_up_after_three_tries() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let f = g
        .feature("preview", "Shows a preview")
        .breaker(Breaker::retry_after(Duration::from_secs(10)))
        .register();
    let mut waits = Vec::new();
    for _ in 0..3 {
        f.fail(&E("x"));
        assert!(!f.is_enabled());
        let mut waited = 0;
        while !f.is_enabled() {
            fake.advance(Duration::from_secs(10));
            waited += 10;
            assert!(waited <= 80);
        }
        waits.push(waited);
    }
    assert_eq!(waits, [10, 20, 40]);
    f.fail(&E("x"));
    fake.advance(Duration::from_secs(1000));
    assert!(!f.is_enabled(), "the fourth trip lasts the rest of the run");
}

#[test]
fn never_cannot_be_reset_and_manual_waits_for_reset() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let never = g
        .feature("a", "A")
        .breaker(Breaker::off_for_session().reenable(ReEnable::Never))
        .register();
    let manual = g
        .feature("b", "B")
        .breaker(Breaker::off_for_session().reenable(ReEnable::Manual))
        .register();
    never.fail(&E("x"));
    manual.fail(&E("x"));
    fake.advance(Duration::from_secs(3600));
    assert!(!never.is_enabled() && !manual.is_enabled());
    assert!(manual.reason().unwrap().contains("until it is reset"));
    never.reset();
    manual.reset();
    assert!(!never.is_enabled());
    assert!(manual.is_enabled());
}

#[test]
fn an_essential_feature_is_never_switched_off_automatically() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let f = g
        .feature("save", "Saves the file")
        .essential()
        .breaker(Breaker::off_for_session())
        .register();
    assert!(f.run(|| panic!("oops")).is_err());
    f.fail(&E("disk"));
    assert!(f.is_enabled());
    assert!(
        events(&fake)
            .iter()
            .filter(|e| *e == "feature.kept")
            .count()
            >= 2
    );
    assert!(g.doctor().iter().any(|d| d.sentence.contains("essential")));
}

#[test]
fn on_change_sees_every_change() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let f = g
        .feature("x", "X")
        .breaker(Breaker::retry_after(Duration::from_secs(1)))
        .register();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let s2 = Arc::clone(&seen);
    f.on_change(move |s| s2.lock().unwrap().push(s));
    f.fail(&E("x"));
    fake.advance(Duration::from_secs(2));
    assert!(f.is_enabled());
    assert_eq!(*seen.lock().unwrap(), [State::Off, State::On]);
}

struct HoldWhen(&'static str, Arc<AtomicBool>, Scope);
impl Check for HoldWhen {
    fn name(&self) -> &'static str {
        self.0
    }
    fn assess(&self, _: &Event, _: &Snapshot) -> Verdict {
        if self.1.load(Ordering::SeqCst) {
            Verdict::Hold(Hold::new([self.2.clone()], "The screen is locked.").fix("Unlock it."))
        } else {
            Verdict::Pass
        }
    }
}

#[test]
fn a_guard_holds_its_scope_until_it_passes_again() {
    let fake = FakeSystem::new();
    let on = Arc::new(AtomicBool::new(true));
    let g = GuardBuilder::new("demo")
        .testkit(&fake)
        .guard(HoldWhen(
            "GuardLock",
            Arc::clone(&on),
            Scope::group("capture.*"),
        ))
        .start_detached();
    let direct = g.feature("capture.direct", "Direct capture").register();
    let sound = g.feature("sound", "Sound").register();
    assert_eq!(
        direct.state(),
        State::Paused,
        "a hold given at start applies to a later feature"
    );
    assert!(sound.is_enabled(), "a hold never affects another scope");
    let r = g.tick_now();
    assert!(r.is_held("capture.*"));
    assert_eq!(r.held_scopes(), ["capture.*"]);
    let holds = fake
        .records()
        .iter()
        .filter(|r| r.ev == "check.hold")
        .count();
    assert_eq!(holds, 1, "a repeated hold is written once");
    assert!(
        fake.records()
            .iter()
            .any(|r| r.msg == "The screen is locked. Unlock it." && r.lvl == Level::Hold)
    );
    on.store(false, Ordering::SeqCst);
    g.tick_now();
    assert!(direct.is_enabled());
}

#[test]
fn a_timed_hold_ends_by_itself() {
    struct Timed;
    impl Check for Timed {
        fn name(&self) -> &'static str {
            "GuardTimed"
        }
        fn on(&self) -> &'static [EventKind] {
            &[EventKind::Startup]
        }
        fn assess(&self, _: &Event, _: &Snapshot) -> Verdict {
            Verdict::Hold(
                Hold::new([Scope::feature("x")], "Busy.")
                    .until(Until::Duration(Duration::from_secs(5))),
            )
        }
    }
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo")
        .testkit(&fake)
        .guard(Timed)
        .start_detached();
    let x = g.feature("x", "X").register();
    assert_eq!(x.state(), State::Paused);
    fake.advance(Duration::from_secs(5));
    assert!(x.is_enabled());
}

#[test]
fn a_hold_from_a_plain_check_is_only_a_note() {
    let fake = FakeSystem::new();
    let on = Arc::new(AtomicBool::new(true));
    let g = GuardBuilder::new("demo")
        .testkit(&fake)
        .check(HoldWhen("Other", on, Scope::feature("sound")))
        .start_detached();
    let sound = g.feature("sound", "Sound").register();
    let r = g.tick_now();
    assert!(sound.is_enabled());
    assert!(
        matches!(&r.verdicts[0].1, Verdict::Note(t) if t == "The screen is locked. Unlock it.")
    );
    assert!(
        fake.records()
            .iter()
            .any(|r| r.ev == "check.note" && r.lvl == Level::Info)
    );
}

struct VetoAlways;
impl Check for VetoAlways {
    fn name(&self) -> &'static str {
        "GuardVeto"
    }
    fn on(&self) -> &'static [EventKind] {
        &[EventKind::App]
    }
    fn assess(&self, _: &Event, snap: &Snapshot) -> Verdict {
        assert_eq!(snap.fact("session").map(|f| f.source), Some(Source::Env));
        Verdict::veto(
            Scope::feature("capture.direct"),
            "This desktop does not allow direct capture.",
        )
    }
}

struct Panics;
impl Check for Panics {
    fn name(&self) -> &'static str {
        "GuardPanics"
    }
    fn on(&self) -> &'static [EventKind] {
        &[EventKind::Tick]
    }
    fn assess(&self, _: &Event, _: &Snapshot) -> Verdict {
        panic!("bug in check")
    }
}

#[test]
fn a_veto_switches_off_only_its_scope_and_a_panicking_check_is_a_note() {
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo")
        .testkit(&fake)
        .guard(VetoAlways)
        .guard(Panics)
        .start_detached();
    g.fact("session", "wayland", Source::Env);
    let direct = g.feature("capture.direct", "Direct capture").register();
    let portal = g.feature("capture.portal", "Portal capture").register();
    let r = g.dispatch(Event::App("probe"));
    assert!(r.is_stopped("capture.direct") && !r.is_stopped("capture.portal"));
    assert_eq!(direct.state(), State::Off);
    assert!(portal.is_enabled());
    assert_eq!(
        direct.reason().as_deref(),
        Some("This desktop does not allow direct capture.")
    );
    g.dispatch(Event::App("probe"));
    assert_eq!(
        fake.records()
            .iter()
            .filter(|r| r.ev == "check.veto")
            .count(),
        1,
        "a repeated veto is written once"
    );
    let r = g.tick_now();
    assert!(matches!(&r.verdicts[0].1, Verdict::Note(t) if t.contains("GuardPanics")));
    direct.reset();
    assert!(direct.is_enabled());
}

#[test]
fn requirements_follow_the_facts() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let f = g
        .feature("capture.direct", "Direct capture")
        .requires(Require::fact_from(
            "wayland.screencopy",
            &[Source::Registry],
        ))
        .register();
    assert_eq!(f.state(), State::Off);
    assert_eq!(
        f.reason().as_deref(),
        Some("\"capture.direct\" is switched off because wayland.screencopy is not available.")
    );
    g.fact("wayland.screencopy", "yes", Source::Env);
    assert!(!f.is_enabled());
    assert!(
        f.reason().unwrap().contains("only seen through env"),
        "{:?}",
        f.reason()
    );
    g.fact("wayland.screencopy", "yes", Source::Registry);
    assert!(f.is_enabled());
    g.fact("wayland.screencopy", "no", Source::Registry);
    assert!(!f.is_enabled());
    let fake2 = FakeSystem::new();
    let g2 = guard(&fake2);
    let h = g2
        .feature("x", "X")
        .requires(
            Require::fact("a")
                .or(Require::fact_eq("b", "1"))
                .because("X needs A or B."),
        )
        .register();
    assert_eq!(h.reason().as_deref(), Some("X needs A or B."));
    g2.fact("b", "1", Source::App);
    assert!(h.is_enabled());
    assert!(
        fake.records()
            .iter()
            .filter(|r| r.ev == "feature.off")
            .all(|r| r.lvl == Level::Info)
    );
}

#[test]
fn the_environment_can_only_switch_things_off() {
    let fake = FakeSystem::new().env("RUSTGUARD", "sound=off,ui.*=off,capture.direct=on");
    let g = guard(&fake);
    let sound = g.feature("sound", "Sound").register();
    let glass = g.feature("ui.glass", "Glass").register();
    let direct = g.feature("capture.direct", "Direct").register();
    assert!(!sound.is_enabled() && !glass.is_enabled());
    assert!(direct.is_enabled());
    assert_eq!(
        sound.reason().as_deref(),
        Some("\"sound\" is switched off by the RUSTGUARD setting.")
    );
    let doc = g.doctor();
    assert!(
        doc.iter().any(|d| d.sentence.contains("capture.direct=on")),
        "{doc:?}"
    );
    assert!(
        g.describe()
            .to_string()
            .contains("Overrides: RUSTGUARD=sound=off")
    );

    let off = FakeSystem::new().env("RUSTGUARD", "off");
    let g = guard(&off);
    assert!(g.is_noop());
    let f = g.feature("sound", "Sound").register();
    assert!(f.is_enabled());
    f.fail(&E("ignored"));
    assert!(f.is_enabled());
    assert!(off.records().is_empty());
    assert!(g.doctor()[0].sentence.starts_with("RUSTGUARD=off is set"));
}

#[test]
#[should_panic(expected = "propagates")]
fn a_noop_guard_lets_panics_through() {
    let off = FakeSystem::new().env("RUSTGUARD", "off");
    let g = guard(&off);
    let f = g.feature("sound", "Sound").register();
    let _ = f.run(|| panic!("propagates"));
}

#[test]
fn guard_current_without_a_started_guard_is_a_noop() {
    // Unit tests never start a process default (test-kit guards are always detached).
    let g = Guard::current();
    assert!(g.is_noop());
    let f = g.feature("lib.cache", "Keeps thumbnails").register();
    assert!(f.is_enabled());
    assert!(g.features().is_empty(), "a no-op guard keeps no list");
}

#[test]
fn a_test_kit_guard_is_never_the_process_default() {
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo").testkit(&fake).start();
    assert!(!g.is_process_default());
    assert!(Guard::current().is_noop());
}

#[test]
fn a_crash_marker_switches_the_feature_off_once() {
    let fake = FakeSystem::new();
    fake.crash_marker("demo", "capture.direct");
    let g = guard(&fake);
    assert!(
        g.doctor()
            .iter()
            .any(|d| d.sentence.contains("capture.direct"))
    );
    let f = g.feature("capture.direct", "Direct").register();
    assert_eq!(f.state(), State::Off);
    assert_eq!(
        f.reason().as_deref(),
        Some(
            "\"capture.direct\" stopped the program last time, so it is switched off for this run."
        )
    );
    let r = fake
        .records()
        .into_iter()
        .find(|r| r.ev == "feature.off")
        .unwrap();
    assert_eq!(
        r.d.as_ref()
            .and_then(|d| d.get("cause"))
            .and_then(|c| c.as_str()),
        Some("crash-journal")
    );
    // The marker was consumed: the next run tries again.
    let g2 = guard(&fake);
    assert!(
        g2.feature("capture.direct", "Direct")
            .register()
            .is_enabled()
    );
}

#[test]
fn a_marker_of_a_running_process_is_left_alone() {
    let fake = FakeSystem::new();
    fake.crash_marker("demo", "capture.direct");
    fake.running_pid(4_000_000_000);
    let g = guard(&fake);
    assert!(
        g.feature("capture.direct", "Direct")
            .register()
            .is_enabled()
    );
    assert_eq!(
        std::fs::read_dir(fake.state_dir("demo").join("journal"))
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn enter_native_keeps_a_marker_while_it_lives() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let f = g.feature("capture.direct", "Direct").register();
    // M3: one journal file per process with a slot per feature; count the marked slots.
    let count = || fake.crash_markers("demo").len();
    {
        let _a = f.enter_native();
        let _b = f.enter_native();
        assert_eq!(count(), 1);
    }
    assert_eq!(count(), 0);
    // A journaled run (remember_crashes) does the same around the closure.
    let j = g
        .feature("j", "J")
        .breaker(Breaker::off_for_session().remember_crashes())
        .register();
    let inside = j.run(count).unwrap();
    assert_eq!((inside, count()), (1, 0));
    assert!(fake.records().is_empty());
}

#[test]
fn reserve_respects_the_budget() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let f = g
        .feature("ui.glass", "Glass")
        .budget(Budget::reserved_mib(1, 2))
        .register();
    let a = f.reserve(1 << 20).unwrap();
    assert!(fake.records().is_empty(), "at the soft limit, not over");
    let b = f.reserve(512 << 10).unwrap();
    assert_eq!(events(&fake), ["budget.soft"]);
    let err = f.reserve(1 << 20).unwrap_err();
    assert!(err.sentence.contains("more memory than its limit allows"));
    assert_eq!(f.reserved(), (1 << 20) + (512 << 10));
    drop((a, b));
    assert_eq!(f.reserved(), 0);
    assert!(f.reserve(2 << 20).is_ok());
    assert_eq!(fake.records().last().unwrap().cat, Category::MEMORY);
}

#[test]
fn registering_twice_returns_the_first_feature_and_is_reported() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let a = g.feature("x", "X").register();
    let b = g.feature("x", "Other text").register();
    a.fail(&E("e"));
    assert_eq!(b.explain(), "X");
    assert_eq!(g.features().len(), 1);
    let d = g.doctor();
    assert!(
        d.iter().any(
            |f| f.sentence.contains("registered twice") && f.sentence.contains("core_tests.rs")
        ),
        "{d:?}"
    );
}

#[test]
fn records_are_redacted_when_written() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    g.log(
        Category::APP,
        Level::Error,
        "save.failed",
        "Could not save /home/exampleuser/Pictures/a.png for exampleuser on examplehost (also /home/otheruser/x and /Users/someone/y).",
    );
    let f = g.feature("save", "Saves").register();
    f.fail(&E("permission denied at /home/exampleuser/.config"));
    let text = std::fs::read_to_string(fake.log_path("demo")).unwrap();
    for secret in [
        "/home/exampleuser",
        "exampleuser",
        "examplehost",
        "/home/otheruser",
        "/Users/someone",
    ] {
        assert!(!text.contains(secret), "{secret} leaked: {text}");
    }
    assert!(text.contains("~/Pictures/a.png for <user> on <host>"));
    assert!(text.contains("at ~/.config"));
}

#[test]
fn describe_says_what_is_on_and_why() {
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo")
        .version("1.2.3")
        .profile(Profile::Desktop)
        .testkit(&fake)
        .start_detached();
    let a = g.feature("sound", "Plays a click").register();
    let _b = g
        .feature("capture.direct", "Direct capture")
        .essential()
        .register();
    let _ = a.run(|| panic!("x"));
    let d = g.describe();
    assert_eq!(d.features.len(), 2);
    assert_eq!(d.features[1].criticality, Criticality::Essential);
    let text = d.to_string();
    assert!(text.starts_with("demo 1.2.3 / Norse RustGuard"), "{text}");
    assert!(text.contains("profile desktop"));
    assert!(text.contains("rustguard.log, 7 days, 4 MiB"), "{text}");
    assert!(
        text.contains("sound           Off  \"sound\" stopped with an internal error"),
        "{text}"
    );
    assert!(
        text.contains("capture.direct  On   Direct capture (essential)"),
        "{text}"
    );
    assert!(text.contains("Mode: detached"));
}

#[test]
fn rotation_keeps_the_newest_records_under_the_cap() {
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo")
        .log(LogConfig::dir(fake.state_dir("demo")).max_bytes(16 * 1024))
        .testkit(&fake)
        .start_detached();
    for i in 0..200 {
        g.log(
            Category::APP,
            Level::Error,
            "spam",
            format!("record number {i} with some padding to make it longer"),
        );
    }
    let size = std::fs::metadata(fake.log_path("demo")).unwrap().len();
    assert!(size <= 16 * 1024, "{size}");
    let recs = recorder::read_records(fake.log_path("demo")).unwrap();
    assert!(recs.len() > 20);
    assert_eq!(
        recs.last().unwrap().msg,
        "record number 199 with some padding to make it longer"
    );
}

#[test]
fn old_records_are_removed_once_per_run_not_at_start() {
    let fake = FakeSystem::new();
    let log = fake.log_path("demo");
    std::fs::create_dir_all(log.parent().unwrap()).unwrap();
    std::fs::write(
        &log,
        "{\"ts\":\"2026-10-01T00:00:00Z\",\"cat\":\"SYSTEM\",\"lvl\":\"INFO\",\"msg\":\"old\"}\n\
         {\"ts\":\"2026-11-01T11:00:00Z\",\"cat\":\"SYSTEM\",\"lvl\":\"INFO\",\"msg\":\"new\"}\n",
    )
    .unwrap();
    let g = guard(&fake);
    assert_eq!(
        recorder::read_records(&log).unwrap().len(),
        2,
        "start never rotates"
    );
    g.tick_now();
    let left: Vec<String> = recorder::read_records(&log)
        .unwrap()
        .into_iter()
        .map(|r| r.msg)
        .collect();
    assert_eq!(left, ["new"]);
}

#[test]
fn start_is_quick_and_writes_nothing() {
    let fake = FakeSystem::new();
    let t = std::time::Instant::now();
    let g = guard(&fake);
    let f = g.feature("sound", "Sound").register();
    let _ = f.run(|| ());
    assert!(t.elapsed() < Duration::from_millis(50), "{:?}", t.elapsed());
    assert!(!fake.state_dir("demo").exists(), "nothing created");
}

#[test]
fn the_log_can_be_switched_off_and_records_still_reach_the_test_kit() {
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo")
        .log(LogConfig::off())
        .testkit(&fake)
        .start_detached();
    assert!(g.log_path().is_none());
    let f = g.feature("x", "X").register();
    let _ = f.run(|| panic!("x"));
    assert_eq!(events(&fake), ["feature.off"]);
    assert!(!fake.log_path("demo").exists());
    assert!(g.describe().to_string().contains("Log: off"));
}

#[test]
fn try_start_reports_an_unusable_state_folder() {
    let fake = FakeSystem::new();
    let file = fake.root().join("not-a-folder");
    std::fs::write(&file, "x").unwrap();
    let r = GuardBuilder::new("demo")
        .state_dir(&file)
        .testkit(&fake)
        .try_start();
    assert!(matches!(r, Err(StartError::StateDir(_))));
    // start() never fails; the write failure shows up in doctor().
    let g = GuardBuilder::new("demo")
        .state_dir(&file)
        .testkit(&fake)
        .start_detached();
    g.log(Category::APP, Level::Error, "x", "y");
    assert!(
        g.doctor()
            .iter()
            .any(|d| d.sentence.starts_with("The log could not be written")),
        "{:?}",
        g.doctor()
    );
}

#[test]
fn queued_records_are_written_and_a_flush_waits_for_them() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    g.note("app.started", "Started.");
    g.flush();
    assert_eq!(events(&fake), ["app.started"]);
}

#[test]
fn a_listener_may_call_back_into_the_guard() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let f = g
        .feature("x", "X")
        .breaker(Breaker::retry_after(Duration::from_secs(1)))
        .register();
    let g2 = g.clone();
    let seen = Arc::new(AtomicUsize::new(0));
    let s2 = Arc::clone(&seen);
    f.on_change(move |_| {
        // describe() locks the feature list; this must not deadlock.
        let _ = g2.describe().to_string();
        s2.fetch_add(1, Ordering::SeqCst);
    });
    f.fail(&E("x"));
    fake.advance(Duration::from_secs(1));
    g.tick_now();
    assert_eq!(seen.load(Ordering::SeqCst), 2);
}

#[test]
fn try_run_reports_a_panic_as_panicked() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let f = g.feature("x", "X").register();
    let r: Result<(), Failed<E>> = f.try_run(|| panic!("boom"));
    assert!(matches!(r, Err(Failed::Panicked(_))));
    let r: Result<(), Failed<E>> = f.try_run(|| Ok(()));
    let e = r.unwrap_err();
    assert!(matches!(e, Failed::Refused(_)));
    // Failed and Refused work with `?` into Box<dyn Error>.
    let boxed: Box<dyn std::error::Error> = Box::new(e);
    assert!(boxed.to_string().contains("\"x\""));
}
