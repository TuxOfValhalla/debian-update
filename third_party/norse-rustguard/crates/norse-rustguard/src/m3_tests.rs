//! Tests of M3: budgets, hysteresis, ladder, pressure, threads, journal, doctor and describe (all on a
//! fake system; the clock only moves when a test moves it).

use crate::testkit::FakeSystem;
use crate::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

const S5: Duration = Duration::from_secs(5);

fn builder(fake: &FakeSystem) -> GuardBuilder {
    GuardBuilder::new("demo").testkit(fake)
}

fn events(fake: &FakeSystem) -> Vec<String> {
    fake.records().iter().map(|r| r.ev.clone()).collect()
}

fn last(fake: &FakeSystem, ev: &str) -> Record {
    fake.records()
        .into_iter()
        .rev()
        .find(|r| r.ev == ev)
        .unwrap_or_else(|| panic!("no {ev} record in {:?}", events(fake)))
}

/// One sentence (ending in a full stop, no second sentence) and a fix.
fn one_sentence_with_fix(f: &Finding) {
    assert!(f.sentence.ends_with('.'), "{f}");
    assert!(!f.sentence.trim_end_matches('.').contains(". "), "{f}");
    let fix = f.fix.as_deref().unwrap_or_else(|| panic!("no fix: {f}"));
    assert!(fix.ends_with('.'), "{f}");
}

fn finding(g: &Guard, part: &str) -> Finding {
    let all = g.doctor();
    all.iter()
        .find(|f| f.sentence.contains(part))
        .cloned()
        .unwrap_or_else(|| panic!("no finding with {part:?}: {all:?}"))
}

#[test]
fn a_memory_budget_steps_down_pauses_and_comes_back_with_hysteresis() {
    let fake = FakeSystem::new();
    let g = builder(&fake)
        .process_budget(Budget::rss_mib(768, 1536))
        .start_detached();
    let glass = g
        .feature("ui.glass", "Draws the frosted-glass effect")
        .ladder(&["no-blur", "single-buffer"])
        .register();
    let preview = g.feature("preview", "Shows a preview card").register();
    let core = g.feature("core", "Saves pictures").essential().register();
    g.tick_now();
    assert!(fake.records().is_empty(), "quiet below the limits");

    // Over the soft limit: one ladder step, then one more after the hysteresis time.
    fake.set_rss_mib(800);
    g.tick_now();
    assert_eq!(glass.state(), State::Reduced(1));
    assert_eq!(glass.step_name(), Some("no-blur"));
    assert_eq!(
        glass.reason().as_deref(),
        Some("\"ui.glass\" steps down to \"no-blur\" to save memory.")
    );
    let soft = last(&fake, "budget.soft");
    assert_eq!((soft.lvl, soft.cat.as_str()), (Level::Warn, "MEMORY"));
    assert_eq!(
        soft.msg,
        "The program uses more memory than its soft limit (800 MiB of 768 MiB), so optional parts step down."
    );
    g.tick_now();
    assert_eq!(glass.state(), State::Reduced(1), "one step per 5 seconds");
    fake.advance(S5);
    g.tick_now();
    assert_eq!(glass.state(), State::Reduced(2));
    assert_eq!(preview.state(), State::On, "no ladder, nothing to step");

    // Over the hard limit: optional features pause, the essential one stays on.
    fake.set_rss_mib(1600);
    g.tick_now();
    assert_eq!(
        (glass.state(), preview.state(), core.state()),
        (State::Paused, State::Paused, State::On)
    );
    assert_eq!(
        preview.reason().as_deref(),
        Some("\"preview\" is paused because the program uses more memory than the limit allows.")
    );
    assert_eq!(last(&fake, "budget.hard").lvl, Level::Hold);
    assert!(
        preview.reserve(1).is_err(),
        "no new reservations while paused"
    );

    // Just under the hard limit (but above 85 % of it): still paused.
    fake.set_rss_mib(1400);
    fake.advance(Duration::from_secs(10));
    g.tick_now();
    assert_eq!(preview.state(), State::Paused);
    // Under 85 %: back to the ladder step, and the plain feature is on again.
    fake.set_rss_mib(1200);
    g.tick_now();
    assert_eq!(glass.state(), State::Reduced(2));
    assert_eq!(
        glass.reason().as_deref(),
        Some("\"ui.glass\" runs again, still at step \"single-buffer\" of its ladder.")
    );
    assert_eq!(preview.state(), State::On);

    // Under 85 % of the soft limit: only after 5 seconds at the new level, then one step at a time.
    fake.set_rss_mib(600);
    g.tick_now();
    assert_eq!(glass.state(), State::Reduced(2), "the level must last 5 s");
    fake.advance(S5);
    g.tick_now();
    assert_eq!(glass.state(), State::Reduced(1));
    assert_eq!(last(&fake, "budget.ok").lvl, Level::Info);
    fake.advance(S5);
    g.tick_now();
    assert_eq!(glass.state(), State::On);

    // Every transition was written exactly once.
    let budget: Vec<String> = events(&fake)
        .into_iter()
        .filter(|e| e.starts_with("budget."))
        .collect();
    assert_eq!(
        budget,
        ["budget.soft", "budget.hard", "budget.soft", "budget.ok"]
    );
}

#[test]
fn values_around_a_limit_do_not_flap() {
    let fake = FakeSystem::new();
    let g = builder(&fake)
        .process_budget(Budget::rss_mib(100, 200))
        .start_detached();
    let f = g.feature("x", "X").register();
    let changes = Arc::new(AtomicUsize::new(0));
    let c2 = Arc::clone(&changes);
    f.on_change(move |_| {
        c2.fetch_add(1, Ordering::SeqCst);
    });
    for i in 0..20 {
        fake.set_rss_mib(if i % 2 == 0 { 205 } else { 195 });
        fake.advance(Duration::from_secs(1));
        g.tick_now();
    }
    assert_eq!(f.state(), State::Paused);
    assert_eq!(
        changes.load(Ordering::SeqCst),
        1,
        "paused once, never released"
    );
    assert_eq!(
        events(&fake)
            .iter()
            .filter(|e| e.starts_with("budget."))
            .count(),
        1
    );
}

#[test]
fn off_at_hard_switches_optional_features_off_and_essential_ones_are_only_paused() {
    let fake = FakeSystem::new().rss_mib(900);
    let g = builder(&fake)
        .process_budget(Budget::rss_mib(400, 800).off_at_hard())
        .start_detached();
    let opt = g.feature("thumbs", "Makes thumbnails").register();
    let ess = g
        .feature("decoder", "Decodes pictures")
        .essential()
        .budget(Budget::rss_mib(400, 800).off_at_hard())
        .register();
    g.tick_now();
    assert_eq!(opt.state(), State::Off);
    assert_eq!(
        opt.reason().as_deref(),
        Some("\"thumbs\" is switched off until the program uses less memory.")
    );
    let off = last(&fake, "feature.off");
    assert_eq!(off.lvl, Level::Warn, "a budget is not a failure");
    assert_eq!(ess.state(), State::Paused, "essential: held, never off");
    fake.set_rss_mib(100);
    fake.advance(S5);
    g.tick_now();
    assert_eq!((opt.state(), ess.state()), (State::On, State::On));
}

#[test]
fn a_feature_budget_affects_only_its_feature() {
    let fake = FakeSystem::new().threads(60);
    let g = builder(&fake).start_detached();
    let pool = g
        .feature("pool", "Runs background jobs")
        .budget(Budget::threads(50, 100))
        .ladder(&["half-workers"])
        .register();
    let other = g.feature("other", "Other").ladder(&["small"]).register();
    g.tick_now();
    assert_eq!(pool.step_name(), Some("half-workers"));
    assert_eq!(
        pool.reason().as_deref(),
        Some("\"pool\" steps down to \"half-workers\" to save threads.")
    );
    assert_eq!(other.state(), State::On);
    fake.set_threads(120);
    g.tick_now();
    assert_eq!(pool.state(), State::Paused);
    assert_eq!(
        pool.reason().as_deref(),
        Some("\"pool\" is paused because it uses more threads than the limit allows.")
    );
    assert_eq!(other.state(), State::On);
    assert!(
        !events(&fake).iter().any(|e| e.starts_with("budget.")),
        "feature budgets show up as feature records"
    );
}

#[test]
fn processor_open_files_and_custom_budgets() {
    let fake = FakeSystem::new();
    let g = builder(&fake)
        .process_budget(Budget::cpu_percent(100, 300))
        .process_budget(Budget::fds(10, 20))
        .process_budget(Budget::custom("queue", 100, 1000))
        .start_detached();
    let f = g.feature("work", "Works").ladder(&["slow"]).register();
    g.tick_now(); // first processor sample
    fake.set_cpu_ticks(150);
    fake.advance(Duration::from_secs(1));
    g.tick_now();
    assert_eq!(g.sample().and_then(|s| s.cpu_percent), Some(150));
    assert_eq!(f.state(), State::Reduced(1));
    assert_eq!(last(&fake, "budget.soft").cat.as_str(), "CPU");
    fake.set_fds(25);
    g.tick_now();
    assert_eq!(f.state(), State::Paused);
    assert_eq!(
        f.reason().as_deref(),
        Some("\"work\" is paused because the program uses more open files than the limit allows.")
    );
    fake.set_fds(3);
    fake.advance(Duration::from_secs(10));
    g.tick_now();
    assert_eq!(
        f.state(),
        State::On,
        "processor back to 0 %, open files fine"
    );
    g.measure("queue", 2000);
    g.tick_now();
    assert_eq!(f.state(), State::Paused);
    assert_eq!(
        f.reason().as_deref(),
        Some("\"work\" is paused because the program uses more queue than the limit allows.")
    );
}

#[test]
fn a_process_budget_on_reservations_counts_all_features() {
    let fake = FakeSystem::new();
    let g = builder(&fake)
        .process_budget(Budget::reserved_mib(1, 2))
        .start_detached();
    let a = g.feature("a", "A").register();
    let b = g.feature("b", "B").register();
    let _x = a.reserve(3 << 19).unwrap(); // 1.5 MiB
    let err = b.reserve(1 << 20).unwrap_err();
    assert_eq!(
        err.sentence,
        "The program has reserved more memory than its limit allows, so this step of \"b\" was skipped."
    );
    let _y = b.reserve(1 << 19).unwrap(); // exactly at the limit is fine
    assert!(
        g.describe()
            .to_string()
            .contains("program reserved memory: 2 MiB now"),
        "{}",
        g.describe()
    );
}

#[test]
fn the_computer_running_out_of_memory_pauses_optional_features_once_a_budget_is_set() {
    // Without a budget nothing reacts.
    let quiet = FakeSystem::new().mem_available_mib(300, 16384);
    let g = builder(&quiet).start_detached();
    let f = g.feature("x", "X").register();
    g.tick_now();
    assert_eq!(f.state(), State::On);
    assert!(g.sample().is_none(), "no sampler without a budget");

    let fake = FakeSystem::new().mem_available_mib(300, 16384); // 1.8 % free: critical
    let g = builder(&fake)
        .process_budget(Budget::rss_mib(768, 1536))
        .start_detached();
    let opt = g.feature("thumbs", "Makes thumbnails").register();
    let ess = g.feature("core", "Core").essential().register();
    g.tick_now();
    assert_eq!(g.pressure(), Pressure::Critical);
    assert_eq!((opt.state(), ess.state()), (State::Paused, State::On));
    assert_eq!(
        opt.reason().as_deref(),
        Some("\"thumbs\" is paused because the computer is running out of memory.")
    );
    let p = last(&fake, "pressure");
    assert_eq!((p.lvl, p.cat.as_str()), (Level::Warn, "MEMORY"));
    // It eases: back only after the hysteresis time.
    fake.set_mem_available_mib(8000, 16384);
    g.tick_now();
    assert_eq!(opt.state(), State::Paused);
    fake.advance(S5);
    g.tick_now();
    assert_eq!((g.pressure(), opt.state()), (Pressure::Calm, State::On));

    // The program may opt out.
    let off = FakeSystem::new().mem_available_mib(300, 16384);
    let g = builder(&off)
        .process_budget(Budget::rss_mib(768, 1536))
        .system_pressure(false)
        .start_detached();
    let f = g.feature("x", "X").register();
    g.tick_now();
    assert_eq!(f.state(), State::On);
}

struct HoldUntilCalm(Arc<AtomicUsize>);
impl Check for HoldUntilCalm {
    fn name(&self) -> &'static str {
        "memory-watch"
    }
    fn on(&self) -> &'static [EventKind] {
        &[EventKind::Startup, EventKind::Pressure]
    }
    fn assess(&self, ev: &Event, snap: &Snapshot) -> Verdict {
        match ev {
            Event::Startup => Verdict::Hold(
                Hold::new([Scope::group("capture")], "Memory is short.")
                    .until(Until::PressureBelow(Pressure::High)),
            ),
            Event::Pressure(p) => {
                assert_eq!(*p, snap.pressure());
                assert!(snap.sample().is_some());
                self.0.fetch_add(1, Ordering::SeqCst);
                Verdict::Pass
            }
            _ => Verdict::Pass,
        }
    }
}

#[test]
fn a_hold_until_the_pressure_is_lower_is_released_by_the_sampler() {
    let fake = FakeSystem::new().mem_available_mib(1500, 16384); // 9 %: high
    let seen = Arc::new(AtomicUsize::new(0));
    let g = builder(&fake)
        .guard(HoldUntilCalm(Arc::clone(&seen)))
        .start_detached();
    let cap = g.feature("capture.direct", "Direct capture").register();
    assert_eq!(cap.state(), State::Paused);
    g.tick_now();
    assert_eq!((g.pressure(), cap.state()), (Pressure::High, State::Paused));
    fake.set_mem_available_mib(8000, 16384);
    g.tick_now();
    assert_eq!(
        cap.state(),
        State::Paused,
        "pressure must stay lower for 5 s"
    );
    fake.advance(S5);
    g.tick_now();
    assert_eq!((g.pressure(), cap.state()), (Pressure::Calm, State::On));
    assert_eq!(
        seen.load(Ordering::SeqCst),
        2,
        "Pressure events: high, calm"
    );
}

#[test]
fn the_ladder_steps_the_feature_with_the_most_reserved_memory_first() {
    let fake = FakeSystem::new().rss_mib(800);
    let g = builder(&fake)
        .process_budget(Budget::rss_mib(768, 1536))
        .start_detached();
    let small = g.feature("small", "Small").ladder(&["s1"]).register();
    let big = g.feature("big", "Big").ladder(&["b1", "b2"]).register();
    let _lease = big.reserve(10 << 20).unwrap();
    g.tick_now();
    assert_eq!((big.state(), small.state()), (State::Reduced(1), State::On));
    fake.advance(S5);
    g.tick_now();
    assert_eq!(big.state(), State::Reduced(2));
    fake.advance(S5);
    g.tick_now();
    assert_eq!(small.state(), State::Reduced(1));
    // Back down: the highest step first.
    fake.set_rss_mib(100);
    fake.advance(S5);
    g.tick_now();
    assert_eq!(
        (big.state(), small.state()),
        (State::Reduced(1), State::Reduced(1))
    );
    assert_eq!(
        big.reason().as_deref(),
        Some("\"big\" goes back to step \"b1\" because there is room again.")
    );
}

#[test]
fn the_test_kit_starts_no_sampler_thread() {
    let fake = FakeSystem::new();
    let g = builder(&fake)
        .process_budget(Budget::rss_mib(1, 2))
        .start_detached();
    assert!(!g.inner.sampler_thread.load(Ordering::SeqCst));
    assert!(g.sample().is_none(), "nothing until tick_now()");
    assert!(
        g.describe()
            .to_string()
            .contains("Sampler: runs on tick_now() only (test kit)")
    );
}

#[test]
fn describe_shows_the_sampler_budgets_pressure_and_ladder_steps() {
    let fake = FakeSystem::new().rss_mib(800);
    let g = builder(&fake)
        .process_budget(Budget::rss_mib(768, 1536))
        .start_detached();
    let glass = g
        .feature("ui.glass", "Draws the glass")
        .ladder(&["no-blur"])
        .budget(Budget::cpu_percent(50, 90))
        .register();
    g.tick_now();
    assert_eq!(glass.state(), State::Reduced(1));
    let d = g.describe();
    assert_eq!(d.features[0].state_text(), "Reduced(no-blur)");
    assert_eq!(d.features[0].step, Some("no-blur"));
    let text = d.to_string();
    for part in [
        "Budget: program memory: 800 MiB now, soft 768 MiB, hard 1536 MiB, above the soft limit",
        "Budget: \"ui.glass\" processor time: not measured yet, soft 50 %, hard 90 %",
        "Pressure: calm (50 % of memory free)",
        "ui.glass  Reduced(no-blur)  \"ui.glass\" steps down",
    ] {
        assert!(text.contains(part), "missing {part:?} in\n{text}");
    }
    assert!(!text.contains("Not readable here"));
    // Without budgets the sampler is not running.
    let plain = FakeSystem::new();
    let g = builder(&plain).start_detached();
    assert!(
        g.describe()
            .to_string()
            .contains("Sampler: not running (no budget set)")
    );
}

// ----- doctor: one test per finding -----

#[test]
fn doctor_finds_a_feature_that_is_never_checked() {
    let fake = FakeSystem::new();
    let g = builder(&fake).start_detached();
    let f = g.feature("ui.glass", "Glass").register();
    assert!(g.doctor().is_empty(), "not yet: it was just registered");
    fake.advance(Duration::from_secs(10));
    let x = finding(&g, "never checked");
    one_sentence_with_fix(&x);
    assert_eq!(x.level, FindingLevel::Warn);
    assert!(x.sentence.contains("m3_tests.rs:"), "{x}");
    assert!(f.is_enabled());
    assert!(g.doctor().is_empty(), "checked now");
}

#[test]
fn doctor_finds_budgets_with_the_sampler_switched_off() {
    let fake = FakeSystem::new();
    let g = builder(&fake)
        .process_budget(Budget::rss_mib(1, 2))
        .sampler(Duration::ZERO)
        .start_detached();
    let x = finding(&g, "sampler is switched off");
    one_sentence_with_fix(&x);
    assert!(
        g.describe()
            .to_string()
            .contains("Sampler: off; budgets are checked only when the program calls tick_now()")
    );
}

#[test]
fn doctor_finds_a_budget_whose_source_cannot_be_read_and_nothing_breaks() {
    let fake = FakeSystem::new().without("proc/self/statm");
    let g = builder(&fake)
        .process_budget(Budget::rss_mib(1, 2))
        .start_detached();
    let f = g.feature("x", "X").register();
    g.tick_now();
    assert_eq!(f.state(), State::On, "an unreadable budget is ignored");
    let x = finding(&g, "/proc/self/statm");
    one_sentence_with_fix(&x);
    assert_eq!(
        x.sentence,
        "The memory budget cannot be checked because /proc/self/statm cannot be read here, so it is ignored."
    );
    assert!(
        g.describe()
            .to_string()
            .contains("Not readable here: /proc/self/statm")
    );
}

#[test]
fn doctor_notes_missing_pressure_information() {
    let fake = FakeSystem::new().without("proc/pressure");
    let g = builder(&fake)
        .process_budget(Budget::rss_mib(100, 200))
        .start_detached();
    let x = finding(&g, "/proc/pressure");
    one_sentence_with_fix(&x);
    assert_eq!(x.level, FindingLevel::Info, "informative, not an error");
    g.tick_now();
    assert_eq!(g.pressure(), Pressure::Calm);
}

#[test]
fn doctor_notes_a_missing_cgroup() {
    let fake = FakeSystem::new().without("cgroup");
    let g = builder(&fake)
        .process_budget(Budget::rss_mib(100, 200))
        .start_detached();
    let x = finding(&g, "control-group");
    one_sentence_with_fix(&x);
    assert_eq!(x.level, FindingLevel::Info);
    // No budget, no sampler, no such notes.
    let plain = FakeSystem::new().without("cgroup").without("proc/pressure");
    assert!(builder(&plain).start_detached().doctor().is_empty());
}

#[test]
fn doctor_finds_a_slow_on_change_listener() {
    let fake = Arc::new(FakeSystem::new());
    let g = builder(&fake).start_detached();
    let f = g.feature("x", "X").register();
    let clock = Arc::clone(&fake);
    f.on_change(move |_| clock.advance(Duration::from_millis(25)));
    let _ = f.run(|| panic!("switch it off"));
    let x = finding(&g, "on_change callback");
    one_sentence_with_fix(&x);
    assert_eq!(
        x.sentence,
        "The on_change callback of \"x\" took 25 ms; it runs on the thread that changed the state, so it must return quickly."
    );
    f.reset();
    let slow = g
        .doctor()
        .iter()
        .filter(|d| d.sentence.contains("on_change"))
        .count();
    assert_eq!(slow, 1, "reported once per feature");
}

// ----- threads -----

#[test]
fn spawn_returns_the_result_and_a_panicking_thread_switches_the_feature_off() {
    let fake = FakeSystem::new();
    let g = builder(&fake).start_detached();
    let f = g.feature("decoder", "Decodes pictures").register();
    let h = g.spawn(&f, "decoder-1", |hb| {
        hb.beat();
        40 + 2
    });
    assert_eq!(h.unwrap().join().unwrap(), Some(42));
    let h = g
        .spawn(&f, "decoder-2", |_| -> u32 { panic!("broken file") })
        .unwrap();
    assert_eq!(h.join().unwrap(), None, "the panic was caught");
    assert_eq!(f.state(), State::Off);
    let off = last(&fake, "feature.off");
    assert_eq!(
        off.d
            .as_ref()
            .and_then(|d| d.get("cause"))
            .and_then(|c| c.as_str()),
        Some("panic")
    );
    let err = g.spawn(&f, "decoder-3", |_| ()).unwrap_err();
    assert!(
        err.to_string()
            .contains("\"decoder\" stopped with an internal error")
    );
}

#[test]
fn a_stalled_thread_pauses_its_feature_until_it_beats_again() {
    let fake = FakeSystem::new();
    let g = builder(&fake).start_detached();
    let f = g.feature("worker", "Processes uploads").register();
    let (go, go_rx) = mpsc::channel::<bool>();
    let (beaten, beaten_rx) = mpsc::channel::<()>();
    let h = g
        .spawn_watched(
            &f,
            "uploader",
            StallGuard::after(Duration::from_secs(10)),
            move |hb| {
                while let Ok(true) = go_rx.recv() {
                    hb.beat();
                    beaten.send(()).unwrap();
                }
                7
            },
        )
        .unwrap();
    g.tick_now();
    assert_eq!(f.state(), State::On);
    fake.advance(Duration::from_secs(11));
    g.tick_now();
    assert_eq!(f.state(), State::Paused);
    assert_eq!(
        f.reason().as_deref(),
        Some(
            "\"worker\" has not answered for 11 seconds (thread \"uploader\"), so it is paused until it answers again."
        )
    );
    let hold = last(&fake, "feature.hold");
    assert_eq!(hold.lvl, Level::Hold);
    go.send(true).unwrap();
    beaten_rx.recv().unwrap();
    g.tick_now();
    assert_eq!(f.state(), State::On, "it beat again");
    fake.advance(Duration::from_secs(11));
    g.tick_now();
    assert_eq!(f.state(), State::Paused);
    go.send(false).unwrap();
    assert_eq!(h.join().unwrap(), Some(7));
    g.tick_now();
    assert_eq!(f.state(), State::On, "an ended thread is no longer watched");
    g.tick_now();
    assert!(g.inner.beats.lock().unwrap().is_empty());
}

#[test]
fn a_heartbeat_for_an_own_thread_is_watched_until_dropped() {
    let fake = FakeSystem::new();
    let g = builder(&fake).start_detached();
    let f = g
        .feature("net", "Talks to the server")
        .essential()
        .register();
    let hb = g.heartbeat(&f, "net-loop", StallGuard::default());
    fake.advance(Duration::from_secs(11));
    g.tick_now();
    assert_eq!(f.state(), State::Paused, "an essential feature may be held");
    hb.beat();
    g.tick_now();
    assert_eq!(f.state(), State::On);
    drop(hb);
    fake.advance(Duration::from_secs(60));
    g.tick_now();
    assert_eq!(f.state(), State::On);
}

// ----- crash journal -----

#[test]
fn the_journal_is_one_file_per_process_written_in_place() {
    let fake = FakeSystem::new();
    let dir = fake.state_dir("demo").join("journal");
    let files = || std::fs::read_dir(&dir).map(|d| d.count()).unwrap_or(0);
    {
        let g = builder(&fake).start_detached();
        let a = g.feature("a", "A").register();
        let b = g.feature("b", "B").register();
        let na = a.enter_native();
        let nb = b.enter_native();
        assert_eq!(fake.crash_markers("demo"), ["a", "b"]);
        assert_eq!(files(), 1, "one file, two slots");
        let size = std::fs::metadata(dir.join(format!("{}.journal", std::process::id())))
            .unwrap()
            .len();
        assert_eq!(size, 256);
        drop(na);
        assert_eq!(fake.crash_markers("demo"), ["b"]);
        drop(nb);
        assert!(fake.crash_markers("demo").is_empty());
        for _ in 0..100 {
            let _n = a.enter_native();
        }
        assert_eq!(files(), 1, "no file per call");
    }
    assert_eq!(
        files(),
        0,
        "removed when the guard ends with nothing marked"
    );
}

#[test]
fn a_marker_in_the_older_format_is_still_read() {
    let fake = FakeSystem::new();
    let dir = fake.state_dir("demo").join("journal");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("capture.direct.4000000001.native"),
        "capture.direct\n4000000001\n1793534400000\n",
    )
    .unwrap();
    let g = builder(&fake).start_detached();
    let f = g.feature("capture.direct", "Direct").register();
    assert_eq!(f.state(), State::Off);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "consumed");
}

// ----- late binding without a process default (unit tests never start one) -----

#[test]
fn guard_current_keeps_features_and_records_until_a_guard_starts() {
    let g = Guard::current();
    let f = g
        .feature("m3.lib.thumbs", "Makes thumbnails")
        .ladder(&["small"])
        .register();
    let again = g.feature("m3.lib.thumbs", "Other text").register();
    assert!(Arc::ptr_eq(&f.cell, &again.cell), "same feature");
    assert!(f.is_enabled());
    assert_eq!(f.run(|| 1), Ok(1));
    g.note("m3.lib.ready", "Ready.");
    g.fact("m3.lib.fact", "yes", Source::App);
    assert!(g.features().is_empty(), "nothing is shown before binding");
    let (cells, records) = g.inner.pending_counts();
    assert!(cells >= 1 && records >= 1, "{cells} {records}");
}

#[test]
fn the_sampler_thread_runs_by_itself_and_stops_with_the_guard() {
    // Real thread, fake /proc and fake clock (the thread sleeps in real time).
    let fake = FakeSystem::new();
    let g = builder(&fake)
        .testkit_with_threads(&fake)
        .process_budget(Budget::rss_mib(100, 200))
        .sampler(Duration::from_millis(10))
        .start_detached();
    assert!(g.inner.sampler_thread.load(Ordering::SeqCst));
    let f = g.feature("x", "X").register();
    fake.set_rss_mib(300);
    let t = std::time::Instant::now();
    while f.state() != State::Paused && t.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(f.state(), State::Paused, "paused by the sampler thread");
    let weak = Arc::downgrade(&g.inner);
    drop(f);
    drop(g);
    std::thread::sleep(Duration::from_millis(50));
    assert!(weak.upgrade().is_none(), "the thread holds no guard");
}
