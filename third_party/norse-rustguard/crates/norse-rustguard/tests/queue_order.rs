//! An important record (written at once) comes after every record queued before it, in the file,
//! without a flush: a queued WARN and then a VETO in the same millisecond keep that order. Also for a
//! breaker trip, where the feature's WARN is queued and the VETO that switches it off is written at
//! once. Runs in its own test binary (its own process and writer thread).

use norse_rustguard::{Breaker, Category, GuardBuilder, Level, LogConfig, Profile, recorder};

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "norse-rustguard-qorder-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn events(dir: &std::path::Path) -> Vec<(Level, String)> {
    recorder::read_records(dir.join(recorder::LOG_FILE))
        .unwrap()
        .into_iter()
        .map(|r| (r.lvl, r.ev))
        .collect()
}

#[test]
fn a_queued_warn_is_in_the_file_before_a_later_veto() {
    let d = dir("warn-veto");
    let g = GuardBuilder::new("qorder")
        .profile(Profile::Desktop)
        .log(LogConfig::dir(&d))
        .overrides_from_env(false)
        .start_detached();
    if g.is_noop() {
        return;
    }
    for i in 0..50 {
        g.warn("queued.warn", format!("Queued warning {i}."));
        g.log(
            Category::APP,
            Level::Veto,
            "sync.veto",
            format!("Written at once {i}."),
        );
        // No flush: the veto waited for the warning queued before it.
        let evs = events(&d);
        assert_eq!(evs.len(), 2 * (i + 1), "{evs:?}");
        assert_eq!(evs[2 * i], (Level::Warn, "queued.warn".to_string()));
        assert_eq!(evs[2 * i + 1], (Level::Veto, "sync.veto".to_string()));
    }
    drop(g);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn many_queued_records_all_come_before_the_veto() {
    let d = dir("many");
    let g = GuardBuilder::new("qorder")
        .profile(Profile::Desktop)
        .log(LogConfig::dir(&d))
        .overrides_from_env(false)
        .start_detached();
    if g.is_noop() {
        return;
    }
    for i in 0..600 {
        g.note("queued.info", format!("Queued note {i}."));
    }
    g.log(Category::APP, Level::Veto, "sync.veto", "Written at once.");
    let evs = events(&d);
    assert_eq!(evs.len(), 601, "nothing dropped, nothing missing");
    assert!(evs[..600].iter().all(|(_, ev)| ev == "queued.info"));
    assert_eq!(evs[600].1, "sync.veto");
    drop(g);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_breaker_trip_logs_the_error_before_the_switch_off() {
    let d = dir("breaker");
    let g = GuardBuilder::new("qorder")
        .profile(Profile::Desktop)
        .log(LogConfig::dir(&d))
        .overrides_from_env(false)
        .start_detached();
    if g.is_noop() {
        return;
    }
    let f = g
        .feature("sync.cloud", "Copies files to the cloud")
        .breaker(Breaker::off_for_session().trips_after(3, std::time::Duration::from_secs(60)))
        .register();
    for _ in 0..3 {
        let _ = f.try_run(|| Err::<(), _>(std::io::Error::other("the server did not answer")));
    }
    assert!(!f.is_enabled());
    // No flush: the VETO is written at once and comes after the WARN that was queued first.
    let evs = events(&d);
    let warn = evs.iter().position(|(l, _)| *l == Level::Warn).unwrap();
    let veto = evs.iter().position(|(l, _)| *l == Level::Veto).unwrap();
    assert!(warn < veto, "{evs:?}");
    drop(g);
    let _ = std::fs::remove_dir_all(&d);
}
