//! Late binding: a library takes `Guard::current()` before the program starts its guard. Its features,
//! records and facts are bound to the real guard when it starts. Runs in its own test binary (its own
//! process), because it starts the process default.

use norse_rustguard::{Breaker, Guard, GuardBuilder, LogConfig, Source, State, recorder};

#[test]
fn what_a_library_registered_before_the_start_is_bound_to_the_real_guard() {
    let dir = std::env::temp_dir().join(format!("norse-rustguard-late-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    // A library, before main() started the guard.
    let lib = Guard::current();
    assert!(lib.is_noop());
    let cache = lib
        .feature("lib.cache", "Keeps thumbnails")
        .breaker(Breaker::off_for_session())
        .register();
    assert!(cache.is_enabled());
    assert_eq!(cache.run(|| 5), Ok(5));
    lib.note("lib.ready", "The thumbnail library is ready.");
    lib.fact("lib.backend", "gpu", Source::App);

    // main() starts the guard.
    let g = GuardBuilder::new("latebind")
        .log(LogConfig::dir(&dir))
        .overrides_from_env(false)
        .start();
    assert!(g.is_process_default());
    assert_eq!(g.features().len(), 1, "the library's feature is bound");
    assert_eq!(g.features()[0].id().as_str(), "lib.cache");
    assert_eq!(
        g.get_fact("lib.backend").map(|f| f.value.into_owned()),
        Some("gpu".to_string())
    );

    // The old handle now works for real: a panic is caught and switches the feature off.
    let r = cache.run(|| -> u32 { panic!("bad thumbnail") });
    assert!(r.is_err());
    assert_eq!(cache.state(), State::Off);

    // The library's stale Guard handle registers and logs on the real guard from now on.
    let late = lib
        .feature("lib.late", "Registered after the start")
        .register();
    assert_eq!(g.features().len(), 2);
    assert!(late.guard().is_some_and(|x| x.is_process_default()));
    lib.note("lib.after", "Logged after the start.");
    g.flush();

    let recs = recorder::read_records(dir.join("rustguard.log")).unwrap();
    let ready = recs
        .iter()
        .find(|r| r.ev == "lib.ready")
        .expect("kept record");
    let off = recs.iter().find(|r| r.ev == "feature.off").expect("off");
    assert!(
        ready.ts_ms <= off.ts_ms,
        "the kept record has its own (earlier) time"
    );
    assert_eq!(off.feat.as_deref(), Some("lib.cache"));
    assert!(recs.iter().any(|r| r.ev == "lib.after"));
    drop(g);
    let _ = std::fs::remove_dir_all(&dir);
}
