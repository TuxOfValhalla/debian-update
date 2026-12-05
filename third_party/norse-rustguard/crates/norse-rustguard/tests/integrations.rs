//! The `tracing` layer and the `log` bridge against the process default guard, end to end: installed
//! as the program's global subscriber and logger before the guard starts, warnings of "other crates"
//! end up in the log file. Runs in its own test binary (its own process), because it starts the
//! process default and installs global loggers. Only with the features: `--features tracing,log`.
#![cfg(all(feature = "tracing", feature = "log"))]

use norse_rustguard::{Category, GuardBuilder, Level, LogConfig, recorder};
use tracing_subscriber::layer::SubscriberExt;

#[test]
fn library_warnings_reach_the_log_of_the_process_default() {
    let dir = std::env::temp_dir().join(format!("norse-rustguard-integr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    // Installed first, as a program does in main(); the guard does not exist yet.
    let subscriber = tracing_subscriber::registry().with(norse_rustguard::tracing::layer());
    tracing::subscriber::set_global_default(subscriber).unwrap();
    log::set_boxed_logger(Box::new(norse_rustguard::log::tee_only())).unwrap();
    tracing::warn!(target: "early_lib", "a warning before the guard started");

    let g = GuardBuilder::new("integr")
        .log(LogConfig::dir(&dir))
        .overrides_from_env(false)
        .start();
    if g.is_noop() {
        return;
    }
    // log's max level is still OFF: doctor() says so, and nothing would arrive.
    assert!(
        g.doctor()
            .iter()
            .any(|f| f.sentence.contains("log::max_level()")),
        "{:?}",
        g.doctor()
    );
    log::set_max_level(log::LevelFilter::Warn);
    assert!(
        !g.doctor()
            .iter()
            .any(|f| f.sentence.contains("log::max_level()"))
    );

    tracing::info!(target: "some_lib", "not recorded");
    tracing::error!(target: "some_lib", code = 7, "the device went away");
    log::warn!(target: "log_lib", "disk almost full");
    log::info!(target: "log_lib", "not recorded either");
    let feature = g.feature("sound", "Plays a click").register();
    let _ = feature.run(|| panic!("no speaker"));
    g.flush();

    let recs = recorder::read_records(dir.join(recorder::LOG_FILE)).unwrap();
    let lib: Vec<(&str, Level, &str)> = recs
        .iter()
        .filter(|r| r.cat == Category::LIB)
        .map(|r| (r.scope.as_deref().unwrap_or(""), r.lvl, r.msg.as_str()))
        .collect();
    assert_eq!(
        lib,
        [
            (
                "early_lib",
                Level::Warn,
                "a warning before the guard started"
            ),
            ("some_lib", Level::Error, "the device went away"),
            ("log_lib", Level::Warn, "disk almost full"),
        ]
    );
    // The feature's own state change went out as a tracing event but did not come back as LIB.
    assert!(recs.iter().any(|r| r.ev == "feature.off"));
    let _ = std::fs::remove_dir_all(&dir);
}
