//! Records a library wrote through `Guard::current()` before the program started its guard are in the
//! log file before every record written after the start, also before important records (which are
//! written at once while ordinary ones wait in the queue). Runs in its own test binary (its own
//! process), because it starts the process default.

use norse_rustguard::{Category, Guard, GuardBuilder, Level, LogConfig, recorder};

#[test]
fn records_kept_before_the_start_come_first_in_the_file() {
    let dir = std::env::temp_dir().join(format!("norse-rustguard-order-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    // A library, before main() started the guard: an ordinary (queued) record and an important one.
    let lib = Guard::current();
    lib.warn("lib.early", "Kept before the start.");
    lib.log(Category::APP, Level::Error, "lib.early_error", "Also kept.");

    let g = GuardBuilder::new("order")
        .log(LogConfig::dir(&dir))
        .overrides_from_env(false)
        .start();
    assert!(g.is_process_default());
    // Important records are written at once, through the new guard and through the old handle.
    g.log(
        Category::APP,
        Level::Error,
        "app.error",
        "Written after the start.",
    );
    lib.log(
        Category::APP,
        Level::Veto,
        "lib.late",
        "Also after the start.",
    );

    // No flush: the kept records were written when the guard started, not queued.
    let recs = recorder::read_records(dir.join(recorder::LOG_FILE)).unwrap();
    let pos = |ev: &str| {
        recs.iter()
            .position(|r| r.ev == ev)
            .unwrap_or_else(|| panic!("{ev} is not in the file: {recs:?}"))
    };
    assert!(pos("lib.early") < pos("lib.early_error"), "kept order");
    assert!(pos("lib.early_error") < pos("app.error"));
    assert!(pos("app.error") < pos("lib.late"));
    drop(g);
    let _ = std::fs::remove_dir_all(&dir);
}
