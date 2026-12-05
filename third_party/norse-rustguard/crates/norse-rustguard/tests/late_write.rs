//! Late binding of `write_now`: a library writes a record with structured fields through
//! `Guard::current()` before the program starts its guard; the start writes it synchronously. Runs in
//! its own test binary (its own process), because it starts the process default.

use norse_rustguard::json::Value;
use norse_rustguard::{Category, Guard, GuardBuilder, Level, LogConfig, Record, recorder};

#[test]
fn write_now_before_the_start_is_on_disk_when_the_guard_starts() {
    let dir =
        std::env::temp_dir().join(format!("norse-rustguard-latewrite-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let lib = Guard::current();
    assert!(lib.is_noop());
    lib.write_now(
        Record::new(
            Category::LIB,
            Level::Info,
            "lib.backend",
            "The library uses the portal.",
        )
        .with_feature("lib.capture")
        .with_data(Value::object().with("backend", "portal")),
    );
    lib.write(Record::new(
        Category::LIB,
        Level::Info,
        "lib.queued",
        "Queued.",
    ));

    let g = GuardBuilder::new("latewrite")
        .log(LogConfig::dir(&dir))
        .overrides_from_env(false)
        .start();
    if g.is_noop() {
        return;
    }
    // No flush: the write_now record was written synchronously when the guard started.
    let recs = recorder::read_records(dir.join("rustguard.log")).unwrap();
    let r = recs
        .iter()
        .find(|r| r.ev == "lib.backend")
        .expect("written at start");
    assert_eq!(r.feat.as_deref(), Some("lib.capture"));
    assert_eq!(
        r.d.as_ref()
            .and_then(|d| d.get("backend"))
            .and_then(Value::as_str),
        Some("portal")
    );
    assert_eq!(r.app.as_deref(), Some("latewrite"));

    // A stale handle forwards to the real guard after the start.
    lib.write_now(Record::new(
        Category::LIB,
        Level::Info,
        "lib.after",
        "After.",
    ));
    assert!(
        recorder::read_records(dir.join("rustguard.log"))
            .unwrap()
            .iter()
            .any(|r| r.ev == "lib.after")
    );
    g.flush();
    assert!(
        recorder::read_records(dir.join("rustguard.log"))
            .unwrap()
            .iter()
            .any(|r| r.ev == "lib.queued")
    );
    drop(g);
    let _ = std::fs::remove_dir_all(&dir);
}
