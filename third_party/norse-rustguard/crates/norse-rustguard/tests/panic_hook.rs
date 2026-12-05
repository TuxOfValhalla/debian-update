//! The panic hook of the process default guard. Runs in its own test binary (its own process), because
//! a panic hook is process-wide.

use norse_rustguard::{Guard, GuardBuilder, Level, LogConfig, recorder};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn the_hook_writes_one_record_per_panic_and_calls_the_previous_hook() {
    let dir = std::env::temp_dir().join(format!("norse-rustguard-hook-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let calls = Arc::new(AtomicUsize::new(0));
    let c2 = Arc::clone(&calls);
    std::panic::set_hook(Box::new(move |_| {
        c2.fetch_add(1, Ordering::SeqCst);
    }));

    let g = GuardBuilder::new("hooktest")
        .log(LogConfig::dir(&dir))
        .overrides_from_env(false)
        .start();
    assert!(g.is_process_default());
    assert!(!Guard::current().is_noop());
    assert!(g.describe().to_string().contains("panic hook installed"));

    // A panic outside any feature, on a named thread.
    let r = std::thread::Builder::new()
        .name("worker".into())
        .spawn(|| panic!("worker failed reading /home/exampleuser/notes.txt"))
        .unwrap()
        .join();
    assert!(r.is_err());
    // A panic inside a feature.
    let f = g.feature("thumbs", "Makes thumbnails").register();
    assert!(f.run(|| panic!("bad image")).is_err());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the previous hook still runs"
    );

    // Important records are on disk without a flush.
    let recs = recorder::read_records(dir.join("rustguard.log")).unwrap();
    let panics: Vec<_> = recs.iter().filter(|r| r.ev == "panic").collect();
    assert_eq!(panics.len(), 2, "{recs:?}");
    assert!(
        panics
            .iter()
            .all(|r| r.lvl == Level::Error && r.cat.as_str() == "PANIC")
    );
    let worker = panics.iter().find(|r| r.feat.is_none()).unwrap();
    let d = worker.d.as_ref().unwrap();
    assert_eq!(d.get("thread").and_then(|t| t.as_str()), Some("worker"));
    assert_eq!(
        d.get("message").and_then(|t| t.as_str()),
        Some("worker failed reading ~/notes.txt")
    );
    let loc = d.get("location").and_then(|t| t.as_str()).unwrap();
    assert!(
        loc.starts_with("crates/norse-rustguard/tests/panic_hook.rs:")
            || loc.starts_with("tests/panic_hook.rs:"),
        "{loc}"
    );
    let in_feature = panics
        .iter()
        .find(|r| r.feat.as_deref() == Some("thumbs"))
        .unwrap();
    assert_eq!(
        in_feature.msg,
        "\"thumbs\" hit an internal error (a panic)."
    );
    assert!(
        recs.iter()
            .any(|r| r.ev == "feature.off" && r.feat.as_deref() == Some("thumbs"))
    );

    // A second guard cannot take over the process default or the hook, and says so.
    let second = GuardBuilder::new("hooktest")
        .log(LogConfig::off())
        .overrides_from_env(false)
        .start();
    assert!(!second.is_process_default());
    assert!(second.doctor().iter().any(|f| {
        f.sentence
            .starts_with("Another guard is already the process default")
    }));

    drop(g);
    let _ = std::panic::take_hook();
    let _ = std::fs::remove_dir_all(&dir);
}
