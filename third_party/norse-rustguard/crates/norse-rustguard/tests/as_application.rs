//! `GuardBuilder::as_application`: the program's engine lives in a library and starts the guard from
//! there. Integration tests have no binary name, so `builder!()` here behaves as in a library. Runs in
//! its own test binary (its own process), because it claims the process default.

use norse_rustguard::{Guard, LogConfig};

fn temp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "norse-rustguard-asapp-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn as_application_makes_a_library_guard_the_process_default() {
    if std::env::var_os("RUSTGUARD").is_some_and(|v| v == "off") {
        return; // RUSTGUARD=off in the environment running the tests
    }
    // Without the call: unchanged, detached with a finding that names the way out.
    let lib_dir = temp("lib");
    let plain = norse_rustguard::builder!()
        .log(LogConfig::dir(&lib_dir))
        .start();
    assert!(!plain.is_process_default());
    let finding = plain
        .doctor()
        .into_iter()
        .find(|f| f.sentence.starts_with("init!() was called from a library"))
        .expect("the library finding");
    assert!(finding.fix.unwrap().contains("as_application()"));
    assert!(!plain.describe().mode.contains("as_application"));
    assert!(Guard::current().is_noop());

    // With the call: the process default with the panic hook, visible in describe().
    let dir = temp("app");
    let g = norse_rustguard::builder!()
        .as_application()
        .log(LogConfig::dir(&dir))
        .start();
    assert!(g.is_process_default());
    assert!(Guard::current().is_process_default());
    let d = g.describe();
    assert_eq!(d.app, "norse-rustguard");
    assert_eq!(d.version, env!("CARGO_PKG_VERSION"));
    assert!(d.mode.starts_with("process default, panic hook installed"));
    assert!(d.mode.contains("as_application()"));
    assert!(
        !g.doctor()
            .iter()
            .any(|f| f.sentence.contains("called from a library"))
    );

    // Only one default per process: a second application guard stays detached and says so.
    let second = norse_rustguard::builder!()
        .as_application()
        .log(LogConfig::off())
        .start();
    assert!(!second.is_process_default());
    assert!(second.doctor().iter().any(|f| {
        f.sentence
            .starts_with("Another guard is already the process default")
    }));
    drop((plain, g, second));
    let _ = std::fs::remove_dir_all(&lib_dir);
    let _ = std::fs::remove_dir_all(&dir);
}
