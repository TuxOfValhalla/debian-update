//! `init!()` and `builder!()` called from outside a binary (integration tests have no binary name,
//! like a library): the guard is detached, installs no hook and says why.

use norse_rustguard::Guard;

#[test]
fn init_outside_a_binary_is_detached_and_says_so() {
    let g = norse_rustguard::init!();
    if g.is_noop() {
        return; // RUSTGUARD=off in the environment running the tests
    }
    assert!(!g.is_process_default());
    assert!(Guard::current().is_noop());
    assert!(
        g.doctor()
            .iter()
            .any(|f| f.sentence.starts_with("init!() was called from a library"))
    );
    let d = g.describe();
    assert_eq!(d.app, "norse-rustguard");
    assert_eq!(d.version, env!("CARGO_PKG_VERSION"));
}

#[test]
fn builder_fills_in_the_package() {
    let g = norse_rustguard::builder!()
        .log(norse_rustguard::LogConfig::off())
        .start_detached();
    let d = g.describe();
    assert_eq!(
        (d.app.as_str(), d.version.as_str()),
        ("norse-rustguard", env!("CARGO_PKG_VERSION"))
    );
}
