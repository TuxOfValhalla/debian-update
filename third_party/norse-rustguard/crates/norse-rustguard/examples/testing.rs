//! Testing your own code with the test kit. Add it as a dev-dependency:
//! `norse-rustguard = { version = "0.1", features = ["testkit"] }`.
//!
//! A `FakeSystem` gives the guard a temporary folder, a manual clock, fake environment variables and
//! keeps every record in memory. No threads are started and nothing outside the folder is touched.

use norse_rustguard::testkit::FakeSystem;
use norse_rustguard::{Breaker, GuardBuilder, State};
use std::time::Duration;

fn main() {
    let fake = FakeSystem::new().env("RUSTGUARD", "preview=off");
    let guard = GuardBuilder::new("myapp").testkit(&fake).start_detached();
    let preview = guard.feature("preview", "Shows a preview card").register();
    let upload = guard
        .feature("upload", "Uploads the picture")
        .breaker(Breaker::retry_after(Duration::from_secs(30)))
        .register();

    assert_eq!(preview.state(), State::Off); // switched off by the RUSTGUARD setting
    let _ = upload.try_run(|| Err::<(), _>("network is down"));
    assert!(!upload.is_enabled());
    fake.advance(Duration::from_secs(30)); // the manual clock
    assert!(upload.is_enabled());

    for r in fake.records() {
        println!("{} {:<12} {}", r.lvl, r.ev, r.msg);
    }
}
