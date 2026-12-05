//! A bug report: plain text without personal details, saved next to the log.
//!
//! The program decides when to save one (a menu item "Save a bug report", a `--report` option, after
//! a crash) and shows the user the one sentence below. Nothing is sent anywhere.

use std::time::Duration;

fn main() {
    let guard = norse_rustguard::init!();
    let capture = guard
        .feature(
            "capture.direct",
            "Takes screenshots directly from the screen",
        )
        .register();
    let _ = capture.run(|| panic!("the display server went away"));
    guard.warn("save.slow", "Saving took 4 seconds.");

    match guard.report().recent(Duration::from_secs(3600)).save() {
        Ok(path) => println!(
            "A report was saved to {}; attach it to your issue.",
            path.display()
        ),
        Err(e) => eprintln!("The report could not be saved ({e})."),
    }
}
