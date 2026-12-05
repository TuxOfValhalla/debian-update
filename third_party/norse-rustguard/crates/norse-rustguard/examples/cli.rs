//! The `--rustguard-*` options in a small program: three lines in `main`.
//!
//! ```sh
//! cargo run --example cli -- --rustguard-help
//! cargo run --example cli -- --rustguard-log --since 1h
//! cargo run --example cli -- --log --tail 5        # a short name of this program's own
//! cargo run --example cli -- --rustguard-report
//! ```

use norse_rustguard::cli::{self, Command};

fn main() {
    let guard = norse_rustguard::init!();
    // Register the features first, so --rustguard-features lists them.
    let sound = guard.feature("sound", "Plays a click").register();
    let args: Vec<String> = std::env::args().collect();
    // `--log` and `--report` are short names this program chose; `--rustguard-*` always work.
    let aliases = [("--log", Command::Log), ("--report", Command::Report)];
    if let Some(code) = cli::handle_aliased(&guard, &args, &aliases) {
        drop(guard); // writes queued records; std::process::exit skips destructors
        std::process::exit(code);
    }

    // The program itself: one feature that fails, so the log has something to show.
    let _ = sound.run(|| panic!("no speaker found"));
    guard.note("app.done", "The example ran; try --rustguard-log.");
    println!("Done. Run it again with --rustguard-log to see what was written.");
}
