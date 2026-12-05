//! Step 0: one line in `main`.
//!
//! Panics are logged, crashes in native code are remembered, and the log lives in
//! `$XDG_STATE_HOME/<package>/rustguard.log` (normally `~/.local/state/<package>/`). While all is well
//! nothing is written and no thread is started.

fn main() {
    let _guard = norse_rustguard::init!();
    println!("hello");
}
