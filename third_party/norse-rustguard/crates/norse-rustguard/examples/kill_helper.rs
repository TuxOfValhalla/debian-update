//! Ending another instance of the program on purpose (a `--kill` option), without its features
//! starting switched off next time.
//!
//! A process that is ended while it is inside native code looks like a crash to the crash journal,
//! so the feature would start switched off at the next start. Forgive the process first, then send
//! the signal. RustGuard never sends signals itself (that needs `unsafe` code or an outside program);
//! this example uses the system's `kill` command.
//!
//! The example plays three roles: this program, the other instance (`--serve`), and the next start
//! (`--check`).

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::Duration;

const FEATURE: &str = "decoder";
const EXPLAIN: &str = "Decodes pictures with a C library";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--serve") {
        // The other instance: it is inside native code (a marker on disk) when it is ended.
        let guard = norse_rustguard::init!();
        let decoder = guard.feature(FEATURE, EXPLAIN).register();
        let _native = decoder.enter_native();
        println!("ready");
        std::thread::sleep(Duration::from_secs(30)); // ended long before this
        return;
    }
    if args.iter().any(|a| a == "--check") {
        // The next start of the program.
        let guard = norse_rustguard::init!();
        let decoder = guard.feature(FEATURE, EXPLAIN).register();
        println!("{}", if decoder.is_enabled() { "on" } else { "off" });
        return;
    }

    let guard = norse_rustguard::init!();
    let exe = std::env::current_exe().expect("own path");
    let mut other = Command::new(&exe)
        .arg("--serve")
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the other instance");
    let mut ready = String::new();
    BufReader::new(other.stdout.take().expect("its output"))
        .read_line(&mut ready)
        .expect("the other instance starts");
    let pid = other.id(); // in a real program: from a pid file or a lock file

    // --kill: forgive first, then send the signal.
    let cleared = guard.forgive_pid(pid).unwrap_or(0);
    let sent = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .is_ok_and(|s| s.success());
    if !sent {
        let _ = other.kill(); // no `kill` command here: end our own child directly
    }
    let _ = other.wait();
    println!("Ended the other instance (process {pid}); crash markers cleared first: {cleared}.");

    let next = Command::new(&exe)
        .arg("--check")
        .output()
        .expect("start again");
    println!(
        "At the next start \"{FEATURE}\" is {}.",
        String::from_utf8_lossy(&next.stdout).trim()
    );
}
