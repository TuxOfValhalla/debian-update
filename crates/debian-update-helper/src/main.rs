//! `/usr/libexec/debian-update-helper` binary entry point.
//!
//! Scrubs the helper's own process environment at startup via a clean `exec` (preserving only the
//! minimal allowlist plus validated `PKEXEC_UID`), strictly validates arguments through
//! `debian_update_core::helper`, enforces closed execution gates via
//! `debian_update_core::helper_dispatch::dispatch_preview`, and emits structured JSONL events
//! without mutating the system while `HELPER_EXEC_OPEN == false`.

use debian_update_core::runner::SystemRunner;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

fn scrub_process_env_or_reexec(args: &[String]) -> Result<(), String> {
    if debian_update_helper::process_env_is_scrubbed(std::env::vars_os()) {
        return Ok(());
    }
    let clean_env = debian_update_helper::build_startup_process_env(std::env::vars_os());
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/proc/self/exe"));
    let err = Command::new(&exe)
        .args(args)
        .env_clear()
        .envs(clean_env)
        .exec();
    Err(format!(
        "failed to re-exec {} with scrubbed environment: {err}",
        exe.display()
    ))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(err) = scrub_process_env_or_reexec(&args) {
        let _ = writeln!(io::stderr(), "{}: {err}", debian_update_helper::BIN_NAME);
        return ExitCode::from(1);
    }

    let is_meta_or_dry = args
        .iter()
        .any(|a| matches!(a.as_str(), "--help" | "-h" | "--version" | "-V" | "--dry-run"));
    if !is_meta_or_dry {
        debian_update_helper::enable_live_stdout_streaming();
    }
    let result = debian_update_helper::run_with_runner(&args, &SystemRunner);

    if !result.stdout.is_empty() {
        if !debian_update_helper::live_stream_emitted_any() {
            let _ = io::stdout().write_all(result.stdout.as_bytes());
        } else if let Some(last) = result.stdout.lines().last() {
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "{last}");
            let _ = out.flush();
        }
    }
    if !result.stderr.is_empty() {
        let _ = io::stderr().write_all(result.stderr.as_bytes());
    }

    let code = u8::try_from(result.exit_code).unwrap_or(1);
    ExitCode::from(code)
}
