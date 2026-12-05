//! `Profile::Helper` in a real process: no thread is started, a start with nothing to report writes
//! nothing and takes well under a millisecond, and helpers share the main program's log without
//! broken lines. One test (with child processes), so no other test in this binary starts threads
//! while the thread count is read.

use norse_rustguard::{GuardBuilder, LogConfig, Profile, recorder};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const TEST: &str = "a_helper_starts_no_threads_is_quick_and_shares_the_log";
const CHILD: &str = "NORSE_RUSTGUARD_HELPER_CHILD";
const APP: &str = "helpershare";
const PER_PROCESS: usize = 300;

fn threads() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Threads:"))
        .and_then(|v| v.trim().parse().ok())
}

fn helper(dir: &Path) -> GuardBuilder {
    GuardBuilder::new(APP)
        .profile(Profile::Helper)
        .log(LogConfig::dir(dir))
        .overrides_from_env(false)
}

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "norse-rustguard-helper-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn write_many(g: &norse_rustguard::Guard, who: &str) {
    for i in 0..PER_PROCESS {
        g.note(
            "helper.line",
            format!("{who} line {i} {}", "x".repeat(i % 97)),
        );
    }
}

#[test]
fn a_helper_starts_no_threads_is_quick_and_shares_the_log() {
    if let Some(dir) = std::env::var_os(CHILD) {
        let g = helper(Path::new(&dir)).start_detached();
        write_many(&g, "helper");
        return;
    }

    // 1. No thread: start, a feature, a record of every routing, a tick.
    let dir = temp("threads");
    let before = threads();
    let g = helper(&dir).start_detached();
    let f = g.feature("capture", "Captures the screen").register();
    let _ = f.run(|| 1);
    g.note("helper.info", "Queued level, written at once.");
    g.warn("helper.warn", "Queued level, written at once.");
    g.tick_now();
    let n = recorder::read_records(dir.join(recorder::LOG_FILE))
        .unwrap()
        .len();
    assert_eq!(n, 2, "both records are on disk without flush");
    assert_eq!(threads(), before, "the helper started a thread");
    drop(g);
    // The measurement can see a thread: another profile starts its writer thread for the same note.
    let other = GuardBuilder::new(APP)
        .log(LogConfig::dir(&dir))
        .overrides_from_env(false)
        .start_detached();
    other.note("cli.info", "Goes to the writer thread.");
    if let (Some(b), Some(a)) = (before, threads()) {
        assert_eq!(a, b + 1, "the control guard's writer thread is counted");
    }
    drop(other);
    let _ = std::fs::remove_dir_all(&dir);

    // 2. Nothing to report: nothing is written or created, and it is quick (best of 20).
    let dir = temp("quiet");
    let mut best = Duration::MAX;
    for _ in 0..20 {
        let t = Instant::now();
        let g = helper(&dir).start_detached();
        let f = g.feature("capture", "Captures the screen").register();
        let _ = f.run(|| 1);
        drop(g);
        best = best.min(t.elapsed());
    }
    assert!(!dir.exists(), "nothing was created");
    assert!(
        best < Duration::from_millis(1),
        "start + feature + exit took {best:?}"
    );

    // 3. Two helpers and the main program write one log at the same time: no broken lines.
    let dir = temp("share");
    let exe = std::env::current_exe().unwrap();
    let children: Vec<_> = (0..2)
        .map(|_| {
            Command::new(&exe)
                .args(["--exact", TEST, "--test-threads=1"])
                .env(CHILD, &dir)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    let main = GuardBuilder::new(APP)
        .profile(Profile::Desktop)
        .log(LogConfig::dir(&dir))
        .overrides_from_env(false)
        .start_detached();
    write_many(&main, "main");
    main.flush();
    for mut c in children {
        assert!(c.wait().unwrap().success());
    }
    let text = std::fs::read_to_string(dir.join(recorder::LOG_FILE)).unwrap();
    let mut pids: Vec<u32> = Vec::new();
    let mut lines = 0;
    for line in text.lines() {
        let r = recorder::parse_line(line).unwrap_or_else(|| panic!("broken line: {line}"));
        lines += 1;
        if let Some(p) = r.pid
            && !pids.contains(&p)
        {
            pids.push(p);
        }
    }
    assert_eq!(lines, 3 * PER_PROCESS);
    assert_eq!(pids.len(), 3, "the pid tells the processes apart");
    drop(main);
    let _ = std::fs::remove_dir_all(&dir);
}
