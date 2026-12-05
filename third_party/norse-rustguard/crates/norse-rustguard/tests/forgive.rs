//! `journal::forgive` across processes: a child process sits inside native code and is killed. With
//! `forgive(app, pid)` before the kill, its feature starts switched on next time; without it, the
//! feature starts switched off (a crash, as before). The children find their state folder through
//! `XDG_STATE_HOME`, which points at a temporary folder.

use norse_rustguard::{GuardBuilder, State};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const APP: &str = "forgivetest";
const FEATURE: &str = "native.decoder";
const TEST: &str = "forgive_before_a_kill_keeps_the_feature_on_next_time";
const CHILD_NATIVE: &str = "NORSE_RUSTGUARD_FORGIVE_NATIVE";
const CHILD_FORGIVE: &str = "NORSE_RUSTGUARD_FORGIVE_PID";

fn child(xdg: &Path) -> Command {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args(["--exact", TEST, "--test-threads=1"])
        .env("XDG_STATE_HOME", xdg)
        .env_remove("RUSTGUARD")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}

/// Starts a child that enters native code and waits there; returns once its marker is on disk.
fn native_child(xdg: &Path) -> Child {
    let mut c = child(xdg).env(CHILD_NATIVE, "1").spawn().unwrap();
    let journal = xdg
        .join(APP)
        .join("journal")
        .join(format!("{}.journal", c.id()));
    let t = Instant::now();
    while !std::fs::read(&journal).is_ok_and(|d| d.first() == Some(&b'+')) {
        if t.elapsed() > Duration::from_secs(20) {
            let _ = c.kill();
            panic!("the child never entered native code");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    c
}

fn next_start_state(xdg: &Path) -> State {
    let g = GuardBuilder::new(APP)
        .state_dir(xdg.join(APP))
        .overrides_from_env(false)
        .start_detached();
    let s = g
        .feature(FEATURE, "Decodes images with a C library")
        .register()
        .state();
    drop(g);
    s
}

fn temp() -> PathBuf {
    let d = std::env::temp_dir().join(format!("norse-rustguard-forgive-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn forgive_before_a_kill_keeps_the_feature_on_next_time() {
    if std::env::var_os(CHILD_NATIVE).is_some() {
        // The instance that gets killed: default state folder ($XDG_STATE_HOME/<app>).
        let g = GuardBuilder::new(APP)
            .overrides_from_env(false)
            .start_detached();
        let f = g
            .feature(FEATURE, "Decodes images with a C library")
            .register();
        let _n = f.enter_native();
        std::thread::sleep(Duration::from_secs(60)); // killed long before
        std::process::exit(3);
    }
    if let Some(pid) = std::env::var_os(CHILD_FORGIVE) {
        // The `--kill` command: forgive through the public function, then exit with the count.
        let pid: u32 = pid.to_str().unwrap().parse().unwrap();
        let n = norse_rustguard::journal::forgive(APP, pid).unwrap();
        std::process::exit(10 + i32::try_from(n).unwrap());
    }

    let xdg = temp();

    // Control: killed without forgive, the feature starts switched off (as before M3.5).
    let mut c = native_child(&xdg);
    c.kill().unwrap();
    let _ = c.wait();
    assert_eq!(next_start_state(&xdg), State::Off);
    assert_eq!(
        next_start_state(&xdg),
        State::On,
        "and the run after tries again"
    );

    // forgive(app, pid) before the kill: the feature starts switched on.
    let mut c = native_child(&xdg);
    let status = child(&xdg)
        .env(CHILD_FORGIVE, c.id().to_string())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(11), "one marker forgiven");
    c.kill().unwrap();
    let _ = c.wait();
    assert_eq!(next_start_state(&xdg), State::On);
    let journal = xdg.join(APP).join("journal");
    assert_eq!(
        std::fs::read_dir(&journal).map(|d| d.count()).unwrap_or(0),
        0,
        "the forgiven journal file is cleaned up at the next start"
    );
    let _ = std::fs::remove_dir_all(&xdg);
}
