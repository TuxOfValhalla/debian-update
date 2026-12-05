//! Integration tests for the `debian-update-tray` binary.

use debian_update_core::testkit::TempDir;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_debian-update-tray");

#[test]
fn version_and_help_and_bad_option() {
    let ver = Command::new(BIN).arg("--version").output().expect("run");
    assert_eq!(ver.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&ver.stdout).starts_with("debian-update-tray "),
        "{:?}",
        ver.stdout
    );

    let help = Command::new(BIN).arg("--help").output().expect("run");
    assert_eq!(help.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("--self-test"));
    assert!(help_text.contains("--restart"));
    assert!(help_text.contains("--rustguard-"));

    let bad = Command::new(BIN).arg("--nope").output().expect("run");
    assert_eq!(bad.status.code(), Some(2));
    assert!(!bad.stderr.is_empty());
}

#[test]
fn rustguard_features_and_doctor_work_and_exit_cleanly() {
    let feats = Command::new(BIN)
        .arg("--rustguard-features")
        .output()
        .expect("run");
    assert!(feats.status.success(), "{feats:?}");

    let doc = Command::new(BIN)
        .arg("--rustguard-doctor")
        .output()
        .expect("run");
    assert!(doc.status.success(), "{doc:?}");
}

#[test]
fn quiet_exit_without_graphical_or_dbus_session() {
    let out = Command::new(BIN)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty());
}

#[test]
fn self_test_prints_report_with_status_file() {
    let d = TempDir::new("du-tray-selftest").expect("dir");
    let status = d.path().join("status.json");
    std::fs::write(
        &status,
        r#"{"apt_updates":["bash"],"last_check_ts":1795274407}"#,
    )
    .expect("w");

    let home = d.path().join("home");
    let cfg_dir = home.join(".config/debian-update");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir");
    std::fs::write(
        cfg_dir.join("config.json"),
        r#"{"tray_launch_mode":"both"}"#,
    )
    .expect("w");

    let out = Command::new(BIN)
        .args(["--self-test", "--status-file"])
        .arg(&status)
        .env("HOME", &home)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("run");
    // In a minimal container without a terminal emulator or debian-update-gui, exit code is 1;
    // on a host with a terminal, exit code is 0. Both are valid self-test runs without panics.
    assert!(matches!(out.status.code(), Some(0 | 1)), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Tray self-test (read-only)"), "{text}");
    assert!(text.contains("Icons: found:"), "{text}");
    assert!(text.contains("Status file: found: 1"), "{text}");
    assert!(text.contains("Launch mode: both"), "{text}");
    assert!(out.stderr.is_empty(), "stderr: {:?}", out.stderr);
}

#[test]
fn self_test_under_dbus_run_session_when_available() {
    let has_dbus = std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join("dbus-run-session").is_file()));
    if !has_dbus {
        eprintln!("SKIPPED: dbus-run-session is not installed");
        return;
    }
    let d = TempDir::new("du-tray-dbus").expect("dir");
    let status = d.path().join("status.json");
    std::fs::write(&status, r#"{"apt_updates":[],"last_check_ts":1795274407}"#).expect("w");
    let out = Command::new("dbus-run-session")
        .args(["--", BIN, "--self-test", "--status-file"])
        .arg(&status)
        .output()
        .expect("run");
    assert!(matches!(out.status.code(), Some(0 | 1)), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("Tray host (StatusNotifierWatcher):"),
        "{text}"
    );
    assert!(text.contains("Notification service:"), "{text}");
}
