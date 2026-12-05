//! The real binary, run against a temporary root. The commands run on the build system (in the sid
//! container: the real apt-get and apt-mark; flatpak and snap are not installed), and the file reads
//! go to the temporary root. The file must be written 0644 in a 0755 folder, be valid v2, keep the
//! 1.0 keys, and the binary must print nothing.

use debian_update_core::testkit::TempDir;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_debian-update-check");

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).expect("meta").permissions().mode() & 0o7777
}

fn run(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(BIN)
        .args(args)
        .env_remove("CACHE_DIRECTORY")
        .output()
        .expect("run")
}

fn quiet_success(out: &Output) {
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(
        out.stdout.is_empty(),
        "stdout: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.stderr.is_empty(),
        "stderr: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn writes_a_v2_status_file_under_the_root_and_prints_nothing() {
    let root = TempDir::new("check-bin").expect("dir");
    let out = run(&["--root".as_ref(), root.path().as_os_str()]);
    quiet_success(&out);

    let dir = root.path().join("var/cache/debian-update");
    let status = dir.join("status.json");
    assert_eq!(mode(&status), 0o644);
    assert_eq!(mode(&dir), 0o755);

    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&status).expect("read")).expect("json");
    assert_eq!(v["schema_version"], 2);
    for key in [
        "apt_updates",
        "flatpak_updates",
        "snap_updates",
        "snap_installed",
        "reboot_required",
        "nvidia_driver_version",
        "secure_boot",
        "last_check",
        "last_check_ts",
    ] {
        assert!(v.get(key).is_some(), "1.0 key {key} missing");
    }
    for part in [
        "apt",
        "apt_refresh",
        "held",
        "dpkg",
        "flatpak",
        "snap",
        "reboot",
        "secureboot",
        "nvidia",
    ] {
        assert!(
            v["checks"][part]["state"].is_string(),
            "checks.{part} missing"
        );
    }
    assert_eq!(v["checks"]["apt_refresh"]["state"], "skipped");
    // Nothing else was written under the root.
    let names: Vec<_> = std::fs::read_dir(&dir)
        .expect("ls")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let mut names = names;
    names.sort();
    assert_eq!(names, [".lock", "status.json"]);
}

#[test]
fn a_1_0_folder_and_file_are_tightened() {
    let root = TempDir::new("check-bin").expect("dir");
    let dir = root.path().join("var/cache/debian-update");
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).expect("chmod");
    let status = dir.join("status.json");
    std::fs::write(&status, "{}").expect("w");
    std::fs::set_permissions(&status, std::fs::Permissions::from_mode(0o666)).expect("chmod");

    quiet_success(&run(&["--root".as_ref(), root.path().as_os_str()]));
    assert_eq!(mode(&dir), 0o755);
    assert_eq!(mode(&status), 0o644);
}

#[test]
fn version_and_bad_options() {
    let out = run(&["--version".as_ref()]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("debian-update-check "));
    let out = run(&["--nope".as_ref()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
}

#[test]
fn an_unwritable_place_is_exit_1() {
    let root = TempDir::new("check-bin").expect("dir");
    let blocker = root.path().join("file");
    std::fs::write(&blocker, "").expect("w");
    let target = blocker.join("status.json");
    let out = run(&["--status-file".as_ref(), target.as_os_str()]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty());
}
