//! `debian-update-check`: the root background checker (systemd oneshot, replaces 1.0's
//! `lib/check_backend.sh`).
//!
//! Writes `status.json` (schema v2, every 1.0 key kept) atomically with mode 0644 in a 0755 folder,
//! and prints nothing on success. Reports only: it never installs, upgrades or refreshes anything
//! (the apt list refresh is behind `check::APT_UPDATE_OPEN`, closed). Every part runs in its own
//! NorseRustGuard feature (`debian_update_core::check`).
//!
//! ```text
//! debian-update-check [--status-file <path>] [--root <dir>]
//! debian-update-check --version | --rustguard-<option>
//! ```
//!
//! The status folder is systemd's `CACHE_DIRECTORY` (`CacheDirectory=debian-update`), else
//! `/var/cache/debian-update`, the path 1.0 used, so 1.0's tray keeps reading it. A folder 1.0 left
//! at 1777 is set to 0755.
//!
//! `--root` and `--status-file` are for tests and development only. `--root` moves the file reads
//! (`/proc/locks`, `/var/lib/dpkg`, `/var/lib/apt/lists`, `/run/reboot-required`, `/sys`) and the
//! status folder under another folder; the commands (`apt-get -s`, `apt-mark`, `flatpak`, `snap`)
//! still run on this system. `--status-file` writes exactly there and leaves its folder's mode alone
//! (it only creates a missing one, 0755).
//!
//! Exit codes: 0 when the file was written, and also when another run holds the lock (that run
//! writes a fresh file); 1 when the folder, the lock or the file could not be made; 2 for a bad
//! option. A part that fails is not an exit code: it is `checks.<part>.state` in the file.

use debian_update_core::apt;
use debian_update_core::check::{self, Context};
use debian_update_core::guard::{self, Role};
use debian_update_core::runner::{Budgeted, SystemRunner};
use debian_update_core::statusfile;
use debian_update_core::sysroot::SysRoot;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The status folder when systemd does not say. The same as 1.0.
const DEFAULT_DIR: &str = "/var/cache/debian-update";

/// The whole run (lock wait included) must end inside the unit's `TimeoutStartSec=10min` (D9).
const BUDGET: Duration = Duration::from_secs(9 * 60);

/// How long to wait for another run (timer against a run the CLI asked for).
const LOCK_WAIT: Duration = Duration::from_secs(120);

const NAME: &str = "debian-update-check";

#[derive(Default)]
struct Args {
    status_file: Option<PathBuf>,
    root: Option<PathBuf>,
    no_refresh: bool,
    version: bool,
}

fn parse(args: &[String]) -> Result<Args, String> {
    let mut a = Args::default();
    let mut it = args.iter().skip(1);
    while let Some(x) = it.next() {
        match x.as_str() {
            "--version" => a.version = true,
            "--no-refresh" => a.no_refresh = true,
            "--status-file" => {
                a.status_file = Some(it.next().ok_or("--status-file needs a path")?.into())
            }
            "--root" => a.root = Some(it.next().ok_or("--root needs a folder")?.into()),
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(a)
}

/// Resolves the default cache directory for `status.json` (and persistent user APT lists):
/// - With `--root`, uses `<root>/var/cache/debian-update` (deterministic fixture/test path).
/// - Under `systemd --user` or `systemd`, honors `CACHE_DIRECTORY`.
/// - When running unprivileged (normal desktop user), uses `$XDG_CACHE_HOME/debian-update`
///   (fallback `$HOME/.cache/debian-update`) so zero root privileges are needed.
/// - When running as root without `CACHE_DIRECTORY`, falls back to `/var/cache/debian-update`.
fn resolve_default_dir(root: &SysRoot, explicit_root: bool, running_as_root: bool) -> PathBuf {
    if explicit_root {
        return root.path(DEFAULT_DIR);
    }
    if let Some(dir) = std::env::var("CACHE_DIRECTORY")
        .ok()
        .and_then(|v| v.split(':').next().map(str::to_owned))
        .filter(|d| d.starts_with('/'))
        .map(PathBuf::from)
    {
        return dir;
    }
    if !running_as_root
        && let Some(user_dir) = apt::user_cache_root()
    {
        return user_dir;
    }
    root.path(DEFAULT_DIR)
}

/// The effective user is root (`/proc/self` belongs to the effective user).
fn is_root() -> bool {
    std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

fn fail(g: guard::Guard, what: &str, path: &Path, e: std::io::Error) -> ! {
    eprintln!("{NAME}: {what} {}: {e}", path.display());
    guard::exit(g, 1)
}

fn main() {
    let g = guard::start(Role::Check);
    let argv: Vec<String> = std::env::args().collect();
    if let Some(code) = guard::handle_cli(&g, &argv) {
        guard::exit(g, code);
    }
    let args = match parse(&argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{NAME}: {e}");
            guard::exit(g, 2);
        }
    };
    if args.version {
        println!("{NAME} {}", debian_update_core::VERSION);
        guard::exit(g, 0);
    }
    // The budget starts before the lock wait, so both stay inside the unit's time-out.
    let runner = Budgeted::new(SystemRunner, BUDGET);
    let explicit_root = args.root.is_some();
    let running_as_root = is_root();
    let root = args.root.map(SysRoot::at).unwrap_or_else(SysRoot::real);

    let (path, dir) = match &args.status_file {
        Some(p) => {
            let dir = p
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            if !dir.is_dir()
                && let Err(e) = std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(statusfile::DIR_MODE)
                    .create(&dir)
            {
                fail(g, "cannot create", &dir, e);
            }
            (p.clone(), dir)
        }
        None => {
            let dir = resolve_default_dir(&root, explicit_root, running_as_root);
            if let Err(e) = statusfile::secure_dir(&dir) {
                fail(g, "cannot prepare", &dir, e);
            }
            (dir.join("status.json"), dir)
        }
    };

    let _lock = match statusfile::lock(&dir, LOCK_WAIT) {
        Ok(Some(l)) => l,
        // Another run is busy and will write a fresh file: nothing is wrong.
        Ok(None) => guard::exit(g, 0),
        Err(e) => fail(g, "cannot lock", &dir, e),
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // In production unprivileged user mode, keep a persistent per-user APT list cache alongside
    // `status.json` so `apt-get update` + `apt-get -s` run completely without root while never
    // losing available updates across reboots and always comparing against live `/var/lib/dpkg/status`.
    let user_apt_cache = (!explicit_root && !running_as_root && !args.no_refresh)
        .then(|| apt::AptListCache::for_cache_root(&dir));
    let status = check::run(
        &g,
        &Context {
            root: &root,
            runner: &runner,
            now,
            refresh_lists: check::APT_UPDATE_OPEN && running_as_root && !args.no_refresh,
            user_apt_cache,
        },
    );
    if let Err(e) = statusfile::write_atomic(&path, status.to_json().as_bytes()) {
        fail(g, "cannot write", &path, e);
    }
    guard::exit(g, 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(v: &[&str]) -> Vec<String> {
        std::iter::once(NAME)
            .chain(v.iter().copied())
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn options() {
        let a = parse(&argv(&["--root", "/r", "--status-file", "/s.json"])).expect("ok");
        assert_eq!(a.root, Some(PathBuf::from("/r")));
        assert_eq!(a.status_file, Some(PathBuf::from("/s.json")));
        assert!(parse(&argv(&["--root"])).is_err());
        assert!(parse(&argv(&["--nope"])).is_err());
        assert!(parse(&argv(&["--version"])).expect("ok").version);
    }
}
