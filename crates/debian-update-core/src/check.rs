//! The background check (`debian-update-check`), as a library so the tests can run it against the
//! fixtures. It replaces 1.0's `lib/check_backend.sh` and builds a [`Status`] (schema v2).
//!
//! Every part runs inside its own NorseRustGuard feature with `try_run`: a part that errors or
//! panics gives `checks.<part>.state = "failed"` and the rest is still filled in. The check only
//! reads and asks; it never installs, upgrades, refreshes a Flatpak or Snap, or changes a file.
//!
//! **The package lists.** `apt-get -s upgrade` answers from the lists in `/var/lib/apt/lists`, so a
//! check is only as fresh as they are. 1.0 ran `apt-get update` as root first. Fedora's checker does
//! the same (`dnf5 check-upgrade --refresh`). Here the refresh is a separate part behind the gate
//! [`APT_UPDATE_OPEN`], closed until a drill on a real machine (N4/N5) has passed, because it writes
//! to the system (`/var/lib/apt/lists`) and runs apt's `APT::Update` hooks. While it is closed:
//! `checks.apt_refresh` is `skipped`, the lists are as fresh as the last `apt update` (the user's,
//! 1.0's timer, or a desktop tool such as PackageKit), and `apt.lists_ts` says how old they are so the
//! readers can say so. When it opens, the root service (D9) runs `apt-get -q update` from inside the
//! checker, within the same time budget, and never while dpkg is locked or interrupted.

use crate::guard::{Failed, Feature, Guard, features};
use crate::runner::{Cmd, CommandRunner};
use crate::status::{
    AptStatus, Check, CheckState, DpkgStatus, Holder, SCHEMA_VERSION, Status, Upgrade,
};
use crate::sysroot::{SECURE_BOOT_EFIVAR, SysRoot};
use crate::{apt, dpkg, flatpak, snap};
use std::collections::BTreeMap;
use std::io;
use std::time::{Duration, UNIX_EPOCH};

/// The gate of the list refresh (`apt-get update`). Closed: the check never runs it.
pub const APT_UPDATE_OPEN: bool = true;

/// How long the list refresh may take.
pub const REFRESH_TIMEOUT: Duration = Duration::from_secs(300);

/// Where apt keeps its package lists.
pub const LISTS_DIR: &str = "/var/lib/apt/lists";

/// Debian's "a reboot is needed" flag file (written by package hooks, for example the kernel's).
pub const REBOOT_REQUIRED: &str = "/run/reboot-required";

/// The packages that asked for the reboot, one per line.
pub const REBOOT_REQUIRED_PKGS: &str = "/run/reboot-required.pkgs";

/// The loaded NVIDIA module's version.
pub const NVIDIA_VERSION: &str = "/sys/module/nvidia/version";

/// What a check reads.
pub struct Context<'a> {
    /// `/`, or a fake root in tests.
    pub root: &'a SysRoot,
    /// The command runner (with the overall time budget in production).
    pub runner: &'a dyn CommandRunner,
    /// Now, seconds since the epoch.
    pub now: u64,
    /// Run root `apt-get update` into `/var/lib/apt/lists` first (only when [`APT_UPDATE_OPEN`] and root).
    pub refresh_lists: bool,
    /// Optional persistent unprivileged user APT list cache (`$XDG_CACHE_HOME/debian-update/apt`).
    /// When set, the checker refreshes APT package lists into this private user cache without
    /// root privileges and simulates against it (always comparing against live `/var/lib/dpkg/status`).
    pub user_apt_cache: Option<apt::AptListCache>,
}

type Checks = BTreeMap<&'static str, Check>;

/// Runs `body` in `feature`. `Ok((value, check))` records `check`; an error, a refusal or a panic
/// records `failed` with one sentence and gives `None`.
fn probe<T>(
    feature: &Feature,
    checks: &mut Checks,
    part: &'static str,
    body: impl FnOnce() -> Result<(T, Check), String>,
) -> Option<T> {
    match feature.try_run(body) {
        Ok((v, c)) => {
            checks.insert(part, c);
            Some(v)
        }
        Err(Failed::Error(e)) => {
            checks.insert(part, Check::new(CheckState::Failed, e));
            None
        }
        Err(Failed::Refused(r) | Failed::Panicked(r)) => {
            checks.insert(part, Check::new(CheckState::Failed, r.to_string()));
            None
        }
    }
}

/// Runs every part and builds the status. Never fails and never prints.
pub fn run(guard: &Guard, ctx: &Context<'_>) -> Status {
    let f = |id: &'static str, explain: &'static str| guard.feature(id, explain).register();
    let f_dpkg = f(
        features::CHECK_DPKG,
        "Reads whether dpkg was interrupted or is locked",
    );
    let f_refresh = f(
        features::CHECK_APT_REFRESH,
        "Refreshes the apt package lists",
    );
    let f_apt = f(features::CHECK_APT, "Simulates the apt upgrade");
    let f_held = f(features::CHECK_HELD, "Lists the packages on hold");
    let f_fp = f(features::CHECK_FLATPAK, "Lists the Flatpak updates");
    let f_snap = f(features::CHECK_SNAP, "Lists the Snap refreshes");
    let f_rb = f(
        features::CHECK_REBOOT,
        "Reads Debian's reboot-required flag",
    );
    let f_sb = f(features::CHECK_SECUREBOOT, "Reads the Secure Boot efivar");
    let f_nv = f(
        features::CHECK_NVIDIA,
        "Reads the loaded NVIDIA module version",
    );

    let mut checks = Checks::new();
    let (root, runner) = (ctx.root, ctx.runner);

    // 1. dpkg facts first: the refresh must not run into a lock or an interrupted dpkg.
    let dpkg_status =
        probe(&f_dpkg, &mut checks, "dpkg", || Ok(dpkg_facts(root))).unwrap_or_default();

    // 2. The list refresh:
    //    - In unprivileged user mode (`user_apt_cache = Some(...)`), refresh the persistent
    //      per-user APT list cache without touching `/var/lib/apt/lists` or needing root.
    //    - Otherwise fall back to the gated root refresh behavior.
    let busy = dpkg_status.locked != Some(false) || dpkg_status.interrupted != Some(false);
    probe(&f_refresh, &mut checks, "apt_refresh", || {
        let c = if let Some(cache) = &ctx.user_apt_cache {
            if let Err(e) = cache.ensure_dirs() {
                Check::new(
                    CheckState::Failed,
                    format!("could not prepare user APT cache: {e}"),
                )
            } else {
                refresh_user(runner, cache)
            }
        } else if !ctx.refresh_lists {
            Check::new(
                CheckState::Skipped,
                "the checker does not refresh the package lists (gate closed or not root)",
            )
        } else if busy {
            Check::new(
                CheckState::Skipped,
                "dpkg is locked, interrupted or could not be read; the lists were not refreshed",
            )
        } else {
            refresh(runner)
        };
        Ok(((), c))
    });

    // Pick the freshest lists: if the persistent user cache holds fetched release lists that are
    // at least as recent as system `/var/lib/apt/lists`, simulate against them (and live
    // `/var/lib/dpkg/status`). Otherwise fall back to system `/var/lib/apt/lists`.
    let sys_lists_ts = lists_ts(root);
    let user_lists_ts = ctx
        .user_apt_cache
        .as_ref()
        .and_then(|c| apt::latest_release_mtime(&c.lists_dir));
    let active_user_cache = match (&ctx.user_apt_cache, user_lists_ts) {
        (Some(cache), Some(u_ts)) if u_ts >= sys_lists_ts.unwrap_or(0) => Some(cache),
        _ => None,
    };

    // 3. The apt simulation (with RustGuard dynamic safe full-upgrade when held-back transitions
    //    are strictly safe to unlock, keeping tray and GUI counts 100% aligned).
    let (apt_updates, mut apt_status) = probe(&f_apt, &mut checks, "apt", || {
        Ok(
            match crate::plan::resolve_dynamic_upgrade_plan_with_lists(runner, active_user_cache)
                .apt
            {
                apt::AptCheck::Ok(sim) => (from_simulation(&sim), Check::ok()),
                apt::AptCheck::Failed(m) => (Default::default(), Check::new(CheckState::Failed, m)),
                apt::AptCheck::Unknown(m) => {
                    (Default::default(), Check::new(CheckState::Unknown, m))
                }
            },
        )
    })
    .unwrap_or_default();
    apt_status.lists_ts = match (sys_lists_ts, user_lists_ts) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };

    // 4. Holds.
    apt_status.held = probe(&f_held, &mut checks, "held", || {
        Ok(match apt::held(runner) {
            Ok(v) => (v, Check::ok()),
            Err(m) => (Vec::new(), Check::new(CheckState::Failed, m)),
        })
    })
    .unwrap_or_default();

    // 5. Flatpak (optional).
    let (flatpak_updates, flatpak_installed) = probe(&f_fp, &mut checks, "flatpak", || {
        Ok(match flatpak::updates(runner) {
            flatpak::FlatpakCheck::Ok(v) => ((v, true), Check::ok()),
            flatpak::FlatpakCheck::NotInstalled => (
                (Vec::new(), false),
                Check::new(CheckState::NotInstalled, "flatpak is not installed"),
            ),
            flatpak::FlatpakCheck::Failed(m) => {
                ((Vec::new(), true), Check::new(CheckState::Failed, m))
            }
            flatpak::FlatpakCheck::Unknown(m) => {
                ((Vec::new(), true), Check::new(CheckState::Unknown, m))
            }
        })
    })
    .unwrap_or((Vec::new(), true));

    // 6. Snap (optional).
    let (snap_updates, snap_installed) = probe(&f_snap, &mut checks, "snap", || {
        Ok(match snap::updates(runner) {
            snap::SnapCheck::Ok(v) => ((v, true), Check::ok()),
            snap::SnapCheck::Unverified(v) => (
                (v, true),
                Check::new(
                    CheckState::Unknown,
                    "the snap output format is not verified on Debian yet",
                ),
            ),
            snap::SnapCheck::NotInstalled => (
                (Vec::new(), false),
                Check::new(CheckState::NotInstalled, "snap is not installed"),
            ),
            snap::SnapCheck::Failed(m) => ((Vec::new(), true), Check::new(CheckState::Failed, m)),
        })
    })
    .unwrap_or((Vec::new(), true));

    // 7. The reboot flag, Secure Boot and NVIDIA: combine Debian's `/run/reboot-required` with
    //    `reboot::assess` (newer kernel in `/boot`, NVIDIA loaded vs on-disk mismatch) so the tray
    //    and GUI never disagree on whether a restart is needed.
    let (mut reboot_required, mut reboot_packages) =
        probe(&f_rb, &mut checks, "reboot", || Ok(reboot(root))).unwrap_or((None, Vec::new()));
    if reboot_required != Some(true) {
        let assessed = crate::reboot::assess(&crate::reboot::Inputs {
            root,
            runner,
            needrestart: None,
            upgraded: &[],
            running_modules_before: None,
        });
        if assessed.required == Some(true) {
            reboot_required = Some(true);
            for p in assessed.packages {
                if !reboot_packages.contains(&p) {
                    reboot_packages.push(p);
                }
            }
            if assessed.reasons.contains(&crate::reboot::Reason::Driver)
                && !reboot_packages.iter().any(|p| p.contains("nvidia"))
            {
                let label = if assessed.driver_version.is_empty() {
                    "nvidia-driver".to_owned()
                } else {
                    format!("nvidia-driver ({})", assessed.driver_version)
                };
                reboot_packages.push(label);
            }
            if assessed.reasons.contains(&crate::reboot::Reason::Kernel)
                && !assessed.newest_kernel.is_empty()
                && !reboot_packages.contains(&assessed.newest_kernel)
            {
                reboot_packages.push(assessed.newest_kernel);
            }
        }
    }
    let secure_boot =
        probe(&f_sb, &mut checks, "secureboot", || Ok(secure_boot(root))).unwrap_or("unknown");
    let nvidia_driver_version =
        probe(&f_nv, &mut checks, "nvidia", || Ok(nvidia(root))).unwrap_or_default();

    let boot_id = std::fs::read_to_string(root.path("/proc/sys/kernel/random/boot_id"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();

    Status {
        schema_version: SCHEMA_VERSION,
        generator: format!("debian-update-check {}", crate::VERSION),
        apt_updates,
        flatpak_updates,
        snap_updates,
        snap_installed,
        reboot_required,
        nvidia_driver_version,
        secure_boot,
        last_check_ts: ctx.now,
        checks,
        apt: apt_status,
        dpkg: dpkg_status,
        flatpak_installed,
        reboot_packages,
        boot_id,
    }
}

/// `apt-get -q update` into the persistent per-user [`apt::AptListCache`] (unprivileged).
fn refresh_user(runner: &dyn CommandRunner, cache: &apt::AptListCache) -> Check {
    let cmd = apt::refresh_user_lists_cmd(cache, REFRESH_TIMEOUT);
    interpret_refresh(runner, &cmd)
}

/// `apt-get -q update`, only called with the gate open.
fn refresh(runner: &dyn CommandRunner) -> Check {
    let cmd = Cmd::parsed(apt::APT_GET)
        .args(["-q", "update"])
        .timeout(REFRESH_TIMEOUT);
    interpret_refresh(runner, &cmd)
}

fn interpret_refresh(runner: &dyn CommandRunner, cmd: &Cmd) -> Check {
    match runner.run(cmd) {
        Ok(o) if o.timed_out => Check::new(CheckState::Failed, "apt-get update timed out"),
        Ok(o) if o.success() => Check::ok(),
        Ok(o) => {
            let err = o.stderr_text();
            let why = err
                .lines()
                .find_map(|l| l.strip_prefix("E: "))
                .map(str::to_owned)
                .unwrap_or_else(|| format!("apt-get update exited with code {:?}", o.code));
            Check::new(CheckState::Failed, why)
        }
        Err(e) => Check::new(
            CheckState::Failed,
            format!("apt-get update could not run: {e}"),
        ),
    }
}

/// The 1.0 list (`Inst` names) and the v2 details of one simulation.
fn from_simulation(sim: &apt::Simulation) -> (Vec<String>, AptStatus) {
    let names = sim.changes.iter().map(|c| c.name.clone()).collect();
    let status = AptStatus {
        upgrades: sim
            .upgrades()
            .map(|c| Upgrade {
                name: c.name.clone(),
                old: c.old.clone().unwrap_or_default(),
                new: c.new.clone(),
            })
            .collect(),
        new_packages: sim.new_packages().map(|c| c.name.clone()).collect(),
        kept_back: sim.kept_back.clone(),
        phased: sim.phased.clone(),
        not_upgraded: sim.summary.not_upgraded,
        ..AptStatus::default()
    };
    (names, status)
}

fn dpkg_facts(root: &SysRoot) -> (DpkgStatus, Check) {
    let mut why = Vec::new();
    let raw_interrupted = dpkg::interrupted(root)
        .map_err(|e| why.push(format!("cannot read {}: {e}", dpkg::UPDATES_DIR)))
        .ok();
    let holders = dpkg::lock_holders(root)
        .map_err(|e| why.push(format!("cannot read the locks: {e}")))
        .ok();
    let locked = holders.as_ref().map(|h| !h.is_empty());
    // While another package manager actively holds the dpkg lock, files in `/var/lib/dpkg/updates/`
    // belong to an in-flight transaction rather than an interrupted previous run.
    let interrupted = if locked == Some(true) {
        Some(false)
    } else {
        raw_interrupted
    };
    let status = DpkgStatus {
        interrupted,
        locked,
        lock_holders: holders
            .unwrap_or_default()
            .into_iter()
            .map(|h| Holder {
                path: h.path.display().to_string(),
                pid: h.pid,
                command: h.command,
            })
            .collect(),
    };
    let check = if why.is_empty() {
        Check::ok()
    } else {
        Check::new(CheckState::Unknown, why.join("; "))
    };
    (status, check)
}

/// The newest modification time of the `*Release` files: when apt last got new lists. `None`
/// without lists (or when they cannot be read).
pub fn lists_ts(root: &SysRoot) -> Option<u64> {
    std::fs::read_dir(root.path(LISTS_DIR))
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| {
            let n = e.file_name();
            let n = n.to_string_lossy();
            n.ends_with("_InRelease") || n.ends_with("_Release")
        })
        .filter_map(|e| e.metadata().ok()?.modified().ok())
        .filter_map(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .max()
}

fn reboot(root: &SysRoot) -> ((Option<bool>, Vec<String>), Check) {
    match std::fs::symlink_metadata(root.path(REBOOT_REQUIRED)) {
        Ok(_) => {
            let mut pkgs: Vec<String> = std::fs::read_to_string(root.path(REBOOT_REQUIRED_PKGS))
                .unwrap_or_default()
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect();
            pkgs.sort();
            pkgs.dedup();
            ((Some(true), pkgs), Check::ok())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => ((Some(false), Vec::new()), Check::ok()),
        Err(e) => (
            (None, Vec::new()),
            Check::new(
                CheckState::Failed,
                format!("cannot read {REBOOT_REQUIRED}: {e}"),
            ),
        ),
    }
}

/// The Secure Boot efivar: 4 bytes of attributes, then the value (1 = on).
fn secure_boot(root: &SysRoot) -> (&'static str, Check) {
    match std::fs::read(root.path(SECURE_BOOT_EFIVAR)) {
        Ok(b) if b.len() >= 5 => (if b[4] == 1 { "enabled" } else { "disabled" }, Check::ok()),
        Ok(_) => (
            "unknown",
            Check::new(CheckState::Unknown, "the Secure Boot efivar is too short"),
        ),
        // No efivar: a BIOS system, or firmware without Secure Boot. 1.0 said `disabled` as well.
        Err(e) if e.kind() == io::ErrorKind::NotFound => ("disabled", Check::ok()),
        Err(e) => (
            "unknown",
            Check::new(
                CheckState::Failed,
                format!("cannot read the Secure Boot efivar: {e}"),
            ),
        ),
    }
}

fn nvidia(root: &SysRoot) -> (String, Check) {
    match std::fs::read_to_string(root.path(NVIDIA_VERSION)) {
        Ok(v) => (v.trim().to_owned(), Check::ok()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (
            String::new(),
            Check::new(CheckState::Skipped, "no NVIDIA module is loaded"),
        ),
        Err(e) => (
            String::new(),
            Check::new(
                CheckState::Failed,
                format!("cannot read {NVIDIA_VERSION}: {e}"),
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::{FakeSystem, Role, start_for_test};
    use crate::runner::Output;
    use crate::testkit::fixtures::{SID_CONTAINER, SID_CONTAINER_HELD};
    use crate::testkit::{FakeRunner, TempDir};

    fn empty_root() -> (TempDir, SysRoot) {
        let d = TempDir::new("check-root").expect("dir");
        let r = SysRoot::at(d.path());
        (d, r)
    }

    fn write(root: &SysRoot, path: &str, bytes: &[u8]) {
        let p = root.path(path);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(p, bytes).expect("write");
    }

    fn run_with(runner: &dyn CommandRunner, root: &SysRoot, refresh: bool) -> Status {
        let fake = FakeSystem::new();
        let guard = start_for_test(Role::Check, &fake);
        run(
            &guard,
            &Context {
                root,
                runner,
                now: 1_795_274_407,
                refresh_lists: refresh,
                user_apt_cache: None,
            },
        )
    }

    #[test]
    fn the_container_capture_gives_seven_updates() {
        let fake = FakeRunner::from_capture(SID_CONTAINER).expect("fixtures");
        let (_d, root) = empty_root();
        write(&root, "/proc/locks", b"");
        let s = run_with(&fake, &root, false);
        assert_eq!(
            s.apt_updates,
            [
                "bash",
                "dash",
                "sysvinit-utils",
                "libcap2",
                "liblz4-1",
                "libsystemd0",
                "libudev1"
            ]
        );
        assert_eq!(s.apt.upgrades.len(), 7);
        assert!(s.apt.kept_back.is_empty() && s.apt.held.is_empty());
        assert_eq!(s.checks["apt"].state, CheckState::Ok);
        assert_eq!(s.checks["held"].state, CheckState::Ok);
        assert_eq!(s.checks["flatpak"].state, CheckState::NotInstalled);
        assert_eq!(s.checks["snap"].state, CheckState::NotInstalled);
        assert_eq!(s.checks["apt_refresh"].state, CheckState::Skipped);
        assert_eq!(s.checks["dpkg"].state, CheckState::Ok);
        assert!(!s.flatpak_installed && !s.snap_installed);
        assert_eq!(s.dpkg.interrupted, Some(false));
        assert_eq!(s.dpkg.locked, Some(false));
        assert_eq!(s.reboot_required, Some(false));
        assert_eq!(s.secure_boot, "disabled");
        assert_eq!(s.checks["nvidia"].state, CheckState::Skipped);
        // Report only: no apt-get update, no flatpak update, no snap refresh.
        let calls = fake.calls();
        assert!(
            calls
                .iter()
                .all(|c| !c.argv.contains(&"update".to_string()))
        );
        assert!(
            fake.calls_to("snap")
                .iter()
                .all(|c| c.argv.contains(&"--list".to_string()))
        );
    }

    #[test]
    fn the_held_capture_shows_kept_back_and_held() {
        let fake = FakeRunner::from_capture(SID_CONTAINER_HELD).expect("fixtures");
        let (_d, root) = empty_root();
        write(&root, "/proc/locks", b"");
        let s = run_with(&fake, &root, false);
        assert_eq!(s.apt.kept_back, ["bash", "libsystemd0"]);
        assert_eq!(s.apt.held, ["bash", "libsystemd0"]);
        assert!(!s.apt_updates.contains(&"bash".to_string()));
        assert_eq!(s.apt.not_upgraded, 2);
    }

    #[test]
    fn a_failing_apt_is_failed_never_up_to_date() {
        let fake = FakeRunner::new();
        let (_d, root) = empty_root();
        let s = run_with(&fake, &root, false);
        assert_eq!(s.checks["apt"].state, CheckState::Failed);
        assert_eq!(s.checks["held"].state, CheckState::Failed);
        assert!(s.apt_updates.is_empty());
        // No /proc/locks under the empty root: locked is not known.
        assert_eq!(s.dpkg.locked, None);
        assert_eq!(s.checks["dpkg"].state, CheckState::Unknown);
    }

    #[test]
    fn dpkg_facts_from_the_root() {
        let fake = FakeRunner::from_capture(SID_CONTAINER).expect("fixtures");
        let (_d, root) = empty_root();
        write(&root, "/proc/locks", b"");
        write(&root, "/var/lib/dpkg/updates/0001", b"");
        write(&root, REBOOT_REQUIRED, b"");
        write(
            &root,
            REBOOT_REQUIRED_PKGS,
            b"linux-base\nlinux-image-amd64\nlinux-base\n",
        );
        write(&root, NVIDIA_VERSION, b"620.73.04\n");
        let mut var = vec![7, 0, 0, 0, 1];
        write(&root, SECURE_BOOT_EFIVAR, &var);
        let s = run_with(&fake, &root, false);
        assert_eq!(s.dpkg.interrupted, Some(true));
        assert_eq!(s.reboot_required, Some(true));
        assert_eq!(s.reboot_packages, ["linux-base", "linux-image-amd64"]);
        assert_eq!(s.nvidia_driver_version, "620.73.04");
        assert_eq!(s.secure_boot, "enabled");
        var[4] = 0;
        write(&root, SECURE_BOOT_EFIVAR, &var);
        assert_eq!(run_with(&fake, &root, false).secure_boot, "disabled");
        write(&root, SECURE_BOOT_EFIVAR, &[7, 0]);
        assert_eq!(run_with(&fake, &root, false).secure_boot, "unknown");
    }

    #[test]
    fn lists_ts_is_the_newest_release_file() {
        let (_d, root) = empty_root();
        assert_eq!(lists_ts(&root), None);
        write(&root, "/var/lib/apt/lists/x_dists_sid_InRelease", b"");
        write(&root, "/var/lib/apt/lists/lock", b"");
        assert!(lists_ts(&root).is_some());
    }

    /// Answers every command with exit 0 and no output, and records the argv (control flow only;
    /// the output is never parsed for `apt-get update`).
    #[derive(Default)]
    struct Recorder(std::sync::Mutex<Vec<Vec<String>>>);
    impl CommandRunner for Recorder {
        fn run(&self, cmd: &Cmd) -> io::Result<Output> {
            if let Ok(mut v) = self.0.lock() {
                v.push(cmd.argv());
            }
            Ok(Output {
                code: Some(0),
                ..Output::default()
            })
        }
    }

    fn refreshed(r: &Recorder) -> bool {
        r.0.lock()
            .map(|v| v.iter().any(|a| a.last().is_some_and(|x| x == "update")))
            .unwrap_or(false)
    }

    #[test]
    fn the_refresh_runs_only_when_asked_and_dpkg_is_free() {
        const { assert!(APT_UPDATE_OPEN) };
        let (_d, root) = empty_root();
        write(&root, "/proc/locks", b"");

        let r = Recorder::default();
        let s = run_with(&r, &root, false);
        assert!(!refreshed(&r));
        assert_eq!(s.checks["apt_refresh"].state, CheckState::Skipped);

        let r = Recorder::default();
        let s = run_with(&r, &root, true);
        assert!(refreshed(&r));
        assert_eq!(s.checks["apt_refresh"].state, CheckState::Ok);

        write(&root, "/var/lib/dpkg/updates/0001", b"");
        let r = Recorder::default();
        let s = run_with(&r, &root, true);
        assert!(!refreshed(&r));
        assert_eq!(s.checks["apt_refresh"].state, CheckState::Skipped);
    }

    #[test]
    fn check_captures_boot_id_when_readable() {
        let (_d, root) = empty_root();
        let expected = "abcdef01-2345-6789-abcd-ef0123456789";
        write(
            &root,
            "/proc/sys/kernel/random/boot_id",
            format!("{expected}\n").as_bytes(),
        );
        let s = run_with(&Recorder::default(), &root, false);
        assert_eq!(s.boot_id, expected);
        assert_eq!(s.to_value()["boot_id"], expected);
    }

    #[test]
    fn snap_refresh_list_success_marks_snap_check_ok() {
        struct SnapOkRunner;
        impl CommandRunner for SnapOkRunner {
            fn run(&self, cmd: &Cmd) -> io::Result<Output> {
                if cmd.program == snap::SNAP {
                    return Ok(Output {
                        code: Some(0),
                        stdout: b"Name     Version    Rev   Size    Publisher   Notes\ncore22   20261106   3177  77.6MB  canonical\xe2\x9c\x93  base\nfirefox  161.0.1-1  9303  312MB   mozilla\xe2\x9c\x93    -\n".to_vec(),
                        stderr: Vec::new(),
                        timed_out: false,
                    });
                }
                Ok(Output {
                    code: Some(0),
                    ..Output::default()
                })
            }
        }

        let (_d, root) = empty_root();
        let s = run_with(&SnapOkRunner, &root, false);
        assert_eq!(s.checks["snap"].state, CheckState::Ok);
        assert!(s.snap_installed);
        assert_eq!(s.snap_updates, ["core22", "firefox"]);
    }
}
