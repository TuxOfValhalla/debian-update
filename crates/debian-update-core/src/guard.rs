//! The one wrapper around NorseRustGuard (vendored in `third_party/norse-rustguard/`).
//!
//! Rule: no other module or crate names the RustGuard crate directly. The types the app needs are
//! re-exported here, so a change in the RustGuard API touches only this file.
//! `tests/guard_boundary.rs` enforces it. The start-up per binary is decided here as well. The
//! checker (D13) is the first; the tray (D14) and the CLI (D16) add their own [`Role`].
//!
//! ```no_run
//! use debian_update_core::guard::{self, Role};
//!
//! let guard = guard::start(Role::Check);
//! let args: Vec<String> = std::env::args().collect();
//! if let Some(code) = guard::handle_cli(&guard, &args) {
//!     guard::exit(guard, code); // drops the guard first: exit() skips destructors
//! }
//! ```

use std::path::Path;

pub use norse_rustguard::{Failed, Feature, Guard, Instance, Level, Refused, Scope, State};

/// The program name in every RustGuard record and the name of its state folder.
pub const APP: &str = "debian-update";

/// Where the root checker keeps its RustGuard log (systemd `LogsDirectory=debian-update`, 0700).
pub const CHECK_LOG_DIR: &str = "/var/log/debian-update";

/// Memory budget of the tray in MiB (soft, hard).
pub const TRAY_RSS_MIB: (u64, u64) = (48, 128);

/// Which binary starts the guard. Each has its own RustGuard profile and log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// `debian-update-check`: root, oneshot. Profile `Helper` (no threads, every record written at
    /// once), log in [`CHECK_LOG_DIR`].
    Check,
    /// `debian-update`: the user's interactive update run (D16). Profile `Cli`, log in the user's
    /// XDG state folder (`~/.local/state/debian-update/`), as in the Fedora port.
    Cli,
    /// `debian-update-tray`: the user's tray (D14). Profile `Desktop` with a memory budget, log in
    /// the user's XDG state folder.
    Tray,
}

impl Role {
    fn profile(self) -> norse_rustguard::Profile {
        match self {
            Role::Check => norse_rustguard::Profile::Helper,
            Role::Cli => norse_rustguard::Profile::Cli,
            Role::Tray => norse_rustguard::Profile::Desktop,
        }
    }

    /// The fixed log folder of this role, or `None` for the user's XDG state folder.
    pub fn log_dir(self) -> Option<&'static Path> {
        match self {
            Role::Check => Some(Path::new(CHECK_LOG_DIR)),
            Role::Cli | Role::Tray => None,
        }
    }

    fn builder(self) -> norse_rustguard::GuardBuilder {
        let log = match self.log_dir() {
            Some(dir) => norse_rustguard::LogConfig::dir(dir),
            None => norse_rustguard::LogConfig::xdg_state(),
        };
        let b = norse_rustguard::GuardBuilder::new(APP)
            .version(crate::VERSION)
            .profile(self.profile())
            .log(log);
        match self {
            Role::Tray => b.process_budget(norse_rustguard::Budget::rss_mib(
                TRAY_RSS_MIB.0,
                TRAY_RSS_MIB.1,
            )),
            Role::Check | Role::Cli => b,
        }
    }
}

/// Feature ids, in one place so the binaries, the tests and `--rustguard-features` agree.
pub mod features {
    /// Checker: the apt simulation (`apt-get -s upgrade`).
    pub const CHECK_APT: &str = "check.apt";
    /// Checker: the list refresh (`apt-get update`, behind `check::APT_UPDATE_OPEN`).
    pub const CHECK_APT_REFRESH: &str = "check.apt_refresh";
    /// Checker: `apt-mark showhold`.
    pub const CHECK_HELD: &str = "check.held";
    /// Checker: dpkg's interrupted runs and locks.
    pub const CHECK_DPKG: &str = "check.dpkg";
    /// Checker: the Flatpak update list.
    pub const CHECK_FLATPAK: &str = "check.flatpak";
    /// Checker: the Snap update list.
    pub const CHECK_SNAP: &str = "check.snap";
    /// Checker: `/run/reboot-required`.
    pub const CHECK_REBOOT: &str = "check.reboot";
    /// Checker: the Secure Boot efivar.
    pub const CHECK_SECUREBOOT: &str = "check.secureboot";
    /// Checker: the loaded NVIDIA module version.
    pub const CHECK_NVIDIA: &str = "check.nvidia";
    /// Update run (D16): the APT part (refresh, download, install, audit).
    pub const UPDATE_APT: &str = "update.apt";
    /// Update run: one `flatpak update` per ref.
    pub const UPDATE_FLATPAK: &str = "update.flatpak";
    /// Update run: one `snap refresh` per snap.
    pub const UPDATE_SNAP: &str = "update.snap";
    /// Update run (D18): `needrestart -b` and service restarts.
    pub const UPDATE_NEEDRESTART: &str = "update.needrestart";
    /// Update run (D19): reboot advice and system restart.
    pub const UPDATE_REBOOT: &str = "update.reboot";
    /// Tray (D14): the icon (needs a StatusNotifierWatcher).
    pub const TRAY_ICON: &str = "tray.icon";
    /// Tray (D14): the pulse animation (ladder `no-animation`).
    pub const TRAY_PULSE: &str = "tray.pulse";
    /// Tray (D14): desktop notifications.
    pub const TRAY_NOTIFY: &str = "tray.notify";
    /// Tray (D14): watching the status file.
    pub const TRAY_WATCH: &str = "tray.watch";
}

/// Writes one record of the update run to the flight recorder (category `UPDATE`): `event` is a
/// short id (`plan.ready`, `update.apt`), `msg` one line for `--rustguard-log`.
pub fn record(guard: &Guard, level: Level, event: &str, msg: impl Into<String>) {
    guard.write(norse_rustguard::Record::new(
        norse_rustguard::Category::new("UPDATE"),
        level,
        event.to_owned(),
        msg,
    ));
}

/// Starts the process guard for a binary: the process default, with the panic hook. Call it first in
/// `main`, then [`handle_cli`]. Never fails (RustGuard runs with less and says so in its doctor).
pub fn start(role: Role) -> Guard {
    let guard = role.builder().as_application().start();
    #[cfg(feature = "desktop")]
    if role == Role::Tray {
        let _ = norse_rustguard_desktop::probe_into(&guard);
    }
    guard
}

/// A guard for tests: same profile as `role`, but detached (not the process default, no panic hook)
/// and running against the test kit's fake system, so nothing is written outside it.
#[cfg(any(test, feature = "testkit"))]
pub fn start_for_test(role: Role, fake: &FakeSystem) -> Guard {
    let log = norse_rustguard::LogConfig::dir(fake.state_dir(APP));
    role.builder().log(log).testkit(fake).start_detached()
}

/// The fake system of the RustGuard test kit (temporary folder, manual clock, records in memory).
#[cfg(any(test, feature = "testkit"))]
pub use norse_rustguard::testkit::FakeSystem;

/// Handles the `--rustguard-*` options (`--rustguard-log`, `-report`, `-features`, `-doctor`, ...).
/// `None`: none was given, go on. `Some(code)`: it was handled; end with [`exit`].
pub fn handle_cli<S: AsRef<std::ffi::OsStr>>(guard: &Guard, args: &[S]) -> Option<i32> {
    norse_rustguard::cli::handle(guard, args)
}

/// Ends the process with `code` after dropping the guard, so queued records are written
/// (`std::process::exit` skips destructors).
pub fn exit(guard: Guard, code: i32) -> ! {
    guard.flush();
    drop(guard);
    std::process::exit(code)
}

/// The RustGuard scope for one installed kernel, by its release (`uname -r`), for example
/// `6.12.48+deb13-amd64`. A hold on `Scope::group("kernel")` covers every kernel scope.
pub fn kernel_scope(release: &str) -> Scope {
    Scope::instance("kernel", release)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_checker_is_a_helper_with_a_fixed_log() {
        assert_eq!(Role::Check.profile(), norse_rustguard::Profile::Helper);
        assert_eq!(
            Role::Check.log_dir(),
            Some(Path::new("/var/log/debian-update"))
        );
        assert_eq!(Role::Cli.profile(), norse_rustguard::Profile::Cli);
        assert_eq!(Role::Cli.log_dir(), None);
        assert_eq!(Role::Tray.profile(), norse_rustguard::Profile::Desktop);
        assert_eq!(Role::Tray.log_dir(), None);
        let fake = FakeSystem::new();
        let guard = start_for_test(Role::Check, &fake);
        let d = guard.describe();
        assert_eq!(d.app, APP);
        assert_eq!(d.version, crate::VERSION);
        assert!(!guard.is_process_default());
    }

    #[test]
    fn tray_guard_has_the_memory_budget() {
        let fake = FakeSystem::new();
        let guard = start_for_test(Role::Tray, &fake);
        assert!(!guard.describe().budgets.is_empty());
        let fake = FakeSystem::new();
        let guard = start_for_test(Role::Cli, &fake);
        assert!(guard.describe().budgets.is_empty());
    }

    #[test]
    fn feature_ids_are_unique() {
        let ids = [
            features::CHECK_APT,
            features::CHECK_APT_REFRESH,
            features::CHECK_HELD,
            features::CHECK_DPKG,
            features::CHECK_FLATPAK,
            features::CHECK_SNAP,
            features::CHECK_REBOOT,
            features::CHECK_SECUREBOOT,
            features::CHECK_NVIDIA,
            features::UPDATE_APT,
            features::UPDATE_FLATPAK,
            features::UPDATE_SNAP,
            features::UPDATE_NEEDRESTART,
            features::UPDATE_REBOOT,
            features::TRAY_ICON,
            features::TRAY_PULSE,
            features::TRAY_NOTIFY,
            features::TRAY_WATCH,
        ];
        let set: std::collections::BTreeSet<_> = ids.iter().collect();
        assert_eq!(set.len(), ids.len());
    }

    #[test]
    fn a_panicking_probe_is_caught_and_switched_off() {
        let fake = FakeSystem::new();
        let guard = start_for_test(Role::Check, &fake);
        let apt = guard
            .feature(features::CHECK_APT, "Simulates the apt upgrade")
            .register();
        let r: Result<(), Failed<String>> = apt.try_run(|| panic!("parser broke"));
        assert!(matches!(r, Err(Failed::Panicked(_))));
        assert_eq!(apt.state(), State::Off);
    }

    #[test]
    fn a_debian_kernel_release_is_kept_as_written() {
        let s = kernel_scope("6.12.48+deb13-amd64");
        assert_eq!(s.as_str(), "kernel:6.12.48+deb13-amd64");
        assert!(Scope::group("kernel").matches(s.as_str()));
        assert!(!Scope::group("kern").matches(s.as_str()));
    }

    #[test]
    fn a_cachyos_release_is_its_own_scope() {
        let debian = kernel_scope("6.12.48+deb13-amd64");
        let cachy = kernel_scope("6.18.2-2-cachyos-norse");
        assert!(!cachy.matches(debian.as_str()));
        assert!(cachy.matches(cachy.as_str()));
    }

    #[test]
    fn a_release_with_odd_characters_never_leaves_the_kernel_group() {
        let s = kernel_scope("6.12/../evil");
        assert!(s.as_str().starts_with("kernel:"));
        assert!(!s.as_str().contains('/'));
    }
}
