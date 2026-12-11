//! Read-only system and desktop health checks (D28: System & desktop health).
//!
//! Runs passive filesystem probes through [`SysRoot`] and read-only queries through
//! [`CommandRunner`] to report on package health, desktop sound and login sessions, NVIDIA
//! modesetting, administrator group membership, reboot/Secure Boot state, and printing services.
//!
//! Safety invariants:
//! * Strictly read-only: never modifies files, never invokes `sudo`, and never reads
//!   `/etc/sudoers` or `/etc/shadow`.
//! * Passive Secure Boot inspection via [`crate::secureboot::secure_boot`] (zero `mokutil` calls).

use crate::amd;
use crate::check;
use crate::distro::{self, DistroKind, DistroProfile};
use crate::dpkg::{self, Audit};
use crate::kernel;
use crate::plan;
use crate::runner::{Cmd, CommandRunner};
use crate::secureboot::{self, SecureBoot};
use crate::sources::{self, FindingKind, FindingSeverity};
use crate::sysroot::SysRoot;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::time::Duration;

/// `systemctl` binary path on Debian.
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// `id` binary path on Debian.
pub const ID_BIN: &str = "/usr/bin/id";

/// Display manager systemd unit symlink.
pub const DISPLAY_MANAGER_SERVICE: &str = "/etc/systemd/system/display-manager.service";

/// Common display manager binaries on Debian / Ubuntu / Mint / Pop!_OS (`/usr/sbin` and `/usr/bin`).
pub const DISPLAY_MANAGER_BINS: &[&str] = &[
    "/usr/bin/sddm",
    "/usr/sbin/gdm3",
    "/usr/bin/gdm3",
    "/usr/sbin/lightdm",
    "/usr/bin/lightdm",
    "/usr/sbin/greetd",
    "/usr/bin/greetd",
    "/usr/bin/cosmic-greeter",
    "/usr/bin/ly",
    "/usr/sbin/ly",
];

/// Wayland desktop session directory.
pub const WAYLAND_SESSIONS_DIR: &str = "/usr/share/wayland-sessions";

/// X11 desktop session directory.
pub const X_SESSIONS_DIR: &str = "/usr/share/xsessions";

/// NVIDIA DRM kernel modesetting parameter file.
pub const NVIDIA_DRM_MODESET: &str = "/sys/module/nvidia_drm/parameters/modeset";

/// System group database (world-readable).
pub const ETC_GROUP: &str = "/etc/group";

/// CUPS daemon binary path on Debian.
pub const CUPSD: &str = "/usr/sbin/cupsd";

/// Dynamic linker drop-in directory on Debian.
pub const LD_SO_CONF_D: &str = "/etc/ld.so.conf.d";

/// dpkg foreign architecture registry file.
pub const DPKG_ARCH_FILE: &str = "/var/lib/dpkg/arch";

/// dpkg installed package status database (world-readable).
pub const DPKG_STATUS_FILE: &str = "/var/lib/dpkg/status";

/// Default timeout for read-only diagnostic commands.
const CMD_TIMEOUT: Duration = Duration::from_secs(10);

/// High-level category for a [`DoctorFinding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DoctorCategory {
    /// APT / dpkg database and lock health.
    Packages,
    /// Desktop audio and login session checks.
    Desktop,
    /// Graphics and hardware driver checks.
    Hardware,
    /// User account administrative privileges.
    Privileges,
    /// Reboot status and firmware Secure Boot state.
    Boot,
    /// System services such as printing discovery.
    Services,
}

impl DoctorCategory {
    /// Lowercase machine-readable category name.
    pub fn as_str(self) -> &'static str {
        match self {
            DoctorCategory::Packages => "packages",
            DoctorCategory::Desktop => "desktop",
            DoctorCategory::Hardware => "hardware",
            DoctorCategory::Privileges => "privileges",
            DoctorCategory::Boot => "boot",
            DoctorCategory::Services => "services",
        }
    }
}

/// Severity of a diagnostic check, ordered from healthiest (`Ok`) to most severe (`Problem`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckStatus {
    /// Check passed with no issues.
    Ok,
    /// Informational note that does not indicate a failure.
    Info,
    /// Check could not be determined reliably.
    Unknown,
    /// Non-fatal issue that warrants attention.
    Warn,
    /// Active problem that should be addressed.
    Problem,
}

impl CheckStatus {
    /// Lowercase machine-readable status name.
    pub fn as_str(self) -> &'static str {
        match self {
            CheckStatus::Ok => "ok",
            CheckStatus::Info => "info",
            CheckStatus::Unknown => "unknown",
            CheckStatus::Warn => "warn",
            CheckStatus::Problem => "problem",
        }
    }

    /// Uppercase label for plain-text output.
    fn label(self) -> &'static str {
        match self {
            CheckStatus::Ok => "OK",
            CheckStatus::Info => "INFO",
            CheckStatus::Unknown => "UNKNOWN",
            CheckStatus::Warn => "WARN",
            CheckStatus::Problem => "PROBLEM",
        }
    }
}

/// One diagnostic result from [`run`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoctorFinding {
    /// Stable dotted identifier (e.g. `packages.dpkg`, `desktop.sound`).
    pub id: String,
    /// Category this finding belongs to.
    pub category: DoctorCategory,
    /// Check outcome.
    pub status: CheckStatus,
    /// One clear, non-technical English sentence summarizing the finding (no emoji).
    pub summary: String,
    /// Additional diagnostic details.
    pub detail: String,
    /// Optional actionable next step for the user.
    pub suggestion: Option<String>,
    /// True when acting on the suggestion requires administrator privileges.
    pub needs_root: bool,
}

/// Caller-supplied session context for [`run`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DoctorContext {
    /// Current account username, if known.
    pub username: Option<String>,
    /// True when running inside a graphical desktop session.
    pub graphical_session: bool,
}

/// Aggregated report returned by [`run`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoctorReport {
    /// Highest [`CheckStatus`] across all findings, or [`CheckStatus::Ok`] when empty.
    pub overall: CheckStatus,
    /// Individual diagnostic findings in execution order.
    pub findings: Vec<DoctorFinding>,
}

impl DoctorReport {
    /// Serializes the report to a structured JSON value.
    pub fn to_json(&self) -> Value {
        let findings: Vec<Value> = self
            .findings
            .iter()
            .map(|f| {
                json!({
                    "id": f.id,
                    "category": f.category.as_str(),
                    "status": f.status.as_str(),
                    "summary": f.summary,
                    "detail": f.detail,
                    "suggestion": f.suggestion,
                    "needs_root": f.needs_root,
                })
            })
            .collect();
        json!({
            "overall": self.overall.as_str(),
            "findings": findings,
        })
    }

    /// Formats the report as plain, readable English text without emoji.
    pub fn format_plain(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Overall: {}", self.overall.as_str());
        for f in &self.findings {
            let _ = writeln!(
                out,
                "\n[{}] {} ({}): {}",
                f.status.label(),
                f.id,
                f.category.as_str(),
                f.summary
            );
            if !f.detail.is_empty() {
                let _ = writeln!(out, "  Detail: {}", f.detail);
            }
            if let Some(suggestion) = &f.suggestion {
                if f.needs_root {
                    let _ = writeln!(
                        out,
                        "  Suggestion: {} (requires administrator privileges)",
                        suggestion
                    );
                } else {
                    let _ = writeln!(out, "  Suggestion: {}", suggestion);
                }
            }
        }
        out
    }
}

/// Runs all read-only system and desktop health checks and returns a [`DoctorReport`].
pub fn run(root: &SysRoot, runner: &dyn CommandRunner, ctx: &DoctorContext) -> DoctorReport {
    let mut findings = Vec::new();

    findings.push(check_dpkg(root, runner));
    findings.push(check_franken_debian_hygiene(root));

    if let Some(f) = check_multilib_i386(root, runner) {
        findings.push(f);
    }

    if let Some(f) = check_desktop_sound(root, runner, ctx) {
        findings.push(f);
    }

    if let Some(f) = check_desktop_session(root, ctx) {
        findings.push(f);
    }

    let profile = distro::has_os_identity(root).then(|| DistroProfile::detect(root));
    if let Some(ref prof) = profile {
        if let Some(f) = check_apparmor_userns(root, prof, ctx) {
            findings.push(f);
        }
        if let Some(f) = check_scheduler_conflict(root, prof) {
            findings.push(f);
        }
    }

    if let Some(f) = check_hardware_nvidia(root) {
        findings.push(f);
    }

    findings.extend(check_hardware_amd(root, ctx));

    findings.push(check_sudo_group(root, runner, ctx));
    findings.push(check_boot_reboot(root));
    findings.push(check_boot_secureboot(root));

    if let Some(f) = check_boot_eac_grub_bootnext(root) {
        findings.push(f);
    }

    if let Some(f) = check_services_printing(root, runner) {
        findings.push(f);
    }

    let overall = findings
        .iter()
        .map(|f| f.status)
        .max()
        .unwrap_or(CheckStatus::Ok);

    DoctorReport { overall, findings }
}

fn check_dpkg(root: &SysRoot, runner: &dyn CommandRunner) -> DoctorFinding {
    let interrupted = dpkg::interrupted(root);
    let audit = dpkg::audit(runner);
    let locks = match dpkg::lock_holders(root) {
        Ok(holders) => Ok(holders),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    };

    let format_holders = |holders: &[dpkg::LockHolder]| -> String {
        holders
            .iter()
            .map(|h| {
                let proc_desc = match (&h.command, h.pid) {
                    (Some(cmd), Some(pid)) => format!("{cmd} (PID {pid})"),
                    (None, Some(pid)) => format!("PID {pid}"),
                    _ => "unknown process".to_owned(),
                };
                format!("{} held by {}", h.path.display(), proc_desc)
            })
            .collect::<Vec<_>>()
            .join("; ")
    };

    if matches!(interrupted, Ok(true)) {
        let mut details = vec![format!(
            "Unfinished dpkg journal files found in {}.",
            dpkg::UPDATES_DIR
        )];
        if let Audit::Problems(text) = &audit {
            details.push(format!("dpkg --audit reported:\n{text}"));
        }
        if let Ok(holders) = &locks
            && !holders.is_empty()
        {
            details.push(format!("Active locks: {}.", format_holders(holders)));
        }
        return DoctorFinding {
            id: "packages.dpkg".into(),
            category: DoctorCategory::Packages,
            status: CheckStatus::Problem,
            summary: "A previous package installation was interrupted and needs repair.".into(),
            detail: details.join(" "),
            suggestion: Some(
                "Run dpkg --configure -a as administrator to finish the interrupted installation."
                    .into(),
            ),
            needs_root: true,
        };
    }

    if let Audit::Problems(text) = audit {
        let mut detail = text;
        if let Ok(holders) = &locks
            && !holders.is_empty()
        {
            detail.push_str(&format!("\nActive locks: {}.", format_holders(holders)));
        }
        return DoctorFinding {
            id: "packages.dpkg".into(),
            category: DoctorCategory::Packages,
            status: CheckStatus::Problem,
            summary: "Some installed packages are in a broken or unfinished state.".into(),
            detail,
            suggestion: Some(
                "Run dpkg --configure -a and apt-get install -f as administrator to repair packages."
                    .into(),
            ),
            needs_root: true,
        };
    }

    if let Ok(holders) = &locks
        && !holders.is_empty()
    {
        let has_unattended_holder = holders.iter().any(|h| {
            h.command.as_deref().is_some_and(|cmd| {
                let lower = cmd.to_ascii_lowercase();
                lower.contains("unattended-upgr") || lower.contains("apt.systemd.daily")
            })
        });
        if has_unattended_holder {
            let profile = DistroProfile::detect(root);
            if profile.kind.is_ubuntu_family() || profile.unattended_upgrades_installed {
                return DoctorFinding {
                    id: "packages.dpkg".into(),
                    category: DoctorCategory::Packages,
                    status: CheckStatus::Warn,
                    summary: "Automatic background updates are temporarily using the package manager."
                        .into(),
                    detail: format!(
                        "Active package locks: {}. Ubuntu's automatic background updater (apt-daily-upgrade.service) holds the lock temporarily while installing routine updates.",
                        format_holders(holders)
                    ),
                    suggestion: Some(
                        "Wait briefly for apt-daily-upgrade.service (unattended-upgrades) to finish before installing updates."
                            .into(),
                    ),
                    needs_root: false,
                };
            }
        }
        return DoctorFinding {
            id: "packages.dpkg".into(),
            category: DoctorCategory::Packages,
            status: CheckStatus::Warn,
            summary: "Another program is currently using the package manager.".into(),
            detail: format!("Active package locks: {}.", format_holders(holders)),
            suggestion: Some(
                "Wait for the other package manager to finish before installing updates.".into(),
            ),
            needs_root: false,
        };
    }

    if let Audit::Failed(msg) = audit {
        return DoctorFinding {
            id: "packages.dpkg".into(),
            category: DoctorCategory::Packages,
            status: CheckStatus::Unknown,
            summary: "Could not check the package database status.".into(),
            detail: msg,
            suggestion: None,
            needs_root: false,
        };
    }

    if let Err(e) = interrupted {
        return DoctorFinding {
            id: "packages.dpkg".into(),
            category: DoctorCategory::Packages,
            status: CheckStatus::Unknown,
            summary: "Could not inspect the dpkg updates journal.".into(),
            detail: format!("Failed to read {}: {e}", dpkg::UPDATES_DIR),
            suggestion: None,
            needs_root: false,
        };
    }

    if let Err(e) = locks {
        return DoctorFinding {
            id: "packages.dpkg".into(),
            category: DoctorCategory::Packages,
            status: CheckStatus::Unknown,
            summary: "Could not inspect active package manager locks.".into(),
            detail: format!("Failed to read /proc/locks: {e}"),
            suggestion: None,
            needs_root: false,
        };
    }

    DoctorFinding {
        id: "packages.dpkg".into(),
        category: DoctorCategory::Packages,
        status: CheckStatus::Ok,
        summary: "The package database is healthy.".into(),
        detail:
            "No interrupted installations, broken packages, or active package locks were found."
                .into(),
        suggestion: None,
        needs_root: false,
    }
}

fn check_desktop_sound(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    ctx: &DoctorContext,
) -> Option<DoctorFinding> {
    if !ctx.graphical_session || !distro::effective_systemd(root) {
        return None;
    }

    let cmd = Cmd::parsed(SYSTEMCTL)
        .args([
            "--user",
            "is-active",
            "pipewire.service",
            "wireplumber.service",
        ])
        .timeout(CMD_TIMEOUT);

    let out = match runner.run(&cmd) {
        Ok(o) if !o.timed_out => o,
        Ok(_) => {
            return Some(DoctorFinding {
                id: "desktop.sound".into(),
                category: DoctorCategory::Desktop,
                status: CheckStatus::Unknown,
                summary: "Could not check whether the desktop sound services are running.".into(),
                detail: "systemctl --user is-active timed out.".into(),
                suggestion: None,
                needs_root: false,
            });
        }
        Err(e) => {
            return Some(DoctorFinding {
                id: "desktop.sound".into(),
                category: DoctorCategory::Desktop,
                status: CheckStatus::Unknown,
                summary: "Could not check whether the desktop sound services are running.".into(),
                detail: format!("systemctl could not run: {e}"),
                suggestion: None,
                needs_root: false,
            });
        }
    };

    let stdout = out.stdout_text();
    let stderr = out.stderr_text();
    let states: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    if states.len() < 2 {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_owned()
        } else {
            format!(
                "Unexpected systemctl --user output (exit code {:?}).",
                out.code
            )
        };
        return Some(DoctorFinding {
            id: "desktop.sound".into(),
            category: DoctorCategory::Desktop,
            status: CheckStatus::Unknown,
            summary: "Could not check whether the desktop sound services are running.".into(),
            detail,
            suggestion: None,
            needs_root: false,
        });
    }

    let pw = states[0];
    let wp = states[1];
    let is_missing =
        |s: &str| s == "not-found" || s.to_ascii_lowercase().contains("could not be found");
    let is_stopped = |s: &str| matches!(s, "inactive" | "failed" | "deactivating");
    let is_running = |s: &str| matches!(s, "active" | "activating" | "reloading");

    let detail = format!("pipewire.service: {pw}, wireplumber.service: {wp}.");

    if is_stopped(pw) || is_stopped(wp) {
        let status = if pw == "failed" || wp == "failed" {
            CheckStatus::Problem
        } else {
            CheckStatus::Warn
        };
        return Some(DoctorFinding {
            id: "desktop.sound".into(),
            category: DoctorCategory::Desktop,
            status,
            summary: "Sound is not running.".into(),
            detail,
            suggestion: Some(
                "Restart sound services (systemctl --user restart pipewire wireplumber)".into(),
            ),
            needs_root: false,
        });
    }

    if is_running(pw) && is_running(wp) {
        return Some(DoctorFinding {
            id: "desktop.sound".into(),
            category: DoctorCategory::Desktop,
            status: CheckStatus::Ok,
            summary: "Desktop sound services are running.".into(),
            detail,
            suggestion: None,
            needs_root: false,
        });
    }

    if is_missing(pw)
        || is_missing(wp)
        || stderr.to_ascii_lowercase().contains("could not be found")
    {
        return Some(DoctorFinding {
            id: "desktop.sound".into(),
            category: DoctorCategory::Desktop,
            status: CheckStatus::Info,
            summary: "PipeWire sound services are not installed for this user session.".into(),
            detail,
            suggestion: None,
            needs_root: false,
        });
    }

    Some(DoctorFinding {
        id: "desktop.sound".into(),
        category: DoctorCategory::Desktop,
        status: CheckStatus::Unknown,
        summary: "Could not determine the status of the desktop sound services.".into(),
        detail,
        suggestion: None,
        needs_root: false,
    })
}

fn count_desktop_sessions(root: &SysRoot, dir: &str) -> usize {
    let Ok(entries) = fs::read_dir(root.path(dir)) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|name| name.ends_with(".desktop"))
                && e.path().is_file()
        })
        .count()
}

fn check_desktop_session(root: &SysRoot, ctx: &DoctorContext) -> Option<DoctorFinding> {
    let dm_unit_path = root.path(DISPLAY_MANAGER_SERVICE);
    let has_dm_unit = match fs::symlink_metadata(&dm_unit_path) {
        Ok(meta) if meta.file_type().is_symlink() => match fs::read_link(&dm_unit_path) {
            // `systemctl mask display-manager.service` links the unit to `/dev/null`.
            Ok(target) if target == std::path::Path::new("/dev/null") => false,
            Ok(target) => {
                if target.is_absolute() {
                    root.path(&target).exists()
                } else {
                    dm_unit_path
                        .parent()
                        .is_some_and(|p| p.join(target).exists())
                }
            }
            Err(_) => false,
        },
        Ok(meta) => meta.is_file(),
        Err(_) => false,
    };
    let dm_bins: Vec<&str> = DISPLAY_MANAGER_BINS
        .iter()
        .copied()
        .filter(|p| root.path(p).exists())
        .collect();
    let dm_present = has_dm_unit || !dm_bins.is_empty();

    if !dm_present && !ctx.graphical_session {
        return None;
    }

    let wayland_count = count_desktop_sessions(root, WAYLAND_SESSIONS_DIR);
    let x_count = count_desktop_sessions(root, X_SESSIONS_DIR);
    let total = wayland_count + x_count;

    if dm_present && total == 0 {
        let dm_desc = if !dm_bins.is_empty() {
            dm_bins.join(", ")
        } else {
            DISPLAY_MANAGER_SERVICE.to_owned()
        };
        return Some(DoctorFinding {
            id: "desktop.session".into(),
            category: DoctorCategory::Desktop,
            status: CheckStatus::Problem,
            summary: "A login screen is installed, but no desktop sessions are available.".into(),
            detail: format!(
                "Display manager detected ({dm_desc}), but neither {WAYLAND_SESSIONS_DIR} nor {X_SESSIONS_DIR} contains any .desktop session files."
            ),
            suggestion: Some(
                "Reinstall your desktop environment metapackage before restarting so you can log in."
                    .into(),
            ),
            needs_root: true,
        });
    }

    if total > 0 {
        return Some(DoctorFinding {
            id: "desktop.session".into(),
            category: DoctorCategory::Desktop,
            status: CheckStatus::Ok,
            summary: "Desktop login sessions are available.".into(),
            detail: format!(
                "Found {wayland_count} Wayland session(s) and {x_count} X11 session(s)."
            ),
            suggestion: None,
            needs_root: false,
        });
    }

    Some(DoctorFinding {
        id: "desktop.session".into(),
        category: DoctorCategory::Desktop,
        status: CheckStatus::Info,
        summary: "No standard desktop session files were found.".into(),
        detail: format!(
            "No display manager is configured and neither {WAYLAND_SESSIONS_DIR} nor {X_SESSIONS_DIR} contains .desktop files."
        ),
        suggestion: None,
        needs_root: false,
    })
}

fn check_hardware_nvidia(root: &SysRoot) -> Option<DoctorFinding> {
    let version_path = root.path(check::NVIDIA_VERSION);
    let version = match fs::read_to_string(&version_path) {
        Ok(text) => text.trim().to_owned(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(_) => String::new(),
    };

    let ver_label = if version.is_empty() {
        "loaded".to_owned()
    } else {
        format!("version {version}")
    };

    match fs::read_to_string(root.path(NVIDIA_DRM_MODESET)) {
        Ok(raw) => match raw.trim() {
            "Y" | "1" => Some(DoctorFinding {
                id: "hardware.nvidia".into(),
                category: DoctorCategory::Hardware,
                status: CheckStatus::Ok,
                summary: "NVIDIA graphics kernel modesetting is enabled.".into(),
                detail: format!(
                    "NVIDIA driver ({ver_label}) has {NVIDIA_DRM_MODESET}={}.",
                    raw.trim()
                ),
                suggestion: None,
                needs_root: false,
            }),
            "N" | "0" => Some(DoctorFinding {
                id: "hardware.nvidia".into(),
                category: DoctorCategory::Hardware,
                status: CheckStatus::Warn,
                summary: "NVIDIA graphics kernel modesetting is turned off.".into(),
                detail: format!(
                    "NVIDIA driver ({ver_label}) has {NVIDIA_DRM_MODESET}={}, which can cause Wayland or display issues.",
                    raw.trim()
                ),
                suggestion: Some(
                    "Enable kernel modesetting by adding nvidia-drm.modeset=1 to your kernel parameters."
                        .into(),
                ),
                needs_root: true,
            }),
            other => Some(DoctorFinding {
                id: "hardware.nvidia".into(),
                category: DoctorCategory::Hardware,
                status: CheckStatus::Unknown,
                summary: "Could not determine whether NVIDIA kernel modesetting is enabled.".into(),
                detail: format!(
                    "NVIDIA driver ({ver_label}) reported unexpected value '{other}' in {NVIDIA_DRM_MODESET}."
                ),
                suggestion: None,
                needs_root: false,
            }),
        },
        Err(e) => Some(DoctorFinding {
            id: "hardware.nvidia".into(),
            category: DoctorCategory::Hardware,
            status: CheckStatus::Unknown,
            summary: "Could not read the NVIDIA kernel modesetting setting.".into(),
            detail: format!(
                "NVIDIA driver ({ver_label}) is loaded, but {NVIDIA_DRM_MODESET} could not be read: {e}"
            ),
            suggestion: None,
            needs_root: false,
        }),
    }
}

fn user_in_etc_group_sudo(root: &SysRoot, username: &str) -> Option<bool> {
    let group_meta = fs::symlink_metadata(root.path(ETC_GROUP)).ok()?;
    if group_meta.file_type().is_symlink() || !group_meta.is_file() {
        return None;
    }
    let memberships = crate::sysadmin::inspect_hardware_groups(root, username);
    memberships
        .into_iter()
        .find(|m| m.group == crate::sysadmin::HardwareGroup::Sudo)
        .map(|m| m.user_is_member)
}

fn check_sudo_group(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    ctx: &DoctorContext,
) -> DoctorFinding {
    if ctx.username.as_deref() == Some("root") {
        return DoctorFinding {
            id: "privileges.sudo_group".into(),
            category: DoctorCategory::Privileges,
            status: CheckStatus::Ok,
            summary: "Running as the system administrator account.".into(),
            detail: "The root account already has full administrative privileges.".into(),
            suggestion: None,
            needs_root: false,
        };
    }

    let id_cmd = Cmd::parsed(ID_BIN).arg("-Gn").timeout(CMD_TIMEOUT);
    let (in_sudo, source) = match runner.run(&id_cmd) {
        Ok(out) if out.success() && !out.timed_out && !out.stdout_text().trim().is_empty() => {
            let has_sudo = out
                .stdout_text()
                .split_whitespace()
                .any(|group| group == "sudo");
            if !has_sudo
                && let Some(user) = ctx.username.as_deref()
                && user_in_etc_group_sudo(root, user) == Some(true)
            {
                return DoctorFinding {
                    id: "privileges.sudo_group".into(),
                    category: DoctorCategory::Privileges,
                    status: CheckStatus::Info,
                    summary: "Your account was added to the sudo group; log out and back in to finish activating administrator access.".into(),
                    detail: format!(
                        "Account '{user}' is listed in {ETC_GROUP} (sudo), but the active login session (id -Gn) has not reloaded group memberships yet."
                    ),
                    suggestion: None,
                    needs_root: false,
                };
            }
            (Some(has_sudo), "id -Gn")
        }
        _ => match ctx.username.as_deref() {
            Some(user) => (user_in_etc_group_sudo(root, user), ETC_GROUP),
            None => (None, ETC_GROUP),
        },
    };

    match in_sudo {
        Some(true) => DoctorFinding {
            id: "privileges.sudo_group".into(),
            category: DoctorCategory::Privileges,
            status: CheckStatus::Ok,
            summary: "Your account has administrator privileges to install updates.".into(),
            detail: format!("Account is a member of the sudo group (checked via {source})."),
            suggestion: None,
            needs_root: false,
        },
        Some(false) => {
            let suggestion = match ctx.username.as_deref() {
                Some(user) => {
                    format!("Ask an administrator to run: /usr/sbin/usermod -aG sudo {user}")
                }
                None => "Ask an administrator to add your account to the sudo group.".into(),
            };
            DoctorFinding {
                id: "privileges.sudo_group".into(),
                category: DoctorCategory::Privileges,
                status: CheckStatus::Warn,
                summary: "Your account cannot install updates. Ask the person who knows the root password to add you to the sudo group once.".into(),
                detail: format!("Account is not listed in the sudo group (checked via {source})."),
                suggestion: Some(suggestion),
                needs_root: true,
            }
        }
        None => DoctorFinding {
            id: "privileges.sudo_group".into(),
            category: DoctorCategory::Privileges,
            status: CheckStatus::Unknown,
            summary: "Could not check whether your account is in the sudo group.".into(),
            detail: "Neither id -Gn nor /etc/group could confirm group membership.".into(),
            suggestion: None,
            needs_root: false,
        },
    }
}

fn check_boot_reboot(root: &SysRoot) -> DoctorFinding {
    match fs::symlink_metadata(root.path(check::REBOOT_REQUIRED)) {
        Ok(_) => {
            let pkgs = fs::read_to_string(root.path(check::REBOOT_REQUIRED_PKGS))
                .ok()
                .map(|text| {
                    text.lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|s| !s.is_empty());
            let detail = match pkgs {
                Some(list) => format!("{} is present (packages: {list}).", check::REBOOT_REQUIRED),
                None => format!("{} is present.", check::REBOOT_REQUIRED),
            };
            DoctorFinding {
                id: "boot.reboot".into(),
                category: DoctorCategory::Boot,
                status: CheckStatus::Info,
                summary: "A system restart is recommended to finish applying recent updates."
                    .into(),
                detail,
                suggestion: Some("Restart your computer when convenient.".into()),
                needs_root: false,
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => DoctorFinding {
            id: "boot.reboot".into(),
            category: DoctorCategory::Boot,
            status: CheckStatus::Ok,
            summary: "No system restart is currently required.".into(),
            detail: format!("{} is not present.", check::REBOOT_REQUIRED),
            suggestion: None,
            needs_root: false,
        },
        Err(e) => DoctorFinding {
            id: "boot.reboot".into(),
            category: DoctorCategory::Boot,
            status: CheckStatus::Unknown,
            summary: "Could not check whether a system restart is required.".into(),
            detail: format!("Failed to inspect {}: {e}", check::REBOOT_REQUIRED),
            suggestion: None,
            needs_root: false,
        },
    }
}

fn check_boot_eac_grub_bootnext(root: &SysRoot) -> Option<DoctorFinding> {
    use crate::eac::{self, EacGrubBootnextAudit};

    match eac::audit_eac_grub_bootnext(root) {
        EacGrubBootnextAudit::NotApplicable => None,
        EacGrubBootnextAudit::NativeGrub216Ready { grub_version } => Some(DoctorFinding {
            id: "boot.eac_grub_bootnext".to_owned(),
            category: DoctorCategory::Boot,
            status: CheckStatus::Ok,
            summary: format!("GRUB {grub_version} uses native efibootnext.mod for EAC boots."),
            detail: "GRUB 2.16+ triggers UEFI BootNext + EfiResetCold directly without a legacy trampoline."
                .to_owned(),
            suggestion: None,
            needs_root: false,
        }),
        EacGrubBootnextAudit::TrampolineReady {
            grub_version,
            bootnum,
        } => Some(DoctorFinding {
            id: "boot.eac_grub_bootnext".to_owned(),
            category: DoctorCategory::Boot,
            status: CheckStatus::Ok,
            summary: format!(
                "GRUB {grub_version} uses bootnext-eac.efi (Boot{bootnum} -> EfiResetCold)."
            ),
            detail: "Signed trampoline wipes TPM2 PCR 7 before EAC boot and auto-migrates once GRUB 2.16 is installed."
                .to_owned(),
            suggestion: None,
            needs_root: false,
        }),
        EacGrubBootnextAudit::NeedsUpgradeToNativeGrub216 {
            grub_version,
            reason,
        } => Some(DoctorFinding {
            id: "boot.eac_grub_bootnext".to_owned(),
            category: DoctorCategory::Boot,
            status: CheckStatus::Warn,
            summary: format!("GRUB {grub_version} now supports native efibootnext ({reason})."),
            detail: "RustGuard can remove the legacy GRUB 2.14 bootnext-eac.efi trampoline and regenerate 42_norse_eac_bootnext automatically."
                .to_owned(),
            suggestion: Some(
                "Run system update or EAC setup to migrate GRUB to native efibootnext.".to_owned(),
            ),
            needs_root: true,
        }),
        EacGrubBootnextAudit::NeedsTrampolineRepair {
            grub_version,
            reason,
        } => Some(DoctorFinding {
            id: "boot.eac_grub_bootnext".to_owned(),
            category: DoctorCategory::Boot,
            status: CheckStatus::Warn,
            summary: format!("GRUB {grub_version} lacks efibootnext.mod ({reason})."),
            detail: "Re-running EAC setup stages /boot/efi/EFI/norse-eac/bootnext-eac.efi (EfiResetCold) and adaptive /etc/grub.d/42_norse_eac_bootnext."
                .to_owned(),
            suggestion: Some(
                "Run EAC setup to stage the signed GRUB 2.14 BootNext trampoline.".to_owned(),
            ),
            needs_root: true,
        }),
    }
}

fn check_boot_secureboot(root: &SysRoot) -> DoctorFinding {
    match secureboot::secure_boot(root) {
        SecureBoot::Enabled => {
            let keypair_note = match secureboot::discover_keypair(root) {
                Some(kp) => format!("MOK keypair found at {}.", kp.cert.display()),
                None => "No local DKMS or MOK signing keypair was found.".to_owned(),
            };
            DoctorFinding {
                id: "boot.secureboot".into(),
                category: DoctorCategory::Boot,
                status: CheckStatus::Ok,
                summary: "Secure Boot is enabled on this computer.".into(),
                detail: format!("Firmware reports Secure Boot is active. {keypair_note}"),
                suggestion: None,
                needs_root: false,
            }
        }
        SecureBoot::Disabled => DoctorFinding {
            id: "boot.secureboot".into(),
            category: DoctorCategory::Boot,
            status: CheckStatus::Ok,
            summary: "Secure Boot is turned off on this computer.".into(),
            detail: "Firmware reports Secure Boot is disabled or legacy BIOS boot is in use."
                .into(),
            suggestion: None,
            needs_root: false,
        },
        SecureBoot::Unknown => DoctorFinding {
            id: "boot.secureboot".into(),
            category: DoctorCategory::Boot,
            status: CheckStatus::Unknown,
            summary: "Could not determine whether Secure Boot is enabled.".into(),
            detail: "The UEFI Secure Boot variable could not be read or contained unexpected data."
                .into(),
            suggestion: None,
            needs_root: false,
        },
    }
}

fn check_services_printing(root: &SysRoot, runner: &dyn CommandRunner) -> Option<DoctorFinding> {
    if !distro::effective_systemd(root) || !root.path(CUPSD).exists() {
        return None;
    }

    let cmd = Cmd::parsed(SYSTEMCTL)
        .args(["is-active", "cups.service", "avahi-daemon.service"])
        .timeout(CMD_TIMEOUT);

    let out = match runner.run(&cmd) {
        Ok(o) if !o.timed_out => o,
        Ok(_) => {
            return Some(DoctorFinding {
                id: "services.printing".into(),
                category: DoctorCategory::Services,
                status: CheckStatus::Unknown,
                summary: "Could not check the status of the printing services.".into(),
                detail: "systemctl is-active timed out.".into(),
                suggestion: None,
                needs_root: false,
            });
        }
        Err(e) => {
            return Some(DoctorFinding {
                id: "services.printing".into(),
                category: DoctorCategory::Services,
                status: CheckStatus::Unknown,
                summary: "Could not check the status of the printing services.".into(),
                detail: format!("systemctl could not run: {e}"),
                suggestion: None,
                needs_root: false,
            });
        }
    };

    let stdout = out.stdout_text();
    let states: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    if states.len() < 2 {
        let stderr = out.stderr_text();
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_owned()
        } else {
            format!("Unexpected systemctl output (exit code {:?}).", out.code)
        };
        return Some(DoctorFinding {
            id: "services.printing".into(),
            category: DoctorCategory::Services,
            status: CheckStatus::Unknown,
            summary: "Could not check the status of the printing services.".into(),
            detail,
            suggestion: None,
            needs_root: false,
        });
    }

    let cups = states[0];
    let avahi = states[1];
    let detail = format!("cups.service: {cups}, avahi-daemon.service: {avahi}.");

    if cups == "active" && matches!(avahi, "inactive" | "failed" | "not-found") {
        let status = if avahi == "failed" {
            CheckStatus::Warn
        } else {
            CheckStatus::Info
        };
        return Some(DoctorFinding {
            id: "services.printing".into(),
            category: DoctorCategory::Services,
            status,
            summary: "Printing is active, but automatic network printer discovery is not running."
                .into(),
            detail: format!(
                "{detail} Avahi helps discover driverless network printers automatically."
            ),
            suggestion: Some(
                "Enable and start avahi-daemon if you use network printers (systemctl enable --now avahi-daemon)."
                    .into(),
            ),
            needs_root: true,
        });
    }

    if cups == "active" && avahi == "active" {
        return Some(DoctorFinding {
            id: "services.printing".into(),
            category: DoctorCategory::Services,
            status: CheckStatus::Ok,
            summary: "Printing and automatic printer discovery services are running.".into(),
            detail,
            suggestion: None,
            needs_root: false,
        });
    }

    if matches!(cups, "inactive" | "failed" | "activating" | "deactivating") {
        return Some(DoctorFinding {
            id: "services.printing".into(),
            category: DoctorCategory::Services,
            status: CheckStatus::Info,
            summary: "The printing service is installed but not currently running.".into(),
            detail,
            suggestion: None,
            needs_root: false,
        });
    }

    Some(DoctorFinding {
        id: "services.printing".into(),
        category: DoctorCategory::Services,
        status: CheckStatus::Unknown,
        summary: "Could not determine the status of the printing services.".into(),
        detail,
        suggestion: None,
        needs_root: false,
    })
}

fn check_franken_debian_hygiene(root: &SysRoot) -> DoctorFinding {
    let mut issues = Vec::new();

    // 1. Inspect APT sources under SysRoot with two-way distro awareness.
    let src_report = sources::inspect(root);
    let distro = if distro::has_os_identity(root) {
        DistroProfile::detect_with_sources(root, Some(&src_report)).kind
    } else {
        DistroKind::Debian
    };

    let mut foreign_sources = BTreeSet::new();
    for finding in &src_report.findings {
        let is_debian_foreign_error = finding.severity == FindingSeverity::Error
            && matches!(
                finding.kind,
                FindingKind::UbuntuPpa | FindingKind::UbuntuReleaseOnDebian
            );
        let is_ubuntu_family_cross_distro_error = distro.is_ubuntu_family()
            && finding.severity == FindingSeverity::Error
            && finding.kind == FindingKind::MixedSuites;
        if is_debian_foreign_error || is_ubuntu_family_cross_distro_error {
            let loc = finding
                .source_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "APT sources".to_owned());
            foreign_sources.insert(format!("{loc}: {}", finding.summary));
        }
    }
    let is_foreign = |token: &str| {
        if distro.is_pure_debian() {
            plan::is_foreign_apt_origin(token)
        } else {
            plan::is_foreign_apt_origin_for_distro(token, distro)
        }
    };
    for entry in src_report.entries.iter().filter(|e| e.enabled) {
        let mut matched_tokens = BTreeSet::new();
        for uri in &entry.uris {
            if is_foreign(uri) {
                matched_tokens.insert(uri.as_str());
            }
        }
        for suite in &entry.suites {
            if is_foreign(suite) {
                matched_tokens.insert(suite.as_str());
            }
        }
        if !matched_tokens.is_empty() {
            let list: Vec<&str> = matched_tokens.into_iter().collect();
            foreign_sources.insert(format!(
                "{} (foreign origin: {})",
                entry.path.display(),
                list.join(", ")
            ));
        }
    }
    if !foreign_sources.is_empty() {
        let list: Vec<String> = foreign_sources.into_iter().collect();
        issues.push(format!("Foreign APT source(s): {}", list.join("; ")));
    }

    // 2. Inspect /etc/ld.so.conf.d/*.conf under SysRoot for unmanaged linker overrides.
    let mut unmanaged_ld = Vec::new();
    let canon_root = fs::canonicalize(root.base()).ok();
    if let Ok(entries) = fs::read_dir(root.path(LD_SO_CONF_D)) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !name.ends_with(".conf") || plan::is_standard_debian_ld_so_conf(&name) {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                // Debian/Ubuntu `update-alternatives` (`glx-alternative-nvidia`, etc.) links GL/EGL
                // drop-ins under `/etc/alternatives/`. Refuse escaping symlinks outside SysRoot.
                if let Ok(target) = fs::read_link(&path) {
                    if target.starts_with("/etc/alternatives/") {
                        continue;
                    }
                    if let Some(ref root_c) = canon_root {
                        let Ok(resolved) = fs::canonicalize(&path) else {
                            continue;
                        };
                        if !resolved.starts_with(root_c) {
                            unmanaged_ld.push(format!("{LD_SO_CONF_D}/{name}"));
                            continue;
                        }
                    } else {
                        continue;
                    }
                } else {
                    continue;
                }
            } else if !meta.is_file() {
                continue;
            }

            let Some(contents) = read_ld_so_conf_bounded(&path) else {
                unmanaged_ld.push(format!("{LD_SO_CONF_D}/{name}"));
                continue;
            };
            let has_marker = contents
                .lines()
                .any(|line| line.trim() == plan::LD_SO_CONF_MANAGED_MARKER);
            let allowed_pkg_dropin = is_debian_package_multiarch_ld_conf(&name, &contents)
                || (distro.is_ubuntu_family()
                    && is_ubuntu_package_multiarch_ld_conf(&name, &contents));
            if !has_marker && !allowed_pkg_dropin {
                unmanaged_ld.push(format!("{LD_SO_CONF_D}/{name}"));
            }
        }
    }
    if !unmanaged_ld.is_empty() {
        unmanaged_ld.sort();
        issues.push(format!(
            "Unmanaged /etc/ld.so.conf.d override(s) missing '{}': {}",
            plan::LD_SO_CONF_MANAGED_MARKER,
            unmanaged_ld.join(", ")
        ));
    }

    if !issues.is_empty() {
        let (summary, suggestion) = if distro.is_ubuntu_family() {
            (
                "Foreign APT repositories or unmanaged linker overrides were detected.".to_owned(),
                "Remove foreign cross-distribution APT sources and unmanaged /etc/ld.so.conf.d/*.conf files before upgrading.".to_owned(),
            )
        } else {
            (
                "Foreign APT repositories or unmanaged linker overrides were detected (FrankenDebian risk).".to_owned(),
                "Remove foreign non-Debian APT sources and unmanaged /etc/ld.so.conf.d/*.conf files before upgrading.".to_owned(),
            )
        };
        return DoctorFinding {
            id: "franken_debian.hygiene".into(),
            category: DoctorCategory::Packages,
            status: CheckStatus::Problem,
            summary,
            detail: issues.join("; "),
            suggestion: Some(suggestion),
            needs_root: true,
        };
    }

    DoctorFinding {
        id: "franken_debian.hygiene".into(),
        category: DoctorCategory::Packages,
        status: CheckStatus::Ok,
        summary: "No foreign APT origins or unmanaged dynamic linker overrides were found.".into(),
        detail: "Checked /etc/apt/sources.list* and /etc/ld.so.conf.d/ under system root.".into(),
        suggestion: None,
        needs_root: false,
    }
}

fn read_ld_so_conf_bounded(path: &std::path::Path) -> Option<String> {
    use std::io::Read as _;
    const MAX_LD_CONF_BYTES: u64 = 64 * 1024;
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_LD_CONF_BYTES {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_LD_CONF_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_LD_CONF_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn is_debian_package_multiarch_ld_conf(filename: &str, contents: &str) -> bool {
    let known_debian_pkg_dropin = (filename.starts_with("fakeroot-")
        && filename.ends_with(".conf")
        && filename.contains("-linux-gnu"))
        || (filename.starts_with("pipewire-jack-") && filename.ends_with(".conf"))
        || filename.ends_with("_GL.conf")
        || filename.ends_with("_EGL.conf");
    if !known_debian_pkg_dropin {
        return false;
    }
    ld_conf_only_system_lib_dirs(contents)
}

fn is_ubuntu_package_multiarch_ld_conf(filename: &str, contents: &str) -> bool {
    let known_ubuntu_pkg_dropin = (filename.ends_with("-linux-gnu.conf")
        && !filename.starts_with('.'))
        || (filename.ends_with(".conf") && filename.contains("-linux-gnu_nvidia"))
        || matches!(
            filename,
            "aarch64-linux-gnu.conf" | "000_i386-linux-gnu.conf"
        );
    if !known_ubuntu_pkg_dropin {
        return false;
    }
    ld_conf_only_system_lib_dirs(contents)
}

fn ld_conf_only_system_lib_dirs(contents: &str) -> bool {
    let mut saw_dir = false;
    for raw in contents.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !(line.starts_with("/usr/lib/") || line.starts_with("/lib/")) || line.contains("..") {
            return false;
        }
        saw_dir = true;
    }
    saw_dir
}

fn parse_dpkg_status_installed(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut pkg: Option<String> = None;
    let mut status: Option<String> = None;
    let mut arch: Option<String> = None;
    let mut version: Option<String> = None;

    let flush = |out: &mut Vec<(String, String, String)>,
                 pkg: &mut Option<String>,
                 status: &mut Option<String>,
                 arch: &mut Option<String>,
                 version: &mut Option<String>| {
        if let (Some(p), Some(st), Some(a), Some(v)) =
            (pkg.take(), status.take(), arch.take(), version.take())
        {
            let parts: Vec<&str> = st.split_whitespace().collect();
            let active_on_disk = matches!(
                parts.as_slice(),
                [
                    _,
                    _,
                    "installed"
                        | "unpacked"
                        | "half-configured"
                        | "half-installed"
                        | "triggers-awaited"
                        | "triggers-pending"
                ]
            );
            if active_on_disk {
                out.push((p, a, v));
            }
        }
    };

    for line in text.lines() {
        if line.trim().is_empty() {
            flush(&mut out, &mut pkg, &mut status, &mut arch, &mut version);
            continue;
        }
        if let Some(val) = line.strip_prefix("Package:") {
            pkg = Some(val.trim().to_owned());
        } else if let Some(val) = line.strip_prefix("Status:") {
            status = Some(val.trim().to_owned());
        } else if let Some(val) = line.strip_prefix("Architecture:") {
            arch = Some(val.trim().to_owned());
        } else if let Some(val) = line.strip_prefix("Version:") {
            version = Some(val.trim().to_owned());
        }
    }
    flush(&mut out, &mut pkg, &mut status, &mut arch, &mut version);
    out
}

fn check_multilib_i386(root: &SysRoot, runner: &dyn CommandRunner) -> Option<DoctorFinding> {
    let arch_text = fs::read_to_string(root.path(DPKG_ARCH_FILE)).ok()?;
    let has_i386 = arch_text.lines().any(|line| line.trim() == "i386");
    if !has_i386 {
        return None;
    }

    let installed_triples: Vec<(String, String, String)> =
        match fs::read_to_string(root.path(DPKG_STATUS_FILE)) {
            Ok(status_text) => parse_dpkg_status_installed(&status_text),
            Err(_) => dpkg::installed(runner)
                .unwrap_or_default()
                .into_iter()
                .filter(dpkg::Package::is_installed)
                .map(|p| (p.name, p.arch, p.version))
                .collect(),
        };

    let mut amd64_versions: BTreeMap<String, String> = BTreeMap::new();
    let mut i386_versions: BTreeMap<String, String> = BTreeMap::new();
    for (name, arch, version) in installed_triples {
        let base = name
            .split_once(':')
            .map_or(name.as_str(), |(b, _)| b)
            .to_owned();
        match arch.as_str() {
            "amd64" => {
                amd64_versions.insert(base, version);
            }
            "i386" => {
                i386_versions.insert(base, version);
            }
            _ => {}
        }
    }

    let mut skewed = Vec::new();
    let mut paired_count = 0usize;
    for (pkg, amd64_ver) in &amd64_versions {
        if let Some(i386_ver) = i386_versions.get(pkg) {
            paired_count += 1;
            if amd64_ver != i386_ver {
                skewed.push(format!("{pkg} (amd64={amd64_ver}, i386={i386_ver})"));
            }
        }
    }

    if !skewed.is_empty() {
        return Some(DoctorFinding {
            id: "multilib.i386".into(),
            category: DoctorCategory::Packages,
            status: CheckStatus::Warn,
            summary:
                "32-bit (i386) and 64-bit (amd64) installed package versions are out of sync."
                    .into(),
            detail: format!(
                "i386 multilib is enabled in {DPKG_ARCH_FILE}, and {} paired package(s) have mismatched versions: {}",
                skewed.len(),
                skewed.join(", ")
            ),
            suggestion: Some(
                "Run apt-get update and upgrade both amd64 and i386 siblings together so their versions match."
                    .into(),
            ),
            needs_root: true,
        });
    }

    Some(DoctorFinding {
        id: "multilib.i386".into(),
        category: DoctorCategory::Packages,
        status: CheckStatus::Ok,
        summary: "32-bit (i386) multilib packages are aligned with amd64.".into(),
        detail: format!(
            "i386 multilib is enabled in {DPKG_ARCH_FILE}; checked {paired_count} installed amd64/i386 package pair(s) with no version skew."
        ),
        suggestion: None,
        needs_root: false,
    })
}

fn read_installed_packages_passive(root: &SysRoot) -> Vec<dpkg::Package> {
    let Ok(text) = fs::read_to_string(root.path(DPKG_STATUS_FILE)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut pkg: Option<String> = None;
    let mut status: Option<String> = None;
    let mut arch: Option<String> = None;
    let mut version: Option<String> = None;
    let mut source: Option<String> = None;

    let flush = |out: &mut Vec<dpkg::Package>,
                 pkg: &mut Option<String>,
                 status: &mut Option<String>,
                 arch: &mut Option<String>,
                 version: &mut Option<String>,
                 source: &mut Option<String>| {
        let (Some(name), Some(st)) = (pkg.take(), status.take()) else {
            arch.take();
            version.take();
            source.take();
            return;
        };
        let a = arch.take().unwrap_or_default();
        let v = version.take().unwrap_or_default();
        let src = source
            .take()
            .and_then(|s| s.split_whitespace().next().map(str::to_owned))
            .unwrap_or_else(|| name.clone());
        let parts: Vec<&str> = st.split_whitespace().collect();
        let [want, err_flag, cur_state] = parts.as_slice() else {
            return;
        };
        let w = match *want {
            "install" => 'i',
            "hold" => 'h',
            "deinstall" => 'r',
            "purge" => 'p',
            _ => return,
        };
        let cur = match *cur_state {
            "installed" => 'i',
            "config-files" => 'c',
            "unpacked" => 'U',
            "half-installed" => 'H',
            "half-configured" => 'F',
            "triggers-awaited" => 'W',
            "triggers-pending" => 't',
            _ => return,
        };
        let err = if *err_flag == "reinstreq" { 'R' } else { ' ' };
        let abbrev = format!("{w}{cur}{err}");
        out.push(dpkg::Package {
            name,
            version: v,
            arch: a,
            status: abbrev,
            source: src,
        });
    };

    for line in text.lines() {
        if line.trim().is_empty() {
            flush(
                &mut out,
                &mut pkg,
                &mut status,
                &mut arch,
                &mut version,
                &mut source,
            );
            continue;
        }
        if let Some(val) = line.strip_prefix("Package:") {
            pkg = Some(val.trim().to_owned());
        } else if let Some(val) = line.strip_prefix("Status:") {
            status = Some(val.trim().to_owned());
        } else if let Some(val) = line.strip_prefix("Architecture:") {
            arch = Some(val.trim().to_owned());
        } else if let Some(val) = line.strip_prefix("Version:") {
            version = Some(val.trim().to_owned());
        } else if let Some(val) = line.strip_prefix("Source:") {
            source = Some(val.trim().to_owned());
        }
    }
    flush(
        &mut out,
        &mut pkg,
        &mut status,
        &mut arch,
        &mut version,
        &mut source,
    );
    out
}

fn check_hardware_amd(root: &SysRoot, ctx: &DoctorContext) -> Vec<DoctorFinding> {
    let installed = read_installed_packages_passive(root);
    let running_kernel = kernel::running(root).map(|k| k.release);
    // Only inspect process environment when running against the live host root ("/"),
    // never leaking host shell variables into isolated SysRoot tests or `--root` audits.
    let env_hsa = if root.base() == std::path::Path::new("/") {
        std::env::var("HSA_OVERRIDE_GFX_VERSION")
            .ok()
            .filter(|v| !v.trim().is_empty())
    } else {
        None
    };

    let report = amd::probe_amd_hardware(
        root,
        &installed,
        running_kernel.as_deref(),
        ctx.username.as_deref(),
        env_hsa.as_deref(),
    );

    if !report.has_amd_relevance() {
        return Vec::new();
    }

    let is_ubuntu_family =
        distro::has_os_identity(root) && DistroProfile::detect(root).kind.is_ubuntu_family();
    let linux_firmware_installed = installed.iter().any(|p| {
        p.is_installed()
            && (p.name == "linux-firmware" || p.name.starts_with("linux-firmware:"))
    });
    let effective_firmware_installed = if is_ubuntu_family {
        linux_firmware_installed || report.firmware_installed
    } else {
        report.firmware_installed
    };
    let firmware_pkg_name = if is_ubuntu_family {
        "linux-firmware"
    } else {
        "firmware-amd-graphics"
    };

    let mut findings = Vec::new();

    // 1. hardware.amd_driver
    if !report.gpus.is_empty() {
        let all_amdgpu = report
            .gpus
            .iter()
            .all(|g| g.kernel_driver.as_deref() == Some("amdgpu"));
        let gpu_desc: Vec<String> = report
            .gpus
            .iter()
            .map(|g| {
                format!(
                    "{} ({}, driver={})",
                    g.pci_slot,
                    g.device_id,
                    g.kernel_driver.as_deref().unwrap_or("none")
                )
            })
            .collect();

        if all_amdgpu && effective_firmware_installed {
            findings.push(DoctorFinding {
                id: "hardware.amd_driver".into(),
                category: DoctorCategory::Hardware,
                status: CheckStatus::Ok,
                summary: "AMD graphics driver is active.".into(),
                detail: format!(
                    "Detected AMD GPU(s): {}; {firmware_pkg_name} is installed.",
                    gpu_desc.join(", ")
                ),
                suggestion: None,
                needs_root: false,
            });
        } else if !all_amdgpu {
            let suggestion = if is_ubuntu_family {
                "Ensure the in-tree amdgpu kernel module is loaded and install linux-firmware."
            } else {
                "Ensure the in-tree amdgpu kernel module is loaded, enable non-free-firmware, and install firmware-amd-graphics."
            };
            findings.push(DoctorFinding {
                id: "hardware.amd_driver".into(),
                category: DoctorCategory::Hardware,
                status: CheckStatus::Problem,
                summary: "AMD graphics device is not using the amdgpu kernel driver.".into(),
                detail: format!(
                    "Detected AMD GPU(s): {}; {firmware_pkg_name} installed={}.",
                    gpu_desc.join(", "),
                    effective_firmware_installed
                ),
                suggestion: Some(suggestion.into()),
                needs_root: true,
            });
        } else {
            let suggestion = if is_ubuntu_family {
                "Install the linux-firmware package from the main repository."
            } else {
                "Enable the non-free-firmware component in APT sources and install firmware-amd-graphics."
            };
            findings.push(DoctorFinding {
                id: "hardware.amd_driver".into(),
                category: DoctorCategory::Hardware,
                status: CheckStatus::Problem,
                summary: "AMD graphics firmware package is missing.".into(),
                detail: format!(
                    "Detected AMD GPU(s): {}; {firmware_pkg_name} is not installed.",
                    gpu_desc.join(", ")
                ),
                suggestion: Some(suggestion.into()),
                needs_root: true,
            });
        }
    }

    // 2. hardware.amd_dkms_conflict
    if report.amdgpu_dkms_installed {
        let kernel_note = match running_kernel.as_deref() {
            Some(k) => format!("Running kernel is {k}."),
            None => "Running kernel release could not be read.".to_owned(),
        };
        let dkms_detail = if is_ubuntu_family {
            format!(
                "amdgpu-dkms or amdgpu-core is installed. {kernel_note} Out-of-tree AMD DKMS modules risk build failures, Secure Boot MOK friction, and breakage on Ubuntu HWE (6.14+/6.17+) and CachyOS kernels."
            )
        } else {
            format!(
                "amdgpu-dkms or amdgpu-core is installed. {kernel_note} Out-of-tree AMD DKMS modules risk build failures, Secure Boot MOK friction, and breakage on Debian 6.14+/7.x and CachyOS kernels."
            )
        };
        findings.push(DoctorFinding {
            id: "hardware.amd_dkms_conflict".into(),
            category: DoctorCategory::Hardware,
            status: CheckStatus::Problem,
            summary:
                "Out-of-tree amdgpu-dkms is installed and conflicts with the built-in Linux AMD driver."
                    .into(),
            detail: dkms_detail,
            suggestion: Some(
                "Remove amdgpu-dkms and any repo.radeon.com APT sources to restore the built-in Linux amdgpu driver."
                    .into(),
            ),
            needs_root: true,
        });
    }

    // 3. packages.amd_foreign_repo
    let relevant_foreign_amd_repos: Vec<&String> = if is_ubuntu_family {
        // On Ubuntu/Mint/Pop!_OS, kisak/oibaf are Ubuntu Mesa PPAs; only out-of-tree
        // repo.radeon.com conflicts with the in-tree kernel amdgpu stack.
        report
            .foreign_amd_repos
            .iter()
            .filter(|r| r.to_ascii_lowercase().contains("repo.radeon.com"))
            .collect()
    } else {
        report.foreign_amd_repos.iter().collect()
    };
    if !relevant_foreign_amd_repos.is_empty() {
        let joined = relevant_foreign_amd_repos
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let (summary, suggestion) = if is_ubuntu_family {
            (
                "An out-of-tree Radeon graphics repository is configured and risks driver conflicts."
                    .to_owned(),
                "Disable repo.radeon.com and keep the in-tree Linux amdgpu driver and distribution Mesa."
                    .to_owned(),
            )
        } else {
            (
                "An Ubuntu-targeted graphics repository is configured on Debian and risks system breakage."
                    .to_owned(),
                "Disable the foreign repository and keep Debian native Mesa or containerized ROCm."
                    .to_owned(),
            )
        };
        findings.push(DoctorFinding {
            id: "packages.amd_foreign_repo".into(),
            category: DoctorCategory::Packages,
            status: CheckStatus::Problem,
            summary,
            detail: format!("Foreign AMD/Mesa APT source(s) detected: {joined}."),
            suggestion: Some(suggestion),
            needs_root: true,
        });
    }

    // 4. hardware.mesa_multiarch_parity
    if report.mesa_multiarch_coherent == Some(false) {
        let parity = amd::inspect_mesa_multiarch_parity(root, &installed);
        let status = if !parity.skewed_pairs.is_empty() {
            CheckStatus::Problem
        } else {
            CheckStatus::Warn
        };
        let mut parts = Vec::new();
        if !parity.skewed_pairs.is_empty() {
            parts.push(format!("Version skew: {}", parity.skewed_pairs.join(", ")));
        }
        if !parity.missing_i386.is_empty() {
            parts.push(format!(
                "Missing 32-bit packages: {}",
                parity.missing_i386.join(", ")
            ));
        }
        let mesa_suggestion = if is_ubuntu_family {
            "Install or synchronize matching i386 Mesa packages from Ubuntu's universe and updates/HWE repositories."
        } else {
            "Install or synchronize matching i386 Mesa packages from Debian."
        };
        findings.push(DoctorFinding {
            id: "hardware.mesa_multiarch_parity".into(),
            category: DoctorCategory::Hardware,
            status,
            summary:
                "32-bit Mesa libraries are missing or out of sync with 64-bit Mesa, which breaks Steam and 32-bit games."
                    .into(),
            detail: parts.join("; "),
            suggestion: Some(mesa_suggestion.into()),
            needs_root: true,
        });
    }

    // 5. hardware.amd_opencl_conflict
    let has_mesa_icd = report
        .opencl_icds
        .iter()
        .any(|f| f.eq_ignore_ascii_case("rusticl.icd") || f.eq_ignore_ascii_case("mesa.icd"));
    let has_amd_icd = report
        .opencl_icds
        .iter()
        .any(|f| f.eq_ignore_ascii_case("amdocl64.icd"));
    let has_icd_conflict = has_mesa_icd && has_amd_icd;
    if has_icd_conflict || !report.global_rocm_ld_so_conf.is_empty() || report.libamdhip64_5_broken
    {
        let mut parts = Vec::new();
        if has_icd_conflict {
            parts.push(format!(
                "Coexisting OpenCL ICDs in {}: {} (risks DaVinci Resolve and OpenCL loader collisions)",
                amd::OPENCL_VENDORS_DIR,
                report.opencl_icds.join(", ")
            ));
        }
        if !report.global_rocm_ld_so_conf.is_empty() {
            parts.push(format!(
                "Global /opt/rocm linker path(s) in {}: {} (leaks ROCm libraries into desktop processes)",
                amd::LD_SO_CONF_D,
                report.global_rocm_ld_so_conf.join(", ")
            ));
        }
        if report.libamdhip64_5_broken {
            parts.push(
                "Broken legacy libamdhip64-5 or conflicting rocm-opencl-icd/mesa-opencl-icd package state detected"
                    .to_owned(),
            );
        }
        findings.push(DoctorFinding {
            id: "hardware.amd_opencl_conflict".into(),
            category: DoctorCategory::Hardware,
            status: CheckStatus::Warn,
            summary: "Conflicting AMD OpenCL drivers or global ROCm library paths were detected."
                .into(),
            detail: parts.join("; "),
            suggestion: Some(
                "Use rocm-opencl-icd alone (removing mesa-opencl-icd) or isolate /opt/rocm to a per-app wrapper without /etc/ld.so.conf.d."
                    .into(),
            ),
            needs_root: true,
        });
    }

    // 6. hardware.amd_compute_groups
    if !report.compute_groups_missing.is_empty() {
        let user = ctx.username.as_deref().unwrap_or("<user>");
        findings.push(DoctorFinding {
            id: "hardware.amd_compute_groups".into(),
            category: DoctorCategory::Hardware,
            status: CheckStatus::Warn,
            summary:
                "Your account is not in the video and render groups required for AMD GPU compute."
                    .into(),
            detail: format!(
                "/dev/kfd and AMD compute/container packages are present, but account '{user}' is missing from group(s): {}.",
                report.compute_groups_missing.join(", ")
            ),
            suggestion: Some(format!(
                "Run usermod -aG video,render {user} and log back in."
            )),
            needs_root: true,
        });
    }

    // 7. hardware.amd_hsa_override
    if let Some(override_val) = &report.hsa_override_gfx_version {
        let (is_warn, detail) = amd::assess_hsa_override(override_val, &report.gpus);
        findings.push(DoctorFinding {
            id: "hardware.amd_hsa_override".into(),
            category: DoctorCategory::Hardware,
            status: if is_warn {
                CheckStatus::Warn
            } else {
                CheckStatus::Info
            },
            summary:
                "HSA_OVERRIDE_GFX_VERSION is active and overrides AMD GPU architecture detection."
                    .into(),
            detail,
            suggestion: Some(
                "Avoid cross-generation overrides; on hybrid Ryzen iGPU + dGPU systems use per-device HSA_OVERRIDE_GFX_VERSION_<idx> or HIP_VISIBLE_DEVICES."
                    .into(),
            ),
            needs_root: false,
        });
    }

    // 8. hardware.amd_dmem_vram
    if !report.gpus.is_empty() {
        if report.dmem_cgroup_active {
            findings.push(DoctorFinding {
                id: "hardware.amd_dmem_vram".into(),
                category: DoctorCategory::Hardware,
                status: CheckStatus::Ok,
                summary: "Kernel VRAM cgroup protection (dmem) is available for AMD graphics."
                    .into(),
                detail: format!(
                    "The cgroup v2 'dmem' controller is active in {}.",
                    amd::CGROUP_CONTROLLERS
                ),
                suggestion: None,
                needs_root: false,
            });
        } else {
            findings.push(DoctorFinding {
                id: "hardware.amd_dmem_vram".into(),
                category: DoctorCategory::Hardware,
                status: CheckStatus::Info,
                summary: "Kernel VRAM cgroup protection (dmem) is not active on this kernel."
                    .into(),
                detail: format!(
                    "The cgroup v2 'dmem' controller was not listed in {}.",
                    amd::CGROUP_CONTROLLERS
                ),
                suggestion: None,
                needs_root: false,
            });
        }
    }

    findings
}

fn check_scheduler_conflict(root: &SysRoot, profile: &DistroProfile) -> Option<DoctorFinding> {
    if !profile.kind.is_ubuntu_family() || !profile.system76_scheduler_present {
        return None;
    }

    let installed = read_installed_packages_passive(root);
    let has_pkg = |pred: &dyn Fn(&str) -> bool| {
        installed
            .iter()
            .any(|p| p.is_installed() && pred(p.name.as_str()))
    };

    let ananicy_present = has_pkg(&|n| n == "ananicy-cpp")
        || root.path("/usr/bin/ananicy-cpp").is_file()
        || root
            .path("/etc/systemd/system/multi-user.target.wants/ananicy-cpp.service")
            .exists()
        || root
            .path("/etc/systemd/system/ananicy-cpp.service")
            .exists();

    let scx_active_sysfs = fs::read_to_string(root.path("/sys/kernel/sched_ext/state"))
        .ok()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("enabled"));
    let scx_present = scx_active_sysfs
        || has_pkg(&|n| matches!(n, "scx" | "scx-scheds" | "scx-loader") || n.starts_with("scx_"))
        || root.path("/usr/bin/scx_loader").is_file()
        || root.path("/usr/bin/scxctl").is_file()
        || root
            .path("/etc/systemd/system/multi-user.target.wants/scx.service")
            .exists()
        || root
            .path("/etc/systemd/system/multi-user.target.wants/scx_loader.service")
            .exists();

    let mut conflicts = Vec::new();
    if ananicy_present {
        conflicts.push("ananicy-cpp");
    }
    if scx_present {
        conflicts.push("scx (sched-ext)");
    }
    if conflicts.is_empty() {
        return None;
    }

    Some(DoctorFinding {
        id: "services.scheduler_conflict".into(),
        category: DoctorCategory::Services,
        status: CheckStatus::Warn,
        summary: "Conflicting process schedulers are active or installed alongside system76-scheduler."
            .into(),
        detail: format!(
            "{} has system76-scheduler present together with {}; running multiple scheduler policies at the same time causes competing nice/BPF priorities.",
            profile.kind.display_name(),
            conflicts.join(" and ")
        ),
        suggestion: Some(
            "Keep system76-scheduler on Pop!_OS and remove or disable competing ananicy-cpp or scx daemons."
                .into(),
        ),
        needs_root: true,
    })
}

fn scan_dir_for_sandboxed_apps(dir: &std::path::Path, depth: usize, found: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(128) {
        if found.len() >= 8 {
            return;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if meta.file_type().is_file() {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".appimage") || lower == "chrome-sandbox" {
                found.push(name.to_owned());
            }
        } else if meta.file_type().is_dir() && depth > 0 {
            scan_dir_for_sandboxed_apps(&path, depth - 1, found);
        }
    }
}

fn check_apparmor_userns(
    root: &SysRoot,
    profile: &DistroProfile,
    ctx: &DoctorContext,
) -> Option<DoctorFinding> {
    if !profile.kind.is_ubuntu_family() {
        return None;
    }

    let restrict = fs::read_to_string(root.path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"))
        .ok()?;
    if restrict.trim() != "1" {
        return None;
    }

    let mut detected = Vec::new();
    scan_dir_for_sandboxed_apps(&root.path("/opt"), 1, &mut detected);
    scan_dir_for_sandboxed_apps(&root.path("/usr/local/bin"), 0, &mut detected);

    if let Some(user) = ctx.username.as_deref()
        && !user.is_empty()
        && !user.contains('/')
        && !user.contains("..")
        && user != "."
    {
        for sub in ["Applications", "AppImages", ".local/bin"] {
            scan_dir_for_sandboxed_apps(
                &root.path(format!("/home/{user}/{sub}")),
                1,
                &mut detected,
            );
        }
    }

    if detected.is_empty() {
        return None;
    }

    detected.sort();
    detected.dedup();

    Some(DoctorFinding {
        id: "desktop.apparmor_userns".into(),
        category: DoctorCategory::Desktop,
        status: CheckStatus::Info,
        summary:
            "Ubuntu AppArmor restricts unprivileged user namespaces for sandboxed AppImages."
                .into(),
        detail: format!(
            "kernel.apparmor_restrict_unprivileged_userns=1 is active on {} while AppImage/Electron sandbox binaries were detected ({}). Apps without a matching /etc/apparmor.d/ profile may fail to start their Chromium/Electron sandbox.",
            profile.kind.display_name(),
            detected.join(", ")
        ),
        suggestion: Some(
            "If an Electron AppImage fails to launch, add a targeted local AppArmor profile under /etc/apparmor.d/ rather than disabling AppArmor restrictions system-wide."
                .into(),
        ),
        needs_root: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sysroot::SECURE_BOOT_EFIVAR;
    use crate::testkit::{FakeRunner, Fixture, TempDir};

    fn fixture(stdout: &str, stderr: &str, code: i32) -> Fixture {
        Fixture {
            id: "doctor/test".into(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            code,
        }
    }

    fn write_file(root: &SysRoot, rel: &str, contents: &[u8]) {
        let p = root.path(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(&p, contents).expect("write");
    }

    fn healthy_desktop_root() -> (TempDir, SysRoot) {
        let tmp = TempDir::new("doctor-healthy").expect("tmp");
        let root = SysRoot::at(tmp.path());
        write_file(&root, "/proc/locks", b"");
        write_file(&root, "/usr/bin/sddm", b"");
        write_file(
            &root,
            "/usr/share/wayland-sessions/plasma.desktop",
            b"[Desktop Entry]\nName=Plasma\n",
        );
        write_file(&root, ETC_GROUP, b"sudo:x:27:alice\n");
        (tmp, root)
    }

    fn healthy_runner() -> FakeRunner {
        FakeRunner::new()
            .on(&["dpkg", "--audit"], fixture("", "", 0))
            .on(
                &[
                    "systemctl",
                    "--user",
                    "is-active",
                    "pipewire.service",
                    "wireplumber.service",
                ],
                fixture("active\nactive\n", "", 0),
            )
            .on(&["id", "-Gn"], fixture("alice sudo video\n", "", 0))
    }

    fn find<'a>(report: &'a DoctorReport, id: &str) -> &'a DoctorFinding {
        report
            .findings
            .iter()
            .find(|f| f.id == id)
            .expect("finding present")
    }

    #[test]
    fn healthy_desktop_with_sudo_user_is_ok() {
        let (_tmp, root) = healthy_desktop_root();
        let runner = healthy_runner();
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };

        let report = run(&root, &runner, &ctx);
        assert_eq!(report.overall, CheckStatus::Ok, "{:#?}", report.findings);
        assert_eq!(find(&report, "packages.dpkg").status, CheckStatus::Ok);
        assert_eq!(find(&report, "desktop.sound").status, CheckStatus::Ok);
        assert_eq!(find(&report, "desktop.session").status, CheckStatus::Ok);
        assert_eq!(
            find(&report, "privileges.sudo_group").status,
            CheckStatus::Ok
        );
        assert_eq!(find(&report, "boot.reboot").status, CheckStatus::Ok);
        assert_eq!(find(&report, "boot.secureboot").status, CheckStatus::Ok);
        // No NVIDIA loaded and no CUPS installed -> omitted cleanly.
        assert!(report.findings.iter().all(|f| f.id != "hardware.nvidia"));
        assert!(report.findings.iter().all(|f| f.id != "services.printing"));
        // Zero mokutil or sudo calls ever.
        assert_eq!(runner.calls_to("mokutil").len(), 0);
        assert_eq!(runner.calls_to("sudo").len(), 0);
    }

    #[test]
    fn inactive_and_failed_sound_services_suggest_user_restart() {
        let (_tmp, root) = healthy_desktop_root();
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };

        let r_inactive = healthy_runner().on(
            &[
                "systemctl",
                "--user",
                "is-active",
                "pipewire.service",
                "wireplumber.service",
            ],
            fixture("active\ninactive\n", "", 3),
        );
        let rep = run(&root, &r_inactive, &ctx);
        let sound = find(&rep, "desktop.sound");
        assert_eq!(sound.status, CheckStatus::Warn);
        assert!(!sound.needs_root);
        assert_eq!(
            sound.suggestion.as_deref(),
            Some("Restart sound services (systemctl --user restart pipewire wireplumber)")
        );

        let r_failed = healthy_runner().on(
            &[
                "systemctl",
                "--user",
                "is-active",
                "pipewire.service",
                "wireplumber.service",
            ],
            fixture("failed\ninactive\n", "", 3),
        );
        let rep_failed = run(&root, &r_failed, &ctx);
        let sound_failed = find(&rep_failed, "desktop.sound");
        assert_eq!(sound_failed.status, CheckStatus::Problem);
        assert!(!sound_failed.needs_root);

        // No user D-Bus -> Unknown, never falsely Ok.
        let r_no_dbus = healthy_runner().on(
            &[
                "systemctl",
                "--user",
                "is-active",
                "pipewire.service",
                "wireplumber.service",
            ],
            fixture("", "Failed to connect to bus: No medium found\n", 1),
        );
        let rep_unknown = run(&root, &r_no_dbus, &ctx);
        assert_eq!(
            find(&rep_unknown, "desktop.sound").status,
            CheckStatus::Unknown
        );
    }

    #[test]
    fn display_manager_with_zero_desktop_sessions_is_problem() {
        let tmp = TempDir::new("doctor-empty-dm").expect("tmp");
        let root = SysRoot::at(tmp.path());
        write_file(&root, "/usr/bin/sddm", b"");
        fs::create_dir_all(root.path(WAYLAND_SESSIONS_DIR)).expect("mkdir");
        fs::create_dir_all(root.path(X_SESSIONS_DIR)).expect("mkdir");

        let runner = healthy_runner();
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: false,
        };

        let report = run(&root, &runner, &ctx);
        let session = find(&report, "desktop.session");
        assert_eq!(session.status, CheckStatus::Problem);
        assert!(session.needs_root);
        assert_eq!(report.overall, CheckStatus::Problem);
        // Non-graphical context skips desktop.sound.
        assert!(report.findings.iter().all(|f| f.id != "desktop.sound"));
    }

    #[test]
    fn nvidia_modeset_y_n_unknown_and_absent() {
        let (_tmp, root) = healthy_desktop_root();
        let runner = healthy_runner();
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };

        // Absent -> no finding.
        let rep_absent = run(&root, &runner, &ctx);
        assert!(
            rep_absent
                .findings
                .iter()
                .all(|f| f.id != "hardware.nvidia")
        );

        // Loaded, modeset missing -> Unknown.
        write_file(&root, check::NVIDIA_VERSION, b"580.95.05\n");
        let rep_missing = run(&root, &runner, &ctx);
        assert_eq!(
            find(&rep_missing, "hardware.nvidia").status,
            CheckStatus::Unknown
        );

        // Loaded, modeset=N -> Warn suggesting nvidia-drm.modeset=1.
        write_file(&root, NVIDIA_DRM_MODESET, b"N\n");
        let rep_off = run(&root, &runner, &ctx);
        let nv_off = find(&rep_off, "hardware.nvidia");
        assert_eq!(nv_off.status, CheckStatus::Warn);
        assert!(nv_off.needs_root);
        assert!(
            nv_off
                .suggestion
                .as_deref()
                .is_some_and(|s| s.contains("nvidia-drm.modeset=1"))
        );

        // Loaded, modeset=Y -> Ok.
        write_file(&root, NVIDIA_DRM_MODESET, b"Y\n");
        let rep_on = run(&root, &runner, &ctx);
        assert_eq!(find(&rep_on, "hardware.nvidia").status, CheckStatus::Ok);
    }

    #[test]
    fn sudo_group_missing_via_id_and_etc_group_fallback_and_root_skip() {
        let (_tmp, root) = healthy_desktop_root();
        let ctx = DoctorContext {
            username: Some("bob".into()),
            graphical_session: true,
        };

        // Via id -Gn (bob not in sudo).
        let r_no_sudo = healthy_runner().on(&["id", "-Gn"], fixture("bob video audio\n", "", 0));
        let rep = run(&root, &r_no_sudo, &ctx);
        let privs = find(&rep, "privileges.sudo_group");
        assert_eq!(privs.status, CheckStatus::Warn);
        assert!(privs.needs_root);
        assert_eq!(
            privs.summary,
            "Your account cannot install updates. Ask the person who knows the root password to add you to the sudo group once."
        );

        // Fallback to /etc/group when id is unavailable (bob not in sudo, alice is).
        let r_no_id = healthy_runner().not_installed("id");
        let rep_bob = run(&root, &r_no_id, &ctx);
        let privs_bob = find(&rep_bob, "privileges.sudo_group");
        assert_eq!(privs_bob.status, CheckStatus::Warn);
        assert!(privs_bob.detail.contains(ETC_GROUP));

        let ctx_alice = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };
        let rep_alice = run(&root, &r_no_id, &ctx_alice);
        assert_eq!(
            find(&rep_alice, "privileges.sudo_group").status,
            CheckStatus::Ok
        );

        // Root user emits Ok without calling id.
        let r_root = FakeRunner::new().on(&["dpkg", "--audit"], fixture("", "", 0));
        let ctx_root = DoctorContext {
            username: Some("root".into()),
            graphical_session: false,
        };
        let rep_root = run(&root, &r_root, &ctx_root);
        assert_eq!(
            find(&rep_root, "privileges.sudo_group").status,
            CheckStatus::Ok
        );
        assert_eq!(r_root.calls_to("id").len(), 0);
    }

    #[test]
    fn interrupted_dpkg_and_reboot_required_and_secureboot_enabled() {
        let (_tmp, root) = healthy_desktop_root();
        write_file(&root, "/var/lib/dpkg/updates/0001", b"");
        write_file(
            &root,
            check::REBOOT_REQUIRED,
            b"*** System restart required ***\n",
        );
        write_file(&root, check::REBOOT_REQUIRED_PKGS, b"linux-image-amd64\n");
        write_file(&root, SECURE_BOOT_EFIVAR, &[6, 0, 0, 0, 1]);

        let runner = healthy_runner();
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };

        let report = run(&root, &runner, &ctx);
        let pkg = find(&report, "packages.dpkg");
        assert_eq!(pkg.status, CheckStatus::Problem);
        assert!(pkg.needs_root);
        assert!(pkg.suggestion.is_some());

        let rb = find(&report, "boot.reboot");
        assert_eq!(rb.status, CheckStatus::Info);
        assert!(rb.detail.contains("linux-image-amd64"));

        let sb = find(&report, "boot.secureboot");
        assert_eq!(sb.status, CheckStatus::Ok);
        assert!(sb.summary.contains("Secure Boot is enabled"));
        assert_eq!(runner.calls_to("mokutil").len(), 0);
        assert_eq!(report.overall, CheckStatus::Problem);
    }

    #[test]
    fn printing_cups_active_without_avahi_emits_hint() {
        let (_tmp, root) = healthy_desktop_root();
        write_file(&root, CUPSD, b"");

        let runner = healthy_runner().on(
            &[
                "systemctl",
                "is-active",
                "cups.service",
                "avahi-daemon.service",
            ],
            fixture("active\ninactive\n", "", 3),
        );
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };

        let report = run(&root, &runner, &ctx);
        let printing = find(&report, "services.printing");
        assert_eq!(printing.status, CheckStatus::Info);
        assert!(printing.detail.contains("Avahi"));
        assert!(printing.needs_root);
        assert_eq!(report.overall, CheckStatus::Info);
    }

    #[test]
    fn json_and_plain_formatting() {
        let (_tmp, root) = healthy_desktop_root();
        write_file(&root, check::NVIDIA_VERSION, b"580.95.05\n");
        write_file(&root, NVIDIA_DRM_MODESET, b"N\n");

        let runner = healthy_runner();
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };

        let report = run(&root, &runner, &ctx);
        let json = report.to_json();
        assert_eq!(json["overall"], "warn");
        let arr = json["findings"].as_array().expect("findings array");
        assert!(arr.iter().any(|f| {
            f["id"] == "hardware.nvidia"
                && f["category"] == "hardware"
                && f["status"] == "warn"
                && f["needs_root"] == true
        }));

        let plain = report.format_plain();
        assert!(plain.starts_with("Overall: warn\n"));
        assert!(plain.contains("[WARN] hardware.nvidia (hardware):"));
        assert!(plain.contains("nvidia-drm.modeset=1"));
        assert!(plain.contains("(requires administrator privileges)"));
    }

    #[test]
    fn franken_debian_hygiene_flags_foreign_sources_and_unmanaged_ld_so_conf() {
        let (_tmp, root) = healthy_desktop_root();
        let runner = healthy_runner();
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };

        // Clean Debian sources + standard & managed ld.so.conf.d -> Ok.
        write_file(
            &root,
            "/etc/apt/sources.list.d/debian.sources",
            b"Types: deb\nURIs: https://deb.debian.org/debian\nSuites: sid\nComponents: main non-free-firmware\n",
        );
        write_file(
            &root,
            "/etc/ld.so.conf.d/x86_64-linux-gnu.conf",
            b"/usr/local/lib/x86_64-linux-gnu\n",
        );
        write_file(
            &root,
            "/etc/ld.so.conf.d/99-managed.conf",
            format!("{}\n/opt/custom/lib\n", plan::LD_SO_CONF_MANAGED_MARKER).as_bytes(),
        );
        let clean = run(&root, &runner, &ctx);
        assert_eq!(
            find(&clean, "franken_debian.hygiene").status,
            CheckStatus::Ok
        );

        // Add Ubuntu/kisak PPA + unmanaged ld.so.conf.d -> Problem.
        write_file(
            &root,
            "/etc/apt/sources.list.d/kisak.list",
            b"deb https://ppa.launchpadcontent.net/kisak/kisak-mesa/ubuntu noble main\n",
        );
        write_file(
            &root,
            "/etc/ld.so.conf.d/99-rogue.conf",
            b"/opt/rogue/lib\n",
        );
        let dirty = run(&root, &runner, &ctx);
        let hygiene = find(&dirty, "franken_debian.hygiene");
        assert_eq!(hygiene.status, CheckStatus::Problem);
        assert!(hygiene.needs_root);
        assert!(hygiene.detail.contains("kisak"));
        assert!(hygiene.detail.contains("/etc/ld.so.conf.d/99-rogue.conf"));
    }

    #[test]
    fn multilib_i386_omitted_without_arch_and_flags_paired_version_skew() {
        let (_tmp, root) = healthy_desktop_root();
        let runner = healthy_runner();
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };

        // Without /var/lib/dpkg/arch -> omitted cleanly.
        let no_arch = run(&root, &runner, &ctx);
        assert!(no_arch.findings.iter().all(|f| f.id != "multilib.i386"));

        // Enable i386 with aligned paired packages -> Ok.
        write_file(&root, DPKG_ARCH_FILE, b"amd64\ni386\n");
        write_file(
            &root,
            DPKG_STATUS_FILE,
            b"Package: libgl1\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.7.0-1\n\n\
              Package: libgl1\nStatus: install ok installed\nArchitecture: i386\nVersion: 1.7.0-1\n\n\
              Package: mangohud\nStatus: install ok installed\nArchitecture: amd64\nVersion: 0.7.2-1\n\n\
              Package: mangohud\nStatus: install ok installed\nArchitecture: i386\nVersion: 0.7.2-1\n",
        );
        let aligned = run(&root, &runner, &ctx);
        let ml_ok = find(&aligned, "multilib.i386");
        assert_eq!(ml_ok.status, CheckStatus::Ok);
        assert!(
            ml_ok
                .detail
                .contains("2 installed amd64/i386 package pair(s)")
        );

        // Introduce skew on mesa-vulkan-drivers and libstdc++6 -> Warn.
        write_file(
            &root,
            DPKG_STATUS_FILE,
            b"Package: mesa-vulkan-drivers\nStatus: install ok installed\nArchitecture: amd64\nVersion: 25.0.1-1\n\n\
              Package: mesa-vulkan-drivers\nStatus: install ok installed\nArchitecture: i386\nVersion: 24.3.4-1\n\n\
              Package: libstdc++6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 14.2.0-19\n\n\
              Package: libstdc++6\nStatus: install ok installed\nArchitecture: i386\nVersion: 14.2.0-18\n",
        );
        let skewed = run(&root, &runner, &ctx);
        let ml_warn = find(&skewed, "multilib.i386");
        assert_eq!(ml_warn.status, CheckStatus::Warn);
        assert!(ml_warn.needs_root);
        assert!(ml_warn.detail.contains("mesa-vulkan-drivers"));
        assert!(ml_warn.detail.contains("libstdc++6"));
    }

    #[test]
    fn amd_checks_stay_completely_quiet_on_non_amd_hosts() {
        let (_tmp, root) = healthy_desktop_root();
        let runner = healthy_runner();
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };

        let report = run(&root, &runner, &ctx);
        for id in [
            "hardware.amd_driver",
            "hardware.amd_dkms_conflict",
            "packages.amd_foreign_repo",
            "hardware.mesa_multiarch_parity",
            "hardware.amd_opencl_conflict",
            "hardware.amd_compute_groups",
            "hardware.amd_hsa_override",
            "hardware.amd_dmem_vram",
        ] {
            assert!(
                report.findings.iter().all(|f| f.id != id),
                "unexpected AMD finding {id} on non-AMD host"
            );
        }
    }

    #[test]
    fn amd_checks_report_healthy_amd_host_and_all_eight_checks_on_conflicts() {
        let (_tmp, root) = healthy_desktop_root();
        let runner = healthy_runner();
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };

        // Healthy AMD GPU + firmware + dmem active.
        write_file(
            &root,
            "/sys/bus/pci/devices/0000:03:00.0/vendor",
            b"0x1002\n",
        );
        write_file(
            &root,
            "/sys/bus/pci/devices/0000:03:00.0/class",
            b"0x030000\n",
        );
        write_file(
            &root,
            "/sys/bus/pci/devices/0000:03:00.0/device",
            b"0x744c\n",
        );
        write_file(
            &root,
            "/sys/bus/pci/devices/0000:03:00.0/uevent",
            b"DRIVER=amdgpu\n",
        );
        write_file(
            &root,
            "/sys/fs/cgroup/cgroup.controllers",
            b"cpu io memory dmem\n",
        );
        write_file(
            &root,
            DPKG_STATUS_FILE,
            b"Package: firmware-amd-graphics\nStatus: install ok installed\nArchitecture: all\nVersion: 20250410-2\n\n",
        );

        let healthy = run(&root, &runner, &ctx);
        assert_eq!(
            find(&healthy, "hardware.amd_driver").status,
            CheckStatus::Ok
        );
        assert_eq!(
            find(&healthy, "hardware.amd_dmem_vram").status,
            CheckStatus::Ok
        );
        assert!(
            healthy
                .findings
                .iter()
                .all(|f| f.id != "hardware.amd_dkms_conflict")
        );

        // Now trigger all 8 AMD checks simultaneously.
        write_file(&root, "/proc/sys/kernel/osrelease", b"6.18.2-2-cachyos\n");
        write_file(&root, "/dev/kfd", b"");
        write_file(&root, DPKG_ARCH_FILE, b"amd64\ni386\n");
        write_file(
            &root,
            "/etc/apt/sources.list.d/radeon.list",
            b"deb https://repo.radeon.com/amdgpu/6.4/ubuntu noble main\n",
        );
        write_file(
            &root,
            "/etc/OpenCL/vendors/rusticl.icd",
            b"libRusticlOpenCL.so.1\n",
        );
        write_file(
            &root,
            "/etc/OpenCL/vendors/amdocl64.icd",
            b"libamdocl64.so\n",
        );
        write_file(&root, "/etc/ld.so.conf.d/rocm.conf", b"/opt/rocm/lib\n");
        write_file(
            &root,
            ETC_GROUP,
            b"sudo:x:27:alice\nvideo:x:44:bob\nrender:x:105:bob\n",
        );
        write_file(
            &root,
            "/etc/environment",
            b"HSA_OVERRIDE_GFX_VERSION=10.3.0\n",
        );
        write_file(
            &root,
            "/sys/fs/cgroup/cgroup.controllers",
            b"cpu io memory\n",
        );
        write_file(
            &root,
            DPKG_STATUS_FILE,
            b"Package: amdgpu-dkms\nStatus: install ok installed\nArchitecture: all\nVersion: 6.10.5\n\n\
              Package: mesa-vulkan-drivers\nStatus: install ok installed\nArchitecture: amd64\nVersion: 26.2.6-1\n\n\
              Package: mesa-vulkan-drivers\nStatus: install ok installed\nArchitecture: i386\nVersion: 26.1.6-1\n\n\
              Package: libamdhip64-6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 6.4.3-6\n\n",
        );

        let full = run(&root, &runner, &ctx);
        assert_eq!(
            find(&full, "hardware.amd_driver").status,
            CheckStatus::Problem
        );
        assert_eq!(
            find(&full, "hardware.amd_dkms_conflict").status,
            CheckStatus::Problem
        );
        assert_eq!(
            find(&full, "packages.amd_foreign_repo").status,
            CheckStatus::Problem
        );
        assert_eq!(
            find(&full, "hardware.mesa_multiarch_parity").status,
            CheckStatus::Problem
        );
        assert_eq!(
            find(&full, "hardware.amd_opencl_conflict").status,
            CheckStatus::Warn
        );
        assert_eq!(
            find(&full, "hardware.amd_compute_groups").status,
            CheckStatus::Warn
        );
        assert_eq!(
            find(&full, "hardware.amd_hsa_override").status,
            CheckStatus::Warn
        );
        assert_eq!(
            find(&full, "hardware.amd_dmem_vram").status,
            CheckStatus::Info
        );
    }

    #[test]
    fn desktop_session_detects_usr_sbin_gdm3_and_ignores_masked_display_manager_symlink() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new("doctor-dm-sbin").expect("tmp");
        let root = SysRoot::at(tmp.path());
        write_file(&root, "/proc/locks", b"");
        write_file(&root, ETC_GROUP, b"sudo:x:27:alice\n");

        // Masked display-manager.service -> /dev/null without any DM binary must NOT trigger.
        let sys_dir = root.path("/etc/systemd/system");
        fs::create_dir_all(&sys_dir).expect("mkdir systemd/system");
        symlink("/dev/null", sys_dir.join("display-manager.service")).expect("mask symlink");

        let runner = healthy_runner();
        let ctx_headless = DoctorContext {
            username: Some("alice".into()),
            graphical_session: false,
        };
        let masked_report = run(&root, &runner, &ctx_headless);
        assert!(
            masked_report
                .findings
                .iter()
                .all(|f| f.id != "desktop.session"),
            "masked display-manager.service -> /dev/null must not false-positive"
        );

        // Installing /usr/sbin/gdm3 without session .desktop files triggers desktop.session Problem.
        write_file(&root, "/usr/sbin/gdm3", b"");
        let gdm_report = run(&root, &runner, &ctx_headless);
        let finding = gdm_report
            .findings
            .iter()
            .find(|f| f.id == "desktop.session")
            .expect("desktop.session should run when /usr/sbin/gdm3 exists");
        assert_eq!(finding.status, CheckStatus::Problem);
    }

    #[test]
    fn sudo_group_in_etc_group_without_active_session_emits_relogin_info() {
        let (_tmp, root) = healthy_desktop_root();
        let runner = FakeRunner::new()
            .on(&["dpkg", "--audit"], fixture("", "", 0))
            .on(
                &[
                    "systemctl",
                    "--user",
                    "is-active",
                    "pipewire.service",
                    "wireplumber.service",
                ],
                fixture("active\nactive\n", "", 0),
            )
            .on(&["id", "-Gn"], fixture("alice video render\n", "", 0));
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };
        let report = run(&root, &runner, &ctx);
        let sudo = report
            .findings
            .iter()
            .find(|f| f.id == "privileges.sudo_group")
            .expect("privileges.sudo_group finding");
        assert_eq!(sudo.status, CheckStatus::Info);
        assert!(sudo.summary.contains("log out and back in"));
    }

    #[test]
    fn multilib_check_detects_held_and_unpacked_skew_and_allows_debian_ld_so_conf() {
        let (_tmp, root) = healthy_desktop_root();
        write_file(&root, DPKG_ARCH_FILE, b"amd64\ni386\n");
        write_file(
            &root,
            DPKG_STATUS_FILE,
            b"Package: mesa-vulkan-drivers\nStatus: hold ok installed\nArchitecture: amd64\nVersion: 26.2.6-1\n\n\
              Package: mesa-vulkan-drivers\nStatus: install ok unpacked\nArchitecture: i386\nVersion: 26.1.0-1\n\n",
        );
        write_file(
            &root,
            "/etc/ld.so.conf.d/fakeroot-x86_64-linux-gnu.conf",
            b"/usr/lib/x86_64-linux-gnu/libfakeroot\n",
        );

        let runner = healthy_runner();
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };
        let report = run(&root, &runner, &ctx);
        let hygiene = report
            .findings
            .iter()
            .find(|f| f.id == "franken_debian.hygiene")
            .expect("franken_debian.hygiene");
        assert_eq!(hygiene.status, CheckStatus::Ok);

        let multilib = report
            .findings
            .iter()
            .find(|f| f.id == "multilib.i386")
            .expect("multilib.i386");
        assert_eq!(multilib.status, CheckStatus::Warn);
        assert!(multilib.detail.contains("mesa-vulkan-drivers"));
    }

    #[test]
    fn non_systemd_hosts_skip_systemctl_sound_and_printing_checks() {
        let (_tmp, root) = healthy_desktop_root();
        write_file(&root, "/etc/os-release", b"ID=devuan\n");
        write_file(&root, "/etc/inittab", b"id:2:initdefault:\n");
        write_file(&root, CUPSD, b"");

        let runner = FakeRunner::new()
            .on(&["dpkg", "--audit"], fixture("", "", 0))
            .on(&["id", "-Gn"], fixture("alice sudo video\n", "", 0));
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };

        let report = run(&root, &runner, &ctx);
        assert_eq!(runner.calls_to("systemctl").len(), 0);
        assert!(report.findings.iter().all(|f| f.id != "desktop.sound"));
        assert!(report.findings.iter().all(|f| f.id != "services.printing"));
        assert_ne!(report.overall, CheckStatus::Unknown);
    }

    #[test]
    fn check_dpkg_explains_ubuntu_unattended_upgrades_lock_calmly() {
        use std::os::unix::fs::MetadataExt as _;

        let (_tmp, root) = healthy_desktop_root();
        write_file(
            &root,
            "/etc/os-release",
            b"ID=ubuntu\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\n",
        );
        write_file(&root, "/var/lib/dpkg/lock-frontend", b"");
        let ino = fs::metadata(root.path("/var/lib/dpkg/lock-frontend"))
            .expect("lock metadata")
            .ino();
        write_file(
            &root,
            "/proc/locks",
            format!("1: POSIX  ADVISORY  WRITE 4242 00:00:{ino} 0 EOF\n").as_bytes(),
        );
        write_file(&root, "/proc/4242/comm", b"unattended-upgr\n");

        let runner = healthy_runner();
        let ctx = DoctorContext {
            username: Some("alice".into()),
            graphical_session: true,
        };
        let report = run(&root, &runner, &ctx);
        let pkg = find(&report, "packages.dpkg");
        assert_eq!(pkg.status, CheckStatus::Warn);
        assert!(pkg.detail.contains("apt-daily-upgrade.service"));
        assert!(pkg.detail.contains("unattended-upgr"));
        assert!(!pkg.needs_root);
    }

    #[test]
    fn ubuntu_amd_dkms_and_mesa_parity_avoid_hardcoded_debian_strings() {
        let (_tmp, root) = healthy_desktop_root();
        write_file(
            &root,
            "/etc/os-release",
            b"ID=ubuntu\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\n",
        );
        write_file(
            &root,
            "/sys/bus/pci/devices/0000:03:00.0/vendor",
            b"0x1002\n",
        );
        write_file(
            &root,
            "/sys/bus/pci/devices/0000:03:00.0/class",
            b"0x030000\n",
        );
        write_file(
            &root,
            "/sys/bus/pci/devices/0000:03:00.0/device",
            b"0x744c\n",
        );
        write_file(
            &root,
            "/sys/bus/pci/devices/0000:03:00.0/uevent",
            b"DRIVER=amdgpu\n",
        );
        write_file(&root, DPKG_ARCH_FILE, b"amd64\ni386\n");
        write_file(
            &root,
            DPKG_STATUS_FILE,
            b"Package: linux-firmware\nStatus: install ok installed\nArchitecture: all\nVersion: 20240318\n\n\
              Package: amdgpu-dkms\nStatus: install ok installed\nArchitecture: all\nVersion: 6.10.5\n\n\
              Package: mesa-vulkan-drivers\nStatus: install ok installed\nArchitecture: amd64\nVersion: 24.2.8-1ubuntu1\n\n\
              Package: mesa-vulkan-drivers\nStatus: install ok installed\nArchitecture: i386\nVersion: 24.0.9-0ubuntu1\n\n",
        );

        let report = run(
            &root,
            &healthy_runner(),
            &DoctorContext {
                username: Some("alice".into()),
                graphical_session: true,
            },
        );
        let dkms = find(&report, "hardware.amd_dkms_conflict");
        assert!(dkms.detail.contains("Ubuntu HWE"));
        assert!(!dkms.detail.contains("Debian"));

        let mesa = find(&report, "hardware.mesa_multiarch_parity");
        let suggestion = mesa.suggestion.as_deref().expect("mesa suggestion");
        assert!(suggestion.contains("Ubuntu"));
        assert!(suggestion.contains("universe"));
        assert!(!suggestion.contains("Debian"));
    }

    #[test]
    fn popos_scheduler_conflict_and_ubuntu_apparmor_userns_checks() {
        let (_tmp, root) = healthy_desktop_root();
        write_file(
            &root,
            "/etc/os-release",
            b"ID=pop\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\n",
        );
        write_file(
            &root,
            DPKG_STATUS_FILE,
            b"Package: system76-scheduler\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.0.1\n\n\
              Package: ananicy-cpp\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.1.1\n\n",
        );
        write_file(
            &root,
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
            b"1\n",
        );
        write_file(&root, "/home/alice/Applications/Cursor.AppImage", b"ELF");

        let report = run(
            &root,
            &healthy_runner(),
            &DoctorContext {
                username: Some("alice".into()),
                graphical_session: true,
            },
        );

        let sched = find(&report, "services.scheduler_conflict");
        assert_eq!(sched.status, CheckStatus::Warn);
        assert!(sched.detail.contains("system76-scheduler"));
        assert!(sched.detail.contains("ananicy-cpp"));

        let apparmor = find(&report, "desktop.apparmor_userns");
        assert_eq!(apparmor.status, CheckStatus::Info);
        assert!(apparmor.detail.contains("Cursor.AppImage"));
    }
}
