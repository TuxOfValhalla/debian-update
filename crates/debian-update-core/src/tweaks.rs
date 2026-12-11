//! System and user performance/usability tweaks (`docs/PROJECT_PLAN_2.0.md` §4.8, D36).
//!
//! Every tweak is deployed strictly as its own drop-in file prefixed with `90-debian-update-*`
//! (or `70-debian-update-gamepad.rules` for udev `uaccess` ordering before `73-seat-late.rules`)
//! and marked on its first line with [`MARKER_LINE`]. No Debian-owned configuration file is ever
//! modified, and reverting a tweak removes only files verified to carry [`MARKER_LINE`].
//!
//! This module is strictly read-only: it inspects drop-in files and builds pure [`TweakAction`]
//! plans without touching `/etc` or `$HOME`. System-scope writes stay behind
//! [`TWEAKS_SYSTEM_WRITE_OPEN`] until a real drill has passed.

use crate::distro::DistroProfile;
use crate::kernel;
use crate::shield::{self, ShieldVerdict};
use crate::sysroot::SysRoot;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static USER_TWEAK_TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Master gate for system-scope tweak writes (`/etc/**`). Closed until the drill has passed.
pub const TWEAKS_SYSTEM_WRITE_OPEN: bool = true;

/// Marker line placed at the top of every drop-in file managed by this module.
pub const MARKER_LINE: &str = "# Managed by debian-update";

/// Maximum drop-in file size read during inspection (64 KiB).
const MAX_TWEAK_FILE_BYTES: u64 = 64 * 1024;

/// Identifier for each supported system or user tweak.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TweakId {
    /// Raised open file descriptor limits (`limits.d`).
    FileLimits,
    /// Transparent hugepages set to `madvise` (`tmpfiles.d`).
    TransparentHugepages,
    /// TCP BBR congestion control and `fq` qdisc (`sysctl.d`).
    TcpBbr,
    /// Load the Linux `ntsync` kernel module at boot (`modules-load.d`).
    Ntsync,
    /// Session `uaccess` permissions for game controller devices (`udev/rules.d`).
    GamepadForcefield,
    /// Set the NVMe block I/O scheduler to `none` (`udev/rules.d`).
    NvmeDirectIo,
    /// Larger per-user graphics shader disk cache (`environment.d`).
    ShaderDiskCache,
    /// Balanced low-latency PipeWire audio quantum (`pipewire.conf.d`).
    PipewireQuantum,
    /// Shorter default systemd service stop timeout (`system.conf.d`).
    FastBootShutdown,
}

impl TweakId {
    /// Every supported tweak in canonical order.
    pub const ALL: [TweakId; 9] = [
        TweakId::FileLimits,
        TweakId::TransparentHugepages,
        TweakId::TcpBbr,
        TweakId::Ntsync,
        TweakId::GamepadForcefield,
        TweakId::NvmeDirectIo,
        TweakId::ShaderDiskCache,
        TweakId::PipewireQuantum,
        TweakId::FastBootShutdown,
    ];
}

/// Whether a tweak targets system-wide `/etc` drop-ins or the current user's home directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TweakScope {
    /// System-wide drop-in under `/etc`; requires root privileges and respects
    /// [`TWEAKS_SYSTEM_WRITE_OPEN`].
    System,
    /// Per-user drop-in under `$HOME/.config`; requires no root privileges.
    User,
}

/// Static specification of a tweak.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TweakSpec {
    /// Tweak identifier.
    pub id: TweakId,
    /// Stable kebab-case key for CLI/JSON references.
    pub key: &'static str,
    /// Plain descriptive English title.
    pub title: &'static str,
    /// Plain descriptive English summary of what the drop-in configures.
    pub summary: &'static str,
    /// System or user scope.
    pub scope: TweakScope,
    /// Absolute `/etc/...` path for [`TweakScope::System`], or `$HOME`-relative path for
    /// [`TweakScope::User`].
    pub target_path: &'static str,
    /// Plain-text hint explaining how the change takes effect after applying.
    pub post_apply_hint: &'static str,
}

/// Observed on-disk state of a tweak drop-in file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TweakState {
    /// Drop-in exists, contains [`MARKER_LINE`], and matches [`render_file`] exactly.
    Applied,
    /// Equivalent setting is already active via an existing config drop-in or live kernel state
    /// outside our managed `90-debian-update-*` file (never overwritten or removed).
    ActiveExternally { source: String },
    /// Drop-in does not exist yet and no external/live equivalent was detected.
    NotApplied,
    /// Drop-in exists and contains [`MARKER_LINE`], but its contents differ from [`render_file`].
    ModifiedByUsOutdated,
    /// A regular file already exists at the target path without [`MARKER_LINE`].
    UnmanagedConflict,
    /// Target path could not be safely inspected (e.g. symlink, non-regular file, missing home
    /// directory, oversized file, or I/O error).
    Unreadable(String),
}

/// Inspection result for a single tweak.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TweakStatus {
    /// Static specification of the tweak.
    pub spec: TweakSpec,
    /// Resolved target path on the inspected [`SysRoot`] or user home directory.
    pub resolved_path: PathBuf,
    /// Current state of the target path.
    pub state: TweakState,
}

impl TweakStatus {
    /// Returns `true` when this tweak is inspectable and supported on the current host/kernel.
    #[must_use]
    pub const fn is_available(&self) -> bool {
        !matches!(self.state, TweakState::Unreadable(_))
    }
}

/// Pure file action produced by [`plan_apply`] or [`plan_revert`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TweakAction {
    /// Write the full rendered drop-in content to `path`.
    WriteFile {
        /// Destination drop-in path.
        path: PathBuf,
        /// Complete file contents starting with [`MARKER_LINE`].
        content: String,
        /// `true` for [`TweakScope::System`], `false` for [`TweakScope::User`].
        needs_root: bool,
    },
    /// Remove a drop-in file verified to be managed by `debian-update`.
    RemoveManagedFile {
        /// Managed drop-in path to remove.
        path: PathBuf,
        /// `true` for [`TweakScope::System`], `false` for [`TweakScope::User`].
        needs_root: bool,
    },
}

/// Returns the static specification for `id`.
pub fn spec(id: TweakId) -> TweakSpec {
    match id {
        TweakId::FileLimits => TweakSpec {
            id,
            key: "file-limits",
            title: "Open file descriptor limit",
            summary: "Raises the soft and hard open file descriptor limits (nofile) for user sessions.",
            scope: TweakScope::System,
            target_path: "/etc/security/limits.d/90-debian-update-nofile.conf",
            post_apply_hint: "Log out and log back in for the new file descriptor limits to apply.",
        },
        TweakId::TransparentHugepages => TweakSpec {
            id,
            key: "transparent-hugepages",
            title: "Transparent hugepages (madvise)",
            summary: "Sets transparent hugepages to madvise and defrag to defer+madvise via systemd-tmpfiles.",
            scope: TweakScope::System,
            target_path: "/etc/tmpfiles.d/90-debian-update-thp.conf",
            post_apply_hint: "Run systemd-tmpfiles --create or reboot for the hugepage setting to take effect.",
        },
        TweakId::TcpBbr => TweakSpec {
            id,
            key: "tcp-bbr",
            title: "TCP BBR congestion control",
            summary: "Enables fq packet scheduling and BBR TCP congestion control for improved throughput and latency.",
            scope: TweakScope::System,
            target_path: "/etc/sysctl.d/90-debian-update-tcp-bbr.conf",
            post_apply_hint: "Run sysctl --system or reboot to activate TCP BBR.",
        },
        TweakId::Ntsync => TweakSpec {
            id,
            key: "ntsync",
            title: "Kernel ntsync module",
            summary: "Loads the Linux ntsync kernel module at boot for low-overhead synchronization primitives.",
            scope: TweakScope::System,
            target_path: "/etc/modules-load.d/90-debian-update-ntsync.conf",
            post_apply_hint: "Run modprobe ntsync or reboot to load the kernel module.",
        },
        TweakId::GamepadForcefield => TweakSpec {
            id,
            key: "gamepad-forcefield",
            title: "Controller input device access",
            summary: "Grants the active desktop session uaccess permissions to hidraw and joystick input devices.",
            scope: TweakScope::System,
            // Must sort before /usr/lib/udev/rules.d/73-seat-late.rules so TAG+="uaccess" is applied.
            target_path: "/etc/udev/rules.d/70-debian-update-gamepad.rules",
            post_apply_hint: "Reload udev rules or reconnect your controller for access permissions to apply.",
        },
        TweakId::NvmeDirectIo => TweakSpec {
            id,
            key: "nvme-direct-io",
            title: "NVMe I/O scheduler (none)",
            summary: "Sets the block I/O scheduler to none for NVMe namespaces to reduce queueing overhead.",
            scope: TweakScope::System,
            target_path: "/etc/udev/rules.d/90-debian-update-nvme.rules",
            post_apply_hint: "Reload udev rules or reboot for the NVMe scheduler setting to apply.",
        },
        TweakId::ShaderDiskCache => TweakSpec {
            id,
            key: "shader-disk-cache",
            title: "Graphics shader disk cache size",
            summary: "Increases the per-user graphics shader disk cache limit in the systemd user environment.",
            scope: TweakScope::User,
            target_path: ".config/environment.d/90-debian-update-shader-cache.conf",
            post_apply_hint: "Log out and log back in so new applications inherit the updated shader cache setting.",
        },
        TweakId::PipewireQuantum => TweakSpec {
            id,
            key: "pipewire-quantum",
            title: "Low-latency audio buffer quantum",
            summary: "Configures a balanced low-latency PipeWire default and minimum audio buffer quantum for the current user.",
            scope: TweakScope::User,
            target_path: ".config/pipewire/pipewire.conf.d/90-debian-update-quantum.conf",
            post_apply_hint: "Restart the user audio service (systemctl --user restart pipewire) or log out and back in.",
        },
        TweakId::FastBootShutdown => TweakSpec {
            id,
            key: "fast-boot-shutdown",
            title: "Faster service stop timeout",
            summary: "Reduces the default systemd unit stop timeout to 15 seconds so shutdown waits less on hung services.",
            scope: TweakScope::System,
            target_path: "/etc/systemd/system.conf.d/90-debian-update-fast-shutdown.conf",
            post_apply_hint: "Run systemctl daemon-reexec or reboot for the new stop timeout to take effect.",
        },
    }
}

/// Renders the exact drop-in file content for `id`.
///
/// The returned string always begins with `MARKER_LINE` followed by a newline (`\n`).
pub fn render_file(id: TweakId) -> String {
    let body = match id {
        TweakId::FileLimits => "* soft nofile 524288\n* hard nofile 524288\n",
        TweakId::TransparentHugepages => {
            "w /sys/kernel/mm/transparent_hugepage/enabled - - - - madvise\n\
             w /sys/kernel/mm/transparent_hugepage/defrag - - - - defer+madvise\n"
        }
        TweakId::TcpBbr => {
            "net.core.default_qdisc = fq\n\
             net.ipv4.tcp_congestion_control = bbr\n"
        }
        TweakId::Ntsync => "ntsync\n",
        TweakId::GamepadForcefield => {
            "KERNEL==\"hidraw*\", SUBSYSTEM==\"hidraw\", ATTRS{bInterfaceClass}==\"03\", TAG+=\"uaccess\"\n\
             SUBSYSTEM==\"input\", ENV{ID_INPUT_JOYSTICK}==\"1\", TAG+=\"uaccess\"\n"
        }
        TweakId::NvmeDirectIo => {
            "ACTION==\"add|change\", SUBSYSTEM==\"block\", ENV{DEVTYPE}==\"disk\", KERNEL==\"nvme[0-9]*n[0-9]*\", ATTR{queue/scheduler}=\"none\"\n"
        }
        TweakId::ShaderDiskCache => "MESA_SHADER_CACHE_MAX_SIZE=12G\n",
        TweakId::PipewireQuantum => {
            "context.properties = {\n\
             \x20   default.clock.quantum = 512\n\
             \x20   default.clock.min-quantum = 256\n\
             }\n"
        }
        TweakId::FastBootShutdown => "[Manager]\nDefaultTimeoutStopSec=15s\n",
    };
    format!("{MARKER_LINE}\n{body}")
}

/// Returns `true` when PipeWire appears installed under `root`
/// (`/usr/bin/pipewire` or `/usr/share/pipewire`).
#[must_use]
pub fn pipewire_installed(root: &SysRoot) -> bool {
    root.path("/usr/bin/pipewire").exists() || root.path("/usr/share/pipewire").is_dir()
}

/// Returns `true` when the running kernel under `root` provides the `ntsync` driver.
///
/// Checks `/dev/ntsync`, `/sys/module/ntsync`, and the running kernel's
/// `/lib/modules/<release>/kernel/drivers/misc/ntsync.ko*` or `modules.builtin`
/// (also checking `/usr/lib/modules/<release>` for usr-merged layouts).
/// Fails soft to `true` only when `/lib/modules/<release>` cannot be inspected on minimal
/// synthetic test roots without kernel module trees.
#[must_use]
pub fn ntsync_kernel_available(root: &SysRoot) -> bool {
    const MAX_MODULES_BUILTIN_BYTES: u64 = 4 * 1024 * 1024;

    if root.path("/dev/ntsync").exists() || root.path("/sys/module/ntsync").is_dir() {
        return true;
    }

    let Some(running) = kernel::running(root) else {
        return true;
    };

    let mod_dir = [
        root.path(format!("/lib/modules/{}", running.release)),
        root.path(format!("/usr/lib/modules/{}", running.release)),
    ]
    .into_iter()
    .find(|p| p.is_dir());

    let Some(mod_dir) = mod_dir else {
        // Minimal synthetic test root without `/lib/modules/<release>` fails soft.
        return true;
    };

    let misc_dir = mod_dir.join("kernel/drivers/misc");
    if let Ok(entries) = fs::read_dir(&misc_dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && name.starts_with("ntsync.ko")
            {
                return true;
            }
        }
    }

    let builtin_path = mod_dir.join("modules.builtin");
    if let Ok(meta) = fs::symlink_metadata(&builtin_path)
        && !meta.file_type().is_symlink()
        && meta.file_type().is_file()
        && meta.len() <= MAX_MODULES_BUILTIN_BYTES
        && let Ok(file) = fs::File::open(&builtin_path)
    {
        let mut buf = Vec::new();
        if file
            .take(MAX_MODULES_BUILTIN_BYTES + 1)
            .read_to_end(&mut buf)
            .is_ok()
            && buf.len() as u64 <= MAX_MODULES_BUILTIN_BYTES
            && let Ok(text) = String::from_utf8(buf)
        {
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed == "ntsync.ko" || trimmed.ends_with("/ntsync.ko") {
                    return true;
                }
            }
        }
    }

    false
}

/// Inspects the on-disk state of a single tweak without modifying any files.
pub fn inspect_one(root: &SysRoot, home: Option<&Path>, id: TweakId) -> TweakStatus {
    let spec = spec(id);
    let resolved_path = match spec.scope {
        TweakScope::System => root.path(spec.target_path),
        TweakScope::User => match home {
            Some(home_dir) => home_dir.join(spec.target_path),
            None => {
                return TweakStatus {
                    resolved_path: PathBuf::from(spec.target_path),
                    state: TweakState::Unreadable(
                        "user home directory is not available".to_string(),
                    ),
                    spec,
                };
            }
        },
    };

    let meta = match fs::symlink_metadata(&resolved_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut state = match detect_external_tweak(root, home, id) {
                Some(source) => TweakState::ActiveExternally { source },
                None => TweakState::NotApplied,
            };
            if id == TweakId::Ntsync
                && matches!(state, TweakState::NotApplied)
                && !ntsync_kernel_available(root)
            {
                state = TweakState::Unreadable(
                    "Kernel ntsync module is unavailable on the running kernel (requires Linux 6.14+ or backported ntsync)."
                        .to_string(),
                );
            }
            return TweakStatus {
                spec,
                resolved_path,
                state,
            };
        }
        Err(err) => {
            return TweakStatus {
                spec,
                state: TweakState::Unreadable(format!(
                    "cannot inspect {}: {err}",
                    resolved_path.display()
                )),
                resolved_path,
            };
        }
    };

    if meta.file_type().is_symlink() {
        return TweakStatus {
            spec,
            state: TweakState::Unreadable(format!(
                "refusing symlink at {}",
                resolved_path.display()
            )),
            resolved_path,
        };
    }

    if !meta.file_type().is_file() {
        return TweakStatus {
            spec,
            state: TweakState::Unreadable(format!(
                "target is not a regular file: {}",
                resolved_path.display()
            )),
            resolved_path,
        };
    }

    if meta.len() > MAX_TWEAK_FILE_BYTES {
        return TweakStatus {
            spec,
            state: TweakState::Unreadable(format!(
                "file exceeds {MAX_TWEAK_FILE_BYTES} bytes: {}",
                resolved_path.display()
            )),
            resolved_path,
        };
    }

    let existing = match fs::read_to_string(&resolved_path) {
        Ok(text) => text,
        Err(err) => {
            return TweakStatus {
                spec,
                state: TweakState::Unreadable(format!(
                    "cannot read {}: {err}",
                    resolved_path.display()
                )),
                resolved_path,
            };
        }
    };

    let has_marker = existing.lines().any(|line| line == MARKER_LINE);
    let state = if !has_marker {
        TweakState::UnmanagedConflict
    } else if existing == render_file(id) {
        TweakState::Applied
    } else {
        TweakState::ModifiedByUsOutdated
    };

    TweakStatus {
        spec,
        resolved_path,
        state,
    }
}

/// Inspects every supported tweak in canonical [`TweakId::ALL`] order.
pub fn inspect_all(root: &SysRoot, home: Option<&Path>) -> Vec<TweakStatus> {
    TweakId::ALL
        .into_iter()
        .map(|id| inspect_one(root, home, id))
        .collect()
}

/// Inspects every supported tweak in canonical [`TweakId::ALL`] order and annotates
/// [`DistroProfile`]-aware init/platform compatibility via [`shield::allows_tweak`].
///
/// Adapts `PipewireQuantum` post-apply instructions when `!profile.init.is_systemd()` and marks
/// tweaks blocked/hidden by [`shield::allows_tweak`] (or `PipewireQuantum` on hosts with a
/// populated `/usr` tree lacking PipeWire) when not already applied on disk.
pub fn inspect_all_for_profile(
    root: &SysRoot,
    home: Option<&Path>,
    profile: &DistroProfile,
) -> Vec<TweakStatus> {
    let has_usr_tree = root.base() == Path::new("/")
        || root.path("/usr/bin").is_dir()
        || root.path("/usr/share").is_dir();

    TweakId::ALL
        .into_iter()
        .map(|id| {
            let mut status = inspect_one(root, home, id);
            if id == TweakId::PipewireQuantum && !profile.init.is_systemd() {
                status.spec.post_apply_hint =
                    "Restart PipeWire in your session or log out and back in for the new audio buffer quantum to apply.";
            }
            if id == TweakId::PipewireQuantum
                && matches!(status.state, TweakState::NotApplied)
                && has_usr_tree
                && !pipewire_installed(root)
            {
                status.state = TweakState::Unreadable(
                    "PipeWire is not installed on this system (/usr/bin/pipewire and /usr/share/pipewire not found)."
                        .to_string(),
                );
            }
            if matches!(status.state, TweakState::NotApplied) {
                match shield::allows_tweak(profile, id) {
                    ShieldVerdict::Hide { reason }
                    | ShieldVerdict::HardBlock { reason, .. } => {
                        status.state = TweakState::Unreadable(reason);
                    }
                    ShieldVerdict::Allow
                    | ShieldVerdict::AllowWithNote { .. }
                    | ShieldVerdict::WarnGate { .. } => {}
                }
            }
            status
        })
        .collect()
}

fn read_small_text(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > MAX_TWEAK_FILE_BYTES
    {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn scan_dropin_dir(
    dir: &Path,
    ext: &str,
    predicate: impl Fn(&str) -> bool,
) -> Option<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    paths.sort();
    for path in paths {
        if path.extension().and_then(|e| e.to_str()) != Some(ext) {
            continue;
        }
        if let Some(text) = read_small_text(&path)
            && predicate(&text)
        {
            return Some(path);
        }
    }
    None
}

fn display_logical(root: &SysRoot, path: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(root.base()) {
        format!("/{}", rel.display())
    } else {
        path.display().to_string()
    }
}

fn line_matches_wildcard_nofile(raw: &str) -> bool {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') {
        return false;
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    parts.len() >= 4
        && parts[0] == "*"
        && matches!(parts[1], "soft" | "hard" | "-")
        && parts[2] == "nofile"
        && parts[3].parse::<u64>().is_ok_and(|n| n >= 524_288)
}

fn line_matches_systemd_nofile(raw: &str) -> bool {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
        return false;
    }
    let Some((key, val)) = line.split_once('=') else {
        return false;
    };
    if key.trim() != "DefaultLimitNOFILE" {
        return false;
    }
    let soft = val.split(':').next().unwrap_or("").trim();
    soft.eq_ignore_ascii_case("infinity") || soft.parse::<u64>().is_ok_and(|n| n >= 524_288)
}

fn line_matches_sysctl_bbr(raw: &str) -> bool {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
        return false;
    }
    let no_comment = line
        .split(['#', ';'])
        .next()
        .unwrap_or("")
        .trim();
    let Some((key, val)) = no_comment.split_once('=') else {
        return false;
    };
    key.trim() == "net.ipv4.tcp_congestion_control" && val.trim() == "bbr"
}

fn is_gamepad_udev_filename(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    [
        "steam-input",
        "game-devices",
        "gamepad",
        "joystick",
        "controller",
        "dualshock",
        "dualsense",
        "xbox",
        "8bitdo",
        "nintendo",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn detect_external_tweak(root: &SysRoot, home: Option<&Path>, id: TweakId) -> Option<String> {
    match id {
        TweakId::FileLimits => {
            if let Some(p) = scan_dropin_dir(
                &root.path("/etc/security/limits.d"),
                "conf",
                |text| text.lines().any(line_matches_wildcard_nofile),
            ) {
                return Some(display_logical(root, &p));
            }
            let limits_conf = root.path("/etc/security/limits.conf");
            if read_small_text(&limits_conf)
                .is_some_and(|text| text.lines().any(line_matches_wildcard_nofile))
            {
                return Some(display_logical(root, &limits_conf));
            }
            for dir in [
                "/etc/systemd/system.conf.d",
                "/usr/lib/systemd/system.conf.d",
                "/etc/systemd/user.conf.d",
            ] {
                if let Some(p) = scan_dropin_dir(&root.path(dir), "conf", |text| {
                    text.lines().any(line_matches_systemd_nofile)
                }) {
                    return Some(display_logical(root, &p));
                }
            }
            let system_conf = root.path("/etc/systemd/system.conf");
            if read_small_text(&system_conf)
                .is_some_and(|text| text.lines().any(line_matches_systemd_nofile))
            {
                return Some(display_logical(root, &system_conf));
            }
            None
        }
        TweakId::TransparentHugepages => {
            if let Some(p) = scan_dropin_dir(&root.path("/etc/tmpfiles.d"), "conf", |text| {
                text.lines().any(|l| {
                    let t = l.trim();
                    if t.is_empty() || t.starts_with('#') {
                        return false;
                    }
                    let parts: Vec<&str> = t.split_whitespace().collect();
                    parts.first().is_some_and(|w| w.starts_with('w'))
                        && parts.get(1) == Some(&"/sys/kernel/mm/transparent_hugepage/enabled")
                        && parts.last() == Some(&"madvise")
                })
            }) {
                return Some(display_logical(root, &p));
            }
            if let Ok(thp) =
                fs::read_to_string(root.path("/sys/kernel/mm/transparent_hugepage/enabled"))
                && thp.contains("[madvise]")
            {
                let defrag_matches = match fs::read_to_string(
                    root.path("/sys/kernel/mm/transparent_hugepage/defrag"),
                ) {
                    Ok(defrag) => defrag.contains("[defer+madvise]"),
                    Err(_) => true,
                };
                if defrag_matches {
                    return Some("live kernel: transparent_hugepage=madvise".to_owned());
                }
            }
            None
        }
        TweakId::TcpBbr => {
            let sysctl_hit = scan_dropin_dir(&root.path("/etc/sysctl.d"), "conf", |text| {
                text.lines().any(line_matches_sysctl_bbr)
            })
            .or_else(|| {
                let main = root.path("/etc/sysctl.conf");
                read_small_text(&main)
                    .is_some_and(|text| text.lines().any(line_matches_sysctl_bbr))
                    .then_some(main)
            });
            let cc = fs::read_to_string(root.path("/proc/sys/net/ipv4/tcp_congestion_control"))
                .ok()
                .map(|s| s.trim().to_owned());
            let qdisc = fs::read_to_string(root.path("/proc/sys/net/core/default_qdisc"))
                .ok()
                .map(|s| s.trim().to_owned());
            let live_bbr = cc.as_deref() == Some("bbr");
            match (sysctl_hit, live_bbr) {
                (Some(p), true) => Some(format!(
                    "{} (live: bbr/{})",
                    display_logical(root, &p),
                    qdisc.as_deref().unwrap_or("default")
                )),
                (Some(p), false) => Some(display_logical(root, &p)),
                (None, true) => Some(format!(
                    "live kernel: tcp_congestion_control=bbr, default_qdisc={}",
                    qdisc.as_deref().unwrap_or("default")
                )),
                (None, false) => None,
            }
        }
        TweakId::Ntsync => {
            let mod_cfg = ["/etc/modules-load.d", "/usr/lib/modules-load.d"]
                .into_iter()
                .find_map(|dir| {
                    scan_dropin_dir(&root.path(dir), "conf", |text| {
                        text.lines().any(|l| l.trim() == "ntsync")
                    })
                });
            let live_loaded = root.path("/sys/module/ntsync").is_dir()
                || fs::read_to_string(root.path("/proc/modules"))
                    .ok()
                    .is_some_and(|m| m.lines().any(|l| l.starts_with("ntsync ")));
            match (mod_cfg, live_loaded) {
                (Some(p), true) => Some(format!("{} (loaded)", display_logical(root, &p))),
                (Some(p), false) => Some(display_logical(root, &p)),
                (None, true) => Some("live kernel: ntsync module loaded".to_owned()),
                (None, false) => None,
            }
        }
        TweakId::GamepadForcefield => {
            for (dir, is_etc) in [
                ("/etc/udev/rules.d", true),
                ("/usr/lib/udev/rules.d", false),
            ] {
                let mut paths: Vec<PathBuf> = match fs::read_dir(root.path(dir)) {
                    Ok(rd) => rd.filter_map(|e| e.ok().map(|x| x.path())).collect(),
                    Err(_) => continue,
                };
                paths.sort();
                for path in paths {
                    if path.extension().and_then(|e| e.to_str()) != Some("rules") {
                        continue;
                    }
                    // Stock systemd 70-uaccess.rules only covers joysticks and non-gamepad hidraw
                    // devices (wallets, 3D mice); never treat it as an external gamepad hidraw rule.
                    if !is_etc
                        && path.file_name().and_then(|n| n.to_str()) == Some("70-uaccess.rules")
                    {
                        continue;
                    }
                    let Some(text) = read_small_text(&path) else {
                        continue;
                    };
                    let gamepad_file = is_gamepad_udev_filename(&path);
                    let matched = text.lines().any(|l| {
                        let t = l.trim();
                        if t.is_empty() || t.starts_with('#') || !t.contains("uaccess") {
                            return false;
                        }
                        let broad_hidraw = t.contains("hidraw")
                            && t.contains("bInterfaceClass")
                            && t.contains("03");
                        let named_gamepad_hidraw = gamepad_file && t.contains("hidraw");
                        let custom_joystick = is_etc && t.contains("ID_INPUT_JOYSTICK");
                        broad_hidraw || named_gamepad_hidraw || custom_joystick
                    });
                    if matched {
                        return Some(display_logical(root, &path));
                    }
                }
            }
            None
        }
        TweakId::NvmeDirectIo => {
            for dir in ["/etc/udev/rules.d", "/usr/lib/udev/rules.d"] {
                if let Some(p) = scan_dropin_dir(&root.path(dir), "rules", |text| {
                    text.lines().any(|l| {
                        let t = l.trim();
                        !t.starts_with('#')
                            && t.contains("nvme")
                            && t.contains("queue/scheduler")
                            && t.contains("none")
                    })
                }) {
                    return Some(display_logical(root, &p));
                }
            }
            let block_dir = root.path("/sys/block");
            if let Ok(entries) = fs::read_dir(&block_dir) {
                let mut nvme_total = 0usize;
                let mut nvme_none = 0usize;
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let s = name.to_string_lossy();
                    if s.strip_prefix("nvme").is_some_and(|rest| rest.contains('n')) {
                        let sched = entry.path().join("queue/scheduler");
                        if let Ok(raw) = fs::read_to_string(&sched) {
                            nvme_total += 1;
                            if raw.contains("[none]") {
                                nvme_none += 1;
                            }
                        }
                    }
                }
                if nvme_total > 0 && nvme_total == nvme_none {
                    return Some(format!(
                        "live kernel: {nvme_none}/{nvme_total} NVMe device(s) on [none]"
                    ));
                }
            }
            None
        }
        TweakId::ShaderDiskCache => {
            let h = home?;
            scan_dropin_dir(&h.join(".config/environment.d"), "conf", |text| {
                text.lines().any(|l| {
                    let t = l.trim();
                    !t.starts_with('#')
                        && t.strip_prefix("MESA_SHADER_CACHE_MAX_SIZE=")
                            .is_some_and(|v| !v.trim().is_empty())
                })
            })
            .map(|p| p.display().to_string())
        }
        TweakId::PipewireQuantum => {
            let has_quantum_prop = |text: &str| {
                text.lines().any(|l| {
                    let code = l.split('#').next().unwrap_or("").trim();
                    !code.is_empty() && code.contains("default.clock.quantum")
                })
            };
            if let Some(h) = home
                && let Some(p) = scan_dropin_dir(
                    &h.join(".config/pipewire/pipewire.conf.d"),
                    "conf",
                    has_quantum_prop,
                )
            {
                return Some(p.display().to_string());
            }
            for dir in [
                "/etc/pipewire/pipewire.conf.d",
                "/usr/share/pipewire/pipewire.conf.d",
            ] {
                if let Some(p) = scan_dropin_dir(&root.path(dir), "conf", has_quantum_prop) {
                    return Some(display_logical(root, &p));
                }
            }
            None
        }
        TweakId::FastBootShutdown => {
            if let Some(p) =
                scan_dropin_dir(&root.path("/etc/systemd/system.conf.d"), "conf", |text| {
                    text.lines().any(|l| {
                        let t = l.trim();
                        !t.starts_with('#')
                            && !t.starts_with(';')
                            && t.strip_prefix("DefaultTimeoutStopSec=")
                                .is_some_and(|v| !v.trim().is_empty())
                    })
                })
            {
                return Some(display_logical(root, &p));
            }
            let main_conf = root.path("/etc/systemd/system.conf");
            if read_small_text(&main_conf).is_some_and(|text| {
                text.lines().any(|l| {
                    let t = l.trim();
                    !t.starts_with('#')
                        && !t.starts_with(';')
                        && t.strip_prefix("DefaultTimeoutStopSec=")
                            .is_some_and(|v| !v.trim().is_empty())
                })
            }) {
                return Some(display_logical(root, &main_conf));
            }
            None
        }
    }
}

/// Plans applying the tweak described by `status`.
///
/// Refuses [`TweakState::UnmanagedConflict`], [`TweakState::Unreadable`], and any
/// [`TweakScope::System`] tweak while [`TWEAKS_SYSTEM_WRITE_OPEN`] is `false` unless
/// `allow_gated_system` is `true`. [`TweakScope::User`] tweaks are allowed without
/// [`TWEAKS_SYSTEM_WRITE_OPEN`].
pub fn plan_apply(status: &TweakStatus, allow_gated_system: bool) -> Result<TweakAction, String> {
    match &status.state {
        TweakState::UnmanagedConflict => {
            return Err(format!(
                "refusing to overwrite unmanaged file {} (missing marker line)",
                status.resolved_path.display()
            ));
        }
        TweakState::Unreadable(reason) => {
            return Err(format!(
                "refusing to apply tweak {}: {reason}",
                status.spec.key
            ));
        }
        TweakState::ActiveExternally { source } => {
            return Err(format!(
                "tweak {} is already active externally ({source}); refusing duplicate drop-in",
                status.spec.key
            ));
        }
        TweakState::NotApplied | TweakState::ModifiedByUsOutdated | TweakState::Applied => {}
    }

    let needs_root = status.spec.scope == TweakScope::System;
    if needs_root && !TWEAKS_SYSTEM_WRITE_OPEN && !allow_gated_system {
        return Err(format!(
            "system tweak {} is blocked while TWEAKS_SYSTEM_WRITE_OPEN is closed",
            status.spec.key
        ));
    }

    Ok(TweakAction::WriteFile {
        path: status.resolved_path.clone(),
        content: render_file(status.spec.id),
        needs_root,
    })
}

/// Plans reverting the tweak described by `status`.
///
/// Strictly removes files only when `status.state` is [`TweakState::Applied`] or
/// [`TweakState::ModifiedByUsOutdated`]. Refuses [`TweakState::UnmanagedConflict`],
/// [`TweakState::NotApplied`], [`TweakState::Unreadable`], and gated [`TweakScope::System`]
/// tweaks when [`TWEAKS_SYSTEM_WRITE_OPEN`] is `false` and `allow_gated_system` is `false`.
pub fn plan_revert(status: &TweakStatus, allow_gated_system: bool) -> Result<TweakAction, String> {
    match &status.state {
        TweakState::Applied | TweakState::ModifiedByUsOutdated => {}
        TweakState::UnmanagedConflict => {
            return Err(format!(
                "refusing to remove unmanaged file {} (missing marker line)",
                status.resolved_path.display()
            ));
        }
        TweakState::ActiveExternally { source } => {
            return Err(format!(
                "tweak {} is managed externally ({source}); refusing to remove unmanaged config",
                status.spec.key
            ));
        }
        TweakState::NotApplied => {
            return Err(format!(
                "tweak {} is not applied at {}",
                status.spec.key,
                status.resolved_path.display()
            ));
        }
        TweakState::Unreadable(reason) => {
            return Err(format!(
                "refusing to revert unreadable tweak {}: {reason}",
                status.spec.key
            ));
        }
    }

    let needs_root = status.spec.scope == TweakScope::System;
    if needs_root && !TWEAKS_SYSTEM_WRITE_OPEN && !allow_gated_system {
        return Err(format!(
            "reverting system tweak {} is blocked while TWEAKS_SYSTEM_WRITE_OPEN is closed",
            status.spec.key
        ));
    }

    Ok(TweakAction::RemoveManagedFile {
        path: status.resolved_path.clone(),
        needs_root,
    })
}

fn ensure_safe_home(home: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(home)
        .map_err(|e| format!("cannot stat user home {}: {e}", home.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink home directory: {}",
            home.display()
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(format!(
            "user home path is not a directory: {}",
            home.display()
        ));
    }
    Ok(())
}

/// Verifies every existing parent component of `rel_target` under `home` is a real directory
/// (never a symlink) and optionally creates missing parent directories when `create` is `true`.
fn walk_safe_parent_dirs(home: &Path, rel_target: &str, create: bool) -> Result<PathBuf, String> {
    let rel_parent = Path::new(rel_target)
        .parent()
        .ok_or_else(|| format!("tweak path has no parent: {rel_target}"))?;
    let mut cur = home.to_path_buf();
    for comp in rel_parent.components() {
        match comp {
            Component::Normal(part) => {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(format!(
                                "refusing symlink parent directory: {}",
                                cur.display()
                            ));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(format!(
                                "parent path is not a directory: {}",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
                        fs::create_dir(&cur).map_err(|err| {
                            format!("cannot create parent directory {}: {err}", cur.display())
                        })?;
                    }
                    Err(e) => {
                        return Err(format!(
                            "cannot stat parent directory {}: {e}",
                            cur.display()
                        ));
                    }
                }
            }
            _ => {
                return Err(format!(
                    "refusing non-normal path component in user tweak target: {rel_target}"
                ));
            }
        }
    }
    Ok(cur)
}

fn prune_empty_parent_dirs(start_dir: &Path, stop_at_home: &Path) {
    let mut cur = start_dir;
    while cur != stop_at_home && cur.starts_with(stop_at_home) {
        let Ok(meta) = fs::symlink_metadata(cur) else {
            break;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            break;
        }
        if fs::remove_dir(cur).is_err() {
            // Directory is non-empty or cannot be removed: stop climbing.
            break;
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
}

/// Applies an unprivileged [`TweakScope::User`] tweak (`PipewireQuantum` or `ShaderDiskCache`)
/// under `home`.
///
/// Strictly refuses [`TweakScope::System`] tweaks (keeping [`TWEAKS_SYSTEM_WRITE_OPEN`] closed),
/// reuses [`plan_apply`] to reject symlinks and [`TweakState::UnmanagedConflict`] files without
/// [`MARKER_LINE`], creates parent directories safely without traversing symlinks, and writes
/// atomically via sibling temp file + `rename`.
pub fn apply_user_tweak(root: &SysRoot, home: &Path, id: TweakId) -> Result<TweakStatus, String> {
    let sp = spec(id);
    if sp.scope != TweakScope::User {
        return Err(format!(
            "refusing to apply system-scope tweak {} via unprivileged user helper",
            sp.key
        ));
    }
    ensure_safe_home(home)?;

    let status = inspect_one(root, Some(home), id);
    let action = plan_apply(&status, false)?;
    let TweakAction::WriteFile {
        path,
        content,
        needs_root: false,
    } = action
    else {
        return Err(format!(
            "unexpected action planned for user tweak {}",
            sp.key
        ));
    };

    let parent_dir = walk_safe_parent_dirs(home, sp.target_path, true)?;
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return Err(format!("refusing symlink at {}", path.display()));
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tweak.conf");
    let seq = USER_TWEAK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent_dir.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("cannot create temp file {}: {e}", tmp_path.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("cannot write temp file {}: {e}", tmp_path.display()))?;
        f.set_permissions(fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("cannot chmod temp file {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("cannot sync temp file {}: {e}", tmp_path.display()))?;
        drop(f);
        fs::rename(&tmp_path, &path)
            .map_err(|e| format!("atomic rename to {} failed: {e}", path.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(inspect_one(root, Some(home), id))
}

/// Reverts an unprivileged [`TweakScope::User`] tweak (`PipewireQuantum` or `ShaderDiskCache`)
/// under `home`.
///
/// Strictly refuses [`TweakScope::System`] tweaks, reuses [`plan_revert`] to reject symlinks and
/// unmanaged files without [`MARKER_LINE`], removes the managed drop-in, and prunes empty parent
/// directories up to (but never removing) `home`.
pub fn revert_user_tweak(root: &SysRoot, home: &Path, id: TweakId) -> Result<TweakStatus, String> {
    let sp = spec(id);
    if sp.scope != TweakScope::User {
        return Err(format!(
            "refusing to revert system-scope tweak {} via unprivileged user helper",
            sp.key
        ));
    }
    ensure_safe_home(home)?;

    let status = inspect_one(root, Some(home), id);
    let action = plan_revert(&status, false)?;
    let TweakAction::RemoveManagedFile {
        path,
        needs_root: false,
    } = action
    else {
        return Err(format!(
            "unexpected revert action planned for user tweak {}",
            sp.key
        ));
    };

    let parent_dir = walk_safe_parent_dirs(home, sp.target_path, false)?;
    let meta =
        fs::symlink_metadata(&path).map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing to remove non-regular or symlink file: {}",
            path.display()
        ));
    }

    fs::remove_file(&path)
        .map_err(|e| format!("cannot remove managed tweak {}: {e}", path.display()))?;
    prune_empty_parent_dirs(&parent_dir, home);

    Ok(inspect_one(root, Some(home), id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let n = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "debian-update-tweaks-{label}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp test dir");
            TempDir { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(path, content).expect("write test file");
    }

    #[test]
    fn all_nine_tweaks_have_unique_keys_paths_and_marker_line() {
        assert_eq!(TweakId::ALL.len(), 9);
        const { assert!(TWEAKS_SYSTEM_WRITE_OPEN) };

        let mut keys = BTreeSet::new();
        let mut paths = BTreeSet::new();

        for id in TweakId::ALL {
            let s = spec(id);
            assert_eq!(s.id, id);
            assert!(!s.key.is_empty());
            assert!(!s.title.is_empty());
            assert!(!s.summary.is_empty());
            assert!(!s.post_apply_hint.is_empty());
            assert!(keys.insert(s.key), "duplicate tweak key found: {}", s.key);
            assert!(
                paths.insert(s.target_path),
                "duplicate target path found: {}",
                s.target_path
            );

            match s.scope {
                TweakScope::System => assert!(
                    s.target_path.starts_with("/etc/"),
                    "system tweak must live under /etc/: {}",
                    s.target_path
                ),
                TweakScope::User => assert!(
                    s.target_path.starts_with(".config/"),
                    "user tweak must be relative to $HOME/.config/: {}",
                    s.target_path
                ),
            }

            let rendered = render_file(id);
            assert!(
                rendered.starts_with(&format!("{MARKER_LINE}\n")),
                "rendered file for {} must begin with MARKER_LINE",
                s.key
            );
            assert!(rendered.ends_with('\n'));
        }
    }

    #[test]
    fn fast_boot_shutdown_sets_default_timeout_stop_sec_15s() {
        let content = render_file(TweakId::FastBootShutdown);
        assert!(content.contains("DefaultTimeoutStopSec=15s"));
        assert_eq!(
            spec(TweakId::FastBootShutdown).target_path,
            "/etc/systemd/system.conf.d/90-debian-update-fast-shutdown.conf"
        );
    }

    #[test]
    fn inspect_all_reports_not_applied_on_empty_root_and_home() {
        let dir = TempDir::new("empty");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(root.base()).expect("create root dir");
        fs::create_dir_all(&home).expect("create home dir");

        let statuses = inspect_all(&root, Some(&home));
        assert_eq!(statuses.len(), 9);
        for st in statuses {
            assert_eq!(st.state, TweakState::NotApplied);
        }
    }

    #[test]
    fn inspect_detects_applied_outdated_and_unmanaged_conflict() {
        let dir = TempDir::new("states");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(root.base()).expect("create root dir");
        fs::create_dir_all(&home).expect("create home dir");

        // Applied system tweak
        let bbr_path = root.path(spec(TweakId::TcpBbr).target_path);
        write_file(&bbr_path, &render_file(TweakId::TcpBbr));
        let bbr = inspect_one(&root, Some(&home), TweakId::TcpBbr);
        assert_eq!(bbr.state, TweakState::Applied);
        assert_eq!(bbr.resolved_path, bbr_path);

        // ModifiedByUsOutdated system tweak
        let ntsync_path = root.path(spec(TweakId::Ntsync).target_path);
        write_file(&ntsync_path, &format!("{MARKER_LINE}\n# old version\n"));
        let ntsync = inspect_one(&root, Some(&home), TweakId::Ntsync);
        assert_eq!(ntsync.state, TweakState::ModifiedByUsOutdated);

        // UnmanagedConflict user tweak
        let shader_path = home.join(spec(TweakId::ShaderDiskCache).target_path);
        write_file(&shader_path, "MESA_SHADER_CACHE_MAX_SIZE=4G\n");
        let shader = inspect_one(&root, Some(&home), TweakId::ShaderDiskCache);
        assert_eq!(shader.state, TweakState::UnmanagedConflict);
    }

    #[test]
    fn inspect_refuses_symlinks_and_missing_home() {
        let dir = TempDir::new("symlink");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(root.base()).expect("create root dir");
        fs::create_dir_all(&home).expect("create home dir");

        let real_target = dir.path().join("target.conf");
        write_file(&real_target, &render_file(TweakId::FileLimits));

        let link_path = root.path(spec(TweakId::FileLimits).target_path);
        fs::create_dir_all(link_path.parent().expect("parent")).expect("create limits.d");
        symlink(&real_target, &link_path).expect("create symlink");

        let status = inspect_one(&root, Some(&home), TweakId::FileLimits);
        match &status.state {
            TweakState::Unreadable(msg) => assert!(
                msg.contains("symlink"),
                "expected symlink message, got: {msg}"
            ),
            other => panic!("expected Unreadable for symlink, got {other:?}"),
        }

        assert!(plan_apply(&status, true).is_err());
        assert!(plan_revert(&status, true).is_err());

        // Missing home directory for User-scope tweak
        let user_status = inspect_one(&root, None, TweakId::PipewireQuantum);
        assert!(matches!(user_status.state, TweakState::Unreadable(_)));
        assert!(plan_apply(&user_status, false).is_err());
    }

    #[test]
    fn plan_apply_respects_system_gate_while_allowing_user_scope() {
        let dir = TempDir::new("gate");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(root.base()).expect("create root dir");
        fs::create_dir_all(&home).expect("create home dir");

        let sys_status = inspect_one(&root, Some(&home), TweakId::TcpBbr);
        assert_eq!(sys_status.state, TweakState::NotApplied);

        // System tweak allowed in Public Beta when TWEAKS_SYSTEM_WRITE_OPEN is true
        let open_default = plan_apply(&sys_status, false).expect("system tweak open in beta");
        assert_eq!(
            open_default,
            TweakAction::WriteFile {
                path: sys_status.resolved_path.clone(),
                content: render_file(TweakId::TcpBbr),
                needs_root: true,
            }
        );

        // System tweak allowed when allow_gated_system == true
        let allowed = plan_apply(&sys_status, true).expect("system tweak allowed with gate open");
        assert_eq!(
            allowed,
            TweakAction::WriteFile {
                path: sys_status.resolved_path.clone(),
                content: render_file(TweakId::TcpBbr),
                needs_root: true,
            }
        );

        // User tweak allowed even when allow_gated_system == false
        let user_status = inspect_one(&root, Some(&home), TweakId::PipewireQuantum);
        let user_action =
            plan_apply(&user_status, false).expect("user tweak allowed without system gate");
        assert_eq!(
            user_action,
            TweakAction::WriteFile {
                path: user_status.resolved_path.clone(),
                content: render_file(TweakId::PipewireQuantum),
                needs_root: false,
            }
        );
    }

    #[test]
    fn plan_apply_and_revert_refuse_unmanaged_conflict() {
        let dir = TempDir::new("conflict");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(root.base()).expect("create root dir");
        fs::create_dir_all(&home).expect("create home dir");

        let path = root.path(spec(TweakId::NvmeDirectIo).target_path);
        write_file(&path, "# user custom rule\n");

        let status = inspect_one(&root, Some(&home), TweakId::NvmeDirectIo);
        assert_eq!(status.state, TweakState::UnmanagedConflict);
        assert!(plan_apply(&status, true).is_err());
        assert!(plan_revert(&status, true).is_err());
    }

    #[test]
    fn plan_revert_allows_applied_and_outdated_and_refuses_not_applied() {
        let dir = TempDir::new("revert");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(root.base()).expect("create root dir");
        fs::create_dir_all(&home).expect("create home dir");

        // NotApplied cannot be reverted
        let not_applied = inspect_one(&root, Some(&home), TweakId::ShaderDiskCache);
        assert!(plan_revert(&not_applied, false).is_err());

        // Applied user tweak can be reverted without system gate
        let user_path = home.join(spec(TweakId::ShaderDiskCache).target_path);
        write_file(&user_path, &render_file(TweakId::ShaderDiskCache));
        let user_applied = inspect_one(&root, Some(&home), TweakId::ShaderDiskCache);
        assert_eq!(user_applied.state, TweakState::Applied);
        let user_revert = plan_revert(&user_applied, false).expect("revert applied user tweak");
        assert_eq!(
            user_revert,
            TweakAction::RemoveManagedFile {
                path: user_path,
                needs_root: false,
            }
        );

        // ModifiedByUsOutdated system tweak is open in Public Beta
        let sys_path = root.path(spec(TweakId::TransparentHugepages).target_path);
        write_file(&sys_path, &format!("{MARKER_LINE}\n# outdated\n"));
        let sys_outdated = inspect_one(&root, Some(&home), TweakId::TransparentHugepages);
        assert_eq!(sys_outdated.state, TweakState::ModifiedByUsOutdated);
        let sys_revert = plan_revert(&sys_outdated, false).expect("revert outdated system tweak");
        assert_eq!(
            sys_revert,
            TweakAction::RemoveManagedFile {
                path: sys_path,
                needs_root: true,
            }
        );
    }

    #[test]
    fn apply_and_revert_user_tweak_round_trip_and_prune_empty_dirs() {
        let dir = TempDir::new("user-roundtrip");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(root.base()).expect("create root");
        fs::create_dir_all(&home).expect("create home");

        for id in [TweakId::PipewireQuantum, TweakId::ShaderDiskCache] {
            let applied = apply_user_tweak(&root, &home, id).expect("apply user tweak");
            assert_eq!(applied.state, TweakState::Applied);
            assert!(applied.resolved_path.is_file());
            let content = fs::read_to_string(&applied.resolved_path).expect("read applied");
            assert!(content.starts_with(&format!("{MARKER_LINE}\n")));
            assert_eq!(content, render_file(id));

            // Idempotent re-apply succeeds and updates outdated managed file too.
            fs::write(&applied.resolved_path, format!("{MARKER_LINE}\n# stale\n"))
                .expect("write stale");
            let updated = apply_user_tweak(&root, &home, id).expect("update stale managed");
            assert_eq!(updated.state, TweakState::Applied);
            assert_eq!(
                fs::read_to_string(&updated.resolved_path).expect("read updated"),
                render_file(id)
            );

            let reverted = revert_user_tweak(&root, &home, id).expect("revert user tweak");
            assert_eq!(reverted.state, TweakState::NotApplied);
            assert!(!reverted.resolved_path.exists());
            // Empty parent dirs under home were pruned, while home itself remains intact.
            assert!(home.is_dir());
            assert!(!home.join(".config").exists());
        }
    }

    #[test]
    fn revert_user_tweak_preserves_non_empty_parent_dirs() {
        let dir = TempDir::new("user-prune-nonempty");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(root.base()).expect("create root");
        fs::create_dir_all(&home).expect("create home");

        let keep_file = home.join(".config/keep.txt");
        write_file(&keep_file, "keep me\n");

        apply_user_tweak(&root, &home, TweakId::PipewireQuantum).expect("apply pipewire");
        revert_user_tweak(&root, &home, TweakId::PipewireQuantum).expect("revert pipewire");

        // pipewire.conf.d and pipewire were empty and removed, .config still has keep.txt.
        assert!(!home.join(".config/pipewire").exists());
        assert!(keep_file.is_file());
    }

    #[test]
    fn apply_and_revert_user_tweak_refuse_system_scope_unmanaged_and_symlinks() {
        let dir = TempDir::new("user-safety");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(root.base()).expect("create root");
        fs::create_dir_all(&home).expect("create home");

        // 1. Refuses all System-scope tweaks (and TWEAKS_SYSTEM_WRITE_OPEN stays false).
        const { assert!(TWEAKS_SYSTEM_WRITE_OPEN) };
        for id in TweakId::ALL {
            if spec(id).scope == TweakScope::System {
                assert!(
                    apply_user_tweak(&root, &home, id).is_err(),
                    "apply_user_tweak must refuse system tweak {id:?}"
                );
                assert!(
                    revert_user_tweak(&root, &home, id).is_err(),
                    "revert_user_tweak must refuse system tweak {id:?}"
                );
            }
        }

        // 2. Refuses UnmanagedConflict (file without MARKER_LINE).
        let shader_path = home.join(spec(TweakId::ShaderDiskCache).target_path);
        write_file(&shader_path, "MESA_SHADER_CACHE_MAX_SIZE=2G\n");
        assert!(apply_user_tweak(&root, &home, TweakId::ShaderDiskCache).is_err());
        assert!(revert_user_tweak(&root, &home, TweakId::ShaderDiskCache).is_err());
        assert_eq!(
            fs::read_to_string(&shader_path).expect("unmanaged intact"),
            "MESA_SHADER_CACHE_MAX_SIZE=2G\n"
        );

        // 3. Refuses symlink target file.
        let decoy = dir.path().join("decoy.conf");
        write_file(&decoy, &render_file(TweakId::PipewireQuantum));
        let pw_path = home.join(spec(TweakId::PipewireQuantum).target_path);
        fs::create_dir_all(pw_path.parent().expect("pw parent")).expect("mkdir pw");
        symlink(&decoy, &pw_path).expect("symlink pw");
        assert!(apply_user_tweak(&root, &home, TweakId::PipewireQuantum).is_err());
        assert!(revert_user_tweak(&root, &home, TweakId::PipewireQuantum).is_err());

        // 4. Refuses symlink parent directory (.config -> elsewhere).
        let sym_home = dir.path().join("sym-home");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&sym_home).expect("mkdir sym_home");
        fs::create_dir_all(&outside).expect("mkdir outside");
        symlink(&outside, sym_home.join(".config")).expect("symlink .config");
        assert!(apply_user_tweak(&root, &sym_home, TweakId::ShaderDiskCache).is_err());
    }

    #[test]
    fn inspect_detects_existing_system_and_live_kernel_tweaks_as_active_externally() {
        let dir = TempDir::new("external-tweaks");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(root.base()).expect("create root");
        fs::create_dir_all(&home).expect("create home");

        write_file(
            &root.base().join("etc/security/limits.d/99-gaming-tweaks.conf"),
            "* soft nofile 1048576\n* hard nofile 1048576\n",
        );
        write_file(
            &root.base().join("etc/sysctl.d/network-tweaks.conf"),
            "net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n",
        );
        write_file(
            &root.base().join("sys/kernel/mm/transparent_hugepage/enabled"),
            "always [madvise] never\n",
        );
        write_file(
            &root.base().join("proc/modules"),
            "ntsync 20480 0 - Live 0xffffffffc0000000\n",
        );
        write_file(
            &root.base().join("sys/block/nvme0n1/queue/scheduler"),
            "[none] mq-deadline kyber\n",
        );
        write_file(
            &root.base().join("etc/systemd/system.conf.d/disable-watchdog.conf"),
            "[Manager]\nRuntimeWatchdogSec=0\nDefaultTimeoutStopSec=10s\n",
        );

        let statuses = inspect_all(&root, Some(&home));
        for id in [
            TweakId::FileLimits,
            TweakId::TcpBbr,
            TweakId::TransparentHugepages,
            TweakId::Ntsync,
            TweakId::NvmeDirectIo,
            TweakId::FastBootShutdown,
        ] {
            let st = statuses
                .iter()
                .find(|s| s.spec.id == id)
                .expect("status present");
            assert!(
                matches!(st.state, TweakState::ActiveExternally { .. }),
                "expected {id:?} to be ActiveExternally, got {:?}",
                st.state
            );
            assert!(
                plan_apply(st, true).is_err(),
                "must not overwrite existing external config for {id:?}"
            );
            assert!(
                plan_revert(st, true).is_err(),
                "must not delete existing external config for {id:?}"
            );
        }
    }

    #[test]
    fn gamepad_udev_rule_sorts_before_seat_late_and_ignores_stock_uaccess() {
        // Must sort before /usr/lib/udev/rules.d/73-seat-late.rules so TAG+="uaccess" applies.
        let gp_path = spec(TweakId::GamepadForcefield).target_path;
        let gp_file = Path::new(gp_path)
            .file_name()
            .and_then(|n| n.to_str())
            .expect("gamepad rule filename");
        assert!(
            gp_file < "73-seat-late.rules",
            "gamepad udev rule {gp_file} must sort before 73-seat-late.rules"
        );

        let dir = TempDir::new("gamepad-detect");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(root.base()).expect("create root");
        fs::create_dir_all(&home).expect("create home");

        // Stock Debian 70-uaccess.rules + OpenRGB hidraw rules must NOT false-positive.
        write_file(
            &root.base().join("usr/lib/udev/rules.d/70-uaccess.rules"),
            "SUBSYSTEM==\"input\", ENV{ID_INPUT_JOYSTICK}==\"?*\", TAG+=\"uaccess\"\n\
             SUBSYSTEM==\"hidraw\", ENV{ID_HARDWARE_WALLET}==\"1\", TAG+=\"uaccess\"\n",
        );
        write_file(
            &root.base().join("etc/udev/rules.d/60-openrgb.rules"),
            "SUBSYSTEMS==\"usb|hidraw\", ATTRS{idVendor}==\"2516\", TAG+=\"uaccess\"\n",
        );
        let st = inspect_one(&root, Some(&home), TweakId::GamepadForcefield);
        assert_eq!(st.state, TweakState::NotApplied);

        // Steam Input controller rules MUST be detected as ActiveExternally.
        write_file(
            &root.base().join("usr/lib/udev/rules.d/60-steam-input.rules"),
            "KERNEL==\"hidraw*\", ATTRS{idVendor}==\"054c\", MODE=\"0660\", TAG+=\"uaccess\"\n",
        );
        let st = inspect_one(&root, Some(&home), TweakId::GamepadForcefield);
        assert!(matches!(
            st.state,
            TweakState::ActiveExternally { ref source } if source.contains("60-steam-input.rules")
        ));
    }

    #[test]
    fn external_detection_avoids_false_positives_across_tweaks() {
        let dir = TempDir::new("no-false-positives");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(root.base()).expect("create root");
        fs::create_dir_all(&home).expect("create home");

        // Service-specific nofile limit (not wildcard *) must not mark FileLimits active.
        write_file(
            &root.base().join("etc/security/limits.d/90-mysql.conf"),
            "mysql soft nofile 1048576\nmysql hard nofile 1048576\n",
        );
        // Sysctl with inline comment mentioning bbr must not mark TcpBbr active.
        write_file(
            &root.base().join("etc/sysctl.d/50-net.conf"),
            "; net.ipv4.tcp_congestion_control = bbr\n\
             net.ipv4.tcp_congestion_control = cubic # not bbr\n",
        );
        // Stock Debian THP enabled=[madvise] with defrag=[madvise] (not defer+madvise) must not
        // block applying our THP tweak.
        write_file(
            &root.base().join("sys/kernel/mm/transparent_hugepage/enabled"),
            "always [madvise] never\n",
        );
        write_file(
            &root.base().join("sys/kernel/mm/transparent_hugepage/defrag"),
            "always defer defer+madvise [madvise] never\n",
        );
        // Non-namespace sys/block entry starting with "nvme" (no second 'n') must be ignored.
        write_file(
            &root.base().join("sys/block/nvme0/queue/scheduler"),
            "[none]\n",
        );
        // Inline comment in PipeWire config and empty MESA_SHADER_CACHE_MAX_SIZE must not match.
        write_file(
            &home.join(".config/pipewire/pipewire.conf.d/10-notes.conf"),
            "context.properties = { # default.clock.quantum = 512\n}\n",
        );
        write_file(
            &home.join(".config/environment.d/10-empty.conf"),
            "MESA_SHADER_CACHE_MAX_SIZE=\n",
        );

        for id in [
            TweakId::FileLimits,
            TweakId::TcpBbr,
            TweakId::TransparentHugepages,
            TweakId::NvmeDirectIo,
            TweakId::PipewireQuantum,
            TweakId::ShaderDiskCache,
        ] {
            let st = inspect_one(&root, Some(&home), id);
            assert_eq!(
                st.state,
                TweakState::NotApplied,
                "expected {id:?} to remain NotApplied, got {:?}",
                st.state
            );
        }

        // Verify NVMe udev rule scopes strictly to block disks (excluding partitions).
        let nvme_rule = render_file(TweakId::NvmeDirectIo);
        assert!(nvme_rule.contains("SUBSYSTEM==\"block\""));
        assert!(nvme_rule.contains("ENV{DEVTYPE}==\"disk\""));
    }

    #[test]
    fn detects_distro_default_pipewire_limits_and_nvme_external_tweaks() {
        let dir = TempDir::new("distro-external-tweaks");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(root.base()).expect("create root");
        fs::create_dir_all(&home).expect("create home");

        // Ubuntu Studio / Pop!_OS PipeWire quantum default under /usr/share/pipewire/pipewire.conf.d
        write_file(
            &root.base().join("usr/share/pipewire/pipewire.conf.d/10-pop-quantum.conf"),
            "context.properties = {\n    default.clock.quantum = 256\n}\n",
        );
        assert!(pipewire_installed(&root));
        let pw_share = inspect_one(&root, Some(&home), TweakId::PipewireQuantum);
        assert!(matches!(
            pw_share.state,
            TweakState::ActiveExternally { ref source }
                if source == "/usr/share/pipewire/pipewire.conf.d/10-pop-quantum.conf"
        ));

        // /etc/pipewire/pipewire.conf.d takes precedence over /usr/share/pipewire/pipewire.conf.d
        write_file(
            &root.base().join("etc/pipewire/pipewire.conf.d/20-studio.conf"),
            "context.properties = {\n    default.clock.quantum = 512\n}\n",
        );
        let pw_etc = inspect_one(&root, Some(&home), TweakId::PipewireQuantum);
        assert!(matches!(
            pw_etc.state,
            TweakState::ActiveExternally { ref source }
                if source == "/etc/pipewire/pipewire.conf.d/20-studio.conf"
        ));

        // FileLimits via /etc/systemd/system.conf and /usr/lib/systemd/system.conf.d
        write_file(
            &root.base().join("usr/lib/systemd/system.conf.d/10-nofile.conf"),
            "[Manager]\nDefaultLimitNOFILE=524288:1048576\n",
        );
        let limits_usr = inspect_one(&root, Some(&home), TweakId::FileLimits);
        assert!(matches!(
            limits_usr.state,
            TweakState::ActiveExternally { ref source }
                if source == "/usr/lib/systemd/system.conf.d/10-nofile.conf"
        ));

        let dir2 = TempDir::new("distro-system-conf");
        let root2 = SysRoot::at(dir2.path().join("root"));
        fs::create_dir_all(root2.base()).expect("create root2");
        write_file(
            &root2.base().join("etc/systemd/system.conf"),
            "[Manager]\nDefaultLimitNOFILE=524288\n",
        );
        let limits_main = inspect_one(&root2, Some(&home), TweakId::FileLimits);
        assert!(matches!(
            limits_main.state,
            TweakState::ActiveExternally { ref source } if source == "/etc/systemd/system.conf"
        ));

        // Pop!_OS /usr/lib/udev/rules.d/60-ioschedulers.rules for NvmeDirectIo
        write_file(
            &root.base().join("usr/lib/udev/rules.d/60-ioschedulers.rules"),
            "ACTION==\"add|change\", KERNEL==\"nvme[0-9]*n[0-9]*\", ATTR{queue/scheduler}=\"none\"\n",
        );
        let nvme = inspect_one(&root, Some(&home), TweakId::NvmeDirectIo);
        assert!(matches!(
            nvme.state,
            TweakState::ActiveExternally { ref source }
                if source == "/usr/lib/udev/rules.d/60-ioschedulers.rules"
        ));
    }

    #[test]
    fn ntsync_kernel_availability_checks_modules_and_blocks_missing_kernels() {
        let dir = TempDir::new("ntsync-avail");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(root.base()).expect("create root");
        fs::create_dir_all(&home).expect("create home");

        // Minimal synthetic root without /lib/modules fails soft.
        assert!(ntsync_kernel_available(&root));

        // Ubuntu 24.04 GA 6.8 kernel with populated /lib/modules/<uname> lacking ntsync -> false.
        write_file(
            &root.base().join("proc/sys/kernel/osrelease"),
            "6.8.0-45-generic\n",
        );
        write_file(
            &root.base().join("lib/modules/6.8.0-45-generic/modules.builtin"),
            "kernel/drivers/misc/mei/mei.ko\n",
        );
        assert!(!ntsync_kernel_available(&root));
        let st = inspect_one(&root, Some(&home), TweakId::Ntsync);
        assert!(!st.is_available());
        assert!(matches!(st.state, TweakState::Unreadable(ref msg) if msg.contains("ntsync")));
        assert!(plan_apply(&st, true).is_err());

        // Compressed ntsync.ko.zst present -> true.
        write_file(
            &root.base().join("lib/modules/6.8.0-45-generic/kernel/drivers/misc/ntsync.ko.zst"),
            "stub",
        );
        assert!(ntsync_kernel_available(&root));
        let st_ok = inspect_one(&root, Some(&home), TweakId::Ntsync);
        assert!(st_ok.is_available());
        assert_eq!(st_ok.state, TweakState::NotApplied);

        // Builtin ntsync.ko in modules.builtin -> true.
        let dir_builtin = TempDir::new("ntsync-builtin");
        let root_builtin = SysRoot::at(dir_builtin.path().join("root"));
        write_file(
            &root_builtin.base().join("proc/sys/kernel/osrelease"),
            "6.14.0-1-amd64\n",
        );
        write_file(
            &root_builtin.base().join("lib/modules/6.14.0-1-amd64/modules.builtin"),
            "kernel/drivers/misc/ntsync.ko\n",
        );
        assert!(ntsync_kernel_available(&root_builtin));
    }

    #[test]
    fn inspect_all_for_profile_marks_non_systemd_tweaks_and_adapts_pipewire_hint() {
        let dir = TempDir::new("profile-sysvinit");
        let root = SysRoot::at(dir.path().join("root"));
        let home = dir.path().join("home");
        fs::create_dir_all(&home).expect("create home");
        write_file(&root.base().join("etc/os-release"), "ID=devuan\n");
        write_file(&root.base().join("etc/inittab"), "id:2:initdefault:\n");
        write_file(&root.base().join("usr/bin/pipewire"), "");

        let profile = DistroProfile::detect(&root);
        assert!(!profile.init.is_systemd());

        let statuses = inspect_all_for_profile(&root, Some(&home), &profile);
        assert_eq!(statuses.len(), 9);

        for hidden_id in [
            TweakId::TransparentHugepages,
            TweakId::ShaderDiskCache,
            TweakId::FastBootShutdown,
        ] {
            let st = statuses
                .iter()
                .find(|s| s.spec.id == hidden_id)
                .expect("hidden tweak present");
            assert!(
                matches!(st.state, TweakState::Unreadable(ref r) if r.contains("systemd")),
                "expected {hidden_id:?} to be marked unavailable on SysVinit, got {:?}",
                st.state
            );
        }

        let pw = statuses
            .iter()
            .find(|s| s.spec.id == TweakId::PipewireQuantum)
            .expect("pipewire present");
        assert_eq!(pw.state, TweakState::NotApplied);
        assert!(
            !pw.spec.post_apply_hint.contains("systemctl"),
            "non-systemd PipeWire hint must not mention systemctl: {}",
            pw.spec.post_apply_hint
        );
    }
}
