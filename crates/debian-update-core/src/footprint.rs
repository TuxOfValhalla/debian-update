//! Footprint Guard for third-party `.deb` packages (D25, `docs/PROJECT_PLAN_2.0.md` §4.3).
//!
//! Before installing any third-party `.deb`, this module inspects its archive listing
//! (`dpkg-deb -c`) and checks every file path against Debian's package database
//! (`dpkg-query -S`) as well as a strict set of security and system-integrity rules:
//!
//! - Rejects empty archives.
//! - Rejects path traversal (`..`, NUL bytes, non-absolute paths).
//! - Rejects writes to forbidden system paths (`/etc/ld.so.conf.d/*`, `/etc/ld.so.preload`,
//!   `/etc/profile.d/*`, `/etc/cron.*`, `/etc/crontab`, `/etc/sudoers*`, `/etc/pam.d/*`,
//!   `/etc/polkit-1/*`, `/etc/apt/sources.list*`, `/etc/apt/trusted.gpg*`,
//!   `/etc/apt/preferences*`, `/etc/systemd/system/*`, `/boot/*`, `/usr/lib/modules/*`,
//!   `/lib/modules/*`).
//! - Rejects setuid/setgid non-directory entries.
//! - Rejects unsafe symlink targets (escaping `/` via `..` or targeting a forbidden path).
//! - Rejects collisions with files owned by existing Debian packages, checking both the
//!   original path and its `/usr`-merged equivalent (`/bin` <-> `/usr/bin`, etc.), while
//!   allowing self-upgrades when every recorded owner matches `allowed_self_pkg`.
//!
//! This module is strictly read-only: it never modifies files or runs privileged commands.

use crate::runner::{Cmd, CommandRunner};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// `dpkg-deb` on Debian.
pub const DPKG_DEB: &str = "/usr/bin/dpkg-deb";
/// `dpkg-query` on Debian.
pub const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
/// Time limit for each `dpkg-deb` / `dpkg-query` invocation.
pub const TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum number of paths passed to a single `dpkg-query -S` invocation.
const QUERY_BATCH_SIZE: usize = 200;

/// Bidirectional `/usr`-merge directory pairs on Debian 13/testing/sid.
const USR_MERGE_PAIRS: &[(&str, &str)] = &[
    ("/bin", "/usr/bin"),
    ("/sbin", "/usr/sbin"),
    ("/lib", "/usr/lib"),
    ("/lib64", "/usr/lib64"),
];

/// Exact system files that a third-party `.deb` must never write.
const FORBIDDEN_EXACT_FILES: &[(&str, &str)] = &[
    (
        "/etc/ld.so.preload",
        "dynamic linker preload (/etc/ld.so.preload)",
    ),
    ("/etc/crontab", "system crontab (/etc/crontab)"),
    ("/etc/sudoers", "sudoers policy (/etc/sudoers)"),
];

/// Path prefixes (glob `prefix*`) under `/etc/apt/` that a third-party `.deb` must never write.
const FORBIDDEN_APT_PREFIXES: &[(&str, &str)] = &[
    (
        "/etc/apt/sources.list",
        "APT sources (/etc/apt/sources.list*)",
    ),
    (
        "/etc/apt/trusted.gpg",
        "APT keyring (/etc/apt/trusted.gpg*)",
    ),
    (
        "/etc/apt/preferences",
        "APT pinning (/etc/apt/preferences*)",
    ),
];

/// System directories whose contents (`dir/*`) a third-party `.deb` must never write.
const FORBIDDEN_SUBTREES: &[(&str, &str)] = &[
    (
        "/etc/ld.so.conf.d",
        "dynamic linker configuration (/etc/ld.so.conf.d/*)",
    ),
    ("/etc/profile.d", "shell profile drop-in (/etc/profile.d/*)"),
    ("/etc/cron.d", "cron drop-in (/etc/cron.d/*)"),
    ("/etc/cron.daily", "daily cron job (/etc/cron.daily/*)"),
    ("/etc/cron.hourly", "hourly cron job (/etc/cron.hourly/*)"),
    ("/etc/cron.weekly", "weekly cron job (/etc/cron.weekly/*)"),
    (
        "/etc/cron.monthly",
        "monthly cron job (/etc/cron.monthly/*)",
    ),
    ("/etc/sudoers.d", "sudoers drop-in (/etc/sudoers.d/*)"),
    ("/etc/pam.d", "PAM configuration (/etc/pam.d/*)"),
    ("/etc/polkit-1", "polkit policy (/etc/polkit-1/*)"),
    (
        "/etc/systemd/system",
        "systemd unit (/etc/systemd/system/*)",
    ),
    ("/boot", "boot partition (/boot/*)"),
    ("/usr/lib/modules", "kernel modules (/usr/lib/modules/*)"),
    ("/lib/modules", "kernel modules (/lib/modules/*)"),
];

/// The filesystem entry type reported by `dpkg-deb -c`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// Regular file (`-`).
    File,
    /// Directory (`d`).
    Directory,
    /// Symbolic link (`l`), carrying its raw link target.
    Symlink(String),
    /// Hard link (`h`), carrying its raw link target.
    Hardlink(String),
    /// Device node, FIFO, socket, or other special entry.
    Other,
}

/// One parsed entry from `dpkg-deb -c`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebEntry {
    /// Permission string as printed by `dpkg-deb -c` (e.g. `-rwxr-xr-x`).
    pub permissions: String,
    /// Owner/group field (e.g. `root/root`).
    pub owner: String,
    /// File size in bytes (`0` for directories, links, and device nodes).
    pub size: u64,
    /// Normalized absolute path (`/...`).
    pub path: PathBuf,
    /// Entry kind and link target, if any.
    pub kind: EntryKind,
    /// True when the setuid or setgid bit (`s`/`S`) is set in the permission string.
    pub setuid_or_setgid: bool,
}

/// Categories of footprint policy violations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViolationKind {
    /// Entry path contains `..`, a NUL byte, or is not absolute.
    PathTraversal,
    /// Entry writes into a forbidden system location.
    ForbiddenSystemPath,
    /// Entry collides with a file owned by another installed Debian package.
    OwnsDebianFile,
    /// Symlink target escapes `/` or resolves into a forbidden system path.
    UnsafeSymlinkTarget,
    /// Non-directory entry carries a setuid or setgid permission bit.
    SetuidBinary,
    /// Archive contains no entries.
    EmptyArchive,
}

/// A single policy violation found in a `.deb` archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FootprintViolation {
    /// Category of the violation.
    pub kind: ViolationKind,
    /// Archive path associated with the violation.
    pub path: PathBuf,
    /// Human-readable explanation.
    pub detail: String,
}

/// Result of checking a `.deb` package against the Footprint Guard rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FootprintVerdict {
    /// Package passed every check; `file_count` is the number of non-directory entries.
    Clean { file_count: usize },
    /// Package was refused due to one or more policy violations.
    Refused(Vec<FootprintViolation>),
    /// Inspection could not be completed (command failed, timed out, or unparseable output).
    Failed(String),
}

/// Role of a locally-repackaged CachyOS NVIDIA `.deb` package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalNvidiaRole {
    /// Prebuilt NVIDIA kernel modules for one specific kernel release.
    /// Permits only `/usr/lib/modules/<release>/extramodules/nvidia{,-drm,-modeset,-uvm,-peermem}.ko*`.
    PrebuiltModule {
        /// Target kernel release string (e.g. `7.3.5-2-cachyos`).
        release: String,
    },
    /// NVIDIA DKMS source package for one specific driver version.
    /// Permits only `/usr/src/nvidia-<version>/**`.
    DkmsSource {
        /// NVIDIA driver version string (e.g. `620.73.04`).
        version: String,
    },
    /// NVIDIA userspace libraries, firmware, ICDs, and systemd/udev files.
    /// Enforces all third-party forbidden system paths (no `/boot`, `/usr/lib/modules`,
    /// `/etc/sudoers*`, `/etc/polkit-1/*`, `/etc/apt/*`, `/etc/cron.*`, `/etc/ld.so.*`, or setuid).
    Userspace,
}

/// Policy controlling which system paths a `.deb` archive is permitted to write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FootprintPolicy {
    /// External / third-party `.deb` package: strictest lock (blocks `/boot`, `/usr/lib/modules`, etc.).
    ThirdParty,
    /// Locally-repackaged CachyOS kernel image or headers `.deb` for `release`.
    /// Permits only `/boot/{vmlinuz,config,System.map}-<release>`,
    /// `/usr/lib/modules/<release>/**`, and `/usr/src/linux-headers-<release>`.
    LocalKernel {
        /// Target kernel release string (e.g. `7.3.5-2-cachyos`).
        release: String,
    },
    /// Locally-repackaged CachyOS NVIDIA `.deb` package.
    LocalNvidia {
        /// Specific NVIDIA package role and its bounded path allowlist.
        role: LocalNvidiaRole,
    },
    /// Isolated locally-built bootloader runtime or hook `.deb` package (`norse-limine-bin`,
    /// `norse-sbctl-bin`). Permits payload entries strictly inside the declared prefix
    /// (`"/opt/norse-apps/limine"` or `"/opt/norse-apps/sbctl"`), plus the three allowlisted
    /// Debian kernel-hook integration files for `"/opt/norse-apps/limine"`.
    LocalBootloader {
        /// Isolated `/opt/norse-apps/<tool>` prefix (`"/opt/norse-apps/limine"` or
        /// `"/opt/norse-apps/sbctl"`).
        prefix: String,
    },
    /// Locally-repackaged CachyOS EAC signing certificate and signed `systemd-boot` runtime `.deb`
    /// package (`norse-cachyos-eac-runtime`).
    /// Permits strictly `/usr/share/norse-eac/{cachyos-eac-ca.crt,cachyos-eac-ca.der,systemd-bootx64.efi}`,
    /// `/etc/initramfs/post-update.d/95-norse-cachyos-eac-esp`, or payload entries under
    /// `/opt/norse-apps/eac/` (zero `/usr/lib`, `/boot`, or Debian package collisions).
    LocalEacCert,
}

/// Exact Debian-isolated EAC CA certificate path permitted by [`FootprintPolicy::LocalEacCert`].
pub const LOCAL_EAC_CERT_SHARE_PATH: &str = "/usr/share/norse-eac/cachyos-eac-ca.crt";

/// Exact Debian-isolated EAC CA DER certificate path permitted by [`FootprintPolicy::LocalEacCert`].
pub const LOCAL_EAC_CERT_DER_PATH: &str = "/usr/share/norse-eac/cachyos-eac-ca.der";

/// Exact Debian-isolated CachyOS-signed `systemd-boot` EFI binary path permitted by
/// [`FootprintPolicy::LocalEacCert`].
pub const LOCAL_EAC_SYSTEMD_BOOT_EFI_PATH: &str = "/usr/share/norse-eac/systemd-bootx64.efi";

/// Debian `initramfs-tools` post-update hook syncing `linux-cachyos-eac` assets to the ESP.
pub const LOCAL_EAC_INITRAMFS_HOOK_PATH: &str = "/etc/initramfs/post-update.d/95-norse-cachyos-eac-esp";

/// Isolated `/opt/norse-apps/eac` prefix permitted by [`FootprintPolicy::LocalEacCert`].
pub const LOCAL_EAC_CERT_OPT_PREFIX: &str = "/opt/norse-apps/eac";

/// Exact Debian kernel hook files permitted inside [`LocalNvidiaRole::DkmsSource`].
pub const LOCAL_NVIDIA_DKMS_HOOK_FILES: &[&str] = &[
    "/etc/kernel/postinst.d/95-norse-nvidia-dkms",
    "/etc/kernel/prerm.d/95-norse-nvidia-dkms",
];

/// Compile-time allowlist of Debian / NVIDIA CUDA driver packages whose owned files may be
/// intentionally taken over by `cachyos-nvidia-userspace-norse` / `cachyos-nvidia-libs-norse`
/// **only** when the `.deb`'s own `Replaces:` header explicitly lists that package.
///
/// Never includes base OS, Mesa, GLVND, Xorg core, `libxnvctrl0`, or `firmware-nvidia-graphics`.
pub const ALLOWED_REPLACED_NVIDIA_PKGS: &[&str] = &[
    "firmware-nvidia-gsp",
    "glx-alternative-nvidia",
    "libcuda1",
    "libcudadebugger1",
    "libegl-nvidia0",
    "libgldispatch0-nvidia",
    "libgles-nvidia1",
    "libgles-nvidia2",
    "libglx-nvidia0",
    "libnvcuvid1",
    "libnvidia-allocator1",
    "libnvidia-api1",
    "libnvidia-cfg1",
    "libnvidia-egl-wayland21",
    "libnvidia-eglcore",
    "libnvidia-encode1",
    "libnvidia-fbc1",
    "libnvidia-fmdrv1",
    "libnvidia-glcore",
    "libnvidia-glvkspirv",
    "libnvidia-gpucomp",
    "libnvidia-imex1",
    "libnvidia-ml1",
    "libnvidia-ngx1",
    "libnvidia-nvvm4",
    "libnvidia-nvvm704",
    "libnvidia-opticalflow1",
    "libnvidia-pkcs11-openssl3",
    "libnvidia-present",
    "libnvidia-ptxjitcompiler1",
    "libnvidia-rtcore",
    "libnvidia-sandboxutils",
    "libnvidia-tileiras",
    "libnvidia-vksc-core",
    "libnvoptix1",
    "nvidia-alternative",
    "nvidia-cuda-mps",
    "nvidia-driver",
    "nvidia-driver-bin",
    "nvidia-driver-cuda",
    "nvidia-driver-libs",
    "nvidia-egl-icd",
    "nvidia-kernel-common",
    "nvidia-kernel-dkms",
    "nvidia-kernel-open-dkms",
    "nvidia-kernel-support",
    "nvidia-legacy-check",
    "nvidia-open",
    "nvidia-opencl-icd",
    "nvidia-persistenced",
    "nvidia-powerd",
    "nvidia-settings",
    "nvidia-smi",
    "nvidia-suspend-common",
    "nvidia-vdpau-driver",
    "nvidia-vulkan-icd",
    "xserver-xorg-video-nvidia",
];

/// Strict allowlist of isolated prefixes accepted by [`FootprintPolicy::LocalBootloader`].
const LOCAL_BOOTLOADER_ALLOWED_PREFIXES: &[&str] =
    &["/opt/norse-apps/limine", "/opt/norse-apps/sbctl"];

/// Explicit allowlisted Debian kernel-hook integration files permitted for the Limine hook bundle.
const LOCAL_BOOTLOADER_LIMINE_HOOK_FILES: &[&str] = &[
    "/etc/kernel/postinst.d/zzz-norse-limine",
    "/etc/kernel/postrm.d/zzz-norse-limine",
    "/etc/default/norse-limine",
];

/// Core NVIDIA kernel module basenames permitted in [`LocalNvidiaRole::PrebuiltModule`].
const CORE_NVIDIA_MODULES: &[&str] = &[
    "nvidia.ko.zst",
    "nvidia-drm.ko.zst",
    "nvidia-modeset.ko.zst",
    "nvidia-uvm.ko.zst",
    "nvidia-peermem.ko.zst",
    "nvidia.ko",
    "nvidia-drm.ko",
    "nvidia-modeset.ko",
    "nvidia-uvm.ko",
    "nvidia-peermem.ko",
];

/// Parses the output of `dpkg-deb -c` (`tar -tv`-like listing).
///
/// Handles `./path` prefixes, directories, regular files, symlinks (`path -> target`),
/// hardlinks (`path link to target`), spaces in filenames, device nodes, and `s`/`S`
/// setuid/setgid permission bits.
pub fn parse_dpkg_deb_contents(stdout: &str) -> Result<Vec<DebEntry>, String> {
    let mut entries = Vec::new();
    for (idx, raw_line) in stdout.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let line_no = idx + 1;
        let Some((perms, owner, size_str, _date, _time, rest)) = split_tar_header(line) else {
            return Err(format!("malformed dpkg-deb -c line {line_no}: {line}"));
        };
        if perms.len() < 10 || !perms.is_ascii() {
            return Err(format!("invalid permissions on line {line_no}: {perms}"));
        }

        let perm_bytes = perms.as_bytes();
        let type_char = perm_bytes[0] as char;
        let setuid_or_setgid =
            matches!(perm_bytes[3], b's' | b'S') || matches!(perm_bytes[6], b's' | b'S');

        let size = if matches!(type_char, 'b' | 'c') && size_str.contains(',') {
            0
        } else {
            size_str
                .parse::<u64>()
                .map_err(|e| format!("invalid size '{size_str}' on line {line_no}: {e}"))?
        };

        let (raw_path, kind) = match type_char {
            '-' => (rest, EntryKind::File),
            'd' => (rest, EntryKind::Directory),
            'l' => {
                let Some((p, target)) = rest.split_once(" -> ") else {
                    return Err(format!(
                        "symlink missing ' -> ' target on line {line_no}: {line}"
                    ));
                };
                (p, EntryKind::Symlink(target.to_owned()))
            }
            'h' => {
                let Some((p, target)) = rest.split_once(" link to ") else {
                    return Err(format!(
                        "hardlink missing ' link to ' target on line {line_no}: {line}"
                    ));
                };
                (p, EntryKind::Hardlink(target.to_owned()))
            }
            _ => (rest, EntryKind::Other),
        };

        entries.push(DebEntry {
            permissions: perms.to_owned(),
            owner: owner.to_owned(),
            size,
            path: normalize_entry_path(raw_path),
            kind,
            setuid_or_setgid,
        });
    }
    Ok(entries)
}

/// Returns `path` together with its `/usr`-merged equivalent (if any) for
/// `/bin`, `/sbin`, `/lib`, `/lib64` <-> `/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/lib64`.
pub fn normalize_usr_merge(path: &Path) -> Vec<PathBuf> {
    let mut out = vec![path.to_path_buf()];
    for &(short, usr) in USR_MERGE_PAIRS {
        if let Ok(rel) = path.strip_prefix(short) {
            let mapped = if rel.as_os_str().is_empty() {
                PathBuf::from(usr)
            } else {
                Path::new(usr).join(rel)
            };
            if mapped != path {
                out.push(mapped);
            }
            return out;
        }
        if let Ok(rel) = path.strip_prefix(usr) {
            let mapped = if rel.as_os_str().is_empty() {
                PathBuf::from(short)
            } else {
                Path::new(short).join(rel)
            };
            if mapped != path {
                out.push(mapped);
            }
            return out;
        }
    }
    out
}

/// Returns a short reason when `path` falls into a forbidden system location.
pub fn is_forbidden_path(path: &Path) -> Option<&'static str> {
    for &(exact, reason) in FORBIDDEN_EXACT_FILES {
        if path == Path::new(exact) {
            return Some(reason);
        }
    }
    if let Some(s) = path.to_str() {
        for &(prefix, reason) in FORBIDDEN_APT_PREFIXES {
            if s.starts_with(prefix) {
                return Some(reason);
            }
        }
    }
    for &(dir, reason) in FORBIDDEN_SUBTREES {
        let dir_path = Path::new(dir);
        if path.starts_with(dir_path) && path != dir_path {
            return Some(reason);
        }
    }
    None
}

/// Evaluates parsed `.deb` entries against all Footprint Guard rules and a map of
/// `path -> dpkg-query owner string` using [`FootprintPolicy::ThirdParty`].
pub fn check_entries(
    entries: &[DebEntry],
    debian_owners: &BTreeMap<PathBuf, String>,
    allowed_self_pkg: Option<&str>,
) -> FootprintVerdict {
    check_entries_with_policy(
        entries,
        debian_owners,
        allowed_self_pkg,
        &FootprintPolicy::ThirdParty,
    )
}

/// Evaluates parsed `.deb` entries against all Footprint Guard rules under the specified
/// [`FootprintPolicy`].
///
/// Path traversal, setuid/setgid, unsafe symlink target, and `dpkg-query -S` collision guards
/// remain strictly fail-closed under every policy.
pub fn check_entries_with_policy(
    entries: &[DebEntry],
    debian_owners: &BTreeMap<PathBuf, String>,
    allowed_self_pkg: Option<&str>,
    policy: &FootprintPolicy,
) -> FootprintVerdict {
    check_entries_with_policy_and_replaces(entries, debian_owners, allowed_self_pkg, policy, &[])
}

/// Pure Footprint Guard check that additionally permits file ownership takeover of packages in
/// `allowed_replaced_pkgs` (strictly intersected with [`ALLOWED_REPLACED_NVIDIA_PKGS`] and only
/// honored for [`LocalNvidiaRole::Userspace`]).
pub fn check_entries_with_policy_and_replaces(
    entries: &[DebEntry],
    debian_owners: &BTreeMap<PathBuf, String>,
    allowed_self_pkg: Option<&str>,
    policy: &FootprintPolicy,
    allowed_replaced_pkgs: &[String],
) -> FootprintVerdict {
    if entries.is_empty() {
        return FootprintVerdict::Refused(vec![FootprintViolation {
            kind: ViolationKind::EmptyArchive,
            path: PathBuf::new(),
            detail: "archive contains no entries".into(),
        }]);
    }

    if let Err(reason) = validate_policy(policy) {
        return FootprintVerdict::Refused(vec![FootprintViolation {
            kind: ViolationKind::ForbiddenSystemPath,
            path: PathBuf::new(),
            detail: reason,
        }]);
    }

    let mut violations = Vec::new();
    let mut file_count = 0usize;

    for entry in entries {
        let is_dir = matches!(entry.kind, EntryKind::Directory);
        if !is_dir {
            file_count += 1;
        }

        // 1. Path traversal / NUL / relative escape.
        if let Some(reason) = path_traversal_reason(&entry.path) {
            violations.push(FootprintViolation {
                kind: ViolationKind::PathTraversal,
                path: entry.path.clone(),
                detail: reason.into(),
            });
            continue;
        }

        // 2. Policy-bounded system path check (including /usr-merge aliases for third-party/userspace).
        let aliases = normalize_usr_merge(&entry.path);
        if let Some(reason) = policy_path_violation(&entry.path, &aliases, is_dir, policy) {
            violations.push(FootprintViolation {
                kind: ViolationKind::ForbiddenSystemPath,
                path: entry.path.clone(),
                detail: reason,
            });
        }

        // 3. Setuid/setgid non-directory entries.
        if entry.setuid_or_setgid && !is_dir {
            violations.push(FootprintViolation {
                kind: ViolationKind::SetuidBinary,
                path: entry.path.clone(),
                detail: format!(
                    "entry carries setuid/setgid permissions ({})",
                    entry.permissions
                ),
            });
        }

        // 4. Symlink target safety.
        if let EntryKind::Symlink(target) = &entry.kind
            && let Some(reason) = unsafe_symlink_reason_with_policy(&entry.path, target, policy)
        {
            violations.push(FootprintViolation {
                kind: ViolationKind::UnsafeSymlinkTarget,
                path: entry.path.clone(),
                detail: reason,
            });
        }

        // 5. Hardlink target traversal / forbidden target check.
        if let EntryKind::Hardlink(target) = &entry.kind {
            let norm_target = normalize_entry_path(target);
            if let Some(reason) = path_traversal_reason(&norm_target) {
                violations.push(FootprintViolation {
                    kind: ViolationKind::PathTraversal,
                    path: entry.path.clone(),
                    detail: format!("hardlink target '{target}': {reason}"),
                });
            } else {
                let target_aliases = normalize_usr_merge(&norm_target);
                if let Some(reason) =
                    policy_path_violation(&norm_target, &target_aliases, false, policy)
                {
                    violations.push(FootprintViolation {
                        kind: ViolationKind::ForbiddenSystemPath,
                        path: entry.path.clone(),
                        detail: format!("hardlink targets disallowed path '{target}': {reason}"),
                    });
                }
            }
        }

        // 6. Debian package ownership collisions (non-directories only, checking /usr-merge aliases).
        if !is_dir {
            let effective_replaced: &[String] = match policy {
                FootprintPolicy::LocalNvidia {
                    role: LocalNvidiaRole::Userspace,
                } => allowed_replaced_pkgs,
                _ => &[],
            };
            for candidate in &aliases {
                if let Some(owner_str) = debian_owners.get(candidate)
                    && !owners_all_allowed(owner_str, allowed_self_pkg, effective_replaced)
                {
                    violations.push(FootprintViolation {
                        kind: ViolationKind::OwnsDebianFile,
                        path: entry.path.clone(),
                        detail: format!(
                            "collides with {} owned by {owner_str}",
                            candidate.display()
                        ),
                    });
                    break;
                }
            }
        }
    }

    if violations.is_empty() {
        FootprintVerdict::Clean { file_count }
    } else {
        FootprintVerdict::Refused(violations)
    }
}

/// Inspects `deb_path` using `dpkg-deb -c` and `dpkg-query -S` via `runner` under
/// [`FootprintPolicy::ThirdParty`].
///
/// Strictly read-only. Returns [`FootprintVerdict::Failed`] if either command cannot run,
/// times out, or returns an unexpected error.
pub fn check_deb(
    runner: &dyn CommandRunner,
    deb_path: &Path,
    allowed_self_pkg: Option<&str>,
) -> FootprintVerdict {
    check_deb_with_policy(
        runner,
        deb_path,
        allowed_self_pkg,
        &FootprintPolicy::ThirdParty,
    )
}

/// Inspects `deb_path` using `dpkg-deb -c` and `dpkg-query -S` via `runner` under `policy`.
///
/// Strictly read-only. Returns [`FootprintVerdict::Failed`] if either command cannot run,
/// times out, or returns an unexpected error.
pub fn check_deb_with_policy(
    runner: &dyn CommandRunner,
    deb_path: &Path,
    allowed_self_pkg: Option<&str>,
    policy: &FootprintPolicy,
) -> FootprintVerdict {
    let Some(deb_str) = deb_path.to_str() else {
        return FootprintVerdict::Failed("deb path is not valid UTF-8".into());
    };
    if deb_str.is_empty() || deb_str.contains('\0') {
        return FootprintVerdict::Failed("deb path is empty or contains NUL".into());
    }

    let list_cmd = Cmd::parsed(DPKG_DEB)
        .args(["-c", "--", deb_str])
        .timeout(TIMEOUT);
    let list_out = match runner.run(&list_cmd) {
        Ok(o) => o,
        Err(e) => return FootprintVerdict::Failed(format!("dpkg-deb could not run: {e}")),
    };
    if list_out.timed_out {
        return FootprintVerdict::Failed("dpkg-deb -c timed out".into());
    }
    if !list_out.success() {
        return FootprintVerdict::Failed(format!(
            "dpkg-deb -c failed (exit {:?}): {}",
            list_out.code,
            list_out.stderr_text().trim()
        ));
    }

    let entries = match parse_dpkg_deb_contents(&list_out.stdout_text()) {
        Ok(e) => e,
        Err(e) => return FootprintVerdict::Failed(format!("could not parse dpkg-deb -c: {e}")),
    };

    if entries.is_empty() {
        return check_entries_with_policy(&entries, &BTreeMap::new(), allowed_self_pkg, policy);
    }

    let mut query_paths = BTreeSet::new();
    for entry in &entries {
        if matches!(entry.kind, EntryKind::Directory) {
            continue;
        }
        if path_traversal_reason(&entry.path).is_some() {
            continue;
        }
        for alias in normalize_usr_merge(&entry.path) {
            if let Some(s) = alias.to_str() {
                query_paths.insert(s.to_owned());
            }
        }
    }

    let query_list: Vec<String> = query_paths.into_iter().collect();
    let mut debian_owners = BTreeMap::new();

    for chunk in query_list.chunks(QUERY_BATCH_SIZE) {
        let query_cmd = Cmd::parsed(DPKG_QUERY)
            .args(["-S", "--"])
            .args(chunk.iter().map(String::as_str))
            .timeout(TIMEOUT);
        let query_out = match runner.run(&query_cmd) {
            Ok(o) => o,
            Err(e) => return FootprintVerdict::Failed(format!("dpkg-query could not run: {e}")),
        };
        if query_out.timed_out {
            return FootprintVerdict::Failed("dpkg-query -S timed out".into());
        }
        // `dpkg-query -S` exits 0 when every path is owned and 1 when one or more paths are
        // unowned, while still printing all owned paths to stdout.
        if !matches!(query_out.code, Some(0 | 1)) {
            return FootprintVerdict::Failed(format!(
                "dpkg-query -S failed (exit {:?}): {}",
                query_out.code,
                query_out.stderr_text().trim()
            ));
        }
        parse_dpkg_query_search(&query_out.stdout_text(), &mut debian_owners);
    }

    let allowed_replaced = if matches!(
        policy,
        FootprintPolicy::LocalNvidia {
            role: LocalNvidiaRole::Userspace
        }
    ) {
        read_allowlisted_nvidia_replaces(runner, deb_str)
    } else {
        Vec::new()
    };

    check_entries_with_policy_and_replaces(
        &entries,
        &debian_owners,
        allowed_self_pkg,
        policy,
        &allowed_replaced,
    )
}

/// Splits the 5 whitespace-separated header fields of a `dpkg-deb -c` line, preserving any
/// spaces inside the trailing path / link field.
fn split_tar_header(line: &str) -> Option<(&str, &str, &str, &str, &str, &str)> {
    let mut rest = line.trim_start_matches([' ', '\t']);
    let mut fields = [""; 5];
    for (i, slot) in fields.iter_mut().enumerate() {
        let end = rest.find(|c: char| c.is_ascii_whitespace())?;
        *slot = &rest[..end];
        rest = &rest[end..];
        if i < 4 {
            rest = rest.trim_start_matches([' ', '\t']);
        } else if let Some(after_space) = rest.strip_prefix(' ') {
            rest = after_space;
        } else {
            rest = rest.trim_start_matches([' ', '\t']);
        }
    }
    if rest.is_empty() {
        return None;
    }
    Some((fields[0], fields[1], fields[2], fields[3], fields[4], rest))
}

/// Normalizes a tar listing path to start with `/` and without a trailing `/` (except `/`),
/// while preserving `..` segments and NUL bytes so [`check_entries`] can detect traversal.
fn normalize_entry_path(raw: &str) -> PathBuf {
    let mut s = raw;
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped;
    }
    if s == "." || s.is_empty() {
        return PathBuf::from("/");
    }

    let mut collapsed = String::with_capacity(s.len() + 1);
    if !s.starts_with('/') {
        collapsed.push('/');
    }
    let mut prev_slash = false;
    for ch in s.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
                prev_slash = true;
            }
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }

    while collapsed.len() > 1 && collapsed.ends_with('/') {
        collapsed.pop();
    }
    PathBuf::from(collapsed)
}

fn path_traversal_reason(path: &Path) -> Option<&'static str> {
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Some("path contains NUL byte");
    }
    if !path.is_absolute() {
        return Some("path is not absolute");
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Some("path contains '..' traversal segment");
    }
    None
}

fn validate_policy_token(token: &str, label: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err(format!("footprint policy {label} must not be empty"));
    }
    if token.contains("..") {
        return Err(format!("footprint policy {label} must not contain '..'"));
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'~' | b'_'))
    {
        return Err(format!(
            "footprint policy {label} contains invalid characters: {token:?}"
        ));
    }
    Ok(())
}

fn validate_policy(policy: &FootprintPolicy) -> Result<(), String> {
    match policy {
        FootprintPolicy::ThirdParty => Ok(()),
        FootprintPolicy::LocalKernel { release } => {
            validate_policy_token(release, "kernel release")
        }
        FootprintPolicy::LocalNvidia { role } => match role {
            LocalNvidiaRole::PrebuiltModule { release } => {
                validate_policy_token(release, "kernel release")
            }
            LocalNvidiaRole::DkmsSource { version } => {
                validate_policy_token(version, "driver version")
            }
            LocalNvidiaRole::Userspace => Ok(()),
        },
        FootprintPolicy::LocalBootloader { prefix } => {
            if LOCAL_BOOTLOADER_ALLOWED_PREFIXES.contains(&prefix.as_str()) {
                Ok(())
            } else {
                Err(format!(
                    "footprint policy LocalBootloader prefix must be one of {:?}, got {prefix:?}",
                    LOCAL_BOOTLOADER_ALLOWED_PREFIXES
                ))
            }
        }
        FootprintPolicy::LocalEacCert => Ok(()),
    }
}

fn is_local_kernel_allowed_path(path: &Path, is_dir: bool, release: &str) -> bool {
    let mod_root = PathBuf::from(format!("/usr/lib/modules/{release}"));
    if is_dir {
        if matches!(
            path.to_str(),
            Some("/" | "/boot" | "/usr" | "/usr/lib" | "/usr/lib/modules" | "/usr/src")
        ) {
            return true;
        }
        return path.starts_with(&mod_root);
    }

    let boot_vmlinuz = PathBuf::from(format!("/boot/vmlinuz-{release}"));
    let boot_config = PathBuf::from(format!("/boot/config-{release}"));
    let boot_sysmap = PathBuf::from(format!("/boot/System.map-{release}"));
    let src_headers = PathBuf::from(format!("/usr/src/linux-headers-{release}"));

    path == boot_vmlinuz
        || path == boot_config
        || path == boot_sysmap
        || path == src_headers
        || (path.starts_with(&mod_root) && path != mod_root)
}

fn is_local_nvidia_prebuilt_allowed_path(path: &Path, is_dir: bool, release: &str) -> bool {
    let mod_root = PathBuf::from(format!("/usr/lib/modules/{release}"));
    let extra_dir = mod_root.join("extramodules");
    if is_dir {
        return matches!(
            path.to_str(),
            Some("/" | "/usr" | "/usr/lib" | "/usr/lib/modules")
        ) || path == mod_root
            || path == extra_dir;
    }

    let Ok(rel) = path.strip_prefix(&extra_dir) else {
        return false;
    };
    let mut comps = rel.components();
    let Some(Component::Normal(file_name)) = comps.next() else {
        return false;
    };
    if comps.next().is_some() {
        return false;
    }
    file_name
        .to_str()
        .is_some_and(|name| CORE_NVIDIA_MODULES.contains(&name))
}

fn is_local_nvidia_dkms_allowed_path(path: &Path, is_dir: bool, version: &str) -> bool {
    let src_root = PathBuf::from(format!("/usr/src/nvidia-{version}"));
    if is_dir {
        return matches!(
            path.to_str(),
            Some(
                "/" | "/usr"
                    | "/usr/src"
                    | "/etc"
                    | "/etc/kernel"
                    | "/etc/kernel/postinst.d"
                    | "/etc/kernel/prerm.d"
            )
        ) || path.starts_with(&src_root);
    }
    if let Some(path_str) = path.to_str()
        && LOCAL_NVIDIA_DKMS_HOOK_FILES.contains(&path_str)
    {
        return true;
    }
    path.starts_with(&src_root) && path != src_root
}

fn is_local_bootloader_allowed_path(path: &Path, is_dir: bool, prefix: &str) -> bool {
    let prefix_root = Path::new(prefix);
    let allow_limine_hooks = prefix == "/opt/norse-apps/limine";

    if is_dir {
        if matches!(path.to_str(), Some("/" | "/opt" | "/opt/norse-apps")) {
            return true;
        }
        if allow_limine_hooks
            && matches!(
                path.to_str(),
                Some(
                    "/etc"
                        | "/etc/kernel"
                        | "/etc/kernel/postinst.d"
                        | "/etc/kernel/postrm.d"
                        | "/etc/default"
                )
            )
        {
            return true;
        }
        return path.starts_with(prefix_root);
    }

    if path.starts_with(prefix_root) && path != prefix_root {
        return true;
    }

    if allow_limine_hooks
        && let Some(path_str) = path.to_str()
        && LOCAL_BOOTLOADER_LIMINE_HOOK_FILES.contains(&path_str)
    {
        return true;
    }

    false
}

fn is_local_eac_cert_allowed_path(path: &Path, is_dir: bool) -> bool {
    let opt_root = Path::new(LOCAL_EAC_CERT_OPT_PREFIX);
    if is_dir {
        return matches!(
            path.to_str(),
            Some(
                "/" | "/usr"
                    | "/usr/share"
                    | "/usr/share/norse-eac"
                    | "/opt"
                    | "/opt/norse-apps"
                    | "/etc"
                    | "/etc/initramfs"
                    | "/etc/initramfs/post-update.d"
            )
        ) || path.starts_with(opt_root);
    }

    path == Path::new(LOCAL_EAC_CERT_SHARE_PATH)
        || path == Path::new(LOCAL_EAC_CERT_DER_PATH)
        || path == Path::new(LOCAL_EAC_SYSTEMD_BOOT_EFI_PATH)
        || path == Path::new(LOCAL_EAC_INITRAMFS_HOOK_PATH)
        || (path.starts_with(opt_root) && path != opt_root)
}

fn policy_path_violation(
    path: &Path,
    aliases: &[PathBuf],
    is_dir: bool,
    policy: &FootprintPolicy,
) -> Option<String> {
    match policy {
        FootprintPolicy::ThirdParty
        | FootprintPolicy::LocalNvidia {
            role: LocalNvidiaRole::Userspace,
        } => {
            for candidate in aliases {
                if let Some(reason) = is_forbidden_path(candidate) {
                    return Some(format!("writes to forbidden system path: {reason}"));
                }
            }
            None
        }
        FootprintPolicy::LocalKernel { release } => {
            if is_local_kernel_allowed_path(path, is_dir, release) {
                None
            } else {
                Some(format!(
                    "path is outside LocalKernel({release}) allowlist: {}",
                    path.display()
                ))
            }
        }
        FootprintPolicy::LocalNvidia {
            role: LocalNvidiaRole::PrebuiltModule { release },
        } => {
            if is_local_nvidia_prebuilt_allowed_path(path, is_dir, release) {
                None
            } else {
                Some(format!(
                    "path is outside LocalNvidia::PrebuiltModule({release}) allowlist: {}",
                    path.display()
                ))
            }
        }
        FootprintPolicy::LocalNvidia {
            role: LocalNvidiaRole::DkmsSource { version },
        } => {
            if is_local_nvidia_dkms_allowed_path(path, is_dir, version) {
                None
            } else {
                Some(format!(
                    "path is outside LocalNvidia::DkmsSource({version}) allowlist: {}",
                    path.display()
                ))
            }
        }
        FootprintPolicy::LocalBootloader { prefix } => {
            if is_local_bootloader_allowed_path(path, is_dir, prefix) {
                None
            } else {
                Some(format!(
                    "path is outside LocalBootloader({prefix}) allowlist: {}",
                    path.display()
                ))
            }
        }
        FootprintPolicy::LocalEacCert => {
            if is_local_eac_cert_allowed_path(path, is_dir) {
                None
            } else {
                Some(format!(
                    "path is outside LocalEacCert allowlist: {}",
                    path.display()
                ))
            }
        }
    }
}

fn unsafe_symlink_reason_with_policy(
    link_path: &Path,
    target: &str,
    policy: &FootprintPolicy,
) -> Option<String> {
    if target.is_empty() || target.contains('\0') {
        return Some("symlink target is empty or contains NUL".into());
    }

    let mut stack: Vec<OsString> = Vec::new();
    let target_path = Path::new(target);
    if !target_path.is_absolute()
        && let Some(parent) = link_path.parent()
    {
        for comp in parent.components() {
            if let Component::Normal(seg) = comp {
                stack.push(seg.to_os_string());
            }
        }
    }

    for comp in target_path.components() {
        match comp {
            Component::RootDir => stack.clear(),
            Component::CurDir => {}
            Component::Normal(seg) => stack.push(seg.to_os_string()),
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Some(format!("symlink target '{target}' escapes filesystem root"));
                }
            }
            Component::Prefix(_) => {
                return Some(format!(
                    "symlink target '{target}' contains unexpected path prefix"
                ));
            }
        }
    }

    let mut resolved = PathBuf::from("/");
    for seg in stack {
        resolved.push(seg);
    }

    let resolved_aliases = normalize_usr_merge(&resolved);
    match policy {
        FootprintPolicy::ThirdParty
        | FootprintPolicy::LocalNvidia {
            role: LocalNvidiaRole::Userspace,
        } => {
            for candidate in &resolved_aliases {
                if let Some(reason) = is_forbidden_path(candidate) {
                    return Some(format!(
                        "symlink target '{target}' resolves to forbidden path {}: {reason}",
                        resolved.display()
                    ));
                }
            }
            None
        }
        FootprintPolicy::LocalKernel { release } => {
            // Allow symlinks within `/usr/lib/modules/<release>` (including directory targets
            // like `build`) as well as non-forbidden targets outside the kernel tree only if
            // they are not forbidden system paths; specifically disallow resolving into `/etc/*`
            // forbidden paths, `/boot/grub`, or another kernel release under `/usr/lib/modules`.
            let mod_root = PathBuf::from(format!("/usr/lib/modules/{release}"));
            if resolved.starts_with(&mod_root) {
                return None;
            }
            for candidate in &resolved_aliases {
                if let Some(reason) = is_forbidden_path(candidate) {
                    return Some(format!(
                        "symlink target '{target}' resolves to forbidden path {}: {reason}",
                        resolved.display()
                    ));
                }
            }
            None
        }
        FootprintPolicy::LocalNvidia {
            role: LocalNvidiaRole::PrebuiltModule { release },
        } => {
            let extra_dir = PathBuf::from(format!("/usr/lib/modules/{release}/extramodules"));
            if resolved.starts_with(&extra_dir) {
                return None;
            }
            Some(format!(
                "symlink target '{target}' resolves outside LocalNvidia::PrebuiltModule({release}): {}",
                resolved.display()
            ))
        }
        FootprintPolicy::LocalNvidia {
            role: LocalNvidiaRole::DkmsSource { version },
        } => {
            let src_root = PathBuf::from(format!("/usr/src/nvidia-{version}"));
            if resolved.starts_with(&src_root) {
                return None;
            }
            Some(format!(
                "symlink target '{target}' resolves outside LocalNvidia::DkmsSource({version}): {}",
                resolved.display()
            ))
        }
        FootprintPolicy::LocalBootloader { prefix } => {
            let prefix_root = Path::new(prefix);
            if resolved.starts_with(prefix_root) {
                return None;
            }
            Some(format!(
                "symlink target '{target}' resolves outside LocalBootloader({prefix}): {}",
                resolved.display()
            ))
        }
        FootprintPolicy::LocalEacCert => {
            let opt_root = Path::new(LOCAL_EAC_CERT_OPT_PREFIX);
            if resolved == Path::new(LOCAL_EAC_CERT_SHARE_PATH)
                || resolved == Path::new(LOCAL_EAC_CERT_DER_PATH)
                || resolved == Path::new(LOCAL_EAC_SYSTEMD_BOOT_EFI_PATH)
                || resolved.starts_with(opt_root)
            {
                return None;
            }
            Some(format!(
                "symlink target '{target}' resolves outside LocalEacCert: {}",
                resolved.display()
            ))
        }
    }
}

/// Returns `true` when `base` (package name without `:arch`) belongs to the bounded set of
/// Debian / NVIDIA CUDA driver packages that a locally-repackaged `cachyos-nvidia-*` userspace
/// `.deb` may replace when its own `Replaces:` header explicitly lists `base`.
///
/// Strictly refuses base OS, Mesa, GLVND, Xorg core, `firmware-nvidia-graphics`, `libxnvctrl0`,
/// `nvidia-modprobe`, `nvidia-vaapi-driver`, `libnvidia-egl-wayland1`, and standalone external
/// EGL platform libraries (`libnvidia-egl-gbm*`, `libnvidia-egl-xcb*`, `libnvidia-egl-xlib*`).
pub fn is_allowed_replaced_nvidia_pkg(base: &str) -> bool {
    if matches!(
        base,
        "firmware-nvidia-graphics"
            | "libxnvctrl0"
            | "nvidia-modprobe"
            | "nvidia-vaapi-driver"
            | "libnvidia-egl-wayland1"
    ) || base.starts_with("libnvidia-egl-gbm")
        || base.starts_with("libnvidia-egl-xcb")
        || base.starts_with("libnvidia-egl-xlib")
    {
        return false;
    }
    ALLOWED_REPLACED_NVIDIA_PKGS.contains(&base)
        || base.starts_with("nvidia-driver-")
        || base.starts_with("nvidia-open-")
        || base.starts_with("nvidia-headless-")
        || base.starts_with("nvidia-utils-")
        || base.starts_with("nvidia-compute-utils-")
        || base.starts_with("xserver-xorg-video-nvidia-")
        || base.starts_with("nvidia-kernel-common-")
        || base.starts_with("nvidia-kernel-source-")
        || base.starts_with("nvidia-dkms-")
        || base.starts_with("nvidia-firmware-")
        || base.starts_with("linux-modules-nvidia-")
        || base.starts_with("linux-objects-nvidia-")
        || base.starts_with("linux-signatures-nvidia-")
        || base.starts_with("libnvidia-")
        || base.starts_with("cuda-drivers")
}

fn owners_all_allowed(
    owner_field: &str,
    allowed_self_pkg: Option<&str>,
    allowed_replaced_pkgs: &[String],
) -> bool {
    let self_pkg = allowed_self_pkg.filter(|s| !s.is_empty());
    if self_pkg.is_none() && allowed_replaced_pkgs.is_empty() {
        return false;
    }
    let mut any = false;
    for raw in owner_field.split(',') {
        let pkg = raw.trim();
        if pkg.is_empty() {
            continue;
        }
        any = true;
        let base = pkg.split_once(':').map_or(pkg, |(name, _)| name);
        let matches_self = self_pkg.is_some_and(|allowed| pkg == allowed || base == allowed);
        let matches_replaced = allowed_replaced_pkgs
            .iter()
            .any(|rep| (pkg == rep || base == rep) && is_allowed_replaced_nvidia_pkg(base));
        if !matches_self && !matches_replaced {
            return false;
        }
    }
    any
}

fn read_allowlisted_nvidia_replaces(runner: &dyn CommandRunner, deb_str: &str) -> Vec<String> {
    let cmd = Cmd::parsed(DPKG_DEB)
        .args(["-f", "--", deb_str, "Replaces"])
        .timeout(TIMEOUT);
    let Ok(out) = runner.run(&cmd) else {
        return Vec::new();
    };
    if out.timed_out || !out.success() {
        return Vec::new();
    }
    parse_allowlisted_nvidia_replaces(&out.stdout_text())
}

fn parse_allowlisted_nvidia_replaces(replaces_header: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for part in replaces_header.split(',') {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        // Strip version constraints (`foo (<< 1.0)`) and arch qualifiers (`foo:i386`).
        let pkg = tok.split_whitespace().next().unwrap_or("");
        let base = pkg.split_once(':').map_or(pkg, |(name, _)| name);
        if is_allowed_replaced_nvidia_pkg(base) {
            out.insert(base.to_owned());
        }
    }
    out.into_iter().collect()
}

fn parse_dpkg_query_search(stdout: &str, out: &mut BTreeMap<PathBuf, String>) {
    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with("diversion ") || line.starts_with("local diversion ")
        {
            continue;
        }
        if let Some((owners, path)) = line.split_once(": ") {
            let owners = owners.trim();
            let path = path.trim();
            if !owners.is_empty() && path.starts_with('/') {
                out.insert(PathBuf::from(path), owners.to_owned());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use crate::testkit::FakeRunner;
    use crate::testkit::fixtures::Fixture;
    use std::io;

    fn fixture(stdout: &str, stderr: &str, code: i32) -> Fixture {
        Fixture {
            id: "footprint-test".into(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            code,
        }
    }

    struct TimeoutRunner;

    impl CommandRunner for TimeoutRunner {
        fn run(&self, _cmd: &Cmd) -> io::Result<Output> {
            Ok(Output {
                code: None,
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: true,
            })
        }
    }

    fn file_entry(path: &str) -> DebEntry {
        DebEntry {
            permissions: "-rw-r--r--".into(),
            owner: "root/root".into(),
            size: 42,
            path: PathBuf::from(path),
            kind: EntryKind::File,
            setuid_or_setgid: false,
        }
    }

    #[test]
    fn parses_dpkg_deb_contents_all_entry_kinds() {
        let listing = "\
drwxr-xr-x root/root         0 2026-01-15 12:34 ./
drwxr-xr-x root/root         0 2026-01-15 12:34 ./opt/
drwxr-xr-x root/root         0 2026-01-15 12:34 ./opt/myapp/
-rwxr-xr-x root/root     12345 2026-01-15 12:34 ./opt/myapp/myapp
-rw-r--r-- root/root      4096 2026-01-15 12:34 ./opt/myapp/my file with spaces.txt
lrwxrwxrwx root/root         0 2026-01-15 12:34 ./usr/bin/myapp -> /opt/myapp/myapp
hrwxr-xr-x root/root         0 2026-01-15 12:34 ./opt/myapp/hardlink link to ./opt/myapp/myapp
-rwsr-xr-x root/root     98765 2026-01-15 12:34 ./opt/myapp/suid-helper
-rwxr-Sr-x root/root      1024 2026-01-15 12:34 ./opt/myapp/sgid-helper
crw-r--r-- root/root       1,3 2026-01-15 12:34 ./opt/myapp/devnull
";
        let entries = parse_dpkg_deb_contents(listing).expect("valid listing");
        assert_eq!(entries.len(), 10);

        assert_eq!(entries[0].path, PathBuf::from("/"));
        assert_eq!(entries[0].kind, EntryKind::Directory);
        assert!(!entries[0].setuid_or_setgid);

        assert_eq!(entries[2].path, PathBuf::from("/opt/myapp"));
        assert_eq!(entries[2].kind, EntryKind::Directory);

        assert_eq!(entries[3].path, PathBuf::from("/opt/myapp/myapp"));
        assert_eq!(entries[3].kind, EntryKind::File);
        assert_eq!(entries[3].size, 12345);
        assert_eq!(entries[3].owner, "root/root");

        assert_eq!(
            entries[4].path,
            PathBuf::from("/opt/myapp/my file with spaces.txt")
        );
        assert_eq!(entries[4].kind, EntryKind::File);

        assert_eq!(entries[5].path, PathBuf::from("/usr/bin/myapp"));
        assert_eq!(
            entries[5].kind,
            EntryKind::Symlink("/opt/myapp/myapp".into())
        );

        assert_eq!(entries[6].path, PathBuf::from("/opt/myapp/hardlink"));
        assert_eq!(
            entries[6].kind,
            EntryKind::Hardlink("./opt/myapp/myapp".into())
        );

        assert!(entries[7].setuid_or_setgid);
        assert!(entries[8].setuid_or_setgid);

        assert_eq!(entries[9].kind, EntryKind::Other);
        assert_eq!(entries[9].size, 0);
    }

    #[test]
    fn rejects_malformed_dpkg_deb_lines() {
        assert!(parse_dpkg_deb_contents("garbage line\n").is_err());
        assert!(
            parse_dpkg_deb_contents("lrwxrwxrwx root/root 0 2026-01-01 00:00 ./usr/bin/no-arrow\n")
                .is_err()
        );
        assert!(
            parse_dpkg_deb_contents("hrwxr-xr-x root/root 0 2026-01-01 00:00 ./opt/no-link-to\n")
                .is_err()
        );
    }

    #[test]
    fn usr_merge_normalizes_both_directions_and_respects_boundaries() {
        assert_eq!(
            normalize_usr_merge(Path::new("/bin/foo")),
            vec![PathBuf::from("/bin/foo"), PathBuf::from("/usr/bin/foo")]
        );
        assert_eq!(
            normalize_usr_merge(Path::new("/usr/bin/foo")),
            vec![PathBuf::from("/usr/bin/foo"), PathBuf::from("/bin/foo")]
        );
        assert_eq!(
            normalize_usr_merge(Path::new("/sbin/init")),
            vec![PathBuf::from("/sbin/init"), PathBuf::from("/usr/sbin/init")]
        );
        assert_eq!(
            normalize_usr_merge(Path::new("/usr/lib/x.so")),
            vec![PathBuf::from("/usr/lib/x.so"), PathBuf::from("/lib/x.so")]
        );
        assert_eq!(
            normalize_usr_merge(Path::new("/lib64/ld.so")),
            vec![
                PathBuf::from("/lib64/ld.so"),
                PathBuf::from("/usr/lib64/ld.so")
            ]
        );
        // Must not falsely match sibling prefixes like /lib32 or /usr/libexec.
        assert_eq!(
            normalize_usr_merge(Path::new("/lib32/foo.so")),
            vec![PathBuf::from("/lib32/foo.so")]
        );
        assert_eq!(
            normalize_usr_merge(Path::new("/usr/libexec/helper")),
            vec![PathBuf::from("/usr/libexec/helper")]
        );
        assert_eq!(
            normalize_usr_merge(Path::new("/opt/app/bin")),
            vec![PathBuf::from("/opt/app/bin")]
        );
    }

    #[test]
    fn forbidden_paths_cover_every_protected_class() {
        let forbidden = [
            "/etc/ld.so.conf.d/evil.conf",
            "/etc/ld.so.preload",
            "/etc/profile.d/evil.sh",
            "/etc/cron.d/evil",
            "/etc/cron.daily/evil",
            "/etc/cron.hourly/evil",
            "/etc/cron.weekly/evil",
            "/etc/cron.monthly/evil",
            "/etc/crontab",
            "/etc/sudoers",
            "/etc/sudoers.d/evil",
            "/etc/pam.d/common-auth",
            "/etc/polkit-1/rules.d/99-evil.rules",
            "/etc/apt/sources.list",
            "/etc/apt/sources.list.d/evil.sources",
            "/etc/apt/trusted.gpg",
            "/etc/apt/trusted.gpg.d/evil.gpg",
            "/etc/apt/preferences",
            "/etc/apt/preferences.d/evil",
            "/etc/systemd/system/evil.service",
            "/boot/vmlinuz-evil",
            "/usr/lib/modules/6.12.0/extra/evil.ko",
            "/lib/modules/6.12.0/extra/evil.ko",
        ];
        for p in forbidden {
            assert!(
                is_forbidden_path(Path::new(p)).is_some(),
                "expected forbidden: {p}"
            );
        }

        let allowed = [
            "/opt/myapp/bin/myapp",
            "/usr/bin/myapp",
            "/usr/share/applications/myapp.desktop",
            "/etc/myapp/config.toml",
            "/etc/cron.d",
            "/usr/lib/systemd/system/myapp.service",
        ];
        for p in allowed {
            assert!(
                is_forbidden_path(Path::new(p)).is_none(),
                "expected allowed: {p}"
            );
        }
    }

    #[test]
    fn detects_usr_merge_ownership_collision() {
        let entries = vec![file_entry("/bin/foo")];
        let mut owners = BTreeMap::new();
        owners.insert(PathBuf::from("/usr/bin/foo"), "coreutils".into());

        let verdict = check_entries(&entries, &owners, None);
        let FootprintVerdict::Refused(violations) = verdict else {
            panic!("expected Refused, got {verdict:?}");
        };
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].kind, ViolationKind::OwnsDebianFile);
        assert_eq!(violations[0].path, PathBuf::from("/bin/foo"));
        assert!(violations[0].detail.contains("coreutils"));
    }

    #[test]
    fn allows_self_upgrade_only_when_all_owners_match() {
        let entries = vec![file_entry("/opt/myapp/bin/myapp")];

        // Exact self-upgrade match.
        let mut self_owners = BTreeMap::new();
        self_owners.insert(PathBuf::from("/opt/myapp/bin/myapp"), "myapp".into());
        assert_eq!(
            check_entries(&entries, &self_owners, Some("myapp")),
            FootprintVerdict::Clean { file_count: 1 }
        );

        // Arch-qualified self-upgrade match.
        let mut arch_owners = BTreeMap::new();
        arch_owners.insert(PathBuf::from("/opt/myapp/bin/myapp"), "myapp:amd64".into());
        assert_eq!(
            check_entries(&entries, &arch_owners, Some("myapp")),
            FootprintVerdict::Clean { file_count: 1 }
        );

        // Multi-owner collision must STILL be refused even if one owner matches allowed_self_pkg.
        let mut multi_owners = BTreeMap::new();
        multi_owners.insert(
            PathBuf::from("/opt/myapp/bin/myapp"),
            "myapp, other-pkg".into(),
        );
        let verdict = check_entries(&entries, &multi_owners, Some("myapp"));
        let FootprintVerdict::Refused(violations) = verdict else {
            panic!("expected Refused, got {verdict:?}");
        };
        assert_eq!(violations[0].kind, ViolationKind::OwnsDebianFile);
    }

    #[test]
    fn rejects_empty_traversal_setuid_and_unsafe_symlinks() {
        assert!(matches!(
            check_entries(&[], &BTreeMap::new(), None),
            FootprintVerdict::Refused(v) if v.len() == 1 && v[0].kind == ViolationKind::EmptyArchive
        ));

        let entries = vec![
            file_entry("/opt/app/../../etc/passwd"),
            file_entry("relative/escape"),
            file_entry("/opt/app/nul\0byte"),
            DebEntry {
                permissions: "-rwsr-xr-x".into(),
                owner: "root/root".into(),
                size: 100,
                path: PathBuf::from("/opt/app/suid"),
                kind: EntryKind::File,
                setuid_or_setgid: true,
            },
            DebEntry {
                permissions: "lrwxrwxrwx".into(),
                owner: "root/root".into(),
                size: 0,
                path: PathBuf::from("/usr/bin/escape"),
                kind: EntryKind::Symlink("../../../etc/shadow".into()),
                setuid_or_setgid: false,
            },
            DebEntry {
                permissions: "lrwxrwxrwx".into(),
                owner: "root/root".into(),
                size: 0,
                path: PathBuf::from("/opt/app/link-to-sudoers"),
                kind: EntryKind::Symlink("../../etc/sudoers.d/backdoor".into()),
                setuid_or_setgid: false,
            },
            // Safe relative symlink inside /opt/app should NOT trigger a violation.
            DebEntry {
                permissions: "lrwxrwxrwx".into(),
                owner: "root/root".into(),
                size: 0,
                path: PathBuf::from("/usr/bin/safe-app"),
                kind: EntryKind::Symlink("../../opt/app/bin/safe-app".into()),
                setuid_or_setgid: false,
            },
        ];

        let verdict = check_entries(&entries, &BTreeMap::new(), None);
        let FootprintVerdict::Refused(violations) = verdict else {
            panic!("expected Refused, got {verdict:?}");
        };
        let kinds: Vec<ViolationKind> = violations.iter().map(|v| v.kind).collect();
        assert_eq!(
            kinds,
            vec![
                ViolationKind::PathTraversal,
                ViolationKind::PathTraversal,
                ViolationKind::PathTraversal,
                ViolationKind::SetuidBinary,
                ViolationKind::UnsafeSymlinkTarget,
                ViolationKind::UnsafeSymlinkTarget,
            ]
        );
    }

    #[test]
    fn check_deb_clean_opt_package_end_to_end() {
        let deb = Path::new("/tmp/myapp_1.0_amd64.deb");
        let listing = "\
drwxr-xr-x root/root         0 2026-01-15 12:34 ./
drwxr-xr-x root/root         0 2026-01-15 12:34 ./opt/
drwxr-xr-x root/root         0 2026-01-15 12:34 ./opt/myapp/
-rwxr-xr-x root/root     12345 2026-01-15 12:34 ./opt/myapp/myapp
lrwxrwxrwx root/root         0 2026-01-15 12:34 ./usr/bin/myapp -> /opt/myapp/myapp
";
        let fake = FakeRunner::new()
            .on(
                &["dpkg-deb", "-c", "--", "/tmp/myapp_1.0_amd64.deb"],
                fixture(listing, "", 0),
            )
            .on(
                &[
                    "dpkg-query",
                    "-S",
                    "--",
                    "/bin/myapp",
                    "/opt/myapp/myapp",
                    "/usr/bin/myapp",
                ],
                fixture(
                    "local diversion from: /usr/bin/other\n",
                    "dpkg-query: no path found matching pattern /opt/myapp/myapp\n",
                    1,
                ),
            );

        assert_eq!(
            check_deb(&fake, deb, None),
            FootprintVerdict::Clean { file_count: 2 }
        );
        assert_eq!(fake.calls_to("dpkg-deb").len(), 1);
        assert_eq!(fake.calls_to("dpkg-query").len(), 1);
    }

    #[test]
    fn check_deb_refuses_debian_file_collision_end_to_end() {
        let deb = Path::new("/tmp/bad_1.0_amd64.deb");
        let listing = "\
drwxr-xr-x root/root         0 2026-01-15 12:34 ./
-rwxr-xr-x root/root      1000 2026-01-15 12:34 ./bin/ls
";
        let fake = FakeRunner::new()
            .on(
                &["dpkg-deb", "-c", "--", "/tmp/bad_1.0_amd64.deb"],
                fixture(listing, "", 0),
            )
            .on(
                &["dpkg-query", "-S", "--", "/bin/ls", "/usr/bin/ls"],
                fixture("coreutils: /usr/bin/ls\n", "", 0),
            );

        let verdict = check_deb(&fake, deb, None);
        let FootprintVerdict::Refused(violations) = verdict else {
            panic!("expected Refused, got {verdict:?}");
        };
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].kind, ViolationKind::OwnsDebianFile);
    }

    #[test]
    fn check_deb_fails_safely_on_command_errors_and_timeouts() {
        let deb = Path::new("/tmp/app.deb");

        // dpkg-deb missing.
        let missing = FakeRunner::new().not_installed("dpkg-deb");
        assert!(matches!(
            check_deb(&missing, deb, None),
            FootprintVerdict::Failed(msg) if msg.contains("dpkg-deb")
        ));

        // dpkg-deb non-zero exit.
        let bad_deb = FakeRunner::new().on(
            &["dpkg-deb", "-c", "--", "/tmp/app.deb"],
            fixture("", "dpkg-deb: error: not a Debian format archive", 2),
        );
        assert!(matches!(
            check_deb(&bad_deb, deb, None),
            FootprintVerdict::Failed(msg) if msg.contains("not a Debian format archive")
        ));

        // dpkg-query fatal exit code (2).
        let bad_query = FakeRunner::new()
            .on(
                &["dpkg-deb", "-c", "--", "/tmp/app.deb"],
                fixture(
                    "-rwxr-xr-x root/root 10 2026-01-15 12:34 ./opt/app/bin\n",
                    "",
                    0,
                ),
            )
            .on(
                &["dpkg-query", "-S", "--", "/opt/app/bin"],
                fixture("", "dpkg-query: error: corrupt database", 2),
            );
        assert!(matches!(
            check_deb(&bad_query, deb, None),
            FootprintVerdict::Failed(msg) if msg.contains("corrupt database")
        ));

        // Timeout.
        assert!(matches!(
            check_deb(&TimeoutRunner, deb, None),
            FootprintVerdict::Failed(msg) if msg.contains("timed out")
        ));

        // Empty deb path.
        assert!(matches!(
            check_deb(&FakeRunner::new(), Path::new(""), None),
            FootprintVerdict::Failed(_)
        ));
    }

    fn dir_entry(path: &str) -> DebEntry {
        DebEntry {
            permissions: "drwxr-xr-x".into(),
            owner: "root/root".into(),
            size: 0,
            path: PathBuf::from(path),
            kind: EntryKind::Directory,
            setuid_or_setgid: false,
        }
    }

    fn symlink_entry(path: &str, target: &str) -> DebEntry {
        DebEntry {
            permissions: "lrwxrwxrwx".into(),
            owner: "root/root".into(),
            size: 0,
            path: PathBuf::from(path),
            kind: EntryKind::Symlink(target.into()),
            setuid_or_setgid: false,
        }
    }

    #[test]
    fn local_kernel_policy_allows_bounded_kernel_and_headers_paths() {
        let rel = "7.3.5-2-cachyos";
        let policy = FootprintPolicy::LocalKernel {
            release: rel.into(),
        };
        let entries = vec![
            dir_entry("/"),
            dir_entry("/boot"),
            file_entry("/boot/vmlinuz-7.3.5-2-cachyos"),
            file_entry("/boot/config-7.3.5-2-cachyos"),
            file_entry("/boot/System.map-7.3.5-2-cachyos"),
            dir_entry("/usr"),
            dir_entry("/usr/lib"),
            dir_entry("/usr/lib/modules"),
            dir_entry("/usr/lib/modules/7.3.5-2-cachyos"),
            dir_entry("/usr/lib/modules/7.3.5-2-cachyos/kernel"),
            file_entry("/usr/lib/modules/7.3.5-2-cachyos/kernel/fs/ext4/ext4.ko.zst"),
            dir_entry("/usr/lib/modules/7.3.5-2-cachyos/build"),
            file_entry("/usr/lib/modules/7.3.5-2-cachyos/build/Makefile"),
            symlink_entry("/usr/lib/modules/7.3.5-2-cachyos/source", "build"),
            dir_entry("/usr/src"),
            symlink_entry(
                "/usr/src/linux-headers-7.3.5-2-cachyos",
                "../lib/modules/7.3.5-2-cachyos/build",
            ),
        ];

        assert_eq!(
            check_entries_with_policy(&entries, &BTreeMap::new(), None, &policy),
            FootprintVerdict::Clean { file_count: 7 }
        );

        // The exact same entries MUST still be refused under ThirdParty policy.
        assert!(matches!(
            check_entries(&entries, &BTreeMap::new(), None),
            FootprintVerdict::Refused(_)
        ));
    }

    #[test]
    fn local_kernel_policy_rejects_escape_wrong_release_setuid_and_collisions() {
        let policy = FootprintPolicy::LocalKernel {
            release: "7.3.5-2-cachyos".into(),
        };
        let entries = vec![
            file_entry("/boot/vmlinuz-6.12.48+deb13-amd64"),
            file_entry("/boot/grub/grub.cfg"),
            file_entry("/usr/lib/modules/6.12.48+deb13-amd64/kernel/foo.ko"),
            file_entry("/etc/cron.d/evil"),
            DebEntry {
                permissions: "-rwsr-xr-x".into(),
                owner: "root/root".into(),
                size: 10,
                path: PathBuf::from("/usr/lib/modules/7.3.5-2-cachyos/build/suid"),
                kind: EntryKind::File,
                setuid_or_setgid: true,
            },
            symlink_entry(
                "/usr/lib/modules/7.3.5-2-cachyos/evil-link",
                "../../../../etc/sudoers.d/pwn",
            ),
            file_entry("/usr/lib/modules/7.3.5-2-cachyos/build/Makefile"),
        ];
        let mut owners = BTreeMap::new();
        owners.insert(
            PathBuf::from("/usr/lib/modules/7.3.5-2-cachyos/build/Makefile"),
            "other-pkg".into(),
        );

        let verdict = check_entries_with_policy(&entries, &owners, None, &policy);
        let FootprintVerdict::Refused(violations) = verdict else {
            panic!("expected Refused, got {verdict:?}");
        };
        let kinds: Vec<ViolationKind> = violations.iter().map(|v| v.kind).collect();
        assert_eq!(
            kinds,
            vec![
                ViolationKind::ForbiddenSystemPath,
                ViolationKind::ForbiddenSystemPath,
                ViolationKind::ForbiddenSystemPath,
                ViolationKind::ForbiddenSystemPath,
                ViolationKind::SetuidBinary,
                ViolationKind::UnsafeSymlinkTarget,
                ViolationKind::OwnsDebianFile,
            ]
        );

        // Invalid policy release token fails closed.
        let bad_policy = FootprintPolicy::LocalKernel {
            release: "../evil".into(),
        };
        assert!(matches!(
            check_entries_with_policy(
                &[file_entry("/boot/vmlinuz-1")],
                &BTreeMap::new(),
                None,
                &bad_policy
            ),
            FootprintVerdict::Refused(_)
        ));
    }

    #[test]
    fn local_nvidia_policies_enforce_role_boundaries() {
        // 1. PrebuiltModule allows only the 5 core modules for that exact release.
        let mod_policy = FootprintPolicy::LocalNvidia {
            role: LocalNvidiaRole::PrebuiltModule {
                release: "7.3.5-2-cachyos".into(),
            },
        };
        let good_mods = vec![
            dir_entry("/usr/lib/modules/7.3.5-2-cachyos/extramodules"),
            file_entry("/usr/lib/modules/7.3.5-2-cachyos/extramodules/nvidia.ko.zst"),
            file_entry("/usr/lib/modules/7.3.5-2-cachyos/extramodules/nvidia-drm.ko.zst"),
            file_entry("/usr/lib/modules/7.3.5-2-cachyos/extramodules/nvidia-modeset.ko.zst"),
            file_entry("/usr/lib/modules/7.3.5-2-cachyos/extramodules/nvidia-uvm.ko.zst"),
            file_entry("/usr/lib/modules/7.3.5-2-cachyos/extramodules/nvidia-peermem.ko.zst"),
        ];
        assert_eq!(
            check_entries_with_policy(&good_mods, &BTreeMap::new(), None, &mod_policy),
            FootprintVerdict::Clean { file_count: 5 }
        );

        let bad_mods = vec![
            file_entry("/usr/lib/modules/7.3.5-2-cachyos/extramodules/evil.ko.zst"),
            file_entry("/usr/lib/modules/7.3.4-1-cachyos/extramodules/nvidia.ko.zst"),
            file_entry("/boot/vmlinuz-7.3.5-2-cachyos"),
        ];
        let FootprintVerdict::Refused(v) =
            check_entries_with_policy(&bad_mods, &BTreeMap::new(), None, &mod_policy)
        else {
            panic!("expected Refused");
        };
        assert_eq!(v.len(), 3);
        assert!(
            v.iter()
                .all(|x| x.kind == ViolationKind::ForbiddenSystemPath)
        );

        // 2. DkmsSource allows only /usr/src/nvidia-<version>/**.
        let dkms_policy = FootprintPolicy::LocalNvidia {
            role: LocalNvidiaRole::DkmsSource {
                version: "620.73.04".into(),
            },
        };
        let good_dkms = vec![
            dir_entry("/usr/src/nvidia-620.73.04"),
            file_entry("/usr/src/nvidia-620.73.04/dkms.conf"),
            file_entry("/usr/src/nvidia-620.73.04/nvidia/nv.c"),
        ];
        assert_eq!(
            check_entries_with_policy(&good_dkms, &BTreeMap::new(), None, &dkms_policy),
            FootprintVerdict::Clean { file_count: 2 }
        );
        assert!(matches!(
            check_entries_with_policy(
                &[file_entry("/usr/src/nvidia-580.196.07/dkms.conf")],
                &BTreeMap::new(),
                None,
                &dkms_policy,
            ),
            FootprintVerdict::Refused(_)
        ));

        // 3. Userspace allows multiarch libs, firmware, ICDs, environment.d, but blocks /boot,
        //    /usr/lib/modules, /etc/profile.d, and setuid (e.g. nvidia-modprobe).
        let user_policy = FootprintPolicy::LocalNvidia {
            role: LocalNvidiaRole::Userspace,
        };
        let good_user = vec![
            file_entry("/usr/lib/x86_64-linux-gnu/libGLX_nvidia.so.620.73.04"),
            file_entry("/usr/lib/firmware/nvidia/620.73.04/gsp_ga10x.bin"),
            file_entry("/usr/lib/environment.d/60-norse-nvidia-vaapi.conf"),
            file_entry("/etc/OpenCL/vendors/nvidia.icd"),
        ];
        assert_eq!(
            check_entries_with_policy(&good_user, &BTreeMap::new(), None, &user_policy),
            FootprintVerdict::Clean { file_count: 4 }
        );
        let bad_user = vec![
            file_entry("/etc/profile.d/nvidia-vaapi.sh"),
            DebEntry {
                permissions: "-rwsr-xr-x".into(),
                owner: "root/root".into(),
                size: 100,
                path: PathBuf::from("/usr/bin/nvidia-modprobe"),
                kind: EntryKind::File,
                setuid_or_setgid: true,
            },
        ];
        let FootprintVerdict::Refused(uv) =
            check_entries_with_policy(&bad_user, &BTreeMap::new(), None, &user_policy)
        else {
            panic!("expected Refused");
        };
        assert_eq!(
            uv.iter().map(|x| x.kind).collect::<Vec<_>>(),
            vec![
                ViolationKind::ForbiddenSystemPath,
                ViolationKind::SetuidBinary
            ]
        );
    }

    #[test]
    fn check_deb_with_policy_end_to_end_local_kernel() {
        let deb = Path::new("/tmp/linux-image-7.3.5-2-cachyos-norse.deb");
        let listing = "\
drwxr-xr-x root/root         0 2026-11-22 12:00 ./
drwxr-xr-x root/root         0 2026-11-22 12:00 ./boot/
-rw-r--r-- root/root  12345678 2026-11-22 12:00 ./boot/vmlinuz-7.3.5-2-cachyos
drwxr-xr-x root/root         0 2026-11-22 12:00 ./usr/lib/modules/7.3.5-2-cachyos/
-rw-r--r-- root/root      4096 2026-11-22 12:00 ./usr/lib/modules/7.3.5-2-cachyos/modules.order
";
        let fake = FakeRunner::new()
            .on(
                &[
                    "dpkg-deb",
                    "-c",
                    "--",
                    "/tmp/linux-image-7.3.5-2-cachyos-norse.deb",
                ],
                fixture(listing, "", 0),
            )
            .on(
                &[
                    "dpkg-query",
                    "-S",
                    "--",
                    "/boot/vmlinuz-7.3.5-2-cachyos",
                    "/lib/modules/7.3.5-2-cachyos/modules.order",
                    "/usr/lib/modules/7.3.5-2-cachyos/modules.order",
                ],
                fixture("", "dpkg-query: no path found\n", 1),
            );
        let policy = FootprintPolicy::LocalKernel {
            release: "7.3.5-2-cachyos".into(),
        };
        assert_eq!(
            check_deb_with_policy(&fake, deb, None, &policy),
            FootprintVerdict::Clean { file_count: 2 }
        );
    }

    #[test]
    fn local_bootloader_accepts_clean_limine_and_sbctl_packages() {
        let limine_policy = FootprintPolicy::LocalBootloader {
            prefix: "/opt/norse-apps/limine".into(),
        };
        let limine_entries = vec![
            dir_entry("/"),
            dir_entry("/opt"),
            dir_entry("/opt/norse-apps"),
            dir_entry("/opt/norse-apps/limine"),
            dir_entry("/opt/norse-apps/limine/bin"),
            file_entry("/opt/norse-apps/limine/bin/limine"),
            dir_entry("/opt/norse-apps/limine/share"),
            file_entry("/opt/norse-apps/limine/share/BOOTX64.EFI"),
            file_entry("/opt/norse-apps/limine/share/LICENSE"),
            symlink_entry("/opt/norse-apps/limine/bin/limine-cli", "limine"),
            dir_entry("/etc"),
            dir_entry("/etc/kernel"),
            dir_entry("/etc/kernel/postinst.d"),
            file_entry("/etc/kernel/postinst.d/zzz-norse-limine"),
            dir_entry("/etc/kernel/postrm.d"),
            file_entry("/etc/kernel/postrm.d/zzz-norse-limine"),
            dir_entry("/etc/default"),
            file_entry("/etc/default/norse-limine"),
        ];
        assert_eq!(
            check_entries_with_policy(&limine_entries, &BTreeMap::new(), None, &limine_policy),
            FootprintVerdict::Clean { file_count: 7 }
        );

        let sbctl_policy = FootprintPolicy::LocalBootloader {
            prefix: "/opt/norse-apps/sbctl".into(),
        };
        let sbctl_entries = vec![
            dir_entry("/"),
            dir_entry("/opt"),
            dir_entry("/opt/norse-apps"),
            dir_entry("/opt/norse-apps/sbctl"),
            dir_entry("/opt/norse-apps/sbctl/bin"),
            file_entry("/opt/norse-apps/sbctl/bin/sbctl"),
        ];
        assert_eq!(
            check_entries_with_policy(&sbctl_entries, &BTreeMap::new(), None, &sbctl_policy),
            FootprintVerdict::Clean { file_count: 1 }
        );

        // sbctl must NOT ship Limine kernel hooks.
        assert!(matches!(
            check_entries_with_policy(
                &[file_entry("/etc/kernel/postinst.d/zzz-norse-limine")],
                &BTreeMap::new(),
                None,
                &sbctl_policy,
            ),
            FootprintVerdict::Refused(v) if v.len() == 1 && v[0].kind == ViolationKind::ForbiddenSystemPath
        ));
    }

    #[test]
    fn local_bootloader_rejects_invalid_prefixes() {
        for bad_prefix in [
            "/usr",
            "/opt/norse-apps/grub",
            "/opt/norse-apps/limine/",
            "/opt/norse-apps/limine/../sbctl",
            "",
        ] {
            let policy = FootprintPolicy::LocalBootloader {
                prefix: bad_prefix.into(),
            };
            let verdict = check_entries_with_policy(
                &[file_entry("/opt/norse-apps/limine/bin/limine")],
                &BTreeMap::new(),
                None,
                &policy,
            );
            assert!(
                matches!(
                    verdict,
                    FootprintVerdict::Refused(ref v)
                        if v.len() == 1 && v[0].kind == ViolationKind::ForbiddenSystemPath
                ),
                "expected invalid prefix {bad_prefix:?} to fail closed, got {verdict:?}"
            );
        }
    }

    #[test]
    fn local_bootloader_rejects_grub_shim_collisions_and_system_escapes() {
        let policy = FootprintPolicy::LocalBootloader {
            prefix: "/opt/norse-apps/limine".into(),
        };

        // Forbidden paths outside /opt/norse-apps/limine/ (including /usr/lib, GRUB, EFI, /etc/*).
        let escape_entries = vec![
            file_entry("/usr/lib/libfoo.so"),
            file_entry("/usr/bin/grub-install"),
            file_entry("/etc/ld.so.conf.d/limine.conf"),
            file_entry("/etc/profile.d/limine.sh"),
            file_entry("/boot/grub/grub.cfg"),
            file_entry("/EFI/debian/shimx64.efi"),
            file_entry("/EFI/BOOT/BOOTX64.EFI"),
            file_entry("/opt/norse-apps/sbctl/bin/sbctl"),
        ];
        let FootprintVerdict::Refused(violations) =
            check_entries_with_policy(&escape_entries, &BTreeMap::new(), None, &policy)
        else {
            panic!("expected Refused for system/bootloader escapes");
        };
        assert_eq!(violations.len(), escape_entries.len());
        assert!(
            violations
                .iter()
                .all(|v| v.kind == ViolationKind::ForbiddenSystemPath)
        );

        // Collisions with Debian bootloader packages via dpkg-query owners.
        let colliding_entries = vec![
            file_entry("/opt/norse-apps/limine/share/BOOTX64.EFI"),
            file_entry("/etc/kernel/postinst.d/zzz-norse-limine"),
            file_entry("/etc/kernel/postrm.d/zzz-norse-limine"),
            file_entry("/etc/default/norse-limine"),
        ];
        let mut owners = BTreeMap::new();
        owners.insert(
            PathBuf::from("/opt/norse-apps/limine/share/BOOTX64.EFI"),
            "shim-signed".into(),
        );
        owners.insert(
            PathBuf::from("/etc/kernel/postinst.d/zzz-norse-limine"),
            "grub-efi-amd64".into(),
        );
        owners.insert(
            PathBuf::from("/etc/kernel/postrm.d/zzz-norse-limine"),
            "grub2-common".into(),
        );
        owners.insert(PathBuf::from("/etc/default/norse-limine"), "refind".into());
        let FootprintVerdict::Refused(col_violations) = check_entries_with_policy(
            &colliding_entries,
            &owners,
            Some("norse-limine-bin"),
            &policy,
        ) else {
            panic!("expected Refused for Debian bootloader owner collisions");
        };
        assert_eq!(col_violations.len(), 4);
        assert!(
            col_violations
                .iter()
                .all(|v| v.kind == ViolationKind::OwnsDebianFile)
        );
    }

    #[test]
    fn local_bootloader_rejects_setuid_and_symlink_escape() {
        let policy = FootprintPolicy::LocalBootloader {
            prefix: "/opt/norse-apps/limine".into(),
        };
        let bad_entries = vec![
            DebEntry {
                permissions: "-rwsr-xr-x".into(),
                owner: "root/root".into(),
                size: 4096,
                path: PathBuf::from("/opt/norse-apps/limine/bin/limine"),
                kind: EntryKind::File,
                setuid_or_setgid: true,
            },
            symlink_entry(
                "/opt/norse-apps/limine/bin/escape-abs",
                "/usr/bin/grub-mkconfig",
            ),
            symlink_entry(
                "/opt/norse-apps/limine/bin/escape-rel",
                "../../../../etc/ld.so.conf.d/pwn.conf",
            ),
        ];
        let FootprintVerdict::Refused(violations) =
            check_entries_with_policy(&bad_entries, &BTreeMap::new(), None, &policy)
        else {
            panic!("expected Refused for setuid and escaping symlinks");
        };
        let kinds: Vec<ViolationKind> = violations.iter().map(|v| v.kind).collect();
        assert_eq!(
            kinds,
            vec![
                ViolationKind::SetuidBinary,
                ViolationKind::UnsafeSymlinkTarget,
                ViolationKind::UnsafeSymlinkTarget,
            ]
        );
    }

    #[test]
    fn local_eac_cert_allows_share_cert_and_opt_eac_with_normalized_paths() {
        let listing = "\
drwxr-xr-x root/root         0 2026-11-22 12:00 ./
drwxr-xr-x root/root         0 2026-11-22 12:00 ./usr/
drwxr-xr-x root/root         0 2026-11-22 12:00 ./usr/share/
drwxr-xr-x root/root         0 2026-11-22 12:00 ./usr/share/norse-eac/
-rw-r--r-- root/root      1420 2026-11-22 12:00 ./usr/share/norse-eac/cachyos-eac-ca.crt
-rw-r--r-- root/root      1324 2026-11-22 12:00 ./usr/share/norse-eac/cachyos-eac-ca.der
-rw-r--r-- root/root    162104 2026-11-22 12:00 ./usr/share/norse-eac/systemd-bootx64.efi
drwxr-xr-x root/root         0 2026-11-22 12:00 ./opt/
drwxr-xr-x root/root         0 2026-11-22 12:00 ./opt/norse-apps/
drwxr-xr-x root/root         0 2026-11-22 12:00 ./opt/norse-apps/eac/
-rw-r--r-- root/root      1420 2026-11-22 12:00 ./opt/norse-apps/eac/cachyos-eac-ca.crt
-rw-r--r-- root/root       512 2026-11-22 12:00 ./opt/norse-apps/eac/cachyos-eac-ca.der
lrwxrwxrwx root/root         0 2026-11-22 12:00 ./opt/norse-apps/eac/current.crt -> cachyos-eac-ca.crt
";
        let entries = parse_dpkg_deb_contents(listing).expect("parse eac cert listing");
        assert_eq!(
            check_entries_with_policy(
                &entries,
                &BTreeMap::new(),
                None,
                &FootprintPolicy::LocalEacCert,
            ),
            FootprintVerdict::Clean { file_count: 6 }
        );
    }

    #[test]
    fn local_eac_cert_rejects_foreign_paths_traversal_setuid_and_symlink_escapes() {
        let bad_entries = vec![
            file_entry("/usr/lib/libevil.so"),
            file_entry("/etc/apt/trusted.gpg.d/eac.gpg"),
            file_entry("/boot/vmlinuz-7.3.5-2-cachyos-eac"),
            file_entry("/usr/share/norse-eac/other.crt"),
            file_entry("/usr/share/cachyos-eac/cachyos-eac-ca.crt"),
            file_entry("/opt/norse-apps/limine/share/BOOTX64.EFI"),
            file_entry("/opt/norse-apps/eac/../../etc/shadow"),
            file_entry("relative/cachyos-eac-ca.crt"),
            DebEntry {
                permissions: "-rwsr-xr-x".into(),
                owner: "root/root".into(),
                size: 1420,
                path: PathBuf::from("/usr/share/norse-eac/cachyos-eac-ca.crt"),
                kind: EntryKind::File,
                setuid_or_setgid: true,
            },
            symlink_entry(
                "/opt/norse-apps/eac/escape-link",
                "../../../etc/sudoers.d/pwn",
            ),
        ];

        let FootprintVerdict::Refused(violations) = check_entries_with_policy(
            &bad_entries,
            &BTreeMap::new(),
            None,
            &FootprintPolicy::LocalEacCert,
        ) else {
            panic!("expected Refused for disallowed LocalEacCert entries");
        };
        let kinds: Vec<ViolationKind> = violations.iter().map(|v| v.kind).collect();
        assert_eq!(
            kinds,
            vec![
                ViolationKind::ForbiddenSystemPath,
                ViolationKind::ForbiddenSystemPath,
                ViolationKind::ForbiddenSystemPath,
                ViolationKind::ForbiddenSystemPath,
                ViolationKind::ForbiddenSystemPath,
                ViolationKind::ForbiddenSystemPath,
                ViolationKind::PathTraversal,
                ViolationKind::PathTraversal,
                ViolationKind::SetuidBinary,
                ViolationKind::UnsafeSymlinkTarget,
            ]
        );
    }

    #[test]
    fn allowed_replaced_nvidia_pkg_covers_cuda_split_families_but_blocks_protected_packages() {
        assert!(is_allowed_replaced_nvidia_pkg("nvidia-driver-full"));
        assert!(is_allowed_replaced_nvidia_pkg("cuda-drivers-620"));
        assert!(is_allowed_replaced_nvidia_pkg("libnvidia-decode-620"));
        assert!(is_allowed_replaced_nvidia_pkg("nvidia-utils-620"));
        assert!(is_allowed_replaced_nvidia_pkg("xserver-xorg-video-nvidia-550"));
        assert!(is_allowed_replaced_nvidia_pkg("nvidia-kernel-common-550"));
        assert!(is_allowed_replaced_nvidia_pkg("nvidia-kernel-source-550"));
        assert!(is_allowed_replaced_nvidia_pkg("nvidia-dkms-550"));
        assert!(is_allowed_replaced_nvidia_pkg("nvidia-firmware-550-550.120"));
        assert!(is_allowed_replaced_nvidia_pkg("linux-modules-nvidia-550-generic"));
        assert!(is_allowed_replaced_nvidia_pkg("linux-objects-nvidia-550-generic"));
        assert!(is_allowed_replaced_nvidia_pkg("linux-signatures-nvidia-550-generic"));

        assert!(!is_allowed_replaced_nvidia_pkg("firmware-nvidia-graphics"));
        assert!(!is_allowed_replaced_nvidia_pkg("nvidia-modprobe"));
        assert!(!is_allowed_replaced_nvidia_pkg("nvidia-vaapi-driver"));
        assert!(!is_allowed_replaced_nvidia_pkg("libxnvctrl0"));
        assert!(!is_allowed_replaced_nvidia_pkg("libnvidia-egl-wayland1"));
        assert!(!is_allowed_replaced_nvidia_pkg("libnvidia-egl-gbm1"));
        assert!(!is_allowed_replaced_nvidia_pkg("libnvidia-egl-xcb1"));
        assert!(!is_allowed_replaced_nvidia_pkg("libnvidia-egl-xlib1"));
        assert!(!is_allowed_replaced_nvidia_pkg("libc6"));
        assert!(!is_allowed_replaced_nvidia_pkg("mesa-vulkan-drivers"));
    }
}
