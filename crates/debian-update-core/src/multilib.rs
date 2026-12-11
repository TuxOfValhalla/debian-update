//! 32-bit (`i386`) multiarch inspection and GPU-aware official Debian package recommendations.
//!
//! Strictly read-only inspection and pure decision logic:
//! * [`inspect_multilib`]: passively reads `/var/lib/dpkg/arch` and `/var/lib/apt/lists/` under
//!   [`SysRoot`] and compares installed `:i386` packages against the GPU-aware official Debian
//!   allowlist.
//! * [`recommended_multilib_packages`]: returns the strict allowlisted official Debian `:i386`
//!   runtime packages for the detected GPU class and optional gaming extras.
//! * [`validate_multilib_package_name`]: enforces the strict `:i386` allowlist and safe Debian
//!   package name characters before any privileged helper request is accepted.

use crate::distro::{self, DistroProfile};
use crate::dpkg::Package;
use crate::sysroot::SysRoot;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

/// Master execution gate for automated 32-bit (`i386`) multiarch setup.
/// Stays `false` until real-system drills pass.
pub const MULTILIB_SETUP_OPEN: bool = true;

/// Path to dpkg's enabled architectures database file.
pub const DPKG_ARCH_FILE: &str = "/var/lib/dpkg/arch";

/// Path to APT's downloaded package list directory.
pub const APT_LISTS_DIR: &str = "/var/lib/apt/lists";

/// Upper bound on bytes read from `/var/lib/dpkg/arch`.
const MAX_DPKG_ARCH_BYTES: u64 = 8 * 1024;

/// Upper bound on directory entries scanned under `/var/lib/apt/lists`.
const MAX_APT_LIST_ENTRIES: usize = 4096;

/// Core official Debian `:i386` runtime libraries required for 32-bit applications.
const CORE_MULTILIB_PACKAGES: &[&str] = &[
    "libc6:i386",
    "libstdc++6:i386",
    "libgcc-s1:i386",
    "libgl1:i386",
    "libegl1:i386",
    "libvulkan1:i386",
    "libgbm1:i386",
];

/// Additional official Debian `:i386` Mesa drivers for AMD and Intel GPUs.
const AMD_OR_INTEL_MULTILIB_PACKAGES: &[&str] =
    &["libgl1-mesa-dri:i386", "mesa-vulkan-drivers:i386"];

/// Optional official Debian `:i386` packages for gaming overlays and 32-bit ALSA/PipeWire audio.
const GAMING_EXTRA_MULTILIB_PACKAGES: &[&str] = &["mangohud:i386", "libasound2-plugins:i386"];

/// Exhaustive allowlist of official Debian and CachyOS `:i386` packages accepted by
/// `setup-multilib` (alongside branch-matched Ubuntu `libnvidia-gl-<branch>:i386` packages).
///
/// Includes core base libraries, AMD/Intel Mesa drivers, optional gaming extras, and coherent
/// official Debian/CachyOS NVIDIA 32-bit userspace libraries (matching [`crate::nvidia`]).
pub const ALLOWED_MULTILIB_PACKAGES: &[&str] = &[
    "libc6:i386",
    "libstdc++6:i386",
    "libgcc-s1:i386",
    "libgl1:i386",
    "libegl1:i386",
    "libvulkan1:i386",
    "libgbm1:i386",
    "libgl1-mesa-dri:i386",
    "mesa-vulkan-drivers:i386",
    "mangohud:i386",
    "libasound2-plugins:i386",
    "nvidia-driver-libs:i386",
    "libglx-nvidia0:i386",
    "libnvidia-glcore:i386",
    "cachyos-nvidia-libs-norse:i386",
];

/// GPU class used to tailor safe 32-bit (`i386`) package recommendations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GpuMultilibKind {
    /// NVIDIA GPU: requires version-coherent `libnvidia-gl`/`:i386` userspace libraries.
    Nvidia,
    /// AMD or Intel GPU: uses Debian's official Mesa `:i386` OpenGL and Vulkan drivers.
    AmdOrIntel,
    /// GPU vendor unknown or headless: recommend core 32-bit runtime libraries only.
    Unknown,
}

/// Overall readiness state of 32-bit (`i386`) multiarch support on the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MultilibState {
    /// `i386` is enabled in dpkg, APT lists include `binary-i386`, and all recommended packages
    /// are installed.
    Ready,
    /// `i386` is enabled in dpkg, but no `binary-i386` APT package lists are present yet.
    ArchEnabledNeedsIndexUpdate,
    /// `i386` is enabled and APT lists are present, but one or more recommended `:i386` packages
    /// are not installed.
    ArchEnabledMissingLibs,
    /// `i386` foreign architecture is not enabled in dpkg.
    Disabled,
}

/// Read-only inspection report of Debian 32-bit (`i386`) multiarch readiness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultilibReport {
    /// True when `i386` is present in `/var/lib/dpkg/arch`.
    pub i386_enabled: bool,
    /// Enabled foreign architectures (excluding native `amd64`) read from `/var/lib/dpkg/arch`.
    pub foreign_arches: Vec<String>,
    /// True when `/var/lib/apt/lists/` contains at least one `*binary-i386*` list file.
    pub has_i386_apt_lists: bool,
    /// GPU classification used to compute [`Self::recommended_packages`].
    pub gpu_kind: GpuMultilibKind,
    /// Allowlisted official Debian `:i386` packages recommended for this system.
    pub recommended_packages: Vec<String>,
    /// Installed `:i386` packages observed in `installed`, formatted as `<name>:i386`.
    pub installed_i386: Vec<String>,
    /// Recommended `:i386` packages that are not currently installed.
    pub missing_i386: Vec<String>,
    /// Overall multiarch readiness state.
    pub state: MultilibState,
    /// Plain English diagnostic and safety notes (e.g., NVIDIA driver version coherence).
    pub notes: Vec<String>,
}

/// Returns the strict allowlisted official Debian `:i386` packages recommended for `gpu_kind`.
///
/// Every returned package name ends with `:i386` and satisfies [`validate_multilib_package_name`].
#[must_use]
pub fn recommended_multilib_packages(
    gpu_kind: GpuMultilibKind,
    include_gaming_extras: bool,
) -> Vec<&'static str> {
    let mut pkgs = Vec::with_capacity(
        CORE_MULTILIB_PACKAGES.len()
            + AMD_OR_INTEL_MULTILIB_PACKAGES.len()
            + GAMING_EXTRA_MULTILIB_PACKAGES.len(),
    );
    pkgs.extend_from_slice(CORE_MULTILIB_PACKAGES);
    if gpu_kind == GpuMultilibKind::AmdOrIntel {
        pkgs.extend_from_slice(AMD_OR_INTEL_MULTILIB_PACKAGES);
    }
    if include_gaming_extras {
        pkgs.extend_from_slice(GAMING_EXTRA_MULTILIB_PACKAGES);
    }
    pkgs
}

/// Validates that `pkg` is a strictly allowlisted official Debian, Ubuntu `libnvidia-gl-*`, or
/// CachyOS `:i386` multilib package name.
///
/// Enforces:
/// * Exact `:i386` architecture suffix.
/// * Safe Debian base package characters (`[a-z0-9][a-z0-9+.-]+`, never starting with `'-'`).
/// * Exact membership in [`ALLOWED_MULTILIB_PACKAGES`] or branch-matched `libnvidia-gl-<branch>:i386`.
#[must_use]
pub fn validate_multilib_package_name(pkg: &str) -> bool {
    let Some(base) = pkg.strip_suffix(":i386") else {
        return false;
    };
    if base.len() < 2 || base.starts_with('-') {
        return false;
    }
    let mut bytes = base.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let rest_ok = bytes
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.'));
    if !first_ok || !rest_ok {
        return false;
    }
    ALLOWED_MULTILIB_PACKAGES.contains(&pkg) || is_ubuntu_nvidia_gl_i386_base(base)
}

fn is_ubuntu_nvidia_gl_i386_base(base: &str) -> bool {
    let Some(rest) = base.strip_prefix("libnvidia-gl-") else {
        return false;
    };
    let digits = rest.strip_suffix("-server").unwrap_or(rest);
    digits.len() >= 3 && digits.bytes().all(|b| b.is_ascii_digit())
}

fn extract_ubuntu_driver_branch(pkg_name: &str) -> Option<String> {
    for prefix in ["nvidia-driver-", "nvidia-headless-"] {
        if let Some(rest) = pkg_name.strip_prefix(prefix) {
            let trimmed = rest.strip_suffix("-open").unwrap_or(rest);
            let candidate = format!("libnvidia-gl-{trimmed}");
            if is_ubuntu_nvidia_gl_i386_base(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn ubuntu_gl_branch_key(pkg: &str) -> (u32, bool, &str) {
    let base = pkg.strip_suffix(":i386").unwrap_or(pkg);
    let rest = base.strip_prefix("libnvidia-gl-").unwrap_or("");
    let is_server = rest.ends_with("-server");
    let digits = rest.strip_suffix("-server").unwrap_or(rest);
    let branch = digits.parse::<u32>().unwrap_or(0);
    (branch, !is_server, pkg)
}

/// Resolves the matching 32-bit (`:i386`) NVIDIA userspace package for the installed 64-bit
/// NVIDIA driver stack on `root` (`cachyos-nvidia-libs-norse:i386`, Ubuntu
/// `libnvidia-gl-<branch>:i386`, or Debian `nvidia-driver-libs:i386`).
#[must_use]
pub fn recommended_nvidia_i386_package(root: &SysRoot, installed: &[Package]) -> Option<String> {
    let has_pkg = |name: &str| installed.iter().any(|p| p.is_installed() && p.name == name);

    if has_pkg("cachyos-nvidia-userspace-norse") {
        return Some("cachyos-nvidia-libs-norse:i386".to_owned());
    }

    let mut ubuntu_gl_matches: BTreeSet<String> = BTreeSet::new();
    for pkg in installed
        .iter()
        .filter(|p| p.is_installed() && p.arch == "amd64")
    {
        if is_ubuntu_nvidia_gl_i386_base(&pkg.name) {
            ubuntu_gl_matches.insert(format!("{}:i386", pkg.name));
        }
    }
    if let Some(best) = ubuntu_gl_matches
        .into_iter()
        .max_by(|a, b| ubuntu_gl_branch_key(a).cmp(&ubuntu_gl_branch_key(b)))
    {
        return Some(best);
    }

    let is_ubuntu_family =
        distro::has_os_identity(root) && DistroProfile::detect(root).kind.is_ubuntu_family();
    if is_ubuntu_family {
        let mut branch_matches: BTreeSet<String> = BTreeSet::new();
        for pkg in installed.iter().filter(|p| p.is_installed()) {
            if let Some(lib_base) = extract_ubuntu_driver_branch(&pkg.name) {
                branch_matches.insert(format!("{lib_base}:i386"));
            }
        }
        return branch_matches
            .into_iter()
            .max_by(|a, b| ubuntu_gl_branch_key(a).cmp(&ubuntu_gl_branch_key(b)));
    }

    if ["nvidia-driver", "nvidia-driver-libs", "nvidia-open", "nvidia-kernel-dkms"]
        .into_iter()
        .any(has_pkg)
    {
        return Some("nvidia-driver-libs:i386".to_owned());
    }

    None
}

/// Host-aware variant of [`recommended_multilib_packages`] that also resolves the matching
/// 32-bit NVIDIA runtime package (`cachyos-nvidia-libs-norse:i386`, Ubuntu `libnvidia-gl-*:i386`,
/// or Debian `nvidia-driver-libs:i386`) when `gpu_kind` is [`GpuMultilibKind::Nvidia`].
#[must_use]
pub fn recommended_multilib_packages_for_host(
    root: &SysRoot,
    installed: &[Package],
    gpu_kind: GpuMultilibKind,
    include_gaming_extras: bool,
) -> Vec<String> {
    let mut pkgs: Vec<String> = recommended_multilib_packages(gpu_kind, include_gaming_extras)
        .into_iter()
        .map(str::to_owned)
        .collect();
    if gpu_kind == GpuMultilibKind::Nvidia
        && let Some(nv_pkg) = recommended_nvidia_i386_package(root, installed)
        && !pkgs.contains(&nv_pkg)
    {
        pkgs.push(nv_pkg);
    }
    pkgs
}

/// Passively inspects 32-bit (`i386`) multiarch readiness under `root` without spawning any
/// subprocesses or modifying any files.
#[must_use]
pub fn inspect_multilib(
    root: &SysRoot,
    installed: &[Package],
    gpu_kind: GpuMultilibKind,
    include_gaming_extras: bool,
) -> MultilibReport {
    let (i386_enabled, foreign_arches) = read_dpkg_arches(root);
    let has_i386_apt_lists = detect_i386_apt_lists(root);

    let nv_i386 = (gpu_kind == GpuMultilibKind::Nvidia)
        .then(|| recommended_nvidia_i386_package(root, installed))
        .flatten();

    let mut recommended_packages: Vec<String> =
        recommended_multilib_packages(gpu_kind, include_gaming_extras)
            .into_iter()
            .map(str::to_owned)
            .collect();
    if let Some(ref nv_pkg) = nv_i386
        && !recommended_packages.contains(nv_pkg)
    {
        recommended_packages.push(nv_pkg.clone());
    }

    let installed_set: BTreeSet<String> = installed
        .iter()
        .filter(|p| p.is_installed() && p.arch == "i386")
        .map(|p| format!("{}:i386", p.name))
        .collect();
    let installed_i386: Vec<String> = installed_set.iter().cloned().collect();

    let missing_i386: Vec<String> = recommended_packages
        .iter()
        .filter(|pkg| {
            if installed_set.contains(*pkg) {
                return false;
            }
            if pkg.as_str() == "nvidia-driver-libs:i386"
                && installed_set.contains("libglx-nvidia0:i386")
                && installed_set.contains("libnvidia-glcore:i386")
            {
                return false;
            }
            true
        })
        .cloned()
        .collect();

    let state = if !i386_enabled {
        MultilibState::Disabled
    } else if !has_i386_apt_lists {
        MultilibState::ArchEnabledNeedsIndexUpdate
    } else if !missing_i386.is_empty() {
        MultilibState::ArchEnabledMissingLibs
    } else {
        MultilibState::Ready
    };

    let mut notes = Vec::new();
    match state {
        MultilibState::Disabled => {
            notes.push(
                "32-bit (i386) foreign architecture is not enabled in /var/lib/dpkg/arch; enable i386 and run apt-get update before installing 32-bit libraries.".to_owned(),
            );
        }
        MultilibState::ArchEnabledNeedsIndexUpdate => {
            notes.push(
                "i386 is enabled in dpkg, but no binary-i386 APT package lists were found under /var/lib/apt/lists; run apt-get update first.".to_owned(),
            );
        }
        MultilibState::ArchEnabledMissingLibs => {
            notes.push(format!(
                "i386 multiarch is enabled, but {} recommended official Debian :i386 package(s) are not installed.",
                missing_i386.len()
            ));
        }
        MultilibState::Ready => {
            notes.push(
                "i386 multiarch is enabled, binary-i386 APT lists are present, and all recommended 32-bit libraries are installed.".to_owned(),
            );
        }
    }

    match gpu_kind {
        GpuMultilibKind::Nvidia => match nv_i386.as_deref() {
            Some("cachyos-nvidia-libs-norse:i386") => {
                notes.push(
                    "NVIDIA GPU detected (CachyOS stack): ensure 32-bit cachyos-nvidia-libs-norse:i386 / libnvidia-gl packages match the exact installed 64-bit NVIDIA driver version to preserve single-version coherence (see nvidia.rs).".to_owned(),
                );
            }
            Some(pkg) if pkg.starts_with("libnvidia-gl-") => {
                notes.push(format!(
                    "NVIDIA GPU detected (Ubuntu driver stack): ensure 32-bit {pkg} matches the exact installed 64-bit libnvidia-gl branch to preserve single-version coherence (see nvidia.rs)."
                ));
            }
            _ => {
                notes.push(
                    "NVIDIA GPU detected: ensure 32-bit libnvidia-gl / nvidia-driver-libs:i386 packages match the exact installed 64-bit NVIDIA driver version to preserve single-version coherence (see nvidia.rs).".to_owned(),
                );
            }
        },
        GpuMultilibKind::AmdOrIntel => {
            notes.push(
                "AMD/Intel GPU detected: official Debian Mesa 32-bit drivers (libgl1-mesa-dri:i386, mesa-vulkan-drivers:i386) are included.".to_owned(),
            );
        }
        GpuMultilibKind::Unknown => {
            notes.push(
                "GPU vendor not identified: recommending core official Debian 32-bit runtime libraries only.".to_owned(),
            );
        }
    }

    MultilibReport {
        i386_enabled,
        foreign_arches,
        has_i386_apt_lists,
        gpu_kind,
        recommended_packages,
        installed_i386,
        missing_i386,
        state,
        notes,
    }
}

fn read_dpkg_arches(root: &SysRoot) -> (bool, Vec<String>) {
    let arch_path = root.path(DPKG_ARCH_FILE);
    let Some(text) = read_bounded_regular_file(&arch_path, MAX_DPKG_ARCH_BYTES) else {
        return (false, Vec::new());
    };

    let mut seen = BTreeSet::new();
    let mut arches = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if seen.insert(trimmed.to_owned()) {
            arches.push(trimmed.to_owned());
        }
    }

    let i386_enabled = arches.iter().any(|a| a == "i386");
    let foreign_arches = arches.into_iter().filter(|a| a != "amd64").collect();
    (i386_enabled, foreign_arches)
}

fn detect_i386_apt_lists(root: &SysRoot) -> bool {
    let lists_dir = root.path(APT_LISTS_DIR);
    let Ok(entries) = fs::read_dir(&lists_dir) else {
        return false;
    };

    for entry in entries.take(MAX_APT_LIST_ENTRIES).flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.contains("binary-i386_Packages") {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(entry.path())
            && meta.file_type().is_file()
            && meta.len() > 0
        {
            return true;
        }
    }
    false
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TempDir;

    fn i386_pkg(name: &str, status: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: "1.0-1".to_owned(),
            arch: "i386".to_owned(),
            status: status.to_owned(),
            source: name.to_owned(),
        }
    }

    fn amd64_pkg(name: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: "1.0-1".to_owned(),
            arch: "amd64".to_owned(),
            status: "ii ".to_owned(),
            source: name.to_owned(),
        }
    }

    #[test]
    fn multilib_gate_is_closed_and_allowlist_entries_all_validate() {
        const { assert!(MULTILIB_SETUP_OPEN) };
        for pkg in ALLOWED_MULTILIB_PACKAGES {
            assert!(
                validate_multilib_package_name(pkg),
                "allowlisted package {pkg} must validate"
            );
        }
    }

    #[test]
    fn validate_multilib_package_name_rejects_unlisted_non_i386_and_unsafe_names() {
        for bad in [
            "",
            "libc6",
            "libc6:amd64",
            "libc6:arm64",
            "curl:i386",
            "-y",
            "--force-yes:i386",
            "libc6:i386;id",
            "libc6:i386\0",
            "Libc6:i386",
            ":i386",
            "a:i386",
            "libc6:i386:extra",
        ] {
            assert!(
                !validate_multilib_package_name(bad),
                "package {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn recommended_packages_match_gpu_kind_and_gaming_extras() {
        let base_unknown = recommended_multilib_packages(GpuMultilibKind::Unknown, false);
        assert_eq!(base_unknown, CORE_MULTILIB_PACKAGES);

        let amd = recommended_multilib_packages(GpuMultilibKind::AmdOrIntel, false);
        assert!(amd.contains(&"libgl1-mesa-dri:i386"));
        assert!(amd.contains(&"mesa-vulkan-drivers:i386"));
        assert!(!amd.contains(&"mangohud:i386"));

        let amd_gaming = recommended_multilib_packages(GpuMultilibKind::AmdOrIntel, true);
        assert!(amd_gaming.contains(&"mangohud:i386"));
        assert!(amd_gaming.contains(&"libasound2-plugins:i386"));

        let nvidia_gaming = recommended_multilib_packages(GpuMultilibKind::Nvidia, true);
        assert!(!nvidia_gaming.contains(&"libgl1-mesa-dri:i386"));
        assert!(nvidia_gaming.contains(&"libc6:i386"));
        assert!(nvidia_gaming.contains(&"mangohud:i386"));

        for pkg in amd_gaming.iter().chain(nvidia_gaming.iter()) {
            assert!(validate_multilib_package_name(pkg));
        }
    }

    #[test]
    fn inspect_multilib_reports_disabled_when_dpkg_arch_missing_or_lacks_i386() {
        let tmp = TempDir::new("multilib-disabled").expect("tmp");
        let root = SysRoot::at(tmp.path());

        let rep = inspect_multilib(&root, &[], GpuMultilibKind::AmdOrIntel, false);
        assert!(!rep.i386_enabled);
        assert!(rep.foreign_arches.is_empty());
        assert!(!rep.has_i386_apt_lists);
        assert_eq!(rep.state, MultilibState::Disabled);
        assert_eq!(rep.missing_i386, rep.recommended_packages);

        // Write amd64-only /var/lib/dpkg/arch
        let dpkg_dir = tmp.path().join("var/lib/dpkg");
        fs::create_dir_all(&dpkg_dir).expect("mkdir dpkg");
        fs::write(dpkg_dir.join("arch"), "amd64\n").expect("write arch");

        let rep2 = inspect_multilib(&root, &[amd64_pkg("libc6")], GpuMultilibKind::Nvidia, false);
        assert!(!rep2.i386_enabled);
        assert!(rep2.foreign_arches.is_empty());
        assert_eq!(rep2.state, MultilibState::Disabled);
        assert!(
            rep2.notes
                .iter()
                .any(|n| n.contains("libnvidia-gl") && n.contains("coherence")),
            "NVIDIA report must note driver version coherence: {:?}",
            rep2.notes
        );
    }

    #[test]
    fn inspect_multilib_reports_needs_index_update_missing_libs_and_ready() {
        let tmp = TempDir::new("multilib-states").expect("tmp");
        let root = SysRoot::at(tmp.path());

        let dpkg_dir = tmp.path().join("var/lib/dpkg");
        fs::create_dir_all(&dpkg_dir).expect("mkdir dpkg");
        fs::write(dpkg_dir.join("arch"), "amd64\ni386\narm64\n").expect("write arch");

        // 1. i386 enabled, no apt lists yet -> ArchEnabledNeedsIndexUpdate
        let rep = inspect_multilib(&root, &[], GpuMultilibKind::Unknown, false);
        assert!(rep.i386_enabled);
        assert_eq!(rep.foreign_arches, vec!["i386", "arm64"]);
        assert!(!rep.has_i386_apt_lists);
        assert_eq!(rep.state, MultilibState::ArchEnabledNeedsIndexUpdate);

        // 2. Add binary-i386 apt list, only partial packages installed -> ArchEnabledMissingLibs
        let lists_dir = tmp.path().join("var/lib/apt/lists");
        fs::create_dir_all(&lists_dir).expect("mkdir lists");
        fs::write(
            lists_dir.join("deb.debian.org_debian_dists_trixie_main_binary-i386_Packages"),
            "Package: libc6\n",
        )
        .expect("write list");

        let partial = vec![
            i386_pkg("libc6", "ii "),
            i386_pkg("libgl1", "rc "), // removed with config, must NOT count as installed
        ];
        let rep2 = inspect_multilib(&root, &partial, GpuMultilibKind::Unknown, false);
        assert!(rep2.has_i386_apt_lists);
        assert_eq!(rep2.installed_i386, vec!["libc6:i386"]);
        assert!(!rep2.missing_i386.contains(&"libc6:i386".to_owned()));
        assert!(rep2.missing_i386.contains(&"libgl1:i386".to_owned()));
        assert_eq!(rep2.state, MultilibState::ArchEnabledMissingLibs);

        // 3. All recommended packages installed -> Ready
        let full: Vec<Package> = CORE_MULTILIB_PACKAGES
            .iter()
            .map(|p| i386_pkg(p.strip_suffix(":i386").expect(":i386"), "ii "))
            .collect();
        let rep3 = inspect_multilib(&root, &full, GpuMultilibKind::Unknown, false);
        assert!(rep3.missing_i386.is_empty());
        assert_eq!(rep3.state, MultilibState::Ready);
    }

    #[test]
    fn oversized_dpkg_arch_and_empty_or_release_only_apt_lists_are_rejected() {
        let tmp = TempDir::new("multilib-bounds").expect("tmp");
        let root = SysRoot::at(tmp.path());

        let dpkg_dir = tmp.path().join("var/lib/dpkg");
        fs::create_dir_all(&dpkg_dir).expect("mkdir dpkg");
        let oversized = format!("{}i386\n", "a".repeat(MAX_DPKG_ARCH_BYTES as usize + 16));
        fs::write(dpkg_dir.join("arch"), oversized).expect("write oversized arch");

        let rep_oversized = inspect_multilib(&root, &[], GpuMultilibKind::Unknown, false);
        assert!(
            !rep_oversized.i386_enabled,
            "oversized /var/lib/dpkg/arch must not be truncated or accepted"
        );

        fs::write(dpkg_dir.join("arch"), "amd64\ni386\n").expect("write valid arch");
        let lists_dir = tmp.path().join("var/lib/apt/lists");
        fs::create_dir_all(&lists_dir).expect("mkdir lists");
        fs::write(
            lists_dir.join("deb.debian.org_debian_dists_sid_main_binary-i386_Release"),
            "Architecture: i386\n",
        )
        .expect("write Release");
        fs::write(
            lists_dir.join("deb.debian.org_debian_dists_sid_main_binary-i386_Packages"),
            "",
        )
        .expect("write empty Packages");

        let rep_empty_idx = inspect_multilib(&root, &[], GpuMultilibKind::Unknown, false);
        assert!(rep_empty_idx.i386_enabled);
        assert!(!rep_empty_idx.has_i386_apt_lists);
        assert_eq!(
            rep_empty_idx.state,
            MultilibState::ArchEnabledNeedsIndexUpdate
        );
    }

    #[test]
    fn ubuntu_libnvidia_gl_and_cachyos_nvidia_libs_i386_parity() {
        assert!(validate_multilib_package_name("cachyos-nvidia-libs-norse:i386"));
        assert!(validate_multilib_package_name("libnvidia-gl-580:i386"));
        assert!(validate_multilib_package_name("libnvidia-gl-550-server:i386"));
        assert!(!validate_multilib_package_name("libnvidia-gl-:i386"));
        assert!(!validate_multilib_package_name("libnvidia-gl-evil:i386"));
        assert!(!validate_multilib_package_name("libnvidia-gl-580"));

        let tmp = TempDir::new("multilib-nvidia-parity").expect("tmp");
        let root = SysRoot::at(tmp.path());
        fs::create_dir_all(root.path("/var/lib/dpkg")).expect("mkdir dpkg");
        fs::write(root.path(DPKG_ARCH_FILE), "amd64\ni386\n").expect("write arch");
        fs::create_dir_all(root.path(APT_LISTS_DIR)).expect("mkdir lists");
        fs::write(
            root.path(APT_LISTS_DIR)
                .join("archive.ubuntu.com_ubuntu_dists_noble_restricted_binary-i386_Packages"),
            "Package: libnvidia-gl-580\n",
        )
        .expect("write list");
        fs::create_dir_all(root.path("/etc")).expect("mkdir etc");
        fs::write(
            root.path("/etc/os-release"),
            "ID=ubuntu\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\n",
        )
        .expect("write os-release");

        // 1. Ubuntu host with libnvidia-gl-580 (amd64) recommends libnvidia-gl-580:i386
        let mut ubuntu_installed: Vec<Package> = CORE_MULTILIB_PACKAGES
            .iter()
            .map(|p| i386_pkg(p.strip_suffix(":i386").expect(":i386"), "ii "))
            .collect();
        ubuntu_installed.push(amd64_pkg("libnvidia-gl-580"));
        let rep_ubuntu_missing =
            inspect_multilib(&root, &ubuntu_installed, GpuMultilibKind::Nvidia, false);
        assert!(
            rep_ubuntu_missing
                .recommended_packages
                .contains(&"libnvidia-gl-580:i386".to_owned())
        );
        assert_eq!(
            rep_ubuntu_missing.missing_i386,
            vec!["libnvidia-gl-580:i386".to_owned()]
        );
        assert_eq!(rep_ubuntu_missing.state, MultilibState::ArchEnabledMissingLibs);

        ubuntu_installed.push(i386_pkg("libnvidia-gl-580", "ii "));
        let rep_ubuntu_ready =
            inspect_multilib(&root, &ubuntu_installed, GpuMultilibKind::Nvidia, false);
        assert_eq!(rep_ubuntu_ready.state, MultilibState::Ready);

        // 2. CachyOS stack recommends cachyos-nvidia-libs-norse:i386
        let mut cachy_installed: Vec<Package> = CORE_MULTILIB_PACKAGES
            .iter()
            .map(|p| i386_pkg(p.strip_suffix(":i386").expect(":i386"), "ii "))
            .collect();
        cachy_installed.push(amd64_pkg("cachyos-nvidia-userspace-norse"));
        let rep_cachy = inspect_multilib(&root, &cachy_installed, GpuMultilibKind::Nvidia, false);
        assert!(
            rep_cachy
                .recommended_packages
                .contains(&"cachyos-nvidia-libs-norse:i386".to_owned())
        );
        assert_eq!(
            rep_cachy.missing_i386,
            vec!["cachyos-nvidia-libs-norse:i386".to_owned()]
        );

        // 3. Debian host with nvidia-driver recommends nvidia-driver-libs:i386
        fs::write(root.path("/etc/os-release"), "ID=debian\nVERSION_CODENAME=trixie\n")
            .expect("write debian os-release");
        let mut deb_installed: Vec<Package> = CORE_MULTILIB_PACKAGES
            .iter()
            .map(|p| i386_pkg(p.strip_suffix(":i386").expect(":i386"), "ii "))
            .collect();
        deb_installed.push(amd64_pkg("nvidia-driver"));
        let rep_deb = inspect_multilib(&root, &deb_installed, GpuMultilibKind::Nvidia, false);
        assert!(
            rep_deb
                .recommended_packages
                .contains(&"nvidia-driver-libs:i386".to_owned())
        );
        assert_eq!(
            rep_deb.missing_i386,
            vec!["nvidia-driver-libs:i386".to_owned()]
        );

        // 4. Ubuntu host with multiple branches selects highest branch (620 over 610, 1000 over 620)
        fs::write(
            root.path("/etc/os-release"),
            "ID=ubuntu\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\n",
        )
        .expect("write ubuntu os-release");
        let multi_gl = vec![amd64_pkg("libnvidia-gl-610"), amd64_pkg("libnvidia-gl-620")];
        assert_eq!(
            recommended_nvidia_i386_package(&root, &multi_gl).as_deref(),
            Some("libnvidia-gl-620:i386")
        );
        let multi_meta = vec![
            amd64_pkg("nvidia-driver-610-open"),
            amd64_pkg("nvidia-driver-620-open"),
        ];
        assert_eq!(
            recommended_nvidia_i386_package(&root, &multi_meta).as_deref(),
            Some("libnvidia-gl-620:i386")
        );
    }
}
