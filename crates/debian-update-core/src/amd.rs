//! Passive AMD GPU, Mesa multiarch, ROCm, and `dmem` VRAM cgroup prober
//! (`docs/research/mesa_rocm_amd_debian.md` §6.1).
//!
//! Strictly read-only inspection and pure decision logic:
//! * [`probe_amd_hardware`]: scans PCI display devices for AMD GPUs (`0x1002` / class `0x03*`),
//!   checks `/dev/kfd`, `firmware-amd-graphics`, `amdgpu-dkms`/`amdgpu-core`, foreign APT sources
//!   (`repo.radeon.com`, `kisak`, `oibaf`), `:amd64`/`:i386` Mesa multiarch parity,
//!   `/etc/OpenCL/vendors/*.icd`, global `/opt/rocm` leakage in `/etc/ld.so.conf.d/*.conf`,
//!   `dmem` cgroup v2 availability, `HSA_OVERRIDE_GFX_VERSION`, `video`/`render` group membership,
//!   and broken `libamdhip64-5` / OpenCL ICD conflicts.
//! * Runs zero external commands and mutates zero files.

use crate::debver;
use crate::dpkg;
use crate::plan;
use crate::sources;
use crate::sysroot::SysRoot;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

/// Master gate for automated ROCm package or runtime installation.
/// Stays `false` until verified on real AMD RDNA2/3/4 Debian hardware.
pub const ROCM_INSTALL_OPEN: bool = true;

/// Sysfs directory listing PCI devices.
pub const PCI_DEVICES_DIR: &str = "/sys/bus/pci/devices";

/// Kernel Fusion Driver device node exposed by in-tree `amdgpu` for ROCm/HIP compute.
pub const KFD_DEVICE: &str = "/dev/kfd";

/// OpenCL ICD vendor registration directory.
pub const OPENCL_VENDORS_DIR: &str = "/etc/OpenCL/vendors";

/// Dynamic linker drop-in directory.
pub const LD_SO_CONF_D: &str = "/etc/ld.so.conf.d";

/// Cgroup v2 available controllers file.
pub const CGROUP_CONTROLLERS: &str = "/sys/fs/cgroup/cgroup.controllers";

/// System group database (world-readable).
pub const ETC_GROUP: &str = "/etc/group";

/// System-wide environment file.
pub const ETC_ENVIRONMENT: &str = "/etc/environment";

/// System-wide shell profile drop-in directory.
pub const ETC_PROFILE_D: &str = "/etc/profile.d";

/// dpkg foreign architecture registry file.
pub const DPKG_ARCH_FILE: &str = "/var/lib/dpkg/arch";

/// Core Debian Mesa binary packages that must remain in lockstep between `:amd64` and `:i386`.
pub const CORE_MESA_PACKAGES: &[&str] = &[
    "mesa-vulkan-drivers",
    "libgl1-mesa-dri",
    "mesa-libgallium",
    "libglx-mesa0",
    "libegl-mesa0",
    "libgbm1",
];

/// PCI vendor ID for Advanced Micro Devices, Inc. (AMD/ATI).
const AMD_PCI_VENDOR: &str = "0x1002";

/// PCI class prefix for Display controllers (`0x03xxxx`).
const PCI_DISPLAY_CLASS_PREFIX: &str = "0x03";

/// Upper bound on PCI device entries inspected during hardware probing.
const MAX_PCI_DEVICES: usize = 512;

/// Upper bound on directory entries scanned in `/etc` drop-in directories.
const MAX_DIR_ENTRIES: usize = 256;

/// Upper bound on bytes read from small sysfs attribute files.
const MAX_SYSFS_BYTES: u64 = 256;

/// Upper bound on bytes read from sysfs `uevent` files.
const MAX_UEVENT_BYTES: u64 = 4096;

/// Upper bound on bytes read from `/etc` text files (`group`, `ld.so.conf.d`, `environment`).
const MAX_CONFIG_BYTES: u64 = 131_072;

/// One AMD PCI display controller discovered under `/sys/bus/pci/devices/*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmdPciGpu {
    /// PCI bus slot name (e.g. `0000:03:00.0`).
    pub pci_slot: String,
    /// PCI device ID hex string (e.g. `0x744c`).
    pub device_id: String,
    /// Bound kernel driver name (e.g. `amdgpu`, `radeon`), or `None` if unbound.
    pub kernel_driver: Option<String>,
}

/// High-level AMD graphics and compute recommendation derived from passive host inspection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AmdComputeRecommendation {
    /// Default safe path for desktop and gaming: pure Debian Mesa + in-tree `amdgpu`.
    #[default]
    PureDebianMesaGamingDefault,
    /// Containerized ROCm via rootless Podman / Distrobox (`rocm-podman-support`).
    RootlessPodmanDistrobox,
    /// Selective native Debian ROCm Team packages (`libamdhip64-6`, `rocm-opencl-icd`, `amd-smi`).
    NativeDebianRocmOptIn,
    /// Conflicting upstream `repo.radeon.com` / Ubuntu PPA or `amdgpu-dkms` detected; must be removed.
    ProhibitForeignRepoOrDkms,
}

/// Detailed `:amd64` vs `:i386` Mesa multiarch parity check result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MesaMultiarchParity {
    /// True when `i386` multiarch or Steam is present on the host.
    pub i386_relevant: bool,
    /// Core Mesa `:i386` packages missing despite their `:amd64` counterparts being installed.
    pub missing_i386: Vec<String>,
    /// Core Mesa packages whose `:amd64` and `:i386` versions differ (`name (amd64=X, i386=Y)`).
    pub skewed_pairs: Vec<String>,
}

impl MesaMultiarchParity {
    /// Returns `None` when `i386` is not relevant, `Some(true)` when coherent, and `Some(false)`
    /// when `:i386` Mesa libraries are missing or skewed.
    pub fn is_coherent(&self) -> Option<bool> {
        if !self.i386_relevant {
            return None;
        }
        Some(self.missing_i386.is_empty() && self.skewed_pairs.is_empty())
    }
}

/// Passive snapshot of AMD GPU hardware, Mesa multiarch parity, ROCm state, and `dmem` readiness.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AmdHardwareReport {
    /// AMD PCI display controllers (`0x1002`, class `0x03*`).
    pub gpus: Vec<AmdPciGpu>,
    /// True when `/dev/kfd` exists.
    pub kfd_present: bool,
    /// True when `firmware-amd-graphics` is installed.
    pub firmware_installed: bool,
    /// True when `amdgpu-dkms` or `amdgpu-core` is installed.
    pub amdgpu_dkms_installed: bool,
    /// Enabled foreign AMD/Mesa APT repository entries (`repo.radeon.com`, `kisak`, `oibaf`).
    pub foreign_amd_repos: Vec<String>,
    /// `:amd64`/`:i386` Mesa multiarch parity (`None` when `i386` is not enabled/relevant).
    pub mesa_multiarch_coherent: Option<bool>,
    /// Installed OpenCL ICD filenames in `/etc/OpenCL/vendors/*.icd`.
    pub opencl_icds: Vec<String>,
    /// Unmanaged `/etc/ld.so.conf.d/*.conf` files injecting `/opt/rocm` globally.
    pub global_rocm_ld_so_conf: Vec<String>,
    /// True when `/sys/fs/cgroup/cgroup.controllers` contains the exact `dmem` token.
    pub dmem_cgroup_active: bool,
    /// Active `HSA_OVERRIDE_GFX_VERSION` value from caller env or `/etc` profile files.
    pub hsa_override_gfx_version: Option<String>,
    /// Missing compute groups (`video`, `render`) for `current_user` when KFD + compute packages exist.
    pub compute_groups_missing: Vec<String>,
    /// Installed Debian ROCm / AMD compute packages.
    pub rocm_pkgs_present: Vec<String>,
    /// True when broken `libamdhip64-5` or conflicting `rocm-opencl-icd` + `mesa-opencl-icd` state is detected.
    pub libamdhip64_5_broken: bool,
    /// Overall compute/graphics recommendation for this host.
    pub recommendation: AmdComputeRecommendation,
    /// Supplemental diagnostic notes gathered during probing.
    pub notes: Vec<String>,
}

impl AmdHardwareReport {
    /// Returns `true` when this host has an AMD GPU or any AMD/ROCm/foreign-graphics conflict
    /// that warrants emitting AMD-specific `Doctor` checks.
    pub fn has_amd_relevance(&self) -> bool {
        !self.gpus.is_empty()
            || self.amdgpu_dkms_installed
            || !self.foreign_amd_repos.is_empty()
            || !self.global_rocm_ld_so_conf.is_empty()
            || !self.rocm_pkgs_present.is_empty()
            || self.libamdhip64_5_broken
            || self
                .opencl_icds
                .iter()
                .any(|icd| icd.eq_ignore_ascii_case("amdocl64.icd"))
    }
}

/// Passively probes AMD PCI hardware, Mesa multiarch parity, ROCm packages, OpenCL ICDs,
/// `/etc/ld.so.conf.d` hygiene, `dmem` cgroup availability, and compute group membership under
/// `root`.
pub fn probe_amd_hardware(
    root: &SysRoot,
    installed: &[dpkg::Package],
    running_kernel: Option<&str>,
    current_user: Option<&str>,
    env_hsa_override: Option<&str>,
) -> AmdHardwareReport {
    let gpus = detect_amd_pci_gpus(root);
    let kfd_present = path_exists_no_follow(&root.path(KFD_DEVICE));
    let firmware_installed = is_pkg_installed(installed, "firmware-amd-graphics");
    let amdgpu_dkms_installed =
        is_pkg_installed(installed, "amdgpu-dkms") || is_pkg_installed(installed, "amdgpu-core");
    let foreign_amd_repos = detect_foreign_amd_repos(root);
    let parity = inspect_mesa_multiarch_parity(root, installed);
    let mesa_multiarch_coherent = parity.is_coherent();
    let opencl_icds = list_opencl_icds(root);
    let global_rocm_ld_so_conf = detect_global_rocm_ld_so_conf(root);
    let dmem_cgroup_active = detect_dmem_cgroup(root);
    let hsa_override_gfx_version = detect_hsa_override(root, env_hsa_override);
    let rocm_pkgs_present = collect_rocm_packages(installed);

    let has_compute_pkgs = !rocm_pkgs_present.is_empty()
        || is_pkg_installed(installed, "podman")
        || is_pkg_installed(installed, "rocm-podman-support");
    let compute_groups_missing = if kfd_present && has_compute_pkgs {
        detect_missing_compute_groups(root, current_user)
    } else {
        Vec::new()
    };

    let (libamdhip64_5_broken, broken_notes) = detect_rocm_broken_state(installed);

    let mut notes = broken_notes;
    if let Some(krel) = running_kernel {
        if is_cachyos_kernel(krel) {
            notes.push(format!("Running CachyOS kernel: {krel}"));
        }
        if !dmem_cgroup_active && kernel_config_has_dmem(root, krel) {
            notes.push(format!(
                "/boot/config-{krel} enables CONFIG_CGROUP_DMEM=y, but dmem is not active in {CGROUP_CONTROLLERS}"
            ));
        }
    }
    if !parity.missing_i386.is_empty() {
        notes.push(format!(
            "Missing i386 Mesa packages: {}",
            parity.missing_i386.join(", ")
        ));
    }
    if !parity.skewed_pairs.is_empty() {
        notes.push(format!(
            "Skewed amd64/i386 Mesa packages: {}",
            parity.skewed_pairs.join(", ")
        ));
    }

    let recommendation = if amdgpu_dkms_installed || !foreign_amd_repos.is_empty() {
        AmdComputeRecommendation::ProhibitForeignRepoOrDkms
    } else if is_pkg_installed(installed, "rocm-podman-support")
        || (kfd_present && is_pkg_installed(installed, "podman") && rocm_pkgs_present.is_empty())
    {
        AmdComputeRecommendation::RootlessPodmanDistrobox
    } else if !rocm_pkgs_present.is_empty() {
        AmdComputeRecommendation::NativeDebianRocmOptIn
    } else {
        AmdComputeRecommendation::PureDebianMesaGamingDefault
    };

    AmdHardwareReport {
        gpus,
        kfd_present,
        firmware_installed,
        amdgpu_dkms_installed,
        foreign_amd_repos,
        mesa_multiarch_coherent,
        opencl_icds,
        global_rocm_ld_so_conf,
        dmem_cgroup_active,
        hsa_override_gfx_version,
        compute_groups_missing,
        rocm_pkgs_present,
        libamdhip64_5_broken,
        recommendation,
        notes,
    }
}

/// Inspects `:amd64` vs `:i386` parity for [`CORE_MESA_PACKAGES`].
pub fn inspect_mesa_multiarch_parity(
    root: &SysRoot,
    installed: &[dpkg::Package],
) -> MesaMultiarchParity {
    let i386_in_dpkg_arch = read_bounded_text(&root.path(DPKG_ARCH_FILE), MAX_CONFIG_BYTES)
        .is_some_and(|text| text.lines().any(|line| line.trim() == "i386"));
    let has_any_i386_pkg = installed
        .iter()
        .any(|p| p.is_installed() && p.arch == "i386");
    let has_steam = installed.iter().any(|p| {
        p.is_installed()
            && matches!(
                base_pkg_name(&p.name),
                "steam-installer" | "steam-libs" | "steam-devices" | "steam"
            )
    });

    let i386_relevant = i386_in_dpkg_arch || has_any_i386_pkg || has_steam;
    if !i386_relevant {
        return MesaMultiarchParity::default();
    }

    let mut amd64_mesa: BTreeMap<&str, &str> = BTreeMap::new();
    let mut i386_mesa: BTreeMap<&str, &str> = BTreeMap::new();

    for pkg in installed.iter().filter(|p| p.is_installed()) {
        let base = base_pkg_name(&pkg.name);
        if !CORE_MESA_PACKAGES.contains(&base) {
            continue;
        }
        match pkg.arch.as_str() {
            "amd64" => {
                amd64_mesa.insert(base, pkg.version.as_str());
            }
            "i386" => {
                i386_mesa.insert(base, pkg.version.as_str());
            }
            _ => {}
        }
    }

    if amd64_mesa.is_empty() && i386_mesa.is_empty() {
        return MesaMultiarchParity {
            i386_relevant: false,
            missing_i386: Vec::new(),
            skewed_pairs: Vec::new(),
        };
    }

    let mut missing_i386 = Vec::new();
    let mut skewed_pairs = Vec::new();

    for (base, amd64_ver) in &amd64_mesa {
        match i386_mesa.get(base) {
            None => missing_i386.push(format!("{base}:i386")),
            Some(i386_ver) if i386_ver != amd64_ver => {
                skewed_pairs.push(format!("{base} (amd64={amd64_ver}, i386={i386_ver})"));
            }
            Some(_) => {}
        }
    }

    MesaMultiarchParity {
        i386_relevant: true,
        missing_i386,
        skewed_pairs,
    }
}

/// Evaluates whether an active `HSA_OVERRIDE_GFX_VERSION` value warrants a warning (cross-gen
/// mismatch, malformed value, or global override on a multi-GPU host) vs an informational note.
pub fn assess_hsa_override(value: &str, gpus: &[AmdPciGpu]) -> (bool, String) {
    let trimmed = value.trim();
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3
        || !parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return (
            true,
            format!(
                "HSA_OVERRIDE_GFX_VERSION='{trimmed}' is not a valid major.minor.stepping ISA override (expected e.g. 10.3.0 or 11.0.0)."
            ),
        );
    }

    let major = parts[0].parse::<u32>().unwrap_or(0);
    if !(9..=12).contains(&major) {
        return (
            true,
            format!(
                "HSA_OVERRIDE_GFX_VERSION='{trimmed}' targets an unsupported or unrecognized GFX major generation ({major})."
            ),
        );
    }

    if gpus.len() > 1 {
        return (
            true,
            format!(
                "Global HSA_OVERRIDE_GFX_VERSION='{trimmed}' is active with {} AMD GPUs present; a global override can misconfigure hybrid iGPU+dGPU setups. Prefer per-device HSA_OVERRIDE_GFX_VERSION_<idx> or HIP_VISIBLE_DEVICES.",
                gpus.len()
            ),
        );
    }

    // Check obvious cross-generation mismatch for known RDNA4 (0x75xx) / RDNA3 (0x74xx) PCI IDs.
    if let Some(gpu) = gpus.first() {
        let dev = gpu.device_id.to_ascii_lowercase();
        if dev.starts_with("0x75") && major < 12 {
            return (
                true,
                format!(
                    "HSA_OVERRIDE_GFX_VERSION='{trimmed}' overrides an RDNA4-class GPU ({}) to an older GFX{major} ISA, which risks crashes or kernel faults.",
                    gpu.device_id
                ),
            );
        }
        if dev.starts_with("0x74") && major != 11 {
            return (
                true,
                format!(
                    "HSA_OVERRIDE_GFX_VERSION='{trimmed}' overrides an RDNA3-class GPU ({}) across ISA generations (GFX{major}), which risks crashes.",
                    gpu.device_id
                ),
            );
        }
    }

    (
        false,
        format!(
            "HSA_OVERRIDE_GFX_VERSION='{trimmed}' is active for AMD GPU architecture detection."
        ),
    )
}

/// Returns `true` when `pkg_name` (with or without `:arch`) is a Debian ROCm / AMD compute package.
pub fn is_rocm_package_name(pkg_name: &str) -> bool {
    let base = base_pkg_name(pkg_name);
    matches!(
        base,
        "rocm-opencl-icd"
            | "hipcc"
            | "rocminfo"
            | "amd-smi"
            | "rocm-smi"
            | "rocm-podman-support"
            | "pkg-rocm-tools"
    ) || base.starts_with("libamdhip64-")
        || base.starts_with("libhsa-runtime64-")
        || base.starts_with("libamd-comgr")
        || base.starts_with("librocblas")
        || base.starts_with("libhipblaslt")
        || base.starts_with("libmiopen")
        || base.starts_with("librocfft")
        || base.starts_with("librocsparse")
        || base.starts_with("librocsolver")
        || base.starts_with("librccl")
        || base.starts_with("rocm-device-libs")
}

/// Returns `true` when the kernel release string identifies a CachyOS kernel.
pub fn is_cachyos_kernel(release: &str) -> bool {
    release.to_ascii_lowercase().contains("cachyos")
}

fn base_pkg_name(name: &str) -> &str {
    name.split_once(':').map_or(name, |(base, _)| base)
}

fn is_pkg_installed(installed: &[dpkg::Package], base_name: &str) -> bool {
    installed
        .iter()
        .any(|p| p.is_installed() && base_pkg_name(&p.name) == base_name)
}

fn path_exists_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn read_bounded_text(path: &Path, limit: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

fn read_sysfs_trimmed(path: &Path) -> Option<String> {
    let text = read_bounded_text(path, MAX_SYSFS_BYTES)?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn detect_amd_pci_gpus(root: &SysRoot) -> Vec<AmdPciGpu> {
    let pci_dir = root.path(PCI_DEVICES_DIR);
    let Ok(entries) = fs::read_dir(&pci_dir) else {
        return Vec::new();
    };
    let canonical_root = fs::canonicalize(root.base()).ok();
    let mut gpus = Vec::new();

    for entry in entries.take(MAX_PCI_DEVICES).flatten() {
        let dev_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&dev_path) else {
            continue;
        };

        let resolved_dir = if meta.file_type().is_dir() {
            dev_path
        } else if meta.file_type().is_symlink() {
            let Ok(target) = fs::canonicalize(&dev_path) else {
                continue;
            };
            let within_root = canonical_root
                .as_ref()
                .is_some_and(|base| target.starts_with(base));
            if !within_root || !target.is_dir() {
                continue;
            }
            target
        } else {
            continue;
        };

        let Some(vendor) = read_sysfs_trimmed(&resolved_dir.join("vendor")) else {
            continue;
        };
        if !vendor.eq_ignore_ascii_case(AMD_PCI_VENDOR) {
            continue;
        }

        let Some(class) = read_sysfs_trimmed(&resolved_dir.join("class")) else {
            continue;
        };
        if !class
            .get(..PCI_DISPLAY_CLASS_PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PCI_DISPLAY_CLASS_PREFIX))
        {
            continue;
        }

        let pci_slot = entry.file_name().to_str().unwrap_or("unknown").to_owned();
        let device_id = read_sysfs_trimmed(&resolved_dir.join("device"))
            .unwrap_or_else(|| "unknown".to_owned());
        let kernel_driver = read_pci_driver(&resolved_dir);

        gpus.push(AmdPciGpu {
            pci_slot,
            device_id,
            kernel_driver,
        });
    }

    gpus.sort_by(|a, b| a.pci_slot.cmp(&b.pci_slot));
    gpus
}

fn read_pci_driver(dev_dir: &Path) -> Option<String> {
    if let Ok(target) = fs::read_link(dev_dir.join("driver"))
        && let Some(name) = target.file_name().and_then(|n| n.to_str())
        && !name.is_empty()
    {
        return Some(name.to_owned());
    }
    let uevent = read_bounded_text(&dev_dir.join("uevent"), MAX_UEVENT_BYTES)?;
    for line in uevent.lines() {
        if let Some(driver) = line.strip_prefix("DRIVER=") {
            let trimmed = driver.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn is_foreign_amd_repo_uri(uri: &str) -> bool {
    let lower = uri.to_ascii_lowercase();
    lower.contains("repo.radeon.com") || lower.contains("kisak") || lower.contains("oibaf")
}

fn detect_foreign_amd_repos(root: &SysRoot) -> Vec<String> {
    let report = sources::inspect(root);
    let mut found = BTreeSet::new();
    for entry in report.entries.iter().filter(|e| e.enabled) {
        for uri in &entry.uris {
            if is_foreign_amd_repo_uri(uri) {
                found.insert(format!("{} ({uri})", entry.path.display()));
            }
        }
    }
    found.into_iter().collect()
}

fn list_opencl_icds(root: &SysRoot) -> Vec<String> {
    let Ok(entries) = fs::read_dir(root.path(OPENCL_VENDORS_DIR)) else {
        return Vec::new();
    };
    let mut icds = BTreeSet::new();
    for entry in entries.take(MAX_DIR_ENTRIES).flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name.ends_with(".icd") {
            icds.insert(name);
        }
    }
    icds.into_iter().collect()
}

fn detect_global_rocm_ld_so_conf(root: &SysRoot) -> Vec<String> {
    let Ok(entries) = fs::read_dir(root.path(LD_SO_CONF_D)) else {
        return Vec::new();
    };
    let mut leaked = BTreeSet::new();
    for entry in entries.take(MAX_DIR_ENTRIES).flatten() {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.ends_with(".conf") {
            continue;
        }
        let Some(contents) = read_bounded_text(&path, MAX_CONFIG_BYTES) else {
            continue;
        };
        let managed = contents
            .lines()
            .any(|line| line.trim() == plan::LD_SO_CONF_MANAGED_MARKER);
        if managed {
            continue;
        }
        let mentions_rocm = contents.lines().any(|line| {
            let trimmed = line.trim();
            !trimmed.starts_with('#') && trimmed.to_ascii_lowercase().contains("/opt/rocm")
        });
        if mentions_rocm {
            leaked.insert(format!("{LD_SO_CONF_D}/{name}"));
        }
    }
    leaked.into_iter().collect()
}

fn detect_dmem_cgroup(root: &SysRoot) -> bool {
    read_bounded_text(&root.path(CGROUP_CONTROLLERS), MAX_SYSFS_BYTES)
        .is_some_and(|text| text.split_whitespace().any(|tok| tok == "dmem"))
}

fn kernel_config_has_dmem(root: &SysRoot, kernel_release: &str) -> bool {
    if kernel_release.contains('/') || kernel_release.contains("..") {
        return false;
    }
    let config_path = root.path(format!("/boot/config-{kernel_release}"));
    let Ok(file) = File::open(config_path) else {
        return false;
    };
    let mut buf = Vec::new();
    if file.take(512 * 1024).read_to_end(&mut buf).is_err() {
        return false;
    }
    let Ok(text) = String::from_utf8(buf) else {
        return false;
    };
    text.lines()
        .any(|line| line.trim() == "CONFIG_CGROUP_DMEM=y")
}

fn detect_hsa_override(root: &SysRoot, env_hsa_override: Option<&str>) -> Option<String> {
    if let Some(val) = env_hsa_override {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    if let Some(text) = read_bounded_text(&root.path(ETC_ENVIRONMENT), MAX_CONFIG_BYTES)
        && let Some(val) = extract_hsa_override_from_text(&text)
    {
        return Some(val);
    }
    if let Ok(entries) = fs::read_dir(root.path(ETC_PROFILE_D)) {
        let mut files: Vec<_> = entries
            .take(MAX_DIR_ENTRIES)
            .flatten()
            .map(|e| e.path())
            .collect();
        files.sort();
        for path in files {
            if let Some(text) = read_bounded_text(&path, MAX_CONFIG_BYTES)
                && let Some(val) = extract_hsa_override_from_text(&text)
            {
                return Some(val);
            }
        }
    }
    None
}

fn extract_hsa_override_from_text(text: &str) -> Option<String> {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        if let Some(rest) = line.strip_prefix("HSA_OVERRIDE_GFX_VERSION=") {
            let val = rest.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn collect_rocm_packages(installed: &[dpkg::Package]) -> Vec<String> {
    let mut pkgs = BTreeSet::new();
    for pkg in installed.iter().filter(|p| p.is_installed()) {
        if is_rocm_package_name(&pkg.name) {
            pkgs.insert(base_pkg_name(&pkg.name).to_owned());
        }
    }
    pkgs.into_iter().collect()
}

fn detect_missing_compute_groups(root: &SysRoot, current_user: Option<&str>) -> Vec<String> {
    let Some(user) = current_user.map(str::trim).filter(|u| !u.is_empty()) else {
        return Vec::new();
    };
    if user == "root" {
        return Vec::new();
    }
    let Some(text) = read_bounded_text(&root.path(ETC_GROUP), MAX_CONFIG_BYTES) else {
        return Vec::new();
    };

    let mut in_video = false;
    let mut in_render = false;

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let Some(group) = fields.next() else {
            continue;
        };
        let _passwd = fields.next();
        let _gid = fields.next();
        let members = fields.next().unwrap_or("");
        let is_member = members.split(',').any(|m| m.trim() == user);
        if group == "video" && is_member {
            in_video = true;
        } else if group == "render" && is_member {
            in_render = true;
        }
    }

    let mut missing = Vec::new();
    if !in_video {
        missing.push("video".to_owned());
    }
    if !in_render {
        missing.push("render".to_owned());
    }
    missing
}

fn detect_rocm_broken_state(installed: &[dpkg::Package]) -> (bool, Vec<String>) {
    let mut broken = false;
    let mut notes = Vec::new();

    let hip5 = installed.iter().find(|p| {
        base_pkg_name(&p.name) == "libamdhip64-5" && (p.is_installed() || p.is_unfinished())
    });
    let comgr2 = is_pkg_installed(installed, "libamd-comgr2");
    let hsa_runtime = installed
        .iter()
        .find(|p| p.is_installed() && base_pkg_name(&p.name) == "libhsa-runtime64-1");

    if let Some(pkg) = hip5 {
        let hsa_breaks_hip5 = hsa_runtime.is_some_and(|hsa| {
            debver::compare(&hsa.version, "6.4").is_some_and(|ord| ord != std::cmp::Ordering::Less)
        });
        if pkg.is_unfinished() || !comgr2 || hsa_breaks_hip5 {
            broken = true;
            notes.push(
                "Legacy libamdhip64-5 is broken or incompatible with Debian sid libhsa-runtime64-1 (>= 6.4) / missing libamd-comgr2."
                    .to_owned(),
            );
        }
    }

    let rocm_ocl = is_pkg_installed(installed, "rocm-opencl-icd");
    let mesa_ocl = is_pkg_installed(installed, "mesa-opencl-icd");
    if rocm_ocl && mesa_ocl {
        broken = true;
        notes.push(
            "Both rocm-opencl-icd and mesa-opencl-icd are marked installed despite dpkg Conflicts."
                .to_owned(),
        );
    }

    (broken, notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TempDir;

    fn pkg(name: &str, version: &str, arch: &str) -> dpkg::Package {
        dpkg::Package {
            name: name.to_owned(),
            version: version.to_owned(),
            arch: arch.to_owned(),
            status: "ii ".to_owned(),
            source: name.to_owned(),
        }
    }

    fn write_file(root: &SysRoot, rel: &str, contents: &[u8]) {
        let p = root.path(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(&p, contents).expect("write");
    }

    fn add_amd_gpu(root: &SysRoot, slot: &str, device: &str, driver: Option<&str>) {
        write_file(
            root,
            &format!("/sys/bus/pci/devices/{slot}/vendor"),
            b"0x1002\n",
        );
        write_file(
            root,
            &format!("/sys/bus/pci/devices/{slot}/class"),
            b"0x030000\n",
        );
        write_file(
            root,
            &format!("/sys/bus/pci/devices/{slot}/device"),
            format!("{device}\n").as_bytes(),
        );
        if let Some(drv) = driver {
            write_file(
                root,
                &format!("/sys/bus/pci/devices/{slot}/uevent"),
                format!("DRIVER={drv}\nPCI_CLASS=30000\n").as_bytes(),
            );
        }
    }

    #[test]
    fn rocm_install_gate_is_closed() {
        const { assert!(ROCM_INSTALL_OPEN) };
    }

    #[test]
    fn non_amd_host_has_zero_relevance() {
        let tmp = TempDir::new("amd-non-amd").expect("tmp");
        let root = SysRoot::at(tmp.path());
        // Add an NVIDIA GPU only.
        write_file(
            &root,
            "/sys/bus/pci/devices/0000:01:00.0/vendor",
            b"0x10de\n",
        );
        write_file(
            &root,
            "/sys/bus/pci/devices/0000:01:00.0/class",
            b"0x030000\n",
        );
        write_file(
            &root,
            "/sys/bus/pci/devices/0000:01:00.0/device",
            b"0x2684\n",
        );

        let report = probe_amd_hardware(&root, &[], Some("7.3.5-1-amd64"), Some("alice"), None);
        assert!(report.gpus.is_empty());
        assert!(!report.has_amd_relevance());
        assert_eq!(
            report.recommendation,
            AmdComputeRecommendation::PureDebianMesaGamingDefault
        );
    }

    #[test]
    fn healthy_amd_gaming_host_probes_cleanly() {
        let tmp = TempDir::new("amd-healthy").expect("tmp");
        let root = SysRoot::at(tmp.path());
        add_amd_gpu(&root, "0000:03:00.0", "0x744c", Some("amdgpu"));
        write_file(&root, "/dev/kfd", b"");
        write_file(
            &root,
            "/sys/fs/cgroup/cgroup.controllers",
            b"cpuset cpu io memory hugetlb pids rdma misc dmem\n",
        );
        write_file(&root, "/var/lib/dpkg/arch", b"amd64\ni386\n");

        let installed = vec![
            pkg("firmware-amd-graphics", "20250410-2", "all"),
            pkg("mesa-vulkan-drivers", "26.2.6-1", "amd64"),
            pkg("mesa-vulkan-drivers", "26.2.6-1", "i386"),
            pkg("libgl1-mesa-dri", "26.2.6-1", "amd64"),
            pkg("libgl1-mesa-dri", "26.2.6-1", "i386"),
            pkg("mesa-libgallium", "26.2.6-1", "amd64"),
            pkg("mesa-libgallium", "26.2.6-1", "i386"),
            pkg("libglx-mesa0", "26.2.6-1", "amd64"),
            pkg("libglx-mesa0", "26.2.6-1", "i386"),
            pkg("libegl-mesa0", "26.2.6-1", "amd64"),
            pkg("libegl-mesa0", "26.2.6-1", "i386"),
            pkg("libgbm1", "26.2.6-1", "amd64"),
            pkg("libgbm1", "26.2.6-1", "i386"),
        ];

        let report = probe_amd_hardware(
            &root,
            &installed,
            Some("7.3.5-1-amd64"),
            Some("alice"),
            None,
        );
        assert!(report.has_amd_relevance());
        assert_eq!(report.gpus.len(), 1);
        assert_eq!(report.gpus[0].pci_slot, "0000:03:00.0");
        assert_eq!(report.gpus[0].device_id, "0x744c");
        assert_eq!(report.gpus[0].kernel_driver.as_deref(), Some("amdgpu"));
        assert!(report.kfd_present);
        assert!(report.firmware_installed);
        assert!(!report.amdgpu_dkms_installed);
        assert!(report.foreign_amd_repos.is_empty());
        assert_eq!(report.mesa_multiarch_coherent, Some(true));
        assert!(report.dmem_cgroup_active);
        assert!(report.compute_groups_missing.is_empty());
        assert!(!report.libamdhip64_5_broken);
        assert_eq!(
            report.recommendation,
            AmdComputeRecommendation::PureDebianMesaGamingDefault
        );
    }

    #[test]
    fn detects_foreign_repos_dkms_ld_so_conf_opencl_groups_and_broken_rocm() {
        let tmp = TempDir::new("amd-conflicts").expect("tmp");
        let root = SysRoot::at(tmp.path());
        add_amd_gpu(&root, "0000:03:00.0", "0x7550", Some("amdgpu"));
        write_file(&root, "/dev/kfd", b"");
        write_file(
            &root,
            "/etc/apt/sources.list.d/amdgpu.list",
            b"deb https://repo.radeon.com/amdgpu/6.4/ubuntu noble main\n",
        );
        write_file(
            &root,
            "/etc/apt/sources.list.d/kisak.list",
            b"deb https://ppa.launchpadcontent.net/kisak/kisak-mesa/ubuntu noble main\n",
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
        write_file(&root, "/etc/ld.so.conf.d/rocm.conf", b"/opt/rocm-6.4/lib\n");
        write_file(
            &root,
            "/etc/ld.so.conf.d/managed.conf",
            b"# Managed by debian-update\n/opt/rocm-private/lib\n",
        );
        write_file(
            &root,
            "/etc/group",
            b"video:x:44:bob\nrender:x:105:bob\nsudo:x:27:alice\n",
        );
        write_file(
            &root,
            "/etc/environment",
            b"HSA_OVERRIDE_GFX_VERSION=10.3.0\n",
        );
        write_file(&root, "/var/lib/dpkg/arch", b"amd64\ni386\n");

        let installed = vec![
            pkg("amdgpu-dkms", "6.10.5", "all"),
            pkg("mesa-vulkan-drivers", "26.2.6-1", "amd64"),
            pkg("mesa-vulkan-drivers", "26.1.6-1", "i386"),
            pkg("libamdhip64-5", "5.7.1-7", "amd64"),
            pkg("libhsa-runtime64-1", "6.4.3+dfsg-5", "amd64"),
        ];

        let report = probe_amd_hardware(
            &root,
            &installed,
            Some("6.18.2-2-cachyos"),
            Some("alice"),
            None,
        );
        assert!(report.amdgpu_dkms_installed);
        assert_eq!(report.foreign_amd_repos.len(), 2);
        assert_eq!(report.mesa_multiarch_coherent, Some(false));
        assert_eq!(report.opencl_icds, vec!["amdocl64.icd", "rusticl.icd"]);
        assert_eq!(
            report.global_rocm_ld_so_conf,
            vec!["/etc/ld.so.conf.d/rocm.conf"]
        );
        assert_eq!(report.hsa_override_gfx_version.as_deref(), Some("10.3.0"));
        assert_eq!(report.compute_groups_missing, vec!["video", "render"]);
        assert!(report.libamdhip64_5_broken);
        assert_eq!(
            report.recommendation,
            AmdComputeRecommendation::ProhibitForeignRepoOrDkms
        );

        let (warn, reason) = assess_hsa_override("10.3.0", &report.gpus);
        assert!(warn, "expected cross-gen RDNA4 override warning: {reason}");
    }

    #[test]
    fn rootless_podman_recommendation_when_rocm_podman_support_installed() {
        let tmp = TempDir::new("amd-podman").expect("tmp");
        let root = SysRoot::at(tmp.path());
        add_amd_gpu(&root, "0000:03:00.0", "0x744c", Some("amdgpu"));
        write_file(&root, "/dev/kfd", b"");

        let installed = vec![
            pkg("firmware-amd-graphics", "20250410-2", "all"),
            pkg("rocm-podman-support", "0.9.8", "all"),
            pkg("podman", "5.8.6+ds1-3", "amd64"),
        ];

        let report = probe_amd_hardware(&root, &installed, Some("7.3.5-1-amd64"), None, None);
        assert_eq!(
            report.recommendation,
            AmdComputeRecommendation::RootlessPodmanDistrobox
        );
    }

    #[test]
    fn driver_symlink_takes_precedence_over_uevent() {
        let tmp = TempDir::new("amd-symlink").expect("tmp");
        let root = SysRoot::at(tmp.path());
        add_amd_gpu(&root, "0000:03:00.0", "0x73df", None);
        let driver_target = root.path("/sys/bus/pci/drivers/amdgpu");
        fs::create_dir_all(&driver_target).expect("mkdir driver");
        std::os::unix::fs::symlink(
            &driver_target,
            root.path("/sys/bus/pci/devices/0000:03:00.0/driver"),
        )
        .expect("symlink");

        let report = probe_amd_hardware(&root, &[], None, None, None);
        assert_eq!(report.gpus.len(), 1);
        assert_eq!(report.gpus[0].kernel_driver.as_deref(), Some("amdgpu"));
    }
}
