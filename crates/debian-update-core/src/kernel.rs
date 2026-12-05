//! Running and installed kernels on Debian (D19), plus procfs boot-time helpers.
//!
//! Reads `/proc/sys/kernel/osrelease`, `/boot/vmlinuz-*`, `/lib/modules` (and `/usr/lib/modules`)
//! through [`SysRoot`]. Flavor matching ensures a CachyOS or `-rt` kernel is only compared against
//! kernels of the same flavor, and `-rc<N>` segments become `~rc<N>` so [`crate::debver`] orders
//! release candidates before final releases (Slacky `reboot_rules.md`).

use crate::debver::{self, DebVersion};
use crate::sysroot::SysRoot;
use std::cmp::Ordering;
use std::fs;

/// Where the running kernel's release is read.
pub const OSRELEASE: &str = "/proc/sys/kernel/osrelease";
/// Where Debian places installed kernel images (`vmlinuz-<release>`).
pub const BOOT_DIR: &str = "/boot";
/// Primary module tree.
pub const MODULES_DIR: &str = "/lib/modules";
/// Merged-`/usr` module tree.
pub const USR_MODULES_DIR: &str = "/usr/lib/modules";

/// `USER_HZ`, the unit of `starttime` in `/proc/<pid>/stat` (fixed at 100 by the Linux kernel
/// ABI on x86_64, aarch64, ppc64le, s390x, riscv64).
const USER_HZ: u64 = 100;

/// A parsed Linux kernel release string (`uname -r`) split into a Debian-comparable version and a
/// flavor suffix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelRelease {
    /// The full release string (e.g. `6.17.8+deb14-amd64` or `6.18.2-2-cachyos-norse`).
    pub release: String,
    /// Leading version segments with `-rc<digits>` normalised to `~rc<digits>` for [`debver`].
    pub version: String,
    /// Remaining `-`-joined flavor segments (e.g. `amd64`, `rt-amd64`, `cachyos-norse`), or `""`.
    pub flavor: String,
}

fn is_rc_segment(seg: &str) -> bool {
    seg.strip_prefix("rc")
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

impl KernelRelease {
    /// Parses a kernel release string. Returns `None` for empty, whitespace-containing,
    /// path-like, or non-release strings.
    pub fn parse(s: &str) -> Option<KernelRelease> {
        let release = s.trim();
        if release.is_empty()
            || release.contains(char::is_whitespace)
            || release.contains('/')
            || release.contains("..")
            || !release.starts_with(|c: char| c.is_ascii_digit())
            || !release.contains('-')
        {
            return None;
        }
        let segments: Vec<&str> = release.split('-').collect();
        if segments.iter().any(|seg| seg.is_empty()) {
            return None;
        }
        let mut version = String::from(segments[0]);
        let mut split_at = 1;
        for &seg in &segments[1..] {
            if seg.starts_with(|c: char| c.is_ascii_digit()) {
                version.push('-');
                version.push_str(seg);
                split_at += 1;
            } else if is_rc_segment(seg) {
                version.push('~');
                version.push_str(seg);
                split_at += 1;
            } else {
                break;
            }
        }
        DebVersion::parse(&version)?;
        let flavor = segments[split_at..].join("-");
        Some(KernelRelease {
            release: release.to_owned(),
            version,
            flavor,
        })
    }

    /// Compares two kernel releases by their normalised [`version`](Self::version) using dpkg's
    /// version ordering.
    pub fn compare(&self, other: &KernelRelease) -> Ordering {
        debver::compare(&self.version, &other.version)
            .unwrap_or_else(|| self.release.cmp(&other.release))
    }
}

/// The running kernel from `/proc/sys/kernel/osrelease`, or `None` when unreadable or unparseable.
pub fn running(root: &SysRoot) -> Option<KernelRelease> {
    let text = fs::read_to_string(root.path(OSRELEASE)).ok()?;
    KernelRelease::parse(&text)
}

/// All kernels installed in `/boot` (`vmlinuz-<release>` regular files/symlinks), sorted oldest
/// first. Returns `None` if `/boot` cannot be read, or `Some(vec![])` if `/boot` is readable and
/// contains no kernels.
pub fn installed(root: &SysRoot) -> Option<Vec<KernelRelease>> {
    let dir = fs::read_dir(root.path(BOOT_DIR)).ok()?;
    let mut kernels: Vec<KernelRelease> = dir
        .filter_map(Result::ok)
        .filter(|e| e.path().is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|name| name.strip_prefix("vmlinuz-").and_then(KernelRelease::parse))
        .collect();
    kernels.sort_by(KernelRelease::compare);
    Some(kernels)
}

/// The newest kernel in `kernels` whose [`flavor`](KernelRelease::flavor) matches `running`.
pub fn newest_like<'a>(
    kernels: &'a [KernelRelease],
    running: &KernelRelease,
) -> Option<&'a KernelRelease> {
    kernels
        .iter()
        .filter(|k| k.flavor == running.flavor)
        .max_by(|a, b| a.compare(b))
}

/// Checks whether the module directory for `release` exists under `/lib/modules` or
/// `/usr/lib/modules`. Returns `None` only when neither parent directory can be read.
pub fn modules_exist(root: &SysRoot, release: &KernelRelease) -> Option<bool> {
    let lib_mods = root.path(MODULES_DIR);
    let usr_mods = root.path(USR_MODULES_DIR);
    if lib_mods.join(&release.release).is_dir() || usr_mods.join(&release.release).is_dir() {
        return Some(true);
    }
    if fs::read_dir(&lib_mods).is_ok() || fs::read_dir(&usr_mods).is_ok() {
        Some(false)
    } else {
        None
    }
}

/// The boot id (`/proc/sys/kernel/random/boot_id`), empty when unreadable.
pub fn boot_id(root: &SysRoot) -> String {
    fs::read_to_string(root.path("/proc/sys/kernel/random/boot_id"))
        .map(|s| s.trim().to_owned())
        .ok()
        .filter(|s| !s.is_empty() && !s.contains(char::is_whitespace))
        .unwrap_or_default()
}

/// The boot time (`btime` in `/proc/stat`), seconds since the epoch.
pub fn boot_time(root: &SysRoot) -> Option<u64> {
    let text = fs::read_to_string(root.path("/proc/stat")).ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix("btime "))
        .and_then(|v| v.trim().parse().ok())
        .filter(|&t| t > 0)
}

/// When PID 1 started, seconds since the epoch: `btime` plus field 22 (`starttime`) of
/// `/proc/1/stat`.
pub fn init_start_time(root: &SysRoot, btime: u64) -> Option<u64> {
    let text = fs::read_to_string(root.path("/proc/1/stat")).ok()?;
    let (_, rest) = text.rsplit_once(')')?;
    let ticks: u64 = rest.split_whitespace().nth(19)?.parse().ok()?;
    Some(btime.saturating_add(ticks / USER_HZ))
}

/// The moment the running system came up: the later of `btime` and the start of PID 1.
pub fn boot_reference(root: &SysRoot) -> Option<u64> {
    let bt = boot_time(root)?;
    Some(init_start_time(root, bt).map_or(bt, |s| s.max(bt)))
}

/// Retention rules controlling how many installed kernels are kept on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Number of newest standard CachyOS kernels to keep when CachyOS is installed.
    pub keep_cachyos: usize,
    /// Number of newest CachyOS EAC kernels to keep when an EAC kernel is installed.
    pub keep_cachyos_eac: usize,
    /// Number of Debian fallback kernels to keep when CachyOS kernels are present.
    pub keep_debian_with_cachyos: usize,
    /// Number of Debian kernels to keep when no CachyOS kernels are installed.
    pub keep_debian_standalone: usize,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            keep_cachyos: 2,
            keep_cachyos_eac: 1,
            keep_debian_with_cachyos: 1,
            keep_debian_standalone: 2,
        }
    }
}

/// Reason a kernel is retained by [`plan_retention`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepReason {
    /// Currently booted kernel (`uname -r`) — unconditionally protected.
    Running,
    /// One of the newest standard CachyOS kernels.
    NewestCachyos,
    /// Newest CachyOS EAC Linux v2 kernel.
    NewestCachyosEac,
    /// Single Debian fallback lifeline kept alongside CachyOS kernels.
    DebianFallback,
    /// One of the newest Debian kernels on a Debian-only host.
    NewestDebian,
}

/// One retained kernel paired with its retention reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetainedKernel {
    /// The installed kernel release.
    pub kernel: KernelRelease,
    /// Why this kernel is kept.
    pub reason: KeepReason,
}

/// Deterministic kernel retention decision: which kernels to keep and which can be safely pruned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionPlan {
    /// True when at least one CachyOS kernel is installed (enables 2 CachyOS + 1 Debian fallback).
    pub cachyos_active: bool,
    /// Kernels retained on disk (sorted newest first).
    pub keep: Vec<RetainedKernel>,
    /// Older kernels eligible for clean removal (sorted oldest first; never includes `running`).
    pub prune: Vec<KernelRelease>,
}

/// Returns `true` if `k` is a CachyOS EAC Linux v2 kernel.
pub fn is_cachyos_eac(k: &KernelRelease) -> bool {
    let lower = k.release.to_ascii_lowercase();
    lower.contains("cachyos-eac")
}

/// Returns `true` if `k` is any CachyOS kernel (including EAC).
pub fn is_cachyos(k: &KernelRelease) -> bool {
    let lower = k.release.to_ascii_lowercase();
    lower.contains("cachyos")
}

/// Computes a safe kernel retention plan using [`RetentionPolicy::default`] or a custom policy.
///
/// Guarantees:
/// - The `running` kernel is **never** placed in [`RetentionPlan::prune`].
/// - When CachyOS kernels are present, keeps the newest `keep_cachyos` (default 2) standard
///   CachyOS kernels, newest `keep_cachyos_eac` (default 1) EAC kernel if installed, and only
///   `keep_debian_with_cachyos` (default 1) Debian fallback kernel.
/// - When only Debian kernels are installed, keeps the newest `keep_debian_standalone` (default 2)
///   Debian kernels plus the running kernel.
pub fn plan_retention(
    installed: &[KernelRelease],
    running: Option<&KernelRelease>,
    policy: RetentionPolicy,
) -> RetentionPlan {
    let mut sorted = installed.to_vec();
    sorted.sort_by(|a, b| b.compare(a)); // newest first

    let cachyos_active = sorted.iter().any(is_cachyos);
    let running_rel = running.map(|r| r.release.as_str());

    let mut keep_reasons: std::collections::BTreeMap<String, KeepReason> =
        std::collections::BTreeMap::new();

    // 1. Unconditionally protect the running kernel.
    if let Some(rel) = running_rel
        && sorted.iter().any(|k| k.release == rel)
    {
        keep_reasons.insert(rel.to_owned(), KeepReason::Running);
    }

    if cachyos_active {
        // 2. Keep newest N standard (non-EAC) CachyOS kernels.
        let mut kept_cachyos = sorted
            .iter()
            .filter(|k| is_cachyos(k) && !is_cachyos_eac(k) && keep_reasons.contains_key(&k.release))
            .count();
        for k in sorted
            .iter()
            .filter(|k| is_cachyos(k) && !is_cachyos_eac(k))
        {
            if kept_cachyos >= policy.keep_cachyos {
                break;
            }
            if !keep_reasons.contains_key(&k.release) {
                keep_reasons.insert(k.release.clone(), KeepReason::NewestCachyos);
                kept_cachyos += 1;
            }
        }

        // 3. Keep newest N CachyOS EAC kernels (if any EAC kernel is installed).
        let mut kept_eac = sorted
            .iter()
            .filter(|k| is_cachyos_eac(k) && keep_reasons.contains_key(&k.release))
            .count();
        for k in sorted.iter().filter(|k| is_cachyos_eac(k)) {
            if kept_eac >= policy.keep_cachyos_eac {
                break;
            }
            if !keep_reasons.contains_key(&k.release) {
                keep_reasons.insert(k.release.clone(), KeepReason::NewestCachyosEac);
                kept_eac += 1;
            }
        }

        // 4. Keep only 1 Debian fallback kernel (if the running kernel is already Debian, it
        // satisfies the fallback slot so older Debian kernels are pruned cleanly).
        let mut kept_debian = sorted
            .iter()
            .filter(|k| !is_cachyos(k) && keep_reasons.contains_key(&k.release))
            .count();
        for k in sorted.iter().filter(|k| !is_cachyos(k)) {
            if kept_debian >= policy.keep_debian_with_cachyos {
                break;
            }
            if !keep_reasons.contains_key(&k.release) {
                keep_reasons.insert(k.release.clone(), KeepReason::DebianFallback);
                kept_debian += 1;
            }
        }
    } else {
        // Debian-only host: keep newest N Debian kernels plus running.
        let mut kept_debian = sorted
            .iter()
            .filter(|k| keep_reasons.contains_key(&k.release))
            .count();
        for k in &sorted {
            if kept_debian >= policy.keep_debian_standalone {
                break;
            }
            if !keep_reasons.contains_key(&k.release) {
                keep_reasons.insert(k.release.clone(), KeepReason::NewestDebian);
                kept_debian += 1;
            }
        }
    }

    let mut keep = Vec::new();
    let mut prune = Vec::new();
    for k in sorted {
        if let Some(&reason) = keep_reasons.get(&k.release) {
            keep.push(RetainedKernel { kernel: k, reason });
        } else {
            prune.push(k);
        }
    }
    // Sort prune oldest first so removal order is deterministic.
    prune.sort_by(KernelRelease::compare);

    RetentionPlan {
        cachyos_active,
        keep,
        prune,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::Fixture;
    use crate::testkit::TempDir;
    use crate::testkit::fixtures::SID_CONTAINER;

    #[test]
    fn parses_debian_cachyos_and_zen_releases() {
        let deb = KernelRelease::parse("6.12.48+deb13-amd64").expect("deb");
        assert_eq!(deb.version, "6.12.48+deb13");
        assert_eq!(deb.flavor, "amd64");

        let rt = KernelRelease::parse("6.12.48+deb13-rt-amd64").expect("rt");
        assert_eq!(rt.version, "6.12.48+deb13");
        assert_eq!(rt.flavor, "rt-amd64");

        let cachy = KernelRelease::parse("6.18.2-2-cachyos-norse").expect("cachy");
        assert_eq!(cachy.version, "6.18.2-2");
        assert_eq!(cachy.flavor, "cachyos-norse");

        let rc = KernelRelease::parse("6.19.0-rc4-1-cachyos-norse").expect("rc");
        assert_eq!(rc.version, "6.19.0~rc4-1");
        assert_eq!(rc.flavor, "cachyos-norse");

        let plain = KernelRelease::parse("6.18.2-2").expect("plain");
        assert_eq!(plain.version, "6.18.2-2");
        assert_eq!(plain.flavor, "");

        let uname = Fixture::load(SID_CONTAINER, "uname_r")
            .expect("uname_r")
            .stdout_text();
        let zen = KernelRelease::parse(&uname).expect("zen");
        assert_eq!(zen.release, "7.3.5-zen1-1-zen");
        assert_eq!(zen.version, "7.3.5");
        assert_eq!(zen.flavor, "zen1-1-zen");
    }

    #[test]
    fn rejects_invalid_releases() {
        for bad in [
            "",
            "   ",
            "6.17.8",
            "amd64-6.17.8",
            "-1-amd64",
            "6.17.8-",
            "6.17.8--amd64",
            "6.17.8/../amd64",
            "6.17.8/amd64",
            "6.17.8 amd64",
        ] {
            assert_eq!(KernelRelease::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn compares_versions_and_respects_flavors() {
        let deb_old = KernelRelease::parse("6.17.7+deb14-amd64").expect("old");
        let deb_new = KernelRelease::parse("6.17.8+deb14-amd64").expect("new");
        assert_eq!(deb_new.compare(&deb_old), Ordering::Greater);

        let cachy_1 = KernelRelease::parse("6.18.2-1-cachyos-norse").expect("c1");
        let cachy_2 = KernelRelease::parse("6.18.2-2-cachyos-norse").expect("c2");
        assert_eq!(cachy_2.compare(&cachy_1), Ordering::Greater);

        let rc = KernelRelease::parse("6.19.0-rc4-1-cachyos-norse").expect("rc");
        let final_rel = KernelRelease::parse("6.19.0-1-cachyos-norse").expect("final");
        assert_eq!(rc.compare(&final_rel), Ordering::Less);

        // newest_like filters strictly by flavor.
        let list = [deb_old.clone(), deb_new.clone(), cachy_2.clone()];
        assert_eq!(newest_like(&list, &cachy_1), Some(&cachy_2));
        assert_eq!(newest_like(&[deb_new], &cachy_1), None);
    }

    #[test]
    fn installed_reads_vmlinuz_and_sorts_oldest_first() {
        let tmp = TempDir::new("boot").expect("tmp");
        let root = SysRoot::at(tmp.path());
        assert_eq!(installed(&root), None);

        let boot = tmp.path().join("boot");
        fs::create_dir_all(&boot).expect("mkdir");
        assert_eq!(installed(&root), Some(vec![]));

        fs::write(boot.join("vmlinuz-6.17.8+deb14-amd64"), b"").expect("w");
        fs::write(boot.join("vmlinuz-6.17.7+deb14-amd64"), b"").expect("w");
        fs::write(boot.join("initrd.img-6.17.8+deb14-amd64"), b"").expect("w");
        fs::create_dir(boot.join("vmlinuz-6.19.0-1-amd64")).expect("dir not file");

        let got: Vec<String> = installed(&root)
            .expect("installed")
            .into_iter()
            .map(|k| k.release)
            .collect();
        assert_eq!(got, ["6.17.7+deb14-amd64", "6.17.8+deb14-amd64"]);
    }

    #[test]
    fn modules_exist_checks_both_module_roots() {
        let tmp = TempDir::new("mods").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let rel = KernelRelease::parse("6.17.7+deb14-amd64").expect("rel");
        assert_eq!(modules_exist(&root, &rel), None);

        fs::create_dir_all(tmp.path().join("lib/modules")).expect("mkdir");
        assert_eq!(modules_exist(&root, &rel), Some(false));

        fs::create_dir_all(tmp.path().join("usr/lib/modules/6.17.7+deb14-amd64")).expect("mkdir");
        assert_eq!(modules_exist(&root, &rel), Some(true));
    }

    #[test]
    fn procfs_boot_helpers_handle_missing_and_valid_files() {
        let tmp = TempDir::new("proc-boot").expect("tmp");
        let root = SysRoot::at(tmp.path());
        assert_eq!(boot_id(&root), "");
        assert_eq!(boot_time(&root), None);
        assert_eq!(boot_reference(&root), None);

        fs::create_dir_all(tmp.path().join("proc/sys/kernel/random")).expect("mkdir");
        fs::create_dir_all(tmp.path().join("proc/1")).expect("mkdir");
        fs::write(
            tmp.path().join("proc/sys/kernel/random/boot_id"),
            "01234567-89ab-cdef-0123-456789abcdef\n",
        )
        .expect("w");
        fs::write(tmp.path().join("proc/stat"), "cpu 0 0\nbtime 1700000000\n").expect("w");
        fs::write(
            tmp.path().join("proc/1/stat"),
            "1 (systemd) S 0 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 350 0 0\n",
        )
        .expect("w");
        assert_eq!(boot_id(&root), "01234567-89ab-cdef-0123-456789abcdef");
        assert_eq!(boot_time(&root), Some(1_700_000_000));
        assert_eq!(boot_reference(&root), Some(1_700_000_003));
    }

    #[test]
    fn retention_keeps_two_cachyos_and_one_debian_fallback() {
        let kernels: Vec<KernelRelease> = [
            "7.2.15+deb14-amd64",
            "7.3.3+deb14-amd64",
            "6.18.1-1-cachyos",
            "6.18.2-1-cachyos",
            "6.18.3-1-cachyos",
        ]
        .into_iter()
        .map(|s| KernelRelease::parse(s).expect("parse"))
        .collect();
        let running = KernelRelease::parse("6.18.3-1-cachyos").expect("running");

        let plan = plan_retention(&kernels, Some(&running), RetentionPolicy::default());
        assert!(plan.cachyos_active);
        let kept: Vec<&str> = plan
            .keep
            .iter()
            .map(|r| r.kernel.release.as_str())
            .collect();
        let pruned: Vec<&str> = plan.prune.iter().map(|k| k.release.as_str()).collect();
        assert!(kept.contains(&"6.18.3-1-cachyos"));
        assert!(kept.contains(&"6.18.2-1-cachyos"));
        assert!(kept.contains(&"7.3.3+deb14-amd64"));
        assert_eq!(kept.len(), 3);
        assert_eq!(pruned, vec!["6.18.1-1-cachyos", "7.2.15+deb14-amd64"]);
    }

    #[test]
    fn retention_keeps_eac_kernel_and_never_prunes_running_debian() {
        let kernels: Vec<KernelRelease> = [
            "7.2.15+deb14-amd64",
            "7.3.3+deb14-amd64",
            "6.18.0-1-cachyos-eac",
            "6.18.0-2-cachyos-eac",
            "6.18.2-1-cachyos",
            "6.18.3-1-cachyos",
            "6.18.4-1-cachyos",
        ]
        .into_iter()
        .map(|s| KernelRelease::parse(s).expect("parse"))
        .collect();
        // Even if booted into the older Debian kernel, it must never be pruned and occupies the 1 Debian slot.
        let running = KernelRelease::parse("7.2.15+deb14-amd64").expect("running");

        let plan = plan_retention(&kernels, Some(&running), RetentionPolicy::default());
        let kept: Vec<&str> = plan
            .keep
            .iter()
            .map(|r| r.kernel.release.as_str())
            .collect();
        let pruned: Vec<&str> = plan.prune.iter().map(|k| k.release.as_str()).collect();
        assert!(kept.contains(&"7.2.15+deb14-amd64"));
        assert!(kept.contains(&"6.18.4-1-cachyos"));
        assert!(kept.contains(&"6.18.3-1-cachyos"));
        assert!(kept.contains(&"6.18.0-2-cachyos-eac"));
        assert!(!pruned.contains(&"7.2.15+deb14-amd64"));
        assert!(pruned.contains(&"7.3.3+deb14-amd64"));
        assert!(pruned.contains(&"6.18.2-1-cachyos"));
        assert!(pruned.contains(&"6.18.0-1-cachyos-eac"));
    }

    #[test]
    fn retention_on_debian_only_keeps_two_newest() {
        let kernels: Vec<KernelRelease> = [
            "7.1.1+deb14-amd64",
            "7.2.15+deb14-amd64",
            "7.3.3+deb14-amd64",
        ]
        .into_iter()
        .map(|s| KernelRelease::parse(s).expect("parse"))
        .collect();
        let running = KernelRelease::parse("7.3.3+deb14-amd64").expect("running");

        let plan = plan_retention(&kernels, Some(&running), RetentionPolicy::default());
        assert!(!plan.cachyos_active);
        let pruned: Vec<&str> = plan.prune.iter().map(|k| k.release.as_str()).collect();
        assert_eq!(pruned, vec!["7.1.1+deb14-amd64"]);
    }
}
