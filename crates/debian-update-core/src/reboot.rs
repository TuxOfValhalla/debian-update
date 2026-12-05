//! Reboot and session-restart assessment after updates (D19, Slacky `reboot_rules.md`).
//!
//! Combines independent signals:
//! * Kernel images in `/boot` (`vmlinuz-*`) vs `/proc/sys/kernel/osrelease` (same flavor only), plus
//!   vanished modules of the running kernel (Slacky rule a2).
//! * `needrestart -b` kernel (`KSTA`) and microcode (`UCSTA`) status when available.
//! * Loaded NVIDIA module (`/sys/module/nvidia/version`) vs `modinfo -F version nvidia` on disk and
//!   upgraded NVIDIA driver packages.
//! * Debian's `/run/reboot-required` (and `/run/reboot-required.pkgs`).
//! * Upgraded core system packages (`CORE_PACKAGES`, exact package names) vs desktop session
//!   packages (`SESSION_PACKAGES`, recommending logout instead of a full reboot).

use crate::check;
use crate::kernel;
use crate::needrestart::{self, KernelStatus, UcodeStatus};
use crate::progress::RestartWhy;
use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::SysRoot;
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::time::Duration;

/// `modinfo` on Debian (`kmod`).
pub const MODINFO: &str = "/usr/sbin/modinfo";

/// Core system packages (exact binary package names, never substring matches such as `libsystemd0`)
/// whose upgrade requires a reboot.
pub const CORE_PACKAGES: &[&str] = &[
    "libc6",
    "systemd",
    "systemd-sysv",
    "dbus",
    "dbus-broker",
    "dbus-daemon",
    "initramfs-tools",
    "linux-base",
    "firmware-linux",
    "firmware-linux-nonfree",
    "firmware-amd-graphics",
    "firmware-intel-graphics",
    "firmware-misc-nonfree",
    "intel-microcode",
    "amd64-microcode",
    "mesa-vulkan-drivers",
    "libgl1-mesa-dri",
    "libegl-mesa0",
    "libgbm1",
];

/// Desktop session packages whose upgrade recommends logging out rather than rebooting (never
/// `wayland-protocols`, which is build-time XML).
pub const SESSION_PACKAGES: &[&str] = &[
    "kwin-wayland",
    "kwin-x11",
    "kwin-common",
    "plasma-workspace",
    "gnome-shell",
    "mutter",
    "hyprland",
    "sway",
    "xfwm4",
    "cinnamon",
    "libwayland-client0",
    "libwayland-server0",
];

fn strip_arch(pkg: &str) -> &str {
    pkg.split_once(':').map_or(pkg, |(name, _)| name)
}

fn is_nvidia_package(pkg: &str) -> bool {
    let p = strip_arch(pkg);
    matches!(p, "nvidia-driver" | "nvidia-open" | "nvidia-utils")
        || p.starts_with("nvidia-driver-")
        || p.starts_with("nvidia-open-")
        || p.starts_with("nvidia-kernel-")
        || p.starts_with("libnvidia-")
        || p.starts_with("xserver-xorg-video-nvidia")
        || p.starts_with("cachyos-nvidia-")
        || p.starts_with("nvidia-580xx")
}

/// Why a reboot is advised, ordered by priority (`Kernel` > `Driver` > ...).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reason {
    /// A newer kernel (or ABI upgrade / vanished modules of the running kernel).
    Kernel,
    /// The NVIDIA kernel driver changed or no longer matches the loaded module.
    Driver,
    /// An upgraded core system package (e.g. `libc6`, `systemd`, `dbus`).
    CorePackages,
    /// Debian's `/run/reboot-required` flag exists.
    RebootFlag,
    /// `needrestart` reports obsolete CPU microcode (`UCSTA: 2`).
    Microcode,
}

/// Individual signals contributing to [`Assessment`]: `Some(true)` yes, `Some(false)` no, `None`
/// unreadable / unavailable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signals {
    /// `/boot/vmlinuz-*` and `/lib/modules` vs running kernel.
    pub kernel: Option<bool>,
    /// `/run/reboot-required`.
    pub reboot_flag: Option<bool>,
    /// `/sys/module/nvidia/version` vs `modinfo` and upgraded NVIDIA packages.
    pub nvidia: Option<bool>,
    /// `needrestart` `NEEDRESTART-KSTA:`.
    pub needrestart_kernel: Option<bool>,
    /// Upgraded packages matching [`CORE_PACKAGES`].
    pub packages: Option<bool>,
}

/// Inputs to [`assess`].
pub struct Inputs<'a> {
    /// System root (`/`, or a test root).
    pub root: &'a SysRoot,
    /// Command runner (for `modinfo` when an NVIDIA module is loaded).
    pub runner: &'a dyn CommandRunner,
    /// Parsed `needrestart -b` report, if `needrestart` ran and succeeded.
    pub needrestart: Option<&'a needrestart::Report>,
    /// Packages installed/upgraded during this run.
    pub upgraded: &'a [String],
    /// Whether the running kernel's module directory existed before the install step.
    pub running_modules_before: Option<bool>,
}

/// Result of [`assess`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Assessment {
    /// `Some(true)`: reboot advised; `Some(false)`: no reboot needed; `None`: uncertain.
    pub required: Option<bool>,
    /// Active reasons (empty unless `required == Some(true)`).
    pub reasons: Vec<Reason>,
    /// Packages / items behind the reboot recommendation.
    pub packages: Vec<String>,
    /// Running kernel release, if known.
    pub running_kernel: String,
    /// Newest kernel release of the running flavor, if known.
    pub newest_kernel: String,
    /// On-disk or loaded NVIDIA driver version when a driver reason triggered.
    pub driver_version: String,
    /// Individual signal results.
    pub signals: Signals,
    /// True when session packages changed (recommend logout when no reboot is needed).
    pub session_restart_recommended: bool,
    /// Upgraded desktop session package names.
    pub session_packages: Vec<String>,
}

impl Assessment {
    /// Picks the single primary reason for [`crate::progress::Event::RestartAdvice`].
    ///
    /// Priority is `Kernel` > `Driver` > `System`. Always returns `Some` when `required == Some(true)`.
    pub fn primary_why(&self) -> Option<RestartWhy> {
        if self.required != Some(true) {
            return None;
        }
        if self.reasons.contains(&Reason::Kernel) {
            if !self.newest_kernel.is_empty()
                && !self.running_kernel.is_empty()
                && self.newest_kernel != self.running_kernel
            {
                return Some(RestartWhy::Kernel {
                    newest: self.newest_kernel.clone(),
                    running: self.running_kernel.clone(),
                });
            }
            let packages = if !self.packages.is_empty() {
                self.packages.clone()
            } else if !self.running_kernel.is_empty() {
                vec![self.running_kernel.clone()]
            } else if !self.newest_kernel.is_empty() {
                vec![self.newest_kernel.clone()]
            } else {
                Vec::new()
            };
            return Some(RestartWhy::System { packages });
        }
        if self.reasons.contains(&Reason::Driver) && !self.driver_version.is_empty() {
            return Some(RestartWhy::Driver {
                version: self.driver_version.clone(),
            });
        }
        Some(RestartWhy::System {
            packages: self.packages.clone(),
        })
    }
}

fn plausible_nvidia_version(s: &str) -> bool {
    !s.is_empty() && s.lines().count() == 1 && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

fn assess_nvidia(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    upgraded: &[String],
) -> (Option<bool>, String) {
    let loaded = match fs::read_to_string(root.path(check::NVIDIA_VERSION)) {
        Ok(s) => {
            let t = s.trim().to_owned();
            if t.is_empty() {
                return (Some(false), String::new());
            }
            t
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return (Some(false), String::new()),
        Err(_) => return (None, String::new()),
    };

    let cmd = Cmd::parsed(MODINFO)
        .args(["-F", "version", "nvidia"])
        .timeout(Duration::from_secs(10));
    let on_disk = runner
        .run(&cmd)
        .ok()
        .filter(|o| o.success() && !o.timed_out)
        .map(|o| o.stdout_text().trim().to_owned())
        .filter(|v| plausible_nvidia_version(v));

    let upgraded_nvidia = upgraded.iter().any(|p| is_nvidia_package(p));

    match on_disk {
        Some(disk) if disk != loaded => (Some(true), disk),
        Some(disk) if upgraded_nvidia => (Some(true), disk),
        None if upgraded_nvidia => (Some(true), loaded),
        Some(_) => (Some(false), String::new()),
        None => (None, String::new()),
    }
}

/// Evaluates whether a reboot or logout is needed from filesystem state, `needrestart`, `modinfo`,
/// and upgraded packages. Never fails: unreadable probes yield `None` rather than false negatives.
pub fn assess(inp: &Inputs<'_>) -> Assessment {
    let mut a = Assessment::default();
    let mut reasons = BTreeSet::new();
    let mut pkgs = BTreeSet::new();

    // 1. Kernel signal (`/proc/sys/kernel/osrelease` + `/boot/vmlinuz-*` + module tree).
    let running = kernel::running(inp.root);
    let installed = kernel::installed(inp.root);
    if let Some(r) = &running {
        a.running_kernel = r.release.clone();
        if let Some(inst) = &installed
            && let Some(newest) = kernel::newest_like(inst, r)
        {
            a.newest_kernel = newest.release.clone();
            if newest.compare(r) == Ordering::Greater {
                a.signals.kernel = Some(true);
                reasons.insert(Reason::Kernel);
            }
        }
        if !reasons.contains(&Reason::Kernel) {
            if inp.running_modules_before == Some(true)
                && kernel::modules_exist(inp.root, r) == Some(false)
            {
                a.signals.kernel = Some(true);
                reasons.insert(Reason::Kernel);
                pkgs.insert(r.release.clone());
            } else if installed.is_some() {
                a.signals.kernel = Some(false);
            }
        }
    }

    // 2. needrestart kernel and microcode signals.
    if let Some(nr) = inp.needrestart {
        match nr.kernel_status {
            Some(KernelStatus::VersionUpgrade | KernelStatus::AbiUpgrade) => {
                a.signals.needrestart_kernel = Some(true);
                reasons.insert(Reason::Kernel);
                if a.running_kernel.is_empty()
                    && let Some(kcur) = &nr.kernel_current
                {
                    a.running_kernel = kcur.clone();
                }
                if let Some(kexp) = &nr.kernel_expected
                    && (a.newest_kernel.is_empty()
                        || (a.newest_kernel == a.running_kernel && kexp != &a.running_kernel))
                {
                    a.newest_kernel = kexp.clone();
                }
            }
            Some(KernelStatus::Current) => {
                a.signals.needrestart_kernel = Some(false);
            }
            _ => {}
        }
        if nr.ucode_status == Some(UcodeStatus::Obsolete) {
            reasons.insert(Reason::Microcode);
            pkgs.insert("microcode".to_owned());
        }
    }

    // 3. NVIDIA signal.
    let (nv, nv_ver) = assess_nvidia(inp.root, inp.runner, inp.upgraded);
    a.signals.nvidia = nv;
    if nv == Some(true) {
        reasons.insert(Reason::Driver);
        a.driver_version = nv_ver;
    }

    // 4. Debian `/run/reboot-required` flag.
    match fs::symlink_metadata(inp.root.path(check::REBOOT_REQUIRED)) {
        Ok(_) => {
            a.signals.reboot_flag = Some(true);
            reasons.insert(Reason::RebootFlag);
            if let Ok(text) = fs::read_to_string(inp.root.path(check::REBOOT_REQUIRED_PKGS)) {
                for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    pkgs.insert(line.to_owned());
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => a.signals.reboot_flag = Some(false),
        Err(_) => a.signals.reboot_flag = None,
    }

    // 5. Upgraded core, kernel image, and session packages.
    let mut core_hit = false;
    let mut session = BTreeSet::new();
    for raw in inp.upgraded {
        let base = strip_arch(raw);
        if base.starts_with("linux-image-") {
            reasons.insert(Reason::Kernel);
            pkgs.insert(base.to_owned());
        }
        if CORE_PACKAGES.contains(&base) {
            core_hit = true;
            pkgs.insert(base.to_owned());
        }
        if SESSION_PACKAGES.contains(&base) {
            session.insert(base.to_owned());
        }
    }
    a.signals.packages = Some(core_hit);
    if core_hit {
        reasons.insert(Reason::CorePackages);
    }
    a.session_packages = session.into_iter().collect();
    a.session_restart_recommended = !a.session_packages.is_empty();

    // 6. Final decision.
    a.reasons = reasons.into_iter().collect();
    if !a.reasons.is_empty() {
        a.required = Some(true);
        a.packages = pkgs.into_iter().collect();
    } else if (a.signals.kernel == Some(false) || a.signals.needrestart_kernel == Some(false))
        && a.signals.reboot_flag == Some(false)
    {
        a.required = Some(false);
    } else {
        a.required = None;
    }

    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use crate::testkit::fixtures::SID_CONTAINER;
    use crate::testkit::{FakeRunner, Fixture, TempDir};

    fn write(root: &SysRoot, path: &str, text: &str) {
        let p = root.path(path);
        fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        fs::write(p, text).expect("write");
    }

    fn base_root() -> (TempDir, SysRoot) {
        let tmp = TempDir::new("reboot").expect("tmp");
        let root = SysRoot::at(tmp.path());
        write(&root, kernel::OSRELEASE, "6.17.7+deb14-amd64\n");
        fs::create_dir_all(root.path(kernel::BOOT_DIR)).expect("boot");
        (tmp, root)
    }

    #[test]
    fn clean_system_needs_no_reboot_and_never_calls_modinfo() {
        let (_tmp, root) = base_root();
        write(&root, "/boot/vmlinuz-6.17.7+deb14-amd64", "");
        let runner = FakeRunner::from_capture(SID_CONTAINER).expect("sid");
        let a = assess(&Inputs {
            root: &root,
            runner: &runner,
            needrestart: None,
            upgraded: &[
                "libsystemd0:amd64".to_owned(),
                "wayland-protocols".to_owned(),
            ],
            running_modules_before: None,
        });
        assert_eq!(a.required, Some(false));
        assert!(a.reasons.is_empty());
        assert_eq!(a.primary_why(), None);
        assert!(!a.session_restart_recommended);
        assert_eq!(runner.calls_to("modinfo").len(), 0);
    }

    #[test]
    fn newer_kernel_of_same_flavor_wins_over_other_reasons() {
        let (_tmp, root) = base_root();
        write(&root, "/boot/vmlinuz-6.17.7+deb14-amd64", "");
        write(&root, "/boot/vmlinuz-6.17.8+deb14-amd64", "");
        write(&root, check::NVIDIA_VERSION, "580.95.05\n");
        let runner = FakeRunner::new().on(
            &["modinfo", "-F", "version", "nvidia"],
            Fixture {
                id: "modinfo".into(),
                stdout: b"580.105.08\n".to_vec(),
                stderr: Vec::new(),
                code: 0,
            },
        );
        let a = assess(&Inputs {
            root: &root,
            runner: &runner,
            needrestart: None,
            upgraded: &["libc6:amd64".to_owned()],
            running_modules_before: None,
        });
        assert_eq!(a.required, Some(true));
        assert_eq!(
            a.reasons,
            [Reason::Kernel, Reason::Driver, Reason::CorePackages]
        );
        assert_eq!(
            a.primary_why(),
            Some(RestartWhy::Kernel {
                newest: "6.17.8+deb14-amd64".to_owned(),
                running: "6.17.7+deb14-amd64".to_owned(),
            })
        );
    }

    #[test]
    fn vanished_running_modules_falls_back_cleanly_to_system_why() {
        let (_tmp, root) = base_root();
        write(&root, "/boot/vmlinuz-6.17.7+deb14-amd64", "");
        fs::create_dir_all(root.path(kernel::MODULES_DIR)).expect("mods");
        let runner = FakeRunner::new();
        let a = assess(&Inputs {
            root: &root,
            runner: &runner,
            needrestart: None,
            upgraded: &[],
            running_modules_before: Some(true),
        });
        assert_eq!(a.required, Some(true));
        assert_eq!(a.reasons, [Reason::Kernel]);
        assert_eq!(
            a.primary_why(),
            Some(RestartWhy::System {
                packages: vec!["6.17.7+deb14-amd64".to_owned()],
            })
        );
    }

    #[test]
    fn needrestart_abi_upgrade_with_equal_versions_falls_back_to_system_why() {
        let (_tmp, root) = base_root();
        let nr = needrestart::parse(
            "NEEDRESTART-VER: 3.11\nNEEDRESTART-KCUR: 6.17.7+deb14-amd64\nNEEDRESTART-KEXP: 6.17.7+deb14-amd64\nNEEDRESTART-KSTA: 2\n",
        )
        .expect("nr");
        let runner = FakeRunner::new();
        let a = assess(&Inputs {
            root: &root,
            runner: &runner,
            needrestart: Some(&nr),
            upgraded: &[],
            running_modules_before: None,
        });
        assert_eq!(a.required, Some(true));
        assert_eq!(a.signals.needrestart_kernel, Some(true));
        assert_eq!(
            a.primary_why(),
            Some(RestartWhy::System {
                packages: vec!["6.17.7+deb14-amd64".to_owned()],
            })
        );
    }

    #[test]
    fn needrestart_ucode_and_reboot_required_flag_trigger_system_advice() {
        let (_tmp, root) = base_root();
        write(
            &root,
            check::REBOOT_REQUIRED,
            "*** System restart required ***\n",
        );
        write(&root, check::REBOOT_REQUIRED_PKGS, "systemd\n\nsystemd\n");
        let nr = needrestart::parse("NEEDRESTART-VER: 3.11\nNEEDRESTART-UCSTA: 2\n").expect("nr");
        let runner = FakeRunner::new();
        let a = assess(&Inputs {
            root: &root,
            runner: &runner,
            needrestart: Some(&nr),
            upgraded: &[],
            running_modules_before: None,
        });
        assert_eq!(a.required, Some(true));
        assert_eq!(a.reasons, [Reason::RebootFlag, Reason::Microcode]);
        assert_eq!(a.packages, ["microcode", "systemd"]);
        assert_eq!(
            a.primary_why(),
            Some(RestartWhy::System {
                packages: vec!["microcode".to_owned(), "systemd".to_owned()],
            })
        );
    }

    #[test]
    fn nvidia_upgraded_package_with_modinfo_failure_advises_driver_restart() {
        let (_tmp, root) = base_root();
        write(&root, check::NVIDIA_VERSION, "580.95.05\n");
        struct Fail;
        impl CommandRunner for Fail {
            fn run(&self, _: &Cmd) -> io::Result<Output> {
                Ok(Output {
                    code: Some(1),
                    ..Output::default()
                })
            }
        }
        let a = assess(&Inputs {
            root: &root,
            runner: &Fail,
            needrestart: None,
            upgraded: &["nvidia-driver:amd64".to_owned()],
            running_modules_before: None,
        });
        assert_eq!(a.required, Some(true));
        assert_eq!(a.signals.nvidia, Some(true));
        assert_eq!(
            a.primary_why(),
            Some(RestartWhy::Driver {
                version: "580.95.05".to_owned(),
            })
        );
    }

    #[test]
    fn session_packages_recommend_logout_without_reboot() {
        let (_tmp, root) = base_root();
        let runner = FakeRunner::new();
        let a = assess(&Inputs {
            root: &root,
            runner: &runner,
            needrestart: None,
            upgraded: &[
                "kwin-wayland:amd64".to_owned(),
                "libwayland-client0:amd64".to_owned(),
                "wayland-protocols".to_owned(),
            ],
            running_modules_before: None,
        });
        assert_eq!(a.required, Some(false));
        assert!(a.session_restart_recommended);
        assert_eq!(a.session_packages, ["kwin-wayland", "libwayland-client0"]);
    }

    #[test]
    fn unreadable_kernel_and_no_reasons_yields_unknown() {
        let tmp = TempDir::new("unknown").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let runner = FakeRunner::new();
        let a = assess(&Inputs {
            root: &root,
            runner: &runner,
            needrestart: None,
            upgraded: &[],
            running_modules_before: None,
        });
        assert_eq!(a.required, None);
        assert_eq!(a.primary_why(), None);
    }

    #[test]
    fn cachyos_nvidia_utils_and_580xx_packages_trigger_driver_reboot() {
        for pkg in [
            "nvidia-utils",
            "nvidia-utils:amd64",
            "cachyos-nvidia-userspace-norse:amd64",
            "cachyos-nvidia-open-6.18.0-cachyos-eac-norse",
            "nvidia-580xx-dkms:amd64",
            "nvidia-580xx-utils",
        ] {
            assert!(is_nvidia_package(pkg), "{pkg} must match is_nvidia_package");
        }
        assert!(!is_nvidia_package("nvidia-settings"));
        assert!(!is_nvidia_package("libdrm-nouveau2"));

        let (_tmp, root) = base_root();
        write(&root, check::NVIDIA_VERSION, "620.73.04\n");
        let runner = FakeRunner::new().on(
            &["modinfo", "-F", "version", "nvidia"],
            Fixture {
                id: "modinfo".into(),
                stdout: b"620.73.04\n".to_vec(),
                stderr: Vec::new(),
                code: 0,
            },
        );
        let a = assess(&Inputs {
            root: &root,
            runner: &runner,
            needrestart: None,
            upgraded: &["cachyos-nvidia-userspace-norse:amd64".to_owned()],
            running_modules_before: None,
        });
        assert_eq!(a.required, Some(true));
        assert_eq!(a.signals.nvidia, Some(true));
        assert_eq!(a.reasons, [Reason::Driver]);
    }
}
