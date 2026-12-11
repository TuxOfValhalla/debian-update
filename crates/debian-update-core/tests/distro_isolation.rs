//! Hermetic `SysRoot` two-way distro isolation & RustGuard Write-Permit verification suite
//! (Wave 2: Debian Sid/Trixie, MX 25 systemd/SysVinit, LMDE 7/6, Linux Mint 27, Devuan 6,
//! Ubuntu 26.04, Kubuntu, Pop!_OS 24.04/26.04, FrankenMixed).

use debian_update_core::cachyos::{CpuLevel, KernelTrack};
use debian_update_core::cachyos_mirror::render_nvidia_userspace_depends_and_recommends;
use debian_update_core::disks::{self, DeviceIdKind, SupportedFs};
use debian_update_core::distro::{
    self, BootGovernance, DebianBase, DebianTrack, DistroKind, DistroProfile, GlibcVersion,
    InitKind, RepoGovernance, build_synthetic_elf64_verdef,
};
use debian_update_core::helper::HelperRequest;
use debian_update_core::helper_dispatch::{
    HelperContext, SYSTEMCTL_BIN, enforce_distro_shield, preview_commands,
};
use debian_update_core::nvidia::{NvidiaDriverBranch, NvidiaGeneration, PciNvidiaGpu};
use debian_update_core::plan::is_foreign_apt_origin_for_distro;
use debian_update_core::printers::{self, SERVICE_BIN};
use debian_update_core::shield::{
    AptModernizeSourcesWrite, AptSourcesDropinWrite, CachyosKernelRequest,
    CachyosKernelStageAndApply, CachyosNvidiaMasterApply, DebianNvidiaApply,
    EacNonSystemdAdapterWrite, EacSystemdSetupWrite, ElfBinaryAudit, FstabMountWrite,
    GrubConfigAndHookWrite, LimineEspAndHookWrite, PermitStage, PermittedFs, RefindEspAndHookWrite,
    SdbootEspAndHookWrite, ShieldRefusal, ShieldVerdict, allows_apt_listbugs,
    allows_auto_full_upgrade, allows_tweak, can_stage_cachyos_kernel, evaluate_shield,
    issue_permit,
};
use debian_update_core::sysroot::SysRoot;
use debian_update_core::testkit::{FakeRunner, TempDir};
use debian_update_core::tweaks::TweakId;
use std::fs;
use std::path::{Path, PathBuf};

struct FixtureRoot {
    dir: TempDir,
}

impl FixtureRoot {
    fn new(label: &str) -> Self {
        Self {
            dir: TempDir::new(label).expect("tempdir"),
        }
    }

    fn sysroot(&self) -> SysRoot {
        SysRoot::at(self.dir.path())
    }

    fn write_file(&self, rel: &str, text: &str) {
        let path = self.sysroot().path(rel);
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).expect("mkdir");
        }
        fs::write(path, text).expect("write");
    }

    fn write_bytes(&self, rel: &str, bytes: &[u8]) {
        let path = self.sysroot().path(rel);
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).expect("mkdir");
        }
        fs::write(path, bytes).expect("write bytes");
    }

    fn mkdir(&self, rel: &str) {
        fs::create_dir_all(self.sysroot().path(rel)).expect("mkdir");
    }

    fn with_glibc(&self, max_tag: &str) -> &Self {
        let elf = build_synthetic_elf64_verdef(&["libc.so.6", "GLIBC_2.2.5", max_tag]);
        self.write_bytes("/usr/lib/x86_64-linux-gnu/libc.so.6", &elf);
        self
    }

    fn with_cpu_v3(&self) -> &Self {
        self.write_file(
            "/proc/cpuinfo",
            "processor\t: 0\nvendor_id\t: AuthenticAMD\ncpu family\t: 25\nflags\t\t: fpu sse sse2 ssse3 sse4_1 sse4_2 popcnt cx16 avx avx2 bmi1 bmi2 f16c fma abm movbe xsave osxsave\n",
        );
        self
    }

    fn with_efi(&self) -> &Self {
        self.mkdir("/sys/firmware/efi");
        self
    }
}

fn fixture_debian_sid() -> FixtureRoot {
    let f = FixtureRoot::new("debian-sid");
    f.write_file(
        "/etc/os-release",
        "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux forky/sid\"\nVERSION_CODENAME=sid\n",
    );
    f.write_file("/etc/debian_version", "forky/sid\n");
    f.write_file(
        "/etc/apt/sources.list.d/debian.sources",
        "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: sid\nComponents: main non-free-firmware\n",
    );
    f.mkdir("/run/systemd/system");
    f.with_glibc("GLIBC_2.43").with_cpu_v3().with_efi();
    f
}

fn fixture_debian_trixie() -> FixtureRoot {
    let f = FixtureRoot::new("debian-trixie");
    f.write_file(
        "/etc/os-release",
        "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n",
    );
    f.write_file("/etc/debian_version", "13.0\n");
    f.write_file(
        "/etc/apt/sources.list.d/debian.sources",
        "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: trixie trixie-updates\nComponents: main non-free-firmware\n",
    );
    f.mkdir("/run/systemd/system");
    f.with_glibc("GLIBC_2.41").with_cpu_v3().with_efi();
    f
}

fn fixture_mx25_systemd() -> FixtureRoot {
    let f = FixtureRoot::new("mx25-systemd");
    f.write_file(
        "/etc/os-release",
        "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\nPRETTY_NAME=\"MX 25 Infinity\"\n",
    );
    f.write_file("/etc/mx-version", "MX-25_ahs_x64 Infinity\n");
    f.write_file(
        "/etc/apt/sources.list.d/mx.list",
        "deb https://mxrepo.com/mx/repo/ trixie main non-free ahs\n",
    );
    f.write_file(
        "/etc/apt/sources.list.d/debian.list",
        "deb https://deb.debian.org/debian trixie main non-free-firmware\n",
    );
    f.mkdir("/run/systemd/system");
    f.write_file("/sbin/init", "");
    f.write_file("/lib/systemd/systemd", "");
    f.with_glibc("GLIBC_2.41").with_cpu_v3().with_efi();
    f
}

fn fixture_mx25_sysvinit() -> FixtureRoot {
    let f = FixtureRoot::new("mx25-sysv");
    f.write_file(
        "/etc/os-release",
        "ID=mx\nVERSION_ID=\"25\"\nVERSION_CODENAME=trixie\nPRETTY_NAME=\"MX 25 Infinity\"\n",
    );
    f.write_file("/etc/mx-version", "MX-25_x64 Infinity\n");
    f.write_file("/proc/1/comm", "init\n");
    f.write_file(
        "/etc/apt/sources.list.d/mx.list",
        "deb https://mxrepo.com/mx/repo/ trixie main non-free\n",
    );
    f.write_file(
        "/etc/apt/sources.list.d/debian.list",
        "deb https://deb.debian.org/debian trixie main non-free-firmware\n",
    );
    f.with_glibc("GLIBC_2.41").with_cpu_v3().with_efi();
    f
}

fn fixture_lmde7() -> FixtureRoot {
    let f = FixtureRoot::new("lmde7");
    f.write_file(
        "/etc/os-release",
        "ID=linuxmint\nVERSION_ID=\"7\"\nDEBIAN_CODENAME=trixie\nPRETTY_NAME=\"LMDE 7 (gigi)\"\n",
    );
    f.write_file("/etc/linuxmint/info", "RELEASE=7\nCODENAME=gigi\nEDITION=\"LMDE 7\"\n");
    f.write_file(
        "/etc/apt/sources.list.d/official-package-repositories.list",
        "deb http://packages.linuxmint.com gigi main upstream import backport\ndeb https://deb.debian.org/debian trixie main non-free-firmware\ndeb https://deb.debian.org/debian trixie-backports main non-free-firmware\n",
    );
    f.mkdir("/run/systemd/system");
    f.with_glibc("GLIBC_2.41").with_cpu_v3().with_efi();
    f
}

fn fixture_lmde6() -> FixtureRoot {
    let f = FixtureRoot::new("lmde6");
    f.write_file(
        "/etc/os-release",
        "ID=linuxmint\nVERSION_ID=\"6\"\nDEBIAN_CODENAME=bookworm\nPRETTY_NAME=\"LMDE 6 (faye)\"\n",
    );
    f.write_file("/etc/linuxmint/info", "RELEASE=6\nCODENAME=faye\nEDITION=\"LMDE 6\"\n");
    f.mkdir("/run/systemd/system");
    f.with_glibc("GLIBC_2.36").with_cpu_v3().with_efi();
    f
}

fn fixture_linux_mint_27() -> FixtureRoot {
    let f = FixtureRoot::new("mint27");
    f.write_file(
        "/etc/os-release",
        "ID=linuxmint\nVERSION_ID=\"27\"\nUBUNTU_CODENAME=resolute\nPRETTY_NAME=\"Linux Mint 27\"\n",
    );
    f.write_file("/etc/linuxmint/info", "RELEASE=27\nCODENAME=zara\n");
    f.mkdir("/run/systemd/system");
    f.with_glibc("GLIBC_2.42").with_cpu_v3().with_efi();
    f
}

fn fixture_devuan6_sysv() -> FixtureRoot {
    let f = FixtureRoot::new("devuan6");
    f.write_file(
        "/etc/os-release",
        "ID=devuan\nVERSION_ID=\"6\"\nVERSION_CODENAME=excalibur\nPRETTY_NAME=\"Devuan GNU/Linux 6 (excalibur)\"\n",
    );
    f.write_file("/etc/devuan_version", "excalibur\n");
    f.write_file("/proc/1/comm", "init\n");
    f.with_glibc("GLIBC_2.41").with_cpu_v3().with_efi();
    f
}

fn fixture_ubuntu_2604(flavor_metapkg: Option<&str>) -> FixtureRoot {
    let f = FixtureRoot::new("ubuntu-2604");
    f.write_file(
        "/etc/os-release",
        "ID=ubuntu\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\nPRETTY_NAME=\"Ubuntu 26.04 LTS\"\n",
    );
    f.write_file(
        "/etc/apt/sources.list.d/ubuntu.sources",
        "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: resolute resolute-updates\nComponents: main restricted universe multiverse\n",
    );
    if let Some(pkg) = flavor_metapkg {
        f.write_file(
            "/var/lib/dpkg/status",
            &format!("Package: {pkg}\nStatus: install ok installed\nVersion: 1.0\n\n"),
        );
    }
    f.mkdir("/run/systemd/system");
    f.with_glibc("GLIBC_2.43").with_cpu_v3().with_efi();
    f
}

fn fixture_popos(version_id: &str, codename: &str, glibc_tag: &str) -> FixtureRoot {
    let f = FixtureRoot::new("popos");
    f.write_file(
        "/etc/os-release",
        &format!(
            "ID=pop\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"{version_id}\"\nUBUNTU_CODENAME={codename}\nPRETTY_NAME=\"Pop!_OS {version_id} LTS\"\n"
        ),
    );
    f.write_file("/etc/kernelstub/configuration", "{\"user\":{}}\n");
    f.mkdir("/boot/efi/EFI/Pop_OS-1234-5678");
    f.write_file(
        "/etc/apt/sources.list.d/system.sources",
        &format!(
            "Types: deb\nURIs: http://apt.pop-os.org/ubuntu\nSuites: {codename}\nComponents: main restricted universe multiverse\n"
        ),
    );
    f.mkdir("/run/systemd/system");
    f.with_glibc(glibc_tag).with_cpu_v3().with_efi();
    f
}

fn rtx_4080() -> PciNvidiaGpu {
    PciNvidiaGpu {
        slot: "0000:01:00.0".to_owned(),
        device_id: 0x2704,
        generation: NvidiaGeneration::ModernOpen,
    }
}

fn kepler_gtx_760() -> PciNvidiaGpu {
    PciNvidiaGpu {
        slot: "0000:01:00.0".to_owned(),
        device_id: 0x1187,
        generation: NvidiaGeneration::Kepler470xx,
    }
}

#[test]
fn two_way_foreign_apt_origin_isolation_across_all_distros() {
    // Pure Debian blocks EVERY derivative/Ubuntu/Pop/PPA origin!
    for foreign in [
        "mxrepo.com/mx/repo",
        "MX Linux",
        "packages.linuxmint.com",
        "archive.ubuntu.com/ubuntu",
        "ppa.launchpad.net/foo/bar",
        "apt.pop-os.org/release",
        "pkgmaster.devuan.org/merged",
        "http.kali.org/kali",
        "packages.zorinos.com",
    ] {
        assert!(
            is_foreign_apt_origin_for_distro(foreign, DistroKind::Debian),
            "Pure Debian must hard-block foreign origin {foreign:?}"
        );
    }
    assert!(!is_foreign_apt_origin_for_distro(
        "Debian:trixie",
        DistroKind::Debian
    ));

    // MX Linux allows official MX origins, STILL blocks Mint, Ubuntu, Pop!_OS, and Launchpad PPAs!
    assert!(!is_foreign_apt_origin_for_distro(
        "https://mxrepo.com/mx/repo/ trixie main",
        DistroKind::MxLinux
    ));
    assert!(!is_foreign_apt_origin_for_distro(
        "Debian:trixie",
        DistroKind::MxLinux
    ));
    for cross in [
        "packages.linuxmint.com",
        "archive.ubuntu.com",
        "ppa.launchpad.net/x/y",
        "apt.pop-os.org",
    ] {
        assert!(
            is_foreign_apt_origin_for_distro(cross, DistroKind::MxLinux),
            "MX Linux must block cross-distro origin {cross:?}"
        );
    }

    // LMDE allows Mint/LMDE + Debian, STILL blocks MX, Ubuntu, Pop!_OS, and PPAs!
    assert!(!is_foreign_apt_origin_for_distro(
        "packages.linuxmint.com gigi",
        DistroKind::Lmde
    ));
    assert!(is_foreign_apt_origin_for_distro(
        "mxrepo.com/mx/repo",
        DistroKind::Lmde
    ));
    assert!(is_foreign_apt_origin_for_distro(
        "archive.ubuntu.com",
        DistroKind::Lmde
    ));
    assert!(is_foreign_apt_origin_for_distro(
        "ppa.launchpad.net/a/b",
        DistroKind::Lmde
    ));

    // Ubuntu & Kubuntu allow Ubuntu origins, block MX/Mint/Pop/Devuan!
    for u in [DistroKind::Ubuntu, DistroKind::Kubuntu] {
        assert!(!is_foreign_apt_origin_for_distro(
            "archive.ubuntu.com/ubuntu resolute",
            u
        ));
        assert!(is_foreign_apt_origin_for_distro("mxrepo.com/mx/repo", u));
        assert!(is_foreign_apt_origin_for_distro(
            "packages.linuxmint.com",
            u
        ));
        assert!(is_foreign_apt_origin_for_distro("apt.pop-os.org", u));
    }

    // Pop!_OS allows Pop!_OS + Ubuntu, blocks MX/Mint/Devuan!
    assert!(!is_foreign_apt_origin_for_distro(
        "apt.pop-os.org/ubuntu",
        DistroKind::PopOs
    ));
    assert!(!is_foreign_apt_origin_for_distro(
        "archive.ubuntu.com",
        DistroKind::PopOs
    ));
    assert!(is_foreign_apt_origin_for_distro(
        "mxrepo.com/mx/repo",
        DistroKind::PopOs
    ));
    assert!(is_foreign_apt_origin_for_distro(
        "packages.linuxmint.com",
        DistroKind::PopOs
    ));
}

#[test]
fn hermetic_distro_matrix_profiles_and_two_way_permits() {
    let sid = DistroProfile::detect(&fixture_debian_sid().sysroot());
    let trixie = DistroProfile::detect(&fixture_debian_trixie().sysroot());
    let mx_sd = DistroProfile::detect(&fixture_mx25_systemd().sysroot());
    let mx_sysv = DistroProfile::detect(&fixture_mx25_sysvinit().sysroot());
    let lmde7 = DistroProfile::detect(&fixture_lmde7().sysroot());
    let lmde6 = DistroProfile::detect(&fixture_lmde6().sysroot());
    let mint27 = DistroProfile::detect(&fixture_linux_mint_27().sysroot());
    let devuan6 = DistroProfile::detect(&fixture_devuan6_sysv().sysroot());
    let ubuntu26 = DistroProfile::detect(&fixture_ubuntu_2604(None).sysroot());
    let kubuntu26 = DistroProfile::detect(&fixture_ubuntu_2604(Some("kubuntu-desktop")).sysroot());
    let pop24 = DistroProfile::detect(&fixture_popos("24.04", "noble", "GLIBC_2.39").sysroot());
    let pop26 = DistroProfile::detect(&fixture_popos("26.04", "resolute", "GLIBC_2.43").sysroot());

    // Identity verification
    assert_eq!(sid.kind, DistroKind::Debian);
    assert_eq!(sid.base, DebianBase::Sid);
    assert_eq!(trixie.base, DebianBase::Trixie13);
    assert_eq!(mx_sd.kind, DistroKind::MxLinux);
    assert!(mx_sd.mx_dual_init_installed);
    assert_eq!(mx_sd.init, InitKind::Systemd);
    assert_eq!(mx_sysv.kind, DistroKind::MxLinux);
    assert_eq!(mx_sysv.init, InitKind::SysVinit);
    assert_eq!(lmde7.kind, DistroKind::Lmde);
    assert!(lmde7.backports_enabled);
    assert_eq!(lmde6.base, DebianBase::Bookworm12);
    assert_eq!(mint27.kind, DistroKind::LinuxMint);
    assert_eq!(devuan6.kind, DistroKind::Devuan);
    assert_eq!(devuan6.init, InitKind::SysVinit);
    assert_eq!(ubuntu26.kind, DistroKind::Ubuntu);
    assert_eq!(kubuntu26.kind, DistroKind::Kubuntu);
    assert_eq!(pop24.kind, DistroKind::PopOs);
    assert_eq!(pop24.boot_governance, BootGovernance::PopOsKernelstub);
    assert_eq!(pop26.boot_governance, BootGovernance::PopOsKernelstub);
    assert_eq!(sid.repo_governance, RepoGovernance::DebianNative);
    assert_eq!(sid.track, DebianTrack::Sid);

    // 1. modernize-sources: ONLY pure Debian allowed; hard-blocked everywhere else!
    assert_eq!(
        evaluate_shield::<AptModernizeSourcesWrite>(&sid),
        ShieldVerdict::Allow
    );
    assert_eq!(
        evaluate_shield::<AptModernizeSourcesWrite>(&trixie),
        ShieldVerdict::Allow
    );
    for p in [
        &mx_sd, &mx_sysv, &lmde7, &lmde6, &mint27, &devuan6, &ubuntu26, &kubuntu26, &pop24, &pop26,
    ] {
        assert!(
            evaluate_shield::<AptModernizeSourcesWrite>(p).is_blocked(),
            "modernize-sources must be hard-blocked on {:?}",
            p.kind
        );
    }

    // 2. auto full-upgrade: ONLY pure Debian allowed; hard-blocked on MX, LMDE, Mint, Devuan, Ubuntu, Pop!_OS!
    assert!(!allows_auto_full_upgrade(&sid).is_blocked());
    assert!(!allows_auto_full_upgrade(&trixie).is_blocked());
    for p in [
        &mx_sd, &mx_sysv, &lmde7, &lmde6, &mint27, &devuan6, &ubuntu26, &kubuntu26, &pop24, &pop26,
    ] {
        assert!(
            allows_auto_full_upgrade(p).is_blocked(),
            "auto full-upgrade must be hard-blocked on {:?}",
            p.kind
        );
    }

    // 3. apt-listbugs: blocked on Ubuntu, Kubuntu, Pop!_OS, LinuxMint, Devuan; allowed on Debian/MX/LMDE!
    assert!(allows_apt_listbugs(&sid));
    assert!(allows_apt_listbugs(&trixie));
    assert!(allows_apt_listbugs(&mx_sd));
    assert!(allows_apt_listbugs(&lmde7));
    for p in [&ubuntu26, &kubuntu26, &pop24, &pop26, &mint27, &devuan6] {
        assert!(
            !allows_apt_listbugs(p),
            "apt-listbugs must be disabled on {:?}",
            p.kind
        );
    }

    // 4. Debian nvidia-driver writes: blocked on Ubuntu, Kubuntu, Pop!_OS, LinuxMint!
    assert!(!evaluate_shield::<DebianNvidiaApply>(&sid).is_blocked());
    for p in [&ubuntu26, &kubuntu26, &pop24, &pop26, &mint27] {
        assert!(
            evaluate_shield::<DebianNvidiaApply>(p).is_blocked(),
            "Debian nvidia-driver must be blocked on {:?}",
            p.kind
        );
    }

    // 5. Pop!_OS bootloader & EAC total lock (kernelstub + /recovery)!
    for pop in [&pop24, &pop26] {
        assert!(evaluate_shield::<GrubConfigAndHookWrite>(pop).is_blocked());
        assert!(evaluate_shield::<LimineEspAndHookWrite>(pop).is_blocked());
        assert!(evaluate_shield::<SdbootEspAndHookWrite>(pop).is_blocked());
        assert!(evaluate_shield::<RefindEspAndHookWrite>(pop).is_blocked());
        assert!(evaluate_shield::<EacSystemdSetupWrite>(pop).is_blocked());
        assert!(evaluate_shield::<EacNonSystemdAdapterWrite>(pop).is_blocked());
        assert!(evaluate_shield::<CachyosKernelStageAndApply>(pop).is_blocked());
        assert!(evaluate_shield::<CachyosNvidiaMasterApply>(pop).is_blocked());
    }

    // 6. Two-way EAC isolation: non-systemd adapter HARD-BLOCKED on pure Debian & MX systemd!
    assert!(evaluate_shield::<EacNonSystemdAdapterWrite>(&sid).is_blocked());
    assert!(evaluate_shield::<EacNonSystemdAdapterWrite>(&trixie).is_blocked());
    assert!(evaluate_shield::<EacNonSystemdAdapterWrite>(&mx_sd).is_blocked());
    assert!(evaluate_shield::<EacNonSystemdAdapterWrite>(&lmde7).is_blocked());
    // Allowed (WarnGate) ONLY on MX 25 SysVinit and Devuan 6 SysVinit!
    assert!(matches!(
        evaluate_shield::<EacNonSystemdAdapterWrite>(&mx_sysv),
        ShieldVerdict::WarnGate { .. }
    ));
    assert!(matches!(
        evaluate_shield::<EacNonSystemdAdapterWrite>(&devuan6),
        ShieldVerdict::WarnGate { .. }
    ));

    // 7. Systemd tweaks hidden on non-systemd hosts!
    assert!(allows_tweak(&mx_sysv, TweakId::TransparentHugepages).is_blocked());
    assert!(allows_tweak(&mx_sysv, TweakId::ShaderDiskCache).is_blocked());
    assert!(allows_tweak(&mx_sysv, TweakId::FastBootShutdown).is_blocked());
    assert!(!allows_tweak(&mx_sysv, TweakId::TcpBbr).is_blocked());
}

#[test]
fn cachyos_kernel_and_nvidia_master_gate_allows_trixie_mx25_lmde7_devuan6_and_blocks_incompatible()
{
    let ok_elfs = [
        ElfBinaryAudit {
            name: "usr/bin/nvidia-settings".to_owned(),
            max_required_glibc: Some(GlibcVersion::new(2, 38)),
            mandatory: true,
        },
        ElfBinaryAudit {
            name: "usr/lib/libnvidia-egl-wayland2.so.1.0.2".to_owned(),
            max_required_glibc: Some(GlibcVersion::new(2, 38)),
            mandatory: true,
        },
    ];
    let future_glibc_elfs = [ElfBinaryAudit {
        name: "usr/bin/nvidia-smi".to_owned(),
        max_required_glibc: Some(GlibcVersion::new(2, 42)),
        mandatory: true,
    }];

    // Trixie, MX 25 (systemd + SysVinit), LMDE 7, Devuan 6 with RTX 4080 + CachyOS NV Master -> ALLOWED!
    for f in [
        fixture_debian_trixie(),
        fixture_mx25_systemd(),
        fixture_mx25_sysvinit(),
        fixture_lmde7(),
        fixture_devuan6_sysv(),
    ] {
        let prof = DistroProfile::detect(&f.sysroot());
        assert_eq!(prof.abi.max_glibc_amd64, Some(GlibcVersion::new(2, 41)));

        let req_master = CachyosKernelRequest {
            target_repo_tier: "cachyos-v3",
            track: KernelTrack::Standard,
            co_staging_cachyos_nvidia_master: true,
            target_nvidia_branch: Some(NvidiaDriverBranch::Open620),
            staged_elf_audits: &ok_elfs,
        };
        let verdict = can_stage_cachyos_kernel(&prof, &[rtx_4080()], &req_master)
            .expect("CachyOS NV Master must pass on Trixie/MX 25/LMDE 7/Devuan 6");
        assert!(!verdict.is_blocked());

        // Without CachyOS NV Master (keeping Debian 550) on Trixie NVIDIA host -> BLOCKED!
        let req_no_master = CachyosKernelRequest {
            co_staging_cachyos_nvidia_master: false,
            ..req_master.clone()
        };
        assert!(matches!(
            can_stage_cachyos_kernel(&prof, &[rtx_4080()], &req_no_master),
            Err(ShieldRefusal::AbiOrHardwareIncompatible { .. })
        ));

        // Staged ELF requiring GLIBC_2.42 on GLIBC_2.41 host -> BLOCKED naming GLIBC_2.42!
        let req_future = CachyosKernelRequest {
            staged_elf_audits: &future_glibc_elfs,
            ..req_master.clone()
        };
        let err = can_stage_cachyos_kernel(&prof, &[rtx_4080()], &req_future)
            .expect_err("GLIBC_2.42 must be blocked on 2.41 host");
        assert!(err.to_string().contains("GLIBC_2.42"));
    }

    // CPU ISA mismatch (v4 on v3 CPU) -> BLOCKED!
    let sid = DistroProfile::detect(&fixture_debian_sid().sysroot());
    assert_eq!(sid.abi.cpu_level, Some(CpuLevel::V3));
    let req_v4 = CachyosKernelRequest {
        target_repo_tier: "cachyos-v4",
        track: KernelTrack::Standard,
        co_staging_cachyos_nvidia_master: true,
        target_nvidia_branch: Some(NvidiaDriverBranch::Open620),
        staged_elf_audits: &ok_elfs,
    };
    assert!(matches!(
        can_stage_cachyos_kernel(&sid, &[rtx_4080()], &req_v4),
        Err(ShieldRefusal::AbiOrHardwareIncompatible { .. })
    ));

    // Pre-Maxwell GPU (Kepler GTX 760) -> BLOCKED!
    let req_ok = CachyosKernelRequest {
        target_repo_tier: "cachyos-v3",
        ..req_v4.clone()
    };
    assert!(matches!(
        can_stage_cachyos_kernel(&sid, &[kepler_gtx_760()], &req_ok),
        Err(ShieldRefusal::AbiOrHardwareIncompatible { .. })
    ));

    // Hard-blocked distros: LMDE 6 (Bookworm glibc 2.36), Ubuntu 22.04 Jammy (glibc 2.35), Pop!_OS 24.04/26.04 (kernelstub)!
    let jammy = {
        let f = FixtureRoot::new("ubuntu-2204");
        f.write_file(
            "/etc/os-release",
            "ID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\nPRETTY_NAME=\"Ubuntu 22.04 LTS\"\n",
        );
        f.write_file(
            "/etc/apt/sources.list.d/ubuntu.sources",
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: jammy jammy-updates\nComponents: main restricted universe multiverse\n",
        );
        f.mkdir("/run/systemd/system");
        f.with_glibc("GLIBC_2.35").with_cpu_v3().with_efi();
        f
    };
    for f in [
        fixture_lmde6(),
        jammy,
        fixture_popos("24.04", "noble", "GLIBC_2.39"),
        fixture_popos("26.04", "resolute", "GLIBC_2.43"),
    ] {
        let prof = DistroProfile::detect(&f.sysroot());
        assert!(
            matches!(
                can_stage_cachyos_kernel(&prof, &[], &req_ok),
                Err(ShieldRefusal::DistroBlocked { .. })
            ),
            "CachyOS must be hard-blocked on {:?} ({:?})",
            prof.kind,
            prof.base
        );
    }

    // Supported Ubuntu-family parity (Ubuntu 26.04, Kubuntu 26.04, Linux Mint 27):
    // - PASSES with co_staging_cachyos_nvidia_master: true (or no NVIDIA GPU)
    // - REFUSED when NVIDIA GPU is present without CachyOS NVIDIA Master
    // - Allows EacSystemdSetupWrite (WarnGate) while keeping AltBootloaders / DebianNvidia / full-upgrade hard-blocked!
    for f in [
        fixture_ubuntu_2604(None),
        fixture_ubuntu_2604(Some("kubuntu-desktop")),
        fixture_linux_mint_27(),
    ] {
        let prof = DistroProfile::detect(&f.sysroot());
        let req_ub_master = CachyosKernelRequest {
            target_repo_tier: "cachyos-v3",
            track: KernelTrack::Standard,
            co_staging_cachyos_nvidia_master: true,
            target_nvidia_branch: Some(NvidiaDriverBranch::Open620),
            staged_elf_audits: &ok_elfs,
        };
        assert!(
            !can_stage_cachyos_kernel(&prof, &[rtx_4080()], &req_ub_master)
                .expect("Ubuntu parity with Master must pass")
                .is_blocked()
        );
        let req_ub_no_master = CachyosKernelRequest {
            co_staging_cachyos_nvidia_master: false,
            ..req_ub_master.clone()
        };
        assert!(matches!(
            can_stage_cachyos_kernel(&prof, &[rtx_4080()], &req_ub_no_master),
            Err(ShieldRefusal::AbiOrHardwareIncompatible { .. })
        ));
        assert!(matches!(
            evaluate_shield::<EacSystemdSetupWrite>(&prof),
            ShieldVerdict::WarnGate {
                warn_code: "eac-on-ubuntu-family",
                ..
            }
        ));
        assert!(evaluate_shield::<LimineEspAndHookWrite>(&prof).is_blocked());
        assert!(evaluate_shield::<SdbootEspAndHookWrite>(&prof).is_blocked());
        assert!(evaluate_shield::<RefindEspAndHookWrite>(&prof).is_blocked());
        assert!(evaluate_shield::<DebianNvidiaApply>(&prof).is_blocked());
        assert!(allows_auto_full_upgrade(&prof).is_blocked());
    }
}

#[test]
fn trixie_cachyos_nvidia_userspace_moves_egl_x11_to_recommends() {
    let (trixie_dep, trixie_rec) = render_nvidia_userspace_depends_and_recommends(
        DebianBase::Trixie13,
        "cachyos-nvidia-open-dkms-norse",
        "620.85.02",
        "620.85.02-1norse1",
    );
    assert!(!trixie_dep.contains("libnvidia-egl-xlib1"));
    assert!(!trixie_dep.contains("libnvidia-egl-xcb1"));
    assert!(trixie_rec.contains("libnvidia-egl-xlib1"));
    assert!(trixie_rec.contains("libnvidia-egl-xcb1"));

    let (sid_dep, sid_rec) = render_nvidia_userspace_depends_and_recommends(
        DebianBase::Sid,
        "cachyos-nvidia-open-dkms-norse",
        "620.85.02",
        "620.85.02-1norse1",
    );
    assert!(sid_dep.contains("libnvidia-egl-xlib1"));
    assert!(sid_dep.contains("libnvidia-egl-xcb1"));
    assert!(!sid_rec.contains("libnvidia-egl-xlib1"));
}

#[test]
fn permitted_fs_enforces_path_confinement_stage_and_script_hygiene() {
    let f = fixture_debian_sid();
    let root = f.sysroot();
    let prof = DistroProfile::detect(&root);

    // Stage 1 permit cannot write privileged system files.
    let stage1 = issue_permit::<AptSourcesDropinWrite>(
        &prof,
        PermitStage::Stage1CorePlan,
        None,
        None,
    )
    .expect("stage1 permit");
    let fs1 = PermittedFs::new(&root, &prof, &stage1);
    assert!(matches!(
        fs1.write_atomic_0644(
            Path::new("/etc/apt/sources.list.d/90-debian-update-test.sources"),
            b"Types: deb\n"
        ),
        Err(ShieldRefusal::InsufficientPermitStage { .. })
    ));

    // Stage 2 permit refuses foreign distro source file `/etc/apt/sources.list.d/mx.list`.
    let stage2 = issue_permit::<AptSourcesDropinWrite>(
        &prof,
        PermitStage::Stage2HelperLiveRoot,
        None,
        None,
    )
    .expect("stage2 permit");
    let fs2 = PermittedFs::new(&root, &prof, &stage2);
    assert!(matches!(
        fs2.write_atomic_0644(Path::new("/etc/apt/sources.list.d/mx.list"), b"deb ...\n"),
        Err(ShieldRefusal::PathOutsidePermitScope { .. })
    ));

    // Limine permit refuses touching Debian's EFI/debian path.
    let lim_permit = issue_permit::<LimineEspAndHookWrite>(
        &prof,
        PermitStage::Stage2HelperLiveRoot,
        None,
        None,
    )
    .expect("limine permit");
    let lim_fs = PermittedFs::new(&root, &prof, &lim_permit);
    assert!(matches!(
        lim_fs.write_atomic_0644(Path::new("/boot/efi/EFI/debian/grubx64.efi"), b"bad"),
        Err(ShieldRefusal::PathOutsidePermitScope { .. })
    ));

    // Script preflight rejects shell script without `set -eu` and accepts compliant script!
    assert!(matches!(
        lim_fs.write_script_0755(
            Path::new("/etc/kernel/postinst.d/zzz-norse-limine"),
            b"#!/bin/sh\necho missing strict mode\n"
        ),
        Err(ShieldRefusal::ScriptPreflightFailed { .. })
    ));
    lim_fs
        .write_script_0755(
            Path::new("/etc/kernel/postinst.d/zzz-norse-limine"),
            b"#!/bin/sh\nset -eu\nexit 0\n",
        )
        .expect("compliant hook script writes cleanly");

    // FstabMountWrite refuses `/recovery` (Pop!_OS recovery partition lock!).
    let fstab_permit =
        issue_permit::<FstabMountWrite>(&prof, PermitStage::Stage2HelperLiveRoot, None, None)
            .expect("fstab permit");
    let fstab_fs = PermittedFs::new(&root, &prof, &fstab_permit);
    assert!(matches!(
        fstab_fs.write_atomic_0644(Path::new("/recovery/evil"), b"x"),
        Err(ShieldRefusal::PathOutsidePermitScope { .. })
    ));
    assert!(disks::validate_mount_point(Path::new("/recovery")).is_err());
}

#[test]
fn nonsystemd_mx25_sysvinit_avoids_systemctl_and_x_systemd_mount_options() {
    let f = fixture_mx25_sysvinit();
    let root = f.sysroot();
    assert!(!distro::effective_systemd(&root));

    // 1. Disks: fstab stanza omits `x-systemd.device-timeout` on SysVinit while keeping `nofail`.
    let (fstab, _) = disks::upsert_managed_fstab_stanza_for_init(
        "",
        DeviceIdKind::Uuid,
        "a1b2c3d4-e5f6-4789-abcd-0123456789ef",
        Path::new("/mnt/games"),
        SupportedFs::Ext4,
        "rw,exec,noatime,nofail,x-systemd.device-timeout=10s",
        10,
        0,
        InitKind::SysVinit,
    )
    .expect("upsert sysv fstab");
    assert!(fstab.contains("nofail"));
    assert!(
        !fstab.contains("x-systemd."),
        "SysVinit fstab must not contain x-systemd.* options: {fstab}"
    );

    // 2. Preview commands for DiskMountAdd, DiskMountRemove, and PrinterSetup emit ZERO systemctl calls!
    let fake = FakeRunner::new();
    let ctx = HelperContext {
        root: &root,
        runner: &fake,
        user_home: None,
        allow_drill_override: false,
    };

    let add_cmds = preview_commands(
        &HelperRequest::DiskMountAdd {
            uuid: "a1b2c3d4-e5f6-4789-abcd-0123456789ef".to_owned(),
            fs_type: "ext4".to_owned(),
            mount_point: PathBuf::from("/mnt/games"),
            preset: "gaming".to_owned(),
            timeout_secs: 10,
            identify_as: "uuid".to_owned(),
            mount_options: None,
            passno: 0,
        },
        &ctx,
    )
    .expect("preview disk-mount-add on sysvinit");
    assert!(add_cmds.iter().all(|c| c.cmd.program != SYSTEMCTL_BIN));

    let rm_cmds = preview_commands(
        &HelperRequest::DiskMountRemove {
            uuid: "a1b2c3d4-e5f6-4789-abcd-0123456789ef".to_owned(),
            mount_point: PathBuf::from("/mnt/games"),
            identify_as: "uuid".to_owned(),
        },
        &ctx,
    )
    .expect("preview disk-mount-remove on sysvinit");
    assert!(rm_cmds.iter().all(|c| c.cmd.program != SYSTEMCTL_BIN));

    let printer_cmds = printers::plan_setup_cups_for_init(&printers::CupsStackStatus::default(), false);
    assert!(printer_cmds.iter().all(|c| c.program != SYSTEMCTL_BIN));
    assert!(printer_cmds.iter().any(|c| c.program == SERVICE_BIN));

    // 3. Enforce distro shield: read-only checks stay open on Pop!_OS while mutating verbs are refused!
    let pop_fixture = fixture_popos("24.04", "noble", "GLIBC_2.39");
    let pop_root = pop_fixture.sysroot();
    assert!(enforce_distro_shield(&HelperRequest::LimineCheckHash, &pop_root).is_ok());
    assert!(enforce_distro_shield(&HelperRequest::SdbootCheck, &pop_root).is_ok());
    assert!(enforce_distro_shield(&HelperRequest::RefindCheck, &pop_root).is_ok());
    assert!(
        enforce_distro_shield(&HelperRequest::ModernizeSources { assume_no: true }, &pop_root)
            .is_ok()
    );
    assert!(
        enforce_distro_shield(&HelperRequest::ModernizeSources { assume_no: false }, &pop_root)
            .is_err()
    );
    assert!(
        enforce_distro_shield(
            &HelperRequest::GrubUpdateCmdline {
                cmdline: "quiet splash".to_owned()
            },
            &pop_root
        )
        .is_err()
    );
    assert!(
        enforce_distro_shield(
            &HelperRequest::NvidiaApply {
                target_version: "550.163.01-2".to_owned()
            },
            &pop_root
        )
        .is_err()
    );
}

#[test]
fn popos_2604_with_pinned_ubuntu_2610_stonking_warngate_and_full_upgrade_hardblock() {
    use debian_update_core::shield::{AptPackageMutate, AptPlanExec};

    let f = fixture_popos("26.04", "resolute", "GLIBC_2.42");
    f.write_file(
        "/etc/apt/sources.list.d/stonking-kernel-pin.sources",
        "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu\nSuites: stonking\nComponents: main restricted\n",
    );
    let root = f.sysroot();
    let profile = DistroProfile::detect(&root);

    assert_eq!(profile.kind, DistroKind::PopOs);
    assert_eq!(profile.base, DebianBase::UbuntuResolute2604);
    assert_eq!(profile.track, DebianTrack::UbuntuFrankenMixed);
    assert!(profile.track.is_franken_mixed());

    assert!(matches!(
        evaluate_shield::<AptPlanExec>(&profile),
        ShieldVerdict::WarnGate {
            warn_code: "franken-mixed-sources",
            ..
        }
    ));
    assert!(matches!(
        evaluate_shield::<AptPackageMutate>(&profile),
        ShieldVerdict::WarnGate {
            warn_code: "franken-mixed-sources",
            ..
        }
    ));
    assert!(matches!(
        allows_auto_full_upgrade(&profile),
        ShieldVerdict::HardBlock {
            block_code: "franken-mixed-full-upgrade",
            ..
        }
    ));

    let fp = "a".repeat(64);
    // Without --allow-mixed-archives -> refused (WarnGate)
    assert!(
        enforce_distro_shield(
            &HelperRequest::ApplyPlan {
                fingerprint_hex: fp.clone(),
                include_flatpak: false,
                include_snap: false,
                defer_nvidia_dkms: false,
                full_upgrade: false,
                allow_mixed_archives: false,
            },
            &root
        )
        .is_err()
    );
    assert!(
        enforce_distro_shield(
            &HelperRequest::InstallHeldSafe {
                order_digest: fp.clone(),
                with_upgrade: true,
                packages: vec!["mesa-vulkan-drivers".to_owned()],
                allow_mixed_archives: false,
                include_flatpak: false,
                include_snap: false,
            },
            &root
        )
        .is_err()
    );
    assert!(
        enforce_distro_shield(
            &HelperRequest::Install {
                packages: vec!["curl".to_owned()],
                allow_mixed_archives: false,
            },
            &root
        )
        .is_err()
    );
    assert!(
        enforce_distro_shield(
            &HelperRequest::Remove {
                packages: vec!["curl".to_owned()],
                allow_mixed_archives: false,
            },
            &root
        )
        .is_err()
    );

    // With --allow-mixed-archives and full_upgrade: false -> ALLOWED
    assert!(
        enforce_distro_shield(
            &HelperRequest::ApplyPlan {
                fingerprint_hex: fp.clone(),
                include_flatpak: false,
                include_snap: false,
                defer_nvidia_dkms: false,
                full_upgrade: false,
                allow_mixed_archives: true,
            },
            &root
        )
        .is_ok()
    );
    assert!(
        enforce_distro_shield(
            &HelperRequest::InstallHeldSafe {
                order_digest: fp.clone(),
                with_upgrade: true,
                packages: vec!["mesa-vulkan-drivers".to_owned()],
                allow_mixed_archives: true,
                include_flatpak: false,
                include_snap: false,
            },
            &root
        )
        .is_ok()
    );
    assert!(
        enforce_distro_shield(
            &HelperRequest::Install {
                packages: vec!["curl".to_owned()],
                allow_mixed_archives: true,
            },
            &root
        )
        .is_ok()
    );
    assert!(
        enforce_distro_shield(
            &HelperRequest::Remove {
                packages: vec!["curl".to_owned()],
                allow_mixed_archives: true,
            },
            &root
        )
        .is_ok()
    );

    // CRITICAL INVARIANT: With --allow-mixed-archives and full_upgrade: true -> STILL HARD-BLOCKED!
    assert!(
        enforce_distro_shield(
            &HelperRequest::ApplyPlan {
                fingerprint_hex: fp,
                include_flatpak: false,
                include_snap: false,
                defer_nvidia_dkms: false,
                full_upgrade: true,
                allow_mixed_archives: true,
            },
            &root
        )
        .is_err(),
        "full-upgrade must remain strictly hard-blocked even with --allow-mixed-archives"
    );
}

#[test]
fn unknown_debian_like_uses_warngate_and_keeps_full_upgrade_hardblocked() {
    use debian_update_core::shield::AptPlanExec;

    let f = FixtureRoot::new("unknown-debian-like");
    f.write_file(
        "/etc/os-release",
        "ID=customos\nID_LIKE=debian\nPRETTY_NAME=\"Custom Debian Derivative\"\n",
    );
    f.mkdir("/run/systemd/system");
    let root = f.sysroot();
    let profile = DistroProfile::detect(&root);
    assert_eq!(profile.kind, DistroKind::UnknownDebianLike);
    assert!(matches!(
        evaluate_shield::<AptPlanExec>(&profile),
        ShieldVerdict::WarnGate {
            warn_code: "unknown-distro",
            ..
        }
    ));

    let fp = "b".repeat(64);
    assert!(
        enforce_distro_shield(
            &HelperRequest::ApplyPlan {
                fingerprint_hex: fp.clone(),
                include_flatpak: false,
                include_snap: false,
                defer_nvidia_dkms: false,
                full_upgrade: false,
                allow_mixed_archives: false,
            },
            &root
        )
        .is_err()
    );
    assert!(
        enforce_distro_shield(
            &HelperRequest::ApplyPlan {
                fingerprint_hex: fp.clone(),
                include_flatpak: false,
                include_snap: false,
                defer_nvidia_dkms: false,
                full_upgrade: false,
                allow_mixed_archives: true,
            },
            &root
        )
        .is_ok()
    );
    assert!(
        enforce_distro_shield(
            &HelperRequest::ApplyPlan {
                fingerprint_hex: fp,
                include_flatpak: false,
                include_snap: false,
                defer_nvidia_dkms: false,
                full_upgrade: true,
                allow_mixed_archives: true,
            },
            &root
        )
        .is_err()
    );
}
