//! Hermetic `SysRoot` Wave 4 test matrix covering:
//! 1. `DesktopKind::Cosmic` detection and portal/greeter conflict gating.
//! 2. `DistroProfile`-aware Hyprland + Noctalia v5 recipes across Debian Testing/Sid,
//!    Debian 13 (Trixie), MX Linux 25 (systemd & SysVinit), LMDE 7/6, Devuan 6/5,
//!    Ubuntu 24.04/25.x/26.04 (+ flavors), Linux Mint 27, Pop!_OS 22.04/24.04/26.04,
//!    and FrankenMixed suites.
//! 3. Forced `mangohud` `DebianNative` (`main`/`universe` + `:i386`, never Arch repack)
//!    on Debian 13, MX 25, LMDE 7, Mint 27, Ubuntu, and Pop!_OS.
//! 4. Pure, RustGuard-gated non-systemd SysVinit service recipes (`lact`, `ananicy-cpp`, `scx`)
//!    modeled on `06_slacky-update-rs`, verified never staged on systemd hosts.
//! 5. DaVinci Resolve `t64` vs pre-`t64` dependency split.

use debian_update_core::curated::{
    ANANICY_CANONICAL_INITD_PATH, ANANICY_STAGED_INITD_PATH, HYPRLAND_NOBLE_OPT_BUNDLE_PREFIX,
    HYPRLAND_TRIXIE_BACKPORTS_PACKAGES, HyprConfigStyle, HyprlandRecipeTier,
    LACT_CANONICAL_INITD_PATH, LACT_STAGED_INITD_PATH, NonSystemdServiceKind,
    SCX_CANONICAL_DBUS_POLICY_PATH, SCX_CANONICAL_INITD_PATH, SCX_STAGED_DBUS_POLICY_PATH,
    SCX_STAGED_INITD_PATH, mmdebstrap_suite_for_distro, plan_hyprland_noctalia_recipe,
    plan_resolve_setup_for_distro, probe_sched_ext_support, render_ananicy_non_systemd_recipe,
    render_hyprland_autostart_for_init, render_hyprland_nonsystemd_session_launcher,
    render_lact_non_systemd_recipe, render_noctalia_chroot_build_plan_for_distro,
    render_scx_non_systemd_recipe, stage_non_systemd_service_recipe, validate_resolve_archive,
};
use debian_update_core::curated_apps::{
    DesktopKind, IsolationStrategy, curated_apps_for_distro, detect_desktop_environments,
    mangohud_arch_repack_permitted, probe_dmem_cgroup_support, resolve_mangohud_policy,
};
use debian_update_core::distro::{
    DebianBase, DistroKind, DistroProfile, InitKind, build_synthetic_elf64_verdef,
};
use debian_update_core::dpkg::Package;
use debian_update_core::noctalia_sync::{
    HYPRLAND_055_LUA_THRESHOLD, HYPRLAND_057_THRESHOLD, PairingVerdict,
    assess_hyprland_noctalia_pairing_for_distro, min_hyprland_version_for_distro,
    noctalia_apt_repo_for_distro,
};
use debian_update_core::shield::{
    AptSourcesDropinWrite, NonSystemdServiceScriptWrite, PermitKind, PermitStage, PermittedFs,
    ShieldRefusal, ShieldVerdict, issue_permit, validate_script_payload,
};
use debian_update_core::sysroot::SysRoot;
use debian_update_core::testkit::TempDir;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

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

    fn profile(&self) -> DistroProfile {
        DistroProfile::detect(&self.sysroot())
    }
}

fn pkg(name: &str) -> Package {
    Package {
        name: name.to_owned(),
        version: "1.0-1".to_owned(),
        arch: "amd64".to_owned(),
        status: "ii ".to_owned(),
        source: name.to_owned(),
    }
}

fn fixture_debian_sid() -> FixtureRoot {
    let f = FixtureRoot::new("w4-debian-sid");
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
    f.with_glibc("GLIBC_2.43");
    f
}

fn fixture_debian_testing() -> FixtureRoot {
    let f = FixtureRoot::new("w4-debian-testing");
    f.write_file(
        "/etc/os-release",
        "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux forky/sid\"\nVERSION_CODENAME=forky\n",
    );
    f.write_file("/etc/debian_version", "forky/sid\n");
    f.write_file(
        "/etc/apt/sources.list.d/debian.sources",
        "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: forky\nComponents: main non-free-firmware\n",
    );
    f.mkdir("/run/systemd/system");
    f.with_glibc("GLIBC_2.43");
    f
}

fn fixture_debian_trixie() -> FixtureRoot {
    let f = FixtureRoot::new("w4-debian-trixie");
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
    f.with_glibc("GLIBC_2.41");
    f
}

fn fixture_debian_bookworm() -> FixtureRoot {
    let f = FixtureRoot::new("w4-debian-bookworm");
    f.write_file(
        "/etc/os-release",
        "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n",
    );
    f.write_file("/etc/debian_version", "12.8\n");
    f.write_file(
        "/etc/apt/sources.list.d/debian.sources",
        "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: bookworm\nComponents: main non-free-firmware\n",
    );
    f.mkdir("/run/systemd/system");
    f.with_glibc("GLIBC_2.36");
    f
}

fn fixture_mx25_systemd() -> FixtureRoot {
    let f = FixtureRoot::new("w4-mx25-systemd");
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
    f.with_glibc("GLIBC_2.41");
    f
}

fn fixture_mx25_sysvinit() -> FixtureRoot {
    let f = FixtureRoot::new("w4-mx25-sysv");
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
    f.with_glibc("GLIBC_2.41");
    f
}

fn fixture_lmde7() -> FixtureRoot {
    let f = FixtureRoot::new("w4-lmde7");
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
    f.with_glibc("GLIBC_2.41");
    f
}

fn fixture_lmde6() -> FixtureRoot {
    let f = FixtureRoot::new("w4-lmde6");
    f.write_file(
        "/etc/os-release",
        "ID=linuxmint\nVERSION_ID=\"6\"\nDEBIAN_CODENAME=bookworm\nPRETTY_NAME=\"LMDE 6 (faye)\"\n",
    );
    f.write_file("/etc/linuxmint/info", "RELEASE=6\nCODENAME=faye\nEDITION=\"LMDE 6\"\n");
    f.mkdir("/run/systemd/system");
    f.with_glibc("GLIBC_2.36");
    f
}

fn fixture_devuan6(init_marker: &str) -> FixtureRoot {
    let f = FixtureRoot::new("w4-devuan6");
    f.write_file(
        "/etc/os-release",
        "ID=devuan\nVERSION_ID=\"6\"\nVERSION_CODENAME=excalibur\nPRETTY_NAME=\"Devuan GNU/Linux 6 (excalibur)\"\n",
    );
    f.write_file("/etc/devuan_version", "excalibur\n");
    match init_marker {
        "openrc" => f.mkdir("/run/openrc"),
        "runit" => f.mkdir("/run/runit"),
        _ => f.write_file("/proc/1/comm", "init\n"),
    }
    f.with_glibc("GLIBC_2.41");
    f
}

fn fixture_devuan5() -> FixtureRoot {
    let f = FixtureRoot::new("w4-devuan5");
    f.write_file(
        "/etc/os-release",
        "ID=devuan\nVERSION_ID=\"5\"\nVERSION_CODENAME=daedalus\nPRETTY_NAME=\"Devuan GNU/Linux 5 (daedalus)\"\n",
    );
    f.write_file("/etc/devuan_version", "daedalus\n");
    f.write_file("/proc/1/comm", "init\n");
    f.with_glibc("GLIBC_2.36");
    f
}

fn fixture_ubuntu(version_id: &str, codename: &str, glibc_tag: &str, flavor_pkg: Option<&str>) -> FixtureRoot {
    let f = FixtureRoot::new("w4-ubuntu");
    f.write_file(
        "/etc/os-release",
        &format!(
            "ID=ubuntu\nVERSION_ID=\"{version_id}\"\nVERSION_CODENAME={codename}\nPRETTY_NAME=\"Ubuntu {version_id}\"\n"
        ),
    );
    f.write_file(
        "/etc/apt/sources.list.d/ubuntu.sources",
        &format!(
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: {codename} {codename}-updates\nComponents: main restricted universe multiverse\n"
        ),
    );
    if let Some(meta) = flavor_pkg {
        f.write_file(
            "/var/lib/dpkg/status",
            &format!("Package: {meta}\nStatus: install ok installed\nVersion: 1.0\n\n"),
        );
    }
    f.mkdir("/run/systemd/system");
    f.with_glibc(glibc_tag);
    f
}

fn fixture_linux_mint_27() -> FixtureRoot {
    let f = FixtureRoot::new("w4-mint27");
    f.write_file(
        "/etc/os-release",
        "ID=linuxmint\nVERSION_ID=\"27\"\nUBUNTU_CODENAME=resolute\nPRETTY_NAME=\"Linux Mint 27 Adrien\"\n",
    );
    f.write_file("/etc/linuxmint/info", "RELEASE=27\nCODENAME=adrien\n");
    f.mkdir("/run/systemd/system");
    f.with_glibc("GLIBC_2.43");
    f
}

fn fixture_popos(version_id: &str, codename: &str, glibc_tag: &str) -> FixtureRoot {
    let f = FixtureRoot::new("w4-popos");
    f.write_file(
        "/etc/os-release",
        &format!(
            "ID=pop\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"{version_id}\"\nUBUNTU_CODENAME={codename}\nPRETTY_NAME=\"Pop!_OS {version_id} LTS\"\n"
        ),
    );
    f.write_file("/etc/kernelstub/configuration", "{\"user\":{}}\n");
    f.write_file(
        "/etc/apt/sources.list.d/system.sources",
        &format!(
            "Types: deb\nURIs: http://apt.pop-os.org/ubuntu\nSuites: {codename}\nComponents: main restricted universe multiverse\n"
        ),
    );
    f.mkdir("/run/systemd/system");
    f.with_glibc(glibc_tag);
    f
}

fn fixture_franken_mixed() -> FixtureRoot {
    let f = FixtureRoot::new("w4-franken");
    f.write_file(
        "/etc/os-release",
        "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n",
    );
    f.write_file(
        "/etc/apt/sources.list.d/debian.sources",
        "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: trixie sid\nComponents: main\n",
    );
    f.mkdir("/run/systemd/system");
    f.with_glibc("GLIBC_2.41");
    f
}

// ---------------------------------------------------------------------------
// 1. DesktopKind::Cosmic detection & conflict gating
// ---------------------------------------------------------------------------

#[test]
fn desktop_kind_cosmic_detected_accurately_and_blocks_hyprland_recipe() {
    let env_cosmic = detect_desktop_environments(Some("COSMIC"), None, &[]);
    assert!(env_cosmic.contains(&DesktopKind::Cosmic));
    assert_eq!(DesktopKind::Cosmic.label(), "COSMIC");

    let session_cosmic = detect_desktop_environments(
        Some("pop:COSMIC"),
        Some("/usr/share/wayland-sessions/cosmic.desktop"),
        &[],
    );
    assert!(session_cosmic.contains(&DesktopKind::Cosmic));

    let pkg_cosmic = detect_desktop_environments(
        None,
        None,
        &[pkg("cosmic-comp"), pkg("xdg-desktop-portal-cosmic")],
    );
    assert!(pkg_cosmic.contains(&DesktopKind::Cosmic));

    // Pop!_OS 22.04 GNOME must NOT be misclassified as COSMIC.
    let pop_gnome = detect_desktop_environments(Some("pop:GNOME"), None, &[pkg("gnome-shell")]);
    assert!(pop_gnome.contains(&DesktopKind::Gnome));
    assert!(!pop_gnome.contains(&DesktopKind::Cosmic));

    // Even on Debian Sid, presence of COSMIC desktop triggers a hard block to avoid portal collisions.
    let sid = fixture_debian_sid().profile();
    let recipe = plan_hyprland_noctalia_recipe(&sid, &pkg_cosmic);
    assert_eq!(recipe.tier, HyprlandRecipeTier::Blocked);
    assert!(matches!(
        recipe.verdict,
        ShieldVerdict::HardBlock {
            block_code: "cosmic-desktop-portal-conflict",
            ..
        }
    ));
}

// ---------------------------------------------------------------------------
// 2. Distro-aware Hyprland + Noctalia v5 matrix
// ---------------------------------------------------------------------------

#[test]
fn hyprland_noctalia_ootb_native_on_debian_testing_and_sid() {
    let empty_desktops = BTreeSet::new();
    for (profile, expected_suite) in [
        (fixture_debian_testing().profile(), "forky"),
        (fixture_debian_sid().profile(), "sid"),
    ] {
        let recipe = plan_hyprland_noctalia_recipe(&profile, &empty_desktops);
        assert_eq!(recipe.tier, HyprlandRecipeTier::OotbNative);
        assert_eq!(recipe.verdict, ShieldVerdict::Allow);
        assert_eq!(recipe.apt_target_release, None);
        assert_eq!(recipe.required_archive_component, Some("main"));
        assert!(!recipe.requires_seatd_elogind_dbus_run_session);
        assert!(!recipe.omit_uwsm);
        assert_eq!(recipe.min_hyprland_version, "0.57.0");
        assert!(recipe.session_launcher_script.is_none());

        let noc = recipe.noctalia_apt_source.expect("noctalia apt source");
        assert_eq!(noc.suite, "unstable");
        assert_eq!(
            noc.dropin_path,
            "/etc/apt/sources.list.d/noctalia-unstable.sources"
        );
        assert_eq!(noc.mmdebstrap_fallback_suite, expected_suite);
        assert!(AptSourcesDropinWrite::allows_target_path(
            Path::new(noc.dropin_path),
            &profile
        ));
        assert_eq!(
            min_hyprland_version_for_distro(&profile),
            HYPRLAND_057_THRESHOLD
        );

        let pairing = assess_hyprland_noctalia_pairing_for_distro(
            &profile,
            Some("0.57.2+ds-1"),
            Some("5.6.0-1"),
            None,
        );
        assert_eq!(pairing.verdict, PairingVerdict::Aligned);
        assert!(!pairing.rebuild_needed);
    }
}

#[test]
fn hyprland_noctalia_trixie_backports_on_debian13_mx25_systemd_and_lmde7() {
    let empty_desktops = BTreeSet::new();
    for profile in [
        fixture_debian_trixie().profile(),
        fixture_mx25_systemd().profile(),
        fixture_lmde7().profile(),
    ] {
        assert_eq!(profile.base, DebianBase::Trixie13);
        assert!(profile.init.is_systemd());

        let recipe = plan_hyprland_noctalia_recipe(&profile, &empty_desktops);
        assert_eq!(recipe.tier, HyprlandRecipeTier::BackportsOrRepoRecipe);
        assert!(recipe.verdict.is_allowed_immediately());
        assert_eq!(recipe.apt_target_release, Some("trixie-backports"));
        assert_eq!(recipe.required_archive_component, Some("main"));
        assert_eq!(recipe.min_hyprland_version, "0.55.0");
        assert!(!recipe.requires_seatd_elogind_dbus_run_session);
        assert!(!recipe.omit_uwsm);

        for expected_pkg in [
            "hyprland",
            "xdg-desktop-portal-hyprland",
            "hyprlock",
            "hypridle",
            "hyprpaper",
            "hyprpolkitagent",
        ] {
            assert!(
                recipe.backports_packages.contains(&expected_pkg),
                "{} missing backports package '{expected_pkg}'",
                profile.kind.display_name()
            );
        }
        assert_eq!(
            recipe.backports_packages,
            HYPRLAND_TRIXIE_BACKPORTS_PACKAGES
        );

        let noc = recipe.noctalia_apt_source.expect("noctalia-trixie.sources");
        assert_eq!(noc.suite, "trixie");
        assert_eq!(
            noc.dropin_path,
            "/etc/apt/sources.list.d/noctalia-trixie.sources"
        );
        assert!(noc.sources_content.contains("https://pkg.noctalia.dev/apt"));
        assert!(noc.sources_content.contains("Suites: trixie"));
        assert!(AptSourcesDropinWrite::allows_target_path(
            Path::new(noc.dropin_path),
            &profile
        ));

        // 0.55.2+ds-1~bpo13+1 from trixie-backports aligns cleanly with Noctalia 5.6.0.
        assert_eq!(
            min_hyprland_version_for_distro(&profile),
            HYPRLAND_055_LUA_THRESHOLD
        );
        let aligned = assess_hyprland_noctalia_pairing_for_distro(
            &profile,
            Some("0.55.2+ds-1~bpo13+1"),
            Some("5.6.0-1"),
            None,
        );
        assert_eq!(aligned.verdict, PairingVerdict::Aligned);
        assert!(!aligned.rebuild_needed);

        // Older 0.54.0 flags MinorSkewWarn guiding user to trixie-backports.
        let old = assess_hyprland_noctalia_pairing_for_distro(
            &profile,
            Some("0.54.0+ds-1"),
            Some("5.6.0-1"),
            None,
        );
        assert_eq!(old.verdict, PairingVerdict::MinorSkewWarn);
        assert!(old.summary.contains("trixie-backports"));

        // mmdebstrap fallback plan targets trixie.
        let chroot = render_noctalia_chroot_build_plan_for_distro(
            &profile,
            "5.6.0",
            "amd64",
            &"a".repeat(64),
            Some(4_194_304),
        )
        .expect("trixie chroot plan");
        assert_eq!(chroot.suite, "trixie");
        assert!(chroot.steps.iter().any(|s| s.contains(" trixie <workdir>/chroot")));
    }
}

#[test]
fn hyprland_noctalia_resolute_universe_on_ubuntu2604_kubuntu_and_mint27() {
    let empty_desktops = BTreeSet::new();
    let profiles = [
        fixture_ubuntu("26.04", "resolute", "GLIBC_2.43", None).profile(),
        fixture_ubuntu("26.04", "resolute", "GLIBC_2.43", Some("kubuntu-desktop")).profile(),
        fixture_linux_mint_27().profile(),
    ];

    assert_eq!(profiles[0].kind, DistroKind::Ubuntu);
    assert_eq!(profiles[1].kind, DistroKind::Kubuntu);
    assert_eq!(profiles[2].kind, DistroKind::LinuxMint);

    for profile in profiles {
        assert_eq!(profile.base, DebianBase::UbuntuResolute2604);
        let recipe = plan_hyprland_noctalia_recipe(&profile, &empty_desktops);
        assert_eq!(recipe.tier, HyprlandRecipeTier::BackportsOrRepoRecipe);
        assert!(recipe.verdict.is_allowed_immediately());
        assert_eq!(recipe.apt_target_release, None);
        assert_eq!(recipe.required_archive_component, Some("universe"));
        assert_eq!(recipe.min_hyprland_version, "0.53.0");
        assert_eq!(recipe.config_style, HyprConfigStyle::Conf);

        let noc = recipe
            .noctalia_apt_source
            .expect("noctalia-resolute.sources");
        assert_eq!(noc.suite, "resolute");
        assert_eq!(
            noc.dropin_path,
            "/etc/apt/sources.list.d/noctalia-resolute.sources"
        );
        assert!(noc.sources_content.contains("Suites: resolute"));
        assert!(AptSourcesDropinWrite::allows_target_path(
            Path::new(noc.dropin_path),
            &profile
        ));

        let aligned = assess_hyprland_noctalia_pairing_for_distro(
            &profile,
            Some("0.53.3+ds-4"),
            Some("5.6.0-1"),
            None,
        );
        assert_eq!(aligned.verdict, PairingVerdict::Aligned);

        let chroot = render_noctalia_chroot_build_plan_for_distro(
            &profile,
            "5.6.0",
            "amd64",
            &"b".repeat(64),
            Some(4_194_304),
        )
        .expect("resolute chroot plan");
        assert_eq!(chroot.suite, "resolute");
    }

    // Kubuntu 26.10 (Stonking) ships Hyprland 0.56.x (Lua) + noctalia-stonking.sources.
    let stonking_kubuntu =
        fixture_ubuntu("26.10", "stonking", "GLIBC_2.43", Some("kubuntu-desktop")).profile();
    assert_eq!(stonking_kubuntu.kind, DistroKind::Kubuntu);
    assert_eq!(stonking_kubuntu.base, DebianBase::UbuntuStonking2610);
    let stonking_recipe = plan_hyprland_noctalia_recipe(&stonking_kubuntu, &empty_desktops);
    assert_eq!(stonking_recipe.tier, HyprlandRecipeTier::BackportsOrRepoRecipe);
    assert_eq!(stonking_recipe.min_hyprland_version, "0.56.0");
    assert_eq!(stonking_recipe.config_style, HyprConfigStyle::Lua);
    let stonking_noc = stonking_recipe
        .noctalia_apt_source
        .expect("noctalia-stonking.sources");
    assert_eq!(stonking_noc.suite, "stonking");
}

#[test]
fn hyprland_noctalia_experimental_gate_on_mx25_sysvinit_and_devuan6() {
    let empty_desktops = BTreeSet::new();
    for profile in [
        fixture_mx25_sysvinit().profile(),
        fixture_devuan6("sysv").profile(),
        fixture_devuan6("openrc").profile(),
        fixture_devuan6("runit").profile(),
    ] {
        assert!(!profile.init.is_systemd());
        let recipe = plan_hyprland_noctalia_recipe(&profile, &empty_desktops);
        assert_eq!(recipe.tier, HyprlandRecipeTier::ExperimentalNonSystemd);
        assert!(matches!(
            recipe.verdict,
            ShieldVerdict::WarnGate {
                warn_code: "hyprland-nonsystemd-experimental",
                ..
            }
        ));
        assert_eq!(recipe.apt_target_release, Some("trixie-backports"));
        assert!(recipe.requires_seatd_elogind_dbus_run_session);
        assert!(recipe.omit_uwsm);
        assert!(recipe.session_packages.contains(&"seatd"));
        assert!(recipe.session_packages.contains(&"elogind"));
        assert!(recipe.session_packages.contains(&"dbus-bin"));
        assert!(!recipe.session_packages.contains(&"uwsm"));
        assert!(recipe.omitted_packages.contains(&"uwsm"));

        let launcher = recipe
            .session_launcher_script
            .as_deref()
            .expect("non-systemd launcher script");
        assert!(launcher.contains("dbus-run-session"));
        assert!(!launcher.contains("systemctl"));
        assert!(!launcher.contains("exec uwsm"));
        validate_script_payload(
            "hyprland-launcher-check",
            Path::new("/usr/local/bin/start-hyprland-session"),
            launcher.as_bytes(),
        )
        .expect("launcher passes RustGuard script hygiene");

        // Autostart on non-systemd omits `--systemd` and `systemctl --user`.
        let autostart = render_hyprland_autostart_for_init(profile.init, false);
        assert!(!autostart.contains("--systemd"));
        assert!(!autostart.contains("systemctl --user"));
        assert!(autostart.contains("dbus-update-activation-environment WAYLAND_DISPLAY"));
    }

    // Sanity check standalone renderer and systemd vs non-systemd autostart split.
    let direct = render_hyprland_nonsystemd_session_launcher();
    assert!(direct.contains("dbus-run-session"));
    let systemd_autostart = render_hyprland_autostart_for_init(InitKind::Systemd, false);
    assert!(systemd_autostart.contains("--systemd"));
    assert!(systemd_autostart.contains("systemctl --user"));
}

#[test]
fn hyprland_noctalia_hard_blocked_on_popos_bookworm_lmde6_devuan5_ubuntu24_25_and_franken() {
    let empty_desktops = BTreeSet::new();
    let blocked_cases = [
        ("Pop!_OS 22.04", fixture_popos("22.04", "jammy", "GLIBC_2.35").profile(), "popos-cosmic-hyprland-blocked"),
        ("Pop!_OS 24.04 COSMIC", fixture_popos("24.04", "noble", "GLIBC_2.39").profile(), "popos-cosmic-hyprland-blocked"),
        ("Pop!_OS 26.04 COSMIC", fixture_popos("26.04", "resolute", "GLIBC_2.43").profile(), "popos-cosmic-hyprland-blocked"),
        ("LMDE 6", fixture_lmde6().profile(), "bookworm-hyprland-unsupported"),
        ("Devuan 5", fixture_devuan5().profile(), "bookworm-hyprland-unsupported"),
        ("Debian 12", fixture_debian_bookworm().profile(), "bookworm-hyprland-unsupported"),
        ("Ubuntu 22.04", fixture_ubuntu("22.04", "jammy", "GLIBC_2.35", None).profile(), "ubuntu-base-hyprland-unsupported"),
        ("Ubuntu 25.10", fixture_ubuntu("25.10", "questing", "GLIBC_2.42", None).profile(), "ubuntu-base-hyprland-unsupported"),
        ("FrankenMixed", fixture_franken_mixed().profile(), "franken-mixed-sources"),
    ];

    for (label, profile, expected_code) in blocked_cases {
        let recipe = plan_hyprland_noctalia_recipe(&profile, &empty_desktops);
        assert_eq!(recipe.tier, HyprlandRecipeTier::Blocked, "{label} must be blocked");
        match &recipe.verdict {
            ShieldVerdict::HardBlock { block_code, reason, .. } => {
                assert_eq!(*block_code, expected_code, "{label} block_code mismatch");
                if profile.kind == DistroKind::PopOs {
                    assert!(reason.contains("cosmic-greeter"), "{label}: {reason}");
                    assert!(
                        reason.contains("xdg-desktop-portal-cosmic"),
                        "{label}: {reason}"
                    );
                }
            }
            other => panic!("{label} expected HardBlock, got {other:?}"),
        }
        assert!(recipe.noctalia_apt_source.is_none());
        assert!(
            noctalia_apt_repo_for_distro(&profile).is_err(),
            "{label} noctalia_apt_repo_for_distro must refuse"
        );
    }

    // Ubuntu 24.04 (Noble) uses IsolatedOptBundle (/opt/norse-apps/hyprland-noctalia/) with WarnGate.
    let noble = fixture_ubuntu("24.04", "noble", "GLIBC_2.39", None).profile();
    let noble_recipe = plan_hyprland_noctalia_recipe(&noble, &empty_desktops);
    assert_eq!(noble_recipe.tier, HyprlandRecipeTier::IsolatedOptBundle);
    assert_eq!(
        noble_recipe.opt_bundle_prefix,
        Some(HYPRLAND_NOBLE_OPT_BUNDLE_PREFIX)
    );
    assert!(matches!(
        noble_recipe.verdict,
        ShieldVerdict::WarnGate {
            warn_code: "noble-isolated-opt-bundle",
            ..
        }
    ));
    assert!(noble_recipe.noctalia_apt_source.is_none());
    assert!(noctalia_apt_repo_for_distro(&noble).is_err());
}

// ---------------------------------------------------------------------------
// 3. Forced MangoHud DebianNative (+ :i386, never Arch repack) across matrix
// ---------------------------------------------------------------------------

#[test]
fn mangohud_forced_debian_native_never_arch_repack_outside_pure_sid() {
    let forced_native_profiles = [
        ("Debian 13 Trixie", fixture_debian_trixie().profile(), "main"),
        ("Debian Testing", fixture_debian_testing().profile(), "main"),
        ("MX 25 systemd", fixture_mx25_systemd().profile(), "main"),
        ("MX 25 SysVinit", fixture_mx25_sysvinit().profile(), "main"),
        ("LMDE 7", fixture_lmde7().profile(), "main"),
        ("LMDE 6", fixture_lmde6().profile(), "main"),
        ("Devuan 6", fixture_devuan6("sysv").profile(), "main"),
        ("Devuan 5", fixture_devuan5().profile(), "main"),
        ("Linux Mint 27", fixture_linux_mint_27().profile(), "universe"),
        ("Ubuntu 24.04", fixture_ubuntu("24.04", "noble", "GLIBC_2.39", None).profile(), "universe"),
        ("Ubuntu 25.10", fixture_ubuntu("25.10", "questing", "GLIBC_2.42", None).profile(), "universe"),
        ("Ubuntu 26.04", fixture_ubuntu("26.04", "resolute", "GLIBC_2.43", None).profile(), "universe"),
        ("Kubuntu 26.04", fixture_ubuntu("26.04", "resolute", "GLIBC_2.43", Some("kubuntu-desktop")).profile(), "universe"),
        ("Pop!_OS 22.04", fixture_popos("22.04", "jammy", "GLIBC_2.35").profile(), "universe"),
        ("Pop!_OS 24.04", fixture_popos("24.04", "noble", "GLIBC_2.39").profile(), "universe"),
        ("Pop!_OS 26.04", fixture_popos("26.04", "resolute", "GLIBC_2.43").profile(), "universe"),
    ];

    for (label, profile, expected_component) in forced_native_profiles {
        let policy = resolve_mangohud_policy(&profile);
        assert_eq!(
            policy.strategy,
            IsolationStrategy::DebianNative,
            "{label} must force DebianNative"
        );
        assert_eq!(policy.packages, &["mangohud", "mangohud:i386"]);
        assert_eq!(policy.archive_component, expected_component, "{label}");
        assert!(
            !policy.allow_arch_repack,
            "{label} must NEVER permit Arch/CachyOS mangohud repack"
        );
        assert!(
            !mangohud_arch_repack_permitted(&profile),
            "{label} mangohud_arch_repack_permitted must be false"
        );
        assert!(policy.verdict.is_allowed_immediately(), "{label}");
    }

    // Pure Debian Sid defaults to DebianNative too, and is the ONLY host permitting optional Arch repack.
    let sid = fixture_debian_sid().profile();
    let sid_policy = resolve_mangohud_policy(&sid);
    assert_eq!(sid_policy.strategy, IsolationStrategy::DebianNative);
    assert!(sid_policy.allow_arch_repack);
    assert!(mangohud_arch_repack_permitted(&sid));

    // FrankenMixed blocks MangoHud cleanly.
    let franken = fixture_franken_mixed().profile();
    let franken_policy = resolve_mangohud_policy(&franken);
    assert!(franken_policy.verdict.is_blocked());
    assert!(!franken_policy.allow_arch_repack);

    // `curated_apps_for_distro` reflects non-systemd LACT note on MX 25 SysVinit.
    let mx_sysv_root = fixture_mx25_sysvinit();
    let mx_sysv = mx_sysv_root.profile();
    let dmem = probe_dmem_cgroup_support(&mx_sysv_root.sysroot(), Some("amdgpu"), None, None);
    let views = curated_apps_for_distro(&mx_sysv, &BTreeSet::new(), &dmem);
    let mh_view = views.iter().find(|v| v.spec.id == "mangohud").expect("mangohud view");
    assert!(mh_view.eligible);
    assert!(mh_view.status_note.contains("DebianNative"));
    let lact_view = views.iter().find(|v| v.spec.id == "lact").expect("lact view");
    assert!(lact_view.status_note.contains("/etc/init.d/lactd"));
}

// ---------------------------------------------------------------------------
// 4. RustGuard-gated Non-Systemd SysVinit Service Recipes (lact, ananicy-cpp, scx)
// ---------------------------------------------------------------------------

#[test]
fn non_systemd_recipes_hard_blocked_on_all_systemd_hosts() {
    let systemd_fixtures = [
        ("Debian Sid", fixture_debian_sid()),
        ("Debian Trixie", fixture_debian_trixie()),
        ("MX 25 systemd", fixture_mx25_systemd()),
        ("LMDE 7", fixture_lmde7()),
        ("Ubuntu 26.04", fixture_ubuntu("26.04", "resolute", "GLIBC_2.43", None)),
        ("Linux Mint 27", fixture_linux_mint_27()),
        ("Pop!_OS 24.04", fixture_popos("24.04", "noble", "GLIBC_2.39")),
    ];

    for (label, fx) in systemd_fixtures {
        fx.mkdir("/sys/kernel/sched_ext");
        let root = fx.sysroot();
        let profile = DistroProfile::detect(&root);
        assert!(profile.init.is_systemd(), "{label} must be systemd");

        assert!(
            matches!(
                render_lact_non_systemd_recipe(&profile),
                Err(ShieldRefusal::DistroBlocked {
                    code: "systemd-active-forbids-sysv-adapter",
                    ..
                })
            ),
            "{label} must block lact SysVinit recipe"
        );
        assert!(
            matches!(
                render_ananicy_non_systemd_recipe(&profile),
                Err(ShieldRefusal::DistroBlocked {
                    code: "systemd-active-forbids-sysv-adapter",
                    ..
                })
            ),
            "{label} must block ananicy-cpp SysVinit recipe"
        );
        assert!(
            matches!(
                render_scx_non_systemd_recipe(&profile, &root),
                Err(ShieldRefusal::DistroBlocked {
                    code: "systemd-active-forbids-sysv-adapter",
                    ..
                })
            ),
            "{label} must block scx SysVinit recipe"
        );
        assert!(
            issue_permit::<NonSystemdServiceScriptWrite>(
                &profile,
                PermitStage::Stage2HelperLiveRoot,
                None,
                None,
            )
            .is_err(),
            "{label} must never mint NonSystemdServiceScriptWrite permit"
        );
    }
}

#[test]
fn non_systemd_lact_ananicy_and_scx_recipes_render_and_stage_cleanly_on_mx25_sysv_and_devuan6() {
    for (label, fx) in [
        ("MX 25 SysVinit", fixture_mx25_sysvinit()),
        ("Devuan 6 SysVinit", fixture_devuan6("sysv")),
        ("Devuan 6 OpenRC", fixture_devuan6("openrc")),
        ("Devuan 6 runit", fixture_devuan6("runit")),
    ] {
        // Without sched_ext, scx recipe fails closed with AbiOrHardwareIncompatible.
        let root_no_scx = fx.sysroot();
        let profile_no_scx = DistroProfile::detect(&root_no_scx);
        assert!(!profile_no_scx.init.is_systemd(), "{label}");
        assert!(
            matches!(
                render_scx_non_systemd_recipe(&profile_no_scx, &root_no_scx),
                Err(ShieldRefusal::AbiOrHardwareIncompatible { .. })
            ),
            "{label}: scx must fail closed when sched_ext is absent"
        );

        // Enable /sys/kernel/sched_ext and re-detect profile.
        fx.mkdir("/sys/kernel/sched_ext");
        let root = fx.sysroot();
        let profile = DistroProfile::detect(&root);
        assert!(profile.kernel_has_sched_ext);

        // 1. LACT recipe
        let lact = render_lact_non_systemd_recipe(&profile).expect("lact recipe");
        assert_eq!(lact.kind, NonSystemdServiceKind::Lact);
        assert_eq!(lact.canonical_initd_path, LACT_CANONICAL_INITD_PATH);
        assert_eq!(lact.staged_initd_path, LACT_STAGED_INITD_PATH);
        assert!(lact.initd_script.contains("### BEGIN INIT INFO"));
        assert!(lact.initd_script.contains("lactd"));
        assert!(lact.initd_script.contains("/usr/bin/lact"));
        assert!(lact.initd_script.contains("/run/lactd.sock"));
        assert!(lact.initd_script.contains("if [ -d /run/systemd/system ]; then"));
        assert!(lact.initd_script.contains("upgrade-restart"));
        let upgrade_guard = lact
            .upgrade_guard_script
            .as_deref()
            .expect("lact upgrade restart guard");
        assert!(upgrade_guard.contains(r#"[ "$(pwd -P)" = "/" ]"#));
        assert!(upgrade_guard.contains(r#"pgrep -f "/usr/bin/lact daemon""#));
        validate_script_payload(
            NonSystemdServiceScriptWrite::ID,
            Path::new(lact.staged_initd_path),
            lact.initd_script.as_bytes(),
        )
        .expect("lact initd script hygiene");
        validate_script_payload(
            NonSystemdServiceScriptWrite::ID,
            Path::new("/usr/libexec/lact-upgrade-guard"),
            upgrade_guard.as_bytes(),
        )
        .expect("lact upgrade guard hygiene");

        // 2. Ananicy-Cpp recipe
        let ananicy = render_ananicy_non_systemd_recipe(&profile).expect("ananicy recipe");
        assert_eq!(ananicy.kind, NonSystemdServiceKind::AnanicyCpp);
        assert_eq!(ananicy.canonical_initd_path, ANANICY_CANONICAL_INITD_PATH);
        assert_eq!(ananicy.staged_initd_path, ANANICY_STAGED_INITD_PATH);
        assert!(ananicy.initd_script.contains("### BEGIN INIT INFO"));
        assert!(ananicy.initd_script.contains("start --manual-scanning"));
        assert!(ananicy.initd_script.contains("--force-remove-semaphore"));
        assert!(ananicy.initd_script.contains("/dev/shm/sem.*ananicy*"));
        assert!(ananicy.initd_script.contains("tracefs"));
        assert!(ananicy.initd_script.contains("/sys/kernel/tracing"));
        assert!(ananicy.initd_script.contains("if [ -d /run/systemd/system ]; then"));
        validate_script_payload(
            NonSystemdServiceScriptWrite::ID,
            Path::new(ananicy.staged_initd_path),
            ananicy.initd_script.as_bytes(),
        )
        .expect("ananicy initd script hygiene");

        // 3. SCX recipe
        let scx = render_scx_non_systemd_recipe(&profile, &root).expect("scx recipe");
        assert_eq!(scx.kind, NonSystemdServiceKind::ScxLoader);
        assert_eq!(scx.canonical_initd_path, SCX_CANONICAL_INITD_PATH);
        assert_eq!(scx.staged_initd_path, SCX_STAGED_INITD_PATH);
        assert_eq!(
            scx.canonical_dbus_policy_path,
            Some(SCX_CANONICAL_DBUS_POLICY_PATH)
        );
        assert_eq!(
            scx.staged_dbus_policy_path,
            Some(SCX_STAGED_DBUS_POLICY_PATH)
        );
        assert!(!scx.canonical_dbus_policy_path.unwrap().starts_with("/etc/dbus-1/"));
        assert!(scx.initd_script.contains("### BEGIN INIT INFO"));
        assert!(scx.initd_script.contains("Required-Start:    $local_fs $syslog dbus"));
        assert!(scx.initd_script.contains("/sys/kernel/sched_ext"));
        assert!(scx.initd_script.contains("debugfs"));
        assert!(scx.initd_script.contains("/sys/kernel/debug"));
        assert!(scx.initd_script.contains("/usr/bin/scx_loader"));
        assert!(scx.initd_script.contains("if [ -d /run/systemd/system ]; then"));
        let dbus_xml = scx.dbus_policy_xml.as_deref().expect("scx dbus xml");
        assert!(dbus_xml.contains("<busconfig>"));
        assert!(dbus_xml.contains("org.scx.Loader"));
        let toml = scx.loader_config_toml.as_deref().expect("scx_loader.toml");
        assert!(toml.contains("default_scheduler = \"scx_lavd\""));
        assert!(toml.contains("--autopilot"));
        validate_script_payload(
            NonSystemdServiceScriptWrite::ID,
            Path::new(scx.staged_initd_path),
            scx.initd_script.as_bytes(),
        )
        .expect("scx initd script hygiene");

        // Stage 1 permit MUST be rejected by PermittedFs writes!
        let stage1_permit = issue_permit::<NonSystemdServiceScriptWrite>(
            &profile,
            PermitStage::Stage1CorePlan,
            None,
            None,
        )
        .expect("stage 1 permit");
        let pfs_s1 = PermittedFs::new(&root, &profile, &stage1_permit);
        assert!(matches!(
            stage_non_systemd_service_recipe(&pfs_s1, &lact),
            Err(ShieldRefusal::InsufficientPermitStage { .. })
        ));

        // Stage 2 permit atomically stages all three recipes into SysRoot with 0755/0644 modes.
        let stage2_permit = issue_permit::<NonSystemdServiceScriptWrite>(
            &profile,
            PermitStage::Stage2HelperLiveRoot,
            None,
            None,
        )
        .expect("stage 2 permit");
        let pfs_s2 = PermittedFs::new(&root, &profile, &stage2_permit);

        for recipe in [&lact, &ananicy, &scx] {
            let written =
                stage_non_systemd_service_recipe(&pfs_s2, recipe).expect("stage recipe");
            assert!(written.iter().any(|p| p == Path::new(recipe.staged_initd_path)));
            let initd_host = root.path(recipe.staged_initd_path);
            let mode = fs::metadata(&initd_host).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "{label} {} mode", recipe.staged_initd_path);
        }
        assert!(root.path(SCX_STAGED_DBUS_POLICY_PATH).is_file());
    }
}

#[test]
fn sched_ext_probe_detects_boot_config_and_module_config_fallback() {
    let fx = fixture_mx25_sysvinit();
    let probe_empty = probe_sched_ext_support(&fx.sysroot());
    assert!(!probe_empty.available);

    // Uncompressed Debian /boot/config-* with CONFIG_SCHED_CLASS_EXT=y unlocks scx.
    fx.write_file(
        "/boot/config-6.18.0-cachyos-bore",
        "CONFIG_BPF=y\nCONFIG_SCHED_CLASS_EXT=y\n",
    );
    let probe_boot = probe_sched_ext_support(&fx.sysroot());
    assert!(probe_boot.available);
    assert!(!probe_boot.sysfs_present);
    assert_eq!(
        probe_boot.boot_config_matches,
        vec!["/boot/config-6.18.0-cachyos-bore".to_owned()]
    );

    let profile = fx.profile();
    let scx = render_scx_non_systemd_recipe(&profile, &fx.sysroot())
        .expect("scx allowed when /boot/config-* has CONFIG_SCHED_CLASS_EXT=y");
    assert_eq!(scx.service_name, "scx-loader");

    // Separate fixture testing /lib/modules/<kver>/build/.config fallback.
    let fx_mod = fixture_devuan6("sysv");
    fx_mod.write_file(
        "/lib/modules/6.18.0-cachyos/build/.config",
        "# Kernel config\nCONFIG_SCHED_CLASS_EXT=y\n",
    );
    let probe_mod = probe_sched_ext_support(&fx_mod.sysroot());
    assert!(probe_mod.available);
    assert_eq!(
        probe_mod.module_config_matches,
        vec!["/lib/modules/6.18.0-cachyos/build/.config".to_owned()]
    );
}

// ---------------------------------------------------------------------------
// 5. DaVinci Resolve t64 vs pre-t64 split & mmdebstrap suite mapping
// ---------------------------------------------------------------------------

#[test]
fn resolve_t64_split_and_mmdebstrap_suite_mapping() {
    let archive =
        validate_resolve_archive(Path::new("DaVinci_Resolve_Studio_19.1.2_Linux.zip"))
            .expect("valid archive");

    // Pre-t64 bases: Bookworm (LMDE 6 / Devuan 5) & Pop!_OS 22.04 (Jammy).
    for profile in [
        fixture_lmde6().profile(),
        fixture_devuan5().profile(),
        fixture_popos("22.04", "jammy", "GLIBC_2.35").profile(),
    ] {
        let plan = plan_resolve_setup_for_distro(&archive, true, &profile);
        assert!(plan.apt_dependencies.contains(&"libapr1".to_owned()));
        assert!(plan.apt_dependencies.contains(&"libaprutil1".to_owned()));
        assert!(plan.apt_dependencies.contains(&"libasound2".to_owned()));
        assert!(!plan.apt_dependencies.contains(&"libapr1t64".to_owned()));
    }

    // t64 bases: Debian 13 (Trixie), MX 25, LMDE 7, Ubuntu 24.04/26.04, Sid.
    for profile in [
        fixture_debian_trixie().profile(),
        fixture_mx25_systemd().profile(),
        fixture_lmde7().profile(),
        fixture_ubuntu("26.04", "resolute", "GLIBC_2.43", None).profile(),
        fixture_debian_sid().profile(),
    ] {
        let plan = plan_resolve_setup_for_distro(&archive, true, &profile);
        assert!(plan.apt_dependencies.contains(&"libapr1t64".to_owned()));
        assert!(plan.apt_dependencies.contains(&"libaprutil1t64".to_owned()));
        assert!(plan.apt_dependencies.contains(&"libasound2t64".to_owned()));
    }

    // mmdebstrap suite mapping.
    assert_eq!(mmdebstrap_suite_for_distro(&fixture_debian_sid().profile()), Some("sid"));
    assert_eq!(mmdebstrap_suite_for_distro(&fixture_debian_testing().profile()), Some("forky"));
    assert_eq!(mmdebstrap_suite_for_distro(&fixture_debian_trixie().profile()), Some("trixie"));
    assert_eq!(mmdebstrap_suite_for_distro(&fixture_mx25_sysvinit().profile()), Some("trixie"));
    assert_eq!(mmdebstrap_suite_for_distro(&fixture_linux_mint_27().profile()), Some("resolute"));
    assert_eq!(mmdebstrap_suite_for_distro(&fixture_lmde6().profile()), None);
    assert_eq!(mmdebstrap_suite_for_distro(&fixture_franken_mixed().profile()), None);
}
