//! Hermetic `SysRoot` integration tests for Wave 5 First-Class Distro Support:
//! - Linux Mint 27 «Adrien» (Zero-Glitch Christmas Eve checklist)
//! - Ubuntu 26.04 LTS «Resolute», Kubuntu 26.04 LTS, Ubuntu 26.10 «Stonking»
//! - Pop!_OS 24.04 LTS & Pop!_OS 26.04 LTS (COSMIC)
//! - MX Linux 25 & LMDE 7 direct Debian derivatives
//! - Strict two-way isolation proving pure Debian stays 100% strict and cross-distro contamination
//!   is caught in both directions.

use debian_update_core::apt;
use debian_update_core::distro::{DistroKind, DistroProfile};
use debian_update_core::doctor::{self, CheckStatus, DoctorContext, DISPLAY_MANAGER_BINS};
use debian_update_core::listbugs::{self, BugsCheck};
use debian_update_core::snap::{self, SnapCheck};
use debian_update_core::snapshots::{self, TimeshiftMode};
use debian_update_core::sources::{self, FindingKind, FindingSeverity};
use debian_update_core::sysadmin::PROTECTED_CORE_UNITS;
use debian_update_core::sysroot::SysRoot;
use debian_update_core::testkit::{FakeRunner, Fixture, TempDir};
use std::fs;
use std::path::Path;

fn write_file(base: &Path, rel: &str, content: &str) {
    let full = base.join(rel.trim_start_matches('/'));
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(full, content).expect("write fixture file");
}

fn fx(stdout: &str, stderr: &str, code: i32) -> Fixture {
    Fixture {
        id: "test".to_owned(),
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
        code,
    }
}

fn healthy_doctor_runner() -> FakeRunner {
    FakeRunner::new()
        .on(&["dpkg", "--audit"], fx("", "", 0))
        .on(&["id", "-Gn"], fx("tux sudo video render\n", "", 0))
        .on(
            &[
                "systemctl",
                "--user",
                "is-active",
                "pipewire.service",
                "wireplumber.service",
            ],
            fx("active\nactive\n", "", 0),
        )
        .on(
            &["systemctl", "is-active", "cups.service", "avahi-daemon.service"],
            fx("active\nactive\n", "", 0),
        )
}

fn add_healthy_common_files(base: &Path) {
    write_file(
        base,
        "/etc/group",
        "root:x:0:\nsudo:x:27:tux\nvideo:x:44:tux\nrender:x:992:tux\n",
    );
    write_file(
        base,
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\ntux:x:1000:1000:Tux:/home/tux:/bin/bash\n",
    );
    write_file(base, "/etc/ld.so.conf.d/libc.conf", "/usr/local/lib\n");
    write_file(
        base,
        "/etc/ld.so.conf.d/x86_64-linux-gnu.conf",
        "/usr/lib/x86_64-linux-gnu\n",
    );
    // Secure Boot disabled cleanly via EFIVAR byte sequence (4-byte attrs + 0x00).
    let sb_dir = base.join("sys/firmware/efi/efivars");
    fs::create_dir_all(&sb_dir).expect("mkdir efivars");
    fs::write(
        sb_dir.join("SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
        [6u8, 0, 0, 0, 0],
    )
    .expect("write secureboot var");
    fs::create_dir_all(base.join("run/systemd/system")).expect("mkdir systemd marker");
    fs::create_dir_all(base.join("var/lib/dpkg/updates")).expect("mkdir dpkg updates");
}

fn add_amd_gpu_sysfs(base: &Path, driver: &str) {
    let dev = base.join("sys/bus/pci/devices/0000:03:00.0");
    fs::create_dir_all(&dev).expect("mkdir pci dev");
    fs::write(dev.join("vendor"), "0x1002\n").expect("write vendor");
    fs::write(dev.join("device"), "0x744c\n").expect("write device");
    fs::write(dev.join("class"), "0x030000\n").expect("write class");
    fs::write(dev.join("uevent"), format!("DRIVER={driver}\n")).expect("write uevent");
}

fn build_mint27_root(base: &Path) {
    add_healthy_common_files(base);
    write_file(
        base,
        "/etc/os-release",
        "\
NAME=\"Linux Mint\"
VERSION=\"27 (Adrien)\"
ID=linuxmint
ID_LIKE=\"ubuntu debian\"
PRETTY_NAME=\"Linux Mint 27\"
VERSION_ID=\"27\"
VERSION_CODENAME=adrien
UBUNTU_CODENAME=resolute
",
    );
    write_file(
        base,
        "/etc/linuxmint/info",
        "\
RELEASE=27
CODENAME=adrien
EDITION=\"Cinnamon\"
DESCRIPTION=\"Linux Mint 27 Adrien\"
DESKTOP=Gnome
",
    );
    write_file(
        base,
        "/etc/apt/sources.list.d/official-package-repositories.list",
        "\
deb http://packages.linuxmint.com adrien main upstream import backport
deb http://archive.ubuntu.com/ubuntu resolute main restricted universe multiverse
deb http://archive.ubuntu.com/ubuntu resolute-updates main restricted universe multiverse
deb http://archive.ubuntu.com/ubuntu resolute-backports main restricted universe multiverse
deb http://security.ubuntu.com/ubuntu/ resolute-security main restricted universe multiverse
",
    );
    write_file(
        base,
        "/etc/apt/preferences.d/nosnap.pref",
        "\
# To prevent repository packages from triggering the installation of Snap,
# this file forbids snapd from being installed by APT.
Package: snapd
Pin: release a=*
Pin-Priority: -10
",
    );
    write_file(
        base,
        "/etc/xdg/autostart/mintupdate.desktop",
        "\
[Desktop Entry]
Name=mintUpdate
Exec=mintupdate-launcher
Type=Application
",
    );
    write_file(base, "/usr/bin/timeshift", "#!/bin/sh\n");
    write_file(
        base,
        "/etc/timeshift/timeshift.json",
        r#"{
  "backup_device_uuid" : "11111111-2222-3333-4444-555555555555",
  "do_first_run" : "false",
  "btrfs_mode" : "false",
  "schedule_monthly" : "false",
  "schedule_weekly" : "true",
  "schedule_daily" : "true",
  "schedule_hourly" : "false",
  "schedule_boot" : "false"
}"#,
    );
    write_file(base, "/usr/sbin/lightdm", "#!/bin/sh\n");
    write_file(
        base,
        "/usr/share/wayland-sessions/cinnamon-wayland.desktop",
        "[Desktop Entry]\nName=Cinnamon (Wayland)\nExec=cinnamon-session-cinnamon\n",
    );
    write_file(
        base,
        "/var/lib/dpkg/status",
        "\
Package: linux-firmware
Status: install ok installed
Architecture: all
Version: 20260401.git1234-0ubuntu1

Package: cinnamon
Status: install ok installed
Architecture: amd64
Version: 6.8.0-1mint1
",
    );
    add_amd_gpu_sysfs(base, "amdgpu");
}

#[test]
fn linux_mint_27_adrien_christmas_eve_zero_glitch_suite() {
    let dir = TempDir::new("w5-mint27").expect("tempdir");
    build_mint27_root(dir.path());
    let root = SysRoot::at(dir.path());

    let profile = DistroProfile::detect(&root);
    assert_eq!(profile.kind, DistroKind::LinuxMint);

    // 1. Sources: zero errors, zero warnings, zero MissingNonFreeFirmware, zero LegacyFormat.
    let src = sources::inspect(&root);
    assert_eq!(src.entries.len(), 5);
    assert!(
        src.findings.is_empty(),
        "Linux Mint 27 official repos must produce zero findings, got: {:?}",
        src.findings
    );

    // 2. Doctor: zero Unknown/Warn/Problem findings, hygiene & AMD driver strictly OK using linux-firmware.
    let runner = healthy_doctor_runner();
    let ctx = DoctorContext {
        username: Some("tux".to_owned()),
        graphical_session: true,
    };
    let report = doctor::run(&root, &runner, &ctx);
    assert!(
        report.overall <= CheckStatus::Info,
        "Linux Mint 27 Doctor must have zero Unknown/Warn/Problem findings, got {:?}: {:?}",
        report.overall,
        report.findings
    );
    let hygiene = report
        .findings
        .iter()
        .find(|f| f.id == "franken_debian.hygiene")
        .expect("hygiene finding");
    assert_eq!(hygiene.status, CheckStatus::Ok);
    let amd_driver = report
        .findings
        .iter()
        .find(|f| f.id == "hardware.amd_driver")
        .expect("amd_driver finding");
    assert_eq!(amd_driver.status, CheckStatus::Ok);
    assert!(amd_driver.detail.contains("linux-firmware"));
    assert!(!amd_driver.detail.contains("firmware-amd-graphics"));

    // 3. listbugs: gated off completely (never invokes apt-listbugs).
    let lb_runner = FakeRunner::new();
    let pkgs = vec![("cinnamon".to_owned(), "6.8.1-1mint1".to_owned())];
    assert!(!listbugs::is_supported_on_root(&root));
    assert_eq!(
        listbugs::check_for_root(&root, &lb_runner, &pkgs),
        BugsCheck::NotInstalled
    );
    assert!(
        lb_runner.calls().is_empty(),
        "apt-listbugs must NEVER be executed on Linux Mint 27"
    );

    // 4. snap: completely quiet on nosnap.pref + mintupdate coexistence exposed.
    let snap_runner = FakeRunner::new();
    assert!(snap::is_nosnap_pinned(&root));
    assert_eq!(
        snap::updates_for_root(&root, &snap_runner),
        SnapCheck::NotInstalled
    );
    assert!(
        snap_runner.calls().is_empty(),
        "snap must NEVER be executed when nosnap.pref is active"
    );
    let policy = snap::inspect_policy(&root);
    assert!(policy.nosnap_pinned);
    assert_eq!(
        policy.nosnap_pref_path.as_deref(),
        Some(Path::new("/etc/apt/preferences.d/nosnap.pref"))
    );
    assert!(policy.mintupdate_coexistence);
    assert!(policy.mintupdate_note.is_some());

    // 5. snapshots: Timeshift OOTB detected passively without running timeshift.
    let snap_tool_runner = FakeRunner::new().not_installed("snapper");
    let snaps = snapshots::inspect(&snap_tool_runner, &root, Vec::new());
    assert!(snaps.timeshift.installed);
    assert!(snaps.timeshift.configured);
    assert_eq!(snaps.timeshift.mode, Some(TimeshiftMode::Rsync));
    assert_eq!(
        snaps.timeshift.backup_device_uuid.as_deref(),
        Some("11111111-2222-3333-4444-555555555555")
    );
    assert_eq!(snaps.timeshift.schedules, vec!["weekly", "daily"]);
    assert!(snaps.is_timeshift_configured());
    assert!(snaps.has_any_snapshot_tool());
    assert!(
        snaps
            .timeshift_summary()
            .as_deref()
            .is_some_and(|s| s.contains("Timeshift configured (RSYNC; weekly, daily)"))
    );
    assert!(
        snap_tool_runner.calls_to("timeshift").is_empty(),
        "timeshift must NEVER be invoked unprivileged"
    );
}

#[test]
fn linux_mint_27_amd_missing_firmware_suggests_linux_firmware_not_debian_pkg() {
    let dir = TempDir::new("w5-mint27-amd-missing").expect("tempdir");
    build_mint27_root(dir.path());
    // Remove linux-firmware from dpkg status.
    write_file(
        dir.path(),
        "/var/lib/dpkg/status",
        "Package: cinnamon\nStatus: install ok installed\nArchitecture: amd64\nVersion: 6.8.0-1mint1\n",
    );
    let root = SysRoot::at(dir.path());
    let report = doctor::run(
        &root,
        &healthy_doctor_runner(),
        &DoctorContext {
            username: Some("tux".to_owned()),
            graphical_session: true,
        },
    );
    let amd_driver = report
        .findings
        .iter()
        .find(|f| f.id == "hardware.amd_driver")
        .expect("amd_driver finding");
    assert_eq!(amd_driver.status, CheckStatus::Problem);
    let suggestion = amd_driver.suggestion.as_deref().unwrap_or("");
    assert!(suggestion.contains("linux-firmware"));
    assert!(!suggestion.contains("firmware-amd-graphics"));
    assert!(!suggestion.contains("non-free-firmware"));
}

#[test]
fn timeshift_btrfs_and_first_run_pending_detection() {
    let dir_btrfs = TempDir::new("w5-ts-btrfs").expect("tempdir");
    write_file(dir_btrfs.path(), "/usr/bin/timeshift", "#!/bin/sh\n");
    write_file(
        dir_btrfs.path(),
        "/etc/timeshift/timeshift.json",
        r#"{"do_first_run": false, "btrfs_mode": true, "schedule_boot": true}"#,
    );
    let status = snapshots::detect_timeshift(&SysRoot::at(dir_btrfs.path()));
    assert!(status.installed);
    assert!(status.configured);
    assert_eq!(status.mode, Some(TimeshiftMode::Btrfs));
    assert_eq!(status.schedules, vec!["boot"]);

    let dir_pending = TempDir::new("w5-ts-pending").expect("tempdir");
    write_file(dir_pending.path(), "/usr/bin/timeshift", "#!/bin/sh\n");
    write_file(
        dir_pending.path(),
        "/etc/timeshift/timeshift.json",
        r#"{"do_first_run": "true", "btrfs_mode": "false", "backup_device_uuid": ""}"#,
    );
    let pending = snapshots::detect_timeshift(&SysRoot::at(dir_pending.path()));
    assert!(pending.installed);
    assert!(!pending.configured);
    assert!(
        pending
            .summary()
            .as_deref()
            .is_some_and(|s| s.contains("initial setup pending"))
    );
}

#[test]
fn ubuntu_2604_and_kubuntu_accept_official_sources_and_ppas_cleanly() {
    let dir = TempDir::new("w5-kubuntu-2604").expect("tempdir");
    add_healthy_common_files(dir.path());
    write_file(
        dir.path(),
        "/etc/os-release",
        "\
NAME=\"Ubuntu\"
VERSION=\"26.04 LTS (Resolute Raccoon)\"
ID=ubuntu
ID_LIKE=debian
PRETTY_NAME=\"Ubuntu 26.04 LTS\"
VERSION_ID=\"26.04\"
VERSION_CODENAME=resolute
UBUNTU_CODENAME=resolute
",
    );
    write_file(
        dir.path(),
        "/var/lib/dpkg/status",
        "\
Package: kubuntu-desktop
Status: install ok installed
Architecture: amd64
Version: 1.460

Package: linux-firmware
Status: install ok installed
Architecture: all
Version: 20260401-0ubuntu1
",
    );
    write_file(
        dir.path(),
        "/etc/apt/sources.list.d/ubuntu.sources",
        "\
Types: deb
URIs: http://archive.ubuntu.com/ubuntu/
Suites: resolute resolute-updates resolute-backports
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: http://security.ubuntu.com/ubuntu/
Suites: resolute-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
",
    );
    // Matching-codename Launchpad PPA (including kisak Mesa PPA).
    write_file(
        dir.path(),
        "/etc/apt/sources.list.d/kisak-ubuntu-kisak-mesa-resolute.sources",
        "\
Types: deb
URIs: https://ppa.launchpadcontent.net/kisak/kisak-mesa/ubuntu/
Suites: resolute
Components: main
Signed-By: /etc/apt/keyrings/kisak.gpg
",
    );
    write_file(dir.path(), "/usr/bin/sddm", "#!/bin/sh\n");
    write_file(
        dir.path(),
        "/usr/share/wayland-sessions/plasma.desktop",
        "[Desktop Entry]\nName=Plasma\nExec=startplasma-wayland\n",
    );
    add_amd_gpu_sysfs(dir.path(), "amdgpu");

    let root = SysRoot::at(dir.path());
    let profile = DistroProfile::detect(&root);
    assert_eq!(profile.kind, DistroKind::Kubuntu);

    // Sources: zero errors and zero warnings.
    let src = sources::inspect(&root);
    assert!(
        src.findings
            .iter()
            .all(|f| f.severity < FindingSeverity::Warning),
        "Kubuntu 26.04 official sources + matching PPA must produce zero warnings/errors: {:?}",
        src.findings
    );

    // Doctor: zero Unknown/Warn/Problem findings (no FrankenDebian error, no kisak foreign-repo error, AMD OK).
    let report = doctor::run(
        &root,
        &healthy_doctor_runner(),
        &DoctorContext {
            username: Some("tux".to_owned()),
            graphical_session: true,
        },
    );
    assert!(
        report.overall <= CheckStatus::Info,
        "Kubuntu 26.04 Doctor must have zero Unknown/Warn/Problem findings, got {:?}: {:?}",
        report.overall,
        report.findings
    );
    assert_eq!(
        report
            .findings
            .iter()
            .find(|f| f.id == "franken_debian.hygiene")
            .expect("hygiene finding")
            .status,
        CheckStatus::Ok
    );
    assert_eq!(
        report
            .findings
            .iter()
            .find(|f| f.id == "hardware.amd_driver")
            .expect("amd_driver finding")
            .status,
        CheckStatus::Ok
    );

    // listbugs: gated off.
    let lb_runner = FakeRunner::new();
    assert_eq!(
        listbugs::check_for_root(
            &root,
            &lb_runner,
            &[("plasma-desktop".to_owned(), "6.3.4-0ubuntu1".to_owned())]
        ),
        BugsCheck::NotInstalled
    );
    assert!(lb_runner.calls().is_empty());

    // Now add a stale `noble` PPA on this `resolute` host: should emit Warning (NOT Error).
    write_file(
        dir.path(),
        "/etc/apt/sources.list.d/stale-noble.sources",
        "\
Types: deb
URIs: https://ppa.launchpadcontent.net/example/app/ubuntu/
Suites: noble
Components: main
",
    );
    let src_stale = sources::inspect(&root);
    assert!(src_stale.findings.iter().any(|f| {
        f.kind == FindingKind::UbuntuPpa && f.severity == FindingSeverity::Warning
    }));
    assert!(
        src_stale
            .findings
            .iter()
            .all(|f| f.severity < FindingSeverity::Error)
    );
}

#[test]
fn pop_os_2404_and_2604_cosmic_first_class_checks() {
    assert!(
        DISPLAY_MANAGER_BINS.contains(&"/usr/bin/cosmic-greeter"),
        "DISPLAY_MANAGER_BINS must include /usr/bin/cosmic-greeter"
    );
    assert!(
        PROTECTED_CORE_UNITS.contains(&"cosmic-greeter.service"),
        "PROTECTED_CORE_UNITS must include cosmic-greeter.service"
    );
    assert!(
        PROTECTED_CORE_UNITS.contains(&"system76-power.service"),
        "PROTECTED_CORE_UNITS must include system76-power.service"
    );

    for (version, codename) in [("24.04", "noble"), ("26.04", "resolute")] {
        let dir = TempDir::new(&format!("w5-pop-{version}")).expect("tempdir");
        add_healthy_common_files(dir.path());
        write_file(
            dir.path(),
            "/etc/os-release",
            &format!(
                "\
NAME=\"Pop!_OS\"
VERSION=\"{version} LTS\"
ID=pop
ID_LIKE=\"ubuntu debian\"
PRETTY_NAME=\"Pop!_OS {version} LTS\"
VERSION_ID=\"{version}\"
VERSION_CODENAME={codename}
UBUNTU_CODENAME={codename}
"
            ),
        );
        write_file(
            dir.path(),
            "/etc/apt/sources.list.d/system.sources",
            &format!(
                "\
Types: deb
URIs: http://us.archive.ubuntu.com/ubuntu/
Suites: {codename} {codename}-security {codename}-updates {codename}-backports
Components: main restricted universe multiverse
"
            ),
        );
        write_file(
            dir.path(),
            "/etc/apt/sources.list.d/pop-os-apps.sources",
            &format!(
                "\
Types: deb
URIs: http://apt.pop-os.org/proprietary
Suites: {codename}
Components: main
"
            ),
        );
        write_file(
            dir.path(),
            "/etc/apt/sources.list.d/pop-os-release.sources",
            &format!(
                "\
Types: deb
URIs: http://apt.pop-os.org/release
Suites: {codename}
Components: main
"
            ),
        );
        write_file(dir.path(), "/usr/bin/cosmic-greeter", "#!/bin/sh\n");
        write_file(
            dir.path(),
            "/usr/share/wayland-sessions/cosmic.desktop",
            "[Desktop Entry]\nName=COSMIC\nExec=start-cosmic\n",
        );

        let root = SysRoot::at(dir.path());
        assert_eq!(DistroProfile::detect(&root).kind, DistroKind::PopOs);

        // Sources: zero warnings, zero errors.
        let src = sources::inspect(&root);
        assert!(
            src.findings.is_empty(),
            "Pop!_OS {version} official sources must produce zero findings: {:?}",
            src.findings
        );

        // Doctor: completely green, desktop.session OK via cosmic-greeter.
        let report = doctor::run(
            &root,
            &healthy_doctor_runner(),
            &DoctorContext {
                username: Some("tux".to_owned()),
                graphical_session: true,
            },
        );
        assert_eq!(
            report.overall,
            CheckStatus::Ok,
            "Pop!_OS {version} Doctor must be green: {:?}",
            report.findings
        );
        let session = report
            .findings
            .iter()
            .find(|f| f.id == "desktop.session")
            .expect("desktop.session finding");
        assert_eq!(session.status, CheckStatus::Ok);

        // listbugs gated off.
        let lb_runner = FakeRunner::new();
        assert_eq!(
            listbugs::check_for_root(
                &root,
                &lb_runner,
                &[("cosmic-comp".to_owned(), "1.0.0-1pop1".to_owned())]
            ),
            BugsCheck::NotInstalled
        );
        assert!(lb_runner.calls().is_empty());
    }
}

#[test]
fn mx_linux_and_lmde_official_sources_are_accepted_cleanly() {
    // MX Linux 25 with mx.list + debian.list
    let mx_dir = TempDir::new("w5-mx25").expect("tempdir");
    add_healthy_common_files(mx_dir.path());
    write_file(
        mx_dir.path(),
        "/etc/os-release",
        "PRETTY_NAME=\"MX 25 Infinity\"\nID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
    );
    write_file(mx_dir.path(), "/etc/mx-version", "MX-25_x64 Infinity\n");
    write_file(
        mx_dir.path(),
        "/etc/apt/sources.list.d/debian.list",
        "deb http://deb.debian.org/debian trixie main contrib non-free non-free-firmware\n",
    );
    write_file(
        mx_dir.path(),
        "/etc/apt/sources.list.d/mx.list",
        "deb http://mxrepo.com/mx/repo/ trixie main non-free ahs\n",
    );
    let mx_root = SysRoot::at(mx_dir.path());
    let mx_src = sources::inspect(&mx_root);
    assert!(
        mx_src.findings.is_empty(),
        "MX 25 official repos must have zero findings: {:?}",
        mx_src.findings
    );
    let mx_doc = doctor::run(
        &mx_root,
        &healthy_doctor_runner(),
        &DoctorContext {
            username: Some("tux".to_owned()),
            graphical_session: false,
        },
    );
    assert_eq!(mx_doc.overall, CheckStatus::Ok);

    // LMDE 7 with official-package-repositories.list
    let lmde_dir = TempDir::new("w5-lmde7").expect("tempdir");
    add_healthy_common_files(lmde_dir.path());
    write_file(
        lmde_dir.path(),
        "/etc/os-release",
        "NAME=\"LMDE\"\nVERSION=\"7 (gigi)\"\nID=linuxmint\nID_LIKE=debian\nVERSION_CODENAME=gigi\nDEBIAN_CODENAME=trixie\n",
    );
    write_file(
        lmde_dir.path(),
        "/etc/apt/sources.list.d/official-package-repositories.list",
        "\
deb http://packages.linuxmint.com gigi main upstream import backport
deb https://deb.debian.org/debian/ trixie main contrib non-free non-free-firmware
deb https://security.debian.org/ trixie-security main contrib non-free non-free-firmware
",
    );
    let lmde_root = SysRoot::at(lmde_dir.path());
    assert_eq!(DistroProfile::detect(&lmde_root).kind, DistroKind::Lmde);
    let lmde_src = sources::inspect(&lmde_root);
    assert!(
        lmde_src.findings.is_empty(),
        "LMDE 7 official repos must have zero findings: {:?}",
        lmde_src.findings
    );
    let lmde_doc = doctor::run(
        &lmde_root,
        &healthy_doctor_runner(),
        &DoctorContext {
            username: Some("tux".to_owned()),
            graphical_session: false,
        },
    );
    assert_eq!(lmde_doc.overall, CheckStatus::Ok);
}

#[test]
fn pure_debian_remains_100_percent_strict_two_way_isolation() {
    let dir = TempDir::new("w5-pure-debian-strict").expect("tempdir");
    add_healthy_common_files(dir.path());
    write_file(
        dir.path(),
        "/etc/os-release",
        "\
PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"
NAME=\"Debian GNU/Linux\"
VERSION_ID=\"13\"
VERSION=\"13 (trixie)\"
VERSION_CODENAME=trixie
ID=debian
",
    );
    // Debian main WITHOUT non-free-firmware + Ubuntu 26.04 resolute + kisak PPA.
    write_file(
        dir.path(),
        "/etc/apt/sources.list.d/debian.sources",
        "\
Types: deb
URIs: https://deb.debian.org/debian
Suites: trixie
Components: main
",
    );
    write_file(
        dir.path(),
        "/etc/apt/sources.list.d/ubuntu.sources",
        "\
Types: deb
URIs: http://archive.ubuntu.com/ubuntu/
Suites: resolute
Components: main universe
",
    );
    write_file(
        dir.path(),
        "/etc/apt/sources.list.d/kisak.list",
        "deb https://ppa.launchpadcontent.net/kisak/kisak-mesa/ubuntu resolute main\n",
    );
    // AMD GPU with only Ubuntu's linux-firmware (NOT Debian's firmware-amd-graphics).
    write_file(
        dir.path(),
        "/var/lib/dpkg/status",
        "Package: linux-firmware\nStatus: install ok installed\nArchitecture: all\nVersion: 20260401\n",
    );
    add_amd_gpu_sysfs(dir.path(), "amdgpu");

    let root = SysRoot::at(dir.path());
    let src = sources::inspect(&root);
    assert!(
        src.findings
            .iter()
            .any(|f| f.kind == FindingKind::UbuntuReleaseOnDebian && f.severity == FindingSeverity::Error),
        "Pure Debian MUST still reject Ubuntu resolute as Error"
    );
    assert!(
        src.findings
            .iter()
            .any(|f| f.kind == FindingKind::UbuntuPpa && f.severity == FindingSeverity::Error),
        "Pure Debian MUST still reject Ubuntu PPA as Error"
    );
    assert!(
        src.findings
            .iter()
            .any(|f| f.kind == FindingKind::MissingNonFreeFirmware && f.severity == FindingSeverity::Warning),
        "Pure Debian MUST still warn about missing non-free-firmware"
    );

    let report = doctor::run(
        &root,
        &healthy_doctor_runner(),
        &DoctorContext {
            username: Some("tux".to_owned()),
            graphical_session: false,
        },
    );
    let hygiene = report
        .findings
        .iter()
        .find(|f| f.id == "franken_debian.hygiene")
        .expect("hygiene finding");
    assert_eq!(hygiene.status, CheckStatus::Problem);
    let amd_driver = report
        .findings
        .iter()
        .find(|f| f.id == "hardware.amd_driver")
        .expect("amd_driver finding");
    assert_eq!(amd_driver.status, CheckStatus::Problem);
    assert!(
        amd_driver
            .suggestion
            .as_deref()
            .unwrap_or("")
            .contains("firmware-amd-graphics")
    );
    let amd_foreign = report
        .findings
        .iter()
        .find(|f| f.id == "packages.amd_foreign_repo")
        .expect("amd_foreign_repo finding");
    assert_eq!(amd_foreign.status, CheckStatus::Problem);

    // Pure Debian MUST still allow apt-listbugs (unless FrankenMixed, so test clean Debian root).
    let clean_deb = TempDir::new("w5-clean-debian").expect("tempdir");
    write_file(
        clean_deb.path(),
        "/etc/os-release",
        "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
    );
    write_file(
        clean_deb.path(),
        "/etc/apt/sources.list.d/debian.sources",
        "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: trixie\nComponents: main non-free-firmware\n",
    );
    let clean_root = SysRoot::at(clean_deb.path());
    assert!(listbugs::is_supported_on_root(&clean_root));
    let lb_runner = FakeRunner::new().not_installed(listbugs::APT_LISTBUGS);
    assert_eq!(
        listbugs::check_for_root(
            &clean_root,
            &lb_runner,
            &[("dash".to_owned(), "0.5.12-13".to_owned())]
        ),
        BugsCheck::NotInstalled
    );
    assert_eq!(
        lb_runner.calls_to("apt-listbugs").len(),
        1,
        "Clean pure Debian MUST still invoke apt-listbugs"
    );
}

#[test]
fn reverse_isolation_flags_debian_and_foreign_repos_on_mint_ubuntu_and_pop() {
    // 1. Debian repo added on Linux Mint 27 -> Error + Doctor Problem.
    let dir = TempDir::new("w5-mint-with-debian").expect("tempdir");
    build_mint27_root(dir.path());
    write_file(
        dir.path(),
        "/etc/apt/sources.list.d/bad-debian.sources",
        "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: sid\nComponents: main\n",
    );
    let root = SysRoot::at(dir.path());
    let src = sources::inspect(&root);
    assert!(
        src.findings
            .iter()
            .any(|f| f.kind == FindingKind::MixedSuites && f.severity == FindingSeverity::Error),
        "Debian repo on Linux Mint 27 must produce an Error finding"
    );
    let doc = doctor::run(
        &root,
        &healthy_doctor_runner(),
        &DoctorContext {
            username: Some("tux".to_owned()),
            graphical_session: true,
        },
    );
    let hygiene = doc
        .findings
        .iter()
        .find(|f| f.id == "franken_debian.hygiene")
        .expect("hygiene finding");
    assert_eq!(hygiene.status, CheckStatus::Problem);

    // 2. Mint repo added on Pop!_OS 26.04 -> Error + Doctor Problem.
    let pop_dir = TempDir::new("w5-pop-with-mint").expect("tempdir");
    add_healthy_common_files(pop_dir.path());
    write_file(
        pop_dir.path(),
        "/etc/os-release",
        "ID=pop\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\nUBUNTU_CODENAME=resolute\n",
    );
    write_file(
        pop_dir.path(),
        "/etc/apt/sources.list.d/bad-mint.list",
        "deb http://packages.linuxmint.com adrien main\n",
    );
    let pop_root = SysRoot::at(pop_dir.path());
    let pop_src = sources::inspect(&pop_root);
    assert!(
        pop_src
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::MixedSuites && f.severity == FindingSeverity::Error),
        "Mint repo on Pop!_OS must produce an Error finding"
    );
}

#[test]
fn apt_filters_ubuntu_pro_esm_nag_lines_without_disturbing_real_packages() {
    let raw = "\
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
Get more security updates through Ubuntu Pro with 'esm-apps' enabled:
  libmagickcore-6.q16-7 imagemagick-6-common libavcodec60
Learn more about Ubuntu Pro at https://ubuntu.com/pro
The following security updates require Ubuntu Pro with 'esm-apps' enabled:
  ffmpeg vlc-plugin-base
Learn more about Ubuntu Pro at https://ubuntu.com/pro
The following upgrades have been deferred due to phasing:
  gnome-shell mutter-common
The following packages have been kept back:
  ubuntu-pro-client
The following packages will be upgraded:
  curl ubuntu-pro-client-l10n
2 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.
Inst curl [8.5.0-2ubuntu10] (8.5.0-2ubuntu10.4 Ubuntu:26.04/resolute-updates [amd64])
Inst ubuntu-pro-client-l10n [34.0] (34.1 Ubuntu:26.04/resolute-updates [all])
Conf curl (8.5.0-2ubuntu10.4 Ubuntu:26.04/resolute-updates [amd64])
Conf ubuntu-pro-client-l10n (34.1 Ubuntu:26.04/resolute-updates [all])
Enable ESM Apps to receive additional future security updates.
See https://ubuntu.com/esm or run: sudo pro status
";

    let sim = apt::parse_simulation(raw).expect("parse ubuntu simulation with ESM nags");
    assert_eq!(sim.changes.len(), 2);
    assert_eq!(sim.changes[0].name, "curl");
    assert_eq!(sim.changes[1].name, "ubuntu-pro-client-l10n");
    assert_eq!(sim.phased, vec!["gnome-shell", "mutter-common"]);
    assert_eq!(sim.kept_back, vec!["ubuntu-pro-client"]);
    // ESM-only packages must NOT leak into kept_back or phased or changes.
    assert!(!sim.kept_back.iter().any(|p| p == "ffmpeg" || p == "libmagickcore-6.q16-7"));
    assert!(!sim.phased.iter().any(|p| p == "ffmpeg" || p == "libmagickcore-6.q16-7"));

    let stripped = apt::strip_ubuntu_pro_notices(raw);
    assert!(!stripped.contains("https://ubuntu.com/pro"));
    assert!(!stripped.contains("https://ubuntu.com/esm"));
    assert!(!stripped.contains("esm-apps"));
    assert!(!stripped.contains("libmagickcore-6.q16-7"));
    assert!(!stripped.contains("vlc-plugin-base"));
    assert!(stripped.contains("Inst curl "));
    assert!(stripped.contains("Inst ubuntu-pro-client-l10n "));
    assert!(stripped.contains("ubuntu-pro-client"));
}

#[test]
fn debian_control_moves_apt_listbugs_from_recommends_to_suggests() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let control_path = manifest_dir
        .join("..")
        .join("..")
        .join("packaging/2.0/debian/control");
    let control = fs::read_to_string(&control_path).expect("read packaging/2.0/debian/control");
    let recommends = control
        .lines()
        .find(|l| l.starts_with("Recommends:"))
        .expect("Recommends line");
    let suggests = control
        .lines()
        .find(|l| l.starts_with("Suggests:"))
        .expect("Suggests line");
    assert!(
        !recommends.contains("apt-listbugs"),
        "apt-listbugs must NOT be in Recommends: {recommends}"
    );
    assert!(
        suggests.contains("apt-listbugs"),
        "apt-listbugs must be in Suggests: {suggests}"
    );
}

#[test]
fn mint27_resolute_with_pinned_ubuntu_2610_stonking_allows_safe_mixed_and_blocks_full_upgrade() {
    use debian_update_core::distro::{DebianBase, DebianTrack};
    use debian_update_core::helper::HelperRequest;
    use debian_update_core::helper_dispatch::enforce_distro_shield;
    use debian_update_core::shield::{
        AptPlanExec, ShieldVerdict, allows_auto_full_upgrade, evaluate_shield,
    };

    let tmp = TempDir::new("mint27-stonking-pin").expect("tempdir");
    build_mint27_root(tmp.path());
    write_file(
        tmp.path(),
        "/etc/apt/sources.list.d/ubuntu-stonking-kernel.sources",
        "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu\nSuites: stonking\nComponents: main restricted\n",
    );

    let root = SysRoot::at(tmp.path());
    let profile = DistroProfile::detect(&root);
    assert_eq!(profile.kind, DistroKind::LinuxMint);
    assert_eq!(profile.base, DebianBase::UbuntuResolute2604);
    assert_eq!(profile.track, DebianTrack::UbuntuFrankenMixed);
    assert!(matches!(
        evaluate_shield::<AptPlanExec>(&profile),
        ShieldVerdict::WarnGate {
            warn_code: "franken-mixed-sources",
            ..
        }
    ));
    assert!(matches!(
        allows_auto_full_upgrade(&profile),
        ShieldVerdict::HardBlock { .. }
    ));

    let fp = "c".repeat(64);
    // Without --allow-mixed-archives -> refused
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
    // With --allow-mixed-archives and full_upgrade: false -> allowed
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
    // With --allow-mixed-archives and full_upgrade: true -> STILL HARD-BLOCKED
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

#[test]
fn pure_ubuntu_2610_stonking_is_classified_as_ubuntu_interim_not_mixed() {
    use debian_update_core::distro::{DebianBase, DebianTrack};

    let tmp = TempDir::new("ubuntu-2610-stonking").expect("tempdir");
    add_healthy_common_files(tmp.path());
    write_file(
        tmp.path(),
        "/etc/os-release",
        "ID=ubuntu\nVERSION_ID=\"26.10\"\nVERSION_CODENAME=stonking\nUBUNTU_CODENAME=stonking\nPRETTY_NAME=\"Ubuntu 26.10\"\n",
    );
    write_file(
        tmp.path(),
        "/etc/apt/sources.list.d/ubuntu.sources",
        "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu\nSuites: stonking stonking-updates stonking-security\nComponents: main restricted universe multiverse\n",
    );

    let root = SysRoot::at(tmp.path());
    let profile = DistroProfile::detect(&root);
    assert_eq!(profile.kind, DistroKind::Ubuntu);
    assert_eq!(profile.base, DebianBase::UbuntuStonking2610);
    assert_eq!(profile.track, DebianTrack::UbuntuInterim);
    assert!(!profile.track.is_franken_mixed());
}
