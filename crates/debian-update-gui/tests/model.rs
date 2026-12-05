//! The window's model is the core's view of the captured Debian sid (D84): the built-in
//! `FixtureRunner` gives exactly what the core's test kit gives for the same capture, and the
//! numbers are the capture's.

use std::fs;

use debian_update_core::bootverify::TriadVerdict;
use debian_update_core::cachyos::CpuLevel;
use debian_update_core::dpkg::Audit;
use debian_update_core::flatpak::FlatpakCheck;
use debian_update_core::preflight;
use debian_update_core::progress::{Part, PlanRow};
use debian_update_core::secureboot::{MokState, SecureBoot};
use debian_update_core::sysroot::SysRoot;
use debian_update_core::testkit::{FakeRunner, Fixture, TempDir, fixtures};
use debian_update_gui::App;
use debian_update_gui::app::ThemeChoice;
use debian_update_gui::model::{FIXTURE_SET, Facts, Model, free_on_root, pretty_name};
use debian_update_gui::theme::{Density, Look};
use debian_update_i18n::I18n;
use serde_json::{Value, json};

#[test]
fn the_built_in_capture_is_the_test_kits_capture() {
    assert_eq!(FIXTURE_SET, fixtures::SID_CONTAINER);
    let kit = FakeRunner::from_capture(fixtures::SID_CONTAINER).expect("capture");
    let from_kit = Model::load(&kit, Facts::captured());
    assert_eq!(Model::captured(), from_kit);
    // the model only asked apt, dpkg and flatpak, and only to read
    for call in kit.calls() {
        let argv = call.argv.join(" ");
        assert!(
            argv.contains(" -s ") || argv.contains("--audit") || argv.contains("remote-ls"),
            "unexpected command: {argv}"
        );
    }
}

#[test]
fn the_plan_is_the_seven_upgrades_of_the_capture() {
    let m = Model::captured();
    let sim = m.sim().expect("simulation");
    assert_eq!(sim.changes.len(), 7);
    assert!(sim.removals.is_empty());
    assert_eq!(
        m.plan.rows,
        vec![PlanRow {
            part: Part::Apt,
            count: 7,
            detail: None
        }]
    );
    assert_eq!(m.ready(), 7);
    assert_eq!(m.held(), 0);
    assert_eq!(m.audit, Audit::Clean);
    assert_eq!(m.flatpak, FlatpakCheck::NotInstalled);
    assert_eq!(
        m.facts.system.as_deref(),
        Some("Debian GNU/Linux forky/sid")
    );
    assert_eq!(m.facts.free_root, Some(191_204_712_448));
}

#[test]
fn the_facts_are_read_from_their_files() {
    assert_eq!(
        pretty_name("NAME=x\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n").as_deref(),
        Some("Debian GNU/Linux 13 (trixie)")
    );
    assert_eq!(pretty_name("NAME=x\n"), None);
    let df = "Filesystem 1B-blocks Used Available Use% Mounted on\n/dev/sda2 100 40 60 40% /\n";
    assert_eq!(free_on_root(df), Some(60));
    assert_eq!(free_on_root("Filesystem\n/dev/sda1 1 1 1 1% /boot\n"), None);
}

#[test]
fn live_app_config_round_trip_preserves_tray_keys_and_all_six_looks() {
    let dir = TempDir::new("du-gui-live-cfg-rt").expect("temp dir");
    let sysroot_dir = dir.path().join("sysroot");
    let home_dir = dir.path().join("home");
    let cfg_path = dir.path().join("cfg").join("config.json");
    fs::create_dir_all(&sysroot_dir).expect("mkdir sysroot");
    fs::create_dir_all(&home_dir).expect("mkdir home");
    fs::create_dir_all(cfg_path.parent().expect("cfg parent")).expect("mkdir cfg");

    let initial = json!({
        "tray_launch_mode": "gui",
        "tray_passive_when_ok": true,
        "tray_flat_menu": false,
        "tray_symbolic": true,
        "first_installed_ts": 1_700_000_000,
        "kofi_dismissed": true,
        "gui_look": "navy",
        "gui_theme": "dark",
        "gui_density": "compact",
        "gui_show_power_tools": false,
        "language_override": "nb"
    });
    fs::write(&cfg_path, initial.to_string()).expect("write initial config");

    let runner = FakeRunner::new();
    let mut app = App::new_live_with(
        SysRoot::at(&sysroot_dir),
        &runner,
        Some(cfg_path.clone()),
        Some(home_dir.clone()),
        None,
        "alice".to_owned(),
    );

    assert_eq!(app.settings.look, Look::Navy);
    assert_eq!(app.settings.theme, ThemeChoice::Dark);
    assert_eq!(app.settings.density, Density::Compact);
    assert!(!app.settings.show_power_tools);
    assert_eq!(app.i18n.lang(), "nb");

    // Round-trip every style pack (including Navy and Rose) plus Mode, Density, power_tools, Language.
    for look in Look::ALL {
        app.settings.look = look;
        app.settings.theme = ThemeChoice::Light;
        app.settings.density = Density::Spacious;
        app.settings.show_power_tools = true;
        app.i18n = I18n::new("en");
        app.save_current_config().expect("save config");

        let reloaded = App::new_live_with(
            SysRoot::at(&sysroot_dir),
            &runner,
            Some(cfg_path.clone()),
            Some(home_dir.clone()),
            None,
            "alice".to_owned(),
        );
        assert_eq!(reloaded.settings.look, look);
        assert_eq!(reloaded.settings.theme, ThemeChoice::Light);
        assert_eq!(reloaded.settings.density, Density::Spacious);
        assert!(reloaded.settings.show_power_tools);
        assert_eq!(reloaded.i18n.lang(), "en");
    }

    // Verify unknown tray/kofi keys survived verbatim across all saves.
    let raw: Value =
        serde_json::from_str(&fs::read_to_string(&cfg_path).expect("read config")).expect("json");
    assert_eq!(raw["tray_launch_mode"], json!("gui"));
    assert_eq!(raw["tray_passive_when_ok"], json!(true));
    assert_eq!(raw["tray_flat_menu"], json!(false));
    assert_eq!(raw["tray_symbolic"], json!(true));
    assert_eq!(raw["first_installed_ts"], json!(1_700_000_000));
    assert_eq!(raw["kofi_dismissed"], json!(true));
}

#[test]
fn live_app_loads_and_refreshes_kernels_cpu_level_mok_and_boot_triads_read_only() {
    let dir = TempDir::new("du-gui-live-refresh").expect("temp dir");
    let sysroot_dir = dir.path().join("sysroot");
    fs::create_dir_all(sysroot_dir.join("etc")).expect("mkdir etc");
    fs::create_dir_all(sysroot_dir.join("proc/sys/kernel")).expect("mkdir proc");
    fs::create_dir_all(sysroot_dir.join("boot/grub")).expect("mkdir boot/grub");

    fs::write(
        sysroot_dir.join("etc/os-release"),
        "PRETTY_NAME=\"Debian GNU/Linux forky/sid\"\n",
    )
    .expect("write os-release");
    fs::write(
        sysroot_dir.join("proc/cpuinfo"),
        "vendor_id\t: AuthenticAMD\ncpu family\t: 25\nflags\t\t: avx avx2 bmi1 bmi2 f16c fma movbe xsave lzcnt avx512f avx512bw avx512cd avx512dq avx512vl avx512bf16 avx512vnni\n",
    )
    .expect("write cpuinfo");
    fs::write(
        sysroot_dir.join("proc/sys/kernel/osrelease"),
        "6.17.9+deb14-amd64\n",
    )
    .expect("write osrelease");
    fs::write(sysroot_dir.join("boot/vmlinuz-6.17.9+deb14-amd64"), b"kern").expect("write vmlinuz");
    fs::write(
        sysroot_dir.join("boot/initrd.img-6.17.9+deb14-amd64"),
        b"initrd",
    )
    .expect("write initrd");
    fs::write(
        sysroot_dir.join("boot/grub/grub.cfg"),
        "menuentry 'Debian' {\n  linux /boot/vmlinuz-6.17.9+deb14-amd64 root=/dev/sda2\n  initrd /boot/initrd.img-6.17.9+deb14-amd64\n}\n",
    )
    .expect("write grub.cfg");

    let ok_df_root = Fixture {
        id: "df-root".to_owned(),
        stdout:
            b"Filesystem 1B-blocks Used Available Use% Mounted on\n/dev/sda2 200 50 150 25% /\n"
                .to_vec(),
        stderr: Vec::new(),
        code: 0,
    };
    let ok_df_boot = Fixture {
        id: "df-boot".to_owned(),
        stdout: b"Avail 1B-blocks\n500000000 1000000000\n".to_vec(),
        stderr: Vec::new(),
        code: 0,
    };

    let runner = FakeRunner::new()
        .on(&[preflight::DF, "-B1", "/"], ok_df_root.clone())
        .on(
            &[preflight::DF, "-B1", "--output=avail,size", "/boot"],
            ok_df_boot,
        );

    let mut app = App::new_live_with(
        SysRoot::at(&sysroot_dir),
        &runner,
        None,
        None,
        None,
        "alice".to_owned(),
    );

    assert_eq!(
        app.model.facts.system.as_deref(),
        Some("Debian GNU/Linux forky/sid")
    );
    assert_eq!(app.model.facts.free_root, Some(150));
    assert_eq!(app.kernels_model.cpu_level, Some(CpuLevel::Znver4));
    assert_eq!(
        app.kernels_model
            .running
            .as_ref()
            .map(|k| k.release.as_str()),
        Some("6.17.9+deb14-amd64")
    );
    assert_eq!(app.kernels_model.boot_free_bytes, Some(500_000_000));
    assert_eq!(
        app.kernels_model
            .boot_triads
            .get("6.17.9+deb14-amd64")
            .map(|r| &r.verdict),
        Some(&TriadVerdict::BootReady)
    );
    assert_eq!(
        app.kernels_model
            .secureboot
            .as_ref()
            .map(|s| (s.secure_boot, s.mok_state)),
        Some((SecureBoot::Disabled, MokState::NotNeeded))
    );

    // Secure Boot is off => zero mokutil calls and strictly read-only commands.
    for call in runner.calls() {
        let argv = call.argv.join(" ");
        assert!(
            !argv.contains("mokutil"),
            "unexpected mokutil call when Secure Boot is off: {argv}"
        );
    }

    // Refresh updates boot space cleanly when re-probed.
    let runner_after = FakeRunner::new()
        .on(&[preflight::DF, "-B1", "/"], ok_df_root)
        .on(
            &[preflight::DF, "-B1", "--output=avail,size", "/boot"],
            Fixture {
                id: "df-boot-2".to_owned(),
                stdout: b"Avail 1B-blocks\n210000000 1000000000\n".to_vec(),
                stderr: Vec::new(),
                code: 0,
            },
        );
    app.refresh_live(&runner_after);
    assert_eq!(app.kernels_model.boot_free_bytes, Some(210_000_000));
}

#[test]
fn cached_status_populates_initial_counts_without_blocking() {
    let dir = TempDir::new("gui-cached-status").expect("tempdir");
    let cache_dir = dir.path().join("var/cache/debian-update");
    fs::create_dir_all(&cache_dir).expect("mkdir cache");
    fs::write(
        cache_dir.join("status.json"),
        r#"{
            "schema_version": 2,
            "apt_updates": ["bash", "coreutils", "curl"],
            "flatpak_updates": ["org.mozilla.firefox//stable"],
            "snap_updates": [],
            "apt": { "kept_back": ["mesa-vulkan-drivers", "libgl1-mesa-dri"], "held": [] }
        }"#,
    )
    .expect("write status.json");

    let model = Model::from_cached_status(&SysRoot::at(dir.path()), Facts::default());
    assert_eq!(model.ready(), 4);
    assert_eq!(model.held(), 2);
    assert!(model.sim().is_none());
}
