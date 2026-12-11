//! Headless wgpu screenshot gallery for the wired GUI pages and overlays.
//!
//! Renders 21 full-window scenes (`WINDOW_W` x `WINDOW_H`, `Look::Frost`, dark mode, 1x scale),
//! verifies zero panics and valid accessible widget trees, and optionally exports PNG files when
//! `DEBIAN_UPDATE_GALLERY_DIR` is set in the environment.

use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};

use debian_update_core::distro::DistroKind;
use debian_update_core::progress::{Event, Phase, PkgAction, Step, StepId};
use debian_update_gui::App;
use debian_update_gui::app::{DoctorTab, Page, ThemeChoice, UpdatesTab, UpdatesView};
use debian_update_gui::help_card::{self, HelpCardSpec};
use debian_update_gui::model::Model;
use debian_update_gui::overlays::{DialogKind, RustGuardFailure, RustGuardHealAction};
use debian_update_gui::pages::updates_states::RunProgressModel;
use debian_update_gui::theme::{self, Look};
use debian_update_i18n::I18n;
use eframe::egui::{Role, pos2};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT as _, Queryable as _};

const W: f32 = theme::size::WINDOW_W;
const H: f32 = theme::size::WINDOW_H;

fn base_app(page: Page) -> App {
    let mut a = App::new(I18n::new("en"), Model::captured());
    a.page = page;
    a.settings.look = Look::Frost;
    a.settings.theme = ThemeChoice::Dark;
    a
}

fn build_harness(app: App) -> Harness<'static, App> {
    let mut h = Harness::builder()
        .with_size([W, H])
        .with_pixels_per_point(1.0)
        .with_context_setup(theme::fonts::install)
        .wgpu()
        .build_eframe(move |_| app);
    h.run();
    h
}

fn assert_all_controls_named(h: &Harness<'_, App>, scene: &str) {
    h.check_accessibility();
    let interactive = [
        Role::Button,
        Role::CheckBox,
        Role::RadioButton,
        Role::ComboBox,
        Role::Tab,
        Role::Link,
        Role::TextInput,
    ];
    let mut count = 0usize;
    for node in h.root().children_recursive() {
        let n = node.accesskit_node();
        if interactive.contains(&n.role()) {
            count += 1;
            let label = n.label().unwrap_or_default();
            assert!(
                !label.trim().is_empty(),
                "{scene}: control {:?} missing accessible name",
                n.role()
            );
        }
    }
    assert!(count >= 10, "{scene}: expected >= 10 controls, got {count}");
}

fn gallery_dir() -> Option<PathBuf> {
    std::env::var_os("DEBIAN_UPDATE_GALLERY_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn write_png(path: &Path, width: u32, height: u32, rgba: &[u8]) {
    let file = File::create(path).expect("create gallery png");
    let writer = BufWriter::new(file);
    let mut encoder = png::Encoder::new(writer, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut png_writer = encoder.write_header().expect("write png header");
    png_writer
        .write_image_data(rgba)
        .expect("write png image data");
}

fn capture_scene(h: &mut Harness<'_, App>, filename: &str) {
    assert_all_controls_named(h, filename);
    let img = h.render().expect("wgpu render");
    assert!(
        img.width() > 0 && img.height() > 0,
        "{filename}: empty render"
    );
    if let Some(dir) = gallery_dir() {
        std::fs::create_dir_all(&dir).expect("create gallery output dir");
        write_png(&dir.join(filename), img.width(), img.height(), img.as_raw());
    }
}

#[test]
fn gallery_renders_all_sixteen_scenes() {
    // 1. Kernels page: running kernel, Debian spare kernel, /boot meter, NVIDIA status, Secure Boot / MOK.
    {
        let mut h = build_harness(base_app(Page::Kernels));
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Protected")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Secure Boot enabled")
                .is_some()
        );
        capture_scene(&mut h, "kernels_dark_1x.png");
    }

    // 2. Doctor (pure RustGuard Health): dpkg ok, PipeWire warning, sudo note.
    {
        let app = base_app(Page::Doctor);
        let mut h = build_harness(app);
        assert!(
            h.query_by_role_and_label(Role::Button, "All tools")
                .is_none()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Ask agent")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Run fix (no administrator needed)")
                .is_some()
        );
        capture_scene(&mut h, "doctor_health_dark_1x.png");
    }

    // 3. Tools -> Software Sources: Debian sid .sources + missing non-free-firmware warning.
    {
        let mut app = base_app(Page::Tools);
        app.doctor_tab = DoctorTab::Sources;
        let mut h = build_harness(app);
        assert!(
            h.query_by_role_and_label(Role::Button, "All tools")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Missing firmware")
                .is_some()
        );
        capture_scene(&mut h, "doctor_sources_dark_1x.png");
    }

    // 4. Tools -> Configuration Files: redacted /etc/shadow.dpkg-dist + expanded sshd_config diff.
    {
        let mut app = base_app(Page::Tools);
        app.doctor_tab = DoctorTab::Conffiles;
        app.conffiles_state
            .expanded
            .insert(PathBuf::from("/etc/ssh/sshd_config.dpkg-dist"));
        let mut h = build_harness(app);
        assert!(
            h.query_by_role_and_label(Role::Button, "All tools")
                .is_some()
        );
        let toggles: Vec<_> = h
            .query_all_by_role_and_label(Role::Button, "Show changes")
            .collect();
        assert_eq!(toggles.len(), 1);
        let take_new: Vec<_> = h
            .query_all_by_role_and_label(Role::Button, "Take new")
            .collect();
        assert_eq!(take_new.len(), 1);
        assert!(
            h.query_by_label("Contents hidden to protect login and security settings.")
                .is_some()
        );
        capture_scene(&mut h, "doctor_conffiles_dark_1x.png");
    }

    // 5. Updates -> Held: transition-held GIMP + installable mesa cards.
    {
        let mut app = base_app(Page::Updates);
        app.updates_tab = UpdatesTab::Held;
        let mut h = build_harness(app);
        assert!(
            h.query_by_role_and_label(Role::Button, "Inspect gimp")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Inspect mesa-vulkan-drivers")
                .is_some()
        );
        capture_scene(&mut h, "updates_held_dark_1x.png");
    }

    // 6. Updates -> Progress: active APT install step + monotonic progress bar.
    {
        let mut progress = RunProgressModel::new();
        progress.apply_event(&Event::RunStarted);
        progress.apply_event(&Event::StepStarted {
            id: StepId(1),
            step: Step::Apt { packages: 7 },
        });
        progress.apply_event(&Event::Progress {
            phase: Phase::Install,
            percent: 62,
        });
        progress.apply_event(&Event::PackageAction {
            package: "mesa-vulkan-drivers".to_owned(),
            action: PkgAction::Configure,
        });

        let mut app = base_app(Page::Updates);
        app.updates_view = UpdatesView::Progress(progress);
        let mut h = build_harness(app);
        assert!(
            h.query_by_role_and_label(Role::Button, "Show details")
                .is_some()
        );
        capture_scene(&mut h, "updates_progress_dark_1x.png");
    }

    // 7. Updates with floating Failure modal dialog over dimmed scrim.
    {
        let mut app = base_app(Page::Updates);
        app.active_dialog = Some(DialogKind::Failure(RustGuardFailure {
            cause: "Package verification failed for linux-image-6.17.9+deb14-amd64.".to_owned(),
            safe_now: "Your boot menu was not changed. You can restart safely.".to_owned(),
            heal_actions: vec![
                RustGuardHealAction {
                    id: "heal-dpkg".to_owned(),
                    label: "Repair packages".to_owned(),
                    description: "Finish interrupted package setup safely.".to_owned(),
                },
                RustGuardHealAction {
                    id: "heal-cache".to_owned(),
                    label: "Clear download cache".to_owned(),
                    description: "Remove partial downloads and retry later.".to_owned(),
                },
            ],
            allow_ask_agent: true,
        }));
        let mut h = build_harness(app);
        assert!(
            h.query_by_role_and_label(Role::Button, "Repair packages")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Ask agent")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Button, "Close").is_some());
        capture_scene(&mut h, "failure_dialog_dark_1x.png");
    }

    // 8. Tweaks page: collapsed clean Tweaks view across user & system tweaks with Details expanders.
    {
        let mut h = build_harness(base_app(Page::Tweaks));
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Open file descriptor limit")
                .is_some()
        );
        assert!(
            h.query_all_by_role_and_label(Role::Button, "Details")
                .count()
                >= 5
        );
        capture_scene(&mut h, "tweaks_dark_1x.png");
    }

    // 9. AppImages page: FUSE warning, rollback summary, DebianUpdate + Gear Lever + Unmanaged cards.
    {
        let mut h = build_harness(base_app(Page::AppImages));
        assert!(
            h.query_by_role_and_label(Role::Button, "Check updates")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        capture_scene(&mut h, "appimages_dark_1x.png");
    }

    // 10. NVIDIA driver page: PCI GPU, multiarch i386 readiness, coherent CachyOS + Stock Debian Trinity.
    {
        let mut h = build_harness(base_app(Page::Nvidia));
        assert!(
            h.query_by_role_and_label(Role::Label, "NVIDIA driver")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "Coherent").is_some());
        capture_scene(&mut h, "nvidia_dark_1x.png");
    }

    // 11. Curated apps and external sources page: 4-tier trust ranking, extrepo list, deb-get warning.
    {
        let mut h = build_harness(base_app(Page::Curated));
        assert!(
            h.query_by_role_and_label(Role::Label, "Curated apps and external sources")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Direct download (unverified)")
                .is_some()
        );
        capture_scene(&mut h, "curated_dark_1x.png");
    }

    // 12. Updates -> History: recorded transaction cards with status badges, timestamps, and deltas.
    {
        let mut app = base_app(Page::Updates);
        app.updates_tab = UpdatesTab::History;
        let mut h = build_harness(app);
        assert!(
            h.query_by_role_and_label(Role::Label, "Succeeded")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "Failed").is_some());
        assert!(h.query_by_label_contains("mesa-vulkan-drivers").is_some());
        capture_scene(&mut h, "updates_history_dark_1x.png");
    }

    // 13. Software page: installed environment summary, APT + Flathub search, and source filters.
    {
        let mut h = build_harness(base_app(Page::Software));
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::TextInput, "Search APT and Flatpak software")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Flatpak available")
                .is_some()
        );
        capture_scene(&mut h, "software_dark_1x.png");
    }

    // 14. Tools -> Firewall: detected backend, SSH preservation notice, and Home/Public profile preview.
    {
        let mut app = base_app(Page::Tools);
        app.doctor_tab = DoctorTab::Firewall;
        let mut h = build_harness(app);
        assert!(
            h.query_by_role_and_label(Role::Button, "All tools")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(h.query_by_role_and_label(Role::Tab, "Home").is_some());
        assert!(h.query_by_role_and_label(Role::Tab, "Public").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "SSH preserved")
                .is_some()
        );
        capture_scene(&mut h, "doctor_firewall_dark_1x.png");
    }

    // 15. Tools -> Services: failed systemd units with Protected core safeguard and Inspect unit buttons.
    {
        let mut app = base_app(Page::Tools);
        app.doctor_tab = DoctorTab::Services;
        let mut h = build_harness(app);
        assert!(
            h.query_by_role_and_label(Role::Button, "All tools")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Protected core")
                .is_some()
        );
        assert_eq!(
            h.query_all_by_role_and_label(Role::Button, "Inspect unit")
                .count(),
            2
        );
        capture_scene(&mut h, "doctor_services_dark_1x.png");
    }

    // 16. Tools -> Groups: hardware and administrator Unix group memberships.
    {
        let mut app = base_app(Page::Tools);
        app.doctor_tab = DoctorTab::Groups;
        let mut h = build_harness(app);
        assert!(
            h.query_by_role_and_label(Role::Button, "All tools")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(h.query_all_by_role_and_label(Role::Label, "Member").count() >= 1);
        assert!(
            h.query_all_by_role_and_label(Role::Label, "Not member")
                .count()
                >= 1
        );
        assert!(
            h.query_all_by_role_and_label(Role::Label, "Group absent")
                .count()
                >= 1
        );
        capture_scene(&mut h, "doctor_groups_dark_1x.png");
    }

    // 17. Tools -> Multilib (32-bit): i386 arch status, binary-i386 APT index, GPU-matched runtime checklist.
    {
        let mut app = base_app(Page::Tools);
        app.doctor_tab = DoctorTab::Multilib;
        let mut h = build_harness(app);
        assert!(
            h.query_by_role_and_label(Role::Button, "All tools")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Enable 32-bit (i386)")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Download & install 32-bit stack")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "i386 enabled")
                .is_some()
        );
        capture_scene(&mut h, "doctor_multilib_dark_1x.png");
    }

    // 18. Tools -> Bootloader: GRUB + Limine Mode 1 shim+MOK coexistence, ESP meter, and helper controls.
    {
        let mut app = base_app(Page::Tools);
        app.doctor_tab = DoctorTab::Bootloader;
        let mut h = build_harness(app);
        assert!(
            h.query_by_role_and_label(Role::Button, "All tools")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Mode 1: Debian shim + MOK (Recommended)")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "ESP optimal (1 GiB+)")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Test Limine once (BootNext)")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Sync Limine menu")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Rollback to GRUB")
                .is_some()
        );
        assert!(h.query_by_label("GRUB boot options").is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Save & update GRUB")
                .is_some()
        );
        capture_scene(&mut h, "doctor_bootloader_dark_1x.png");
    }

    // 19. Tools -> AMD Graphics: healthy RDNA3 native Mesa default, badges, and optional ROCm guidance.
    {
        let mut app = base_app(Page::Tools);
        app.doctor_tab = DoctorTab::AmdGraphics;
        let mut h = build_harness(app);
        assert!(
            h.query_by_role_and_label(Role::Button, "All tools")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Debian Native Mesa Active (Recommended)")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "amdgpu").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Mesa :i386 coherent")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "dmem active")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "KFD ready")
                .is_some()
        );
        capture_scene(&mut h, "doctor_amd_dark_1x.png");
    }

    // 20. Tools -> Overview Hub: 12-card System Tools landing page with accessible link cards.
    {
        let mut h = build_harness(base_app(Page::Tools));
        for title in [
            "Bootloader",
            "Disks & Mounts",
            "Printers",
            "Snapshots & History",
            "Firmware",
            "Firewall",
            "Services",
            "Groups",
            "Multilib (32-bit)",
            "Software Sources",
            "Configuration Files",
            "AMD Graphics",
        ] {
            assert!(
                h.query_by_role_and_label(Role::Link, title).is_some(),
                "tools overview missing hub card link: {title}"
            );
        }
        capture_scene(&mut h, "doctor_overview_dark_1x.png");
    }

    // 20b. Tools -> Disks & Mounts, Printers, Snapshots & History, and Missing Firmware sub-views.
    {
        let mut app = base_app(Page::Tools);
        app.doctor_tab = DoctorTab::Disks;
        let mut h = build_harness(app);
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        capture_scene(&mut h, "doctor_disks_dark_1x.png");
    }
    {
        let mut app = base_app(Page::Tools);
        app.doctor_tab = DoctorTab::Printers;
        let mut h = build_harness(app);
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        capture_scene(&mut h, "tools_printers_dark_1x.png");
    }
    {
        let mut app = base_app(Page::Tools);
        app.doctor_tab = DoctorTab::Snapshots;
        let mut h = build_harness(app);
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        capture_scene(&mut h, "doctor_snapshots_dark_1x.png");
    }
    {
        let mut app = base_app(Page::Tools);
        app.doctor_tab = DoctorTab::Firmware;
        let mut h = build_harness(app);
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        capture_scene(&mut h, "doctor_firmware_dark_1x.png");
    }

    // 21. Contextual HelpCard overlay over Tools Overview Hub.
    {
        let mut h = build_harness(base_app(Page::Tools));
        help_card::open_at(
            &h.ctx,
            pos2(520.0, 260.0),
            HelpCardSpec {
                title: "Bootloader".to_owned(),
                plain_summary:
                    "Monitors EFI partition space, Secure Boot signing mode, Limine coexistence, and GRUB kernel options."
                        .to_owned(),
                badges: vec!["GRUB + Limine".to_owned(), "Dual-boot safe".to_owned()],
                tech_detail: Some(
                    "DualBootReady: GRUB + Limine verified (2 kernel(s))".to_owned(),
                ),
                related_command: Some("debian-update bootloader".to_owned()),
            },
        );
        h.run();
        assert!(help_card::is_open(&h.ctx));
        assert!(h.query_by_role_and_label(Role::Button, "Close").is_some());
        capture_scene(&mut h, "help_card_dark_1x.png");
    }
}

#[test]
fn gallery_renders_navy_and_rose_overviews() {
    for (look, pack) in [(Look::Navy, "navy"), (Look::Rose, "rose")] {
        for (dark, mode) in [(true, "dark"), (false, "light")] {
            let mut app = base_app(Page::Overview);
            app.settings.look = look;
            app.settings.theme = if dark {
                ThemeChoice::Dark
            } else {
                ThemeChoice::Light
            };
            let mut h = build_harness(app);
            assert_eq!(theme::tokens(&h.ctx).look, look);
            capture_scene(&mut h, &format!("overview_{pack}_{mode}_1x.png"));
        }
    }
}

#[test]
fn gallery_renders_kubuntu_and_mint_overviews() {
    let cases = [
        (
            DistroKind::Kubuntu,
            "Kubuntu 26.10",
            "Kubuntu 26.10",
            "6.19.0-cachyos-bore",
            "overview_kubuntu_dark_1x.png",
        ),
        (
            DistroKind::LinuxMint,
            "Linux Mint 27",
            "Linux Mint 27",
            "6.17.0-generic",
            "overview_mint_dark_1x.png",
        ),
    ];

    for (kind, brand_sub, pretty_name, kernel, filename) in cases {
        let mut app = base_app(Page::Overview);
        app.set_distro_kind(kind);
        app.settings.look = Look::for_distro(kind);
        app.settings.theme = ThemeChoice::Dark;
        app.model.facts.brand_release = Some(brand_sub.to_owned());
        app.model.facts.system = Some(pretty_name.to_owned());
        app.model.facts.kernel = Some(kernel.to_owned());
        let mut h = build_harness(app);
        assert_eq!(theme::tokens(&h.ctx).look, Look::for_distro(kind));
        capture_scene(&mut h, filename);
    }
}
