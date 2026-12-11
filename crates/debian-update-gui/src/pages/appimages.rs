//! Read-only Portable apps (AppImages) page (`mockups/appimages.html`).
//!
//! Displays discovered AppImages, FUSE runtime status, `.prev` rollback disk space,
//! manager ownership badges, and update source summaries from
//! [`debian_update_core::appimage`]. Strictly read-only: interactive controls only
//! return [`AppImagesPageAction`] intent values and never execute AppImages or
//! modify files. Every colour comes from [`theme::Tokens`].

use std::path::{Path, PathBuf};

use debian_update_core::appimage::{DiscoveredAppImage, ExternalManager, FuseStatus, UpdateSource};
use eframe::egui::{self, Id, Role, Ui, WidgetInfo};

use super::{body, bytes, head};
use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// Intent returned by [`show_appimages_page`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppImagesPageAction {
    /// No action triggered this frame.
    None,
    /// User requested a fresh read-only discovery scan of AppImages and FUSE state.
    Refresh,
    /// User requested checking for available AppImage updates.
    CheckUpdates,
    /// User requested installing a local `.AppImage` file into `~/Applications`.
    InstallAppImage(PathBuf),
    /// User requested updating an AppImage with a verifiable embedded update source.
    UpdateAppImage(PathBuf),
    /// User requested rolling back the AppImage at the given path to its `.prev` backup.
    RollBack(PathBuf),
    /// User requested non-destructively taking over management of an external AppImage.
    AdoptManaged(PathBuf),
}

/// Renders the read-only Portable apps (AppImages) page.
pub fn show_appimages_page(
    ui: &mut Ui,
    apps: &[DiscoveredAppImage],
    fuse: &FuseStatus,
) -> AppImagesPageAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = AppImagesPageAction::None;

    head(
        ui,
        i18n.get(Key::GUI_AI_TITLE),
        Some(i18n.get(Key::GUI_AI_SUB)),
        |ui| {
            let check_btn = widgets::button(
                ui,
                i18n.get(Key::GUI_AI_CHECK_UPDATES),
                Some(Icon::Update),
                Kind::Primary,
                Size::Small,
            );
            help_card::attach(
                &check_btn,
                &HelpCardSpec {
                    title: "Check AppImage updates".to_owned(),
                    plain_summary: "Checks embedded HTTPS update metadata (zsync, GitHub Releases, or vendor manifests) for all discovered AppImages without executing them.".to_owned(),
                    badges: vec!["AppImages".to_owned(), "HTTPS".to_owned()],
                    tech_detail: Some("Reads ELF update sections passively as your user.".to_owned()),
                    related_command: None,
                },
            );
            if check_btn.clicked() {
                action = AppImagesPageAction::CheckUpdates;
            }
            let refresh_btn = widgets::button(
                ui,
                i18n.get(Key::GUI_COMMON_REFRESH),
                Some(Icon::Restart),
                Kind::Ghost,
                Size::Small,
            );
            help_card::attach(
                &refresh_btn,
                &HelpCardSpec {
                    title: "Refresh AppImage scan".to_owned(),
                    plain_summary: "Rescans ~/Applications, ~/AppImages, ~/.local/bin, /opt, desktop entries, and FUSE status.".to_owned(),
                    badges: vec![i18n.get(Key::GUI_COMMON_READ_ONLY).to_owned()],
                    tech_detail: None,
                    related_command: None,
                },
            );
            if refresh_btn.clicked() {
                action = AppImagesPageAction::Refresh;
            }
        },
    );

    body(ui, "appimages-page", |ui| {
        let has_fuse_warn = fuse_needs_attention(fuse);
        let prev_count = apps.iter().filter(|a| a.prev_path.is_some()).count();

        show_fuse_notice(ui, fuse, &t);
        show_summary_card(ui, apps, &t);
        if let Some(install_path) = show_install_appimage_row(ui, &t) {
            action = AppImagesPageAction::InstallAppImage(install_path);
        }

        widgets::section_cap(
            ui,
            i18n.get(Key::GUI_AI_DISCOVERED_CAP),
            !has_fuse_warn && prev_count == 0,
        );

        if apps.is_empty() {
            widgets::label(ui, i18n.get(Key::GUI_AI_EMPTY), Txt::Small, t.text_muted);
            return;
        }

        for (idx, app) in apps.iter().enumerate() {
            if let Some(a) = show_appimage_card(ui, idx, app, &t) {
                action = a;
            }
        }
    });

    action
}

fn fuse_needs_attention(fuse: &FuseStatus) -> bool {
    !fuse.dev_fuse_present || !fuse.libfuse2_installed || fuse.advice.is_some()
}

fn show_fuse_notice(ui: &mut Ui, fuse: &FuseStatus, t: &Tokens) {
    if !fuse_needs_attention(fuse) {
        return;
    }

    let message = fuse
        .advice
        .as_deref()
        .unwrap_or("Older AppImages require /dev/fuse and libfuse2t64.");

    widgets::notice(ui, Tone::Warn, Icon::Info, |ui| {
        widgets::label(
            ui,
            format!("FUSE runtime needs attention: {message}"),
            Txt::Small,
            t.text,
        );
    });
}

fn show_summary_card(ui: &mut Ui, apps: &[DiscoveredAppImage], t: &Tokens) {
    let prev_count = apps.iter().filter(|a| a.prev_path.is_some()).count();
    if prev_count == 0 {
        return;
    }

    let prev_total_bytes: u64 = apps
        .iter()
        .filter(|a| a.prev_path.is_some())
        .map(|a| a.prev_size_bytes)
        .sum();

    let i18n = crate::i18n_of(ui);
    let size_str = bytes(prev_total_bytes);
    let title = i18n.fmt(
        debian_update_i18n::Key::GUI_AI_PREV_TITLE,
        &[("count", &prev_count), ("size", &size_str)],
    );

    widgets::list(ui, false, |ui| {
        widgets::row(
            ui,
            true,
            true,
            |ui| {
                widgets::tile(ui, Icon::Disk, Tone::Neutral, true, size::TILE);
            },
            |ui| {
                widgets::title_sub(
                    ui,
                    &title,
                    Some(i18n.get(debian_update_i18n::Key::GUI_AI_PREV_SUB)),
                    t,
                );
            },
            |_| {},
        );
    });
}

fn show_install_appimage_row(ui: &mut Ui, t: &Tokens) -> Option<PathBuf> {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let mut install_path = None;
    let id = Id::unique("appimages-install-path");
    let mut path_text = ui
        .ctx()
        .data_mut(|d| d.get_temp::<String>(id).unwrap_or_default());

    widgets::section_cap(ui, i18n.get(Key::GUI_AI_INSTALL_CAP), false);
    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::SM;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::MD;
            let input = ui.add_sized(
                [ui.available_width().clamp(200.0, 440.0), size::CONTROL],
                egui::TextEdit::singleline(&mut path_text)
                    .hint_text("/home/user/Downloads/App.AppImage"),
            );
            input.widget_info(|| {
                WidgetInfo::labeled(Role::TextInput, true, "Path to .AppImage file")
            });
            let trimmed = path_text.trim();
            ui.add_enabled_ui(!trimmed.is_empty(), |ui| {
                let install_btn = widgets::button(
                    ui,
                    i18n.get(Key::GUI_AI_INSTALL_BTN),
                    Some(Icon::AppImage),
                    Kind::Normal,
                    Size::Small,
                );
                help_card::attach(
                    &install_btn,
                    &HelpCardSpec {
                        title: i18n.get(Key::GUI_AI_INSTALL_CAP).to_owned(),
                        plain_summary: "Verifies the ELF header, copies the .AppImage into ~/Applications without running it, and creates a desktop entry.".to_owned(),
                        badges: vec!["User scope".to_owned(), "Safe".to_owned()],
                        tech_detail: Some("Enter a local .AppImage path first to enable this button. Previous versions are kept as .prev for rollback.".to_owned()),
                        related_command: None,
                    },
                );
                if install_btn.clicked() {
                    install_path = Some(PathBuf::from(trimmed));
                }
            });
        });
        widgets::label(
            ui,
            i18n.get(Key::GUI_AI_INSTALL_NOTE),
            Txt::Small,
            t.text_muted,
        );
    });

    ui.ctx().data_mut(|d| d.insert_temp(id, path_text));
    install_path
}

fn display_name(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| path.display().to_string())
}

fn manager_badge(manager: ExternalManager) -> (&'static str, Tone, Option<Icon>) {
    match manager {
        ExternalManager::DebianUpdate => ("Managed", Tone::Ok, Some(Icon::Check)),
        ExternalManager::GearLever => ("Gear Lever", Tone::Info, None),
        ExternalManager::AppMan => ("AM/AppMan", Tone::Info, None),
        ExternalManager::Unmanaged => ("Unmanaged", Tone::Neutral, None),
    }
}

fn update_source_summary(source: &UpdateSource) -> String {
    match source {
        UpdateSource::Zsync { url } => format!("Update source: zsync ({url})"),
        UpdateSource::GhReleasesZsync {
            owner,
            repo,
            tag,
            pattern,
        } => format!("Update source: GitHub Releases ({owner}/{repo}, tag {tag}, {pattern})"),
        UpdateSource::ElectronUpdater { manifest_url } => {
            format!("Update source: vendor manifest ({manifest_url})")
        }
        UpdateSource::None => "Update source: none embedded in AppImage".to_owned(),
        UpdateSource::Unsupported(raw) => {
            format!("Update source: unsupported or insecure ({raw})")
        }
    }
}

fn show_appimage_card(
    ui: &mut Ui,
    idx: usize,
    app: &DiscoveredAppImage,
    t: &Tokens,
) -> Option<AppImagesPageAction> {
    let mut triggered = None;
    let (mgr_label, mgr_tone, mgr_icon) = manager_badge(app.manager);
    let is_external = matches!(
        app.manager,
        ExternalManager::GearLever | ExternalManager::AppMan
    );
    let is_signed = app
        .elf_meta
        .as_ref()
        .is_some_and(|m| m.has_sha256_sig && m.has_sig_key);

    ui.push_id(("appimage-card", idx), |ui| {
        widgets::card(ui, widgets::pad(), radius::LG, |ui| {
            ui.spacing_mut().item_spacing.y = space::SM;
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = space::LG;
                let tile_tone = match app.manager {
                    ExternalManager::DebianUpdate => Tone::Accent,
                    ExternalManager::GearLever | ExternalManager::AppMan => Tone::Info,
                    ExternalManager::Unmanaged => Tone::Neutral,
                };
                widgets::tile(ui, Icon::AppImage, tile_tone, true, size::TILE);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;
                        widgets::label_line(ui, display_name(&app.path), Txt::Title, t.text);
                        widgets::badge(ui, mgr_label, mgr_tone, mgr_icon);
                        if is_signed {
                            widgets::badge(
                            ui,
                            crate::tr(ui, debian_update_i18n::Key::GUI_AI_SIGNED_BADGE),
                            Tone::Ok,
                            Some(Icon::Shield),
                        );
                        }
                    });
                    widgets::label(
                        ui,
                        update_source_summary(&app.update_source),
                        Txt::Small,
                        t.text,
                    );
                    let mut meta = format!("{} ({})", app.path.display(), bytes(app.size_bytes));
                    if let Some(desktop) = &app.desktop_entry
                        && let Some(name) = desktop.file_name().and_then(|s| s.to_str())
                    {
                        meta.push_str(&format!(" | {name}"));
                    }
                    widgets::label(ui, meta, Txt::Mono, t.text_muted);
                });
            });

            let has_update_source = matches!(
                app.update_source,
                UpdateSource::Zsync { .. }
                    | UpdateSource::GhReleasesZsync { .. }
                    | UpdateSource::ElectronUpdater { .. }
            );
            if is_external || app.prev_path.is_some() || has_update_source {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    if has_update_source {
                        let resp = widgets::button(
                            ui,
                            "Update",
                            Some(Icon::Update),
                            Kind::Normal,
                            Size::Small,
                        )
                        .on_hover_text(
                            "Check for a newer version of this AppImage",
                        );
                        help_card::attach(
                            &resp,
                            &HelpCardSpec {
                                title: format!("Update {}", display_name(&app.path)),
                                plain_summary: "Downloads and verifies the latest release via HTTPS and saves the current file as .prev before swapping.".to_owned(),
                                badges: vec!["HTTPS".to_owned(), "Rollback".to_owned()],
                                tech_detail: Some(update_source_summary(&app.update_source)),
                                related_command: None,
                            },
                        );
                        if resp.clicked() {
                            triggered = Some(AppImagesPageAction::UpdateAppImage(app.path.clone()));
                        }
                    }
                    if is_external {
                        let resp = widgets::button(
                            ui,
                            "Take over",
                            Some(Icon::AppImage),
                            Kind::Normal,
                            Size::Small,
                        )
                        .on_hover_text(
                            "Manage updates for this AppImage without moving the original file",
                        );
                        help_card::attach(
                            &resp,
                            &HelpCardSpec {
                                title: format!("Adopt {}", display_name(&app.path)),
                                plain_summary: "Adopts this externally managed AppImage into Debian Update management without deleting the original file.".to_owned(),
                                badges: vec!["Non-destructive".to_owned()],
                                tech_detail: Some(format!("Path: {}", app.path.display())),
                                related_command: None,
                            },
                        );
                        if resp.clicked() {
                            triggered = Some(AppImagesPageAction::AdoptManaged(app.path.clone()));
                        }
                    }
                    if let Some(prev) = &app.prev_path {
                        let label = format!("Roll back ({})", bytes(app.prev_size_bytes));
                        let resp = widgets::button(
                            ui,
                            &label,
                            Some(Icon::Restart),
                            Kind::Ghost,
                            Size::Small,
                        )
                        .on_hover_text(format!("Restore previous version from {}", prev.display()));
                        help_card::attach(
                            &resp,
                            &HelpCardSpec {
                                title: format!("Roll back {}", display_name(&app.path)),
                                plain_summary: "Restores the previous .prev backup copy of this AppImage immediately.".to_owned(),
                                badges: vec!["Rollback".to_owned(), "Instant".to_owned()],
                                tech_detail: Some(format!("Backup file: {}", prev.display())),
                                related_command: None,
                            },
                        );
                        if resp.clicked() {
                            triggered = Some(AppImagesPageAction::RollBack(app.path.clone()));
                        }
                    }
                });
            }
        });
    });

    triggered
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::appimage::ElfAppImageMeta;
    use eframe::egui::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT as _, Queryable as _};

    fn assert_all_controls_named(h: &Harness<'_, ()>) {
        let interactive = [
            Role::Button,
            Role::CheckBox,
            Role::RadioButton,
            Role::ComboBox,
            Role::Tab,
            Role::Link,
            Role::TextInput,
        ];
        for node in h.root().children_recursive() {
            let n = node.accesskit_node();
            if interactive.contains(&n.role()) {
                let label = n.label().unwrap_or_default();
                assert!(
                    !label.trim().is_empty(),
                    "control {:?} missing accessible label",
                    n.role()
                );
            }
        }
    }

    #[test]
    fn appimages_page_handles_empty_list_and_healthy_fuse() {
        let fuse = FuseStatus {
            dev_fuse_present: true,
            libfuse2_installed: true,
            advice: None,
        };
        let mut h = Harness::builder()
            .with_size([900.0, 700.0])
            .build_ui(move |ui| {
                let action = show_appimages_page(ui, &[], &fuse);
                assert_eq!(action, AppImagesPageAction::None);
            });
        h.run();
        assert_all_controls_named(&h);
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Check updates")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("Previous versions").is_none(),
            "Previous versions summary should be omitted when prev_count == 0"
        );
        assert!(
            h.query_by_label_contains("FUSE runtime needs attention")
                .is_none(),
            "FUSE notice should not appear when FUSE is healthy"
        );
    }

    #[test]
    fn appimages_page_renders_fuse_warning_managers_and_prev_rollback() {
        let fuse = FuseStatus {
            dev_fuse_present: true,
            libfuse2_installed: false,
            advice: Some(
                "libfuse2t64 is not installed; older AppImages require it: sudo apt install libfuse2t64"
                    .to_owned(),
            ),
        };
        let apps = vec![
            DiscoveredAppImage {
                path: PathBuf::from("/home/tester/Applications/Obsidian.AppImage"),
                size_bytes: 120_000_000,
                prev_path: Some(PathBuf::from(
                    "/home/tester/Applications/Obsidian.AppImage.prev",
                )),
                prev_size_bytes: 115_000_000,
                manager: ExternalManager::DebianUpdate,
                desktop_entry: Some(PathBuf::from(
                    "/home/tester/.local/share/applications/obsidian.desktop",
                )),
                elf_meta: Some(ElfAppImageMeta {
                    upd_info: Some(
                        "gh-releases-zsync|obsidianmd|obsidian-releases|latest|Obsidian-*.AppImage.zsync"
                            .to_owned(),
                    ),
                    has_sha256_sig: true,
                    has_sig_key: true,
                }),
                update_source: UpdateSource::GhReleasesZsync {
                    owner: "obsidianmd".to_owned(),
                    repo: "obsidian-releases".to_owned(),
                    tag: "latest".to_owned(),
                    pattern: "Obsidian-*.AppImage.zsync".to_owned(),
                },
            },
            DiscoveredAppImage {
                path: PathBuf::from("/home/tester/Applications/Heroic.AppImage"),
                size_bytes: 95_000_000,
                prev_path: None,
                prev_size_bytes: 0,
                manager: ExternalManager::GearLever,
                desktop_entry: Some(PathBuf::from(
                    "/home/tester/.local/share/applications/gearlever_heroic.desktop",
                )),
                elf_meta: None,
                update_source: UpdateSource::None,
            },
            DiscoveredAppImage {
                path: PathBuf::from("/home/tester/Applications/Kdenlive.AppImage"),
                size_bytes: 210_000_000,
                prev_path: None,
                prev_size_bytes: 0,
                manager: ExternalManager::AppMan,
                desktop_entry: None,
                elf_meta: None,
                update_source: UpdateSource::Zsync {
                    url: "https://example.org/kdenlive.AppImage.zsync".to_owned(),
                },
            },
            DiscoveredAppImage {
                path: PathBuf::from("/home/tester/Applications/Standalone.AppImage"),
                size_bytes: 40_000_000,
                prev_path: None,
                prev_size_bytes: 0,
                manager: ExternalManager::Unmanaged,
                desktop_entry: None,
                elf_meta: None,
                update_source: UpdateSource::Unsupported(
                    "zsync|http://insecure.example.org/app.zsync".to_owned(),
                ),
            },
        ];

        let mut h = Harness::builder()
            .with_size([960.0, 1200.0])
            .build_ui(move |ui| {
                let _ = show_appimages_page(ui, &apps, &fuse);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_label_contains("FUSE runtime needs attention:")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("Previous versions: 1 (115 MB)")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "Managed").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Gear Lever")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "AM/AppMan")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Unmanaged")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "Signed").is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Roll back (115 MB)")
                .is_some()
        );
        assert_eq!(
            h.query_all_by_role_and_label(Role::Button, "Take over")
                .count(),
            2
        );
    }
}
