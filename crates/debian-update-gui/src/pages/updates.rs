//! Updates, the plan (`mockups/updates-plan.html`): the plan in plain words from the core's
//! simulation and plan rows, the "Safe to start" checks that could be read as the normal user,
//! and the expert list one click away (closed by default). "Update now" is the only primary
//! button; it needs the helper (D81) and does nothing yet.

use debian_update_core::apt::ChangeKind;
use debian_update_core::dpkg::Audit;
use debian_update_core::progress::Part;
use debian_update_core::txlog::{DeltaKind, PackageDelta, TransactionRecord, TxStatus};
use debian_update_i18n::Key;
use eframe::egui::{Align, Id, Layout, Margin, Stroke, TextEdit, Ui, vec2};

use super::updates_states::{DoneAction, FailedAction, HeldViewAction};
use super::{body, bytes, head};
use crate::app::{App, Page, UpdatesTab, UpdatesView};
use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::overlays;
use crate::theme::{self, Tokens, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

pub fn show(ui: &mut Ui, app: &mut App) {
    if !matches!(app.updates_view, UpdatesView::Plan) {
        show_lifecycle_view(ui, app);
        return;
    }
    let t = theme::tokens_of(ui);
    let n = app.model.ready() + app.unified_extras.count();
    let held = app.model.held();
    let title = match n {
        0 => app.tr(Key::GUI_READY_NONE).to_owned(),
        1 => app.tr(Key::GUI_READY_ONE).to_owned(),
        _ => app.i18n.fmt(Key::GUI_READY_MANY, &[("count", &n)]),
    };
    let removes = app.model.sim().map_or(0, |s| s.removals.len());
    let sub = match (removes, held) {
        (0, 0) => app.tr(Key::GUI_PLAN_SUB_CLEAN).to_owned(),
        (0, h) => app.i18n.fmt(Key::GUI_PLAN_SUB_HELD, &[("count", &h)]),
        (r, _) => app.i18n.fmt(Key::GUI_PLAN_SUB_REMOVES, &[("count", &r)]),
    };
    let mut leave = false;
    let mut run_update = false;
    head(ui, &title, Some(&sub), |ui| {
        let plan_ready =
            app.model.sim().is_some() || (app.model.ready() == 0 && !app.unified_extras.is_empty());
        let has_updates = n > 0;
        let can_update = plan_ready && has_updates;
        let btn_label = if !plan_ready && app.live_loading {
            app.tr(Key::CHECKING_FOR_UPDATES)
        } else {
            app.tr(Key::GUI_UPDATE_NOW)
        };
        ui.add_enabled_ui(can_update, |ui| {
            let update_btn = widgets::button(
                ui,
                btn_label,
                Some(Icon::Update),
                Kind::Primary,
                Size::Normal,
            )
            .on_hover_text(app.tr(Key::GUI_UPDATE_NOW_TIP));
            help_card::attach(
                &update_btn,
                &HelpCardSpec {
                    title: "Apply update plan".to_owned(),
                    plain_summary: "Downloads and installs all ready system updates and apps in one safe step after checking that nothing important will be removed.".to_owned(),
                    badges: vec!["Updates".to_owned(), "RustGuard".to_owned()],
                    tech_detail: Some(
                        "Disabled while checking or when your system is already up to date. Safe held-back updates can also be verified and included automatically."
                            .to_owned(),
                    ),
                    related_command: None,
                },
            );
            if update_btn.clicked() {
                run_update = true;
            }
        });
        let not_now = widgets::button(
            ui,
            app.tr(Key::GUI_NOT_NOW),
            None,
            Kind::Normal,
            Size::Normal,
        );
        help_card::attach(
            &not_now,
            &HelpCardSpec {
                title: "Return to Overview".to_owned(),
                plain_summary: "Leaves the update plan without installing anything. Your packages remain untouched.".to_owned(),
                badges: vec!["Read-only".to_owned()],
                tech_detail: None,
                related_command: None,
            },
        );
        if not_now.clicked() {
            leave = true;
        }
    });
    if run_update {
        app.trigger_apply_plan(ui.ctx());
    }
    if leave {
        app.page = Page::Overview;
        ui.ctx().request_repaint();
        return;
    }
    tabs(ui, app, &t, n, held);
    match app.updates_tab {
        UpdatesTab::Ready => body(ui, "updates-ready", |ui| ready(ui, app, &t)),
        UpdatesTab::Held => body(ui, "updates-held", |ui| held_back(ui, app)),
        UpdatesTab::History => body(ui, "updates-history", |ui| history(ui, &app.tx_history, &t)),
    }
}

/// The line tabs (`.tabs`) with the hairline under them.
fn tabs(ui: &mut Ui, app: &mut App, t: &Tokens, n: usize, held: usize) {
    let rect = ui
        .horizontal(|ui| {
            ui.add_space(size::PAGE_PAD_X);
            ui.spacing_mut().item_spacing.x = space::SM;
            for (tab, key, count) in [
                (UpdatesTab::Ready, Key::GUI_TAB_READY, Some(n)),
                (UpdatesTab::Held, Key::GUI_TAB_HELD, Some(held)),
                (UpdatesTab::History, Key::GUI_TAB_HISTORY, None),
            ] {
                let r = widgets::tab(ui, app.tr(key), count, app.updates_tab == tab);
                let tab_help = match tab {
                    UpdatesTab::Ready => HelpCardSpec {
                        title: "Ready updates".to_owned(),
                        plain_summary: "Shows the plain-language update plan, safety checks, and full package diff.".to_owned(),
                        badges: vec!["Updates".to_owned(), "Read-only".to_owned()],
                        tech_detail: None,
                        related_command: Some("apt-get -s full-upgrade".to_owned()),
                    },
                    UpdatesTab::Held => HelpCardSpec {
                        title: "Held-back packages".to_owned(),
                        plain_summary: "Lists packages APT is holding back due to Debian transitions or manual holds, with plain explanations.".to_owned(),
                        badges: vec!["Held".to_owned(), "Safe".to_owned()],
                        tech_detail: None,
                        related_command: Some("apt-mark showhold".to_owned()),
                    },
                    UpdatesTab::History => HelpCardSpec {
                        title: "Update history".to_owned(),
                        plain_summary: "Shows past Debian Update transactions and the exact packages added, upgraded, or removed.".to_owned(),
                        badges: vec!["Audit".to_owned(), "Read-only".to_owned()],
                        tech_detail: None,
                        related_command: None,
                    },
                };
                help_card::attach(&r, &tab_help);
                if r.clicked() && app.updates_tab != tab {
                    app.updates_tab = tab;
                    ui.ctx().request_repaint();
                }
            }
        })
        .response
        .rect;
    // the hairline runs under the whole row, the chosen tab's underline sits on it
    let full = ui.max_rect();
    ui.painter()
        .hline(full.x_range(), rect.bottom(), Stroke::new(t.line, t.border));
    ui.add_space(18.0);
}

fn ready(ui: &mut Ui, app: &mut App, t: &Tokens) {
    if app.self_update_available.is_some() {
        super::overview::self_update_strip(ui, app, t);
        ui.add_space(space::MD);
    }
    let total = ui.available_width();
    let gap = space::LG;
    let right_w = ((total - gap) * size::PLAN_RIGHT_SHARE).floor();
    let left_w = total - gap - right_w;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        ui.allocate_ui_with_layout(vec2(left_w, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(left_w);
            ui.spacing_mut().item_spacing.y = space::LG;
            what_happens(ui, app, t);
            news(ui, app, t);
        });
        ui.allocate_ui_with_layout(vec2(right_w, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(right_w);
            ui.spacing_mut().item_spacing.y = space::LG;
            safe_to_start(ui, app, t);
            widgets::notice(ui, Tone::Neutral, Icon::Info, |ui| {
                widgets::label(ui, app.tr(Key::GUI_PROTECTS_TITLE), Txt::Label, t.text);
                widgets::label(ui, app.tr(Key::GUI_PROTECTS), Txt::Small, t.text);
                widgets::label(
                    ui,
                    app.tr(Key::GUI_PROTECTS_SNAPSHOTS),
                    Txt::Small,
                    t.text_muted,
                );
            });
        });
    });
}

/// One line of "What will happen": icon, title, second line, and the text or badge on the right.
type PlanLine = (Icon, String, String, Option<(String, Tone)>);

fn what_happens(ui: &mut Ui, app: &mut App, t: &Tokens) {
    widgets::card(ui, widgets::pad(), theme::radius::LG, |ui| {
        widgets::label(ui, app.tr(Key::GUI_WHAT_HAPPENS), Txt::Title, t.text);
        ui.add_space(space::LG - space::SM);
        let Some(sim) = app.model.sim() else {
            if app.live_loading {
                widgets::notice(ui, Tone::Info, Icon::Info, |ui| {
                    widgets::label(ui, app.tr(Key::GUI_CHECKING_HELD_BACK), Txt::Body, t.text);
                });
                return;
            }
            let e = app.model.apt.as_ref().err().cloned().unwrap_or_default();
            widgets::notice(ui, Tone::Warn, Icon::Info, |ui| {
                widgets::label(
                    ui,
                    app.i18n.fmt(Key::GUI_PLAN_UNREADABLE, &[("reason", &e)]),
                    Txt::Body,
                    t.text,
                );
            });
            return;
        };
        let upgrades = sim
            .changes
            .iter()
            .filter(|c| matches!(c.kind(), ChangeKind::Upgrade | ChangeKind::Unknown))
            .count();
        let new = sim.new_packages().count();
        let removed = sim.removals.len();
        let mut rows: Vec<PlanLine> = app
            .model
            .plan
            .rows
            .iter()
            .filter_map(|r| match r.part {
                Part::Apt => Some((
                    Icon::Package,
                    app.tr(Key::GUI_ROW_DEBIAN).to_owned(),
                    app.i18n.fmt(
                        Key::GUI_ROW_DEBIAN_SUB,
                        &[
                            ("upgrades", &upgrades),
                            ("new", &new),
                            ("removed", &removed),
                        ],
                    ),
                    Some((
                        app.i18n.fmt(Key::GUI_PACKAGES, &[("count", &r.count)]),
                        Tone::Neutral,
                    )),
                )),
                Part::Kernel => Some((
                    Icon::Kernel,
                    app.i18n.fmt(
                        Key::GUI_ROW_KERNEL,
                        &[("version", &r.detail.clone().unwrap_or_default())],
                    ),
                    app.tr(Key::GUI_ROW_KERNEL_SUB).to_owned(),
                    Some((app.tr(Key::GUI_BADGE_RESTART_LATER).to_owned(), Tone::Info)),
                )),
                Part::Flatpak => Some((
                    Icon::Layers,
                    app.tr(Key::GUI_FLATPAK_TITLE).to_owned(),
                    app.i18n.fmt(Key::GUI_FLATPAK_SOME, &[("count", &r.count)]),
                    None,
                )),
                Part::Snap if r.count > 0 => Some((
                    Icon::Layers,
                    "Snap packages".to_owned(),
                    format!("{} snap package update(s).", r.count),
                    None,
                )),
                Part::Held | Part::Snap | Part::AppImage => None,
            })
            .collect();
        if let Some(ref cachy) = app.unified_extras.cachyos_kernel_update {
            rows.push((
                Icon::Kernel,
                format!("CachyOS {} kernel {}", cachy.track.label(), cachy.version),
                "Hostonly initramfs + matching CachyOS NVIDIA prebuilt module (atomic bundle)."
                    .to_owned(),
                Some((app.tr(Key::GUI_BADGE_RESTART_LATER).to_owned(), Tone::Info)),
            ));
        }
        if let Some(ref nv_ver) = app.unified_extras.cachyos_nvidia_update {
            rows.push((
                Icon::Gpu,
                format!("CachyOS NVIDIA driver {nv_ver}"),
                "Userspace (amd64 + i386), prebuilt modules, and single DKMS pass for fallback kernels."
                    .to_owned(),
                Some((app.tr(Key::GUI_BADGE_RESTART_LATER).to_owned(), Tone::Info)),
            ));
        }
        if let Some(ref noc) = app.unified_extras.noctalia_update {
            rows.push((
                Icon::Grid,
                format!("Noctalia shell v{}", noc.version),
                "Built cleanly in sandboxed mmdebstrap .deb and upgraded alongside system updates."
                    .to_owned(),
                Some(("Curated".to_owned(), Tone::Neutral)),
            ));
        }
        if let Some(ref lim_ver) = app.unified_extras.limine_binary_update {
            rows.push((
                Icon::Layers,
                format!("Limine bootloader v{lim_ver}"),
                "Upgrades isolated /opt/norse-apps/limine/ binary and automatically reseals ESP BLAKE2b hashes."
                    .to_owned(),
                Some(("Bootloader".to_owned(), Tone::Info)),
            ));
        }
        if let Some(ref sd_ver) = app.unified_extras.sdboot_efi_update {
            rows.push((
                Icon::Layers,
                format!("systemd-boot EFI ({sd_ver})"),
                "Upgrades signed systemd-boot EFI binary and verifies ESP entries automatically."
                    .to_owned(),
                Some(("Bootloader".to_owned(), Tone::Info)),
            ));
        }
        for item in &app.unified_extras.curated_app_updates {
            rows.push((
                Icon::Grid,
                format!("{} {}", item.display_name, item.available_version),
                format!(
                    "{} -> {} (Curated GitHub release)",
                    item.installed_version, item.available_version
                ),
                Some(("Curated".to_owned(), Tone::Neutral)),
            ));
        }
        widgets::list(ui, true, |ui| {
            if rows.is_empty() {
                widgets::row(
                    ui,
                    true,
                    false,
                    |ui| widgets::tile(ui, Icon::Ok, Tone::Ok, true, size::TILE),
                    |ui| {
                        widgets::label(ui, app.tr(Key::GUI_NOTHING_TO_DO), Txt::Label, t.text);
                    },
                    |_| {},
                );
            }
            for (i, (icon, title, sub, trail)) in rows.iter().enumerate() {
                widgets::row(
                    ui,
                    i == 0,
                    false,
                    |ui| widgets::tile(ui, *icon, Tone::Neutral, true, size::TILE),
                    |ui| widgets::title_sub(ui, title, Some(sub), t),
                    |ui| {
                        if let Some((s, tone)) = trail {
                            if *tone == Tone::Neutral {
                                widgets::label_line(ui, s, Txt::Small, t.text_muted);
                            } else {
                                widgets::badge(ui, s, *tone, None);
                            }
                        }
                    },
                );
            }
        });
        if let debian_update_core::plan::SafeFullUpgradeVerdict::Safe {
            unlocked_upgrades,
            ref replaced_support_packages,
            ..
        } = app.model.safe_full_upgrade
        {
            ui.add_space(space::XS);
            widgets::label(
                ui,
                &app.i18n.fmt(
                    Key::GUI_RUSTGUARD_SAFE_FULL_UPGRADE,
                    &[
                        ("removed", &replaced_support_packages.len()),
                        ("unlocked", &unlocked_upgrades),
                    ],
                ),
                Txt::Small,
                t.text_muted,
            );
        }
        ui.add_space(space::XS);
        let exp = widgets::expander(ui, app.tr(Key::GUI_EXPERT_LIST), app.expert_open);
        help_card::attach(
            &exp,
            &HelpCardSpec {
                title: "Expert package list".to_owned(),
                plain_summary: "Expands the full per-package table showing current version, target version, and any removals from the APT simulation.".to_owned(),
                badges: vec!["Read-only".to_owned(), "Details".to_owned()],
                tech_detail: Some("Generated from apt-get -s full-upgrade without touching the dpkg database.".to_owned()),
                related_command: Some("apt-get -s full-upgrade".to_owned()),
            },
        );
        if exp.clicked() {
            app.expert_open = !app.expert_open;
            ui.ctx().request_repaint();
        }
        if app.expert_open {
            ui.add_space(space::XS);
            expert(ui, app, t);
            ui.add_space(space::XS);
        }
        widgets::label(ui, app.tr(Key::GUI_KEEP_WORKING), Txt::Small, t.text_muted);
    });
}

/// Computes a readable scroll height for the expert package table so a nested `ScrollArea`
/// inside the page's outer vertical scroll never collapses to 2 lines.
fn expert_scroll_height(row_count: usize) -> f32 {
    const ROW_H: f32 = 24.0;
    const CHROME_H: f32 = 44.0;
    const MIN_H: f32 = 84.0;
    const MAX_H: f32 = 340.0;
    ((row_count.max(1) as f32) * ROW_H + CHROME_H).clamp(MIN_H, MAX_H)
}

/// The expert list: every package, old version, new version (`.tbl`), from the simulation.
fn expert(ui: &mut Ui, app: &App, t: &Tokens) {
    let Some(sim) = app.model.sim() else { return };
    let total_rows = sim.changes.len() + sim.removals.len();
    let target_h = expert_scroll_height(total_rows);
    widgets::list(ui, true, |ui| {
        eframe::egui::ScrollArea::both()
            .id_salt("expert-list-scroll")
            .min_scrolled_height(target_h)
            .max_height(340.0)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if total_rows == 0 {
                    eframe::egui::Frame::new()
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            widgets::label(
                                ui,
                                app.tr(Key::GUI_NOTHING_TO_DO),
                                Txt::Small,
                                t.text_muted,
                            );
                        });
                    return;
                }
                egui_grid(ui, |ui| {
                    for h in [Key::GUI_COL_PACKAGE, Key::GUI_COL_NOW, Key::GUI_COL_NEW] {
                        widgets::label_line(ui, app.tr(h), Txt::Caption, t.text_muted);
                    }
                    ui.end_row();
                    for c in &sim.changes {
                        widgets::label_line(ui, &c.name, Txt::Mono, t.text);
                        match c.old.as_deref() {
                            Some(old) => widgets::label_line(ui, old, Txt::Mono, t.text_muted),
                            None => {
                                widgets::label_line(ui, app.tr(Key::GUI_COL_NEW), Txt::Mono, t.info)
                            }
                        };
                        widgets::label_line(ui, &c.new, Txt::Mono, t.text);
                        ui.end_row();
                    }
                    for r in &sim.removals {
                        widgets::label_line(ui, &r.name, Txt::Mono, t.danger);
                        widgets::label_line(
                            ui,
                            r.version.as_deref().unwrap_or("-"),
                            Txt::Mono,
                            t.text_muted,
                        );
                        widgets::label_line(ui, app.tr(Key::GUI_REMOVED), Txt::Mono, t.danger);
                        ui.end_row();
                    }
                });
            });
    });
}

fn egui_grid(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    eframe::egui::Frame::new()
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_min_width((ui.available_width() - 4.0).max(0.0));
            eframe::egui::Grid::new("expert-list")
                .num_columns(3)
                .min_col_width(140.0)
                .spacing(vec2(space::XXL, 8.0))
                .striped(true)
                .show(ui, add);
        });
}

fn news(ui: &mut Ui, app: &App, t: &Tokens) {
    widgets::card(ui, widgets::pad(), theme::radius::LG, |ui| {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::News, Tone::Info, false, size::TILE);
            widgets::title_sub(
                ui,
                app.tr(Key::GUI_NEWS_TITLE),
                Some(app.tr(Key::GUI_NEWS_LATER)),
                t,
            );
        });
    });
}

fn safe_to_start(ui: &mut Ui, app: &App, t: &Tokens) {
    widgets::card(ui, widgets::pad(), theme::radius::LG, |ui| {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Shield, Tone::Ok, false, size::TILE);
            widgets::title_sub(
                ui,
                app.tr(Key::GUI_SAFE_TITLE),
                Some(app.tr(Key::GUI_SAFE_CHECKED)),
                t,
            );
        });
        ui.add_space(14.0 - space::SM);
        ui.spacing_mut().item_spacing.y = 10.0;
        match app.model.facts.free_root {
            Some(b) => widgets::check(
                ui,
                Icon::Disk,
                Tone::Ok,
                app.tr(Key::GUI_CHECK_SPACE),
                Some(
                    &app.i18n
                        .fmt(Key::GUI_CHECK_SPACE_SUB, &[("free", &bytes(b))]),
                ),
            ),
            None => widgets::check(
                ui,
                Icon::Disk,
                Tone::Info,
                app.tr(Key::GUI_CHECK_SPACE),
                Some(app.tr(Key::GUI_CHECK_AT_START)),
            ),
        }
        match &app.model.audit {
            Audit::Clean => widgets::check(
                ui,
                Icon::Ok,
                Tone::Ok,
                app.tr(Key::GUI_CHECK_FINISHED),
                None,
            ),
            Audit::Problems(_) | Audit::Failed(_) => widgets::check(
                ui,
                Icon::Ok,
                Tone::Warn,
                app.tr(Key::GUI_CHECK_UNFINISHED),
                Some(app.tr(Key::GUI_CHECK_UNFINISHED_SUB)),
            ),
        }
        let removes = app.model.sim().map_or(0, |s| s.removals.len());
        if removes == 0 {
            widgets::check(
                ui,
                Icon::Package,
                Tone::Ok,
                app.tr(Key::GUI_CHECK_NO_REMOVAL),
                None,
            );
        } else {
            widgets::check(
                ui,
                Icon::Package,
                Tone::Warn,
                &app.i18n
                    .fmt(Key::GUI_PLAN_SUB_REMOVES, &[("count", &removes)]),
                None,
            );
        }
        // what only the run itself can check, said so
        for (icon, key, sub) in [
            (Icon::Plug, Key::GUI_CHECK_POWER, Key::GUI_CHECK_POWER_SUB),
            (Icon::Lock, Key::GUI_CHECK_LOCK, Key::GUI_CHECK_AT_START),
            (Icon::Bug, Key::GUI_CHECK_BUGS, Key::GUI_CHECK_BUGS_SUB),
        ] {
            widgets::check(ui, icon, Tone::Info, app.tr(key), Some(app.tr(sub)));
        }
    });
}

fn held_back(ui: &mut Ui, app: &mut App) {
    let kept_back: &[String] = if !app.is_live() && !app.held_judgements.is_empty() {
        &[]
    } else {
        app.model.kept_back_packages()
    };
    let checking = app.held_judging || app.live_loading;
    let total = kept_back.len();
    let done = kept_back
        .iter()
        .filter(|p| app.held_judgements.iter().any(|j| &j.package == *p))
        .count();
    let progress_line = (checking && total > 0 && done < total).then(|| {
        app.i18n.fmt(
            Key::GUI_HELD_CHECKING_PROGRESS,
            &[("done", &done), ("total", &total)],
        )
    });
    let labels = super::updates_states::HeldListLabels {
        empty_title: app.tr(Key::GUI_HELD_NONE_TITLE),
        empty_sub: app.tr(Key::GUI_HELD_NONE_SUB),
        checking_empty_title: app.tr(Key::GUI_HELD_CHECKING_TITLE),
        checking_empty_sub: app.tr(Key::GUI_HELD_CHECKING_SUB),
        checking_badge: app.tr(Key::GUI_HELD_CHECKING_BADGE),
        checking_pkg_sub: app.tr(Key::GUI_HELD_CHECKING_PKG_SUB),
        waits_badge: app.tr(Key::GUI_BADGE_WAITS),
        waits_pkg_sub: app.tr(Key::GUI_HELD_WHY_LATER),
        progress_line,
    };
    match super::updates_states::show_held_packages(
        ui,
        kept_back,
        &app.held_judgements,
        checking,
        &labels,
    ) {
        HeldViewAction::None => {}
        HeldViewAction::InspectPackage(pkg) => {
            app.inspect_held_package(&pkg, ui.ctx());
        }
        HeldViewAction::InstallSafely(pkg) => {
            app.trigger_install_held_safe(pkg, ui.ctx());
        }
    }
}

fn tx_status_meta(ui: &Ui, status: TxStatus) -> (&'static str, Tone, Icon) {
    match status {
        TxStatus::Succeeded => (crate::tr(ui, Key::GUI_TX_STATUS_SUCCEEDED), Tone::Ok, Icon::Check),
        TxStatus::Failed => (crate::tr(ui, Key::GUI_TX_STATUS_FAILED), Tone::Bad, Icon::Bug),
        TxStatus::Interrupted => (
            crate::tr(ui, Key::GUI_TX_STATUS_INTERRUPTED),
            Tone::Warn,
            Icon::Info,
        ),
        TxStatus::Running => (
            crate::tr(ui, Key::GUI_TX_STATUS_RUNNING),
            Tone::Accent,
            Icon::Update,
        ),
        TxStatus::Planned => (
            crate::tr(ui, Key::GUI_TX_STATUS_PLANNED),
            Tone::Info,
            Icon::Hourglass,
        ),
    }
}

fn delta_kind_label_i18n(ui: &Ui, kind: DeltaKind) -> &'static str {
    match kind {
        DeltaKind::Upgrade => crate::tr(ui, Key::GUI_DELTA_UPGRADE),
        DeltaKind::Install => crate::tr(ui, Key::GUI_DELTA_INSTALL),
        DeltaKind::Remove => crate::tr(ui, Key::GUI_DELTA_REMOVE),
        DeltaKind::Purge => crate::tr(ui, Key::GUI_DELTA_PURGE),
        DeltaKind::Downgrade => crate::tr(ui, Key::GUI_DELTA_DOWNGRADE),
        DeltaKind::Reinstall => crate::tr(ui, Key::GUI_DELTA_REINSTALL),
    }
}

fn delta_kind_label(kind: DeltaKind) -> &'static str {
    match kind {
        DeltaKind::Upgrade => "Upgrade",
        DeltaKind::Install => "Install",
        DeltaKind::Remove => "Remove",
        DeltaKind::Purge => "Purge",
        DeltaKind::Downgrade => "Downgrade",
        DeltaKind::Reinstall => "Reinstall",
    }
}

fn format_delta_versions(delta: &PackageDelta) -> String {
    match (delta.old_version.as_deref(), delta.new_version.as_deref()) {
        (Some(old), Some(new)) => format!("{old} -> {new}"),
        (None, Some(new)) => format!("-> {new}"),
        (Some(old), None) => format!("{old} -> removed"),
        (None, None) => "-".to_owned(),
    }
}

const HISTORY_SEARCH_QUERY_KEY: &str = "updates-history-search-query";

fn delta_matches_query(delta: &PackageDelta, query_lower: &str) -> bool {
    delta.name.to_ascii_lowercase().contains(query_lower)
        || delta
            .arch
            .as_deref()
            .is_some_and(|a| a.to_ascii_lowercase().contains(query_lower))
        || delta
            .old_version
            .as_deref()
            .is_some_and(|v| v.to_ascii_lowercase().contains(query_lower))
        || delta
            .new_version
            .as_deref()
            .is_some_and(|v| v.to_ascii_lowercase().contains(query_lower))
        || delta_kind_label(delta.kind)
            .to_ascii_lowercase()
            .contains(query_lower)
}

fn record_header_matches_query(record: &TransactionRecord, query_lower: &str) -> bool {
    record.id.to_ascii_lowercase().contains(query_lower)
        || record
            .snapshot_note
            .to_ascii_lowercase()
            .contains(query_lower)
        || record
            .started_utc
            .to_ascii_lowercase()
            .contains(query_lower)
}

fn render_delta_list(ui: &mut Ui, deltas: &[&PackageDelta], t: &Tokens) {
    widgets::list(ui, true, |ui| {
        for (idx, delta) in deltas.iter().enumerate() {
            let pkg_label = match delta.arch.as_deref() {
                Some(arch) => format!("{}:{arch}", delta.name),
                None => delta.name.clone(),
            };
            let versions = format_delta_versions(delta);
            let kind_str = delta_kind_label_i18n(ui, delta.kind);
            widgets::row(
                ui,
                idx == 0,
                true,
                |ui| {
                    widgets::badge(ui, kind_str, Tone::Neutral, None);
                },
                |ui| {
                    widgets::label_line(ui, &pkg_label, Txt::Mono, t.text);
                },
                |ui| {
                    widgets::label_line(ui, &versions, Txt::Mono, t.text_muted);
                },
            );
        }
    });
}

fn history(ui: &mut Ui, records: &[TransactionRecord], t: &Tokens) {
    if records.is_empty() {
        widgets::notice(ui, Tone::Neutral, Icon::Info, |ui| {
            widgets::label(
                ui,
                crate::tr(ui, Key::GUI_HISTORY_EMPTY),
                Txt::Body,
                t.text_muted,
            );
        });
        return;
    }

    let query_id = Id::unique(HISTORY_SEARCH_QUERY_KEY);
    let mut search_query = ui
        .ctx()
        .data(|d| d.get_temp::<String>(query_id))
        .unwrap_or_default();

    // Calm Norse Calm Glass search bar at the top of History.
    let search_hint = crate::tr(ui, Key::GUI_HISTORY_SEARCH_HINT);
    let clear_lbl = crate::tr(ui, Key::GUI_COMMON_CLEAR);
    widgets::card(ui, Margin::symmetric(14, 10), theme::radius::MD, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::SM;
            let clear_reserve = if search_query.is_empty() { 0.0 } else { 72.0 };
            let search_w = (ui.available_width() - clear_reserve).max(180.0);
            ui.add_sized(
                [search_w, size::CONTROL_SM],
                TextEdit::singleline(&mut search_query)
                    .id(Id::unique("updates-history-search-input"))
                    .hint_text(search_hint),
            );
            if !search_query.is_empty()
                && widgets::button(ui, clear_lbl, None, Kind::Ghost, Size::Small).clicked()
            {
                search_query.clear();
                ui.ctx().request_repaint();
            }
        });
    });

    let query_trimmed = search_query.trim().to_owned();
    let query_lower = query_trimmed.to_ascii_lowercase();
    let query_active = !query_lower.is_empty();

    ui.ctx().data_mut(|d| {
        d.insert_temp(query_id, search_query);
    });

    let mut matched_records: Vec<(&TransactionRecord, Vec<&PackageDelta>)> = Vec::new();
    let mut matching_pkg_changes = 0usize;

    for record in records {
        if !query_active {
            matched_records.push((record, record.deltas.iter().collect()));
            continue;
        }
        let matching_deltas: Vec<&PackageDelta> = record
            .deltas
            .iter()
            .filter(|d| delta_matches_query(d, &query_lower))
            .collect();
        let header_match = record_header_matches_query(record, &query_lower);
        if !matching_deltas.is_empty() {
            matching_pkg_changes += matching_deltas.len();
            matched_records.push((record, matching_deltas));
        } else if header_match {
            matching_pkg_changes += record.deltas.len();
            matched_records.push((record, record.deltas.iter().collect()));
        }
    }

    ui.add_space(space::SM);
    if query_active {
        if matched_records.is_empty() {
            let no_match =
                crate::tr_fmt(ui, Key::GUI_HISTORY_NO_MATCH, &[("query", &query_trimmed)]);
            widgets::notice(ui, Tone::Neutral, Icon::Info, |ui| {
                widgets::label(ui, no_match, Txt::Body, t.text_muted);
            });
            return;
        }
        let pkg_noun = if matching_pkg_changes == 1 {
            "package change"
        } else {
            "package changes"
        };
        let upd_noun = if matched_records.len() == 1 {
            "update"
        } else {
            "updates"
        };
        widgets::label(
            ui,
            format!(
                "{matching_pkg_changes} matching {pkg_noun} across {} {upd_noun}",
                matched_records.len()
            ),
            Txt::Small,
            t.text_muted,
        );
        ui.add_space(space::XS);
    }

    for (record, shown_deltas) in matched_records {
        let (status_label, tone, icon) = tx_status_meta(ui, record.status);
        ui.push_id(("tx-record", &record.id), |ui| {
            widgets::card(ui, widgets::pad(), theme::radius::LG, |ui| {
                ui.spacing_mut().item_spacing.y = space::MD;
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = space::LG;
                    widgets::tile(ui, icon, tone, false, size::TILE);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::MD;
                            widgets::label_line(ui, &record.id, Txt::Title, t.text);
                            widgets::badge(ui, status_label, tone, Some(icon));
                        });
                        let timing = match record.finished_utc.as_deref() {
                            Some(fin) => format!("{} - {}", record.started_utc, fin),
                            None => record.started_utc.clone(),
                        };
                        widgets::label(ui, timing, Txt::Mono, t.text_muted);
                        if !record.snapshot_note.trim().is_empty() {
                            widgets::label(ui, &record.snapshot_note, Txt::Small, t.text_muted);
                        }
                    });
                });

                if !record.deltas.is_empty() {
                    if query_active && shown_deltas.len() < record.deltas.len() {
                        // Auto-expand matching deltas, with an optional toggle for the full run.
                        render_delta_list(ui, &shown_deltas, t);
                        let expand_id = Id::unique(("tx-history-show-all", &record.id));
                        let mut show_all = ui
                            .ctx()
                            .data(|d| d.get_temp::<bool>(expand_id))
                            .unwrap_or(false);
                        let exp_lbl = crate::tr_fmt(
                            ui,
                            Key::GUI_HISTORY_SHOW_ALL,
                            &[("count", &record.deltas.len())],
                        );
                        let exp = widgets::expander(ui, &exp_lbl, show_all);
                        if exp.clicked() {
                            show_all = !show_all;
                            ui.ctx().data_mut(|d| d.insert_temp(expand_id, show_all));
                            ui.ctx().request_repaint();
                        }
                        if show_all {
                            let all_deltas: Vec<&PackageDelta> = record.deltas.iter().collect();
                            render_delta_list(ui, &all_deltas, t);
                        }
                    } else {
                        render_delta_list(ui, &shown_deltas, t);
                    }
                }
            });
        });
    }
}

enum OrderCountdownAction {
    Cancel,
    StandardOnly,
    Proceed {
        order_digest: String,
        safe_held_pkgs: Vec<String>,
    },
}

fn show_lifecycle_view(ui: &mut Ui, app: &mut App) {
    let mut done_action = DoneAction::None;
    let mut failed_action = FailedAction::None;
    let mut failed_report = None;

    let mut cancel_requested = false;
    let mut order_action: Option<OrderCountdownAction> = None;
    let i18n = app.i18n;
    match &mut app.updates_view {
        UpdatesView::Plan => {}
        UpdatesView::VerifyingOrder(pending) => {
            let t = theme::tokens_of(ui);
            let elapsed_ms = pending.started_at.elapsed().as_millis() as u64;
            let total_ms = pending.duration_ms.max(1);
            let frac = (elapsed_ms as f32 / total_ms as f32).clamp(0.0, 1.0);
            let remaining_s = ((total_ms.saturating_sub(elapsed_ms)) as f32 / 1000.0).max(0.0);
            let count_str = pending.order.safe_held_pkgs.len().to_string();
            let title = i18n.get(Key::GUI_ORDER_VERIFYING_TITLE);
            let sub = i18n.fmt(Key::GUI_ORDER_VERIFYING_SUB, &[("count", &count_str)]);
            let cancel_label = i18n.get(Key::GUI_ORDER_CANCEL);
            let standard_label = i18n.get(Key::GUI_ORDER_STANDARD_ONLY);

            head(ui, title, Some(&sub), |ui| {
                if widgets::button(ui, cancel_label, None, Kind::Ghost, Size::Normal).clicked() {
                    order_action = Some(OrderCountdownAction::Cancel);
                }
                if widgets::button(ui, standard_label, None, Kind::Normal, Size::Normal).clicked() {
                    order_action = Some(OrderCountdownAction::StandardOnly);
                }
            });
            body(ui, "updates-verifying-order", |ui| {
                widgets::card(ui, widgets::pad(), theme::radius::LG, |ui| {
                    ui.spacing_mut().item_spacing.y = space::MD;
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = space::LG;
                        widgets::tile(ui, Icon::Shield, Tone::Info, false, size::TILE);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = space::XS;
                            widgets::label(
                                ui,
                                format!(
                                    "+{} safe held-back ({}) · 0 removals · starting in {:.1} s",
                                    pending.order.safe_held_pkgs.len(),
                                    pending.order.safe_held_pkgs.join(", "),
                                    remaining_s
                                ),
                                Txt::Label,
                                t.text,
                            );
                            if !pending.order.extra_dep_pkgs.is_empty() {
                                widgets::label(
                                    ui,
                                    format!(
                                        "Also installs required dependencies: {}",
                                        pending.order.extra_dep_pkgs.join(", ")
                                    ),
                                    Txt::Small,
                                    t.text_muted,
                                );
                            }
                        });
                    });
                    // Calm 2px single-accent progress hairline over neutral track.
                    let desired = eframe::egui::vec2(ui.available_width(), 2.0);
                    let (rect, _) = ui.allocate_exact_size(desired, eframe::egui::Sense::hover());
                    ui.painter().rect_filled(rect, 1.0, t.border);
                    let fill_rect = eframe::egui::Rect::from_min_size(
                        rect.min,
                        eframe::egui::vec2(rect.width() * frac, rect.height()),
                    );
                    ui.painter().rect_filled(fill_rect, 1.0, t.accent);
                });
            });

            if order_action.is_none() {
                if elapsed_ms >= total_ms {
                    order_action = Some(OrderCountdownAction::Proceed {
                        order_digest: pending.order.expected_digest.as_str().to_owned(),
                        safe_held_pkgs: pending.order.safe_held_pkgs.clone(),
                    });
                } else {
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(50));
                }
            }
        }
        UpdatesView::Progress(progress) => {
            let can_cancel = matches!(
                progress.active_phase,
                None | Some(debian_update_core::progress::Phase::Download)
            );
            let title = crate::tr(ui, Key::GUI_UPD_PROGRESS_TITLE);
            let sub = crate::tr(ui, Key::GUI_UPD_PROGRESS_SUB);
            let cancel_lbl = crate::tr(ui, Key::GUI_COMMON_CANCEL);
            let tip_safe = crate::tr(ui, Key::GUI_UPD_CANCEL_TIP_SAFE);
            let tip_busy = crate::tr(ui, Key::GUI_UPD_CANCEL_TIP_BUSY);
            head(ui, title, Some(sub), |ui| {
                ui.add_enabled_ui(can_cancel, |ui| {
                    let btn = widgets::button(ui, cancel_lbl, None, Kind::Normal, Size::Normal);
                    let resp = if can_cancel {
                        btn.on_hover_text(tip_safe)
                    } else {
                        btn.on_hover_text(tip_busy)
                    };
                    if resp.clicked() {
                        cancel_requested = true;
                    }
                });
            });
            body(ui, "updates-progress", |ui| {
                super::updates_states::show_progress_view(ui, progress);
            });
        }
        UpdatesView::Finalizing => {
            let t = theme::tokens_of(ui);
            let title = crate::tr(ui, Key::GUI_UPD_FINALIZING_TITLE);
            let sub = crate::tr(ui, Key::GUI_UPD_FINALIZING_SUB);
            let card_title = crate::tr(ui, Key::GUI_UPD_FINALIZING_CARD_TITLE);
            let card_body = crate::tr(ui, Key::GUI_UPD_FINALIZING_CARD_BODY);
            let badge_lbl = crate::tr(ui, Key::GUI_UPD_RUNNING_CHECKS);
            head(ui, title, Some(sub), |_| {});
            body(ui, "updates-finalizing", |ui| {
                widgets::card(ui, widgets::pad(), theme::radius::LG, |ui| {
                    ui.spacing_mut().item_spacing.y = space::MD;
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = space::LG;
                        widgets::tile(ui, Icon::Ok, Tone::Ok, true, size::TILE);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = space::XS;
                            widgets::label(ui, card_title, Txt::Title, t.text);
                            widgets::label(ui, card_body, Txt::Body, t.text_muted);
                        });
                    });
                    widgets::badge(ui, badge_lbl, Tone::Neutral, Some(Icon::Hourglass));
                });
            });
        }
        UpdatesView::Done {
            advice,
            needrestart,
            open_apps,
        } => {
            head(
                ui,
                crate::tr(ui, Key::GUI_UPD_COMPLETE_TITLE),
                Some(crate::tr(ui, Key::GUI_UPD_COMPLETE_SUB)),
                |_| {},
            );
            body(ui, "updates-done", |ui| {
                done_action = super::updates_states::show_done_view(
                    ui,
                    advice,
                    needrestart.as_ref(),
                    open_apps,
                );
            });
        }
        UpdatesView::Failed {
            cause,
            safe_summary,
            repair_steps,
            details,
        } => {
            head(
                ui,
                crate::tr(ui, Key::GUI_FAILURE_TITLE),
                Some(crate::tr(ui, Key::GUI_UPD_STOPPED_SUB)),
                |_| {},
            );
            body(ui, "updates-failed", |ui| {
                failed_action = super::updates_states::show_failed_view(
                    ui,
                    cause,
                    safe_summary,
                    repair_steps,
                    details,
                );
                if matches!(failed_action, FailedAction::CopyReport) {
                    failed_report = Some(format!(
                        "Cause: {cause}\nSafe summary: {safe_summary}\n\nDetails:\n{details}"
                    ));
                }
            });
        }
    }

    if let Some(act) = order_action {
        match act {
            OrderCountdownAction::Cancel => {
                app.updates_view = UpdatesView::Plan;
                app.notify_info(ui.ctx(), app.tr(Key::GUI_UPD_CANCELLED_TOAST));
                ui.ctx().request_repaint();
            }
            OrderCountdownAction::StandardOnly => {
                app.updates_view = UpdatesView::Plan;
                app.execute_unified_update(None, ui.ctx());
            }
            OrderCountdownAction::Proceed {
                order_digest,
                safe_held_pkgs,
            } => {
                app.execute_unified_update(Some((order_digest, safe_held_pkgs)), ui.ctx());
            }
        }
        return;
    }

    if cancel_requested {
        app.cancel_active_update(ui.ctx());
        return;
    }

    match done_action {
        DoneAction::None => {}
        DoneAction::BackToOverview => {
            app.page = Page::Overview;
            app.updates_view = UpdatesView::Plan;
            ui.ctx().request_repaint();
        }
        DoneAction::RestartServices(units) => {
            app.trigger_restart_services(units, ui.ctx());
        }
        DoneAction::RestartNow => {
            app.pending_confirm_reboot = true;
            app.active_dialog = Some(overlays::DialogKind::Confirm {
                title: app.tr(Key::GUI_RESTART_CONFIRM_TITLE).to_owned(),
                body: app.tr(Key::GUI_RESTART_CONFIRM_BODY).to_owned(),
                confirm_label: app.tr(Key::GUI_RESTART_NOW_BTN).to_owned(),
                cancel_label: app.tr(Key::GUI_COMMON_CANCEL).to_owned(),
            });
            ui.ctx().request_repaint();
        }
    }

    match failed_action {
        FailedAction::None => {}
        FailedAction::Repair => {
            app.trigger_repair(ui.ctx());
        }
        FailedAction::CopyReport => {
            if let Some(report) = failed_report {
                ui.ctx().copy_text(report);
                app.notify_info(ui.ctx(), app.tr(Key::GUI_COPIED_FAILURE_REPORT));
            }
        }
        FailedAction::AskAgent => {
            app.active_dialog = Some(overlays::DialogKind::Confirm {
                title: app.tr(Key::GUI_DIAG_HELP_TITLE).to_owned(),
                body: app.tr(Key::GUI_DIAG_UPDATE_HELP_BODY).to_owned(),
                confirm_label: app.tr(Key::GUI_COMMON_UNDERSTOOD).to_owned(),
                cancel_label: app.tr(Key::GUI_COMMON_CLOSE).to_owned(),
            });
            ui.ctx().request_repaint();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::ActionRequest;
    use crate::model::Model;
    use debian_update_core::self_update::SelfUpdateRelease;
    use debian_update_i18n::I18n;
    use eframe::egui::accesskit::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    #[test]
    fn updates_page_hides_or_shows_self_update_strip_and_emits_install() {
        let mut app = App::new(I18n::new("en"), Model::captured());
        app.capture_actions = true;
        let mut h = Harness::builder()
            .with_size([1080.0, 820.0])
            .build_ui_state(
                |ui, app: &mut App| {
                    show(ui, app);
                },
                app,
            );
        h.run();

        assert!(
            h.query_by_role_and_label(Role::Button, "Update DebianUpdate")
                .is_none(),
            "Updates page must hide self-update strip when up to date"
        );

        let rel = SelfUpdateRelease {
            tag_name: "v26.12.2".to_owned(),
            version: "26.12.2".to_owned(),
            display_version: "26.12.2".to_owned(),
            prerelease: false,
            html_url: "https://github.com/TuxOfValhalla/debian-update/releases/tag/v26.12.2"
                .to_owned(),
            published_at: None,
            deb_asset_name: "debian-update_26.12.2_amd64.deb".to_owned(),
            deb_download_url: "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.2/debian-update_26.12.2_amd64.deb".to_owned(),
            sha256: "f".repeat(64),
        };
        h.state_mut().self_update_available = Some(rel.clone());
        h.run();

        assert!(
            h.query_by_label("DebianUpdate 26.12.2 is available")
                .is_some(),
            "Updates page must show self-update strip when available"
        );
        h.query_by_role_and_label(Role::Button, "Update DebianUpdate")
            .expect("Update DebianUpdate button on Updates")
            .click();
        h.run();

        assert_eq!(h.state().captured_actions.len(), 1);
        match &h.state().captured_actions[0] {
            ActionRequest::InstallSelfUpdate(got) => assert_eq!(got, &rel),
            other => panic!("expected InstallSelfUpdate, got {other:?}"),
        }
    }

    #[test]
    fn history_search_filters_runs_shows_pipewire_deltas_and_clears() {
        let mut app = App::new(I18n::new("en"), Model::captured());
        app.updates_tab = UpdatesTab::History;
        app.tx_history = vec![
            TransactionRecord {
                id: "tx-audio-run".to_owned(),
                started_utc: "2026-12-06T10:00:00Z".to_owned(),
                finished_utc: Some("2026-12-06T10:00:15Z".to_owned()),
                status: TxStatus::Succeeded,
                snapshot_note: "debian-update-helper apply-plan".to_owned(),
                deltas: vec![
                    PackageDelta {
                        name: "pipewire".to_owned(),
                        arch: Some("amd64".to_owned()),
                        old_version: Some("1.4.1-1".to_owned()),
                        new_version: Some("1.4.2-1".to_owned()),
                        kind: DeltaKind::Upgrade,
                    },
                    PackageDelta {
                        name: "bash".to_owned(),
                        arch: Some("amd64".to_owned()),
                        old_version: Some("5.2-1".to_owned()),
                        new_version: Some("5.2-2".to_owned()),
                        kind: DeltaKind::Upgrade,
                    },
                ],
            },
            TransactionRecord {
                id: "tx-gpu-run".to_owned(),
                started_utc: "2026-12-05T09:00:00Z".to_owned(),
                finished_utc: Some("2026-12-05T09:00:20Z".to_owned()),
                status: TxStatus::Succeeded,
                snapshot_note: "apt-get install mesa-vulkan-drivers".to_owned(),
                deltas: vec![PackageDelta {
                    name: "mesa-vulkan-drivers".to_owned(),
                    arch: Some("amd64".to_owned()),
                    old_version: Some("25.0.1-1".to_owned()),
                    new_version: Some("25.0.2-1".to_owned()),
                    kind: DeltaKind::Upgrade,
                }],
            },
        ];

        let mut h = Harness::builder()
            .with_size([1080.0, 820.0])
            .build_ui_state(
                |ui, app: &mut App| {
                    show(ui, app);
                },
                app,
            );
        h.run();

        // Both runs are visible initially.
        assert!(h.query_by_label("tx-audio-run").is_some());
        assert!(h.query_by_label("tx-gpu-run").is_some());

        // Set search query to "pipewire" in egui temp state and re-render.
        h.ctx.data_mut(|d| {
            d.insert_temp(Id::unique(HISTORY_SEARCH_QUERY_KEY), "pipewire".to_owned());
        });
        h.run();

        // Non-matching run is filtered out; matching pipewire delta and summary are shown.
        assert!(h.query_by_label("tx-audio-run").is_some());
        assert!(h.query_by_label("tx-gpu-run").is_none());
        assert!(h.query_by_label("pipewire:amd64").is_some());
        assert!(h.query_by_label("1.4.1-1 -> 1.4.2-1").is_some());
        assert!(h.query_by_label("bash:amd64").is_none());
        assert!(
            h.query_by_label("1 matching package change across 1 update")
                .is_some()
        );

        // Clicking Clear restores all runs.
        h.query_by_role_and_label(Role::Button, "Clear")
            .expect("Clear button should appear when search query is non-empty")
            .click();
        h.run();
        assert!(h.query_by_label("tx-audio-run").is_some());
        assert!(h.query_by_label("tx-gpu-run").is_some());

        // Non-matching query displays calm empty-state message.
        h.ctx.data_mut(|d| {
            d.insert_temp(
                Id::unique(HISTORY_SEARCH_QUERY_KEY),
                "nonexistent-pkg-xyz".to_owned(),
            );
        });
        h.run();
        assert!(
            h.query_by_label("No updates or packages match 'nonexistent-pkg-xyz'")
                .is_some()
        );
    }

    #[test]
    fn what_happens_shows_snap_and_curated_app_updates() {
        let mut app = App::new(I18n::new("en"), Model::captured());
        app.model.plan.rows.push(debian_update_core::progress::PlanRow {
            part: Part::Snap,
            count: 2,
            detail: None,
        });
        app.unified_extras
            .curated_app_updates
            .push(crate::actions::CuratedAppUpdateInfo {
                id: "faugus".to_owned(),
                display_name: "Faugus Launcher".to_owned(),
                installed_version: "1.9.10-1~norse1".to_owned(),
                available_version: "1.9.11".to_owned(),
            });

        let mut h = Harness::builder()
            .with_size([1080.0, 820.0])
            .build_ui_state(
                |ui, app: &mut App| {
                    show(ui, app);
                },
                app,
            );
        h.run();

        assert!(h.query_by_label("Snap packages").is_some());
        assert!(h.query_by_label("2 snap package update(s).").is_some());
        assert!(h.query_by_label("Faugus Launcher 1.9.11").is_some());
        assert!(
            h.query_by_label("1.9.10-1~norse1 -> 1.9.11 (Curated GitHub release)")
                .is_some()
        );
    }

    #[test]
    fn updates_page_counts_unified_extras_and_enables_update_now_when_apt_is_zero() {
        use debian_update_core::sysroot::SysRoot;
        use egui_kittest::kittest::NodeT as _;

        let empty_model =
            Model::from_cached_status(&SysRoot::at("/nonexistent"), crate::model::Facts::captured());
        assert_eq!(empty_model.ready(), 0);
        let mut app = App::new(I18n::new("en"), empty_model);
        app.unified_extras.cachyos_kernel_update =
            Some(crate::actions::CachyOsMirrorStatus {
                track: crate::actions::CachyOsTrack::Bore,
                winning_repo: "cachyos-v4".to_owned(),
                version: "7.3.8-1".to_owned(),
                package_name: "linux-cachyos-bore".to_owned(),
                mirror_url: "https://cdn77.cachyos.org/repo/x86_64_v4/cachyos-v4/cachyos-v4.db"
                    .to_owned(),
                fallback_used: false,
                selection_reason: "Newest release on cachyos-v4".to_owned(),
            });
        app.unified_extras.curated_app_updates.push(
            crate::actions::CuratedAppUpdateInfo {
                id: "faugus-launcher".to_owned(),
                display_name: "Faugus Launcher".to_owned(),
                installed_version: "2.5.0-1".to_owned(),
                available_version: "2.6.4".to_owned(),
            },
        );
        app.unified_extras.limine_binary_update = Some("9.2.0".to_owned());

        let mut h = Harness::builder()
            .with_size([1080.0, 820.0])
            .build_ui_state(
                |ui, app: &mut App| {
                    show(ui, app);
                },
                app,
            );
        h.run();

        assert!(h.query_by_label("3 updates are ready").is_some());
        assert!(h.query_by_label("Everything is up to date").is_none());
        let btn = h
            .query_by_role_and_label(Role::Button, h.state().tr(Key::GUI_UPDATE_NOW))
            .expect("Update now button");
        assert!(!btn.accesskit_node().is_disabled());
    }
}
