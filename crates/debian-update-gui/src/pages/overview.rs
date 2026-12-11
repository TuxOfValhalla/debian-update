//! Overview (`mockups/home.html`): one answer ("is my computer up to date and safe?") and one
//! primary button; every other card is calm and links to its page. Nothing moves at rest.

use debian_update_core::dpkg::Audit;
use debian_update_core::flatpak::FlatpakCheck;
use debian_update_core::txlog::{DeltaKind, TransactionRecord, TxStatus};
use debian_update_i18n::Key;
use eframe::egui::{self, Id, Margin, Mesh, Rect, Shape, Ui, pos2, vec2};

use super::{body, bytes, head};
use crate::app::{App, Page, UpdatesTab, UpdatesView};
use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

pub fn show(ui: &mut Ui, app: &mut App) {
    let t = theme::tokens_of(ui);
    let system = app
        .model
        .facts
        .system
        .clone()
        .unwrap_or_else(|| app.tr(Key::GUI_SYSTEM_UNKNOWN).to_owned());
    let sub = app.i18n.fmt(Key::GUI_OVERVIEW_SUB, &[("system", &system)]);
    let mut check_now = false;
    head(ui, app.tr(Key::GUI_OVERVIEW_TITLE), Some(&sub), |ui| {
        let check_btn = widgets::button(
            ui,
            app.tr(Key::GUI_CHECK_NOW),
            Some(Icon::Restart),
            Kind::Ghost,
            Size::Small,
        )
        .on_hover_text(app.tr(Key::GUI_CHECK_NOW_TIP));
        help_card::attach(
            &check_btn,
            &HelpCardSpec {
                title: "Check for updates".to_owned(),
                plain_summary: "Checks for new system and app updates in the background without changing or installing anything.".to_owned(),
                badges: vec!["Read-only".to_owned(), "Updates".to_owned()],
                tech_detail: Some(
                    "Refreshes your update list and checks whether any packages need to wait for Debian before installing."
                        .to_owned(),
                ),
                related_command: None,
            },
        );
        if check_btn.clicked() {
            check_now = true;
        }
        if app.live_loading {
            widgets::badge(ui, app.tr(Key::CHECKING_FOR_UPDATES), Tone::Neutral, None);
        }
    });
    if check_now {
        app.trigger_check_now(ui.ctx());
    }
    body(ui, "overview", |ui| {
        hero(ui, app, &t);
        self_update_strip(ui, app, &t);
        eac_quick_strip(ui, app, &t);
        readonly_probes_opt_in_strip(ui, app, &t);
        this_computer(ui, app, &t);
        if app.settings.show_power_tools {
            power_tools(ui, app, &t);
        }
        lately(ui, app, &t);
    });
}

/// Calm single-row DebianUpdate self-update strip shared by Overview and Updates.
/// Renders nothing at all when `app.self_update_available` is `None`.
pub(crate) fn self_update_strip(ui: &mut Ui, app: &mut App, t: &Tokens) {
    let Some(rel) = app.self_update_available.clone() else {
        return;
    };
    let title = app.i18n.fmt(
        Key::GUI_SELF_UPDATE_AVAILABLE,
        &[("version", &rel.display_version)],
    );
    let sub = app.tr(Key::GUI_SELF_UPDATE_SUB);
    let beta_badge = app.tr(Key::GUI_SELF_UPDATE_BETA_BADGE);
    let installing = app.self_update_installing;
    let btn_label = if installing {
        app.tr(Key::GUI_SELF_UPDATE_INSTALLING)
    } else {
        app.tr(Key::GUI_SELF_UPDATE_BTN)
    };

    let mut trigger_install = false;
    widgets::card(ui, Margin::symmetric(18, 14), radius::LG, |ui| {
        let narrow = ui.available_width() < 640.0;
        let draw_btn = |ui: &mut Ui, trigger_install: &mut bool| {
            ui.add_enabled_ui(!installing, |ui| {
                let r = widgets::button(
                    ui,
                    btn_label,
                    Some(Icon::Update),
                    Kind::Normal,
                    Size::Normal,
                );
                help_card::attach(
                    &r,
                    &HelpCardSpec {
                        title: "Update DebianUpdate".to_owned(),
                        plain_summary: "Downloads the official DebianUpdate .deb from GitHub, verifies its SHA-256 digest, and installs it through the privileged helper.".to_owned(),
                        badges: vec!["Verified".to_owned(), "SHA-256".to_owned()],
                        tech_detail: Some(format!("Asset: {}", rel.deb_asset_name)),
                        related_command: None,
                    },
                );
                if r.clicked() {
                    *trigger_install = true;
                }
            });
        };

        if narrow {
            ui.spacing_mut().item_spacing.y = space::SM;
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::tile(ui, Icon::Update, Tone::Neutral, false, size::TILE);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        widgets::label(ui, &title, Txt::Title, t.text);
                        if rel.prerelease {
                            widgets::badge(ui, beta_badge, Tone::Neutral, None);
                        }
                    });
                    widgets::label(ui, sub, Txt::Small, t.text_muted);
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::SM;
                draw_btn(ui, &mut trigger_install);
            });
        } else {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::tile(ui, Icon::Update, Tone::Neutral, false, size::TILE);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    draw_btn(ui, &mut trigger_install);
                    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::SM;
                            widgets::label(ui, &title, Txt::Title, t.text);
                            if rel.prerelease {
                                widgets::badge(ui, beta_badge, Tone::Neutral, None);
                            }
                        });
                        widgets::label(ui, sub, Txt::Small, t.text_muted);
                    });
                });
            });
        }
    });

    if trigger_install {
        app.trigger_install_self_update(ui.ctx());
    }
}

/// Calm single-row EAC Gaming Mode shortcut on Overview.
/// Renders nothing at all unless Easy Anti-Cheat Linux v2 is installed and staged on this host.
fn eac_quick_strip(ui: &mut Ui, app: &mut App, t: &Tokens) {
    let Some(eac) = app.eac_quick_action_state() else {
        return;
    };
    let has_updates = app.model.ready() > 0 || !app.unified_extras.is_empty();
    let title = app.tr(if eac.running_eac {
        Key::GUI_EAC_QUICK_ACTIVE_TITLE
    } else {
        Key::GUI_EAC_QUICK_READY_TITLE
    });
    let sub = app.tr(if eac.running_eac {
        Key::GUI_EAC_QUICK_ACTIVE_SUB
    } else {
        Key::GUI_EAC_QUICK_READY_SUB
    });
    let reboot_eac_label = app.tr(Key::GUI_EAC_QUICK_REBOOT_BTN);
    let return_normal_label = app.tr(Key::GUI_EAC_QUICK_RETURN_BTN);
    let details_label = app.tr(Key::GUI_EAC_QUICK_DETAILS_BTN);
    // Respect single-Primary-button-per-surface: only elevate to Primary when Overview Hero has no
    // active Update CTA and the host is not already booted into EAC mode.
    let reboot_eac_kind = if !eac.running_eac && !has_updates {
        Kind::Primary
    } else {
        Kind::Normal
    };

    let mut open_details = false;
    let mut trigger_reboot_eac = false;
    let mut trigger_return_normal = false;
    widgets::card(ui, Margin::symmetric(18, 14), radius::LG, |ui| {
        let narrow = ui.available_width() < 640.0;
        let tile_tone = if eac.running_eac {
            Tone::Ok
        } else {
            Tone::Neutral
        };
        let draw_buttons = |ui: &mut Ui,
                            trigger_reboot_eac: &mut bool,
                            trigger_return_normal: &mut bool,
                            open_details: &mut bool| {
            if widgets::button(
                ui,
                reboot_eac_label,
                Some(Icon::Restart),
                reboot_eac_kind,
                Size::Normal,
            )
            .clicked()
            {
                *trigger_reboot_eac = true;
            }
            if eac.running_eac
                && widgets::button(
                    ui,
                    return_normal_label,
                    None,
                    Kind::Ghost,
                    Size::Small,
                )
                .clicked()
            {
                *trigger_return_normal = true;
            }
            if widgets::button(ui, details_label, None, Kind::Ghost, Size::Small).clicked() {
                *open_details = true;
            }
        };

        if narrow {
            ui.spacing_mut().item_spacing.y = space::SM;
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::tile(ui, Icon::Shield, tile_tone, false, size::TILE);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        widgets::label(ui, title, Txt::Title, t.text);
                        widgets::badge(ui, &eac.kernel, Tone::Neutral, None);
                    });
                    widgets::label(ui, sub, Txt::Small, t.text_muted);
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::SM;
                draw_buttons(
                    ui,
                    &mut trigger_reboot_eac,
                    &mut trigger_return_normal,
                    &mut open_details,
                );
            });
        } else {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::tile(ui, Icon::Shield, tile_tone, false, size::TILE);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    draw_buttons(
                        ui,
                        &mut trigger_reboot_eac,
                        &mut trigger_return_normal,
                        &mut open_details,
                    );
                    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::SM;
                            widgets::label(ui, title, Txt::Title, t.text);
                            widgets::badge(ui, &eac.kernel, Tone::Neutral, None);
                        });
                        widgets::label(ui, sub, Txt::Small, t.text_muted);
                    });
                });
            });
        }
    });

    if open_details {
        app.open_eac_details(ui);
    } else if trigger_reboot_eac {
        app.request_eac_boot_next_confirm(ui.ctx());
    } else if trigger_return_normal {
        app.request_normal_reboot_confirm(ui.ctx());
    }
}

/// One-time calm opt-in card on Overview shown ONLY when the user has neither configured
/// read-only probes nor dismissed the prompt yet. Never shown in offline/sample snapshots.
fn readonly_probes_opt_in_strip(ui: &mut Ui, app: &mut App, t: &Tokens) {
    if !app.is_live_session()
        || app.settings.readonly_probes_prompt_dismissed
        || !app.readonly_probes_policy.is_empty()
    {
        return;
    }
    let mut open_dialog = false;
    let mut dismiss = false;
    widgets::card(ui, Margin::symmetric(18, 14), radius::LG, |ui| {
        let narrow = ui.available_width() < 680.0;
        if narrow {
            ui.spacing_mut().item_spacing.y = space::SM;
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::tile(ui, Icon::Shield, Tone::Neutral, false, size::TILE);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(
                        ui,
                        app.tr(Key::GUI_PROBES_BANNER_TITLE),
                        Txt::Title,
                        t.text,
                    );
                    widgets::label(
                        ui,
                        app.tr(Key::GUI_PROBES_BANNER_SUB),
                        Txt::Small,
                        t.text_muted,
                    );
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::SM;
                if widgets::button(
                    ui,
                    app.tr(Key::GUI_PROBES_CHOOSE_CATEGORIES),
                    Some(Icon::Shield),
                    Kind::Normal,
                    Size::Small,
                )
                .clicked()
                {
                    open_dialog = true;
                }
                if widgets::button(ui, app.tr(Key::GUI_NOT_NOW), None, Kind::Ghost, Size::Small)
                    .clicked()
                {
                    dismiss = true;
                }
            });
        } else {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::tile(ui, Icon::Shield, Tone::Neutral, false, size::TILE);
                // Place right-to-left buttons first so they reserve their exact width and text
                // wraps cleanly inside the remaining space without ever overlapping "Not now".
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    if widgets::button(
                        ui,
                        app.tr(Key::GUI_PROBES_CHOOSE_CATEGORIES),
                        Some(Icon::Shield),
                        Kind::Normal,
                        Size::Small,
                    )
                    .clicked()
                    {
                        open_dialog = true;
                    }
                    if widgets::button(
                        ui,
                        app.tr(Key::GUI_NOT_NOW),
                        None,
                        Kind::Ghost,
                        Size::Small,
                    )
                    .clicked()
                    {
                        dismiss = true;
                    }
                    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        widgets::label(
                            ui,
                            app.tr(Key::GUI_PROBES_BANNER_TITLE),
                            Txt::Title,
                            t.text,
                        );
                        widgets::label(
                            ui,
                            app.tr(Key::GUI_PROBES_BANNER_SUB),
                            Txt::Small,
                            t.text_muted,
                        );
                    });
                });
            });
        }
    });

    if open_dialog {
        app.open_readonly_probes_dialog();
    } else if dismiss {
        app.settings.readonly_probes_prompt_dismissed = true;
        app.persist_config();
    }
}

/// The soft glow in the hero's upper right corner (`.hero::after`, a radial gradient): a fan of
/// triangles from the accent glow in the centre to nothing at the rim (the CSS fades out at 68 %
/// of the radius). `None` in the packs without a glow.
fn glow(card: Rect, t: &Tokens) -> Option<Mesh> {
    if t.accent_glow.a() == 0 {
        return None;
    }
    let c = pos2(
        card.right() + size::GLOW_OUT_X - size::GLOW_R,
        card.top() - size::GLOW_OUT_Y + size::GLOW_R,
    );
    let mut mesh = Mesh::default();
    mesh.colored_vertex(c, t.accent_glow);
    let rim = size::GLOW_R * 0.68;
    let steps = size::GLOW_STEPS;
    for i in 0..=steps {
        let a = i as f32 / steps as f32 * std::f32::consts::TAU;
        mesh.colored_vertex(c + vec2(a.cos(), a.sin()) * rim, t.none);
    }
    for i in 0..steps as u32 {
        mesh.add_triangle(0, i + 1, i + 2);
    }
    Some(mesh)
}

fn hero(ui: &mut Ui, app: &mut App, t: &Tokens) {
    let n = app.model.ready() + app.unified_extras.count();
    let title = if n == 1 {
        app.tr(Key::GUI_READY_ONE).to_owned()
    } else if n == 0 {
        app.tr(Key::GUI_READY_NONE).to_owned()
    } else {
        app.i18n.fmt(Key::GUI_READY_MANY, &[("count", &n)])
    };
    let lead = app.tr(if n == 0 {
        Key::GUI_HERO_LEAD_NONE
    } else {
        Key::GUI_HERO_LEAD
    });
    let mut update_now = false;
    let resp = widgets::card(ui, Margin::symmetric(24, 22), radius::XL, |ui| {
        // the glow lies between the card's fill and its content: keep a place in the shape list
        let under = ui.painter().add(Shape::Noop);
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            ui.vertical(|ui| {
                ui.add_space(space::SM);
                let (hero_icon, hero_tone) = if n > 0 || !app.unified_extras.is_empty() {
                    (Icon::Update, Tone::On)
                } else {
                    (Icon::Ok, Tone::Neutral)
                };
                widgets::tile(ui, hero_icon, hero_tone, true, size::TILE_LG);
            });
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::SM;
                widgets::label(ui, &title, Txt::Display, t.text);
                widgets::label(ui, lead, Txt::Lead, t.text_muted);
                ui.add_space(space::LG);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    let plan_ready = app.model.sim().is_some()
                        || (app.model.ready() == 0 && !app.unified_extras.is_empty());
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
                            Size::Large,
                        )
                        .on_hover_text(app.tr(Key::GUI_UPDATE_NOW_TIP));
                        help_card::attach(
                            &update_btn,
                            &HelpCardSpec {
                                title: "Install ready updates".to_owned(),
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
                            update_now = true;
                        }
                    });
                    let see = widgets::button(
                        ui,
                        app.tr(Key::GUI_SEE_CHANGES),
                        None,
                        Kind::Normal,
                        Size::Large,
                    );
                    help_card::attach(
                        &see,
                        &HelpCardSpec {
                            title: "Inspect update plan".to_owned(),
                            plain_summary: "Opens the Updates page to review every package upgrade, removal, held package, and pre-flight check before installing.".to_owned(),
                            badges: vec!["Read-only".to_owned()],
                            tech_detail: None,
                            related_command: None,
                        },
                    );
                    if see.clicked() {
                        app.page = Page::Updates;
                        app.updates_tab = UpdatesTab::Ready;
                        ui.ctx().request_repaint();
                    }
                });
            });
        });
        ui.add_space(18.0);
        let r = ui.available_rect_before_wrap();
        ui.painter()
            .hline(r.x_range(), r.top(), egui::Stroke::new(t.line, t.border));
        ui.add_space(12.0);
        ui.columns(2, |cols| {
            let free = app.model.facts.free_root.map(bytes);
            let safe_sub = free.map(|f| app.i18n.fmt(Key::GUI_SAFE_SUB, &[("free", &f)]));
            widgets::check(
                &mut cols[0],
                Icon::Ok,
                Tone::Ok,
                app.tr(Key::GUI_SAFE_TITLE),
                safe_sub.as_deref(),
            );
            let held = app.model.held();
            let (title, sub) = if held == 0 {
                (
                    app.tr(Key::GUI_HELD_NONE_TITLE).to_owned(),
                    app.tr(Key::GUI_HELD_NONE_SUB),
                )
            } else {
                (
                    app.i18n.fmt(Key::GUI_HELD_WAIT_TITLE, &[("count", &held)]),
                    app.tr(Key::GUI_HELD_WAIT_SUB),
                )
            };
            widgets::check(&mut cols[1], Icon::Shield, Tone::Info, &title, Some(sub));
        });
        under
    });
    let under = resp.inner;
    // the glow goes into the slot reserved under the card's content, clipped to the card
    let card = resp.response.rect;
    if let Some(mesh) = glow(card, t) {
        ui.painter()
            .with_clip_rect(card.shrink(t.line))
            .set(under, Shape::mesh(mesh));
    }
    if update_now {
        app.trigger_apply_plan(ui.ctx());
    }
}

fn this_computer(ui: &mut Ui, app: &mut App, t: &Tokens) {
    widgets::section_cap(ui, app.tr(Key::GUI_CAP_THIS_COMPUTER), false);
    let held = app.model.held();
    let healthy = app.model.audit == Audit::Clean;
    let reboot_needed = app.reboot_assessment.required == Some(true);
    let session_restart = !reboot_needed && app.reboot_assessment.session_restart_recommended;
    let (restart_tone, restart_title, restart_sub) = if reboot_needed {
        let sub = match app.reboot_assessment.primary_why() {
            Some(debian_update_core::progress::RestartWhy::Kernel { newest, .. }) => app
                .i18n
                .fmt(Key::GUI_RESTART_KERNEL_READY, &[("newest", &newest)]),
            Some(debian_update_core::progress::RestartWhy::Driver { version }) => app
                .i18n
                .fmt(Key::GUI_RESTART_DRIVER_READY, &[("version", &version)]),
            Some(debian_update_core::progress::RestartWhy::System { packages })
                if !packages.is_empty() =>
            {
                let pkgs = packages.join(", ");
                app.i18n
                    .fmt(Key::GUI_RESTART_PKGS_READY, &[("packages", &pkgs)])
            }
            _ => app.tr(Key::GUI_RESTART_CORE_WAITING).to_owned(),
        };
        (
            Tone::Warn,
            app.tr(Key::GUI_RESTART_RECOMMENDED).to_owned(),
            sub,
        )
    } else if session_restart {
        (
            Tone::Info,
            app.tr(Key::GUI_LOGOUT_RECOMMENDED).to_owned(),
            app.tr(Key::GUI_LOGOUT_SESSION_UPDATED).to_owned(),
        )
    } else {
        (
            Tone::Ok,
            app.tr(Key::GUI_RESTART_NONE_TITLE).to_owned(),
            app.tr(Key::GUI_RESTART_NONE_SUB).to_owned(),
        )
    };
    let cards: [(Icon, Tone, String, String, Page); 3] = [
        (
            Icon::Restart,
            restart_tone,
            restart_title,
            restart_sub,
            Page::Updates,
        ),
        (
            Icon::Hourglass,
            Tone::Info,
            if held == 0 {
                app.tr(Key::GUI_HELD_NONE_TITLE).to_owned()
            } else {
                app.i18n.fmt(Key::GUI_HELD_COUNT, &[("count", &held)])
            },
            app.tr(if held == 0 {
                Key::GUI_HELD_NONE_SUB
            } else {
                Key::GUI_HELD_COUNT_SUB
            })
            .to_owned(),
            Page::Updates,
        ),
        (
            Icon::Doctor,
            if healthy { Tone::Ok } else { Tone::Warn },
            app.tr(if healthy {
                Key::GUI_HEALTHY_TITLE
            } else {
                Key::GUI_UNHEALTHY_TITLE
            })
            .to_owned(),
            app.tr(if healthy {
                Key::GUI_HEALTHY_SUB
            } else {
                Key::GUI_UNHEALTHY_SUB
            })
            .to_owned(),
            Page::Doctor,
        ),
    ];
    let mut go: Option<(usize, Page)> = None;
    widgets::equal_row(ui, Id::unique("overview-computer"), 3, |ui, i, h| {
        let (icon, tone, title, sub, page) = &cards[i];
        let r = widgets::link_card(ui, Id::unique(("computer-card", i)), title, h, |ui| {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = space::LG;
                widgets::tile(ui, *icon, *tone, false, size::TILE);
                widgets::title_sub(ui, title, Some(sub.as_str()), t);
            });
        });
        let card_help = match i {
            0 => HelpCardSpec {
                title: "Restart status".to_owned(),
                plain_summary: "Shows whether a new kernel, graphics driver, or core library update needs a reboot or session restart.".to_owned(),
                badges: vec!["Status".to_owned(), "Read-only".to_owned()],
                tech_detail: Some("Compares the running kernel and loaded driver versions against installed packages.".to_owned()),
                related_command: Some("uname -r".to_owned()),
            },
            1 => HelpCardSpec {
                title: "Held-back packages".to_owned(),
                plain_summary: "Shows packages that APT temporarily kept back during transitions so your desktop stays intact.".to_owned(),
                badges: vec!["Updates".to_owned(), "Safe".to_owned()],
                tech_detail: Some("Click to inspect each held package and why APT is waiting.".to_owned()),
                related_command: Some("apt-mark showhold".to_owned()),
            },
            _ => HelpCardSpec {
                title: "System health".to_owned(),
                plain_summary: "Summarizes dpkg and system health checks. Click to open System & Doctor.".to_owned(),
                badges: vec!["Doctor".to_owned(), "Read-only".to_owned()],
                tech_detail: Some("Runs dpkg --audit and passive system checks without changing anything.".to_owned()),
                related_command: Some("dpkg --audit".to_owned()),
            },
        };
        help_card::attach(&r, &card_help);
        if r.clicked() {
            go = Some((i, *page));
        }
    });
    if let Some((idx, p)) = go {
        app.page = p;
        if p == Page::Updates {
            if idx == 0 && reboot_needed {
                app.updates_view = UpdatesView::Done {
                    advice: app.reboot_assessment.clone(),
                    needrestart: None,
                    open_apps: Vec::new(),
                };
            } else {
                app.updates_view = UpdatesView::Plan;
                app.updates_tab = if idx == 1 && held > 0 {
                    UpdatesTab::Held
                } else {
                    UpdatesTab::Ready
                };
            }
        }
        ui.ctx().request_repaint();
    }
}

fn power_tools(ui: &mut Ui, app: &mut App, t: &Tokens) {
    widgets::section_cap(ui, app.tr(Key::GUI_NAV_POWER_TOOLS), false);
    let kernel = app
        .model
        .facts
        .kernel
        .as_ref()
        .map(|k| app.i18n.fmt(Key::GUI_KERNEL_SUB, &[("version", k)]))
        .unwrap_or_else(|| app.tr(Key::GUI_KERNEL_UNKNOWN).to_owned());
    let flatpak = match &app.model.flatpak {
        FlatpakCheck::Ok(r) if r.is_empty() => app.tr(Key::GUI_FLATPAK_NONE).to_owned(),
        FlatpakCheck::Ok(r) => app.i18n.fmt(Key::GUI_FLATPAK_SOME, &[("count", &r.len())]),
        FlatpakCheck::NotInstalled => app.tr(Key::GUI_FLATPAK_NOT_INSTALLED).to_owned(),
        FlatpakCheck::Failed(_) | FlatpakCheck::Unknown(_) => {
            app.tr(Key::GUI_FLATPAK_UNKNOWN).to_owned()
        }
    };
    let flatpak_badge = match &app.model.flatpak {
        FlatpakCheck::Ok(r) if !r.is_empty() => Some((r.len().to_string(), Tone::Accent)),
        _ => None,
    };
    struct Tool {
        icon: Icon,
        title: &'static str,
        sub: String,
        badge: Option<(String, Tone)>,
        page: Page,
    }
    let tools = [
        Tool {
            icon: Icon::Kernel,
            title: app.tr(Key::GUI_KERNEL_TITLE),
            sub: kernel,
            badge: app
                .model
                .facts
                .kernel
                .as_ref()
                .map(|_| (app.tr(Key::GUI_BADGE_RUNNING).to_owned(), Tone::Ok)),
            page: Page::Kernels,
        },
        Tool {
            icon: Icon::Gpu,
            title: app.tr(Key::GUI_NAV_NVIDIA),
            sub: app.tr(Key::GUI_NVIDIA_SUB).to_owned(),
            badge: None,
            page: Page::Nvidia,
        },
        Tool {
            icon: Icon::AppImage,
            title: app.tr(Key::GUI_NAV_APPIMAGES),
            sub: app.tr(Key::GUI_APPIMAGES_SUB).to_owned(),
            badge: None,
            page: Page::AppImages,
        },
        Tool {
            icon: Icon::Layers,
            title: app.tr(Key::GUI_FLATPAK_TITLE),
            sub: flatpak,
            badge: flatpak_badge,
            page: Page::Software,
        },
    ];
    let mut go = None;
    for (r0, pair) in tools.chunks(2).enumerate() {
        widgets::equal_row(ui, Id::unique(("overview-tools", r0)), 2, |ui, i, h| {
            let Some(tool) = pair.get(i) else { return };
            let r = widgets::link_card(ui, Id::unique(("tool-card", r0, i)), tool.title, h, |ui| {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = space::LG;
                    widgets::tile(ui, tool.icon, Tone::Neutral, true, size::TILE);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                        if let Some((s, tone)) = &tool.badge {
                            let icon = (*tone == Tone::Ok).then_some(Icon::Check);
                            widgets::badge(ui, s, *tone, icon);
                        }
                        ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                            widgets::title_sub(ui, tool.title, Some(&tool.sub), t)
                        });
                    });
                });
            });
            let tool_help = HelpCardSpec {
                title: tool.title.to_owned(),
                plain_summary: match tool.page {
                    Page::Kernels => "Manage Debian and CachyOS kernels, Secure Boot MOK signing, and old kernel cleanup.".to_owned(),
                    Page::Nvidia => "Inspect NVIDIA driver, kernel module, and 32-bit gaming library coherence.".to_owned(),
                    Page::AppImages => "Discover, install, update, and roll back portable .AppImage applications safely.".to_owned(),
                    _ => "Browse and update installed Debian and Flatpak software from one page.".to_owned(),
                },
                badges: vec!["Power tool".to_owned()],
                tech_detail: Some(tool.sub.clone()),
                related_command: None,
            };
            help_card::attach(&r, &tool_help);
            if r.clicked() {
                go = Some(tool.page);
            }
        });
    }
    if let Some(p) = go {
        app.page = p;
        ui.ctx().request_repaint();
    }
}

fn format_tx_summary(rec: &TransactionRecord) -> String {
    let mut upgraded = 0usize;
    let mut installed = 0usize;
    let mut removed = 0usize;
    let mut downgraded = 0usize;
    let mut reinstalled = 0usize;

    for delta in &rec.deltas {
        match delta.kind {
            DeltaKind::Upgrade => upgraded += 1,
            DeltaKind::Install => installed += 1,
            DeltaKind::Remove | DeltaKind::Purge => removed += 1,
            DeltaKind::Downgrade => downgraded += 1,
            DeltaKind::Reinstall => reinstalled += 1,
        }
    }

    let mut parts = Vec::new();
    if upgraded > 0 {
        parts.push(format!("{upgraded} upgraded"));
    }
    if installed > 0 {
        parts.push(format!("{installed} installed"));
    }
    if removed > 0 {
        parts.push(format!("{removed} removed"));
    }
    if downgraded > 0 {
        parts.push(format!("{downgraded} downgraded"));
    }
    if reinstalled > 0 {
        parts.push(format!("{reinstalled} reinstalled"));
    }

    let base = if parts.is_empty() {
        format!("Update {}", rec.id)
    } else {
        parts.join(", ")
    };

    let labeled = match rec.status {
        TxStatus::Succeeded => base,
        TxStatus::Failed => format!("{base} (failed)"),
        TxStatus::Interrupted => format!("{base} (interrupted)"),
        TxStatus::Running => format!("{base} (running)"),
        TxStatus::Planned => format!("{base} (planned)"),
    };

    let note = rec.snapshot_note.trim();
    if note.is_empty() {
        labeled
    } else {
        let max_note = 48usize;
        let truncated = if note.chars().count() > max_note {
            let head: String = note.chars().take(max_note).collect();
            format!("{}...", head.trim_end())
        } else {
            note.to_owned()
        };
        format!("{labeled} — {truncated}")
    }
}

fn compact_tx_timestamp(rec: &TransactionRecord) -> String {
    let raw = rec.finished_utc.as_deref().unwrap_or(&rec.started_utc);
    if let Some((date, rest)) = raw.split_once('T') {
        let hhmm: String = rest.chars().take(5).collect();
        if !hhmm.is_empty() {
            return format!("{date} {hhmm}");
        }
    }
    raw.to_owned()
}

fn lately(ui: &mut Ui, app: &mut App, t: &Tokens) {
    widgets::section_cap(ui, app.tr(Key::GUI_CAP_LATELY), false);
    if app.tx_history.is_empty() {
        widgets::list(ui, false, |ui| {
            widgets::row(
                ui,
                true,
                true,
                |ui| crate::icons::show(ui, Icon::Info, size::ICON_MD, t.info),
                |ui| {
                    widgets::label(ui, app.tr(Key::GUI_LATELY_NONE), Txt::Body, t.text);
                },
                |ui| {
                    widgets::label_line(ui, app.tr(Key::GUI_HISTORY), Txt::Small, t.text_muted);
                },
            );
        });
        return;
    }

    let history_label = app.tr(Key::GUI_HISTORY);
    let mut open_history = false;
    widgets::list(ui, false, |ui| {
        for (idx, rec) in app.tx_history.iter().take(3).enumerate() {
            let summary = format_tx_summary(rec);
            let timestamp = compact_tx_timestamp(rec);
            let icon = match rec.status {
                TxStatus::Succeeded => Icon::Check,
                _ => Icon::Info,
            };
            ui.push_id(("overview-lately-tx", idx, &rec.id), |ui| {
                widgets::row(
                    ui,
                    idx == 0,
                    true,
                    |ui| crate::icons::show(ui, icon, size::ICON_MD, t.text_muted),
                    |ui| {
                        widgets::label_line(ui, &summary, Txt::Body, t.text);
                    },
                    |ui| {
                        if widgets::button(ui, history_label, None, Kind::Ghost, Size::Small)
                            .clicked()
                        {
                            open_history = true;
                        }
                        widgets::label_line(ui, &timestamp, Txt::Small, t.text_muted);
                    },
                );
            });
        }
    });
    if open_history {
        app.page = Page::Updates;
        app.updates_tab = UpdatesTab::History;
        ui.ctx().request_repaint();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::ActionRequest;
    use crate::model::Model;
    use debian_update_core::self_update::SelfUpdateRelease;
    use debian_update_i18n::{I18n, Key};
    use eframe::egui::accesskit::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    fn sample_release() -> SelfUpdateRelease {
        SelfUpdateRelease {
            tag_name: "v26.12.2".to_owned(),
            version: "26.12.2".to_owned(),
            display_version: "26.12.2".to_owned(),
            prerelease: false,
            html_url: "https://github.com/TuxOfValhalla/debian-update/releases/tag/v26.12.2"
                .to_owned(),
            published_at: Some("2026-12-06T12:00:00Z".to_owned()),
            deb_asset_name: "debian-update_26.12.2_amd64.deb".to_owned(),
            deb_download_url: "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.2/debian-update_26.12.2_amd64.deb".to_owned(),
            sha256: "a".repeat(64),
        }
    }

    #[test]
    fn overview_lately_copy_has_no_internal_roadmap_d92_leak() {
        for lang in ["en", "nb", "nn"] {
            let i18n = I18n::new(lang);
            let lately = i18n.get(Key::GUI_LATELY_NONE);
            let history = i18n.get(Key::GUI_HISTORY_LATER);
            assert!(
                !lately.contains("D92"),
                "GUI_LATELY_NONE in '{lang}' must not leak D92: {lately}"
            );
            assert!(
                !history.contains("D92"),
                "GUI_HISTORY_LATER in '{lang}' must not leak D92: {history}"
            );
            for (name, key) in [
                ("GUI_NEEDS_HELPER", Key::GUI_NEEDS_HELPER),
                ("GUI_UPDATE_NOW_TIP", Key::GUI_UPDATE_NOW_TIP),
                ("GUI_CHECK_NOW_TIP", Key::GUI_CHECK_NOW_TIP),
            ] {
                let text = i18n.get(key);
                assert!(
                    !text.contains("D81") && !text.contains("D92"),
                    "{name} in '{lang}' must not leak internal IDs: {text}"
                );
            }
        }
    }

    #[test]
    fn overview_hides_self_update_strip_when_up_to_date() {
        let app = App::new(I18n::new("en"), Model::captured());
        let mut h = Harness::builder()
            .with_size([1040.0, 820.0])
            .build_ui_state(
                |ui, app: &mut App| {
                    show(ui, app);
                },
                app,
            );
        h.run();

        assert!(
            h.query_by_label_contains("is available").is_none(),
            "Overview must render nothing extra when no self-update is available"
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Update DebianUpdate")
                .is_none(),
            "Update DebianUpdate button must be hidden when up to date"
        );
    }

    #[test]
    fn overview_shows_self_update_strip_and_emits_install_action() {
        let rel = sample_release();
        let mut app = App::new(I18n::new("en"), Model::captured());
        app.capture_actions = true;
        app.self_update_available = Some(rel.clone());

        let mut h = Harness::builder()
            .with_size([1040.0, 820.0])
            .build_ui_state(
                |ui, app: &mut App| {
                    show(ui, app);
                },
                app,
            );
        h.run();

        assert!(
            h.query_by_label("DebianUpdate 26.12.2 is available")
                .is_some(),
            "Overview must show calm self-update strip when newer release is available"
        );
        let btn = h
            .query_by_role_and_label(Role::Button, "Update DebianUpdate")
            .expect("Update DebianUpdate button on Overview");
        btn.click();
        h.run();

        assert_eq!(h.state().captured_actions.len(), 1);
        match &h.state().captured_actions[0] {
            ActionRequest::InstallSelfUpdate(got) => assert_eq!(got, &rel),
            other => panic!("expected InstallSelfUpdate, got {other:?}"),
        }
    }

    #[test]
    fn overview_lately_renders_three_newest_transactions_and_navigates_to_history() {
        use debian_update_core::txlog::{DeltaKind, PackageDelta, TransactionRecord, TxStatus};

        let make_tx = |id: &str, started: &str, pkg: &str| TransactionRecord {
            id: id.to_owned(),
            started_utc: started.to_owned(),
            finished_utc: Some(started.to_owned()),
            status: TxStatus::Succeeded,
            snapshot_note: String::new(),
            deltas: vec![PackageDelta {
                name: pkg.to_owned(),
                arch: Some("amd64".to_owned()),
                old_version: Some("1.0".to_owned()),
                new_version: Some("1.1".to_owned()),
                kind: DeltaKind::Upgrade,
            }],
        };

        let mut app = App::new(I18n::new("en"), Model::captured());
        app.tx_history = vec![
            make_tx("tx-newest-1", "2026-12-06T18:10:00Z", "mesa-vulkan-drivers"),
            make_tx("tx-newest-2", "2026-12-05T14:00:00Z", "pipewire"),
            make_tx("tx-newest-3", "2026-12-04T09:30:00Z", "firefox"),
            make_tx("tx-oldest-4", "2026-12-01T08:00:00Z", "bash"),
        ];

        let mut h = Harness::builder()
            .with_size([1040.0, 960.0])
            .build_ui_state(
                |ui, app: &mut App| {
                    show(ui, app);
                },
                app,
            );
        h.run();

        assert!(h.query_by_label_contains("2026-12-06 18:10").is_some());
        assert!(h.query_by_label_contains("2026-12-05 14:00").is_some());
        assert!(h.query_by_label_contains("2026-12-04 09:30").is_some());
        assert!(
            h.query_by_label_contains("2026-12-01 08:00").is_none(),
            "Overview Lately must show at most the 3 newest records"
        );
        assert!(
            h.query_by_label(h.state().tr(Key::GUI_LATELY_NONE))
                .is_none()
        );

        let history_btn = h
            .query_all_by_role_and_label(Role::Button, h.state().tr(Key::GUI_HISTORY))
            .next()
            .expect("History button on Lately row");
        history_btn.click();
        h.run();

        assert_eq!(h.state().page, Page::Updates);
        assert_eq!(h.state().updates_tab, UpdatesTab::History);
    }

    #[test]
    fn hero_counts_unified_extras_when_apt_updates_are_zero() {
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
            .with_size([1040.0, 960.0])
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
