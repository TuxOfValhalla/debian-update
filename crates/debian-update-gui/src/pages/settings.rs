//! Settings (`mockups/settings.html`): few settings, grouped, each with one sentence. The
//! appearance group works now (theme, style pack, density, reduced motion, power tools,
//! language); the values are kept in memory only until D103 stores them in `config.json`.
//! Owner decisions (2026-11-21): nothing is downloaded or installed in the background; the
//! password is always asked; updates never remove a program in simple mode.

use debian_update_i18n::Key;
use eframe::egui::{
    Align, Align2, Area, CornerRadius, Frame, Id, Key as EguiKey, Layout, Margin, Modifiers, Order,
    Sense, Shadow, Stroke, Ui, vec2,
};

use super::{body, head};
use crate::app::{App, Conffiles, Every, ThemeChoice, TrayLeftClick};
use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::{self, Density, Look, Tokens, paint, radius, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

fn help_spec(
    title: &str,
    summary: &str,
    badges: &[&str],
    tech_detail: Option<&str>,
    related_command: Option<&str>,
) -> HelpCardSpec {
    HelpCardSpec {
        title: title.to_owned(),
        plain_summary: summary.to_owned(),
        badges: badges.iter().map(|b| (*b).to_owned()).collect(),
        tech_detail: tech_detail.map(str::to_owned),
        related_command: related_command.map(str::to_owned),
    }
}

pub fn show(ui: &mut Ui, app: &mut App) {
    let t = theme::tokens_of(ui);
    head(ui, app.tr(Key::GUI_NAV_SETTINGS), None, |_| {});
    let before = app.settings.clone();
    let lang_before = app.i18n.lang();
    body(ui, "settings", |ui| {
        let total = ui.available_width();
        let gap = space::LG;
        let w = ((total - gap) / 2.0).floor();
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            ui.allocate_ui_with_layout(vec2(w, 0.0), Layout::top_down(Align::Min), |ui| {
                ui.set_width(w);
                ui.spacing_mut().item_spacing.y = 0.0;
                updates(ui, app, &t);
                safety(ui, app, &t);
            });
            ui.allocate_ui_with_layout(vec2(w, 0.0), Layout::top_down(Align::Min), |ui| {
                ui.set_width(w);
                ui.spacing_mut().item_spacing.y = 0.0;
                appearance(ui, app, &t);
                window(ui, app, &t);
            });
        });
        about(ui, app, &t);
    });
    let about_id = about_modal_open_id();
    let mut about_open = ui
        .ctx()
        .data(|d| d.get_temp::<bool>(about_id).unwrap_or(false));
    if about_open {
        show_about_modal(ui.ctx(), app, &mut about_open);
        ui.ctx().data_mut(|d| d.insert_temp(about_id, about_open));
    }
    if app.settings != before || app.i18n.lang() != lang_before {
        ui.ctx().request_repaint();
    }
}

/// A settings row: title, an optional sentence, and the control on the right.
fn setting(
    ui: &mut Ui,
    first: bool,
    title: &str,
    sub: Option<&str>,
    t: &Tokens,
    control: impl FnOnce(&mut Ui),
) {
    widgets::row(
        ui,
        first,
        sub.is_none(),
        |_| {},
        |ui| widgets::title_sub(ui, title, sub, t),
        control,
    );
}

fn updates(ui: &mut Ui, app: &mut App, t: &Tokens) {
    widgets::section_cap(ui, app.tr(Key::GUI_CAP_UPDATES), true);
    let i18n = app.i18n;
    let mirrors_sub = app.active_cachyos_mirror_summary();
    let ranking_mirrors = app.ranking_mirrors;
    let mut trigger_rank = false;
    let s = &mut app.settings;
    widgets::list(ui, false, |ui| {
        let every = |e: Every| match e {
            Every::Hour => i18n.get(Key::GUI_EVERY_HOUR),
            Every::Day => i18n.get(Key::GUI_EVERY_DAY),
            Every::Week => i18n.get(Key::GUI_EVERY_WEEK),
        };
        let name = i18n.get(Key::GUI_SET_LOOK_FOR);
        let sub = i18n.get(Key::GUI_SET_LOOK_FOR_SUB);
        setting(ui, true, name, Some(sub), t, |ui| {
            let r = widgets::select(ui, "every", name, every(s.every), |ui| {
                for e in [Every::Hour, Every::Day, Every::Week] {
                    ui.selectable_value(&mut s.every, e, every(e));
                }
            });
            help_card::attach(
                &r,
                &help_spec(
                    name,
                    "Sets how often the background check looks for available updates. Nothing is downloaded or installed automatically.",
                    &["Updates", "Read-only"],
                    Some("Saved in config.json under gui_check_every."),
                    Some("systemctl --user list-timers 'debian-update*'"),
                ),
            );
        });
        let name = i18n.get(Key::GUI_SET_FLATPAK);
        setting(
            ui,
            false,
            name,
            Some(i18n.get(Key::GUI_SET_FLATPAK_SUB)),
            t,
            |ui| {
                let r = paint::switch(ui, &mut s.flatpak, name);
                help_card::attach(
                    &r,
                    &help_spec(
                        name,
                        "Includes installed Flatpak apps and runtimes in update checks and update plans.",
                        &["Flatpak", "Updates"],
                        Some("Saved in config.json under gui_flatpak."),
                        Some("flatpak remote-ls --updates"),
                    ),
                );
            },
        );
        let name = i18n.get(Key::GUI_SET_SNAP);
        setting(
            ui,
            false,
            name,
            Some(i18n.get(Key::GUI_SET_SNAP_SUB)),
            t,
            |ui| {
                let r = paint::switch(ui, &mut s.snap, name);
                help_card::attach(
                    &r,
                    &help_spec(
                        name,
                        "Checks for Snap package updates if snapd is installed on your system.",
                        &["Snap", "Optional"],
                        Some("Saved in config.json under gui_snap."),
                        Some("snap refresh --list"),
                    ),
                );
            },
        );
        let name = i18n.get(Key::GUI_SET_NEW_FLATPAK);
        setting(
            ui,
            false,
            name,
            Some(i18n.get(Key::GUI_SET_NEW_FLATPAK_SUB)),
            t,
            |ui| {
                let spec = help_spec(
                    name,
                    "Chooses whether newly installed Flatpak apps are available to all users on this machine or only your account.",
                    &["Flatpak", "Scope"],
                    Some("Saved in config.json under gui_flatpak_everyone."),
                    Some("flatpak remotes --show-details"),
                );
                for r in paint::segmented(
                    ui,
                    &mut s.flatpak_everyone,
                    name,
                    &[
                        (true, i18n.get(Key::GUI_SET_EVERYONE)),
                        (false, i18n.get(Key::GUI_SET_ONLY_ME)),
                    ],
                ) {
                    help_card::attach(&r, &spec);
                }
            },
        );
        let mirrors_title = i18n.get(Key::MIRRORS_TITLE);
        let rank_label = if ranking_mirrors {
            i18n.get(Key::MIRRORS_RANKING)
        } else {
            i18n.get(Key::MIRRORS_RANK_BTN)
        };
        setting(
            ui,
            false,
            mirrors_title,
            Some(&mirrors_sub),
            t,
            |ui| {
                ui.add_enabled_ui(!ranking_mirrors, |ui| {
                    let r = widgets::button(
                        ui,
                        rank_label,
                        Some(Icon::Globe),
                        Kind::Ghost,
                        Size::Small,
                    );
                    if r.clicked() {
                        trigger_rank = true;
                    }
                    help_card::attach(
                        &r,
                        &help_spec(
                            mirrors_title,
                            "Probes curated HTTPS CachyOS and Arch multilib mirrors in parallel, filters out mirrors more than 24 hours behind, and saves the fastest fresh order.",
                            &["Mirrors", "HTTPS", "Read-only"],
                            Some("Saved in config.json under cachyos_mirrors and arch_multilib_mirrors (strictly allowlist-filtered on load)."),
                            None,
                        ),
                    );
                });
            },
        );
    });
    if trigger_rank {
        app.request_rank_mirrors(ui.ctx());
    }
}

fn safety(ui: &mut Ui, app: &mut App, t: &Tokens) {
    widgets::section_cap(ui, app.tr(Key::GUI_CAP_SAFETY), false);
    let i18n = app.i18n;
    let enabled_probes = app.readonly_probes_policy.enabled.len();
    let total_probes = debian_update_core::readonly_probes::ProbeCategory::ALL.len();
    let mut open_probes_dialog = false;
    let mut revoke_probes = false;
    let s = &mut app.settings;
    widgets::list(ui, false, |ui| {
        let name = i18n.get(Key::GUI_SET_BATTERY);
        setting(
            ui,
            true,
            name,
            Some(i18n.get(Key::GUI_SET_BATTERY_SUB)),
            t,
            |ui| {
                let shown = format!("{} %", s.battery);
                let r = widgets::select(ui, "battery", name, &shown, |ui| {
                    for b in [30u8, 40, 50, 60] {
                        ui.selectable_value(&mut s.battery, b, format!("{b} %"));
                    }
                });
                help_card::attach(
                    &r,
                    &help_spec(
                        name,
                        "Prevents starting an update on battery power below this percentage so a sudden power loss cannot interrupt package installation.",
                        &["Safety", "Power"],
                        Some("Saved in config.json under gui_battery_min (clamped 0..=100)."),
                        None,
                    ),
                );
            },
        );
        let conf = |c: Conffiles| match c {
            Conffiles::Ask => i18n.get(Key::GUI_SET_CONFFILES_ASK),
            Conffiles::KeepMine => i18n.get(Key::GUI_SET_CONFFILES_KEEP),
        };
        let name = i18n.get(Key::GUI_SET_CONFFILES);
        setting(
            ui,
            false,
            name,
            Some(i18n.get(Key::GUI_SET_CONFFILES_SUB)),
            t,
            |ui| {
                let r = widgets::select(ui, "conffiles", name, conf(s.conffiles), |ui| {
                    for c in [Conffiles::Ask, Conffiles::KeepMine] {
                        ui.selectable_value(&mut s.conffiles, c, conf(c));
                    }
                });
                help_card::attach(
                    &r,
                    &help_spec(
                        name,
                        "Controls how Debian handles modified configuration files in /etc during upgrades.",
                        &["Safety", "dpkg"],
                        Some("Saved in config.json under gui_conffiles (ask or keep_mine)."),
                        None,
                    ),
                );
            },
        );
        let safe_held_name = i18n.get(Key::GUI_SET_AUTO_SAFE_HELD);
        setting(
            ui,
            false,
            safe_held_name,
            Some(i18n.get(Key::GUI_SET_AUTO_SAFE_HELD_SUB)),
            t,
            |ui| {
                let r = paint::switch(ui, &mut s.auto_include_safe_held, safe_held_name);
                help_card::attach(
                    &r,
                    &help_spec(
                        safe_held_name,
                        "Runs one joint RustGuard zero-removal APT simulation combining your standard upgrade with CanInstallNow held-back packages and displays a 2.5 s cancel window.",
                        &["Safety", "RustGuard", "Held back"],
                        Some("Saved in config.json under gui_auto_include_safe_held."),
                        Some("apt-get -s -o Debug::NoLocking=1 upgrade --with-new-pkgs -- <safe-held...>"),
                    ),
                );
            },
        );
        let allow_mixed_name = i18n.get(Key::GUI_SET_ALLOW_MIXED_ARCHIVES);
        setting(
            ui,
            false,
            allow_mixed_name,
            Some(i18n.get(Key::GUI_SET_ALLOW_MIXED_ARCHIVES_SUB)),
            t,
            |ui| {
                let r = paint::switch(ui, &mut s.allow_mixed_archives, allow_mixed_name);
                help_card::attach(
                    &r,
                    &help_spec(
                        allow_mixed_name,
                        "Permits standard safe upgrades and targeted package install/remove actions when APT sources intentionally pin packages from another release suite. Full distribution upgrades remain strictly blocked.",
                        &["Safety", "RustGuard", "Mixed archives"],
                        Some("Saved in config.json under allow_mixed_archives (default false)."),
                        None,
                    ),
                );
            },
        );
        setting(
            ui,
            false,
            i18n.get(Key::GUI_SET_PASSWORD),
            Some(i18n.get(Key::GUI_SET_PASSWORD_SUB)),
            t,
            |ui| {
                widgets::badge(ui, i18n.get(Key::GUI_BADGE_ALWAYS), Tone::Neutral, None);
            },
        );
        let probes_sub = if enabled_probes == 0 {
            i18n.get(Key::GUI_SET_PROBES_DISABLED).to_owned()
        } else {
            i18n.fmt(
                Key::GUI_SET_PROBES_ACTIVE,
                &[("enabled", &enabled_probes), ("total", &total_probes)],
            )
        };
        setting(
            ui,
            false,
            i18n.get(Key::GUI_SET_PROBES_TITLE),
            Some(&probes_sub),
            t,
            |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    if widgets::button(
                        ui,
                        i18n.get(Key::GUI_SET_PROBES_CONFIGURE),
                        Some(Icon::Shield),
                        Kind::Ghost,
                        Size::Small,
                    )
                    .clicked()
                    {
                        open_probes_dialog = true;
                    }
                    if enabled_probes > 0
                        && widgets::button(
                            ui,
                            i18n.get(Key::GUI_SET_PROBES_REVOKE),
                            None,
                            Kind::Ghost,
                            Size::Small,
                        )
                        .clicked()
                    {
                        revoke_probes = true;
                    }
                });
            },
        );
        setting(
            ui,
            false,
            i18n.get(Key::GUI_SET_REMOVING),
            Some(i18n.get(Key::GUI_SET_REMOVING_SUB)),
            t,
            |ui| {
                widgets::badge(ui, i18n.get(Key::GUI_BADGE_FIXED), Tone::Neutral, None);
            },
        );
        let name = i18n.get(Key::GUI_SET_TECHNICAL);
        setting(
            ui,
            false,
            name,
            Some(i18n.get(Key::GUI_SET_TECHNICAL_SUB)),
            t,
            |ui| {
                let r = paint::switch(ui, &mut s.technical, name);
                help_card::attach(
                    &r,
                    &help_spec(
                        name,
                        "Automatically expands package details, command logs, and the Technical details section inside help cards.",
                        &["Details", "Advanced"],
                        Some(
                            "Saved in config.json under gui_technical and synced to HelpCardConfig::show_tech_default.",
                        ),
                        None,
                    ),
                );
            },
        );
    });
    if open_probes_dialog {
        app.open_readonly_probes_dialog();
    } else if revoke_probes {
        app.dispatch_readonly_probes_config(ui.ctx(), "none".to_owned());
    }
}

fn look_name(i18n: &debian_update_i18n::I18n, l: Look) -> &'static str {
    i18n.get(match l {
        Look::Frost => Key::GUI_LOOK_FROST,
        Look::FrostMint => Key::GUI_LOOK_FROST_MINT,
        Look::FrostPop => Key::GUI_LOOK_FROST_POP,
        Look::FrostUbuntu => Key::GUI_LOOK_FROST_UBUNTU,
        Look::FrostKubuntu => Key::GUI_LOOK_FROST_KUBUNTU,
        Look::FrostMx => Key::GUI_LOOK_FROST_MX,
        Look::FrostXubuntu => Key::GUI_LOOK_FROST_XUBUNTU,
        Look::FrostLubuntu => Key::GUI_LOOK_FROST_LUBUNTU,
        Look::FrostMate => Key::GUI_LOOK_FROST_MATE,
        Look::FrostBudgie => Key::GUI_LOOK_FROST_BUDGIE,
        Look::FrostStudio => Key::GUI_LOOK_FROST_STUDIO,
        Look::FrostCinnamon => Key::GUI_LOOK_FROST_CINNAMON,
        Look::FrostUnity => Key::GUI_LOOK_FROST_UNITY,
        Look::FrostKylin => Key::GUI_LOOK_FROST_KYLIN,
        Look::FrostEdubuntu => Key::GUI_LOOK_FROST_EDUBUNTU,
        Look::Skifer => Key::GUI_LOOK_SKIFER,
        Look::Sno => Key::GUI_LOOK_SNO,
        Look::Navy => Key::GUI_LOOK_NAVY,
        Look::Rose => Key::GUI_LOOK_ROSE,
        Look::Kontrast => Key::GUI_LOOK_KONTRAST,
    })
}

fn appearance(ui: &mut Ui, app: &mut App, t: &Tokens) {
    widgets::section_cap(ui, app.tr(Key::GUI_CAP_APPEARANCE), true);
    let i18n = app.i18n;
    let s = &mut app.settings;
    widgets::list(ui, false, |ui| {
        let name = i18n.get(Key::GUI_SET_THEME);
        setting(ui, true, name, None, t, |ui| {
            let spec = help_spec(
                name,
                "Switches between following your desktop appearance, Dark mode, or Light mode.",
                &["Appearance"],
                Some("Saved in config.json under gui_theme."),
                None,
            );
            for r in paint::segmented(
                ui,
                &mut s.theme,
                name,
                &[
                    (ThemeChoice::System, i18n.get(Key::GUI_THEME_SYSTEM)),
                    (ThemeChoice::Dark, i18n.get(Key::GUI_THEME_DARK)),
                    (ThemeChoice::Light, i18n.get(Key::GUI_THEME_LIGHT)),
                ],
            ) {
                help_card::attach(&r, &spec);
            }
        });
        let name = i18n.get(Key::GUI_SET_STYLE);
        setting(
            ui,
            false,
            name,
            Some(i18n.get(Key::GUI_SET_STYLE_SUB)),
            t,
            |ui| {
                let r = widgets::select(ui, "style", name, look_name(&i18n, s.look), |ui| {
                    for l in Look::ALL {
                        ui.selectable_value(&mut s.look, l, look_name(&i18n, l));
                    }
                });
                help_card::attach(
                    &r,
                    &help_spec(
                        name,
                        "Selects the Norse colour palette, surface contrast, and corner radius scale.",
                        &["Appearance", "WCAG AA"],
                        Some("Saved in config.json under gui_look."),
                        None,
                    ),
                );
            },
        );
        let name = i18n.get(Key::GUI_SET_DENSITY);
        setting(ui, false, name, None, t, |ui| {
            let spec = help_spec(
                name,
                "Adjusts row heights and control padding across the window.",
                &["Appearance", "Layout"],
                Some("Saved in config.json under gui_density."),
                None,
            );
            for r in paint::segmented(
                ui,
                &mut s.density,
                name,
                &[
                    (Density::Compact, i18n.get(Key::GUI_DENSITY_COMPACT)),
                    (Density::Comfortable, i18n.get(Key::GUI_DENSITY_COMFORTABLE)),
                    (Density::Spacious, i18n.get(Key::GUI_DENSITY_SPACIOUS)),
                ],
            ) {
                help_card::attach(&r, &spec);
            }
        });
        let name = i18n.get(Key::GUI_SET_MOTION);
        setting(
            ui,
            false,
            name,
            Some(i18n.get(Key::GUI_SET_MOTION_SUB)),
            t,
            |ui| {
                let r = paint::switch(ui, &mut s.reduce_motion, name);
                help_card::attach(
                    &r,
                    &help_spec(
                        name,
                        "Disables UI transitions and soft popup shadows for a calmer, instant response.",
                        &["Accessibility"],
                        Some("Saved in config.json under gui_reduce_motion."),
                        None,
                    ),
                );
            },
        );
    });
}

fn window(ui: &mut Ui, app: &mut App, t: &Tokens) {
    widgets::section_cap(ui, app.tr(Key::GUI_CAP_WINDOW), false);
    let mut lang = app.i18n.lang();
    let i18n = app.i18n;
    let s = &mut app.settings;
    widgets::list(ui, false, |ui| {
        let name = i18n.get(Key::GUI_SET_POWER_TOOLS);
        setting(
            ui,
            true,
            name,
            Some(i18n.get(Key::GUI_SET_POWER_TOOLS_SUB)),
            t,
            |ui| {
                let r = paint::switch(ui, &mut s.show_power_tools, name);
                help_card::attach(
                    &r,
                    &help_spec(
                        name,
                        "Shows or hides Kernels, NVIDIA, Curated Apps, AppImages, and Tweaks in the sidebar.",
                        &["Navigation"],
                        Some("Saved in config.json under gui_show_power_tools."),
                        None,
                    ),
                );
            },
        );
        let name = i18n.get(Key::GUI_SET_LANGUAGE);
        let languages = debian_update_i18n::languages();
        let shown = languages
            .iter()
            .find(|(c, _)| *c == lang)
            .map_or(lang, |(_, n)| *n);
        setting(ui, false, name, None, t, |ui| {
            let r = widgets::select(ui, "language", name, shown, |ui| {
                for (code, n) in &languages {
                    ui.selectable_value(&mut lang, *code, *n);
                }
            });
            help_card::attach(
                &r,
                &help_spec(
                    name,
                    "Overrides the desktop language for Debian Update (GUI, CLI, and tray).",
                    &["i18n"],
                    Some("Saved in config.json under language_override."),
                    None,
                ),
            );
        });
        let name = i18n.get(Key::GUI_SET_TRAY_CLICK);
        setting(
            ui,
            false,
            name,
            Some(i18n.get(Key::GUI_SET_TRAY_CLICK_SUB)),
            t,
            |ui| {
                let spec = help_spec(
                    name,
                    "Chooses whether left-clicking the system tray icon opens this GUI window or launches the terminal updater.",
                    &["Tray", "Desktop"],
                    Some("Synced to config.json as tray_launch_mode (gui or cli)."),
                    Some("debian-update --gui"),
                );
                for r in paint::segmented(
                    ui,
                    &mut s.tray_left_click,
                    name,
                    &[
                        (TrayLeftClick::Gui, i18n.get(Key::GUI_SET_TRAY_CLICK_GUI)),
                        (TrayLeftClick::Cli, i18n.get(Key::GUI_SET_TRAY_CLICK_CLI)),
                    ],
                ) {
                    help_card::attach(&r, &spec);
                }
            },
        );
        let name = i18n.get(Key::GUI_SET_MIDDLE_CLICK_HELP);
        setting(
            ui,
            false,
            name,
            Some(i18n.get(Key::GUI_SET_MIDDLE_CLICK_HELP_SUB)),
            t,
            |ui| {
                let r = paint::switch(ui, &mut s.middle_click_help, name);
                help_card::attach(
                    &r,
                    &help_spec(
                        name,
                        "Enables middle-click, Shift+Right-click, or F1 while focused to open plain-language explanation cards.",
                        &["Help", "Accessibility"],
                        Some(
                            "Saved in config.json under gui_middle_click_help (defaults to true).",
                        ),
                        None,
                    ),
                );
            },
        );
    });
    if lang != app.i18n.lang() {
        app.i18n = debian_update_i18n::I18n::new(lang);
    }
}

fn about_modal_open_id() -> Id {
    Id::unique("debian-update-gui-settings-about-open")
}

fn about(ui: &mut Ui, app: &mut App, t: &Tokens) {
    let i18n = app.i18n;
    widgets::section_cap(ui, i18n.get(Key::GUI_SET_ABOUT_CAP), false);
    let mut open_about = false;
    let version_title = i18n.fmt(
        Key::GUI_SET_ABOUT_TITLE,
        &[("version", &debian_update_core::VERSION)],
    );
    widgets::list(ui, false, |ui| {
        setting(
            ui,
            true,
            &version_title,
            Some(i18n.get(Key::GUI_SET_ABOUT_SUB)),
            t,
            |ui| {
                let about_btn = i18n.get(Key::GUI_SET_ABOUT_BTN);
                let r = widgets::button(ui, about_btn, Some(Icon::Info), Kind::Ghost, Size::Small);
                if r.clicked() {
                    open_about = true;
                }
                help_card::attach(
                    &r,
                    &help_spec(
                        about_btn,
                        "Shows version, license, publisher, Debian trademark disclaimer, and Public Beta hardware verification notes.",
                        &[i18n.get(Key::GUI_SET_ABOUT_CAP), "GPL-3.0+"],
                        None,
                        None,
                    ),
                );
            },
        );
    });
    if open_about {
        ui.ctx()
            .data_mut(|d| d.insert_temp(about_modal_open_id(), true));
        ui.ctx().request_repaint();
    }
}

fn show_about_modal(ctx: &eframe::egui::Context, app: &mut App, open: &mut bool) {
    let t = theme::tokens(ctx);
    let screen = ctx.content_rect();

    let mut close_requested = ctx.input_mut(|i| i.consume_key(Modifiers::NONE, EguiKey::Escape));
    let mut check_self_update = false;
    let mut install_self_update = false;

    let heading_title = app.i18n.fmt(
        Key::GUI_SET_ABOUT_TITLE,
        &[("version", &debian_update_core::VERSION)],
    );
    let detected_os_line = app.i18n.fmt(
        Key::GUI_ABOUT_DETECTED_OS,
        &[("os", &app.detected_os_label())],
    );
    let (trademark_title, trademark_body) = if app.distro_kind.is_pure_debian() {
        (
            app.tr(Key::GUI_ABOUT_TRADEMARK_DEBIAN_TITLE).to_owned(),
            app.tr(Key::GUI_ABOUT_TRADEMARK_DEBIAN_BODY).to_owned(),
        )
    } else {
        (
            app.tr(Key::GUI_ABOUT_TRADEMARK_TITLE).to_owned(),
            app.i18n.fmt(
                Key::GUI_ABOUT_TRADEMARK_BODY,
                &[("distro", &app.distro_kind.display_name())],
            ),
        )
    };
    let current_ver_line = app.i18n.fmt(
        Key::GUI_SELF_UPDATE_CURRENT_VERSION,
        &[("version", &debian_update_core::VERSION)],
    );
    let update_section_title = app.tr(Key::GUI_SELF_UPDATE_SECTION_TITLE);
    let update_status_line = if app.self_update_checking {
        app.tr(Key::GUI_SELF_UPDATE_CHECKING).to_owned()
    } else if let Some(rel) = &app.self_update_available {
        app.i18n.fmt(
            Key::GUI_SELF_UPDATE_STATUS_AVAILABLE,
            &[("version", &rel.display_version)],
        )
    } else if let Some(err) = &app.self_update_error {
        app.i18n
            .fmt(Key::GUI_SELF_UPDATE_STATUS_ERROR, &[("reason", err)])
    } else if app.self_update_checked {
        app.tr(Key::GUI_SELF_UPDATE_STATUS_UP_TO_DATE).to_owned()
    } else {
        app.tr(Key::GUI_SELF_UPDATE_STATUS_NOT_CHECKED).to_owned()
    };
    let check_btn_label = app.tr(Key::GUI_SELF_UPDATE_CHECK_BTN);
    let install_btn_label = if app.self_update_installing {
        app.tr(Key::GUI_SELF_UPDATE_INSTALLING)
    } else {
        app.tr(Key::GUI_SELF_UPDATE_BTN)
    };
    let has_update = app.self_update_available.is_some();
    let busy_checking = app.self_update_checking;
    let busy_installing = app.self_update_installing;

    Area::new(Id::unique("debian-update-gui-about-scrim"))
        .order(Order::Middle)
        .fixed_pos(screen.min)
        .interactable(true)
        .show(ctx, |ui| {
            let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
            if ui.is_rect_visible(rect) {
                ui.painter().rect_filled(rect, CornerRadius::ZERO, t.scrim);
            }
            if resp.clicked() {
                close_requested = true;
            }
        });

    let card_w = (screen.width() - 2.0 * space::XXL).clamp(360.0, 560.0);
    let r = t.r(radius::XXL);

    Area::new(Id::unique("debian-update-gui-about-modal"))
        .order(Order::Foreground)
        .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
        .show(ctx, |ui| {
            Frame::new()
                .fill(t.overlay)
                .stroke(Stroke::new(t.line, t.border))
                .corner_radius(CornerRadius::same(r.round() as u8))
                .shadow(Shadow {
                    offset: [0, 14],
                    blur: 36,
                    spread: 0,
                    color: t.shadow_window,
                })
                .inner_margin(Margin::same(space::XXL as i8))
                .show(ui, |ui| {
                    ui.set_width(card_w);
                    ui.spacing_mut().item_spacing.y = space::MD;

                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;
                        let (emblem_rect, _) = ui.allocate_exact_size(
                            vec2(theme::size::APP_ICON, theme::size::APP_ICON),
                            Sense::hover(),
                        );
                        app.paint_distro_emblem(ui, emblem_rect, t.icon_mask);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = space::XS;
                            widgets::label(ui, &heading_title, Txt::Heading, t.text_strong);
                            widgets::label(ui, &detected_os_line, Txt::Small, t.text_muted);
                        });
                    });

                    Frame::new()
                        .fill(t.surface)
                        .stroke(Stroke::new(t.line, t.border))
                        .corner_radius(CornerRadius::same(t.r(radius::MD).round() as u8))
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.spacing_mut().item_spacing.y = space::XS;
                            widgets::label(ui, update_section_title, Txt::Label, t.text_strong);
                            widgets::label(ui, &current_ver_line, Txt::Small, t.text);
                            widgets::label(ui, &update_status_line, Txt::Small, t.text_muted);
                            ui.add_space(space::XS);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = space::SM;
                                ui.add_enabled_ui(!busy_checking && !busy_installing, |ui| {
                                    if widgets::button(
                                        ui,
                                        check_btn_label,
                                        Some(Icon::Restart),
                                        Kind::Ghost,
                                        Size::Small,
                                    )
                                    .clicked()
                                    {
                                        check_self_update = true;
                                    }
                                });
                                if has_update {
                                    ui.add_enabled_ui(!busy_installing, |ui| {
                                        if widgets::button(
                                            ui,
                                            install_btn_label,
                                            Some(Icon::Update),
                                            Kind::Primary,
                                            Size::Small,
                                        )
                                        .clicked()
                                        {
                                            install_self_update = true;
                                        }
                                    });
                                }
                            });
                        });

                    Frame::new()
                        .fill(t.surface)
                        .stroke(Stroke::new(t.line, t.border))
                        .corner_radius(CornerRadius::same(t.r(radius::MD).round() as u8))
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.spacing_mut().item_spacing.y = space::XS;
                            widgets::label(
                                ui,
                                app.tr(Key::GUI_SET_ABOUT_PUBLISHER),
                                Txt::Label,
                                t.text,
                            );
                            widgets::label(
                                ui,
                                app.tr(Key::GUI_SET_ABOUT_LICENSE),
                                Txt::Small,
                                t.text_muted,
                            );
                        });

                    Frame::new()
                        .fill(t.surface)
                        .stroke(Stroke::new(t.line, t.border))
                        .corner_radius(CornerRadius::same(t.r(radius::MD).round() as u8))
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.spacing_mut().item_spacing.y = space::XS;
                            widgets::label(ui, &trademark_title, Txt::Label, t.text_strong);
                            widgets::label(ui, &trademark_body, Txt::Small, t.text_muted);
                        });

                    Frame::new()
                        .fill(t.surface)
                        .stroke(Stroke::new(t.line, t.border))
                        .corner_radius(CornerRadius::same(t.r(radius::MD).round() as u8))
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.spacing_mut().item_spacing.y = space::XS;
                            widgets::label(
                                ui,
                                app.tr(Key::GUI_SET_ABOUT_BETA_TITLE),
                                Txt::Label,
                                t.text_strong,
                            );
                            widgets::label(
                                ui,
                                app.tr(Key::GUI_SET_ABOUT_BETA_BODY),
                                Txt::Small,
                                t.text_muted,
                            );
                        });

                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::button(
                                ui,
                                app.tr(Key::GUI_COMMON_CLOSE),
                                None,
                                Kind::Ghost,
                                Size::Small,
                            )
                            .clicked()
                            {
                                close_requested = true;
                            }
                        });
                    });
                });
        });

    if check_self_update {
        app.trigger_check_self_update(ctx, true);
    }
    if install_self_update {
        app.trigger_install_self_update(ctx);
    }
    if close_requested {
        *open = false;
        ctx.request_repaint();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::App;
    use crate::model::Model;
    use debian_update_i18n::I18n;
    use eframe::egui::Key as KittestKey;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use eframe::egui::accesskit::Role;

    #[test]
    fn about_modal_opens_shows_disclaimer_and_closes_with_close_and_escape() {
        let mut h = Harness::builder()
            .with_size([960.0, 1080.0])
            .build_ui_state(
                |ui, app: &mut App| {
                    show(ui, app);
                },
                App::new(I18n::new("en"), Model::captured()),
            );
        h.run();

        // Modal starts closed.
        assert!(h.query_by_label_contains("Debian Disclaimer").is_none());

        // Click "About DebianUpdate" to open the modal.
        let about_btn = h
            .query_by_role_and_label(Role::Button, "About DebianUpdate")
            .expect("About DebianUpdate button");
        about_btn.click();
        h.run();

        assert!(
            h.query_by_role_and_label(Role::Label, "Published by: Norse Software")
                .is_some(),
            "publisher Norse Software must appear in About modal"
        );
        assert!(
            h.query_by_role_and_label(
                Role::Label,
                "License: GNU General Public License v3.0 or later (GPL-3.0+)"
            )
            .is_some(),
            "license must appear in About modal"
        );
        assert!(
            h.query_by_label_contains("not affiliated with or endorsed by Debian or SPI")
                .is_some(),
            "Debian disclaimer must appear in About modal"
        );
        assert!(
            h.query_by_label_contains("GRUB (+ EAC one-shot BootNext)")
                .is_some(),
            "Beta & Hardware Notice must appear in About modal"
        );

        // Close via the Close button.
        let close_btn = h
            .query_by_role_and_label(Role::Button, "Close")
            .expect("Close button in About modal");
        close_btn.click();
        h.run();
        assert!(
            h.query_by_label_contains("Debian Disclaimer").is_none(),
            "About modal must close when Close is clicked"
        );

        // Re-open and close via Escape.
        let about_btn = h
            .query_by_role_and_label(Role::Button, "About DebianUpdate")
            .expect("About DebianUpdate button");
        about_btn.click();
        h.run();
        assert!(h.query_by_label_contains("Debian Disclaimer").is_some());

        h.key_press(KittestKey::Escape);
        h.run();
        assert!(
            h.query_by_label_contains("Debian Disclaimer").is_none(),
            "About modal must close on Escape"
        );
    }

    #[test]
    fn about_modal_shows_self_update_status_check_and_install_controls() {
        use crate::actions::ActionRequest;
        use debian_update_core::self_update::SelfUpdateRelease;

        // 1. Not checked yet -> shows Check for updates, hides Update DebianUpdate.
        let mut app = App::new(I18n::new("en"), Model::captured());
        app.capture_actions = true;
        let mut h = Harness::builder()
            .with_size([960.0, 960.0])
            .build_ui_state(
                |ui, app: &mut App| {
                    show(ui, app);
                },
                app,
            );
        h.run();

        h.query_by_role_and_label(Role::Button, "About DebianUpdate")
            .expect("About DebianUpdate button")
            .click();
        h.run();

        assert!(
            h.query_by_label_contains("Current version:").is_some(),
            "About modal must display current version"
        );
        assert!(
            h.query_by_label("Not checked yet").is_some(),
            "About modal must show Not checked yet before first check"
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Update DebianUpdate")
                .is_none(),
            "Update DebianUpdate must be hidden when no update is available"
        );

        let check_btn = h
            .query_by_role_and_label(Role::Button, "Check for updates")
            .expect("Check for updates button in About modal");
        check_btn.click();
        h.run();
        assert!(
            matches!(
                h.state().captured_actions.last(),
                Some(ActionRequest::CheckSelfUpdate { force: true })
            ),
            "clicking Check for updates must emit forced CheckSelfUpdate"
        );

        // 2. Checked & up to date -> shows Up to date.
        h.state_mut().self_update_checking = false;
        h.state_mut().self_update_checked = true;
        h.run();
        assert!(
            h.query_by_label("Up to date").is_some(),
            "About modal must show Up to date after clean check"
        );

        // 3. Newer release available -> shows status and Update DebianUpdate CTA emitting install.
        let rel = SelfUpdateRelease {
            tag_name: "v26.12.2-beta".to_owned(),
            version: "26.12.2~beta".to_owned(),
            display_version: "26.12.2-beta".to_owned(),
            prerelease: true,
            html_url: "https://github.com/TuxOfValhalla/debian-update/releases/tag/v26.12.2-beta"
                .to_owned(),
            published_at: None,
            deb_asset_name: "debian-update_26.12.2~beta_amd64.deb".to_owned(),
            deb_download_url: "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.2-beta/debian-update_26.12.2~beta_amd64.deb".to_owned(),
            sha256: "e".repeat(64),
        };
        h.state_mut().self_update_available = Some(rel.clone());
        h.run();

        assert!(
            h.query_by_label("Version 26.12.2-beta available").is_some(),
            "About modal must show available version status"
        );
        let update_btn = h
            .query_by_role_and_label(Role::Button, "Update DebianUpdate")
            .expect("Update DebianUpdate button in About modal");
        update_btn.click();
        h.run();
        match h.state().captured_actions.last() {
            Some(ActionRequest::InstallSelfUpdate(got)) => assert_eq!(got, &rel),
            other => panic!("expected InstallSelfUpdate, got {other:?}"),
        }
    }

    #[test]
    fn about_modal_shows_dynamic_distro_emblem_and_calm_non_affiliation_notice_for_non_debian() {
        use debian_update_core::distro::DistroKind;

        let mut app = App::new(I18n::new("en"), Model::captured());
        app.set_distro_kind(DistroKind::Kubuntu);
        app.model.facts.system = Some("Kubuntu 26.04 LTS".to_owned());
        let mut h = Harness::builder()
            .with_size([960.0, 960.0])
            .build_ui_state(
                |ui, app: &mut App| {
                    show(ui, app);
                },
                app,
            );
        h.run();

        h.query_by_role_and_label(Role::Button, "About DebianUpdate")
            .expect("About DebianUpdate button")
            .click();
        h.run();

        assert!(
            h.query_by_label_contains("Detected OS: Kubuntu 26.04 LTS")
                .is_some(),
            "About modal must display detected OS label"
        );
        assert!(
            h.query_by_label_contains("Distribution & Trademark Notice")
                .is_some(),
            "About modal must show non-Debian trademark heading"
        );
        assert!(
            h.query_by_label_contains("not affiliated with or endorsed by Kubuntu, Debian, or SPI")
                .is_some(),
            "About modal must show calm non-affiliation notice naming the detected distro"
        );
    }
}
