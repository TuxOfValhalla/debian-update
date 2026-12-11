//! Read-only System Administration views ready for embedding in Doctor tabs.
//!
//! Covers four read-only diagnostic and planning views backed by
//! [`debian_update_core::sysadmin`] and [`debian_update_core::multilib`]:
//! * [`show_firewall_view`] - Firewall backend inspection, unmanaged-rule conflict
//!   protection, SSH preservation, and `Home`/`Public` profile previews.
//! * [`show_services_view`] - Failed systemd services with `Protected core` safeguards
//!   and non-root unit inspection intent.
//! * [`show_groups_view`] - Hardware and administrator Unix group memberships.
//! * [`show_multilib_view`] - 32-bit (`i386`) multiarch status, APT index readiness,
//!   and GPU-matched official Debian `:i386` runtime checklist.
//!
//! Strictly read-only: views omit page-level `head()` chrome so they embed cleanly
//! inside Doctor tabs or containers, return [`SysadminPageAction`] intent values, and
//! never execute shell commands. Every colour comes from [`theme::Tokens`].

use debian_update_core::distro::DistroProfile;
use debian_update_core::multilib::{
    GpuMultilibKind, MultilibReport, MultilibState, recommended_multilib_packages,
};
use debian_update_core::sysadmin::{
    FailedService, FirewallBackend, FirewallPlan, FirewallProfile, FirewallStatus, GroupMembership,
    HardwareGroup, plan_firewall_profile_preview,
};
use eframe::egui::{Frame, Id, Margin, Stroke, Ui};

use crate::help_card::{self, HelpCardSpec};
use crate::icons::{self, Icon};
use crate::theme::paint::corner;
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

fn help_spec(
    title: impl Into<String>,
    plain_summary: impl Into<String>,
    badges: &[&str],
    tech_detail: Option<String>,
    related_command: Option<String>,
) -> HelpCardSpec {
    HelpCardSpec {
        title: title.into(),
        plain_summary: plain_summary.into(),
        badges: badges.iter().map(|s| (*s).to_owned()).collect(),
        tech_detail,
        related_command,
    }
}

fn expander_open(ui: &Ui, id: Id) -> bool {
    ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(false)
}

fn toggle_expander(ui: &Ui, id: Id, current: bool) {
    ui.data_mut(|d| d.insert_temp(id, !current));
}

/// Intent returned by the System Administration views.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SysadminPageAction {
    /// No action triggered this frame.
    None,
    /// User requested a fresh read-only inspection.
    Refresh,
    /// User selected a firewall profile to preview.
    PreviewFirewall(FirewallProfile),
    /// User requested applying the selected firewall profile via the privileged helper.
    ApplyFirewall(FirewallProfile),
    /// User requested read-only inspection of a failed systemd unit (non-root).
    InspectService(String),
    /// User requested adding or removing `user` from an allowlisted hardware/admin group via the
    /// privileged helper.
    ManageGroup {
        user: String,
        group: String,
        add: bool,
    },
    /// User toggled optional 32-bit gaming extras (`mangohud:i386`, `libasound2-plugins:i386`).
    ToggleMultilibGamingExtras(bool),
    /// User requested enabling the `i386` foreign architecture via `setup-multilib`.
    EnableMultilibI386,
    /// User requested downloading and installing the recommended `:i386` stack via `setup-multilib`.
    InstallMultilibStack {
        enable_i386: bool,
        packages: Vec<String>,
    },
}

// ------------------------------------------------------------------ firewall

fn backend_badge(ui: &Ui, backend: FirewallBackend) -> (&'static str, Tone, Option<Icon>) {
    match backend {
        FirewallBackend::Ufw => ("ufw", Tone::Neutral, Some(Icon::Shield)),
        FirewallBackend::Nftables => ("nftables", Tone::Neutral, Some(Icon::Shield)),
        FirewallBackend::NoneDetected => (
            crate::tr(ui, debian_update_i18n::Key::GUI_SYS_FW_BACKEND_NONE),
            Tone::Neutral,
            None,
        ),
    }
}

fn format_ssh_ports_label(ports: &[u16]) -> String {
    match ports {
        [] => "port 22".to_owned(),
        [single] => format!("port {single}"),
        many => format!(
            "ports {}",
            many.iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn firewall_profile_help(profile: FirewallProfile, ssh_ports: &[u16]) -> HelpCardSpec {
    let ssh_note = if !ssh_ports.is_empty() {
        format!(
            " Incoming SSH ({}) is kept open so you will not be locked out remotely.",
            format_ssh_ports_label(ssh_ports)
        )
    } else {
        String::new()
    };
    match profile {
        FirewallProfile::Home => help_spec(
            "Home firewall profile",
            format!(
                "Best for trusted home or office Wi-Fi. Blocks unsolicited incoming connections, allows all outgoing traffic, and permits local device discovery for printers and media devices.{ssh_note}"
            ),
            &["Firewall", "Trusted network"],
            Some("Default deny incoming, allow outgoing, allow UDP 5353 (mDNS).".to_owned()),
            Some("ufw status verbose".to_owned()),
        ),
        FirewallProfile::Public => help_spec(
            "Public firewall profile",
            format!(
                "Best for cafes, hotels, and shared networks. Blocks all unsolicited incoming connections, including local discovery, while allowing outgoing browsing and apps.{ssh_note}"
            ),
            &["Firewall", "Strict"],
            Some(
                "Default deny incoming, allow outgoing; no local discovery ports opened."
                    .to_owned(),
            ),
            Some("ufw status verbose".to_owned()),
        ),
    }
}

/// Renders the Firewall status and profile preview view.
pub fn show_firewall_view(
    ui: &mut Ui,
    status: &FirewallStatus,
    selected_profile: FirewallProfile,
) -> SysadminPageAction {
    show_firewall_view_for_distro(ui, status, selected_profile, None)
}

/// Renders the Firewall status and profile preview view with [`DistroProfile`] awareness.
pub fn show_firewall_view_for_distro(
    ui: &mut Ui,
    status: &FirewallStatus,
    selected_profile: FirewallProfile,
    profile: Option<&DistroProfile>,
) -> SysadminPageAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = SysadminPageAction::None;

    ui.spacing_mut().item_spacing.y = space::LG;

    let rules_perm_denied = status.is_rules_permission_denied();
    let ssh_ports = status.ssh_ports();
    let is_non_debian = profile.is_some_and(|p| !p.kind.is_pure_debian());

    if rules_perm_denied {
        widgets::notice(ui, Tone::Info, Icon::Lock, |ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            widgets::label(ui, i18n.get(Key::GUI_SYS_FW_PERM_TITLE), Txt::Title, t.text);
            widgets::label(
                ui,
                if is_non_debian {
                    i18n.get(Key::GUI_SYS_FW_PERM_DISTRO)
                } else {
                    i18n.get(Key::GUI_SYS_FW_PERM_DEBIAN)
                },
                Txt::Body,
                t.text,
            );
        });
    } else if status.unmanaged_rules_present {
        widgets::notice(ui, Tone::Warn, Icon::Bug, |ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            widgets::label(
                ui,
                i18n.get(Key::GUI_SYS_FW_UNMANAGED_TITLE),
                Txt::Title,
                t.text,
            );
            widgets::label(
                ui,
                i18n.get(Key::GUI_SYS_FW_UNMANAGED_BODY),
                Txt::Body,
                t.text,
            );
        });
    }

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = space::MD;
        widgets::label_line(ui, i18n.get(Key::GUI_SYS_FW_STATUS_TITLE), Txt::Title, t.text);
        if widgets::button(
            ui,
            i18n.get(Key::GUI_COMMON_REFRESH),
            Some(Icon::Restart),
            Kind::Ghost,
            Size::Small,
        )
        .clicked()
        {
            action = SysadminPageAction::Refresh;
        }
    });

    show_firewall_status_card(ui, status, &t);

    if let Some(p) = profile
        && !p.init.is_systemd()
    {
        widgets::label(
            ui,
            format!(
                "Non-systemd init ({}) active: firewall rules are managed directly through ufw / nftables without systemd units.",
                p.init.slug()
            ),
            Txt::Small,
            t.text_muted,
        );
    }

    if status.ssh_detected {
        let port_desc = format_ssh_ports_label(&ssh_ports);
        widgets::notice(ui, Tone::Info, Icon::Shield, |ui| {
            widgets::label(
                ui,
                i18n.fmt(Key::GUI_SYS_FW_SSH_NOTICE, &[("ports", &port_desc)]),
                Txt::Body,
                t.text,
            );
        });
    }

    widgets::section_cap(ui, i18n.get(Key::GUI_SYS_FW_PROFILES_CAP), false);

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = space::XS;
        let home_tab = widgets::tab(
            ui,
            i18n.get(Key::GUI_SYS_FW_TAB_HOME),
            None,
            selected_profile == FirewallProfile::Home,
        );
        help_card::attach(
            &home_tab,
            &firewall_profile_help(FirewallProfile::Home, &ssh_ports),
        );
        if home_tab.clicked() {
            action = SysadminPageAction::PreviewFirewall(FirewallProfile::Home);
        }
        let public_tab = widgets::tab(
            ui,
            i18n.get(Key::GUI_SYS_FW_TAB_PUBLIC),
            None,
            selected_profile == FirewallProfile::Public,
        );
        help_card::attach(
            &public_tab,
            &firewall_profile_help(FirewallProfile::Public, &ssh_ports),
        );
        if public_tab.clicked() {
            action = SysadminPageAction::PreviewFirewall(FirewallProfile::Public);
        }
    });

    show_profile_description_card(ui, selected_profile, &ssh_ports, &t);

    let plan = plan_firewall_profile_preview(status, selected_profile);
    if let Some(profile) = show_firewall_plan(ui, selected_profile, &plan, &t) {
        action = SysadminPageAction::ApplyFirewall(profile);
    }

    action
}

fn show_firewall_status_card(ui: &mut Ui, status: &FirewallStatus, t: &Tokens) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let (backend_label, backend_tone, backend_icon) = backend_badge(ui, status.backend);
    let tile_tone = if status.unmanaged_rules_present && !status.is_rules_permission_denied() {
        Tone::Warn
    } else {
        Tone::Neutral
    };

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::SM;
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Shield, tile_tone, true, size::TILE);

            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::SM;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label_line(
                        ui,
                        i18n.get(Key::GUI_SYS_FW_BACKEND_TITLE),
                        Txt::Title,
                        t.text,
                    );
                    widgets::badge(ui, backend_label, backend_tone, backend_icon);
                    if status.active {
                        widgets::badge(
                            ui,
                            i18n.get(Key::GUI_COMMON_ACTIVE),
                            Tone::Ok,
                            Some(Icon::Check),
                        );
                    } else {
                        widgets::badge(ui, i18n.get(Key::GUI_COMMON_INACTIVE), Tone::Warn, None);
                    }
                    if status.ssh_detected {
                        widgets::badge(
                            ui,
                            i18n.get(Key::GUI_SYS_FW_SSH_PRESERVED),
                            Tone::Info,
                            Some(Icon::Shield),
                        );
                    }
                });

                if !status.detail.is_empty() {
                    widgets::label(ui, &status.detail, Txt::Body, t.text_muted);
                }
            });
        });
    });
}

fn show_profile_description_card(
    ui: &mut Ui,
    profile: FirewallProfile,
    ssh_ports: &[u16],
    t: &Tokens,
) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let (title, summary) = match profile {
        FirewallProfile::Home => (
            i18n.get(Key::GUI_SYS_FW_HOME_TITLE),
            i18n.get(Key::GUI_SYS_FW_HOME_DESC),
        ),
        FirewallProfile::Public => (
            i18n.get(Key::GUI_SYS_FW_PUBLIC_TITLE),
            i18n.get(Key::GUI_SYS_FW_PUBLIC_DESC),
        ),
    };

    let card_resp = widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::XS;
        widgets::label(ui, title, Txt::Label, t.text);
        widgets::label(ui, summary, Txt::Body, t.text_muted);
    });
    help_card::attach(
        &card_resp.response,
        &firewall_profile_help(profile, ssh_ports),
    );
}

fn show_firewall_plan(
    ui: &mut Ui,
    profile: FirewallProfile,
    plan: &FirewallPlan,
    t: &Tokens,
) -> Option<FirewallProfile> {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let mut apply = None;
    let apply_label = match profile {
        FirewallProfile::Home => i18n.get(Key::GUI_SYS_FW_APPLY_HOME),
        FirewallProfile::Public => i18n.get(Key::GUI_SYS_FW_APPLY_PUBLIC),
    };

    match plan {
        FirewallPlan::BlockedUnmanagedRules => {
            widgets::notice(ui, Tone::Warn, Icon::Bug, |ui| {
                widgets::label(
                    ui,
                    i18n.get(Key::GUI_SYS_FW_PLAN_BLOCKED),
                    Txt::Body,
                    t.text,
                );
            });
        }
        FirewallPlan::GateClosedPreview {
            commands,
            preserves_ssh,
            ..
        }
        | FirewallPlan::Ready {
            commands,
            preserves_ssh,
        } => {
            let is_preview = matches!(plan, FirewallPlan::GateClosedPreview { .. });
            let warnings = match plan {
                FirewallPlan::GateClosedPreview { warnings, .. } => warnings.as_slice(),
                _ => &[],
            };
            let tech_id = Id::unique("sysadmin-firewall-technical-preview");
            let tech_open = expander_open(ui, tech_id);

            widgets::card(ui, widgets::pad(), radius::LG, |ui| {
                ui.spacing_mut().item_spacing.y = space::SM;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label_line(ui, i18n.get(Key::GUI_SYS_FW_PLAN_TITLE), Txt::Label, t.text);
                    if is_preview {
                        widgets::badge(
                            ui,
                            i18n.get(Key::GUI_SYS_FW_PREVIEW_BADGE),
                            Tone::Neutral,
                            None,
                        );
                    }
                    if *preserves_ssh {
                        widgets::badge(
                            ui,
                            i18n.get(Key::GUI_SYS_FW_PRESERVES_SSH),
                            Tone::Info,
                            Some(Icon::Check),
                        );
                    }
                });

                let plain_plan = match (profile, *preserves_ssh) {
                    (FirewallProfile::Home, true) => {
                        "Blocks unexpected incoming connections, keeps local device discovery and SSH open, and allows outgoing traffic."
                    }
                    (FirewallProfile::Home, false) => {
                        "Blocks unexpected incoming connections, keeps local device discovery open, and allows outgoing traffic."
                    }
                    (FirewallProfile::Public, true) => {
                        "Blocks all unexpected incoming connections except SSH, and allows outgoing traffic."
                    }
                    (FirewallProfile::Public, false) => {
                        "Blocks all unexpected incoming connections and allows outgoing traffic."
                    }
                };
                widgets::label(ui, plain_plan, Txt::Body, t.text_muted);

                if widgets::expander(ui, i18n.get(Key::GUI_SYS_FW_TECH_PREVIEW), tech_open).clicked()
                {
                    toggle_expander(ui, tech_id, tech_open);
                }
                if tech_open {
                    for warning in warnings {
                        widgets::label(ui, warning, Txt::Small, t.text_muted);
                    }
                    show_command_well(ui, commands, t);
                }

                ui.add_space(space::XS);
                let kind = if is_preview {
                    Kind::Normal
                } else {
                    Kind::Primary
                };
                let apply_resp =
                    widgets::button(ui, apply_label, Some(Icon::Shield), kind, Size::Small);
                let apply_help = help_spec(
                    apply_label,
                    "Applies the selected firewall rules safely using administrator approval. Existing unmanaged custom rules are never overwritten.",
                    &["Firewall", "Admin approval"],
                    Some(if *preserves_ssh {
                        "Preserves incoming SSH access before enabling the firewall.".to_owned()
                    } else {
                        "Configures default-deny incoming and default-allow outgoing policy."
                            .to_owned()
                    }),
                    commands.first().cloned(),
                );
                help_card::attach(&apply_resp, &apply_help);
                if apply_resp.clicked() {
                    apply = Some(profile);
                }
            });
        }
    }

    apply
}

fn show_command_well(ui: &mut Ui, commands: &[String], t: &Tokens) {
    Frame::new()
        .fill(t.well)
        .stroke(Stroke::new(t.line, t.border))
        .corner_radius(corner(t.r(radius::MD)))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = space::XS;
            for cmd in commands {
                widgets::label(ui, cmd, Txt::Mono, t.text_muted);
            }
        });
}

// ------------------------------------------------------------------ services

/// Renders the Failed System Services view.
pub fn show_services_view(ui: &mut Ui, failed: &[FailedService]) -> SysadminPageAction {
    show_services_view_for_distro(ui, failed, None)
}

/// Renders the System Services view with [`DistroProfile`] init-system awareness.
pub fn show_services_view_for_distro(
    ui: &mut Ui,
    failed: &[FailedService],
    profile: Option<&DistroProfile>,
) -> SysadminPageAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = SysadminPageAction::None;

    ui.spacing_mut().item_spacing.y = space::LG;

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = space::MD;
        widgets::label_line(ui, i18n.get(Key::GUI_SYS_SVC_TITLE), Txt::Title, t.text);
        if widgets::button(
            ui,
            i18n.get(Key::GUI_COMMON_REFRESH),
            Some(Icon::Restart),
            Kind::Ghost,
            Size::Small,
        )
        .clicked()
        {
            action = SysadminPageAction::Refresh;
        }
    });

    if let Some(p) = profile
        && !p.init.is_systemd()
    {
        widgets::card(ui, widgets::pad(), radius::LG, |ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::label_line(
                    ui,
                    &format!("{} init active (non-systemd)", p.init.slug()),
                    Txt::Title,
                    t.text,
                );
                widgets::badge(ui, p.init.slug(), Tone::Neutral, None);
            });
            widgets::label(
                ui,
                "Services on this host are managed by SysVinit / OpenRC (/etc/init.d and service --status-all). systemd failed-unit probing is not used.",
                Txt::Body,
                t.text_muted,
            );
        });
        return action;
    }

    if failed.is_empty() {
        widgets::notice(ui, Tone::Ok, Icon::Ok, |ui| {
            widgets::label(ui, i18n.get(Key::GUI_SYS_SVC_EMPTY), Txt::Body, t.text);
        });
        return action;
    }

    for svc in failed {
        ui.push_id(("failed-service", &svc.unit), |ui| {
            let details_id = ui.make_persistent_id(("service-unit-details", &svc.unit));
            let details_open = expander_open(ui, details_id);

            widgets::card(ui, widgets::pad(), radius::LG, |ui| {
                ui.spacing_mut().item_spacing.y = space::SM;

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label_line(ui, &svc.unit, Txt::Title, t.text);
                    widgets::badge(
                        ui,
                        i18n.get(Key::GUI_TX_STATUS_FAILED),
                        Tone::Bad,
                        Some(Icon::Bug),
                    );
                    if svc.is_protected_core {
                        let prot = widgets::badge(
                            ui,
                            i18n.get(Key::GUI_HUB_SERVICES_BADGE),
                            Tone::Warn,
                            None,
                        );
                        help_card::attach(
                            &prot,
                            &help_spec(
                                "Protected core service",
                                "Essential system services keep networking, login, or boot working. Stopping or disabling them can leave your system unreachable, so they are never automatically disabled or masked.",
                                &["Protected", "Core system"],
                                Some(format!(
                                    "Unit {} is on the protected core allowlist.",
                                    svc.unit
                                )),
                                Some(format!("systemctl status {}", svc.unit)),
                            ),
                        );
                    }
                });

                if !svc.description.is_empty() {
                    widgets::label(ui, &svc.description, Txt::Small, t.text_muted);
                }

                let summary = if svc.is_protected_core {
                    "This essential system service stopped unexpectedly. Inspect its logs to see what failed; it will not be disabled automatically."
                } else {
                    "This background service stopped unexpectedly. Inspect its logs to see what went wrong before deciding whether to restart or disable it."
                };
                widgets::label(ui, summary, Txt::Body, t.text);

                if widgets::expander(ui, i18n.get(Key::GUI_SYS_SVC_UNIT_DETAILS), details_open)
                    .clicked()
                {
                    toggle_expander(ui, details_id, details_open);
                }
                if details_open {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        widgets::label(
                            ui,
                            format!(
                                "load: {} / active: {} / sub: {}",
                                svc.load_state, svc.active_state, svc.sub_state
                            ),
                            Txt::Mono,
                            t.text_muted,
                        );
                        if !svc.explanation.is_empty() {
                            widgets::label(ui, &svc.explanation, Txt::Small, t.text_muted);
                        }
                        show_command_well(
                            ui,
                            &[
                                format!("systemctl status {}", svc.unit),
                                format!("journalctl -u {} -n 50 --no-pager", svc.unit),
                            ],
                            &t,
                        );
                    });
                }

                ui.add_space(space::XS);
                let inspect = widgets::button(
                    ui,
                    i18n.get(Key::GUI_SYS_SVC_INSPECT_BTN),
                    Some(Icon::Search),
                    Kind::Normal,
                    Size::Small,
                );
                let inspect_help = help_spec(
                    format!("Inspect {}", svc.unit),
                    if svc.is_protected_core {
                        "Reads the recent status and error log for this service without administrator privileges or making changes. Essential core services should be diagnosed and fixed rather than stopped or disabled."
                    } else {
                        "Reads the recent status and error log for this service without administrator privileges or making changes. Stopping or disabling a service stops that background feature from starting at boot."
                    },
                    &["Read-only", "No admin needed"],
                    Some(format!(
                        "load: {} / active: {} / sub: {}",
                        svc.load_state, svc.active_state, svc.sub_state
                    )),
                    Some(format!("journalctl -u {} -n 50 --no-pager", svc.unit)),
                );
                help_card::attach(&inspect, &inspect_help);
                if inspect.clicked() {
                    action = SysadminPageAction::InspectService(svc.unit.clone());
                }
            });
        });
    }

    action
}

// ------------------------------------------------------------------ groups

fn group_icon(group: HardwareGroup) -> Icon {
    match group {
        HardwareGroup::Sudo => Icon::Shield,
        HardwareGroup::Dialout | HardwareGroup::Plugdev => Icon::Plug,
        HardwareGroup::Lpadmin => Icon::File,
        HardwareGroup::Video | HardwareGroup::Render => Icon::Gpu,
    }
}

fn group_plain_summary(ui: &Ui, group: HardwareGroup) -> &'static str {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    match group {
        HardwareGroup::Sudo => i18n.get(Key::GUI_SYS_GRP_SUDO_DESC),
        HardwareGroup::Dialout => i18n.get(Key::GUI_SYS_GRP_DIALOUT_DESC),
        HardwareGroup::Lpadmin => i18n.get(Key::GUI_SYS_GRP_LPADMIN_DESC),
        HardwareGroup::Video => i18n.get(Key::GUI_SYS_GRP_VIDEO_DESC),
        HardwareGroup::Render => i18n.get(Key::GUI_SYS_GRP_RENDER_DESC),
        HardwareGroup::Plugdev => i18n.get(Key::GUI_SYS_GRP_PLUGDEV_DESC),
    }
}

fn group_help_spec(item: &GroupMembership, username: &str, adding: Option<bool>) -> HelpCardSpec {
    let (plain, security_badge, detail) = match item.group {
        HardwareGroup::Sudo => (
            "Grants full administrator privileges via sudo and system prompts. Only trusted accounts should be in this group; removing yourself is blocked here so you cannot lock yourself out.",
            "High privilege",
            "Allows running commands as root with your password.",
        ),
        HardwareGroup::Dialout => (
            "Lets your apps talk directly to serial ports and USB-to-serial hardware (Arduino, ESP32, routers). Security note: any app running as your user can read or write connected serial devices.",
            "Hardware access",
            "Grants read/write access to /dev/ttyS* and /dev/ttyUSB* devices.",
        ),
        HardwareGroup::Lpadmin => (
            "Lets you add, remove, and configure printers in CUPS without full administrator access. Security note: members can change printer settings and cancel other users' print jobs.",
            "Device admin",
            "Recognized by CUPS SystemGroup for printer administration.",
        ),
        HardwareGroup::Video => (
            "Grants direct access to video capture devices (webcams, capture cards) and display controls. Security note: apps running as your user can access connected cameras even outside an active desktop session.",
            "Hardware access",
            "Grants access to /dev/video* and framebuffer/backlight devices.",
        ),
        HardwareGroup::Render => (
            "Grants direct access to GPU render nodes for hardware-accelerated video decoding, gaming, and compute workloads. Normally safe for desktop users; sign out and back in after changing.",
            "GPU access",
            "Grants access to /dev/dri/renderD* DRM render nodes.",
        ),
        HardwareGroup::Plugdev => (
            "Allows direct access to hot-pluggable USB hardware such as Android debug bridges, hardware wallets, or firmware flashers. Security note: apps running as your user can communicate directly with matching USB devices.",
            "Hardware access",
            "Used by udev rules for removable USB devices.",
        ),
    };

    let title = match adding {
        Some(true) => format!("Add {username} to {}", item.name),
        Some(false) => format!("Remove {username} from {}", item.name),
        None => format!("{} group", item.name),
    };

    let related = match adding {
        Some(true) => Some(format!("usermod -aG {} {username}", item.name)),
        Some(false) => Some(format!("gpasswd -d {username} {}", item.name)),
        None => Some(format!("id -nG {username}")),
    };

    let full_summary = match adding {
        Some(_) => format!("{plain} Sign out and back in for group changes to take effect."),
        None => plain.to_owned(),
    };

    help_spec(
        title,
        full_summary,
        &["User groups", security_badge],
        Some(detail.to_owned()),
        related,
    )
}

fn is_manageable_unix_username(user: &str) -> bool {
    if user.is_empty() || user.len() > 32 || user == "root" {
        return false;
    }
    let mut bytes = user.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b == b'_');
    let rest_ok =
        bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    first_ok && rest_ok
}

/// Renders the Hardware & Administrator Groups membership view.
pub fn show_groups_view(
    ui: &mut Ui,
    username: &str,
    groups: &[GroupMembership],
) -> SysadminPageAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = SysadminPageAction::None;
    let can_manage_user = is_manageable_unix_username(username);

    ui.spacing_mut().item_spacing.y = space::LG;

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = space::MD;
        widgets::label_line(
            ui,
            i18n.fmt(Key::GUI_SYS_GRP_TITLE, &[("user", &username)]),
            Txt::Title,
            t.text,
        );
        if widgets::button(
            ui,
            i18n.get(Key::GUI_COMMON_REFRESH),
            Some(Icon::Restart),
            Kind::Ghost,
            Size::Small,
        )
        .clicked()
        {
            action = SysadminPageAction::Refresh;
        }
    });

    if groups.is_empty() {
        widgets::notice(ui, Tone::Info, Icon::Info, |ui| {
            widgets::label(ui, i18n.get(Key::GUI_SYS_GRP_EMPTY), Txt::Body, t.text_muted);
        });
        return action;
    }

    widgets::list(ui, false, |ui| {
        for (idx, item) in groups.iter().enumerate() {
            ui.push_id(("hardware-group-row", item.name), |ui| {
                let (badge_label, badge_tone, badge_icon) = if !item.present_on_system {
                    (i18n.get(Key::GUI_SYS_GRP_ABSENT), Tone::Neutral, None)
                } else if item.user_is_member {
                    (i18n.get(Key::GUI_SYS_GRP_MEMBER), Tone::Ok, Some(Icon::Check))
                } else {
                    (i18n.get(Key::GUI_SYS_GRP_NOT_MEMBER), Tone::Warn, None)
                };

                widgets::row(
                    ui,
                    idx == 0,
                    false,
                    |ui| {
                        widgets::tile(ui, group_icon(item.group), Tone::Neutral, false, size::TILE);
                    },
                    |ui| {
                        widgets::title_sub(
                            ui,
                            item.name,
                            Some(group_plain_summary(ui, item.group)),
                            &t,
                        );
                    },
                    |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = space::SM;
                            let status_badge =
                                widgets::badge(ui, badge_label, badge_tone, badge_icon);
                            help_card::attach(
                                &status_badge,
                                &group_help_spec(item, username, None),
                            );
                            if item.present_on_system && can_manage_user {
                                if !item.user_is_member {
                                    let label = i18n.fmt(
                                        Key::GUI_SYS_GRP_ADD_BTN,
                                        &[("group", &item.name)],
                                    );
                                    let resp = widgets::button(
                                        ui,
                                        &label,
                                        None,
                                        Kind::Normal,
                                        Size::Small,
                                    );
                                    help_card::attach(
                                        &resp,
                                        &group_help_spec(item, username, Some(true)),
                                    );
                                    if resp.clicked() {
                                        action = SysadminPageAction::ManageGroup {
                                            user: username.to_owned(),
                                            group: item.name.to_owned(),
                                            add: true,
                                        };
                                    }
                                } else if item.group != HardwareGroup::Sudo {
                                    let label = i18n.fmt(
                                        Key::GUI_SYS_GRP_REMOVE_BTN,
                                        &[("group", &item.name)],
                                    );
                                    let resp =
                                        widgets::button(ui, &label, None, Kind::Ghost, Size::Small);
                                    help_card::attach(
                                        &resp,
                                        &group_help_spec(item, username, Some(false)),
                                    );
                                    if resp.clicked() {
                                        action = SysadminPageAction::ManageGroup {
                                            user: username.to_owned(),
                                            group: item.name.to_owned(),
                                            add: false,
                                        };
                                    }
                                }
                            }
                        });
                    },
                );
            });
        }
    });

    action
}

// ------------------------------------------------------------------ multilib (32-bit i386)

fn multilib_state_badge(ui: &Ui, state: MultilibState) -> (&'static str, Tone, Option<Icon>) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    match state {
        MultilibState::Ready => (i18n.get(Key::GUI_COMMON_READY), Tone::Ok, Some(Icon::Check)),
        MultilibState::ArchEnabledMissingLibs => (
            i18n.get(Key::GUI_SYS_ML_MISSING_LIBS),
            Tone::Warn,
            Some(Icon::Info),
        ),
        MultilibState::ArchEnabledNeedsIndexUpdate => (
            i18n.get(Key::GUI_SYS_ML_APT_NEEDED),
            Tone::Warn,
            Some(Icon::Info),
        ),
        MultilibState::Disabled => (i18n.get(Key::GUI_SYS_ML_DISABLED), Tone::Warn, None),
    }
}

fn gpu_multilib_label(kind: GpuMultilibKind) -> &'static str {
    match kind {
        GpuMultilibKind::Nvidia => "NVIDIA GPU",
        GpuMultilibKind::AmdOrIntel => "AMD / Intel GPU",
        GpuMultilibKind::Unknown => "Generic GPU",
    }
}

/// Renders the 32-bit (`i386`) Multilib readiness and setup view.
pub fn show_multilib_view(
    ui: &mut Ui,
    report: &MultilibReport,
    include_gaming_extras: bool,
) -> SysadminPageAction {
    show_multilib_view_for_distro(ui, report, include_gaming_extras, false)
}

/// Renders the 32-bit (`i386`) Multilib readiness and setup view with Ubuntu-family vs Debian archive labels.
pub fn show_multilib_view_for_distro(
    ui: &mut Ui,
    report: &MultilibReport,
    include_gaming_extras: bool,
    is_ubuntu_family: bool,
) -> SysadminPageAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = SysadminPageAction::None;

    ui.spacing_mut().item_spacing.y = space::LG;

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = space::MD;
        widgets::label_line(ui, i18n.get(Key::GUI_SYS_ML_TITLE), Txt::Title, t.text);
        if widgets::button(
            ui,
            i18n.get(Key::GUI_COMMON_REFRESH),
            Some(Icon::Restart),
            Kind::Ghost,
            Size::Small,
        )
        .clicked()
        {
            action = SysadminPageAction::Refresh;
        }
    });

    let (state_label, state_tone, state_icon) = multilib_state_badge(ui, report.state);
    let tile_tone = match report.state {
        MultilibState::Ready => Tone::Neutral,
        MultilibState::ArchEnabledMissingLibs
        | MultilibState::ArchEnabledNeedsIndexUpdate
        | MultilibState::Disabled => Tone::Warn,
    };

    let details_id = Id::unique("doctor-multilib-package-details");
    let details_open = expander_open(ui, details_id);

    let recommended: Vec<String> =
        recommended_multilib_packages(report.gpu_kind, include_gaming_extras)
            .into_iter()
            .map(str::to_owned)
            .collect();
    let missing: Vec<String> = recommended
        .iter()
        .filter(|pkg| !report.installed_i386.iter().any(|inst| inst == *pkg))
        .cloned()
        .collect();
    let target_packages = if missing.is_empty() {
        recommended.clone()
    } else {
        missing.clone()
    };

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Layers, tile_tone, true, size::TILE);

            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label_line(
                        ui,
                        i18n.get(Key::GUI_SYS_ML_CARD_TITLE),
                        Txt::Title,
                        t.text,
                    );
                    widgets::badge(ui, state_label, state_tone, state_icon);
                    if report.i386_enabled {
                        widgets::badge(
                            ui,
                            i18n.get(Key::GUI_SYS_ML_I386_ON),
                            Tone::Ok,
                            Some(Icon::Check),
                        );
                    } else {
                        widgets::badge(ui, i18n.get(Key::GUI_SYS_ML_I386_OFF), Tone::Warn, None);
                    }
                    widgets::badge(
                        ui,
                        gpu_multilib_label(report.gpu_kind),
                        Tone::Info,
                        Some(Icon::Gpu),
                    );
                });

                let summary = if report.state == MultilibState::Ready && missing.is_empty() {
                    i18n.get(Key::GUI_SYS_ML_READY_DESC).to_owned()
                } else if !report.i386_enabled {
                    i18n.get(Key::GUI_SYS_ML_OFF_DESC).to_owned()
                } else if !report.has_i386_apt_lists {
                    i18n.get(Key::GUI_SYS_ML_INDEX_DESC).to_owned()
                } else {
                    let missing_n = missing.len();
                    let total_n = recommended.len();
                    i18n.fmt(
                        Key::GUI_SYS_ML_MISSING_DESC,
                        &[("missing", &missing_n), ("total", &total_n)],
                    )
                };
                widgets::label(ui, summary, Txt::Body, t.text_muted);
            });
        });

        let mut extras = include_gaming_extras;
        let extras_resp = ui.checkbox(&mut extras, i18n.get(Key::GUI_SYS_ML_GAMING_EXTRAS));
        help_card::attach(
            &extras_resp,
            &help_spec(
                i18n.get(Key::GUI_SYS_ML_GAMING_EXTRAS),
                "Also installs optional 32-bit performance overlay and audio plugins that many Steam and Wine games use.",
                &["Gaming", "Optional"],
                Some(
                    "Adds mangohud:i386 and libasound2-plugins:i386 to the 32-bit stack."
                        .to_owned(),
                ),
                Some("apt-cache policy mangohud:i386 libasound2-plugins:i386".to_owned()),
            ),
        );
        if extras_resp.changed() {
            action = SysadminPageAction::ToggleMultilibGamingExtras(extras);
        }

        let arch_and_index_ready = report.i386_enabled && report.has_i386_apt_lists;
        let stack_ready = report.state == MultilibState::Ready && missing.is_empty();

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::MD;
            ui.add_enabled_ui(!arch_and_index_ready, |ui| {
                let enable_lbl = i18n.get(Key::GUI_MULTILIB_ENABLE_I386);
                let enable_resp = widgets::button(
                    ui,
                    enable_lbl,
                    Some(Icon::Shield),
                    Kind::Normal,
                    Size::Small,
                );
                help_card::attach(
                    &enable_resp,
                    &help_spec(
                        enable_lbl,
                        if is_ubuntu_family {
                            "Allows Ubuntu to download and install 32-bit libraries alongside your 64-bit system, then refreshes package lists. Does not install any apps yet."
                        } else {
                            "Allows Debian to download and install 32-bit libraries alongside your 64-bit system, then refreshes package lists. Does not install any apps yet."
                        },
                        &["Multiarch", "Admin approval"],
                        Some(
                            "Runs dpkg --add-architecture i386 followed by apt-get update."
                                .to_owned(),
                        ),
                        Some("dpkg --print-foreign-architectures".to_owned()),
                    ),
                );
                if enable_resp.clicked() {
                    action = SysadminPageAction::EnableMultilibI386;
                }
            });

            ui.add_enabled_ui(!stack_ready, |ui| {
                let install_kind = if stack_ready {
                    Kind::Normal
                } else {
                    Kind::Primary
                };
                let install_lbl = i18n.get(Key::GUI_MULTILIB_INSTALL_STACK);
                let install_resp = widgets::button(
                    ui,
                    install_lbl,
                    Some(Icon::Package),
                    install_kind,
                    Size::Small,
                );
                help_card::attach(
                    &install_resp,
                    &help_spec(
                        install_lbl,
                        if is_ubuntu_family {
                            "Turns on 32-bit support if needed and installs the Ubuntu universe/multiverse 32-bit runtime and graphics libraries matched to your GPU so Steam and 32-bit apps run smoothly."
                        } else {
                            "Turns on 32-bit support if needed and installs the official Debian 32-bit runtime and graphics libraries matched to your GPU so Steam and 32-bit apps run smoothly."
                        },
                        &[
                            "Multiarch",
                            if is_ubuntu_family {
                                "Ubuntu universe / multiverse"
                            } else {
                                "Official Debian"
                            },
                            "Admin approval",
                        ],
                        Some(format!(
                            "Targets {} {} :i386 package(s) for {}.",
                            target_packages.len(),
                            if is_ubuntu_family {
                                "Ubuntu"
                            } else {
                                "official Debian"
                            },
                            gpu_multilib_label(report.gpu_kind)
                        )),
                        Some("dpkg-query -W '*:i386'".to_owned()),
                    ),
                );
                if install_resp.clicked() {
                    action = SysadminPageAction::InstallMultilibStack {
                        enable_i386: !report.i386_enabled,
                        packages: target_packages,
                    };
                }
            });
        });

        if widgets::expander(ui, i18n.get(Key::GUI_SYS_ML_PKG_DETAILS), details_open).clicked() {
            toggle_expander(ui, details_id, details_open);
        }

        if details_open {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::SM;

                let arches = if report.foreign_arches.is_empty() {
                    "Foreign architectures: none".to_owned()
                } else {
                    format!(
                        "Foreign architectures: {}",
                        report.foreign_arches.join(", ")
                    )
                };
                widgets::label(ui, arches, Txt::Mono, t.text_muted);

                let index_line = if report.has_i386_apt_lists {
                    "APT index: binary-i386 package lists are ready"
                } else {
                    "APT index: binary-i386 package lists are missing"
                };
                widgets::label(ui, index_line, Txt::Small, t.text_muted);

                widgets::label(
                    ui,
                    format!(
                        "Installed :i386 packages detected: {}",
                        report.installed_i386.len()
                    ),
                    Txt::Small,
                    t.text_muted,
                );
                for note in &report.notes {
                    widgets::label(ui, note, Txt::Small, t.text_muted);
                }

                widgets::list(ui, true, |ui| {
                    for (idx, pkg) in recommended.iter().enumerate() {
                        let installed = report.installed_i386.iter().any(|p| p == pkg);
                        let (badge_text, badge_tone, badge_icon) = if installed {
                            (i18n.get(Key::GUI_CURATED_INSTALLED), Tone::Ok, Some(Icon::Check))
                        } else {
                            (i18n.get(Key::GUI_SYS_ML_MISSING_BADGE), Tone::Warn, None)
                        };
                        widgets::row(
                            ui,
                            idx == 0,
                            true,
                            |ui| {
                                icons::show(
                                    ui,
                                    Icon::Package,
                                    size::ICON_MD,
                                    if installed {
                                        Tone::Ok.ink(&t)
                                    } else {
                                        t.text_muted
                                    },
                                );
                            },
                            |ui| {
                                widgets::label(ui, pkg, Txt::Mono, t.text);
                            },
                            |ui| {
                                widgets::badge(ui, badge_text, badge_tone, badge_icon);
                            },
                        );
                    }
                });
            });
        }
    });

    action
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::multilib::MULTILIB_SETUP_OPEN;
    use debian_update_core::sysadmin::FIREWALL_WRITE_OPEN;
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
    fn firewall_view_warns_on_unmanaged_rules_and_blocks_plan() {
        const { assert!(FIREWALL_WRITE_OPEN) };

        let status = FirewallStatus {
            backend: FirewallBackend::Nftables,
            active: true,
            ssh_detected: true,
            unmanaged_rules_present: true,
            detail: "Unmanaged custom nftables rules detected in /etc/nftables.conf.".to_owned(),
        };

        let mut h = Harness::builder()
            .with_size([920.0, 900.0])
            .build_ui(move |ui| {
                let action = show_firewall_view(ui, &status, FirewallProfile::Home);
                assert_eq!(action, SysadminPageAction::None);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(h.query_by_role_and_label(Role::Tab, "Home").is_some());
        assert!(h.query_by_role_and_label(Role::Tab, "Public").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "nftables").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "Active").is_some());
        assert!(
            h.query_by_label_contains("real-system drills").is_none(),
            "developer gate banner must not be shown"
        );
        assert!(
            h.query_by_label_contains("Unmanaged user rules are never overwritten automatically")
                .is_some()
        );
        assert!(
            h.query_by_label_contains(
                "Profile preview is blocked because unmanaged firewall rules are present"
            )
            .is_some()
        );
    }

    #[test]
    fn firewall_view_previews_public_profile_preserving_ssh() {
        let status = FirewallStatus {
            backend: FirewallBackend::Ufw,
            active: false,
            ssh_detected: true,
            unmanaged_rules_present: false,
            detail: "UFW is installed and inactive (confirmed via ufw status).".to_owned(),
        };

        let mut h = Harness::builder()
            .with_size([920.0, 900.0])
            .build_ui(move |ui| {
                let _ = show_firewall_view(ui, &status, FirewallProfile::Public);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Label, "ufw").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "Inactive").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "SSH preserved")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Preview").is_none(),
            "Preview badge should be omitted when FIREWALL_WRITE_OPEN is true"
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Preserves SSH")
                .is_some(),
            "Preserves SSH badge should appear on Ready plan"
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Read-only preview")
                .is_none(),
            "Read-only preview jargon badge must be removed"
        );
        assert!(
            h.query_by_label_contains("allow 22/tcp").is_none(),
            "raw ufw commands should be collapsed behind Technical preview by default"
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Apply Public profile")
                .is_some()
        );

        h.get_by_role_and_label(Role::Button, "Technical preview")
            .click();
        h.run();
        assert!(
            h.query_by_label_contains("allow 22/tcp").is_some(),
            "expanding Technical preview should reveal ufw commands"
        );
    }

    #[test]
    fn services_view_renders_empty_state() {
        let mut h = Harness::builder().with_size([900.0, 600.0]).build_ui(|ui| {
            let action = show_services_view(ui, &[]);
            assert_eq!(action, SysadminPageAction::None);
        });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_label_contains("No failed system services detected.")
                .is_some()
        );
    }

    #[test]
    fn services_view_renders_protected_core_and_regular_failed_services() {
        let failed = vec![
            FailedService {
                unit: "cups.service".to_owned(),
                load_state: "loaded".to_owned(),
                active_state: "failed".to_owned(),
                sub_state: "failed".to_owned(),
                description: "CUPS Scheduler".to_owned(),
                is_protected_core: false,
                explanation:
                    "cups.service is in a failed state; check its logs with journalctl -u cups.service."
                        .to_owned(),
            },
            FailedService {
                unit: "NetworkManager.service".to_owned(),
                load_state: "loaded".to_owned(),
                active_state: "failed".to_owned(),
                sub_state: "failed".to_owned(),
                description: "Network Manager".to_owned(),
                is_protected_core: true,
                explanation:
                    "NetworkManager.service is in a failed state; this is a protected core system service and must not be masked."
                        .to_owned(),
            },
        ];

        let mut h = Harness::builder()
            .with_size([920.0, 900.0])
            .build_ui(move |ui| {
                let _ = show_services_view(ui, &failed);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Label, "Protected core")
                .is_some()
        );
        assert!(
            h.query_by_label_contains(
                "Protected core system services are never automatically masked or disabled."
            )
            .is_none(),
            "repetitive per-card protected notice box should be removed"
        );
        assert!(
            h.query_by_label_contains("load: loaded").is_none(),
            "raw systemd states should be collapsed behind Unit details by default"
        );
        assert_eq!(
            h.query_all_by_role_and_label(Role::Button, "Inspect unit")
                .count(),
            2
        );
        assert_eq!(
            h.query_all_by_role_and_label(Role::Button, "Unit details")
                .count(),
            2
        );

        let first_details = h
            .query_all_by_role_and_label(Role::Button, "Unit details")
            .next()
            .expect("first Unit details expander");
        first_details.click();
        h.run();
        assert!(
            h.query_by_label_contains("load: loaded").is_some(),
            "expanding Unit details should reveal raw systemd state"
        );
    }

    #[test]
    fn groups_view_renders_member_not_member_and_absent_badges() {
        let groups = vec![
            GroupMembership {
                group: HardwareGroup::Sudo,
                name: HardwareGroup::Sudo.group_name(),
                present_on_system: true,
                user_is_member: true,
                purpose: HardwareGroup::Sudo.purpose(),
            },
            GroupMembership {
                group: HardwareGroup::Dialout,
                name: HardwareGroup::Dialout.group_name(),
                present_on_system: true,
                user_is_member: false,
                purpose: HardwareGroup::Dialout.purpose(),
            },
            GroupMembership {
                group: HardwareGroup::Plugdev,
                name: HardwareGroup::Plugdev.group_name(),
                present_on_system: false,
                user_is_member: false,
                purpose: HardwareGroup::Plugdev.purpose(),
            },
        ];

        let mut h = Harness::builder()
            .with_size([920.0, 700.0])
            .build_ui(move |ui| {
                let action = show_groups_view(ui, "alice", &groups);
                assert_eq!(action, SysadminPageAction::None);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "Member").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Not member")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Group absent")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "sudo").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "dialout").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "plugdev").is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Add to dialout")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Remove from sudo")
                .is_none(),
            "sudo self-removal must never be offered in the UI"
        );
    }

    #[test]
    fn multilib_view_renders_status_badges_checklist_and_dispatches_actions() {
        const { assert!(MULTILIB_SETUP_OPEN) };

        let report = MultilibReport {
            i386_enabled: false,
            foreign_arches: Vec::new(),
            has_i386_apt_lists: false,
            gpu_kind: GpuMultilibKind::AmdOrIntel,
            recommended_packages: recommended_multilib_packages(GpuMultilibKind::AmdOrIntel, false)
                .into_iter()
                .map(str::to_owned)
                .collect(),
            installed_i386: vec!["libc6:i386".to_owned()],
            missing_i386: recommended_multilib_packages(GpuMultilibKind::AmdOrIntel, false)
                .into_iter()
                .filter(|p| *p != "libc6:i386")
                .map(str::to_owned)
                .collect(),
            state: MultilibState::Disabled,
            notes: vec!["32-bit (i386) foreign architecture is not enabled.".to_owned()],
        };

        let last_action = std::rc::Rc::new(std::cell::RefCell::new(SysadminPageAction::None));
        let last_action_cb = std::rc::Rc::clone(&last_action);
        let report_cb = report.clone();

        let mut h = Harness::builder()
            .with_size([940.0, 960.0])
            .build_ui(move |ui| {
                let act = show_multilib_view(ui, &report_cb, false);
                if act != SysadminPageAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_label_contains("real-system drills").is_none(),
            "developer gate banner must not be shown"
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "i386 not enabled")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "AMD / Intel GPU")
                .is_some()
        );
        assert!(
            h.query_by_label("mesa-vulkan-drivers:i386").is_none(),
            "collapsed Package details must hide the :i386 package checklist by default"
        );
        assert!(
            h.query_by_label("Foreign architectures: none").is_none(),
            "collapsed Package details must hide diagnostic notes by default"
        );

        h.get_by_role_and_label(Role::Button, "Package details")
            .click();
        h.run();
        assert!(
            h.query_by_label("mesa-vulkan-drivers:i386").is_some(),
            "expanded Package details must include mesa-vulkan-drivers:i386"
        );
        assert!(
            h.query_by_label("Foreign architectures: none").is_some(),
            "expanded Package details must show diagnostic notes"
        );

        h.get_by_role_and_label(Role::CheckBox, "Include gaming extras")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            SysadminPageAction::ToggleMultilibGamingExtras(true)
        );

        h.get_by_role_and_label(Role::Button, "Enable 32-bit (i386)")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            SysadminPageAction::EnableMultilibI386
        );

        h.get_by_role_and_label(Role::Button, "Download & install 32-bit stack")
            .click();
        h.run();
        match &*last_action.borrow() {
            SysadminPageAction::InstallMultilibStack {
                enable_i386,
                packages,
            } => {
                assert!(*enable_i386);
                assert!(packages.iter().any(|p| p == "mesa-vulkan-drivers:i386"));
                assert!(!packages.iter().any(|p| p == "libc6:i386"));
            }
            other => panic!("expected InstallMultilibStack, got {other:?}"),
        }
    }

    #[test]
    fn firewall_permission_denied_rules_shows_admin_read_notice_and_preview() {
        let status = FirewallStatus {
            backend: FirewallBackend::Ufw,
            active: false,
            ssh_detected: true,
            unmanaged_rules_present: true,
            detail: "UFW is configured inactive in /etc/ufw/ufw.conf. SSH server detected (via /etc/ssh/sshd_config, port 2222). UFW user rule files (/etc/ufw/user*.rules) require administrator read access to verify custom rules.".to_owned(),
        };

        let mut h = Harness::builder()
            .with_size([920.0, 900.0])
            .build_ui(move |ui| {
                let _ = show_firewall_view(ui, &status, FirewallProfile::Home);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_label("Firewall rules require administrator read access")
                .is_some()
        );
        assert!(
            h.query_by_label("Unmanaged firewall rules detected")
                .is_none()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Apply Home profile")
                .is_some()
        );
        h.get_by_role_and_label(Role::Button, "Technical preview")
            .click();
        h.run();
        assert!(h.query_by_label_contains("2222/tcp").is_some());
    }

    #[test]
    fn groups_view_blocks_root_mutations_and_ready_multilib_disables_redundant_buttons() {
        let groups = vec![GroupMembership {
            group: HardwareGroup::Dialout,
            name: HardwareGroup::Dialout.group_name(),
            present_on_system: true,
            user_is_member: false,
            purpose: HardwareGroup::Dialout.purpose(),
        }];

        let mut h_root = Harness::builder()
            .with_size([920.0, 600.0])
            .build_ui(move |ui| {
                let _ = show_groups_view(ui, "root", &groups);
            });
        h_root.run();
        assert_all_controls_named(&h_root);
        assert!(
            h_root
                .query_by_role_and_label(Role::Button, "Add to dialout")
                .is_none(),
            "root account must not expose group mutation buttons"
        );

        let rec: Vec<String> = recommended_multilib_packages(GpuMultilibKind::AmdOrIntel, false)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let ready_report = MultilibReport {
            i386_enabled: true,
            foreign_arches: vec!["i386".to_owned()],
            has_i386_apt_lists: true,
            gpu_kind: GpuMultilibKind::AmdOrIntel,
            recommended_packages: rec.clone(),
            installed_i386: rec,
            missing_i386: Vec::new(),
            state: MultilibState::Ready,
            notes: Vec::new(),
        };

        let last_action = std::rc::Rc::new(std::cell::RefCell::new(SysadminPageAction::None));
        let last_action_cb = std::rc::Rc::clone(&last_action);
        let mut h_ready = Harness::builder()
            .with_size([940.0, 700.0])
            .build_ui(move |ui| {
                let act = show_multilib_view(ui, &ready_report, false);
                if act != SysadminPageAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h_ready.run();
        assert_all_controls_named(&h_ready);

        h_ready
            .get_by_role_and_label(Role::Button, "Enable 32-bit (i386)")
            .click();
        h_ready
            .get_by_role_and_label(Role::Button, "Download & install 32-bit stack")
            .click();
        h_ready.run();
        assert_eq!(
            *last_action.borrow(),
            SysadminPageAction::None,
            "disabled buttons on Ready multilib stack must not dispatch actions"
        );
    }

    #[test]
    fn services_view_renders_calm_non_systemd_status_on_sysvinit() {
        use debian_update_core::sysroot::SysRoot;
        use debian_update_core::testkit::TempDir;

        let tmp = TempDir::new("sysadmin-sysvinit").expect("tmp");
        let root = SysRoot::at(tmp.path());
        std::fs::create_dir_all(root.path("/etc")).expect("mkdir");
        std::fs::create_dir_all(root.path("/proc/1")).expect("mkdir proc");
        std::fs::write(root.path("/proc/1/comm"), "init\n").expect("comm");
        std::fs::write(
            root.path("/etc/os-release"),
            "ID=devuan\nVERSION_ID=\"6\"\nVERSION_CODENAME=excalibur\nPRETTY_NAME=\"Devuan GNU/Linux 6 (excalibur)\"\n",
        )
        .expect("os-release");
        let profile = DistroProfile::detect(&root);
        assert!(!profile.init.is_systemd());

        let mut h = Harness::builder()
            .with_size([920.0, 600.0])
            .build_ui(move |ui| {
                let _ = show_services_view_for_distro(ui, &[], Some(&profile));
            });
        h.run();
        assert_all_controls_named(&h);
        assert!(h.query_by_label("sysvinit init active (non-systemd)").is_some());
    }
}
