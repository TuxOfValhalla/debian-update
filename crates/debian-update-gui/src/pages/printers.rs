//! Printers Setup & Manager page (Debian 13/Sid -- CUPS + Avahi / IPP Everywhere).
//!
//! Norse Calm Glass card layout:
//! - Top status card: CUPS / Avahi / cups-browsed / ipp-usb readiness; 1-click setup button when
//!   packages are missing or services are stopped, or a quiet calm state with Refresh & Scan
//!   buttons when everything is healthy ("If nothing's wrong, say nothing").
//! - Configured printers cards: printer name, Default badge, Idle/Paused/Printing state, device
//!   URI, active jobs count, and clean actions (Set default, Test page, Pause/Resume, Cancel jobs
//!   when active, Remove).
//! - Discovered printers (network & USB) cards: 1-click Add printer (driverless IPP Everywhere) +
//!   collapsible "Add manually by IP / URI" form with live RustGuard validation.
//!
//! Strictly pure UI: zero hardcoded colors (all tokens from `theme::Tokens`), pure ASCII glyphs,
//! zero idle wakeups, and zero subprocesses (returns [`PrintersPageAction`] intents).

use debian_update_core::printers::{
    self, ConfiguredPrinter, DiscoveredPrinter, PrinterManageAction, PrinterState, PrintersReport,
};
use eframe::egui::{self, Align, Layout, Role, Ui, WidgetInfo};

use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// Mutable UI state owned by the caller across frames for [`show_printers_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrintersPageState {
    /// Whether the collapsible "Add manually by IP / URI" form is open.
    pub manual_open: bool,
    /// Queue name input in the manual form (validated via `printers::validate_printer_name`).
    pub manual_name: String,
    /// Device URI input in the manual form (validated via `printers::validate_device_uri`).
    pub manual_uri: String,
    /// Optional human-readable printer description (`-D`).
    pub manual_description: String,
    /// Optional printer location (`-L`).
    pub manual_location: String,
    /// True while a background printer discovery scan is running.
    pub scanning: bool,
}

impl PrintersPageState {
    /// Clears the manual add form fields after a successful submission.
    pub fn reset_manual_form(&mut self) {
        self.manual_name.clear();
        self.manual_uri.clear();
        self.manual_description.clear();
        self.manual_location.clear();
        self.manual_open = false;
    }
}

/// Pure intent returned by [`show_printers_view`] for `app.rs` to dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrintersPageAction {
    /// No user action triggered this frame.
    None,
    /// Refresh read-only CUPS stack and configured printer status.
    Refresh,
    /// Run a fresh network + USB printer discovery scan (`lpinfo -v` + `avahi-browse`).
    Scan,
    /// Install missing CUPS/Avahi/driverless packages and enable printing services.
    SetupCupsStack,
    /// Add a driverless IPP Everywhere printer queue.
    AddPrinter {
        name: String,
        uri: String,
        description: Option<String>,
        location: Option<String>,
    },
    /// Manage an existing configured printer queue.
    ManagePrinter {
        name: String,
        action: PrinterManageAction,
    },
}

/// Renders the Norse Calm Glass Printers setup & management view.
pub fn show_printers_view(
    ui: &mut Ui,
    report: &PrintersReport,
    state: &mut PrintersPageState,
) -> PrintersPageAction {
    let t = theme::tokens_of(ui);
    let mut action = PrintersPageAction::None;

    render_status_card(ui, report, state, &t, &mut action);
    render_configured_section(ui, report, &t, &mut action);
    render_discovered_section(ui, report, state, &t, &mut action);
    render_manual_add_section(ui, state, &t, &mut action);

    action
}

fn render_status_card(
    ui: &mut Ui,
    report: &PrintersReport,
    state: &PrintersPageState,
    t: &Tokens,
    action: &mut PrintersPageAction,
) {
    let stack = &report.stack;
    let needs_setup = stack.needs_setup();

    widgets::card(ui, widgets::pad(), radius::XL, |ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::MD;

            ui.horizontal(|ui| {
                let tile_tone = if needs_setup {
                    Tone::Warn
                } else {
                    Tone::Neutral
                };
                widgets::tile(ui, Icon::Printer, tile_tone, true, size::TILE);
                ui.add_space(space::SM);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, "Printers & Driverless Printing", Txt::Title, t.text);
                    let subtitle = if needs_setup {
                        let missing = stack.missing_packages();
                        if !missing.is_empty() {
                            format!(
                                "Printing support needs setup. Missing package(s): {}.",
                                missing.join(", ")
                            )
                        } else {
                            "CUPS packages are installed, but printing or discovery services are not running."
                                .to_owned()
                        }
                    } else {
                        "CUPS, Avahi, and driverless IPP Everywhere / USB printing are ready."
                            .to_owned()
                    };
                    widgets::label(ui, subtitle, Txt::Small, t.text_muted);
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;

                    let refresh_resp = widgets::button(
                        ui,
                        "Refresh",
                        Some(Icon::Restart),
                        Kind::Ghost,
                        Size::Small,
                    );
                    help_card::attach(
                        &refresh_resp,
                        &HelpCardSpec {
                            title: "Refresh printer status".to_owned(),
                            plain_summary:
                                "Re-reads installed CUPS packages, systemd units, configured printers, and active jobs."
                                    .to_owned(),
                            badges: vec!["Read-only".to_owned()],
                            tech_detail: None,
                            related_command: Some("lpstat -p -d -v -a".to_owned()),
                        },
                    );
                    if refresh_resp.clicked() {
                        *action = PrintersPageAction::Refresh;
                    }

                    if !needs_setup {
                        let scan_label = if state.scanning {
                            "Scanning..."
                        } else {
                            "Scan printers"
                        };
                        let scan_resp = ui
                            .add_enabled_ui(!state.scanning, |ui| {
                                widgets::button(
                                    ui,
                                    scan_label,
                                    Some(Icon::Search),
                                    Kind::Normal,
                                    Size::Small,
                                )
                            })
                            .inner;
                        help_card::attach(
                            &scan_resp,
                            &HelpCardSpec {
                                title: "Scan for network & USB printers".to_owned(),
                                plain_summary:
                                    "Searches local USB ports and mDNS/Avahi network printers using driverless IPP/IPPS."
                                        .to_owned(),
                                badges: vec!["Read-only".to_owned(), "Avahi / IPP".to_owned()],
                                tech_detail: Some(
                                    "Prefers encrypted IPPS and IPP Everywhere URIs so no proprietary drivers are needed."
                                        .to_owned(),
                                ),
                                related_command: Some(
                                    "avahi-browse -r -t -p _ipp._tcp".to_owned(),
                                ),
                            },
                        );
                        if scan_resp.clicked() {
                            *action = PrintersPageAction::Scan;
                        }
                    }
                });
            });

            if needs_setup {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    ui.spacing_mut().item_spacing.y = space::XS;

                    let cups_tone = if stack.cups_installed && stack.cups_service.is_active() {
                        Tone::Neutral
                    } else {
                        Tone::Warn
                    };
                    let avahi_tone = if stack.avahi_installed && stack.avahi_service.is_active() {
                        Tone::Neutral
                    } else {
                        Tone::Warn
                    };
                    let browsed_tone =
                        if stack.cups_browsed_installed && stack.cups_browsed_service.is_active() {
                            Tone::Neutral
                        } else {
                            Tone::Warn
                        };
                    let ipp_usb_tone = if stack.ipp_usb_installed {
                        Tone::Neutral
                    } else {
                        Tone::Warn
                    };

                    widgets::badge(
                        ui,
                        &format!("CUPS: {}", stack.cups_service.label()),
                        cups_tone,
                        None,
                    );
                    widgets::badge(
                        ui,
                        &format!("Avahi: {}", stack.avahi_service.label()),
                        avahi_tone,
                        None,
                    );
                    widgets::badge(
                        ui,
                        &format!("cups-browsed: {}", stack.cups_browsed_service.label()),
                        browsed_tone,
                        None,
                    );
                    widgets::badge(
                        ui,
                        if stack.ipp_usb_installed {
                            "ipp-usb: Installed"
                        } else {
                            "ipp-usb: Missing"
                        },
                        ipp_usb_tone,
                        None,
                    );
                });

                ui.horizontal(|ui| {
                    let setup_resp = widgets::button(
                        ui,
                        "Set up printing (CUPS + driverless)",
                        Some(Icon::Printer),
                        Kind::Primary,
                        Size::Normal,
                    );
                    help_card::attach(
                        &setup_resp,
                        &HelpCardSpec {
                            title: "Set up printing (CUPS + driverless)".to_owned(),
                            plain_summary:
                                "Installs Debian's cups, avahi-daemon, cups-browsed, and ipp-usb packages and enables the printing services."
                                    .to_owned(),
                            badges: vec!["Debian APT".to_owned(), "Driverless IPP".to_owned()],
                            tech_detail: Some(
                                "Uses IPP Everywhere and IPP-over-USB so modern network and USB printers work without vendor driver blobs."
                                    .to_owned(),
                            ),
                            related_command: Some(
                                "systemctl enable --now cups.service avahi-daemon.service cups-browsed.service"
                                    .to_owned(),
                            ),
                        },
                    );
                    if setup_resp.clicked() {
                        *action = PrintersPageAction::SetupCupsStack;
                    }
                });
            }
        });
    });
}

fn render_configured_section(
    ui: &mut Ui,
    report: &PrintersReport,
    t: &Tokens,
    action: &mut PrintersPageAction,
) {
    widgets::section_cap(
        ui,
        &format!("Configured printers ({})", report.configured.len()),
        false,
    );

    if report.configured.is_empty() {
        widgets::card(ui, widgets::pad(), radius::XL, |ui| {
            widgets::label(
                ui,
                "No printers configured yet. Scan for local USB or network printers below, or add one manually by IP address.",
                Txt::Body,
                t.text_muted,
            );
        });
        return;
    }

    for printer in &report.configured {
        render_configured_printer_card(ui, printer, t, action);
    }
}

fn render_configured_printer_card(
    ui: &mut Ui,
    printer: &ConfiguredPrinter,
    t: &Tokens,
    action: &mut PrintersPageAction,
) {
    ui.push_id(("configured-printer", &printer.name), |ui| {
        widgets::card(ui, widgets::pad(), radius::XL, |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::SM;

                // Top header row: icon, printer name, status badges
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    let tile_tone = match printer.state {
                        PrinterState::Paused => Tone::Warn,
                        _ => Tone::Neutral,
                    };
                    widgets::tile(ui, Icon::Printer, tile_tone, true, size::TILE);

                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::SM;
                            widgets::label_line(ui, &printer.name, Txt::Title, t.text);
                            if printer.is_default {
                                widgets::badge(ui, "Default", Tone::Ok, None);
                            }
                            let state_tone = match printer.state {
                                PrinterState::Idle => Tone::Neutral,
                                PrinterState::Printing => Tone::Info,
                                PrinterState::Paused => Tone::Warn,
                                PrinterState::Unknown => Tone::Neutral,
                            };
                            widgets::badge(ui, printer.state.label(), state_tone, None);
                            if printer.active_jobs > 0 {
                                let job_label = if printer.active_jobs == 1 {
                                    "1 active job".to_owned()
                                } else {
                                    format!("{} active jobs", printer.active_jobs)
                                };
                                widgets::badge(ui, &job_label, Tone::Info, None);
                            }
                            if !printer.accepting_jobs {
                                widgets::badge(ui, "Not accepting jobs", Tone::Warn, None);
                            }
                        });

                        if !printer.device_uri.is_empty() {
                            widgets::label(ui, &printer.device_uri, Txt::Mono, t.text_muted);
                        }
                    });
                });

                // Clean action row
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    ui.spacing_mut().item_spacing.y = space::XS;

                    if !printer.is_default {
                        let def_btn = widgets::button(
                            ui,
                            "Set default",
                            Some(Icon::Check),
                            Kind::Normal,
                            Size::Small,
                        );
                        help_card::attach(
                            &def_btn,
                            &HelpCardSpec {
                                title: "Set default printer".to_owned(),
                                plain_summary: format!(
                                    "Makes {} the system default printer for desktop apps and command-line printing.",
                                    printer.name
                                ),
                                badges: vec!["CUPS".to_owned()],
                                tech_detail: None,
                                related_command: Some(format!("lpadmin -d {}", printer.name)),
                            },
                        );
                        if def_btn.clicked() {
                            *action = PrintersPageAction::ManagePrinter {
                                name: printer.name.clone(),
                                action: PrinterManageAction::SetDefault,
                            };
                        }
                    }

                    let test_btn = widgets::button(
                        ui,
                        "Test page",
                        Some(Icon::File),
                        Kind::Normal,
                        Size::Small,
                    );
                    help_card::attach(
                        &test_btn,
                        &HelpCardSpec {
                            title: "Print test page".to_owned(),
                            plain_summary: format!(
                                "Sends the standard Debian CUPS test page to {}.",
                                printer.name
                            ),
                            badges: vec!["CUPS".to_owned()],
                            tech_detail: None,
                            related_command: Some(format!(
                                "lp -d {} {}",
                                printer.name,
                                printers::TEST_PAGE_PATH
                            )),
                        },
                    );
                    if test_btn.clicked() {
                        *action = PrintersPageAction::ManagePrinter {
                            name: printer.name.clone(),
                            action: PrinterManageAction::TestPage,
                        };
                    }

                    let (toggle_label, toggle_action) = if printer.state == PrinterState::Paused {
                        ("Resume", PrinterManageAction::Enable)
                    } else {
                        ("Pause", PrinterManageAction::Disable)
                    };
                    let toggle_btn =
                        widgets::button(ui, toggle_label, None, Kind::Normal, Size::Small);
                    if toggle_btn.clicked() {
                        *action = PrintersPageAction::ManagePrinter {
                            name: printer.name.clone(),
                            action: toggle_action,
                        };
                    }

                    if printer.active_jobs > 0 {
                        let cancel_btn = widgets::button(
                            ui,
                            "Cancel jobs",
                            None,
                            Kind::Normal,
                            Size::Small,
                        );
                        if cancel_btn.clicked() {
                            *action = PrintersPageAction::ManagePrinter {
                                name: printer.name.clone(),
                                action: PrinterManageAction::CancelJobs,
                            };
                        }
                    }

                    let remove_btn =
                        widgets::button(ui, "Remove", None, Kind::Ghost, Size::Small);
                    help_card::attach(
                        &remove_btn,
                        &HelpCardSpec {
                            title: "Remove printer queue".to_owned(),
                            plain_summary: format!(
                                "Removes the CUPS queue {} from this computer. The physical printer is not affected.",
                                printer.name
                            ),
                            badges: vec!["Reversible".to_owned()],
                            tech_detail: None,
                            related_command: Some(format!("lpadmin -x {}", printer.name)),
                        },
                    );
                    if remove_btn.clicked() {
                        *action = PrintersPageAction::ManagePrinter {
                            name: printer.name.clone(),
                            action: PrinterManageAction::Remove,
                        };
                    }
                });
            });
        });
    });
}

fn render_discovered_section(
    ui: &mut Ui,
    report: &PrintersReport,
    state: &PrintersPageState,
    t: &Tokens,
    action: &mut PrintersPageAction,
) {
    widgets::section_cap(
        ui,
        &format!(
            "Discovered printers (network & USB) ({})",
            report.discovered.len()
        ),
        false,
    );

    if report.discovered.is_empty() {
        widgets::card(ui, widgets::pad(), radius::XL, |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                let msg = if state.scanning {
                    "Scanning local USB ports and mDNS/Avahi network printers..."
                } else {
                    "No new network or USB printers found right now. Power on your printer on the same network or connect via USB, then click Scan printers."
                };
                widgets::label(ui, msg, Txt::Body, t.text_muted);
                for note in &report.discovery_notes {
                    widgets::label(ui, note, Txt::Small, t.text_muted);
                }
            });
        });
        return;
    }

    for dev in &report.discovered {
        render_discovered_printer_card(ui, dev, t, action);
    }
}

fn render_discovered_printer_card(
    ui: &mut Ui,
    dev: &DiscoveredPrinter,
    t: &Tokens,
    action: &mut PrintersPageAction,
) {
    ui.push_id(("discovered-printer", &dev.device_uri), |ui| {
        widgets::card(ui, widgets::pad(), radius::XL, |ui| {
            ui.horizontal(|ui| {
                widgets::tile(ui, Icon::Printer, Tone::Neutral, true, size::TILE);
                ui.add_space(space::SM);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        widgets::label_line(ui, &dev.display_name, Txt::Title, t.text);
                        let badge_tone = if dev.driverless {
                            Tone::Info
                        } else {
                            Tone::Neutral
                        };
                        widgets::badge(ui, dev.transport.label(), badge_tone, None);
                    });
                    if let Some(hint) = &dev.model_hint {
                        widgets::label(ui, hint, Txt::Small, t.text_muted);
                    }
                    widgets::label(ui, &dev.device_uri, Txt::Mono, t.text_muted);
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if dev.already_configured {
                        widgets::badge(ui, "Configured", Tone::Neutral, None);
                    } else {
                        let add_btn = widgets::button(
                            ui,
                            "Add printer",
                            Some(Icon::Printer),
                            Kind::Normal,
                            Size::Small,
                        );
                        help_card::attach(
                            &add_btn,
                            &HelpCardSpec {
                                title: "Add driverless printer".to_owned(),
                                plain_summary: format!(
                                    "Creates CUPS queue '{}' using IPP Everywhere (-m everywhere) with zero vendor driver blobs.",
                                    dev.suggested_name
                                ),
                                badges: vec![dev.transport.label().to_owned()],
                                tech_detail: Some(format!("Device URI: {}", dev.device_uri)),
                                related_command: Some(format!(
                                    "lpadmin -p {} -E -v {} -m everywhere",
                                    dev.suggested_name, dev.device_uri
                                )),
                            },
                        );
                        if add_btn.clicked() {
                            *action = PrintersPageAction::AddPrinter {
                                name: dev.suggested_name.clone(),
                                uri: dev.device_uri.clone(),
                                description: dev.model_hint.clone().or_else(|| {
                                    printers::validate_printer_text(&dev.display_name, "description")
                                        .ok()
                                        .map(|()| dev.display_name.clone())
                                }),
                                location: None,
                            };
                        }
                    }
                });
            });
        });
    });
}

fn render_manual_add_section(
    ui: &mut Ui,
    state: &mut PrintersPageState,
    t: &Tokens,
    action: &mut PrintersPageAction,
) {
    widgets::card(ui, widgets::pad(), radius::XL, |ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::MD;

            let exp = widgets::expander(ui, "Add manually by IP / URI", state.manual_open);
            help_card::attach(
                &exp,
                &HelpCardSpec {
                    title: "Add printer manually by IP or URI".to_owned(),
                    plain_summary:
                        "Add a network or USB printer directly using an IPP, IPPS, DNS-SD, USB, Socket, or LPD address."
                            .to_owned(),
                    badges: vec!["IPP Everywhere".to_owned()],
                    tech_detail: Some(
                        "Example: ipp://192.168.1.50/ipp/print or ipps://192.168.1.50:443/ipp/print"
                            .to_owned(),
                    ),
                    related_command: None,
                },
            );
            if exp.clicked() {
                state.manual_open = !state.manual_open;
                ui.ctx().request_repaint();
            }

            if !state.manual_open {
                return;
            }

            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(ui, "Printer queue name", Txt::Label, t.text);
                let name_resp = ui.add(
                    egui::TextEdit::singleline(&mut state.manual_name)
                        .hint_text("Office_Laser")
                        .desired_width(340.0),
                );
                name_resp.widget_info(|| {
                    WidgetInfo::labeled(Role::TextInput, true, "Printer queue name")
                });
                let trimmed_name = state.manual_name.trim();
                let name_err = (!trimmed_name.is_empty())
                    .then(|| printers::validate_printer_name(trimmed_name).err())
                    .flatten();
                if let Some(err) = &name_err {
                    widgets::label(ui, err, Txt::Small, t.danger);
                } else {
                    widgets::label(
                        ui,
                        "ASCII letters, digits, '_' or '-' (1-64 chars, never starting with '-').",
                        Txt::Small,
                        t.text_muted,
                    );
                }
            });

            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(ui, "Device URI", Txt::Label, t.text);
                let uri_resp = ui.add(
                    egui::TextEdit::singleline(&mut state.manual_uri)
                        .hint_text("ipp://192.168.1.50/ipp/print")
                        .desired_width(440.0),
                );
                uri_resp.widget_info(|| WidgetInfo::labeled(Role::TextInput, true, "Device URI"));
                let trimmed_uri = state.manual_uri.trim();
                let uri_err = (!trimmed_uri.is_empty())
                    .then(|| printers::validate_device_uri(trimmed_uri).err())
                    .flatten();
                if let Some(err) = &uri_err {
                    widgets::label(ui, err, Txt::Small, t.danger);
                } else {
                    widgets::label(
                        ui,
                        "Allowed schemes: ipp://, ipps://, usb://, dnssd://, socket://, lpd://",
                        Txt::Small,
                        t.text_muted,
                    );
                }
            });

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::LG;
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, "Description (optional)", Txt::Label, t.text);
                    let desc_resp = ui.add(
                        egui::TextEdit::singleline(&mut state.manual_description)
                            .hint_text("Brother Laser")
                            .desired_width(220.0),
                    );
                    desc_resp.widget_info(|| {
                        WidgetInfo::labeled(Role::TextInput, true, "Description (optional)")
                    });
                    let trimmed_desc = state.manual_description.trim();
                    if !trimmed_desc.is_empty()
                        && let Err(err) = printers::validate_printer_text(trimmed_desc, "description")
                    {
                        widgets::label(ui, err, Txt::Small, t.danger);
                    }
                });

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, "Location (optional)", Txt::Label, t.text);
                    let loc_resp = ui.add(
                        egui::TextEdit::singleline(&mut state.manual_location)
                            .hint_text("Office")
                            .desired_width(200.0),
                    );
                    loc_resp.widget_info(|| {
                        WidgetInfo::labeled(Role::TextInput, true, "Location (optional)")
                    });
                    let trimmed_loc = state.manual_location.trim();
                    if !trimmed_loc.is_empty()
                        && let Err(err) = printers::validate_printer_text(trimmed_loc, "location")
                    {
                        widgets::label(ui, err, Txt::Small, t.danger);
                    }
                });
            });

            let trimmed_name = state.manual_name.trim();
            let trimmed_uri = state.manual_uri.trim();
            let trimmed_desc = state.manual_description.trim();
            let trimmed_loc = state.manual_location.trim();
            let can_submit = !trimmed_name.is_empty()
                && !trimmed_uri.is_empty()
                && printers::validate_printer_name(trimmed_name).is_ok()
                && printers::validate_device_uri(trimmed_uri).is_ok()
                && (trimmed_desc.is_empty()
                    || printers::validate_printer_text(trimmed_desc, "description").is_ok())
                && (trimmed_loc.is_empty()
                    || printers::validate_printer_text(trimmed_loc, "location").is_ok());

            ui.horizontal(|ui| {
                let submit_btn = ui
                    .add_enabled_ui(can_submit, |ui| {
                        widgets::button(
                            ui,
                            "Add manual printer",
                            Some(Icon::Printer),
                            Kind::Normal,
                            Size::Normal,
                        )
                    })
                    .inner;
                if submit_btn.clicked() && can_submit {
                    *action = PrintersPageAction::AddPrinter {
                        name: trimmed_name.to_owned(),
                        uri: trimmed_uri.to_owned(),
                        description: (!trimmed_desc.is_empty()).then(|| trimmed_desc.to_owned()),
                        location: (!trimmed_loc.is_empty()).then(|| trimmed_loc.to_owned()),
                    };
                }
            });
        });
    });
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::printers::{CupsStackStatus, DiscoveryTransport, ServiceState};
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT as _, Queryable as _};

    fn ready_report() -> PrintersReport {
        PrintersReport {
            stack: CupsStackStatus {
                cups_installed: true,
                avahi_installed: true,
                cups_browsed_installed: true,
                ipp_usb_installed: true,
                cups_service: ServiceState::Active,
                avahi_service: ServiceState::Active,
                cups_browsed_service: ServiceState::Active,
            },
            configured: vec![
                ConfiguredPrinter {
                    name: "Office_Laser".to_owned(),
                    state: PrinterState::Idle,
                    state_detail: "is idle. enabled since Fri".to_owned(),
                    device_uri: "ipps://192.168.1.50:443/ipp/print".to_owned(),
                    accepting_jobs: true,
                    is_default: true,
                    active_jobs: 0,
                },
                ConfiguredPrinter {
                    name: "Studio_Ink".to_owned(),
                    state: PrinterState::Paused,
                    state_detail: "disabled since Fri".to_owned(),
                    device_uri: "usb://Canon/PIXMA?serial=ABC123".to_owned(),
                    accepting_jobs: true,
                    is_default: false,
                    active_jobs: 2,
                },
            ],
            jobs: Vec::new(),
            discovered: vec![DiscoveredPrinter {
                suggested_name: "Brother_HL_L2350DW".to_owned(),
                display_name: "Brother HL-L2350DW".to_owned(),
                device_uri: "ipp://192.168.1.77:631/ipp/print".to_owned(),
                transport: DiscoveryTransport::Ipp,
                driverless: true,
                model_hint: Some("Brother HL-L2350DW series".to_owned()),
                already_configured: false,
            }],
            discovery_notes: Vec::new(),
        }
    }

    fn assert_all_controls_named<S>(h: &Harness<'_, S>) {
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
    fn missing_cups_stack_shows_one_click_setup_button() {
        let report = PrintersReport {
            stack: CupsStackStatus::default(),
            ..PrintersReport::default()
        };
        let mut h = Harness::builder()
            .with_size([960.0, 760.0])
            .build_ui_state(
                move |ui, (state, last): &mut (PrintersPageState, PrintersPageAction)| {
                    let act = show_printers_view(ui, &report, state);
                    if act != PrintersPageAction::None {
                        *last = act;
                    }
                },
                (PrintersPageState::default(), PrintersPageAction::None),
            );
        h.run();
        assert_all_controls_named(&h);

        h.get_by_role_and_label(Role::Button, "Set up printing (CUPS + driverless)")
            .click();
        h.run();
        assert_eq!(h.state().1, PrintersPageAction::SetupCupsStack);
    }

    #[test]
    fn ready_view_renders_configured_and_discovered_printers_and_dispatches_actions() {
        let report = ready_report();
        let mut h = Harness::builder()
            .with_size([1000.0, 960.0])
            .build_ui_state(
                move |ui, (state, last): &mut (PrintersPageState, PrintersPageAction)| {
                    let act = show_printers_view(ui, &report, state);
                    if act != PrintersPageAction::None {
                        *last = act;
                    }
                },
                (PrintersPageState::default(), PrintersPageAction::None),
            );
        h.run();
        assert_all_controls_named(&h);

        // Healthy stack hides Setup button and shows quiet Scan button.
        assert!(
            h.query_by_role_and_label(Role::Button, "Set up printing (CUPS + driverless)")
                .is_none()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Scan printers")
                .is_some()
        );

        // Configured printer actions work (Studio_Ink is paused with 2 active jobs and non-default).
        h.get_by_role_and_label(Role::Button, "Set default").click();
        h.run();
        assert_eq!(
            h.state().1,
            PrintersPageAction::ManagePrinter {
                name: "Studio_Ink".to_owned(),
                action: PrinterManageAction::SetDefault,
            }
        );

        h.get_by_role_and_label(Role::Button, "Resume").click();
        h.run();
        assert_eq!(
            h.state().1,
            PrintersPageAction::ManagePrinter {
                name: "Studio_Ink".to_owned(),
                action: PrinterManageAction::Enable,
            }
        );

        h.get_by_role_and_label(Role::Button, "Cancel jobs").click();
        h.run();
        assert_eq!(
            h.state().1,
            PrintersPageAction::ManagePrinter {
                name: "Studio_Ink".to_owned(),
                action: PrinterManageAction::CancelJobs,
            }
        );

        // 1-click Add printer on discovered network printer.
        h.get_by_role_and_label(Role::Button, "Add printer").click();
        h.run();
        assert_eq!(
            h.state().1,
            PrintersPageAction::AddPrinter {
                name: "Brother_HL_L2350DW".to_owned(),
                uri: "ipp://192.168.1.77:631/ipp/print".to_owned(),
                description: Some("Brother HL-L2350DW series".to_owned()),
                location: None,
            }
        );
    }

    #[test]
    fn manual_add_form_validates_live_and_submits_valid_printer() {
        let report = ready_report();
        let initial_state = PrintersPageState {
            manual_open: true,
            manual_name: "Lab_Printer".to_owned(),
            manual_uri: "http://bad.scheme/ipp".to_owned(),
            manual_description: "Lab".to_owned(),
            manual_location: "Room 2".to_owned(),
            scanning: false,
        };
        let mut h = Harness::builder()
            .with_size([1000.0, 1100.0])
            .build_ui_state(
                move |ui, (state, last): &mut (PrintersPageState, PrintersPageAction)| {
                    let act = show_printers_view(ui, &report, state);
                    if act != PrintersPageAction::None {
                        *last = act;
                    }
                },
                (initial_state, PrintersPageAction::None),
            );
        h.run();
        assert_all_controls_named(&h);

        // Invalid URI keeps Add manual printer disabled and shows validation text.
        h.get_by_role_and_label(Role::Button, "Add manual printer")
            .click();
        h.run();
        assert_eq!(h.state().1, PrintersPageAction::None);

        // Fix URI to valid IPP address -> submits cleanly.
        h.state_mut().0.manual_uri = "ipp://192.168.1.50/ipp/print".to_owned();
        h.run();
        h.get_by_role_and_label(Role::Button, "Add manual printer")
            .click();
        h.run();
        assert_eq!(
            h.state().1,
            PrintersPageAction::AddPrinter {
                name: "Lab_Printer".to_owned(),
                uri: "ipp://192.168.1.50/ipp/print".to_owned(),
                description: Some("Lab".to_owned()),
                location: Some("Room 2".to_owned()),
            }
        );
    }
}
