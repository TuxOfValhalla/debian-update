//! Printers & Scanners page (Debian 13/Sid -- CUPS + Avahi / IPP Everywhere, Maintenance, SANE).
//!
//! Norse Calm Glass 3-tab layout:
//! - **Printers & status**: CUPS / Avahi / cups-browsed / ipp-usb readiness, configured queues
//!   with IPP/SNMP ink levels (or honest visual-tank status for sensorless EcoTanks), total
//!   lifetime pages, last printed / last maintained timestamps, web panel link, discovered
//!   network & USB printers, and manual add form.
//! - **Maintenance**: capability-aware hardware maintenance (Epson ESC/P2 over TCP:9100 with
//!   verified `NC + 0x0C` nozzle check & `CH` head cleaning with live SNMP status, HPLIP, or
//!   CUPS `#CUPS-COMMAND`), universal per-channel `DeviceCMYK` A4 ink purge page (`C/M/Y/K` +
//!   1-3 copies), and recent local maintenance log.
//! - **Scan**: driverless SANE / `sane-airscan` setup & discovery, color mode (Color / Grayscale /
//!   Black & White), DPI & source selection, live document preview with lossless 90/180 rotation,
//!   multi-page stack, and export to PDF, JPEG, or PNG.
//!
//! Strictly pure UI: zero hardcoded colors (all tokens from `theme::Tokens`), pure ASCII glyphs,
//! zero idle wakeups, and zero subprocesses (returns [`PrintersPageAction`] intents).

use std::path::PathBuf;

use debian_update_core::printer_maint::{
    self, HeadCleanChannel, MaintenanceBackendKind, MaintenanceCapabilities, PrinterTelemetry,
    PurgeChannels,
};
use debian_update_core::printers::{
    self, ConfiguredPrinter, DiscoveredPrinter, PrinterManageAction, PrinterState, PrintersReport,
};
use debian_update_core::scanner::{
    self, DiscoveredScanner, ScanColorMode, ScanFormat, ScanImage, ScanSource, ScannerCapabilities,
};
use eframe::egui::{
    self, Align, ColorImage, CornerRadius, Frame, Layout, Margin, Role, Stroke, TextureHandle,
    TextureOptions, Ui, Vec2, WidgetInfo,
};

use crate::actions::PrinterMaintenanceKind;
use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::{self, Tokens, paint, radius, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// Active sub-tab inside the Printers & Scanners page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrintersSubTab {
    #[default]
    Status,
    Maintenance,
    Scan,
}

/// Mutable UI state owned by the caller across frames for [`show_printers_view`].
pub struct PrintersPageState {
    /// Active sub-tab (`Printers & status`, `Maintenance`, or `Scan`).
    pub active_tab: PrintersSubTab,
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
    /// True once live IPP/SNMP telemetry has been requested at least once this session.
    pub telemetry_loaded: bool,
    /// True while background IPP/SNMP telemetry refresh is running.
    pub telemetry_loading: bool,

    // -- Maintenance tab state --
    /// Selected CUPS queue name in the Maintenance tab.
    pub maint_selected_printer: Option<String>,
    /// Selected Epson head cleaning channel (`All`, `Black only`, `Color only`).
    pub maint_clean_channel: HeadCleanChannel,
    /// Selected CMYK channels for the per-channel ink purge page.
    pub purge_channels: PurgeChannels,
    /// Number of purge pages (`1..=3`).
    pub purge_copies: u8,
    /// True while a maintenance operation is running on the background thread.
    pub maint_running: bool,
    /// Latest calm status message for maintenance progress/completion.
    pub maint_status_text: Option<String>,
    /// Latest progress percentage (`0..=100`) while a maintenance operation runs.
    pub maint_progress_pct: u8,
    /// True when `maint_status_text` represents an error.
    pub maint_status_error: bool,

    // -- Scan tab state --
    /// True while `scanimage -L` discovery is running.
    pub scanner_discovering: bool,
    /// Discovered SANE scanners and their probed capabilities.
    pub scanners: Vec<(DiscoveredScanner, ScannerCapabilities)>,
    /// Index of the active scanner inside `scanners`.
    pub selected_scanner_idx: usize,
    /// Error note from the last scanner discovery/scan/save attempt, if any.
    pub scan_error: Option<String>,
    /// Status note from the last scan/save operation, if any.
    pub scan_status: Option<String>,
    /// Selected scan color mode (`Color`, `Grayscale`, `Black & White`).
    pub scan_mode: ScanColorMode,
    /// Selected resolution in DPI.
    pub scan_dpi: u32,
    /// Selected scan source (`Flatbed`, `ADF`, `ADF Duplex`).
    pub scan_source: ScanSource,
    /// Selected export file format (`PDF`, `JPEG`, `PNG`).
    pub scan_format: ScanFormat,
    /// User-editable destination file path for saving scanned pages.
    pub scan_output_path: String,
    /// True while `scanimage` is actively capturing a page.
    pub scan_in_progress: bool,
    /// True while encoding/saving scanned pages to disk.
    pub scan_saving: bool,
    /// Lossless RGBA8 scanned pages held in memory for preview, rotation, and export.
    pub scanned_pages: Vec<ScanImage>,
    /// Active preview page index inside `scanned_pages`.
    pub active_page_idx: usize,
    /// Monotonic revision bumped whenever the active preview image changes (triggers texture rebuild).
    pub preview_revision: u64,
    /// Cached GPU texture for the currently previewed page (rebuilt only on `preview_revision` change).
    pub preview_texture: Option<(u64, TextureHandle)>,
}

impl Default for PrintersPageState {
    fn default() -> Self {
        let default_path =
            scanner::default_scan_output_path(ScanFormat::Pdf, printer_maint::now_epoch_secs());
        Self {
            active_tab: PrintersSubTab::Status,
            manual_open: false,
            manual_name: String::new(),
            manual_uri: String::new(),
            manual_description: String::new(),
            manual_location: String::new(),
            scanning: false,
            telemetry_loaded: false,
            telemetry_loading: false,
            maint_selected_printer: None,
            maint_clean_channel: HeadCleanChannel::All,
            purge_channels: PurgeChannels::default(),
            purge_copies: 1,
            maint_running: false,
            maint_status_text: None,
            maint_progress_pct: 0,
            maint_status_error: false,
            scanner_discovering: false,
            scanners: Vec::new(),
            selected_scanner_idx: 0,
            scan_error: None,
            scan_status: None,
            scan_mode: ScanColorMode::Color,
            scan_dpi: 300,
            scan_source: ScanSource::Flatbed,
            scan_format: ScanFormat::Pdf,
            scan_output_path: default_path.to_string_lossy().into_owned(),
            scan_in_progress: false,
            scan_saving: false,
            scanned_pages: Vec::new(),
            active_page_idx: 0,
            preview_revision: 0,
            preview_texture: None,
        }
    }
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

    /// Appends a newly scanned page and selects it for preview.
    pub fn push_scanned_page(&mut self, img: ScanImage) {
        self.scanned_pages.push(img);
        self.active_page_idx = self.scanned_pages.len().saturating_sub(1);
        self.bump_preview();
    }

    /// Invalidates the cached GPU texture so the next frame uploads the updated page image.
    pub fn bump_preview(&mut self) {
        self.preview_revision = self.preview_revision.wrapping_add(1);
        self.preview_texture = None;
    }

    /// Updates the extension of `scan_output_path` when the user switches PDF / JPEG / PNG.
    pub fn sync_output_extension(&mut self) {
        let p = PathBuf::from(self.scan_output_path.trim());
        let updated = if p.as_os_str().is_empty() {
            scanner::default_scan_output_path(self.scan_format, printer_maint::now_epoch_secs())
        } else {
            p.with_extension(self.scan_format.extension())
        };
        self.scan_output_path = updated.to_string_lossy().into_owned();
    }
}

/// Pure intent returned by [`show_printers_view`] for `app.rs` to dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrintersPageAction {
    /// No user action triggered this frame.
    None,
    /// Refresh read-only CUPS stack, configured printer status, and live telemetry.
    Refresh,
    /// Run a fresh network + USB printer discovery scan (`lpinfo -v` + `avahi-browse` + telemetry).
    Scan,
    /// Install missing CUPS/Avahi/driverless packages and enable printing services.
    SetupCupsStack,
    /// Install missing Debian SANE + driverless AirScan packages (`sane-utils`, `sane-airscan`).
    SetupScannerStack,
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
    /// Open a validated local-network printer Embedded Web Server URL.
    OpenWebPanel(String),
    /// Run a printer maintenance operation (Epson ESC/P2, DeviceCMYK purge, CUPS, or HPLIP).
    RunMaintenance {
        printer_name: String,
        printer_key: String,
        lan_ipv4: Option<String>,
        kind: PrinterMaintenanceKind,
    },
    /// Discover SANE/AirScan scanners (`scanimage -L` + `-A`).
    DiscoverScanners,
    /// Capture one page from the selected SANE scanner.
    ScanDocumentPage {
        device_id: String,
        caps: ScannerCapabilities,
        mode: ScanColorMode,
        dpi: u32,
        source: ScanSource,
    },
    /// Export the scanned page stack to PDF, JPEG, or PNG.
    SaveScannedDocument {
        format: ScanFormat,
        dest_path: PathBuf,
    },
}

/// Renders the Norse Calm Glass Printers & Scanners view.
pub fn show_printers_view(
    ui: &mut Ui,
    report: &PrintersReport,
    state: &mut PrintersPageState,
) -> PrintersPageAction {
    let t = theme::tokens_of(ui);
    let mut action = PrintersPageAction::None;

    render_status_card(ui, report, state, &t, &mut action);

    match state.active_tab {
        PrintersSubTab::Status => {
            render_configured_section(ui, report, state, &t, &mut action);
            render_discovered_section(ui, report, state, &t, &mut action);
            render_manual_add_section(ui, state, &t, &mut action);
        }
        PrintersSubTab::Maintenance => {
            render_maintenance_tab(ui, report, state, &t, &mut action);
        }
        PrintersSubTab::Scan => {
            render_scan_tab(ui, report, state, &t, &mut action);
        }
    }

    action
}

fn render_status_card(
    ui: &mut Ui,
    report: &PrintersReport,
    state: &mut PrintersPageState,
    t: &Tokens,
    action: &mut PrintersPageAction,
) {
    let stack = &report.stack;
    let needs_setup = stack.needs_setup();

    widgets::card(ui, widgets::pad(), radius::XL, |ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::MD;

            ui.horizontal_wrapped(|ui| {
                let tile_tone = if needs_setup {
                    Tone::Warn
                } else {
                    Tone::Neutral
                };
                widgets::tile(ui, Icon::Printer, tile_tone, true, size::TILE);
                ui.add_space(space::SM);
                let i18n = crate::i18n_of(ui);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, i18n.get(debian_update_i18n::Key::GUI_PRN_TITLE), Txt::Title, t.text);
                    let subtitle = if needs_setup {
                        let missing = stack.missing_packages();
                        if !missing.is_empty() {
                            let pkgs = missing.join(", ");
                            i18n.fmt(
                                debian_update_i18n::Key::GUI_PRN_SUB_SETUP_PKGS,
                                &[("packages", &pkgs)],
                            )
                        } else {
                            i18n.get(debian_update_i18n::Key::GUI_PRN_SUB_SETUP_SVC).to_owned()
                        }
                    } else if state.telemetry_loading {
                        i18n.get(debian_update_i18n::Key::GUI_PRN_SUB_LOADING).to_owned()
                    } else {
                        i18n.get(debian_update_i18n::Key::GUI_PRN_SUB_READY).to_owned()
                    };
                    widgets::label(ui, subtitle, Txt::Small, t.text_muted);
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;

                    let refresh_resp = widgets::button(
                        ui,
                        i18n.get(debian_update_i18n::Key::GUI_COMMON_REFRESH),
                        Some(Icon::Restart),
                        Kind::Ghost,
                        Size::Small,
                    );
                    help_card::attach(
                        &refresh_resp,
                        &HelpCardSpec {
                            title: "Refresh printer status".to_owned(),
                            plain_summary:
                                "Re-reads CUPS queues, active jobs, IPP/SNMP ink telemetry, page counts, and local maintenance history."
                                    .to_owned(),
                            badges: vec![i18n.get(debian_update_i18n::Key::GUI_COMMON_READ_ONLY).to_owned()],
                            tech_detail: None,
                            related_command: Some("lpstat -p -d -v -a".to_owned()),
                        },
                    );
                    if refresh_resp.clicked() {
                        *action = PrintersPageAction::Refresh;
                    }

                    if !needs_setup {
                        let scan_label = if state.scanning {
                            i18n.get(debian_update_i18n::Key::GUI_PRN_SCANNING_BTN)
                        } else {
                            i18n.get(debian_update_i18n::Key::GUI_PRN_SCAN_BTN)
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

            // Clean 3-tab segmented switch
            ui.horizontal(|ui| {
                let i18n = crate::i18n_of(ui);
                let prev_tab = state.active_tab;
                paint::segmented(
                    ui,
                    &mut state.active_tab,
                    "Printers view",
                    &[
                        (
                            PrintersSubTab::Status,
                            i18n.get(debian_update_i18n::Key::GUI_PRN_TAB_STATUS),
                        ),
                        (
                            PrintersSubTab::Maintenance,
                            i18n.get(debian_update_i18n::Key::GUI_PRN_TAB_MAINT),
                        ),
                        (
                            PrintersSubTab::Scan,
                            i18n.get(debian_update_i18n::Key::GUI_PRN_TAB_SCAN),
                        ),
                    ],
                );
                if state.active_tab != prev_tab {
                    ui.ctx().request_repaint();
                }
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

// ------------------------------------------------------------------ Tab 1: Printers & status

fn render_configured_section(
    ui: &mut Ui,
    report: &PrintersReport,
    state: &mut PrintersPageState,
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
        let tel = report.telemetry.get(&printer.name);
        render_configured_printer_card(ui, printer, tel, state, t, action);
    }
}

fn render_configured_printer_card(
    ui: &mut Ui,
    printer: &ConfiguredPrinter,
    telemetry: Option<&PrinterTelemetry>,
    state: &mut PrintersPageState,
    t: &Tokens,
    action: &mut PrintersPageAction,
) {
    ui.push_id(("configured-printer", &printer.name), |ui| {
        widgets::card(ui, widgets::pad(), radius::XL, |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::SM;

                // Header row: icon, printer name, status badges, model/pages, device URI
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    let tile_tone = match printer.state {
                        PrinterState::Paused => Tone::Warn,
                        _ => Tone::Neutral,
                    };
                    widgets::tile(ui, Icon::Printer, tile_tone, true, size::TILE);

                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        let i18n = crate::i18n_of(ui);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::SM;
                            widgets::label_line(ui, &printer.name, Txt::Title, t.text);
                            if printer.is_default {
                                widgets::badge(
                                    ui,
                                    i18n.get(debian_update_i18n::Key::GUI_PRN_BADGE_DEFAULT),
                                    Tone::Ok,
                                    None,
                                );
                            }
                            let state_tone = match printer.state {
                                PrinterState::Idle => Tone::Neutral,
                                PrinterState::Printing => Tone::Info,
                                PrinterState::Paused => Tone::Warn,
                                PrinterState::Unknown => Tone::Neutral,
                            };
                            widgets::badge(ui, printer.state.label(), state_tone, None);
                            if let Some(tel) = telemetry
                                && let Some(live) = tel.live_status
                                && live.is_cleaning()
                            {
                                widgets::badge(
                                    ui,
                                    i18n.get(debian_update_i18n::Key::GUI_PRN_BADGE_CLEANING),
                                    Tone::Info,
                                    None,
                                );
                            }
                            if printer.active_jobs > 0 {
                                let job_label = if printer.active_jobs == 1 {
                                    i18n.get(debian_update_i18n::Key::GUI_PRN_ACTIVE_JOB_ONE)
                                        .to_owned()
                                } else {
                                    i18n.fmt(
                                        debian_update_i18n::Key::GUI_PRN_ACTIVE_JOB_MANY,
                                        &[("count", &printer.active_jobs)],
                                    )
                                };
                                widgets::badge(ui, &job_label, Tone::Info, None);
                            }
                            if !printer.accepting_jobs {
                                widgets::badge(
                                    ui,
                                    i18n.get(debian_update_i18n::Key::GUI_PRN_BADGE_NOT_ACCEPTING),
                                    Tone::Warn,
                                    None,
                                );
                            }
                        });

                        let mut meta_parts = Vec::new();
                        if let Some(tel) = telemetry {
                            if let Some(model) = &tel.make_and_model {
                                meta_parts.push(model.clone());
                            }
                            if let Some(pages) = tel.total_pages {
                                meta_parts.push(i18n.fmt(
                                    debian_update_i18n::Key::GUI_PRN_PAGES_TOTAL,
                                    &[("pages", &pages)],
                                ));
                            }
                        }
                        if !meta_parts.is_empty() {
                            widgets::label(ui, meta_parts.join(" - "), Txt::Small, t.text_muted);
                        }
                        if !printer.device_uri.is_empty() {
                            widgets::label(ui, &printer.device_uri, Txt::Mono, t.text_muted);
                        }
                    });
                });

                // Calm telemetry block (supplies + last printed + last maintained)
                if let Some(tel) = telemetry {
                    render_telemetry_summary(ui, tel, t);
                }

                // Clean action row
                let i18n = crate::i18n_of(ui);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    ui.spacing_mut().item_spacing.y = space::XS;

                    if !printer.is_default {
                        let def_btn = widgets::button(
                            ui,
                            i18n.get(debian_update_i18n::Key::GUI_PRN_BTN_SET_DEFAULT),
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
                        i18n.get(debian_update_i18n::Key::GUI_PRN_BTN_TEST_PAGE),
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

                    let maint_btn = widgets::button(
                        ui,
                        i18n.get(debian_update_i18n::Key::GUI_PRN_TAB_MAINT),
                        None,
                        Kind::Normal,
                        Size::Small,
                    );
                    if maint_btn.clicked() {
                        state.maint_selected_printer = Some(printer.name.clone());
                        state.active_tab = PrintersSubTab::Maintenance;
                        ui.ctx().request_repaint();
                    }

                    if let Some(url) = telemetry.and_then(|tel| tel.ews_url.as_ref()) {
                        let web_btn = widgets::button(
                            ui,
                            i18n.get(debian_update_i18n::Key::GUI_PRN_BTN_WEB_PANEL),
                            None,
                            Kind::Ghost,
                            Size::Small,
                        );
                        help_card::attach(
                            &web_btn,
                            &HelpCardSpec {
                                title: "Open printer web panel".to_owned(),
                                plain_summary:
                                    "Opens the printer's local Embedded Web Server (EWS) in your default browser."
                                        .to_owned(),
                                badges: vec!["Local LAN".to_owned()],
                                tech_detail: Some(url.clone()),
                                related_command: None,
                            },
                        );
                        if web_btn.clicked() {
                            *action = PrintersPageAction::OpenWebPanel(url.clone());
                        }
                    }

                    let (toggle_label, toggle_action) = if printer.state == PrinterState::Paused {
                        (
                            i18n.get(debian_update_i18n::Key::GUI_PRN_BTN_RESUME),
                            PrinterManageAction::Enable,
                        )
                    } else {
                        (
                            i18n.get(debian_update_i18n::Key::GUI_PRN_BTN_PAUSE),
                            PrinterManageAction::Disable,
                        )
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
                            i18n.get(debian_update_i18n::Key::GUI_PRN_BTN_CANCEL_JOBS),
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

                    let remove_btn = widgets::button(
                        ui,
                        i18n.get(debian_update_i18n::Key::GUI_CURATED_REMOVE),
                        None,
                        Kind::Ghost,
                        Size::Small,
                    );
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

fn render_telemetry_summary(ui: &mut Ui, tel: &PrinterTelemetry, t: &Tokens) {
    let has_any =
        !tel.supplies.is_empty() || tel.last_printed.is_some() || tel.last_maintained.is_some();
    if !has_any {
        return;
    }

    Frame::new()
        .fill(t.well)
        .stroke(Stroke::new(t.line, t.border))
        .corner_radius(CornerRadius::same(t.r(radius::MD) as u8))
        .inner_margin(Margin::symmetric(space::MD as i8, space::SM as i8))
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;

                // Supplies section
                if !tel.supplies.is_empty() {
                    if tel.has_sensorless_tanks() {
                        let names: Vec<&str> =
                            tel.supplies.iter().map(|s| s.name.as_str()).collect();
                        widgets::label(
                            ui,
                            format!(
                                "Ink tanks: {} (visual tanks without level sensor -- check tanks directly)",
                                names.join(", ")
                            ),
                            Txt::Small,
                            t.text_muted,
                        );
                    } else {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::LG;
                            ui.spacing_mut().item_spacing.y = space::XS;
                            for supply in &tel.supplies {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = space::XS;
                                    let pct_text = match supply.level_pct {
                                        Some(pct) => format!("{}: {pct}%", supply.name),
                                        None if supply.sensorless => {
                                            format!("{}: Visual tank", supply.name)
                                        }
                                        None => format!("{}: Unknown", supply.name),
                                    };
                                    let is_low = supply.level_pct.is_some_and(|p| p <= 15);
                                    let text_col = if is_low { t.warning } else { t.text_muted };
                                    widgets::label(ui, pct_text, Txt::Small, text_col);
                                    if let Some(pct) = supply.level_pct {
                                        let bar_col = if is_low { t.warning } else { t.accent };
                                        paint_slim_bar(ui, f32::from(pct) / 100.0, 120.0, bar_col, t);
                                    }
                                });
                            }
                        });
                    }
                }

                // Last printed / last maintained timestamps
                let mut activity_parts = Vec::new();
                if let Some(lp) = &tel.last_printed {
                    activity_parts.push(format!("Last printed: {lp}"));
                }
                if let Some(lm) = &tel.last_maintained {
                    let act_suffix = tel
                        .last_maintenance_action
                        .as_deref()
                        .map(|a| format!(" ({a})"))
                        .unwrap_or_default();
                    activity_parts.push(format!("Last maintained: {lm}{act_suffix}"));
                }
                if !activity_parts.is_empty() {
                    widgets::label(ui, activity_parts.join("   |   "), Txt::Small, t.text_muted);
                }

                // Quiet reminder if an inkjet has sat idle for >= 21 days
                if let Some(days) = tel.days_since_activity(printer_maint::now_epoch_secs())
                    && days >= 21
                {
                    widgets::label(
                        ui,
                        format!(
                            "Idle for {days} days -- inkjet nozzles benefit from an occasional nozzle check."
                        ),
                        Txt::Small,
                        t.warning,
                    );
                }
            });
        });
}

fn paint_slim_bar(ui: &mut Ui, frac: f32, width: f32, fill_color: egui::Color32, t: &Tokens) {
    let clamped = frac.clamp(0.0, 1.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 5.0), egui::Sense::hover());
    let p = ui.painter();
    let cr = CornerRadius::same(3);
    p.rect_filled(rect, cr, t.raised);
    if clamped > 0.0 {
        let mut fg = rect;
        fg.set_width((rect.width() * clamped).max(4.0));
        p.rect_filled(fg, cr, fill_color);
    }
}

// ------------------------------------------------------------------ Tab 2: Maintenance

fn render_maintenance_tab(
    ui: &mut Ui,
    report: &PrintersReport,
    state: &mut PrintersPageState,
    t: &Tokens,
    action: &mut PrintersPageAction,
) {
    if report.configured.is_empty() {
        widgets::card(ui, widgets::pad(), radius::XL, |ui| {
            widgets::label(
                ui,
                "No printers configured yet. Add a printer in the Printers & status tab first to access nozzle checks, head cleaning, and CMYK ink purge pages.",
                Txt::Body,
                t.text_muted,
            );
        });
        return;
    }

    // Resolve selected printer (default to system default or first configured printer)
    let active_name = state
        .maint_selected_printer
        .as_deref()
        .filter(|name| report.configured.iter().any(|p| p.name == *name))
        .map(str::to_owned)
        .unwrap_or_else(|| {
            report
                .configured
                .iter()
                .find(|p| p.is_default)
                .unwrap_or(&report.configured[0])
                .name
                .clone()
        });
    state.maint_selected_printer = Some(active_name.clone());

    let Some(printer) = report.configured.iter().find(|p| p.name == active_name) else {
        return;
    };
    let telemetry = report.telemetry.get(&printer.name);
    let caps = printer_maint::detect_capabilities(printer, telemetry, report.hplip_available);
    let printer_key = telemetry
        .map(|tel| printer_maint::stable_printer_key(printer, tel))
        .unwrap_or_else(|| format!("queue:{}", printer.name));
    let lan_ipv4 = telemetry.and_then(|tel| tel.lan_ipv4.clone());

    // Printer picker strip when multiple queues exist
    if report.configured.len() > 1 {
        widgets::card(ui, widgets::pad(), radius::XL, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::SM;
                widgets::label(
                    ui,
                    crate::tr(ui, debian_update_i18n::Key::GUI_PRN_MAINT_TARGET),
                    Txt::Label,
                    t.text_muted,
                );
                for p in &report.configured {
                    let selected = p.name == active_name;
                    let kind = if selected {
                        Kind::Primary
                    } else {
                        Kind::Normal
                    };
                    let btn = widgets::button(ui, &p.name, None, kind, Size::Small);
                    if btn.clicked() {
                        state.maint_selected_printer = Some(p.name.clone());
                        ui.ctx().request_repaint();
                    }
                }
            });
        });
    }

    // Card 1: Hardware maintenance (Epson ESC/P2, HPLIP, or CUPS Command)
    render_hardware_maintenance_card(
        ui,
        printer,
        &printer_key,
        lan_ipv4.as_deref(),
        &caps,
        state,
        t,
        action,
    );

    // Card 2: Per-channel DeviceCMYK Ink Purge on paper (universal for all printers)
    render_cmyk_purge_card(
        ui,
        printer,
        &printer_key,
        lan_ipv4.as_deref(),
        state,
        t,
        action,
    );

    // Card 3: Recent maintenance history log
    render_maintenance_log_card(ui, report, t);
}

#[allow(clippy::too_many_arguments)]
fn render_hardware_maintenance_card(
    ui: &mut Ui,
    printer: &ConfiguredPrinter,
    printer_key: &str,
    lan_ipv4: Option<&str>,
    caps: &MaintenanceCapabilities,
    state: &mut PrintersPageState,
    t: &Tokens,
    action: &mut PrintersPageAction,
) {
    let i18n = crate::i18n_of(ui);
    widgets::card(ui, widgets::pad(), radius::XL, |ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::MD;

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::SM;
                widgets::label(
                    ui,
                    i18n.fmt(
                        debian_update_i18n::Key::GUI_PRN_MAINT_HW_TITLE,
                        &[("name", &printer.name)],
                    ),
                    Txt::Title,
                    t.text,
                );
                widgets::badge(ui, caps.backend.badge_label(), Tone::Neutral, None);
            });

            for note in &caps.notes {
                widgets::label(ui, note, Txt::Small, t.text_muted);
            }

            if caps.backend == MaintenanceBackendKind::EpsonEscpRemote {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    widgets::label(
                        ui,
                        i18n.get(debian_update_i18n::Key::GUI_PRN_MAINT_HEAD_TARGET),
                        Txt::Small,
                        t.text_muted,
                    );
                    paint::segmented(
                        ui,
                        &mut state.maint_clean_channel,
                        "Head cleaning target",
                        &[
                            (
                                HeadCleanChannel::All,
                                i18n.get(debian_update_i18n::Key::GUI_PRN_MAINT_ALL_NOZZLES),
                            ),
                            (
                                HeadCleanChannel::BlackOnly,
                                i18n.get(debian_update_i18n::Key::GUI_PRN_MAINT_BLACK_ONLY),
                            ),
                            (
                                HeadCleanChannel::ColorOnly,
                                i18n.get(debian_update_i18n::Key::GUI_PRN_MAINT_COLOR_ONLY),
                            ),
                        ],
                    );
                });
            }

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::SM;
                ui.spacing_mut().item_spacing.y = space::XS;

                if caps.can_nozzle_check {
                    let nc_btn = ui
                        .add_enabled_ui(!state.maint_running, |ui| {
                            widgets::button(
                                ui,
                                i18n.get(debian_update_i18n::Key::GUI_PRN_MAINT_NOZZLE_BTN),
                                Some(Icon::File),
                                Kind::Normal,
                                Size::Normal,
                            )
                        })
                        .inner;
                    help_card::attach(
                        &nc_btn,
                        &HelpCardSpec {
                            title: "Run hardware nozzle check".to_owned(),
                            plain_summary:
                                "Prints the printer's built-in nozzle test grid (1 sheet of paper) so you can inspect each color channel for gaps."
                                    .to_owned(),
                            badges: vec![caps.backend.badge_label().to_owned(), "No root".to_owned()],
                            tech_detail: Some(
                                "For Epson EcoTank over Wi-Fi, sends ESC/P2 Remote Mode NC followed by Form Feed (0x0C) so the sheet ejects cleanly."
                                    .to_owned(),
                            ),
                            related_command: None,
                        },
                    );
                    if nc_btn.clicked() {
                        let kind = match caps.backend {
                            MaintenanceBackendKind::EpsonEscpRemote => {
                                PrinterMaintenanceKind::EpsonNozzleCheck
                            }
                            MaintenanceBackendKind::Hplip => PrinterMaintenanceKind::HplipTestPage,
                            _ => PrinterMaintenanceKind::CupsSelfTest,
                        };
                        *action = PrintersPageAction::RunMaintenance {
                            printer_name: printer.name.clone(),
                            printer_key: printer_key.to_owned(),
                            lan_ipv4: lan_ipv4.map(str::to_owned),
                            kind,
                        };
                    }
                }

                if caps.can_head_clean {
                    let clean_btn = ui
                        .add_enabled_ui(!state.maint_running, |ui| {
                            widgets::button(
                                ui,
                                i18n.get(debian_update_i18n::Key::GUI_PRN_MAINT_CLEAN_BTN),
                                Some(Icon::Restart),
                                Kind::Normal,
                                Size::Normal,
                            )
                        })
                        .inner;
                    help_card::attach(
                        &clean_btn,
                        &HelpCardSpec {
                            title: "Run printhead cleaning".to_owned(),
                            plain_summary:
                                "Runs the printer's internal printhead cleaning cycle (no paper is fed; typically takes 2-3 minutes)."
                                    .to_owned(),
                            badges: vec![caps.backend.badge_label().to_owned(), "No root".to_owned()],
                            tech_detail: Some(
                                "On Epson Wi-Fi printers, monitors live SNMP @BDC ST2 status (0x07 Cleaning -> 0x04 Idle)."
                                    .to_owned(),
                            ),
                            related_command: None,
                        },
                    );
                    if clean_btn.clicked() {
                        let kind = match caps.backend {
                            MaintenanceBackendKind::EpsonEscpRemote => {
                                PrinterMaintenanceKind::EpsonHeadClean(state.maint_clean_channel)
                            }
                            MaintenanceBackendKind::Hplip => PrinterMaintenanceKind::HplipClean,
                            _ => PrinterMaintenanceKind::CupsClean,
                        };
                        *action = PrintersPageAction::RunMaintenance {
                            printer_name: printer.name.clone(),
                            printer_key: printer_key.to_owned(),
                            lan_ipv4: lan_ipv4.map(str::to_owned),
                            kind,
                        };
                    }
                }

                if caps.can_align {
                    let align_btn = ui
                        .add_enabled_ui(!state.maint_running, |ui| {
                            widgets::button(
                                ui,
                                i18n.get(debian_update_i18n::Key::GUI_PRN_MAINT_ALIGN_BTN),
                                None,
                                Kind::Normal,
                                Size::Normal,
                            )
                        })
                        .inner;
                    if align_btn.clicked() {
                        *action = PrintersPageAction::RunMaintenance {
                            printer_name: printer.name.clone(),
                            printer_key: printer_key.to_owned(),
                            lan_ipv4: lan_ipv4.map(str::to_owned),
                            kind: PrinterMaintenanceKind::HplipAlign,
                        };
                    }
                }

                if let Some(url) = &caps.ews_url {
                    let ews_btn = widgets::button(
                        ui,
                        i18n.get(debian_update_i18n::Key::GUI_PRN_BTN_OPEN_WEB_PANEL),
                        None,
                        Kind::Ghost,
                        Size::Normal,
                    );
                    if ews_btn.clicked() {
                        *action = PrintersPageAction::OpenWebPanel(url.clone());
                    }
                }
            });

            if let Some(status) = &state.maint_status_text {
                Frame::new()
                    .fill(t.well)
                    .stroke(Stroke::new(t.line, t.border))
                    .corner_radius(CornerRadius::same(t.r(radius::MD) as u8))
                    .inner_margin(Margin::symmetric(space::MD as i8, space::SM as i8))
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = space::XS;
                            let col = if state.maint_status_error {
                                t.danger
                            } else {
                                t.text
                            };
                            widgets::label(ui, status, Txt::Small, col);
                            if state.maint_running || state.maint_progress_pct > 0 {
                                let bar_col = if state.maint_status_error {
                                    t.danger
                                } else {
                                    t.accent
                                };
                                paint_slim_bar(
                                    ui,
                                    f32::from(state.maint_progress_pct) / 100.0,
                                    ui.available_width().min(360.0),
                                    bar_col,
                                    t,
                                );
                            }
                        });
                    });
            }
        });
    });
}

fn render_cmyk_purge_card(
    ui: &mut Ui,
    printer: &ConfiguredPrinter,
    printer_key: &str,
    lan_ipv4: Option<&str>,
    state: &mut PrintersPageState,
    t: &Tokens,
    action: &mut PrintersPageAction,
) {
    let i18n = crate::i18n_of(ui);
    widgets::card(ui, widgets::pad(), radius::XL, |ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::MD;

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::SM;
                widgets::label(
                    ui,
                    i18n.get(debian_update_i18n::Key::GUI_PRN_PURGE_TITLE),
                    Txt::Title,
                    t.text,
                );
                widgets::badge(
                    ui,
                    i18n.get(debian_update_i18n::Key::GUI_PRN_PURGE_BADGE),
                    Tone::Neutral,
                    None,
                );
            });

            widgets::label(
                ui,
                i18n.get(debian_update_i18n::Key::GUI_PRN_PURGE_DESC),
                Txt::Small,
                t.text_muted,
            );

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::LG;
                ui.spacing_mut().item_spacing.y = space::XS;
                ui.checkbox(
                    &mut state.purge_channels.cyan,
                    i18n.get(debian_update_i18n::Key::GUI_PRN_CH_CYAN),
                );
                ui.checkbox(
                    &mut state.purge_channels.magenta,
                    i18n.get(debian_update_i18n::Key::GUI_PRN_CH_MAGENTA),
                );
                ui.checkbox(
                    &mut state.purge_channels.yellow,
                    i18n.get(debian_update_i18n::Key::GUI_PRN_CH_YELLOW),
                );
                ui.checkbox(
                    &mut state.purge_channels.black,
                    i18n.get(debian_update_i18n::Key::GUI_PRN_CH_BLACK),
                );
            });

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::label(
                    ui,
                    i18n.get(debian_update_i18n::Key::GUI_PRN_PURGE_COPIES),
                    Txt::Small,
                    t.text_muted,
                );
                paint::segmented(
                    ui,
                    &mut state.purge_copies,
                    "Purge page copies",
                    &[(1u8, "1"), (2u8, "2"), (3u8, "3")],
                );

                let can_print = state.purge_channels.any_selected() && !state.maint_running;
                let purge_btn = ui
                    .add_enabled_ui(can_print, |ui| {
                        widgets::button(
                            ui,
                            i18n.get(debian_update_i18n::Key::GUI_PRN_PURGE_BTN),
                            Some(Icon::Printer),
                            Kind::Primary,
                            Size::Normal,
                        )
                    })
                    .inner;
                help_card::attach(
                    &purge_btn,
                    &HelpCardSpec {
                        title: "Print DeviceCMYK ink purge page".to_owned(),
                        plain_summary: format!(
                            "Generates a pure DeviceCMYK A4 PDF for channel(s) {} ({} sheet(s)) and prints at high quality via CUPS.",
                            state.purge_channels.short_label(),
                            state.purge_copies
                        ),
                        badges: vec!["DeviceCMYK".to_owned(), "Spares waste pad".to_owned()],
                        tech_detail: Some(
                            "Single-channel purges use 100% of the A4 sheet for that channel and 0% ink from unselected channels."
                                .to_owned(),
                        ),
                        related_command: None,
                    },
                );
                if purge_btn.clicked() && can_print {
                    *action = PrintersPageAction::RunMaintenance {
                        printer_name: printer.name.clone(),
                        printer_key: printer_key.to_owned(),
                        lan_ipv4: lan_ipv4.map(str::to_owned),
                        kind: PrinterMaintenanceKind::CmykPurge {
                            channels: state.purge_channels,
                            copies: state.purge_copies,
                        },
                    };
                }
            });

            if !state.purge_channels.any_selected() {
                widgets::label(
                    ui,
                    i18n.get(debian_update_i18n::Key::GUI_PRN_PURGE_NEED_CH),
                    Txt::Small,
                    t.warning,
                );
            }
        });
    });
}

fn render_maintenance_log_card(ui: &mut Ui, report: &PrintersReport, t: &Tokens) {
    let i18n = crate::i18n_of(ui);
    let log_cap = i18n.fmt(
        debian_update_i18n::Key::GUI_PRN_LOG_CAP,
        &[("count", &report.maintenance_log.len())],
    );
    widgets::section_cap(ui, &log_cap, false);
    widgets::card(ui, widgets::pad(), radius::XL, |ui| {
        if report.maintenance_log.is_empty() {
            widgets::label(
                ui,
                i18n.get(debian_update_i18n::Key::GUI_PRN_LOG_EMPTY),
                Txt::Small,
                t.text_muted,
            );
            return;
        }
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            for entry in report.maintenance_log.iter().rev().take(8) {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    let tone = if entry.ok { Tone::Neutral } else { Tone::Warn };
                    widgets::badge(ui, &entry.action, tone, None);
                    widgets::label(
                        ui,
                        format!(
                            "{}  |  {}  |  {}",
                            entry.timestamp_label, entry.printer_name, entry.detail
                        ),
                        Txt::Small,
                        t.text_muted,
                    );
                });
            }
        });
    });
}

// ------------------------------------------------------------------ Tab 3: Scan

fn render_scan_tab(
    ui: &mut Ui,
    report: &PrintersReport,
    state: &mut PrintersPageState,
    t: &Tokens,
    action: &mut PrintersPageAction,
) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let sstack = &report.scanner_stack;
    let has_epson_1865 = report.telemetry.values().any(|tel| tel.port_1865_open);

    // Optional setup card when Debian SANE / AirScan packages are missing
    if sstack.needs_setup() {
        widgets::card(ui, widgets::pad(), radius::XL, |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::SM;
                let missing = sstack.missing_packages().join(", ");
                widgets::label(ui, i18n.get(Key::GUI_SCAN_SETUP_TITLE), Txt::Title, t.text);
                widgets::label(
                    ui,
                    i18n.fmt(Key::GUI_SCAN_SETUP_DESC, &[("packages", &missing)]),
                    Txt::Small,
                    t.text_muted,
                );
                let setup_btn = widgets::button(
                    ui,
                    i18n.get(Key::GUI_SCAN_SETUP_BTN),
                    Some(Icon::Search),
                    Kind::Primary,
                    Size::Normal,
                );
                if setup_btn.clicked() {
                    *action = PrintersPageAction::SetupScannerStack;
                }
            });
        });
    }

    // Scanner controls card
    widgets::card(ui, widgets::pad(), radius::XL, |ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::MD;

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::SM;
                widgets::label(ui, i18n.get(Key::GUI_SCAN_CARD_TITLE), Txt::Title, t.text);
                let find_label = if state.scanner_discovering {
                    i18n.get(Key::GUI_SCAN_SEARCHING_BTN)
                } else {
                    i18n.get(Key::GUI_SCAN_FIND_BTN)
                };
                let find_btn = ui
                    .add_enabled_ui(!state.scanner_discovering, |ui| {
                        widgets::button(
                            ui,
                            find_label,
                            Some(Icon::Search),
                            Kind::Normal,
                            Size::Small,
                        )
                    })
                    .inner;
                if find_btn.clicked() {
                    *action = PrintersPageAction::DiscoverScanners;
                }
            });

            if state.scanners.is_empty() {
                widgets::label(
                    ui,
                    i18n.get(Key::GUI_SCAN_EMPTY_HINT),
                    Txt::Small,
                    t.text_muted,
                );
                if has_epson_1865 && !sstack.epsonscan2_installed {
                    widgets::label(
                        ui,
                        i18n.get(Key::GUI_SCAN_EPSON_NOTE),
                        Txt::Small,
                        t.text_muted,
                    );
                }
            } else {
                if state.selected_scanner_idx >= state.scanners.len() {
                    state.selected_scanner_idx = 0;
                }
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    widgets::label(
                        ui,
                        i18n.get(Key::GUI_SCAN_PICKER_LABEL),
                        Txt::Small,
                        t.text_muted,
                    );
                    for (idx, (dev, _)) in state.scanners.iter().enumerate() {
                        let kind = if idx == state.selected_scanner_idx {
                            Kind::Primary
                        } else {
                            Kind::Normal
                        };
                        let btn = widgets::button(ui, &dev.label, None, kind, Size::Small);
                        if btn.clicked() {
                            state.selected_scanner_idx = idx;
                            ui.ctx().request_repaint();
                        }
                    }
                });
            }

            let active_caps = state
                .scanners
                .get(state.selected_scanner_idx)
                .map(|(_, c)| c.clone())
                .unwrap_or_default();

            // Color mode + DPI + source + export format
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::LG;
                ui.spacing_mut().item_spacing.y = space::SM;

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(
                        ui,
                        i18n.get(Key::GUI_SCAN_COLOR_MODE),
                        Txt::Small,
                        t.text_muted,
                    );
                    paint::segmented(
                        ui,
                        &mut state.scan_mode,
                        "Scan color mode",
                        &[
                            (ScanColorMode::Color, i18n.get(Key::GUI_SCAN_MODE_COLOR)),
                            (ScanColorMode::Gray, i18n.get(Key::GUI_SCAN_MODE_GRAY)),
                            (ScanColorMode::Lineart, i18n.get(Key::GUI_SCAN_MODE_BW)),
                        ],
                    );
                });

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(
                        ui,
                        i18n.get(Key::GUI_SCAN_QUALITY_DPI),
                        Txt::Small,
                        t.text_muted,
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::XS;
                        for &dpi in &active_caps.resolutions {
                            let label = format!("{dpi} DPI");
                            let kind = if state.scan_dpi == dpi {
                                Kind::Primary
                            } else {
                                Kind::Normal
                            };
                            let btn = widgets::button(ui, &label, None, kind, Size::Small);
                            if btn.clicked() {
                                state.scan_dpi = dpi;
                                ui.ctx().request_repaint();
                            }
                        }
                    });
                });

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, i18n.get(Key::GUI_SCAN_SOURCE), Txt::Small, t.text_muted);
                    paint::segmented(
                        ui,
                        &mut state.scan_source,
                        "Scan source",
                        &[
                            (ScanSource::Flatbed, i18n.get(Key::GUI_SCAN_SRC_FLATBED)),
                            (ScanSource::Adf, "ADF"),
                            (ScanSource::AdfDuplex, "ADF Duplex"),
                        ],
                    );
                });

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(
                        ui,
                        i18n.get(Key::GUI_SCAN_OUTPUT_FORMAT),
                        Txt::Small,
                        t.text_muted,
                    );
                    let prev_fmt = state.scan_format;
                    paint::segmented(
                        ui,
                        &mut state.scan_format,
                        "Output format",
                        &[
                            (ScanFormat::Pdf, "PDF"),
                            (ScanFormat::Jpeg, "JPEG"),
                            (ScanFormat::Png, "PNG"),
                        ],
                    );
                    if state.scan_format != prev_fmt {
                        state.sync_output_extension();
                        ui.ctx().request_repaint();
                    }
                });
            });

            // Save path + Scan / Save action row
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::SM;
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(ui, i18n.get(Key::GUI_SCAN_SAVE_TO), Txt::Small, t.text_muted);
                let path_resp = ui.add(
                    egui::TextEdit::singleline(&mut state.scan_output_path)
                        .hint_text("/home/user/Documents/Scan.pdf")
                        .desired_width(360.0),
                );
                path_resp.widget_info(|| {
                    WidgetInfo::labeled(Role::TextInput, true, "Scanned document output path")
                });

                let active_scanner = state.scanners.get(state.selected_scanner_idx).cloned();
                let can_scan = active_scanner.is_some() && !state.scan_in_progress;
                let scan_btn_label = if state.scan_in_progress {
                    i18n.get(Key::GUI_SCAN_SCANNING_PAGE_BTN)
                } else {
                    i18n.get(Key::GUI_SCAN_PAGE_BTN)
                };
                let scan_btn = ui
                    .add_enabled_ui(can_scan, |ui| {
                        widgets::button(
                            ui,
                            scan_btn_label,
                            Some(Icon::File),
                            Kind::Primary,
                            Size::Normal,
                        )
                    })
                    .inner;
                if scan_btn.clicked()
                    && let Some((dev, caps)) = active_scanner
                {
                    *action = PrintersPageAction::ScanDocumentPage {
                        device_id: dev.device_id,
                        caps,
                        mode: state.scan_mode,
                        dpi: state.scan_dpi,
                        source: state.scan_source,
                    };
                }

                let can_save = !state.scanned_pages.is_empty()
                    && !state.scan_saving
                    && !state.scan_output_path.trim().is_empty();
                let save_label = if state.scan_saving {
                    i18n.get(Key::GUI_SCAN_SAVING_BTN).to_owned()
                } else {
                    let fmt_lbl = state.scan_format.label();
                    i18n.fmt(Key::GUI_SCAN_SAVE_FMT_BTN, &[("format", &fmt_lbl)])
                };
                let save_btn = ui
                    .add_enabled_ui(can_save, |ui| {
                        widgets::button(ui, &save_label, Some(Icon::Check), Kind::Normal, Size::Normal)
                    })
                    .inner;
                if save_btn.clicked() && can_save {
                    *action = PrintersPageAction::SaveScannedDocument {
                        format: state.scan_format,
                        dest_path: PathBuf::from(state.scan_output_path.trim()),
                    };
                }
            });

            if let Some(err) = &state.scan_error {
                widgets::label(ui, err, Txt::Small, t.danger);
            } else if let Some(msg) = &state.scan_status {
                widgets::label(ui, msg, Txt::Small, t.text_muted);
            }
        });
    });

    // Document preview & lossless rotation card
    render_scan_preview_card(ui, state, t);
}

fn render_scan_preview_card(ui: &mut Ui, state: &mut PrintersPageState, t: &Tokens) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    widgets::card(ui, widgets::pad(), radius::XL, |ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::SM;

            let total_pages = state.scanned_pages.len();
            if total_pages > 0 && state.active_page_idx >= total_pages {
                state.active_page_idx = total_pages - 1;
            }

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::SM;
                ui.spacing_mut().item_spacing.y = space::XS;

                let title = if total_pages == 0 {
                    i18n.get(Key::GUI_SCAN_PREVIEW_TITLE).to_owned()
                } else {
                    let img = &state.scanned_pages[state.active_page_idx];
                    let page_num = state.active_page_idx + 1;
                    i18n.fmt(
                        Key::GUI_SCAN_PREVIEW_PAGE_TITLE,
                        &[
                            ("page", &page_num),
                            ("total", &total_pages),
                            ("w", &img.width),
                            ("h", &img.height),
                            ("dpi", &img.dpi),
                        ],
                    )
                };
                widgets::label(ui, title, Txt::Title, t.text);

                if total_pages > 0 {
                    if total_pages > 1 {
                        let prev_btn = ui
                            .add_enabled_ui(state.active_page_idx > 0, |ui| {
                                widgets::button(
                                    ui,
                                    i18n.get(Key::GUI_SCAN_PREV_BTN),
                                    None,
                                    Kind::Ghost,
                                    Size::Small,
                                )
                            })
                            .inner;
                        if prev_btn.clicked() {
                            state.active_page_idx = state.active_page_idx.saturating_sub(1);
                            state.bump_preview();
                        }
                        let next_btn = ui
                            .add_enabled_ui(state.active_page_idx + 1 < total_pages, |ui| {
                                widgets::button(
                                    ui,
                                    i18n.get(Key::GUI_SCAN_NEXT_BTN),
                                    None,
                                    Kind::Ghost,
                                    Size::Small,
                                )
                            })
                            .inner;
                        if next_btn.clicked() {
                            state.active_page_idx += 1;
                            state.bump_preview();
                        }
                    }

                    let rot_l = widgets::button(
                        ui,
                        i18n.get(Key::GUI_SCAN_ROT_LEFT),
                        None,
                        Kind::Normal,
                        Size::Small,
                    );
                    if rot_l.clicked() {
                        let rotated = state.scanned_pages[state.active_page_idx].rotate_90_ccw();
                        state.scanned_pages[state.active_page_idx] = rotated;
                        state.bump_preview();
                        ui.ctx().request_repaint();
                    }
                    let rot_r = widgets::button(
                        ui,
                        i18n.get(Key::GUI_SCAN_ROT_RIGHT),
                        None,
                        Kind::Normal,
                        Size::Small,
                    );
                    if rot_r.clicked() {
                        let rotated = state.scanned_pages[state.active_page_idx].rotate_90_cw();
                        state.scanned_pages[state.active_page_idx] = rotated;
                        state.bump_preview();
                        ui.ctx().request_repaint();
                    }
                    let rot_180 = widgets::button(
                        ui,
                        i18n.get(Key::GUI_SCAN_ROT_180),
                        None,
                        Kind::Normal,
                        Size::Small,
                    );
                    if rot_180.clicked() {
                        let rotated = state.scanned_pages[state.active_page_idx].rotate_180();
                        state.scanned_pages[state.active_page_idx] = rotated;
                        state.bump_preview();
                        ui.ctx().request_repaint();
                    }

                    let del_btn = widgets::button(
                        ui,
                        i18n.get(Key::GUI_SCAN_REMOVE_PAGE),
                        None,
                        Kind::Ghost,
                        Size::Small,
                    );
                    if del_btn.clicked() {
                        state.scanned_pages.remove(state.active_page_idx);
                        if state.active_page_idx >= state.scanned_pages.len()
                            && !state.scanned_pages.is_empty()
                        {
                            state.active_page_idx = state.scanned_pages.len() - 1;
                        }
                        state.bump_preview();
                        ui.ctx().request_repaint();
                    }
                }
            });

            Frame::new()
                .fill(t.well)
                .stroke(Stroke::new(t.line, t.border))
                .corner_radius(CornerRadius::same(t.r(radius::LG) as u8))
                .inner_margin(Margin::same(space::MD as i8))
                .show(ui, |ui| {
                    if total_pages == 0 {
                        ui.set_min_height(160.0);
                        ui.centered_and_justified(|ui| {
                            widgets::label(
                                ui,
                                "No pages scanned yet. Select a scanner and click Scan page to preview, rotate, and save as PDF, JPEG, or PNG.",
                                Txt::Body,
                                t.text_muted,
                            );
                        });
                    } else {
                        let page = &state.scanned_pages[state.active_page_idx];
                        let needs_upload = state
                            .preview_texture
                            .as_ref()
                            .is_none_or(|(rev, _)| *rev != state.preview_revision);
                        if needs_upload {
                            let color_img = ColorImage::from_rgba_unmultiplied(
                                [page.width as usize, page.height as usize],
                                &page.rgba,
                            );
                            let handle = ui.ctx().load_texture(
                                format!("scan-preview-{}", state.preview_revision),
                                color_img,
                                TextureOptions::LINEAR,
                            );
                            state.preview_texture = Some((state.preview_revision, handle));
                        }
                        if let Some((_, tex)) = &state.preview_texture {
                            let max_w = ui.available_width().clamp(240.0, 560.0);
                            let max_h = 420.0_f32;
                            let w = page.width.max(1) as f32;
                            let h = page.height.max(1) as f32;
                            let scale = (max_w / w).min(max_h / h).min(1.0);
                            let display_size = Vec2::new(w * scale, h * scale);
                            ui.vertical_centered(|ui| {
                                ui.add(
                                    egui::Image::from_texture(tex)
                                        .fit_to_exact_size(display_size),
                                );
                            });
                        }
                    }
                });
        });
    });
}

// ------------------------------------------------------------------ Discovered & manual add (Tab 1)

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
                    let i18n = crate::i18n_of(ui);
                    if dev.already_configured {
                        widgets::badge(
                            ui,
                            i18n.get(debian_update_i18n::Key::GUI_PRN_BADGE_CONFIGURED),
                            Tone::Neutral,
                            None,
                        );
                    } else {
                        let add_btn = widgets::button(
                            ui,
                            i18n.get(debian_update_i18n::Key::GUI_PRN_BTN_ADD),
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

            let i18n = crate::i18n_of(ui);
            let exp = widgets::expander(
                ui,
                i18n.get(debian_update_i18n::Key::GUI_PRN_MANUAL_EXP),
                state.manual_open,
            );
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

            let name_lbl = i18n.get(debian_update_i18n::Key::GUI_PRN_MANUAL_NAME);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(ui, name_lbl, Txt::Label, t.text);
                let name_resp = ui.add(
                    egui::TextEdit::singleline(&mut state.manual_name)
                        .hint_text("Office_Laser")
                        .desired_width(340.0),
                );
                name_resp.widget_info(|| WidgetInfo::labeled(Role::TextInput, true, name_lbl));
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

            let uri_lbl = i18n.get(debian_update_i18n::Key::GUI_PRN_MANUAL_URI);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(ui, uri_lbl, Txt::Label, t.text);
                let uri_resp = ui.add(
                    egui::TextEdit::singleline(&mut state.manual_uri)
                        .hint_text("ipp://192.168.1.50/ipp/print")
                        .desired_width(440.0),
                );
                uri_resp.widget_info(|| WidgetInfo::labeled(Role::TextInput, true, uri_lbl));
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

            let desc_lbl = i18n.get(debian_update_i18n::Key::GUI_PRN_MANUAL_DESC);
            let loc_lbl = i18n.get(debian_update_i18n::Key::GUI_PRN_MANUAL_LOC);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::LG;
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, desc_lbl, Txt::Label, t.text);
                    let desc_resp = ui.add(
                        egui::TextEdit::singleline(&mut state.manual_description)
                            .hint_text("Brother Laser")
                            .desired_width(220.0),
                    );
                    desc_resp
                        .widget_info(|| WidgetInfo::labeled(Role::TextInput, true, desc_lbl));
                    let trimmed_desc = state.manual_description.trim();
                    if !trimmed_desc.is_empty()
                        && let Err(err) = printers::validate_printer_text(trimmed_desc, "description")
                    {
                        widgets::label(ui, err, Txt::Small, t.danger);
                    }
                });

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, loc_lbl, Txt::Label, t.text);
                    let loc_resp = ui.add(
                        egui::TextEdit::singleline(&mut state.manual_location)
                            .hint_text("Office")
                            .desired_width(200.0),
                    );
                    loc_resp.widget_info(|| WidgetInfo::labeled(Role::TextInput, true, loc_lbl));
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
    use debian_update_core::printer_maint::{PrinterSupply, SupplyKind};
    use debian_update_core::printers::{CupsStackStatus, DiscoveryTransport, ServiceState};
    use debian_update_core::scanner::ScannerStackStatus;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT as _, Queryable as _};
    use std::collections::BTreeMap;

    fn ready_report() -> PrintersReport {
        let mut telemetry = BTreeMap::new();
        telemetry.insert(
            "Office_Laser".to_owned(),
            PrinterTelemetry {
                make_and_model: Some("EPSON ET-2810 Series".to_owned()),
                serial_number: Some("XAHK066935".to_owned()),
                ews_url: Some("http://192.168.1.50/PRESENTATION/".to_owned()),
                total_pages: Some(533),
                supplies: vec![PrinterSupply {
                    name: "Black Ink Bottle".to_owned(),
                    level_pct: None,
                    sensorless: true,
                    kind: SupplyKind::Ink,
                    color_hint: Some("black".to_owned()),
                }],
                lan_ipv4: Some("192.168.1.50".to_owned()),
                port_9100_open: true,
                port_1865_open: true,
                last_printed: Some("Mon Feb 16 12:03:40 2026".to_owned()),
                ..PrinterTelemetry::default()
            },
        );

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
            scanner_stack: ScannerStackStatus::default(),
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
            telemetry,
            maintenance_log: Vec::new(),
            hplip_available: false,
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
        let mut h = Harness::builder().with_size([960.0, 760.0]).build_ui_state(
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
            .with_size([1000.0, 1100.0])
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
            ..PrintersPageState::default()
        };
        let mut h = Harness::builder()
            .with_size([1000.0, 1280.0])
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

    #[test]
    fn maintenance_tab_dispatches_epson_nozzle_check_and_cyan_only_cmyk_purge() {
        let report = ready_report();
        let initial_state = PrintersPageState {
            active_tab: PrintersSubTab::Maintenance,
            maint_selected_printer: Some("Office_Laser".to_owned()),
            purge_channels: PurgeChannels {
                cyan: true,
                magenta: false,
                yellow: false,
                black: false,
            },
            purge_copies: 2,
            ..PrintersPageState::default()
        };
        let mut h = Harness::builder()
            .with_size([1000.0, 960.0])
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

        h.get_by_role_and_label(Role::Button, "Run nozzle check")
            .click();
        h.run();
        assert_eq!(
            h.state().1,
            PrintersPageAction::RunMaintenance {
                printer_name: "Office_Laser".to_owned(),
                printer_key: "serial:XAHK066935".to_owned(),
                lan_ipv4: Some("192.168.1.50".to_owned()),
                kind: PrinterMaintenanceKind::EpsonNozzleCheck,
            }
        );

        h.get_by_role_and_label(Role::Button, "Print ink purge page")
            .click();
        h.run();
        assert_eq!(
            h.state().1,
            PrintersPageAction::RunMaintenance {
                printer_name: "Office_Laser".to_owned(),
                printer_key: "serial:XAHK066935".to_owned(),
                lan_ipv4: Some("192.168.1.50".to_owned()),
                kind: PrinterMaintenanceKind::CmykPurge {
                    channels: PurgeChannels {
                        cyan: true,
                        magenta: false,
                        yellow: false,
                        black: false,
                    },
                    copies: 2,
                },
            }
        );
    }

    #[test]
    fn scan_tab_supports_setup_and_lossless_page_rotation() {
        let report = ready_report();
        let mut initial_state = PrintersPageState {
            active_tab: PrintersSubTab::Scan,
            ..PrintersPageState::default()
        };
        initial_state.push_scanned_page(ScanImage {
            width: 8,
            height: 12,
            rgba: vec![200u8; 8 * 12 * 4],
            dpi: 300,
        });
        let mut h = Harness::builder()
            .with_size([1000.0, 960.0])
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

        // Rotate right 90 swaps width (8) and height (12) losslessly.
        h.get_by_role_and_label(Role::Button, "Rotate right (90)")
            .click();
        h.run();
        assert_eq!(h.state().0.scanned_pages[0].width, 12);
        assert_eq!(h.state().0.scanned_pages[0].height, 8);

        // Missing SANE stack shows setup action.
        h.get_by_role_and_label(Role::Button, "Set up scanning (SANE + AirScan)")
            .click();
        h.run();
        assert_eq!(h.state().1, PrintersPageAction::SetupScannerStack);
    }
}
