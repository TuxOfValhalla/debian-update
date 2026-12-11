//! Software manager page: APT packages and system-wide Flatpak applications.
//!
//! Focuses exclusively on real package management (APT + Flatpak; Curated applications live on
//! their own dedicated page). Renders real PNG/SVG application icons when present on disk, with a
//! calm Norse Calm Glass uppercase-letter tile fallback when an icon is absent. Strictly returns
//! [`SoftwarePageAction`] intent values and never executes shell commands directly. Every colour
//! comes from [`theme::Tokens`].

use std::collections::BTreeSet;

use eframe::egui::{self, Align, Id, Key, Layout, Margin, Role, Ui, WidgetInfo, vec2};

use super::{body, head};
use crate::actions::{AptSearchHit, FlatpakSearchHit};
use crate::app_icons::{self, AppIconCache};
use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, FloatingInstallAction, Kind, Size, Tone, Txt};

/// Maximum installed APT rows rendered at once before prompting the user to filter.
const MAX_VISIBLE_INSTALLED_ROWS: usize = 120;

/// One installed application or manually installed package displayed in the Installed view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstalledSoftwareItem {
    /// Package name (APT) or Flatpak application ID.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Installed version or branch.
    pub version: String,
    /// Origin label (e.g. `"APT"` or `"flathub"`).
    pub origin: String,
}

/// Read-only environment data rendered by [`show_software_page`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SoftwarePageModel {
    /// Number of installed system packages tracked by dpkg/APT.
    pub debian_installed_count: usize,
    /// Number of system-wide Flatpak applications.
    pub flatpak_system_count: usize,
    /// True when the `flatpak` CLI is installed and available on the system.
    pub flatpak_available: bool,
    /// Installed system-wide Flatpak applications.
    pub installed_flatpaks: Vec<InstalledSoftwareItem>,
    /// Manually installed APT packages.
    pub installed_apt_apps: Vec<InstalledSoftwareItem>,
}

/// Active primary tab on the Software page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SoftwareTab {
    /// Search and install packages from APT and Flathub.
    #[default]
    Search,
    /// Inspect and remove installed Flatpak apps and manually installed APT packages.
    Installed,
}

/// Source filter narrowing results to APT, Flatpak, or both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SoftwareSourceFilter {
    #[default]
    All,
    Apt,
    Flatpak,
}

impl SoftwareSourceFilter {
    const fn label(self) -> &'static str {
        match self {
            SoftwareSourceFilter::All => "All sources",
            SoftwareSourceFilter::Apt => "APT",
            SoftwareSourceFilter::Flatpak => "Flatpak",
        }
    }

    const fn includes_apt(self) -> bool {
        matches!(self, SoftwareSourceFilter::All | SoftwareSourceFilter::Apt)
    }

    const fn includes_flatpak(self) -> bool {
        matches!(
            self,
            SoftwareSourceFilter::All | SoftwareSourceFilter::Flatpak
        )
    }
}

/// Interactive search, filter, and icon-cache state for [`show_software_page`].
#[derive(Default)]
pub struct SoftwarePageState {
    /// Active tab (Search & Install vs Installed).
    pub tab: SoftwareTab,
    /// Source filter (All, APT, Flatpak).
    pub source_filter: SoftwareSourceFilter,
    /// Search input for APT + Flathub lookup.
    pub query: String,
    /// Last query submitted by the user, if any.
    pub last_search_query: Option<String>,
    /// Live `apt-cache search` results returned by the background runner.
    pub apt_results: Vec<AptSearchHit>,
    /// True while a background APT search is in flight.
    pub apt_searching: bool,
    /// Last error from an APT search, if any.
    pub apt_error: Option<String>,
    /// Live `flatpak search` results returned by the background runner.
    pub flatpak_results: Vec<FlatpakSearchHit>,
    /// True while a background Flatpak search is in flight.
    pub flatpak_searching: bool,
    /// Last error from a Flatpak search, if any.
    pub flatpak_error: Option<String>,
    /// Live text filter for the Installed tab.
    pub installed_filter: String,
    /// Selected APT package names for multi-app batch installation.
    pub selected_apt: BTreeSet<String>,
    /// Selected Flatpak application IDs for multi-app batch installation.
    pub selected_flatpak: BTreeSet<String>,
    /// Bounded session cache of decoded app icons (PNG/SVG).
    pub icon_cache: AppIconCache,
}

impl Clone for SoftwarePageState {
    fn clone(&self) -> Self {
        Self {
            tab: self.tab,
            source_filter: self.source_filter,
            query: self.query.clone(),
            last_search_query: self.last_search_query.clone(),
            apt_results: self.apt_results.clone(),
            apt_searching: self.apt_searching,
            apt_error: self.apt_error.clone(),
            flatpak_results: self.flatpak_results.clone(),
            flatpak_searching: self.flatpak_searching,
            flatpak_error: self.flatpak_error.clone(),
            installed_filter: self.installed_filter.clone(),
            selected_apt: self.selected_apt.clone(),
            selected_flatpak: self.selected_flatpak.clone(),
            icon_cache: AppIconCache::default(),
        }
    }
}

impl std::fmt::Debug for SoftwarePageState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoftwarePageState")
            .field("tab", &self.tab)
            .field("source_filter", &self.source_filter)
            .field("query", &self.query)
            .field("last_search_query", &self.last_search_query)
            .field("apt_results", &self.apt_results)
            .field("apt_searching", &self.apt_searching)
            .field("apt_error", &self.apt_error)
            .field("flatpak_results", &self.flatpak_results)
            .field("flatpak_searching", &self.flatpak_searching)
            .field("flatpak_error", &self.flatpak_error)
            .field("installed_filter", &self.installed_filter)
            .field("selected_apt", &self.selected_apt)
            .field("selected_flatpak", &self.selected_flatpak)
            .field("icon_cache", &self.icon_cache)
            .finish()
    }
}

impl PartialEq for SoftwarePageState {
    fn eq(&self, other: &Self) -> bool {
        self.tab == other.tab
            && self.source_filter == other.source_filter
            && self.query == other.query
            && self.last_search_query == other.last_search_query
            && self.apt_results == other.apt_results
            && self.apt_searching == other.apt_searching
            && self.apt_error == other.apt_error
            && self.flatpak_results == other.flatpak_results
            && self.flatpak_searching == other.flatpak_searching
            && self.flatpak_error == other.flatpak_error
            && self.installed_filter == other.installed_filter
            && self.selected_apt == other.selected_apt
            && self.selected_flatpak == other.selected_flatpak
    }
}

impl Eq for SoftwarePageState {}

/// Intent returned by [`show_software_page`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SoftwarePageAction {
    /// No action triggered this frame.
    None,
    /// User requested refreshing installed package and Flatpak lists.
    Refresh,
    /// User submitted a combined APT + Flatpak search query.
    SearchSoftware(String),
    /// User requested installing an APT package (with full dependency resolution).
    InstallApt(String),
    /// User requested removing an installed APT package.
    RemoveApt(String),
    /// User requested installing a system-wide Flatpak application.
    InstallFlatpak(String),
    /// User requested uninstalling a system-wide Flatpak application.
    UninstallFlatpak(String),
    /// User requested batch-installing multiple selected APT packages and/or Flatpak apps.
    InstallBatch {
        apt_packages: Vec<String>,
        flatpak_apps: Vec<String>,
    },
    /// User requested updating all system-wide Flatpak applications.
    UpdateAllFlatpaks,
}

/// Renders the Software page (APT + Flatpak).
pub fn show_software_page(
    ui: &mut Ui,
    model: &SoftwarePageModel,
    state: &mut SoftwarePageState,
) -> SoftwarePageAction {
    use debian_update_i18n::Key as I18nKey;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = SoftwarePageAction::None;

    head(
        ui,
        i18n.get(I18nKey::GUI_SW_TITLE),
        Some(i18n.get(I18nKey::GUI_SW_SUB)),
        |ui| {
            let refresh = widgets::button(
                ui,
                i18n.get(I18nKey::GUI_COMMON_REFRESH),
                Some(Icon::Restart),
                Kind::Ghost,
                Size::Small,
            );
            help_card::attach(
                &refresh,
                &HelpCardSpec {
                    title: "Refresh installed software".to_owned(),
                    plain_summary: "Reloads installed APT packages and system-wide Flatpak applications.".to_owned(),
                    badges: vec![i18n.get(I18nKey::GUI_COMMON_READ_ONLY).to_owned()],
                    tech_detail: None,
                    related_command: None,
                },
            );
            if refresh.clicked() {
                action = SoftwarePageAction::Refresh;
            }
            ui.add_enabled_ui(model.flatpak_available, |ui| {
                let upd_fp_lbl = i18n.get(I18nKey::GUI_SW_UPDATE_FLATPAKS);
                let resp = widgets::button(
                    ui,
                    upd_fp_lbl,
                    Some(Icon::Update),
                    Kind::Normal,
                    Size::Small,
                )
                .on_disabled_hover_text(i18n.get(I18nKey::GUI_SW_FLATPAK_NOT_INSTALLED_TIP));
                help_card::attach(
                    &resp,
                    &HelpCardSpec {
                        title: upd_fp_lbl.to_owned(),
                        plain_summary: "Updates all Flatpak applications installed for this computer.".to_owned(),
                        badges: vec!["System-wide".to_owned()],
                        tech_detail: Some(
                            "Runs Flatpak updates in system-wide (--system) scope so apps stay consistent across accounts.".to_owned(),
                        ),
                        related_command: Some("flatpak update --system".to_owned()),
                    },
                );
                if resp.clicked() {
                    action = SoftwarePageAction::UpdateAllFlatpaks;
                }
            });
        },
    );

    body(ui, "software-page", |ui| {
        show_environment_summary(ui, model, &t);
        show_mode_tabs(ui, model, state);

        let sub_action = match state.tab {
            SoftwareTab::Search => show_search_view(ui, model, state, &t),
            SoftwareTab::Installed => show_installed_view(ui, model, state, &t),
        };
        if sub_action != SoftwarePageAction::None {
            action = sub_action;
        }
        let selected_count = state.selected_apt.len() + state.selected_flatpak.len();
        if state.tab == SoftwareTab::Search && selected_count > 0 {
            ui.add_space(76.0);
        }
    });

    if state.tab == SoftwareTab::Search {
        let selected_count = state.selected_apt.len() + state.selected_flatpak.len();
        match widgets::floating_install_bar(
            ui.ctx(),
            Id::unique("software-floating-install-bar"),
            selected_count,
        ) {
            FloatingInstallAction::None => {}
            FloatingInstallAction::Clear => {
                state.selected_apt.clear();
                state.selected_flatpak.clear();
            }
            FloatingInstallAction::Install => {
                let apt_packages: Vec<String> = state.selected_apt.iter().cloned().collect();
                let flatpak_apps: Vec<String> = state.selected_flatpak.iter().cloned().collect();
                state.selected_apt.clear();
                state.selected_flatpak.clear();
                if !apt_packages.is_empty() || !flatpak_apps.is_empty() {
                    action = SoftwarePageAction::InstallBatch {
                        apt_packages,
                        flatpak_apps,
                    };
                }
            }
        }
    }

    action
}

fn show_environment_summary(ui: &mut Ui, model: &SoftwarePageModel, t: &Tokens) {
    use debian_update_i18n::Key as I18nKey;
    let i18n = crate::i18n_of(ui);
    widgets::section_cap(ui, i18n.get(I18nKey::GUI_SW_ENV_CAP), true);

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Package, Tone::Neutral, true, size::TILE);

            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::SM;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label_line(ui, "APT & Flatpak", Txt::Title, t.text);
                    if model.flatpak_available {
                        widgets::badge(
                            ui,
                            i18n.get(I18nKey::GUI_SW_FLATPAK_AVAIL),
                            Tone::Neutral,
                            Some(Icon::Check),
                        );
                    } else {
                        widgets::badge(
                            ui,
                            i18n.get(I18nKey::GUI_SW_FLATPAK_MISSING),
                            Tone::Neutral,
                            None,
                        );
                    }
                });

                widgets::label(
                    ui,
                    i18n.fmt(
                        I18nKey::GUI_SW_ENV_COUNTS,
                        &[
                            ("apt", &model.debian_installed_count),
                            ("flatpak", &model.flatpak_system_count),
                        ],
                    ),
                    Txt::Body,
                    t.text,
                );
                widgets::label(
                    ui,
                    i18n.get(I18nKey::GUI_SW_ENV_NOTE),
                    Txt::Small,
                    t.text_muted,
                );
            });
        });
    });
}

fn show_mode_tabs(ui: &mut Ui, model: &SoftwarePageModel, state: &mut SoftwarePageState) {
    use debian_update_i18n::Key as I18nKey;
    let i18n = crate::i18n_of(ui);
    ui.add_space(space::SM);
    let installed_total = model.installed_flatpaks.len() + model.installed_apt_apps.len();
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = space::XS;
        if widgets::tab(
            ui,
            i18n.get(I18nKey::GUI_SW_TAB_SEARCH),
            None,
            state.tab == SoftwareTab::Search,
        )
        .clicked()
        {
            state.tab = SoftwareTab::Search;
        }
        if widgets::tab(
            ui,
            i18n.get(I18nKey::GUI_CURATED_INSTALLED),
            Some(installed_total),
            state.tab == SoftwareTab::Installed,
        )
        .clicked()
        {
            state.tab = SoftwareTab::Installed;
        }
    });
}

fn show_source_filter(
    ui: &mut Ui,
    state: &mut SoftwarePageState,
    apt_count: Option<usize>,
    flatpak_count: Option<usize>,
) {
    let total = match (apt_count, flatpak_count) {
        (Some(a), Some(f)) => Some(a + f),
        _ => None,
    };
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = space::XS;
        for (filter, count) in [
            (SoftwareSourceFilter::All, total),
            (SoftwareSourceFilter::Apt, apt_count),
            (SoftwareSourceFilter::Flatpak, flatpak_count),
        ] {
            if widgets::tab(ui, filter.label(), count, state.source_filter == filter).clicked() {
                state.source_filter = filter;
            }
        }
    });
}

fn show_search_view(
    ui: &mut Ui,
    model: &SoftwarePageModel,
    state: &mut SoftwarePageState,
    t: &Tokens,
) -> SoftwarePageAction {
    use debian_update_i18n::Key as I18nKey;
    let i18n = crate::i18n_of(ui);
    let mut action = SoftwarePageAction::None;
    widgets::section_cap(ui, i18n.get(I18nKey::GUI_SW_SEARCH_CAP), false);

    let searching = state.apt_searching || state.flatpak_searching;
    let mut submit = false;

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = space::MD;
        let input = ui.add_sized(
            [ui.available_width().clamp(200.0, 440.0), size::CONTROL],
            egui::TextEdit::singleline(&mut state.query)
                .hint_text(i18n.get(I18nKey::GUI_SW_SEARCH_HINT)),
        );
        input.widget_info(|| {
            WidgetInfo::labeled(Role::TextInput, true, "Search APT and Flatpak software")
        });
        if input.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            submit = true;
        }

        let can_search = !state.query.trim().is_empty() && !searching;
        ui.add_enabled_ui(can_search, |ui| {
            let label = if searching {
                i18n.get(I18nKey::GUI_SCAN_SEARCHING_BTN)
            } else {
                i18n.get(I18nKey::GUI_COMMON_SEARCH)
            };
            let resp = widgets::button(ui, label, Some(Icon::Search), Kind::Primary, Size::Small)
                .on_disabled_hover_text(i18n.get(I18nKey::GUI_SW_SEARCH_EMPTY_TIP));
            help_card::attach(
                &resp,
                &HelpCardSpec {
                    title: "Search software".to_owned(),
                    plain_summary:
                        "Searches both APT repositories and Flathub for matching software."
                            .to_owned(),
                    badges: vec!["Read-only".to_owned()],
                    tech_detail: Some(
                        "Runs apt-cache search and system-wide flatpak search in the background."
                            .to_owned(),
                    ),
                    related_command: Some("apt-cache search <query>".to_owned()),
                },
            );
            if resp.clicked() {
                submit = true;
            }
        });
    });

    if submit {
        let trimmed = state.query.trim();
        if !trimmed.is_empty() {
            action = SoftwarePageAction::SearchSoftware(trimmed.to_owned());
        }
    }

    let has_results_or_search = state.last_search_query.is_some()
        || !state.apt_results.is_empty()
        || !state.flatpak_results.is_empty()
        || state.apt_searching
        || state.flatpak_searching
        || state.apt_error.is_some()
        || state.flatpak_error.is_some();

    if has_results_or_search {
        ui.add_space(space::XS);
        show_source_filter(
            ui,
            state,
            Some(state.apt_results.len()),
            Some(state.flatpak_results.len()),
        );
    }

    if !has_results_or_search {
        ui.add_space(space::SM);
        widgets::card(ui, widgets::pad(), radius::LG, |ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            widgets::label(
                ui,
                "Search for any APT package or Flathub application above.",
                Txt::Body,
                t.text,
            );
            widgets::label(
                ui,
                "Examples: vlc, gimp, btop, blender, obs-studio, fastfetch, firefox.",
                Txt::Small,
                t.text_muted,
            );
        });
        return action;
    }

    // Flatpak results first when included (rich desktop apps), then APT packages.
    if state.source_filter.includes_flatpak()
        && (model.flatpak_available
            || !state.flatpak_results.is_empty()
            || state.flatpak_error.is_some())
    {
        let fp_action = show_flatpak_search_results(ui, model, state, t);
        if fp_action != SoftwarePageAction::None {
            action = fp_action;
        }
    }

    if state.source_filter.includes_apt() {
        let apt_action = show_apt_search_results(ui, state, t);
        if apt_action != SoftwarePageAction::None {
            action = apt_action;
        }
    }

    action
}

fn show_flatpak_search_results(
    ui: &mut Ui,
    model: &SoftwarePageModel,
    state: &mut SoftwarePageState,
    t: &Tokens,
) -> SoftwarePageAction {
    let mut action = SoftwarePageAction::None;
    widgets::section_cap(
        ui,
        crate::tr(ui, debian_update_i18n::Key::GUI_SW_FLATHUB_CAP),
        false,
    );

    if state.flatpak_searching {
        widgets::notice(ui, Tone::Info, Icon::Search, |ui| {
            widgets::label(
                ui,
                "Searching Flathub for desktop applications...",
                Txt::Body,
                t.text_muted,
            );
        });
        return action;
    }

    if let Some(err) = &state.flatpak_error {
        widgets::notice(ui, Tone::Warn, Icon::Info, |ui| {
            widgets::label(ui, err, Txt::Body, t.text);
        });
        return action;
    }

    if state.flatpak_results.is_empty() {
        widgets::label(
            ui,
            "No matching Flatpak applications found.",
            Txt::Small,
            t.text_muted,
        );
        return action;
    }

    let results = state.flatpak_results.clone();
    let cols = compact_card_columns(ui.available_width());
    for (row_idx, chunk) in results.chunks(cols).enumerate() {
        if row_idx > 0 {
            ui.add_space(space::MD);
        }
        let row_key: Vec<&str> = chunk.iter().map(|h| h.app_id.as_str()).collect();
        widgets::equal_row(
            ui,
            Id::unique(("software-fp-card-row", row_idx, cols, row_key)),
            cols,
            |ui, col_idx, min_h| {
                let Some(hit) = chunk.get(col_idx) else {
                    return;
                };
                let is_installed = model
                    .installed_flatpaks
                    .iter()
                    .any(|item| item.id == hit.app_id);
                let is_selected = !is_installed && state.selected_flatpak.contains(&hit.app_id);
                let can_select = !is_installed && model.flatpak_available;
                ui.push_id(("flatpak-hit", &hit.app_id), |ui| {
                    widgets::card_sized(ui, Margin::symmetric(12, 10), radius::LG, min_h, |ui| {
                        ui.spacing_mut().item_spacing.y = space::SM;

                        // Compact card header: icon + title/badge on left, multiselect light-box on top-right.
                        // Fixed-height-zero width-bounded column prevents egui right_to_left from inheriting card min_h.
                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = space::SM;
                            app_icons::paint_app_icon(
                                ui,
                                &mut state.icon_cache,
                                &hit.app_id,
                                &hit.name,
                                30.0,
                            );
                            let box_w = 18.0;
                            let title_w = (ui.available_width() - box_w - space::SM).max(60.0);
                            ui.allocate_ui_with_layout(
                                vec2(title_w, 0.0),
                                Layout::top_down(Align::Min),
                                |ui| {
                                    ui.set_width(title_w);
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    widgets::label_line(ui, &hit.name, Txt::Label, t.text);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = space::XS;
                                        widgets::badge(ui, "Flatpak", Tone::Neutral, None);
                                        if !hit.version.is_empty() {
                                            widgets::badge(ui, &hit.version, Tone::Neutral, None);
                                        }
                                    });
                                },
                            );
                            let box_label = format!("Select {}", hit.name);
                            if widgets::select_light_box(ui, is_selected, can_select, &box_label)
                                .on_hover_text(if is_installed {
                                    "Already installed"
                                } else if is_selected {
                                    "Deselect"
                                } else {
                                    "Select for batch install"
                                })
                                .clicked()
                            {
                                if is_selected {
                                    state.selected_flatpak.remove(&hit.app_id);
                                } else {
                                    state.selected_flatpak.insert(hit.app_id.clone());
                                }
                            }
                        });

                        if !hit.description.is_empty() {
                            widgets::label(
                                ui,
                                truncate_compact(&hit.description, 88),
                                Txt::Small,
                                t.text_muted,
                            );
                        }
                        widgets::label(ui, &hit.app_id, Txt::Mono, t.text_muted);

                        ui.allocate_ui_with_layout(
                            vec2(ui.available_width(), size::CONTROL_SM),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                if is_installed {
                                    widgets::badge(
                                        ui,
                                        "Installed",
                                        Tone::Neutral,
                                        Some(Icon::Check),
                                    );
                                }
                                ui.allocate_ui_with_layout(
                                    vec2(ui.available_width(), size::CONTROL_SM),
                                    Layout::right_to_left(Align::Center),
                                    |ui| {
                                        ui.add_enabled_ui(model.flatpak_available, |ui| {
                                            if is_installed {
                                                let label = format!("Remove {}", hit.name);
                                                let resp = widgets::button(
                                                    ui,
                                                    &label,
                                                    None,
                                                    Kind::Ghost,
                                                    Size::Small,
                                                );
                                                if resp.clicked() {
                                                    action = SoftwarePageAction::UninstallFlatpak(
                                                        hit.app_id.clone(),
                                                    );
                                                }
                                            } else {
                                                let label = format!("Install {}", hit.name);
                                                let resp = widgets::button(
                                                    ui,
                                                    &label,
                                                    Some(Icon::Package),
                                                    Kind::Normal,
                                                    Size::Small,
                                                );
                                                help_card::attach(
                                                    &resp,
                                                    &HelpCardSpec {
                                                        title: format!("Install {}", hit.name),
                                                        plain_summary: "Installs this Flatpak application system-wide so all accounts can use it.".to_owned(),
                                                        badges: vec!["Flatpak".to_owned()],
                                                        tech_detail: Some(format!(
                                                            "Uses system-wide (--system) Flatpak scope for {}.",
                                                            hit.app_id
                                                        )),
                                                        related_command: Some(format!(
                                                            "flatpak install --system flathub {}",
                                                            hit.app_id
                                                        )),
                                                    },
                                                );
                                                if resp.clicked() {
                                                    action = SoftwarePageAction::InstallFlatpak(
                                                        hit.app_id.clone(),
                                                    );
                                                }
                                            }
                                        });
                                    },
                                );
                            },
                        );
                    });
                });
            },
        );
    }

    action
}

fn compact_card_columns(avail_w: f32) -> usize {
    if avail_w >= 820.0 {
        3
    } else if avail_w >= 480.0 {
        2
    } else {
        1
    }
}

fn truncate_compact(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}...", head.trim_end())
    } else {
        head
    }
}

fn show_apt_search_results(
    ui: &mut Ui,
    state: &mut SoftwarePageState,
    t: &Tokens,
) -> SoftwarePageAction {
    let mut action = SoftwarePageAction::None;
    widgets::section_cap(
        ui,
        crate::tr(ui, debian_update_i18n::Key::GUI_SW_APT_CAP),
        false,
    );

    if state.apt_searching {
        widgets::notice(ui, Tone::Info, Icon::Search, |ui| {
            widgets::label(
                ui,
                "Searching APT repositories...",
                Txt::Body,
                t.text_muted,
            );
        });
        return action;
    }

    if let Some(err) = &state.apt_error {
        widgets::notice(ui, Tone::Warn, Icon::Info, |ui| {
            widgets::label(ui, err, Txt::Body, t.text);
        });
        return action;
    }

    if state.apt_results.is_empty() {
        widgets::label(
            ui,
            "No matching APT packages found.",
            Txt::Small,
            t.text_muted,
        );
        return action;
    }

    let results = state.apt_results.clone();
    let cols = compact_card_columns(ui.available_width());
    for (row_idx, chunk) in results.chunks(cols).enumerate() {
        if row_idx > 0 {
            ui.add_space(space::MD);
        }
        let row_key: Vec<&str> = chunk.iter().map(|h| h.package.as_str()).collect();
        widgets::equal_row(
            ui,
            Id::unique(("software-apt-card-row", row_idx, cols, row_key)),
            cols,
            |ui, col_idx, min_h| {
                let Some(hit) = chunk.get(col_idx) else {
                    return;
                };
                let is_selected = !hit.installed && state.selected_apt.contains(&hit.package);
                ui.push_id(("apt-hit", &hit.package), |ui| {
                    widgets::card_sized(ui, Margin::symmetric(12, 10), radius::LG, min_h, |ui| {
                        ui.spacing_mut().item_spacing.y = space::SM;

                        // Compact card header: icon + package/badge on left, multiselect light-box on top-right.
                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = space::SM;
                            app_icons::paint_app_icon(
                                ui,
                                &mut state.icon_cache,
                                &hit.package,
                                &hit.package,
                                30.0,
                            );
                            let box_w = 18.0;
                            let title_w = (ui.available_width() - box_w - space::SM).max(60.0);
                            ui.allocate_ui_with_layout(
                                vec2(title_w, 0.0),
                                Layout::top_down(Align::Min),
                                |ui| {
                                    ui.set_width(title_w);
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    widgets::label_line(ui, &hit.package, Txt::Label, t.text);
                                    widgets::badge(ui, "APT", Tone::Neutral, None);
                                },
                            );
                            let box_label = format!("Select {}", hit.package);
                            if widgets::select_light_box(
                                ui,
                                is_selected,
                                !hit.installed,
                                &box_label,
                            )
                            .on_hover_text(if hit.installed {
                                "Already installed"
                            } else if is_selected {
                                "Deselect"
                            } else {
                                "Select for batch install"
                            })
                            .clicked()
                            {
                                if is_selected {
                                    state.selected_apt.remove(&hit.package);
                                } else {
                                    state.selected_apt.insert(hit.package.clone());
                                }
                            }
                        });

                        if !hit.summary.is_empty() {
                            widgets::label(
                                ui,
                                truncate_compact(&hit.summary, 88),
                                Txt::Small,
                                t.text_muted,
                            );
                        }

                        ui.allocate_ui_with_layout(
                            vec2(ui.available_width(), size::CONTROL_SM),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                if hit.installed {
                                    widgets::badge(
                                        ui,
                                        "Installed",
                                        Tone::Neutral,
                                        Some(Icon::Check),
                                    );
                                }
                                ui.allocate_ui_with_layout(
                                    vec2(ui.available_width(), size::CONTROL_SM),
                                    Layout::right_to_left(Align::Center),
                                    |ui| {
                                        if hit.installed {
                                            let label = format!("Remove {}", hit.package);
                                            let resp = widgets::button(
                                                ui,
                                                &label,
                                                None,
                                                Kind::Ghost,
                                                Size::Small,
                                            );
                                            help_card::attach(
                                                &resp,
                                                &HelpCardSpec {
                                                    title: format!("Remove {}", hit.package),
                                                    plain_summary: "Removes this APT package safely with RustGuard protection against breaking desktop or essential packages.".to_owned(),
                                                    badges: vec!["APT".to_owned()],
                                                    tech_detail: None,
                                                    related_command: Some(format!(
                                                        "apt-get remove {}",
                                                        hit.package
                                                    )),
                                                },
                                            );
                                            if resp.clicked() {
                                                action = SoftwarePageAction::RemoveApt(
                                                    hit.package.clone(),
                                                );
                                            }
                                        } else {
                                            let label = format!("Install {}", hit.package);
                                            let resp = widgets::button(
                                                ui,
                                                &label,
                                                Some(Icon::Package),
                                                Kind::Normal,
                                                Size::Small,
                                            );
                                            help_card::attach(
                                                &resp,
                                                &HelpCardSpec {
                                                    title: format!("Install {}", hit.package),
                                                    plain_summary: "Installs this APT package and all required dependencies via APT.".to_owned(),
                                                    badges: vec!["APT".to_owned()],
                                                    tech_detail: Some(
                                                        "Runs apt-get install via the privileged helper with full dependency resolution.".to_owned(),
                                                    ),
                                                    related_command: Some(format!(
                                                        "apt-get install {}",
                                                        hit.package
                                                    )),
                                                },
                                            );
                                            if resp.clicked() {
                                                action = SoftwarePageAction::InstallApt(
                                                    hit.package.clone(),
                                                );
                                            }
                                        }
                                    },
                                );
                            },
                        );
                    });
                });
            },
        );
    }

    action
}

fn matches_installed_filter(item: &InstalledSoftwareItem, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    item.name.to_ascii_lowercase().contains(needle)
        || item.id.to_ascii_lowercase().contains(needle)
        || item.origin.to_ascii_lowercase().contains(needle)
}

fn show_installed_view(
    ui: &mut Ui,
    model: &SoftwarePageModel,
    state: &mut SoftwarePageState,
    t: &Tokens,
) -> SoftwarePageAction {
    use debian_update_i18n::Key as I18nKey;
    let i18n = crate::i18n_of(ui);
    let mut action = SoftwarePageAction::None;
    widgets::section_cap(ui, i18n.get(I18nKey::GUI_SW_INSTALLED_CAP), false);

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = space::MD;
        let input = ui.add_sized(
            [ui.available_width().clamp(200.0, 420.0), size::CONTROL],
            egui::TextEdit::singleline(&mut state.installed_filter)
                .hint_text(i18n.get(I18nKey::GUI_SW_INSTALLED_FILTER_HINT)),
        );
        input.widget_info(|| {
            WidgetInfo::labeled(Role::TextInput, true, "Filter installed software")
        });
    });

    let needle = state.installed_filter.trim().to_ascii_lowercase();
    let matching_flatpaks: Vec<&InstalledSoftwareItem> = model
        .installed_flatpaks
        .iter()
        .filter(|item| matches_installed_filter(item, &needle))
        .collect();
    let matching_apt: Vec<&InstalledSoftwareItem> = model
        .installed_apt_apps
        .iter()
        .filter(|item| matches_installed_filter(item, &needle))
        .collect();

    ui.add_space(space::XS);
    show_source_filter(
        ui,
        state,
        Some(matching_apt.len()),
        Some(matching_flatpaks.len()),
    );

    let mut shown_any = false;

    if state.source_filter.includes_flatpak() && !matching_flatpaks.is_empty() {
        shown_any = true;
        widgets::section_cap(ui, i18n.get(I18nKey::GUI_SW_INSTALLED_FP_CAP), false);
        widgets::list(ui, false, |ui| {
            for (idx, item) in matching_flatpaks.iter().enumerate() {
                ui.push_id(("installed-fp", &item.id), |ui| {
                    widgets::row(
                        ui,
                        idx == 0,
                        false,
                        |ui| {
                            app_icons::paint_app_icon(
                                ui,
                                &mut state.icon_cache,
                                &item.id,
                                &item.name,
                                size::TILE,
                            );
                        },
                        |ui| {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = space::XS;
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = space::MD;
                                    widgets::label_line(ui, &item.name, Txt::Label, t.text);
                                    widgets::badge(ui, "Flatpak", Tone::Neutral, None);
                                    if !item.version.is_empty() {
                                        widgets::badge(ui, &item.version, Tone::Neutral, None);
                                    }
                                });
                                widgets::label(ui, &item.id, Txt::Mono, t.text_muted);
                            });
                        },
                        |ui| {
                            let label =
                                i18n.fmt(I18nKey::GUI_SW_REMOVE_ITEM, &[("name", &item.name)]);
                            let resp =
                                widgets::button(ui, &label, None, Kind::Ghost, Size::Small);
                            if resp.clicked() {
                                action = SoftwarePageAction::UninstallFlatpak(item.id.clone());
                            }
                        },
                    );
                });
            }
        });
    }

    if state.source_filter.includes_apt() && !matching_apt.is_empty() {
        shown_any = true;
        widgets::section_cap(ui, i18n.get(I18nKey::GUI_SW_INSTALLED_APT_CAP), false);
        let total = matching_apt.len();
        let slice = &matching_apt[..total.min(MAX_VISIBLE_INSTALLED_ROWS)];
        widgets::list(ui, false, |ui| {
            for (idx, item) in slice.iter().enumerate() {
                ui.push_id(("installed-apt", &item.id), |ui| {
                    widgets::row(
                        ui,
                        idx == 0,
                        false,
                        |ui| {
                            app_icons::paint_app_icon(
                                ui,
                                &mut state.icon_cache,
                                &item.id,
                                &item.name,
                                size::TILE,
                            );
                        },
                        |ui| {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = space::XS;
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = space::MD;
                                    widgets::label_line(ui, &item.name, Txt::Label, t.text);
                                    widgets::badge(ui, "APT", Tone::Neutral, None);
                                    if !item.version.is_empty() {
                                        widgets::badge(ui, &item.version, Tone::Neutral, None);
                                    }
                                });
                            });
                        },
                        |ui| {
                            let label = format!("Remove {}", item.id);
                            let resp =
                                widgets::button(ui, &label, None, Kind::Ghost, Size::Small);
                            if resp.clicked() {
                                action = SoftwarePageAction::RemoveApt(item.id.clone());
                            }
                        },
                    );
                });
            }
        });
        if total > MAX_VISIBLE_INSTALLED_ROWS {
            widgets::label(
                ui,
                format!(
                    "Showing first {MAX_VISIBLE_INSTALLED_ROWS} of {total} packages. Type in the filter box above to narrow the list."
                ),
                Txt::Small,
                t.text_muted,
            );
        }
    }

    if !shown_any {
        widgets::notice(ui, Tone::Info, Icon::Search, |ui| {
            widgets::label(
                ui,
                "No installed software matches the current filter.",
                Txt::Body,
                t.text_muted,
            );
        });
    }

    action
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT as _, Queryable as _};

    fn assert_all_controls_named<T>(h: &Harness<'_, T>) {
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
    fn software_page_renders_apt_and_flatpak_without_curated_duplicate() {
        let model = SoftwarePageModel {
            debian_installed_count: 1482,
            flatpak_system_count: 2,
            flatpak_available: true,
            installed_flatpaks: vec![InstalledSoftwareItem {
                id: "org.gimp.GIMP".to_owned(),
                name: "GIMP".to_owned(),
                version: "stable".to_owned(),
                origin: "flathub".to_owned(),
            }],
            installed_apt_apps: vec![InstalledSoftwareItem {
                id: "btop".to_owned(),
                name: "btop".to_owned(),
                version: "1.4.0-1".to_owned(),
                origin: "APT".to_owned(),
            }],
        };
        let mut state = SoftwarePageState::default();

        let mut h = Harness::builder()
            .with_size([960.0, 1000.0])
            .build_ui(move |ui| {
                let action = show_software_page(ui, &model, &mut state);
                assert_eq!(action, SoftwarePageAction::None);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Update all Flatpaks")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::TextInput, "Search APT and Flatpak software")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Tab, "Search & Install")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Tab, "Installed").is_some());
        assert!(
            h.query_by_label_contains("APT packages installed: 1482")
                .is_some()
        );
        assert!(h.query_by_label_contains("System Flatpaks: 2").is_some());
        assert!(
            h.query_by_label_contains("Curated application catalog")
                .is_none(),
            "Curated catalog must not be duplicated on the Software page"
        );
        assert!(
            h.query_by_label_contains("--system").is_none(),
            "user-facing software page labels must not expose raw --system flags"
        );
    }

    #[test]
    fn software_page_renders_combined_apt_and_flatpak_search_results() {
        let model = SoftwarePageModel {
            debian_installed_count: 900,
            flatpak_system_count: 1,
            flatpak_available: true,
            installed_flatpaks: vec![],
            installed_apt_apps: vec![],
        };
        let mut state = SoftwarePageState {
            query: "gimp".to_owned(),
            last_search_query: Some("gimp".to_owned()),
            apt_results: vec![
                AptSearchHit {
                    package: "gimp".to_owned(),
                    summary: "GNU Image Manipulation Program".to_owned(),
                    installed: false,
                },
                AptSearchHit {
                    package: "btop".to_owned(),
                    summary: "Resource monitor".to_owned(),
                    installed: true,
                },
            ],
            flatpak_results: vec![FlatpakSearchHit {
                name: "GIMP".to_owned(),
                description: "Create images and edit photographs".to_owned(),
                app_id: "org.gimp.GIMP".to_owned(),
                version: "3.0.2".to_owned(),
                branch: "stable".to_owned(),
                remotes: "flathub".to_owned(),
            }],
            ..SoftwarePageState::default()
        };

        let mut h = Harness::builder()
            .with_size([960.0, 1000.0])
            .build_ui(move |ui| {
                let _ = show_software_page(ui, &model, &mut state);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Button, "Install GIMP")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Install gimp")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Remove btop")
                .is_some()
        );
    }

    #[test]
    fn software_page_installed_tab_filters_items() {
        let model = SoftwarePageModel {
            debian_installed_count: 900,
            flatpak_system_count: 1,
            flatpak_available: true,
            installed_flatpaks: vec![InstalledSoftwareItem {
                id: "com.valvesoftware.Steam".to_owned(),
                name: "Steam".to_owned(),
                version: "stable".to_owned(),
                origin: "flathub".to_owned(),
            }],
            installed_apt_apps: vec![InstalledSoftwareItem {
                id: "fastfetch".to_owned(),
                name: "fastfetch".to_owned(),
                version: "2.40.0-1".to_owned(),
                origin: "APT".to_owned(),
            }],
        };
        let mut state = SoftwarePageState {
            tab: SoftwareTab::Installed,
            installed_filter: "fast".to_owned(),
            ..SoftwarePageState::default()
        };

        let mut h = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let _ = show_software_page(ui, &model, &mut state);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Button, "Remove fastfetch")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Remove Steam")
                .is_none()
        );
    }

    #[test]
    fn software_compact_cards_multiselect_shows_count_only_and_emits_batch_install() {
        let model = SoftwarePageModel {
            debian_installed_count: 900,
            flatpak_system_count: 0,
            flatpak_available: true,
            installed_flatpaks: Vec::new(),
            installed_apt_apps: Vec::new(),
        };
        let state = SoftwarePageState {
            tab: SoftwareTab::Search,
            last_search_query: Some("media".to_owned()),
            apt_results: vec![AptSearchHit {
                package: "vlc".to_owned(),
                summary: "multimedia player and streamer".to_owned(),
                installed: false,
            }],
            flatpak_results: vec![FlatpakSearchHit {
                name: "GIMP".to_owned(),
                description: "Create images and edit photographs".to_owned(),
                app_id: "org.gimp.GIMP".to_owned(),
                version: "3.0".to_owned(),
                branch: "stable".to_owned(),
                remotes: "flathub".to_owned(),
            }],
            ..SoftwarePageState::default()
        };

        let mut h = Harness::builder().with_size([1024.0, 820.0]).build_ui_state(
            move |ui, (st, last_act): &mut (SoftwarePageState, SoftwarePageAction)| {
                let act = show_software_page(ui, &model, st);
                if act != SoftwarePageAction::None {
                    *last_act = act;
                }
            },
            (state, SoftwarePageAction::None),
        );
        h.run_steps(2);
        assert_all_controls_named(&h);

        // Floating bar is completely absent when nothing is selected.
        assert!(h.query_by_label("1 app selected").is_none());
        assert!(h.query_by_label("2 apps selected").is_none());

        // Select both compact cards via their top-right light-box checkboxes.
        h.get_by_role_and_label(Role::CheckBox, "Select vlc").click();
        h.run_steps(2);
        assert!(h.query_by_label("1 app selected").is_some());

        h.get_by_role_and_label(Role::CheckBox, "Select GIMP").click();
        h.run_steps(2);
        assert!(h.query_by_label("2 apps selected").is_some());

        // Click the floating bottom-center Install button.
        h.get_by_role_and_label(Role::Button, "Install 2 apps")
            .click();
        h.run_steps(2);

        assert_eq!(
            h.state().1,
            SoftwarePageAction::InstallBatch {
                apt_packages: vec!["vlc".to_owned()],
                flatpak_apps: vec!["org.gimp.GIMP".to_owned()],
            }
        );
        assert!(h.state().0.selected_apt.is_empty());
        assert!(h.state().0.selected_flatpak.is_empty());
    }

    #[test]
    fn software_cards_height_converges_and_never_grows_across_clicks_and_repaints() {
        let model = SoftwarePageModel {
            debian_installed_count: 900,
            flatpak_system_count: 0,
            flatpak_available: true,
            installed_flatpaks: Vec::new(),
            installed_apt_apps: Vec::new(),
        };
        let state = SoftwarePageState {
            tab: SoftwareTab::Search,
            last_search_query: Some("office".to_owned()),
            apt_results: vec![
                AptSearchHit {
                    package: "libreoffice".to_owned(),
                    summary: "office productivity suite".to_owned(),
                    installed: false,
                },
                AptSearchHit {
                    package: "libreoffice-writer".to_owned(),
                    summary: "word processor for LibreOffice with extended formatting tools"
                        .to_owned(),
                    installed: false,
                },
            ],
            flatpak_results: vec![
                FlatpakSearchHit {
                    name: "LibreOffice".to_owned(),
                    description: "The LibreOffice productivity suite".to_owned(),
                    app_id: "org.libreoffice.LibreOffice".to_owned(),
                    version: "26.8.3.1".to_owned(),
                    branch: "stable".to_owned(),
                    remotes: "flathub".to_owned(),
                },
                FlatpakSearchHit {
                    name: "ONLYOFFICE Desktop Editors".to_owned(),
                    description: "Office productivity suite".to_owned(),
                    app_id: "org.onlyoffice.desktopeditors".to_owned(),
                    version: "10.0.0".to_owned(),
                    branch: "stable".to_owned(),
                    remotes: "flathub".to_owned(),
                },
            ],
            ..SoftwarePageState::default()
        };

        let mut h = Harness::builder().with_size([1180.0, 820.0]).build_ui_state(
            move |ui, st: &mut SoftwarePageState| {
                let _ = show_software_page(ui, &model, st);
            },
            state,
        );
        h.run_steps(3);
        let fp_row_key = Id::unique((
            "software-fp-card-row",
            0usize,
            3usize,
            vec!["org.libreoffice.LibreOffice", "org.onlyoffice.desktopeditors"],
        ))
        .with("height");
        let apt_row_key = Id::unique((
            "software-apt-card-row",
            0usize,
            3usize,
            vec!["libreoffice", "libreoffice-writer"],
        ))
        .with("height");

        let fp_h0 = h
            .ctx
            .data(|d| d.get_temp::<f32>(fp_row_key))
            .expect("flatpak row height recorded");
        let apt_h0 = h
            .ctx
            .data(|d| d.get_temp::<f32>(apt_row_key))
            .expect("apt row height recorded");
        assert!(fp_h0 < 260.0, "flatpak card height should stay compact, got {fp_h0}");
        assert!(apt_h0 < 240.0, "apt card height should stay compact, got {apt_h0}");

        // Repeatedly click and step frames — cards must NEVER grow.
        for _ in 0..8 {
            h.get_by_role_and_label(Role::CheckBox, "Select LibreOffice")
                .click();
            h.step();
            h.step();
        }
        let fp_h1 = h
            .ctx
            .data(|d| d.get_temp::<f32>(fp_row_key))
            .expect("flatpak row height after clicks");
        let apt_h1 = h
            .ctx
            .data(|d| d.get_temp::<f32>(apt_row_key))
            .expect("apt row height after clicks");
        assert!(
            (fp_h1 - fp_h0).abs() <= 1.0,
            "flatpak card grew from {fp_h0} to {fp_h1}"
        );
        assert!(
            (apt_h1 - apt_h0).abs() <= 1.0,
            "apt card grew from {apt_h0} to {apt_h1}"
        );
    }
}
