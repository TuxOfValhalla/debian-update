//! Read-only Curated Apps & External Sources page (D39, D40, D50, D58).
//!
//! Presents the 4-tier source trust ranking, optional Hyprland + Noctalia v5
//! session readiness and non-destructive configuration preview, configured
//! signed external repositories (`extrepo`), installed third-party `deb-get`
//! packages with explicit warnings for unverified direct downloads, and the
//! curated application catalog (Ranks 1–4). Strictly read-only: interactive
//! controls return [`CuratedPageAction`] intent values and never execute shell
//! commands. Every colour comes from [`theme::Tokens`].

use std::collections::{BTreeMap, BTreeSet};

use debian_update_core::curated::{
    self as core_curated, CURATED_INSTALL_OPEN, CuratedApp, CuratedCategory, CuratedConfigProfile,
    GpuProfile, HyprlandComponentStatus, HyprlandSessionReadiness, ResolveArchiveInfo,
    ResolveEdition, SourceRank, UserConfigAction, UserConfigDeployPlan,
};
use debian_update_core::curated_apps::{
    CuratedAppSpec, CuratedAppView, DmemCgroupProbe, IsolationStrategy,
};
use debian_update_core::extrepo::{DebGetOrigin, DebGetPackage, ExtrepoEntry};
use debian_update_core::noctalia_sync::{
    DEFAULT_HYPRLAND_REFERENCE, HyprlandNoctaliaPairing, PairingVerdict,
};
use eframe::egui::{
    self, Align, Align2, Area, CornerRadius, Frame, Id, Key, Layout, Margin, Modifiers, Order,
    Role, Sense, Shadow, Stroke, TextEdit, Ui, WidgetInfo, vec2,
};

use super::{body, head};
use crate::help_card::{self, HelpCardSpec};
use crate::app_icons::{self, AppIconCache};
use crate::icons::{self, Icon};
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, FloatingInstallAction, Kind, Size, Tone, Txt};

/// Intent returned by [`show_curated_page`] and [`show_curated_page_with_desktop`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CuratedPageAction {
    /// No action triggered this frame.
    None,
    /// User requested a fresh read-only scan of external repositories and `deb-get` packages.
    Refresh,
    /// User requested searching the signed external repository catalog.
    SearchCatalog,
    /// User requested the 1-flow Hyprland + Noctalia v5 install/build via the privileged helper.
    InstallHyprlandNoctalia,
    /// User requested deploying the opinionated `$HOME/.config` Hyprland + Noctalia config
    /// with `.bak` backups for existing user files.
    DeployHyprlandConfig,
    /// User confirmed applying a curated configuration profile from the Config preview modal.
    ApplyCuratedConfig { app_id: &'static str },
    /// User requested checking GitHub for the latest Noctalia v5 release tag.
    CheckNoctaliaLatest,
    /// User requested 1-click official native Epic Games Launcher `.deb` installation (no Flatpak).
    InstallEpicGamesLauncher,
    /// User requested 1-click CachyOS MangoHud (64-bit + 32-bit) repackaged `.deb` installation.
    InstallCachyosMangohud,
    /// User requested 1-click GPG+SHA-256 verified CachyOS app repackaged `.deb` installation
    /// (GOverlay, Faugus Launcher, Heroic Games Launcher, Lutris, or ProtonPlus).
    InstallCachyosApp(crate::actions::CachyosCuratedApp),
    /// User requested installing one or more curated Rank 1 Debian APT packages.
    InstallApt {
        id: &'static str,
        packages: Vec<String>,
    },
    /// User requested removing one or more installed Debian APT packages.
    RemoveApt {
        id: &'static str,
        packages: Vec<String>,
    },
    /// User requested installing a system-wide (`--system`) Flatpak application.
    InstallFlatpak { id: &'static str, app_id: String },
    /// User requested removing a system-wide (`--system`) Flatpak application.
    RemoveFlatpak { id: &'static str, app_id: String },
    /// User requested installing/updating a curated GitHub Releases AppImage (e.g. Norse Vecpixel).
    InstallCuratedAppImage { id: &'static str },
    /// User requested removing a managed curated AppImage and its `.desktop` entry.
    RemoveCuratedAppImage {
        id: &'static str,
        desktop_id: String,
    },
    /// User requested viewing setup/isolation guidance for a gated or user-downloaded app.
    ShowAppGuide {
        id: &'static str,
        title: String,
        body: String,
    },
    /// User requested batch-installing multiple selected curated apps.
    InstallBatch(Vec<CuratedPageAction>),
}

/// Read-only installed state for curated Debian APT packages, system Flatpaks, and `/opt` bundles.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CuratedInstalledState {
    /// Installed Debian APT packages (`name` and `name:i386` -> installed version).
    pub apt_packages: BTreeMap<String, String>,
    /// Installed system-wide (`--system`) Flatpak application IDs.
    pub flatpak_apps: BTreeSet<String>,
    /// Present `/opt/norse-apps/<id>` bundles (and `"davinci-resolve"` when `/opt/resolve/bin/resolve` exists).
    pub opt_bundles: BTreeSet<String>,
    /// Installed curated user AppImages (`curated app id` -> version or filename label).
    pub appimage_apps: BTreeMap<String, String>,
    /// True when `i386` multiarch is enabled in dpkg (used to pair `mangohud:i386`).
    pub i386_enabled: bool,
    /// True when `/usr/bin/flatpak` is available on the host.
    pub flatpak_available: bool,
}

/// Optional Hyprland + Noctalia v5 desktop readiness and configuration preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyprlandDesktopOverview {
    /// Extended session readiness report from
    /// [`debian_update_core::curated::assess_hyprland_session_readiness`].
    pub readiness: HyprlandSessionReadiness,
    /// Detected GPU topology used to plan Hyprland hardware drop-ins.
    pub gpu_profile: GpuProfile,
    /// Optional non-destructive user configuration deployment preview from
    /// [`debian_update_core::curated::plan_user_config_deploy`].
    pub deploy_plan: Option<UserConfigDeployPlan>,
    /// Live or baseline Hyprland <-> Noctalia v5 version pairing assessment.
    pub pairing: HyprlandNoctaliaPairing,
    /// True while a background GitHub release check is in flight.
    pub checking_noctalia_latest: bool,
    /// True while the 1-flow Hyprland + Noctalia build/install is running in the background.
    pub installing_hyprland_noctalia: bool,
    /// Optional error message from the most recent Noctalia upstream check.
    pub noctalia_check_error: Option<String>,
}

/// Companion view model for [`show_curated_page_with_desktop`].
#[derive(Clone, Debug)]
pub struct CuratedOverviewModel<'a> {
    /// Configured signed external repositories (`extrepo`).
    pub extrepos: &'a [ExtrepoEntry],
    /// Installed third-party `deb-get` packages.
    pub debget_pkgs: &'a [DebGetPackage],
    /// Optional Hyprland + Noctalia v5 session readiness and deployment preview.
    pub desktop: Option<HyprlandDesktopOverview>,
    /// Curated application catalog entries to highlight (Ranks 1–4).
    pub catalog: &'a [CuratedApp],
    /// Desktop-filtered curated gaming, GPU control, and VRAM-booster applications.
    pub gaming_apps: Vec<CuratedAppView>,
    /// Passive kernel `dmem` cgroup controller and GPU driver readiness probe.
    pub dmem_probe: Option<DmemCgroupProbe>,
    /// Read-only installed state used to show Installed / Install / Remove / Replace controls.
    pub installed: CuratedInstalledState,
}

impl<'a> CuratedOverviewModel<'a> {
    /// Builds a default model backed by the static curated application catalog.
    pub fn new(extrepos: &'a [ExtrepoEntry], debget_pkgs: &'a [DebGetPackage]) -> Self {
        Self {
            extrepos,
            debget_pkgs,
            desktop: None,
            catalog: core_curated::catalog(),
            gaming_apps: Vec::new(),
            dmem_probe: None,
            installed: CuratedInstalledState::default(),
        }
    }

    /// Attaches a Hyprland + Noctalia v5 readiness and deployment overview.
    pub fn with_desktop(mut self, desktop: HyprlandDesktopOverview) -> Self {
        self.desktop = Some(desktop);
        self
    }

    /// Attaches environment-filtered curated gaming/GPU/VRAM-booster views and optional `dmem`
    /// cgroup probe state.
    pub fn with_gaming_apps(
        mut self,
        gaming_apps: Vec<CuratedAppView>,
        dmem_probe: Option<DmemCgroupProbe>,
    ) -> Self {
        self.gaming_apps = gaming_apps;
        self.dmem_probe = dmem_probe;
        self
    }

    /// Attaches read-only installed APT, Flatpak (`--system`), and `/opt` bundle state.
    pub fn with_installed(mut self, installed: CuratedInstalledState) -> Self {
        self.installed = installed;
        self
    }
}

/// Persistent UI state for the Curated Apps & External Sources page.
#[derive(Debug, Default)]
pub struct CuratedPageState {
    /// Active category filter (`None` shows all categories).
    pub category: Option<CuratedCategory>,
    /// Case-insensitive search query filtering curated cards by name, summary, or source.
    pub search_query: String,
    /// When true, show only installed curated apps.
    pub installed_only: bool,
    /// Active curated config preview modal profile ID, if open.
    pub config_modal_app_id: Option<&'static str>,
    /// Selected curated app IDs for multi-app batch installation.
    pub selected_ids: BTreeSet<&'static str>,
    /// Bounded read-only cache of decoded application icons.
    pub icon_cache: AppIconCache,
}

/// Renders the read-only Curated Apps & External Sources page.
pub fn show_curated_page(
    ui: &mut Ui,
    extrepos: &[ExtrepoEntry],
    debget_pkgs: &[DebGetPackage],
) -> CuratedPageAction {
    let model = CuratedOverviewModel::new(extrepos, debget_pkgs);
    show_curated_page_with_desktop(ui, &model)
}

/// Renders the Curated Apps & External Sources page with optional Hyprland +
/// Noctalia v5 readiness, GPU profile summary, `.bak-*` backup preview, and
/// deduplicated curated catalog cards.
pub fn show_curated_page_with_desktop(
    ui: &mut Ui,
    model: &CuratedOverviewModel<'_>,
) -> CuratedPageAction {
    thread_local! {
        static FALLBACK_ICON_CACHE: std::cell::RefCell<AppIconCache> =
            std::cell::RefCell::new(AppIconCache::default());
    }
    let cat_id = Id::unique("curated-category-filter");
    let query_id = Id::unique("curated-search-query");
    let inst_id = Id::unique("curated-installed-only");
    let modal_id = Id::unique("curated-config-modal-id");
    let sel_id = Id::unique("curated-selected-ids");
    let mut category = ui.data(|d| d.get_temp::<Option<CuratedCategory>>(cat_id)).flatten();
    let mut search_query = ui
        .data(|d| d.get_temp::<String>(query_id))
        .unwrap_or_default();
    let mut installed_only = ui.data(|d| d.get_temp::<bool>(inst_id)).unwrap_or(false);
    let mut config_modal_app_id = ui
        .data(|d| d.get_temp::<Option<&'static str>>(modal_id))
        .flatten();
    let mut selected_ids = ui
        .data(|d| d.get_temp::<BTreeSet<&'static str>>(sel_id))
        .unwrap_or_default();
    let action = FALLBACK_ICON_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        show_curated_page_inner(
            ui,
            model,
            &mut category,
            &mut search_query,
            &mut installed_only,
            &mut config_modal_app_id,
            &mut selected_ids,
            &mut cache,
        )
    });
    ui.data_mut(|d| {
        d.insert_temp(cat_id, category);
        d.insert_temp(query_id, search_query);
        d.insert_temp(inst_id, installed_only);
        d.insert_temp(modal_id, config_modal_app_id);
        d.insert_temp(sel_id, selected_ids);
    });
    action
}

/// Renders the Curated Apps & External Sources page with caller-managed
/// [`CuratedPageState`] (category filter, search query, installed-only toggle,
/// config preview modal state, multiselect state, and [`AppIconCache`]).
pub fn show_curated_page_with_state(
    ui: &mut Ui,
    model: &CuratedOverviewModel<'_>,
    state: &mut CuratedPageState,
) -> CuratedPageAction {
    show_curated_page_inner(
        ui,
        model,
        &mut state.category,
        &mut state.search_query,
        &mut state.installed_only,
        &mut state.config_modal_app_id,
        &mut state.selected_ids,
        &mut state.icon_cache,
    )
}

#[allow(clippy::too_many_arguments)]
fn show_curated_page_inner(
    ui: &mut Ui,
    model: &CuratedOverviewModel<'_>,
    selected_category: &mut Option<CuratedCategory>,
    search_query: &mut String,
    installed_only: &mut bool,
    config_modal_app_id: &mut Option<&'static str>,
    selected_ids: &mut BTreeSet<&'static str>,
    icon_cache: &mut AppIconCache,
) -> CuratedPageAction {
    let t = theme::tokens_of(ui);
    let mut action = CuratedPageAction::None;

    head(
        ui,
        "Curated apps and external sources",
        Some(
            "Verified gaming, desktop, and performance tools for Debian testing/sid, with one-click curated configs where relevant.",
        ),
        |ui| {
            // Right-to-left layout: first button added appears rightmost.
            let refresh =
                widgets::button(ui, "Refresh", Some(Icon::Restart), Kind::Ghost, Size::Small);
            help_card::attach(
                &refresh,
                &HelpCardSpec {
                    title: "Refresh curated catalog".to_owned(),
                    plain_summary: "Re-scans installed APT, Flatpak, /opt bundles, extrepo sources, and Hyprland desktop readiness.".to_owned(),
                    badges: vec!["Read-only".to_owned()],
                    tech_detail: None,
                    related_command: None,
                },
            );
            if refresh.clicked() {
                action = CuratedPageAction::Refresh;
            }
            let search = widgets::button(
                ui,
                "Search catalog",
                Some(Icon::Search),
                Kind::Normal,
                Size::Small,
            );
            help_card::attach(
                &search,
                &HelpCardSpec {
                    title: "Search full software catalog".to_owned(),
                    plain_summary: "Opens the Software page to search all Debian APT packages and Flathub Flatpaks.".to_owned(),
                    badges: vec!["Navigation".to_owned()],
                    tech_detail: None,
                    related_command: None,
                },
            );
            if search.clicked() {
                action = CuratedPageAction::SearchCatalog;
            }
        },
    );

    let entries = build_unified_entries(model);
    let nvidia_present = model.desktop.as_ref().is_some_and(|d| {
        matches!(
            d.gpu_profile,
            GpuProfile::SingleNvidia | GpuProfile::HybridNvidia { .. }
        )
    });
    // Prune stale selections (e.g. apps that were just installed or removed from the catalog)
    // so the floating batch-install bar never displays outdated counts.
    let batch_installable_ids: BTreeSet<&'static str> = entries
        .iter()
        .filter_map(|entry| {
            let ctrl = match entry.source {
                UnifiedEntrySource::Catalog(app) => {
                    catalog_row_control(app, &model.installed, nvidia_present)
                }
                UnifiedEntrySource::ExtraGaming(view) => gaming_row_control(view, &model.installed),
            };
            is_batch_installable_curated(&ctrl).then_some(entry.id)
        })
        .collect();
    selected_ids.retain(|id| batch_installable_ids.contains(id));

    body(ui, "curated-page", |ui| {
        if let Some(desktop) = &model.desktop
            && let Some(a) = show_hyprland_desktop_section(ui, desktop, config_modal_app_id, &t)
        {
            action = a;
        }
        let has_catalog = !entries.is_empty();
        if has_catalog {
            if let Some(a) = show_unified_catalog_section(
                ui,
                &entries,
                selected_category,
                search_query,
                installed_only,
                config_modal_app_id,
                selected_ids,
                icon_cache,
                &model.installed,
                nvidia_present,
                model.desktop.is_none(),
                &t,
            ) {
                action = a;
            }
        }
        show_trust_ranking(ui, &t, model.desktop.is_none() && !has_catalog);
        show_extrepo_section(ui, model.extrepos, &t);
        show_debget_section(ui, model.debget_pkgs, &t);
        if !selected_ids.is_empty() {
            ui.add_space(76.0);
        }
    });

    if config_modal_app_id.is_none() {
        match widgets::floating_install_bar(
            ui.ctx(),
            Id::unique("curated-floating-install-bar"),
            selected_ids.len(),
        ) {
            FloatingInstallAction::None => {}
            FloatingInstallAction::Clear => {
                selected_ids.clear();
            }
            FloatingInstallAction::Install => {
                let mut batch = Vec::new();
                for entry in &entries {
                    if !selected_ids.contains(entry.id) {
                        continue;
                    }
                    let ctrl = match entry.source {
                        UnifiedEntrySource::Catalog(app) => {
                            catalog_row_control(app, &model.installed, nvidia_present)
                        }
                        UnifiedEntrySource::ExtraGaming(view) => {
                            gaming_row_control(view, &model.installed)
                        }
                    };
                    if is_batch_installable_curated(&ctrl) {
                        batch.push(ctrl.action);
                    }
                }
                selected_ids.clear();
                if !batch.is_empty() {
                    action = CuratedPageAction::InstallBatch(batch);
                }
            }
        }
    }

    if let Some(app_id) = *config_modal_app_id
        && let Some(profile) = core_curated::curated_config_profile(app_id)
    {
        match show_curated_config_modal(ui.ctx(), profile) {
            ConfigModalOutcome::Open => {}
            ConfigModalOutcome::Cancel => {
                *config_modal_app_id = None;
            }
            ConfigModalOutcome::Apply => {
                *config_modal_app_id = None;
                action = CuratedPageAction::ApplyCuratedConfig { app_id: profile.id };
            }
        }
    }

    action
}

fn expander_open(ui: &Ui, id: Id) -> bool {
    ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(false)
}

fn toggle_expander(ui: &Ui, id: Id, current: bool) {
    ui.data_mut(|d| d.insert_temp(id, !current));
}

fn gpu_profile_summary(profile: &GpuProfile) -> &'static str {
    match profile {
        GpuProfile::SingleNvidia => "GPU profile: Single NVIDIA",
        GpuProfile::HybridNvidia { .. } => {
            "GPU profile: Hybrid NVIDIA (iGPU compositor, dGPU offload)"
        }
        GpuProfile::Amd => "GPU profile: AMD (Mesa)",
        GpuProfile::Intel => "GPU profile: Intel (Mesa)",
    }
}

fn component_detail_line(comp: &HyprlandComponentStatus) -> String {
    if comp.present {
        format!("{}: {}", comp.role, comp.installed_matches.join(", "))
    } else {
        format!(
            "{}: missing (expected one of: {})",
            comp.role,
            comp.candidates.join(", ")
        )
    }
}

fn pairing_verdict_badge(verdict: PairingVerdict) -> (&'static str, Tone, Option<Icon>) {
    match verdict {
        PairingVerdict::Aligned => ("Pairing aligned", Tone::Ok, Some(Icon::Check)),
        PairingVerdict::UpdateRecommended => ("Update recommended", Tone::Info, Some(Icon::Update)),
        PairingVerdict::MinorSkewWarn => ("Minor skew", Tone::Warn, Some(Icon::Info)),
        PairingVerdict::MajorMismatch => ("Major mismatch", Tone::Bad, Some(Icon::Bug)),
    }
}

fn show_hyprland_desktop_section(
    ui: &mut Ui,
    desktop: &HyprlandDesktopOverview,
    config_modal_app_id: &mut Option<&'static str>,
    t: &Tokens,
) -> Option<CuratedPageAction> {
    let mut triggered = None;
    widgets::section_cap(ui, "Hyprland + Noctalia v5", true);

    let r = &desktop.readiness;
    let hyprland_installed = r
        .base
        .components
        .iter()
        .any(|c| c.role == "compositor" && c.present)
        || desktop.pairing.installed_hyprland.is_some();
    let not_installed = !hyprland_installed && !r.noctalia_present;

    let kms_off = r.nvidia_drm_modeset_enabled == Some(false);
    let has_critical = !not_installed && (!r.base.critical_guard_warnings.is_empty() || kms_off);
    let has_alerts =
        !not_installed && (!r.missing.is_empty() || !r.warnings.is_empty() || !r.session_ready);

    let tile_tone = if not_installed {
        Tone::Neutral
    } else if has_critical {
        Tone::Bad
    } else if has_alerts {
        Tone::Warn
    } else {
        Tone::Ok
    };

    let (badge_text, badge_tone, badge_icon) = if not_installed {
        ("Not installed", Tone::Neutral, None)
    } else if kms_off {
        ("NVIDIA KMS off", Tone::Bad, Some(Icon::Gpu))
    } else if !r.session_ready {
        ("Attention needed", Tone::Warn, Some(Icon::Info))
    } else if !r.warnings.is_empty() {
        ("Warning", Tone::Warn, Some(Icon::Info))
    } else {
        ("Ready", Tone::Ok, Some(Icon::Check))
    };
    let (pairing_label, pairing_tone, pairing_icon) =
        pairing_verdict_badge(desktop.pairing.verdict);

    let details_id = Id::unique("curated-hyprland-noctalia-details");
    let open = expander_open(ui, details_id);

    ui.push_id("curated-hyprland-card", |ui| {
        widgets::card(ui, widgets::pad(), radius::LG, |ui| {
            ui.spacing_mut().item_spacing.y = space::MD;

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = space::LG;
                widgets::tile(ui, Icon::Layers, tile_tone, false, size::TILE);

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    if widgets::expander(ui, "Details", open).clicked() {
                        toggle_expander(ui, details_id, open);
                    }

                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::MD;
                            widgets::label_line(ui, "Hyprland + Noctalia v5", Txt::Title, t.text);
                            widgets::badge(ui, badge_text, badge_tone, badge_icon);
                            if !not_installed {
                                widgets::badge(ui, pairing_label, pairing_tone, pairing_icon);
                            }
                        });
                        widgets::label(
                            ui,
                            gpu_profile_summary(&desktop.gpu_profile),
                            Txt::Small,
                            t.text_muted,
                        );
                    });
                });
            });

            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                let hypr_ver = desktop
                    .pairing
                    .installed_hyprland
                    .as_deref()
                    .unwrap_or(DEFAULT_HYPRLAND_REFERENCE);
                widgets::label(
                    ui,
                    format!("Hyprland {hypr_ver} (Debian main, Rank 1)"),
                    Txt::Small,
                    t.text,
                );
                let noctalia_line = match (
                    desktop.pairing.installed_noctalia.as_deref(),
                    desktop.pairing.latest_upstream_tag.as_deref(),
                ) {
                    (Some(inst), Some(tag)) => format!(
                        "Noctalia v{} (installed: {inst}, latest upstream: {tag}, mmdebstrap .deb, Rank 3)",
                        desktop.pairing.target_noctalia
                    ),
                    (Some(inst), None) => format!(
                        "Noctalia v{} (installed: {inst}, pinned release, mmdebstrap .deb, Rank 3)",
                        desktop.pairing.target_noctalia
                    ),
                    (None, Some(tag)) => format!(
                        "Noctalia v{} (latest upstream: {tag}, mmdebstrap .deb, Rank 3)",
                        desktop.pairing.target_noctalia
                    ),
                    (None, None) => format!(
                        "Noctalia v{} (github.com/noctalia-dev/noctalia pinned release tag, built cleanly in mmdebstrap .deb, Rank 3)",
                        desktop.pairing.target_noctalia
                    ),
                };
                widgets::label(ui, noctalia_line, Txt::Small, t.text);
                if not_installed {
                    widgets::label(
                        ui,
                        "Hyprland is not currently installed.",
                        Txt::Small,
                        t.text_muted,
                    );
                    if desktop.pairing.latest_upstream_tag.is_some() {
                        widgets::label(ui, &desktop.pairing.summary, Txt::Small, t.text_muted);
                    }
                } else if desktop.pairing.latest_upstream_tag.is_some()
                    || desktop.pairing.verdict != PairingVerdict::Aligned
                {
                    widgets::label(ui, &desktop.pairing.summary, Txt::Small, t.text_muted);
                }
                if let Some(err) = desktop.noctalia_check_error.as_deref() {
                    widgets::label(
                        ui,
                        format!("Noctalia release check failed: {err}"),
                        Txt::Small,
                        t.danger,
                    );
                }
                widgets::label(
                    ui,
                    "Norse Cursor Type 1 (Norse-Cursor-Type-1, bundled)",
                    Txt::Small,
                    t.text_muted,
                );
            });

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                let install_label = if desktop.installing_hyprland_noctalia {
                    "Installing Hyprland + Noctalia..."
                } else {
                    "Install Hyprland + Noctalia"
                };
                if ui
                    .add_enabled_ui(!desktop.installing_hyprland_noctalia, |ui| {
                        widgets::button(
                            ui,
                            install_label,
                            Some(Icon::Package),
                            Kind::Primary,
                            Size::Small,
                        )
                    })
                    .inner
                    .clicked()
                {
                    triggered = Some(CuratedPageAction::InstallHyprlandNoctalia);
                }
                if ui
                    .add_enabled_ui(!desktop.installing_hyprland_noctalia, |ui| {
                        widgets::button(
                            ui,
                            "Install Hyprland (barebones)",
                            Some(Icon::Package),
                            Kind::Normal,
                            Size::Small,
                        )
                    })
                    .inner
                    .clicked()
                {
                    triggered = Some(CuratedPageAction::InstallApt {
                        id: "hyprland-barebones",
                        packages: vec!["hyprland".to_owned()],
                    });
                }
                if widgets::button(
                    ui,
                    "Config",
                    Some(Icon::Settings),
                    Kind::Normal,
                    Size::Small,
                )
                .on_hover_text("Preview and apply curated Hyprland + Noctalia v5 config with .bak backups")
                .clicked()
                {
                    *config_modal_app_id = Some("hyprland-noctalia");
                }
                let check_label = if desktop.checking_noctalia_latest {
                    "Checking Noctalia..."
                } else {
                    "Check latest Noctalia"
                };
                if ui
                    .add_enabled_ui(!desktop.checking_noctalia_latest, |ui| {
                        widgets::button(
                            ui,
                            check_label,
                            Some(Icon::Globe),
                            Kind::Normal,
                            Size::Small,
                        )
                    })
                    .inner
                    .clicked()
                {
                    triggered = Some(CuratedPageAction::CheckNoctaliaLatest);
                }
            });

            if has_alerts {
                let alert_tone = if has_critical { Tone::Bad } else { Tone::Warn };
                let alert_icon = if has_critical { Icon::Bug } else { Icon::Info };
                widgets::notice(ui, alert_tone, alert_icon, |ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, "Session readiness alerts", Txt::Label, t.text);
                    for item in &r.missing {
                        widgets::label(ui, item, Txt::Small, t.text);
                    }
                    for warn in &r.warnings {
                        widgets::label(ui, warn, Txt::Small, t.text);
                    }
                });
            }

            if open {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;

                    if let GpuProfile::HybridNvidia {
                        igpu_by_path,
                        dgpu_by_path,
                    } = &desktop.gpu_profile
                    {
                        widgets::label(
                            ui,
                            format!("iGPU: {igpu_by_path} | dGPU: {dgpu_by_path}"),
                            Txt::Mono,
                            t.text_muted,
                        );
                    }

                    let session_line = if r.wayland_session_desktop_present {
                        "Wayland session entry: present"
                    } else {
                        "Wayland session entry: missing"
                    };
                    widgets::label(ui, session_line, Txt::Small, t.text_muted);

                    if let Some(modeset) = r.nvidia_drm_modeset_enabled {
                        let kms_line = if modeset {
                            "NVIDIA DRM KMS modeset: enabled"
                        } else {
                            "NVIDIA DRM KMS modeset: disabled (enable nvidia_drm.modeset=1)"
                        };
                        widgets::label(ui, kms_line, Txt::Small, t.text_muted);
                    }

                    for comp in r.base.components.iter().chain(r.extra_components.iter()) {
                        widgets::label(ui, component_detail_line(comp), Txt::Mono, t.text_muted);
                    }

                    if !r.protected_packages.is_empty() {
                        widgets::label(
                            ui,
                            format!("Protected lifeline packages: {}", r.protected_packages.join(", ")),
                            Txt::Small,
                            t.text_muted,
                        );
                    }

                    if let Some(plan) = &desktop.deploy_plan {
                        widgets::label(ui, &plan.summary, Txt::Body, t.text);
                        for file in &plan.files {
                            let line = match &file.action {
                                UserConfigAction::Create => {
                                    format!("Create: {}", file.rel_path)
                                }
                                UserConfigAction::UpdateManaged => {
                                    format!("Update managed: {}", file.rel_path)
                                }
                                UserConfigAction::Unchanged => {
                                    format!("Unchanged: {}", file.rel_path)
                                }
                                UserConfigAction::BackupAndReplace { backup_path } => {
                                    let bak = backup_path
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or(".bak");
                                    format!(
                                        "Backup and replace: {} -> {}",
                                        file.rel_path, bak
                                    )
                                }
                                UserConfigAction::SkipUserOwned { backup_path } => {
                                    let bak = backup_path
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or(".bak");
                                    format!(
                                        "Skip user-owned: {} (backup preview: {})",
                                        file.rel_path, bak
                                    )
                                }
                            };
                            widgets::label(ui, line, Txt::Mono, t.text_muted);
                        }
                    }

                    if !CURATED_INSTALL_OPEN {
                        widgets::label(
                            ui,
                            "Installation actions stay disabled in preview mode until verification passes.",
                            Txt::Small,
                            t.text_muted,
                        );
                    }
                });
            }
        });
    });

    triggered
}

/// Curated gaming/GPU booster IDs hidden from the catalog UI.
const HIDDEN_VRAM_BOOSTERS: &[&str] = &[
    "dmemcg-booster",
    "plasma-foreground-booster",
    "hyprland-focused-booster",
];

const HEROIC_FLATPAK_ID: &str = "com.heroicgameslauncher.hgl";
const LUTRIS_FLATPAK_ID: &str = "net.lutris.Lutris";
const FAUGUS_FLATPAK_ID: &str = "io.github.Faugus.faugus-launcher";
const PROTONPLUS_FLATPAK_ID: &str = "com.vysp3r.ProtonPlus";

struct RowAction {
    button_label: &'static str,
    button_kind: Kind,
    enabled: bool,
    tooltip: String,
    action: CuratedPageAction,
}

struct RowControl {
    installed: bool,
    installed_note: Option<String>,
    button_label: &'static str,
    button_kind: Kind,
    enabled: bool,
    tooltip: String,
    action: CuratedPageAction,
    reinstall: Option<RowAction>,
}

fn is_stale_debian_goverlay(ver: &str) -> bool {
    let bare = ver
        .trim()
        .split_once(':')
        .map(|(_, rest)| rest)
        .unwrap_or(ver.trim());
    bare.starts_with("0.") || bare.starts_with("1.0")
}

fn mangohud_remove_packages(installed: &CuratedInstalledState) -> Vec<String> {
    let mut pkgs = Vec::new();
    if installed.apt_packages.contains_key("mangohud") {
        pkgs.push("mangohud".to_owned());
    }
    if installed.apt_packages.contains_key("mangohud:i386") {
        pkgs.push("mangohud:i386".to_owned());
    }
    if pkgs.is_empty() {
        pkgs.push("mangohud".to_owned());
    }
    pkgs
}

fn format_gaming_app_guide(view: &CuratedAppView) -> String {
    let spec = view.spec;
    let mut lines = vec![
        spec.summary.to_owned(),
        String::new(),
        format!("Delivery strategy: {}", spec.isolation.label()),
        format!("Status: {}", view.status_note),
        format!(
            "Upstream reference: {} ({})",
            spec.cachyos_pkg_ref, spec.debian_version_note
        ),
        format!("Isolation guarantee: {}", spec.zero_frankendebian_note),
    ];
    if let Some(prefix) = spec.private_opt_prefix {
        lines.push(format!("Private prefix: {prefix}"));
    }
    if let Some(wrapper) = spec.wrapper_bin {
        lines.push(format!("Wrapper binary: {wrapper}"));
    }
    if let Some(unit) = spec.systemd_unit {
        lines.push(format!("Systemd unit: {unit}"));
    }
    lines.push(format!("Source: {}", spec.source_url_hint));
    lines.join("\n")
}

fn cachyos_curated_app_row_control(
    app: crate::actions::CachyosCuratedApp,
    flatpak_id: Option<&str>,
    installed: &CuratedInstalledState,
    stale_check: Option<fn(&str) -> bool>,
) -> RowControl {
    let id = app.catalog_id();
    let deb = app.deb_name();
    let label = app.display_name();
    if let Some(ver) = installed.apt_packages.get(deb) {
        let stale = stale_check.is_some_and(|f| f(ver));
        RowControl {
            installed: true,
            installed_note: Some(ver.clone()),
            button_label: if stale { "Replace" } else { "Remove" },
            button_kind: if stale { Kind::Normal } else { Kind::Ghost },
            enabled: true,
            tooltip: if stale {
                format!("Replace stale Debian {deb} ({ver}) with {label} .deb")
            } else {
                format!("Remove {deb} via Debian APT")
            },
            action: if stale {
                CuratedPageAction::InstallCachyosApp(app)
            } else {
                CuratedPageAction::RemoveApt {
                    id,
                    packages: vec![deb.to_owned()],
                }
            },
            reinstall: Some(RowAction {
                button_label: if stale { "Remove" } else { "Reinstall" },
                button_kind: if stale { Kind::Ghost } else { Kind::Normal },
                enabled: true,
                tooltip: if stale {
                    format!("Remove {deb} via Debian APT")
                } else {
                    format!("Download and reinstall {label} .deb")
                },
                action: if stale {
                    CuratedPageAction::RemoveApt {
                        id,
                        packages: vec![deb.to_owned()],
                    }
                } else {
                    CuratedPageAction::InstallCachyosApp(app)
                },
            }),
        }
    } else if let Some(fp) = flatpak_id.filter(|fp| installed.flatpak_apps.contains(*fp)) {
        RowControl {
            installed: true,
            installed_note: Some("Flatpak".to_owned()),
            button_label: "Remove",
            button_kind: Kind::Ghost,
            enabled: installed.flatpak_available,
            tooltip: format!("Remove {fp} from system Flatpaks"),
            action: CuratedPageAction::RemoveFlatpak {
                id,
                app_id: fp.to_owned(),
            },
            reinstall: Some(RowAction {
                button_label: "Install CachyOS",
                button_kind: Kind::Normal,
                enabled: true,
                tooltip: format!("Download and install {label} .deb"),
                action: CuratedPageAction::InstallCachyosApp(app),
            }),
        }
    } else {
        let is_opt = installed.opt_bundles.contains(id);
        RowControl {
            installed: is_opt,
            installed_note: is_opt.then(|| format!("/opt/norse-apps/{id}")),
            button_label: if is_opt { "Install CachyOS" } else { "Install" },
            button_kind: Kind::Normal,
            enabled: true,
            tooltip: format!("Download and install {label} .deb"),
            action: CuratedPageAction::InstallCachyosApp(app),
            reinstall: None,
        }
    }
}

fn gaming_row_control(view: &CuratedAppView, installed: &CuratedInstalledState) -> RowControl {
    let spec: &'static CuratedAppSpec = view.spec;
    match spec.id {
        "mangohud" => {
            if let Some(ver) = installed.apt_packages.get("mangohud") {
                let pkgs = mangohud_remove_packages(installed);
                RowControl {
                    installed: true,
                    installed_note: Some(ver.clone()),
                    button_label: "Remove",
                    button_kind: Kind::Ghost,
                    enabled: true,
                    tooltip: format!("Remove {} via Debian APT", pkgs.join(", ")),
                    action: CuratedPageAction::RemoveApt {
                        id: spec.id,
                        packages: pkgs,
                    },
                    reinstall: Some(RowAction {
                        button_label: "Reinstall",
                        button_kind: Kind::Normal,
                        enabled: true,
                        tooltip: "Download and install CachyOS MangoHud (64-bit + 32-bit) .deb"
                            .to_owned(),
                        action: CuratedPageAction::InstallCachyosMangohud,
                    }),
                }
            } else {
                RowControl {
                    installed: false,
                    installed_note: None,
                    button_label: "Install",
                    button_kind: Kind::Normal,
                    enabled: true,
                    tooltip: "Download and install CachyOS MangoHud (64-bit + 32-bit) .deb"
                        .to_owned(),
                    action: CuratedPageAction::InstallCachyosMangohud,
                    reinstall: None,
                }
            }
        }
        "goverlay" => cachyos_curated_app_row_control(
            crate::actions::CachyosCuratedApp::GOverlay,
            None,
            installed,
            Some(is_stale_debian_goverlay),
        ),
        "heroic" => cachyos_curated_app_row_control(
            crate::actions::CachyosCuratedApp::HeroicGamesLauncher,
            Some(HEROIC_FLATPAK_ID),
            installed,
            None,
        ),
        "lutris" => cachyos_curated_app_row_control(
            crate::actions::CachyosCuratedApp::Lutris,
            Some(LUTRIS_FLATPAK_ID),
            installed,
            None,
        ),
        "faugus-launcher" => cachyos_curated_app_row_control(
            crate::actions::CachyosCuratedApp::FaugusLauncher,
            Some(FAUGUS_FLATPAK_ID),
            installed,
            None,
        ),
        _ => {
            if let Some(ver) = installed.apt_packages.get(spec.id) {
                RowControl {
                    installed: true,
                    installed_note: Some(ver.clone()),
                    button_label: "Remove",
                    button_kind: Kind::Ghost,
                    enabled: true,
                    tooltip: format!("Remove {} via Debian APT", spec.id),
                    action: CuratedPageAction::RemoveApt {
                        id: spec.id,
                        packages: vec![spec.id.to_owned()],
                    },
                    reinstall: Some(RowAction {
                        button_label: "Reinstall",
                        button_kind: Kind::Normal,
                        enabled: true,
                        tooltip: format!("Reinstall curated {} via Debian APT", spec.id),
                        action: CuratedPageAction::InstallApt {
                            id: spec.id,
                            packages: vec![spec.id.to_owned()],
                        },
                    }),
                }
            } else {
                let is_opt = installed.opt_bundles.contains(spec.id);
                RowControl {
                    installed: is_opt,
                    installed_note: is_opt
                        .then(|| spec.private_opt_prefix.unwrap_or("installed").to_owned()),
                    button_label: "Guide",
                    button_kind: Kind::Ghost,
                    enabled: true,
                    tooltip: format!("View setup guidance for {}", spec.display_name),
                    action: CuratedPageAction::ShowAppGuide {
                        id: spec.id,
                        title: spec.display_name.to_owned(),
                        body: format_gaming_app_guide(view),
                    },
                    reinstall: None,
                }
            }
        }
    }
}

fn render_one_action_button(
    ui: &mut Ui,
    label: &str,
    kind: Kind,
    enabled: bool,
    tooltip: &str,
    action: &CuratedPageAction,
) -> Option<CuratedPageAction> {
    let resp = ui
        .add_enabled_ui(enabled, |ui| {
            widgets::button(ui, label, None, kind, Size::Small)
        })
        .inner;
    let resp = if enabled {
        resp.on_hover_text(tooltip)
    } else {
        resp.on_disabled_hover_text(tooltip)
    };
    help_card::attach(
        &resp,
        &HelpCardSpec {
            title: format!("{label} curated app"),
            plain_summary: tooltip.to_owned(),
            badges: vec![
                "Curated".to_owned(),
                if enabled {
                    "Ready".to_owned()
                } else {
                    "Unavailable".to_owned()
                },
            ],
            tech_detail: None,
            related_command: None,
        },
    );
    resp.clicked().then(|| action.clone())
}

enum UnifiedEntrySource<'a> {
    Catalog(&'a CuratedApp),
    ExtraGaming(&'a CuratedAppView),
}

struct UnifiedCatalogEntry<'a> {
    id: &'static str,
    name: &'static str,
    summary: &'a str,
    source_hint: &'a str,
    category: CuratedCategory,
    category_label: &'a str,
    source_pill: &'static str,
    source: UnifiedEntrySource<'a>,
}

/// Compact neutral source pill label for a curated catalog entry (Norse Calm Glass).
fn compact_source_pill(app: &CuratedApp) -> &'static str {
    match app.id {
        "mangohud"
        | "ananicy-cpp"
        | "scx"
        | "goverlay"
        | "faugus-launcher"
        | "heroic"
        | "lutris"
        | "protonplus" => "CachyOS",
        "epic-games-launcher" => "Official .deb",
        "davinci-resolve" => "Official",
        "norse-vecpixel" => "AppImage",
        "lact" => "Vendor .deb",
        "noctalia" => "Local .deb",
        _ => match app.rank {
            SourceRank::Rank1DebianRepo => "Debian",
            SourceRank::Rank2SignedExtrepoOrVendorPin => "Official .deb",
            SourceRank::Rank3LocalChrootDeb => "CachyOS",
            SourceRank::Rank4FlatpakOrAppImage => "Flatpak",
        },
    }
}

fn compact_gaming_source_pill(strategy: IsolationStrategy) -> &'static str {
    match strategy {
        IsolationStrategy::DebianNative => "Debian",
        IsolationStrategy::VendorPinDeb => "Official .deb",
        IsolationStrategy::ChrootDeb => "CachyOS",
        IsolationStrategy::SystemFlatpak => "Flatpak",
        IsolationStrategy::PrivateOptBundle => "Isolated",
    }
}

fn build_unified_entries<'a>(model: &'a CuratedOverviewModel<'a>) -> Vec<UnifiedCatalogEntry<'a>> {
    let mut seen = BTreeSet::new();
    let mut entries = Vec::new();

    for app in model.catalog {
        if HIDDEN_VRAM_BOOSTERS.contains(&app.id) || !seen.insert(app.id) {
            continue;
        }
        entries.push(UnifiedCatalogEntry {
            id: app.id,
            name: app.name,
            summary: app.summary,
            source_hint: app.source_hint,
            category: app.category,
            category_label: app.category.label(),
            source_pill: compact_source_pill(app),
            source: UnifiedEntrySource::Catalog(app),
        });
    }

    for view in &model.gaming_apps {
        let spec = view.spec;
        if HIDDEN_VRAM_BOOSTERS.contains(&spec.id) || !seen.insert(spec.id) {
            continue;
        }
        entries.push(UnifiedCatalogEntry {
            id: spec.id,
            name: spec.display_name,
            summary: spec.summary,
            source_hint: spec.isolation.label(),
            category: CuratedCategory::Gaming,
            category_label: spec.category_label,
            source_pill: compact_gaming_source_pill(spec.isolation),
            source: UnifiedEntrySource::ExtraGaming(view),
        });
    }

    entries
}

/// Paints a subtle 6px neutral/success status dot + "Installed" label (no loud green banners).
fn paint_installed_dot(ui: &mut Ui, t: &Tokens) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = space::XS;
        let (dot_rect, _) = ui.allocate_exact_size(vec2(7.0, 7.0), Sense::hover());
        if ui.is_rect_visible(dot_rect) {
            ui.painter().circle_filled(dot_rect.center(), 3.0, t.success);
        }
        widgets::label_line(ui, "Installed", Txt::Small, t.text_muted);
    });
}

#[allow(clippy::too_many_arguments)]
fn show_unified_catalog_section(
    ui: &mut Ui,
    entries: &[UnifiedCatalogEntry<'_>],
    selected_category: &mut Option<CuratedCategory>,
    search_query: &mut String,
    installed_only: &mut bool,
    config_modal_app_id: &mut Option<&'static str>,
    selected_ids: &mut BTreeSet<&'static str>,
    icon_cache: &mut AppIconCache,
    installed: &CuratedInstalledState,
    nvidia_present: bool,
    first: bool,
    t: &Tokens,
) -> Option<CuratedPageAction> {
    let mut triggered = None;
    widgets::section_cap(ui, "Curated application catalog", first);

    // Row 1: Category filter tabs.
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = space::XS;
        if widgets::tab(ui, "All", Some(entries.len()), selected_category.is_none()).clicked() {
            *selected_category = None;
        }
        let categories = [
            CuratedCategory::Gaming,
            CuratedCategory::DesktopAndCompositor,
            CuratedCategory::Performance,
            CuratedCategory::Creative,
            CuratedCategory::System,
        ];
        for cat in categories {
            let count = entries.iter().filter(|e| e.category == cat).count();
            if cat == CuratedCategory::System && count == 0 {
                continue;
            }
            let selected = *selected_category == Some(cat);
            if widgets::tab(ui, cat.label(), Some(count), selected).clicked() {
                *selected_category = Some(cat);
            }
        }
    });
    ui.add_space(space::SM);

    // Resolve controls up-front so "Installed only" filtering and card rendering share one source of truth.
    let prepared: Vec<(&UnifiedCatalogEntry<'_>, RowControl)> = entries
        .iter()
        .map(|entry| {
            let ctrl = match entry.source {
                UnifiedEntrySource::Catalog(app) => {
                    catalog_row_control(app, installed, nvidia_present)
                }
                UnifiedEntrySource::ExtraGaming(view) => gaming_row_control(view, installed),
            };
            (entry, ctrl)
        })
        .collect();

    let query_lower = search_query.trim().to_ascii_lowercase();
    let filtered: Vec<(&UnifiedCatalogEntry<'_>, &RowControl)> = prepared
        .iter()
        .filter(|(entry, ctrl)| {
            if let Some(cat) = *selected_category
                && entry.category != cat
            {
                return false;
            }
            if *installed_only && !ctrl.installed {
                return false;
            }
            if !query_lower.is_empty() {
                let matches = entry.name.to_ascii_lowercase().contains(&query_lower)
                    || entry.summary.to_ascii_lowercase().contains(&query_lower)
                    || entry.source_hint.to_ascii_lowercase().contains(&query_lower)
                    || entry.source_pill.to_ascii_lowercase().contains(&query_lower)
                    || entry.category_label.to_ascii_lowercase().contains(&query_lower);
                if !matches {
                    return false;
                }
            }
            true
        })
        .map(|(e, c)| (*e, c))
        .collect();

    // Row 2: Search input, "Installed only" toggle, and calm item counter.
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = space::MD;
        let search_w = ui.available_width().clamp(180.0, 260.0);
        let input = ui.add_sized(
            [search_w, size::CONTROL_SM],
            TextEdit::singleline(search_query).hint_text("Filter apps..."),
        );
        input.widget_info(|| WidgetInfo::labeled(Role::TextInput, true, "Filter curated apps"));

        let toggle_kind = if *installed_only {
            Kind::Primary
        } else {
            Kind::Normal
        };
        let installed_btn = widgets::button(
            ui,
            "Installed only",
            if *installed_only {
                Some(Icon::Check)
            } else {
                None
            },
            toggle_kind,
            Size::Small,
        );
        help_card::attach(
            &installed_btn,
            &HelpCardSpec {
                title: "Filter installed apps".to_owned(),
                plain_summary: "Shows only curated apps currently installed on this computer.".to_owned(),
                badges: vec!["Filter".to_owned()],
                tech_detail: None,
                related_command: None,
            },
        );
        if installed_btn.clicked() {
            *installed_only = !*installed_only;
        }

        let count_text = if filtered.len() == 1 {
            "1 curated app".to_owned()
        } else {
            format!("{} curated apps", filtered.len())
        };
        widgets::label_line(ui, count_text, Txt::Small, t.text_muted);
    });
    ui.add_space(space::MD);

    if filtered.is_empty() {
        widgets::card(ui, Margin::same(space::XL as i8), radius::LG, |ui| {
            widgets::label(
                ui,
                "No matching curated apps. Try clearing the search filter or toggling Installed only.",
                Txt::Small,
                t.text_muted,
            );
        });
        return triggered;
    }

    // Responsive 2–3 column Norse Calm Glass card grid.
    let avail_w = ui.available_width();
    let cols = if avail_w >= 860.0 {
        3
    } else if avail_w >= 520.0 {
        2
    } else {
        1
    };

    for (row_idx, chunk) in filtered.chunks(cols).enumerate() {
        if row_idx > 0 {
            ui.add_space(space::LG);
        }
        let row_key: Vec<(&'static str, bool)> = chunk
            .iter()
            .map(|(entry, _)| {
                let open = expander_open(ui, Id::unique(("curated-catalog-details", entry.id)));
                (entry.id, open)
            })
            .collect();
        widgets::equal_row(
            ui,
            Id::unique(("curated-card-grid-row", row_idx, cols, row_key)),
            cols,
            |ui, col_idx, min_h| {
                let Some((entry, ctrl)) = chunk.get(col_idx) else {
                    return;
                };
                if let Some(act) = show_curated_app_card(
                    ui,
                    entry,
                    ctrl,
                    config_modal_app_id,
                    selected_ids,
                    icon_cache,
                    min_h,
                    t,
                ) {
                    triggered = Some(act);
                }
            },
        );
    }

    triggered
}

fn is_batch_installable_curated(ctrl: &RowControl) -> bool {
    !ctrl.installed
        && ctrl.enabled
        && matches!(
            ctrl.action,
            CuratedPageAction::InstallApt { .. }
                | CuratedPageAction::InstallFlatpak { .. }
                | CuratedPageAction::InstallCuratedAppImage { .. }
                | CuratedPageAction::InstallEpicGamesLauncher
                | CuratedPageAction::InstallCachyosMangohud
                | CuratedPageAction::InstallCachyosApp(_)
        )
}

#[allow(clippy::too_many_arguments)]
fn show_curated_app_card(
    ui: &mut Ui,
    entry: &UnifiedCatalogEntry<'_>,
    ctrl: &RowControl,
    config_modal_app_id: &mut Option<&'static str>,
    selected_ids: &mut BTreeSet<&'static str>,
    icon_cache: &mut AppIconCache,
    min_h: f32,
    t: &Tokens,
) -> Option<CuratedPageAction> {
    let mut triggered = None;
    let details_id = Id::unique(("curated-catalog-details", entry.id));
    let open = expander_open(ui, details_id);
    let has_config = core_curated::curated_config_profile(entry.id).is_some();
    let can_select = is_batch_installable_curated(ctrl);
    let is_selected = can_select && selected_ids.contains(entry.id);

    ui.push_id(("curated-catalog-app", entry.id), |ui| {
        widgets::card_sized(ui, Margin::same(space::LG as i8), radius::XL, min_h, |ui| {
            ui.spacing_mut().item_spacing.y = space::MD;

            // Card header: real app icon + name/status + neutral source pill + top-right multiselect light-box.
            // Width-bounded column with height 0.0 prevents egui right_to_left from inheriting card min_h.
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                app_icons::paint_app_icon(ui, icon_cache, entry.id, entry.name, 40.0);

                let box_w = 18.0;
                let title_w = (ui.available_width() - box_w - space::MD).max(60.0);
                ui.allocate_ui_with_layout(
                    vec2(title_w, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_width(title_w);
                        ui.spacing_mut().item_spacing.y = space::XS;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::SM;
                            widgets::label_line(ui, entry.name, Txt::Label, t.text_strong);
                            widgets::badge(ui, entry.source_pill, Tone::Neutral, None);
                        });
                        if ctrl.installed {
                            paint_installed_dot(ui, t);
                        } else {
                            widgets::label_line(ui, entry.category_label, Txt::Small, t.text_muted);
                        }
                    },
                );

                let box_label = format!("Select {}", entry.name);
                if widgets::select_light_box(ui, is_selected, can_select, &box_label)
                    .on_hover_text(if ctrl.installed {
                        "Already installed"
                    } else if !can_select {
                        "Requires manual guide setup"
                    } else if is_selected {
                        "Deselect"
                    } else {
                        "Select for batch install"
                    })
                    .clicked()
                {
                    if is_selected {
                        selected_ids.remove(entry.id);
                    } else {
                        selected_ids.insert(entry.id);
                    }
                }
            });

            // Concise description.
            widgets::label(ui, entry.summary, Txt::Small, t.text_muted);

            // Subtle version / source line.
            let meta_line = match &ctrl.installed_note {
                Some(ver) if ctrl.installed => format!("{ver} - {}", entry.source_hint),
                _ => entry.source_hint.to_owned(),
            };
            widgets::label(ui, meta_line, Txt::Mono, t.text_muted);

            // Optional collapsible technical details.
            if open {
                Frame::new()
                    .fill(t.surface)
                    .stroke(Stroke::new(t.line, t.border))
                    .corner_radius(theme::paint::corner(t.r(radius::MD)))
                    .inner_margin(Margin::same(space::MD as i8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = space::XS;
                        match entry.source {
                            UnifiedEntrySource::Catalog(app) => {
                                widgets::label(ui, app.package_or_ref, Txt::Mono, t.text_muted);
                                widgets::label(
                                    ui,
                                    format!("{} - {}", app.rank.label(), app.source_hint),
                                    Txt::Small,
                                    t.text_muted,
                                );
                                widgets::label(ui, app.notes, Txt::Small, t.text_muted);
                            }
                            UnifiedEntrySource::ExtraGaming(view) => {
                                let spec = view.spec;
                                widgets::label(ui, &view.status_note, Txt::Small, t.text_muted);
                                widgets::label(
                                    ui,
                                    format!(
                                        "Reference: {} - {}",
                                        spec.cachyos_pkg_ref, spec.debian_version_note
                                    ),
                                    Txt::Small,
                                    t.text_muted,
                                );
                                widgets::label(
                                    ui,
                                    spec.zero_frankendebian_note,
                                    Txt::Small,
                                    t.text_muted,
                                );
                            }
                        }
                    });
            }

            // Hairline separator above action footer.
            let sep_w = ui.available_width();
            let (sep_rect, _) = ui.allocate_exact_size(vec2(sep_w, t.line), Sense::hover());
            if ui.is_rect_visible(sep_rect) {
                ui.painter().rect_filled(sep_rect, CornerRadius::ZERO, t.border);
            }

            // Action footer: Install / Remove + Reinstall on left, Config + Details on right.
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::SM;
                ui.spacing_mut().item_spacing.y = space::XS;
                if let Some(act) = render_card_action_buttons(ui, ctrl) {
                    triggered = Some(act);
                }
                if has_config {
                    let cfg_btn = widgets::button(
                        ui,
                        "Config",
                        Some(Icon::Settings),
                        Kind::Normal,
                        Size::Small,
                    )
                    .on_hover_text("Preview and apply curated config with automatic .bak backup");
                    help_card::attach(
                        &cfg_btn,
                        &HelpCardSpec {
                            title: format!("Curated config: {}", entry.name),
                            plain_summary: "Previews recommended user configuration and writes it non-destructively with an automatic .bak backup of any existing file.".to_owned(),
                            badges: vec!["Config".to_owned(), "Backup".to_owned()],
                            tech_detail: None,
                            related_command: None,
                        },
                    );
                    if cfg_btn.clicked() {
                        *config_modal_app_id = Some(entry.id);
                    }
                }
                let exp = widgets::expander(ui, "Details", open);
                help_card::attach(
                    &exp,
                    &HelpCardSpec {
                        title: entry.name.to_owned(),
                        plain_summary: entry.summary.to_owned(),
                        badges: vec![entry.source_pill.to_owned(), entry.category_label.to_owned()],
                        tech_detail: Some(entry.source_hint.to_owned()),
                        related_command: None,
                    },
                );
                if exp.clicked() {
                    toggle_expander(ui, details_id, open);
                }
            });
        });
    });

    triggered
}

fn render_card_action_buttons(ui: &mut Ui, ctrl: &RowControl) -> Option<CuratedPageAction> {
    // Primary emphasis for uninstalled Install button; calm neutral/ghost for Remove & Reinstall.
    let primary_kind = if !ctrl.installed && ctrl.button_label == "Install" {
        Kind::Primary
    } else {
        ctrl.button_kind
    };
    let mut triggered = render_one_action_button(
        ui,
        ctrl.button_label,
        primary_kind,
        ctrl.enabled,
        &ctrl.tooltip,
        &ctrl.action,
    );
    if let Some(reinstall) = &ctrl.reinstall
        && let Some(act) = render_one_action_button(
            ui,
            reinstall.button_label,
            reinstall.button_kind,
            reinstall.enabled,
            &reinstall.tooltip,
            &reinstall.action,
        )
    {
        triggered = Some(act);
    }
    triggered
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfigModalOutcome {
    Open,
    Cancel,
    Apply,
}

/// Renders a Norse Calm Glass floating modal previewing a curated config profile.
fn show_curated_config_modal(
    ctx: &egui::Context,
    profile: &CuratedConfigProfile,
) -> ConfigModalOutcome {
    let t = theme::tokens(ctx);
    let screen = ctx.content_rect();

    // Full-screen dimmed scrim blocking pointer input behind the modal.
    Area::new(Id::unique(("curated-config-modal-scrim", profile.id)))
        .order(Order::Middle)
        .fixed_pos(screen.min)
        .interactable(true)
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click_and_drag());
            if ui.is_rect_visible(rect) {
                ui.painter().rect_filled(rect, CornerRadius::ZERO, t.scrim);
            }
        });

    let mut outcome = if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
        ConfigModalOutcome::Cancel
    } else {
        ConfigModalOutcome::Open
    };

    let card_w = (screen.width() - 2.0 * space::XXL).clamp(320.0, 540.0);
    let r = t.r(radius::XXL);

    Area::new(Id::unique(("curated-config-modal", profile.id)))
        .order(Order::Foreground)
        .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
        .show(ctx, |ui| {
            let frame_resp = Frame::new()
                .fill(t.overlay)
                .stroke(Stroke::new(t.line, t.border))
                .corner_radius(theme::paint::corner(r))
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
                        widgets::tile(ui, Icon::Settings, Tone::Neutral, false, size::TILE);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = space::XS;
                            widgets::label(ui, profile.title, Txt::Heading, t.text_strong);
                            widgets::label(ui, profile.subtitle, Txt::Small, t.text_muted);
                        });
                    });

                    Frame::new()
                        .fill(t.surface)
                        .stroke(Stroke::new(t.line, t.border))
                        .corner_radius(theme::paint::corner(t.r(radius::LG)))
                        .inner_margin(Margin::same(space::LG as i8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.spacing_mut().item_spacing.y = space::XS;
                            widgets::label(
                                ui,
                                "TARGET CONFIG FILES",
                                Txt::Small,
                                t.text_muted,
                            );
                            for path in profile.target_paths {
                                widgets::label(ui, *path, Txt::Mono, t.text);
                            }
                            if !profile.highlights.is_empty() {
                                ui.add_space(space::XS);
                                for item in profile.highlights {
                                    widgets::label(
                                        ui,
                                        format!("- {item}"),
                                        Txt::Small,
                                        t.text_muted,
                                    );
                                }
                            }
                        });

                    widgets::label(ui, profile.backup_note, Txt::Small, t.text_muted);

                    ui.add_space(space::SM);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;
                        if widgets::button(
                            ui,
                            "Apply config",
                            Some(Icon::Check),
                            Kind::Primary,
                            Size::Normal,
                        )
                        .clicked()
                        {
                            outcome = ConfigModalOutcome::Apply;
                        }
                        if widgets::button(ui, "Cancel", None, Kind::Normal, Size::Normal)
                            .clicked()
                        {
                            outcome = ConfigModalOutcome::Cancel;
                        }
                    });
                });
            widgets::pearl(ui, frame_resp.response.rect, r, &t);
        });

    outcome
}

fn show_trust_ranking(ui: &mut Ui, t: &Tokens, first: bool) {
    widgets::section_cap(ui, "Source trust ranking", first);

    const TIERS: [(&str, &str, Icon, Tone); 4] = [
        (
            "Tier 1",
            "Official Debian repositories",
            Icon::Shield,
            Tone::Ok,
        ),
        (
            "Tier 2",
            "Signed external repositories (extrepo) and pinned vendor packages",
            Icon::Globe,
            Tone::Info,
        ),
        (
            "Tier 3",
            "Local sandboxed .deb builds",
            Icon::Package,
            Tone::Neutral,
        ),
        (
            "Tier 4",
            "Flatpak (--system) and verified AppImages",
            Icon::AppImage,
            Tone::Neutral,
        ),
    ];

    widgets::list(ui, false, |ui| {
        for (idx, (tier_badge, title, icon, tone)) in TIERS.iter().enumerate() {
            widgets::row(
                ui,
                idx == 0,
                true,
                |ui| {
                    icons::show(ui, *icon, size::ICON_MD, tone.ink(t));
                },
                |ui| {
                    widgets::label(ui, *title, Txt::Label, t.text);
                },
                |ui| {
                    widgets::badge(ui, tier_badge, *tone, None);
                },
            );
        }
    });
}

fn show_extrepo_section(ui: &mut Ui, extrepos: &[ExtrepoEntry], t: &Tokens) {
    widgets::section_cap(ui, "Signed external repositories (extrepo)", false);

    if extrepos.is_empty() {
        widgets::label(
            ui,
            "No signed external repositories configured.",
            Txt::Small,
            t.text_muted,
        );
        return;
    }

    widgets::list(ui, false, |ui| {
        for (idx, entry) in extrepos.iter().enumerate() {
            widgets::row(
                ui,
                idx == 0,
                true,
                |ui| {
                    let tone = if entry.enabled {
                        Tone::Ok
                    } else {
                        Tone::Neutral
                    };
                    icons::show(ui, Icon::Globe, size::ICON_MD, tone.ink(t));
                },
                |ui| {
                    let resp = ui
                        .horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::MD;
                            widgets::label_line(ui, &entry.name, Txt::Label, t.text);
                            if let Some(desc) = entry.description.as_deref() {
                                widgets::label(ui, desc, Txt::Small, t.text_muted);
                            }
                        })
                        .response;
                    if let Some(path) = &entry.source_file {
                        resp.on_hover_text(path.display().to_string());
                    }
                },
                |ui| {
                    if entry.enabled {
                        widgets::badge(ui, "Enabled", Tone::Ok, Some(Icon::Check));
                    } else {
                        widgets::badge(ui, "Disabled", Tone::Neutral, None);
                    }
                },
            );
        }
    });
}

fn origin_badge(origin: DebGetOrigin) -> (&'static str, Tone, Option<Icon>) {
    match origin {
        DebGetOrigin::AptRepo => ("APT repository", Tone::Ok, Some(Icon::Shield)),
        DebGetOrigin::GitHubRelease => ("GitHub release", Tone::Info, Some(Icon::Globe)),
        DebGetOrigin::DirectDownloadUnverified => {
            ("Direct download (unverified)", Tone::Bad, Some(Icon::Bug))
        }
        DebGetOrigin::Unknown => ("Unknown origin", Tone::Warn, None),
    }
}

fn version_summary(pkg: &DebGetPackage) -> String {
    match (
        pkg.installed_version.as_deref(),
        pkg.candidate_version.as_deref(),
    ) {
        (Some(inst), Some(cand)) if inst != cand => format!("{inst} -> {cand}"),
        (Some(inst), _) => inst.to_owned(),
        (None, Some(cand)) => format!("available {cand}"),
        (None, None) => "not installed".to_owned(),
    }
}

fn show_debget_section(ui: &mut Ui, debget_pkgs: &[DebGetPackage], t: &Tokens) {
    widgets::section_cap(ui, "Third-party packages (deb-get)", false);

    if debget_pkgs.is_empty() {
        widgets::label(
            ui,
            "No third-party deb-get packages installed.",
            Txt::Small,
            t.text_muted,
        );
        return;
    }

    let mut risky = Vec::new();
    let mut standard = Vec::new();
    for pkg in debget_pkgs {
        if pkg.origin == DebGetOrigin::DirectDownloadUnverified || pkg.warning.is_some() {
            risky.push(pkg);
        } else {
            standard.push(pkg);
        }
    }

    for pkg in risky {
        let unverified = pkg.origin == DebGetOrigin::DirectDownloadUnverified;
        let (badge_text, badge_tone, badge_icon) = origin_badge(pkg.origin);
        let tile_tone = if unverified { Tone::Bad } else { Tone::Warn };

        ui.push_id(("debget-pkg", &pkg.name), |ui| {
            widgets::card(ui, widgets::pad(), radius::LG, |ui| {
                ui.spacing_mut().item_spacing.y = space::MD;
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = space::LG;
                    widgets::tile(ui, Icon::Package, tile_tone, false, size::TILE);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::MD;
                            widgets::label_line(ui, &pkg.name, Txt::Title, t.text);
                            widgets::badge(ui, badge_text, badge_tone, badge_icon);
                        });
                        widgets::label(ui, version_summary(pkg), Txt::Mono, t.text_muted);
                    });
                });

                let warn_tone = if unverified { Tone::Bad } else { Tone::Warn };
                let warn_title = if unverified {
                    "Unverified direct download warning"
                } else {
                    "Package source warning"
                };
                let warn_body = pkg.warning.as_deref().unwrap_or(
                    "This package comes from a direct download that is not verified by a signed APT repository.",
                );
                widgets::notice(ui, warn_tone, Icon::Bug, |ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, warn_title, Txt::Label, t.text);
                    widgets::label(ui, warn_body, Txt::Small, t.text);
                });
            });
        });
    }

    if !standard.is_empty() {
        widgets::list(ui, false, |ui| {
            for (idx, pkg) in standard.iter().enumerate() {
                let (badge_text, badge_tone, badge_icon) = origin_badge(pkg.origin);
                widgets::row(
                    ui,
                    idx == 0,
                    true,
                    |ui| {
                        icons::show(ui, Icon::Package, size::ICON_MD, t.text_muted);
                    },
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::MD;
                            widgets::label_line(ui, &pkg.name, Txt::Label, t.text);
                            widgets::label_line(ui, version_summary(pkg), Txt::Mono, t.text_muted);
                        });
                    },
                    |ui| {
                        widgets::badge(ui, badge_text, badge_tone, badge_icon);
                    },
                );
            }
        });
    }
}

fn format_resolve_guide(nvidia_present: bool) -> String {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let discovered = core_curated::discover_resolve_archives(
        home.as_deref(),
        &debian_update_core::sysroot::SysRoot::real(),
    );
    let (archive, header_line) = if let Some((path, info)) = discovered.first() {
        (
            info.clone(),
            format!(
                "Found DaVinci Resolve {} {} archive at: {}",
                info.edition.label(),
                info.version,
                path.display()
            ),
        )
    } else {
        (
            ResolveArchiveInfo {
                edition: ResolveEdition::Free,
                version: "19.1.2".to_owned(),
                extension: "zip".to_owned(),
            },
            "Download the official Blackmagic Design Linux installer archive (Free or Studio) into ~/Downloads (also scans $HOME and mounted data drives).".to_owned(),
        )
    };
    let plan = core_curated::plan_resolve_setup(&archive, nvidia_present);
    let mut lines = vec![
        header_line,
        String::new(),
        format!(
            "1. Debian runtime dependencies: {}",
            plan.apt_dependencies.join(", ")
        ),
        format!(
            "2. Reversible GLib isolation: moves conflicting bundled GLib libraries into {}",
            plan.disabled_libs_dir
        ),
        format!(
            "3. Least-privilege permissions: dedicated '{}' group ({} dirs / {} files; never world-writable)",
            plan.group_name, plan.dir_mode, plan.file_mode
        ),
        format!("4. Audio codecs: {}", plan.audio_note),
    ];
    for note in &plan.wayland_nvidia_notes {
        lines.push(format!("- {note}"));
    }
    lines.join("\n")
}

fn format_catalog_app_guide(app: &CuratedApp) -> String {
    format!(
        "{}\n\nPackage / artifact: {}\nSource: {} ({})\nTrust policy: {}\n\nNotes: {}",
        app.summary,
        app.package_or_ref,
        app.rank.label(),
        app.source_hint,
        app.rank.trust_note(),
        app.notes
    )
}

fn catalog_row_control(
    app: &CuratedApp,
    installed: &CuratedInstalledState,
    nvidia_present: bool,
) -> RowControl {
    match app.id {
        "hyprland" => {
            if let Some(ver) = installed.apt_packages.get("hyprland") {
                RowControl {
                    installed: true,
                    installed_note: Some(ver.clone()),
                    button_label: "Remove",
                    button_kind: Kind::Ghost,
                    enabled: true,
                    tooltip: "Remove hyprland via Debian APT (protected by critical-app guard)"
                        .to_owned(),
                    action: CuratedPageAction::RemoveApt {
                        id: app.id,
                        packages: vec!["hyprland".to_owned()],
                    },
                    reinstall: Some(RowAction {
                        button_label: "Install Curated",
                        button_kind: Kind::Normal,
                        enabled: true,
                        tooltip:
                            "Install/reinstall the curated Hyprland + Noctalia v5 session over existing setup"
                                .to_owned(),
                        action: CuratedPageAction::InstallHyprlandNoctalia,
                    }),
                }
            } else {
                RowControl {
                    installed: false,
                    installed_note: None,
                    button_label: "Install",
                    button_kind: Kind::Normal,
                    enabled: true,
                    tooltip: "Run the 1-flow Hyprland + Noctalia v5 installation".to_owned(),
                    action: CuratedPageAction::InstallHyprlandNoctalia,
                    reinstall: None,
                }
            }
        }
        "noctalia" => {
            if let Some(ver) = installed.apt_packages.get("noctalia") {
                RowControl {
                    installed: true,
                    installed_note: Some(ver.clone()),
                    button_label: "Remove",
                    button_kind: Kind::Ghost,
                    enabled: true,
                    tooltip: "Remove noctalia via Debian APT (checked by session lifeline guard)"
                        .to_owned(),
                    action: CuratedPageAction::RemoveApt {
                        id: app.id,
                        packages: vec!["noctalia".to_owned()],
                    },
                    reinstall: Some(RowAction {
                        button_label: "Reinstall",
                        button_kind: Kind::Normal,
                        enabled: true,
                        tooltip:
                            "Rebuild and reinstall the curated Noctalia v5 .deb over the existing installation"
                                .to_owned(),
                        action: CuratedPageAction::InstallHyprlandNoctalia,
                    }),
                }
            } else {
                RowControl {
                    installed: false,
                    installed_note: None,
                    button_label: "Install",
                    button_kind: Kind::Normal,
                    enabled: true,
                    tooltip:
                        "Build Noctalia v5 .deb in isolated mmdebstrap chroot and install via helper"
                            .to_owned(),
                    action: CuratedPageAction::InstallHyprlandNoctalia,
                    reinstall: None,
                }
            }
        }
        "mangohud" => {
            if let Some(ver) = installed.apt_packages.get("mangohud") {
                let pkgs = mangohud_remove_packages(installed);
                RowControl {
                    installed: true,
                    installed_note: Some(ver.clone()),
                    button_label: "Remove",
                    button_kind: Kind::Ghost,
                    enabled: true,
                    tooltip: format!("Remove {} via Debian APT", pkgs.join(", ")),
                    action: CuratedPageAction::RemoveApt {
                        id: app.id,
                        packages: pkgs,
                    },
                    reinstall: Some(RowAction {
                        button_label: "Reinstall",
                        button_kind: Kind::Normal,
                        enabled: true,
                        tooltip: "Download and install CachyOS MangoHud (64-bit + 32-bit) .deb"
                            .to_owned(),
                        action: CuratedPageAction::InstallCachyosMangohud,
                    }),
                }
            } else {
                RowControl {
                    installed: false,
                    installed_note: None,
                    button_label: "Install",
                    button_kind: Kind::Normal,
                    enabled: true,
                    tooltip: "Download and install CachyOS MangoHud (64-bit + 32-bit) .deb"
                        .to_owned(),
                    action: CuratedPageAction::InstallCachyosMangohud,
                    reinstall: None,
                }
            }
        }
        "goverlay" => cachyos_curated_app_row_control(
            crate::actions::CachyosCuratedApp::GOverlay,
            None,
            installed,
            Some(is_stale_debian_goverlay),
        ),
        "steam" => {
            let steam_pkgs: Vec<String> = ["steam-installer", "steam"]
                .into_iter()
                .filter(|p| installed.apt_packages.contains_key(*p))
                .map(str::to_owned)
                .collect();
            if !steam_pkgs.is_empty() {
                let ver = installed
                    .apt_packages
                    .get(&steam_pkgs[0])
                    .cloned();
                RowControl {
                    installed: true,
                    installed_note: ver,
                    button_label: "Remove",
                    button_kind: Kind::Ghost,
                    enabled: true,
                    tooltip: format!("Remove {} via Debian APT", steam_pkgs.join(", ")),
                    action: CuratedPageAction::RemoveApt {
                        id: app.id,
                        packages: steam_pkgs,
                    },
                    reinstall: Some(RowAction {
                        button_label: "Reinstall",
                        button_kind: Kind::Normal,
                        enabled: true,
                        tooltip: "Install/reinstall curated steam-installer via Debian APT"
                            .to_owned(),
                        action: CuratedPageAction::InstallApt {
                            id: app.id,
                            packages: vec!["steam-installer".to_owned()],
                        },
                    }),
                }
            } else {
                RowControl {
                    installed: false,
                    installed_note: None,
                    button_label: "Install",
                    button_kind: Kind::Normal,
                    enabled: true,
                    tooltip: "Install steam-installer via Debian APT".to_owned(),
                    action: CuratedPageAction::InstallApt {
                        id: app.id,
                        packages: vec!["steam-installer".to_owned()],
                    },
                    reinstall: None,
                }
            }
        }
        "epic-games-launcher" => {
            if let Some(ver) = installed.apt_packages.get("epic-games-launcher") {
                RowControl {
                    installed: true,
                    installed_note: Some(ver.clone()),
                    button_label: "Remove",
                    button_kind: Kind::Ghost,
                    enabled: true,
                    tooltip: "Remove epic-games-launcher via Debian APT".to_owned(),
                    action: CuratedPageAction::RemoveApt {
                        id: app.id,
                        packages: vec!["epic-games-launcher".to_owned()],
                    },
                    reinstall: Some(RowAction {
                        button_label: "Reinstall",
                        button_kind: Kind::Normal,
                        enabled: true,
                        tooltip: "Download and reinstall official native Epic Games Launcher .deb"
                            .to_owned(),
                        action: CuratedPageAction::InstallEpicGamesLauncher,
                    }),
                }
            } else {
                RowControl {
                    installed: false,
                    installed_note: None,
                    button_label: "Install",
                    button_kind: Kind::Normal,
                    enabled: true,
                    tooltip: "Download and install official native Epic Games Launcher .deb"
                        .to_owned(),
                    action: CuratedPageAction::InstallEpicGamesLauncher,
                    reinstall: None,
                }
            }
        }
        "protonplus" => cachyos_curated_app_row_control(
            crate::actions::CachyosCuratedApp::ProtonPlus,
            Some(PROTONPLUS_FLATPAK_ID),
            installed,
            None,
        ),
        "norse-vecpixel" => {
            if let Some(ver) = installed.appimage_apps.get("norse-vecpixel") {
                RowControl {
                    installed: true,
                    installed_note: Some(ver.clone()),
                    button_label: "Remove",
                    button_kind: Kind::Ghost,
                    enabled: true,
                    tooltip: "Remove Norse Vecpixel AppImage and desktop entry".to_owned(),
                    action: CuratedPageAction::RemoveCuratedAppImage {
                        id: app.id,
                        desktop_id: app.package_or_ref.to_owned(),
                    },
                    reinstall: Some(RowAction {
                        button_label: "Update",
                        button_kind: Kind::Normal,
                        enabled: true,
                        tooltip: "Download and install the latest SHA256SUMS-verified Norse Vecpixel AppImage"
                            .to_owned(),
                        action: CuratedPageAction::InstallCuratedAppImage { id: app.id },
                    }),
                }
            } else {
                RowControl {
                    installed: false,
                    installed_note: None,
                    button_label: "Install",
                    button_kind: Kind::Normal,
                    enabled: true,
                    tooltip: "Download and install Norse Vecpixel AppImage (SHA256SUMS verified) with desktop icon"
                        .to_owned(),
                    action: CuratedPageAction::InstallCuratedAppImage { id: app.id },
                    reinstall: None,
                }
            }
        }
        "davinci-resolve" => {
            let is_installed = installed.opt_bundles.contains("davinci-resolve");
            RowControl {
                installed: is_installed,
                installed_note: is_installed.then(|| "/opt/resolve".to_owned()),
                button_label: "Guide",
                button_kind: Kind::Ghost,
                enabled: true,
                tooltip: "Open guided DaVinci Resolve Debian setup plan".to_owned(),
                action: CuratedPageAction::ShowAppGuide {
                    id: app.id,
                    title: "DaVinci Resolve Debian setup guide".to_owned(),
                    body: format_resolve_guide(nvidia_present),
                },
                reinstall: None,
            }
        }
        "faugus-launcher" => cachyos_curated_app_row_control(
            crate::actions::CachyosCuratedApp::FaugusLauncher,
            Some(FAUGUS_FLATPAK_ID),
            installed,
            None,
        ),
        "heroic" => cachyos_curated_app_row_control(
            crate::actions::CachyosCuratedApp::HeroicGamesLauncher,
            Some(HEROIC_FLATPAK_ID),
            installed,
            None,
        ),
        "lutris" => cachyos_curated_app_row_control(
            crate::actions::CachyosCuratedApp::Lutris,
            Some(LUTRIS_FLATPAK_ID),
            installed,
            None,
        ),
        "lact" | "scx" | "ananicy-cpp" => {
            if let Some(ver) = installed.apt_packages.get(app.package_or_ref) {
                RowControl {
                    installed: true,
                    installed_note: Some(ver.clone()),
                    button_label: "Remove",
                    button_kind: Kind::Ghost,
                    enabled: true,
                    tooltip: format!("Remove {} via Debian APT", app.package_or_ref),
                    action: CuratedPageAction::RemoveApt {
                        id: app.id,
                        packages: vec![app.package_or_ref.to_owned()],
                    },
                    reinstall: Some(RowAction {
                        button_label: "Reinstall",
                        button_kind: Kind::Normal,
                        enabled: true,
                        tooltip: format!("Reinstall curated {} via helper", app.name),
                        action: CuratedPageAction::InstallApt {
                            id: app.id,
                            packages: vec![app.package_or_ref.to_owned()],
                        },
                    }),
                }
            } else {
                RowControl {
                    installed: false,
                    installed_note: None,
                    button_label: "Install",
                    button_kind: Kind::Normal,
                    enabled: true,
                    tooltip: format!("Install curated {} via helper", app.name),
                    action: CuratedPageAction::InstallApt {
                        id: app.id,
                        packages: vec![app.package_or_ref.to_owned()],
                    },
                    reinstall: None,
                }
            }
        }
        _ => match app.rank {
            SourceRank::Rank1DebianRepo => {
                if let Some(ver) = installed.apt_packages.get(app.package_or_ref) {
                    RowControl {
                        installed: true,
                        installed_note: Some(ver.clone()),
                        button_label: "Remove",
                        button_kind: Kind::Ghost,
                        enabled: true,
                        tooltip: format!("Remove {} via Debian APT", app.package_or_ref),
                        action: CuratedPageAction::RemoveApt {
                            id: app.id,
                            packages: vec![app.package_or_ref.to_owned()],
                        },
                        reinstall: Some(RowAction {
                            button_label: "Reinstall",
                            button_kind: Kind::Normal,
                            enabled: true,
                            tooltip: format!(
                                "Reinstall curated {} via Debian APT",
                                app.package_or_ref
                            ),
                            action: CuratedPageAction::InstallApt {
                                id: app.id,
                                packages: vec![app.package_or_ref.to_owned()],
                            },
                        }),
                    }
                } else {
                    RowControl {
                        installed: false,
                        installed_note: None,
                        button_label: "Install",
                        button_kind: Kind::Normal,
                        enabled: true,
                        tooltip: format!("Install {} via Debian APT", app.package_or_ref),
                        action: CuratedPageAction::InstallApt {
                            id: app.id,
                            packages: vec![app.package_or_ref.to_owned()],
                        },
                        reinstall: None,
                    }
                }
            }
            SourceRank::Rank4FlatpakOrAppImage => {
                if installed.flatpak_apps.contains(app.package_or_ref) {
                    RowControl {
                        installed: true,
                        installed_note: Some("Flatpak".to_owned()),
                        button_label: "Remove",
                        button_kind: Kind::Ghost,
                        enabled: installed.flatpak_available,
                        tooltip: format!("Remove {} from system Flatpaks", app.package_or_ref),
                        action: CuratedPageAction::RemoveFlatpak {
                            id: app.id,
                            app_id: app.package_or_ref.to_owned(),
                        },
                        reinstall: Some(RowAction {
                            button_label: "Reinstall",
                            button_kind: Kind::Normal,
                            enabled: installed.flatpak_available,
                            tooltip: format!(
                                "Reinstall/update curated {} via system Flatpak",
                                app.name
                            ),
                            action: CuratedPageAction::InstallFlatpak {
                                id: app.id,
                                app_id: app.package_or_ref.to_owned(),
                            },
                        }),
                    }
                } else {
                    RowControl {
                        installed: false,
                        installed_note: None,
                        button_label: "Install",
                        button_kind: Kind::Normal,
                        enabled: installed.flatpak_available,
                        tooltip: if installed.flatpak_available {
                            format!("Install {} system-wide via Flatpak", app.name)
                        } else {
                            "Flatpak is not installed on this system.".to_owned()
                        },
                        action: CuratedPageAction::InstallFlatpak {
                            id: app.id,
                            app_id: app.package_or_ref.to_owned(),
                        },
                        reinstall: None,
                    }
                }
            }
            SourceRank::Rank2SignedExtrepoOrVendorPin | SourceRank::Rank3LocalChrootDeb => {
                if let Some(ver) = installed.apt_packages.get(app.package_or_ref) {
                    RowControl {
                        installed: true,
                        installed_note: Some(ver.clone()),
                        button_label: "Remove",
                        button_kind: Kind::Ghost,
                        enabled: true,
                        tooltip: format!("Remove {} via Debian APT", app.package_or_ref),
                        action: CuratedPageAction::RemoveApt {
                            id: app.id,
                            packages: vec![app.package_or_ref.to_owned()],
                        },
                        reinstall: Some(RowAction {
                            button_label: "Reinstall",
                            button_kind: Kind::Normal,
                            enabled: true,
                            tooltip: format!(
                                "Reinstall curated {} via Debian APT",
                                app.package_or_ref
                            ),
                            action: CuratedPageAction::InstallApt {
                                id: app.id,
                                packages: vec![app.package_or_ref.to_owned()],
                            },
                        }),
                    }
                } else {
                    let is_opt = installed.opt_bundles.contains(app.id);
                    RowControl {
                        installed: is_opt,
                        installed_note: is_opt.then(|| format!("/opt/norse-apps/{}", app.id)),
                        button_label: "Guide",
                        button_kind: Kind::Ghost,
                        enabled: true,
                        tooltip: format!("View setup guidance for {}", app.name),
                        action: CuratedPageAction::ShowAppGuide {
                            id: app.id,
                            title: format!("{} setup guide", app.name),
                            body: format_catalog_app_guide(app),
                        },
                        reinstall: None,
                    }
                }
            }
        },
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::curated::{
        RenderedConfigFile, assess_hyprland_session_readiness, plan_user_config_deploy,
    };
    use debian_update_core::curated_apps::{
        curated_apps_for_environment, detect_desktop_environments, probe_dmem_cgroup_support,
    };
    use debian_update_core::dpkg::Package;
    use debian_update_core::extrepo::DEBGET_OPEN;
    use debian_update_core::noctalia_sync::{
        DEFAULT_HYPRLAND_REFERENCE, DEFAULT_NOCTALIA_VERSION, assess_hyprland_noctalia_pairing,
    };
    use debian_update_core::sysroot::SysRoot;
    use eframe::egui::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT as _, Queryable as _};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(prefix: &str) -> PathBuf {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "debian-update-gui-curated-{prefix}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn installed_pkg(name: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: "1.0-1".to_owned(),
            arch: "amd64".to_owned(),
            status: "ii ".to_owned(),
            source: name.to_owned(),
        }
    }

    fn full_hyprland_packages() -> Vec<Package> {
        [
            "hyprland",
            "hyprlock",
            "xdg-desktop-portal-hyprland",
            "kitty",
            "hyprpolkitagent",
            "noctalia",
            "hypridle",
            "xwayland",
            "nvidia-vaapi-driver",
        ]
        .into_iter()
        .map(installed_pkg)
        .collect()
    }

    fn write_file(path: &std::path::Path, content: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent dirs");
        }
        std::fs::write(path, content).expect("write test file");
    }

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
    fn curated_page_handles_empty_state_cleanly() {
        const { assert!(DEBGET_OPEN) };

        let mut h = Harness::builder().with_size([920.0, 800.0]).build_ui(|ui| {
            let action = show_curated_page(ui, &[], &[]);
            assert_eq!(action, CuratedPageAction::None);
        });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Search catalog")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "Tier 1").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "Tier 4").is_some());
        assert!(
            h.query_by_label_contains("currently read-only").is_none(),
            "read-only gate notice banner should not clutter the curated page"
        );
    }

    #[test]
    fn curated_page_renders_extrepo_and_unverified_debget_warning() {
        let extrepos = vec![
            ExtrepoEntry {
                name: "signal".to_owned(),
                enabled: true,
                source_file: Some(PathBuf::from(
                    "/etc/apt/sources.list.d/extrepo_signal.sources",
                )),
                description: Some("Signal Desktop official APT repository".to_owned()),
            },
            ExtrepoEntry {
                name: "vscode".to_owned(),
                enabled: false,
                source_file: Some(PathBuf::from(
                    "/etc/apt/sources.list.d/extrepo_vscode.sources",
                )),
                description: None,
            },
        ];

        let debget_pkgs = vec![
            DebGetPackage {
                name: "code".to_owned(),
                installed_version: Some("1.96.0".to_owned()),
                candidate_version: Some("1.96.2".to_owned()),
                origin: DebGetOrigin::AptRepo,
                warning: None,
            },
            DebGetPackage {
                name: "discord".to_owned(),
                installed_version: Some("0.0.75".to_owned()),
                candidate_version: Some("0.0.76".to_owned()),
                origin: DebGetOrigin::DirectDownloadUnverified,
                warning: Some(
                    "discord comes from a direct download that deb-get does not verify.".to_owned(),
                ),
            },
            DebGetPackage {
                name: "bat-extra".to_owned(),
                installed_version: Some("0.24.0".to_owned()),
                candidate_version: None,
                origin: DebGetOrigin::GitHubRelease,
                warning: None,
            },
        ];

        let mut h = Harness::builder()
            .with_size([960.0, 1200.0])
            .build_ui(move |ui| {
                let _ = show_curated_page(ui, &extrepos, &debget_pkgs);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Label, "Enabled").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "Disabled").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "APT repository")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "GitHub release")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Direct download (unverified)")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("Unverified direct download warning")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("direct download that deb-get does not verify")
                .is_some()
        );
    }

    #[test]
    fn hyprland_card_ready_is_quiet_and_reveals_backup_preview_on_expand() {
        const { assert!(CURATED_INSTALL_OPEN) };

        let root_dir = temp_dir("ready-root");
        write_file(
            &root_dir.join("usr/share/wayland-sessions/hyprland.desktop"),
            "[Desktop Entry]\nName=Hyprland\n",
        );
        write_file(
            &root_dir.join("sys/module/nvidia_drm/parameters/modeset"),
            "Y\n",
        );

        let cfg_dir = temp_dir("ready-cfg");
        write_file(
            &cfg_dir.join("hypr/modules/user.lua"),
            "-- custom user override\n",
        );

        let sysroot = SysRoot::at(root_dir.clone());
        let readiness =
            assess_hyprland_session_readiness(&full_hyprland_packages(), &sysroot, true);
        assert!(readiness.session_ready);

        let deploy_plan = plan_user_config_deploy(
            &cfg_dir,
            &[
                RenderedConfigFile {
                    rel_path: "hypr/hyprland.lua".to_owned(),
                    content: "-- Managed by debian-update\n".to_owned(),
                    managed: true,
                },
                RenderedConfigFile {
                    rel_path: "hypr/modules/user.lua".to_owned(),
                    content: "-- default user file\n".to_owned(),
                    managed: false,
                },
            ],
            "20261122-120000",
            false,
            false,
        )
        .expect("build user config deploy plan");

        let desktop = HyprlandDesktopOverview {
            readiness,
            gpu_profile: GpuProfile::SingleNvidia,
            deploy_plan: Some(deploy_plan),
            pairing: assess_hyprland_noctalia_pairing(
                Some(DEFAULT_HYPRLAND_REFERENCE),
                Some(DEFAULT_NOCTALIA_VERSION),
                None,
            ),
            checking_noctalia_latest: false,
            installing_hyprland_noctalia: false,
            noctalia_check_error: None,
        };

        let mut h = Harness::builder()
            .with_size([960.0, 1400.0])
            .build_ui(move |ui| {
                let model = CuratedOverviewModel {
                    extrepos: &[],
                    debget_pkgs: &[],
                    desktop: Some(desktop.clone()),
                    catalog: &[],
                    gaming_apps: Vec::new(),
                    dmem_probe: None,
                    installed: CuratedInstalledState::default(),
                };
                let action = show_curated_page_with_desktop(ui, &model);
                assert_eq!(action, CuratedPageAction::None);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Label, "Ready").is_some());
        assert!(
            h.query_by_label("GPU profile: Single NVIDIA").is_some(),
            "GPU profile summary should be shown on the Hyprland card"
        );
        assert!(
            h.query_by_label("Session readiness alerts").is_none(),
            "healthy session must stay quiet without alert notices"
        );
        assert!(
            h.query_by_label_contains(".bak-20261122-120000").is_none(),
            "collapsed Details must hide backup preview"
        );

        h.get_by_role_and_label(Role::Button, "Details").click();
        h.run();

        assert!(
            h.query_by_label("Wayland session entry: present").is_some(),
            "expanded Details must show Wayland session entry status"
        );
        assert!(
            h.query_by_label("NVIDIA DRM KMS modeset: enabled")
                .is_some(),
            "expanded Details must show NVIDIA KMS status"
        );
        assert!(
            h.query_by_label_contains(".bak-20261122-120000").is_some(),
            "expanded Details must show .bak-* backup preview"
        );
        assert!(
            h.query_by_label_contains("Protected lifeline packages:")
                .is_some()
        );

        let _ = std::fs::remove_dir_all(&root_dir);
        let _ = std::fs::remove_dir_all(&cfg_dir);
    }

    #[test]
    fn hyprland_card_surfaces_missing_portal_and_kms_off_alerts() {
        let root_dir = temp_dir("kms-off-root");
        write_file(
            &root_dir.join("usr/share/wayland-sessions/hyprland.desktop"),
            "[Desktop Entry]\nName=Hyprland\n",
        );
        write_file(
            &root_dir.join("sys/module/nvidia_drm/parameters/modeset"),
            "N\n",
        );

        let pkgs: Vec<Package> = full_hyprland_packages()
            .into_iter()
            .filter(|p| p.name != "xdg-desktop-portal-hyprland")
            .collect();
        let sysroot = SysRoot::at(root_dir.clone());
        let readiness = assess_hyprland_session_readiness(&pkgs, &sysroot, true);
        assert!(!readiness.session_ready);

        let desktop = HyprlandDesktopOverview {
            readiness,
            gpu_profile: GpuProfile::HybridNvidia {
                igpu_by_path: "/dev/dri/by-path/pci-0000:00:02.0-card".to_owned(),
                dgpu_by_path: "/dev/dri/by-path/pci-0000:01:00.0-card".to_owned(),
            },
            deploy_plan: None,
            pairing: assess_hyprland_noctalia_pairing(
                Some(DEFAULT_HYPRLAND_REFERENCE),
                Some(DEFAULT_NOCTALIA_VERSION),
                None,
            ),
            checking_noctalia_latest: false,
            installing_hyprland_noctalia: false,
            noctalia_check_error: None,
        };

        let mut h = Harness::builder()
            .with_size([960.0, 1200.0])
            .build_ui(move |ui| {
                let model = CuratedOverviewModel {
                    extrepos: &[],
                    debget_pkgs: &[],
                    desktop: Some(desktop.clone()),
                    catalog: &[],
                    gaming_apps: Vec::new(),
                    dmem_probe: None,
                    installed: CuratedInstalledState::default(),
                };
                let _ = show_curated_page_with_desktop(ui, &model);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Label, "NVIDIA KMS off")
                .is_some()
        );
        assert!(h.query_by_label("Session readiness alerts").is_some());
        assert!(
            h.query_by_label_contains("xdg-desktop-portal-hyprland")
                .is_some()
        );
        assert!(h.query_by_label_contains("nvidia_drm.modeset=Y").is_some());
        assert!(
            h.query_by_label("GPU profile: Hybrid NVIDIA (iGPU compositor, dGPU offload)")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("/dev/dri/by-path/pci-0000:00:02.0-card")
                .is_none(),
            "collapsed Details must hide raw DRM device paths"
        );

        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn curated_hyprland_card_stays_calm_when_not_installed() {
        let root_dir = temp_dir("hypr-not-installed");
        let root = SysRoot::at(&root_dir);

        let readiness = assess_hyprland_session_readiness(&[], &root, true);
        let desktop = HyprlandDesktopOverview {
            readiness,
            gpu_profile: GpuProfile::SingleNvidia,
            deploy_plan: None,
            pairing: assess_hyprland_noctalia_pairing(None, None, None),
            checking_noctalia_latest: false,
            installing_hyprland_noctalia: false,
            noctalia_check_error: None,
        };

        let mut h = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let model = CuratedOverviewModel {
                    extrepos: &[],
                    debget_pkgs: &[],
                    desktop: Some(desktop.clone()),
                    catalog: &[],
                    gaming_apps: Vec::new(),
                    dmem_probe: None,
                    installed: CuratedInstalledState::default(),
                };
                let _ = show_curated_page_with_desktop(ui, &model);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Label, "Not installed")
                .is_some()
        );
        assert!(
            h.query_by_label("Hyprland is not currently installed.")
                .is_some()
        );
        assert!(
            h.query_by_label("Session readiness alerts").is_none(),
            "uninstalled optional desktop must not show red readiness alerts"
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Attention needed")
                .is_none()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Update recommended")
                .is_none()
        );

        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn curated_catalog_renders_ranks_1_to_4_with_collapsed_details() {
        let catalog = core_curated::catalog();
        let first_app = catalog.first().expect("catalog has entries");
        let first_notes = first_app.notes;

        let mut h = Harness::builder()
            .with_size([960.0, 1600.0])
            .build_ui(move |ui| {
                let model = CuratedOverviewModel::new(&[], &[]);
                let _ = show_curated_page_with_desktop(ui, &model);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_label("CURATED APPLICATION CATALOG").is_some());
        assert!(h.query_all_by_role_and_label(Role::Label, "Debian").count() >= 1);
        assert!(h.query_all_by_role_and_label(Role::Label, "Official .deb").count() >= 1);
        assert!(h.query_all_by_role_and_label(Role::Label, "CachyOS").count() >= 5);
        assert!(h.query_by_role_and_label(Role::Label, "Hyprland").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "Noctalia").is_some());
        assert!(
            h.query_by_label(first_notes).is_none(),
            "catalog technical notes must stay hidden while Details is collapsed"
        );

        let first_details = h
            .query_all_by_role_and_label(Role::Button, "Details")
            .next()
            .expect("at least one Details expander");
        first_details.click();
        h.run();

        assert!(
            h.query_by_label(first_notes).is_some(),
            "expanding Details must reveal catalog technical notes"
        );
    }

    #[test]
    fn curated_card_grid_filters_by_search_and_installed_only_and_opens_config_modal() {
        let installed = CuratedInstalledState {
            apt_packages: BTreeMap::from([
                ("gamemode".to_owned(), "1.8.2-2".to_owned()),
                ("mangohud".to_owned(), "0.8.4+dfsg.cachyos1.1-1".to_owned()),
            ]),
            flatpak_apps: BTreeSet::new(),
            opt_bundles: BTreeSet::new(),
            appimage_apps: BTreeMap::new(),
            i386_enabled: true,
            flatpak_available: true,
        };
        let state = std::rc::Rc::new(std::cell::RefCell::new(CuratedPageState::default()));
        let state_cb = std::rc::Rc::clone(&state);
        let last_action = std::rc::Rc::new(std::cell::RefCell::new(CuratedPageAction::None));
        let last_action_cb = std::rc::Rc::clone(&last_action);
        let installed_clone = installed.clone();

        let mut h = Harness::builder()
            .with_size([1040.0, 1800.0])
            .build_ui(move |ui| {
                let model = CuratedOverviewModel::new(&[], &[])
                    .with_installed(installed_clone.clone());
                let mut st = state_cb.borrow_mut();
                let act = show_curated_page_with_state(ui, &model, &mut st);
                if act != CuratedPageAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h.run();
        assert_all_controls_named(&h);

        // Toggle "Installed only": only GameMode and MangoHud remain visible.
        h.get_by_role_and_label(Role::Button, "Installed only")
            .click();
        h.run();
        assert!(h.query_by_role_and_label(Role::Label, "GameMode").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "MangoHud").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "Steam").is_none());
        assert!(h.query_by_label("2 curated apps").is_some());

        // Filter via search query to isolate MangoHud.
        state.borrow_mut().search_query = "mangohud".to_owned();
        h.run();
        assert!(h.query_by_role_and_label(Role::Label, "MangoHud").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "GameMode").is_none());
        assert!(h.query_by_label("1 curated app").is_some());

        // Click Config on MangoHud card -> opens preview modal showing target path & backup guarantee.
        h.get_by_role_and_label(Role::Button, "Config").click();
        h.run();
        assert_all_controls_named(&h);
        assert!(
            h.query_by_label("MangoHud Curated Gaming Config")
                .is_some()
        );
        assert!(
            h.query_by_label("~/.config/MangoHud/MangoHud.conf")
                .is_some()
        );
        assert!(h.query_by_label_contains(".bak-").is_some());

        // Click Apply config -> closes modal and dispatches ApplyCuratedConfig { app_id: "mangohud" }.
        h.get_by_role_and_label(Role::Button, "Apply config")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            CuratedPageAction::ApplyCuratedConfig { app_id: "mangohud" }
        );
        assert!(state.borrow().config_modal_app_id.is_none());
    }

    #[test]
    fn curated_page_preserves_gallery_compatibility_contract() {
        let debget_pkgs = vec![DebGetPackage {
            name: "sample-app".to_owned(),
            installed_version: Some("1.0.0".to_owned()),
            candidate_version: None,
            origin: DebGetOrigin::DirectDownloadUnverified,
            warning: None,
        }];

        let mut h = Harness::builder()
            .with_size([960.0, 1200.0])
            .build_ui(move |ui| {
                let _ = show_curated_page(ui, &[], &debget_pkgs);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Label, "Curated apps and external sources")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Direct download (unverified)")
                .is_some()
        );
    }

    #[test]
    fn hyprland_card_dispatches_check_noctalia_latest_and_shows_pairing_badge() {
        let root_dir = temp_dir("noctalia-check-root");
        let sysroot = SysRoot::at(root_dir.clone());
        let readiness =
            assess_hyprland_session_readiness(&full_hyprland_packages(), &sysroot, true);
        let desktop = HyprlandDesktopOverview {
            readiness,
            gpu_profile: GpuProfile::SingleNvidia,
            deploy_plan: None,
            pairing: assess_hyprland_noctalia_pairing(
                Some("0.57.2+ds-1"),
                Some("5.6.0-1~norse1"),
                None,
            ),
            checking_noctalia_latest: false,
            installing_hyprland_noctalia: false,
            noctalia_check_error: None,
        };

        let last_action = std::rc::Rc::new(std::cell::RefCell::new(CuratedPageAction::None));
        let last_action_cb = std::rc::Rc::clone(&last_action);

        let mut h = Harness::builder()
            .with_size([960.0, 1200.0])
            .build_ui(move |ui| {
                let model = CuratedOverviewModel {
                    extrepos: &[],
                    debget_pkgs: &[],
                    desktop: Some(desktop.clone()),
                    catalog: &[],
                    gaming_apps: Vec::new(),
                    dmem_probe: None,
                    installed: CuratedInstalledState::default(),
                };
                let act = show_curated_page_with_desktop(ui, &model);
                if act != CuratedPageAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Label, "Pairing aligned")
                .is_some()
        );
        assert!(h.query_by_label_contains("Noctalia v5.6.0").is_some());

        h.get_by_role_and_label(Role::Button, "Check latest Noctalia")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            CuratedPageAction::CheckNoctaliaLatest
        );

        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn vram_boosters_are_filtered_and_catalog_is_deduplicated() {
        let root_dir = temp_dir("dmem-gate-root");
        write_file(
            &root_dir.join("sys/fs/cgroup/cgroup.controllers"),
            "cpuset cpu io memory hugetlb pids rdma misc dmem\n",
        );
        let sysroot = SysRoot::at(root_dir.clone());
        let dmem =
            probe_dmem_cgroup_support(&sysroot, Some("nvidia"), Some("620.73.04"), Some(true));
        assert!(dmem.eligible);

        let desktops = detect_desktop_environments(Some("KDE"), None, &[]);
        let apps = curated_apps_for_environment(&desktops, &dmem);
        let dmem_clone = dmem.clone();
        let mut h = Harness::builder()
            .with_size([960.0, 1800.0])
            .build_ui(move |ui| {
                let model = CuratedOverviewModel::new(&[], &[])
                    .with_gaming_apps(apps.clone(), Some(dmem_clone.clone()));
                let _ = show_curated_page_with_desktop(ui, &model);
            });
        h.run();
        assert_all_controls_named(&h);

        // VRAM boosters must never appear.
        assert!(
            h.query_by_role_and_label(Role::Label, "Plasma Foreground Booster")
                .is_none()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Hyprland Focused Booster")
                .is_none()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "dmemcg-booster")
                .is_none()
        );

        // Overlapping apps appear exactly once; gaming-only apps (Heroic, Lutris) still appear.
        assert_eq!(h.query_all_by_role_and_label(Role::Label, "MangoHud").count(), 1);
        assert_eq!(h.query_all_by_role_and_label(Role::Label, "GOverlay").count(), 1);
        assert_eq!(
            h.query_all_by_role_and_label(Role::Label, "Faugus Launcher")
                .count(),
            1
        );
        assert_eq!(h.query_all_by_role_and_label(Role::Label, "LACT").count(), 1);
        assert_eq!(
            h.query_all_by_role_and_label(Role::Label, "Heroic Games Launcher")
                .count(),
            1
        );
        assert_eq!(h.query_all_by_role_and_label(Role::Label, "Lutris").count(), 1);

        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn category_tabs_filter_unified_catalog_and_barebones_hyprland_dispatches() {
        let root_dir = temp_dir("barebones-hypr-root");
        let sysroot = SysRoot::at(root_dir.clone());
        let readiness = assess_hyprland_session_readiness(&[], &sysroot, false);
        let pairing = assess_hyprland_noctalia_pairing(None, None, None);
        let desktop = HyprlandDesktopOverview {
            readiness,
            gpu_profile: GpuProfile::Amd,
            deploy_plan: None,
            pairing,
            checking_noctalia_latest: false,
            installing_hyprland_noctalia: false,
            noctalia_check_error: None,
        };

        let last_action = std::rc::Rc::new(std::cell::RefCell::new(CuratedPageAction::None));
        let last_action_cb = std::rc::Rc::clone(&last_action);
        let state = std::rc::Rc::new(std::cell::RefCell::new(CuratedPageState::default()));
        let state_cb = std::rc::Rc::clone(&state);

        let mut h = Harness::builder()
            .with_size([960.0, 1800.0])
            .build_ui(move |ui| {
                let model = CuratedOverviewModel::new(&[], &[]).with_desktop(desktop.clone());
                let mut st = state_cb.borrow_mut();
                let act = show_curated_page_with_state(ui, &model, &mut st);
                if act != CuratedPageAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h.run();
        assert_all_controls_named(&h);

        // Barebones Hyprland button dispatches InstallApt { id: "hyprland-barebones", ... }.
        h.get_by_role_and_label(Role::Button, "Install Hyprland (barebones)")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            CuratedPageAction::InstallApt {
                id: "hyprland-barebones",
                packages: vec!["hyprland".to_owned()],
            }
        );

        // Clicking "Creative" tab hides Gaming rows like Steam and keeps DaVinci Resolve.
        h.get_by_role_and_label(Role::Tab, "Creative").click();
        h.run();
        assert!(h.query_by_role_and_label(Role::Label, "DaVinci Resolve").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "Steam").is_none());

        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn curated_one_click_install_actions_cover_lact_scx_ananicy_and_faugus() {
        let installed = CuratedInstalledState {
            flatpak_available: true,
            ..CuratedInstalledState::default()
        };

        for id in ["lact", "scx", "ananicy-cpp"] {
            let app = core_curated::find_app(id).expect("catalog entry");
            let ctrl = catalog_row_control(app, &installed, false);
            assert_eq!(ctrl.button_label, "Install");
            assert_eq!(
                ctrl.action,
                CuratedPageAction::InstallApt {
                    id: app.id,
                    packages: vec![app.package_or_ref.to_owned()],
                }
            );
        }

        let faugus = core_curated::find_app("faugus-launcher").expect("faugus catalog entry");
        let ctrl = catalog_row_control(faugus, &installed, false);
        assert_eq!(ctrl.button_label, "Install");
        assert_eq!(
            ctrl.action,
            CuratedPageAction::InstallCachyosApp(
                crate::actions::CachyosCuratedApp::FaugusLauncher
            )
        );
    }

    #[test]
    fn curated_row_controls_handle_apt_flatpak_replace_and_guides() {
        let mut installed = CuratedInstalledState {
            apt_packages: BTreeMap::from([
                ("gamemode".to_owned(), "1.8.2-1".to_owned()),
                ("goverlay".to_owned(), "1.0-1".to_owned()),
            ]),
            flatpak_apps: BTreeSet::from([PROTONPLUS_FLATPAK_ID.to_owned()]),
            opt_bundles: BTreeSet::new(),
            appimage_apps: BTreeMap::new(),
            i386_enabled: true,
            flatpak_available: true,
        };

        // 1. MangoHud (not installed) -> 1-click CachyOS 64+32-bit .deb install.
        let mangohud_app = core_curated::find_app("mangohud").expect("mangohud catalog entry");
        let mh = catalog_row_control(mangohud_app, &installed, true);
        assert!(!mh.installed);
        assert_eq!(mh.button_label, "Install");
        assert_eq!(mh.action, CuratedPageAction::InstallCachyosMangohud);

        // 2. GameMode (installed via APT) -> Remove gamemode.
        let gamemode_app = core_curated::find_app("gamemode").expect("gamemode catalog entry");
        let gm = catalog_row_control(gamemode_app, &installed, true);
        assert!(gm.installed);
        assert_eq!(gm.button_label, "Remove");
        assert_eq!(
            gm.action,
            CuratedPageAction::RemoveApt {
                id: "gamemode",
                packages: vec!["gamemode".to_owned()],
            }
        );

        // 3. Stale Debian goverlay 1.0-1 -> 1-click Replace with CachyOS GOverlay .deb.
        let goverlay_app = core_curated::find_app("goverlay").expect("goverlay catalog entry");
        let gov = catalog_row_control(goverlay_app, &installed, true);
        assert!(gov.installed);
        assert_eq!(gov.button_label, "Replace");
        assert_eq!(
            gov.action,
            CuratedPageAction::InstallCachyosApp(crate::actions::CachyosCuratedApp::GOverlay)
        );

        // 4. ProtonPlus (installed via Flatpak) -> RemoveFlatpak + Install CachyOS; uninstalled -> Install CachyOS .deb.
        let proton_app = core_curated::find_app("protonplus").expect("protonplus catalog entry");
        let pp_rem = catalog_row_control(proton_app, &installed, true);
        assert!(pp_rem.installed);
        assert_eq!(pp_rem.button_label, "Remove");
        assert_eq!(
            pp_rem.action,
            CuratedPageAction::RemoveFlatpak {
                id: "protonplus",
                app_id: PROTONPLUS_FLATPAK_ID.to_owned(),
            }
        );
        installed.flatpak_apps.clear();
        let pp_inst = catalog_row_control(proton_app, &installed, true);
        assert!(!pp_inst.installed);
        assert_eq!(pp_inst.button_label, "Install");
        assert_eq!(
            pp_inst.action,
            CuratedPageAction::InstallCachyosApp(crate::actions::CachyosCuratedApp::ProtonPlus)
        );

        // 5. DaVinci Resolve -> Guide with reversible GLib isolation note.
        let resolve_app =
            core_curated::find_app("davinci-resolve").expect("davinci-resolve catalog entry");
        let res_ctrl = catalog_row_control(resolve_app, &installed, true);
        assert_eq!(res_ctrl.button_label, "Guide");
        match res_ctrl.action {
            CuratedPageAction::ShowAppGuide { id, body, .. } => {
                assert_eq!(id, "davinci-resolve");
                assert!(body.contains("/opt/resolve/libs/disabled"));
                assert!(body.contains("0750"));
            }
            other => panic!("expected ShowAppGuide for davinci-resolve, got {other:?}"),
        }
    }

    #[test]
    fn curated_page_dispatches_install_remove_and_replace_button_clicks() {
        let installed = CuratedInstalledState {
            apt_packages: BTreeMap::from([
                ("gamemode".to_owned(), "1.8.2-1".to_owned()),
                ("goverlay".to_owned(), "1.0-1".to_owned()),
            ]),
            flatpak_apps: BTreeSet::new(),
            opt_bundles: BTreeSet::new(),
            appimage_apps: BTreeMap::new(),
            i386_enabled: true,
            flatpak_available: true,
        };
        let last_action = std::rc::Rc::new(std::cell::RefCell::new(CuratedPageAction::None));
        let last_action_cb = std::rc::Rc::clone(&last_action);
        let installed_clone = installed.clone();

        let mut h = Harness::builder()
            .with_size([960.0, 1800.0])
            .build_ui(move |ui| {
                let model = CuratedOverviewModel::new(&[], &[])
                    .with_installed(installed_clone.clone());
                let act = show_curated_page_with_desktop(ui, &model);
                if act != CuratedPageAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h.run();
        assert_all_controls_named(&h);

        // Installed badges appear for installed rows, and Replace button appears for stale goverlay.
        assert!(h.query_all_by_role_and_label(Role::Label, "Installed").count() >= 2);
        assert!(h.query_by_role_and_label(Role::Button, "Replace").is_some());

        h.get_by_role_and_label(Role::Button, "Replace").click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            CuratedPageAction::InstallCachyosApp(crate::actions::CachyosCuratedApp::GOverlay)
        );

        let first_remove = h
            .query_all_by_role_and_label(Role::Button, "Remove")
            .next()
            .expect("at least one Remove button");
        first_remove.click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            CuratedPageAction::RemoveApt {
                id: "gamemode",
                packages: vec!["gamemode".to_owned()],
            }
        );

        // Installed curated apps must also offer Reinstall/Remove controls.
        assert!(
            h.query_all_by_role_and_label(Role::Button, "Reinstall")
                .count()
                >= 1,
            "installed curated apps must expose Reinstall controls"
        );
    }

    #[test]
    fn installed_curated_apps_always_expose_reinstall_or_takeover_action() {
        let installed = CuratedInstalledState {
            apt_packages: BTreeMap::from([
                ("gamemode".to_owned(), "1.8.2-1".to_owned()),
                ("mangohud".to_owned(), "0.8.0-1".to_owned()),
                ("hyprland".to_owned(), "0.57.2-1".to_owned()),
                ("noctalia".to_owned(), "5.6.0-1".to_owned()),
                ("heroic".to_owned(), "2.15.0".to_owned()),
            ]),
            flatpak_apps: BTreeSet::from([PROTONPLUS_FLATPAK_ID.to_owned()]),
            opt_bundles: BTreeSet::new(),
            appimage_apps: BTreeMap::new(),
            i386_enabled: true,
            flatpak_available: true,
        };

        for id in ["gamemode", "mangohud", "hyprland", "noctalia", "protonplus"] {
            let app = core_curated::find_app(id).expect("catalog app");
            let ctrl = catalog_row_control(app, &installed, true);
            assert!(ctrl.installed, "{id} should be detected as installed");
            assert!(
                ctrl.reinstall.is_some(),
                "installed curated app {id} must still expose a reinstall/install-curated action"
            );
        }

        // Externally APT-installed Heroic should offer taking over with Curated Flatpak.
        let heroic_view = CuratedAppView {
            spec: debian_update_core::curated_apps::curated_gaming_apps()
                .iter()
                .find(|s| s.id == "heroic")
                .expect("heroic gaming spec"),
            eligible: true,
            status_note: "ready".to_owned(),
        };
        let heroic_ctrl = gaming_row_control(&heroic_view, &installed);
        let takeover = heroic_ctrl
            .reinstall
            .expect("APT-installed Heroic must expose CachyOS Reinstall");
        assert_eq!(takeover.button_label, "Reinstall");
        assert_eq!(
            takeover.action,
            CuratedPageAction::InstallCachyosApp(
                crate::actions::CachyosCuratedApp::HeroicGamesLauncher
            )
        );
    }

    #[test]
    fn epic_games_launcher_and_cachyos_mangohud_rows_use_native_deb_flows() {
        // 1. Epic Games Launcher: Rank 2 official native .deb (no Flatpak).
        let epic = core_curated::find_app("epic-games-launcher")
            .expect("epic-games-launcher catalog entry");
        assert_eq!(epic.name, "Epic Games Launcher");
        assert_eq!(epic.category, CuratedCategory::Gaming);
        assert_eq!(epic.rank, SourceRank::Rank2SignedExtrepoOrVendorPin);
        assert_eq!(epic.package_or_ref, "epic-games-launcher");

        let mut installed = CuratedInstalledState::default();
        let ctrl_install = catalog_row_control(epic, &installed, false);
        assert!(!ctrl_install.installed);
        assert_eq!(ctrl_install.button_label, "Install");
        assert_eq!(
            ctrl_install.action,
            CuratedPageAction::InstallEpicGamesLauncher
        );

        installed
            .apt_packages
            .insert("epic-games-launcher".to_owned(), "0.129.0+gd00e274".to_owned());
        let ctrl_deb = catalog_row_control(epic, &installed, false);
        assert!(ctrl_deb.installed);
        assert_eq!(ctrl_deb.installed_note.as_deref(), Some("0.129.0+gd00e274"));
        assert_eq!(ctrl_deb.button_label, "Remove");
        assert_eq!(
            ctrl_deb.action,
            CuratedPageAction::RemoveApt {
                id: "epic-games-launcher",
                packages: vec!["epic-games-launcher".to_owned()],
            }
        );
        let deb_reinstall = ctrl_deb
            .reinstall
            .expect("installed Epic Games Launcher should expose Reinstall");
        assert_eq!(deb_reinstall.button_label, "Reinstall");
        assert_eq!(
            deb_reinstall.action,
            CuratedPageAction::InstallEpicGamesLauncher
        );

        // 2. MangoHud: Rank 3 CachyOS 64-bit + 32-bit repackaged .deb.
        let mangohud = core_curated::find_app("mangohud").expect("mangohud catalog entry");
        assert_eq!(mangohud.category, CuratedCategory::Gaming);
        assert_eq!(mangohud.rank, SourceRank::Rank3LocalChrootDeb);
        assert_eq!(mangohud.package_or_ref, "mangohud");

        let mh_inst = catalog_row_control(mangohud, &installed, false);
        assert!(!mh_inst.installed);
        assert_eq!(mh_inst.button_label, "Install");
        assert_eq!(mh_inst.action, CuratedPageAction::InstallCachyosMangohud);

        installed.apt_packages.insert(
            "mangohud".to_owned(),
            "0.8.4+dfsg.cachyos1.1-1".to_owned(),
        );
        let mh_rem = catalog_row_control(mangohud, &installed, false);
        assert!(mh_rem.installed);
        assert_eq!(
            mh_rem.installed_note.as_deref(),
            Some("0.8.4+dfsg.cachyos1.1-1")
        );
        assert_eq!(mh_rem.button_label, "Remove");
        assert_eq!(
            mh_rem.action,
            CuratedPageAction::RemoveApt {
                id: "mangohud",
                packages: vec!["mangohud".to_owned()],
            }
        );
        let mh_reinstall = mh_rem
            .reinstall
            .expect("installed MangoHud should expose Reinstall");
        assert_eq!(mh_reinstall.button_label, "Reinstall");
        assert_eq!(
            mh_reinstall.action,
            CuratedPageAction::InstallCachyosMangohud
        );
    }

    #[test]
    fn curated_cards_height_converges_and_never_grows_across_clicks_and_repaints() {
        let model = CuratedOverviewModel::new(&[], &[]);
        let mut h = Harness::builder().with_size([1180.0, 820.0]).build_ui_state(
            move |ui, st: &mut CuratedPageState| {
                let _ = show_curated_page_with_state(ui, &model, st);
            },
            CuratedPageState::default(),
        );
        h.run_steps(3);
        let model_for_key = CuratedOverviewModel::new(&[], &[]);
        let first_three: Vec<(&'static str, bool)> = build_unified_entries(&model_for_key)
            .into_iter()
            .take(3)
            .map(|e| (e.id, false))
            .collect();
        let row_key = Id::unique(("curated-card-grid-row", 0usize, 3usize, first_three))
            .with("height");
        let h0 = h
            .ctx
            .data(|d| d.get_temp::<f32>(row_key))
            .expect("curated row height recorded");
        assert!(h0 < 360.0, "curated card height should stay bounded, got {h0}");

        // Repeatedly click a card's Details toggle / Installed only toggle and step frames.
        for _ in 0..8 {
            h.get_by_role_and_label(Role::Button, "Installed only")
                .click();
            h.step();
            h.get_by_role_and_label(Role::Button, "Installed only")
                .click();
            h.step();
        }
        let h1 = h
            .ctx
            .data(|d| d.get_temp::<f32>(row_key))
            .expect("curated row height after repaints");
        assert!(
            (h1 - h0).abs() <= 1.0,
            "curated card grew from {h0} to {h1}"
        );
    }

    #[test]
    fn norse_vecpixel_card_exposes_appimage_install_remove_and_batch_select() {
        let app = core_curated::find_app("norse-vecpixel").expect("norse-vecpixel catalog entry");
        assert_eq!(app.category, CuratedCategory::Creative);
        assert_eq!(compact_source_pill(app), "AppImage");

        let mut installed = CuratedInstalledState::default();
        let ctrl_inst = catalog_row_control(app, &installed, false);
        assert!(!ctrl_inst.installed);
        assert_eq!(ctrl_inst.button_label, "Install");
        assert_eq!(
            ctrl_inst.action,
            CuratedPageAction::InstallCuratedAppImage {
                id: "norse-vecpixel"
            }
        );
        assert!(is_batch_installable_curated(&ctrl_inst));

        installed
            .appimage_apps
            .insert("norse-vecpixel".to_owned(), "v26.12.2-alpha".to_owned());
        let ctrl_rem = catalog_row_control(app, &installed, false);
        assert!(ctrl_rem.installed);
        assert_eq!(ctrl_rem.installed_note.as_deref(), Some("v26.12.2-alpha"));
        assert_eq!(ctrl_rem.button_label, "Remove");
        assert_eq!(
            ctrl_rem.action,
            CuratedPageAction::RemoveCuratedAppImage {
                id: "norse-vecpixel",
                desktop_id: "no.norsesoftware.norsevecpixel.desktop".to_owned(),
            }
        );
        assert!(!is_batch_installable_curated(&ctrl_rem));
        let upd = ctrl_rem
            .reinstall
            .expect("installed Norse Vecpixel exposes Update");
        assert_eq!(upd.button_label, "Update");
        assert_eq!(
            upd.action,
            CuratedPageAction::InstallCuratedAppImage {
                id: "norse-vecpixel"
            }
        );
    }

    #[test]
    fn multiselect_prunes_stale_ids_after_app_becomes_installed() {
        let mut installed = CuratedInstalledState::default();
        installed
            .apt_packages
            .insert("gamemode".to_owned(), "1.8.2-2".to_owned());
        let model = CuratedOverviewModel::new(&[], &[]).with_installed(installed);
        let mut state = CuratedPageState::default();
        // Simulate stale selection containing an already-installed app + a valid uninstalled app.
        state.selected_ids.insert("gamemode");
        state.selected_ids.insert("norse-vecpixel");

        let mut h = Harness::builder().with_size([1180.0, 820.0]).build_ui_state(
            move |ui, st: &mut CuratedPageState| {
                let _ = show_curated_page_with_state(ui, &model, st);
            },
            state,
        );
        h.run_steps(2);
        let remaining = &h.state().selected_ids;
        assert!(
            !remaining.contains("gamemode"),
            "already-installed gamemode must be pruned from selected_ids"
        );
        assert!(
            remaining.contains("norse-vecpixel"),
            "uninstalled norse-vecpixel should remain selected"
        );
    }
}
