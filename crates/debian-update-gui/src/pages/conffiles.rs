//! Post-upgrade configuration files page (D26 / `SLACKY_GUI_SPEC §6`).
//!
//! Displays discovered dpkg/ucf configuration artifacts grouped in priority order
//! (`AuthAndAccess` first), with plain-English recommendations and explicit choice buttons.
//! Sensitive security files (`entry.sensitive` or [`DiffPreview::Redacted`]) never offer a
//! diff toggle and never display file contents. Strictly read-only: buttons return
//! [`ConffilesPageAction`] intents without touching disk. Every colour comes from [`theme::Tokens`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use debian_update_core::conffiles::{
    Choice, ConffileEntry, ConffileGroup, ConffileScan, DiffPreview, Recommendation,
};
use eframe::egui::{Frame, Id, Margin, Stroke, Ui};

use super::{body, head};
use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::paint::corner;
use crate::theme::{self, Tokens, radius, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// Intent returned by [`show_conffiles_page`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConffilesPageAction {
    /// No action triggered this frame.
    None,
    /// User requested a fresh read-only scan of `/etc`.
    Refresh,
    /// User selected an explicit choice for a configuration artifact.
    Choose {
        /// Logical `/etc/...` path of the configuration artifact.
        artifact_path: PathBuf,
        /// Explicit user decision.
        choice: Choice,
    },
}

/// UI state for [`show_conffiles_page`], tracking which non-sensitive diff previews are expanded.
#[derive(Clone, Debug, Default)]
pub struct ConffilesPageState {
    /// Artifact paths whose diff preview section is currently expanded.
    pub expanded: BTreeSet<PathBuf>,
}

impl ConffilesPageState {
    /// Returns `true` if the diff preview for `artifact_path` is currently expanded.
    pub fn is_expanded(&self, artifact_path: &PathBuf) -> bool {
        self.expanded.contains(artifact_path)
    }

    /// Toggles the expanded state for `artifact_path`.
    pub fn toggle(&mut self, artifact_path: &PathBuf) {
        if !self.expanded.remove(artifact_path) {
            self.expanded.insert(artifact_path.clone());
        }
    }
}

/// Renders the read-only Configuration Files page.
pub fn show_conffiles_page(
    ui: &mut Ui,
    scan: &ConffileScan,
    previews: &BTreeMap<PathBuf, DiffPreview>,
    state: &mut ConffilesPageState,
) -> ConffilesPageAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = ConffilesPageAction::None;

    head(
        ui,
        i18n.get(Key::GUI_CONF_TITLE),
        Some(i18n.get(Key::GUI_CONF_SUB)),
        |ui| {
            let refresh = widgets::button(
                ui,
                i18n.get(Key::GUI_COMMON_REFRESH),
                Some(Icon::Restart),
                Kind::Ghost,
                Size::Small,
            );
            help_card::attach(
                &refresh,
                &HelpCardSpec {
                    title: "Refresh configuration files".to_owned(),
                    plain_summary: "Scans for configuration files saved during package updates without modifying anything.".to_owned(),
                    badges: vec![i18n.get(Key::GUI_COMMON_READ_ONLY).to_owned()],
                    tech_detail: Some(
                        "Checks /etc for dpkg/ucf saved configuration files.".to_owned(),
                    ),
                    related_command: None,
                },
            );
            if refresh.clicked() {
                action = ConffilesPageAction::Refresh;
            }
        },
    );

    body(ui, "conffiles-page", |ui| {
        if !scan.warnings.is_empty() {
            widgets::notice(ui, Tone::Warn, Icon::Info, |ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(ui, i18n.get(Key::GUI_CONF_SCAN_NOTES), Txt::Label, t.text);
                for warning in &scan.warnings {
                    widgets::label(ui, warning, Txt::Small, t.text_muted);
                }
            });
        }

        let groups = scan.grouped();
        if groups.is_empty() {
            widgets::notice(ui, Tone::Ok, Icon::Ok, |ui| {
                widgets::label(ui, i18n.get(Key::GUI_CONF_EMPTY), Txt::Body, t.text);
            });
            return;
        }

        for (group_idx, group_summary) in groups.iter().enumerate() {
            widgets::section_cap(ui, group_title(ui, group_summary.group), group_idx == 0);
            for entry in &group_summary.entries {
                let preview = previews.get(&entry.artifact_path);
                if let Some(choice) = show_entry_card(ui, entry, preview, state, &t) {
                    action = ConffilesPageAction::Choose {
                        artifact_path: entry.artifact_path.clone(),
                        choice,
                    };
                }
            }
        }
    });

    action
}

fn group_title(ui: &Ui, group: ConffileGroup) -> &'static str {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    match group {
        ConffileGroup::AuthAndAccess => i18n.get(Key::GUI_CONF_GRP_AUTH),
        ConffileGroup::Boot => i18n.get(Key::GUI_DOCTOR_CAT_BOOT),
        ConffileGroup::Network => i18n.get(Key::GUI_CONF_GRP_NET),
        ConffileGroup::Services => i18n.get(Key::GUI_DOCTOR_CAT_SERVICES),
        ConffileGroup::Desktop => i18n.get(Key::GUI_DOCTOR_CAT_DESKTOP),
        ConffileGroup::Other => i18n.get(Key::GUI_CONF_GRP_OTHER),
    }
}

fn recommendation_badge(ui: &Ui, rec: Recommendation) -> (&'static str, Tone, Option<Icon>) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    match rec {
        Recommendation::KeepMine => (i18n.get(Key::GUI_CONF_REC_KEEP), Tone::Ok, Some(Icon::Shield)),
        Recommendation::TakeNew => (i18n.get(Key::GUI_CONF_REC_TAKE), Tone::Info, None),
        Recommendation::ReviewMerge => (i18n.get(Key::GUI_CONF_REC_REVIEW), Tone::Warn, None),
        Recommendation::CleanOldBackup => (i18n.get(Key::GUI_CONF_REC_CLEAN), Tone::Neutral, None),
    }
}

fn entry_help_spec(entry: &ConffileEntry, title: &str, action_summary: &str) -> HelpCardSpec {
    let mut badges = Vec::new();
    if entry.sensitive {
        badges.push("Protected".to_owned());
    }
    if let Some(owner) = &entry.owner {
        badges.push(format!("Package: {owner}"));
    }
    let mut tech = vec![
        format!("Active file: {}", entry.base_path.display()),
        format!("Saved copy: {}", entry.artifact_path.display()),
        format!("Type: {}", entry.kind.suffix()),
    ];
    if let Some(owner) = &entry.owner {
        tech.push(format!("Package: {owner}"));
    }
    HelpCardSpec {
        title: title.to_owned(),
        plain_summary: action_summary.to_owned(),
        badges,
        tech_detail: Some(tech.join("\n")),
        related_command: None,
    }
}

fn show_entry_card(
    ui: &mut Ui,
    entry: &ConffileEntry,
    preview: Option<&DiffPreview>,
    state: &mut ConffilesPageState,
    t: &Tokens,
) -> Option<Choice> {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let mut chosen = None;
    let is_redacted = entry.sensitive || matches!(preview, Some(DiffPreview::Redacted));
    let display_name = entry
        .base_path
        .file_name()
        .and_then(|n| n.to_str())
        .map_or_else(|| entry.base_path.display().to_string(), ToOwned::to_owned);

    ui.push_id(&entry.artifact_path, |ui| {
        widgets::card(ui, widgets::pad(), radius::LG, |ui| {
            ui.spacing_mut().item_spacing.y = space::MD;

            // Header line: base file name + Protected badge (when sensitive) + recommendation badge.
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::label_line(ui, &display_name, Txt::Title, t.text);
                if entry.sensitive {
                    widgets::badge(ui, i18n.get(Key::GUI_CONF_PROTECTED), Tone::Warn, Some(Icon::Lock));
                }
                let (rec_text, rec_tone, rec_icon) = recommendation_badge(ui, entry.recommendation);
                widgets::badge(ui, rec_text, rec_tone, rec_icon);
            });

            // Plain one-sentence recommendation reason.
            widgets::label(ui, &entry.reason, Txt::Body, t.text);

            // Collapsed technical metadata (paths, suffix, owning package; never file contents).
            let meta_key = Id::unique(("conffile-meta", &entry.artifact_path));
            let mut meta_open = ui
                .ctx()
                .data(|d| d.get_temp::<bool>(meta_key))
                .unwrap_or(false);
            let meta_exp = widgets::expander(ui, i18n.get(Key::GUI_CONF_FILE_DETAILS), meta_open);
            help_card::attach(
                &meta_exp,
                &entry_help_spec(entry, &display_name, &entry.reason),
            );
            if meta_exp.clicked() {
                meta_open = !meta_open;
                ui.ctx().data_mut(|d| d.insert_temp(meta_key, meta_open));
            }
            if meta_open {
                Frame::new()
                    .fill(t.well)
                    .stroke(Stroke::new(t.line, t.border))
                    .corner_radius(corner(t.r(radius::MD)))
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = space::XS;
                        if let Some(owner) = &entry.owner {
                            widgets::label(ui, format!("Package: {owner}"), Txt::Small, t.text_muted);
                        }
                        widgets::label(
                            ui,
                            format!("Active file: {}", entry.base_path.display()),
                            Txt::Mono,
                            t.text_muted,
                        );
                        widgets::label(
                            ui,
                            format!(
                                "Saved copy: {} ({})",
                                entry.artifact_path.display(),
                                entry.kind.suffix()
                            ),
                            Txt::Mono,
                            t.text_muted,
                        );
                    });
            }

            // Security UX rule: sensitive/redacted files NEVER show a diff toggle or contents.
            if is_redacted {
                state.expanded.remove(&entry.artifact_path);
                widgets::notice(ui, Tone::Neutral, Icon::Lock, |ui| {
                    widgets::label(
                        ui,
                        i18n.get(Key::GUI_CONF_HIDDEN_NOTICE),
                        Txt::Small,
                        t.text_muted,
                    );
                });
            } else {
                let open = state.is_expanded(&entry.artifact_path);
                let show_changes = i18n.get(Key::GUI_CONF_SHOW_CHANGES);
                let diff_exp = widgets::expander(ui, show_changes, open);
                help_card::attach(
                    &diff_exp,
                    &entry_help_spec(
                        entry,
                        show_changes,
                        "Compares your active configuration file with the version saved during the update.",
                    ),
                );
                if diff_exp.clicked() {
                    state.toggle(&entry.artifact_path);
                }
                if state.is_expanded(&entry.artifact_path) {
                    show_diff_preview(ui, preview, t);
                }
            }

            // Explicit choice buttons.
            let keep_lbl = i18n.get(Key::GUI_CONF_BTN_KEEP);
            let take_lbl = i18n.get(Key::GUI_CONF_BTN_TAKE);
            let remove_old_lbl = i18n.get(Key::GUI_CONF_BTN_REMOVE_OLD);
            let leave_lbl = i18n.get(Key::GUI_CONF_BTN_LEAVE);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                if entry.kind.is_dist() {
                    let keep = widgets::button(ui, keep_lbl, None, Kind::Normal, Size::Small);
                    help_card::attach(
                        &keep,
                        &entry_help_spec(
                            entry,
                            keep_lbl,
                            "Keeps your current configuration file and removes the extra saved copy.",
                        ),
                    );
                    if keep.clicked() {
                        chosen = Some(Choice::KeepMine);
                    }
                    if !is_redacted {
                        let take =
                            widgets::button(ui, take_lbl, None, Kind::Normal, Size::Small);
                        help_card::attach(
                            &take,
                            &entry_help_spec(
                                entry,
                                take_lbl,
                                "Replaces your active configuration file with the newer package default.",
                            ),
                        );
                        if take.clicked() {
                            chosen = Some(Choice::TakeNew);
                        }
                    }
                } else if entry.kind.is_old() {
                    if !entry.sensitive {
                        let remove = widgets::button(
                            ui,
                            remove_old_lbl,
                            None,
                            Kind::Normal,
                            Size::Small,
                        );
                        help_card::attach(
                            &remove,
                            &entry_help_spec(
                                entry,
                                remove_old_lbl,
                                "Deletes the old backup file while keeping your active configuration.",
                            ),
                        );
                        if remove.clicked() {
                            chosen = Some(Choice::RemoveOldBackup);
                        }
                    }
                } else if entry.kind.is_new() {
                    let keep = widgets::button(ui, keep_lbl, None, Kind::Normal, Size::Small);
                    help_card::attach(
                        &keep,
                        &entry_help_spec(
                            entry,
                            keep_lbl,
                            "Keeps your current configuration file and clears the pending copy.",
                        ),
                    );
                    if keep.clicked() {
                        chosen = Some(Choice::KeepMine);
                    }
                }

                let leave = widgets::button(ui, leave_lbl, None, Kind::Ghost, Size::Small);
                help_card::attach(
                    &leave,
                    &entry_help_spec(
                        entry,
                        leave_lbl,
                        "Leaves both files untouched so you can decide later.",
                    ),
                );
                if leave.clicked() {
                    chosen = Some(Choice::LeaveAlone);
                }
            });
        });
    });

    chosen
}

fn show_diff_preview(ui: &mut Ui, preview: Option<&DiffPreview>, t: &Tokens) {
    Frame::new()
        .fill(t.well)
        .stroke(Stroke::new(t.line, t.border))
        .corner_radius(corner(t.r(radius::MD)))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = space::XS;
            match preview {
                Some(DiffPreview::Diff(text)) => {
                    for line in text.lines() {
                        let fill = if line.starts_with('+') && !line.starts_with("+++") {
                            Some(t.info_soft)
                        } else if line.starts_with('-') && !line.starts_with("---") {
                            Some(t.warning_soft)
                        } else {
                            None
                        };
                        if let Some(bg) = fill {
                            Frame::new()
                                .fill(bg)
                                .inner_margin(Margin::symmetric(6, 1))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    widgets::label(ui, line, Txt::Mono, t.text);
                                });
                        } else {
                            widgets::label(ui, line, Txt::Mono, t.text_muted);
                        }
                    }
                }
                Some(DiffPreview::Identical) => {
                    widgets::label(
                        ui,
                        crate::tr(ui, debian_update_i18n::Key::GUI_CONF_DIFF_IDENTICAL),
                        Txt::Small,
                        t.text_muted,
                    );
                }
                Some(DiffPreview::BaseMissing) => {
                    widgets::label(
                        ui,
                        crate::tr(ui, debian_update_i18n::Key::GUI_CONF_DIFF_MISSING),
                        Txt::Small,
                        t.text_muted,
                    );
                }
                Some(DiffPreview::Binary) => {
                    widgets::label(
                        ui,
                        crate::tr(ui, debian_update_i18n::Key::GUI_CONF_DIFF_BINARY),
                        Txt::Small,
                        t.text_muted,
                    );
                }
                Some(DiffPreview::TooLarge) => {
                    widgets::label(
                        ui,
                        crate::tr(ui, debian_update_i18n::Key::GUI_CONF_DIFF_TOO_LARGE),
                        Txt::Small,
                        t.text_muted,
                    );
                }
                Some(DiffPreview::Unreadable(reason)) => {
                    widgets::label(
                        ui,
                        crate::tr_fmt(
                            ui,
                            debian_update_i18n::Key::GUI_CONF_DIFF_UNREADABLE,
                            &[("reason", reason)],
                        ),
                        Txt::Small,
                        t.text_muted,
                    );
                }
                Some(DiffPreview::Redacted) => {
                    widgets::label(
                        ui,
                        crate::tr(ui, debian_update_i18n::Key::GUI_CONF_HIDDEN_NOTICE),
                        Txt::Small,
                        t.text_muted,
                    );
                }
                None => {
                    widgets::label(
                        ui,
                        crate::tr(ui, debian_update_i18n::Key::GUI_CONF_DIFF_NOT_LOADED),
                        Txt::Small,
                        t.text_muted,
                    );
                }
            }
        });
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::conffiles::ArtifactKind;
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
    fn conffiles_page_redacts_sensitive_shadow_and_shows_normal_diff() {
        let shadow_path = PathBuf::from("/etc/shadow.dpkg-dist");
        let ssh_path = PathBuf::from("/etc/ssh/sshd_config.dpkg-dist");

        let scan = ConffileScan {
            entries: vec![
                ConffileEntry {
                    artifact_path: shadow_path.clone(),
                    base_path: PathBuf::from("/etc/shadow"),
                    base_exists: true,
                    kind: ArtifactKind::DpkgDist,
                    group: ConffileGroup::AuthAndAccess,
                    sensitive: true,
                    owner: Some("passwd".to_owned()),
                    recommendation: Recommendation::KeepMine,
                    reason: "This is a sensitive security or login file, so keep your current version to avoid losing access.".to_owned(),
                },
                ConffileEntry {
                    artifact_path: ssh_path.clone(),
                    base_path: PathBuf::from("/etc/ssh/sshd_config"),
                    base_exists: true,
                    kind: ArtifactKind::DpkgDist,
                    group: ConffileGroup::AuthAndAccess,
                    sensitive: false,
                    owner: Some("openssh-server".to_owned()),
                    recommendation: Recommendation::ReviewMerge,
                    reason: "Your file differs from the newer package version, so review the differences before deciding which to keep.".to_owned(),
                },
            ],
            warnings: Vec::new(),
        };

        let mut previews = BTreeMap::new();
        previews.insert(shadow_path.clone(), DiffPreview::Redacted);
        previews.insert(
            ssh_path.clone(),
            DiffPreview::Diff(
                "-PermitRootLogin no\n+PermitRootLogin prohibit-password\n".to_owned(),
            ),
        );

        let mut state = ConffilesPageState::default();
        // Attempt to pre-expand both; sensitive entry must still remain hidden and have no toggle.
        state.expanded.insert(shadow_path);
        state.expanded.insert(ssh_path);

        let mut h = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let _ = show_conffiles_page(ui, &scan, &previews, &mut state);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        // Exactly ONE "Show changes" toggle (for sshd_config, NEVER for /etc/shadow.dpkg-dist).
        let toggles: Vec<_> = h
            .query_all_by_role_and_label(Role::Button, "Show changes")
            .collect();
        assert_eq!(toggles.len(), 1);

        // Redacted notice must be visible for /etc/shadow.dpkg-dist.
        assert!(
            h.query_by_label("Contents hidden to protect login and security settings.")
                .is_some()
        );
    }

    #[test]
    fn conffiles_page_never_offers_show_changes_for_only_sensitive_entry() {
        let shadow_path = PathBuf::from("/etc/shadow.dpkg-dist");
        let scan = ConffileScan {
            entries: vec![ConffileEntry {
                artifact_path: shadow_path.clone(),
                base_path: PathBuf::from("/etc/shadow"),
                base_exists: true,
                kind: ArtifactKind::DpkgDist,
                group: ConffileGroup::AuthAndAccess,
                sensitive: true,
                owner: Some("passwd".to_owned()),
                recommendation: Recommendation::KeepMine,
                reason: "This is a sensitive security or login file, so keep your current version to avoid losing access.".to_owned(),
            }],
            warnings: Vec::new(),
        };
        let mut previews = BTreeMap::new();
        previews.insert(shadow_path, DiffPreview::Redacted);
        let mut state = ConffilesPageState::default();

        let mut h = Harness::builder()
            .with_size([900.0, 700.0])
            .build_ui(move |ui| {
                let _ = show_conffiles_page(ui, &scan, &previews, &mut state);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Button, "Show changes")
                .is_none()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Take new")
                .is_none()
        );
        assert!(
            h.query_by_label("Contents hidden to protect login and security settings.")
                .is_some()
        );
    }
}
