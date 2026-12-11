//! Read-only Tweaks page (`mockups/tweaks.html`).
//!
//! Displays user-scope and system-scope configuration drop-ins from
//! [`debian_update_core::tweaks::TweakStatus`] with progressive disclosure:
//! collapsed cards show only the setting title, noteworthy status badge,
//! compact actions, and a `"Details"` expander. Strictly read-only: interactive
//! controls only return [`TweaksPageAction`] intent values and never execute
//! commands or modify files. Every colour comes from [`theme::Tokens`].

use std::collections::BTreeSet;

use debian_update_core::distro::DistroProfile;
use debian_update_core::shield::{self, ShieldVerdict};
use debian_update_core::tweaks::{
    TWEAKS_SYSTEM_WRITE_OPEN, TweakId, TweakScope, TweakState, TweakStatus,
};
use eframe::egui::{Align, Layout, Ui};

use super::{body, head};
use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// UI state for [`show_tweaks_page`], tracking which tweak cards have details expanded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TweaksPageState {
    /// Tweaks whose details section is currently expanded.
    pub expanded: BTreeSet<TweakId>,
}

impl TweaksPageState {
    /// Returns `true` if the details section for `id` is currently expanded.
    pub fn is_expanded(&self, id: TweakId) -> bool {
        self.expanded.contains(&id)
    }

    /// Toggles the expanded state for `id`.
    pub fn toggle(&mut self, id: TweakId) {
        if !self.expanded.remove(&id) {
            self.expanded.insert(id);
        }
    }
}

/// Intent returned by [`show_tweaks_page`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TweaksPageAction {
    /// No action triggered this frame.
    None,
    /// User requested a fresh read-only inspection of tweak drop-in files.
    Refresh,
    /// User requested applying a tweak drop-in.
    Apply(TweakId),
    /// User requested reverting a managed tweak drop-in.
    Revert(TweakId),
}

/// Renders the read-only Tweaks page.
pub fn show_tweaks_page(
    ui: &mut Ui,
    statuses: &[TweakStatus],
    state: &mut TweaksPageState,
) -> TweaksPageAction {
    show_tweaks_page_with_profile(ui, statuses, state, None)
}

/// Renders the read-only Tweaks page with optional [`DistroProfile`] RustGuard gating.
pub fn show_tweaks_page_with_profile(
    ui: &mut Ui,
    statuses: &[TweakStatus],
    state: &mut TweaksPageState,
    profile: Option<&DistroProfile>,
) -> TweaksPageAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = TweaksPageAction::None;

    head(
        ui,
        i18n.get(Key::GUI_TWEAKS_TITLE),
        Some(i18n.get(Key::GUI_TWEAKS_SUB)),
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
                    title: "Refresh tweak status".to_owned(),
                    plain_summary: "Re-reads user and system drop-in files to check which tweaks are applied, external, or outdated.".to_owned(),
                    badges: vec![i18n.get(Key::GUI_COMMON_READ_ONLY).to_owned()],
                    tech_detail: None,
                    related_command: None,
                },
            );
            if refresh.clicked() {
                action = TweaksPageAction::Refresh;
            }
        },
    );

    body(ui, "tweaks-page", |ui| {
        if statuses.is_empty() {
            widgets::notice(ui, Tone::Info, Icon::Tweaks, |ui| {
                widgets::label(ui, i18n.get(Key::GUI_TWEAKS_EMPTY), Txt::Body, t.text_muted);
            });
            return;
        }

        let user_tweaks: Vec<&TweakStatus> = statuses
            .iter()
            .filter(|s| s.spec.scope == TweakScope::User)
            .collect();
        let system_tweaks: Vec<&TweakStatus> = statuses
            .iter()
            .filter(|s| s.spec.scope == TweakScope::System)
            .collect();

        if !user_tweaks.is_empty() {
            widgets::section_cap(ui, i18n.get(Key::GUI_TWEAKS_USER_CAP), true);
            for status in &user_tweaks {
                if let Some(a) = show_tweak_card(ui, status, state, profile, &t) {
                    action = a;
                }
            }
        }

        if !system_tweaks.is_empty() {
            widgets::section_cap(
                ui,
                i18n.get(Key::GUI_TWEAKS_SYSTEM_CAP),
                user_tweaks.is_empty(),
            );
            for status in system_tweaks {
                if let Some(a) = show_tweak_card(ui, status, state, profile, &t) {
                    action = a;
                }
            }
        }
    });

    action
}

fn is_platform_unavailable_reason(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    lower.contains("relies on systemd")
        || lower.contains("not installed")
        || lower.contains("not available")
        || lower.contains("not supported")
        || lower.contains("ntsync")
        || lower.contains("kernel")
        || lower.contains("blocked")
}

fn shield_blocked_reason(profile: Option<&DistroProfile>, id: TweakId) -> Option<String> {
    let p = profile?;
    match shield::allows_tweak(p, id) {
        ShieldVerdict::Hide { reason } | ShieldVerdict::HardBlock { reason, .. } => Some(reason),
        ShieldVerdict::Allow | ShieldVerdict::AllowWithNote { .. } | ShieldVerdict::WarnGate { .. } => {
            None
        }
    }
}

fn noteworthy_badge(
    status: &TweakStatus,
    shield_reason: Option<&str>,
) -> Option<(&'static str, Tone, Option<Icon>)> {
    if shield_reason.is_some() {
        return Some(("Unavailable", Tone::Neutral, None));
    }
    match &status.state {
        TweakState::Applied => Some(("Applied", Tone::Ok, Some(Icon::Check))),
        TweakState::ActiveExternally { .. } => Some(("Active (existing)", Tone::Ok, Some(Icon::Check))),
        TweakState::NotApplied => None,
        TweakState::ModifiedByUsOutdated => Some(("Outdated", Tone::Warn, None)),
        TweakState::UnmanagedConflict => Some(("Conflict", Tone::Bad, Some(Icon::Bug))),
        TweakState::Unreadable(reason) => {
            if is_platform_unavailable_reason(reason) {
                Some(("Unavailable", Tone::Neutral, None))
            } else {
                Some(("Unreadable", Tone::Bad, Some(Icon::Bug)))
            }
        }
    }
}

fn tweak_icon(id: TweakId) -> Icon {
    match id {
        TweakId::FileLimits => Icon::File,
        TweakId::TransparentHugepages => Icon::Layers,
        TweakId::TcpBbr => Icon::Globe,
        TweakId::Ntsync => Icon::Kernel,
        TweakId::GamepadForcefield => Icon::Plug,
        TweakId::NvmeDirectIo => Icon::Disk,
        TweakId::ShaderDiskCache => Icon::Gpu,
        TweakId::PipewireQuantum => Icon::Tweaks,
        TweakId::FastBootShutdown => Icon::Restart,
    }
}

fn show_tweak_card(
    ui: &mut Ui,
    status: &TweakStatus,
    state: &mut TweaksPageState,
    profile: Option<&DistroProfile>,
    t: &Tokens,
) -> Option<TweaksPageAction> {
    let mut triggered = None;
    let blocked_reason = shield_blocked_reason(profile, status.spec.id);
    let badge = noteworthy_badge(status, blocked_reason.as_deref());
    let system_gated = status.spec.scope == TweakScope::System && !TWEAKS_SYSTEM_WRITE_OPEN;
    let is_conflict = matches!(status.state, TweakState::UnmanagedConflict);
    let is_unreadable = !status.is_available();
    let is_platform_unavailable = blocked_reason.is_some()
        || matches!(&status.state, TweakState::Unreadable(r) if is_platform_unavailable_reason(r));

    let can_apply = !system_gated
        && blocked_reason.is_none()
        && status.is_available()
        && matches!(
            status.state,
            TweakState::NotApplied | TweakState::ModifiedByUsOutdated
        );
    let can_revert = !system_gated
        && blocked_reason.is_none()
        && status.is_available()
        && matches!(
            status.state,
            TweakState::Applied | TweakState::ModifiedByUsOutdated
        );

    let is_external = matches!(status.state, TweakState::ActiveExternally { .. });
    let is_applied = matches!(status.state, TweakState::Applied);
    let is_not_applied = matches!(status.state, TweakState::NotApplied);
    let apply_disabled_tip = if let Some(reason) = blocked_reason.as_deref() {
        reason
    } else if is_conflict {
        "Unmanaged conflict: we never overwrite files without our management marker."
    } else if is_external {
        "Already active via your existing system configuration - DebianUpdate leaves it untouched."
    } else if is_platform_unavailable {
        if let TweakState::Unreadable(r) = &status.state {
            r.as_str()
        } else {
            "Not available on this kernel or init system."
        }
    } else if is_unreadable {
        "Target path could not be safely inspected."
    } else if is_applied {
        "This setting is already applied."
    } else if system_gated {
        "System settings require the privileged helper and an open write gate."
    } else {
        "This setting cannot be applied right now."
    };

    let revert_disabled_tip = if let Some(reason) = blocked_reason.as_deref() {
        reason
    } else if is_conflict {
        "Unmanaged conflict: we never delete files without our management marker."
    } else if is_external {
        "Managed outside DebianUpdate - edit or remove your existing config file directly."
    } else if is_platform_unavailable {
        if let TweakState::Unreadable(r) = &status.state {
            r.as_str()
        } else {
            "Not available on this kernel or init system."
        }
    } else if is_unreadable {
        "Target path could not be safely inspected."
    } else if is_not_applied {
        "This setting is not currently applied."
    } else if system_gated {
        "System settings require the privileged helper and an open write gate."
    } else {
        "This setting cannot be reverted right now."
    };

    let tile_tone = if is_platform_unavailable {
        Tone::Neutral
    } else {
        match status.state {
            TweakState::Applied | TweakState::ActiveExternally { .. } => Tone::Ok,
            TweakState::ModifiedByUsOutdated => Tone::Warn,
            TweakState::UnmanagedConflict | TweakState::Unreadable(_) => Tone::Bad,
            TweakState::NotApplied => Tone::Neutral,
        }
    };

    let scope_badge = match status.spec.scope {
        TweakScope::User => "User scope",
        TweakScope::System => "System scope",
    };
    let apply_help = HelpCardSpec {
        title: format!("Apply: {}", status.spec.title),
        plain_summary: status.spec.summary.to_owned(),
        badges: vec![scope_badge.to_owned(), "Reversible".to_owned()],
        tech_detail: Some(format!(
            "Target: {}. {}",
            status.spec.target_path, apply_disabled_tip
        )),
        related_command: None,
    };
    let revert_help = HelpCardSpec {
        title: format!("Revert: {}", status.spec.title),
        plain_summary: "Removes only the DebianUpdate-managed drop-in file for this tweak, leaving any unmanaged system files untouched.".to_owned(),
        badges: vec![scope_badge.to_owned(), "Safe".to_owned()],
        tech_detail: Some(format!(
            "Target: {}. {}",
            status.spec.target_path, revert_disabled_tip
        )),
        related_command: None,
    };
    let details_help = HelpCardSpec {
        title: status.spec.title.to_owned(),
        plain_summary: status.spec.summary.to_owned(),
        badges: vec![scope_badge.to_owned(), "Details".to_owned()],
        tech_detail: Some(format!("Drop-in path: {}", status.spec.target_path)),
        related_command: None,
    };

    ui.push_id(("tweak-card", status.spec.key), |ui| {
        widgets::card(ui, widgets::pad(), radius::LG, |ui| {
            ui.spacing_mut().item_spacing.y = space::MD;

            let narrow = ui.available_width() < 680.0;
            let revert_icon = if system_gated {
                Some(Icon::Lock)
            } else {
                Some(Icon::Restart)
            };
            let apply_icon = if system_gated {
                Some(Icon::Lock)
            } else {
                Some(Icon::Check)
            };

            if narrow {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::tile(ui, tweak_icon(status.spec.id), tile_tone, false, size::TILE);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::SM;
                            widgets::label(ui, status.spec.title, Txt::Title, t.text);
                            if let Some((badge_text, badge_tone, badge_icon)) = badge {
                                widgets::badge(ui, badge_text, badge_tone, badge_icon);
                            }
                        });
                    });
                });
                let apply_lbl = crate::tr(ui, debian_update_i18n::Key::GUI_COMMON_APPLY);
                let revert_lbl = crate::tr(ui, debian_update_i18n::Key::GUI_COMMON_REVERT);
                let details_lbl = crate::tr(ui, debian_update_i18n::Key::GUI_COMMON_DETAILS);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    ui.add_enabled_ui(can_apply, |ui| {
                        let resp = widgets::button(
                            ui,
                            apply_lbl,
                            apply_icon,
                            if can_apply { Kind::Normal } else { Kind::Ghost },
                            Size::Small,
                        )
                        .on_disabled_hover_text(apply_disabled_tip);
                        help_card::attach(&resp, &apply_help);
                        if resp.clicked() {
                            triggered = Some(TweaksPageAction::Apply(status.spec.id));
                        }
                    });
                    ui.add_enabled_ui(can_revert, |ui| {
                        let resp = widgets::button(
                            ui,
                            revert_lbl,
                            revert_icon,
                            Kind::Ghost,
                            Size::Small,
                        )
                        .on_disabled_hover_text(revert_disabled_tip);
                        help_card::attach(&resp, &revert_help);
                        if resp.clicked() {
                            triggered = Some(TweaksPageAction::Revert(status.spec.id));
                        }
                    });
                    let open = state.is_expanded(status.spec.id);
                    let exp = widgets::expander(ui, details_lbl, open);
                    help_card::attach(&exp, &details_help);
                    if exp.clicked() {
                        state.toggle(status.spec.id);
                    }
                });
            } else {
                let apply_lbl = crate::tr(ui, debian_update_i18n::Key::GUI_COMMON_APPLY);
                let revert_lbl = crate::tr(ui, debian_update_i18n::Key::GUI_COMMON_REVERT);
                let details_lbl = crate::tr(ui, debian_update_i18n::Key::GUI_COMMON_DETAILS);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = space::LG;
                    widgets::tile(ui, tweak_icon(status.spec.id), tile_tone, false, size::TILE);

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;

                        let open = state.is_expanded(status.spec.id);
                        let exp = widgets::expander(ui, details_lbl, open);
                        help_card::attach(&exp, &details_help);
                        if exp.clicked() {
                            state.toggle(status.spec.id);
                        }

                        ui.add_enabled_ui(can_revert, |ui| {
                            let resp = widgets::button(
                                ui,
                                revert_lbl,
                                revert_icon,
                                Kind::Ghost,
                                Size::Small,
                            )
                            .on_disabled_hover_text(revert_disabled_tip);
                            help_card::attach(&resp, &revert_help);
                            if resp.clicked() {
                                triggered = Some(TweaksPageAction::Revert(status.spec.id));
                            }
                        });

                        ui.add_enabled_ui(can_apply, |ui| {
                            let resp = widgets::button(
                                ui,
                                apply_lbl,
                                apply_icon,
                                if can_apply {
                                    Kind::Normal
                                } else {
                                    Kind::Ghost
                                },
                                Size::Small,
                            )
                            .on_disabled_hover_text(apply_disabled_tip);
                            help_card::attach(&resp, &apply_help);
                            if resp.clicked() {
                                triggered = Some(TweaksPageAction::Apply(status.spec.id));
                            }
                        });

                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = space::MD;
                            widgets::label_line(ui, status.spec.title, Txt::Title, t.text);
                            if let Some((badge_text, badge_tone, badge_icon)) = badge {
                                widgets::badge(ui, badge_text, badge_tone, badge_icon);
                            }
                        });
                    });
                });
            }

            if let Some(reason) = blocked_reason.as_deref() {
                widgets::label(ui, reason, Txt::Small, t.text_muted);
            } else if let TweakState::ActiveExternally { source } = &status.state {
                widgets::label(
                    ui,
                    format!("Detected active via {source}"),
                    Txt::Small,
                    t.text_muted,
                );
            } else if let TweakState::UnmanagedConflict = &status.state {
                widgets::notice(ui, Tone::Bad, Icon::Lock, |ui| {
                    widgets::label(
                        ui,
                        "Existing unmanaged file at this path - Apply and Revert are disabled to protect your changes.",
                        Txt::Small,
                        t.text,
                    );
                });
            } else if let TweakState::Unreadable(reason) = &status.state {
                if is_platform_unavailable {
                    widgets::label(ui, reason, Txt::Small, t.text_muted);
                } else {
                    widgets::notice(ui, Tone::Bad, Icon::Bug, |ui| {
                        widgets::label(
                            ui,
                            format!("Cannot inspect target file: {reason}"),
                            Txt::Small,
                            t.text,
                        );
                    });
                }
            }

            if state.is_expanded(status.spec.id) {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, status.spec.summary, Txt::Body, t.text);
                    widgets::label(
                        ui,
                        status.resolved_path.display().to_string(),
                        Txt::Mono,
                        t.text_muted,
                    );
                    widgets::label(ui, status.spec.post_apply_hint, Txt::Small, t.text_muted);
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
    use debian_update_core::tweaks::spec;
    use eframe::egui::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT as _, Queryable as _};
    use std::path::PathBuf;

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

    fn make_status(id: TweakId, state: TweakState) -> TweakStatus {
        let s = spec(id);
        let resolved_path = match s.scope {
            TweakScope::System => PathBuf::from(s.target_path),
            TweakScope::User => PathBuf::from("/home/tester").join(s.target_path),
        };
        TweakStatus {
            spec: s,
            resolved_path,
            state,
        }
    }

    #[test]
    fn tweaks_page_handles_empty_list_cleanly() {
        let mut state = TweaksPageState::default();
        let mut h = Harness::builder()
            .with_size([900.0, 700.0])
            .build_ui(move |ui| {
                let action = show_tweaks_page(ui, &[], &mut state);
                assert_eq!(action, TweaksPageAction::None);
            });
        h.run();
        assert_all_controls_named(&h);
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
    }

    #[test]
    fn collapsed_card_hides_details_and_omits_not_applied_badge() {
        let status = make_status(TweakId::ShaderDiskCache, TweakState::NotApplied);
        let title = status.spec.title;
        let summary = status.spec.summary;
        let path_str = status.resolved_path.display().to_string();
        let statuses = vec![status];
        let mut state = TweaksPageState::default();

        let mut h = Harness::builder()
            .with_size([960.0, 700.0])
            .build_ui(move |ui| {
                let _ = show_tweaks_page(ui, &statuses, &mut state);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Label, title).is_some());
        assert!(h.query_by_role_and_label(Role::Button, "Apply").is_some());
        assert!(h.query_by_role_and_label(Role::Button, "Revert").is_some());
        assert!(h.query_by_role_and_label(Role::Button, "Details").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Not applied")
                .is_none(),
            "NotApplied should not show a status badge"
        );
        assert!(
            h.query_by_label(summary).is_none(),
            "collapsed card must not show spec.summary"
        );
        assert!(
            h.query_by_label(path_str.as_str()).is_none(),
            "collapsed card must not show resolved_path"
        );
    }

    #[test]
    fn expanded_card_reveals_summary_path_and_hint() {
        let status = make_status(TweakId::ShaderDiskCache, TweakState::NotApplied);
        let summary = status.spec.summary;
        let path_str = status.resolved_path.display().to_string();
        let hint = status.spec.post_apply_hint;
        let statuses = vec![status];
        let mut state = TweaksPageState::default();
        state.expanded.insert(TweakId::ShaderDiskCache);

        let mut h = Harness::builder()
            .with_size([960.0, 700.0])
            .build_ui(move |ui| {
                let _ = show_tweaks_page(ui, &statuses, &mut state);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_label(summary).is_some());
        assert!(h.query_by_label(path_str.as_str()).is_some());
        assert!(h.query_by_label(hint).is_some());
    }

    #[test]
    fn tweaks_page_renders_noteworthy_badges_and_groups() {
        let statuses = vec![
            make_status(TweakId::PipewireQuantum, TweakState::Applied),
            make_status(TweakId::ShaderDiskCache, TweakState::NotApplied),
            make_status(TweakId::TcpBbr, TweakState::ModifiedByUsOutdated),
            make_status(TweakId::FileLimits, TweakState::UnmanagedConflict),
            make_status(
                TweakId::Ntsync,
                TweakState::Unreadable("refusing symlink".to_owned()),
            ),
        ];
        let mut state = TweaksPageState::default();

        let mut h = Harness::builder()
            .with_size([960.0, 1200.0])
            .build_ui(move |ui| {
                let _ = show_tweaks_page(ui, &statuses, &mut state);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "Applied").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Not applied")
                .is_none()
        );
        assert!(h.query_by_role_and_label(Role::Label, "Outdated").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "Conflict").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Unreadable")
                .is_some()
        );
        assert_eq!(
            h.query_all_by_role_and_label(Role::Button, "Details")
                .count(),
            5
        );
    }

    #[test]
    fn unmanaged_conflict_disables_both_apply_and_revert_and_shows_warning() {
        let statuses = vec![make_status(
            TweakId::ShaderDiskCache,
            TweakState::UnmanagedConflict,
        )];
        let mut state = TweaksPageState::default();

        let mut h = Harness::builder()
            .with_size([900.0, 700.0])
            .build_ui(move |ui| {
                let _ = show_tweaks_page(ui, &statuses, &mut state);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_label_contains("Existing unmanaged file at this path")
                .is_some()
        );

        let apply_btn = h
            .query_by_role_and_label(Role::Button, "Apply")
            .expect("Apply button present");
        let revert_btn = h
            .query_by_role_and_label(Role::Button, "Revert")
            .expect("Revert button present");

        assert!(
            apply_btn.accesskit_node().is_disabled(),
            "Apply must be disabled on UnmanagedConflict"
        );
        assert!(
            revert_btn.accesskit_node().is_disabled(),
            "Revert must be disabled on UnmanagedConflict"
        );
    }

    #[test]
    fn user_tweak_allows_apply_while_system_tweak_is_gated() {
        const { assert!(TWEAKS_SYSTEM_WRITE_OPEN) };

        let user_only = vec![make_status(
            TweakId::ShaderDiskCache,
            TweakState::NotApplied,
        )];
        let mut user_state = TweaksPageState::default();
        let mut h_user = Harness::builder()
            .with_size([900.0, 700.0])
            .build_ui(move |ui| {
                let _ = show_tweaks_page(ui, &user_only, &mut user_state);
            });
        h_user.run();
        let user_apply = h_user
            .query_by_role_and_label(Role::Button, "Apply")
            .expect("User Apply button");
        assert!(
            !user_apply.accesskit_node().is_disabled(),
            "User tweak Apply should be enabled when NotApplied"
        );

        let sys_only = vec![make_status(TweakId::TcpBbr, TweakState::NotApplied)];
        let mut sys_state = TweaksPageState::default();
        let mut h_sys = Harness::builder()
            .with_size([900.0, 700.0])
            .build_ui(move |ui| {
                let _ = show_tweaks_page(ui, &sys_only, &mut sys_state);
            });
        h_sys.run();
        let sys_apply = h_sys
            .query_by_role_and_label(Role::Button, "Apply")
            .expect("System Apply button");
        assert!(
            !sys_apply.accesskit_node().is_disabled(),
            "System tweak Apply must be enabled when TWEAKS_SYSTEM_WRITE_OPEN is true"
        );
    }

    #[test]
    fn details_expander_click_toggles_and_user_apply_emits_action() {
        let status = make_status(TweakId::ShaderDiskCache, TweakState::NotApplied);
        let summary = status.spec.summary;
        let statuses = vec![status];
        let last_action = std::rc::Rc::new(std::cell::RefCell::new(TweaksPageAction::None));
        let last_action_cb = std::rc::Rc::clone(&last_action);
        let mut state = TweaksPageState::default();

        let mut h = Harness::builder()
            .with_size([900.0, 700.0])
            .build_ui(move |ui| {
                let a = show_tweaks_page(ui, &statuses, &mut state);
                if a != TweaksPageAction::None {
                    *last_action_cb.borrow_mut() = a;
                }
            });
        h.run();
        assert!(h.query_by_label(summary).is_none());

        // Click Details to expand.
        h.get_by_role_and_label(Role::Button, "Details").click();
        h.run();
        assert!(h.query_by_label(summary).is_some());

        // Click Details again to collapse.
        h.get_by_role_and_label(Role::Button, "Details").click();
        h.run();
        assert!(h.query_by_label(summary).is_none());

        // Click Apply on enabled user tweak.
        h.get_by_role_and_label(Role::Button, "Apply").click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            TweaksPageAction::Apply(TweakId::ShaderDiskCache)
        );
    }

    #[test]
    fn active_externally_and_narrow_layout_render_cleanly() {
        let statuses = vec![make_status(
            TweakId::TcpBbr,
            TweakState::ActiveExternally {
                source: "/etc/sysctl.d/99-bbr.conf".to_owned(),
            },
        )];
        let mut state = TweaksPageState::default();

        let mut h = Harness::builder()
            .with_size([520.0, 700.0])
            .build_ui(move |ui| {
                let _ = show_tweaks_page(ui, &statuses, &mut state);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Label, "Active (existing)")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("Detected active via /etc/sysctl.d/99-bbr.conf")
                .is_some()
        );
        assert!(
            h.get_by_role_and_label(Role::Button, "Apply")
                .accesskit_node()
                .is_disabled()
        );
        assert!(
            h.get_by_role_and_label(Role::Button, "Revert")
                .accesskit_node()
                .is_disabled()
        );
    }

    #[test]
    fn tweaks_page_source_uses_ascii_only_glyphs() {
        let src = include_str!("tweaks.rs");
        assert!(
            src.is_ascii(),
            "pages/tweaks.rs must stay strictly ASCII for UI glyphs"
        );
    }

    #[test]
    fn non_systemd_host_disables_systemd_tweaks_calmly() {
        use debian_update_core::sysroot::SysRoot;
        use debian_update_core::testkit::TempDir;

        let tmp = TempDir::new("tweaks-sysvinit").expect("tmp");
        let root = SysRoot::at(tmp.path());
        std::fs::create_dir_all(root.path("/etc")).expect("mkdir");
        std::fs::write(
            root.path("/etc/os-release"),
            "ID=devuan\nVERSION_ID=\"6\"\nVERSION_CODENAME=excalibur\nPRETTY_NAME=\"Devuan GNU/Linux 6 (excalibur)\"\n",
        )
        .expect("os-release");
        let profile = DistroProfile::detect(&root);
        assert!(!profile.init.is_systemd());

        let statuses = vec![make_status(TweakId::FastBootShutdown, TweakState::NotApplied)];
        let mut state = TweaksPageState::default();
        let mut h = Harness::builder()
            .with_size([900.0, 600.0])
            .build_ui(move |ui| {
                let _ = show_tweaks_page_with_profile(ui, &statuses, &mut state, Some(&profile));
            });
        h.run();
        assert_all_controls_named(&h);
        assert!(h.query_by_role_and_label(Role::Label, "Unavailable").is_some());
        assert!(
            h.get_by_role_and_label(Role::Button, "Apply")
                .accesskit_node()
                .is_disabled()
        );
    }
}
