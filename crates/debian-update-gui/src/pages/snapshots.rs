//! Snapshots & History view for embedding in System Control Center / Doctor tabs.
//!
//! Displays read-only Snapper / Btrfs status (including `/etc/apt/apt.conf.d/80snapper` hook
//! detection and snapshot entries) alongside the APT transaction history (`txlog::TransactionRecord`)
//! with expandable package delta rows. Every colour comes from [`theme::Tokens`].

use debian_update_core::txlog::{DeltaKind, PackageDelta, TransactionRecord, TxStatus};
use eframe::egui::{Align, Id, Layout, Ui};

use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// One Btrfs / Snapper snapshot row rendered in the snapshot table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRow {
    /// Snapper snapshot number (e.g. `42`).
    pub number: u32,
    /// Snapshot type (e.g. `"pre"`, `"post"`, `"single"`).
    pub kind: String,
    /// Human-readable timestamp (e.g. `"2026-12-04 14:22"`).
    pub date: String,
    /// Snapshot description (e.g. `"apt upgrade"` or `"timeline"`).
    pub description: String,
    /// Optional Snapper cleanup algorithm (e.g. `"number"`, `"timeline"`).
    pub cleanup: Option<String>,
}

/// Read-only view model rendered by [`show_snapshots_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapshotsPageModel {
    /// Whether an external APT Snapper hook (such as `/etc/apt/apt.conf.d/80snapper`) is present.
    pub apt_hook_present: bool,
    /// Path to the detected APT hook (e.g. `/etc/apt/apt.conf.d/80snapper`), if present.
    pub apt_hook_path: Option<String>,
    /// Whether `/etc/snapper/configs/root` is configured.
    pub snapper_configured: bool,
    /// Detected root filesystem type (e.g. `"btrfs"`, `"ext4"`).
    pub root_fs: Option<String>,
    /// Optional status note (e.g. when `snapper list` could not be read unprivileged).
    pub status_note: Option<String>,
    /// Discovered Snapper snapshots, newest first or in Snapper order.
    pub snapshots: Vec<SnapshotRow>,
    /// Recorded APT transactions from `debian_update_core::txlog`, newest first.
    pub transactions: Vec<TransactionRecord>,
}

/// Action intent returned by [`show_snapshots_view`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotsPageAction {
    /// No action triggered this frame.
    None,
    /// User requested refreshing snapshot and APT transaction history.
    Refresh,
}

fn tx_open(ui: &Ui, id: Id) -> bool {
    ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(false)
}

fn toggle_tx(ui: &Ui, id: Id, current: bool) {
    ui.data_mut(|d| d.insert_temp(id, !current));
}

fn help_spec(
    title: &str,
    plain_summary: &str,
    badges: &[&str],
    tech_detail: Option<&str>,
    related_command: Option<&str>,
) -> HelpCardSpec {
    HelpCardSpec {
        title: title.to_owned(),
        plain_summary: plain_summary.to_owned(),
        badges: badges.iter().map(|s| (*s).to_owned()).collect(),
        tech_detail: tech_detail.map(str::to_owned),
        related_command: related_command.map(str::to_owned),
    }
}

fn tx_status_badge(ui: &Ui, status: TxStatus) -> (&'static str, Tone, Option<Icon>) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    match status {
        TxStatus::Succeeded => (i18n.get(Key::GUI_TX_STATUS_SUCCEEDED), Tone::Ok, Some(Icon::Check)),
        TxStatus::Running => (i18n.get(Key::GUI_TX_STATUS_RUNNING), Tone::Info, Some(Icon::Hourglass)),
        TxStatus::Planned => (i18n.get(Key::GUI_TX_STATUS_PLANNED), Tone::Neutral, None),
        TxStatus::Interrupted => (i18n.get(Key::GUI_TX_STATUS_INTERRUPTED), Tone::Warn, Some(Icon::Info)),
        TxStatus::Failed => (i18n.get(Key::GUI_TX_STATUS_FAILED), Tone::Bad, Some(Icon::Info)),
    }
}

fn delta_kind_badge(ui: &Ui, kind: DeltaKind) -> (&'static str, Tone) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    match kind {
        DeltaKind::Upgrade => (i18n.get(Key::GUI_DELTA_UPGRADE), Tone::Info),
        DeltaKind::Install => (i18n.get(Key::GUI_DELTA_INSTALL), Tone::Ok),
        DeltaKind::Remove => (i18n.get(Key::GUI_DELTA_REMOVE), Tone::Warn),
        DeltaKind::Purge => (i18n.get(Key::GUI_DELTA_PURGE), Tone::Bad),
        DeltaKind::Downgrade => (i18n.get(Key::GUI_DELTA_DOWNGRADE), Tone::Warn),
        DeltaKind::Reinstall => (i18n.get(Key::GUI_DELTA_REINSTALL), Tone::Neutral),
    }
}

fn format_delta_version(delta: &PackageDelta) -> String {
    match (&delta.old_version, &delta.new_version) {
        (Some(old), Some(new)) if old != new => format!("{old} -> {new}"),
        (Some(old), Some(_)) => old.clone(),
        (None, Some(new)) => new.clone(),
        (Some(old), None) => format!("{old} (removed)"),
        (None, None) => String::new(),
    }
}

fn render_snapper_status_card(ui: &mut Ui, model: &SnapshotsPageModel, t: &Tokens) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let snapper_ready = model.snapper_configured || !model.snapshots.is_empty();
    let (badge_label, badge_tone, badge_icon, summary) = if model.apt_hook_present && snapper_ready {
        let path = model
            .apt_hook_path
            .as_deref()
            .unwrap_or("/etc/apt/apt.conf.d/80snapper");
        (
            i18n.get(Key::GUI_HUB_STATUS_SNAPPER_ACTIVE),
            Tone::Ok,
            Some(Icon::Check),
            i18n.fmt(Key::GUI_SNAP_HOOK_ACTIVE_DESC, &[("path", &path)]),
        )
    } else if model.apt_hook_present {
        let path = model
            .apt_hook_path
            .as_deref()
            .unwrap_or("/etc/apt/apt.conf.d/80snapper");
        (
            i18n.get(Key::GUI_SNAP_UNCONFIGURED),
            Tone::Neutral,
            None,
            i18n.fmt(Key::GUI_SNAP_UNCONFIGURED_DESC, &[("path", &path)]),
        )
    } else if model.snapper_configured {
        (
            i18n.get(Key::GUI_SNAP_CONFIGURED),
            Tone::Info,
            Some(Icon::Layers),
            i18n.get(Key::GUI_SNAP_CONFIGURED_DESC).to_owned(),
        )
    } else {
        let fs_desc = match model.root_fs.as_deref() {
            Some(fs) if !fs.is_empty() => i18n.fmt(Key::GUI_SNAP_ROOT_FS, &[("fs", &fs)]),
            _ => i18n.get(Key::GUI_SNAP_NO_CONFIG).to_owned(),
        };
        (
            i18n.get(Key::GUI_SNAP_NONE_BADGE),
            Tone::Neutral,
            None,
            i18n.fmt(Key::GUI_SNAP_HISTORY_STILL, &[("prefix", &fs_desc)]),
        )
    };

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Layers, Tone::Neutral, true, size::TILE);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = space::SM;
                widgets::badge(ui, badge_label, badge_tone, badge_icon);
                if let Some(fs) = &model.root_fs
                    && !fs.trim().is_empty()
                {
                    widgets::badge(ui, fs, Tone::Neutral, None);
                }
                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, i18n.get(Key::GUI_SNAP_SNAPPER_STATUS), Txt::Title, t.text);
                    widgets::label(ui, summary, Txt::Body, t.text_muted);
                });
            });
        });
    });

    if let Some(note) = &model.status_note {
        widgets::notice(ui, Tone::Info, Icon::Info, |ui| {
            widgets::label(ui, note, Txt::Small, t.text_muted);
        });
    }
}

fn render_snapshot_list(ui: &mut Ui, snapshots: &[SnapshotRow], t: &Tokens) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    widgets::section_cap(ui, i18n.get(Key::GUI_SNAP_LIST_CAP), false);
    if snapshots.is_empty() {
        widgets::card(ui, widgets::pad(), radius::LG, |ui| {
            widgets::label(
                ui,
                i18n.get(Key::GUI_SNAP_LIST_EMPTY),
                Txt::Body,
                t.text_muted,
            );
        });
        return;
    }

    widgets::list(ui, false, |ui| {
        for (idx, snap) in snapshots.iter().enumerate() {
            ui.push_id(("snapshot-row", idx, snap.number), |ui| {
                let num_label = format!("#{}", snap.number);
                let title = if snap.description.trim().is_empty() {
                    i18n.fmt(Key::GUI_SNAP_ITEM_DEFAULT, &[("num", &snap.number)])
                } else {
                    snap.description.clone()
                };
                widgets::row(
                    ui,
                    idx == 0,
                    true,
                    |ui| {
                        widgets::label_line(ui, num_label, Txt::Mono, t.text_muted);
                    },
                    |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = space::XS;
                            widgets::label(ui, title, Txt::Label, t.text);
                            widgets::label(ui, &snap.date, Txt::Small, t.text_muted);
                        });
                    },
                    |ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        if let Some(cleanup) = &snap.cleanup
                            && !cleanup.trim().is_empty()
                        {
                            widgets::badge(ui, cleanup, Tone::Neutral, None);
                        }
                        if !snap.kind.trim().is_empty() {
                            widgets::badge(ui, &snap.kind, Tone::Neutral, None);
                        }
                    },
                );
            });
        }
    });
}

fn render_transactions(ui: &mut Ui, transactions: &[TransactionRecord], t: &Tokens) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    widgets::section_cap(ui, i18n.get(Key::GUI_SNAP_TX_CAP), false);
    if transactions.is_empty() {
        widgets::card(ui, widgets::pad(), radius::LG, |ui| {
            widgets::label(
                ui,
                i18n.get(Key::GUI_SNAP_TX_EMPTY),
                Txt::Body,
                t.text_muted,
            );
        });
        return;
    }

    widgets::list(ui, false, |ui| {
        for (idx, tx) in transactions.iter().enumerate() {
            ui.push_id(("tx-row", idx, &tx.id), |ui| {
                let (status_label, status_tone, status_icon) = tx_status_badge(ui, tx.status);
                let tile_tone = match status_tone {
                    Tone::Warn | Tone::Bad => status_tone,
                    _ => Tone::Neutral,
                };
                let delta_count = tx.deltas.len();
                let count_text = if delta_count == 1 {
                    i18n.get(Key::GUI_SNAP_TX_ONE_CHANGE).to_owned()
                } else {
                    i18n.fmt(Key::GUI_SNAP_TX_MANY_CHANGES, &[("count", &delta_count)])
                };
                let mut sub_parts = vec![tx.started_utc.clone(), count_text];
                if !tx.snapshot_note.trim().is_empty() {
                    sub_parts.push(tx.snapshot_note.clone());
                }
                let subtitle = sub_parts.join(" | ");

                widgets::row(
                    ui,
                    idx == 0,
                    false,
                    |ui| {
                        widgets::tile(ui, Icon::Package, tile_tone, true, size::TILE);
                    },
                    |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = space::XS;
                            widgets::label(
                                ui,
                                i18n.fmt(Key::GUI_SNAP_TX_TITLE, &[("id", &tx.id)]),
                                Txt::Label,
                                t.text,
                            );
                            widgets::label(ui, subtitle, Txt::Small, t.text_muted);

                            if !tx.deltas.is_empty() {
                                let exp_id = Id::unique(("snapshots-tx-deltas", idx, &tx.id));
                                let open = tx_open(ui, exp_id);
                                let exp_label = i18n.fmt(
                                    Key::GUI_SNAP_TX_EXPANDER,
                                    &[("id", &tx.id), ("count", &tx.deltas.len())],
                                );
                                if widgets::expander(ui, &exp_label, open).clicked() {
                                    toggle_tx(ui, exp_id, open);
                                }
                                if open {
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = space::XS;
                                        for delta in &tx.deltas {
                                            let (k_label, k_tone) =
                                                delta_kind_badge(ui, delta.kind);
                                            let pkg_name = match &delta.arch {
                                                Some(arch) if !arch.is_empty() => {
                                                    format!("{}:{arch}", delta.name)
                                                }
                                                _ => delta.name.clone(),
                                            };
                                            let ver = format_delta_version(delta);
                                            ui.horizontal_wrapped(|ui| {
                                                ui.spacing_mut().item_spacing.x = space::SM;
                                                widgets::badge(ui, k_label, k_tone, None);
                                                widgets::label_line(
                                                    ui, pkg_name, Txt::Mono, t.text,
                                                );
                                                if !ver.is_empty() {
                                                    widgets::label_line(
                                                        ui,
                                                        ver,
                                                        Txt::Small,
                                                        t.text_muted,
                                                    );
                                                }
                                            });
                                        }
                                    });
                                }
                            }
                        });
                    },
                    |ui| {
                        widgets::badge(ui, status_label, status_tone, status_icon);
                    },
                );
            });
        }
    });
}

/// Renders the Snapshots & History view and returns any [`SnapshotsPageAction`].
pub fn show_snapshots_view(ui: &mut Ui, model: &SnapshotsPageModel) -> SnapshotsPageAction {
    let t = theme::tokens_of(ui);
    let mut action = SnapshotsPageAction::None;

    ui.spacing_mut().item_spacing.y = space::LG;

    let i18n = crate::i18n_of(ui);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = space::MD;
        widgets::label_line(
            ui,
            i18n.get(debian_update_i18n::Key::GUI_DOCTOR_TAB_SNAPSHOTS),
            Txt::Title,
            t.text,
        );
        let refresh = widgets::button(
            ui,
            i18n.get(debian_update_i18n::Key::GUI_COMMON_REFRESH),
            Some(Icon::Restart),
            Kind::Ghost,
            Size::Small,
        );
        help_card::attach(
            &refresh,
            &help_spec(
                "Refresh snapshots and history",
                "Reloads Snapper status, snapshot rows, and local APT transaction history without making system changes.",
                &["Read-only", "Snapper", "APT"],
                Some("Checks /etc/apt/apt.conf.d/80snapper, /etc/snapper/configs/root, and transactions.jsonl."),
                Some("snapper list"),
            ),
        );
        if refresh.clicked() {
            action = SnapshotsPageAction::Refresh;
        }
    });

    render_snapper_status_card(ui, model, &t);
    render_snapshot_list(ui, &model.snapshots, &t);
    render_transactions(ui, &model.transactions, &t);

    action
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT as _, Queryable as _};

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

    fn sample_model() -> SnapshotsPageModel {
        SnapshotsPageModel {
            apt_hook_present: true,
            apt_hook_path: Some("/etc/apt/apt.conf.d/80snapper".to_owned()),
            snapper_configured: true,
            root_fs: Some("btrfs".to_owned()),
            status_note: None,
            snapshots: vec![
                SnapshotRow {
                    number: 42,
                    kind: "pre".to_owned(),
                    date: "2026-12-04 14:10".to_owned(),
                    description: "apt upgrade".to_owned(),
                    cleanup: Some("number".to_owned()),
                },
                SnapshotRow {
                    number: 43,
                    kind: "post".to_owned(),
                    date: "2026-12-04 14:12".to_owned(),
                    description: "apt upgrade".to_owned(),
                    cleanup: Some("number".to_owned()),
                },
            ],
            transactions: vec![TransactionRecord {
                id: "tx-20261204-01".to_owned(),
                started_utc: "2026-12-04T14:10:00Z".to_owned(),
                finished_utc: Some("2026-12-04T14:12:00Z".to_owned()),
                status: TxStatus::Succeeded,
                snapshot_note: "80snapper pre #42 / post #43".to_owned(),
                deltas: vec![
                    PackageDelta {
                        name: "mesa-vulkan-drivers".to_owned(),
                        arch: Some("amd64".to_owned()),
                        old_version: Some("25.0.1-1".to_owned()),
                        new_version: Some("25.0.2-1".to_owned()),
                        kind: DeltaKind::Upgrade,
                    },
                    PackageDelta {
                        name: "firmware-amd-graphics".to_owned(),
                        arch: None,
                        old_version: None,
                        new_version: Some("20250410-2".to_owned()),
                        kind: DeltaKind::Install,
                    },
                ],
            }],
        }
    }

    #[test]
    fn snapshots_renders_hook_status_rows_and_expands_tx_deltas() {
        let model = sample_model();
        let mut h = Harness::builder()
            .with_size([1000.0, 900.0])
            .build_ui_state(
                move |ui, last: &mut SnapshotsPageAction| {
                    let act = show_snapshots_view(ui, &model);
                    if act != SnapshotsPageAction::None {
                        *last = act;
                    }
                },
                SnapshotsPageAction::None,
            );
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Label, "80snapper active")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "btrfs").is_some());
        assert!(h.query_by_label("#42").is_some());
        assert!(h.query_by_label("#43").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Succeeded")
                .is_some()
        );

        // Delta rows are hidden until expander is clicked.
        assert!(h.query_by_label("mesa-vulkan-drivers:amd64").is_none());

        h.get_by_role_and_label(Role::Button, "Package changes (tx-20261204-01, 2)")
            .click();
        h.run();
        assert_all_controls_named(&h);
        assert!(h.query_by_label("mesa-vulkan-drivers:amd64").is_some());
        assert!(h.query_by_label("firmware-amd-graphics").is_some());

        // Refresh button dispatches Refresh.
        h.get_by_role_and_label(Role::Button, "Refresh").click();
        h.run();
        assert_eq!(*h.state(), SnapshotsPageAction::Refresh);
    }

    #[test]
    fn snapshots_empty_ext4_state_is_calm_and_accessible() {
        let model = SnapshotsPageModel {
            root_fs: Some("ext4".to_owned()),
            ..SnapshotsPageModel::default()
        };
        let mut h = Harness::builder()
            .with_size([1000.0, 900.0])
            .build_ui(move |ui| {
                let act = show_snapshots_view(ui, &model);
                assert_eq!(act, SnapshotsPageAction::None);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Label, "No snapshots")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "ext4").is_some());
    }

    #[test]
    fn snapshots_unconfigured_80snapper_shows_snapper_unconfigured_not_active() {
        let model = SnapshotsPageModel {
            root_fs: Some("btrfs".to_owned()),
            apt_hook_present: true,
            snapper_configured: false,
            ..SnapshotsPageModel::default()
        };
        let mut h = Harness::builder()
            .with_size([1000.0, 900.0])
            .build_ui(move |ui| {
                let _ = show_snapshots_view(ui, &model);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Label, "Snapper unconfigured")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "80snapper active")
                .is_none(),
            "must not claim 80snapper active when Snapper root config is absent"
        );
    }
}
