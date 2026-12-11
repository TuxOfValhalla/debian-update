//! Updates lifecycle state views: held-back package verdicts, live run progress, completion
//! summary with service/app follow-ups, and structured failure/repair guidance.
//!
//! All views are strictly read-only: interactive controls return intent enum values and never
//! execute shell commands or mutate system state. Every colour comes from [`theme::Tokens`].

use std::collections::{BTreeSet, VecDeque};

use debian_update_core::held::{Judgement, Verdict};
use debian_update_core::needrestart::{self, Report as NeedRestartReport};
use debian_update_core::progress::{
    End, Event, Failure, Note, Phase, PkgAction, RestartWhy, Sink, Step, StepId, Warning,
};
use debian_update_core::reboot::{Assessment, Reason};
use eframe::egui::{Align, Frame, Id, Layout, Margin, Rect, Sense, Stroke, Ui, vec2};

use super::bytes;
use crate::icons::Icon;
use crate::theme::paint::corner;
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// Maximum number of log lines retained by [`RunProgressModel`].
pub const MAX_LOG_LINES: usize = 500;

// ------------------------------------------------------------------ held-back view

/// Intent returned by [`show_held_list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldViewAction {
    /// No action triggered this frame.
    None,
    /// User asked to inspect a held package's details.
    InspectPackage(String),
    /// User clicked the secondary `Install safely` button on a verified `Verdict::CanInstallNow` card.
    InstallSafely(String),
}

/// Maps a [`Verdict`] to its status tone, short badge text, tile icon, and plain one-sentence
/// explanation.
fn verdict_copy(ui: &Ui, v: &Verdict) -> (Tone, &'static str, Icon, String) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    match v {
        Verdict::HeldByUser => (
            Tone::Neutral,
            i18n.get(Key::GUI_HELD_VERDICT_USER),
            Icon::Lock,
            i18n.get(Key::GUI_HELD_VERDICT_USER_DESC).to_owned(),
        ),
        Verdict::Pinned { priority } => {
            let msg = match priority {
                Some(p) => i18n.fmt(Key::GUI_HELD_VERDICT_PINNED_PRIO, &[("priority", p)]),
                None => i18n.get(Key::GUI_HELD_VERDICT_PINNED_DESC).to_owned(),
            };
            (Tone::Neutral, i18n.get(Key::GUI_HELD_VERDICT_PINNED), Icon::Lock, msg)
        }
        Verdict::Phased { percent } => {
            let msg = match percent {
                Some(pct) => i18n.fmt(Key::GUI_HELD_VERDICT_PHASED_PCT, &[("percent", pct)]),
                None => i18n.get(Key::GUI_HELD_VERDICT_PHASED_DESC).to_owned(),
            };
            (Tone::Info, i18n.get(Key::GUI_HELD_VERDICT_PHASED), Icon::Hourglass, msg)
        }
        Verdict::Transition {
            transition,
            affected,
            removes,
        } => {
            let msg = if removes.is_empty() {
                i18n.fmt(
                    Key::GUI_HELD_VERDICT_TRANSITION_DESC,
                    &[("affected", affected), ("transition", transition)],
                )
            } else {
                let rem_count = removes.len();
                i18n.fmt(
                    Key::GUI_HELD_VERDICT_TRANSITION_REM,
                    &[
                        ("affected", affected),
                        ("transition", transition),
                        ("removes", &rem_count),
                    ],
                )
            };
            (
                Tone::Warn,
                i18n.get(Key::GUI_HELD_VERDICT_TRANSITION),
                Icon::Hourglass,
                msg,
            )
        }
        Verdict::RcBug { bugs } => {
            let msg = if bugs.len() == 1 {
                i18n.get(Key::GUI_HELD_VERDICT_RCBUG_ONE).to_owned()
            } else {
                let count = bugs.len();
                i18n.fmt(Key::GUI_HELD_VERDICT_RCBUG_MANY, &[("count", &count)])
            };
            (Tone::Bad, i18n.get(Key::GUI_HELD_VERDICT_RCBUG), Icon::Bug, msg)
        }
        Verdict::WouldRemove { removes } => {
            let msg = if removes.len() == 1 {
                i18n.fmt(Key::GUI_HELD_VERDICT_REMOVE_ONE, &[("pkg", &removes[0])])
            } else {
                let count = removes.len();
                i18n.fmt(Key::GUI_HELD_VERDICT_REMOVE_MANY, &[("count", &count)])
            };
            (Tone::Bad, i18n.get(Key::GUI_HELD_VERDICT_REMOVE), Icon::Shield, msg)
        }
        Verdict::CanInstallNow { adds, upgrades, .. } => {
            let adds_n = adds.len();
            let upgrades_n = upgrades.len();
            let msg = i18n.fmt(
                Key::GUI_HELD_VERDICT_CAN_INSTALL_DESC,
                &[("adds", &adds_n), ("upgrades", &upgrades_n)],
            );
            (
                Tone::Ok,
                i18n.get(Key::GUI_HELD_VERDICT_CAN_INSTALL),
                Icon::Ok,
                msg,
            )
        }
        Verdict::CouldNotCheck { .. } => (
            Tone::Warn,
            i18n.get(Key::GUI_HELD_VERDICT_UNKNOWN),
            Icon::Info,
            i18n.get(Key::GUI_HELD_VERDICT_UNKNOWN_DESC).to_owned(),
        ),
    }
}

/// Formats collapsible technical detail lines for one [`Judgement`].
fn technical_details(j: &Judgement) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(src) = &j.source {
        lines.push(format!("Source package: {src}"));
    }
    if let Some(days) = j.age_days {
        lines.push(format!("Upload age in sid: {days} days"));
    }
    if j.feed_unchecked {
        lines
            .push("Upstream Debian feeds were partially unavailable during this check.".to_owned());
    }
    match &j.verdict {
        Verdict::HeldByUser => {
            lines.push("Held via apt-mark hold. No hold state is modified here.".to_owned());
        }
        Verdict::Pinned { priority } => {
            if let Some(p) = priority {
                lines.push(format!("Effective APT pin priority: {p}"));
            }
        }
        Verdict::Phased { percent } => {
            if let Some(p) = percent {
                lines.push(format!("Phased rollout share: {p}%"));
            }
        }
        Verdict::Transition {
            transition,
            affected,
            removes,
        } => {
            lines.push(format!(
                "Transition: {transition} ({affected} source packages affected)"
            ));
            if !removes.is_empty() {
                lines.push(format!("Would remove: {}", removes.join(", ")));
            }
        }
        Verdict::RcBug { bugs } => {
            for b in bugs {
                lines.push(format!(
                    "Debian bug #{}: {} ({})",
                    b.number, b.title, b.package
                ));
            }
        }
        Verdict::WouldRemove { removes } => {
            if !removes.is_empty() {
                lines.push(format!("Would remove: {}", removes.join(", ")));
            }
        }
        Verdict::CanInstallNow {
            adds,
            upgrades,
            command,
        } => {
            if !adds.is_empty() {
                lines.push(format!("Adds: {}", adds.join(", ")));
            }
            if !upgrades.is_empty() {
                lines.push(format!("Upgrades: {}", upgrades.join(", ")));
            }
            lines.push(format!("Suggested command: {command}"));
        }
        Verdict::CouldNotCheck { reason } => {
            lines.push(format!("Check error: {reason}"));
        }
    }
    if let Some(why) = &j.why_not {
        lines.push(format!("apt why-not: {why}"));
    }
    lines
}

/// Localized status strings passed to [`show_held_packages`] while RustGuard evaluates
/// kept-back packages in the background.
pub struct HeldListLabels<'a> {
    pub empty_title: &'a str,
    pub empty_sub: &'a str,
    pub checking_empty_title: &'a str,
    pub checking_empty_sub: &'a str,
    pub checking_badge: &'a str,
    pub checking_pkg_sub: &'a str,
    pub waits_badge: &'a str,
    pub waits_pkg_sub: &'a str,
    pub progress_line: Option<String>,
}

fn show_held_judgement_card(ui: &mut Ui, j: &Judgement, t: &Tokens) -> HeldViewAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let mut action = HeldViewAction::None;
    ui.push_id(&j.package, |ui| {
        let (tone, badge_text, icon, explanation) = verdict_copy(ui, &j.verdict);
        widgets::card(ui, widgets::pad(), radius::LG, |ui| {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = space::LG;
                widgets::tile(ui, icon, tone, false, size::TILE);
                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                    let inspect_label =
                        i18n.fmt(Key::GUI_HELD_INSPECT_PKG, &[("package", &j.package)]);
                    if widgets::button(ui, &inspect_label, None, Kind::Ghost, Size::Small)
                        .clicked()
                    {
                        action = HeldViewAction::InspectPackage(j.package.clone());
                    }
                    if matches!(j.verdict, Verdict::CanInstallNow { .. }) && !j.feed_unchecked {
                        if widgets::button(
                            ui,
                            i18n.get(Key::GUI_HELD_INSTALL_SAFELY),
                            Some(Icon::Shield),
                            Kind::Normal,
                            Size::Small,
                        )
                        .clicked()
                        {
                            action = HeldViewAction::InstallSafely(j.package.clone());
                        }
                    }
                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        ui.spacing_mut().item_spacing.y = space::SM;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::MD;
                            widgets::label_line(ui, &j.package, Txt::Label, t.text);
                            widgets::badge(ui, badge_text, tone, None);
                        });
                        widgets::label(ui, explanation, Txt::Body, t.text_muted);

                        let details = technical_details(j);
                        if !details.is_empty() {
                            let open_id = Id::unique(("updates-held-detail-open", &j.package));
                            let mut open = ui
                                .ctx()
                                .data(|d| d.get_temp::<bool>(open_id))
                                .unwrap_or(false);
                            let exp_label = if open {
                                i18n.fmt(Key::GUI_HELD_HIDE_TECH, &[("package", &j.package)])
                            } else {
                                i18n.fmt(Key::GUI_HELD_SHOW_TECH, &[("package", &j.package)])
                            };
                            if widgets::expander(ui, &exp_label, open).clicked() {
                                open = !open;
                                ui.ctx().data_mut(|d| d.insert_temp(open_id, open));
                                ui.ctx().request_repaint();
                            }
                            if open {
                                detail_well(ui, t, |ui| {
                                    for line in &details {
                                        widgets::label(ui, line, Txt::Mono, t.text_muted);
                                    }
                                });
                            }
                        }
                    });
                });
            });
        });
    });
    action
}

/// Renders kept-back packages immediately and upgrades each package card in-place as its
/// RustGuard [`Judgement`] arrives.
///
/// Strictly read-only: never clears or alters holds.
pub fn show_held_packages(
    ui: &mut Ui,
    kept_back: &[String],
    judgements: &[Judgement],
    checking: bool,
    labels: &HeldListLabels<'_>,
) -> HeldViewAction {
    let t = theme::tokens_of(ui);
    let mut ordered_packages: Vec<&str> = Vec::with_capacity(kept_back.len() + judgements.len());
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for pkg in kept_back {
        let name = pkg.as_str();
        if seen.insert(name) {
            ordered_packages.push(name);
        }
    }
    for j in judgements {
        let name = j.package.as_str();
        if seen.insert(name) {
            ordered_packages.push(name);
        }
    }

    if ordered_packages.is_empty() {
        if checking {
            widgets::notice(ui, Tone::Info, Icon::Hourglass, |ui| {
                widgets::label(ui, labels.checking_empty_title, Txt::Label, t.text);
                widgets::label(ui, labels.checking_empty_sub, Txt::Small, t.text_muted);
            });
        } else {
            widgets::notice(ui, Tone::Ok, Icon::Ok, |ui| {
                widgets::label(ui, labels.empty_title, Txt::Label, t.text);
                widgets::label(ui, labels.empty_sub, Txt::Small, t.text_muted);
            });
        }
        return HeldViewAction::None;
    }

    let mut action = HeldViewAction::None;
    ui.spacing_mut().item_spacing.y = space::LG;

    widgets::notice(ui, Tone::Info, Icon::Shield, |ui| {
        widgets::label(
            ui,
            crate::tr(ui, debian_update_i18n::Key::GUI_HELD_NOTICE_TITLE),
            Txt::Label,
            t.text,
        );
        widgets::label(
            ui,
            crate::tr(ui, debian_update_i18n::Key::GUI_HELD_NOTICE_SUB),
            Txt::Small,
            t.text_muted,
        );
        if checking && let Some(progress) = &labels.progress_line {
            widgets::label(ui, progress, Txt::Small, t.text_muted);
        }
    });

    for pkg in ordered_packages {
        if let Some(j) = judgements.iter().find(|j| j.package == pkg) {
            let card_action = show_held_judgement_card(ui, j, &t);
            if card_action != HeldViewAction::None {
                action = card_action;
            }
        } else {
            let badge_text = if checking {
                labels.checking_badge
            } else {
                labels.waits_badge
            };
            let body_text = if checking {
                labels.checking_pkg_sub
            } else {
                labels.waits_pkg_sub
            };
            ui.push_id(pkg, |ui| {
                widgets::card(ui, widgets::pad(), radius::LG, |ui| {
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = space::LG;
                        widgets::tile(ui, Icon::Hourglass, Tone::Info, false, size::TILE);
                        ui.with_layout(Layout::top_down(Align::Min), |ui| {
                            ui.spacing_mut().item_spacing.y = space::SM;
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = space::MD;
                                widgets::label_line(ui, pkg, Txt::Label, t.text);
                                widgets::badge(ui, badge_text, Tone::Info, None);
                            });
                            widgets::label(ui, body_text, Txt::Body, t.text_muted);
                        });
                    });
                });
            });
        }
    }

    action
}

/// Renders the held-back packages list using [`widgets::card`] and [`widgets::badge`].
///
/// Strictly read-only: never clears or alters holds.
pub fn show_held_list(ui: &mut Ui, judgements: &[Judgement]) -> HeldViewAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let labels = HeldListLabels {
        empty_title: i18n.get(Key::GUI_HELD_EMPTY_TITLE),
        empty_sub: i18n.get(Key::GUI_HELD_EMPTY_SUB),
        checking_empty_title: i18n.get(Key::GUI_HELD_CHECKING_TITLE),
        checking_empty_sub: i18n.get(Key::GUI_HELD_CHECKING_SUB),
        checking_badge: i18n.get(Key::GUI_HELD_CHECKING_BADGE),
        checking_pkg_sub: i18n.get(Key::GUI_HELD_CHECKING_PKG_SUB),
        waits_badge: i18n.get(Key::GUI_HELD_WAITS_BADGE),
        waits_pkg_sub: i18n.get(Key::GUI_HELD_WHY_LATER),
        progress_line: None,
    };
    show_held_packages(ui, &[], judgements, false, &labels)
}

// ------------------------------------------------------------------ progress view

/// Live state of an update run, fed incrementally by [`Event`] values from `debian-update-core`.
#[derive(Debug, Clone)]
pub struct RunProgressModel {
    /// Currently active step id, if any.
    pub active_step_id: Option<StepId>,
    /// Currently active step, if any.
    pub active_step: Option<Step>,
    /// Human-readable label for the current step or phase.
    pub active_label: String,
    /// Current overall progress phase, when reported.
    pub active_phase: Option<Phase>,
    /// Monotonic overall percentage in `0..=100`.
    pub percent: u8,
    /// Most recent dpkg package action (`(package, action)`).
    pub latest_package_action: Option<(String, PkgAction)>,
    /// Plain-English warnings collected during the run.
    pub warnings: Vec<String>,
    /// Plain-English notes collected during the run.
    pub notes: Vec<String>,
    /// Bounded technical log lines.
    pub log_lines: VecDeque<String>,
    /// True once any step fails or the run ends with failures.
    pub failed: bool,
    /// True once [`Event::RunFinished`] has been observed.
    pub finished: bool,
    /// Whether the collapsible technical log is open.
    pub details_open: bool,
    /// Optional planned APT package count from the GUI model used when the helper emits `0`.
    pub planned_apt_packages: Option<usize>,
    /// Current or final average download speed in bytes per second, if reported.
    pub download_speed_bps: Option<u64>,
    /// True once package downloads have finished and the reported speed is final.
    pub download_speed_final: bool,
    /// Optional status detail emitted by multi-stage unified progress updates.
    pub stage_detail: Option<String>,
    /// Optional upper bound (`0..=99`) for gentle timer-driven progress ticking while a long stage works.
    pub soft_ceiling: Option<u8>,
    /// Timestamp of the last soft progress tick (or when the active ceiling was entered).
    last_soft_tick: Option<std::time::Instant>,
}

impl Default for RunProgressModel {
    fn default() -> Self {
        Self::new()
    }
}

impl RunProgressModel {
    /// Creates an idle progress model at 0%.
    pub fn new() -> Self {
        Self::with_planned_apt_packages(0)
    }

    /// Creates an idle progress model at 0% pre-seeded with the planned APT package count.
    pub fn with_planned_apt_packages(count: usize) -> Self {
        Self {
            active_step_id: None,
            active_step: None,
            active_label: "Preparing update".to_owned(),
            active_phase: None,
            percent: 0,
            latest_package_action: None,
            warnings: Vec::new(),
            notes: Vec::new(),
            log_lines: VecDeque::new(),
            failed: false,
            finished: false,
            details_open: false,
            planned_apt_packages: (count > 0).then_some(count),
            download_speed_bps: None,
            download_speed_final: false,
            stage_detail: None,
            soft_ceiling: None,
            last_soft_tick: None,
        }
    }

    fn push_log(&mut self, line: String) {
        while self.log_lines.len() >= MAX_LOG_LINES {
            let _ = self.log_lines.pop_front();
        }
        self.log_lines.push_back(line);
    }

    /// Returns the active soft progress ceiling in `0..=99`, if any.
    pub fn soft_ceiling(&self) -> Option<u8> {
        self.soft_ceiling
    }

    /// Updates the soft progress ceiling (`0..=99`) and arms or clears the tick timer.
    pub fn set_soft_ceiling(&mut self, ceiling: Option<u8>) {
        self.soft_ceiling = ceiling.map(|c| c.min(99));
        match self.soft_ceiling {
            Some(c) if c > self.percent => {
                if self.last_soft_tick.is_none() {
                    self.last_soft_tick = Some(std::time::Instant::now());
                }
            }
            _ => {
                self.last_soft_tick = None;
            }
        }
    }

    /// Advances `percent` by 1 toward `soft_ceiling` once every 1.8 s while active.
    /// Returns `true` only when `percent` actually incremented.
    pub fn tick_soft_progress(&mut self, now: std::time::Instant) -> bool {
        if self.finished || self.failed {
            return false;
        }
        if let Some(ceil) = self.soft_ceiling {
            let target = ceil.min(99);
            if self.percent < target
                && self.last_soft_tick.is_none_or(|t| {
                    now.saturating_duration_since(t) >= std::time::Duration::from_millis(1800)
                })
            {
                self.percent = (self.percent + 1).min(target);
                self.last_soft_tick = Some(now);
                return true;
            }
        }
        false
    }

    /// Returns `true` while the model is still below `soft_ceiling` and needs periodic repaints.
    pub fn wants_soft_tick(&self) -> bool {
        !self.finished
            && !self.failed
            && self.soft_ceiling.is_some_and(|c| self.percent < c.min(99))
    }

    /// Applies a non-terminal unified multi-stage update milestone while keeping progress
    /// monotonic in `0..=99` until the final stage completes.
    pub fn apply_unified_stage(
        &mut self,
        phase: Phase,
        label: String,
        detail: Option<String>,
        percent: u8,
        soft_ceiling: Option<u8>,
    ) {
        self.active_phase = Some(phase);
        if phase == Phase::Install && self.download_speed_bps.is_some() {
            self.download_speed_final = true;
        }
        let clamped = percent.min(99);
        if clamped > self.percent {
            self.percent = clamped;
        }
        self.set_soft_ceiling(soft_ceiling);
        self.active_label = label.clone();
        self.latest_package_action = None;
        self.stage_detail = detail.clone();
        let log_line = match detail {
            Some(ref d) if !d.is_empty() => format!("{label}: {d}"),
            _ => label,
        };
        if self.log_lines.back().map(String::as_str) != Some(log_line.as_str()) {
            self.push_log(log_line);
        }
    }

    /// Applies one [`Event`] from the update engine. Keeps [`Self::percent`] monotonic in `0..=100`
    /// and bounds [`Self::log_lines`] to [`MAX_LOG_LINES`].
    pub fn apply_event(&mut self, ev: &Event) {
        match ev {
            Event::RunStarted => {
                self.active_label = "Starting update".to_owned();
                self.push_log("Update run started.".to_owned());
            }
            Event::StepStarted { id, step } => {
                let resolved_step = match step {
                    Step::Apt { packages: 0 } => Step::Apt {
                        packages: self.planned_apt_packages.unwrap_or(0),
                    },
                    other => other.clone(),
                };
                let label = step_label(&resolved_step);
                self.active_step_id = Some(*id);
                self.active_step = Some(resolved_step);
                self.active_label = label.clone();
                self.stage_detail = None;
                self.push_log(format!("Started: {label}"));
            }
            Event::StepProgress { id, done, total } => {
                let line = match total {
                    Some(tot) => format!("Step {} progress: {done} / {tot}", id.0),
                    None => format!("Step {} progress: {done}", id.0),
                };
                self.push_log(line);
            }
            Event::StepDone { id } => {
                if self.active_step_id == Some(*id) {
                    self.active_step_id = None;
                }
                self.push_log(format!("Completed step {}", id.0));
            }
            Event::StepFailed { id, why } => {
                self.failed = true;
                if self.active_step_id == Some(*id) {
                    self.active_step_id = None;
                }
                let msg = failure_label(why);
                self.warnings.push(msg.clone());
                self.push_log(format!("Failed step {}: {msg}", id.0));
            }
            Event::Handover { id, locked } => {
                let suffix = if *locked {
                    " (interrupts held until dpkg finishes)"
                } else {
                    ""
                };
                self.push_log(format!("Handed over step {} to apt/dpkg{suffix}", id.0));
            }
            Event::StepSkipped { step, reason, .. } => {
                self.push_log(format!("Skipped {}: {:?}", step_label(step), reason));
            }
            Event::Note { note, .. } => {
                let msg = note_label(note);
                self.notes.push(msg.clone());
                self.push_log(format!("Note: {msg}"));
            }
            Event::Warning { warning, .. } => {
                let msg = warning_label(warning);
                self.warnings.push(msg.clone());
                self.push_log(format!("Warning: {msg}"));
            }
            Event::PlanShown(plan) => {
                self.push_log(format!("Plan ready ({} part(s)).", plan.rows.len()));
            }
            Event::BugsFound(bugs) => {
                if !bugs.is_empty() {
                    let msg = format!(
                        "apt-listbugs reported {} release-critical bug(s).",
                        bugs.len()
                    );
                    self.warnings.push(msg.clone());
                    self.push_log(msg);
                }
            }
            Event::NewsShown { package, lines } => {
                self.push_log(format!("News for {package} ({} line(s)).", lines.len()));
            }
            Event::ServicesListed { services, kept } => {
                self.push_log(format!(
                    "Services needing restart: {} restartable, {} session-kept.",
                    services.len(),
                    kept.len()
                ));
            }
            Event::QuestionAsked(_) => {
                self.push_log("Waiting for user confirmation.".to_owned());
            }
            Event::QuestionAnswered { .. } => {
                self.push_log("Confirmation recorded.".to_owned());
            }
            Event::RestartAdvice(why) => {
                self.push_log(format!("Restart advised: {}", restart_why_label(why)));
            }
            Event::Progress { phase, percent } => {
                self.active_phase = Some(*phase);
                if *phase == Phase::Install && self.download_speed_bps.is_some() {
                    self.download_speed_final = true;
                }
                let clamped = (*percent).min(100);
                if clamped > self.percent {
                    self.percent = clamped;
                }
            }
            Event::PackageAction { package, action } => {
                self.stage_detail = None;
                self.latest_package_action = Some((package.clone(), action.clone()));
                self.push_log(format!("{} {package}", pkg_action_verb(action)));
            }
            Event::DownloadSpeed {
                bytes_per_sec,
                final_rate,
            } => {
                self.download_speed_bps = Some(*bytes_per_sec);
                self.download_speed_final = *final_rate;
            }
            Event::RunFinished(summary) => {
                self.finished = true;
                self.soft_ceiling = None;
                self.last_soft_tick = None;
                if self.download_speed_bps.is_some() {
                    self.download_speed_final = true;
                }
                if summary.failed > 0 {
                    self.failed = true;
                }
                if matches!(summary.end, End::Completed) {
                    self.percent = 100;
                    self.active_label = "All updates are completed".to_owned();
                } else {
                    self.active_label = "Update run ended".to_owned();
                }
                self.push_log(format!(
                    "Run finished: {} done, {} failed, {} skipped.",
                    summary.done, summary.failed, summary.skipped
                ));
            }
        }
    }
}

impl Sink for RunProgressModel {
    fn event(&mut self, event: &Event) {
        self.apply_event(event);
    }
}

fn phase_label(phase: Phase) -> &'static str {
    match phase {
        Phase::Download => "Downloading packages",
        Phase::Install => "Installing updates",
        Phase::Flatpak => "Updating Flatpak apps",
        Phase::Snap => "Updating Snap packages",
        Phase::AppImage => "Updating AppImages",
    }
}

fn step_label(step: &Step) -> String {
    match step {
        Step::Check => "Checking for updates".to_owned(),
        Step::Held => "Checking held-back packages".to_owned(),
        Step::ListBugs => "Checking for serious bugs".to_owned(),
        Step::Download { packages: 0, bytes: b } => match b {
            Some(n) => format!("Downloading updates ({})", bytes(*n)),
            None => "Downloading updates".to_owned(),
        },
        Step::Download { packages, bytes: b } => match b {
            Some(n) => format!("Downloading {packages} package(s) ({})", bytes(*n)),
            None => format!("Downloading {packages} package(s)"),
        },
        Step::ListChanges => "Reading package news".to_owned(),
        Step::Apt { packages: 0 } => "Installing system updates".to_owned(),
        Step::Apt { packages: 1 } => "Installing 1 package".to_owned(),
        Step::Apt { packages } => format!("Installing {packages} packages"),
        Step::Flatpak { refname } => format!("Updating Flatpak {refname}"),
        Step::Snap { name } => format!("Updating Snap {name}"),
        Step::AppImage { name } => format!("Updating AppImage {name}"),
        Step::NeedRestart => "Checking running services".to_owned(),
        Step::RestartServices { count } => format!("Restarting {count} service(s)"),
        Step::Reboot => "Checking whether a restart is needed".to_owned(),
    }
}

fn pkg_action_verb(action: &PkgAction) -> String {
    match action {
        PkgAction::Install => "Installing".to_owned(),
        PkgAction::Upgrade => "Upgrading".to_owned(),
        PkgAction::Configure => "Setting up".to_owned(),
        PkgAction::Trigger => "Running triggers for".to_owned(),
        PkgAction::Remove => "Removing".to_owned(),
        PkgAction::Purge => "Purging".to_owned(),
        PkgAction::Other(w) => format!("Processing ({w})"),
    }
}

fn failure_label(why: &Failure) -> String {
    match why {
        Failure::Generic => "A step failed; see details for more information.".to_owned(),
        Failure::Log { path } => format!("A step failed; see log at {}.", path.display()),
        Failure::LockBusy { holder } => match holder {
            Some(h) => format!("Another program ({h}) is using the package manager."),
            None => "Another program is currently using the package manager.".to_owned(),
        },
        Failure::AuthFailed => "Authentication was cancelled or did not succeed.".to_owned(),
        Failure::DpkgInterrupted => {
            "An earlier package operation was interrupted and needs repair first.".to_owned()
        }
        Failure::AptFailed => "APT reported an error while installing packages.".to_owned(),
        Failure::DpkgAudit => {
            "Some packages were left only partly installed after the update.".to_owned()
        }
        Failure::NoSpace { path, free, need } => format!(
            "Not enough free space on {}: {} free, {} needed.",
            path.display(),
            bytes(*free),
            bytes(*need)
        ),
        Failure::OnBattery { percent } => {
            format!("Battery charge ({percent}%) is too low to install updates safely.")
        }
    }
}

fn note_label(note: &Note) -> String {
    match note {
        Note::DpkgFinishing { signal } => format!(
            "{} received; waiting for dpkg to finish safely before stopping.",
            signal.name()
        ),
        Note::Logout => "Log out and back in to use updated desktop session packages.".to_owned(),
        Note::AppImageWaiting { name } => {
            format!("{name} is waiting in Power Tools without a verified source.")
        }
        Note::DrillOpen => "Test drill gate is active for this run.".to_owned(),
        Note::PlanRefreshed => "Package lists were refreshed and the plan was updated.".to_owned(),
        Note::AppsRestart { apps } => format!(
            "Reopen these apps to use updated libraries: {}.",
            apps.join(", ")
        ),
        Note::ServicesBadChoice => {
            "The service selection was not understood, so no services were restarted.".to_owned()
        }
    }
}

fn warning_label(warning: &Warning) -> String {
    match warning {
        Warning::RebootUnknown => "Could not determine whether a restart is needed.".to_owned(),
        Warning::RestartFailed => "Could not trigger a system restart automatically.".to_owned(),
        Warning::FuseMissing => "libfuse2t64 is needed for older AppImage runtimes.".to_owned(),
        Warning::DpkgInterrupted => "An earlier package installation was interrupted.".to_owned(),
        Warning::PlanChanged => {
            "The update plan changed after downloading, so nothing was installed.".to_owned()
        }
        Warning::RunAsRoot => {
            "Run debian-update as your normal user; it asks for privileges only when needed."
                .to_owned()
        }
        Warning::RunBusy => "Another debian-update run is already in progress.".to_owned(),
        Warning::DrillIgnored => {
            "A drill file was ignored because it was not a root-owned regular file.".to_owned()
        }
        Warning::PackageFailed { package, message } => {
            format!("Package {package} reported an error: {message}")
        }
        Warning::MediaChange { medium } => {
            format!("APT requested installation media: {medium}")
        }
    }
}

/// Paints a rounded horizontal progress bar using only [`Tokens`].
fn paint_progress_bar(ui: &mut Ui, fraction: f32, danger: bool, t: &Tokens) {
    let f = if fraction.is_finite() {
        fraction.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let h = 10.0;
    let w = ui.available_width().max(1.0);
    let (rect, _) = ui.allocate_exact_size(vec2(w, h), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let p = ui.painter();
    let r = corner(t.r(radius::PILL));
    p.rect_filled(rect, r, t.well);
    if f > 0.0 {
        let fill_w = (rect.width() * f).max(h.min(rect.width()));
        let fill_rect = Rect::from_min_size(rect.min, vec2(fill_w, rect.height()));
        let fill_colour = if danger { t.danger } else { t.accent };
        p.rect_filled(fill_rect, r, fill_colour);
    }
}

/// Formats a download throughput in SI units (`kB/s`, `MB/s`, `GB/s`) matching APT's readout.
pub fn format_download_speed(bps: u64) -> String {
    if bps < 1_000_000 {
        format!("{:.0} kB/s", (bps as f64 / 1000.0).max(1.0))
    } else if bps < 1_000_000_000 {
        format!("{:.1} MB/s", bps as f64 / 1_000_000.0)
    } else {
        format!("{:.2} GB/s", bps as f64 / 1_000_000_000.0)
    }
}

/// Renders the live update progress view from [`RunProgressModel`].
pub fn show_progress_view(ui: &mut Ui, state: &mut RunProgressModel) {
    state.tick_soft_progress(std::time::Instant::now());
    if state.wants_soft_tick() {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(900));
    }
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    ui.spacing_mut().item_spacing.y = space::LG;

    widgets::card(ui, widgets::pad(), radius::XL, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;
        let phase_caption = state
            .active_phase
            .map(phase_label)
            .unwrap_or_else(|| i18n.get(debian_update_i18n::Key::GUI_PROGRESS_IN_PROGRESS));
        widgets::label(ui, phase_caption.to_uppercase(), Txt::Caption, t.text_muted);

        ui.horizontal(|ui| {
            widgets::label_line(ui, format!("{} %", state.percent), Txt::Display, t.text);
            ui.add_space(space::LG);
            widgets::label(ui, &state.active_label, Txt::Lead, t.text_muted);
        });

        paint_progress_bar(ui, f32::from(state.percent) / 100.0, state.failed, &t);

        ui.horizontal(|ui| {
            ui.set_width(ui.available_width());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(bps) = state.download_speed_bps {
                    let formatted = format_download_speed(bps);
                    let speed_text = if state.download_speed_final {
                        format!("Final {formatted}")
                    } else {
                        formatted
                    };
                    widgets::label_line(ui, speed_text, Txt::Small, t.text_muted);
                    ui.add_space(space::MD);
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    let status_line = if let Some(detail) = &state.stage_detail {
                        detail.clone()
                    } else if let Some((pkg, act)) = &state.latest_package_action {
                        format!("{} {pkg}", pkg_action_verb(act))
                    } else {
                        i18n.get(debian_update_i18n::Key::GUI_PROGRESS_KEEP_ON)
                            .to_owned()
                    };
                    widgets::label(ui, status_line, Txt::Small, t.text_muted);
                });
            });
        });
    });

    for warning in &state.warnings {
        widgets::notice(ui, Tone::Warn, Icon::Info, |ui| {
            widgets::label(ui, warning, Txt::Body, t.text);
        });
    }

    for note in &state.notes {
        widgets::notice(ui, Tone::Info, Icon::Info, |ui| {
            widgets::label(ui, note, Txt::Body, t.text);
        });
    }

    let exp_label = if state.details_open {
        i18n.get(debian_update_i18n::Key::GUI_PROGRESS_HIDE_DETAILS)
    } else {
        i18n.get(debian_update_i18n::Key::GUI_PROGRESS_SHOW_DETAILS)
    };
    if widgets::expander(ui, exp_label, state.details_open).clicked() {
        state.details_open = !state.details_open;
        ui.ctx().request_repaint();
    }
    if state.details_open {
        detail_well(ui, &t, |ui| {
            if state.log_lines.is_empty() {
                widgets::label(
                    ui,
                    i18n.get(debian_update_i18n::Key::GUI_PROGRESS_NO_DETAILS),
                    Txt::Mono,
                    t.text_muted,
                );
            } else {
                for line in &state.log_lines {
                    widgets::label(ui, line, Txt::Mono, t.text_muted);
                }
            }
        });
    }
}

// ------------------------------------------------------------------ done view

/// Intent returned by [`show_done_view`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoneAction {
    /// No action triggered this frame.
    None,
    /// User chose to restart the computer now.
    RestartNow,
    /// User chose to return to the overview page.
    BackToOverview,
    /// User chose to restart specific safe system services.
    RestartServices(Vec<String>),
}

fn restart_why_label(why: &RestartWhy) -> String {
    match why {
        RestartWhy::Kernel { newest, running } => {
            format!("A new kernel ({newest}) is ready to replace {running}.")
        }
        RestartWhy::Driver { version } => {
            format!("The graphics driver ({version}) was updated.")
        }
        RestartWhy::System { packages } if !packages.is_empty() => {
            format!(
                "Core system packages were updated ({}).",
                packages.join(", ")
            )
        }
        RestartWhy::System { .. } => "Core system components were updated.".to_owned(),
    }
}

fn done_summary_copy_i18n(
    ui: &Ui,
    advice: &Assessment,
) -> (Tone, Icon, &'static str, String) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    if advice.required == Some(true) {
        let detail = advice
            .primary_why()
            .map(|w| restart_why_label(&w))
            .unwrap_or_else(|| {
                if advice.reasons.contains(&Reason::Microcode) {
                    "Processor microcode was updated and takes effect on the next start.".to_owned()
                } else {
                    "System components were updated and need a restart to finish.".to_owned()
                }
            });
        (
            Tone::Ok,
            Icon::Restart,
            i18n.get(Key::GUI_DONE_RESTART_TITLE),
            i18n.fmt(Key::GUI_DONE_RESTART_SUB, &[("detail", &detail)]),
        )
    } else if advice.session_restart_recommended {
        let detail = if advice.session_packages.is_empty() {
            i18n.get(Key::GUI_DONE_LOGOUT_SUB).to_owned()
        } else {
            let pkgs = advice.session_packages.join(", ");
            i18n.fmt(Key::GUI_DONE_LOGOUT_PKGS_SUB, &[("packages", &pkgs)])
        };
        (Tone::Info, Icon::Ok, i18n.get(Key::GUI_DONE_LOGOUT_TITLE), detail)
    } else if advice.required == Some(false) {
        (
            Tone::Ok,
            Icon::Ok,
            i18n.get(Key::GUI_DONE_ALL_COMPLETE),
            i18n.get(Key::GUI_DONE_NO_RESTART).to_owned(),
        )
    } else {
        (
            Tone::Info,
            Icon::Info,
            i18n.get(Key::GUI_DONE_ALL_COMPLETE),
            i18n.get(Key::GUI_DONE_RESTART_UNKNOWN).to_owned(),
        )
    }
}

/// Renders the post-update completion view: plain outcome summary, selectable safe system
/// services (never including session-critical services), and open user apps using outdated `.so`
/// libraries.
pub fn show_done_view(
    ui: &mut Ui,
    advice: &Assessment,
    needrestart: Option<&NeedRestartReport>,
    open_apps: &[String],
) -> DoneAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = DoneAction::None;
    ui.spacing_mut().item_spacing.y = space::LG;

    let (tone, icon, title, subtitle) = done_summary_copy_i18n(ui, advice);
    widgets::card(ui, widgets::pad(), radius::XL, |ui| {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, icon, tone, false, size::TILE_LG);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::SM;
                widgets::label(ui, title, Txt::Heading, t.text);
                widgets::label(ui, subtitle, Txt::Lead, t.text_muted);
                ui.add_space(space::MD);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    if advice.required == Some(true) {
                        if widgets::button(
                            ui,
                            i18n.get(Key::GUI_RESTART_NOW_BTN),
                            Some(Icon::Restart),
                            Kind::Primary,
                            Size::Large,
                        )
                        .clicked()
                        {
                            action = DoneAction::RestartNow;
                        }
                        if widgets::button(
                            ui,
                            i18n.get(Key::GUI_DONE_BACK_OVERVIEW),
                            None,
                            Kind::Normal,
                            Size::Large,
                        )
                        .clicked()
                        {
                            action = DoneAction::BackToOverview;
                        }
                    } else if widgets::button(
                        ui,
                        i18n.get(Key::GUI_DONE_BACK_OVERVIEW),
                        None,
                        Kind::Primary,
                        Size::Large,
                    )
                    .clicked()
                    {
                        action = DoneAction::BackToOverview;
                    }
                });
            });
        });
    });

    if let Some(nr) = needrestart {
        // Belt-and-suspenders: keep session-critical or unsafe units out of selectable services.
        let safe_services: Vec<&String> = nr
            .services
            .iter()
            .filter(|s| needrestart::is_safe_unit(s) && !needrestart::is_session_unit(s))
            .collect();

        if !safe_services.is_empty() {
            widgets::card(ui, widgets::pad(), radius::LG, |ui| {
                ui.spacing_mut().item_spacing.y = space::MD;
                widgets::label(ui, i18n.get(Key::GUI_DONE_SERVICES_TITLE), Txt::Title, t.text);
                let hint = if advice.required == Some(true) {
                    i18n.get(Key::GUI_DONE_SERVICES_HINT_REBOOT)
                } else {
                    i18n.get(Key::GUI_DONE_SERVICES_HINT_NORMAL)
                };
                widgets::label(ui, hint, Txt::Small, t.text_muted);

                let mut chosen = Vec::new();
                for svc in &safe_services {
                    let id = Id::unique(("updates-done-svc", svc.as_str()));
                    let mut checked = ui.ctx().data(|d| d.get_temp::<bool>(id)).unwrap_or(true);
                    if ui.checkbox(&mut checked, svc.as_str()).changed() {
                        ui.ctx().data_mut(|d| d.insert_temp(id, checked));
                        ui.ctx().request_repaint();
                    }
                    if checked {
                        chosen.push((*svc).clone());
                    }
                }

                ui.add_space(space::SM);
                let has_selection = !chosen.is_empty();
                ui.add_enabled_ui(has_selection, |ui| {
                    if widgets::button(
                        ui,
                        i18n.get(Key::GUI_DONE_SERVICES_BTN),
                        Some(Icon::Restart),
                        Kind::Normal,
                        Size::Normal,
                    )
                    .clicked()
                    {
                        action = DoneAction::RestartServices(chosen);
                    }
                });
            });
        }

        if !nr.kept.is_empty() {
            let kept = nr.kept.join(", ");
            widgets::notice(ui, Tone::Neutral, Icon::Shield, |ui| {
                widgets::label(
                    ui,
                    i18n.get(Key::GUI_DONE_SESSION_KEPT_TITLE),
                    Txt::Label,
                    t.text,
                );
                widgets::label(
                    ui,
                    i18n.fmt(Key::GUI_DONE_SESSION_KEPT_SUB, &[("services", &kept)]),
                    Txt::Small,
                    t.text_muted,
                );
            });
        }
    }

    if !open_apps.is_empty() {
        widgets::card(ui, widgets::pad(), radius::LG, |ui| {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = space::LG;
                widgets::tile(ui, Icon::Layers, Tone::Info, false, size::TILE);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::SM;
                    let heading = if open_apps.len() == 1 {
                        i18n.get(Key::GUI_DONE_REOPEN_ONE).to_owned()
                    } else {
                        let count = open_apps.len();
                        i18n.fmt(Key::GUI_DONE_REOPEN_MANY, &[("count", &count)])
                    };
                    widgets::label(ui, heading, Txt::Title, t.text);
                    widgets::label(
                        ui,
                        i18n.get(Key::GUI_DONE_REOPEN_SUB),
                        Txt::Small,
                        t.text_muted,
                    );
                    widgets::label(ui, open_apps.join(", "), Txt::Mono, t.text);
                });
            });
        });
    }

    action
}

// ------------------------------------------------------------------ failed view

/// Intent returned by [`show_failed_view`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailedAction {
    /// No action triggered this frame.
    None,
    /// User gave explicit consent to run the guided repair sequence.
    Repair,
    /// User asked for read-only assistance from the agent.
    AskAgent,
    /// User asked to copy the redacted diagnostic report.
    CopyReport,
}

/// Renders the structured failure state with a one-sentence cause, what is safe now, explicit
/// repair consent button, read-only "Ask agent" button, and collapsible details.
pub fn show_failed_view(
    ui: &mut Ui,
    cause: &str,
    safe_summary: &str,
    repair_steps: &[String],
    details: &str,
) -> FailedAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = FailedAction::None;
    ui.spacing_mut().item_spacing.y = space::LG;

    widgets::card(ui, widgets::pad(), radius::XL, |ui| {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Shield, Tone::Warn, false, size::TILE_LG);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::SM;
                widgets::label(ui, i18n.get(Key::GUI_FAILED_HEADING), Txt::Heading, t.text);
                widgets::label(ui, cause, Txt::Lead, t.text);
                widgets::label(ui, safe_summary, Txt::Body, t.text_muted);

                ui.add_space(space::MD);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    if widgets::button(
                        ui,
                        i18n.get(Key::GUI_FAILED_REPAIR_BTN),
                        Some(Icon::Doctor),
                        Kind::Primary,
                        Size::Large,
                    )
                    .clicked()
                    {
                        action = FailedAction::Repair;
                    }
                    if widgets::button(
                        ui,
                        i18n.get(Key::GUI_FAILURE_ASK_AGENT),
                        Some(Icon::Info),
                        Kind::Normal,
                        Size::Large,
                    )
                    .clicked()
                    {
                        action = FailedAction::AskAgent;
                    }
                    if widgets::button(
                        ui,
                        i18n.get(Key::GUI_FAILED_COPY_REPORT),
                        Some(Icon::File),
                        Kind::Ghost,
                        Size::Normal,
                    )
                    .clicked()
                    {
                        action = FailedAction::CopyReport;
                    }
                });
            });
        });
    });

    if !repair_steps.is_empty() {
        widgets::card(ui, widgets::pad(), radius::LG, |ui| {
            ui.spacing_mut().item_spacing.y = space::SM;
            widgets::label(
                ui,
                i18n.get(Key::GUI_FAILED_WHAT_REPAIR_DOES),
                Txt::Title,
                t.text,
            );
            for (idx, step) in repair_steps.iter().enumerate() {
                widgets::check(
                    ui,
                    Icon::Check,
                    Tone::Info,
                    &format!("{}. {step}", idx + 1),
                    None,
                );
            }
        });
    }

    if !details.trim().is_empty() {
        let open_id = Id::unique("updates-failed-details-open");
        let mut open = ui
            .ctx()
            .data(|d| d.get_temp::<bool>(open_id))
            .unwrap_or(false);
        let label = if open {
            i18n.get(Key::GUI_FAILED_HIDE_TECH)
        } else {
            i18n.get(Key::GUI_FAILED_SHOW_TECH)
        };
        if widgets::expander(ui, label, open).clicked() {
            open = !open;
            ui.ctx().data_mut(|d| d.insert_temp(open_id, open));
            ui.ctx().request_repaint();
        }
        if open {
            detail_well(ui, &t, |ui| {
                widgets::label(ui, details, Txt::Mono, t.text_muted);
            });
        }
    }

    action
}

/// Recessed surface for technical detail lines and logs, coloured strictly from [`Tokens`].
fn detail_well(ui: &mut Ui, t: &Tokens, add: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(t.well)
        .stroke(Stroke::new(t.line, t.border))
        .corner_radius(corner(t.r(radius::MD)))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = space::XS;
            add(ui);
        });
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::progress::{Bug, Summary};
    use eframe::egui::{Role, ScrollArea};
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
    fn progress_model_applies_events_monotonically_and_bounds_log() {
        let mut m = RunProgressModel::new();
        assert_eq!(m.percent, 0);

        m.apply_event(&Event::RunStarted);
        m.apply_event(&Event::StepStarted {
            id: StepId(1),
            step: Step::Download {
                packages: 5,
                bytes: Some(12_000_000),
            },
        });
        assert!(m.active_label.contains("Downloading 5 package(s)"));

        m.apply_event(&Event::Progress {
            phase: Phase::Download,
            percent: 42,
        });
        assert_eq!(m.percent, 42);
        assert_eq!(m.active_phase, Some(Phase::Download));

        // Out-of-order lower percent must never decrease progress.
        m.apply_event(&Event::Progress {
            phase: Phase::Download,
            percent: 18,
        });
        assert_eq!(m.percent, 42);

        // Values above 100 are clamped.
        m.apply_event(&Event::Progress {
            phase: Phase::Install,
            percent: 140,
        });
        assert_eq!(m.percent, 100);

        m.apply_event(&Event::PackageAction {
            package: "mesa-vulkan-drivers".to_owned(),
            action: PkgAction::Configure,
        });
        assert_eq!(
            m.latest_package_action,
            Some(("mesa-vulkan-drivers".to_owned(), PkgAction::Configure))
        );

        m.apply_event(&Event::Warning {
            step: Some(StepId(1)),
            warning: Warning::RebootUnknown,
        });
        m.apply_event(&Event::Note {
            step: Some(StepId(1)),
            note: Note::Logout,
        });
        assert_eq!(m.warnings.len(), 1);
        assert_eq!(m.notes.len(), 1);

        for i in 0..(MAX_LOG_LINES + 50) {
            m.apply_event(&Event::PackageAction {
                package: format!("pkg-{i}"),
                action: PkgAction::Upgrade,
            });
        }
        assert_eq!(m.log_lines.len(), MAX_LOG_LINES);

        m.apply_event(&Event::RunFinished(Summary {
            end: End::Completed,
            done: 2,
            failed: 0,
            skipped: 0,
        }));
        assert!(m.finished);
        assert!(!m.failed);
        assert_eq!(m.percent, 100);
    }

    #[test]
    fn held_list_renders_all_verdicts_with_accessible_controls() {
        let judgements = vec![
            Judgement {
                package: "firefox-esr".to_owned(),
                source: Some("firefox-esr".to_owned()),
                verdict: Verdict::HeldByUser,
                feed_unchecked: false,
                age_days: None,
                why_not: None,
            },
            Judgement {
                package: "systemd".to_owned(),
                source: Some("systemd".to_owned()),
                verdict: Verdict::Phased { percent: Some(20) },
                feed_unchecked: false,
                age_days: Some(3),
                why_not: None,
            },
            Judgement {
                package: "libgimp3".to_owned(),
                source: Some("gimp".to_owned()),
                verdict: Verdict::Transition {
                    transition: "libgimp3".to_owned(),
                    affected: 41,
                    removes: vec!["gimp".to_owned()],
                },
                feed_unchecked: false,
                age_days: Some(6),
                why_not: Some("depends on libgimp3t64".to_owned()),
            },
            Judgement {
                package: "cups".to_owned(),
                source: Some("cups".to_owned()),
                verdict: Verdict::RcBug {
                    bugs: vec![Bug {
                        package: "cups".to_owned(),
                        number: 1121456,
                        title: "printing stops".to_owned(),
                    }],
                },
                feed_unchecked: false,
                age_days: None,
                why_not: None,
            },
            Judgement {
                package: "mesa-vulkan-drivers".to_owned(),
                source: Some("mesa".to_owned()),
                verdict: Verdict::CanInstallNow {
                    adds: vec!["libspirv".to_owned()],
                    upgrades: vec!["mesa-vulkan-drivers".to_owned()],
                    command: "sudo apt install mesa-vulkan-drivers".to_owned(),
                },
                feed_unchecked: false,
                age_days: None,
                why_not: None,
            },
            Judgement {
                package: "pinned-pkg".to_owned(),
                source: None,
                verdict: Verdict::Pinned {
                    priority: Some(1001),
                },
                feed_unchecked: false,
                age_days: None,
                why_not: None,
            },
            Judgement {
                package: "risky-pkg".to_owned(),
                source: None,
                verdict: Verdict::WouldRemove {
                    removes: vec!["desktop-base".to_owned()],
                },
                feed_unchecked: true,
                age_days: None,
                why_not: None,
            },
            Judgement {
                package: "unknown-pkg".to_owned(),
                source: None,
                verdict: Verdict::CouldNotCheck {
                    reason: "apt-cache policy timed out".to_owned(),
                },
                feed_unchecked: true,
                age_days: None,
                why_not: None,
            },
        ];

        let mut h = Harness::builder()
            .with_size([900.0, 900.0])
            .build_ui(move |ui| {
                ScrollArea::vertical().show(ui, |ui| {
                    let _ = show_held_list(ui, &judgements);
                });
            });
        h.run();
        assert_all_controls_named(&h);
        assert!(
            h.query_by_role_and_label(Role::Button, "Inspect libgimp3")
                .is_some()
        );
        // Secondary `Install safely` button must appear ONLY on `Verdict::CanInstallNow`.
        assert_eq!(
            h.query_all_by_role_and_label(Role::Button, "Install safely")
                .count(),
            1
        );
    }

    #[test]
    fn held_packages_shows_actual_packages_while_checking_and_upgrades_in_place_as_judgements_arrive()
    {
        let kept_back = vec![
            "dbus-daemon".to_owned(),
            "libabsl20260526".to_owned(),
        ];
        let judgements = vec![Judgement {
            package: "dbus-daemon".to_owned(),
            source: Some("dbus".to_owned()),
            verdict: Verdict::Transition {
                transition: "dbus".to_owned(),
                affected: 4,
                removes: vec![],
            },
            feed_unchecked: false,
            age_days: Some(2),
            why_not: None,
        }];
        let labels = HeldListLabels {
            empty_title: "Nothing held back",
            empty_sub: "Every update can be installed now.",
            checking_empty_title: "Checking held packages…",
            checking_empty_sub: "RustGuard is checking whether any packages are held back.",
            checking_badge: "Checking…",
            checking_pkg_sub: "RustGuard is checking why this package is held back…",
            waits_badge: "Waits",
            waits_pkg_sub: "Held back by APT until dependencies align.",
            progress_line: Some("RustGuard checked 1 of 2 held packages…".to_owned()),
        };

        let mut h = Harness::builder()
            .with_size([900.0, 900.0])
            .build_ui(move |ui| {
                ScrollArea::vertical().show(ui, |ui| {
                    let _ = show_held_packages(ui, &kept_back, &judgements, true, &labels);
                });
            });
        h.run();
        assert_all_controls_named(&h);
        assert!(
            h.query_by_role_and_label(Role::Button, "Inspect dbus-daemon")
                .is_some()
        );
        assert!(h.query_by_label_contains("libabsl20260526").is_some());
        assert!(h.query_by_label_contains("Checking…").is_some());
        assert!(
            h.query_by_label_contains("RustGuard checked 1 of 2 held packages")
                .is_some()
        );
    }

    #[test]
    fn held_packages_shows_checking_notice_when_empty_and_loading() {
        let labels = HeldListLabels {
            empty_title: "Nothing held back",
            empty_sub: "Every update can be installed now.",
            checking_empty_title: "Checking held packages…",
            checking_empty_sub: "RustGuard is checking whether any packages are held back.",
            checking_badge: "Checking…",
            checking_pkg_sub: "RustGuard is checking why this package is held back…",
            waits_badge: "Waits",
            waits_pkg_sub: "Held back by APT until dependencies align.",
            progress_line: None,
        };

        let mut h = Harness::builder()
            .with_size([900.0, 400.0])
            .build_ui(move |ui| {
                let _ = show_held_packages(ui, &[], &[], true, &labels);
            });
        h.run();
        assert_all_controls_named(&h);
        assert!(h.query_by_label_contains("Checking held packages").is_some());
        assert!(h.query_by_label_contains("Nothing held back").is_none());
    }

    #[test]
    fn progress_done_and_failed_views_render_headlessly() {
        let mut progress = RunProgressModel::new();
        progress.apply_event(&Event::StepStarted {
            id: StepId(1),
            step: Step::Apt { packages: 12 },
        });
        progress.apply_event(&Event::Progress {
            phase: Phase::Install,
            percent: 64,
        });
        progress.apply_event(&Event::PackageAction {
            package: "libc6".to_owned(),
            action: PkgAction::Upgrade,
        });

        let mut h_prog = Harness::builder()
            .with_size([800.0, 600.0])
            .build_ui(move |ui| {
                show_progress_view(ui, &mut progress);
            });
        h_prog.run();
        assert_all_controls_named(&h_prog);
        assert!(
            h_prog
                .query_by_role_and_label(Role::Button, "Show details")
                .is_some()
        );

        let advice = Assessment {
            required: Some(true),
            reasons: vec![Reason::Kernel],
            running_kernel: "6.17.7+deb14-amd64".to_owned(),
            newest_kernel: "6.17.8+deb14-amd64".to_owned(),
            ..Assessment::default()
        };
        let nr = NeedRestartReport {
            version: Some("3.11".to_owned()),
            services: vec!["cups.service".to_owned(), "sddm.service".to_owned()],
            kept: vec!["sddm.service".to_owned()],
            ..NeedRestartReport::default()
        };
        let apps = vec!["firefox".to_owned()];

        let mut h_done = Harness::builder()
            .with_size([800.0, 700.0])
            .build_ui(move |ui| {
                let _ = show_done_view(ui, &advice, Some(&nr), &apps);
            });
        h_done.run();
        assert_all_controls_named(&h_done);
        assert!(
            h_done
                .query_by_role_and_label(Role::Button, "Restart now")
                .is_some()
        );
        assert!(
            h_done
                .query_by_role_and_label(Role::CheckBox, "cups.service")
                .is_some()
        );
        // Session-critical service must never appear as a restart checkbox.
        assert!(
            h_done
                .query_by_role_and_label(Role::CheckBox, "sddm.service")
                .is_none()
        );

        let steps = vec![
            "Finish configuring half-installed packages".to_owned(),
            "Verify no packages would be removed".to_owned(),
        ];
        let mut h_fail = Harness::builder()
            .with_size([800.0, 700.0])
            .build_ui(move |ui| {
                let _ = show_failed_view(
                    ui,
                    "The computer was switched off while packages were being installed.",
                    "Your own files are untouched. Until Repair finishes, avoid installing other software.",
                    &steps,
                    "dpkg: error processing package foo",
                );
            });
        h_fail.run();
        assert_all_controls_named(&h_fail);
        assert!(
            h_fail
                .query_by_role_and_label(Role::Button, "Repair")
                .is_some()
        );
        assert!(
            h_fail
                .query_by_role_and_label(Role::Button, "Ask agent")
                .is_some()
        );
        assert!(
            h_fail
                .query_by_role_and_label(Role::Button, "Copy report")
                .is_some()
        );
    }

    #[test]
    fn apt_step_uses_planned_package_count_and_never_shows_zero_packages() {
        let mut fallback = RunProgressModel::new();
        fallback.apply_event(&Event::StepStarted {
            id: StepId(1),
            step: Step::Apt { packages: 0 },
        });
        assert_eq!(fallback.active_label, "Installing system updates");
        assert!(!fallback.active_label.contains('0'));

        let mut many = RunProgressModel::with_planned_apt_packages(1573);
        many.apply_event(&Event::StepStarted {
            id: StepId(1),
            step: Step::Apt { packages: 0 },
        });
        assert_eq!(many.active_label, "Installing 1573 packages");

        let mut single = RunProgressModel::with_planned_apt_packages(1);
        single.apply_event(&Event::StepStarted {
            id: StepId(1),
            step: Step::Apt { packages: 0 },
        });
        assert_eq!(single.active_label, "Installing 1 package");

        let mut helper_count = RunProgressModel::with_planned_apt_packages(23);
        helper_count.apply_event(&Event::StepStarted {
            id: StepId(1),
            step: Step::Apt { packages: 23 },
        });
        assert_eq!(helper_count.active_label, "Installing 23 packages");

        let mut snap = RunProgressModel::new();
        snap.apply_event(&Event::Progress {
            phase: Phase::Snap,
            percent: 75,
        });
        snap.apply_event(&Event::StepStarted {
            id: StepId(2),
            step: Step::Snap {
                name: "firefox".to_owned(),
            },
        });
        assert_eq!(snap.active_label, "Updating Snap firefox");
        assert_eq!(phase_label(Phase::Snap), "Updating Snap packages");
    }

    #[test]
    fn download_speed_updates_live_locks_on_final_and_renders_bottom_right() {
        assert_eq!(format_download_speed(500), "1 kB/s");
        assert_eq!(format_download_speed(850_000), "850 kB/s");
        assert_eq!(format_download_speed(42_800_000), "42.8 MB/s");
        assert_eq!(format_download_speed(1_250_000_000), "1.25 GB/s");

        let mut progress = RunProgressModel::new();
        progress.apply_event(&Event::Progress {
            phase: Phase::Download,
            percent: 25,
        });
        progress.apply_event(&Event::DownloadSpeed {
            bytes_per_sec: 42_800_000,
            final_rate: false,
        });
        assert_eq!(progress.download_speed_bps, Some(42_800_000));
        assert!(!progress.download_speed_final);

        let mut live_progress = progress.clone();
        let mut h_live = Harness::builder()
            .with_size([800.0, 400.0])
            .build_ui(move |ui| {
                show_progress_view(ui, &mut live_progress);
            });
        h_live.run();
        assert_all_controls_named(&h_live);
        assert!(h_live.query_by_label("42.8 MB/s").is_some());
        assert!(h_live.query_by_label_contains("Final").is_none());

        progress.apply_event(&Event::Progress {
            phase: Phase::Install,
            percent: 60,
        });
        assert!(progress.download_speed_final);

        progress.apply_event(&Event::DownloadSpeed {
            bytes_per_sec: 39_400_000,
            final_rate: true,
        });
        assert_eq!(progress.download_speed_bps, Some(39_400_000));
        assert!(progress.download_speed_final);

        let mut h_final = Harness::builder()
            .with_size([800.0, 400.0])
            .build_ui(move |ui| {
                show_progress_view(ui, &mut progress);
            });
        h_final.run();
        assert_all_controls_named(&h_final);
        assert!(h_final.query_by_label("Final 39.4 MB/s").is_some());
    }

    #[test]
    fn unified_stage_advances_monotonically_under_100() {
        let mut progress = RunProgressModel::new();
        progress.apply_unified_stage(
            Phase::Install,
            "Updating Noctalia shell v5.6.0".to_owned(),
            Some("Building sandboxed .deb...".to_owned()),
            75,
            Some(85),
        );
        assert_eq!(progress.active_phase, Some(Phase::Install));
        assert_eq!(progress.percent, 75);
        assert_eq!(progress.soft_ceiling(), Some(85));
        assert_eq!(progress.active_label, "Updating Noctalia shell v5.6.0");
        assert_eq!(
            progress.stage_detail.as_deref(),
            Some("Building sandboxed .deb...")
        );
        assert_eq!(progress.log_lines.len(), 1);

        // Duplicate log line and lower percent must not regress or duplicate.
        progress.apply_unified_stage(
            Phase::Install,
            "Updating Noctalia shell v5.6.0".to_owned(),
            Some("Building sandboxed .deb...".to_owned()),
            50,
            Some(85),
        );
        assert_eq!(progress.percent, 75);
        assert_eq!(progress.log_lines.len(), 1);

        // Percent 100 in a non-terminal stage is clamped to 99.
        progress.apply_unified_stage(
            Phase::Install,
            "Resealing Limine ESP hashes".to_owned(),
            None,
            100,
            None,
        );
        assert_eq!(progress.percent, 99);
        assert_eq!(progress.soft_ceiling(), None);
        assert_eq!(progress.stage_detail, None);
        assert_eq!(progress.latest_package_action, None);
        assert_eq!(progress.log_lines.len(), 2);

        // PackageAction clears stage_detail.
        progress.apply_unified_stage(
            Phase::Install,
            "Installing updates".to_owned(),
            Some("Preparing...".to_owned()),
            99,
            None,
        );
        progress.apply_event(&Event::PackageAction {
            package: "libc6".to_owned(),
            action: PkgAction::Configure,
        });
        assert_eq!(progress.stage_detail, None);
        assert!(progress.latest_package_action.is_some());
    }

    #[test]
    fn soft_ceiling_ticks_monotonically_and_stops_cleanly() {
        use std::time::{Duration, Instant};

        let mut progress = RunProgressModel::new();
        assert!(!progress.wants_soft_tick());

        progress.apply_unified_stage(
            Phase::Install,
            "Staging CachyOS kernel".to_owned(),
            Some("Downloading...".to_owned()),
            40,
            Some(43),
        );
        assert!(progress.wants_soft_tick());

        let base = Instant::now();
        progress.last_soft_tick = Some(base);

        // Before 1.8s interval elapses, percent must not advance.
        assert!(!progress.tick_soft_progress(base + Duration::from_millis(1200)));
        assert_eq!(progress.percent, 40);

        // At 1.8s intervals, percent advances +1 per tick up to soft_ceiling (43).
        assert!(progress.tick_soft_progress(base + Duration::from_millis(1800)));
        assert_eq!(progress.percent, 41);
        assert!(progress.wants_soft_tick());

        assert!(progress.tick_soft_progress(base + Duration::from_millis(3600)));
        assert_eq!(progress.percent, 42);
        assert!(progress.wants_soft_tick());

        assert!(progress.tick_soft_progress(base + Duration::from_millis(5400)));
        assert_eq!(progress.percent, 43);
        assert!(!progress.wants_soft_tick());

        // Must never advance past soft_ceiling.
        assert!(!progress.tick_soft_progress(base + Duration::from_millis(10_000)));
        assert_eq!(progress.percent, 43);

        // Soft ceiling 100 is clamped to 99 and never reaches 100%.
        progress.apply_unified_stage(
            Phase::Install,
            "Finalizing".to_owned(),
            None,
            98,
            Some(100),
        );
        assert_eq!(progress.soft_ceiling(), Some(99));
        assert!(progress.wants_soft_tick());
        progress.last_soft_tick = Some(base);
        assert!(progress.tick_soft_progress(base + Duration::from_millis(1800)));
        assert_eq!(progress.percent, 99);
        assert!(!progress.wants_soft_tick());

        // RunFinished clears soft_ceiling and disables ticking even below ceiling.
        let mut finishing = RunProgressModel::new();
        finishing.apply_unified_stage(
            Phase::Install,
            "Almost done".to_owned(),
            None,
            80,
            Some(95),
        );
        assert!(finishing.wants_soft_tick());
        finishing.apply_event(&Event::RunFinished(debian_update_core::progress::Summary {
            end: End::Completed,
            done: 1,
            failed: 0,
            skipped: 0,
        }));
        assert_eq!(finishing.soft_ceiling(), None);
        assert!(!finishing.wants_soft_tick());
        assert!(!finishing.tick_soft_progress(base + Duration::from_secs(60)));
    }
}
