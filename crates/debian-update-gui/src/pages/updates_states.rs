//! Updates lifecycle state views: held-back package verdicts, live run progress, completion
//! summary with service/app follow-ups, and structured failure/repair guidance.
//!
//! All views are strictly read-only: interactive controls return intent enum values and never
//! execute shell commands or mutate system state. Every colour comes from [`theme::Tokens`].

use std::collections::VecDeque;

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
}

/// Maps a [`Verdict`] to its status tone, short badge text, tile icon, and plain one-sentence
/// explanation.
fn verdict_copy(v: &Verdict) -> (Tone, &'static str, Icon, String) {
    match v {
        Verdict::HeldByUser => (
            Tone::Neutral,
            "Held by you",
            Icon::Lock,
            "You asked Debian to keep this version, so it is left alone.".to_owned(),
        ),
        Verdict::Pinned { priority } => {
            let msg = match priority {
                Some(p) => format!(
                    "An APT pin rule (priority {p}) keeps this package at its current version."
                ),
                None => "An APT pin rule keeps this package at its current version.".to_owned(),
            };
            (Tone::Neutral, "Pinned", Icon::Lock, msg)
        }
        Verdict::Phased { percent } => {
            let msg = match percent {
                Some(pct) => format!(
                    "Debian is rolling this update out gradually ({pct}% so far); it will arrive on its own."
                ),
                None => {
                    "Debian is rolling this update out gradually; it will arrive on its own."
                        .to_owned()
                }
            };
            (Tone::Info, "Phased rollout", Icon::Hourglass, msg)
        }
        Verdict::Transition {
            transition,
            affected,
            removes,
        } => {
            let msg = if removes.is_empty() {
                format!(
                    "Debian is moving {affected} packages for the {transition} transition, so this package waits."
                )
            } else {
                format!(
                    "Debian is moving {affected} packages for {transition}; installing now would remove {}, so it waits.",
                    removes.len()
                )
            };
            (Tone::Warn, "Waits for Debian", Icon::Hourglass, msg)
        }
        Verdict::RcBug { bugs } => {
            let msg = if bugs.len() == 1 {
                "This version has a serious reported bug and is held back until a fix arrives."
                    .to_owned()
            } else {
                format!(
                    "This version has {} serious reported bugs and is held back until a fix arrives.",
                    bugs.len()
                )
            };
            (Tone::Bad, "Serious known bug", Icon::Bug, msg)
        }
        Verdict::WouldRemove { removes } => {
            let msg = if removes.len() == 1 {
                format!(
                    "Installing this now would remove {}, so it is held back to protect your system.",
                    removes[0]
                )
            } else {
                format!(
                    "Installing this now would remove {} packages, so it is held back to protect your system.",
                    removes.len()
                )
            };
            (Tone::Bad, "Would remove packages", Icon::Shield, msg)
        }
        Verdict::CanInstallNow { adds, upgrades, .. } => {
            let msg = format!(
                "Safe to install: adds {} and upgrades {} without removing any package.",
                adds.len(),
                upgrades.len()
            );
            (Tone::Ok, "Can be installed now", Icon::Ok, msg)
        }
        Verdict::CouldNotCheck { .. } => (
            Tone::Warn,
            "Could not check",
            Icon::Info,
            "A required check could not finish, so this package is left waiting rather than guessing."
                .to_owned(),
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

/// Renders the held-back packages list using [`widgets::card`] and [`widgets::badge`].
///
/// Strictly read-only: never clears or alters holds.
pub fn show_held_list(ui: &mut Ui, judgements: &[Judgement]) -> HeldViewAction {
    let t = theme::tokens_of(ui);
    if judgements.is_empty() {
        widgets::notice(ui, Tone::Ok, Icon::Ok, |ui| {
            widgets::label(ui, "No packages are held back", Txt::Label, t.text);
            widgets::label(
                ui,
                "Everything in your update plan is ready to install.",
                Txt::Small,
                t.text_muted,
            );
        });
        return HeldViewAction::None;
    }

    let mut action = HeldViewAction::None;
    ui.spacing_mut().item_spacing.y = space::LG;

    widgets::notice(ui, Tone::Info, Icon::Shield, |ui| {
        widgets::label(
            ui,
            "Held packages wait until it is safe to update them.",
            Txt::Label,
            t.text,
        );
        widgets::label(
            ui,
            "You do not need to change any holds; most resolve on their own within days.",
            Txt::Small,
            t.text_muted,
        );
    });

    for j in judgements {
        ui.push_id(&j.package, |ui| {
            let (tone, badge_text, icon, explanation) = verdict_copy(&j.verdict);
            widgets::card(ui, widgets::pad(), radius::LG, |ui| {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = space::LG;
                    widgets::tile(ui, icon, tone, false, size::TILE);
                    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                        let inspect_label = format!("Inspect {}", j.package);
                        if widgets::button(ui, &inspect_label, None, Kind::Ghost, Size::Small)
                            .clicked()
                        {
                            action = HeldViewAction::InspectPackage(j.package.clone());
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
                                    format!("Hide technical details for {}", j.package)
                                } else {
                                    format!("Show technical details for {}", j.package)
                                };
                                if widgets::expander(ui, &exp_label, open).clicked() {
                                    open = !open;
                                    ui.ctx().data_mut(|d| d.insert_temp(open_id, open));
                                    ui.ctx().request_repaint();
                                }
                                if open {
                                    detail_well(ui, &t, |ui| {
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
    }

    action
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
}

impl Default for RunProgressModel {
    fn default() -> Self {
        Self::new()
    }
}

impl RunProgressModel {
    /// Creates an idle progress model at 0%.
    pub fn new() -> Self {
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
        }
    }

    fn push_log(&mut self, line: String) {
        while self.log_lines.len() >= MAX_LOG_LINES {
            let _ = self.log_lines.pop_front();
        }
        self.log_lines.push_back(line);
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
                let label = step_label(step);
                self.active_step_id = Some(*id);
                self.active_step = Some(step.clone());
                self.active_label = label.clone();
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
                let clamped = (*percent).min(100);
                if clamped > self.percent {
                    self.percent = clamped;
                }
            }
            Event::PackageAction { package, action } => {
                self.latest_package_action = Some((package.clone(), action.clone()));
                self.push_log(format!("{} {package}", pkg_action_verb(action)));
            }
            Event::RunFinished(summary) => {
                self.finished = true;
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
        Step::Download { packages, bytes: b } => match b {
            Some(n) => format!("Downloading {packages} package(s) ({})", bytes(*n)),
            None => format!("Downloading {packages} package(s)"),
        },
        Step::ListChanges => "Reading package news".to_owned(),
        Step::Apt { packages } => format!("Installing {packages} Debian package(s)"),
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

/// Renders the live update progress view from [`RunProgressModel`].
pub fn show_progress_view(ui: &mut Ui, state: &mut RunProgressModel) {
    let t = theme::tokens_of(ui);
    ui.spacing_mut().item_spacing.y = space::LG;

    widgets::card(ui, widgets::pad(), radius::XL, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;
        let phase_caption = state
            .active_phase
            .map(phase_label)
            .unwrap_or("Update in progress");
        widgets::label(ui, phase_caption.to_uppercase(), Txt::Caption, t.text_muted);

        ui.horizontal(|ui| {
            widgets::label_line(ui, format!("{} %", state.percent), Txt::Display, t.text);
            ui.add_space(space::LG);
            widgets::label(ui, &state.active_label, Txt::Lead, t.text_muted);
        });

        paint_progress_bar(ui, f32::from(state.percent) / 100.0, state.failed, &t);

        if let Some((pkg, act)) = &state.latest_package_action {
            widgets::label(
                ui,
                format!("{} {pkg}", pkg_action_verb(act)),
                Txt::Small,
                t.text_muted,
            );
        } else {
            widgets::label(
                ui,
                "You can keep working. Please leave your computer switched on.",
                Txt::Small,
                t.text_muted,
            );
        }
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
        "Hide details"
    } else {
        "Show details"
    };
    if widgets::expander(ui, exp_label, state.details_open).clicked() {
        state.details_open = !state.details_open;
        ui.ctx().request_repaint();
    }
    if state.details_open {
        detail_well(ui, &t, |ui| {
            if state.log_lines.is_empty() {
                widgets::label(ui, "No detail lines yet.", Txt::Mono, t.text_muted);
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

fn done_summary_copy(advice: &Assessment) -> (Tone, Icon, &'static str, String) {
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
            "Restart when it suits you",
            format!("{detail} Your computer works as before until you restart."),
        )
    } else if advice.session_restart_recommended {
        let detail = if advice.session_packages.is_empty() {
            "Desktop session components were updated. Log out and back in when ready.".to_owned()
        } else {
            format!(
                "Desktop session packages were updated ({}). Log out and back in when ready.",
                advice.session_packages.join(", ")
            )
        };
        (
            Tone::Info,
            Icon::Ok,
            "Log out and back in when ready",
            detail,
        )
    } else if advice.required == Some(false) {
        (
            Tone::Ok,
            Icon::Ok,
            "All updates are completed",
            "Your computer is up to date. No restart is needed.".to_owned(),
        )
    } else {
        (
            Tone::Info,
            Icon::Info,
            "All updates are completed",
            "Updates finished, though restart status could not be confirmed.".to_owned(),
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
    let t = theme::tokens_of(ui);
    let mut action = DoneAction::None;
    ui.spacing_mut().item_spacing.y = space::LG;

    let (tone, icon, title, subtitle) = done_summary_copy(advice);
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
                            "Restart now",
                            Some(Icon::Restart),
                            Kind::Primary,
                            Size::Large,
                        )
                        .clicked()
                        {
                            action = DoneAction::RestartNow;
                        }
                        if widgets::button(ui, "Back to overview", None, Kind::Normal, Size::Large)
                            .clicked()
                        {
                            action = DoneAction::BackToOverview;
                        }
                    } else if widgets::button(
                        ui,
                        "Back to overview",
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
                widgets::label(ui, "Background services to restart", Txt::Title, t.text);
                let hint = if advice.required == Some(true) {
                    "Restarting the computer will also restart these services, or you can restart selected ones now."
                } else {
                    "These background services still run older libraries. Choose any you would like to restart."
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
                        "Restart selected services",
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
            widgets::notice(ui, Tone::Neutral, Icon::Shield, |ui| {
                widgets::label(ui, "Session services left running", Txt::Label, t.text);
                widgets::label(
                    ui,
                    format!(
                        "Left alone so your desktop stays open: {}.",
                        nr.kept.join(", ")
                    ),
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
                        "Reopen 1 app".to_owned()
                    } else {
                        format!("Reopen {} apps", open_apps.len())
                    };
                    widgets::label(ui, heading, Txt::Title, t.text);
                    widgets::label(
                        ui,
                        "These open apps still use older shared libraries. Close and open them again to use the updated versions.",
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
    let t = theme::tokens_of(ui);
    let mut action = FailedAction::None;
    ui.spacing_mut().item_spacing.y = space::LG;

    widgets::card(ui, widgets::pad(), radius::XL, |ui| {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Shield, Tone::Warn, false, size::TILE_LG);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::SM;
                widgets::label(ui, "The last update did not finish", Txt::Heading, t.text);
                widgets::label(ui, cause, Txt::Lead, t.text);
                widgets::label(ui, safe_summary, Txt::Body, t.text_muted);

                ui.add_space(space::MD);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    if widgets::button(ui, "Repair", Some(Icon::Doctor), Kind::Primary, Size::Large)
                        .clicked()
                    {
                        action = FailedAction::Repair;
                    }
                    if widgets::button(ui, "Ask agent", Some(Icon::Info), Kind::Normal, Size::Large)
                        .clicked()
                    {
                        action = FailedAction::AskAgent;
                    }
                    if widgets::button(
                        ui,
                        "Copy report",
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
            widgets::label(ui, "What Repair will do", Txt::Title, t.text);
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
            "Hide technical details"
        } else {
            "Show technical details"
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
}
