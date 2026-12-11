//! Norse UI overlays: non-focus-stealing info toasts and floating modal dialogs.
//!
//! Design rules (`SLACKY_GUI_SPEC.md` §2):
//! * Toasts are pure information only, never actionable, never steal keyboard focus or clicks,
//!   stack in a corner, expire on their own, and can be disabled in settings.
//! * Everything that requires a user choice is a floating modal dialog over a dimmed scrim. A
//!   dialog never auto-dismisses, and `Escape` always maps to the safe cancel choice.
//! * Every colour comes from [`crate::theme::Tokens`] (`tests/no_colours.rs`).

use std::time::Duration;

use eframe::egui::{
    self, Align, Align2, Area, Color32, CornerRadius, Frame, Id, Key, Layout, Margin, Modifiers,
    Order, Response, Sense, Shadow, Stroke, Ui, pos2, vec2,
};

use crate::icons::{self, Icon};
use crate::theme::paint::corner;
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

// ------------------------------------------------------------------ toasts

/// Visual tone of a pure-info toast.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToastTone {
    Info,
    Success,
    Warning,
}

impl ToastTone {
    fn colour(self, t: &Tokens) -> Color32 {
        match self {
            ToastTone::Info => t.info,
            ToastTone::Success => t.success,
            ToastTone::Warning => t.warning,
        }
    }

    fn icon(self) -> Icon {
        match self {
            ToastTone::Info => Icon::Info,
            ToastTone::Success => Icon::Ok,
            ToastTone::Warning => Icon::Shield,
        }
    }
}

/// Which corner stacked toasts anchor to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ToastCorner {
    TopRight,
    #[default]
    BottomRight,
}

/// A single non-actionable informational toast.
#[derive(Debug, Clone, PartialEq)]
pub struct Toast {
    pub id: u64,
    pub tone: ToastTone,
    pub message: String,
    pub created_at_secs: f64,
    pub ttl_secs: f64,
}

impl Toast {
    /// Timestamp (in seconds) at which this toast expires.
    pub fn expires_at_secs(&self) -> f64 {
        self.created_at_secs + self.ttl_secs.max(0.0)
    }
}

/// Queue of informational toasts with stacking cap and expiry pruning.
#[derive(Debug, Clone, PartialEq)]
pub struct ToastQueue {
    pub enabled: bool,
    pub corner: ToastCorner,
    pub max_visible: usize,
    next_id: u64,
    toasts: Vec<Toast>,
}

impl Default for ToastQueue {
    fn default() -> Self {
        Self {
            enabled: true,
            corner: ToastCorner::default(),
            max_visible: 4,
            next_id: 1,
            toasts: Vec::new(),
        }
    }
}

impl ToastQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Push a new informational toast and return its unique id.
    ///
    /// If the queue exceeds `max_visible`, the oldest toasts are dropped.
    pub fn push(
        &mut self,
        tone: ToastTone,
        message: impl Into<String>,
        now_secs: f64,
        ttl_secs: f64,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.toasts.push(Toast {
            id,
            tone,
            message: message.into(),
            created_at_secs: now_secs,
            ttl_secs: ttl_secs.max(0.0),
        });
        if self.max_visible == 0 {
            self.toasts.clear();
        } else if self.toasts.len() > self.max_visible {
            let excess = self.toasts.len() - self.max_visible;
            self.toasts.drain(0..excess);
        }
        id
    }

    /// Remove all toasts whose lifetime has elapsed at `now_secs`.
    pub fn prune(&mut self, now_secs: f64) {
        self.toasts
            .retain(|toast| toast.expires_at_secs() > now_secs);
    }

    /// Currently visible toasts (empty when `enabled` is false or `max_visible == 0`).
    pub fn visible(&self) -> &[Toast] {
        if !self.enabled || self.max_visible == 0 {
            return &[];
        }
        let keep = self.max_visible.min(self.toasts.len());
        let start = self.toasts.len() - keep;
        &self.toasts[start..]
    }

    /// Whether there are no queued toasts.
    pub fn is_empty(&self) -> bool {
        self.toasts.is_empty()
    }

    /// Seconds until the earliest visible toast expires, or `None` if nothing is visible.
    pub fn next_expiry_secs(&self, now_secs: f64) -> Option<f64> {
        self.visible()
            .iter()
            .map(|toast| (toast.expires_at_secs() - now_secs).max(0.0))
            .reduce(f64::min)
    }
}

/// Render stacked, non-focus-stealing toasts.
///
/// Prunes expired toasts first. When `queue.enabled` is true and at least one toast is visible,
/// renders a foreground non-interactable `egui::Area` and schedules a single repaint for the
/// earliest expiry time. Returns `true` if any toast remains active and visible.
pub fn show_toasts(
    ctx: &egui::Context,
    queue: &mut ToastQueue,
    now_secs: f64,
    reduced_motion: bool,
) -> bool {
    let _ = reduced_motion;
    queue.prune(now_secs);
    let visible = queue.visible();
    if visible.is_empty() {
        return false;
    }

    let t = theme::tokens(ctx);
    let (align, offset) = match queue.corner {
        ToastCorner::TopRight => (Align2::RIGHT_TOP, vec2(-space::XL, space::XL)),
        ToastCorner::BottomRight => (Align2::RIGHT_BOTTOM, vec2(-space::XL, -space::XL)),
    };
    let screen_w = ctx.content_rect().width();
    let max_w = (screen_w - 2.0 * space::XL).clamp(220.0, 360.0);

    Area::new(Id::unique("debian-update-gui-toasts"))
        .order(Order::Foreground)
        .interactable(false)
        .anchor(align, offset)
        .show(ctx, |ui| {
            ui.set_max_width(max_w);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::MD;
                for toast in visible {
                    paint_toast(ui, toast, max_w, &t);
                }
            });
        });

    if let Some(delay) = queue.next_expiry_secs(now_secs) {
        ctx.request_repaint_after(Duration::from_secs_f64(delay.max(0.0)));
    }
    true
}

fn paint_toast(ui: &mut Ui, toast: &Toast, max_w: f32, t: &Tokens) {
    let tone_ink = toast.tone.colour(t);
    let r = t.r(radius::XL);
    let resp = Frame::new()
        .fill(t.overlay)
        .stroke(Stroke::new(t.line, t.border))
        .corner_radius(corner(r))
        .shadow(Shadow {
            offset: [0, 8],
            blur: 24,
            spread: 0,
            color: t.shadow_popup,
        })
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_min_width(220.0_f32.min(max_w));
            ui.set_max_width(max_w);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                let (bar_rect, _) =
                    ui.allocate_exact_size(vec2(size::MARK_W, size::MARK_H), Sense::hover());
                if ui.is_rect_visible(bar_rect) {
                    ui.painter().rect_filled(bar_rect, corner(1.5), tone_ink);
                }
                icons::show(ui, toast.tone.icon(), size::ICON_MD, tone_ink);
                widgets::label(ui, &toast.message, Txt::Body, t.text);
            });
        });
    widgets::pearl(ui, resp.response.rect, r, t);
}

// ------------------------------------------------------------------ floating modal dialogs

/// A generic action button descriptor for modal dialogs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogAction {
    pub id: String,
    pub label: String,
    pub primary: bool,
    pub destructive: bool,
}

/// A single explicit-consent recovery step proposed after a failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustGuardHealAction {
    pub id: String,
    pub label: String,
    pub description: String,
}

/// Structured failure report rendered by [`DialogKind::Failure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustGuardFailure {
    pub cause: String,
    pub safe_now: String,
    pub heal_actions: Vec<RustGuardHealAction>,
    pub allow_ask_agent: bool,
}

/// Modal dialog variants for decisions that cannot be shown as a toast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialogKind {
    Confirm {
        title: String,
        body: String,
        confirm_label: String,
        cancel_label: String,
    },
    Finished {
        title: String,
        summary: String,
        details_label: String,
        close_label: String,
    },
    Failure(RustGuardFailure),
}

/// Result returned each frame by [`show_dialog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialogResult {
    /// Dialog remains open waiting for user input.
    Open,
    /// User pressed Escape or clicked the safe Cancel/Close button.
    SafeCancel,
    /// User confirmed the primary action in a confirmation dialog.
    Confirmed,
    /// User selected a named action (a heal action id, `"details"`, or `"ask_agent"`).
    Action(String),
}

/// Result returned each frame by [`show_readonly_probes_dialog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadonlyProbesDialogResult {
    /// Dialog stays open.
    Open,
    /// User cancelled or pressed Escape.
    Cancel,
    /// User confirmed saving the chosen CSV allowlist via `configure-readonly-probes`.
    Save(String),
    /// User requested revoking all passwordless read-only probes (`--categories none`).
    RevokeAll,
}

/// Renders the Norse Calm Glass granular opt-in checklist dialog for passwordless read-only
/// diagnostic probes (`/usr/libexec/debian-update-probe`).
pub fn show_readonly_probes_dialog(
    ctx: &egui::Context,
    draft: &mut std::collections::BTreeSet<debian_update_core::readonly_probes::ProbeCategory>,
    has_active: bool,
) -> ReadonlyProbesDialogResult {
    use debian_update_core::readonly_probes::{ProbeCategory, ProbePolicyConfig};

    let t = theme::tokens(ctx);
    let screen = ctx.content_rect();

    Area::new(Id::unique("debian-update-gui-readonly-probes-scrim"))
        .order(Order::Middle)
        .fixed_pos(screen.min)
        .interactable(true)
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click_and_drag());
            if ui.is_rect_visible(rect) {
                ui.painter().rect_filled(rect, CornerRadius::ZERO, t.scrim);
            }
        });

    let mut result = if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
        ReadonlyProbesDialogResult::Cancel
    } else {
        ReadonlyProbesDialogResult::Open
    };

    let card_w = (screen.width() - 2.0 * space::XXL).clamp(360.0, 580.0);
    let r = t.r(radius::XXL);

    Area::new(Id::unique("debian-update-gui-readonly-probes-dialog"))
        .order(Order::Foreground)
        .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
        .show(ctx, |ui| {
            let frame_resp = Frame::new()
                .fill(t.overlay)
                .stroke(Stroke::new(t.line, t.border))
                .corner_radius(corner(r))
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

                    let i18n = crate::i18n(ctx);
                    widgets::label(
                        ui,
                        i18n.get(debian_update_i18n::Key::GUI_PROBES_DIALOG_TITLE),
                        Txt::Heading,
                        t.text_strong,
                    );
                    widgets::label(
                        ui,
                        i18n.get(debian_update_i18n::Key::GUI_PROBES_DIALOG_DESC),
                        Txt::Small,
                        t.text_muted,
                    );

                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        if widgets::button(
                            ui,
                            i18n.get(debian_update_i18n::Key::GUI_PROBES_SELECT_ALL),
                            None,
                            Kind::Ghost,
                            Size::Small,
                        )
                        .clicked()
                        {
                            *draft = ProbeCategory::ALL.into_iter().collect();
                        }
                        if widgets::button(
                            ui,
                            i18n.get(debian_update_i18n::Key::GUI_PROBES_CLEAR_ALL),
                            None,
                            Kind::Ghost,
                            Size::Small,
                        )
                        .clicked()
                        {
                            draft.clear();
                        }
                    });

                    egui::ScrollArea::vertical()
                        .max_height((screen.height() - 260.0).clamp(180.0, 380.0))
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = space::SM;
                            for cat in ProbeCategory::ALL {
                                let mut on = draft.contains(&cat);
                                Frame::new()
                                    .fill(t.surface)
                                    .stroke(Stroke::new(t.line, t.border))
                                    .corner_radius(corner(t.r(radius::MD)))
                                    .inner_margin(Margin::symmetric(12, 8))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = space::MD;
                                            let sw = crate::theme::paint::switch(
                                                ui,
                                                &mut on,
                                                cat.title(),
                                            );
                                            if sw.changed() {
                                                if on {
                                                    draft.insert(cat);
                                                } else {
                                                    draft.remove(&cat);
                                                }
                                            }
                                            ui.vertical(|ui| {
                                                ui.spacing_mut().item_spacing.y = 2.0;
                                                widgets::label(ui, cat.title(), Txt::Label, t.text);
                                                widgets::label(
                                                    ui,
                                                    cat.disclosure(),
                                                    Txt::Small,
                                                    t.text_muted,
                                                );
                                            });
                                        });
                                    });
                            }
                        });

                    ui.add_space(space::XS);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;
                        let save_lbl = if draft.is_empty() {
                            i18n.get(debian_update_i18n::Key::GUI_PROBES_DISABLE_ALL)
                        } else {
                            i18n.get(debian_update_i18n::Key::GUI_PROBES_SAVE_PERMS)
                        };
                        if widgets::button(ui, save_lbl, Some(Icon::Check), Kind::Primary, Size::Normal)
                            .clicked()
                        {
                            let cfg = ProbePolicyConfig {
                                enabled: draft.clone(),
                            };
                            result = ReadonlyProbesDialogResult::Save(cfg.to_csv());
                        }
                        if widgets::button(
                            ui,
                            i18n.get(debian_update_i18n::Key::GUI_COMMON_CANCEL),
                            None,
                            Kind::Normal,
                            Size::Normal,
                        )
                        .clicked()
                        {
                            result = ReadonlyProbesDialogResult::Cancel;
                        }
                        if has_active
                            && widgets::button(
                                ui,
                                i18n.get(debian_update_i18n::Key::GUI_PROBES_REVOKE_ALL),
                                None,
                                Kind::Ghost,
                                Size::Small,
                            )
                            .clicked()
                        {
                            result = ReadonlyProbesDialogResult::RevokeAll;
                        }
                    });
                });
            widgets::pearl(ui, frame_resp.response.rect, r, &t);
        });

    result
}

/// Render a button described by [`DialogAction`], using only theme tokens.
pub fn show_action_button(ui: &mut Ui, action: &DialogAction) -> Response {
    if action.destructive {
        let t = theme::tokens_of(ui);
        let k = theme::density(ui.ctx());
        let h = (size::CONTROL * k).round();
        let galley = ui.painter().layout_no_wrap(
            action.label.clone(),
            widgets::font(ui, Txt::Label),
            t.text_on_accent,
        );
        let w = galley.size().x + 2.0 * size::BUTTON_PAD;
        let (rect, resp) = ui.allocate_exact_size(vec2(w, h), Sense::click());
        let enabled = ui.is_enabled();
        resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, &action.label));
        if ui.is_rect_visible(rect) {
            let fill = if resp.is_pointer_button_down_on() {
                theme::mix(t.danger, 0.85, t.text_strong)
            } else if resp.hovered() {
                theme::mix(t.danger, 0.92, t.text_strong)
            } else {
                t.danger
            };
            ui.painter()
                .rect_filled(rect, corner(t.r(radius::MD)), fill);
            ui.painter().galley(
                pos2(
                    rect.left() + size::BUTTON_PAD,
                    rect.center().y - galley.size().y / 2.0,
                ),
                galley,
                t.text_on_accent,
            );
        }
        resp
    } else if action.primary {
        widgets::button(ui, &action.label, None, Kind::Primary, Size::Normal)
    } else {
        widgets::button(ui, &action.label, None, Kind::Normal, Size::Normal)
    }
}

/// Render a floating modal dialog with a dimmed backdrop scrim.
///
/// The scrim blocks pointer input to the underlying UI and never auto-dismisses the dialog.
/// Pressing `Escape` always returns [`DialogResult::SafeCancel`].
pub fn show_dialog(
    ctx: &egui::Context,
    id: &str,
    dialog: &DialogKind,
    reduced_motion: bool,
) -> DialogResult {
    let _ = reduced_motion;
    let t = theme::tokens(ctx);
    let screen = ctx.content_rect();

    // Full-screen dimmed scrim blocking pointer input behind the modal.
    Area::new(Id::unique(("debian-update-gui-dialog-scrim", id)))
        .order(Order::Middle)
        .fixed_pos(screen.min)
        .interactable(true)
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click_and_drag());
            if ui.is_rect_visible(rect) {
                ui.painter().rect_filled(rect, CornerRadius::ZERO, t.scrim);
            }
        });

    let mut result = if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
        DialogResult::SafeCancel
    } else {
        DialogResult::Open
    };

    let card_w = (screen.width() - 2.0 * space::XXL).clamp(320.0, 520.0);
    let r = t.r(radius::XXL);

    Area::new(Id::unique(("debian-update-gui-dialog", id)))
        .order(Order::Foreground)
        .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
        .show(ctx, |ui| {
            let frame_resp = Frame::new()
                .fill(t.overlay)
                .stroke(Stroke::new(t.line, t.border))
                .corner_radius(corner(r))
                .shadow(Shadow {
                    offset: [0, 14],
                    blur: 36,
                    spread: 0,
                    color: t.shadow_window,
                })
                .inner_margin(Margin::same(space::XXL as i8))
                .show(ui, |ui| {
                    ui.set_width(card_w);
                    ui.spacing_mut().item_spacing.y = space::LG;
                    match dialog {
                        DialogKind::Confirm {
                            title,
                            body,
                            confirm_label,
                            cancel_label,
                        } => {
                            widgets::label(ui, title, Txt::Heading, t.text_strong);
                            widgets::label(ui, body, Txt::Body, t.text);
                            ui.add_space(space::SM);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = space::MD;
                                if widgets::button(
                                    ui,
                                    confirm_label,
                                    None,
                                    Kind::Primary,
                                    Size::Normal,
                                )
                                .clicked()
                                {
                                    result = DialogResult::Confirmed;
                                }
                                if widgets::button(
                                    ui,
                                    cancel_label,
                                    None,
                                    Kind::Normal,
                                    Size::Normal,
                                )
                                .clicked()
                                {
                                    result = DialogResult::SafeCancel;
                                }
                            });
                        }
                        DialogKind::Finished {
                            title,
                            summary,
                            details_label,
                            close_label,
                        } => {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = space::LG;
                                widgets::tile(ui, Icon::Ok, Tone::Ok, false, size::TILE);
                                widgets::label(ui, title, Txt::Heading, t.text_strong);
                            });
                            widgets::label(ui, summary, Txt::Body, t.text);
                            ui.add_space(space::SM);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = space::MD;
                                if widgets::button(
                                    ui,
                                    close_label,
                                    None,
                                    Kind::Primary,
                                    Size::Normal,
                                )
                                .clicked()
                                {
                                    result = DialogResult::SafeCancel;
                                }
                                if widgets::button(
                                    ui,
                                    details_label,
                                    None,
                                    Kind::Normal,
                                    Size::Normal,
                                )
                                .clicked()
                                {
                                    result = DialogResult::Action("details".to_owned());
                                }
                            });
                        }
                        DialogKind::Failure(failure) => {
                            if let Some(action_res) = show_failure_body(ui, failure, &t) {
                                result = action_res;
                            }
                        }
                    }
                });
            widgets::pearl(ui, frame_resp.response.rect, r, &t);
        });

    result
}

fn show_failure_body(ui: &mut Ui, failure: &RustGuardFailure, t: &Tokens) -> Option<DialogResult> {
    use debian_update_i18n::Key as I18nKey;
    let i18n = crate::i18n_of(ui);
    let mut out = None;

    // Header
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = space::LG;
        widgets::tile(ui, Icon::Shield, Tone::Bad, false, size::TILE);
        widgets::label(
            ui,
            i18n.get(I18nKey::GUI_FAILURE_TITLE),
            Txt::Heading,
            t.text_strong,
        );
    });

    // 1. One-sentence cause
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = space::SM;
        widgets::label(
            ui,
            i18n.get(I18nKey::GUI_FAILURE_WHAT_HAPPENED),
            Txt::Caption,
            t.text_muted,
        );
        widgets::label(ui, &failure.cause, Txt::Body, t.text);
    });

    // 2. What is safe now
    widgets::notice(ui, Tone::Ok, Icon::Shield, |ui| {
        ui.spacing_mut().item_spacing.y = space::XS;
        widgets::label(
            ui,
            i18n.get(I18nKey::GUI_FAILURE_WHAT_IS_SAFE),
            Txt::Caption,
            t.text_muted,
        );
        widgets::label(ui, &failure.safe_now, Txt::Body, t.text);
    });

    // 3. Individual consent button per heal action
    if !failure.heal_actions.is_empty() {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::MD;
            widgets::label(
                ui,
                i18n.get(I18nKey::GUI_FAILURE_RECOVERY_OPTIONS),
                Txt::Caption,
                t.text_muted,
            );
            for action in &failure.heal_actions {
                Frame::new()
                    .fill(t.surface)
                    .stroke(Stroke::new(t.line, t.border))
                    .corner_radius(corner(t.r(radius::LG)))
                    .inner_margin(Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = space::LG;
                            ui.vertical(|ui| {
                                ui.set_max_width((ui.available_width() - 140.0).max(120.0));
                                widgets::label(ui, &action.description, Txt::Small, t.text_muted);
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if widgets::button(
                                    ui,
                                    &action.label,
                                    None,
                                    Kind::Normal,
                                    Size::Normal,
                                )
                                .clicked()
                                {
                                    out = Some(DialogResult::Action(action.id.clone()));
                                }
                            });
                        });
                    });
            }
        });
    }

    // 4. Read-only "Ask agent" button (when enabled) + Safe Close button
    ui.add_space(space::SM);
    ui.horizontal(|ui| {
        if failure.allow_ask_agent
            && widgets::button(
                ui,
                i18n.get(I18nKey::GUI_FAILURE_ASK_AGENT),
                Some(Icon::Info),
                Kind::Ghost,
                Size::Normal,
            )
            .clicked()
        {
            out = Some(DialogResult::Action("ask_agent".to_owned()));
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if widgets::button(
                ui,
                i18n.get(I18nKey::GUI_COMMON_CLOSE),
                None,
                Kind::Normal,
                Size::Normal,
            )
            .clicked()
            {
                out = Some(DialogResult::SafeCancel);
            }
        });
    });

    if failure.allow_ask_agent {
        widgets::label(
            ui,
            i18n.get(I18nKey::GUI_FAILURE_ASK_AGENT_HINT),
            Txt::Small,
            t.text_muted,
        );
    }

    out
}

/// Centered floating progress popup shown while staging and installing a kernel or NVIDIA bundle.
#[derive(Debug, Clone, PartialEq)]
pub struct KernelProgressModal {
    /// Short modal title (e.g. `"Installing CachyOS (BORE)"`).
    pub title: String,
    /// Current step description (e.g. `"Downloading & verifying GPG signatures..."`).
    pub step: String,
    /// Authoritative milestone percentage in `0..=100`.
    pub percent: u8,
    /// Upper bound for gentle asymptotic creeping while a long milestone is actively working
    /// (never exceeded until the next real milestone arrives).
    pub soft_ceiling: u8,
    /// Smoothly interpolated visual percentage in `0.0..=100.0`.
    pub display_percent: f32,
}

impl KernelProgressModal {
    /// Creates a new modal starting at `percent` with optional `soft_ceiling`.
    pub fn new(title: impl Into<String>, step: impl Into<String>, percent: u8, soft_ceiling: u8) -> Self {
        let p = percent.min(100);
        Self {
            title: title.into(),
            step: step.into(),
            percent: p,
            soft_ceiling: soft_ceiling.clamp(p, 99),
            display_percent: f32::from(p),
        }
    }

    /// Updates the authoritative milestone without moving backwards.
    pub fn set_milestone(&mut self, title: String, step: String, percent: u8, soft_ceiling: u8) {
        self.title = title;
        self.step = step;
        let next = percent.min(100);
        if next > self.percent {
            self.percent = next;
        }
        let ceil = soft_ceiling.clamp(self.percent, 99);
        if ceil > self.soft_ceiling {
            self.soft_ceiling = ceil;
        }
    }

    /// Advances `display_percent` smoothly over frame delta `dt` seconds.
    pub fn tick(&mut self, dt: f32) {
        let dt = dt.clamp(0.0, 0.25);
        let target = f32::from(self.percent);
        let ceiling = f32::from(self.soft_ceiling.max(self.percent));
        if self.display_percent < target {
            // Smooth catch-up toward the real milestone (~28 %/sec minimum, faster for wider gaps).
            let gap = target - self.display_percent;
            let rate = (gap * 4.5).max(18.0);
            self.display_percent = (self.display_percent + rate * dt).min(target);
        } else if self.display_percent < ceiling {
            // Gentle asymptotic creep while waiting on long downloads/compression, slowing near ceiling.
            let remaining = ceiling - self.display_percent;
            let creep = (remaining * 0.14).max(0.15) * dt;
            self.display_percent = (self.display_percent + creep).min(ceiling - 0.2);
        }
        self.display_percent = self.display_percent.clamp(0.0, 100.0);
    }
}

/// Render a calm, centered floating progress modal (Norse Calm Glass) with fluid percentage and
/// progress bar while a CachyOS kernel or NVIDIA bundle is being staged and installed.
pub fn show_progress_modal(
    ctx: &egui::Context,
    modal: &mut KernelProgressModal,
    reduced_motion: bool,
) {
    let dt = ctx.input(|i| i.stable_dt);
    modal.tick(if reduced_motion { dt * 0.5 } else { dt });
    if !reduced_motion {
        ctx.request_repaint_after(Duration::from_millis(33));
    } else {
        ctx.request_repaint_after(Duration::from_millis(250));
    }

    let t = theme::tokens(ctx);
    let screen = ctx.content_rect();

    // Subtle non-dismissible backdrop scrim while the operation runs.
    Area::new(Id::unique("debian-update-gui-progress-scrim"))
        .order(Order::Middle)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click());
            if ui.is_rect_visible(rect) {
                ui.painter().rect_filled(rect, CornerRadius::ZERO, t.scrim);
            }
        });

    let card_w = (screen.width() - 2.0 * space::XXL).clamp(320.0, 460.0);
    let r = t.r(radius::XXL);
    let shown_pct = (modal.display_percent.round() as u8).min(100);
    let frac = (modal.display_percent / 100.0).clamp(0.0, 1.0);

    Area::new(Id::unique("debian-update-gui-progress-modal"))
        .order(Order::Foreground)
        .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
        .show(ctx, |ui| {
            let frame_resp = Frame::new()
                .fill(t.overlay)
                .stroke(Stroke::new(t.line, t.border))
                .corner_radius(corner(r))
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
                        widgets::tile(ui, Icon::Kernel, Tone::Neutral, true, size::TILE);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            widgets::label_line(ui, format!("{shown_pct} %"), Txt::Heading, t.text);
                            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                widgets::label(ui, &modal.title, Txt::Title, t.text_strong);
                            });
                        });
                    });

                    // Calm rounded progress bar using theme tokens only.
                    let bar_h = 8.0;
                    let bar_w = ui.available_width().max(1.0);
                    let (bar_rect, _) =
                        ui.allocate_exact_size(vec2(bar_w, bar_h), Sense::hover());
                    if ui.is_rect_visible(bar_rect) {
                        let p = ui.painter();
                        let bar_r = corner(t.r(radius::PILL));
                        p.rect_filled(bar_rect, bar_r, t.well);
                        if frac > 0.0 {
                            let fill_w = (bar_rect.width() * frac).max(bar_h.min(bar_rect.width()));
                            let fill_rect =
                                egui::Rect::from_min_size(bar_rect.min, vec2(fill_w, bar_rect.height()));
                            p.rect_filled(fill_rect, bar_r, t.accent);
                        }
                    }

                    widgets::label(ui, &modal.step, Txt::Small, t.text_muted);
                    widgets::label(
                        ui,
                        crate::tr(ui, debian_update_i18n::Key::GUI_PROGRESS_WAIT_HINT),
                        Txt::Caption,
                        t.text_muted,
                    );
                });
            widgets::pearl(ui, frame_resp.response.rect, r, &t);
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT as _, Queryable as _};

    #[test]
    fn toast_queue_enforces_stacking_cap_and_prunes_expired() {
        let mut q = ToastQueue::new();
        assert!(q.is_empty());
        assert_eq!(q.max_visible, 4);

        let id1 = q.push(ToastTone::Info, "One", 0.0, 2.0);
        let id2 = q.push(ToastTone::Success, "Two", 1.0, 5.0);
        let id3 = q.push(ToastTone::Warning, "Three", 2.0, 5.0);
        let id4 = q.push(ToastTone::Info, "Four", 3.0, 5.0);
        let id5 = q.push(ToastTone::Success, "Five", 4.0, 5.0);

        assert_ne!(id1, id2);
        assert_eq!(q.visible().len(), 4);
        assert_eq!(
            q.visible().iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![id2, id3, id4, id5]
        );
        assert_eq!(q.next_expiry_secs(4.0), Some(2.0));

        // Prune at t=6.5: id2 expired at 6.0, id3 expires at 7.0.
        q.prune(6.5);
        assert_eq!(
            q.visible().iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![id3, id4, id5]
        );
        assert_eq!(q.next_expiry_secs(6.5), Some(0.5));

        // Prune after all have expired.
        q.prune(10.0);
        assert!(q.is_empty());
        assert_eq!(q.next_expiry_secs(10.0), None);
    }

    #[test]
    fn toast_disabled_mode_suppresses_display_and_repaints() {
        struct State {
            queue: ToastQueue,
            shown: bool,
        }
        let mut q = ToastQueue::new();
        q.enabled = false;
        q.push(ToastTone::Info, "Snapshot created", 0.0, 5.0);
        assert!(q.visible().is_empty());
        assert_eq!(q.next_expiry_secs(1.0), None);

        let mut h = Harness::builder().with_size([500.0, 300.0]).build_ui_state(
            |ui, state: &mut State| {
                state.shown = show_toasts(ui.ctx(), &mut state.queue, 1.0, true);
            },
            State {
                queue: q,
                shown: true,
            },
        );
        h.run();
        h.step();
        assert!(!h.state().shown);
        assert!(!h.ctx.has_requested_repaint());
    }

    #[test]
    fn toast_area_is_non_focus_stealing() {
        struct State {
            queue: ToastQueue,
            active: bool,
        }
        let mut queue = ToastQueue::new();
        queue.push(ToastTone::Success, "Snapshot created", 0.0, 5.0);

        let mut h = Harness::builder().with_size([800.0, 500.0]).build_ui_state(
            |ui, state: &mut State| {
                let _ = widgets::button(ui, "Background button", None, Kind::Normal, Size::Normal);
                state.active = show_toasts(ui.ctx(), &mut state.queue, 1.0, true);
            },
            State {
                queue,
                active: false,
            },
        );
        h.step();
        assert!(h.state().active);
        // Toasts must never expose interactive buttons or steal focus.
        let buttons: Vec<_> = h
            .root()
            .children_recursive()
            .filter(|n| n.accesskit_node().role() == egui::Role::Button)
            .collect();
        assert_eq!(buttons.len(), 1);
        assert_eq!(
            buttons[0].accesskit_node().label().as_deref(),
            Some("Background button")
        );
    }

    #[test]
    fn dialog_escape_returns_safe_cancel() {
        let dialog = DialogKind::Confirm {
            title: "Start update".to_owned(),
            body: "This will install 4 package updates.".to_owned(),
            confirm_label: "Update now".to_owned(),
            cancel_label: "Cancel".to_owned(),
        };

        let ctx = egui::Context::default();
        let mut result = DialogResult::Open;
        let mut input = egui::RawInput::default();
        input.events.push(egui::Event::Key {
            key: Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        });
        let mut out = ctx.run_ui(input, |ui| {
            result = show_dialog(ui.ctx(), "confirm-test", &dialog, true);
        });
        out.textures_delta.clear();
        assert_eq!(result, DialogResult::SafeCancel);
    }

    #[test]
    fn failure_dialog_exposes_all_four_sections_and_actions() {
        struct State {
            dialog: DialogKind,
            last_result: DialogResult,
        }

        let failure = RustGuardFailure {
            cause: "Package verification failed for linux-image.".to_owned(),
            safe_now: "Your boot menu was not changed. You can restart safely.".to_owned(),
            heal_actions: vec![
                RustGuardHealAction {
                    id: "heal-dpkg".to_owned(),
                    label: "Repair packages".to_owned(),
                    description: "Finish interrupted package setup.".to_owned(),
                },
                RustGuardHealAction {
                    id: "heal-cache".to_owned(),
                    label: "Clear download cache".to_owned(),
                    description: "Remove partial downloads and retry later.".to_owned(),
                },
            ],
            allow_ask_agent: true,
        };

        let mut h = Harness::builder().with_size([900.0, 680.0]).build_ui_state(
            |ui, state: &mut State| {
                let res = show_dialog(ui.ctx(), "failure-test", &state.dialog, true);
                if res != DialogResult::Open {
                    state.last_result = res;
                }
            },
            State {
                dialog: DialogKind::Failure(failure),
                last_result: DialogResult::Open,
            },
        );
        h.step();

        // Check cause, safe_now, individual heal action buttons, and "Ask agent" button.
        assert!(
            h.query_by_label("Package verification failed for linux-image.")
                .is_some()
        );
        assert!(
            h.query_by_label("Your boot menu was not changed. You can restart safely.")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(egui::Role::Button, "Repair packages")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(egui::Role::Button, "Clear download cache")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(egui::Role::Button, "Ask agent")
                .is_some()
        );

        // Clicking a heal action returns its id.
        h.get_by_role_and_label(egui::Role::Button, "Repair packages")
            .click();
        h.step();
        assert_eq!(
            h.state().last_result,
            DialogResult::Action("heal-dpkg".to_owned())
        );

        // Clicking "Ask agent" returns Action("ask_agent").
        h.get_by_role_and_label(egui::Role::Button, "Ask agent")
            .click();
        h.step();
        assert_eq!(
            h.state().last_result,
            DialogResult::Action("ask_agent".to_owned())
        );
    }

    #[test]
    fn kernel_progress_modal_renders_percentage_and_step_headlessly() {
        let mut modal = KernelProgressModal::new(
            "Installing CachyOS (BORE)",
            "Downloading & verifying GPG signatures...",
            42,
            42,
        );
        let mut h = Harness::builder()
            .with_size([900.0, 680.0])
            .build_ui(move |ui| {
                show_progress_modal(ui.ctx(), &mut modal, true);
            });
        h.step();
        assert!(h.query_by_label("Installing CachyOS (BORE)").is_some());
        assert!(h.query_by_label("42 %").is_some());
        assert!(
            h.query_by_label("Downloading & verifying GPG signatures...")
                .is_some()
        );

        // Smooth interpolation: advances monotonically toward milestone and creeps gently toward soft ceiling.
        let mut smooth = KernelProgressModal::new("Installing", "Downloading...", 20, 40);
        smooth.tick(0.2);
        assert!(smooth.display_percent > 20.0 && smooth.display_percent < 40.0);
        smooth.set_milestone("Installing".into(), "Repackaging...".into(), 60, 75);
        smooth.tick(0.1);
        assert!(smooth.display_percent > 21.0 && smooth.display_percent < 60.0);
    }
}
