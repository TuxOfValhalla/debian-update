//! Contextual middle-click HelpCard overlay (Calm Glass surface).
//!
//! Any interactive control can attach a [`HelpCardSpec`] via [`attach`]. When enabled in
//! [`HelpCardConfig`], middle-clicking (or `Shift+Right-click`, or `F1` while focused) opens a
//! floating explanation card anchored near the control. State lives per `egui::Context` so
//! parallel tests remain isolated, and nothing requests a repaint at rest.

use eframe::egui::{
    self, Align, Area, Context, Event, Frame, Id, Key, Layout, Margin, Order, PointerButton, Pos2,
    Response, Shadow, Stroke, pos2,
};

use crate::theme::paint::corner;
use crate::theme::{Tokens, radius, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// Content shown inside a floating contextual HelpCard.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HelpCardSpec {
    pub title: String,
    pub plain_summary: String,
    pub badges: Vec<String>,
    pub tech_detail: Option<String>,
    pub related_command: Option<String>,
}

/// Per-context configuration for contextual HelpCards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelpCardConfig {
    pub enabled: bool,
    pub show_tech_default: bool,
}

impl Default for HelpCardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            show_tech_default: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct ActiveHelpCard {
    spec: HelpCardSpec,
    anchor: Pos2,
    opened_frame: u64,
    generation: u64,
}

fn config_id() -> Id {
    Id::unique("norse_help_card_config")
}

fn state_id() -> Id {
    Id::unique("norse_help_card_state")
}

fn gen_id() -> Id {
    Id::unique("norse_help_card_generation")
}

fn current_config(ctx: &Context) -> HelpCardConfig {
    ctx.data(|d| d.get_temp::<HelpCardConfig>(config_id()))
        .unwrap_or_default()
}

/// Updates the per-context HelpCard configuration.
///
/// If HelpCards are disabled while one is open, the active card is dismissed.
pub fn set_config(ctx: &Context, config: HelpCardConfig) {
    ctx.data_mut(|d| {
        d.insert_temp(config_id(), config);
        if !config.enabled {
            d.remove_temp::<ActiveHelpCard>(state_id());
        }
    });
}

/// Opens a HelpCard anchored near `pos`.
pub fn open_at(ctx: &Context, pos: Pos2, spec: HelpCardSpec) {
    let opened_frame = ctx.cumulative_frame_nr();
    ctx.data_mut(|d| {
        let next_gen = d.get_temp::<u64>(gen_id()).unwrap_or(0).saturating_add(1);
        d.insert_temp(gen_id(), next_gen);
        d.insert_temp(
            state_id(),
            ActiveHelpCard {
                spec,
                anchor: pos,
                opened_frame,
                generation: next_gen,
            },
        );
    });
    ctx.request_repaint();
}

/// Closes the currently open HelpCard, if any.
pub fn dismiss(ctx: &Context) {
    let had = ctx.data_mut(|d| {
        let existed = d.get_temp::<ActiveHelpCard>(state_id()).is_some();
        if existed {
            d.remove_temp::<ActiveHelpCard>(state_id());
        }
        existed
    });
    if had {
        ctx.request_repaint();
    }
}

/// Returns `true` when a HelpCard is currently open in `ctx`.
pub fn is_open(ctx: &Context) -> bool {
    ctx.data(|d| d.get_temp::<ActiveHelpCard>(state_id()).is_some())
}

/// Returns `true` when `button` was clicked or released while the pointer is inside
/// `response.interact_rect` on the topmost interactable layer at the pointer position.
///
/// This allows HelpCard triggers to work reliably on disabled widgets (`ui.add_enabled_ui(false)`),
/// hover-only widgets (`Sense::hover()`), and controls inside a `ScrollArea` even when pressing a
/// physical scroll wheel introduces tiny pointer movement, while preventing click-through behind
/// modals, dropdown popups, or an already-open HelpCard.
fn pointer_button_triggered_on_widget(
    response: &Response,
    button: PointerButton,
    require_shift: bool,
) -> bool {
    let release_pos = response.ctx.input(|i| {
        let shift_active = i.modifiers.shift
            || i.events.iter().any(|e| {
                matches!(
                    e,
                    Event::PointerButton {
                        button: b,
                        modifiers,
                        ..
                    } if *b == button && modifiers.shift
                )
            });
        if require_shift && !shift_active {
            return None;
        }
        let triggered = i.pointer.button_clicked(button) || i.pointer.button_released(button);
        if !triggered {
            return None;
        }
        i.pointer.interact_pos().or_else(|| i.pointer.latest_pos())
    });
    let Some(pos) = release_pos else {
        return false;
    };
    if !response.interact_rect.contains(pos) {
        return false;
    }
    response
        .ctx
        .layer_id_at(pos)
        .is_none_or(|top| top == response.layer_id)
}

/// Attaches contextual HelpCard triggers and a subtle hover hint to `response`.
///
/// Never interferes with normal left-click behaviour. When `HelpCardConfig::enabled` is `true`:
/// * Adds a `"Middle-click for details"` hover hint (including on disabled controls).
/// * Opens the card on middle-click, `Shift+Right-click`, or `F1` while focused — including on
///   disabled controls so users can inspect why an action is unavailable.
pub fn attach(response: &Response, spec: &HelpCardSpec) {
    let config = current_config(&response.ctx);
    if !config.enabled {
        return;
    }

    let hover_hint = crate::i18n(&response.ctx).get(debian_update_i18n::Key::GUI_HELP_CARD_HOVER);
    let _ = response
        .clone()
        .on_hover_text(hover_hint)
        .on_disabled_hover_text(hover_hint);

    let middle_triggered = response.middle_clicked()
        || pointer_button_triggered_on_widget(response, PointerButton::Middle, false);
    let shift_secondary = (response.secondary_clicked()
        && response.ctx.input(|i| i.modifiers.shift))
        || pointer_button_triggered_on_widget(response, PointerButton::Secondary, true);
    let focused_f1 = response.has_focus() && response.ctx.input(|i| i.key_pressed(Key::F1));

    if middle_triggered || shift_secondary || focused_f1 {
        let anchor = response
            .ctx
            .pointer_interact_pos()
            .or_else(|| response.ctx.input(|i| i.pointer.latest_pos()))
            .unwrap_or_else(|| response.rect.center());
        open_at(&response.ctx, anchor, spec.clone());
    }
}

/// Renders the active HelpCard overlay if one is open.
///
/// Returns `false` immediately without requesting a repaint when no card is active.
pub fn show_active(ctx: &Context, t: &Tokens, reduce_motion: bool) -> bool {
    let Some(active) = ctx.data(|d| d.get_temp::<ActiveHelpCard>(state_id())) else {
        return false;
    };
    let config = current_config(ctx);
    if !config.enabled {
        dismiss(ctx);
        return false;
    }

    if ctx.input(|i| i.key_pressed(Key::Escape)) {
        dismiss(ctx);
        return false;
    }

    let screen = ctx.content_rect();
    let margin = space::MD;
    let max_w = (screen.width() - 2.0 * space::XL).clamp(240.0, 380.0);
    let min_x = screen.left() + margin;
    let max_x = (screen.right() - max_w - margin).max(min_x);
    let min_y = screen.top() + margin;
    let est_h = 220.0_f32.min((screen.height() - 2.0 * margin).max(0.0));
    let max_y = (screen.bottom() - est_h - margin).max(min_y);
    let pos = pos2(
        (active.anchor.x + space::MD).clamp(min_x, max_x),
        (active.anchor.y + space::MD).clamp(min_y, max_y),
    );

    let mut close_clicked = false;
    let area_resp = Area::new(Id::unique("norse_help_card_overlay"))
        .order(Order::Foreground)
        .fixed_pos(pos)
        .constrain_to(screen.shrink(margin))
        .show(ctx, |ui| {
            let r = t.r(radius::XL);
            let mut frame = Frame::new()
                .fill(t.overlay)
                .stroke(Stroke::new(t.line, t.border))
                .corner_radius(corner(r))
                .inner_margin(Margin::same(space::XL as i8));
            if !reduce_motion {
                frame = frame.shadow(Shadow {
                    offset: [0, 8],
                    blur: 24,
                    spread: 0,
                    color: t.shadow_popup,
                });
            }
            let inner_w = max_w - 2.0 * space::XL;
            let inner = frame.show(ui, |ui| {
                ui.set_width(inner_w);
                ui.set_max_width(inner_w);
                ui.spacing_mut().item_spacing.y = space::MD;

                // Header: title + accessible Close button.
                let close_lbl = crate::tr(ui, debian_update_i18n::Key::GUI_COMMON_CLOSE);
                ui.horizontal(|ui| {
                    ui.set_width(inner_w);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::button(ui, close_lbl, None, Kind::Ghost, Size::Small).clicked()
                        {
                            close_clicked = true;
                        }
                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            widgets::label(ui, &active.spec.title, Txt::Title, t.text);
                        });
                    });
                });

                // Plain-language summary.
                widgets::label(ui, &active.spec.plain_summary, Txt::Body, t.text_muted);

                // Badges row.
                if !active.spec.badges.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(space::SM, space::SM);
                        for (idx, badge) in active.spec.badges.iter().enumerate() {
                            let tone = if idx == 0 {
                                Tone::Accent
                            } else {
                                Tone::Neutral
                            };
                            widgets::badge(ui, badge, tone, None);
                        }
                    });
                }

                // Optional collapsible technical details & command.
                if active.spec.tech_detail.is_some() || active.spec.related_command.is_some() {
                    let tech_lbl =
                        crate::tr(ui, debian_update_i18n::Key::GUI_HELP_CARD_TECH_DETAILS);
                    egui::CollapsingHeader::new(widgets::rich(ui, tech_lbl, Txt::Label, t.text))
                    .id_salt(("norse_help_card_tech", active.generation))
                    .default_open(config.show_tech_default)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = space::SM;
                        if let Some(detail) = &active.spec.tech_detail {
                            widgets::label(ui, detail, Txt::Small, t.text_muted);
                        }
                        if let Some(cmd) = &active.spec.related_command {
                            Frame::new()
                                .fill(t.well)
                                .stroke(Stroke::new(t.line, t.border))
                                .corner_radius(corner(t.r(radius::MD)))
                                .inner_margin(Margin::symmetric(10, 6))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    widgets::label(ui, cmd, Txt::Mono, t.text);
                                });
                        }
                    });
                }
            });
            widgets::pearl(ui, inner.response.rect, r, t);
        });

    if close_clicked {
        dismiss(ctx);
        return false;
    }

    // Dismiss on click outside the card bounds, guarding against the same opening click frame.
    let same_frame = ctx.cumulative_frame_nr() <= active.opened_frame;
    if !same_frame {
        let clicked_outside = ctx.input(|i| {
            i.pointer.any_pressed()
                && i.pointer
                    .interact_pos()
                    .is_some_and(|p| !area_resp.response.rect.contains(p))
        });
        if clicked_outside {
            dismiss(ctx);
            return false;
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme;
    use eframe::egui::{Event, Modifiers, PointerButton, Role};
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable as _;

    fn sample_spec() -> HelpCardSpec {
        HelpCardSpec {
            title: "Tray left-click".to_owned(),
            plain_summary: "Choose whether left-clicking the tray icon opens the window or CLI."
                .to_owned(),
            badges: vec!["Desktop".to_owned(), "Safe".to_owned()],
            tech_detail: Some("Stored in config.json as tray_launch_mode.".to_owned()),
            related_command: Some("debian-update --gui".to_owned()),
        }
    }

    #[test]
    fn open_and_close_via_close_button_and_escape() {
        let mut h = Harness::builder().with_size([800.0, 600.0]).build_ui(|ui| {
            let ctx = ui.ctx().clone();
            let t = theme::tokens(&ctx);
            ui.label("Base content");
            let _ = show_active(&ctx, &t, true);
        });

        h.run();
        assert!(!is_open(&h.ctx));

        // Open programmatically and verify it renders and closes via Close button.
        open_at(&h.ctx, pos2(120.0, 120.0), sample_spec());
        h.run();
        assert!(is_open(&h.ctx));
        assert!(h.query_by_label("Tray left-click").is_some());
        h.get_by_role_and_label(Role::Button, "Close").click();
        h.run();
        assert!(!is_open(&h.ctx));

        // Open again and verify Escape dismisses it.
        open_at(&h.ctx, pos2(120.0, 120.0), sample_spec());
        h.run();
        assert!(is_open(&h.ctx));
        h.key_press(Key::Escape);
        h.run();
        assert!(!is_open(&h.ctx));
    }

    #[test]
    fn middle_click_trigger_respects_enabled_config() {
        let spec = sample_spec();
        let mut h = Harness::builder().with_size([800.0, 600.0]).build_ui_state(
            move |ui, cfg: &mut HelpCardConfig| {
                let ctx = ui.ctx().clone();
                set_config(&ctx, *cfg);
                let t = theme::tokens(&ctx);
                let resp = ui.button("Target control");
                attach(&resp, &spec);
                let _ = show_active(&ctx, &t, true);
            },
            HelpCardConfig {
                enabled: false,
                show_tech_default: false,
            },
        );

        h.run();
        let center = h
            .get_by_role_and_label(Role::Button, "Target control")
            .rect()
            .center();

        // Disabled: middle-click does not open card.
        h.input_mut().events.push(Event::PointerMoved(center));
        h.input_mut().events.push(Event::PointerButton {
            pos: center,
            button: PointerButton::Middle,
            pressed: true,
            modifiers: Modifiers::NONE,
        });
        h.input_mut().events.push(Event::PointerButton {
            pos: center,
            button: PointerButton::Middle,
            pressed: false,
            modifiers: Modifiers::NONE,
        });
        h.run();
        assert!(!is_open(&h.ctx));

        // Enabled: middle-click opens card and stays open on the opening frame.
        h.state_mut().enabled = true;
        h.run();
        h.input_mut().events.push(Event::PointerMoved(center));
        h.input_mut().events.push(Event::PointerButton {
            pos: center,
            button: PointerButton::Middle,
            pressed: true,
            modifiers: Modifiers::NONE,
        });
        h.input_mut().events.push(Event::PointerButton {
            pos: center,
            button: PointerButton::Middle,
            pressed: false,
            modifiers: Modifiers::NONE,
        });
        h.run();
        assert!(is_open(&h.ctx));
        assert!(h.query_by_label("Tray left-click").is_some());
    }

    #[test]
    fn show_tech_default_controls_initial_collapsing_state() {
        let mut h = Harness::builder().with_size([800.0, 600.0]).build_ui_state(
            |ui, cfg: &mut HelpCardConfig| {
                let ctx = ui.ctx().clone();
                set_config(&ctx, *cfg);
                let t = theme::tokens(&ctx);
                ui.label("Base");
                let _ = show_active(&ctx, &t, true);
            },
            HelpCardConfig {
                enabled: true,
                show_tech_default: false,
            },
        );

        open_at(&h.ctx, pos2(100.0, 100.0), sample_spec());
        h.run();
        assert!(h.query_by_label("debian-update --gui").is_none());

        dismiss(&h.ctx);
        h.run();
        h.state_mut().show_tech_default = true;
        open_at(&h.ctx, pos2(100.0, 100.0), sample_spec());
        h.run();
        assert!(h.query_by_label("debian-update --gui").is_some());
    }

    #[test]
    fn zero_idle_repaint_requests_at_rest() {
        let mut h = Harness::builder().with_size([800.0, 600.0]).build_ui(|ui| {
            let ctx = ui.ctx().clone();
            let t = theme::tokens(&ctx);
            ui.label("Idle");
            assert!(!show_active(&ctx, &t, true));
        });

        h.run();
        h.step();
        assert!(
            !h.ctx.has_requested_repaint(),
            "help_card must not request repaints at rest"
        );
    }

    fn simulate_two_frame_pointer_click(
        h: &mut Harness<'_>,
        press_pos: Pos2,
        release_pos: Pos2,
        button: PointerButton,
        modifiers: Modifiers,
    ) {
        h.input_mut().events.push(Event::PointerMoved(press_pos));
        h.input_mut().events.push(Event::PointerButton {
            pos: press_pos,
            button,
            pressed: true,
            modifiers,
        });
        h.step();

        h.input_mut().events.push(Event::PointerMoved(release_pos));
        h.input_mut().events.push(Event::PointerButton {
            pos: release_pos,
            button,
            pressed: false,
            modifiers,
        });
        h.run();
    }

    #[test]
    fn middle_click_two_frame_on_widgets_button_opens_stays_open_and_dismisses() {
        let spec = sample_spec();
        let mut h = Harness::builder().with_size([800.0, 600.0]).build_ui(move |ui| {
            let ctx = ui.ctx().clone();
            let t = theme::tokens(&ctx);
            egui::ScrollArea::vertical().show(ui, |ui| {
                let resp = widgets::button(ui, "Apply changes", None, Kind::Normal, Size::Normal);
                attach(&resp, &spec);
            });
            let _ = show_active(&ctx, &t, true);
        });

        h.run();
        assert!(!is_open(&h.ctx));

        let rect = h
            .get_by_role_and_label(Role::Button, "Apply changes")
            .rect();
        let press_pos = pos2(rect.center().x - 4.0, rect.center().y);
        let release_pos = pos2(rect.center().x + 4.0, rect.center().y);

        // Realistic two-frame middle-click with slight wheel jiggle inside the button rect.
        simulate_two_frame_pointer_click(
            &mut h,
            press_pos,
            release_pos,
            PointerButton::Middle,
            Modifiers::NONE,
        );
        assert!(is_open(&h.ctx), "HelpCard should open after middle-click release");
        assert!(h.query_by_label("Tray left-click").is_some());

        // Must remain open on subsequent idle frames.
        h.step();
        h.step();
        assert!(is_open(&h.ctx), "HelpCard must stay open on subsequent frames");
        assert!(h.query_by_label("Tray left-click").is_some());

        // Clicking outside the card bounds dismisses it.
        let outside = pos2(750.0, 550.0);
        h.input_mut().events.push(Event::PointerMoved(outside));
        h.input_mut().events.push(Event::PointerButton {
            pos: outside,
            button: PointerButton::Primary,
            pressed: true,
            modifiers: Modifiers::NONE,
        });
        h.step();
        h.input_mut().events.push(Event::PointerButton {
            pos: outside,
            button: PointerButton::Primary,
            pressed: false,
            modifiers: Modifiers::NONE,
        });
        h.step();
        assert!(!is_open(&h.ctx), "Outside click must dismiss HelpCard");

        // Re-open and verify Escape dismisses it cleanly.
        simulate_two_frame_pointer_click(
            &mut h,
            rect.center(),
            rect.center(),
            PointerButton::Middle,
            Modifiers::NONE,
        );
        assert!(is_open(&h.ctx));
        h.key_press(Key::Escape);
        h.step();
        assert!(!is_open(&h.ctx), "Escape must dismiss HelpCard");
    }

    #[test]
    fn middle_click_on_disabled_widgets_button_opens_help_card() {
        let spec = sample_spec();
        let mut h = Harness::builder().with_size([800.0, 600.0]).build_ui(move |ui| {
            let ctx = ui.ctx().clone();
            let t = theme::tokens(&ctx);
            ui.add_enabled_ui(false, |ui| {
                let resp = widgets::button(ui, "Unavailable action", None, Kind::Normal, Size::Normal);
                attach(&resp, &spec);
            });
            let _ = show_active(&ctx, &t, true);
        });

        h.run();
        assert!(!is_open(&h.ctx));

        let center = h
            .get_by_role_and_label(Role::Button, "Unavailable action")
            .rect()
            .center();
        simulate_two_frame_pointer_click(
            &mut h,
            center,
            center,
            PointerButton::Middle,
            Modifiers::NONE,
        );
        assert!(
            is_open(&h.ctx),
            "Middle-clicking a disabled button must still open its HelpCard"
        );
        assert!(h.query_by_label("Tray left-click").is_some());

        // Stays open on the next frame.
        h.step();
        assert!(is_open(&h.ctx));

        // Dismisses on Escape.
        h.key_press(Key::Escape);
        h.step();
        assert!(!is_open(&h.ctx));
    }

    #[test]
    fn middle_click_on_second_control_replaces_open_help_card() {
        let spec_a = HelpCardSpec {
            title: "First card".to_owned(),
            plain_summary: "First control explanation.".to_owned(),
            ..HelpCardSpec::default()
        };
        let spec_b = HelpCardSpec {
            title: "Second card".to_owned(),
            plain_summary: "Second control explanation.".to_owned(),
            ..HelpCardSpec::default()
        };
        let mut h = Harness::builder().with_size([800.0, 600.0]).build_ui(move |ui| {
            let ctx = ui.ctx().clone();
            let t = theme::tokens(&ctx);
            ui.horizontal(|ui| {
                let a = widgets::button(ui, "Control A", None, Kind::Normal, Size::Normal);
                attach(&a, &spec_a);
                ui.add_space(400.0);
                let b = widgets::button(ui, "Control B", None, Kind::Normal, Size::Normal);
                attach(&b, &spec_b);
            });
            let _ = show_active(&ctx, &t, true);
        });

        h.run();
        let center_a = h
            .get_by_role_and_label(Role::Button, "Control A")
            .rect()
            .center();
        let center_b = h
            .get_by_role_and_label(Role::Button, "Control B")
            .rect()
            .center();

        simulate_two_frame_pointer_click(
            &mut h,
            center_a,
            center_a,
            PointerButton::Middle,
            Modifiers::NONE,
        );
        assert!(h.query_by_label("First card").is_some());

        simulate_two_frame_pointer_click(
            &mut h,
            center_b,
            center_b,
            PointerButton::Middle,
            Modifiers::NONE,
        );
        h.step();
        assert!(is_open(&h.ctx));
        assert!(h.query_by_label("Second card").is_some());
        assert!(h.query_by_label("First card").is_none());
    }

    #[test]
    fn shift_right_click_and_f1_triggers_work() {
        let spec_disabled = HelpCardSpec {
            title: "Disabled help".to_owned(),
            plain_summary: "Explains disabled button.".to_owned(),
            ..HelpCardSpec::default()
        };
        let spec_focused = HelpCardSpec {
            title: "Focused help".to_owned(),
            plain_summary: "Explains focused button.".to_owned(),
            ..HelpCardSpec::default()
        };
        let mut h = Harness::builder().with_size([800.0, 600.0]).build_ui(move |ui| {
            let ctx = ui.ctx().clone();
            let t = theme::tokens(&ctx);
            ui.add_enabled_ui(false, |ui| {
                let r = widgets::button(ui, "Disabled btn", None, Kind::Normal, Size::Normal);
                attach(&r, &spec_disabled);
            });
            let r = widgets::button(ui, "Focusable btn", None, Kind::Normal, Size::Normal);
            attach(&r, &spec_focused);
            let _ = show_active(&ctx, &t, true);
        });

        h.run();
        let disabled_center = h
            .get_by_role_and_label(Role::Button, "Disabled btn")
            .rect()
            .center();
        simulate_two_frame_pointer_click(
            &mut h,
            disabled_center,
            disabled_center,
            PointerButton::Secondary,
            Modifiers::SHIFT,
        );
        assert!(is_open(&h.ctx));
        assert!(h.query_by_label("Disabled help").is_some());

        h.key_press(Key::Escape);
        h.step();
        assert!(!is_open(&h.ctx));

        // Focus enabled button and press F1.
        h.get_by_role_and_label(Role::Button, "Focusable btn").focus();
        h.run();
        h.key_press(Key::F1);
        h.run();
        assert!(is_open(&h.ctx));
        assert!(h.query_by_label("Focused help").is_some());
    }
}
