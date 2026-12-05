//! The tokens as egui's `Visuals` and `Style` (copied from Norse ParaCAD's `theme/apply.rs`,
//! with the pack's corner scale and line width, the density and reduced motion added): every
//! surface and text colour, the fills and edges of widgets per state, the selection, links,
//! radii, shadows, spacing, the control height and the text styles. What egui has no field for
//! is painted by `paint.rs` and `widgets.rs`.

use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Margin, Shadow, Stroke, TextStyle, Visuals,
};

use super::{Density, Tokens, fonts, motion, radius, size, space, text};

fn corner(r: f32) -> CornerRadius {
    CornerRadius::same(r.round().clamp(0.0, 255.0) as u8)
}

fn widget(
    t: &Tokens,
    fill: Color32,
    weak: Color32,
    edge: Color32,
    ink: Color32,
) -> egui::style::WidgetVisuals {
    egui::style::WidgetVisuals {
        bg_fill: fill,
        weak_bg_fill: weak,
        bg_stroke: Stroke::new(t.line, edge),
        corner_radius: corner(t.r(radius::MD)),
        fg_stroke: Stroke::new(t.line, ink),
        expansion: 0.0,
    }
}

/// The colours, radii and shadows of the window in a pack.
pub fn visuals(t: &Tokens) -> Visuals {
    let mut v = if t.dark() {
        Visuals::dark()
    } else {
        Visuals::light()
    };
    v.override_text_color = None;
    v.weak_text_color = Some(t.text_muted);
    v.panel_fill = t.surface;
    v.window_fill = t.overlay;
    v.window_stroke = Stroke::new(t.line, t.border);
    v.extreme_bg_color = t.well;
    v.text_edit_bg_color = Some(t.well);
    v.code_bg_color = t.well;
    v.faint_bg_color = t.hover;
    v.hyperlink_color = t.accent;
    v.warn_fg_color = t.warning;
    v.error_fg_color = t.danger;
    v.selection.bg_fill = t.selected;
    v.selection.stroke = Stroke::new(t.line, t.text_strong);
    let w = &mut v.widgets;
    w.noninteractive = widget(t, t.surface, t.pearl, t.border, t.text);
    w.inactive = widget(t, t.raised, t.raised, t.border, t.text);
    w.hovered = widget(t, t.hover, t.hover, t.border_strong, t.text_strong);
    w.active = widget(t, t.pressed, t.pressed, t.focus_ring, t.text_strong);
    w.open = widget(t, t.raised, t.hover, t.border_strong, t.text_strong);
    v.window_corner_radius = corner(t.r(radius::XXL));
    v.menu_corner_radius = corner(t.r(radius::XL));
    v.popup_shadow = Shadow {
        offset: [0, 8],
        blur: 24,
        spread: 0,
        color: t.shadow_popup,
    };
    v.window_shadow = Shadow {
        offset: [0, 14],
        blur: 36,
        spread: 0,
        color: t.shadow_window,
    };
    v.text_cursor.stroke = Stroke::new(2.0, t.accent);
    v
}

/// Spacing, control height, text styles and animation time, into a `Style`. `weights` says
/// whether the context has the medium family yet (`fonts::install` takes effect at the next
/// frame; until then the titles use the regular face, as egui panics on a family it does not
/// know).
pub fn style_into(
    _t: &Tokens,
    s: &mut egui::Style,
    density: Density,
    reduce_motion: bool,
    weights: bool,
) {
    let medium = if weights {
        FontFamily::Name(fonts::MEDIUM.into())
    } else {
        FontFamily::Proportional
    };
    let ts = &mut s.text_styles;
    ts.insert(TextStyle::Body, FontId::proportional(text::BODY));
    ts.insert(TextStyle::Button, FontId::new(text::LABEL, medium.clone()));
    ts.insert(TextStyle::Small, FontId::proportional(text::SMALL));
    ts.insert(TextStyle::Monospace, FontId::monospace(text::MONO));
    ts.insert(TextStyle::Heading, FontId::new(text::HEADING, medium));
    let k = density.factor();
    let sp = &mut s.spacing;
    sp.item_spacing = egui::vec2(space::MD * k, space::SM * k);
    sp.button_padding = egui::vec2(size::BUTTON_PAD * k, space::SM * k);
    sp.interact_size.y = size::CONTROL * k;
    sp.menu_margin = Margin::same(space::MD as i8);
    sp.window_margin = Margin::same(space::LG as i8);
    s.animation_time = if reduce_motion { 0.0 } else { motion::SHORT };
}
