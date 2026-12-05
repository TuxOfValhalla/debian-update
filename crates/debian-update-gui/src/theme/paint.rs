//! The pieces egui has no field for, painted from the tokens. Copied from Norse ParaCAD
//! (`01_RuneForge/crates/sf-gui/src/theme/paint.rs`, 2026-11-21) with the pack's corner scale and
//! line width:
//!
//! * [`accent_mark`]: the 3 x 18 accent bar on the leading edge of a selected row;
//! * [`underline`]: the 3-point accent line under the chosen line tab;
//! * [`focus_ring`]: one pass at the end of the frame that rings the control with the keyboard
//!   focus, only while the keyboard moves the focus ("focus-visible");
//! * [`switch`] and [`segmented`]: a check box and radio buttons to the accessibility tree.
//!
//! Every colour comes from [`Tokens`]; sizes from `size`, `stroke`, `radius` and `space`.

use eframe::egui::{
    self, Align, Color32, CornerRadius, Event, Frame, Id, Key, Layout, Margin, Painter, Rect,
    Response, Role, Sense, Stroke, StrokeKind, Ui, WidgetInfo, pos2, vec2,
};

use super::{Tokens, motion, radius, size, space, stroke};

pub fn corner(r: f32) -> CornerRadius {
    CornerRadius::same(r.round().clamp(0.0, 255.0) as u8)
}

// ------------------------------------------------------------------ the accent mark

/// Where the accent mark of a row goes: `size::MARK_W` wide on its leading edge (`left`),
/// `size::MARK_H` high (or the row's height, if it is lower), centred on the row.
pub fn mark_rect(row: Rect, left: f32) -> Rect {
    let h = size::MARK_H.min(row.height());
    Rect::from_min_size(pos2(left, row.center().y - h / 2.0), vec2(size::MARK_W, h))
}

/// The accent bar on the leading edge of a selected row.
pub fn accent_mark(painter: &Painter, row_rect: Rect, left: f32, t: &Tokens) {
    painter.rect_filled(mark_rect(row_rect, left), corner(1.5), t.accent);
}

// ------------------------------------------------------------------ the line-tab underline

/// Where the underline of a chosen tab goes: `stroke::UNDERLINE` high on the tab's bottom edge,
/// `inset` in from each side.
pub fn underline_rect(tab_rect: Rect, inset: f32) -> Rect {
    Rect::from_min_max(
        pos2(
            tab_rect.left() + inset,
            tab_rect.bottom() - stroke::UNDERLINE,
        ),
        pos2(tab_rect.right() - inset, tab_rect.bottom()),
    )
}

/// The accent line under the chosen line tab.
pub fn underline(painter: &Painter, tab_rect: Rect, inset: f32, t: &Tokens) {
    painter.rect_filled(underline_rect(tab_rect, inset), corner(1.5), t.accent);
}

// ------------------------------------------------------------------ the focus ring

fn ring_flag() -> Id {
    Id::unique("debian-update-gui-focus-ring-keyboard")
}

/// Whether the ring shows: the keyboard moved the focus since the last pointer press.
pub fn focus_visible(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp::<bool>(ring_flag()).unwrap_or(false))
}

/// Reads this frame's input: Tab and the arrow keys show the ring, a pointer press hides it.
fn note_keys(ctx: &egui::Context) {
    let mut on = focus_visible(ctx);
    ctx.input(|i| {
        for e in &i.events {
            match e {
                Event::Key {
                    key:
                        Key::Tab | Key::ArrowUp | Key::ArrowDown | Key::ArrowLeft | Key::ArrowRight,
                    pressed: true,
                    ..
                } => on = true,
                Event::PointerButton { pressed: true, .. } | Event::Touch { .. } => on = false,
                _ => {}
            }
        }
    });
    ctx.data_mut(|d| d.insert_temp(ring_flag(), on));
}

/// The keyboard focus ring: called once, at the end of the frame. It paints `stroke::FOCUS`
/// (times the pack's line) of `focus_ring` round the focused control, `stroke::FOCUS_GAP` away.
pub fn focus_ring(ctx: &egui::Context, t: &Tokens) {
    note_keys(ctx);
    if !focus_visible(ctx) {
        return;
    }
    let Some(id) = ctx.memory(|m| m.focused()) else {
        return;
    };
    let Some(widget) = ctx.read_response(id) else {
        return;
    };
    if !widget.interact_rect.is_positive() {
        return;
    }
    ctx.layer_painter(widget.layer_id).rect_stroke(
        widget.rect.expand(stroke::FOCUS_GAP),
        corner(t.r(radius::MD) + stroke::FOCUS_GAP),
        Stroke::new(stroke::FOCUS * t.line, t.focus_ring),
        StrokeKind::Outside,
    );
}

// ------------------------------------------------------------------ switch

/// The pill of a switch: across and high (guide §5: 36 x 20, knob 16).
pub const SWITCH_W: f32 = 36.0;
pub const SWITCH_H: f32 = 20.0;
pub const SWITCH_KNOB_INSET: f32 = 2.0;

/// A switch for something that applies at once, without a visible label (the row's title is
/// it): a check box named `name` to the accessibility tree, ticked when on.
pub fn switch(ui: &mut Ui, on: &mut bool, name: &str) -> Response {
    let t = super::tokens_of(ui);
    let enabled = ui.is_enabled();
    let (rect, mut r) = ui.allocate_exact_size(vec2(SWITCH_W, SWITCH_H), Sense::click());
    if r.clicked() {
        *on = !*on;
        r.mark_changed();
    }
    let now = *on;
    r.widget_info(|| WidgetInfo::selected(Role::CheckBox, enabled, now, name));
    if ui.is_rect_visible(rect) {
        let k = ui.ctx().animate_bool_with_time(r.id, now, motion::POPUP);
        let (track, edge, knob) = match (enabled, now) {
            (false, _) => (t.raised, t.border, t.text_disabled),
            (true, true) => (t.accent, t.accent, t.text_on_accent),
            (true, false) => (t.well, t.field_edge, t.text_muted),
        };
        let half = SWITCH_H / 2.0;
        let p = ui.painter();
        p.rect(
            rect,
            corner(half),
            track,
            Stroke::new(t.line, edge),
            StrokeKind::Inside,
        );
        let knob_r = half - SWITCH_KNOB_INSET;
        let x = egui::lerp((rect.left() + half)..=(rect.right() - half), k);
        p.circle_filled(pos2(x, rect.center().y), knob_r, knob);
    }
    r
}

// ------------------------------------------------------------------ segmented control

/// The room between a segmented control's track and its segments.
pub const SEGMENT_INSET: f32 = 3.0;
/// A segment's height.
pub const SEGMENT_H: f32 = 26.0;
/// The padding inside a segment.
pub const SEGMENT_PAD: f32 = 12.0;

/// A segmented control: the options in a row on a well track, the chosen one a Calm Glass accent
/// pill (`accent_soft` fill, `accent` edge and text when enabled). Each option is `(value, text
/// shown)`; `name` names the group, and each option is a radio button to the accessibility tree
/// named "`name`: `shown`". A click or the left and right arrow keys (with an option focused)
/// choose.
pub fn segmented<T: PartialEq + Copy>(
    ui: &mut Ui,
    value: &mut T,
    name: &str,
    options: &[(T, &str)],
) -> Vec<Response> {
    let t = super::tokens_of(ui);
    let enabled = ui.is_enabled();
    let before = *value;
    let mut out = Vec::with_capacity(options.len());
    let mut step: i32 = 0;
    Frame::new()
        .fill(t.well)
        .stroke(Stroke::new(t.line, t.border))
        .corner_radius(corner(t.r(radius::LG)))
        .inner_margin(Margin::same(SEGMENT_INSET as i8))
        .show(ui, |ui| {
            // the segments' text first, to know the control's width: it is laid out left to
            // right in a box of exactly that size, also inside a right-to-left row
            let galleys: Vec<_> = options
                .iter()
                .map(|(v, shown)| {
                    let chosen = before == *v;
                    let ink = match (enabled, chosen) {
                        (false, _) => t.text_disabled,
                        (true, true) => t.accent,
                        (true, false) => t.text_muted,
                    };
                    let style = if chosen {
                        egui::TextStyle::Button
                    } else {
                        egui::TextStyle::Body
                    };
                    let font = style.resolve(ui.style());
                    (
                        ui.painter().layout_no_wrap((*shown).to_owned(), font, ink),
                        ink,
                    )
                })
                .collect();
            let widths: Vec<f32> = galleys
                .iter()
                .map(|(g, _)| g.size().x + 2.0 * SEGMENT_PAD)
                .collect();
            let total =
                widths.iter().sum::<f32>() + space::XS * (options.len().saturating_sub(1)) as f32;
            ui.allocate_ui_with_layout(
                vec2(total, SEGMENT_H),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.spacing_mut().item_spacing.x = space::XS;
                    for (((v, shown), (galley, ink)), w) in
                        options.iter().zip(galleys).zip(widths.iter().copied())
                    {
                        let chosen = before == *v;
                        let (rect, mut r) =
                            ui.allocate_exact_size(vec2(w, SEGMENT_H), Sense::click());
                        if r.clicked() {
                            r.request_focus();
                            if !chosen {
                                *value = *v;
                                r.mark_changed();
                            }
                        }
                        if r.has_focus() {
                            ui.input(|i| {
                                if i.key_pressed(Key::ArrowRight) {
                                    step = 1;
                                } else if i.key_pressed(Key::ArrowLeft) {
                                    step = -1;
                                }
                            });
                        }
                        let label = format!("{name}: {shown}");
                        r.widget_info(|| {
                            WidgetInfo::selected(Role::RadioButton, enabled, chosen, &label)
                        });
                        if ui.is_rect_visible(rect) {
                            let p = ui.painter();
                            let rr = corner(t.r(radius::MD) - 1.0);
                            if chosen {
                                let (fill, edge) = if enabled {
                                    (t.accent_soft, t.accent)
                                } else {
                                    (t.raised, t.border)
                                };
                                p.rect(
                                    rect,
                                    rr,
                                    fill,
                                    Stroke::new(t.line, edge),
                                    StrokeKind::Inside,
                                );
                            } else if r.hovered() && enabled {
                                p.rect_filled(rect, rr, t.raised);
                            }
                            p.galley(rect.center() - galley.size() / 2.0, galley, ink);
                        }
                        out.push(r);
                    }
                },
            );
        });
    if step != 0 && enabled {
        let at = options.iter().position(|(v, _)| *v == before).unwrap_or(0) as i32;
        let next = (at + step).clamp(0, options.len() as i32 - 1) as usize;
        if next as i32 != at {
            *value = options[next].0;
            out[next].request_focus();
            out[next].mark_changed();
        }
    }
    out
}

// ------------------------------------------------------------------ Limine live preview colors

/// Named Norse Calm Glass color preset for the Limine boot menu customizer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimineColorPreset {
    pub label: &'static str,
    pub backdrop: &'static str,
    pub term_background: &'static str,
    pub term_foreground: &'static str,
    pub term_foreground_bright: &'static str,
    pub term_background_bright: &'static str,
    pub branding_color: &'static str,
    pub help_color: &'static str,
    pub term_background_alpha: u8,
}

/// Curated calm Limine boot menu presets (no neon or flashbang palettes).
pub const LIMINE_COLOR_PRESETS: &[LimineColorPreset] = &[
    LimineColorPreset {
        label: "Frost",
        backdrop: "080c11",
        term_background: "0d131b",
        term_foreground: "d8e1ea",
        term_foreground_bright: "ffffff",
        term_background_bright: "1793d1",
        branding_color: "8ecae6",
        help_color: "7f93a8",
        term_background_alpha: 78,
    },
    LimineColorPreset {
        label: "Slate",
        backdrop: "0e1116",
        term_background: "161b22",
        term_foreground: "d0d7de",
        term_foreground_bright: "f0f6fc",
        term_background_bright: "2563eb",
        branding_color: "93c5fd",
        help_color: "8b949e",
        term_background_alpha: 86,
    },
    LimineColorPreset {
        label: "Obsidian",
        backdrop: "05070a",
        term_background: "0a0d12",
        term_foreground: "c9d1d9",
        term_foreground_bright: "f3f6fa",
        term_background_bright: "334155",
        branding_color: "cbd5e1",
        help_color: "64748b",
        term_background_alpha: 92,
    },
];

/// Parses a 6-character RGB hex string (with or without leading `#`) into an egui `Color32`
/// with the requested alpha (`0..=255`).
pub fn parse_hex_color(hex: &str, alpha: u8) -> Color32 {
    let trimmed = hex.trim().trim_start_matches('#');
    if trimmed.len() == 6
        && let (Ok(r), Ok(g), Ok(b)) = (
            u8::from_str_radix(&trimmed[0..2], 16),
            u8::from_str_radix(&trimmed[2..4], 16),
            u8::from_str_radix(&trimmed[4..6], 16),
        )
    {
        return Color32::from_rgba_unmultiplied(r, g, b, alpha);
    }
    Color32::from_rgba_unmultiplied(15, 20, 27, alpha)
}

/// Converts an egui `Color32` into lowercase 6-char RGB hex (`rrggbb`, no `#`) for Limine.
pub fn color_to_hex(c: Color32) -> String {
    format!("{:02x}{:02x}{:02x}", c.r(), c.g(), c.b())
}

/// Returns `c` with its alpha replaced by `alpha`.
pub fn color_with_alpha(c: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), alpha)
}

/// Pure white tint (`Color32::WHITE`) for drawing un-tinted wallpaper textures.
pub fn image_tint_white() -> Color32 {
    Color32::WHITE
}

/// Fallback dark canvas backdrop for the Limine boot menu preview when no wallpaper is set.
pub fn limine_preview_canvas_bg() -> Color32 {
    Color32::from_rgb(10, 14, 20)
}

/// Soft calm breathing stroke used exclusively on the `Limine Update` repair button after a
/// `BLAKE2B NOT OK` check result.
pub fn breathing_accent_stroke(base: Color32, time_secs: f64) -> (Color32, Stroke) {
    let wave = ((time_secs * 2.6).sin() * 0.5 + 0.5) as f32;
    let halo_alpha = (36.0 + wave * 64.0).round().clamp(0.0, 255.0) as u8;
    let edge_alpha = (160.0 + wave * 95.0).round().clamp(0.0, 255.0) as u8;
    let halo = Color32::from_rgba_unmultiplied(base.r(), base.g(), base.b(), halo_alpha);
    let edge = Color32::from_rgba_unmultiplied(base.r(), base.g(), base.b(), edge_alpha);
    (halo, Stroke::new(1.5 + wave * 0.8, edge))
}

// ------------------------------------------------------------------ systemd-boot UEFI console preview

/// Monochrome UEFI firmware console palette for the authentic `systemd-boot` live preview.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UefiConsoleColors {
    /// Matte black UEFI text-console background.
    pub bg: Color32,
    /// Crisp off-white UEFI firmware text.
    pub fg: Color32,
    /// Muted silver text for footer timeout and keybinding hints.
    pub fg_muted: Color32,
    /// Inverted highlight bar background for the selected menu entry.
    pub selected_bg: Color32,
    /// Inverted dark text on top of `selected_bg`.
    pub selected_fg: Color32,
    /// Subtle console frame border.
    pub border: Color32,
}

/// Returns the authentic monochrome UEFI firmware console palette for `systemd-boot` preview.
pub fn sdboot_uefi_console_colors() -> UefiConsoleColors {
    UefiConsoleColors {
        bg: Color32::from_rgb(10, 12, 16),
        fg: Color32::from_rgb(218, 224, 232),
        fg_muted: Color32::from_rgb(132, 142, 154),
        selected_bg: Color32::from_rgb(220, 226, 234),
        selected_fg: Color32::from_rgb(10, 12, 16),
        border: Color32::from_rgb(48, 54, 64),
    }
}

// ------------------------------------------------------------------ rEFInd graphical menu preview

/// Calm Norse Glass color palette for the graphical `rEFInd` boot manager live preview.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefindPreviewColors {
    /// Outer framebuffer backdrop.
    pub bg: Color32,
    /// Subtle top header/banner strip.
    pub banner_bg: Color32,
    /// Unselected OS icon tile fill.
    pub tile_bg: Color32,
    /// Selected OS icon tile fill.
    pub tile_selected_bg: Color32,
    /// Unselected OS icon tile border.
    pub tile_border: Color32,
    /// Selected OS icon tile border (Arch-blue accent).
    pub tile_selected_border: Color32,
    /// Unselected OS emblem fill.
    pub emblem_fill: Color32,
    /// Selected OS emblem fill.
    pub emblem_selected_fill: Color32,
    /// Primary menu text.
    pub text: Color32,
    /// Muted metadata / timeout footer text.
    pub text_muted: Color32,
    /// Outer canvas border.
    pub border: Color32,
}

/// Returns the calm graphical preview palette for a `rEFInd` theme preset
/// (`"norse-calm"`, `"minimal"`, or `"default"`).
pub fn refind_preview_colors(theme_preset: &str) -> RefindPreviewColors {
    match theme_preset {
        "minimal" => RefindPreviewColors {
            bg: Color32::from_rgb(12, 14, 18),
            banner_bg: Color32::from_rgb(16, 19, 24),
            tile_bg: Color32::from_rgb(20, 24, 30),
            tile_selected_bg: Color32::from_rgb(28, 36, 48),
            tile_border: Color32::from_rgb(42, 48, 58),
            tile_selected_border: Color32::from_rgb(82, 148, 226),
            emblem_fill: Color32::from_rgb(138, 150, 166),
            emblem_selected_fill: Color32::from_rgb(230, 237, 243),
            text: Color32::from_rgb(220, 228, 238),
            text_muted: Color32::from_rgb(132, 144, 158),
            border: Color32::from_rgb(44, 52, 64),
        },
        "default" => RefindPreviewColors {
            bg: Color32::from_rgb(18, 22, 28),
            banner_bg: Color32::from_rgb(24, 30, 38),
            tile_bg: Color32::from_rgb(28, 35, 44),
            tile_selected_bg: Color32::from_rgb(36, 48, 64),
            tile_border: Color32::from_rgb(56, 68, 84),
            tile_selected_border: Color32::from_rgb(104, 164, 232),
            emblem_fill: Color32::from_rgb(154, 168, 184),
            emblem_selected_fill: Color32::from_rgb(240, 244, 248),
            text: Color32::from_rgb(230, 236, 242),
            text_muted: Color32::from_rgb(144, 158, 174),
            border: Color32::from_rgb(54, 66, 82),
        },
        // "norse-calm" and any fallback
        _ => RefindPreviewColors {
            bg: Color32::from_rgb(14, 19, 25),
            banner_bg: Color32::from_rgb(20, 26, 34),
            tile_bg: Color32::from_rgb(24, 32, 42),
            tile_selected_bg: Color32::from_rgb(26, 40, 56),
            tile_border: Color32::from_rgb(39, 50, 66),
            tile_selected_border: Color32::from_rgb(82, 148, 226),
            emblem_fill: Color32::from_rgb(139, 155, 176),
            emblem_selected_fill: Color32::from_rgb(230, 237, 243),
            text: Color32::from_rgb(230, 237, 243),
            text_muted: Color32::from_rgb(139, 155, 176),
            border: Color32::from_rgb(46, 59, 76),
        },
    }
}
