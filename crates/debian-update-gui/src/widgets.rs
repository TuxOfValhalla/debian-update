//! The mockups' components (`docs/research/gui/mockups/shared/norse.css`) as egui widgets: text
//! styles, cards, lists and rows, tiles, badges, notices, checks, section captions, buttons, the
//! menu entries and line tabs. Every colour comes from the theme's tokens and every size from
//! its scales.

use eframe::egui::{
    self, Align, Color32, FontFamily, FontId, Frame, Id, Layout, Margin, Rect, Response, RichText,
    Role, Sense, Stroke, StrokeKind, TextStyle, Ui, WidgetInfo, pos2, vec2,
};

use crate::icons::{self, Icon};
use crate::theme::paint::{self, corner};
use crate::theme::{self, Tokens, radius, size, space, text};

// ------------------------------------------------------------------ text

/// The type scale's roles (guide §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Txt {
    Display,
    Heading,
    Title,
    /// 13, medium: list titles, check titles.
    Label,
    Body,
    /// 14: the Overview card's second line.
    Lead,
    Small,
    /// 11, medium: section captions, badges.
    Caption,
    Mono,
}

/// The medium family when the context has it (else the regular one).
fn medium(ui: &Ui) -> FontFamily {
    TextStyle::Button.resolve(ui.style()).family
}

pub fn font(ui: &Ui, kind: Txt) -> FontId {
    let m = || medium(ui);
    match kind {
        Txt::Display => FontId::new(text::DISPLAY, m()),
        Txt::Heading => FontId::new(text::HEADING, m()),
        Txt::Title => FontId::new(text::TITLE, m()),
        Txt::Label => FontId::new(text::LABEL, m()),
        Txt::Body => FontId::proportional(text::BODY),
        Txt::Lead => FontId::proportional(text::LEAD),
        Txt::Small => FontId::proportional(text::SMALL),
        Txt::Caption => FontId::new(text::CAPTION, m()),
        Txt::Mono => FontId::monospace(text::MONO),
    }
}

pub fn rich(ui: &Ui, s: impl Into<String>, kind: Txt, colour: Color32) -> RichText {
    RichText::new(s.into()).font(font(ui, kind)).color(colour)
}

/// A label in a role and colour that wraps at the available width.
pub fn label(ui: &mut Ui, s: impl Into<String>, kind: Txt, colour: Color32) -> Response {
    let r = rich(ui, s, kind, colour);
    ui.add(egui::Label::new(r).wrap())
}

/// A label that never wraps.
pub fn label_line(ui: &mut Ui, s: impl Into<String>, kind: Txt, colour: Color32) -> Response {
    let r = rich(ui, s, kind, colour);
    ui.add(egui::Label::new(r).extend())
}

/// The mockups' `.muted` second line under a title.
pub fn title_sub(ui: &mut Ui, title: &str, sub: Option<&str>, t: &Tokens) {
    // one line: a plain label, so a centred row can centre it (egui cannot centre a child `Ui`
    // whose size it does not know yet)
    if sub.is_none() {
        label(ui, title, Txt::Label, t.text);
        return;
    }
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = space::XS;
        label(ui, title, Txt::Label, t.text);
        if let Some(s) = sub {
            label(ui, s, Txt::Small, t.text_muted);
        }
    });
}

// ------------------------------------------------------------------ surfaces

/// The 1-point light line on top of a raised surface (`inset 0 1px 0 var(--pearl)`).
pub fn pearl(ui: &Ui, rect: Rect, r: f32, t: &Tokens) {
    let inset = r.min(rect.width() / 2.0);
    ui.painter().hline(
        (rect.left() + inset)..=(rect.right() - inset),
        rect.top() + t.line + 0.5,
        Stroke::new(theme::stroke::HAIRLINE, t.pearl),
    );
}

/// A raised card (`.card`): raised fill, border, pearl, `padding`, radius `r` (before the pack's
/// scale).
pub fn card<R>(
    ui: &mut Ui,
    padding: Margin,
    r: f32,
    add: impl FnOnce(&mut Ui) -> R,
) -> egui::InnerResponse<R> {
    card_sized(ui, padding, r, 0.0, add)
}

/// A raised card with an optional outer `min_h` (e.g. from [`equal_row`]). Subtracts the frame's
/// exact vertical margin so equal-height rows converge cleanly without growing across repaints.
pub fn card_sized<R>(
    ui: &mut Ui,
    padding: Margin,
    r: f32,
    min_h: f32,
    add: impl FnOnce(&mut Ui) -> R,
) -> egui::InnerResponse<R> {
    let t = theme::tokens_of(ui);
    let frame = Frame::new()
        .fill(t.raised)
        .stroke(Stroke::new(t.line, t.border))
        .corner_radius(corner(t.r(r)))
        .inner_margin(padding);
    let m = frame.total_margin();
    let resp = frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        if min_h > 0.0 {
            ui.set_min_height((min_h - m.top - m.bottom).max(0.0));
        }
        add(ui)
    });
    pearl(ui, resp.response.rect, t.r(r), &t);
    resp
}

/// The mockups' standard card padding.
pub fn pad() -> Margin {
    Margin::same(space::XL as i8)
}

/// A card that is a link (`a.card`): the whole card is pressed; it lights up under the pointer.
/// A link named `name` to the accessibility tree. `min_h` makes the cards of one row equal.
pub fn link_card(
    ui: &mut Ui,
    id: Id,
    name: &str,
    min_h: f32,
    add: impl FnOnce(&mut Ui),
) -> Response {
    let t = theme::tokens_of(ui);
    let frame = Frame::new()
        .fill(t.raised)
        .stroke(Stroke::new(t.line, t.border))
        .corner_radius(corner(t.r(radius::LG)))
        .inner_margin(pad());
    let m = frame.total_margin();
    let mut prepared = frame.begin(ui);
    {
        let cu = &mut prepared.content_ui;
        cu.set_width(cu.available_width());
        cu.set_min_height((min_h - m.top - m.bottom).max(0.0));
        add(cu);
    }
    let rect = prepared.allocate_space(ui).rect;
    let r = ui.interact(rect, id, Sense::click());
    if r.hovered() {
        prepared.frame.fill = t.hover;
    }
    prepared.paint(ui);
    pearl(ui, rect, t.r(radius::LG), &t);
    r.widget_info(|| WidgetInfo::labeled(Role::Link, true, name));
    r
}

/// Cards in a row of `n` equal columns with the mockups' 12-point gap, all as high as the highest.
/// The height is measured, kept for the next pass, and the pass is redone once when it changed
/// (`request_discard`), so no extra frame is ever painted for it.
pub fn equal_row(ui: &mut Ui, id: Id, n: usize, mut cell: impl FnMut(&mut Ui, usize, f32)) {
    let key = id.with("height");
    let h = ui.ctx().data(|d| d.get_temp::<f32>(key)).unwrap_or(0.0);
    let gap = space::LG;
    let w = ((ui.available_width() - gap * (n as f32 - 1.0)) / n as f32).max(1.0);
    let mut tallest = 0.0f32;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        for i in 0..n {
            let r = ui
                .allocate_ui_with_layout(vec2(w, 0.0), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(w);
                    cell(ui, i, h);
                })
                .response;
            tallest = tallest.max(r.rect.height());
        }
    });
    if (tallest - h).abs() > 0.5 {
        ui.ctx().data_mut(|d| d.insert_temp(key, tallest));
        ui.ctx().request_discard("equal card heights");
    }
}

/// A list (`.list`): raised, border, pearl, no padding; the rows draw their own separators.
pub fn list<R>(ui: &mut Ui, flat: bool, add: impl FnOnce(&mut Ui) -> R) -> R {
    let t = theme::tokens_of(ui);
    let resp = Frame::new()
        .fill(if flat { t.surface } else { t.raised })
        .stroke(Stroke::new(t.line, t.border))
        .corner_radius(corner(t.r(radius::LG)))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            add(ui)
        });
    if !flat {
        pearl(ui, resp.response.rect, t.r(radius::LG), &t);
    }
    resp.inner
}

/// One row of a list (`.li`): at least `size::ROW` high (`ROW_DENSE` when `dense`), 14 points in
/// from the sides, a separator above all rows but the first; `lead` on the left, `trail` on the
/// right, `body` in between.
pub fn row(
    ui: &mut Ui,
    first: bool,
    dense: bool,
    lead: impl FnOnce(&mut Ui),
    body: impl FnOnce(&mut Ui),
    trail: impl FnOnce(&mut Ui),
) {
    let t = theme::tokens_of(ui);
    let k = theme::density(ui.ctx());
    if !first {
        let r = ui.available_rect_before_wrap();
        ui.painter().hline(
            r.x_range(),
            r.top() + t.line / 2.0,
            Stroke::new(t.line, t.border),
        );
        ui.add_space(t.line);
    }
    let min_h = if dense { size::ROW_DENSE } else { size::ROW } * k;
    let pad_y = if dense { 6.0 } else { space::MD } * k;
    Frame::new()
        .inner_margin(Margin::symmetric(14, pad_y.round() as i8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.set_min_height(min_h - 2.0 * pad_y);
                ui.spacing_mut().item_spacing.x = space::LG;
                lead(ui);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    trail(ui);
                    ui.with_layout(Layout::left_to_right(Align::Center), body);
                });
            });
        });
}

// ------------------------------------------------------------------ tiles, badges, notices

/// The kind of a tile, badge, notice or check: which colours it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    On,
    Ok,
    Warn,
    Bad,
    Info,
    Accent,
}

impl Tone {
    /// (fill, ink) for a tile or a badge.
    pub fn colours(self, t: &Tokens) -> (Color32, Color32) {
        match self {
            Tone::Neutral => (t.well, t.text_muted),
            Tone::On => (t.accent, t.text_on_accent),
            Tone::Ok => (t.success_soft, t.success),
            Tone::Warn => (t.warning_soft, t.warning),
            Tone::Bad => (t.danger_soft, t.danger),
            Tone::Info => (t.info_soft, t.info),
            Tone::Accent => (t.accent_soft, t.accent),
        }
    }

    /// The colour of an icon or a mark in this tone.
    pub fn ink(self, t: &Tokens) -> Color32 {
        match self {
            Tone::Neutral => t.text_muted,
            Tone::On | Tone::Accent => t.accent,
            Tone::Ok => t.success,
            Tone::Warn => t.warning,
            Tone::Bad => t.danger,
            Tone::Info => t.info,
        }
    }
}

/// A clean bare icon slot (Norse Calm Glass — no colored background circle/highlight behind icons,
/// matching the sidebar iconography).
pub fn tile(ui: &mut Ui, icon: Icon, tone: Tone, _square: bool, side: f32) {
    let t = theme::tokens_of(ui);
    let (rect, _) = ui.allocate_exact_size(vec2(side, side), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let ink = match tone {
        Tone::Neutral | Tone::Ok | Tone::Info => t.text_muted,
        Tone::On | Tone::Accent => t.accent,
        Tone::Warn => t.warning,
        Tone::Bad => t.danger,
    };
    let icon_size = if side > size::TILE {
        size::ICON_LG
    } else {
        size::ICON
    };
    icons::paint(ui, icon, rect, icon_size, ink);
}

/// A badge (`.badge`): 20 high, caption text, the tone's soft fill and ink, an optional icon.
pub fn badge(ui: &mut Ui, s: &str, tone: Tone, icon: Option<Icon>) -> Response {
    let t = theme::tokens_of(ui);
    let (fill, ink) = tone.colours(&t);
    let galley = ui
        .painter()
        .layout_no_wrap(s.to_owned(), font(ui, Txt::Caption), ink);
    let icon_w = if icon.is_some() {
        12.0 + space::SM
    } else {
        0.0
    };
    let w = galley.size().x + icon_w + 2.0 * size::BADGE_PAD;
    let (rect, r) = ui.allocate_exact_size(vec2(w, size::BADGE_H), Sense::hover());
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        p.rect_filled(rect, corner(t.r(radius::SM)), fill);
        let mut x = rect.left() + size::BADGE_PAD;
        if let Some(i) = icon {
            let ir = Rect::from_min_size(pos2(x, rect.center().y - 6.0), vec2(12.0, 12.0));
            icons::paint(ui, i, ir, 12.0, ink);
            x += icon_w;
        }
        p.galley(
            pos2(x, rect.center().y - galley.size().y / 2.0),
            galley,
            ink,
        );
    }
    r.widget_info(|| WidgetInfo::labeled(Role::Label, true, s));
    r
}

/// A notice strip (`.notice`): Norse Calm Glass — always a neutral surface card with hairline
/// border, bare icon, and a subtle left status stripe for warnings/errors (never a full-tinted
/// traffic-light banner).
pub fn notice(ui: &mut Ui, tone: Tone, icon: Icon, add: impl FnOnce(&mut Ui)) {
    let t = theme::tokens_of(ui);
    let stripe_color = match tone {
        Tone::Warn => Some(t.warning),
        Tone::Bad => Some(t.danger),
        _ => None,
    };
    let ink = match tone {
        Tone::Neutral | Tone::Ok | Tone::Info => t.text_muted,
        Tone::On | Tone::Accent => t.accent,
        Tone::Warn => t.warning,
        Tone::Bad => t.danger,
    };
    let resp = Frame::new()
        .fill(t.surface)
        .stroke(Stroke::new(t.line, t.border))
        .corner_radius(corner(t.r(radius::LG)))
        .inner_margin(Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                icons::show(ui, icon, size::ICON, ink);
                ui.vertical(add);
            });
        });
    if let Some(stripe) = stripe_color {
        let r = resp.response.rect;
        let bar = Rect::from_min_max(
            pos2(r.left() + 1.0, r.top() + 8.0),
            pos2(r.left() + 3.5, (r.bottom() - 8.0).max(r.top() + 12.0)),
        );
        ui.painter().rect_filled(bar, corner(1.5), stripe);
    }
}

/// One check of the "Safe to start" list (`.check`): bare icon (neutral for healthy/info states),
/// a title, and a muted second line.
pub fn check(ui: &mut Ui, icon: Icon, tone: Tone, title: &str, sub: Option<&str>) {
    let t = theme::tokens_of(ui);
    let ink = match tone {
        Tone::Neutral | Tone::Ok | Tone::Info => t.text_muted,
        Tone::On | Tone::Accent => t.accent,
        Tone::Warn => t.warning,
        Tone::Bad => t.danger,
    };
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = space::MD;
        icons::show(ui, icon, size::ICON_MD, ink);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            label(ui, title, Txt::Body, t.text);
            if let Some(s) = sub {
                label(ui, s, Txt::Small, t.text_muted);
            }
        });
    });
}

/// A section caption (`.section-cap`): caption text in capitals, and a hairline to the right.
pub fn section_cap(ui: &mut Ui, s: &str, first: bool) {
    let t = theme::tokens_of(ui);
    // 22 above and 8 below (`.section-cap`), with the parent's item spacing counted in
    let gap = ui.spacing().item_spacing.y;
    ui.add_space(if first { 0.0 } else { (22.0 - gap).max(0.0) });
    ui.horizontal(|ui| {
        label_line(ui, s.to_uppercase(), Txt::Caption, t.text_muted);
        let r = ui.available_rect_before_wrap();
        ui.painter()
            .hline(r.x_range(), r.center().y, Stroke::new(t.line, t.border));
    });
    ui.add_space((space::MD - gap).max(0.0));
}

// ------------------------------------------------------------------ buttons

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The one primary button: the accent.
    Primary,
    /// Raised, with the pearl edge.
    Normal,
    /// No fill until the pointer is on it.
    Ghost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Size {
    Small,
    Normal,
    Large,
}

/// Resolves `(fill, stroke, ink)` for a button given its kind and interactive state.
///
/// Disabled `Kind::Primary` buttons drop the accent fill and paint on a calm muted `raised`
/// surface with a `border` stroke and `text_muted` foreground so dark-on-dark accent dimming
/// never occurs across any theme pack.
pub(crate) fn button_colors(
    t: &Tokens,
    kind: Kind,
    enabled: bool,
    hovered: bool,
    pressed: bool,
) -> (Color32, Stroke, Color32) {
    if !enabled {
        return match kind {
            Kind::Primary | Kind::Normal => {
                (t.raised, Stroke::new(t.line, t.border), t.text_muted)
            }
            Kind::Ghost => (t.none, Stroke::NONE, t.text_muted),
        };
    }
    match kind {
        Kind::Primary => (
            if pressed {
                theme::mix(t.accent, 0.85, t.text_strong)
            } else if hovered {
                theme::mix(t.accent, 0.92, t.text_strong)
            } else {
                t.accent
            },
            Stroke::NONE,
            t.text_on_accent,
        ),
        Kind::Normal => (
            if pressed {
                t.pressed
            } else if hovered {
                t.hover
            } else {
                t.raised
            },
            Stroke::new(t.line, t.border),
            t.text,
        ),
        Kind::Ghost => (
            if pressed {
                t.pressed
            } else if hovered {
                t.hover
            } else {
                t.none
            },
            Stroke::NONE,
            if hovered { t.text } else { t.text_muted },
        ),
    }
}

/// A button (`.btn`): text, an optional icon before it; a button named by its text to the
/// accessibility tree.
pub fn button(ui: &mut Ui, s: &str, icon: Option<Icon>, kind: Kind, sz: Size) -> Response {
    let t = theme::tokens_of(ui);
    let k = theme::density(ui.ctx());
    let (h, pad, r, fsize) = match sz {
        Size::Small => (size::CONTROL_SM, size::BUTTON_PAD_SM, radius::MD, 12.5),
        Size::Normal => (size::CONTROL, size::BUTTON_PAD, radius::MD, text::LABEL),
        Size::Large => (size::CONTROL_LG, size::BUTTON_PAD_LG, radius::LG, 14.0),
    };
    let h = (h * k).round();
    let enabled = ui.is_enabled();
    let (_, _, rest_ink) = button_colors(&t, kind, enabled, false, false);
    let font_id = FontId::new(fsize, medium(ui));
    let galley = ui
        .painter()
        .layout_no_wrap(s.to_owned(), font_id.clone(), rest_ink);
    let isz = if sz == Size::Small {
        size::ICON_MD
    } else {
        size::ICON
    };
    let icon_w = if icon.is_some() { isz + space::MD } else { 0.0 };
    let w = galley.size().x + icon_w + 2.0 * pad;
    let (rect, resp) = ui.allocate_exact_size(vec2(w, h), Sense::click());
    resp.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, s));
    if ui.is_rect_visible(rect) {
        let hovered = enabled && resp.hovered();
        let pressed = enabled && resp.is_pointer_button_down_on();
        let (fill, edge, ink) = button_colors(&t, kind, enabled, hovered, pressed);
        let galley = if ink == rest_ink {
            galley
        } else {
            ui.painter().layout_no_wrap(s.to_owned(), font_id, ink)
        };
        let p = ui.painter();
        p.rect(rect, corner(t.r(r)), fill, edge, StrokeKind::Inside);
        if enabled && kind == Kind::Normal {
            pearl(ui, rect, t.r(r), &t);
        }
        let mut x = rect.left() + pad;
        if let Some(i) = icon {
            let ir = Rect::from_min_size(pos2(x, rect.center().y - isz / 2.0), vec2(isz, isz));
            icons::paint(ui, i, ir, isz, ink);
            x += icon_w;
        }
        ui.painter().galley(
            pos2(x, rect.center().y - galley.size().y / 2.0),
            galley,
            ink,
        );
    }
    resp
}

/// The mockups' `.exp`: a chevron and muted text; open shows the chevron down.
pub fn expander(ui: &mut Ui, s: &str, open: bool) -> Response {
    let t = theme::tokens_of(ui);
    let galley = ui
        .painter()
        .layout_no_wrap(s.to_owned(), font(ui, Txt::Label), t.text_muted);
    let w = size::ICON_SM + space::MD + galley.size().x;
    let (rect, resp) = ui.allocate_exact_size(vec2(w, size::CONTROL), Sense::click());
    resp.widget_info(|| WidgetInfo::selected(Role::Button, true, open, s));
    if ui.is_rect_visible(rect) {
        let ink = if resp.hovered() { t.text } else { t.text_muted };
        let ir = Rect::from_min_size(
            pos2(rect.left(), rect.center().y - size::ICON_SM / 2.0),
            vec2(size::ICON_SM, size::ICON_SM),
        );
        let icon = if open {
            Icon::ChevronDown
        } else {
            Icon::ChevronRight
        };
        icons::paint(ui, icon, ir, size::ICON_SM, ink);
        ui.painter().galley(
            pos2(
                ir.right() + space::MD,
                rect.center().y - galley.size().y / 2.0,
            ),
            galley,
            ink,
        );
    }
    resp
}

// ------------------------------------------------------------------ navigation

/// One entry of the sidebar (`.nav`): icon, text, an optional count; when selected the raised
/// fill, the pearl and the accent mark at the sidebar's edge (`mark_left`).
pub fn nav_item(
    ui: &mut Ui,
    icon: Icon,
    s: &str,
    selected: bool,
    count: Option<usize>,
    mark_left: f32,
) -> Response {
    let t = theme::tokens_of(ui);
    let k = theme::density(ui.ctx());
    let h = (size::NAV * k).round();
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::click());
    resp.widget_info(|| WidgetInfo::selected(Role::Button, true, selected, s));
    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        let p = ui.painter();
        let r = corner(t.r(radius::MD));
        if selected {
            p.rect_filled(rect, r, t.raised);
            pearl(ui, rect, t.r(radius::MD), &t);
            // the mark sits on the sidebar's edge, outside the clip rectangle of the entry's `Ui`
            // (a painter can only narrow its clip rectangle, so take the layer's own painter)
            let edge = ui.ctx().layer_painter(ui.layer_id());
            paint::accent_mark(&edge, rect, mark_left, &t);
        } else if hovered {
            p.rect_filled(rect, r, t.hover);
        }
        let ink = if selected || hovered {
            t.text
        } else {
            t.text_muted
        };
        let ir = Rect::from_min_size(
            pos2(rect.left() + 10.0, rect.center().y - size::ICON / 2.0),
            vec2(size::ICON, size::ICON),
        );
        icons::paint(ui, icon, ir, size::ICON, ink);
        let f = if selected {
            font(ui, Txt::Label)
        } else {
            font(ui, Txt::Body)
        };
        let galley = p.layout_no_wrap(s.to_owned(), f, ink);
        p.galley(
            pos2(ir.right() + 10.0, rect.center().y - galley.size().y / 2.0),
            galley,
            ink,
        );
        if let Some(n) = count {
            let cg = p.layout_no_wrap(n.to_string(), font(ui, Txt::Caption), t.accent);
            let cw = (cg.size().x + 12.0).max(size::COUNT);
            let cr = Rect::from_min_size(
                pos2(
                    rect.right() - 10.0 - cw,
                    rect.center().y - size::COUNT / 2.0,
                ),
                vec2(cw, size::COUNT),
            );
            p.rect_filled(cr, corner(t.r(radius::SM)), t.accent_soft);
            p.galley(cr.center() - cg.size() / 2.0, cg, t.accent);
        }
    }
    resp
}

/// A caption in the sidebar (`.navcap`).
pub fn nav_caption(ui: &mut Ui, s: &str) {
    let t = theme::tokens_of(ui);
    ui.add_space(14.0 - space::XS);
    ui.horizontal(|ui| {
        ui.add_space(10.0);
        label_line(ui, s.to_uppercase(), Txt::Caption, t.text_muted);
    });
    ui.add_space(space::SM);
}

/// A line tab (`.tab`): text and an optional count; the chosen one has the accent underline.
pub fn tab(ui: &mut Ui, s: &str, count: Option<usize>, selected: bool) -> Response {
    let t = theme::tokens_of(ui);
    let ink = if selected { t.text } else { t.text_muted };
    let f = if selected {
        font(ui, Txt::Label)
    } else {
        font(ui, Txt::Body)
    };
    let galley = ui.painter().layout_no_wrap(s.to_owned(), f, ink);
    let cg = count.map(|n| {
        ui.painter()
            .layout_no_wrap(n.to_string(), font(ui, Txt::Caption), t.text_muted)
    });
    let pad = 11.0;
    let cw = cg.as_ref().map_or(0.0, |g| g.size().x + 12.0 + 6.0);
    let w = galley.size().x + cw + 2.0 * pad;
    let (rect, resp) = ui.allocate_exact_size(vec2(w, size::TAB_H), Sense::click());
    resp.widget_info(|| WidgetInfo::selected(Role::Tab, true, selected, s));
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let ink = if resp.hovered() { t.text } else { ink };
        let x = rect.left() + pad;
        p.galley(
            pos2(x, rect.center().y - galley.size().y / 2.0),
            galley.clone(),
            ink,
        );
        if let Some(g) = cg {
            let cr = Rect::from_min_size(
                pos2(
                    x + galley.size().x + 6.0,
                    rect.center().y - (g.size().y + 2.0) / 2.0,
                ),
                vec2(g.size().x + 12.0, g.size().y + 2.0),
            );
            p.rect_filled(cr, corner(t.r(radius::SM)), t.well);
            p.galley(cr.center() - g.size() / 2.0, g, t.text_muted);
        }
        if selected {
            paint::underline(p, rect, pad, &t);
        }
    }
    resp
}

/// A drop-down (`.select`) named `name` to the accessibility tree, showing `shown`.
pub fn select<R>(
    ui: &mut Ui,
    id: &str,
    name: &str,
    shown: &str,
    add: impl FnOnce(&mut Ui) -> R,
) -> Response {
    let t = theme::tokens_of(ui);
    let r = egui::ComboBox::from_id_salt(id)
        .selected_text(shown.to_owned())
        .icon(move |ui, rect, _visuals, _open| {
            icons::paint(ui, Icon::ChevronDown, rect, size::ICON_SM, t.text_muted);
        })
        .show_ui(ui, add)
        .response;
    r.widget_info(|| WidgetInfo::labeled(Role::ComboBox, true, name));
    r
}

/// Compact Norse Calm Glass multiselect light-box placed in the top-right corner of app cards.
/// Clicking lights up the calm accent lamp inside the box; clicking again switches it off.
pub fn select_light_box(ui: &mut Ui, selected: bool, enabled: bool, label: &str) -> Response {
    let t = theme::tokens_of(ui);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(vec2(20.0, 20.0), sense);
    resp.widget_info(|| WidgetInfo::selected(Role::CheckBox, enabled, selected, label));
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let r = corner(t.r(radius::SM));
        let (fill, edge) = if !enabled {
            (t.well, t.border)
        } else if selected {
            (t.accent_soft, t.accent)
        } else if resp.hovered() {
            (t.hover, t.border_strong)
        } else {
            (t.well, t.border_strong)
        };
        p.rect(
            rect,
            r,
            fill,
            Stroke::new(t.line, edge),
            egui::StrokeKind::Inside,
        );
        if selected && enabled {
            let lamp = Rect::from_center_size(rect.center(), vec2(8.0, 8.0));
            p.rect_filled(lamp, corner(t.r(radius::XS * 0.65)), t.accent);
        }
    }
    resp
}

/// Action emitted by [`floating_install_bar`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FloatingInstallAction {
    #[default]
    None,
    Clear,
    Install,
}

/// Calm floating bottom-center selection pill shown only while one or more app cards are selected.
/// Displays only the selected count, a Clear action, and the primary Install button.
pub fn floating_install_bar(
    ctx: &egui::Context,
    id: Id,
    count: usize,
) -> FloatingInstallAction {
    if count == 0 {
        return FloatingInstallAction::None;
    }
    let i18n = crate::i18n(ctx);
    let mut out = FloatingInstallAction::None;
    let count_text = if count == 1 {
        i18n.get(debian_update_i18n::Key::GUI_BAR_SELECTED_ONE)
            .to_owned()
    } else {
        i18n.fmt(
            debian_update_i18n::Key::GUI_BAR_SELECTED_MANY,
            &[("count", &count)],
        )
    };
    let install_text = if count == 1 {
        i18n.get(debian_update_i18n::Key::GUI_BAR_INSTALL_ONE)
            .to_owned()
    } else {
        i18n.fmt(
            debian_update_i18n::Key::GUI_BAR_INSTALL_MANY,
            &[("count", &count)],
        )
    };
    let clear_lbl = i18n.get(debian_update_i18n::Key::GUI_COMMON_CLEAR);
    egui::Area::new(id)
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_BOTTOM, vec2(0.0, -22.0))
        .show(ctx, |ui| {
            let t = theme::tokens_of(ui);
            Frame::new()
                .fill(t.overlay)
                .stroke(Stroke::new(t.line, t.border_strong))
                .corner_radius(corner(t.r(radius::LG)))
                .shadow(egui::Shadow {
                    offset: [0, 8],
                    blur: 24,
                    spread: 0,
                    color: t.shadow_popup,
                })
                .inner_margin(Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;
                        let (lamp_rect, _) =
                            ui.allocate_exact_size(vec2(9.0, 9.0), Sense::hover());
                        ui.painter().rect_filled(
                            lamp_rect,
                            corner(t.r(radius::XS * 0.65)),
                            t.accent,
                        );
                        label_line(ui, count_text, Txt::Label, t.text);
                        if button(ui, clear_lbl, None, Kind::Ghost, Size::Small).clicked() {
                            out = FloatingInstallAction::Clear;
                        }
                        if button(
                            ui,
                            &install_text,
                            Some(Icon::Package),
                            Kind::Primary,
                            Size::Small,
                        )
                        .clicked()
                        {
                            out = FloatingInstallAction::Install;
                        }
                    });
                });
        });
    out
}

/// Action emitted by [`floating_apply_bar`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FloatingApplyAction {
    #[default]
    None,
    Discard,
    Apply,
}

/// Calm floating bottom-center Apply pill shown only when configuration changes are pending.
/// Matches [`floating_install_bar`] in Norse Calm Glass elevation, typography, and spacing.
pub fn floating_apply_bar(
    ctx: &egui::Context,
    id: Id,
    visible: bool,
    status_text: &str,
    apply_label: &str,
    can_apply: bool,
) -> FloatingApplyAction {
    if !visible {
        return FloatingApplyAction::None;
    }
    let mut out = FloatingApplyAction::None;
    egui::Area::new(id)
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_BOTTOM, vec2(0.0, -22.0))
        .show(ctx, |ui| {
            let t = theme::tokens_of(ui);
            Frame::new()
                .fill(t.overlay)
                .stroke(Stroke::new(t.line, t.border_strong))
                .corner_radius(corner(t.r(radius::LG)))
                .shadow(egui::Shadow {
                    offset: [0, 8],
                    blur: 24,
                    spread: 0,
                    color: t.shadow_popup,
                })
                .inner_margin(Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;
                        let (lamp_rect, _) =
                            ui.allocate_exact_size(vec2(9.0, 9.0), Sense::hover());
                        ui.painter().rect_filled(
                            lamp_rect,
                            corner(t.r(radius::XS * 0.65)),
                            if can_apply { t.accent } else { t.warning },
                        );
                        label_line(ui, status_text, Txt::Label, t.text);
                        if button(
                            ui,
                            crate::tr(ui, debian_update_i18n::Key::GUI_COMMON_DISCARD),
                            None,
                            Kind::Ghost,
                            Size::Small,
                        )
                        .clicked()
                        {
                            out = FloatingApplyAction::Discard;
                        }
                        ui.add_enabled_ui(can_apply, |ui| {
                            if button(
                                ui,
                                apply_label,
                                Some(Icon::Check),
                                Kind::Primary,
                                Size::Small,
                            )
                            .clicked()
                            {
                                out = FloatingApplyAction::Apply;
                            }
                        });
                    });
                });
        });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{Look, Mode};

    fn rel_luminance(c: Color32) -> f32 {
        let lin = |v: u8| {
            let s = f32::from(v) / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * lin(c.r()) + 0.7152 * lin(c.g()) + 0.0722 * lin(c.b())
    }

    fn contrast_ratio(a: Color32, b: Color32) -> f32 {
        let la = rel_luminance(a);
        let lb = rel_luminance(b);
        let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn disabled_primary_button_uses_legible_muted_surface_in_all_themes() {
        for look in Look::ALL {
            for mode in Mode::ALL {
                let t = Tokens::of(look, mode);
                let (fill, edge, ink) = button_colors(&t, Kind::Primary, false, false, false);
                assert_eq!(fill, t.raised, "{look:?}/{mode:?} disabled primary fill");
                assert_eq!(
                    edge,
                    Stroke::new(t.line, t.border),
                    "{look:?}/{mode:?} disabled primary border"
                );
                assert_eq!(ink, t.text_muted, "{look:?}/{mode:?} disabled primary ink");
                let ratio = contrast_ratio(ink, fill);
                assert!(
                    ratio >= 4.5,
                    "{look:?}/{mode:?} disabled primary contrast {ratio:.2} < 4.5"
                );
            }
        }
    }
}
