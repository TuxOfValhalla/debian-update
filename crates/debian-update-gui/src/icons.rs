//! Our own icons (guide §2: 24 grid, stroke 1.6, round caps, duotone 22 % fill), copied from the
//! mockups' sprite (`docs/research/gui/mockups/shared/chrome.js`, `ICONS`). Each is rasterised
//! with resvg at its exact pixel size (`size × pixels_per_point`) in the theme's mask colour, kept
//! as a texture for that size, and tinted with a token when drawn. Nothing is rasterised again
//! until the size or the scale changes.

use eframe::egui::{self, Color32, Id, Rect, Ui, pos2, vec2};
use resvg::{tiny_skia, usvg};

use crate::theme::{self, ICON_DUO, stroke};

/// The icons the window uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Icon {
    Home,
    Update,
    Search,
    Kernel,
    Gpu,
    Grid,
    AppImage,
    Package,
    Layers,
    Tweaks,
    Doctor,
    Settings,
    Shield,
    Check,
    Ok,
    Info,
    Restart,
    Plug,
    Disk,
    Globe,
    Lock,
    File,
    Bug,
    News,
    Hourglass,
    ChevronRight,
    ChevronDown,
    ArrowUp,
    Tools,
    Printer,
}

/// `{D}` stands for the duotone fill.
fn body(icon: Icon) -> &'static str {
    match icon {
        Icon::Home => {
            r#"<path {D} d="M4 11l8-7 8 7v8.5c0 .8-.7 1.5-1.5 1.5H15v-6H9v6H5.5C4.7 21 4 20.3 4 19.5z"/><path d="M4 11l8-7 8 7v8.5c0 .8-.7 1.5-1.5 1.5H15v-6H9v6H5.5C4.7 21 4 20.3 4 19.5z"/>"#
        }
        Icon::Update => {
            r#"<circle {D} cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="8.5"/><path d="M12 7.5v8.5M8.5 12.8 12 16.3l3.5-3.5"/>"#
        }
        Icon::Search => {
            r#"<circle {D} cx="11" cy="11" r="6.5"/><circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.2 4.2"/>"#
        }
        Icon::Kernel => {
            r#"<rect {D} x="7" y="7" width="10" height="10" rx="2"/><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M10 3.5V7M14 3.5V7M10 17v3.5M14 17v3.5M3.5 10H7M3.5 14H7M17 10h3.5M17 14h3.5"/>"#
        }
        Icon::Gpu => {
            r#"<rect x="3" y="7" width="18" height="10" rx="2"/><circle {D} cx="9" cy="12" r="3"/><circle cx="9" cy="12" r="3"/><path d="M15 10.5h3M15 13.5h3M6 17v3M10 17v3"/>"#
        }
        Icon::Grid => {
            r#"<rect {D} x="4" y="4" width="7" height="7" rx="2"/><rect x="4" y="4" width="7" height="7" rx="2"/><rect x="13" y="4" width="7" height="7" rx="2"/><rect x="4" y="13" width="7" height="7" rx="2"/><rect x="13" y="13" width="7" height="7" rx="2"/>"#
        }
        Icon::AppImage => {
            r#"<rect {D} x="4" y="4" width="16" height="16" rx="4"/><rect x="4" y="4" width="16" height="16" rx="4"/><path d="M10 9l5 3-5 3z"/>"#
        }
        Icon::Package => {
            r#"<path {D} d="M12 12l8-4.5v9L12 21z"/><path d="M12 3l8 4.5v9L12 21l-8-4.5v-9zM4 7.5 12 12l8-4.5M12 12v9"/>"#
        }
        Icon::Layers => {
            r#"<path {D} d="M12 4l8 4-8 4-8-4z"/><path d="M12 4l8 4-8 4-8-4zM4 12l8 4 8-4M4 16l8 4 8-4"/>"#
        }
        Icon::Tweaks => {
            r#"<path d="M5 6h14M5 12h14M5 18h14"/><circle {D} cx="9" cy="6" r="2.2"/><circle cx="9" cy="6" r="2.2"/><circle cx="15" cy="12" r="2.2"/><circle cx="8" cy="18" r="2.2"/>"#
        }
        Icon::Doctor => {
            r#"<path {D} d="M12 20s-7.5-4.4-7.5-10A4.3 4.3 0 0 1 12 7.4 4.3 4.3 0 0 1 19.5 10c0 5.6-7.5 10-7.5 10z"/><path d="M12 20s-7.5-4.4-7.5-10A4.3 4.3 0 0 1 12 7.4 4.3 4.3 0 0 1 19.5 10c0 5.6-7.5 10-7.5 10z"/><path d="M7 12h2.5l1.2-2.2 2 4.4 1.3-2.2H17"/>"#
        }
        Icon::Settings => {
            r#"<circle {D} cx="12" cy="12" r="5.5"/><circle cx="12" cy="12" r="5.5"/><circle cx="12" cy="12" r="2"/><path d="M12 3v2.5M12 18.5V21M3 12h2.5M18.5 12H21M5.6 5.6l1.8 1.8M16.6 16.6l1.8 1.8M5.6 18.4l1.8-1.8M16.6 7.4l1.8-1.8"/>"#
        }
        Icon::Shield => {
            r#"<path {D} d="M12 3.5l7 2.6v5.6c0 4.3-2.9 7.6-7 8.8-4.1-1.2-7-4.5-7-8.8V6.1z"/><path d="M12 3.5l7 2.6v5.6c0 4.3-2.9 7.6-7 8.8-4.1-1.2-7-4.5-7-8.8V6.1z"/><path d="M9 12l2.2 2.2L15.2 10"/>"#
        }
        Icon::Check => r#"<path d="M5 12.5l4.5 4.5L19 7.5"/>"#,
        Icon::Ok => {
            r#"<circle {D} cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="8.5"/><path d="M8.2 12.3l2.6 2.6 5-5.2"/>"#
        }
        Icon::Info => {
            r#"<circle {D} cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="8.5"/><path d="M12 11v5.5M12 7.8v.1"/>"#
        }
        Icon::Restart => r#"<path d="M19.5 12a7.5 7.5 0 1 1-2.4-5.5"/><path d="M19.5 4.5V9H15"/>"#,
        Icon::Plug => {
            r#"<path {D} d="M7 9h10v2.5a5 5 0 0 1-10 0z"/><path d="M9 4v5M15 4v5M7 9h10v2.5a5 5 0 0 1-10 0zM12 16.5V21"/>"#
        }
        Icon::Disk => {
            r#"<rect {D} x="3.5" y="13" width="17" height="7" rx="2"/><path d="M5.5 5h13l2 8v5a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2v-5zM3.5 13h17M7.5 16.5h.1M11 16.5h.1"/>"#
        }
        Icon::Globe => {
            r#"<circle {D} cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.4 2.4 3.5 5.2 3.5 8.5S14.4 18.1 12 20.5M12 3.5C9.6 5.9 8.5 8.7 8.5 12s1.1 6.1 3.5 8.5"/>"#
        }
        Icon::Lock => {
            r#"<rect {D} x="5" y="10.5" width="14" height="10" rx="2.5"/><rect x="5" y="10.5" width="14" height="10" rx="2.5"/><path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5M12 14.5v2"/>"#
        }
        Icon::File => {
            r#"<path {D} d="M6.5 3.5h7l4 4v13h-11z"/><path d="M6.5 3.5h7l4 4v13h-11zM13.5 3.5v4h4M9 12h6M9 15.5h6"/>"#
        }
        Icon::Bug => {
            r#"<rect {D} x="7.5" y="8" width="9" height="11.5" rx="4.5"/><rect x="7.5" y="8" width="9" height="11.5" rx="4.5"/><path d="M9.5 8a2.5 2.5 0 0 1 5 0M4.5 12.5h3M16.5 12.5h3M5 8.5l2.8 1.8M19 8.5l-2.8 1.8M5 18l2.8-1.6M19 18l-2.8-1.6M12 11v8"/>"#
        }
        Icon::News => {
            r#"<rect {D} x="4" y="5" width="13" height="14" rx="2"/><path d="M17 8.5h2.5V17a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v10a2 2 0 0 0 2 2M7.5 9h6M7.5 12.5h6M7.5 16h3.5"/>"#
        }
        Icon::Hourglass => {
            r#"<path {D} d="M8 19.5c0-3 4-4.5 4-7.5 0 3 4 4.5 4 7.5z"/><path d="M6.5 4h11M6.5 20h11M8 4c0 3.5 4 5 4 8s-4 4.5-4 8M16 4c0 3.5-4 5-4 8s4 4.5 4 8"/>"#
        }
        Icon::ChevronRight => r#"<path d="M9.5 6l6 6-6 6"/>"#,
        Icon::ChevronDown => r#"<path d="M6 9.5l6 6 6-6"/>"#,
        Icon::ArrowUp => r#"<path d="M12 18V6M6.5 11.5L12 6l5.5 5.5"/>"#,
        Icon::Tools => {
            r#"<path {D} d="M14.7 6.3a4.5 4.5 0 0 0-5.9 5.9L4 17l3 3 4.8-4.8a4.5 4.5 0 0 0 5.9-5.9l-2.6 2.6-3-3z"/><path d="M14.7 6.3a4.5 4.5 0 0 0-5.9 5.9L4 17l3 3 4.8-4.8a4.5 4.5 0 0 0 5.9-5.9l-2.6 2.6-3-3z"/>"#
        }
        Icon::Printer => {
            r#"<rect {D} x="4" y="9" width="16" height="8" rx="2"/><rect x="4" y="9" width="16" height="8" rx="2"/><path d="M7 9V4.5h10V9M7 14.5h10v5.5H7zM16.5 12h.5"/>"#
        }
    }
}

/// The whole SVG document of an icon, in the mask colour.
pub fn svg(icon: Icon) -> String {
    let mask = theme::icon_mask_svg();
    let duo = format!(r#"fill="{mask}" fill-opacity="{ICON_DUO}" stroke="none""#);
    let inner = body(icon).replace("{D}", &duo);
    format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="{mask}" stroke-width="{}" stroke-linecap="round" stroke-linejoin="round">{inner}</svg>"#,
        stroke::ICON
    )
}

/// The icon as premultiplied RGBA pixels, `px` square.
pub fn rasterise(icon: Icon, px: u32) -> Option<Vec<u8>> {
    let tree = usvg::Tree::from_str(&svg(icon), &usvg::Options::default()).ok()?;
    let mut pixmap = tiny_skia::Pixmap::new(px, px)?;
    let s = px as f32 / tree.size().width();
    resvg::render(
        &tree,
        tiny_skia::Transform::from_scale(s, s),
        &mut pixmap.as_mut(),
    );
    Some(pixmap.take())
}

fn texture(ctx: &egui::Context, icon: Icon, px: u32) -> Option<egui::TextureHandle> {
    let id = Id::unique(("debian-update-gui-icon", icon, px));
    if let Some(t) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(id)) {
        return Some(t);
    }
    let pixels = rasterise(icon, px)?;
    let image = egui::ColorImage::from_rgba_premultiplied([px as usize, px as usize], &pixels);
    let handle = ctx.load_texture(
        format!("icon-{icon:?}-{px}"),
        image,
        egui::TextureOptions::LINEAR,
    );
    ctx.data_mut(|d| d.insert_temp(id, handle.clone()));
    Some(handle)
}

/// Paints `icon` `size` points square, centred in `rect`, on whole pixels, in `tint`.
pub fn paint(ui: &Ui, icon: Icon, rect: Rect, size: f32, tint: Color32) {
    let ppp = ui.ctx().pixels_per_point();
    let px = (size * ppp).round().max(1.0) as u32;
    let Some(tex) = texture(ui.ctx(), icon, px) else {
        return;
    };
    let side = px as f32 / ppp;
    let snap = |v: f32| (v * ppp).round() / ppp;
    let min = pos2(
        snap(rect.center().x - side / 2.0),
        snap(rect.center().y - side / 2.0),
    );
    ui.painter().image(
        tex.id(),
        Rect::from_min_size(min, vec2(side, side)),
        Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
        tint,
    );
}

/// Takes `size` points of room and paints `icon` in it (decoration: no accessible node).
pub fn show(ui: &mut Ui, icon: Icon, size: f32, tint: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        paint(ui, icon, rect, size, tint);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Icon; 30] = [
        Icon::Home,
        Icon::Update,
        Icon::Search,
        Icon::Kernel,
        Icon::Gpu,
        Icon::Grid,
        Icon::AppImage,
        Icon::Package,
        Icon::Layers,
        Icon::Tweaks,
        Icon::Doctor,
        Icon::Settings,
        Icon::Shield,
        Icon::Check,
        Icon::Ok,
        Icon::Info,
        Icon::Restart,
        Icon::Plug,
        Icon::Disk,
        Icon::Globe,
        Icon::Lock,
        Icon::File,
        Icon::Bug,
        Icon::News,
        Icon::Hourglass,
        Icon::ChevronRight,
        Icon::ChevronDown,
        Icon::ArrowUp,
        Icon::Tools,
        Icon::Printer,
    ];

    #[test]
    fn every_icon_parses_and_has_ink_at_every_common_size() {
        for icon in ALL {
            for px in [14, 18, 24, 36, 48] {
                let p = rasterise(icon, px).unwrap_or_default();
                assert_eq!(p.len(), (px * px * 4) as usize, "{icon:?} at {px}");
                assert!(
                    p.chunks(4).any(|c| c[3] > 128),
                    "{icon:?} at {px} has no ink"
                );
            }
        }
    }
}
