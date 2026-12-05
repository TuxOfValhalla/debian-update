//! Images drawn at exact device pixels: a PNG is resampled, an SVG is rasterised at
//! `size × pixels_per_point`, and both are redone only when that pixel size changes.
//!
//! Copied from Norse HyprSettings (`10_HyprSettings/crates/norsehyprsettings/src/crisp.rs`,
//! `CrispImage` and `ThemedImage`, 2026-11-21). The PNG is decoded with the `png` crate and shrunk
//! with a box filter here, instead of the `image` crate's Lanczos3, to keep the dependency tree
//! small; the logo is only ever made smaller.

use eframe::egui::{self, Rect, Ui, Vec2, pos2, vec2};
use resvg::{tiny_skia, usvg};

/// Premultiplied RGBA pixels.
struct Pixels {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
}

enum Source {
    Png(Pixels),
    Svg(Box<usvg::Tree>),
}

pub struct CrispImage {
    name: String,
    source: Option<Source>,
    /// (pixel width, pixel height, texture) of the last size drawn.
    texture: Option<(u32, u32, egui::TextureHandle)>,
}

/// Decodes a PNG into premultiplied RGBA.
fn decode_png(bytes: &[u8]) -> Option<Pixels> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buf).ok()?;
    let (colour, _) = reader.output_color_type();
    let data = buf.get(..info.buffer_size())?;
    let mut rgba = Vec::with_capacity(info.width as usize * info.height as usize * 4);
    let mut push = |r: u8, g: u8, b: u8, a: u8| {
        let pm = |c: u8| ((u16::from(c) * u16::from(a) + 127) / 255) as u8;
        rgba.extend_from_slice(&[pm(r), pm(g), pm(b), a]);
    };
    match colour {
        png::ColorType::Rgba => {
            for [r, g, b, a] in data.as_chunks::<4>().0 {
                push(*r, *g, *b, *a);
            }
        }
        png::ColorType::Rgb => {
            for [r, g, b] in data.as_chunks::<3>().0 {
                push(*r, *g, *b, 255);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for [v, a] in data.as_chunks::<2>().0 {
                push(*v, *v, *v, *a);
            }
        }
        png::ColorType::Grayscale => data.iter().for_each(|&v| push(v, v, v, 255)),
        png::ColorType::Indexed => return None,
    }
    Some(Pixels {
        width: info.width,
        height: info.height,
        rgba,
    })
}

/// Shrinks premultiplied pixels to `w × h` by averaging the source pixels under each target
/// pixel (a box filter; exact for whole-number factors, close otherwise).
fn shrink(src: &Pixels, w: u32, h: u32) -> Vec<u8> {
    let mut out = vec![0u8; (w * h * 4) as usize];
    let sx = src.width as f32 / w as f32;
    let sy = src.height as f32 / h as f32;
    for y in 0..h {
        let y0 = (y as f32 * sy) as u32;
        let y1 = (((y + 1) as f32 * sy).ceil() as u32).clamp(y0 + 1, src.height);
        for x in 0..w {
            let x0 = (x as f32 * sx) as u32;
            let x1 = (((x + 1) as f32 * sx).ceil() as u32).clamp(x0 + 1, src.width);
            let mut acc = [0u32; 4];
            for yy in y0..y1 {
                for xx in x0..x1 {
                    let i = ((yy * src.width + xx) * 4) as usize;
                    for (c, a) in acc.iter_mut().enumerate() {
                        *a += u32::from(src.rgba[i + c]);
                    }
                }
            }
            let n = (y1 - y0) * (x1 - x0);
            let o = ((y * w + x) * 4) as usize;
            for (c, a) in acc.iter().enumerate() {
                out[o + c] = ((a + n / 2) / n) as u8;
            }
        }
    }
    out
}

/// Renders `tree` into a `w × h` premultiplied RGBA buffer.
fn rasterise(tree: &usvg::Tree, w: u32, h: u32) -> Option<Vec<u8>> {
    let mut pixmap = tiny_skia::Pixmap::new(w, h)?;
    let s = tree.size();
    let transform = tiny_skia::Transform::from_scale(w as f32 / s.width(), h as f32 / s.height());
    resvg::render(tree, transform, &mut pixmap.as_mut());
    Some(pixmap.take())
}

impl CrispImage {
    pub fn png(name: impl Into<String>, bytes: &[u8]) -> Self {
        Self {
            name: name.into(),
            source: decode_png(bytes).map(Source::Png),
            texture: None,
        }
    }

    /// Builds a pure-white version of `bytes` backed by a soft white Gaussian-style glow,
    /// used for the gentle 3.5 s sinusoidal checking breath on the sidebar brand icon.
    pub fn png_white_with_glow(name: impl Into<String>, bytes: &[u8]) -> Self {
        let source = decode_png(bytes).map(|src| {
            // Downscale to a fast intermediate buffer for the blur halo (sharp up to 2x HiDPI).
            let target_h = 128u32.min(src.height.max(1));
            let target_w = ((src.width as f32 / src.height.max(1) as f32) * target_h as f32)
                .round()
                .max(1.0) as u32;
            let small = shrink(&src, target_w, target_h);
            let (w, h) = (target_w as usize, target_h as usize);
            let mut alpha: Vec<f32> = small
                .chunks_exact(4)
                .map(|p| f32::from(p[3]) / 255.0)
                .collect();
            let r = ((w.max(h) as f32 * 0.055).round() as usize).max(1);
            let mut tmp = vec![0.0f32; w * h];
            if w >= 2 && h >= 2 {
                let inv = 1.0 / (2 * r + 1) as f32;
                for _ in 0..3 {
                    for y in 0..h {
                        let row = y * w;
                        let mut acc = alpha[row] * r as f32;
                        for dx in 0..=r {
                            acc += alpha[row + dx.min(w - 1)];
                        }
                        for x in 0..w {
                            tmp[row + x] = acc * inv;
                            acc += alpha[row + (x + r + 1).min(w - 1)]
                                - alpha[row + x.saturating_sub(r)];
                        }
                    }
                    for x in 0..w {
                        let mut acc = tmp[x] * r as f32;
                        for dy in 0..=r {
                            acc += tmp[dy.min(h - 1) * w + x];
                        }
                        for y in 0..h {
                            alpha[y * w + x] = acc * inv;
                            acc += tmp[(y + r + 1).min(h - 1) * w + x]
                                - tmp[y.saturating_sub(r) * w + x];
                        }
                    }
                }
            }
            let mut rgba = vec![0u8; w * h * 4];
            for px in 0..(w * h) {
                let fg_a = f32::from(small[px * 4 + 3]) / 255.0;
                let bg_a = (alpha[px] * 1.55).clamp(0.0, 0.90);
                let out_a = (fg_a + bg_a * (1.0 - fg_a)).clamp(0.0, 1.0);
                let premul = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
                rgba[px * 4] = premul;
                rgba[px * 4 + 1] = premul;
                rgba[px * 4 + 2] = premul;
                rgba[px * 4 + 3] = premul;
            }
            Source::Png(Pixels {
                width: target_w,
                height: target_h,
                rgba,
            })
        });
        Self {
            name: name.into(),
            source,
            texture: None,
        }
    }

    pub fn svg(name: impl Into<String>, bytes: &[u8]) -> Self {
        let source = usvg::Tree::from_data(bytes, &usvg::Options::default())
            .ok()
            .map(|t| Source::Svg(Box::new(t)));
        Self {
            name: name.into(),
            source,
            texture: None,
        }
    }

    /// True when the image could be read.
    pub fn is_loaded(&self) -> bool {
        self.source.is_some()
    }

    /// Aspect ratio (width / height) of the source.
    pub fn aspect(&self) -> f32 {
        match &self.source {
            Some(Source::Png(p)) => p.width as f32 / p.height.max(1) as f32,
            Some(Source::Svg(t)) => t.size().width() / t.size().height().max(1.0),
            None => 1.0,
        }
    }

    /// The image at `pw × ph` pixels, premultiplied.
    fn pixels(&self, pw: u32, ph: u32) -> Option<Vec<u8>> {
        match &self.source {
            Some(Source::Png(src)) if (src.width, src.height) == (pw, ph) => Some(src.rgba.clone()),
            Some(Source::Png(src)) => Some(shrink(src, pw, ph)),
            Some(Source::Svg(tree)) => rasterise(tree, pw, ph),
            None => None,
        }
    }

    /// Makes the texture for `height` points at the current scale (when it is not there yet) and
    /// says its width in points.
    fn ensure(&mut self, ctx: &egui::Context, height: f32) -> Option<f32> {
        let ppp = ctx.pixels_per_point();
        let ph = (height * ppp).round().max(1.0) as u32;
        let pw = (ph as f32 * self.aspect()).round().max(1.0) as u32;
        if self
            .texture
            .as_ref()
            .is_none_or(|(w, h, _)| (*w, *h) != (pw, ph))
        {
            let px = self.pixels(pw, ph)?;
            let img = egui::ColorImage::from_rgba_premultiplied([pw as usize, ph as usize], &px);
            self.texture = Some((
                pw,
                ph,
                ctx.load_texture(&self.name, img, egui::TextureOptions::LINEAR),
            ));
        }
        self.texture.as_ref().map(|(w, _, _)| *w as f32 / ppp)
    }

    /// The size in points the image takes `height` points high.
    pub fn size_at(&self, height: f32) -> Vec2 {
        vec2(height * self.aspect(), height)
    }

    /// Paints the image `rect.height()` high, left-aligned in `rect`, on the grid of physical
    /// pixels, without taking room. Returns the rectangle painted, or `None` while there is
    /// nothing to paint.
    pub fn paint(&mut self, ui: &Ui, rect: Rect, tint: egui::Color32) -> Option<Rect> {
        let width = self.ensure(ui.ctx(), rect.height())?;
        let (_, _, tex) = self.texture.as_ref()?;
        let ppp = ui.ctx().pixels_per_point();
        let to_px = |v: f32| (v * ppp).round() / ppp;
        let at = Rect::from_min_size(
            pos2(to_px(rect.left()), to_px(rect.top())),
            vec2(width, rect.height()),
        );
        ui.painter().image(
            tex.id(),
            at,
            Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
            tint,
        );
        Some(at)
    }
}

/// A brand image in two versions, one for the dark theme and one for the light theme (the
/// wordmarks: `-mork.svg` on dark, `-lys.svg` on light). Only the one in use is rasterised.
pub struct ThemedImage {
    dark: CrispImage,
    light: CrispImage,
}

impl ThemedImage {
    pub fn svg(name: &str, dark: &[u8], light: &[u8]) -> Self {
        Self {
            dark: CrispImage::svg(format!("{name}-dark"), dark),
            light: CrispImage::svg(format!("{name}-light"), light),
        }
    }

    /// The version for a mode.
    pub fn current(&mut self, dark: bool) -> &mut CrispImage {
        if dark {
            &mut self.dark
        } else {
            &mut self.light
        }
    }

    pub fn is_loaded(&self) -> bool {
        self.dark.is_loaded() && self.light.is_loaded()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGO: &[u8] = include_bytes!("../assets/brand/debian-logo.png");
    const WORD_DARK: &[u8] = include_bytes!("../assets/brand/debianupdate-wordmark-mork.svg");
    const WORD_LIGHT: &[u8] = include_bytes!("../assets/brand/debianupdate-wordmark-lys.svg");

    #[test]
    fn the_logo_and_both_wordmarks_load() {
        let logo = CrispImage::png("logo", LOGO);
        assert!(logo.is_loaded());
        assert!((logo.aspect() - 411.0 / 512.0).abs() < 1e-3);
        let w = ThemedImage::svg("wm", WORD_DARK, WORD_LIGHT);
        assert!(w.is_loaded());
        assert!((w.dark.aspect() - w.light.aspect()).abs() < 1e-3);
    }

    #[test]
    fn a_shrunk_logo_keeps_its_ink_and_its_clear_corners() {
        let logo = CrispImage::png("logo", LOGO);
        for ph in [34u32, 68] {
            let pw = (ph as f32 * logo.aspect()).round() as u32;
            let px = logo.pixels(pw, ph).unwrap_or_default();
            assert_eq!(px.len(), (pw * ph * 4) as usize);
            assert!(px.chunks(4).any(|p| p[3] > 200), "{ph}: no ink");
            assert_eq!(px[3], 0, "{ph}: the top-left corner is clear");
        }
    }
}
