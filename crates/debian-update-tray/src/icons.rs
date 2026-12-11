//! Tray icons: pure-Rust PNG decoding (`png` crate) and premultiplied area-averaging resampling to
//! `TRAY_SIZES = [64, 44, 32, 22]` ARGB32 pixmaps, plus pulse scale frames.
//!
//! Uses `assets/debian-update-{ok,pending,checking}.png` embedded via `include_bytes!` as a reliable
//! built-in fallback, overridden by an on-disk assets folder when present. Optional
//! `debian-update-reboot.png`, `debian-update-error.png`, and `checking-strobe-32/` fall back
//! cleanly to `pending`/`checking` when absent.

#![allow(clippy::chunks_exact_to_as_chunks)]

use crate::model::{Frame, Kind};
use debian_update_core::distro::{DistroKind, DistroProfile};
use debian_update_core::sysroot::SysRoot;
use resvg::{tiny_skia, usvg};
use std::path::{Path, PathBuf};

/// Largest tray canvas edge in pixels; the first pixmap of every picture.
pub const TRAY_SIZE: u32 = 64;

/// Every canvas edge offered in SNI `IconPixmap`, largest first.
pub const TRAY_SIZES: [u32; 4] = [64, 44, 32, 22];

/// One picture at every size of [`TRAY_SIZES`] (same order).
pub type Sized = Vec<Pixmap>;

/// Built-in artwork embedded at compile time so the tray always has crisp icons.
const EMBEDDED_OK: &[u8] = include_bytes!("../../../assets/debian-update-ok.png");
const EMBEDDED_PENDING: &[u8] = include_bytes!("../../../assets/debian-update-pending.png");
const EMBEDDED_CHECKING: &[u8] = include_bytes!("../../../assets/debian-update-checking.png");

/// Approved full-color distro & official Ubuntu flavor SVGs (`viewBox="0 0 48 48"`),
/// rasterized once at startup on non-Debian distros (untouched Debian PNGs stay primary on Debian).
const SVG_DEBIAN: &[u8] = include_bytes!("../../debian-update-gui/assets/brand/distros/debian.svg");
const SVG_LINUXMINT: &[u8] =
    include_bytes!("../../debian-update-gui/assets/brand/distros/linuxmint.svg");
const SVG_LMDE: &[u8] = include_bytes!("../../debian-update-gui/assets/brand/distros/lmde.svg");
const SVG_POPOS: &[u8] = include_bytes!("../../debian-update-gui/assets/brand/distros/popos.svg");
const SVG_UBUNTU: &[u8] = include_bytes!("../../debian-update-gui/assets/brand/distros/ubuntu.svg");
const SVG_KUBUNTU: &[u8] =
    include_bytes!("../../debian-update-gui/assets/brand/distros/kubuntu.svg");
const SVG_XUBUNTU: &[u8] =
    include_bytes!("../../debian-update-gui/assets/brand/distros/xubuntu.svg");
const SVG_LUBUNTU: &[u8] =
    include_bytes!("../../debian-update-gui/assets/brand/distros/lubuntu.svg");
const SVG_UBUNTU_MATE: &[u8] =
    include_bytes!("../../debian-update-gui/assets/brand/distros/ubuntu-mate.svg");
const SVG_UBUNTU_BUDGIE: &[u8] =
    include_bytes!("../../debian-update-gui/assets/brand/distros/ubuntu-budgie.svg");
const SVG_UBUNTU_STUDIO: &[u8] =
    include_bytes!("../../debian-update-gui/assets/brand/distros/ubuntu-studio.svg");
const SVG_UBUNTU_CINNAMON: &[u8] =
    include_bytes!("../../debian-update-gui/assets/brand/distros/ubuntu-cinnamon.svg");
const SVG_UBUNTU_UNITY: &[u8] =
    include_bytes!("../../debian-update-gui/assets/brand/distros/ubuntu-unity.svg");
const SVG_UBUNTU_KYLIN: &[u8] =
    include_bytes!("../../debian-update-gui/assets/brand/distros/ubuntu-kylin.svg");
const SVG_EDUBUNTU: &[u8] =
    include_bytes!("../../debian-update-gui/assets/brand/distros/edubuntu.svg");
const SVG_MXLINUX: &[u8] =
    include_bytes!("../../debian-update-gui/assets/brand/distros/mxlinux.svg");
const SVG_DEVUAN: &[u8] = include_bytes!("../../debian-update-gui/assets/brand/distros/devuan.svg");
const SVG_ANTIX: &[u8] = include_bytes!("../../debian-update-gui/assets/brand/distros/antix.svg");
const SVG_SPARKY: &[u8] = include_bytes!("../../debian-update-gui/assets/brand/distros/sparky.svg");
const SVG_KALI: &[u8] = include_bytes!("../../debian-update-gui/assets/brand/distros/kali.svg");
const SVG_ZORIN: &[u8] = include_bytes!("../../debian-update-gui/assets/brand/distros/zorin.svg");
const SVG_GENERIC_LINUX: &[u8] =
    include_bytes!("../../debian-update-gui/assets/brand/distros/generic-linux.svg");

/// Returns the embedded full-color SVG bytes for `kind`.
#[must_use]
pub const fn distro_svg_bytes(kind: DistroKind) -> &'static [u8] {
    match kind {
        DistroKind::Debian => SVG_DEBIAN,
        DistroKind::LinuxMint => SVG_LINUXMINT,
        DistroKind::Lmde => SVG_LMDE,
        DistroKind::PopOs => SVG_POPOS,
        DistroKind::Ubuntu => SVG_UBUNTU,
        DistroKind::Kubuntu => SVG_KUBUNTU,
        DistroKind::Xubuntu => SVG_XUBUNTU,
        DistroKind::Lubuntu => SVG_LUBUNTU,
        DistroKind::UbuntuMate => SVG_UBUNTU_MATE,
        DistroKind::UbuntuBudgie => SVG_UBUNTU_BUDGIE,
        DistroKind::UbuntuStudio => SVG_UBUNTU_STUDIO,
        DistroKind::UbuntuCinnamon => SVG_UBUNTU_CINNAMON,
        DistroKind::UbuntuUnity => SVG_UBUNTU_UNITY,
        DistroKind::UbuntuKylin => SVG_UBUNTU_KYLIN,
        DistroKind::Edubuntu => SVG_EDUBUNTU,
        DistroKind::MxLinux => SVG_MXLINUX,
        DistroKind::Devuan => SVG_DEVUAN,
        DistroKind::AntiX => SVG_ANTIX,
        DistroKind::Sparky => SVG_SPARKY,
        DistroKind::Kali => SVG_KALI,
        DistroKind::Zorin => SVG_ZORIN,
        DistroKind::UnknownDebianLike => SVG_GENERIC_LINUX,
    }
}

/// Rasterizes SVG bytes into a straight RGBA8 `size × size` buffer and immediately drops the
/// `usvg::Tree` so zero vector DOM memory stays resident.
pub fn rasterize_svg(bytes: &[u8], size: u32) -> Option<Rgba> {
    let size = size.max(1);
    let tree = usvg::Tree::from_data(bytes, &usvg::Options::default()).ok()?;
    let mut pixmap = tiny_skia::Pixmap::new(size, size)?;
    let s = tree.size();
    let sx = size as f32 / s.width().max(1.0);
    let sy = size as f32 / s.height().max(1.0);
    resvg::render(&tree, tiny_skia::Transform::from_scale(sx, sy), &mut pixmap.as_mut());
    drop(tree);
    let premul = pixmap.take();
    let mut data = vec![0u8; premul.len()];
    for (src, dst) in premul.chunks_exact(4).zip(data.chunks_exact_mut(4)) {
        let a = src[3];
        if a == 0 {
            continue;
        }
        let af = f32::from(a) / 255.0;
        dst[0] = (f32::from(src[0]) / af).round().clamp(0.0, 255.0) as u8;
        dst[1] = (f32::from(src[1]) / af).round().clamp(0.0, 255.0) as u8;
        dst[2] = (f32::from(src[2]) / af).round().clamp(0.0, 255.0) as u8;
        dst[3] = a;
    }
    Some(Rgba {
        width: size,
        height: size,
        data,
    })
}

/// Blends a straight RGBA pixel `(r, g, b, alpha_0_1)` over the straight RGBA pixel at `dst`.
fn blend_over(dst: &mut [u8], r: f32, g: f32, b: f32, src_a: f32) {
    let sa = src_a.clamp(0.0, 1.0);
    if sa <= 1e-6 {
        return;
    }
    let da = f32::from(dst[3]) / 255.0;
    let out_a = sa + da * (1.0 - sa);
    if out_a <= 1e-6 {
        return;
    }
    let dr = f32::from(dst[0]);
    let dg = f32::from(dst[1]);
    let db = f32::from(dst[2]);
    dst[0] = ((r * sa + dr * da * (1.0 - sa)) / out_a)
        .round()
        .clamp(0.0, 255.0) as u8;
    dst[1] = ((g * sa + dg * da * (1.0 - sa)) / out_a)
        .round()
        .clamp(0.0, 255.0) as u8;
    dst[2] = ((b * sa + db * da * (1.0 - sa)) / out_a)
        .round()
        .clamp(0.0, 255.0) as u8;
    dst[3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
}

/// Shortest distance from point `(px, py)` to line segment `(ax, ay)-(bx, by)`.
fn segment_dist(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let dx = bx - ax;
    let dy = by - ay;
    let len2 = dx * dx + dy * dy;
    let t = if len2 <= 1e-6 {
        0.0
    } else {
        (((px - ax) * dx + (py - ay) * dy) / len2).clamp(0.0, 1.0)
    };
    let cx = ax + t * dx;
    let cy = ay + t * dy;
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
}

/// Composites the Calm Glass lower-right status badge onto `base`:
/// - `pending == false` (Idle / Up to date): Arch-blue `#1793D1` disc with dark ring and crisp check.
/// - `pending == true` (Updates ready): calm red `#E5484D` accent dot/disc with dark ring and crisp down-arrow.
/// Never draws an error badge.
pub fn composite_status_badge(base: &Rgba, pending: bool) -> Rgba {
    let mut out = base.clone();
    let (w, h) = (base.width as f32, base.height as f32);
    let cx = w * 0.76;
    let cy = h * 0.76;
    let outer_r = w * 0.22;
    let ring_w = (w * 0.042).max(1.25);
    let inner_r = (outer_r - ring_w).max(1.0);
    let (fill_r, fill_g, fill_b) = if pending {
        (229.0, 72.0, 77.0) // #E5484D crisp pending accent
    } else {
        (23.0, 147.0, 209.0) // #1793D1 Arch-blue up-to-date badge
    };
    let stroke_half = (outer_r * 0.14).max(0.85);
    for y in 0..base.height {
        for x in 0..base.width {
            let px = x as f32 + 0.5;
            let py = y as f32 + 0.5;
            let d = ((px - cx).powi(2) + (py - cy).powi(2)).sqrt();
            if d > outer_r + 1.0 {
                continue;
            }
            let idx = ((y * base.width + x) * 4) as usize;
            let outer_cov = (outer_r + 0.5 - d).clamp(0.0, 1.0);
            if outer_cov > 0.0 {
                blend_over(&mut out.data[idx..idx + 4], 10.0, 12.0, 17.0, outer_cov);
            }
            let inner_cov = (inner_r + 0.5 - d).clamp(0.0, 1.0);
            if inner_cov > 0.0 {
                blend_over(
                    &mut out.data[idx..idx + 4],
                    fill_r,
                    fill_g,
                    fill_b,
                    inner_cov,
                );
            }
            // Crisp dark glyph inside the badge (check for Idle, down-arrow for Pending).
            let glyph_d = if pending {
                let shaft = segment_dist(
                    px,
                    py,
                    cx,
                    cy - inner_r * 0.48,
                    cx,
                    cy + inner_r * 0.42,
                );
                let left_wing = segment_dist(
                    px,
                    py,
                    cx - inner_r * 0.40,
                    cy + inner_r * 0.06,
                    cx,
                    cy + inner_r * 0.46,
                );
                let right_wing = segment_dist(
                    px,
                    py,
                    cx + inner_r * 0.40,
                    cy + inner_r * 0.06,
                    cx,
                    cy + inner_r * 0.46,
                );
                shaft.min(left_wing).min(right_wing)
            } else {
                let leg1 = segment_dist(
                    px,
                    py,
                    cx - inner_r * 0.44,
                    cy + inner_r * 0.02,
                    cx - inner_r * 0.10,
                    cy + inner_r * 0.36,
                );
                let leg2 = segment_dist(
                    px,
                    py,
                    cx - inner_r * 0.10,
                    cy + inner_r * 0.36,
                    cx + inner_r * 0.48,
                    cy - inner_r * 0.34,
                );
                leg1.min(leg2)
            };
            let glyph_cov = (stroke_half + 0.5 - glyph_d).clamp(0.0, 1.0) * inner_cov;
            if glyph_cov > 0.0 {
                blend_over(&mut out.data[idx..idx + 4], 10.0, 12.0, 17.0, glyph_cov);
            }
        }
    }
    out
}

/// Straight (non-premultiplied) RGBA8 image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rgba {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// `width * height * 4` bytes.
    pub data: Vec<u8>,
}

/// ARGB32 pixmap in network byte order (A, R, G, B per pixel), as the SNI protocol wants it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pixmap {
    /// Width in pixels.
    pub width: i32,
    /// Height in pixels.
    pub height: i32,
    /// ARGB bytes.
    pub data: Vec<u8>,
}

/// Decodes PNG bytes (any colour type and depth) to RGBA8. `None` for invalid PNGs.
pub fn decode_png(bytes: &[u8]) -> Option<Rgba> {
    let mut dec = png::Decoder::new(std::io::Cursor::new(bytes));
    dec.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = dec.read_info().ok()?;
    let mut buf = vec![0u8; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buf).ok()?;
    buf.truncate(info.buffer_size());
    let n = (info.width as usize).checked_mul(info.height as usize)?;
    let data = match info.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::Rgb => buf
            .chunks_exact(3)
            .flat_map(|p| [p[0], p[1], p[2], 255])
            .collect(),
        png::ColorType::GrayscaleAlpha => buf
            .chunks_exact(2)
            .flat_map(|p| [p[0], p[0], p[0], p[1]])
            .collect(),
        png::ColorType::Grayscale => buf.iter().flat_map(|g| [*g, *g, *g, 255]).collect(),
        png::ColorType::Indexed => return None,
    };
    (data.len() == n * 4 && n > 0).then_some(Rgba {
        width: info.width,
        height: info.height,
        data,
    })
}

/// Premultiplied alpha float image, computed once per source image.
pub struct Premul {
    width: u32,
    height: u32,
    data: Vec<f32>,
}

/// Premultiplies `src` so transparent edges do not bleed colour when resampled.
pub fn premultiply(src: &Rgba) -> Premul {
    let mut pre = vec![0f32; src.width as usize * src.height as usize * 4];
    for (i, p) in src.data.chunks_exact(4).enumerate() {
        let a = f32::from(p[3]) / 255.0;
        pre[i * 4] = f32::from(p[0]) * a;
        pre[i * 4 + 1] = f32::from(p[1]) * a;
        pre[i * 4 + 2] = f32::from(p[2]) * a;
        pre[i * 4 + 3] = f32::from(p[3]);
    }
    Premul {
        width: src.width,
        height: src.height,
        data: pre,
    }
}

/// Area-averaging resample with premultiplied alpha.
pub fn resample(src: &Rgba, dw: u32, dh: u32) -> Rgba {
    resample_pre(&premultiply(src), dw, dh)
}

/// [`resample`] of an already premultiplied image.
pub fn resample_pre(src: &Premul, dw: u32, dh: u32) -> Rgba {
    let (sw, sh) = (src.width as usize, src.height as usize);
    let (dw, dh) = (dw.max(1) as usize, dh.max(1) as usize);
    let pre = &src.data;
    let weights = |s: usize, d: usize| -> Vec<Vec<(usize, f32)>> {
        let ratio = s as f32 / d as f32;
        (0..d)
            .map(|o| {
                let (a, b) = (o as f32 * ratio, (o + 1) as f32 * ratio);
                let (first, last) = (a.floor() as usize, (b.ceil() as usize).min(s));
                (first..last)
                    .filter_map(|i| {
                        let w = b.min((i + 1) as f32) - a.max(i as f32);
                        (w > 0.0).then_some((i, w / ratio))
                    })
                    .collect()
            })
            .collect()
    };
    let (wx, wy) = (weights(sw, dw), weights(sh, dh));
    let mut mid = vec![0f32; dw * sh * 4];
    for y in 0..sh {
        for (ox, taps) in wx.iter().enumerate() {
            let mut acc = [0f32; 4];
            for (ix, w) in taps {
                let s = (y * sw + ix) * 4;
                for (c, a) in acc.iter_mut().enumerate() {
                    *a += pre[s + c] * w;
                }
            }
            mid[(y * dw + ox) * 4..(y * dw + ox) * 4 + 4].copy_from_slice(&acc);
        }
    }
    let mut out = vec![0u8; dw * dh * 4];
    for (oy, taps) in wy.iter().enumerate() {
        for ox in 0..dw {
            let mut acc = [0f32; 4];
            for (iy, w) in taps {
                let s = (iy * dw + ox) * 4;
                for (c, a) in acc.iter_mut().enumerate() {
                    *a += mid[s + c] * w;
                }
            }
            let a = acc[3];
            let o = (oy * dw + ox) * 4;
            if a > 0.0 {
                for c in 0..3 {
                    out[o + c] = (acc[c] * 255.0 / a).round().clamp(0.0, 255.0) as u8;
                }
            }
            out[o + 3] = a.round().clamp(0.0, 255.0) as u8;
        }
    }
    Rgba {
        width: dw as u32,
        height: dh as u32,
        data: out,
    }
}

/// Scales `src` to `factor` of the canvas and centres it on a transparent `canvas` x `canvas` ARGB32 pixmap.
pub fn on_canvas(src: &Rgba, canvas: u32, factor: f32) -> Pixmap {
    on_canvas_pre(&premultiply(src), canvas, factor)
}

/// [`on_canvas`] of an already premultiplied image.
pub fn on_canvas_pre(src: &Premul, canvas: u32, factor: f32) -> Pixmap {
    let c = canvas.max(1);
    let target = ((c as f32 * factor) as u32).max(1);
    let scale = (target as f32 / src.width as f32).min(target as f32 / src.height as f32);
    let (w, h) = (
        ((src.width as f32 * scale) as u32).max(1),
        ((src.height as f32 * scale) as u32).max(1),
    );
    let small = resample_pre(src, w, h);
    let (ox, oy) = ((c - w.min(c)) / 2, (c - h.min(c)) / 2);
    let mut argb = vec![0u8; (c * c * 4) as usize];
    for y in 0..h.min(c) {
        for x in 0..w.min(c) {
            let s = ((y * w + x) * 4) as usize;
            let d = (((y + oy) * c + (x + ox)) * 4) as usize;
            argb[d] = small.data[s + 3];
            argb[d + 1] = small.data[s];
            argb[d + 2] = small.data[s + 1];
            argb[d + 3] = small.data[s + 2];
        }
    }
    Pixmap {
        width: c as i32,
        height: c as i32,
        data: argb,
    }
}

/// Marker file identifying an artwork folder.
pub const MARKER: &str = "debian-update-ok.png";
/// Installed 2.0 artwork folder.
pub const INSTALLED_DIR: &str = "/usr/share/debian-update/assets";
/// Installed 2.0 tray artwork subfolder.
pub const INSTALLED_TRAY_DIR: &str = "/usr/share/debian-update/assets/tray";
/// Installed 1.0 hicolor icons folder.
pub const INSTALLED_HICOLOR_DIR: &str = "/usr/share/icons/hicolor/128x128/apps";

/// Searches for an on-disk artwork folder (installed paths, dev checkout next to binary, or repo `assets/`).
pub fn asset_dir(exe_dir: Option<&Path>, has_marker: &dyn Fn(&Path) -> bool) -> Option<PathBuf> {
    let mut cands = vec![
        PathBuf::from(INSTALLED_TRAY_DIR),
        PathBuf::from(INSTALLED_DIR),
        PathBuf::from(INSTALLED_HICOLOR_DIR),
    ];
    if let Some(d) = exe_dir {
        for up in d.ancestors().take(4) {
            cands.push(up.join("assets").join("tray"));
        }
        for up in d.ancestors().take(4) {
            cands.push(up.join("assets"));
        }
    }
    cands.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets"));
    cands.into_iter().find(|c| has_marker(&c.join(MARKER)))
}

/// Strobe folder: the 32-frame set, else the 24-frame set.
pub fn strobe_dir(assets: &Path) -> Option<PathBuf> {
    ["checking-strobe-32", "checking-strobe-24"]
        .iter()
        .map(|n| assets.join(n))
        .find(|p| p.is_dir())
}

/// Sorted `*.png` files of a folder.
pub fn png_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "png"))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Scale factors of a status icon: 100%, 87.5%, 75%.
pub const SCALE_FACTORS: [f32; 3] = [1.0, 0.875, 0.75];

/// One status picture at the three pulse scales, each at every tray size.
pub type Scaled = [Sized; 3];

/// All pictures the tray can show.
pub struct IconSet {
    /// Up to date.
    pub ok: Scaled,
    /// Pending updates / attention.
    pub pending: Scaled,
    /// Optional `debian-update-reboot.png` (falls back to `pending` when `None`).
    pub reboot: Option<Scaled>,
    /// Optional `debian-update-error.png` (falls back to `checking`, then `pending`).
    pub error: Option<Scaled>,
    /// Optional `debian-update-checking.png`.
    pub checking: Option<Scaled>,
    /// Strobe frames in order (falls back to single `checking` frame when absent).
    pub strobe: Vec<Sized>,
    /// File path for ok notification icon, if on disk.
    pub ok_file: Option<PathBuf>,
    /// File path for pending notification icon, if on disk.
    pub pending_file: Option<PathBuf>,
}

/// The themed symbolic icon of a frame (`tray_symbolic`).
pub fn symbolic_name(frame: Frame) -> &'static str {
    match frame {
        Frame::Strobe(_) => "debian-update-checking-symbolic",
        Frame::Status { kind, .. } => match kind {
            Kind::Ok => "debian-update-ok-symbolic",
            Kind::Pending => "debian-update-pending-symbolic",
            Kind::Reboot => "debian-update-reboot-symbolic",
            Kind::Error => "debian-update-error-symbolic",
        },
    }
}

/// Index into a [`Scaled`] for a pulse scale of 100, 87 or 75 percent.
pub fn scale_index(scale: u8) -> usize {
    match scale {
        75 => 2,
        87 => 1,
        _ => 0,
    }
}

fn all_sizes(src: &Premul, factor: f32) -> Sized {
    TRAY_SIZES
        .iter()
        .map(|&c| on_canvas_pre(src, c, factor))
        .collect()
}

fn scale_bytes(bytes: &[u8]) -> Option<Scaled> {
    let src = premultiply(&decode_png(bytes)?);
    Some(SCALE_FACTORS.map(|f| all_sizes(&src, f)))
}

fn load_scaled(file: &Path) -> Option<Scaled> {
    scale_bytes(&std::fs::read(file).ok()?)
}

/// Number of frames synthesized for the smooth red-to-white-with-glow checking breath
/// (32 frames at `STROBE_MICROS = 109_375 µs` = 3.5 s sinusoidal cycle, 0.29 Hz).
pub const BREATH_FRAMES: usize = 32;

fn box_blur_h(src: &[f32], dst: &mut [f32], w: usize, h: usize, r: usize) {
    let inv = 1.0 / (2 * r + 1) as f32;
    for y in 0..h {
        let row = y * w;
        let mut acc = 0.0f32;
        for dx in 0..=r {
            acc += src[row + dx.min(w - 1)];
        }
        acc += src[row] * r as f32;
        for x in 0..w {
            dst[row + x] = acc * inv;
            let add_x = (x + r + 1).min(w - 1);
            let sub_x = x.saturating_sub(r);
            acc += src[row + add_x] - src[row + sub_x];
        }
    }
}

fn box_blur_v(src: &[f32], dst: &mut [f32], w: usize, h: usize, r: usize) {
    let inv = 1.0 / (2 * r + 1) as f32;
    for x in 0..w {
        let mut acc = 0.0f32;
        for dy in 0..=r {
            acc += src[dy.min(h - 1) * w + x];
        }
        acc += src[x] * r as f32;
        for y in 0..h {
            dst[y * w + x] = acc * inv;
            let add_y = (y + r + 1).min(h - 1);
            let sub_y = y.saturating_sub(r);
            acc += src[add_y * w + x] - src[sub_y * w + x];
        }
    }
}

fn gaussian_blur_alpha(base: &Rgba) -> Vec<f32> {
    let (w, h) = (base.width as usize, base.height as usize);
    let mut cur: Vec<f32> = base
        .data
        .chunks_exact(4)
        .map(|p| f32::from(p[3]) / 255.0)
        .collect();
    let r = ((w.max(h) as f32 * 0.05).round() as usize).max(1);
    if w < 2 || h < 2 {
        return cur;
    }
    let mut tmp = vec![0.0f32; w * h];
    for _ in 0..3 {
        box_blur_h(&cur, &mut tmp, w, h, r);
        box_blur_v(&tmp, &mut cur, w, h, r);
    }
    cur
}

/// Synthesizes a 32-frame, epilepsy-safe sinusoidal breathing animation between `base`
/// (original colours) and a pure-white version of `base` backed by a soft white glow.
pub fn synthesize_checking_strobe(base: &Rgba) -> Vec<Sized> {
    let glow_mask = gaussian_blur_alpha(base);
    let n = (base.width as usize) * (base.height as usize);
    let mut frames = Vec::with_capacity(BREATH_FRAMES);
    for i in 0..BREATH_FRAMES {
        let phase =
            0.5 - 0.5 * (std::f32::consts::TAU * (i as f32) / (BREATH_FRAMES as f32)).cos();
        let mut data = vec![0u8; n * 4];
        for px in 0..n {
            let s = px * 4;
            let fg_a = f32::from(base.data[s + 3]) / 255.0;
            let bg_a = (glow_mask[px] * 1.55 * phase).clamp(0.0, 0.90);
            let out_a = fg_a + bg_a * (1.0 - fg_a);
            if out_a <= 1e-6 {
                continue;
            }
            let fg_r = f32::from(base.data[s]) + (255.0 - f32::from(base.data[s])) * phase;
            let fg_g = f32::from(base.data[s + 1]) + (255.0 - f32::from(base.data[s + 1])) * phase;
            let fg_b = f32::from(base.data[s + 2]) + (255.0 - f32::from(base.data[s + 2])) * phase;
            let bg_weight = bg_a * (1.0 - fg_a);
            let out_r = (fg_r * fg_a + 255.0 * bg_weight) / out_a;
            let out_g = (fg_g * fg_a + 255.0 * bg_weight) / out_a;
            let out_b = (fg_b * fg_a + 255.0 * bg_weight) / out_a;
            data[s] = out_r.round().clamp(0.0, 255.0) as u8;
            data[s + 1] = out_g.round().clamp(0.0, 255.0) as u8;
            data[s + 2] = out_b.round().clamp(0.0, 255.0) as u8;
            data[s + 3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
        }
        let frame_rgba = Rgba {
            width: base.width,
            height: base.height,
            data,
        };
        frames.push(all_sizes(&premultiply(&frame_rgba), 1.0));
    }
    frames
}

/// Synthesizes the approved 32-frame monochrome checking breath transitioning smoothly from
/// crisp White Glow (`#FFFFFF` + soft white halo) to calm Charcoal (`#343B46`, zero halo) and
/// back over 3.5 s (`BREATH_FRAMES` = 32, zero error badge).
pub fn synthesize_mono_checking_strobe(base: &Rgba) -> Vec<Sized> {
    const CHARCOAL: [f32; 3] = [52.0, 59.0, 70.0]; // #343B46
    let glow_mask = gaussian_blur_alpha(base);
    let n = (base.width as usize) * (base.height as usize);
    let mut frames = Vec::with_capacity(BREATH_FRAMES);
    for i in 0..BREATH_FRAMES {
        // 0.0 = peak white glow, 1.0 = peak charcoal (matching CSS 0%/100% white -> 50% charcoal).
        let charcoal_phase =
            0.5 - 0.5 * (std::f32::consts::TAU * (i as f32) / (BREATH_FRAMES as f32)).cos();
        let glow_phase = 1.0 - charcoal_phase;
        let mut data = vec![0u8; n * 4];
        for px in 0..n {
            let s = px * 4;
            let fg_a = (f32::from(base.data[s + 3]) / 255.0) * (1.0 - 0.08 * charcoal_phase);
            let bg_a = (glow_mask[px] * 1.55 * glow_phase).clamp(0.0, 0.90);
            let out_a = fg_a + bg_a * (1.0 - fg_a);
            if out_a <= 1e-6 {
                continue;
            }
            let fg_r = 255.0 + (CHARCOAL[0] - 255.0) * charcoal_phase;
            let fg_g = 255.0 + (CHARCOAL[1] - 255.0) * charcoal_phase;
            let fg_b = 255.0 + (CHARCOAL[2] - 255.0) * charcoal_phase;
            let bg_weight = bg_a * (1.0 - fg_a);
            let out_r = (fg_r * fg_a + 255.0 * bg_weight) / out_a;
            let out_g = (fg_g * fg_a + 255.0 * bg_weight) / out_a;
            let out_b = (fg_b * fg_a + 255.0 * bg_weight) / out_a;
            data[s] = out_r.round().clamp(0.0, 255.0) as u8;
            data[s + 1] = out_g.round().clamp(0.0, 255.0) as u8;
            data[s + 2] = out_b.round().clamp(0.0, 255.0) as u8;
            data[s + 3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
        }
        let frame_rgba = Rgba {
            width: base.width,
            height: base.height,
            data,
        };
        frames.push(all_sizes(&premultiply(&frame_rgba), 1.0));
    }
    frames
}

impl IconSet {
    /// Decodes the built-in embedded `assets/debian-update-{ok,pending,checking}.png`.
    pub fn embedded() -> Option<IconSet> {
        let ok = scale_bytes(EMBEDDED_OK)?;
        let pending = scale_bytes(EMBEDDED_PENDING)?;
        let checking_rgba = decode_png(EMBEDDED_CHECKING);
        let checking = checking_rgba
            .as_ref()
            .map(|src| SCALE_FACTORS.map(|f| all_sizes(&premultiply(src), f)));
        let strobe = checking_rgba
            .as_ref()
            .map(synthesize_checking_strobe)
            .unwrap_or_default();
        Some(IconSet {
            ok,
            pending,
            reboot: None,
            error: None,
            checking,
            strobe,
            ok_file: None,
            pending_file: None,
        })
    }

    /// Loads icons from an on-disk `assets` folder. Returns `None` when required `ok`/`pending`
    /// files on disk are missing or invalid.
    pub fn load(assets: &Path) -> Option<IconSet> {
        let ok_file = assets.join(MARKER);
        let pending_file = assets.join("debian-update-pending.png");
        let strobe: Vec<Sized> = strobe_dir(assets)
            .map(|d| png_files(&d))
            .unwrap_or_default()
            .iter()
            .filter_map(|p| std::fs::read(p).ok())
            .filter_map(|b| decode_png(&b))
            .map(|s| all_sizes(&premultiply(&s), 1.0))
            .collect();
        let checking_rgba = std::fs::read(assets.join("debian-update-checking.png"))
            .ok()
            .and_then(|b| decode_png(&b))
            .or_else(|| decode_png(EMBEDDED_CHECKING));
        let checking = checking_rgba
            .as_ref()
            .map(|src| SCALE_FACTORS.map(|f| all_sizes(&premultiply(src), f)));
        let strobe = if strobe.is_empty() {
            checking_rgba
                .as_ref()
                .map(synthesize_checking_strobe)
                .unwrap_or_default()
        } else {
            strobe
        };
        Some(IconSet {
            ok: load_scaled(&ok_file)?,
            pending: load_scaled(&pending_file)?,
            reboot: load_scaled(&assets.join("debian-update-reboot.png")),
            error: load_scaled(&assets.join("debian-update-error.png")),
            strobe,
            checking,
            ok_file: Some(ok_file),
            pending_file: Some(pending_file),
        })
    }

    /// Rasterizes a non-Debian distro's full-color SVG once at startup into `Idle`, `Pending`,
    /// and 32-frame `Checking` strobe pixmaps (dropping the `usvg::Tree` immediately; zero error
    /// badge).
    pub fn from_distro_svg(kind: DistroKind) -> Option<IconSet> {
        let base = rasterize_svg(distro_svg_bytes(kind), TRAY_SIZE)?;
        let ok_rgba = composite_status_badge(&base, false);
        let pending_rgba = composite_status_badge(&base, true);
        let ok = SCALE_FACTORS.map(|f| all_sizes(&premultiply(&ok_rgba), f));
        let pending = SCALE_FACTORS.map(|f| all_sizes(&premultiply(&pending_rgba), f));
        let checking = Some(SCALE_FACTORS.map(|f| all_sizes(&premultiply(&base), f)));
        let strobe = synthesize_checking_strobe(&base);
        Some(IconSet {
            ok,
            pending,
            reboot: None,
            error: None,
            checking,
            strobe,
            ok_file: None,
            pending_file: None,
        })
    }

    /// Resolves the icon set for `kind`:
    /// - On `DistroKind::Debian`, keeps the exact untouched on-disk or embedded Debian PNGs.
    /// - On non-Debian distros, rasterizes the distro's full-color SVG once at startup.
    pub fn for_distro(kind: DistroKind, assets: Option<&Path>) -> Option<IconSet> {
        if kind.is_pure_debian() {
            assets.and_then(Self::load).or_else(Self::embedded)
        } else {
            Self::from_distro_svg(kind)
        }
    }

    /// Loads icons for the detected host distribution: untouched Debian PNGs on Debian, or
    /// startup-rasterized full-color distro SVG on non-Debian distros.
    pub fn load_or_embedded(assets: Option<&Path>) -> Option<IconSet> {
        let kind = DistroProfile::detect_with_sources(&SysRoot::real(), None).kind;
        Self::for_distro(kind, assets)
    }

    /// The picture of a status at a pulse scale (75, 87 or 100).
    /// Fallbacks: `reboot -> pending`, `error -> checking -> pending`.
    pub fn status(&self, kind: Kind, scale: u8) -> &[Pixmap] {
        let i = scale_index(scale);
        let set: &Scaled = match kind {
            Kind::Ok => &self.ok,
            Kind::Pending => &self.pending,
            Kind::Reboot => self.reboot.as_ref().unwrap_or(&self.pending),
            Kind::Error => self
                .error
                .as_ref()
                .or(self.checking.as_ref())
                .unwrap_or(&self.pending),
        };
        &set[i]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::testkit::TempDir;

    fn encode(w: u32, h: u32, color: png::ColorType, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut out, w, h);
            enc.set_color(color);
            enc.set_depth(png::BitDepth::Eight);
            let mut w = enc.write_header().expect("header");
            w.write_image_data(data).expect("data");
        }
        out
    }

    fn flat(rgba: [u8; 4]) -> Vec<u8> {
        let px: Vec<u8> = rgba.iter().copied().cycle().take(16 * 16 * 4).collect();
        encode(16, 16, png::ColorType::Rgba, &px)
    }

    fn solid(w: u32, h: u32, px: [u8; 4]) -> Rgba {
        Rgba {
            width: w,
            height: h,
            data: px
                .iter()
                .copied()
                .cycle()
                .take((w * h * 4) as usize)
                .collect(),
        }
    }

    fn red(p: &[Pixmap]) -> u8 {
        let p = &p[0];
        let i = ((p.height / 2 * p.width + p.width / 2) * 4) as usize;
        p.data[i + 1]
    }

    const OK: [u8; 4] = [0, 200, 0, 255];
    const PENDING: [u8; 4] = [230, 160, 0, 255];
    const CHECKING: [u8; 4] = [0, 100, 230, 255];
    const REBOOT: [u8; 4] = [200, 0, 200, 255];
    const ERROR: [u8; 4] = [220, 0, 0, 255];

    fn write_set(dir: &Path, with_optional: bool, strobe_frames: usize) {
        std::fs::create_dir_all(dir).expect("dir");
        let w = |name: &str, c: [u8; 4]| std::fs::write(dir.join(name), flat(c)).expect("write");
        w("debian-update-ok.png", OK);
        w("debian-update-pending.png", PENDING);
        w("debian-update-checking.png", CHECKING);
        if with_optional {
            w("debian-update-reboot.png", REBOOT);
            w("debian-update-error.png", ERROR);
        }
        if strobe_frames > 0 {
            let s = dir.join("checking-strobe-32");
            std::fs::create_dir_all(&s).expect("dir");
            for i in 1..=strobe_frames {
                std::fs::write(
                    s.join(format!("frame_{i:02}.png")),
                    flat([i as u8, 100, 230, 255]),
                )
                .expect("frame");
            }
        }
    }

    #[test]
    fn embedded_assets_decode_and_scale_to_all_tray_sizes() {
        let set = IconSet::embedded().expect("embedded icons must decode");
        let edges = |v: &[Pixmap]| v.iter().map(|p| (p.width, p.height)).collect::<Vec<_>>();
        let want = vec![(64, 64), (44, 44), (32, 32), (22, 22)];
        for scale in [100, 87, 75] {
            for kind in [Kind::Ok, Kind::Pending, Kind::Reboot, Kind::Error] {
                assert_eq!(edges(set.status(kind, scale)), want);
            }
        }
        assert_eq!(set.strobe.len(), BREATH_FRAMES);
        assert_eq!(edges(&set.strobe[0]), want);
        assert_eq!(edges(&set.strobe[BREATH_FRAMES / 2]), want);
    }

    #[test]
    fn checking_breath_strobe_crossfades_to_white_with_glow_and_back() {
        let mut base = Rgba {
            width: 32,
            height: 32,
            data: vec![0u8; 32 * 32 * 4],
        };
        // Solid crimson square in the center (12..20, 12..20)
        for y in 12..20 {
            for x in 12..20 {
                let idx = (y * 32 + x) * 4;
                base.data[idx..idx + 4].copy_from_slice(&[168, 0, 48, 255]);
            }
        }
        let frames = synthesize_checking_strobe(&base);
        assert_eq!(frames.len(), BREATH_FRAMES);

        // At 64x64 canvas, center pixel (32, 32) is crimson at frame 0 and pure white at peak frame 16.
        let px_at = |frame: usize, x: usize, y: usize| -> [u8; 4] {
            let pm = &frames[frame][0];
            let i = (y * pm.width as usize + x) * 4;
            [pm.data[i], pm.data[i + 1], pm.data[i + 2], pm.data[i + 3]]
        };
        let c0 = px_at(0, 32, 32);
        let c16 = px_at(16, 32, 32);
        assert_eq!(c0[0], 255);
        assert!(c0[1] > 150 && c0[2] < 10, "frame 0 center should be crimson: {c0:?}");
        assert_eq!(c16, [255, 255, 255, 255], "peak frame 16 center should be pure white");

        // Halo pixel outside the square (18, 32) is transparent at frame 0 and glowing white at frame 16.
        let halo0 = px_at(0, 20, 32);
        let halo16 = px_at(16, 20, 32);
        assert_eq!(halo0[0], 0, "no glow at frame 0: {halo0:?}");
        assert!(halo16[0] > 20 && halo16[1] == 255 && halo16[2] == 255 && halo16[3] == 255,
            "soft white glow expected outside swirl at frame 16: {halo16:?}");
    }

    #[test]
    fn repo_assets_directory_loads_and_overrides_embedded() {
        let repo_assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets");
        let set = IconSet::load(&repo_assets).expect("repo assets");
        assert!(set.ok_file.is_some());
        assert!(set.pending_file.is_some());
        assert_eq!(set.status(Kind::Ok, 100).len(), 4);
    }

    #[test]
    fn decodes_rgba_rgb_and_gray_and_rejects_garbage() {
        let rgba = encode(2, 1, png::ColorType::Rgba, &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            decode_png(&rgba).expect("rgba").data,
            vec![1, 2, 3, 4, 5, 6, 7, 8]
        );
        let rgb = encode(1, 1, png::ColorType::Rgb, &[9, 8, 7]);
        assert_eq!(decode_png(&rgb).expect("rgb").data, vec![9, 8, 7, 255]);
        let gray = encode(1, 1, png::ColorType::Grayscale, &[200]);
        assert_eq!(decode_png(&gray).expect("g").data, vec![200, 200, 200, 255]);
        let ga = encode(1, 1, png::ColorType::GrayscaleAlpha, &[10, 20]);
        assert_eq!(decode_png(&ga).expect("ga").data, vec![10, 10, 10, 20]);
        assert!(decode_png(b"not a png").is_none());
        assert!(decode_png(&[]).is_none());
    }

    #[test]
    fn resample_preserves_solid_and_transparent_edges() {
        let r = resample(&solid(8, 8, [10, 200, 30, 255]), 4, 4);
        assert!(r.data.chunks_exact(4).all(|p| p == [10, 200, 30, 255]));

        let mut src = solid(2, 1, [255, 0, 0, 0]);
        src.data[4..8].copy_from_slice(&[0, 0, 255, 255]);
        let r = resample(&src, 1, 1);
        assert_eq!(&r.data[0..3], &[0, 0, 255]);
        assert_eq!(r.data[3], 128);
    }

    #[test]
    fn full_set_and_fallbacks_and_strobe_order() {
        let d = TempDir::new("du-tray-icons-full").expect("dir");
        write_set(d.path(), true, 32);
        let set = IconSet::load(d.path()).expect("set");
        assert_eq!(set.strobe.len(), 32);
        assert_eq!(red(&set.strobe[0]), 1);
        assert_eq!(red(&set.strobe[31]), 32);
        assert_eq!(red(set.status(Kind::Ok, 100)), 0);
        assert_eq!(red(set.status(Kind::Pending, 100)), PENDING[0]);
        assert_eq!(red(set.status(Kind::Reboot, 100)), REBOOT[0]);
        assert_eq!(red(set.status(Kind::Error, 100)), ERROR[0]);

        let fb = TempDir::new("du-tray-icons-fb").expect("dir");
        write_set(fb.path(), false, 0);
        let set_fb = IconSet::load(fb.path()).expect("set");
        assert_eq!(red(set_fb.status(Kind::Reboot, 100)), PENDING[0]);
        assert_eq!(red(set_fb.status(Kind::Error, 100)), CHECKING[0]);
        assert_eq!(set_fb.strobe.len(), BREATH_FRAMES);
    }

    #[test]
    fn missing_or_broken_disk_art_falls_back_when_load_or_embedded() {
        let d = TempDir::new("du-tray-icons-none").expect("dir");
        assert!(IconSet::load(d.path()).is_none());
        std::fs::write(d.path().join("debian-update-ok.png"), b"junk").expect("w");
        std::fs::write(d.path().join("debian-update-pending.png"), b"junk").expect("w");
        assert!(IconSet::load(d.path()).is_none());
        assert!(IconSet::load_or_embedded(Some(d.path())).is_some());
    }

    #[test]
    fn asset_dir_search_order_and_symbolic_names() {
        let exe = Path::new("/dev/repo/target/debug");
        assert_eq!(
            asset_dir(Some(exe), &|p| {
                p == Path::new("/dev/repo/assets/debian-update-ok.png")
            }),
            Some(PathBuf::from("/dev/repo/assets"))
        );
        assert_eq!(
            asset_dir(Some(exe), &|_| true),
            Some(PathBuf::from(INSTALLED_TRAY_DIR))
        );
        assert_eq!(asset_dir(None, &|_| false), None);

        let names = [
            symbolic_name(Frame::Status {
                kind: Kind::Ok,
                scale: 100,
            }),
            symbolic_name(Frame::Status {
                kind: Kind::Pending,
                scale: 87,
            }),
            symbolic_name(Frame::Status {
                kind: Kind::Reboot,
                scale: 75,
            }),
            symbolic_name(Frame::Status {
                kind: Kind::Error,
                scale: 100,
            }),
            symbolic_name(Frame::Strobe(0)),
        ];
        let mut uniq = names.to_vec();
        uniq.sort_unstable();
        uniq.dedup();
        assert_eq!(uniq.len(), 5);
        assert!(names.iter().all(|n| n.ends_with("-symbolic")));
    }

    #[test]
    fn distro_icon_set_keeps_debian_untouched_and_rasterizes_all_21_non_debian_svgs() {
        let deb_embedded = IconSet::embedded().expect("embedded debian");
        let deb_distro = IconSet::for_distro(DistroKind::Debian, None).expect("debian distro");
        assert_eq!(
            deb_distro.status(Kind::Ok, 100),
            deb_embedded.status(Kind::Ok, 100),
            "Debian must use exact untouched embedded PNGs"
        );
        assert_eq!(
            deb_distro.status(Kind::Pending, 100),
            deb_embedded.status(Kind::Pending, 100),
            "Debian must use exact untouched embedded pending PNG"
        );

        let non_debian = [
            DistroKind::MxLinux,
            DistroKind::Lmde,
            DistroKind::LinuxMint,
            DistroKind::Devuan,
            DistroKind::AntiX,
            DistroKind::Sparky,
            DistroKind::Kali,
            DistroKind::Zorin,
            DistroKind::Ubuntu,
            DistroKind::Kubuntu,
            DistroKind::Xubuntu,
            DistroKind::Lubuntu,
            DistroKind::UbuntuMate,
            DistroKind::UbuntuBudgie,
            DistroKind::UbuntuStudio,
            DistroKind::UbuntuCinnamon,
            DistroKind::UbuntuUnity,
            DistroKind::UbuntuKylin,
            DistroKind::Edubuntu,
            DistroKind::PopOs,
            DistroKind::UnknownDebianLike,
        ];
        let want_edges = vec![(64, 64), (44, 44), (32, 32), (22, 22)];
        for kind in non_debian {
            let set = IconSet::for_distro(kind, None)
                .unwrap_or_else(|| panic!("{kind:?} SVG icon set must rasterize"));
            assert!(set.error.is_none(), "{kind:?} must have zero error badge");
            assert_eq!(set.strobe.len(), BREATH_FRAMES);
            for scale in [100, 87, 75] {
                let ok_edges: Vec<_> = set
                    .status(Kind::Ok, scale)
                    .iter()
                    .map(|p| (p.width, p.height))
                    .collect();
                assert_eq!(ok_edges, want_edges, "{kind:?} ok edges");
                let pend_edges: Vec<_> = set
                    .status(Kind::Pending, scale)
                    .iter()
                    .map(|p| (p.width, p.height))
                    .collect();
                assert_eq!(pend_edges, want_edges, "{kind:?} pending edges");
            }
            assert_ne!(
                set.status(Kind::Ok, 100)[0].data,
                set.status(Kind::Pending, 100)[0].data,
                "{kind:?} Idle and Pending badges must differ"
            );
        }
    }

    #[test]
    fn mono_checking_breath_transitions_from_white_glow_to_charcoal() {
        let mut base = Rgba {
            width: 32,
            height: 32,
            data: vec![0u8; 32 * 32 * 4],
        };
        for y in 12..20 {
            for x in 12..20 {
                let idx = (y * 32 + x) * 4;
                base.data[idx..idx + 4].copy_from_slice(&[255, 255, 255, 255]);
            }
        }
        let frames = synthesize_mono_checking_strobe(&base);
        assert_eq!(frames.len(), BREATH_FRAMES);
        let px_at = |frame: usize, x: usize, y: usize| -> [u8; 4] {
            let pm = &frames[frame][0];
            let i = (y * pm.width as usize + x) * 4;
            [pm.data[i], pm.data[i + 1], pm.data[i + 2], pm.data[i + 3]]
        };
        // Frame 0: crisp pure white center + visible white glow outside.
        assert_eq!(px_at(0, 32, 32), [255, 255, 255, 255]);
        let halo0 = px_at(0, 20, 32);
        assert!(halo0[0] > 20 && halo0[1] == 255 && halo0[2] == 255 && halo0[3] == 255);
        // Frame 16 (mid-cycle): calm charcoal (#343B46) center + zero glow outside.
        let mid = px_at(16, 32, 32);
        assert!(mid[1] <= 60 && mid[2] <= 68 && mid[3] <= 78, "mid={mid:?}");
        let halo16 = px_at(16, 20, 32);
        assert_eq!(halo16[0], 0, "charcoal phase must have zero halo: {halo16:?}");
    }
}
