//! Images drawn at exact device pixels: a PNG is resampled, an SVG is rasterised at
//! `size × pixels_per_point`, and both are redone only when that pixel size changes.
//!
//! Copied from Norse HyprSettings (`10_HyprSettings/crates/norsehyprsettings/src/crisp.rs`,
//! `CrispImage` and `ThemedImage`, 2026-11-21). The PNG is decoded with the `png` crate and shrunk
//! with a box filter here, instead of the `image` crate's Lanczos3, to keep the dependency tree
//! small; the logo is only ever made smaller.

use debian_update_core::distro::DistroKind;
use eframe::egui::{self, Rect, Ui, Vec2, pos2, vec2};
use resvg::{tiny_skia, usvg};

/// Untouched Debian swirl logo PNG (kept 100% primary on `DistroKind::Debian`).
const DEBIAN_LOGO_PNG: &[u8] = include_bytes!("../assets/brand/debian-logo.png");
/// Untouched Debian 128x128 app icon PNG (used for runtime window icon on `DistroKind::Debian`).
const DEBIAN_APP_ICON_PNG: &[u8] = include_bytes!("../../../assets/debian-update-ok.png");

/// Approved full-color distro & official Ubuntu flavor SVGs (`viewBox="0 0 48 48"`).
const SVG_DEBIAN: &[u8] = include_bytes!("../assets/brand/distros/debian.svg");
const SVG_LINUXMINT: &[u8] = include_bytes!("../assets/brand/distros/linuxmint.svg");
const SVG_LMDE: &[u8] = include_bytes!("../assets/brand/distros/lmde.svg");
const SVG_POPOS: &[u8] = include_bytes!("../assets/brand/distros/popos.svg");
const SVG_UBUNTU: &[u8] = include_bytes!("../assets/brand/distros/ubuntu.svg");
const SVG_KUBUNTU: &[u8] = include_bytes!("../assets/brand/distros/kubuntu.svg");
const SVG_XUBUNTU: &[u8] = include_bytes!("../assets/brand/distros/xubuntu.svg");
const SVG_LUBUNTU: &[u8] = include_bytes!("../assets/brand/distros/lubuntu.svg");
const SVG_UBUNTU_MATE: &[u8] = include_bytes!("../assets/brand/distros/ubuntu-mate.svg");
const SVG_UBUNTU_BUDGIE: &[u8] = include_bytes!("../assets/brand/distros/ubuntu-budgie.svg");
const SVG_UBUNTU_STUDIO: &[u8] = include_bytes!("../assets/brand/distros/ubuntu-studio.svg");
const SVG_UBUNTU_CINNAMON: &[u8] = include_bytes!("../assets/brand/distros/ubuntu-cinnamon.svg");
const SVG_UBUNTU_UNITY: &[u8] = include_bytes!("../assets/brand/distros/ubuntu-unity.svg");
const SVG_UBUNTU_KYLIN: &[u8] = include_bytes!("../assets/brand/distros/ubuntu-kylin.svg");
const SVG_EDUBUNTU: &[u8] = include_bytes!("../assets/brand/distros/edubuntu.svg");
const SVG_MXLINUX: &[u8] = include_bytes!("../assets/brand/distros/mxlinux.svg");
const SVG_DEVUAN: &[u8] = include_bytes!("../assets/brand/distros/devuan.svg");
const SVG_ANTIX: &[u8] = include_bytes!("../assets/brand/distros/antix.svg");
const SVG_SPARKY: &[u8] = include_bytes!("../assets/brand/distros/sparky.svg");
const SVG_KALI: &[u8] = include_bytes!("../assets/brand/distros/kali.svg");
const SVG_ZORIN: &[u8] = include_bytes!("../assets/brand/distros/zorin.svg");
const SVG_GENERIC_LINUX: &[u8] = include_bytes!("../assets/brand/distros/generic-linux.svg");

/// Embedded wordmark SVGs (`-mork.svg` for dark theme, `-lys.svg` for light theme).
const WM_DEBIAN_MORK: &[u8] = include_bytes!("../assets/brand/debianupdate-wordmark-mork.svg");
const WM_DEBIAN_LYS: &[u8] = include_bytes!("../assets/brand/debianupdate-wordmark-lys.svg");
const WM_MINT_MORK: &[u8] = include_bytes!("../assets/brand/wordmarks/mint-mork.svg");
const WM_MINT_LYS: &[u8] = include_bytes!("../assets/brand/wordmarks/mint-lys.svg");
const WM_POPOS_MORK: &[u8] = include_bytes!("../assets/brand/wordmarks/popos-mork.svg");
const WM_POPOS_LYS: &[u8] = include_bytes!("../assets/brand/wordmarks/popos-lys.svg");
const WM_UBUNTU_MORK: &[u8] = include_bytes!("../assets/brand/wordmarks/ubuntu-mork.svg");
const WM_UBUNTU_LYS: &[u8] = include_bytes!("../assets/brand/wordmarks/ubuntu-lys.svg");
const WM_KUBUNTU_MORK: &[u8] = include_bytes!("../assets/brand/wordmarks/kubuntu-mork.svg");
const WM_KUBUNTU_LYS: &[u8] = include_bytes!("../assets/brand/wordmarks/kubuntu-lys.svg");
const WM_XUBUNTU_MORK: &[u8] = include_bytes!("../assets/brand/wordmarks/xubuntu-mork.svg");
const WM_XUBUNTU_LYS: &[u8] = include_bytes!("../assets/brand/wordmarks/xubuntu-lys.svg");
const WM_LUBUNTU_MORK: &[u8] = include_bytes!("../assets/brand/wordmarks/lubuntu-mork.svg");
const WM_LUBUNTU_LYS: &[u8] = include_bytes!("../assets/brand/wordmarks/lubuntu-lys.svg");
const WM_UBUNTU_MATE_MORK: &[u8] = include_bytes!("../assets/brand/wordmarks/ubuntu-mate-mork.svg");
const WM_UBUNTU_MATE_LYS: &[u8] = include_bytes!("../assets/brand/wordmarks/ubuntu-mate-lys.svg");
const WM_UBUNTU_BUDGIE_MORK: &[u8] =
    include_bytes!("../assets/brand/wordmarks/ubuntu-budgie-mork.svg");
const WM_UBUNTU_BUDGIE_LYS: &[u8] =
    include_bytes!("../assets/brand/wordmarks/ubuntu-budgie-lys.svg");
const WM_UBUNTU_STUDIO_MORK: &[u8] =
    include_bytes!("../assets/brand/wordmarks/ubuntu-studio-mork.svg");
const WM_UBUNTU_STUDIO_LYS: &[u8] =
    include_bytes!("../assets/brand/wordmarks/ubuntu-studio-lys.svg");
const WM_UBUNTU_CINNAMON_MORK: &[u8] =
    include_bytes!("../assets/brand/wordmarks/ubuntu-cinnamon-mork.svg");
const WM_UBUNTU_CINNAMON_LYS: &[u8] =
    include_bytes!("../assets/brand/wordmarks/ubuntu-cinnamon-lys.svg");
const WM_UBUNTU_UNITY_MORK: &[u8] =
    include_bytes!("../assets/brand/wordmarks/ubuntu-unity-mork.svg");
const WM_UBUNTU_UNITY_LYS: &[u8] =
    include_bytes!("../assets/brand/wordmarks/ubuntu-unity-lys.svg");
const WM_UBUNTU_KYLIN_MORK: &[u8] =
    include_bytes!("../assets/brand/wordmarks/ubuntu-kylin-mork.svg");
const WM_UBUNTU_KYLIN_LYS: &[u8] =
    include_bytes!("../assets/brand/wordmarks/ubuntu-kylin-lys.svg");
const WM_EDUBUNTU_MORK: &[u8] = include_bytes!("../assets/brand/wordmarks/edubuntu-mork.svg");
const WM_EDUBUNTU_LYS: &[u8] = include_bytes!("../assets/brand/wordmarks/edubuntu-lys.svg");
const WM_MXLINUX_MORK: &[u8] = include_bytes!("../assets/brand/wordmarks/mxlinux-mork.svg");
const WM_MXLINUX_LYS: &[u8] = include_bytes!("../assets/brand/wordmarks/mxlinux-lys.svg");
const WM_DEVUAN_MORK: &[u8] = include_bytes!("../assets/brand/wordmarks/devuan-mork.svg");
const WM_DEVUAN_LYS: &[u8] = include_bytes!("../assets/brand/wordmarks/devuan-lys.svg");
const WM_ANTIX_MORK: &[u8] = include_bytes!("../assets/brand/wordmarks/antix-mork.svg");
const WM_ANTIX_LYS: &[u8] = include_bytes!("../assets/brand/wordmarks/antix-lys.svg");
const WM_SPARKY_MORK: &[u8] = include_bytes!("../assets/brand/wordmarks/sparky-mork.svg");
const WM_SPARKY_LYS: &[u8] = include_bytes!("../assets/brand/wordmarks/sparky-lys.svg");
const WM_KALI_MORK: &[u8] = include_bytes!("../assets/brand/wordmarks/kali-mork.svg");
const WM_KALI_LYS: &[u8] = include_bytes!("../assets/brand/wordmarks/kali-lys.svg");
const WM_ZORIN_MORK: &[u8] = include_bytes!("../assets/brand/wordmarks/zorin-mork.svg");
const WM_ZORIN_LYS: &[u8] = include_bytes!("../assets/brand/wordmarks/zorin-lys.svg");
const WM_GENERIC_LINUX_MORK: &[u8] =
    include_bytes!("../assets/brand/wordmarks/generic-linux-mork.svg");
const WM_GENERIC_LINUX_LYS: &[u8] =
    include_bytes!("../assets/brand/wordmarks/generic-linux-lys.svg");

/// Charcoal endpoint channels (52, 59, 70) for the calm monochrome checking breath.
const CHARCOAL_R: f32 = 52.0;
const CHARCOAL_G: f32 = 59.0;
const CHARCOAL_B: f32 = 70.0;

/// Returns the embedded full-color SVG bytes for `kind` (Debian reference included).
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

/// Returns the wordmark label text for `kind`.
#[must_use]
pub const fn distro_wordmark_name(kind: DistroKind) -> &'static str {
    match kind {
        DistroKind::Debian => "DebianUpdate",
        DistroKind::LinuxMint | DistroKind::Lmde => "MintUpdate",
        DistroKind::PopOs => "Pop!_Update",
        DistroKind::Ubuntu => "UbuntuUpdate",
        DistroKind::Kubuntu => "KubuntuUpdate",
        DistroKind::Xubuntu => "XubuntuUpdate",
        DistroKind::Lubuntu => "LubuntuUpdate",
        DistroKind::UbuntuMate => "MATEUpdate",
        DistroKind::UbuntuBudgie => "BudgieUpdate",
        DistroKind::UbuntuStudio => "StudioUpdate",
        DistroKind::UbuntuCinnamon => "CinnamonUpdate",
        DistroKind::UbuntuUnity => "UnityUpdate",
        DistroKind::UbuntuKylin => "KylinUpdate",
        DistroKind::Edubuntu => "EdubuntuUpdate",
        DistroKind::MxLinux => "MXUpdate",
        DistroKind::Devuan => "DevuanUpdate",
        DistroKind::AntiX => "antiXUpdate",
        DistroKind::Sparky => "SparkyUpdate",
        DistroKind::Kali => "KaliUpdate",
        DistroKind::Zorin => "ZorinUpdate",
        DistroKind::UnknownDebianLike => "LinuxUpdate",
    }
}

/// Returns the embedded `(mork, lys)` wordmark SVG bytes for `kind`.
#[must_use]
pub const fn distro_wordmark_bytes(kind: DistroKind) -> (&'static [u8], &'static [u8]) {
    match kind {
        DistroKind::Debian => (WM_DEBIAN_MORK, WM_DEBIAN_LYS),
        DistroKind::LinuxMint | DistroKind::Lmde => (WM_MINT_MORK, WM_MINT_LYS),
        DistroKind::PopOs => (WM_POPOS_MORK, WM_POPOS_LYS),
        DistroKind::Ubuntu => (WM_UBUNTU_MORK, WM_UBUNTU_LYS),
        DistroKind::Kubuntu => (WM_KUBUNTU_MORK, WM_KUBUNTU_LYS),
        DistroKind::Xubuntu => (WM_XUBUNTU_MORK, WM_XUBUNTU_LYS),
        DistroKind::Lubuntu => (WM_LUBUNTU_MORK, WM_LUBUNTU_LYS),
        DistroKind::UbuntuMate => (WM_UBUNTU_MATE_MORK, WM_UBUNTU_MATE_LYS),
        DistroKind::UbuntuBudgie => (WM_UBUNTU_BUDGIE_MORK, WM_UBUNTU_BUDGIE_LYS),
        DistroKind::UbuntuStudio => (WM_UBUNTU_STUDIO_MORK, WM_UBUNTU_STUDIO_LYS),
        DistroKind::UbuntuCinnamon => (WM_UBUNTU_CINNAMON_MORK, WM_UBUNTU_CINNAMON_LYS),
        DistroKind::UbuntuUnity => (WM_UBUNTU_UNITY_MORK, WM_UBUNTU_UNITY_LYS),
        DistroKind::UbuntuKylin => (WM_UBUNTU_KYLIN_MORK, WM_UBUNTU_KYLIN_LYS),
        DistroKind::Edubuntu => (WM_EDUBUNTU_MORK, WM_EDUBUNTU_LYS),
        DistroKind::MxLinux => (WM_MXLINUX_MORK, WM_MXLINUX_LYS),
        DistroKind::Devuan => (WM_DEVUAN_MORK, WM_DEVUAN_LYS),
        DistroKind::AntiX => (WM_ANTIX_MORK, WM_ANTIX_LYS),
        DistroKind::Sparky => (WM_SPARKY_MORK, WM_SPARKY_LYS),
        DistroKind::Kali => (WM_KALI_MORK, WM_KALI_LYS),
        DistroKind::Zorin => (WM_ZORIN_MORK, WM_ZORIN_LYS),
        DistroKind::UnknownDebianLike => (WM_GENERIC_LINUX_MORK, WM_GENERIC_LINUX_LYS),
    }
}

/// Builds the themed SVG wordmark (`mork` on dark theme, `lys` on light theme) for `kind`.
#[must_use]
pub fn distro_wordmark(kind: DistroKind) -> ThemedImage {
    let (dark, light) = distro_wordmark_bytes(kind);
    let name = format!("wordmark-{}", kind.slug());
    ThemedImage::svg(&name, dark, light)
}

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

/// Builds a pure-white silhouette backed by a soft white Gaussian-style glow from premultiplied
/// RGBA `small` pixels of dimensions `target_w × target_h`.
fn build_white_with_glow(small: &[u8], target_w: u32, target_h: u32) -> Pixels {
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
                    acc += alpha[row + (x + r + 1).min(w - 1)] - alpha[row + x.saturating_sub(r)];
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
    Pixels {
        width: target_w,
        height: target_h,
        rgba,
    }
}

/// Builds a calm charcoal silhouette (RGB 52, 59, 70, premultiplied) preserving alpha from `small`.
fn build_charcoal(small: &[u8], target_w: u32, target_h: u32) -> Pixels {
    let n = (target_w as usize) * (target_h as usize);
    let mut rgba = vec![0u8; n * 4];
    for px in 0..n {
        let a = small[px * 4 + 3];
        let af = f32::from(a) / 255.0;
        rgba[px * 4] = (CHARCOAL_R * af).round().clamp(0.0, 255.0) as u8;
        rgba[px * 4 + 1] = (CHARCOAL_G * af).round().clamp(0.0, 255.0) as u8;
        rgba[px * 4 + 2] = (CHARCOAL_B * af).round().clamp(0.0, 255.0) as u8;
        rgba[px * 4 + 3] = a;
    }
    Pixels {
        width: target_w,
        height: target_h,
        rgba,
    }
}

/// Converts premultiplied RGBA8 pixels into straight (unpremultiplied) RGBA8 for `egui::IconData`.
fn unpremultiply_pixels(premul: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; premul.len()];
    for (src, dst) in premul.chunks_exact(4).zip(out.chunks_exact_mut(4)) {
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
    out
}

/// Builds `(logo, logo_checking)` for `kind`.
///
/// On `DistroKind::Debian`, uses the untouched `debian-logo.png` (never replaced).
/// On non-Debian distros, uses the approved full-color distro SVG and a soft white-glow
/// checking crossfade frame matching Debian's calm 3.5 s breathing animation.
#[must_use]
pub fn distro_brand_images(kind: DistroKind) -> (CrispImage, CrispImage) {
    if kind.is_pure_debian() {
        (
            CrispImage::png("debian-logo", DEBIAN_LOGO_PNG),
            CrispImage::png_white_with_glow("debian-logo-checking", DEBIAN_LOGO_PNG),
        )
    } else {
        let slug = kind.slug();
        let svg = distro_svg_bytes(kind);
        (
            CrispImage::svg_color(format!("distro-logo-{slug}"), svg),
            CrispImage::svg_white_with_glow_or_charcoal(
                format!("distro-logo-checking-{slug}"),
                svg,
                false,
            ),
        )
    }
}

/// Builds the runtime window icon (`egui::IconData`, straight RGBA8) for `kind`.
///
/// On `DistroKind::Debian`, decodes the untouched `assets/debian-update-ok.png`.
/// On non-Debian distros, rasterizes the full-color distro SVG at 128×128.
#[must_use]
pub fn distro_window_icon(kind: DistroKind) -> Option<egui::IconData> {
    if kind.is_pure_debian() {
        let px = decode_png(DEBIAN_APP_ICON_PNG)?;
        return Some(egui::IconData {
            rgba: unpremultiply_pixels(&px.rgba),
            width: px.width,
            height: px.height,
        });
    }
    let tree = usvg::Tree::from_data(distro_svg_bytes(kind), &usvg::Options::default()).ok()?;
    let premul = rasterise(&tree, 128, 128)?;
    Some(egui::IconData {
        rgba: unpremultiply_pixels(&premul),
        width: 128,
        height: 128,
    })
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
            Source::Png(build_white_with_glow(&small, target_w, target_h))
        });
        Self {
            name: name.into(),
            source,
            texture: None,
        }
    }

    /// Loads a full-color SVG (`viewBox="0 0 48 48"`) for crisp rasterization at exact device
    /// pixels.
    pub fn svg_color(name: impl Into<String>, bytes: &[u8]) -> Self {
        Self::svg(name, bytes)
    }

    /// Rasterizes an SVG into either a pure-white silhouette backed by a soft white Gaussian-style
    /// glow (`charcoal == false`) or a calm charcoal silhouette (`charcoal == true`) for the
    /// approved 3.5 s sinusoidal checking breath animation (zero error badge).
    pub fn svg_white_with_glow_or_charcoal(
        name: impl Into<String>,
        bytes: &[u8],
        charcoal: bool,
    ) -> Self {
        let source = usvg::Tree::from_data(bytes, &usvg::Options::default())
            .ok()
            .and_then(|tree| {
                let s = tree.size();
                let target_h = 128u32;
                let target_w = ((s.width() / s.height().max(1.0)) * target_h as f32)
                    .round()
                    .max(1.0) as u32;
                let rendered = rasterise(&tree, target_w, target_h)?;
                let px = if charcoal {
                    build_charcoal(&rendered, target_w, target_h)
                } else {
                    build_white_with_glow(&rendered, target_w, target_h)
                };
                Some(Source::Png(px))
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

    /// Aspect ratio (`width / height`) for the active theme variant.
    pub fn aspect(&mut self, dark: bool) -> f32 {
        self.current(dark).aspect()
    }

    /// Size in points the active theme image occupies at `height` points high.
    pub fn size_at(&mut self, height: f32, dark: bool) -> Vec2 {
        self.current(dark).size_at(height)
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

    #[test]
    fn all_22_distro_brand_images_and_window_icons_load_and_preserve_debian_png() {
        let all = [
            DistroKind::Debian,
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
        for kind in all {
            let (logo, checking) = distro_brand_images(kind);
            assert!(logo.is_loaded(), "{kind:?} logo failed to load");
            assert!(checking.is_loaded(), "{kind:?} checking logo failed to load");
            if kind.is_pure_debian() {
                assert!(
                    (logo.aspect() - 411.0 / 512.0).abs() < 1e-3,
                    "Debian must keep untouched debian-logo.png"
                );
            } else {
                assert!(
                    (logo.aspect() - 1.0).abs() < 1e-3,
                    "{kind:?} color SVG must be 1:1 square"
                );
            }
            let icon = distro_window_icon(kind).expect("window icon must rasterize");
            assert_eq!(icon.rgba.len(), (icon.width * icon.height * 4) as usize);
            assert!(icon.rgba.chunks_exact(4).any(|p| p[3] > 200));
        }
    }

    #[test]
    fn svg_checking_supports_both_white_glow_and_charcoal_breath() {
        let glow = CrispImage::svg_white_with_glow_or_charcoal(
            "kubuntu-glow",
            distro_svg_bytes(DistroKind::Kubuntu),
            false,
        );
        let charcoal = CrispImage::svg_white_with_glow_or_charcoal(
            "kubuntu-charcoal",
            distro_svg_bytes(DistroKind::Kubuntu),
            true,
        );
        assert!(glow.is_loaded());
        assert!(charcoal.is_loaded());
        let gpx = glow.pixels(64, 64).expect("glow pixels");
        let cpx = charcoal.pixels(64, 64).expect("charcoal pixels");
        // White glow pixels have equal R=G=B=A (premultiplied white).
        assert!(gpx.chunks_exact(4).any(|p| p[3] > 200 && p[0] == p[3] && p[1] == p[3]));
        // Charcoal pixels have dark slate RGB (52, 59, 70) where opaque.
        assert!(
            cpx.chunks_exact(4)
                .any(|p| p[3] > 240 && p[0] <= 60 && p[1] <= 68 && p[2] <= 78)
        );
    }

    #[test]
    fn all_22_distro_wordmarks_parse_rasterize_and_match_names() {
        let cases = [
            (DistroKind::Debian, "DebianUpdate"),
            (DistroKind::LinuxMint, "MintUpdate"),
            (DistroKind::Lmde, "MintUpdate"),
            (DistroKind::PopOs, "Pop!_Update"),
            (DistroKind::Ubuntu, "UbuntuUpdate"),
            (DistroKind::Kubuntu, "KubuntuUpdate"),
            (DistroKind::Xubuntu, "XubuntuUpdate"),
            (DistroKind::Lubuntu, "LubuntuUpdate"),
            (DistroKind::UbuntuMate, "MATEUpdate"),
            (DistroKind::UbuntuBudgie, "BudgieUpdate"),
            (DistroKind::UbuntuStudio, "StudioUpdate"),
            (DistroKind::UbuntuCinnamon, "CinnamonUpdate"),
            (DistroKind::UbuntuUnity, "UnityUpdate"),
            (DistroKind::UbuntuKylin, "KylinUpdate"),
            (DistroKind::Edubuntu, "EdubuntuUpdate"),
            (DistroKind::MxLinux, "MXUpdate"),
            (DistroKind::Devuan, "DevuanUpdate"),
            (DistroKind::AntiX, "antiXUpdate"),
            (DistroKind::Sparky, "SparkyUpdate"),
            (DistroKind::Kali, "KaliUpdate"),
            (DistroKind::Zorin, "ZorinUpdate"),
            (DistroKind::UnknownDebianLike, "LinuxUpdate"),
        ];

        assert_eq!(
            distro_wordmark_bytes(DistroKind::Debian),
            (WORD_DARK, WORD_LIGHT),
            "Debian must return exact untouched WORD_DARK/WORD_LIGHT"
        );
        assert_eq!(distro_wordmark_name(DistroKind::LinuxMint), "MintUpdate");
        assert_eq!(distro_wordmark_name(DistroKind::Lmde), "MintUpdate");
        assert_eq!(
            distro_wordmark_bytes(DistroKind::LinuxMint),
            distro_wordmark_bytes(DistroKind::Lmde),
            "LinuxMint and Lmde must share MintUpdate wordmark bytes"
        );

        for (kind, expected_name) in cases {
            assert_eq!(distro_wordmark_name(kind), expected_name);
            let (mork, lys) = distro_wordmark_bytes(kind);
            let mut themed = distro_wordmark(kind);
            assert!(themed.is_loaded(), "{kind:?} wordmark failed to load");
            let aspect_dark = themed.current(true).aspect();
            let aspect_light = themed.current(false).aspect();
            assert!(
                (aspect_dark - aspect_light).abs() < 1e-3,
                "{kind:?} mork/lys aspect mismatch"
            );

            for (variant, bytes) in [("mork", mork), ("lys", lys)] {
                let tree = usvg::Tree::from_data(bytes, &usvg::Options::default())
                    .unwrap_or_else(|e| panic!("{kind:?} {variant} usvg parse error: {e}"));
                let s = tree.size();
                let ph = 38u32;
                let pw = ((s.width() / s.height().max(1.0)) * ph as f32)
                    .round()
                    .max(1.0) as u32;
                let px = rasterise(&tree, pw, ph)
                    .unwrap_or_else(|| panic!("{kind:?} {variant} rasterise failed"));
                assert_eq!(px.len(), (pw * ph * 4) as usize);
                assert!(
                    px.chunks_exact(4).any(|p| p[3] > 200),
                    "{kind:?} {variant} rendered empty"
                );
            }
        }
    }
}
