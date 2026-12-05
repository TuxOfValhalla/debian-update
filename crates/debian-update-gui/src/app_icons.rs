//! Cached application icon resolver with Norse Calm Glass big-letter fallback.
//!
//! Resolves real PNG and SVG app icons from Flathub AppStream caches, Flatpak exports, and
//! standard Debian `/usr/share/icons` + `/usr/share/pixmaps` directories (strictly read-only).
//! When no icon exists on disk, paints a neutral raised tile with a crisp uppercase initial.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use eframe::egui::{Align2, Sense, Stroke, Ui, vec2};

use crate::crisp::CrispImage;
use crate::theme::{self, radius};
use crate::widgets::{self, Txt};

/// Maximum cached icon entries per session to keep memory bounded.
const MAX_ICON_CACHE_ENTRIES: usize = 256;

/// Maximum icon file size read from disk (512 KiB).
const MAX_ICON_FILE_BYTES: u64 = 512 * 1024;

/// Official bundled 256x256 PNG icon for Norse Vecpixel (`Norse-Software/NorseVecPixel`).
pub const NORSE_VECPIXEL_ICON_PNG: &[u8] = include_bytes!("../assets/apps/norsevecpixel.png");

/// Bounded read-only cache mapping application/package identifiers to decoded [`CrispImage`]s.
#[derive(Default)]
pub struct AppIconCache {
    entries: HashMap<String, Option<CrispImage>>,
}

impl std::fmt::Debug for AppIconCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppIconCache")
            .field("cached", &self.entries.len())
            .finish()
    }
}

impl AppIconCache {
    /// Looks up or lazily loads an icon for `key` (Flatpak app ID or Debian package name).
    pub fn get_or_load(&mut self, key: &str) -> Option<&mut CrispImage> {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return None;
        }
        if !self.entries.contains_key(trimmed) {
            if self.entries.len() >= MAX_ICON_CACHE_ENTRIES {
                self.entries.clear();
            }
            let loaded = load_embedded_icon(trimmed)
                .or_else(|| resolve_icon_path(trimmed).and_then(|p| load_crisp_icon(trimmed, &p)));
            self.entries.insert(trimmed.to_owned(), loaded);
        }
        self.entries.get_mut(trimmed).and_then(Option::as_mut)
    }
}

/// Curated icon alias stems for Flatpak AppStream and `/usr/share/icons` lookup.
fn icon_aliases(key: &str) -> &'static [&'static str] {
    match key.to_ascii_lowercase().as_str() {
        "heroic" => &["com.heroicgameslauncher.hgl", "heroic"],
        "lutris" => &["net.lutris.Lutris", "lutris"],
        "faugus-launcher" => &["io.github.Faugus.faugus-launcher", "faugus-launcher"],
        "epic-games-launcher" => &[
            "epic-games-launcher",
            "com.epicgames.launcher",
            "com.epicgames.EpicGamesLauncher",
        ],
        "protonplus" => &["com.vysp3r.ProtonPlus", "protonplus"],
        "lact" => &["io.github.ilya_zlobintsev.LACT", "lact"],
        "steam" => &["steam", "com.valvesoftware.Steam"],
        "goverlay" => &["goverlay", "io.github.benjamimgois.goverlay"],
        "mangohud" => &["mangohud", "io.github.flightlessmango.MangoHud"],
        "gamemode" => &["gamemode", "com.feralinteractive.GameMode"],
        "gamescope" => &["gamescope", "com.valvesoftware.Gamescope"],
        "ananicy-cpp" => &["ananicy-cpp", "ananicy"],
        "scx" => &["scx", "scx-scheds"],
        "hyprland" | "hyprland-barebones" => &["hyprland"],
        "noctalia" => &["dev.noctalia.Noctalia", "noctalia"],
        "davinci-resolve" => &["DV_Resolve", "resolve"],
        "norse-vecpixel"
        | "norsevecpixel"
        | "no.norsesoftware.norsevecpixel"
        | "no.norsesoftware.norsevecpixel.desktop" => &[
            "no.norsesoftware.norsevecpixel",
            "norsevecpixel",
            "norse-vecpixel",
        ],
        _ => &[],
    }
}

/// Returns an embedded [`CrispImage`] for curated apps whose official icon is bundled in the GUI.
fn load_embedded_icon(key: &str) -> Option<CrispImage> {
    let lower = key.trim().to_ascii_lowercase();
    let bytes: &'static [u8] = match lower.as_str() {
        "norse-vecpixel"
        | "norsevecpixel"
        | "no.norsesoftware.norsevecpixel"
        | "no.norsesoftware.norsevecpixel.desktop" => NORSE_VECPIXEL_ICON_PNG,
        _ => return None,
    };
    let img = CrispImage::png(format!("embedded-app-icon:{lower}"), bytes);
    img.is_loaded().then_some(img)
}

/// Returns candidate icon filenames/stems for a Flatpak app ID or Debian package name.
fn candidate_stems(key: &str) -> Vec<String> {
    let base = key.split_once(':').map_or(key, |(b, _)| b).trim();
    let mut stems = Vec::new();
    if !base.is_empty() {
        for &alias in icon_aliases(base) {
            if !stems.iter().any(|s| s == alias) {
                stems.push(alias.to_owned());
            }
        }
        if !stems.iter().any(|s| s == base) {
            stems.push(base.to_owned());
        }
        let lower = base.to_ascii_lowercase();
        if lower != base && !stems.iter().any(|s| s == &lower) {
            stems.push(lower);
        }
        if let Some((_, last)) = base.rsplit_once('.') {
            let last_lower = last.to_ascii_lowercase();
            if !last_lower.is_empty() && !stems.contains(&last_lower) {
                stems.push(last_lower);
            }
        }
    }
    stems
}

/// Locates a safe regular PNG or SVG icon file for `key` on standard Debian/Flatpak paths.
pub fn resolve_icon_path(key: &str) -> Option<PathBuf> {
    let stems = candidate_stems(key);
    if stems.is_empty() {
        return None;
    }

    // 1. User-local hicolor icons (user-installed AppImages and --user Flatpaks).
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        const USER_ICON_SUBDIRS: &[(&str, &[&str])] = &[
            (".local/share/icons/hicolor/256x256/apps", &["png"]),
            (".local/share/icons/hicolor/128x128/apps", &["png"]),
            (".local/share/icons/hicolor/64x64/apps", &["png"]),
            (".local/share/icons/hicolor/48x48/apps", &["png"]),
            (".local/share/icons/hicolor/scalable/apps", &["svg"]),
        ];
        for (rel, exts) in USER_ICON_SUBDIRS {
            let base_dir = home.join(rel);
            if !base_dir.is_dir() {
                continue;
            }
            for stem in &stems {
                for ext in *exts {
                    let p = base_dir.join(format!("{stem}.{ext}"));
                    if is_readable_icon_file(&p) {
                        return Some(p);
                    }
                }
            }
        }
    }

    // 2. Flathub AppStream icon cache (instant PNG icons even before a Flatpak is installed).
    const APPSTREAM_DIRS: &[&str] = &[
        "/var/lib/flatpak/appstream/flathub/x86_64/active/icons/64x64",
        "/var/lib/flatpak/appstream/flathub/x86_64/active/icons/128x128",
    ];
    for dir in APPSTREAM_DIRS {
        for stem in &stems {
            let p = Path::new(dir).join(format!("{stem}.png"));
            if is_readable_icon_file(&p) {
                return Some(p);
            }
        }
    }

    // 2. Installed Flatpak exported icons and standard Debian hicolor/breeze/pixmaps paths.
    const ICON_DIRS: &[(&str, &[&str])] = &[
        (
            "/var/lib/flatpak/exports/share/icons/hicolor/64x64/apps",
            &["png"],
        ),
        (
            "/var/lib/flatpak/exports/share/icons/hicolor/128x128/apps",
            &["png"],
        ),
        (
            "/var/lib/flatpak/exports/share/icons/hicolor/scalable/apps",
            &["svg"],
        ),
        ("/usr/share/icons/hicolor/64x64/apps", &["png"]),
        ("/usr/share/icons/hicolor/128x128/apps", &["png"]),
        ("/usr/share/icons/hicolor/48x48/apps", &["png"]),
        ("/usr/share/icons/hicolor/scalable/apps", &["svg"]),
        ("/usr/share/icons/breeze/apps/48", &["svg"]),
        ("/usr/share/icons/breeze/apps/64", &["svg"]),
        ("/usr/share/pixmaps", &["png", "svg"]),
    ];
    for (dir, exts) in ICON_DIRS {
        let base_dir = Path::new(dir);
        if !base_dir.is_dir() {
            continue;
        }
        for stem in &stems {
            for ext in *exts {
                let p = base_dir.join(format!("{stem}.{ext}"));
                if is_readable_icon_file(&p) {
                    return Some(p);
                }
            }
        }
    }

    None
}

fn is_readable_icon_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .is_ok_and(|m| m.is_file() && m.len() > 0 && m.len() <= MAX_ICON_FILE_BYTES)
}

fn load_crisp_icon(key: &str, path: &Path) -> Option<CrispImage> {
    let bytes = std::fs::read(path).ok()?;
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let img = if ext.eq_ignore_ascii_case("svg") {
        CrispImage::svg(format!("app-icon:{key}"), &bytes)
    } else {
        CrispImage::png(format!("app-icon:{key}"), &bytes)
    };
    img.is_loaded().then_some(img)
}

/// Extracts a clean uppercase fallback initial from `display_name` or `key`.
pub fn fallback_initial(display_name: &str, key: &str) -> String {
    let pick = |s: &str| {
        s.chars()
            .find(|c| c.is_alphanumeric())
            .map(|c| c.to_uppercase().to_string())
    };
    pick(display_name)
        .or_else(|| pick(key))
        .unwrap_or_else(|| "?".to_owned())
}

/// Paints a real app icon when available on disk, or a calm Norse Calm Glass uppercase-letter tile
/// when no icon exists.
pub fn paint_app_icon(
    ui: &mut Ui,
    cache: &mut AppIconCache,
    key: &str,
    display_name: &str,
    side: f32,
) {
    let t = theme::tokens_of(ui);
    let (rect, _) = ui.allocate_exact_size(vec2(side, side), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }

    if let Some(img) = cache.get_or_load(key) {
        let pad = 2.0;
        let inner = rect.shrink(pad);
        if img.paint(ui, inner, t.icon_mask).is_some() {
            return;
        }
    }

    // Calm neutral big-letter tile fallback (no loud colors or neon circles).
    let r = theme::paint::corner(t.r(radius::MD));
    let p = ui.painter();
    p.rect_filled(rect, r, t.raised);
    p.rect_stroke(
        rect,
        r,
        Stroke::new(t.line, t.border),
        eframe::egui::StrokeKind::Inside,
    );
    let letter = fallback_initial(display_name, key);
    p.text(
        rect.center(),
        Align2::CENTER_CENTER,
        letter,
        widgets::font(ui, Txt::Title),
        t.text,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_initial_picks_first_alphanumeric_uppercase() {
        assert_eq!(fallback_initial("Firefox", "firefox"), "F");
        assert_eq!(fallback_initial("", "org.gimp.GIMP"), "O");
        assert_eq!(fallback_initial("  btop++", "btop"), "B");
        assert_eq!(fallback_initial("...", ""), "?");
    }

    #[test]
    fn candidate_stems_include_reverse_dns_tail() {
        let stems = candidate_stems("org.gimp.GIMP");
        assert!(stems.contains(&"org.gimp.GIMP".to_owned()));
        assert!(stems.contains(&"gimp".to_owned()));
    }

    #[test]
    fn candidate_stems_include_curated_icon_aliases() {
        assert_eq!(
            candidate_stems("heroic").first().map(String::as_str),
            Some("com.heroicgameslauncher.hgl")
        );
        assert!(candidate_stems("lutris").contains(&"net.lutris.Lutris".to_owned()));
        assert!(
            candidate_stems("faugus-launcher")
                .contains(&"io.github.Faugus.faugus-launcher".to_owned())
        );
        assert!(
            candidate_stems("epic-games-launcher").contains(&"epic-games-launcher".to_owned())
        );
        assert!(
            candidate_stems("epic-games-launcher")
                .contains(&"com.epicgames.EpicGamesLauncher".to_owned())
        );
        assert!(candidate_stems("protonplus").contains(&"com.vysp3r.ProtonPlus".to_owned()));
        assert!(candidate_stems("lact").contains(&"io.github.ilya_zlobintsev.LACT".to_owned()));
        assert!(candidate_stems("steam").contains(&"com.valvesoftware.Steam".to_owned()));
        assert!(
            candidate_stems("goverlay").contains(&"io.github.benjamimgois.goverlay".to_owned())
        );
        assert!(candidate_stems("mangohud").contains(&"mangohud".to_owned()));
        assert!(candidate_stems("hyprland-barebones").contains(&"hyprland".to_owned()));
        assert!(candidate_stems("noctalia").contains(&"dev.noctalia.Noctalia".to_owned()));
        assert!(candidate_stems("davinci-resolve").contains(&"DV_Resolve".to_owned()));
        assert!(candidate_stems("davinci-resolve").contains(&"resolve".to_owned()));
        assert!(
            candidate_stems("norse-vecpixel")
                .contains(&"no.norsesoftware.norsevecpixel".to_owned())
        );
        assert!(candidate_stems("norse-vecpixel").contains(&"norsevecpixel".to_owned()));
    }

    #[test]
    fn bundled_norse_vecpixel_icon_loads_into_cache() {
        let mut cache = AppIconCache::default();
        assert!(cache.get_or_load("norse-vecpixel").is_some());
        assert!(cache.get_or_load("no.norsesoftware.norsevecpixel").is_some());
        assert!(cache.get_or_load("norsevecpixel").is_some());
    }
}
