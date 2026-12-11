//! The values of the six packs, each dark and light.
//!
//! * Frost: the Frost slate of Norse ParaCAD (`01_RuneForge/crates/sf-gui/src/theme/packs.rs:64-136`,
//!   `FROST_DARK`, `FROST_LIGHT`) with the owner's Arch-blue accent and the guide's amber warning,
//!   as in `docs/research/gui/mockups/shared/norse.css`. One change: the soft fills behind
//!   coloured text (badges, counts, tiles) are lighter than the mockups' 20 % / 12 %, so that the
//!   text on them keeps 4.5:1 (the mockups' values gave 4.1:1 for the accent on dark).
//! * Skifer, Snø and Kontrast: the guide names them (`design-language_for_agents.md` §12: "solid
//!   matte slate, Arch-blue, radius 5"; "light, `#0A74B0`, radius 12"; "black, white text,
//!   yellow `#FFD60A` focus, 2 px lines") but no sibling has their values yet, so they are chosen
//!   here and held to the same contrast rules as Frost by the tests below. Light Skifer's
//!   darker slate needs a deeper Arch blue (`#0D6699`) and deeper status colours for 4.5:1.
//! * Navy and Rose: calibrated from Norse ParaCAD and Norse VecPixel
//!   (`docs/research/gui/theme_packs_navy_rose.md`). Navy keeps Debian Update's Arch-blue accent
//!   (`#1793D1` dark, `#0D6699` light) over deep marine / warm cream grounds; Rose carries its own
//!   rose / raspberry accent (`#F07CB4` dark, `#9C2560` light) with true red `danger`
//!   (`#FF6B5E` / `#B42318`) while the sidebar brand badge stays Arch blue in every pack.

use eframe::egui::Color32;

use super::{Look, Mode, Tokens};

/// A colour from its `#RRGGBB` number.
const fn hex(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

/// What each pack gives; the soft colours are mixed from it (`tokens`).
struct Pack {
    base: u32,
    surface: u32,
    raised: u32,
    overlay: u32,
    well: u32,
    hover: u32,
    pressed: u32,
    border: u32,
    border_strong: u32,
    pearl: u32,
    field_edge: u32,
    text_strong: u32,
    text: u32,
    text_muted: u32,
    text_faint: u32,
    text_disabled: u32,
    accent: u32,
    /// How much of the accent the soft accent (and the selection) has, over the surface.
    accent_soft: f32,
    text_on_accent: u32,
    focus_ring: u32,
    success: u32,
    warning: u32,
    danger: u32,
    info: u32,
    /// How much of a status colour its soft fill has, over the surface.
    status_soft: f32,
    tooltip_bg: u32,
    tooltip_text: u32,
    /// Black at this share behind modal dialogs, and in the shadows.
    scrim: f32,
    shadow_popup: f32,
    shadow_window: f32,
    /// The Overview card's glow: the accent at this share in its centre.
    glow: f32,
    radius_scale: f32,
    line: f32,
}

/// The app icon's badges: Arch blue with a black check (up to date), crisp red with a black
/// down-arrow (updates pending).
const BADGE_FILL: u32 = 0x1793D1;
const BADGE_PENDING_FILL: u32 = 0xE5484D;
const BADGE_CHECK: u32 = 0x000000;
/// Icons are drawn white and tinted with a token (`icons.rs`).
const ICON_MASK: u32 = 0xFFFFFF;

const FROST_DARK: Pack = Pack {
    base: 0x0A0C11,
    surface: 0x12151C,
    raised: 0x1D222D,
    overlay: 0x1E2430,
    well: 0x0A0C11,
    hover: 0x252B38,
    pressed: 0x0E1117,
    border: 0x252A35,
    border_strong: 0x3A4252,
    pearl: 0x2E3442,
    field_edge: 0x6B778B,
    text_strong: 0xFFFFFF,
    text: 0xEBF0FA,
    text_muted: 0x94A3B8,
    text_faint: 0x8492A8,
    text_disabled: 0x646F82,
    accent: 0x1793D1,
    accent_soft: 0.13,
    text_on_accent: 0x0A0C11,
    focus_ring: 0x1793D1,
    success: 0x34D399,
    warning: 0xF59E0B,
    danger: 0xFF7882,
    info: 0x4CC3FF,
    status_soft: 0.17,
    tooltip_bg: 0x05070A,
    tooltip_text: 0xEBF0FA,
    scrim: 0.60,
    shadow_popup: 0.35,
    shadow_window: 0.50,
    glow: 0.20,
    radius_scale: 1.0,
    line: 1.0,
};

const FROST_LIGHT: Pack = Pack {
    base: 0xDCE3EC,
    surface: 0xF1F5F9,
    raised: 0xFFFFFF,
    overlay: 0xFFFFFF,
    well: 0xE4EAF1,
    hover: 0xE6ECF3,
    pressed: 0xD5DDE7,
    border: 0xD5DDE7,
    border_strong: 0xA9B5C4,
    pearl: 0xC9D3DF,
    field_edge: 0x7A8799,
    text_strong: 0x020617,
    text: 0x0F172A,
    text_muted: 0x475569,
    text_faint: 0x56657A,
    text_disabled: 0x8A95A5,
    accent: 0x0F6FA5,
    accent_soft: 0.07,
    text_on_accent: 0xFFFFFF,
    focus_ring: 0x0F6FA5,
    success: 0x047857,
    warning: 0x8A5A00,
    danger: 0xC02634,
    info: 0x0B6A9E,
    status_soft: 0.07,
    tooltip_bg: 0x0F172A,
    tooltip_text: 0xF1F5F9,
    scrim: 0.35,
    shadow_popup: 0.16,
    shadow_window: 0.24,
    glow: 0.12,
    radius_scale: 1.0,
    line: 1.0,
};

/// Skifer, dark: matte slate, a little warmer and flatter than Frost; the pearl edge is the
/// border (no shine), and the corners are half Frost's (guide: "radius 5").
const SKIFER_DARK: Pack = Pack {
    base: 0x101317,
    surface: 0x171B21,
    raised: 0x1E2229,
    overlay: 0x252B34,
    well: 0x0D1013,
    hover: 0x2A3039,
    pressed: 0x13161B,
    border: 0x2B313A,
    border_strong: 0x434B57,
    pearl: 0x2B313A,
    field_edge: 0x6F7987,
    text_strong: 0xFFFFFF,
    text: 0xE6EAF0,
    text_muted: 0x9AA4B2,
    text_faint: 0x8C96A4,
    text_disabled: 0x5E6774,
    accent: 0x1793D1,
    accent_soft: 0.09,
    text_on_accent: 0x0A0C11,
    focus_ring: 0x1793D1,
    success: 0x34D399,
    warning: 0xF59E0B,
    danger: 0xFF7882,
    info: 0x4CC3FF,
    status_soft: 0.16,
    tooltip_bg: 0x07090C,
    tooltip_text: 0xE6EAF0,
    scrim: 0.60,
    shadow_popup: 0.30,
    shadow_window: 0.45,
    glow: 0.0,
    radius_scale: 0.5,
    line: 1.0,
};

const SKIFER_LIGHT: Pack = Pack {
    base: 0xD9DDE2,
    surface: 0xEEF1F4,
    raised: 0xFAFBFC,
    overlay: 0xFFFFFF,
    well: 0xE2E6EA,
    hover: 0xE3E7EB,
    pressed: 0xD3D8DE,
    border: 0xCCD2D9,
    border_strong: 0x99A3AE,
    pearl: 0xCCD2D9,
    field_edge: 0x6E7885,
    text_strong: 0x05080C,
    text: 0x161B22,
    text_muted: 0x46505C,
    text_faint: 0x535D6A,
    text_disabled: 0x8A929C,
    accent: 0x0D6699,
    accent_soft: 0.12,
    text_on_accent: 0xFFFFFF,
    focus_ring: 0x0D6699,
    success: 0x03684B,
    warning: 0x7F5300,
    danger: 0xAE1F2D,
    info: 0x0A5F90,
    status_soft: 0.12,
    tooltip_bg: 0x161B22,
    tooltip_text: 0xEEF1F4,
    scrim: 0.35,
    shadow_popup: 0.14,
    shadow_window: 0.20,
    glow: 0.0,
    radius_scale: 0.5,
    line: 1.0,
};

/// Snø, dark: blue night, the lighter blue of the light Snø as the accent.
const SNO_DARK: Pack = Pack {
    base: 0x0B1016,
    surface: 0x111820,
    raised: 0x1A232E,
    overlay: 0x1D2733,
    well: 0x090D12,
    hover: 0x222D3A,
    pressed: 0x0E141B,
    border: 0x202B37,
    border_strong: 0x35465A,
    pearl: 0x2A3747,
    field_edge: 0x6A7D92,
    text_strong: 0xFFFFFF,
    text: 0xEAF2FA,
    text_muted: 0x9BB0C5,
    text_faint: 0x8BA0B6,
    text_disabled: 0x5F7083,
    accent: 0x3AA6E0,
    accent_soft: 0.18,
    text_on_accent: 0x06121C,
    focus_ring: 0x3AA6E0,
    success: 0x34D399,
    warning: 0xF59E0B,
    danger: 0xFF7882,
    info: 0x4CC3FF,
    status_soft: 0.17,
    tooltip_bg: 0x05080C,
    tooltip_text: 0xEAF2FA,
    scrim: 0.60,
    shadow_popup: 0.35,
    shadow_window: 0.50,
    glow: 0.22,
    radius_scale: 1.2,
    line: 1.0,
};

/// Snø, light: airy surfaces and the guide's `#0A74B0`.
const SNO_LIGHT: Pack = Pack {
    base: 0xE6ECF2,
    surface: 0xF5F8FB,
    raised: 0xFFFFFF,
    overlay: 0xFFFFFF,
    well: 0xEBF0F5,
    hover: 0xEDF2F7,
    pressed: 0xDFE6ED,
    border: 0xD9E2EB,
    border_strong: 0xAAB8C6,
    pearl: 0xD2DCE6,
    field_edge: 0x768599,
    text_strong: 0x020814,
    text: 0x0C1828,
    text_muted: 0x435369,
    text_faint: 0x526276,
    text_disabled: 0x8B98A8,
    accent: 0x0A74B0,
    accent_soft: 0.04,
    text_on_accent: 0xFFFFFF,
    focus_ring: 0x0A74B0,
    success: 0x047857,
    warning: 0x8A5A00,
    danger: 0xC02634,
    info: 0x0B6A9E,
    status_soft: 0.09,
    tooltip_bg: 0x0C1828,
    tooltip_text: 0xF5F8FB,
    scrim: 0.30,
    shadow_popup: 0.14,
    shadow_window: 0.20,
    glow: 0.14,
    radius_scale: 1.2,
    line: 1.0,
};

/// Kontrast, dark: black grounds, white text, 2-point lines and the guide's yellow focus.
const KONTRAST_DARK: Pack = Pack {
    base: 0x000000,
    surface: 0x000000,
    raised: 0x101010,
    overlay: 0x121212,
    well: 0x000000,
    hover: 0x262626,
    pressed: 0x1A1A1A,
    border: 0x8A8A8A,
    border_strong: 0xFFFFFF,
    pearl: 0x8A8A8A,
    field_edge: 0xB0B0B0,
    text_strong: 0xFFFFFF,
    text: 0xFFFFFF,
    text_muted: 0xE0E0E0,
    text_faint: 0xCFCFCF,
    text_disabled: 0x7A7A7A,
    accent: 0x59C1FF,
    accent_soft: 0.25,
    text_on_accent: 0x000000,
    focus_ring: 0xFFD60A,
    success: 0x4EE6A8,
    warning: 0xFFC23D,
    danger: 0xFF8A93,
    info: 0x7FD3FF,
    status_soft: 0.22,
    tooltip_bg: 0x000000,
    tooltip_text: 0xFFFFFF,
    scrim: 0.75,
    shadow_popup: 0.0,
    shadow_window: 0.0,
    glow: 0.0,
    radius_scale: 0.8,
    line: 2.0,
};

/// Kontrast, light: white grounds, black text, 2-point lines, a black focus ring.
const KONTRAST_LIGHT: Pack = Pack {
    base: 0xFFFFFF,
    surface: 0xFFFFFF,
    raised: 0xFFFFFF,
    overlay: 0xFFFFFF,
    well: 0xF2F2F2,
    hover: 0xE8E8E8,
    pressed: 0xDADADA,
    border: 0x595959,
    border_strong: 0x000000,
    pearl: 0x595959,
    field_edge: 0x3D3D3D,
    text_strong: 0x000000,
    text: 0x000000,
    text_muted: 0x262626,
    text_faint: 0x333333,
    text_disabled: 0x8C8C8C,
    accent: 0x004F7C,
    accent_soft: 0.14,
    text_on_accent: 0xFFFFFF,
    focus_ring: 0x000000,
    success: 0x00603F,
    warning: 0x6B4500,
    danger: 0x9E0F1D,
    info: 0x1F3F8F,
    status_soft: 0.12,
    tooltip_bg: 0x000000,
    tooltip_text: 0xFFFFFF,
    scrim: 0.50,
    shadow_popup: 0.0,
    shadow_window: 0.0,
    glow: 0.0,
    radius_scale: 0.8,
    line: 2.0,
};

/// Navy, dark: deep marine grounds from Norse ParaCAD (`01_RuneForge/crates/sf-gui/src/theme/packs.rs:150-191`)
/// with Debian Update's Arch-blue accent (`#1793D1`), bright Arch-blue focus ring (`#4CC3FF`) and
/// the guide's amber warning (`#F59E0B`).
const NAVY_DARK: Pack = Pack {
    base: 0x070B16,
    surface: 0x0D1424,
    raised: 0x16203A,
    overlay: 0x1A2542,
    well: 0x060A13,
    hover: 0x1C2846,
    pressed: 0x0A101E,
    border: 0x1F2A44,
    border_strong: 0x33415F,
    pearl: 0x2B3858,
    field_edge: 0x6A7899,
    text_strong: 0xFFFFFF,
    text: 0xEEF1F7,
    text_muted: 0x9CA8C0,
    text_faint: 0x8794AE,
    text_disabled: 0x606D8C,
    accent: 0x1793D1,
    accent_soft: 0.13,
    text_on_accent: 0x070B16,
    focus_ring: 0x4CC3FF,
    success: 0x3DD68C,
    warning: 0xF59E0B,
    danger: 0xFF7A85,
    info: 0x6CB8FF,
    status_soft: 0.17,
    tooltip_bg: 0x02040A,
    tooltip_text: 0xEEF1F7,
    scrim: 0.60,
    shadow_popup: 0.35,
    shadow_window: 0.50,
    glow: 0.20,
    radius_scale: 1.0,
    line: 1.0,
};

/// Navy, light: warm cream grounds and deep navy ink from Norse ParaCAD (`packs.rs:193-234`),
/// VecPixel's darker `text_faint` (`#57627E`, 4.79:1 on `base`), and Skifer light's deeper Arch
/// blue (`#0D6699`) so buttons and soft chips clear 4.5:1 cleanly over cream.
const NAVY_LIGHT: Pack = Pack {
    base: 0xE9E4D8,
    surface: 0xF6F3EC,
    raised: 0xFFFFFF,
    overlay: 0xFFFDF8,
    well: 0xECE7DB,
    hover: 0xEFEADF,
    pressed: 0xE9E4D8,
    border: 0xDCD4C2,
    border_strong: 0xB9AE96,
    pearl: 0xD0C7B3,
    field_edge: 0x938770,
    text_strong: 0x0B1428,
    text: 0x14213D,
    text_muted: 0x4A5672,
    text_faint: 0x57627E,
    text_disabled: 0x948C7C,
    accent: 0x0D6699,
    accent_soft: 0.10,
    text_on_accent: 0xFFFFFF,
    focus_ring: 0x0D6699,
    success: 0x18703F,
    warning: 0x8A5A00,
    danger: 0xB3261E,
    info: 0x1B4F9C,
    status_soft: 0.09,
    tooltip_bg: 0x14213D,
    tooltip_text: 0xF6F3EC,
    scrim: 0.35,
    shadow_popup: 0.20,
    shadow_window: 0.22,
    glow: 0.12,
    radius_scale: 1.0,
    line: 1.0,
};

/// Rose, dark: low-chroma plum grounds, soft pink accent (`#F07CB4`) and true red danger
/// (`#FF6B5E`) from Norse ParaCAD (`packs.rs:241-282`), with the guide's amber warning (`#F59E0B`).
const ROSE_DARK: Pack = Pack {
    base: 0x120A10,
    surface: 0x1B1219,
    raised: 0x2A1C27,
    overlay: 0x2C1E2A,
    well: 0x0F080D,
    hover: 0x352433,
    pressed: 0x160E14,
    border: 0x34242F,
    border_strong: 0x4E3647,
    pearl: 0x3F2C3A,
    field_edge: 0x8C7084,
    text_strong: 0xFFFFFF,
    text: 0xF8EEF4,
    text_muted: 0xC3A8B9,
    text_faint: 0xB096A8,
    text_disabled: 0x7C6475,
    accent: 0xF07CB4,
    accent_soft: 0.18,
    text_on_accent: 0x1B1219,
    focus_ring: 0xFFA8CF,
    success: 0x3DD68C,
    warning: 0xF59E0B,
    danger: 0xFF6B5E,
    info: 0x6CC4FF,
    status_soft: 0.17,
    tooltip_bg: 0x08040A,
    tooltip_text: 0xF8EEF4,
    scrim: 0.60,
    shadow_popup: 0.35,
    shadow_window: 0.50,
    glow: 0.20,
    radius_scale: 1.0,
    line: 1.0,
};

/// Rose, light: blush grounds and deep plum ink from Norse ParaCAD (`packs.rs:285-326`),
/// with VecPixel's deeper raspberry accent (`#9C2560`, ParaCAD's `accent_2`) so soft fills hold
/// 5.72:1 over blush, and true red danger (`#B42318`).
const ROSE_LIGHT: Pack = Pack {
    base: 0xEFDAE4,
    surface: 0xFBF1F6,
    raised: 0xFFFFFF,
    overlay: 0xFFFCFD,
    well: 0xF5E6ED,
    hover: 0xF8EAF1,
    pressed: 0xEEDAE4,
    border: 0xE9D1DC,
    border_strong: 0xC6A3B5,
    pearl: 0xDCC0CE,
    field_edge: 0x9A7A8B,
    text_strong: 0x1A0712,
    text: 0x2B1221,
    text_muted: 0x634659,
    text_faint: 0x72566A,
    text_disabled: 0xA08B97,
    accent: 0x9C2560,
    accent_soft: 0.10,
    text_on_accent: 0xFFFFFF,
    focus_ring: 0xB8306F,
    success: 0x047857,
    warning: 0x8A5A00,
    danger: 0xB42318,
    info: 0x0B6A9E,
    status_soft: 0.07,
    tooltip_bg: 0x2B1221,
    tooltip_text: 0xFBF1F6,
    scrim: 0.35,
    shadow_popup: 0.20,
    shadow_window: 0.22,
    glow: 0.12,
    radius_scale: 1.0,
    line: 1.0,
};

/// `front` at `share` over the opaque `ground`, as one opaque colour (gamma space, as egui
/// blends on the screen).
pub fn mix(front: Color32, share: f32, ground: Color32) -> Color32 {
    let m = |f: u8, g: u8| (f32::from(f) * share + f32::from(g) * (1.0 - share)).round() as u8;
    Color32::from_rgb(
        m(front.r(), ground.r()),
        m(front.g(), ground.g()),
        m(front.b(), ground.b()),
    )
}

/// Derives a Frost Dark pack with a distro-specific restrained accent while keeping all neutral
/// Norse Calm Glass surfaces, borders, text, and status colours identical to `FROST_DARK`.
const fn frost_dark_accent(accent: u32) -> Pack {
    Pack {
        accent,
        focus_ring: accent,
        ..FROST_DARK
    }
}

/// Derives a Frost Light pack with a distro-specific restrained accent while keeping all neutral
/// Norse Calm Glass surfaces, borders, text, and status colours identical to `FROST_LIGHT`.
const fn frost_light_accent(accent: u32) -> Pack {
    Pack {
        accent,
        focus_ring: accent,
        ..FROST_LIGHT
    }
}

const FROST_MINT_DARK: Pack = frost_dark_accent(0x6BBF59);
const FROST_MINT_LIGHT: Pack = frost_light_accent(0x256E34);
const FROST_POP_DARK: Pack = frost_dark_accent(0x48B9C7);
const FROST_POP_LIGHT: Pack = frost_light_accent(0x0D6B78);
const FROST_UBUNTU_DARK: Pack = frost_dark_accent(0xE97446);
const FROST_UBUNTU_LIGHT: Pack = frost_light_accent(0xB83B12);
const FROST_KUBUNTU_DARK: Pack = frost_dark_accent(0x2D9CDB);
const FROST_KUBUNTU_LIGHT: Pack = frost_light_accent(0x0069A8);
const FROST_MX_DARK: Pack = frost_dark_accent(0x8FA8C8);
const FROST_MX_LIGHT: Pack = frost_light_accent(0x3B5578);
const FROST_XUBUNTU_DARK: Pack = frost_dark_accent(0x5B94E8);
const FROST_XUBUNTU_LIGHT: Pack = frost_light_accent(0x1C54B2);
const FROST_LUBUNTU_DARK: Pack = frost_dark_accent(0x4BA3F0);
const FROST_LUBUNTU_LIGHT: Pack = frost_light_accent(0x005EB8);
const FROST_MATE_DARK: Pack = frost_dark_accent(0x87B866);
const FROST_MATE_LIGHT: Pack = frost_light_accent(0x3E7028);
const FROST_BUDGIE_DARK: Pack = frost_dark_accent(0x6BA4E8);
const FROST_BUDGIE_LIGHT: Pack = frost_light_accent(0x265E9E);
const FROST_STUDIO_DARK: Pack = frost_dark_accent(0x38B6FF);
const FROST_STUDIO_LIGHT: Pack = frost_light_accent(0x0065A6);
const FROST_CINNAMON_DARK: Pack = frost_dark_accent(0xE6834C);
const FROST_CINNAMON_LIGHT: Pack = frost_light_accent(0xAD4714);
const FROST_UNITY_DARK: Pack = frost_dark_accent(0xC77DC2);
const FROST_UNITY_LIGHT: Pack = frost_light_accent(0x77216F);
const FROST_KYLIN_DARK: Pack = frost_dark_accent(0x4A9BE0);
const FROST_KYLIN_LIGHT: Pack = frost_light_accent(0x005E9E);
const FROST_EDUBUNTU_DARK: Pack = frost_dark_accent(0xE86F6F);
const FROST_EDUBUNTU_LIGHT: Pack = frost_light_accent(0xB32424);

fn pack(look: Look, mode: Mode) -> &'static Pack {
    match (look, mode) {
        (Look::Frost, Mode::Dark) => &FROST_DARK,
        (Look::Frost, Mode::Light) => &FROST_LIGHT,
        (Look::FrostMint, Mode::Dark) => &FROST_MINT_DARK,
        (Look::FrostMint, Mode::Light) => &FROST_MINT_LIGHT,
        (Look::FrostPop, Mode::Dark) => &FROST_POP_DARK,
        (Look::FrostPop, Mode::Light) => &FROST_POP_LIGHT,
        (Look::FrostUbuntu, Mode::Dark) => &FROST_UBUNTU_DARK,
        (Look::FrostUbuntu, Mode::Light) => &FROST_UBUNTU_LIGHT,
        (Look::FrostKubuntu, Mode::Dark) => &FROST_KUBUNTU_DARK,
        (Look::FrostKubuntu, Mode::Light) => &FROST_KUBUNTU_LIGHT,
        (Look::FrostMx, Mode::Dark) => &FROST_MX_DARK,
        (Look::FrostMx, Mode::Light) => &FROST_MX_LIGHT,
        (Look::FrostXubuntu, Mode::Dark) => &FROST_XUBUNTU_DARK,
        (Look::FrostXubuntu, Mode::Light) => &FROST_XUBUNTU_LIGHT,
        (Look::FrostLubuntu, Mode::Dark) => &FROST_LUBUNTU_DARK,
        (Look::FrostLubuntu, Mode::Light) => &FROST_LUBUNTU_LIGHT,
        (Look::FrostMate, Mode::Dark) => &FROST_MATE_DARK,
        (Look::FrostMate, Mode::Light) => &FROST_MATE_LIGHT,
        (Look::FrostBudgie, Mode::Dark) => &FROST_BUDGIE_DARK,
        (Look::FrostBudgie, Mode::Light) => &FROST_BUDGIE_LIGHT,
        (Look::FrostStudio, Mode::Dark) => &FROST_STUDIO_DARK,
        (Look::FrostStudio, Mode::Light) => &FROST_STUDIO_LIGHT,
        (Look::FrostCinnamon, Mode::Dark) => &FROST_CINNAMON_DARK,
        (Look::FrostCinnamon, Mode::Light) => &FROST_CINNAMON_LIGHT,
        (Look::FrostUnity, Mode::Dark) => &FROST_UNITY_DARK,
        (Look::FrostUnity, Mode::Light) => &FROST_UNITY_LIGHT,
        (Look::FrostKylin, Mode::Dark) => &FROST_KYLIN_DARK,
        (Look::FrostKylin, Mode::Light) => &FROST_KYLIN_LIGHT,
        (Look::FrostEdubuntu, Mode::Dark) => &FROST_EDUBUNTU_DARK,
        (Look::FrostEdubuntu, Mode::Light) => &FROST_EDUBUNTU_LIGHT,
        (Look::Skifer, Mode::Dark) => &SKIFER_DARK,
        (Look::Skifer, Mode::Light) => &SKIFER_LIGHT,
        (Look::Sno, Mode::Dark) => &SNO_DARK,
        (Look::Sno, Mode::Light) => &SNO_LIGHT,
        (Look::Navy, Mode::Dark) => &NAVY_DARK,
        (Look::Navy, Mode::Light) => &NAVY_LIGHT,
        (Look::Rose, Mode::Dark) => &ROSE_DARK,
        (Look::Rose, Mode::Light) => &ROSE_LIGHT,
        (Look::Kontrast, Mode::Dark) => &KONTRAST_DARK,
        (Look::Kontrast, Mode::Light) => &KONTRAST_LIGHT,
    }
}

pub(super) fn tokens(look: Look, mode: Mode) -> Tokens {
    let p = pack(look, mode);
    let surface = hex(p.surface);
    let accent = hex(p.accent);
    let soft = |c: u32, share: f32| mix(hex(c), share, surface);
    let black = |a: f32| Color32::from_black_alpha((a * 255.0).round() as u8);
    let glow = Color32::from_rgba_unmultiplied(
        accent.r(),
        accent.g(),
        accent.b(),
        (p.glow * 255.0).round() as u8,
    );
    Tokens {
        look,
        mode,
        base: hex(p.base),
        surface,
        raised: hex(p.raised),
        overlay: hex(p.overlay),
        well: hex(p.well),
        hover: hex(p.hover),
        pressed: hex(p.pressed),
        selected: soft(p.accent, p.accent_soft),
        border: hex(p.border),
        border_strong: hex(p.border_strong),
        pearl: hex(p.pearl),
        field_edge: hex(p.field_edge),
        text_strong: hex(p.text_strong),
        text: hex(p.text),
        text_muted: hex(p.text_muted),
        text_faint: hex(p.text_faint),
        text_disabled: hex(p.text_disabled),
        accent,
        accent_soft: soft(p.accent, p.accent_soft),
        accent_glow: glow,
        text_on_accent: hex(p.text_on_accent),
        focus_ring: hex(p.focus_ring),
        success: hex(p.success),
        warning: hex(p.warning),
        danger: hex(p.danger),
        info: hex(p.info),
        success_soft: soft(p.success, p.status_soft),
        warning_soft: soft(p.warning, p.status_soft),
        danger_soft: soft(p.danger, p.status_soft),
        info_soft: soft(p.info, p.status_soft),
        tooltip_bg: hex(p.tooltip_bg),
        tooltip_text: hex(p.tooltip_text),
        scrim: black(p.scrim),
        shadow_popup: black(p.shadow_popup),
        shadow_window: black(p.shadow_window),
        none: Color32::TRANSPARENT,
        badge_fill: hex(BADGE_FILL),
        badge_pending_fill: hex(BADGE_PENDING_FILL),
        badge_check: hex(BADGE_CHECK),
        icon_mask: hex(ICON_MASK),
        radius_scale: p.radius_scale,
        line: p.line,
    }
}

/// The colour an icon is drawn in before tinting, as SVG text (`#FFFFFF`).
pub fn icon_mask_svg() -> String {
    format!("#{ICON_MASK:06X}")
}

#[cfg(test)]
mod tests {
    use super::super::{Look, Mode, Role, Tokens};
    use eframe::egui::Color32;

    fn lum(c: Color32) -> f64 {
        let ch = |v: u8| {
            let s = f64::from(v) / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * ch(c.r()) + 0.7152 * ch(c.g()) + 0.0722 * ch(c.b())
    }

    fn ratio(a: Color32, b: Color32) -> f64 {
        let (x, y) = (lum(a), lum(b));
        let (hi, lo) = if x > y { (x, y) } else { (y, x) };
        (hi + 0.05) / (lo + 0.05)
    }

    fn every() -> impl Iterator<Item = Tokens> {
        Look::ALL
            .into_iter()
            .flat_map(|l| Mode::ALL.into_iter().map(move |m| Tokens::of(l, m)))
    }

    #[test]
    fn text_reads_at_4_5_to_1_on_every_ground_in_every_pack() {
        for t in every() {
            // text on every ground, the sidebar's base too
            for (name, fg) in [
                ("text", t.text),
                ("text_muted", t.text_muted),
                ("text_faint", t.text_faint),
            ] {
                for (gname, bg) in [
                    ("base", t.base),
                    ("surface", t.surface),
                    ("raised", t.raised),
                ] {
                    let r = ratio(fg, bg);
                    assert!(
                        r >= 4.5,
                        "{:?} {:?}: {name} on {gname} is {r:.2}",
                        t.look,
                        t.mode
                    );
                }
            }
            // status colours as text: only on the main column and on cards
            for (name, fg) in [
                ("success", t.success),
                ("warning", t.warning),
                ("danger", t.danger),
                ("info", t.info),
            ] {
                for (gname, bg) in [("surface", t.surface), ("raised", t.raised)] {
                    let r = ratio(fg, bg);
                    assert!(
                        r >= 4.5,
                        "{:?} {:?}: {name} on {gname} is {r:.2}",
                        t.look,
                        t.mode
                    );
                }
            }
            // the accent as text (links, counts) on what it is drawn on
            for (gname, bg) in [("surface", t.surface), ("raised", t.raised)] {
                let r = ratio(t.accent, bg);
                assert!(
                    r >= 4.5,
                    "{:?} {:?}: accent on {gname} is {r:.2}",
                    t.look,
                    t.mode
                );
            }
            let r = ratio(t.text_on_accent, t.accent);
            assert!(
                r >= 4.5,
                "{:?} {:?}: text on the accent is {r:.2}",
                t.look,
                t.mode
            );
            // a status colour on its own soft fill (badges, tiles)
            for (name, fg, bg) in [
                ("success", t.success, t.success_soft),
                ("warning", t.warning, t.warning_soft),
                ("danger", t.danger, t.danger_soft),
                ("info", t.info, t.info_soft),
                ("accent", t.accent, t.accent_soft),
            ] {
                let r = ratio(fg, bg);
                assert!(
                    r >= 4.5,
                    "{:?} {:?}: {name} on its soft fill is {r:.2}",
                    t.look,
                    t.mode
                );
            }
        }
    }

    #[test]
    fn marks_and_edges_stand_out_at_3_to_1() {
        for t in every() {
            // the accent mark and the focus ring also sit on the sidebar's base
            for (name, fg) in [("accent", t.accent), ("focus_ring", t.focus_ring)] {
                for (gname, bg) in [
                    ("base", t.base),
                    ("surface", t.surface),
                    ("raised", t.raised),
                ] {
                    let r = ratio(fg, bg);
                    assert!(
                        r >= 3.0,
                        "{:?} {:?}: {name} on {gname} is {r:.2}",
                        t.look,
                        t.mode
                    );
                }
            }
            // fields and switches sit on the main column and on cards
            for (gname, bg) in [("surface", t.surface), ("raised", t.raised)] {
                let r = ratio(t.field_edge, bg);
                assert!(
                    r >= 3.0,
                    "{:?} {:?}: field_edge on {gname} is {r:.2}",
                    t.look,
                    t.mode
                );
            }
        }
    }

    #[test]
    fn every_role_is_opaque_unless_it_is_see_through_by_design() {
        for t in every() {
            for role in Role::ALL {
                let a = t.get(role).a();
                if !role.see_through() {
                    assert_eq!(a, 255, "{:?} {:?}: {role:?}", t.look, t.mode);
                }
            }
        }
    }

    #[test]
    fn the_accent_is_arch_blue_in_frost_as_in_the_mockups() {
        assert_eq!(
            Tokens::of(Look::Frost, Mode::Dark).accent,
            super::hex(0x1793D1)
        );
        assert_eq!(
            Tokens::of(Look::Frost, Mode::Light).accent,
            super::hex(0x0F6FA5)
        );
        assert_eq!(super::icon_mask_svg(), "#FFFFFF");
    }

    #[test]
    fn sidebar_badge_stays_arch_blue_and_rose_danger_is_distinct_red() {
        assert_eq!(Look::ALL.len(), 20);
        for t in every() {
            assert_eq!(
                t.badge_fill,
                super::hex(0x1793D1),
                "{:?} {:?}: sidebar badge must stay Arch blue",
                t.look,
                t.mode
            );
            assert_eq!(
                t.badge_check,
                super::hex(0x000000),
                "{:?} {:?}: sidebar badge check must stay black",
                t.look,
                t.mode
            );
        }

        // Navy keeps Debian Update's Arch-blue brand accents.
        assert_eq!(
            Tokens::of(Look::Navy, Mode::Dark).accent,
            super::hex(0x1793D1)
        );
        assert_eq!(
            Tokens::of(Look::Navy, Mode::Light).accent,
            super::hex(0x0D6699)
        );

        // Rose keeps its own pink/raspberry accent with true red danger clearly separated from it.
        for mode in Mode::ALL {
            let rose = Tokens::of(Look::Rose, mode);
            assert_ne!(
                rose.danger, rose.accent,
                "Rose {mode:?}: danger must differ from rose accent"
            );
            assert!(
                rose.danger.r() > rose.danger.b() + 120,
                "Rose {mode:?}: danger {:?} must be true red (low blue)",
                rose.danger
            );
            assert!(
                rose.accent.b() > rose.danger.b(),
                "Rose {mode:?}: rose accent {:?} must have more blue than red danger {:?}",
                rose.accent,
                rose.danger
            );
        }
    }
}
