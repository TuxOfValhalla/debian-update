//! The look of the window as named values (design tokens): every colour, radius, space, size,
//! stroke and text size the window uses has a role here, so widget code asks for `t.surface` or
//! `radius::MD`, never for a number. No other module writes a colour (`tests/no_colours.rs`).
//!
//! Source and credit (D35, "copy, don't depend"): copied from Norse ParaCAD
//! (`01_RuneForge/crates/sf-gui/src/theme/`, `mod.rs`, `packs.rs`, `apply.rs`, `paint.rs`,
//! 2026-11-21) and cut down to what a window without a 3D view needs: the `view_*` roles, the
//! floating layout and the legacy colour map are left out; the role names, the scales and the
//! painted pieces keep ParaCAD's names. What is new here:
//!
//! * the six packs of the family (`design-language_for_agents.md` §12 plus Norse ParaCAD /
//!   VecPixel): **Frost** (the default), **Skifer** (solid matte slate, small corners), **Snø**
//!   (light and airy, large corners), **Navy** (deep marine dark / warm cream light, Arch-blue
//!   accent), **Rose** (low-chroma plum dark / blush light, native rose accent and true red
//!   danger) and **Kontrast** (high contrast, 2-point lines, yellow focus), each dark and light;
//! * the owner's Arch-blue accent (`#1793D1` dark, `#0F6FA5` / `#0D6699` light), as in the
//!   mockups' `docs/research/gui/mockups/shared/norse.css`, and the amber warning of the guide
//!   (ParaCAD's yellow is only there because its accent is orange); Rose uses its own rose/raspberry
//!   accent while the sidebar brand badge stays Arch blue in every pack;
//! * per-pack non-colour tokens: the corner scale and the line width;
//! * the density of the guide (§3.2: compact, comfortable, spacious) and the brand badge of the
//!   app icon.
//!
//! Every text-on-ground pair is held to 4.5:1 and every mark and edge to 3:1 in every pack and
//! mode by the tests at the end of `packs.rs`.

pub mod apply;
pub mod fonts;
mod packs;
pub mod paint;

use debian_update_core::distro::DistroKind;
use eframe::egui::{self, Color32};

pub use packs::{icon_mask_svg, mix};

/// The colour packs (`design-language_for_agents.md` §12, Norse Navy / Rose, and Frost distro
/// accent variants keeping Frost's neutral glass surfaces).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Look {
    /// Slate surfaces with the Arch-blue accent: the default (Debian).
    #[default]
    Frost,
    /// Frost neutral glass with restrained Linux Mint / LMDE green accent.
    FrostMint,
    /// Frost neutral glass with restrained Pop!_OS teal accent.
    FrostPop,
    /// Frost neutral glass with restrained Ubuntu terracotta-orange accent.
    FrostUbuntu,
    /// Frost neutral glass with restrained Kubuntu KDE blue accent.
    FrostKubuntu,
    /// Frost neutral glass with restrained MX Linux steel-slate accent.
    FrostMx,
    /// Frost neutral glass with restrained Xubuntu cobalt-blue accent.
    FrostXubuntu,
    /// Frost neutral glass with restrained Lubuntu sky-blue accent.
    FrostLubuntu,
    /// Frost neutral glass with restrained Ubuntu MATE sage-green accent.
    FrostMate,
    /// Frost neutral glass with restrained Ubuntu Budgie slate-blue accent.
    FrostBudgie,
    /// Frost neutral glass with restrained Ubuntu Studio cyan-blue accent.
    FrostStudio,
    /// Frost neutral glass with restrained Ubuntu Cinnamon warm-spice accent.
    FrostCinnamon,
    /// Frost neutral glass with restrained Ubuntu Unity aubergine accent.
    FrostUnity,
    /// Frost neutral glass with restrained Ubuntu Kylin deep-blue accent.
    FrostKylin,
    /// Frost neutral glass with restrained Edubuntu crimson accent.
    FrostEdubuntu,
    /// Solid matte slate, flatter edges, small corners.
    Skifer,
    /// Snow: airy surfaces, large corners, a deeper blue.
    Sno,
    /// Deep marine dark and warm cream light surfaces with the Arch-blue accent.
    Navy,
    /// Low-chroma plum dark and blush light surfaces with a native rose accent and true red danger.
    Rose,
    /// High contrast: black and white, 2-point lines, a yellow (dark) or black (light) focus.
    Kontrast,
}

impl Look {
    pub const ALL: [Look; 20] = [
        Look::Frost,
        Look::FrostMint,
        Look::FrostPop,
        Look::FrostUbuntu,
        Look::FrostKubuntu,
        Look::FrostMx,
        Look::FrostXubuntu,
        Look::FrostLubuntu,
        Look::FrostMate,
        Look::FrostBudgie,
        Look::FrostStudio,
        Look::FrostCinnamon,
        Look::FrostUnity,
        Look::FrostKylin,
        Look::FrostEdubuntu,
        Look::Skifer,
        Look::Sno,
        Look::Navy,
        Look::Rose,
        Look::Kontrast,
    ];

    /// Maps a detected host [`DistroKind`] to its matching Norse Calm Glass Frost theme for
    /// first-launch defaults when `gui_look` has not been explicitly chosen by the user.
    #[must_use]
    pub const fn for_distro(kind: DistroKind) -> Look {
        match kind {
            DistroKind::Debian => Look::Frost,
            DistroKind::LinuxMint | DistroKind::Lmde => Look::FrostMint,
            DistroKind::PopOs => Look::FrostPop,
            DistroKind::Ubuntu => Look::FrostUbuntu,
            DistroKind::Kubuntu => Look::FrostKubuntu,
            DistroKind::MxLinux => Look::FrostMx,
            DistroKind::Xubuntu => Look::FrostXubuntu,
            DistroKind::Lubuntu => Look::FrostLubuntu,
            DistroKind::UbuntuMate => Look::FrostMate,
            DistroKind::UbuntuBudgie => Look::FrostBudgie,
            DistroKind::UbuntuStudio => Look::FrostStudio,
            DistroKind::UbuntuCinnamon => Look::FrostCinnamon,
            DistroKind::UbuntuUnity => Look::FrostUnity,
            DistroKind::UbuntuKylin => Look::FrostKylin,
            DistroKind::Edubuntu => Look::FrostEdubuntu,
            DistroKind::Devuan
            | DistroKind::AntiX
            | DistroKind::Sparky
            | DistroKind::Kali
            | DistroKind::Zorin
            | DistroKind::UnknownDebianLike => Look::Frost,
        }
    }
}

/// Dark or light.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Mode {
    #[default]
    Dark,
    Light,
}

impl Mode {
    pub const ALL: [Mode; 2] = [Mode::Dark, Mode::Light];

    pub fn of(dark: bool) -> Mode {
        if dark { Mode::Dark } else { Mode::Light }
    }

    pub fn is_dark(self) -> bool {
        self == Mode::Dark
    }
}

/// How roomy the controls and rows are (guide §3.2: ×0.85, ×1, ×1.15 on sizes and spaces).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Density {
    Compact,
    #[default]
    Comfortable,
    Spacious,
}

impl Density {
    pub fn factor(self) -> f32 {
        match self {
            Density::Compact => 0.85,
            Density::Comfortable => 1.0,
            Density::Spacious => 1.15,
        }
    }
}

/// Every colour role of one pack in one mode, and the pack's few non-colour tokens. Opaque unless
/// said otherwise.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Tokens {
    pub look: Look,
    pub mode: Mode,
    // ------------------------------------------------------------ surfaces
    /// The ground behind everything; the sidebar.
    pub base: Color32,
    /// The main column, panels (`panel_fill`).
    pub surface: Color32,
    /// What can be pressed: buttons, cards, a selected row's ground.
    pub raised: Color32,
    /// Dialogs, menus, popups (`window_fill`).
    pub overlay: Color32,
    /// What is typed into: fields, tracks, tiles at rest.
    pub well: Color32,
    /// Under the pointer.
    pub hover: Color32,
    /// While pressed.
    pub pressed: Color32,
    /// egui's selection fill: the soft accent over the surface.
    pub selected: Color32,
    /// Hairlines, separators, card edges.
    pub border: Color32,
    /// Separators that must be seen, outline buttons.
    pub border_strong: Color32,
    /// The one-pixel light edge on top of raised things.
    pub pearl: Color32,
    /// The edge of fields, radio buttons and the switch when off (3:1, WCAG 1.4.11).
    pub field_edge: Color32,
    // ------------------------------------------------------------ text
    pub text_strong: Color32,
    pub text: Color32,
    /// Secondary text, captions.
    pub text_muted: Color32,
    /// Placeholders and the faintest hints (never body text).
    pub text_faint: Color32,
    /// Text of a control that cannot be used (held to 2.5:1, not to WCAG).
    pub text_disabled: Color32,
    // ------------------------------------------------------------ accent
    /// On, focused, selected here; the one primary button.
    pub accent: Color32,
    /// The accent mixed into the surface (counts in the menu, chips).
    pub accent_soft: Color32,
    /// The soft glow of the Overview card (see-through, the accent at a low share).
    pub accent_glow: Color32,
    /// Text and icons on the accent.
    pub text_on_accent: Color32,
    /// The keyboard focus ring.
    pub focus_ring: Color32,
    // ------------------------------------------------------------ status (never the accent)
    pub success: Color32,
    /// Amber: the accent is blue, so amber cannot be mistaken for it.
    pub warning: Color32,
    pub danger: Color32,
    /// Notes and links.
    pub info: Color32,
    /// The status colours mixed into the surface (tiles, badges, notices).
    pub success_soft: Color32,
    pub warning_soft: Color32,
    pub danger_soft: Color32,
    pub info_soft: Color32,
    // ------------------------------------------------------------ tooltip (dark in both modes)
    pub tooltip_bg: Color32,
    pub tooltip_text: Color32,
    // ------------------------------------------------------------ see-through
    /// Behind modal dialogs.
    pub scrim: Color32,
    pub shadow_popup: Color32,
    pub shadow_window: Color32,
    /// Fully see-through (a shape with no fill).
    pub none: Color32,
    // ------------------------------------------------------------ brand (the app icon's badge)
    /// The badge on the Debian logo when up to date: Arch blue in every pack (the brand, not the accent).
    pub badge_fill: Color32,
    /// The badge on the Debian logo when updates are ready: crisp red in every pack.
    pub badge_pending_fill: Color32,
    /// Its check mark / arrow / ring: black in every pack.
    pub badge_check: Color32,
    /// The colour an icon is drawn in before it is tinted (`icons.rs` multiplies by the tint).
    pub icon_mask: Color32,
    // ------------------------------------------------------------ non-colour tokens of the pack
    /// The pack's corners, as a factor on `radius::*` (Frost 1, Skifer 0.5, Snø 1.2).
    pub radius_scale: f32,
    /// The width of hairlines and edges (Kontrast 2).
    pub line: f32,
}

/// The name of every colour role, to list them all (`Role::ALL`, for the tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Base,
    Surface,
    Raised,
    Overlay,
    Well,
    Hover,
    Pressed,
    Selected,
    Border,
    BorderStrong,
    Pearl,
    FieldEdge,
    TextStrong,
    Text,
    TextMuted,
    TextFaint,
    TextDisabled,
    Accent,
    AccentSoft,
    AccentGlow,
    TextOnAccent,
    FocusRing,
    Success,
    Warning,
    Danger,
    Info,
    SuccessSoft,
    WarningSoft,
    DangerSoft,
    InfoSoft,
    TooltipBg,
    TooltipText,
    Scrim,
    ShadowPopup,
    ShadowWindow,
    None,
    BadgeFill,
    BadgePendingFill,
    BadgeCheck,
    IconMask,
}

impl Role {
    pub const ALL: [Role; 40] = [
        Role::Base,
        Role::Surface,
        Role::Raised,
        Role::Overlay,
        Role::Well,
        Role::Hover,
        Role::Pressed,
        Role::Selected,
        Role::Border,
        Role::BorderStrong,
        Role::Pearl,
        Role::FieldEdge,
        Role::TextStrong,
        Role::Text,
        Role::TextMuted,
        Role::TextFaint,
        Role::TextDisabled,
        Role::Accent,
        Role::AccentSoft,
        Role::AccentGlow,
        Role::TextOnAccent,
        Role::FocusRing,
        Role::Success,
        Role::Warning,
        Role::Danger,
        Role::Info,
        Role::SuccessSoft,
        Role::WarningSoft,
        Role::DangerSoft,
        Role::InfoSoft,
        Role::TooltipBg,
        Role::TooltipText,
        Role::Scrim,
        Role::ShadowPopup,
        Role::ShadowWindow,
        Role::None,
        Role::BadgeFill,
        Role::BadgePendingFill,
        Role::BadgeCheck,
        Role::IconMask,
    ];

    /// Whether the role is see-through by design.
    pub fn see_through(self) -> bool {
        matches!(
            self,
            Role::Scrim | Role::ShadowPopup | Role::ShadowWindow | Role::None | Role::AccentGlow
        )
    }
}

impl Tokens {
    /// The tokens of a pack in a mode.
    pub fn of(look: Look, mode: Mode) -> Tokens {
        packs::tokens(look, mode)
    }

    pub fn dark(&self) -> bool {
        self.mode.is_dark()
    }

    /// A corner radius of the scale (`radius::*`) in this pack.
    pub fn r(&self, radius: f32) -> f32 {
        radius * self.radius_scale
    }

    /// The colour of a role.
    pub fn get(&self, role: Role) -> Color32 {
        match role {
            Role::Base => self.base,
            Role::Surface => self.surface,
            Role::Raised => self.raised,
            Role::Overlay => self.overlay,
            Role::Well => self.well,
            Role::Hover => self.hover,
            Role::Pressed => self.pressed,
            Role::Selected => self.selected,
            Role::Border => self.border,
            Role::BorderStrong => self.border_strong,
            Role::Pearl => self.pearl,
            Role::FieldEdge => self.field_edge,
            Role::TextStrong => self.text_strong,
            Role::Text => self.text,
            Role::TextMuted => self.text_muted,
            Role::TextFaint => self.text_faint,
            Role::TextDisabled => self.text_disabled,
            Role::Accent => self.accent,
            Role::AccentSoft => self.accent_soft,
            Role::AccentGlow => self.accent_glow,
            Role::TextOnAccent => self.text_on_accent,
            Role::FocusRing => self.focus_ring,
            Role::Success => self.success,
            Role::Warning => self.warning,
            Role::Danger => self.danger,
            Role::Info => self.info,
            Role::SuccessSoft => self.success_soft,
            Role::WarningSoft => self.warning_soft,
            Role::DangerSoft => self.danger_soft,
            Role::InfoSoft => self.info_soft,
            Role::TooltipBg => self.tooltip_bg,
            Role::TooltipText => self.tooltip_text,
            Role::Scrim => self.scrim,
            Role::ShadowPopup => self.shadow_popup,
            Role::ShadowWindow => self.shadow_window,
            Role::None => self.none,
            Role::BadgeFill => self.badge_fill,
            Role::BadgePendingFill => self.badge_pending_fill,
            Role::BadgeCheck => self.badge_check,
            Role::IconMask => self.icon_mask,
        }
    }
}

/// Corner radii, in points, before the pack's `radius_scale` (`radius.*`).
pub mod radius {
    pub const XS: f32 = 4.0;
    /// Badges, menu items.
    pub const SM: f32 = 6.0;
    /// Buttons, fields, nav items, square tiles.
    pub const MD: f32 = 8.0;
    /// Cards, lists, notices, large buttons.
    pub const LG: f32 = 10.0;
    /// Menus, popups, the Overview card.
    pub const XL: f32 = 14.0;
    /// Windows and dialogs.
    pub const XXL: f32 = 18.0;
    /// A pill (switch, chip).
    pub const PILL: f32 = 999.0;
}

/// The 4-point spacing scale, in points (`space.*`).
pub mod space {
    pub const XS: f32 = 2.0;
    pub const SM: f32 = 4.0;
    pub const MD: f32 = 8.0;
    pub const LG: f32 = 12.0;
    pub const XL: f32 = 16.0;
    pub const XXL: f32 = 24.0;
    pub const XXXL: f32 = 32.0;
}

/// Sizes, in points, before the density (`size.*`).
pub mod size {
    pub const CONTROL_SM: f32 = 28.0;
    pub const CONTROL: f32 = 32.0;
    pub const CONTROL_LG: f32 = 40.0;
    /// A list row with a second line, and without.
    pub const ROW: f32 = 46.0;
    pub const ROW_DENSE: f32 = 36.0;
    /// A menu entry in the sidebar.
    pub const NAV: f32 = 32.0;
    /// The sidebar.
    pub const SIDE_W: f32 = 228.0;
    /// The default window.
    pub const WINDOW_W: f32 = 1200.0;
    pub const WINDOW_H: f32 = 780.0;
    /// The smallest window.
    pub const WINDOW_MIN_W: f32 = 760.0;
    pub const WINDOW_MIN_H: f32 = 520.0;
    /// The app icon in the sidebar, and its badge as a share of it.
    pub const APP_ICON: f32 = 34.0;
    pub const BADGE_SHARE: f32 = 0.47;
    /// How far the badge sits outside the icon's corner.
    pub const BADGE_OUT: f32 = 5.0;
    /// The wordmark's height.
    pub const WORDMARK_H: f32 = 19.0;
    /// Icons.
    pub const ICON_SM: f32 = 14.0;
    pub const ICON_MD: f32 = 16.0;
    pub const ICON: f32 = 18.0;
    pub const ICON_LG: f32 = 24.0;
    /// Round and square tiles behind icons.
    pub const TILE: f32 = 32.0;
    pub const TILE_LG: f32 = 44.0;
    /// A badge's height and its side padding.
    pub const BADGE_H: f32 = 20.0;
    pub const BADGE_PAD: f32 = 7.0;
    /// A count in the menu.
    pub const COUNT: f32 = 20.0;
    /// A line tab's height.
    pub const TAB_H: f32 = 36.0;
    /// Padding inside buttons: small, normal, large.
    pub const BUTTON_PAD_SM: f32 = 10.0;
    pub const BUTTON_PAD: f32 = 14.0;
    pub const BUTTON_PAD_LG: f32 = 20.0;
    /// The page's side margins and the head's top margin.
    pub const PAGE_PAD_X: f32 = 28.0;
    pub const PAGE_PAD_TOP: f32 = 22.0;
    /// The accent mark beside a selected row: across and high.
    pub const MARK_W: f32 = 3.0;
    pub const MARK_H: f32 = 18.0;
    /// The share of the right column on the Updates page (mockup: 1.35fr / 1fr).
    pub const PLAN_RIGHT_SHARE: f32 = 1.0 / 2.35;
    /// The radius of the Overview card's glow, and how far it sits outside the card's corner.
    pub const GLOW_R: f32 = 160.0;
    pub const GLOW_OUT_X: f32 = 60.0;
    pub const GLOW_OUT_Y: f32 = 80.0;
    /// How many vertices the glow's rim has.
    pub const GLOW_STEPS: usize = 48;
    /// The badge on the app icon (in the 32-unit box of the mockup's SVG): circle radius, ring and
    /// check widths, and the check's three points.
    pub const BADGE_BOX: f32 = 32.0;
    pub const BADGE_R: f32 = 14.0;
    pub const BADGE_RING: f32 = 3.0;
    pub const BADGE_CHECK_W: f32 = 3.4;
    pub const BADGE_CHECK: [[f32; 2]; 3] = [[9.5, 16.4], [14.1, 21.0], [22.7, 11.6]];
    pub const BADGE_DOWN_SHAFT: [[f32; 2]; 2] = [[16.0, 9.2], [16.0, 21.6]];
    pub const BADGE_DOWN_CHEVRON: [[f32; 2]; 3] = [[10.6, 16.8], [16.0, 22.2], [21.4, 16.8]];
}

/// Line widths, in points (`stroke.*`), before the pack's `line`.
pub mod stroke {
    pub const HAIRLINE: f32 = 1.0;
    /// The keyboard focus ring and its gap to the control.
    pub const FOCUS: f32 = 2.0;
    pub const FOCUS_GAP: f32 = 2.0;
    /// The underline of the chosen line tab.
    pub const UNDERLINE: f32 = 3.0;
    /// The icons' stroke on the 24 grid (guide §2).
    pub const ICON: f32 = 1.6;
}

/// The type scale, in points (`font.*`, guide §3.3).
pub mod text {
    pub const DISPLAY: f32 = 28.0;
    pub const HEADING: f32 = 18.0;
    pub const TITLE: f32 = 15.0;
    pub const LABEL: f32 = 13.0;
    pub const BODY: f32 = 13.0;
    /// The Overview card's second line.
    pub const LEAD: f32 = 14.0;
    pub const SMALL: f32 = 11.5;
    pub const CAPTION: f32 = 11.0;
    pub const MONO: f32 = 12.0;
}

/// Animation times, in seconds (`motion.*`).
pub mod motion {
    pub const MICRO: f32 = 0.09;
    pub const SHORT: f32 = 0.12;
    pub const POPUP: f32 = 0.16;
}

/// The share of the icon fill (duotone, guide §2).
pub const ICON_DUO: f32 = 0.22;

fn key() -> egui::Id {
    egui::Id::unique("debian-update-gui-theme-tokens")
}

fn density_key() -> egui::Id {
    egui::Id::unique("debian-update-gui-theme-density")
}

/// The tokens the window shows now. A context the window has not dressed yet (a bare test) gets
/// Frost in the mode of its visuals.
pub fn tokens(ctx: &egui::Context) -> Tokens {
    ctx.data(|d| d.get_temp::<Tokens>(key()))
        .unwrap_or_else(|| Tokens::of(Look::Frost, Mode::of(ctx.global_style().visuals.dark_mode)))
}

/// The same, from a `Ui`.
pub fn tokens_of(ui: &egui::Ui) -> Tokens {
    tokens(ui.ctx())
}

/// The density in use.
pub fn density(ctx: &egui::Context) -> f32 {
    ctx.data(|d| d.get_temp::<Density>(density_key()))
        .unwrap_or_default()
        .factor()
}

/// Dress the context in a pack: its tokens, egui's visuals and style made from them. Called only
/// when the pack, mode, density or motion change, never every frame.
pub fn install(ctx: &egui::Context, t: &Tokens, density: Density, reduce_motion: bool) {
    ctx.data_mut(|d| {
        d.insert_temp(key(), *t);
        d.insert_temp(density_key(), density);
    });
    // the mode is the window's choice (Settings, Theme), not egui's: set it first, so the
    // visuals below go to the style egui shows
    ctx.set_theme(if t.dark() {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    });
    ctx.set_visuals(apply::visuals(t));
    let weights = fonts::has_weights(ctx);
    ctx.all_styles_mut(|s| apply::style_into(t, s, density, reduce_motion, weights));
}
