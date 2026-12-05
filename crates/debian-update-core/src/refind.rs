//! Pure-Rust `rEFInd` Boot Manager engine for Debian testing (`forky`) and `sid`.
//!
//! Safety invariants:
//! * Zero `unsafe` code, zero non-test `.unwrap()`, zero new Cargo dependencies.
//! * Strictly read-only inspection and pure planning: never mutates `/boot`, ESP, `/etc`, or
//!   UEFI NVRAM directly.
//! * Enforces foreign-ESP isolation: only operates inside `EFI/refind/` and never touches
//!   `EFI/debian`, `EFI/BOOT`, `EFI/Microsoft`, `EFI/limine`, `EFI/norse-sdboot`,
//!   `EFI/cachyos-eac`, or `/boot/grub`.
//! * Preserves user edits in `EFI/refind/refind.conf` by managing all Norse settings inside an
//!   isolated drop-in (`EFI/refind/norse-refind.conf`) referenced via `include norse-refind.conf`.
//! * Enforces EAC Linux v2 PCR 7 hygiene by hiding `EFI/cachyos-eac` and
//!   `vmlinuz-linux-cachyos-eac` from rEFInd scans and never generating a rEFInd stanza for EAC
//!   kernels (EAC boots exclusively via UEFI `BootNext` direct jump to CachyOS `systemd-boot`).

use crate::bootverify::SBVERIFY;
use crate::grub;
use crate::limine;
use crate::runner::{Cmd, CommandRunner};
use crate::secureboot::{self, SecureBoot};
use crate::sysroot::SysRoot;
use std::fs;
use std::path::{Component, Path};
use std::time::Duration;

// ---------------------------------------------------------------------------
// 1. Gates & Canonical Constants
// ---------------------------------------------------------------------------

/// Master write gate for `rEFInd` ESP, `/etc/default/norse-refind`, and UEFI NVRAM writes.
pub const REFIND_WRITE_OPEN: bool = true;

/// Persistent configuration file for Norse `rEFInd` settings.
pub const REFIND_DEFAULTS_FILE: &str = "/etc/default/norse-refind";

/// Exclusive `rEFInd` directory relative to the ESP root.
pub const REFIND_ESP_DIR_REL: &str = "EFI/refind";

/// Primary `rEFInd` x86_64 EFI binary relative to the ESP root.
pub const REFIND_EFI_REL: &str = "EFI/refind/refind_x64.efi";

/// Main `rEFInd` configuration file relative to the ESP root (user edits preserved).
pub const REFIND_CONF_REL: &str = "EFI/refind/refind.conf";

/// Norse-managed `rEFInd` drop-in configuration file relative to the ESP root.
pub const REFIND_DROPIN_REL: &str = "EFI/refind/norse-refind.conf";

/// `rEFInd` Btrfs UEFI filesystem driver relative to the ESP root.
pub const REFIND_BTRFS_DRIVER_REL: &str = "EFI/refind/drivers_x64/btrfs_x64.efi";

/// Canonical UEFI NVRAM label for the Norse `rEFInd` boot entry.
pub const REFIND_UEFI_LABEL: &str = "rEFInd Boot Manager (Norse)";

/// Persistent Norse `rEFInd` state directory on the root filesystem.
pub const REFIND_STATE_DIR: &str = "/var/lib/debian-update/refind";

/// Snapshot of `efibootmgr -v` captured prior to changing UEFI `BootOrder`.
pub const REFIND_PREV_BOOTORDER_FILE: &str =
    "/var/lib/debian-update/refind/previous-bootorder.json";

/// Canonical include line appended idempotently to `EFI/refind/refind.conf`.
pub const REFIND_INCLUDE_LINE: &str = "include norse-refind.conf";

/// Directory excluded from rEFInd scanning to prevent broken PCR 7 EAC chainloads.
pub const REFIND_EAC_DONT_SCAN_DIR: &str = "EFI/cachyos-eac";

/// Kernel binary excluded from rEFInd scanning to prevent broken PCR 7 EAC direct boots.
pub const REFIND_EAC_DONT_SCAN_FILE: &str = "vmlinuz-linux-cachyos-eac";

const SBVERIFY_TIMEOUT: Duration = Duration::from_secs(10);

const ALLOWED_SCANFOR: &[&str] = &[
    "internal",
    "external",
    "optical",
    "manual",
    "firmware",
    "hdbios",
    "biosexternal",
    "cd",
    "netboot",
];

// ---------------------------------------------------------------------------
// 2. Configuration Model (`/etc/default/norse-refind`)
// ---------------------------------------------------------------------------

/// Complete user-configurable settings for `rEFInd`, persisted in [`REFIND_DEFAULTS_FILE`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefindConfig {
    /// Menu timeout in seconds (`0..=60`, default `10`).
    pub timeout: u8,
    /// Display resolution (`"max"`, `"1920 1080"`, `"2560 1440"`, `"3840 2160"`, default `"max"`).
    pub resolution: String,
    /// Built-in visual preset (`"norse-calm"`, `"minimal"`, `"default"`, default `"norse-calm"`).
    pub theme_preset: String,
    /// Optional relative path under `EFI/refind/themes/.../theme.conf` (or `themes/.../theme.conf`).
    pub custom_theme_include: String,
    /// Ordered `scanfor` targets (default `["internal", "external", "manual"]`).
    pub scanfor: Vec<String>,
    /// `use_graphics_for` setting (`"linux,windows"`, `"linux"`, `"none"`, default `"linux,windows"`).
    pub use_graphics_for: String,
    /// When `true`, emits `hideui hints,arrows` for a calm, uncluttered menu.
    pub hide_ui_hints: bool,
    /// When `true`, deploys and verifies `EFI/refind/drivers_x64/btrfs_x64.efi`.
    pub enable_btrfs_driver: bool,
    /// When `true` (default), emits `dont_scan_dirs EFI/cachyos-eac` and
    /// `dont_scan_files vmlinuz-linux-cachyos-eac` to prevent broken PCR 7 EAC boots.
    pub hide_eac_entries: bool,
    /// Default menu selection (`""` -> auto/first stanza).
    pub default_selection: String,
    /// Validated extra kernel flags for Debian/CachyOS manual stanzas.
    pub cmdline_extra: String,
    /// Ordered non-EAC kernel releases for Zone 2 manual stanzas.
    pub entry_order: Vec<String>,
}

impl Default for RefindConfig {
    fn default() -> Self {
        Self {
            timeout: 10,
            resolution: "max".to_owned(),
            theme_preset: "norse-calm".to_owned(),
            custom_theme_include: String::new(),
            scanfor: vec![
                "internal".to_owned(),
                "external".to_owned(),
                "manual".to_owned(),
            ],
            use_graphics_for: "linux,windows".to_owned(),
            hide_ui_hints: true,
            enable_btrfs_driver: true,
            hide_eac_entries: true,
            default_selection: String::new(),
            cmdline_extra: String::new(),
            entry_order: Vec::new(),
        }
    }
}

impl RefindConfig {
    /// Parses `/etc/default/norse-refind` key=value text, falling back to safe defaults for
    /// missing or malformed keys.
    #[must_use]
    pub fn parse_defaults(raw: &str) -> Self {
        let mut cfg = Self::default();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((key, val_raw)) = trimmed.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let val = val_raw.trim().trim_matches('"').trim_matches('\'');
            match key {
                "REFIND_TIMEOUT" => {
                    if let Ok(n) = val.parse::<u8>() {
                        cfg.timeout = n.min(60);
                    }
                }
                "REFIND_RESOLUTION" => {
                    if is_valid_resolution(val) {
                        cfg.resolution = val.to_owned();
                    }
                }
                "REFIND_THEME_PRESET" => {
                    if is_valid_theme_preset(val) {
                        cfg.theme_preset = val.to_owned();
                    }
                }
                "REFIND_CUSTOM_THEME_INCLUDE" => {
                    if val.is_empty() {
                        cfg.custom_theme_include.clear();
                    } else if is_valid_custom_theme_include(val) {
                        cfg.custom_theme_include = val.to_owned();
                    }
                }
                "REFIND_SCANFOR" => {
                    let parsed: Vec<String> = val
                        .split(',')
                        .map(str::trim)
                        .filter(|s| ALLOWED_SCANFOR.contains(s))
                        .map(str::to_owned)
                        .collect();
                    if !parsed.is_empty() {
                        cfg.scanfor = parsed;
                    }
                }
                "REFIND_USE_GRAPHICS_FOR" => {
                    if is_valid_use_graphics_for(val) {
                        cfg.use_graphics_for = val.to_owned();
                    }
                }
                "REFIND_HIDE_UI_HINTS" => {
                    if let Some(b) = parse_bool(val) {
                        cfg.hide_ui_hints = b;
                    }
                }
                "REFIND_ENABLE_BTRFS_DRIVER" => {
                    if let Some(b) = parse_bool(val) {
                        cfg.enable_btrfs_driver = b;
                    }
                }
                "REFIND_HIDE_EAC_ENTRIES" => {
                    if let Some(b) = parse_bool(val) {
                        cfg.hide_eac_entries = b;
                    }
                }
                "REFIND_DEFAULT_SELECTION" => {
                    if val.is_empty() {
                        cfg.default_selection.clear();
                    } else if is_valid_default_selection(val) {
                        cfg.default_selection = val.to_owned();
                    }
                }
                "REFIND_CMDLINE_EXTRA" => {
                    if val.is_empty() {
                        cfg.cmdline_extra.clear();
                    } else if let Ok(tokens) = grub::parse_and_validate_cmdline(val) {
                        cfg.cmdline_extra = tokens.join(" ");
                    }
                }
                "REFIND_ENTRY_ORDER" => {
                    cfg.entry_order = val
                        .split(',')
                        .map(str::trim)
                        .filter(|s| {
                            !s.is_empty()
                                && !is_eac_kernel_rel(s)
                                && grub::validate_kernel_rel(s).is_ok()
                        })
                        .map(str::to_owned)
                        .collect();
                }
                _ => {}
            }
        }
        cfg
    }

    /// Serializes this configuration into canonical `/etc/default/norse-refind` key=value format.
    #[must_use]
    pub fn serialize_kv(&self) -> String {
        let resolution = if is_valid_resolution(&self.resolution) {
            self.resolution.as_str()
        } else {
            "max"
        };
        let theme_preset = if is_valid_theme_preset(&self.theme_preset) {
            self.theme_preset.as_str()
        } else {
            "norse-calm"
        };
        let custom_theme = if is_valid_custom_theme_include(&self.custom_theme_include) {
            self.custom_theme_include.trim()
        } else {
            ""
        };
        let scanfor: Vec<&str> = self
            .scanfor
            .iter()
            .map(String::as_str)
            .filter(|s| ALLOWED_SCANFOR.contains(s))
            .collect();
        let scanfor_str = if scanfor.is_empty() {
            "internal,external,manual".to_owned()
        } else {
            scanfor.join(",")
        };
        let use_graphics_for = if is_valid_use_graphics_for(&self.use_graphics_for) {
            self.use_graphics_for.as_str()
        } else {
            "linux,windows"
        };
        let default_selection = if is_valid_default_selection(&self.default_selection) {
            self.default_selection.trim()
        } else {
            ""
        };
        let extra = grub::parse_and_validate_cmdline(&self.cmdline_extra)
            .map(|toks| toks.join(" "))
            .unwrap_or_default();
        let order: Vec<&str> = self
            .entry_order
            .iter()
            .map(String::as_str)
            .filter(|s| !is_eac_kernel_rel(s) && grub::validate_kernel_rel(s).is_ok())
            .collect();

        format!(
            "# Managed by debian-update (Norse rEFInd)\n\
             REFIND_TIMEOUT=\"{}\"\n\
             REFIND_RESOLUTION=\"{}\"\n\
             REFIND_THEME_PRESET=\"{}\"\n\
             REFIND_CUSTOM_THEME_INCLUDE=\"{}\"\n\
             REFIND_SCANFOR=\"{}\"\n\
             REFIND_USE_GRAPHICS_FOR=\"{}\"\n\
             REFIND_HIDE_UI_HINTS=\"{}\"\n\
             REFIND_ENABLE_BTRFS_DRIVER=\"{}\"\n\
             REFIND_HIDE_EAC_ENTRIES=\"{}\"\n\
             REFIND_DEFAULT_SELECTION=\"{}\"\n\
             REFIND_CMDLINE_EXTRA=\"{}\"\n\
             REFIND_ENTRY_ORDER=\"{}\"\n",
            self.timeout.min(60),
            resolution,
            theme_preset,
            custom_theme,
            scanfor_str,
            use_graphics_for,
            yes_no(self.hide_ui_hints),
            yes_no(self.enable_btrfs_driver),
            yes_no(self.hide_eac_entries),
            default_selection,
            extra,
            order.join(","),
        )
    }

    /// Strictly validates all fields of this [`RefindConfig`].
    pub fn validate(&self) -> Result<(), String> {
        if self.timeout > 60 {
            return Err(format!("timeout {} exceeds maximum of 60", self.timeout));
        }
        if !is_valid_resolution(&self.resolution) {
            return Err(format!(
                "invalid resolution {:?} (expected 'max', '1920 1080', '2560 1440', or '3840 2160')",
                self.resolution
            ));
        }
        if !is_valid_theme_preset(&self.theme_preset) {
            return Err(format!(
                "invalid theme_preset {:?} (expected 'norse-calm', 'minimal', or 'default')",
                self.theme_preset
            ));
        }
        if !self.custom_theme_include.trim().is_empty()
            && !is_valid_custom_theme_include(&self.custom_theme_include)
        {
            return Err(format!(
                "invalid custom_theme_include {:?} (must be a safe relative path under EFI/refind/themes/.../theme.conf)",
                self.custom_theme_include
            ));
        }
        if self.scanfor.is_empty() {
            return Err("scanfor must contain at least one scan target".to_owned());
        }
        for item in &self.scanfor {
            if !ALLOWED_SCANFOR.contains(&item.as_str()) {
                return Err(format!("invalid scanfor target {item:?}"));
            }
        }
        if !is_valid_use_graphics_for(&self.use_graphics_for) {
            return Err(format!(
                "invalid use_graphics_for {:?} (expected 'linux,windows', 'linux', or 'none')",
                self.use_graphics_for
            ));
        }
        if !self.default_selection.trim().is_empty()
            && !is_valid_default_selection(&self.default_selection)
        {
            return Err(format!(
                "invalid default_selection {:?} (contains forbidden characters)",
                self.default_selection
            ));
        }
        if !self.cmdline_extra.trim().is_empty() {
            let _ = grub::parse_and_validate_cmdline(&self.cmdline_extra)?;
        }
        for rel in &self.entry_order {
            if is_eac_kernel_rel(rel) {
                return Err(format!(
                    "EAC kernel release {rel:?} must not be added to rEFInd manual stanzas (use UEFI BootNext instead)"
                ));
            }
            grub::validate_kernel_rel(rel)
                .map_err(|e| format!("invalid entry_order kernel release {rel:?}: {e}"))?;
        }
        Ok(())
    }
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn is_valid_resolution(res: &str) -> bool {
    matches!(res, "max" | "1920 1080" | "2560 1440" | "3840 2160")
}

fn is_valid_theme_preset(preset: &str) -> bool {
    matches!(preset, "norse-calm" | "minimal" | "default")
}

fn is_valid_use_graphics_for(val: &str) -> bool {
    matches!(val, "linux,windows" | "linux" | "none")
}

fn is_eac_kernel_rel(rel: &str) -> bool {
    rel.to_ascii_lowercase().contains("cachyos-eac")
}

fn is_valid_custom_theme_include(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return false;
    }
    if trimmed.starts_with('/')
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.contains(['\n', '\r', '\0', '"', '\'', ';', '`', '$', '|', '&'])
    {
        return false;
    }
    let normalized = trimmed
        .strip_prefix("EFI/refind/")
        .or_else(|| trimmed.strip_prefix("efi/refind/"))
        .unwrap_or(trimmed);
    normalized.starts_with("themes/")
        && normalized.ends_with("/theme.conf")
        && normalized.len() > "themes//theme.conf".len()
        && normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

fn is_valid_default_selection(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && !trimmed.contains(['\n', '\r', '\0', '"', '\'', ';', '`', '$', '|', '&'])
        && trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

fn sanitize_cmdline(base_root_flags: &str, extra: &str) -> String {
    let mut combined: Vec<String> = Vec::new();
    for tok in base_root_flags.split_whitespace() {
        if tok.contains(['\n', '\r', '\0', '"', '\'', ';', '`', '$', '|', '&']) {
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        if lower.starts_with("boot_image=") || lower.starts_with("initrd=") {
            continue;
        }
        if !combined.iter().any(|existing| existing == tok) {
            combined.push(tok.to_owned());
        }
    }
    if let Ok(extra_toks) = grub::parse_and_validate_cmdline(extra) {
        for tok in extra_toks {
            if !combined.iter().any(|existing| existing == &tok) {
                combined.push(tok);
            }
        }
    }
    combined.join(" ")
}

// ---------------------------------------------------------------------------
// 3. Drop-In Renderer & Non-Destructive `refind.conf` Include Helper
// ---------------------------------------------------------------------------

/// Renders `EFI/refind/norse-refind.conf` from [`RefindConfig`], combining `base_root_flags`
/// with `cfg.cmdline_extra` for manual Debian/CachyOS kernel stanzas and optionally emitting a
/// Windows Boot Manager stanza when `esp_has_windows` is `true`.
///
/// EAC kernels are strictly excluded from manual stanzas; when `cfg.hide_eac_entries` is `true`,
/// explicit `dont_scan_dirs EFI/cachyos-eac` and `dont_scan_files vmlinuz-linux-cachyos-eac`
/// directives are emitted to prevent PCR 7 pollution.
#[must_use]
pub fn render_norse_refind_dropin(
    cfg: &RefindConfig,
    base_root_flags: &str,
    esp_has_windows: bool,
) -> String {
    render_norse_refind_dropin_with_eac(cfg, base_root_flags, esp_has_windows, None)
}

/// Same as [`render_norse_refind_dropin`], and when `eac_bootnum` is a valid 4-hex UEFI `BootNum`
/// also appends rEFInd `0.14.2`'s native `firmware_bootnum XXXX` stanza (which triggers
/// `EfiResetCold` to wipe TPM2 PCR 0-15 before booting `/EFI/cachyos-eac/systemd-bootx64.efi`).
#[must_use]
pub fn render_norse_refind_dropin_with_eac(
    cfg: &RefindConfig,
    base_root_flags: &str,
    esp_has_windows: bool,
    eac_bootnum: Option<&str>,
) -> String {
    let mut out = String::from(
        "# Managed by debian-update (Norse rEFInd drop-in)\n\
         # Included from EFI/refind/refind.conf — do not edit manually.\n\n",
    );

    out.push_str(&format!("timeout {}\n", cfg.timeout.min(60)));

    let resolution = if is_valid_resolution(&cfg.resolution) {
        cfg.resolution.as_str()
    } else {
        "max"
    };
    out.push_str(&format!("resolution {resolution}\n"));

    let scanfor: Vec<&str> = cfg
        .scanfor
        .iter()
        .map(String::as_str)
        .filter(|s| ALLOWED_SCANFOR.contains(s))
        .collect();
    if scanfor.is_empty() {
        out.push_str("scanfor internal,external,manual\n");
    } else {
        out.push_str(&format!("scanfor {}\n", scanfor.join(",")));
    }

    match cfg.use_graphics_for.as_str() {
        "linux,windows" => out.push_str("use_graphics_for linux,windows\n"),
        "linux" => out.push_str("use_graphics_for linux\n"),
        "none" => out.push_str("# use_graphics_for disabled (text mode)\n"),
        _ => out.push_str("use_graphics_for linux,windows\n"),
    }

    match cfg.theme_preset.as_str() {
        "minimal" => {
            out.push_str("# theme_preset: minimal\n");
            out.push_str("hideui singleuser,hints,arrows,badges\n");
        }
        "default" => {
            out.push_str("# theme_preset: default\n");
            if cfg.hide_ui_hints {
                out.push_str("hideui hints,arrows\n");
            }
        }
        _ => {
            out.push_str("# theme_preset: norse-calm\n");
            out.push_str("showtools shutdown,reboot,firmware\n");
            if cfg.hide_ui_hints {
                out.push_str("hideui hints,arrows\n");
            }
        }
    }

    if is_valid_custom_theme_include(&cfg.custom_theme_include) {
        let trimmed = cfg.custom_theme_include.trim();
        let rel = trimmed
            .strip_prefix("EFI/refind/")
            .or_else(|| trimmed.strip_prefix("efi/refind/"))
            .unwrap_or(trimmed);
        out.push_str(&format!("include {rel}\n"));
    }

    if cfg.hide_eac_entries {
        out.push_str("\n# EAC Linux v2 PCR 7 hygiene: boot EAC only via UEFI BootNext\n");
        out.push_str(&format!("dont_scan_dirs {REFIND_EAC_DONT_SCAN_DIR}\n"));
        out.push_str(&format!("dont_scan_files {REFIND_EAC_DONT_SCAN_FILE}\n"));
    }

    if is_valid_default_selection(&cfg.default_selection) {
        out.push_str(&format!(
            "default_selection \"{}\"\n",
            cfg.default_selection.trim()
        ));
    }

    let options = sanitize_cmdline(base_root_flags, &cfg.cmdline_extra);
    let valid_kernels: Vec<&str> = cfg
        .entry_order
        .iter()
        .map(String::as_str)
        .filter(|rel| !is_eac_kernel_rel(rel) && grub::validate_kernel_rel(rel).is_ok())
        .collect();
    let valid_eac_num = eac_bootnum
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 4 && s.bytes().all(|b| b.is_ascii_hexdigit()));

    if !valid_kernels.is_empty() || esp_has_windows || valid_eac_num.is_some() {
        out.push_str("\n# Zone 2 manual stanzas\n");
    }

    for rel in valid_kernels {
        let title = if rel.to_ascii_lowercase().contains("cachyos") {
            format!("Debian CachyOS ({rel})")
        } else {
            format!("Debian GNU/Linux ({rel})")
        };
        out.push_str(&format!(
            "\nmenuentry \"{title}\" {{\n\
             \ticon /EFI/refind/icons/os_debian.png\n\
             \tloader /boot/vmlinuz-{rel}\n\
             \tinitrd /boot/initrd.img-{rel}\n\
             \toptions \"{options}\"\n\
             }}\n"
        ));
    }

    if let Some(bootnum) = valid_eac_num {
        out.push_str(&format!(
            "\n# Native UEFI BootNext + EfiResetCold (wipes TPM2 PCR 7 before EAC boot)\n\
             menuentry \"Debian (Easy Anti-Cheat)\" {{\n\
             \ticon /EFI/refind/icons/os_linux.png\n\
             \tfirmware_bootnum {bootnum}\n\
             }}\n"
        ));
    }

    if esp_has_windows {
        out.push_str(
            "\nmenuentry \"Windows Boot Manager\" {\n\
             \ticon /EFI/refind/icons/os_win8.png\n\
             \tloader /EFI/Microsoft/Boot/bootmgfw.efi\n\
             }\n",
        );
    }

    out
}

/// Idempotently ensures `include norse-refind.conf` appears as an active (non-comment) directive
/// in `refind.conf` without modifying or destroying any existing user edits.
#[must_use]
pub fn ensure_include_line(refind_conf: &str) -> String {
    if has_norse_include_line(refind_conf) {
        return refind_conf.to_owned();
    }
    let mut out = refind_conf.to_owned();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str("# Managed by debian-update\n");
    out.push_str(REFIND_INCLUDE_LINE);
    out.push('\n');
    out
}

/// Returns `true` when `refind_conf` contains an active `include norse-refind.conf` directive.
#[must_use]
pub fn has_norse_include_line(refind_conf: &str) -> bool {
    for line in refind_conf.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let (Some("include"), Some(target), None) = (parts.next(), parts.next(), parts.next())
            && target.trim_matches('"').eq_ignore_ascii_case("norse-refind.conf")
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `content` contains both `dont_scan_dirs` for `EFI/cachyos-eac` and
/// `dont_scan_files` for `vmlinuz-linux-cachyos-eac`.
#[must_use]
pub fn has_eac_dont_scan_hygiene(content: &str) -> bool {
    let mut hides_dir = false;
    let mut hides_file = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let rest: String = parts.collect::<Vec<&str>>().join(" ");
        let lower = rest.to_ascii_lowercase();
        if key == "dont_scan_dirs" && lower.contains("efi/cachyos-eac") {
            hides_dir = true;
        }
        if key == "dont_scan_files" && lower.contains("vmlinuz-linux-cachyos-eac") {
            hides_file = true;
        }
    }
    hides_dir && hides_file
}

// ---------------------------------------------------------------------------
// 4. Foreign-ESP Isolation & Verification (`verify_refind_state`)
// ---------------------------------------------------------------------------

/// Enforces foreign-ESP isolation: only paths under `EFI/refind/` are permitted. Never permits
/// writes to `EFI/debian`, `EFI/BOOT`, `EFI/Microsoft`, `EFI/limine`, `EFI/norse-sdboot`,
/// `EFI/cachyos-eac`, or `/boot/grub`.
pub fn validate_refind_esp_isolation(rel_or_abs: &Path) -> Result<(), String> {
    for comp in rel_or_abs.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "path traversal refused by rEFInd ESP isolation guard: {}",
                rel_or_abs.display()
            ));
        }
    }
    let lowered = rel_or_abs.to_string_lossy().to_ascii_lowercase();
    for forbidden in [
        "efi/debian",
        "efi/boot",
        "efi/microsoft",
        "efi/limine",
        "efi/norse-sdboot",
        "efi/cachyos-eac",
        "/boot/grub",
    ] {
        if lowered.contains(forbidden) {
            return Err(format!(
                "foreign bootloader path ({forbidden}) refused by rEFInd isolation guard: {}",
                rel_or_abs.display()
            ));
        }
    }
    if lowered.contains("efi/refind") {
        Ok(())
    } else {
        Err(format!(
            "path outside rEFInd namespace refused: {}",
            rel_or_abs.display()
        ))
    }
}

/// Single check result from [`verify_refind_state`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefindCheckItem {
    /// Target path or component checked.
    pub target: String,
    /// Whether this check passed.
    pub ok: bool,
    /// Short factual summary.
    pub detail: String,
}

/// Full FAT32 + `refind_x64.efi` + `refind.conf` + Btrfs driver + EAC hygiene + `sbverify` report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefindCheckReport {
    /// `true` iff every required check passed.
    pub ok: bool,
    /// `true` when `/proc/self/mountinfo` confirmed `vfat` on the ESP mount point.
    pub fat32_verified: bool,
    /// `true` when `EFI/refind/refind_x64.efi` exists on the ESP.
    pub efi_present: bool,
    /// `true` when `EFI/refind/refind.conf` exists on the ESP.
    pub conf_present: bool,
    /// `true` when `refind.conf` includes `norse-refind.conf`.
    pub dropin_included: bool,
    /// `true` when `EFI/refind/drivers_x64/btrfs_x64.efi` exists on the ESP.
    pub btrfs_driver_present: bool,
    /// `true` when `EFI/cachyos-eac` and `vmlinuz-linux-cachyos-eac` are hidden from rEFInd scan.
    pub eac_hidden: bool,
    /// Ordered check items.
    pub items: Vec<RefindCheckItem>,
}

/// Verifies FAT32 ESP mount, `EFI/refind/refind_x64.efi`, `EFI/refind/refind.conf`, Btrfs driver,
/// EAC `dont_scan` hygiene, and PE signatures via `sbverify --list` when available.
#[must_use]
pub fn verify_refind_state(
    root: &SysRoot,
    esp_root: &Path,
    runner: &dyn CommandRunner,
) -> RefindCheckReport {
    let mut items = Vec::new();

    let mountinfo_exists = root.path("/proc/self/mountinfo").is_file();
    let fat32_verified = if mountinfo_exists {
        limine::is_esp_mounted_fat32(root, esp_root)
    } else {
        true
    };
    if mountinfo_exists {
        items.push(RefindCheckItem {
            target: esp_root.display().to_string(),
            ok: fat32_verified,
            detail: if fat32_verified {
                "FAT32 (vfat) ESP verified".to_owned()
            } else {
                "ESP is NOT mounted as FAT32 (vfat)".to_owned()
            },
        });
    }

    let defaults_raw = fs::read_to_string(root.path(REFIND_DEFAULTS_FILE)).unwrap_or_default();
    let cfg = RefindConfig::parse_defaults(&defaults_raw);
    let sb_enabled = secureboot::secure_boot(root) == SecureBoot::Enabled;

    // 1. Verify EFI/refind/refind_x64.efi
    let host_efi = root.path(esp_root.join(REFIND_EFI_REL));
    let efi_present = host_efi.is_file();
    items.push(RefindCheckItem {
        target: REFIND_EFI_REL.to_owned(),
        ok: efi_present,
        detail: if efi_present {
            "rEFInd EFI binary present".to_owned()
        } else {
            "rEFInd EFI binary missing on ESP".to_owned()
        },
    });
    if efi_present && sb_enabled {
        let cmd = Cmd::new(SBVERIFY)
            .args(["--list", &host_efi.to_string_lossy()])
            .timeout(SBVERIFY_TIMEOUT);
        if let Ok(out) = runner.run(&cmd) {
            let sig_ok =
                out.success() && !out.stdout_text().contains("No signature table present");
            items.push(RefindCheckItem {
                target: format!("{REFIND_EFI_REL} (signature)"),
                ok: sig_ok,
                detail: if sig_ok {
                    "PE signature verified".to_owned()
                } else {
                    "missing or invalid Secure Boot PE signature".to_owned()
                },
            });
        }
    }

    // 2. Verify EFI/refind/refind.conf & drop-in include
    let host_conf = root.path(esp_root.join(REFIND_CONF_REL));
    let conf_content = fs::read_to_string(&host_conf).ok();
    let conf_present = conf_content.is_some();
    let dropin_included = conf_content
        .as_deref()
        .is_some_and(has_norse_include_line);
    items.push(RefindCheckItem {
        target: REFIND_CONF_REL.to_owned(),
        ok: conf_present,
        detail: if conf_present {
            if dropin_included {
                "refind.conf present with include norse-refind.conf".to_owned()
            } else {
                "refind.conf present (include norse-refind.conf not yet appended)".to_owned()
            }
        } else {
            "EFI/refind/refind.conf missing or unreadable".to_owned()
        },
    });

    let host_dropin = root.path(esp_root.join(REFIND_DROPIN_REL));
    let dropin_content = fs::read_to_string(&host_dropin).ok();
    if dropin_included {
        let dropin_ok = dropin_content.is_some();
        items.push(RefindCheckItem {
            target: REFIND_DROPIN_REL.to_owned(),
            ok: dropin_ok,
            detail: if dropin_ok {
                "norse-refind.conf drop-in present".to_owned()
            } else {
                "norse-refind.conf referenced by refind.conf but missing on ESP".to_owned()
            },
        });
    }

    // 3. Verify Btrfs UEFI driver
    let host_btrfs = root.path(esp_root.join(REFIND_BTRFS_DRIVER_REL));
    let btrfs_driver_present = host_btrfs.is_file();
    let btrfs_ok = btrfs_driver_present || !cfg.enable_btrfs_driver;
    items.push(RefindCheckItem {
        target: REFIND_BTRFS_DRIVER_REL.to_owned(),
        ok: btrfs_ok,
        detail: if btrfs_driver_present {
            "Btrfs UEFI driver present".to_owned()
        } else if cfg.enable_btrfs_driver {
            "Btrfs UEFI driver missing (enable_btrfs_driver=yes)".to_owned()
        } else {
            "Btrfs UEFI driver disabled in config".to_owned()
        },
    });
    if btrfs_driver_present && sb_enabled {
        let cmd = Cmd::new(SBVERIFY)
            .args(["--list", &host_btrfs.to_string_lossy()])
            .timeout(SBVERIFY_TIMEOUT);
        if let Ok(out) = runner.run(&cmd) {
            let sig_ok =
                out.success() && !out.stdout_text().contains("No signature table present");
            items.push(RefindCheckItem {
                target: format!("{REFIND_BTRFS_DRIVER_REL} (signature)"),
                ok: sig_ok,
                detail: if sig_ok {
                    "Btrfs driver PE signature verified".to_owned()
                } else {
                    "Btrfs driver missing Secure Boot PE signature".to_owned()
                },
            });
        }
    }

    // 4. Verify EAC dont_scan hygiene
    let combined_conf = format!(
        "{}\n{}",
        conf_content.as_deref().unwrap_or(""),
        dropin_content.as_deref().unwrap_or("")
    );
    let eac_hidden = has_eac_dont_scan_hygiene(&combined_conf);
    let eac_ok = eac_hidden || !cfg.hide_eac_entries;
    items.push(RefindCheckItem {
        target: "EAC PCR 7 scan hygiene".to_owned(),
        ok: eac_ok,
        detail: if eac_hidden {
            "EFI/cachyos-eac and vmlinuz-linux-cachyos-eac hidden from rEFInd".to_owned()
        } else if cfg.hide_eac_entries {
            "missing dont_scan_dirs EFI/cachyos-eac or dont_scan_files vmlinuz-linux-cachyos-eac"
                .to_owned()
        } else {
            "EAC scan hiding disabled in config".to_owned()
        },
    });

    let ok = fat32_verified && items.iter().all(|i| i.ok);

    RefindCheckReport {
        ok,
        fat32_verified,
        efi_present,
        conf_present,
        dropin_included,
        btrfs_driver_present,
        eac_hidden,
        items,
    }
}

// ---------------------------------------------------------------------------
// 5. UEFI BootOrder Helpers
// ---------------------------------------------------------------------------

/// Finds the 4-hex `BootXXXX` entry number for `rEFInd` from `efibootmgr -v` output.
#[must_use]
pub fn find_refind_bootnum_for_esp(
    efibootmgr_output: &str,
    esp_partuuid: Option<&str>,
) -> Option<String> {
    let want_uuid = esp_partuuid.map(|u| u.to_ascii_lowercase());
    let mut fallback: Option<String> = None;

    for line in efibootmgr_output.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("Boot") else {
            continue;
        };
        if rest.len() < 5 {
            continue;
        }
        let num = &rest[..4];
        if !num.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let is_refind = lower.contains("efi\\refind\\refind_x64.efi")
            || lower.contains("efi/refind/refind_x64.efi")
            || lower.contains(&REFIND_UEFI_LABEL.to_ascii_lowercase());
        if !is_refind {
            continue;
        }
        if let Some(ref uuid) = want_uuid {
            if lower.contains(uuid) {
                return Some(num.to_ascii_uppercase());
            }
            if fallback.is_none() {
                fallback = Some(num.to_ascii_uppercase());
            }
        } else {
            return Some(num.to_ascii_uppercase());
        }
    }
    fallback
}

/// Computes a UEFI `BootOrder` string placing `refind_num` first and `grub_num` second (if present),
/// preserving all other existing entries in their original order.
#[must_use]
pub fn compute_refind_first_boot_order(
    current_order: &[String],
    refind_num: &str,
    grub_num: Option<&str>,
) -> String {
    let mut out = Vec::with_capacity(current_order.len() + 2);
    let r_upper = refind_num.to_ascii_uppercase();
    out.push(r_upper.clone());
    if let Some(g) = grub_num {
        let g_upper = g.to_ascii_uppercase();
        if g_upper != r_upper {
            out.push(g_upper);
        }
    }
    for entry in current_order {
        let e_upper = entry.to_ascii_uppercase();
        if !out.iter().any(|x| x == &e_upper) {
            out.push(e_upper);
        }
    }
    out.join(",")
}

// ---------------------------------------------------------------------------
// 6. Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{FakeRunner, TempDir};

    #[test]
    fn config_roundtrip_and_validation() {
        let mut cfg = RefindConfig::default();
        assert_eq!(cfg.timeout, 10);
        assert_eq!(cfg.resolution, "max");
        assert_eq!(cfg.theme_preset, "norse-calm");
        assert!(cfg.hide_ui_hints);
        assert!(cfg.enable_btrfs_driver);
        assert!(cfg.hide_eac_entries);
        assert!(cfg.validate().is_ok());

        cfg.timeout = 15;
        cfg.resolution = "2560 1440".to_owned();
        cfg.theme_preset = "minimal".to_owned();
        cfg.custom_theme_include = "themes/norse/theme.conf".to_owned();
        cfg.scanfor = vec!["internal".to_owned(), "manual".to_owned()];
        cfg.use_graphics_for = "linux".to_owned();
        cfg.default_selection = "Debian GNU/Linux".to_owned();
        cfg.cmdline_extra = "quiet splash nvidia-drm.modeset=1".to_owned();
        cfg.entry_order = vec!["6.12.10-amd64".to_owned(), "6.12.9-cachyos".to_owned()];
        assert!(cfg.validate().is_ok());

        let kv = cfg.serialize_kv();
        let parsed = RefindConfig::parse_defaults(&kv);
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn config_rejects_eac_kernel_and_bad_values() {
        let mut cfg = RefindConfig::default();
        cfg.timeout = 61;
        assert!(cfg.validate().is_err());

        cfg.timeout = 10;
        cfg.resolution = "800 600".to_owned();
        assert!(cfg.validate().is_err());

        cfg.resolution = "max".to_owned();
        cfg.custom_theme_include = "../evil/theme.conf".to_owned();
        assert!(cfg.validate().is_err());

        cfg.custom_theme_include.clear();
        cfg.entry_order = vec!["6.12.10-cachyos-eac".to_owned()];
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn dropin_renders_eac_hygiene_and_manual_stanzas() {
        let mut cfg = RefindConfig::default();
        cfg.custom_theme_include = "EFI/refind/themes/frost/theme.conf".to_owned();
        cfg.cmdline_extra = "quiet splash".to_owned();
        cfg.entry_order = vec![
            "6.12.10-amd64".to_owned(),
            "6.12.10-cachyos-eac".to_owned(),
        ];

        let rendered = render_norse_refind_dropin(&cfg, "root=UUID=1234 ro", true);
        assert!(rendered.contains("timeout 10"));
        assert!(rendered.contains("resolution max"));
        assert!(rendered.contains("hideui hints,arrows"));
        assert!(rendered.contains("include themes/frost/theme.conf"));
        assert!(rendered.contains("dont_scan_dirs EFI/cachyos-eac"));
        assert!(rendered.contains("dont_scan_files vmlinuz-linux-cachyos-eac"));
        assert!(rendered.contains("menuentry \"Debian GNU/Linux (6.12.10-amd64)\""));
        assert!(rendered.contains("options \"root=UUID=1234 ro quiet splash\""));
        assert!(rendered.contains("menuentry \"Windows Boot Manager\""));
        assert!(!rendered.contains("menuentry \"Debian CachyOS (6.12.10-cachyos-eac)\""));
        assert!(has_eac_dont_scan_hygiene(&rendered));
    }

    #[test]
    fn ensure_include_line_is_idempotent_and_preserves_user_edits() {
        let user_conf = "# My custom refind.conf\ntimeout 20\nbanner mybanner.bmp\n";
        let once = ensure_include_line(user_conf);
        assert!(once.starts_with(user_conf));
        assert!(has_norse_include_line(&once));

        let twice = ensure_include_line(&once);
        assert_eq!(once, twice);

        // Commented-out include must still append an active include.
        let commented = "# include norse-refind.conf\ntimeout 5\n";
        let with_inc = ensure_include_line(commented);
        assert!(has_norse_include_line(&with_inc));
    }

    #[test]
    fn isolation_guard_blocks_foreign_bootloaders() {
        assert!(validate_refind_esp_isolation(Path::new("/boot/efi/EFI/refind/refind.conf")).is_ok());
        assert!(validate_refind_esp_isolation(Path::new("EFI/refind/norse-refind.conf")).is_ok());
        assert!(validate_refind_esp_isolation(Path::new("/boot/efi/EFI/debian/grubx64.efi")).is_err());
        assert!(validate_refind_esp_isolation(Path::new("/boot/efi/EFI/cachyos-eac/systemd-bootx64.efi")).is_err());
        assert!(validate_refind_esp_isolation(Path::new("EFI/refind/../../EFI/debian/grub.cfg")).is_err());
    }

    #[test]
    fn verify_refind_state_reports_healthy_and_missing_states() {
        let tmp = TempDir::new("refind-verify").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let esp = Path::new("/boot/efi");
        let runner = FakeRunner::new();

        // Missing everything -> fails
        let report_empty = verify_refind_state(&root, esp, &runner);
        assert!(!report_empty.ok);
        assert!(!report_empty.efi_present);
        assert!(!report_empty.conf_present);
        assert!(!report_empty.btrfs_driver_present);
        assert!(!report_empty.eac_hidden);

        // Populate healthy ESP
        let refind_dir = tmp.path().join("boot/efi/EFI/refind");
        let drivers_dir = refind_dir.join("drivers_x64");
        fs::create_dir_all(&drivers_dir).expect("mkdir");
        fs::write(refind_dir.join("refind_x64.efi"), b"MZ-refind").expect("efi");
        fs::write(drivers_dir.join("btrfs_x64.efi"), b"MZ-btrfs").expect("btrfs");
        fs::write(
            refind_dir.join("refind.conf"),
            ensure_include_line("# stock refind.conf\n"),
        )
        .expect("conf");
        let cfg = RefindConfig::default();
        fs::write(
            refind_dir.join("norse-refind.conf"),
            render_norse_refind_dropin(&cfg, "root=UUID=abc ro", false),
        )
        .expect("dropin");

        let report_ok = verify_refind_state(&root, esp, &runner);
        assert!(report_ok.ok, "expected healthy report: {report_ok:?}");
        assert!(report_ok.efi_present);
        assert!(report_ok.conf_present);
        assert!(report_ok.dropin_included);
        assert!(report_ok.btrfs_driver_present);
        assert!(report_ok.eac_hidden);

        // Native rEFInd 0.14.2 firmware_bootnum EAC stanza keeps dont_scan hygiene intact.
        let with_eac =
            render_norse_refind_dropin_with_eac(&cfg, "root=UUID=abc ro", false, Some("000a"));
        assert!(with_eac.contains("dont_scan_dirs EFI/cachyos-eac"));
        assert!(with_eac.contains("menuentry \"Debian (Easy Anti-Cheat)\""));
        assert!(with_eac.contains("firmware_bootnum 000A"));
        // Invalid bootnum is ignored safely.
        let invalid_eac =
            render_norse_refind_dropin_with_eac(&cfg, "root=UUID=abc ro", false, Some("invalid"));
        assert!(!invalid_eac.contains("firmware_bootnum"));
    }
}
