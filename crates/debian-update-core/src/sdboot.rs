//! Pure-Rust unified `systemd-boot` engine for Debian testing (`forky`) and `sid`.
//!
//! Safety invariants:
//! * Zero `unsafe` code, zero non-test `.unwrap()`, zero new Cargo dependencies.
//! * Strictly read-only inspection and pure planning: never mutates `/boot`, ESP, `/etc`, or
//!   UEFI NVRAM directly.
//! * Enforces foreign-ESP isolation (never touches `EFI/debian`, `EFI/BOOT`, `EFI/Microsoft`,
//!   `EFI/limine`, `EFI/refind`, or `/boot/grub`).
//! * Content-addressed SHA-256-16 ESP asset pool (`EFI/norse-sdboot/pool/`) so live kernels and
//!   openSUSE-style Btrfs Snapper BLS Type #1 entries deduplicate identical `vmlinuz`/`initrd`
//!   images and garbage-collect safely without breaking any referenced snapshot entry.

use crate::bootverify::SBVERIFY;
use crate::debbuild::sha256_bytes;
use crate::eac;
use crate::grub;
use crate::limine::{self, SnapperInfoXml};
use crate::runner::{Cmd, CommandRunner};
use crate::secureboot::{self, SecureBoot};
use crate::sysroot::SysRoot;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

// ---------------------------------------------------------------------------
// 1. Gates & Canonical Constants
// ---------------------------------------------------------------------------

/// Master write gate for unified `systemd-boot` ESP, `/etc/default/norse-sdboot`, and NVRAM writes.
pub const SDBOOT_WRITE_OPEN: bool = true;

/// Persistent configuration file for Norse `systemd-boot` settings and hooks.
pub const SDBOOT_DEFAULTS_FILE: &str = "/etc/default/norse-sdboot";

/// Exclusive Norse `systemd-boot` namespace relative to the ESP root.
pub const SDBOOT_ESP_DIR_REL: &str = "EFI/norse-sdboot";

/// Content-addressed SHA-256-16 kernel/initrd asset pool relative to the ESP root.
pub const SDBOOT_POOL_REL: &str = "EFI/norse-sdboot/pool";

/// Direct `systemd-boot` EFI binary relative to the ESP root (Mode 2 / `sbctl` or unsigned).
pub const SDBOOT_EFI_REL: &str = "EFI/norse-sdboot/systemd-bootx64.efi";

/// Shim first-stage EFI binary relative to the ESP root (Mode 1: Standard Shim+MOK).
pub const SDBOOT_SHIM_REL: &str = "EFI/norse-sdboot/shimx64.efi";

/// Shim second-stage `systemd-boot` binary relative to the ESP root (Mode 1: Standard Shim+MOK).
pub const SDBOOT_SHIM_SECOND_STAGE_REL: &str = "EFI/norse-sdboot/grubx64.efi";

/// Boot Loader Specification `loader.conf` path relative to the ESP root.
pub const SDBOOT_LOADER_CONF_REL: &str = "loader/loader.conf";

/// Boot Loader Specification Type #1 entries directory relative to the ESP root.
pub const SDBOOT_ENTRIES_DIR_REL: &str = "loader/entries";

/// Persistent Norse `systemd-boot` state directory on the root filesystem.
pub const SDBOOT_STATE_DIR: &str = "/var/lib/debian-update/sdboot";

/// Snapshot of `efibootmgr -v` captured prior to changing UEFI `BootOrder`.
pub const SDBOOT_PREV_BOOTORDER_FILE: &str =
    "/var/lib/debian-update/sdboot/previous-bootorder.json";

/// Canonical UEFI NVRAM label for the Norse `systemd-boot` boot entry.
pub const SDBOOT_UEFI_LABEL: &str = "Debian systemd-boot (Norse)";

/// Debian kernel `postinst.d` hook for syncing Norse `systemd-boot`.
pub const SDBOOT_KERNEL_POSTINST_HOOK_PATH: &str = "/etc/kernel/postinst.d/zzz-norse-sdboot";

/// Debian kernel `postrm.d` hook for pruning removed kernels from Norse `systemd-boot`.
pub const SDBOOT_KERNEL_POSTRM_HOOK_PATH: &str = "/etc/kernel/postrm.d/zzz-norse-sdboot";

/// Debian `initramfs-tools` `post-update.d` hook for syncing regenerated initrds.
pub const SDBOOT_INITRAMFS_HOOK_PATH: &str = "/etc/initramfs/post-update.d/zzz-norse-sdboot";

/// `/etc/kernel/install.conf` managed with `layout=other` to prevent duplicate `zz-systemd-boot` copies.
pub const KERNEL_INSTALL_CONF_PATH: &str = "/etc/kernel/install.conf";

/// Canonical Debian/systemd kernel command line file.
pub const KERNEL_CMDLINE_PATH: &str = "/etc/kernel/cmdline";

const SBVERIFY_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// 2. Profile & Configuration Model (`/etc/default/norse-sdboot`)
// ---------------------------------------------------------------------------

/// Deployment and Secure Boot signing profile for unified `systemd-boot`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SdBootProfile {
    /// Mode 1: Debian signed Shim + MOK (`shimx64.efi` -> `grubx64.efi`).
    StandardShim,
    /// Mode 2: Unified `systemd-boot` with `sbctl` custom keys + untouched CachyOS EAC CA.
    #[default]
    UnifiedEacSbctl,
}

impl SdBootProfile {
    /// Canonical lowercase wire and config identifier.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StandardShim => "standard",
            Self::UnifiedEacSbctl => "eac-unified",
        }
    }

    /// Parses `"standard"` or `"eac-unified"` into [`SdBootProfile`].
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "standard" => Some(Self::StandardShim),
            "eac-unified" => Some(Self::UnifiedEacSbctl),
            _ => None,
        }
    }
}

/// Complete user-configurable settings for unified `systemd-boot`, persisted in
/// [`SDBOOT_DEFAULTS_FILE`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdBootConfig {
    /// Deployment profile (`standard` vs `eac-unified`).
    pub profile: SdBootProfile,
    /// Timeout display mode: `"seconds"`, `"menu-hidden"`, or `"menu-force"`.
    pub timeout_mode: String,
    /// Timeout duration in seconds (`0..=30`, used when `timeout_mode == "seconds"`).
    pub timeout_secs: u8,
    /// When `true`, emits `default @saved` in `loader.conf` to remember the last booted entry.
    pub remember_last: bool,
    /// UEFI console resolution mode: `"keep"`, `"auto"`, `"max"`, `"0"`, `"1"`, or `"2"`.
    pub console_mode: String,
    /// Whether the interactive kernel command-line editor (`e`) is allowed at boot.
    pub editor: bool,
    /// Whether `systemd-boot` auto-detects other boot entries (e.g. Windows Boot Manager).
    pub auto_entries: bool,
    /// Whether `systemd-boot` shows `Reboot Into Firmware Interface`.
    pub auto_firmware: bool,
    /// Whether `systemd-boot` shows `Reboot` in the boot menu.
    pub auto_reboot: bool,
    /// Whether `systemd-boot` shows `Power Off` in the boot menu.
    pub auto_poweroff: bool,
    /// Whether `systemd-boot` emits a PC speaker beep when the menu opens.
    pub beep: bool,
    /// Whether `systemd-boot` sets `OsIndications` for BitLocker recovery compatibility.
    pub reboot_for_bitlocker: bool,
    /// `secure-boot-enroll` directive in `loader.conf`: `"off"`, `"manual"`, or `"if-safe"`.
    pub secure_boot_enroll: String,
    /// Validated extra non-EAC kernel command line flags appended to `/etc/kernel/cmdline`.
    pub cmdline_extra: String,
    /// Snapper snapshot selection policy: `"important"`, `"daily"`, or `"recent"`.
    pub snapper_policy: String,
    /// Maximum number of Snapper snapshot entries (`0..=15`, `0` disables snapshot entries).
    pub snapper_depth: u8,
    /// Explicit kernel/entry ordering (kernel release strings, including EAC if present).
    pub entry_order: Vec<String>,
}

impl Default for SdBootConfig {
    fn default() -> Self {
        Self {
            profile: SdBootProfile::default(),
            timeout_mode: "seconds".to_owned(),
            timeout_secs: 5,
            remember_last: true,
            console_mode: "max".to_owned(),
            editor: false,
            auto_entries: true,
            auto_firmware: true,
            auto_reboot: false,
            auto_poweroff: false,
            beep: false,
            reboot_for_bitlocker: false,
            secure_boot_enroll: "if-safe".to_owned(),
            cmdline_extra: String::new(),
            snapper_policy: "important".to_owned(),
            snapper_depth: 5,
            entry_order: Vec::new(),
        }
    }
}

impl SdBootConfig {
    /// Parses `/etc/default/norse-sdboot` key=value text, falling back to safe defaults for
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
                "SDBOOT_PROFILE" => {
                    if let Some(p) = SdBootProfile::parse(val) {
                        cfg.profile = p;
                    }
                }
                "SDBOOT_TIMEOUT_MODE" => {
                    if matches!(val, "seconds" | "menu-hidden" | "menu-force") {
                        cfg.timeout_mode = val.to_owned();
                    }
                }
                "SDBOOT_TIMEOUT_SECS" => {
                    if let Ok(n) = val.parse::<u8>() {
                        cfg.timeout_secs = n.min(30);
                    }
                }
                "SDBOOT_REMEMBER_LAST" => {
                    if let Some(b) = parse_bool(val) {
                        cfg.remember_last = b;
                    }
                }
                "SDBOOT_CONSOLE_MODE" => {
                    if is_valid_console_mode(val) {
                        cfg.console_mode = val.to_owned();
                    }
                }
                "SDBOOT_EDITOR" => {
                    if let Some(b) = parse_bool(val) {
                        cfg.editor = b;
                    }
                }
                "SDBOOT_AUTO_ENTRIES" => {
                    if let Some(b) = parse_bool(val) {
                        cfg.auto_entries = b;
                    }
                }
                "SDBOOT_AUTO_FIRMWARE" => {
                    if let Some(b) = parse_bool(val) {
                        cfg.auto_firmware = b;
                    }
                }
                "SDBOOT_AUTO_REBOOT" => {
                    if let Some(b) = parse_bool(val) {
                        cfg.auto_reboot = b;
                    }
                }
                "SDBOOT_AUTO_POWEROFF" => {
                    if let Some(b) = parse_bool(val) {
                        cfg.auto_poweroff = b;
                    }
                }
                "SDBOOT_BEEP" => {
                    if let Some(b) = parse_bool(val) {
                        cfg.beep = b;
                    }
                }
                "SDBOOT_REBOOT_FOR_BITLOCKER" => {
                    if let Some(b) = parse_bool(val) {
                        cfg.reboot_for_bitlocker = b;
                    }
                }
                "SDBOOT_SECURE_BOOT_ENROLL" => {
                    if matches!(val, "off" | "manual" | "if-safe") {
                        cfg.secure_boot_enroll = val.to_owned();
                    }
                }
                "SDBOOT_CMDLINE_EXTRA" => {
                    if val.is_empty() {
                        cfg.cmdline_extra.clear();
                    } else if let Ok(tokens) = grub::parse_and_validate_cmdline(val) {
                        cfg.cmdline_extra = tokens.join(" ");
                    }
                }
                "SDBOOT_SNAPPER_POLICY" => {
                    if matches!(val, "important" | "daily" | "recent") {
                        cfg.snapper_policy = val.to_owned();
                    }
                }
                "SDBOOT_SNAPPER_DEPTH" => {
                    if let Ok(n) = val.parse::<u8>() {
                        cfg.snapper_depth = n.min(15);
                    }
                }
                "SDBOOT_ENTRY_ORDER" => {
                    cfg.entry_order = val
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && grub::validate_kernel_rel(s).is_ok())
                        .map(str::to_owned)
                        .collect();
                }
                _ => {}
            }
        }
        cfg
    }

    /// Serializes this configuration into canonical `/etc/default/norse-sdboot` key=value format.
    #[must_use]
    pub fn serialize_kv(&self) -> String {
        let timeout_mode = match self.timeout_mode.as_str() {
            "seconds" | "menu-hidden" | "menu-force" => self.timeout_mode.as_str(),
            _ => "seconds",
        };
        let console_mode = if is_valid_console_mode(&self.console_mode) {
            self.console_mode.as_str()
        } else {
            "max"
        };
        let sb_enroll = match self.secure_boot_enroll.as_str() {
            "off" | "manual" | "if-safe" => self.secure_boot_enroll.as_str(),
            _ => "if-safe",
        };
        let snapper_policy = match self.snapper_policy.as_str() {
            "important" | "daily" | "recent" => self.snapper_policy.as_str(),
            _ => "important",
        };
        let extra = grub::parse_and_validate_cmdline(&self.cmdline_extra)
            .map(|toks| toks.join(" "))
            .unwrap_or_default();
        let order: Vec<&str> = self
            .entry_order
            .iter()
            .map(String::as_str)
            .filter(|s| grub::validate_kernel_rel(s).is_ok())
            .collect();

        format!(
            "# Managed by debian-update (Norse systemd-boot)\n\
             SDBOOT_PROFILE=\"{}\"\n\
             SDBOOT_TIMEOUT_MODE=\"{}\"\n\
             SDBOOT_TIMEOUT_SECS=\"{}\"\n\
             SDBOOT_REMEMBER_LAST=\"{}\"\n\
             SDBOOT_CONSOLE_MODE=\"{}\"\n\
             SDBOOT_EDITOR=\"{}\"\n\
             SDBOOT_AUTO_ENTRIES=\"{}\"\n\
             SDBOOT_AUTO_FIRMWARE=\"{}\"\n\
             SDBOOT_AUTO_REBOOT=\"{}\"\n\
             SDBOOT_AUTO_POWEROFF=\"{}\"\n\
             SDBOOT_BEEP=\"{}\"\n\
             SDBOOT_REBOOT_FOR_BITLOCKER=\"{}\"\n\
             SDBOOT_SECURE_BOOT_ENROLL=\"{}\"\n\
             SDBOOT_CMDLINE_EXTRA=\"{}\"\n\
             SDBOOT_SNAPPER_POLICY=\"{}\"\n\
             SDBOOT_SNAPPER_DEPTH=\"{}\"\n\
             SDBOOT_ENTRY_ORDER=\"{}\"\n",
            self.profile.as_str(),
            timeout_mode,
            self.timeout_secs.min(30),
            yes_no(self.remember_last),
            console_mode,
            yes_no(self.editor),
            yes_no(self.auto_entries),
            yes_no(self.auto_firmware),
            yes_no(self.auto_reboot),
            yes_no(self.auto_poweroff),
            yes_no(self.beep),
            yes_no(self.reboot_for_bitlocker),
            sb_enroll,
            extra,
            snapper_policy,
            self.snapper_depth.min(15),
            order.join(","),
        )
    }

    /// Strictly validates all fields of this [`SdBootConfig`].
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(
            self.timeout_mode.as_str(),
            "seconds" | "menu-hidden" | "menu-force"
        ) {
            return Err(format!(
                "invalid timeout_mode {:?} (expected 'seconds', 'menu-hidden', or 'menu-force')",
                self.timeout_mode
            ));
        }
        if self.timeout_secs > 30 {
            return Err(format!(
                "timeout_secs {} exceeds maximum of 30",
                self.timeout_secs
            ));
        }
        if !is_valid_console_mode(&self.console_mode) {
            return Err(format!(
                "invalid console_mode {:?} (expected keep/auto/max/0/1/2)",
                self.console_mode
            ));
        }
        if !matches!(
            self.secure_boot_enroll.as_str(),
            "off" | "manual" | "if-safe"
        ) {
            return Err(format!(
                "invalid secure_boot_enroll {:?} (expected off/manual/if-safe)",
                self.secure_boot_enroll
            ));
        }
        if !self.cmdline_extra.trim().is_empty() {
            let _ = grub::parse_and_validate_cmdline(&self.cmdline_extra)?;
        }
        if !matches!(
            self.snapper_policy.as_str(),
            "important" | "daily" | "recent"
        ) {
            return Err(format!(
                "invalid snapper_policy {:?} (expected important/daily/recent)",
                self.snapper_policy
            ));
        }
        if self.snapper_depth > 15 {
            return Err(format!(
                "snapper_depth {} exceeds maximum of 15",
                self.snapper_depth
            ));
        }
        for rel in &self.entry_order {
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

fn is_valid_console_mode(mode: &str) -> bool {
    matches!(mode, "keep" | "auto" | "max" | "0" | "1" | "2")
}

/// Validates a BLS entry ID or filename pattern (e.g. `norse-debian-6.12.conf` or `norse-*.conf`).
fn is_valid_entry_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*' | b'@'))
}

/// Renders `/boot/efi/loader/loader.conf` from [`SdBootConfig`].
#[must_use]
pub fn render_loader_conf(cfg: &SdBootConfig, default_entry_id: Option<&str>) -> String {
    let mut out = String::from("# Managed by debian-update (Norse systemd-boot)\n");
    if cfg.remember_last {
        out.push_str("default @saved\n");
    } else if let Some(id) = default_entry_id.map(str::trim).filter(|s| is_valid_entry_id(s)) {
        out.push_str(&format!("default {id}\n"));
    }

    match cfg.timeout_mode.as_str() {
        "menu-hidden" => out.push_str("timeout menu-hidden\n"),
        "menu-force" => out.push_str("timeout menu-force\n"),
        _ => out.push_str(&format!("timeout {}\n", cfg.timeout_secs.min(30))),
    }

    let console_mode = if is_valid_console_mode(&cfg.console_mode) {
        cfg.console_mode.as_str()
    } else {
        "max"
    };
    let sb_enroll = match cfg.secure_boot_enroll.as_str() {
        "off" | "manual" | "if-safe" => cfg.secure_boot_enroll.as_str(),
        _ => "if-safe",
    };

    out.push_str(&format!("console-mode {console_mode}\n"));
    out.push_str(&format!("editor {}\n", yes_no(cfg.editor)));
    out.push_str(&format!("auto-entries {}\n", yes_no(cfg.auto_entries)));
    out.push_str(&format!("auto-firmware {}\n", yes_no(cfg.auto_firmware)));
    out.push_str(&format!("auto-reboot {}\n", yes_no(cfg.auto_reboot)));
    out.push_str(&format!("auto-poweroff {}\n", yes_no(cfg.auto_poweroff)));
    out.push_str(&format!("beep {}\n", yes_no(cfg.beep)));
    out.push_str(&format!(
        "reboot-for-bitlocker {}\n",
        yes_no(cfg.reboot_for_bitlocker)
    ));
    out.push_str(&format!("secure-boot-enroll {sb_enroll}\n"));
    out
}

/// Renders `/etc/kernel/cmdline` by combining validated `base_root_flags` (must contain `root=...`)
/// with validated `extra` non-EAC kernel flags, deduplicating identical tokens in order.
pub fn render_kernel_cmdline(base_root_flags: &str, extra: &str) -> Result<String, String> {
    let base_trimmed = base_root_flags.trim();
    if base_trimmed.is_empty() {
        return Err("base_root_flags must not be empty (missing root=...)".to_owned());
    }
    let base_tokens = validate_cmdline_tokens(base_trimmed, "base_root_flags")?;
    let extra_tokens = if extra.trim().is_empty() {
        Vec::new()
    } else {
        grub::parse_and_validate_cmdline(extra)?
    };

    let mut combined: Vec<String> = Vec::with_capacity(base_tokens.len() + extra_tokens.len());
    for tok in base_tokens.into_iter().chain(extra_tokens.into_iter()) {
        if !combined.iter().any(|existing| existing == &tok) {
            combined.push(tok);
        }
    }

    if !combined.iter().any(|t| t.starts_with("root=")) {
        return Err("kernel cmdline must include a root= parameter".to_owned());
    }

    Ok(combined.join(" "))
}

/// Validates kernel cmdline tokens against control characters, newlines, and shell metacharacters.
fn validate_cmdline_tokens(raw: &str, label: &str) -> Result<Vec<String>, String> {
    if raw.bytes().any(|b| b < 0x20 && b != b' ' && b != b'\t') || raw.contains(['\n', '\r', '\0']) {
        return Err(format!("{label} contains control characters or newlines"));
    }
    let mut out = Vec::new();
    for tok in raw.split_whitespace() {
        if tok.contains([';', '|', '&', '$', '`', '"', '\'', '<', '>', '\\', '(', ')']) {
            return Err(format!(
                "{label} token {tok:?} contains forbidden shell metacharacters"
            ));
        }
        let lower = tok.to_ascii_lowercase();
        if lower.starts_with("boot_image=") || lower.starts_with("initrd=") {
            continue;
        }
        out.push(tok.to_owned());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 3. Content-Addressed SHA-256-16 ESP Asset Pool
// ---------------------------------------------------------------------------

/// Computes a content-addressed pool filename `<prefix>-<16hex>` using the first 16 lowercase hex
/// characters of the SHA-256 digest of `bytes` (e.g. `vmlinuz-0123456789abcdef`).
#[must_use]
pub fn pool_asset_name(prefix: &str, bytes: &[u8]) -> String {
    let digest = sha256_bytes(bytes);
    let short_hex = &digest[..16];
    let safe_prefix: String = prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect();
    let p = if safe_prefix.is_empty() {
        "asset"
    } else {
        safe_prefix.as_str()
    };
    format!("{p}-{short_hex}")
}

/// Returns the ESP-relative BLS path (`"/EFI/norse-sdboot/pool/<asset_name>"`) for a pool asset.
#[must_use]
pub fn pool_asset_esp_path(asset_name: &str) -> String {
    format!("/{SDBOOT_POOL_REL}/{asset_name}")
}

/// One desired asset to be placed in the content-addressed ESP pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolAssetSpec {
    /// Host source file path (e.g. `/boot/vmlinuz-6.12.10-amd64`).
    pub source_path: PathBuf,
    /// Content-addressed pool filename (e.g. `vmlinuz-0123456789abcdef`).
    pub asset_name: String,
    /// Size in bytes of the source payload.
    pub size_bytes: u64,
}

/// Planned copy operations for syncing the ESP asset pool without redundant writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolSyncPlan {
    /// Assets missing from the ESP pool that must be copied (deduplicated by `asset_name`).
    pub to_copy: Vec<PoolAssetSpec>,
    /// Asset names already present in the ESP pool (skipped — zero write amplification).
    pub already_present: Vec<String>,
    /// Total bytes required for `to_copy`.
    pub total_copy_bytes: u64,
}

/// Plans an idempotent, deduplicated sync into [`SDBOOT_POOL_REL`].
#[must_use]
pub fn plan_esp_pool_sync(
    desired: &[PoolAssetSpec],
    existing_pool_names: &BTreeSet<String>,
) -> PoolSyncPlan {
    let mut seen_desired = BTreeSet::new();
    let mut plan = PoolSyncPlan::default();

    for spec in desired {
        if !seen_desired.insert(spec.asset_name.clone()) {
            continue;
        }
        if existing_pool_names.contains(&spec.asset_name) {
            plan.already_present.push(spec.asset_name.clone());
        } else {
            plan.total_copy_bytes = plan.total_copy_bytes.saturating_add(spec.size_bytes);
            plan.to_copy.push(spec.clone());
        }
    }

    plan
}

/// Planned garbage collection for unreferenced files inside [`SDBOOT_POOL_REL`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolGcPlan {
    /// Pool filenames strictly preserved because they are referenced by live or Snapper entries.
    pub keep: Vec<String>,
    /// Unreferenced pool filenames safe to delete.
    pub remove: Vec<String>,
}

/// Computes which files in [`SDBOOT_POOL_REL`] can be garbage-collected while strictly preserving
/// every asset referenced by live kernel entries or Snapper snapshot entries.
#[must_use]
pub fn plan_esp_pool_gc(
    existing_pool_names: &BTreeSet<String>,
    referenced_names: &BTreeSet<String>,
) -> PoolGcPlan {
    let mut plan = PoolGcPlan::default();
    for name in existing_pool_names {
        if referenced_names.contains(name) {
            plan.keep.push(name.clone());
        } else {
            plan.remove.push(name.clone());
        }
    }
    plan
}

// ---------------------------------------------------------------------------
// 4. openSUSE-Style Snapper BLS Type #1 Discovery & Rendering
// ---------------------------------------------------------------------------

/// Snapshot boot capability of the host's initramfs generator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitramfsOverlaySupport {
    /// `dracut` with `70overlayfs` module is installed: snapshots boot with ephemeral `rd.overlay`.
    DracutOverlayfs,
    /// `initramfs-tools` (or `dracut` without `70overlayfs`): snapshots boot as read-only rescue.
    InitramfsToolsReadOnly,
}

impl InitramfsOverlaySupport {
    /// Stable lowercase identifier for JSON and logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DracutOverlayfs => "dracut-overlayfs",
            Self::InitramfsToolsReadOnly => "initramfs-tools-ro",
        }
    }
}

/// Detects whether `dracut` (`70overlayfs`) is installed under `root` for full ephemeral snapshot
/// booting, or whether Snapper entries must fall back to `(Read-Only Rescue)`.
#[must_use]
pub fn detect_initramfs_overlay_support(root: &SysRoot) -> InitramfsOverlaySupport {
    let dracut_bin = root.path("/usr/bin/dracut").is_file() || root.path("/sbin/dracut").is_file();
    if !dracut_bin {
        return InitramfsOverlaySupport::InitramfsToolsReadOnly;
    }
    for dir in ["/usr/lib/dracut/modules.d", "/lib/dracut/modules.d"] {
        let host_dir = root.path(dir);
        if let Ok(rd) = fs::read_dir(&host_dir) {
            for entry in rd.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && name.contains("overlayfs")
                    && entry.path().is_dir()
                {
                    return InitramfsOverlaySupport::DracutOverlayfs;
                }
            }
        }
    }
    InitramfsOverlaySupport::InitramfsToolsReadOnly
}

/// Dynamically discovered Btrfs root and Snapper subvolume layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtrfsSnapperLayout {
    /// Root filesystem Btrfs subvolume (e.g. `"/@rootfs"` or `"/@"`).
    pub root_subvol: String,
    /// Snapshots Btrfs subvolume base (e.g. `"/@snapshots"` or `"/@/.snapshots"`).
    pub snapshots_subvol_base: String,
    /// Logical directory where Snapper stores `<id>/info.xml` and `<id>/snapshot` (e.g. `/.snapshots`).
    pub snapshot_dir: PathBuf,
}

impl BtrfsSnapperLayout {
    /// Returns the Btrfs subvolume path for snapshot `snap_num` (e.g. `"/@snapshots/42/snapshot"`).
    #[must_use]
    pub fn subvol_for_snapshot(&self, snap_num: u32) -> String {
        let base = self.snapshots_subvol_base.trim_end_matches('/');
        format!("{base}/{snap_num}/snapshot")
    }
}

/// Dynamically discovers the Btrfs root and Snapper subvolume layout via `/proc/self/mountinfo`
/// and `/etc/snapper/configs/*`, supporting both `/@rootfs`+`/@snapshots` and `/@`+`/@/.snapshots`.
#[must_use]
pub fn discover_btrfs_snapper_layout(root: &SysRoot) -> Option<BtrfsSnapperLayout> {
    let snapper_cfg = limine::discover_root_snapper_config(root)?;
    let snap_dir = snapper_cfg.snapshot_dir();
    let mountinfo = fs::read_to_string(root.path("/proc/self/mountinfo")).ok()?;
    let table = limine::parse_mountinfo(&mountinfo);

    let root_mount = limine::mount_for_target(&table, Path::new("/"))?;
    if root_mount.fs_type != "btrfs" {
        return None;
    }

    let root_subvol = normalize_subvol_path(&root_mount.fs_root);
    let snapshots_subvol_base = limine::snapshot_subvol_base(&table, &snap_dir)
        .map(|s| normalize_subvol_path(&s))?;

    Some(BtrfsSnapperLayout {
        root_subvol,
        snapshots_subvol_base,
        snapshot_dir: snap_dir,
    })
}

fn normalize_subvol_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        "/".to_owned()
    } else if trimmed.starts_with('/') {
        trimmed.trim_end_matches('/').to_owned()
    } else {
        format!("/{}", trimmed.trim_end_matches('/'))
    }
}

/// Verifies that kernel modules for `kver` exist strictly inside snapshot `snap_num`
/// (`/usr/lib/modules/<kver>` or `/lib/modules/<kver>`) without escaping symlink roots.
#[must_use]
pub fn snapshot_has_kernel_modules(
    root: &SysRoot,
    snap_dir: &Path,
    snap_num: u32,
    kver: &str,
) -> bool {
    if grub::validate_kernel_rel(kver).is_err() {
        return false;
    }
    let snap_root = root
        .path(snap_dir)
        .join(snap_num.to_string())
        .join("snapshot");
    if !snap_root.is_dir() {
        return false;
    }
    let usr_rel = format!("usr/lib/modules/{kver}");
    let lib_rel = format!("lib/modules/{kver}");
    limine::dir_inside_root(&snap_root, &usr_rel, limine::DEFAULT_SYMLINK_MAX_HOPS)
        || limine::dir_inside_root(&snap_root, &lib_rel, limine::DEFAULT_SYMLINK_MAX_HOPS)
}

/// Filters Snapper snapshots according to `policy` (`"important"`, `"daily"`, `"recent"`) and caps
/// the result to `depth` entries (newest first).
#[must_use]
pub fn filter_snapper_snapshots(
    snapshots: &[SnapperInfoXml],
    policy: &str,
    depth: u8,
) -> Vec<SnapperInfoXml> {
    let cap = usize::from(depth.min(15));
    if cap == 0 {
        return Vec::new();
    }

    let mut ordered: Vec<SnapperInfoXml> = snapshots.to_vec();
    ordered.sort_by_key(|s| std::cmp::Reverse(s.num));

    match policy {
        "important" => {
            let mut picked: Vec<SnapperInfoXml> = ordered
                .iter()
                .filter(|s| {
                    s.userdata
                        .get("important")
                        .is_some_and(|v| v.eq_ignore_ascii_case("yes") || v == "true")
                        || s.snapshot_type == "pre"
                        || s.cleanup == "number"
                })
                .take(cap)
                .cloned()
                .collect();
            if picked.is_empty() {
                picked = ordered.into_iter().take(cap).collect();
            }
            picked
        }
        "daily" => {
            let mut seen_days = BTreeSet::new();
            let mut picked = Vec::new();
            for s in ordered {
                let day_key = s.date.split_whitespace().next().unwrap_or("").to_owned();
                if day_key.is_empty() || seen_days.insert(day_key) {
                    picked.push(s);
                    if picked.len() >= cap {
                        break;
                    }
                }
            }
            picked
        }
        _ => ordered.into_iter().take(cap).collect(),
    }
}

/// Rewrites `rootflags=...subvol=...` in `base_cmdline` to target `new_subvol` (or inserts
/// `rootflags=subvol=<new_subvol>` if not present).
#[must_use]
pub fn replace_rootflags_subvol(base_cmdline: &str, new_subvol: &str) -> String {
    let normalized_subvol = normalize_subvol_path(new_subvol);
    let mut found_rootflags = false;
    let mut out = Vec::new();

    for tok in base_cmdline.split_whitespace() {
        if let Some(flags_str) = tok.strip_prefix("rootflags=") {
            found_rootflags = true;
            let mut parts: Vec<String> = Vec::new();
            let mut replaced_subvol = false;
            for part in flags_str.split(',').filter(|p| !p.is_empty()) {
                if part.starts_with("subvol=") {
                    parts.push(format!("subvol={normalized_subvol}"));
                    replaced_subvol = true;
                } else if part.starts_with("subvolid=") {
                    // Drop pinned subvolid so Btrfs mounts the target snapshot subvol path.
                    continue;
                } else {
                    parts.push(part.to_owned());
                }
            }
            if !replaced_subvol {
                parts.push(format!("subvol={normalized_subvol}"));
            }
            out.push(format!("rootflags={}", parts.join(",")));
        } else {
            out.push(tok.to_owned());
        }
    }

    if !found_rootflags {
        out.push(format!("rootflags=subvol={normalized_subvol}"));
    }

    out.join(" ")
}

// ---------------------------------------------------------------------------
// 5. BLS Type #1 Entry Renderers
// ---------------------------------------------------------------------------

fn validate_bls_text_line(val: &str, label: &str) -> Result<String, String> {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.contains(['\n', '\r', '\0']) {
        return Err(format!("invalid BLS {label}: must be non-empty single line"));
    }
    Ok(trimmed.to_owned())
}

fn validate_bls_sort_key(sort_key: &str) -> Result<String, String> {
    let trimmed = sort_key.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid BLS sort-key {sort_key:?}"));
    }
    Ok(trimmed.to_owned())
}

fn validate_bls_esp_asset_path(path: &str, label: &str) -> Result<String, String> {
    let trimmed = path.trim();
    if !trimmed.starts_with('/')
        || trimmed.contains("..")
        || trimmed.contains(['\n', '\r', '\0', ' ', '\t'])
    {
        return Err(format!(
            "invalid BLS {label} path {path:?}: must be a clean ESP-relative path starting with '/'"
        ));
    }
    Ok(trimmed.to_owned())
}

/// Renders a standard Boot Loader Specification Type #1 entry for a Debian/CachyOS kernel.
pub fn render_bls_kernel_entry(
    title: &str,
    version: &str,
    sort_key: &str,
    linux_esp_path: &str,
    initrd_esp_path: &str,
    options: &str,
) -> Result<String, String> {
    let title = validate_bls_text_line(title, "title")?;
    grub::validate_kernel_rel(version)
        .map_err(|e| format!("invalid kernel version {version:?}: {e}"))?;
    let sort_key = validate_bls_sort_key(sort_key)?;
    let linux = validate_bls_esp_asset_path(linux_esp_path, "linux")?;
    let initrd = validate_bls_esp_asset_path(initrd_esp_path, "initrd")?;
    let opts = validate_bls_text_line(options, "options")?;

    Ok(format!(
        "title    {title}\n\
         version  {version}\n\
         sort-key {sort_key}\n\
         linux    {linux}\n\
         initrd   {initrd}\n\
         options  {opts}\n"
    ))
}

/// Renders a BLS Type #1 entry for `linux-cachyos-eac` using [`eac::derive_eac_cmdline`] and
/// [`eac::render_eac_loader_entry_with_sort_key`] so unified `systemd-boot` can include EAC
/// alongside Debian kernels without overwriting user `loader.conf`.
pub fn render_bls_eac_entry(
    eac_release: &str,
    sort_key: &str,
    machine_id: &str,
    current_cmdline: &str,
    is_intel_cpu: bool,
    nvidia_present: bool,
) -> Result<String, String> {
    let cmdline = eac::derive_eac_cmdline(current_cmdline, is_intel_cpu, nvidia_present);
    eac::render_eac_loader_entry_with_sort_key(eac_release, machine_id, &cmdline, Some(sort_key))
}

/// Renders an openSUSE-style BLS Type #1 entry for a Btrfs Snapper snapshot.
///
/// * When `overlay_support` is [`InitramfsOverlaySupport::DracutOverlayfs`], appends `rd.overlay`.
/// * When `overlay_support` is [`InitramfsOverlaySupport::InitramfsToolsReadOnly`], appends
///   ` (Read-Only Rescue)` to the title and `ro systemd.unit=rescue.target` to `options`.
#[allow(clippy::too_many_arguments)]
pub fn render_bls_snapshot_entry(
    snap: &SnapperInfoXml,
    kernel_release: &str,
    sort_key: &str,
    linux_esp_path: &str,
    initrd_esp_path: &str,
    base_cmdline: &str,
    snapshot_subvol: &str,
    overlay_support: InitramfsOverlaySupport,
) -> Result<String, String> {
    grub::validate_kernel_rel(kernel_release)
        .map_err(|e| format!("invalid kernel release {kernel_release:?}: {e}"))?;
    let sort_key = validate_bls_sort_key(sort_key)?;
    let linux = validate_bls_esp_asset_path(linux_esp_path, "linux")?;
    let initrd = validate_bls_esp_asset_path(initrd_esp_path, "initrd")?;

    let desc_clean: String = snap
        .description
        .chars()
        .filter(|c| !c.is_control())
        .take(48)
        .collect();
    let date_clean: String = snap
        .date
        .chars()
        .filter(|c| !c.is_control())
        .take(19)
        .collect();

    let mut title = if desc_clean.is_empty() {
        format!("Snapshot #{} ({date_clean})", snap.num)
    } else {
        format!("Snapshot #{} ({date_clean}) - {desc_clean}", snap.num)
    };

    let rewritten = replace_rootflags_subvol(base_cmdline, snapshot_subvol);
    let mut tokens: Vec<String> = rewritten.split_whitespace().map(str::to_owned).collect();

    match overlay_support {
        InitramfsOverlaySupport::DracutOverlayfs => {
            if !tokens.iter().any(|t| t == "rd.overlay") {
                tokens.push("rd.overlay".to_owned());
            }
        }
        InitramfsOverlaySupport::InitramfsToolsReadOnly => {
            title.push_str(" (Read-Only Rescue)");
            tokens.retain(|t| t != "rw" && t != "rd.overlay");
            if !tokens.iter().any(|t| t == "ro") {
                tokens.push("ro".to_owned());
            }
            if !tokens.iter().any(|t| t == "systemd.unit=rescue.target") {
                tokens.push("systemd.unit=rescue.target".to_owned());
            }
        }
    }

    let opts = validate_bls_text_line(&tokens.join(" "), "options")?;
    let title = validate_bls_text_line(&title, "title")?;

    Ok(format!(
        "title    {title}\n\
         version  {kernel_release}\n\
         sort-key {sort_key}\n\
         linux    {linux}\n\
         initrd   {initrd}\n\
         options  {opts}\n"
    ))
}

// ---------------------------------------------------------------------------
// 6. Foreign-ESP Isolation & Verification (`verify_sdboot_state`)
// ---------------------------------------------------------------------------

/// Enforces foreign-ESP isolation: only paths under `EFI/norse-sdboot/`, `loader/loader.conf`,
/// or `loader/entries/` are permitted. Never permits writes to `EFI/debian`, `EFI/BOOT`,
/// `EFI/Microsoft`, `EFI/limine`, `EFI/refind`, or `/boot/grub`.
pub fn validate_sdboot_esp_isolation(rel_or_abs: &Path) -> Result<(), String> {
    for comp in rel_or_abs.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "path traversal refused by sdboot ESP isolation guard: {}",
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
        "efi/refind",
        "/boot/grub",
    ] {
        if lowered.contains(forbidden) {
            return Err(format!(
                "foreign bootloader path ({forbidden}) refused by sdboot isolation guard: {}",
                rel_or_abs.display()
            ));
        }
    }
    if lowered.contains("efi/norse-sdboot")
        || lowered.contains("loader/loader.conf")
        || lowered.contains("loader/entries")
    {
        Ok(())
    } else {
        Err(format!(
            "path outside Norse systemd-boot namespace refused: {}",
            rel_or_abs.display()
        ))
    }
}

/// Validates `loader/loader.conf` directive syntax.
pub fn validate_loader_conf_syntax(content: &str) -> Result<(), String> {
    const ALLOWED_KEYS: &[&str] = &[
        "default",
        "timeout",
        "console-mode",
        "editor",
        "auto-entries",
        "auto-firmware",
        "auto-reboot",
        "auto-poweroff",
        "beep",
        "reboot-for-bitlocker",
        "secure-boot-enroll",
        "random-seed-mode",
    ];
    let mut directive_count = 0usize;
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next() else {
            return Err(format!("loader.conf line {}: missing value for '{key}'", idx + 1));
        };
        if parts.next().is_some() {
            return Err(format!(
                "loader.conf line {}: unexpected extra token for '{key}'",
                idx + 1
            ));
        }
        if !ALLOWED_KEYS.contains(&key) {
            return Err(format!(
                "loader.conf line {}: unknown directive '{key}'",
                idx + 1
            ));
        }
        match key {
            "timeout" => {
                let valid = matches!(val, "menu-hidden" | "menu-force" | "menu-disabled")
                    || val.parse::<u16>().is_ok();
                if !valid {
                    return Err(format!(
                        "loader.conf line {}: invalid timeout value '{val}'",
                        idx + 1
                    ));
                }
            }
            "console-mode" => {
                if !is_valid_console_mode(val) {
                    return Err(format!(
                        "loader.conf line {}: invalid console-mode '{val}'",
                        idx + 1
                    ));
                }
            }
            "editor"
            | "auto-entries"
            | "auto-firmware"
            | "auto-reboot"
            | "auto-poweroff"
            | "beep"
            | "reboot-for-bitlocker" => {
                if parse_bool(val).is_none() {
                    return Err(format!(
                        "loader.conf line {}: invalid boolean '{val}' for '{key}'",
                        idx + 1
                    ));
                }
            }
            "secure-boot-enroll" => {
                if !matches!(val, "off" | "manual" | "if-safe" | "force") {
                    return Err(format!(
                        "loader.conf line {}: invalid secure-boot-enroll '{val}'",
                        idx + 1
                    ));
                }
            }
            _ => {}
        }
        directive_count += 1;
    }
    if directive_count == 0 {
        return Err("loader.conf contains no directives".to_owned());
    }
    Ok(())
}

/// Extracts all `linux` and `initrd` ESP-relative asset paths from a BLS Type #1 entry file.
#[must_use]
pub fn extract_bls_asset_paths(entry_content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in entry_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let (Some(key), Some(val)) = (parts.next(), parts.next())
            && matches!(key, "linux" | "initrd")
        {
            out.push(val.to_owned());
        }
    }
    out
}

/// Single check result from [`verify_sdboot_state`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdBootCheckItem {
    /// Target path or component checked.
    pub target: String,
    /// Whether this check passed.
    pub ok: bool,
    /// Short factual summary.
    pub detail: String,
}

/// Full FAT32 + `loader.conf` + BLS assets + `sbverify` integrity report for `systemd-boot`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdBootCheckReport {
    /// `true` iff every check passed.
    pub ok: bool,
    /// `true` when `/proc/self/mountinfo` confirmed `vfat` on the ESP mount point.
    pub fat32_verified: bool,
    /// `true` when `loader/loader.conf` exists and passed syntax validation.
    pub loader_conf_ok: bool,
    /// Number of `loader/entries/*.conf` files inspected.
    pub entry_count: usize,
    /// Ordered check items.
    pub items: Vec<SdBootCheckItem>,
}

/// Verifies FAT32 ESP mount, `loader/loader.conf` syntax, existence of every `linux`/`initrd`
/// asset referenced by `loader/entries/*.conf`, and PE signatures via `sbverify --list` when
/// available.
#[must_use]
pub fn verify_sdboot_state(
    root: &SysRoot,
    esp_root: &Path,
    runner: &dyn CommandRunner,
) -> SdBootCheckReport {
    let mut items = Vec::new();

    let mountinfo_exists = root.path("/proc/self/mountinfo").is_file();
    let fat32_verified = if mountinfo_exists {
        limine::is_esp_mounted_fat32(root, esp_root)
    } else {
        true
    };
    if mountinfo_exists {
        items.push(SdBootCheckItem {
            target: esp_root.display().to_string(),
            ok: fat32_verified,
            detail: if fat32_verified {
                "FAT32 (vfat) ESP verified".to_owned()
            } else {
                "ESP is NOT mounted as FAT32 (vfat)".to_owned()
            },
        });
    }

    // 1. Verify loader/loader.conf
    let loader_conf_path = root.path(esp_root.join(SDBOOT_LOADER_CONF_REL));
    let loader_conf_ok = match fs::read_to_string(&loader_conf_path) {
        Ok(content) => match validate_loader_conf_syntax(&content) {
            Ok(()) => {
                items.push(SdBootCheckItem {
                    target: SDBOOT_LOADER_CONF_REL.to_owned(),
                    ok: true,
                    detail: "loader.conf syntax valid".to_owned(),
                });
                true
            }
            Err(err) => {
                items.push(SdBootCheckItem {
                    target: SDBOOT_LOADER_CONF_REL.to_owned(),
                    ok: false,
                    detail: err,
                });
                false
            }
        },
        Err(_) => {
            items.push(SdBootCheckItem {
                target: SDBOOT_LOADER_CONF_REL.to_owned(),
                ok: false,
                detail: "loader/loader.conf missing or unreadable".to_owned(),
            });
            false
        }
    };

    // 2. Verify EFI binary presence (and optional sbverify check when Secure Boot is enabled).
    let sb_enabled = secureboot::secure_boot(root) == SecureBoot::Enabled;
    let efi_rel = if root.path(esp_root.join(SDBOOT_EFI_REL)).is_file() {
        Some(SDBOOT_EFI_REL)
    } else if root.path(esp_root.join(SDBOOT_SHIM_REL)).is_file() {
        Some(SDBOOT_SHIM_REL)
    } else {
        None
    };

    if let Some(rel) = efi_rel {
        let host_efi = root.path(esp_root.join(rel));
        items.push(SdBootCheckItem {
            target: rel.to_owned(),
            ok: true,
            detail: "systemd-boot EFI binary present".to_owned(),
        });
        if sb_enabled {
            let cmd = Cmd::new(SBVERIFY)
                .args(["--list", &host_efi.to_string_lossy()])
                .timeout(SBVERIFY_TIMEOUT);
            if let Ok(out) = runner.run(&cmd) {
                let sig_ok =
                    out.success() && !out.stdout_text().contains("No signature table present");
                items.push(SdBootCheckItem {
                    target: format!("{rel} (signature)"),
                    ok: sig_ok,
                    detail: if sig_ok {
                        "PE signature verified".to_owned()
                    } else {
                        "missing or invalid Secure Boot PE signature".to_owned()
                    },
                });
            }
        }
    } else {
        items.push(SdBootCheckItem {
            target: SDBOOT_EFI_REL.to_owned(),
            ok: false,
            detail: "Norse systemd-boot EFI binary missing on ESP".to_owned(),
        });
    }

    // 3. Verify all loader/entries/*.conf referenced linux/initrd blobs exist on ESP.
    let entries_dir = root.path(esp_root.join(SDBOOT_ENTRIES_DIR_REL));
    let mut entry_files: Vec<PathBuf> = fs::read_dir(&entries_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("conf"))
        .collect();
    entry_files.sort();
    let entry_count = entry_files.len();

    if entry_count == 0 {
        items.push(SdBootCheckItem {
            target: SDBOOT_ENTRIES_DIR_REL.to_owned(),
            ok: false,
            detail: "no BLS Type #1 *.conf entries found".to_owned(),
        });
    }

    let mut checked_assets = BTreeSet::new();
    for entry_file in &entry_files {
        let Ok(text) = fs::read_to_string(entry_file) else {
            items.push(SdBootCheckItem {
                target: entry_file.display().to_string(),
                ok: false,
                detail: "BLS entry file unreadable".to_owned(),
            });
            continue;
        };
        for asset in extract_bls_asset_paths(&text) {
            if !checked_assets.insert(asset.clone()) {
                continue;
            }
            let rel = asset.trim_start_matches('/');
            let host_asset = root.path(esp_root.join(rel));
            let exists = host_asset.is_file();
            items.push(SdBootCheckItem {
                target: asset.clone(),
                ok: exists,
                detail: if exists {
                    "referenced ESP asset present".to_owned()
                } else {
                    "referenced ESP asset missing".to_owned()
                },
            });
            if exists && sb_enabled && rel.contains("vmlinuz") {
                let cmd = Cmd::new(SBVERIFY)
                    .args(["--list", &host_asset.to_string_lossy()])
                    .timeout(SBVERIFY_TIMEOUT);
                if let Ok(out) = runner.run(&cmd) {
                    let sig_ok =
                        out.success() && !out.stdout_text().contains("No signature table present");
                    items.push(SdBootCheckItem {
                        target: format!("{asset} (signature)"),
                        ok: sig_ok,
                        detail: if sig_ok {
                            "kernel PE signature verified".to_owned()
                        } else {
                            "kernel missing Secure Boot PE signature".to_owned()
                        },
                    });
                }
            }
        }
    }

    let ok = fat32_verified && loader_conf_ok && entry_count > 0 && items.iter().all(|i| i.ok);
    SdBootCheckReport {
        ok,
        fat32_verified,
        loader_conf_ok,
        entry_count,
        items,
    }
}

// ---------------------------------------------------------------------------
// 7. UEFI BootOrder Helpers
// ---------------------------------------------------------------------------

/// Finds the 4-hex `BootXXXX` entry number for Norse `systemd-boot` from `efibootmgr -v` output.
#[must_use]
pub fn find_sdboot_bootnum_for_esp(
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
        let is_norse_sdboot = lower.contains("efi\\norse-sdboot\\")
            || lower.contains("efi/norse-sdboot/")
            || lower.contains(&SDBOOT_UEFI_LABEL.to_ascii_lowercase());
        if !is_norse_sdboot {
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

/// Computes a UEFI `BootOrder` string placing `sdboot_num` first and `grub_num` second (if present),
/// preserving all other existing entries in their original order.
#[must_use]
pub fn compute_sdboot_first_boot_order(
    current_order: &[String],
    sdboot_num: &str,
    grub_num: Option<&str>,
) -> String {
    limine::compute_limine_first_boot_order(current_order, sdboot_num, grub_num)
}

// ---------------------------------------------------------------------------
// 8. Hook & `/etc/kernel/install.conf` Renderers
// ---------------------------------------------------------------------------

/// Renders `/etc/kernel/install.conf` with `layout=other` to prevent Debian's stock
/// `zz-systemd-boot` or `kernel-install` from creating duplicate unmanaged ESP copies.
#[must_use]
pub fn render_kernel_install_conf() -> String {
    "# Managed by debian-update (Norse systemd-boot)\n\
     # Prevents duplicate kernel/initrd copies from stock systemd-boot / kernel-install.\n\
     layout=other\n"
        .to_owned()
}

/// Renders `/etc/kernel/postinst.d/zzz-norse-sdboot` (runs after `dkms`, `dracut`, `initramfs-tools`).
#[must_use]
pub fn render_sdboot_postinst_hook() -> String {
    format!(
        "#!/usr/bin/env bash\n\
         set -euo pipefail\n\
         # Managed by debian-update (Norse systemd-boot kernel postinst hook)\n\
         KVER=\"${{1:-}}\"\n\
         [ -n \"$KVER\" ] || exit 0\n\
         [ -f \"{SDBOOT_DEFAULTS_FILE}\" ] || exit 0\n\
         [ -x \"/usr/libexec/debian-update-helper\" ] || exit 0\n\
         CFG_SHA=\"$(sha256sum \"{SDBOOT_DEFAULTS_FILE}\" | awk '{{print $1}}')\"\n\
         exec /usr/libexec/debian-update-helper sdboot-apply-config --config-path \"{SDBOOT_DEFAULTS_FILE}\" --config-sha256 \"$CFG_SHA\"\n"
    )
}

/// Renders `/etc/kernel/postrm.d/zzz-norse-sdboot` to prune removed kernel entries and GC the pool.
#[must_use]
pub fn render_sdboot_postrm_hook() -> String {
    format!(
        "#!/usr/bin/env bash\n\
         set -euo pipefail\n\
         # Managed by debian-update (Norse systemd-boot kernel postrm hook)\n\
         KVER=\"${{1:-}}\"\n\
         [ -n \"$KVER\" ] || exit 0\n\
         [ -f \"{SDBOOT_DEFAULTS_FILE}\" ] || exit 0\n\
         [ -x \"/usr/libexec/debian-update-helper\" ] || exit 0\n\
         CFG_SHA=\"$(sha256sum \"{SDBOOT_DEFAULTS_FILE}\" | awk '{{print $1}}')\"\n\
         exec /usr/libexec/debian-update-helper sdboot-apply-config --config-path \"{SDBOOT_DEFAULTS_FILE}\" --config-sha256 \"$CFG_SHA\"\n"
    )
}

/// Renders `/etc/initramfs/post-update.d/zzz-norse-sdboot` to re-sync regenerated initrds.
#[must_use]
pub fn render_sdboot_initramfs_hook() -> String {
    format!(
        "#!/usr/bin/env bash\n\
         set -euo pipefail\n\
         # Managed by debian-update (Norse systemd-boot initramfs post-update hook)\n\
         KVER=\"${{1:-}}\"\n\
         [ -n \"$KVER\" ] || exit 0\n\
         [ -f \"{SDBOOT_DEFAULTS_FILE}\" ] || exit 0\n\
         [ -x \"/usr/libexec/debian-update-helper\" ] || exit 0\n\
         CFG_SHA=\"$(sha256sum \"{SDBOOT_DEFAULTS_FILE}\" | awk '{{print $1}}')\"\n\
         exec /usr/libexec/debian-update-helper sdboot-apply-config --config-path \"{SDBOOT_DEFAULTS_FILE}\" --config-sha256 \"$CFG_SHA\"\n"
    )
}

/// Helper to collect all referenced pool filenames from a map of `entry_name -> entry_content`.
#[must_use]
pub fn referenced_pool_names_from_entries(entries: &BTreeMap<String, String>) -> BTreeSet<String> {
    let prefix = format!("/{SDBOOT_POOL_REL}/");
    let mut out = BTreeSet::new();
    for content in entries.values() {
        for asset in extract_bls_asset_paths(content) {
            if let Some(name) = asset.strip_prefix(&prefix)
                && !name.is_empty()
                && !name.contains('/')
            {
                out.insert(name.to_owned());
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 9. Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{FakeRunner, TempDir};

    #[test]
    fn profile_and_config_roundtrip() {
        assert_eq!(SdBootProfile::default(), SdBootProfile::UnifiedEacSbctl);
        assert_eq!(SdBootProfile::StandardShim.as_str(), "standard");
        assert_eq!(SdBootProfile::UnifiedEacSbctl.as_str(), "eac-unified");
        assert_eq!(SdBootProfile::parse("standard"), Some(SdBootProfile::StandardShim));
        assert_eq!(
            SdBootProfile::parse("eac-unified"),
            Some(SdBootProfile::UnifiedEacSbctl)
        );
        assert_eq!(SdBootProfile::parse("unknown"), None);

        let cfg = SdBootConfig {
            profile: SdBootProfile::StandardShim,
            timeout_mode: "menu-hidden".to_owned(),
            timeout_secs: 10,
            remember_last: false,
            console_mode: "auto".to_owned(),
            editor: true,
            auto_entries: false,
            auto_firmware: true,
            auto_reboot: true,
            auto_poweroff: true,
            beep: true,
            reboot_for_bitlocker: true,
            secure_boot_enroll: "manual".to_owned(),
            cmdline_extra: "quiet splash".to_owned(),
            snapper_policy: "daily".to_owned(),
            snapper_depth: 8,
            entry_order: vec![
                "6.19.12-cachyos-eac".to_owned(),
                "6.12.10-amd64".to_owned(),
            ],
        };
        assert!(cfg.validate().is_ok());
        let serialized = cfg.serialize_kv();
        let parsed = SdBootConfig::parse_defaults(&serialized);
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn render_loader_conf_and_syntax_validation() {
        let cfg = SdBootConfig::default();
        let conf = render_loader_conf(&cfg, Some("norse-debian.conf"));
        assert!(conf.contains("default @saved\n"));
        assert!(conf.contains("timeout 5\n"));
        assert!(conf.contains("console-mode max\n"));
        assert!(conf.contains("editor no\n"));
        assert!(conf.contains("secure-boot-enroll if-safe\n"));
        assert!(validate_loader_conf_syntax(&conf).is_ok());

        let mut hidden = cfg.clone();
        hidden.remember_last = false;
        hidden.timeout_mode = "menu-hidden".to_owned();
        let conf2 = render_loader_conf(&hidden, Some("norse-010.conf"));
        assert!(conf2.contains("default norse-010.conf\n"));
        assert!(conf2.contains("timeout menu-hidden\n"));
        assert!(validate_loader_conf_syntax(&conf2).is_ok());

        assert!(validate_loader_conf_syntax("bad-directive foo\n").is_err());
        assert!(validate_loader_conf_syntax("editor maybe\n").is_err());
    }

    #[test]
    fn render_kernel_cmdline_deduplicates_and_rejects_injection() {
        let rendered = render_kernel_cmdline(
            "BOOT_IMAGE=/vmlinuz root=UUID=1111 ro rootflags=subvol=/@rootfs quiet",
            "quiet nvidia_drm.modeset=1",
        )
        .expect("valid cmdline");
        assert_eq!(
            rendered,
            "root=UUID=1111 ro rootflags=subvol=/@rootfs quiet nvidia_drm.modeset=1"
        );

        assert!(render_kernel_cmdline("quiet", "splash").is_err());
        assert!(render_kernel_cmdline("root=UUID=1111; rm -rf /", "").is_err());
        assert!(render_kernel_cmdline("root=UUID=1111", "foo$(id)").is_err());
    }

    #[test]
    fn esp_pool_sha256_sync_and_gc_preserve_referenced_assets() {
        let vmlinuz = pool_asset_name("vmlinuz", b"kernel-image-bytes");
        let initrd = pool_asset_name("initrd", b"initrd-image-bytes");
        assert!(vmlinuz.starts_with("vmlinuz-"));
        assert_eq!(vmlinuz.len(), "vmlinuz-".len() + 16);
        assert!(initrd.starts_with("initrd-"));
        assert_eq!(initrd.len(), "initrd-".len() + 16);

        let existing: BTreeSet<String> = [
            vmlinuz.clone(),
            "vmlinuz-deadbeef00001111".to_owned(),
            "initrd-1111222233334444".to_owned(),
        ]
        .into_iter()
        .collect();

        let desired = vec![
            PoolAssetSpec {
                source_path: PathBuf::from("/boot/vmlinuz-6.12"),
                asset_name: vmlinuz.clone(),
                size_bytes: 12_000_000,
            },
            PoolAssetSpec {
                source_path: PathBuf::from("/boot/initrd.img-6.12"),
                asset_name: initrd.clone(),
                size_bytes: 40_000_000,
            },
            // Duplicate desired asset (shared by snapshot entry) must deduplicate.
            PoolAssetSpec {
                source_path: PathBuf::from("/boot/initrd.img-6.12"),
                asset_name: initrd.clone(),
                size_bytes: 40_000_000,
            },
        ];

        let sync = plan_esp_pool_sync(&desired, &existing);
        assert_eq!(sync.already_present, vec![vmlinuz.clone()]);
        assert_eq!(sync.to_copy.len(), 1);
        assert_eq!(sync.to_copy[0].asset_name, initrd);
        assert_eq!(sync.total_copy_bytes, 40_000_000);

        let referenced: BTreeSet<String> = [
            vmlinuz.clone(),
            "vmlinuz-deadbeef00001111".to_owned(),
        ]
        .into_iter()
        .collect();
        let gc = plan_esp_pool_gc(&existing, &referenced);
        assert_eq!(
            gc.keep,
            vec!["vmlinuz-deadbeef00001111".to_owned(), vmlinuz.clone()]
                .into_iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
        );
        assert_eq!(gc.remove, vec!["initrd-1111222233334444".to_owned()]);
    }

    #[test]
    fn btrfs_snapper_discovery_supports_rootfs_and_at_layouts() {
        // Layout A: /@rootfs + /@snapshots
        let tmp_a = TempDir::new("sdboot-snap-a").expect("tmp");
        let root_a = SysRoot::at(tmp_a.path());
        fs::create_dir_all(tmp_a.path().join("etc/snapper/configs")).expect("mkdir");
        fs::create_dir_all(tmp_a.path().join("proc/self")).expect("mkdir");
        fs::write(
            tmp_a.path().join("etc/snapper/configs/root"),
            "SUBVOLUME=\"/\"\n",
        )
        .expect("write");
        fs::write(
            tmp_a.path().join("proc/self/mountinfo"),
            "25 1 0:25 /@rootfs / rw,relatime - btrfs /dev/nvme0n1p2 rw,subvol=/@rootfs\n\
             26 25 0:25 /@snapshots /.snapshots rw,relatime - btrfs /dev/nvme0n1p2 rw,subvol=/@snapshots\n",
        )
        .expect("write");
        let layout_a = discover_btrfs_snapper_layout(&root_a).expect("layout a");
        assert_eq!(layout_a.root_subvol, "/@rootfs");
        assert_eq!(layout_a.snapshots_subvol_base, "/@snapshots");
        assert_eq!(layout_a.subvol_for_snapshot(42), "/@snapshots/42/snapshot");

        // Layout B: /@ + /@/.snapshots
        let tmp_b = TempDir::new("sdboot-snap-b").expect("tmp");
        let root_b = SysRoot::at(tmp_b.path());
        fs::create_dir_all(tmp_b.path().join("etc/snapper/configs")).expect("mkdir");
        fs::create_dir_all(tmp_b.path().join("proc/self")).expect("mkdir");
        fs::write(
            tmp_b.path().join("etc/snapper/configs/root"),
            "SUBVOLUME=\"/\"\n",
        )
        .expect("write");
        fs::write(
            tmp_b.path().join("proc/self/mountinfo"),
            "25 1 0:25 /@ / rw,relatime - btrfs /dev/nvme0n1p2 rw,subvol=/@\n",
        )
        .expect("write");
        let layout_b = discover_btrfs_snapper_layout(&root_b).expect("layout b");
        assert_eq!(layout_b.root_subvol, "/@");
        assert_eq!(layout_b.snapshots_subvol_base, "/@/.snapshots");
        assert_eq!(layout_b.subvol_for_snapshot(7), "/@/.snapshots/7/snapshot");
    }

    #[test]
    fn bls_snapshot_entry_adapts_for_dracut_vs_initramfs_tools() {
        let snap = SnapperInfoXml {
            num: 42,
            snapshot_type: "pre".to_owned(),
            date: "2026-12-05 14:20:00".to_owned(),
            description: "apt upgrade".to_owned(),
            cleanup: "number".to_owned(),
            userdata: BTreeMap::new(),
        };

        let dracut_entry = render_bls_snapshot_entry(
            &snap,
            "6.12.10-amd64",
            "500-snap-00042",
            "/EFI/norse-sdboot/pool/vmlinuz-0123456789abcdef",
            "/EFI/norse-sdboot/pool/initrd-0123456789abcdef",
            "root=UUID=1111 ro rootflags=subvol=/@rootfs,compress=zstd quiet",
            "/@snapshots/42/snapshot",
            InitramfsOverlaySupport::DracutOverlayfs,
        )
        .expect("dracut snapshot");
        assert!(dracut_entry.contains("Snapshot #42 (2026-12-05 14:20:00) - apt upgrade\n"));
        assert!(!dracut_entry.contains("Read-Only Rescue"));
        assert!(dracut_entry.contains("rootflags=subvol=/@snapshots/42/snapshot,compress=zstd"));
        assert!(dracut_entry.contains("rd.overlay"));

        let ro_entry = render_bls_snapshot_entry(
            &snap,
            "6.12.10-amd64",
            "500-snap-00042",
            "/EFI/norse-sdboot/pool/vmlinuz-0123456789abcdef",
            "/EFI/norse-sdboot/pool/initrd-0123456789abcdef",
            "root=UUID=1111 rw rootflags=subvol=/@rootfs quiet",
            "/@snapshots/42/snapshot",
            InitramfsOverlaySupport::InitramfsToolsReadOnly,
        )
        .expect("initramfs-tools snapshot");
        assert!(ro_entry.contains("(Read-Only Rescue)\n"));
        assert!(ro_entry.contains("ro systemd.unit=rescue.target"));
        assert!(!ro_entry.contains("rd.overlay"));
    }

    #[test]
    fn bls_eac_entry_uses_sort_key_and_eac_cmdline() {
        let entry = render_bls_eac_entry(
            "6.19.12-cachyos-eac",
            "010-cachyos-eac",
            "0123456789abcdef0123456789abcdef",
            "root=UUID=1111 ro iommu=pt quiet",
            false,
            true,
        )
        .expect("eac entry");
        assert!(entry.contains("sort-key 010-cachyos-eac\n"));
        assert!(entry.contains("iommu.passthrough=0"));
        assert!(entry.contains("intel_iommu=on"));
        assert!(entry.contains("lockdown=integrity"));
        assert!(entry.contains("nvidia_drm.modeset=1"));
        assert!(!entry.contains("iommu=pt"));
    }

    #[test]
    fn verify_sdboot_state_checks_fat32_loader_conf_and_assets() {
        let tmp = TempDir::new("sdboot-verify").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let esp = Path::new("/boot/efi");

        fs::create_dir_all(tmp.path().join("proc/self")).expect("mkdir");
        fs::write(
            tmp.path().join("proc/self/mountinfo"),
            "30 25 259:1 / /boot/efi rw,relatime - vfat /dev/nvme0n1p1 rw\n",
        )
        .expect("write");

        fs::create_dir_all(tmp.path().join("boot/efi/EFI/norse-sdboot/pool")).expect("mkdir");
        fs::create_dir_all(tmp.path().join("boot/efi/loader/entries")).expect("mkdir");
        fs::write(
            tmp.path().join("boot/efi/EFI/norse-sdboot/systemd-bootx64.efi"),
            b"MZ-stub",
        )
        .expect("write");
        fs::write(
            tmp.path().join("boot/efi/loader/loader.conf"),
            render_loader_conf(&SdBootConfig::default(), None),
        )
        .expect("write");
        fs::write(
            tmp.path().join("boot/efi/EFI/norse-sdboot/pool/vmlinuz-0123456789abcdef"),
            b"kernel",
        )
        .expect("write");
        fs::write(
            tmp.path().join("boot/efi/EFI/norse-sdboot/pool/initrd-0123456789abcdef"),
            b"initrd",
        )
        .expect("write");
        let bls = render_bls_kernel_entry(
            "Debian 13 (6.12.10-amd64)",
            "6.12.10-amd64",
            "020-debian",
            "/EFI/norse-sdboot/pool/vmlinuz-0123456789abcdef",
            "/EFI/norse-sdboot/pool/initrd-0123456789abcdef",
            "root=UUID=1111 ro quiet",
        )
        .expect("bls");
        fs::write(
            tmp.path().join("boot/efi/loader/entries/norse-debian-6.12.10-amd64.conf"),
            bls,
        )
        .expect("write");

        let runner = FakeRunner::new();
        let report = verify_sdboot_state(&root, esp, &runner);
        assert!(report.ok, "{report:?}");
        assert!(report.fat32_verified);
        assert!(report.loader_conf_ok);
        assert_eq!(report.entry_count, 1);

        // Removing initrd causes verification to fail.
        fs::remove_file(tmp.path().join("boot/efi/EFI/norse-sdboot/pool/initrd-0123456789abcdef"))
            .expect("rm");
        let report_missing = verify_sdboot_state(&root, esp, &runner);
        assert!(!report_missing.ok);
    }

    #[test]
    fn hooks_and_isolation_guard_enforce_strict_invariants() {
        assert!(render_kernel_install_conf().contains("layout=other\n"));
        for hook in [
            render_sdboot_postinst_hook(),
            render_sdboot_postrm_hook(),
            render_sdboot_initramfs_hook(),
        ] {
            assert!(hook.contains("set -euo pipefail"));
            assert!(hook.contains("sdboot-apply-config"));
        }

        assert!(validate_sdboot_esp_isolation(Path::new("/boot/efi/EFI/norse-sdboot/pool/a")).is_ok());
        assert!(validate_sdboot_esp_isolation(Path::new("/boot/efi/loader/loader.conf")).is_ok());
        assert!(validate_sdboot_esp_isolation(Path::new("/boot/efi/loader/entries/a.conf")).is_ok());
        assert!(validate_sdboot_esp_isolation(Path::new("/boot/efi/EFI/debian/grubx64.efi")).is_err());
        assert!(validate_sdboot_esp_isolation(Path::new("/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi")).is_err());
        assert!(validate_sdboot_esp_isolation(Path::new("/boot/efi/EFI/limine/limine.conf")).is_err());
        assert!(validate_sdboot_esp_isolation(Path::new("/boot/efi/EFI/norse-sdboot/../debian/x")).is_err());
    }
}
