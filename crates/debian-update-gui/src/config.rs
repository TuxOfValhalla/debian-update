//! Persistent GUI settings and shared `language_override` in `config.json` (D103).
//!
//! Shares `$XDG_CONFIG_HOME/debian-update/config.json` (falling back to
//! `$HOME/.config/debian-update/config.json`) with `debian-update-i18n`, `debian-update-tray`,
//! and 1.0 LTS:
//! * Refuses symlinks and non-regular files on both read and write.
//! * Enforces a 64 KiB read cap to prevent memory exhaustion on hostile or corrupt files.
//! * Preserves unknown JSON keys (such as `tray_passive_when_ok`,
//!   `tray_flat_menu`, `tray_symbolic`, `first_installed_ts`, and `kofi_*`) verbatim across saves,
//!   while syncing `tray_launch_mode` (`"cli"` / `"gui"`) with the tray applet.
//! * Writes atomically to a unique `0o600` temporary file in the same `0o700` directory, flushes
//!   with `sync_all`, and renames into place.

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use debian_update_core::cachyos_mirror::{
    filter_allowed_arch_multilib_mirrors, filter_allowed_cachyos_mirrors,
};
use debian_update_core::distro::DistroKind;
use serde_json::{Map, Value};

use crate::app::{Conffiles, Every, Settings, ThemeChoice, TrayLeftClick};
use crate::theme::{Density, Look};

/// Maximum configuration file size read from disk (64 KiB).
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Directory permissions for newly created configuration directories (`rwx------`).
const CONFIG_DIR_MODE: u32 = 0o700;

/// File permissions for saved configuration files (`rw-------`).
const CONFIG_FILE_MODE: u32 = 0o600;

/// Shared key for the user's explicit language override (matches `debian-update-i18n` and 1.0).
pub const KEY_LANGUAGE_OVERRIDE: &str = "language_override";

/// Shared key for tray left-click launch mode (matches `debian-update-tray`).
pub const KEY_TRAY_LAUNCH_MODE: &str = "tray_launch_mode";

const KEY_THEME: &str = "gui_theme";
const KEY_LOOK: &str = "gui_look";
const KEY_DENSITY: &str = "gui_density";
const KEY_REDUCE_MOTION: &str = "gui_reduce_motion";
const KEY_SHOW_POWER_TOOLS: &str = "gui_show_power_tools";
const KEY_EVERY: &str = "gui_check_every";
const KEY_FLATPAK: &str = "gui_flatpak";
const KEY_SNAP: &str = "gui_snap";
const KEY_FLATPAK_EVERYONE: &str = "gui_flatpak_everyone";
const KEY_BATTERY: &str = "gui_battery_min";
const KEY_CONFFILES: &str = "gui_conffiles";
const KEY_TECHNICAL: &str = "gui_technical";
const KEY_TERMINAL: &str = "gui_terminal";
const KEY_MIDDLE_CLICK_HELP: &str = "gui_middle_click_help";
const KEY_READONLY_PROBES_DISMISSED: &str = "gui_readonly_probes_prompt_dismissed";
const KEY_AUTO_SAFE_HELD: &str = "gui_auto_include_safe_held";
const KEY_ALLOW_MIXED_ARCHIVES: &str = "allow_mixed_archives";

/// Persisted ranked CachyOS HTTPS mirror base URLs (strictly allowlist-filtered on load/save).
pub const KEY_CACHYOS_MIRRORS: &str = "cachyos_mirrors";

/// Persisted ranked Arch `multilib` HTTPS mirror base URLs (strictly allowlist-filtered on load/save).
pub const KEY_ARCH_MULTILIB_MIRRORS: &str = "arch_multilib_mirrors";

/// UNIX timestamp (seconds) of the last successful mirror ranking run.
pub const KEY_MIRRORS_RANKED_AT: &str = "mirrors_ranked_at";

/// Measured RTT (milliseconds) of the fastest ranked CachyOS mirror.
pub const KEY_CACHYOS_MIRROR_RTT_MS: &str = "cachyos_mirror_rtt_ms";

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Persisted GUI settings together with the shared `language_override` preference and
/// allowlist-filtered ranked mirror lists.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct GuiConfig {
    /// Values shown and edited on the Settings page.
    pub settings: Settings,
    /// Explicit catalog language code, or `None` to follow the desktop language.
    pub language_override: Option<String>,
    /// Ranked CachyOS mirrors (filtered through `CACHYOS_MIRROR_ALLOWLIST`).
    pub cachyos_mirrors: Vec<String>,
    /// Ranked Arch `multilib` mirrors (filtered through `ARCH_MULTILIB_MIRROR_ALLOWLIST`).
    pub arch_multilib_mirrors: Vec<String>,
    /// UNIX timestamp when mirrors were last ranked, if ever.
    pub mirrors_ranked_at: Option<u64>,
    /// Measured RTT (ms) of the top ranked CachyOS mirror, if known.
    pub cachyos_mirror_rtt_ms: Option<u64>,
}

impl GuiConfig {
    /// Default configuration tailored for `distro` when `config.json` does not yet exist.
    #[must_use]
    pub fn default_for_distro(distro: DistroKind) -> Self {
        let mut cfg = Self::default();
        cfg.settings.look = Look::for_distro(distro);
        cfg
    }
}

/// Loads the user's allowlist-filtered ranked CachyOS mirror list from the default `config.json`.
pub fn load_preferred_cachyos_mirrors() -> Vec<String> {
    default_config_path()
        .map(|p| load_config(&p).cachyos_mirrors)
        .unwrap_or_default()
}

/// Loads the user's allowlist-filtered ranked Arch `multilib` mirror list from the default `config.json`.
pub fn load_preferred_arch_multilib_mirrors() -> Vec<String> {
    default_config_path()
        .map(|p| load_config(&p).arch_multilib_mirrors)
        .unwrap_or_default()
}

/// Resolves the default `config.json` path from `$XDG_CONFIG_HOME` or `$HOME`.
///
/// Prefers `$XDG_CONFIG_HOME/debian-update/config.json` when `XDG_CONFIG_HOME` is a non-empty
/// absolute path, falling back to `$HOME/.config/debian-update/config.json` when `HOME` is a
/// non-empty absolute path.
pub fn default_config_path() -> Option<PathBuf> {
    let xdg = std::env::var_os("XDG_CONFIG_HOME");
    let home = std::env::var_os("HOME");
    config_path_from_env(xdg.as_deref(), home.as_deref())
}

fn config_path_from_env(xdg_config_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    if let Some(xdg) = xdg_config_home.filter(|v| !v.is_empty()) {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return Some(p.join("debian-update").join("config.json"));
        }
    }
    let home = PathBuf::from(home.filter(|v| !v.is_empty())?);
    home.is_absolute().then(|| {
        home.join(".config")
            .join("debian-update")
            .join("config.json")
    })
}

/// Loads GUI settings and `language_override` from `path`.
///
/// Refuses symlinks and non-regular files, enforces [`MAX_CONFIG_BYTES`], validates known enum
/// values, clamps `battery` to `0..=100`, and falls back to [`GuiConfig::default`] when `path` is
/// missing, unreadable, oversized, or malformed.
pub fn load_config(path: &Path) -> GuiConfig {
    load_config_for_distro(path, DistroKind::Debian)
}

/// Loads GUI settings from `path`, auto-selecting [`Look::for_distro`] when `gui_look` is not yet
/// explicitly set (or invalid) in `config.json`.
pub fn load_config_for_distro(path: &Path, distro: DistroKind) -> GuiConfig {
    let Ok(bytes) = read_regular_capped(path) else {
        return GuiConfig::default_for_distro(distro);
    };
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&bytes) else {
        return GuiConfig::default_for_distro(distro);
    };
    parse_gui_config(&map, Look::for_distro(distro))
}

/// Saves `cfg` atomically to `path`, preserving any unknown keys already present in `path`.
///
/// Refuses symlinks and non-regular targets/parents, creates missing parent directories with
/// `0o700`, writes to a unique `0o600` temporary file in the same directory, calls `sync_all`,
/// and atomically renames it over `path`.
pub fn save_config(path: &Path, cfg: &GuiConfig) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "config path must have a parent directory",
            )
        })?;

    ensure_dir_no_symlink(dir)?;
    verify_target_not_symlink(path)?;

    let mut map = read_existing_object(path);
    apply_gui_config(&mut map, cfg);

    let mut text = serde_json::to_string_pretty(&Value::Object(map))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    text.push('\n');

    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .filter(|s| !s.is_empty() && !s.contains('/'))
        .unwrap_or("config.json");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{name}.tmp-{}-{seq}", std::process::id()));

    let write_result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(CONFIG_FILE_MODE)
            .open(&tmp)?;
        file.set_permissions(Permissions::from_mode(CONFIG_FILE_MODE))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);

        verify_target_not_symlink(path)?;
        fs::rename(&tmp, path)
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

fn read_regular_capped(path: &Path) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to read symlinked config file",
        ));
    }
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to read non-regular config file",
        ));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "config file exceeds 64 KiB limit",
        ));
    }

    let file = File::open(path)?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "config file exceeds 64 KiB limit",
        ));
    }
    Ok(buf)
}

fn read_existing_object(path: &Path) -> Map<String, Value> {
    let Ok(bytes) = read_regular_capped(path) else {
        return Map::new();
    };
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn verify_target_not_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to overwrite symlinked config file",
        )),
        Ok(meta) if !meta.file_type().is_file() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to overwrite non-regular config target",
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn ensure_dir_no_symlink(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to use symlinked config directory",
            ));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "config parent path is not a directory",
            ));
        }
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_dir_no_symlink(parent)?;
    }

    let mut builder = DirBuilder::new();
    builder.mode(CONFIG_DIR_MODE);
    match builder.create(dir) {
        Ok(()) => {
            fs::set_permissions(dir, Permissions::from_mode(CONFIG_DIR_MODE))?;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "config directory is a symlink or non-directory",
                ));
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn parse_gui_config(map: &Map<String, Value>, default_look: Look) -> GuiConfig {
    let defaults = Settings::default();

    let theme = map
        .get(KEY_THEME)
        .and_then(Value::as_str)
        .and_then(parse_theme)
        .unwrap_or(defaults.theme);

    let look = map
        .get(KEY_LOOK)
        .and_then(Value::as_str)
        .and_then(parse_look)
        .unwrap_or(default_look);

    let density = map
        .get(KEY_DENSITY)
        .and_then(Value::as_str)
        .and_then(parse_density)
        .unwrap_or(defaults.density);

    let every = map
        .get(KEY_EVERY)
        .and_then(Value::as_str)
        .and_then(parse_every)
        .unwrap_or(defaults.every);

    let conffiles = map
        .get(KEY_CONFFILES)
        .and_then(Value::as_str)
        .and_then(parse_conffiles)
        .unwrap_or(defaults.conffiles);

    let battery = map
        .get(KEY_BATTERY)
        .and_then(parse_clamped_battery)
        .unwrap_or(defaults.battery);

    let get_bool =
        |key: &str, fallback: bool| map.get(key).and_then(Value::as_bool).unwrap_or(fallback);

    let legacy_gui_terminal = get_bool(KEY_TERMINAL, defaults.terminal);
    let tray_left_click = map
        .get(KEY_TRAY_LAUNCH_MODE)
        .and_then(Value::as_str)
        .and_then(parse_tray_left_click)
        .unwrap_or(if legacy_gui_terminal {
            TrayLeftClick::Cli
        } else {
            defaults.tray_left_click
        });

    let language_override = map
        .get(KEY_LANGUAGE_OVERRIDE)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "system")
        .map(str::to_owned);

    let parse_str_list = |key: &str| -> Vec<String> {
        map.get(key)
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };

    // Strictly filter persisted mirrors through compiled HTTPS allowlists (never trust arbitrary URLs).
    let cachyos_mirrors = filter_allowed_cachyos_mirrors(&parse_str_list(KEY_CACHYOS_MIRRORS));
    let arch_multilib_mirrors =
        filter_allowed_arch_multilib_mirrors(&parse_str_list(KEY_ARCH_MULTILIB_MIRRORS));
    let mirrors_ranked_at = map.get(KEY_MIRRORS_RANKED_AT).and_then(Value::as_u64);
    let cachyos_mirror_rtt_ms = map.get(KEY_CACHYOS_MIRROR_RTT_MS).and_then(Value::as_u64);

    GuiConfig {
        settings: Settings {
            theme,
            look,
            density,
            reduce_motion: get_bool(KEY_REDUCE_MOTION, defaults.reduce_motion),
            show_power_tools: get_bool(KEY_SHOW_POWER_TOOLS, defaults.show_power_tools),
            every,
            flatpak: get_bool(KEY_FLATPAK, defaults.flatpak),
            snap: get_bool(KEY_SNAP, defaults.snap),
            flatpak_everyone: get_bool(KEY_FLATPAK_EVERYONE, defaults.flatpak_everyone),
            battery,
            conffiles,
            technical: get_bool(KEY_TECHNICAL, defaults.technical),
            terminal: legacy_gui_terminal,
            tray_left_click,
            middle_click_help: get_bool(KEY_MIDDLE_CLICK_HELP, defaults.middle_click_help),
            readonly_probes_prompt_dismissed: get_bool(
                KEY_READONLY_PROBES_DISMISSED,
                defaults.readonly_probes_prompt_dismissed,
            ),
            auto_include_safe_held: get_bool(KEY_AUTO_SAFE_HELD, defaults.auto_include_safe_held),
            allow_mixed_archives: get_bool(
                KEY_ALLOW_MIXED_ARCHIVES,
                defaults.allow_mixed_archives,
            ),
        },
        language_override,
        cachyos_mirrors,
        arch_multilib_mirrors,
        mirrors_ranked_at,
        cachyos_mirror_rtt_ms,
    }
}

fn apply_gui_config(map: &mut Map<String, Value>, cfg: &GuiConfig) {
    let s = &cfg.settings;
    map.insert(
        KEY_THEME.to_owned(),
        Value::String(theme_str(s.theme).to_owned()),
    );
    map.insert(
        KEY_LOOK.to_owned(),
        Value::String(look_str(s.look).to_owned()),
    );
    map.insert(
        KEY_DENSITY.to_owned(),
        Value::String(density_str(s.density).to_owned()),
    );
    map.insert(KEY_REDUCE_MOTION.to_owned(), Value::Bool(s.reduce_motion));
    map.insert(
        KEY_SHOW_POWER_TOOLS.to_owned(),
        Value::Bool(s.show_power_tools),
    );
    map.insert(
        KEY_EVERY.to_owned(),
        Value::String(every_str(s.every).to_owned()),
    );
    map.insert(KEY_FLATPAK.to_owned(), Value::Bool(s.flatpak));
    map.insert(KEY_SNAP.to_owned(), Value::Bool(s.snap));
    map.insert(
        KEY_FLATPAK_EVERYONE.to_owned(),
        Value::Bool(s.flatpak_everyone),
    );
    map.insert(KEY_BATTERY.to_owned(), Value::from(s.battery.min(100)));
    map.insert(
        KEY_CONFFILES.to_owned(),
        Value::String(conffiles_str(s.conffiles).to_owned()),
    );
    map.insert(KEY_TECHNICAL.to_owned(), Value::Bool(s.technical));
    map.insert(
        KEY_TRAY_LAUNCH_MODE.to_owned(),
        Value::String(tray_left_click_str(s.tray_left_click).to_owned()),
    );
    map.insert(
        KEY_TERMINAL.to_owned(),
        Value::Bool(s.tray_left_click == TrayLeftClick::Cli),
    );
    map.insert(
        KEY_MIDDLE_CLICK_HELP.to_owned(),
        Value::Bool(s.middle_click_help),
    );
    map.insert(
        KEY_READONLY_PROBES_DISMISSED.to_owned(),
        Value::Bool(s.readonly_probes_prompt_dismissed),
    );
    map.insert(
        KEY_AUTO_SAFE_HELD.to_owned(),
        Value::Bool(s.auto_include_safe_held),
    );
    map.insert(
        KEY_ALLOW_MIXED_ARCHIVES.to_owned(),
        Value::Bool(s.allow_mixed_archives),
    );

    match cfg
        .language_override
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty() && *l != "system")
    {
        Some(lang) => {
            map.insert(
                KEY_LANGUAGE_OVERRIDE.to_owned(),
                Value::String(lang.to_owned()),
            );
        }
        None => {
            map.remove(KEY_LANGUAGE_OVERRIDE);
        }
    }

    let safe_cachyos = filter_allowed_cachyos_mirrors(&cfg.cachyos_mirrors);
    if safe_cachyos.is_empty() {
        map.remove(KEY_CACHYOS_MIRRORS);
    } else {
        map.insert(
            KEY_CACHYOS_MIRRORS.to_owned(),
            Value::Array(safe_cachyos.into_iter().map(Value::String).collect()),
        );
    }

    let safe_multilib = filter_allowed_arch_multilib_mirrors(&cfg.arch_multilib_mirrors);
    if safe_multilib.is_empty() {
        map.remove(KEY_ARCH_MULTILIB_MIRRORS);
    } else {
        map.insert(
            KEY_ARCH_MULTILIB_MIRRORS.to_owned(),
            Value::Array(safe_multilib.into_iter().map(Value::String).collect()),
        );
    }

    match cfg.mirrors_ranked_at {
        Some(ts) => {
            map.insert(KEY_MIRRORS_RANKED_AT.to_owned(), Value::from(ts));
        }
        None => {
            map.remove(KEY_MIRRORS_RANKED_AT);
        }
    }

    match cfg.cachyos_mirror_rtt_ms {
        Some(rtt) => {
            map.insert(KEY_CACHYOS_MIRROR_RTT_MS.to_owned(), Value::from(rtt));
        }
        None => {
            map.remove(KEY_CACHYOS_MIRROR_RTT_MS);
        }
    }
}

fn parse_clamped_battery(v: &Value) -> Option<u8> {
    if let Some(n) = v.as_u64() {
        return Some(n.min(100) as u8);
    }
    if let Some(n) = v.as_i64() {
        return Some(n.clamp(0, 100) as u8);
    }
    None
}

fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.trim().to_ascii_lowercase().as_str() {
        "system" => Some(ThemeChoice::System),
        "dark" => Some(ThemeChoice::Dark),
        "light" => Some(ThemeChoice::Light),
        _ => None,
    }
}

fn theme_str(v: ThemeChoice) -> &'static str {
    match v {
        ThemeChoice::System => "system",
        ThemeChoice::Dark => "dark",
        ThemeChoice::Light => "light",
    }
}

fn parse_look(s: &str) -> Option<Look> {
    match s.trim().to_ascii_lowercase().as_str() {
        "frost" => Some(Look::Frost),
        "frost_mint" | "frost-mint" => Some(Look::FrostMint),
        "frost_pop" | "frost-pop" => Some(Look::FrostPop),
        "frost_ubuntu" | "frost-ubuntu" => Some(Look::FrostUbuntu),
        "frost_kubuntu" | "frost-kubuntu" => Some(Look::FrostKubuntu),
        "frost_mx" | "frost-mx" => Some(Look::FrostMx),
        "frost_xubuntu" | "frost-xubuntu" => Some(Look::FrostXubuntu),
        "frost_lubuntu" | "frost-lubuntu" => Some(Look::FrostLubuntu),
        "frost_mate" | "frost-mate" => Some(Look::FrostMate),
        "frost_budgie" | "frost-budgie" => Some(Look::FrostBudgie),
        "frost_studio" | "frost-studio" => Some(Look::FrostStudio),
        "frost_cinnamon" | "frost-cinnamon" => Some(Look::FrostCinnamon),
        "frost_unity" | "frost-unity" => Some(Look::FrostUnity),
        "frost_kylin" | "frost-kylin" => Some(Look::FrostKylin),
        "frost_edubuntu" | "frost-edubuntu" => Some(Look::FrostEdubuntu),
        "skifer" => Some(Look::Skifer),
        "sno" | "snø" => Some(Look::Sno),
        "navy" => Some(Look::Navy),
        "rose" => Some(Look::Rose),
        "kontrast" => Some(Look::Kontrast),
        _ => None,
    }
}

fn look_str(v: Look) -> &'static str {
    match v {
        Look::Frost => "frost",
        Look::FrostMint => "frost_mint",
        Look::FrostPop => "frost_pop",
        Look::FrostUbuntu => "frost_ubuntu",
        Look::FrostKubuntu => "frost_kubuntu",
        Look::FrostMx => "frost_mx",
        Look::FrostXubuntu => "frost_xubuntu",
        Look::FrostLubuntu => "frost_lubuntu",
        Look::FrostMate => "frost_mate",
        Look::FrostBudgie => "frost_budgie",
        Look::FrostStudio => "frost_studio",
        Look::FrostCinnamon => "frost_cinnamon",
        Look::FrostUnity => "frost_unity",
        Look::FrostKylin => "frost_kylin",
        Look::FrostEdubuntu => "frost_edubuntu",
        Look::Skifer => "skifer",
        Look::Sno => "sno",
        Look::Navy => "navy",
        Look::Rose => "rose",
        Look::Kontrast => "kontrast",
    }
}

fn parse_density(s: &str) -> Option<Density> {
    match s.trim().to_ascii_lowercase().as_str() {
        "compact" => Some(Density::Compact),
        "comfortable" => Some(Density::Comfortable),
        "spacious" => Some(Density::Spacious),
        _ => None,
    }
}

fn density_str(v: Density) -> &'static str {
    match v {
        Density::Compact => "compact",
        Density::Comfortable => "comfortable",
        Density::Spacious => "spacious",
    }
}

fn parse_every(s: &str) -> Option<Every> {
    match s.trim().to_ascii_lowercase().as_str() {
        "hour" => Some(Every::Hour),
        "day" => Some(Every::Day),
        "week" => Some(Every::Week),
        _ => None,
    }
}

fn every_str(v: Every) -> &'static str {
    match v {
        Every::Hour => "hour",
        Every::Day => "day",
        Every::Week => "week",
    }
}

fn parse_conffiles(s: &str) -> Option<Conffiles> {
    match s.trim().to_ascii_lowercase().as_str() {
        "ask" => Some(Conffiles::Ask),
        "keep_mine" | "keepmine" => Some(Conffiles::KeepMine),
        _ => None,
    }
}

fn conffiles_str(v: Conffiles) -> &'static str {
    match v {
        Conffiles::Ask => "ask",
        Conffiles::KeepMine => "keep_mine",
    }
}

fn parse_tray_left_click(s: &str) -> Option<TrayLeftClick> {
    match s.trim().to_ascii_lowercase().as_str() {
        "gui" | "both" => Some(TrayLeftClick::Gui),
        "cli" => Some(TrayLeftClick::Cli),
        _ => None,
    }
}

fn tray_left_click_str(v: TrayLeftClick) -> &'static str {
    match v {
        TrayLeftClick::Gui => "gui",
        TrayLeftClick::Cli => "cli",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::testkit::TempDir;
    use serde_json::json;
    use std::os::unix::fs::symlink;

    fn tmp() -> TempDir {
        TempDir::new("du-gui-cfg").expect("create temp dir")
    }

    #[test]
    fn config_path_prefers_xdg_and_falls_back_to_home() {
        assert_eq!(
            config_path_from_env(Some(OsStr::new("/xdg/cfg")), Some(OsStr::new("/home/u"))),
            Some(PathBuf::from("/xdg/cfg/debian-update/config.json"))
        );
        assert_eq!(
            config_path_from_env(None, Some(OsStr::new("/home/u"))),
            Some(PathBuf::from("/home/u/.config/debian-update/config.json"))
        );
        assert_eq!(
            config_path_from_env(
                Some(OsStr::new("relative/path")),
                Some(OsStr::new("/home/u"))
            ),
            Some(PathBuf::from("/home/u/.config/debian-update/config.json"))
        );
        assert_eq!(
            config_path_from_env(None, Some(OsStr::new("relative"))),
            None
        );
        assert_eq!(config_path_from_env(None, None), None);
    }

    #[test]
    fn missing_and_corrupt_json_fall_back_to_default() {
        let d = tmp();
        let missing = d.path().join("nope").join("config.json");
        assert_eq!(load_config(&missing), GuiConfig::default());

        let corrupt = d.path().join("corrupt.json");
        fs::write(&corrupt, "{ not valid json").expect("write corrupt");
        assert_eq!(load_config(&corrupt), GuiConfig::default());

        let non_object = d.path().join("array.json");
        fs::write(&non_object, "[1, 2, 3]").expect("write array");
        assert_eq!(load_config(&non_object), GuiConfig::default());
    }

    #[test]
    fn invalid_enum_values_and_out_of_range_battery_are_sanitized() {
        let d = tmp();
        let p = d.path().join("config.json");
        let raw = json!({
            "gui_theme": "neon",
            "gui_look": "unknown",
            "gui_density": "huge",
            "gui_check_every": "minute",
            "gui_conffiles": "overwrite_all",
            "gui_battery_min": 250,
            "language_override": "system"
        });
        fs::write(&p, raw.to_string()).expect("write raw");

        let loaded = load_config(&p);
        let defaults = Settings::default();
        assert_eq!(loaded.settings.theme, defaults.theme);
        assert_eq!(loaded.settings.look, defaults.look);
        assert_eq!(loaded.settings.density, defaults.density);
        assert_eq!(loaded.settings.every, defaults.every);
        assert_eq!(loaded.settings.conffiles, defaults.conffiles);
        assert_eq!(loaded.settings.battery, 100);
        assert_eq!(loaded.language_override, None);

        let neg = json!({ "gui_battery_min": -15 });
        fs::write(&p, neg.to_string()).expect("write negative battery");
        assert_eq!(load_config(&p).settings.battery, 0);
    }

    #[test]
    fn round_trip_all_settings_and_language_override_with_private_modes() {
        let d = tmp();
        let p = d.path().join("debian-update").join("config.json");
        let want = GuiConfig {
            settings: Settings {
                theme: ThemeChoice::Light,
                look: Look::Kontrast,
                density: Density::Spacious,
                reduce_motion: true,
                show_power_tools: false,
                every: Every::Week,
                flatpak: false,
                snap: true,
                flatpak_everyone: false,
                battery: 65,
                conffiles: Conffiles::KeepMine,
                technical: true,
                terminal: false,
                tray_left_click: TrayLeftClick::Gui,
                middle_click_help: false,
                readonly_probes_prompt_dismissed: true,
                auto_include_safe_held: false,
                allow_mixed_archives: true,
            },
            language_override: Some("nb".to_owned()),
            ..GuiConfig::default()
        };

        save_config(&p, &want).expect("save config");
        let loaded = load_config(&p);
        assert_eq!(loaded, want);
        let saved_raw: Value =
            serde_json::from_str(&fs::read_to_string(&p).expect("read")).expect("parse json");
        assert_eq!(saved_raw[KEY_TRAY_LAUNCH_MODE], json!("gui"));
        assert_eq!(saved_raw[KEY_TERMINAL], json!(false));
        assert_eq!(saved_raw[KEY_MIDDLE_CLICK_HELP], json!(false));

        let dir_mode = fs::symlink_metadata(p.parent().expect("parent"))
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);

        let file_mode = fs::symlink_metadata(&p)
            .expect("file meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);

        // Clearing language_override removes the key cleanly.
        let cleared = GuiConfig {
            language_override: None,
            ..want
        };
        save_config(&p, &cleared).expect("save cleared");
        assert_eq!(load_config(&p), cleared);
        let raw: Value =
            serde_json::from_str(&fs::read_to_string(&p).expect("read")).expect("parse json");
        assert!(raw.get(KEY_LANGUAGE_OVERRIDE).is_none());
    }

    #[test]
    fn unknown_tray_and_kofi_keys_are_preserved_verbatim() {
        let d = tmp();
        let p = d.path().join("config.json");
        let existing = json!({
            "language_override": "de",
            "tray_launch_mode": "both",
            "tray_passive_when_ok": true,
            "tray_flat_menu": false,
            "tray_symbolic": true,
            "first_installed_ts": 1_700_000_000.5,
            "kofi_dismissed": true,
            "kofi_next_prompt_ts": 1_705_000_000
        });
        fs::write(&p, existing.to_string()).expect("write existing");

        // Legacy `"both"` value loads cleanly as `TrayLeftClick::Gui`.
        assert_eq!(load_config(&p).settings.tray_left_click, TrayLeftClick::Gui);

        let cfg = GuiConfig {
            settings: Settings {
                theme: ThemeChoice::Dark,
                look: Look::Skifer,
                density: Density::Compact,
                terminal: false,
                tray_left_click: TrayLeftClick::Gui,
                ..Settings::default()
            },
            language_override: Some("nb".to_owned()),
            ..GuiConfig::default()
        };
        save_config(&p, &cfg).expect("save over existing");

        let text = fs::read_to_string(&p).expect("read saved");
        let parsed: Value = serde_json::from_str(&text).expect("parse saved");
        assert_eq!(parsed["tray_launch_mode"], json!("gui"));
        assert_eq!(parsed["gui_terminal"], json!(false));
        assert_eq!(parsed["tray_passive_when_ok"], json!(true));
        assert_eq!(parsed["tray_flat_menu"], json!(false));
        assert_eq!(parsed["tray_symbolic"], json!(true));
        assert_eq!(parsed["first_installed_ts"], json!(1_700_000_000.5));
        assert_eq!(parsed["kofi_dismissed"], json!(true));
        assert_eq!(parsed["kofi_next_prompt_ts"], json!(1_705_000_000));
        assert_eq!(parsed["language_override"], json!("nb"));
        assert_eq!(load_config(&p), cfg);

        // Round-trip `"cli"` <-> `TrayLeftClick::Cli` and verify legacy `gui_terminal` stays synced.
        let cli_cfg = GuiConfig {
            settings: Settings {
                terminal: true,
                tray_left_click: TrayLeftClick::Cli,
                ..cfg.settings.clone()
            },
            language_override: cfg.language_override.clone(),
            ..GuiConfig::default()
        };
        save_config(&p, &cli_cfg).expect("save cli mode");
        let cli_parsed: Value =
            serde_json::from_str(&fs::read_to_string(&p).expect("read cli")).expect("parse cli");
        assert_eq!(cli_parsed["tray_launch_mode"], json!("cli"));
        assert_eq!(cli_parsed["gui_terminal"], json!(true));
        assert_eq!(load_config(&p), cli_cfg);
    }

    #[test]
    fn symlink_target_and_symlink_parent_are_refused() {
        let d = tmp();
        let real_file = d.path().join("real.json");
        fs::write(&real_file, r#"{"gui_theme":"light"}"#).expect("write real");
        let link_file = d.path().join("link.json");
        symlink(&real_file, &link_file).expect("symlink file");

        // load_config refuses symlinks and falls back to defaults.
        assert_eq!(load_config(&link_file), GuiConfig::default());

        // save_config refuses to overwrite a symlink target.
        let err = save_config(&link_file, &GuiConfig::default()).expect_err("must refuse symlink");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // save_config refuses a symlinked parent directory.
        let real_dir = d.path().join("real_dir");
        fs::create_dir(&real_dir).expect("mkdir");
        let link_dir = d.path().join("link_dir");
        symlink(&real_dir, &link_dir).expect("symlink dir");
        let inside_link_dir = link_dir.join("config.json");
        let err =
            save_config(&inside_link_dir, &GuiConfig::default()).expect_err("must refuse link dir");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn oversized_config_falls_back_to_default() {
        let d = tmp();
        let p = d.path().join("huge.json");
        let mut content = String::from(r#"{"gui_theme":"light","pad":""#);
        content.push_str(&"a".repeat((MAX_CONFIG_BYTES as usize) + 64));
        content.push_str(r#""}"#);
        fs::write(&p, content).expect("write huge");

        assert_eq!(load_config(&p), GuiConfig::default());
    }

    #[test]
    fn round_trip_every_style_pack() {
        let d = tmp();
        let p = d.path().join("config.json");
        for look in Look::ALL {
            let want = GuiConfig {
                settings: Settings {
                    look,
                    ..Settings::default()
                },
                language_override: None,
                ..GuiConfig::default()
            };
            save_config(&p, &want).expect("save look");
            let loaded = load_config(&p);
            assert_eq!(loaded.settings.look, look, "round-trip failed for {look:?}");
            assert_eq!(parse_look(look_str(look)), Some(look));
        }
        assert_eq!(parse_look("Navy"), Some(Look::Navy));
        assert_eq!(parse_look("ROSE"), Some(Look::Rose));
        assert_eq!(parse_look("frost-mint"), Some(Look::FrostMint));
        assert_eq!(parse_look("frost_kubuntu"), Some(Look::FrostKubuntu));
    }

    #[test]
    fn first_launch_auto_selects_frost_distro_theme_unless_explicitly_set() {
        let d = tmp();
        let missing = d.path().join("first-launch.json");
        assert_eq!(
            load_config_for_distro(&missing, DistroKind::LinuxMint).settings.look,
            Look::FrostMint
        );
        assert_eq!(
            load_config_for_distro(&missing, DistroKind::Lmde).settings.look,
            Look::FrostMint
        );
        assert_eq!(
            load_config_for_distro(&missing, DistroKind::PopOs).settings.look,
            Look::FrostPop
        );
        assert_eq!(
            load_config_for_distro(&missing, DistroKind::Ubuntu).settings.look,
            Look::FrostUbuntu
        );
        assert_eq!(
            load_config_for_distro(&missing, DistroKind::Kubuntu).settings.look,
            Look::FrostKubuntu
        );
        assert_eq!(
            load_config_for_distro(&missing, DistroKind::MxLinux).settings.look,
            Look::FrostMx
        );
        assert_eq!(
            load_config_for_distro(&missing, DistroKind::UbuntuMate).settings.look,
            Look::FrostMate
        );
        assert_eq!(
            load_config_for_distro(&missing, DistroKind::Debian).settings.look,
            Look::Frost
        );

        // Config file without `gui_look` (e.g. created by tray) still picks distro theme.
        let tray_only = d.path().join("tray-only.json");
        fs::write(&tray_only, r#"{"tray_launch_mode":"gui"}"#).expect("write");
        assert_eq!(
            load_config_for_distro(&tray_only, DistroKind::Kubuntu).settings.look,
            Look::FrostKubuntu
        );

        // Explicit `gui_look` always wins over distro auto-selection.
        let explicit = d.path().join("explicit.json");
        fs::write(&explicit, r#"{"gui_look":"navy"}"#).expect("write");
        assert_eq!(
            load_config_for_distro(&explicit, DistroKind::Kubuntu).settings.look,
            Look::Navy
        );
    }

    #[test]
    fn ranked_mirrors_round_trip_and_strictly_filter_untrusted_urls() {
        let d = tmp();
        let p = d.path().join("config.json");

        // Untrusted / non-HTTPS mirrors injected directly into config.json MUST be stripped on load.
        let hostile = json!({
            "cachyos_mirrors": [
                "https://evil.attacker.invalid/repo",
                "http://cdn77.cachyos.org/repo",
                "https://no.mirror.cx/cachyos/repo/",
                "https://cdn77.cachyos.org/repo"
            ],
            "arch_multilib_mirrors": [
                "https://evil.attacker.invalid/multilib/os/x86_64",
                "https://mirror.osbeck.com/archlinux/multilib/os/x86_64"
            ],
            "mirrors_ranked_at": 1_796_472_000u64,
            "cachyos_mirror_rtt_ms": 82u64
        });
        fs::write(&p, hostile.to_string()).expect("write hostile config");

        let loaded = load_config(&p);
        assert_eq!(
            loaded.cachyos_mirrors,
            vec![
                "https://no.mirror.cx/cachyos/repo".to_owned(),
                "https://cdn77.cachyos.org/repo".to_owned(),
            ]
        );
        assert_eq!(
            loaded.arch_multilib_mirrors,
            vec!["https://mirror.osbeck.com/archlinux/multilib/os/x86_64".to_owned()]
        );
        assert_eq!(loaded.mirrors_ranked_at, Some(1_796_472_000));
        assert_eq!(loaded.cachyos_mirror_rtt_ms, Some(82));

        // Round-trip save -> load preserves valid mirrors and strips any injected untrusted URL.
        let mut dirty = loaded.clone();
        dirty
            .cachyos_mirrors
            .insert(0, "https://injected.invalid/repo".to_owned());
        save_config(&p, &dirty).expect("save config");
        let reloaded = load_config(&p);
        assert_eq!(reloaded.cachyos_mirrors, loaded.cachyos_mirrors);
        assert_eq!(reloaded.arch_multilib_mirrors, loaded.arch_multilib_mirrors);
        assert_eq!(reloaded.mirrors_ranked_at, loaded.mirrors_ranked_at);
        assert_eq!(reloaded.cachyos_mirror_rtt_ms, loaded.cachyos_mirror_rtt_ms);
    }
}
