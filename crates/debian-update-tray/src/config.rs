//! The tray's switches in `~/.config/debian-update/config.json` (shared with `debian-update-i18n`
//! and 1.0 LTS, preserving unknown keys and refusing to overwrite damaged JSON).
//!
//! | Key | Meaning | Default |
//! |---|---|---|
//! | `language_override` | catalog code, or absent for the system language | system |
//! | `first_installed_ts` | first start (seconds), drives the Ko-fi cycle | written at the first start |
//! | `tray_passive_when_ok` | SNI status `Passive` while everything is up to date | off (always visible) |
//! | `tray_flat_menu` | menu without submenus | on on Hyprland, else off |
//! | `tray_symbolic` | themed symbolic icon names instead of colour pixmaps | off |
//! | `tray_launch_mode` | `"cli"`, `"gui"`, or `"both"` | `"cli"` |

use debian_update_i18n::config::Config;
use serde_json::Value;

/// Key of the Passive switch.
pub const PASSIVE_WHEN_OK: &str = "tray_passive_when_ok";
/// Key of the flat-menu switch.
pub const FLAT_MENU: &str = "tray_flat_menu";
/// Key of the symbolic-icon switch.
pub const SYMBOLIC: &str = "tray_symbolic";
/// Key of the first start timestamp.
pub const FIRST_INSTALLED_TS: &str = "first_installed_ts";
/// Key of the configurable launch mode (`"cli"`, `"gui"`, `"both"`).
pub const LAUNCH_MODE: &str = "tray_launch_mode";

/// How left-click and menu launch actions open the updater.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LaunchMode {
    /// Open `debian-update --pause-at-exit` in a terminal window (default in P1).
    #[default]
    Cli,
    /// Launch `debian-update-gui` directly (detached, no terminal) on left-click; right-click menu still offers both GUI and CLI.
    Gui,
    /// Left-click opens `debian-update-gui` (falling back to terminal if absent); menu shows both.
    Both,
}

impl LaunchMode {
    /// Parses `tray_launch_mode` from `config.json`. Unknown or invalid values fall back to `Cli`.
    pub fn parse(s: &str) -> LaunchMode {
        match s.trim().to_ascii_lowercase().as_str() {
            "gui" => LaunchMode::Gui,
            "both" => LaunchMode::Both,
            _ => LaunchMode::Cli,
        }
    }

    /// Serialized string written to `config.json`.
    pub fn as_str(self) -> &'static str {
        match self {
            LaunchMode::Cli => "cli",
            LaunchMode::Gui => "gui",
            LaunchMode::Both => "both",
        }
    }
}

/// The switches with their effective values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Switches {
    /// Status `Passive` when up to date.
    pub passive_when_ok: bool,
    /// Menu without submenus.
    pub flat_menu: bool,
    /// Symbolic icon names instead of pixmaps.
    pub symbolic: bool,
    /// How left-click / menu opens the updater.
    pub launch_mode: LaunchMode,
}

/// Effective switches: explicit settings in `config.json` win over defaults.
pub fn switches(cfg: &Config, hyprland: bool) -> Switches {
    let get_bool = |key: &str| cfg.get(key).and_then(Value::as_bool);
    Switches {
        passive_when_ok: get_bool(PASSIVE_WHEN_OK).unwrap_or(false),
        flat_menu: get_bool(FLAT_MENU).unwrap_or(hyprland),
        symbolic: get_bool(SYMBOLIC).unwrap_or(false),
        launch_mode: launch_mode(cfg),
    }
}

impl Switches {
    /// The switches without a config file.
    pub fn defaults(hyprland: bool) -> Switches {
        Switches {
            passive_when_ok: false,
            flat_menu: hyprland,
            symbolic: false,
            launch_mode: LaunchMode::Cli,
        }
    }
}

/// Effective launch mode from `cfg`, falling back cleanly to `LaunchMode::Cli`.
pub fn launch_mode(cfg: &Config) -> LaunchMode {
    cfg.get(LAUNCH_MODE)
        .and_then(Value::as_str)
        .map(LaunchMode::parse)
        .unwrap_or(LaunchMode::Cli)
}

/// Sets `tray_launch_mode` in `cfg`. Call `cfg.save()` to persist.
pub fn set_launch_mode(cfg: &mut Config, mode: LaunchMode) {
    cfg.set(LAUNCH_MODE, Value::String(mode.as_str().to_owned()));
}

/// `first_installed_ts`, or `None` before the first start.
pub fn first_installed(cfg: &Config) -> Option<f64> {
    cfg.get(FIRST_INSTALLED_TS).and_then(Value::as_f64)
}

/// Stores `first_installed_ts` once. A damaged config is left alone (the save refuses).
pub fn remember_first_start(cfg: &mut Config, now: f64) {
    if first_installed(cfg).is_none() {
        cfg.set(FIRST_INSTALLED_TS, Value::from(now));
        let _ = cfg.save();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::testkit::TempDir;

    fn cfg_with(text: &str) -> (TempDir, Config) {
        let d = TempDir::new("du-tray-cfg").expect("dir");
        let p = d.path().join("debian-update").join("config.json");
        if !text.is_empty() {
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(&p, text).expect("write");
        }
        let c = Config::load_or_default(p);
        (d, c)
    }

    #[test]
    fn defaults_follow_hyprland_and_launch_mode_is_cli() {
        let (_d, c) = cfg_with("");
        assert_eq!(
            switches(&c, true),
            Switches {
                passive_when_ok: false,
                flat_menu: true,
                symbolic: false,
                launch_mode: LaunchMode::Cli,
            }
        );
        assert_eq!(
            switches(&c, false),
            Switches {
                passive_when_ok: false,
                flat_menu: false,
                symbolic: false,
                launch_mode: LaunchMode::Cli,
            }
        );
    }

    #[test]
    fn explicit_booleans_beat_desktop_and_bad_types_fall_back() {
        let (_d, c) = cfg_with(r#"{"tray_passive_when_ok": true, "tray_flat_menu": true}"#);
        assert!(switches(&c, true).passive_when_ok);
        assert!(switches(&c, false).flat_menu);
        let (_d, c) = cfg_with(r#"{"tray_passive_when_ok": "yes", "tray_symbolic": 1}"#);
        assert!(!switches(&c, true).passive_when_ok);
        assert!(!switches(&c, true).symbolic);
    }

    #[test]
    fn launch_mode_parses_all_variants_and_falls_back_to_cli() {
        for (raw, want) in [
            (r#"{"tray_launch_mode": "cli"}"#, LaunchMode::Cli),
            (r#"{"tray_launch_mode": "gui"}"#, LaunchMode::Gui),
            (r#"{"tray_launch_mode": "GUI"}"#, LaunchMode::Gui),
            (r#"{"tray_launch_mode": "both"}"#, LaunchMode::Both),
            (r#"{"tray_launch_mode": " Both "}"#, LaunchMode::Both),
            (r#"{"tray_launch_mode": "unknown"}"#, LaunchMode::Cli),
            (r#"{"tray_launch_mode": ""}"#, LaunchMode::Cli),
            (r#"{"tray_launch_mode": 42}"#, LaunchMode::Cli),
            (r#"{"tray_launch_mode": null}"#, LaunchMode::Cli),
        ] {
            let (_d, c) = cfg_with(raw);
            assert_eq!(launch_mode(&c), want, "{raw}");
            assert_eq!(switches(&c, false).launch_mode, want, "{raw}");
        }
    }

    #[test]
    fn set_launch_mode_persists_and_preserves_other_keys() {
        let (d, mut c) = cfg_with(r#"{"language_override": "nb", "extra": {"x": 1}}"#);
        set_launch_mode(&mut c, LaunchMode::Gui);
        c.save().expect("save");
        let path = d.path().join("debian-update").join("config.json");
        let reloaded = Config::load_or_default(&path);
        assert_eq!(launch_mode(&reloaded), LaunchMode::Gui);
        assert_eq!(reloaded.language_override(), Some("nb"));
        assert!(reloaded.get("extra").is_some());

        let mut c2 = reloaded;
        set_launch_mode(&mut c2, LaunchMode::Both);
        c2.save().expect("save both");
        assert_eq!(
            launch_mode(&Config::load_or_default(&path)),
            LaunchMode::Both
        );
    }

    #[test]
    fn the_first_start_is_stored_once_and_other_keys_survive() {
        let (d, mut c) = cfg_with(r#"{"language_override": "nb", "unknown": [1]}"#);
        assert_eq!(first_installed(&c), None);
        remember_first_start(&mut c, 1000.0);
        remember_first_start(&mut c, 2000.0);
        let c2 = Config::load_or_default(d.path().join("debian-update").join("config.json"));
        assert_eq!(first_installed(&c2), Some(1000.0));
        assert_eq!(c2.language_override(), Some("nb"));
        assert!(c2.get("unknown").is_some());
    }

    #[test]
    fn a_damaged_config_is_not_overwritten() {
        let (d, mut c) = cfg_with("{ not json");
        remember_first_start(&mut c, 1000.0);
        set_launch_mode(&mut c, LaunchMode::Gui);
        assert!(c.save().is_err());
        let text = std::fs::read_to_string(d.path().join("debian-update").join("config.json"))
            .expect("read");
        assert_eq!(text, "{ not json");
    }
}
