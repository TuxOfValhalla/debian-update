//! The user's `~/.config/debian-update/config.json`.
//!
//! The file is shared with the 1.0 LTS Python tray (`lib/debian_update_i18n.py`: same path, same
//! `language_override` key), and with later versions: keys this version does not know are kept as
//! they are. A file that cannot be parsed is never overwritten, so nothing the user had is lost by a
//! save (1.0 replaced such a file with `{}`).
//!
//! The path is built from `$HOME` at run time; no home folder is written into the code.

use serde_json::{Map, Value};
use std::io;
use std::path::{Path, PathBuf};

/// The key the language override is stored under (as in the 1.0 engine).
pub const LANGUAGE_OVERRIDE: &str = "language_override";

/// `config.json` relative to the home folder.
pub const RELATIVE_PATH: &str = ".config/debian-update/config.json";

/// The config path for a home folder.
pub fn path_in_home(home: &Path) -> PathBuf {
    home.join(RELATIVE_PATH)
}

/// The config path of the current user (`$HOME/.config/debian-update/config.json`), or `None` when
/// `HOME` is not set to an absolute path.
pub fn default_path() -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    home.is_absolute().then(|| path_in_home(&home))
}

/// The contents of `config.json`.
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    path: PathBuf,
    data: Map<String, Value>,
    /// Why the file on disk could not be read; a damaged file is not overwritten.
    damaged: Option<String>,
}

impl Config {
    /// Reads `path`. A missing file is an empty config. A file that cannot be read or is not a JSON
    /// object is an error.
    pub fn load(path: impl Into<PathBuf>) -> io::Result<Config> {
        let path = path.into();
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Config {
                    path,
                    data: Map::new(),
                    damaged: None,
                });
            }
            Err(e) => return Err(e),
        };
        match serde_json::from_str::<Value>(&text) {
            Ok(Value::Object(data)) => Ok(Config {
                path,
                data,
                damaged: None,
            }),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} is not a JSON object", path.display()),
            )),
            Err(e) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {e}", path.display()),
            )),
        }
    }

    /// Like [`load`](Self::load), but never fails: a file that cannot be read gives an empty config
    /// that refuses to [`save`](Self::save), so the user's file is left alone.
    pub fn load_or_default(path: impl Into<PathBuf>) -> Config {
        let path = path.into();
        match Config::load(path.clone()) {
            Ok(c) => c,
            Err(e) => Config {
                path,
                data: Map::new(),
                damaged: Some(e.to_string()),
            },
        }
    }

    /// The file this config belongs to.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The chosen language, or `None` for "follow the system" (no key, empty, or `"system"`).
    pub fn language_override(&self) -> Option<&str> {
        self.data
            .get(LANGUAGE_OVERRIDE)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && *s != crate::lang::SYSTEM)
    }

    /// Sets the language; `None` or `"system"` removes the key.
    pub fn set_language_override(&mut self, lang: Option<&str>) {
        match lang {
            Some(l) if !l.is_empty() && l != crate::lang::SYSTEM => {
                self.data
                    .insert(LANGUAGE_OVERRIDE.to_owned(), Value::String(l.to_owned()));
            }
            _ => {
                self.data.remove(LANGUAGE_OVERRIDE);
            }
        }
    }

    /// Any value.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.data.get(key)
    }

    /// Sets any value.
    pub fn set(&mut self, key: impl Into<String>, value: Value) {
        self.data.insert(key.into(), value);
    }

    /// Writes the file atomically (temporary file in the same folder, then rename), creating the
    /// folder. Refuses when the file was damaged at load time.
    pub fn save(&self) -> io::Result<()> {
        if let Some(why) = &self.damaged {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("not overwriting a config that could not be read ({why})"),
            ));
        }
        let dir = self.path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "config path has no folder")
        })?;
        std::fs::create_dir_all(dir)?;
        let mut text = serde_json::to_string_pretty(&self.data).map_err(io::Error::other)?;
        text.push('\n');
        let name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.json");
        let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
        // Keep the existing file's mode (1.0 leaves what its umask gave); a new file is private (0600).
        let mode = {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::metadata(&self.path)
                .map(|m| m.permissions().mode() & 0o7777)
                .unwrap_or(0o600)
        };
        let _ = std::fs::remove_file(&tmp);
        let written = (|| {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&tmp)?;
            {
                use std::os::unix::fs::PermissionsExt as _;
                // The umask may have narrowed the mode at create time; set it exactly.
                f.set_permissions(std::fs::Permissions::from_mode(mode))?;
            }
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::testkit::TempDir;
    use serde_json::json;

    fn tmp() -> TempDir {
        TempDir::new("i18n-config").expect("tempdir")
    }

    #[test]
    fn save_keeps_the_existing_mode_and_new_files_are_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
        let d = tmp();
        let p = path_in_home(d.path());
        let mut c = Config::load(&p).expect("load");
        c.set_language_override(Some("nb"));
        c.save().expect("save new");
        assert_eq!(mode(&p), 0o600, "a new config is private");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        let mut c = Config::load(&p).expect("reload");
        c.set_language_override(Some("en"));
        c.save().expect("save again");
        assert_eq!(mode(&p), 0o640, "an existing mode is kept");
    }

    #[test]
    fn path_is_under_dot_config() {
        assert_eq!(
            path_in_home(Path::new("/h/u")),
            PathBuf::from("/h/u/.config/debian-update/config.json")
        );
    }

    #[test]
    fn missing_file_is_empty_and_save_creates_folders() {
        let d = tmp();
        let p = path_in_home(d.path());
        let mut c = Config::load(&p).expect("load");
        assert_eq!(c.language_override(), None);
        c.set_language_override(Some("nb"));
        c.save().expect("save");
        let back = Config::load(&p).expect("reload");
        assert_eq!(back.language_override(), Some("nb"));
    }

    #[test]
    fn unknown_keys_survive_a_round_trip() {
        let d = tmp();
        let p = d.path().join("config.json");
        let original = json!({
            "language_override": "de",
            "future_setting": {"nested": [1, 2, 3]},
            "tray": {"pulse": false}
        });
        std::fs::write(&p, original.to_string()).expect("write");
        let mut c = Config::load(&p).expect("load");
        assert_eq!(c.language_override(), Some("de"));
        c.set_language_override(Some("system"));
        c.save().expect("save");
        let text = std::fs::read_to_string(&p).expect("read");
        let v: Value = serde_json::from_str(&text).expect("json");
        assert_eq!(
            v,
            json!({"future_setting": {"nested": [1, 2, 3]}, "tray": {"pulse": false}})
        );
        // no temporary file is left behind
        assert_eq!(std::fs::read_dir(d.path()).expect("dir").count(), 1);
    }

    #[test]
    fn system_and_empty_mean_no_override() {
        let d = tmp();
        let p = d.path().join("config.json");
        for v in ["system", ""] {
            std::fs::write(&p, json!({ "language_override": v }).to_string()).expect("write");
            assert_eq!(Config::load(&p).expect("load").language_override(), None);
        }
    }

    #[test]
    fn a_damaged_file_is_never_overwritten() {
        let d = tmp();
        let p = d.path().join("config.json");
        std::fs::write(&p, "{ not json").expect("write");
        assert!(Config::load(&p).is_err());
        let mut c = Config::load_or_default(&p);
        assert_eq!(c.language_override(), None);
        c.set_language_override(Some("fi"));
        assert!(c.save().is_err());
        assert_eq!(std::fs::read_to_string(&p).expect("read"), "{ not json");
    }

    #[test]
    fn a_non_object_is_an_error() {
        let d = tmp();
        let p = d.path().join("config.json");
        std::fs::write(&p, "[1,2]").expect("write");
        assert!(Config::load(&p).is_err());
    }
}
