//! Read-only MCP server engine (`norse-rustguard`, D70-D74).
//!
//! Provides a strictly read-only, stdio-only JSON-RPC 2.0 Model Context Protocol server for
//! Debian 13/testing/sid diagnostics:
//! - Refuses to start as root (`euid == 0`, exit code [`ROOT_EXIT_CODE`]).
//! - Redacts personal and host-identifying information by default ([`redact::Redactor`]).
//! - Exposes a fixed read-only toolset ([`tools::TOOL_NAMES`]) with prompt-injection warnings.
//! - Uses zero extra network servers or external protocol crates (pure `serde_json` + stdlib).

pub mod protocol;
pub mod redact;
pub mod tools;

use crate::runner::CommandRunner;
use crate::sysroot::SysRoot;
use redact::Redactor;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// MCP server identifier advertised in `initialize`.
pub const SERVER_NAME: &str = "norse-rustguard";

/// Exit code returned when the MCP server refuses to start as root (`euid == 0`).
pub const ROOT_EXIT_CODE: i32 = 2;

/// Default upper bound for a single MCP tool response body (256 KiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum accepted size of `mcp.json` configuration file (64 KiB).
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Minimum allowed `max_response_bytes` setting so JSON truncation envelopes remain valid.
pub const MIN_RESPONSE_BYTES: usize = 128;

/// Maximum allowed `max_response_bytes` setting (4 MiB).
pub const MAX_RESPONSE_BYTES_LIMIT: usize = 4 * 1024 * 1024;

/// Default logical path to the background checker's `status.json`.
pub const DEFAULT_STATUS_PATH: &str = "/var/cache/debian-update/status.json";

/// Refuses to run as root (`euid == 0`), returning `Err(ROOT_EXIT_CODE)`.
pub fn refuse_if_root(euid: u32) -> Result<(), i32> {
    if euid == 0 {
        Err(ROOT_EXIT_CODE)
    } else {
        Ok(())
    }
}

/// Reads the current process's effective UID from `/proc/self/status` (`Uid:` line, 2nd field).
///
/// Strictly pure read with no unsafe code.
pub fn current_euid() -> Result<u32, String> {
    let text = fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("cannot read /proc/self/status: {e}"))?;
    parse_euid_from_proc_status(&text)
}

/// Parses the effective UID (2nd whitespace-delimited field of the `Uid:` line) from
/// `/proc/self/status` text.
pub fn parse_euid_from_proc_status(text: &str) -> Result<u32, String> {
    let line = text
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .ok_or_else(|| "missing Uid: line in /proc/self/status".to_owned())?;
    let eff = line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "malformed Uid: line in /proc/self/status".to_owned())?;
    eff.parse::<u32>()
        .map_err(|e| format!("invalid effective UID {eff:?}: {e}"))
}

/// User configuration for the MCP server (`$HOME/.config/debian-update/mcp.json`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpConfig {
    /// Whether privacy redaction is enabled (default `true`).
    pub redaction: bool,
    /// Tool names explicitly disabled by the user.
    pub disabled_tools: BTreeSet<String>,
    /// Maximum response payload size in bytes (default 256 KiB).
    pub max_response_bytes: usize,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            redaction: true,
            disabled_tools: BTreeSet::new(),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

impl McpConfig {
    /// Default configuration path beneath a user's home directory.
    pub fn default_path(home: &Path) -> PathBuf {
        home.join(".config/debian-update/mcp.json")
    }

    /// Parses [`McpConfig`] from a JSON string.
    pub fn from_json_str(text: &str) -> Result<Self, String> {
        let val: serde_json::Value =
            serde_json::from_str(text).map_err(|e| format!("invalid mcp.json: {e}"))?;
        let Some(obj) = val.as_object() else {
            return Err("mcp.json must be a JSON object".to_owned());
        };

        let mut cfg = Self::default();

        if let Some(v) = obj.get("redaction") {
            cfg.redaction = v
                .as_bool()
                .ok_or_else(|| "mcp.json: 'redaction' must be a boolean".to_owned())?;
        }

        if let Some(v) = obj.get("disabled_tools") {
            let arr = v.as_array().ok_or_else(|| {
                "mcp.json: 'disabled_tools' must be an array of strings".to_owned()
            })?;
            for item in arr {
                let name = item.as_str().ok_or_else(|| {
                    "mcp.json: 'disabled_tools' entries must be strings".to_owned()
                })?;
                if !name.is_empty() {
                    cfg.disabled_tools.insert(name.to_owned());
                }
            }
        }

        if let Some(v) = obj.get("max_response_bytes") {
            let raw = v.as_u64().ok_or_else(|| {
                "mcp.json: 'max_response_bytes' must be a positive integer".to_owned()
            })?;
            let clamped = usize::try_from(raw)
                .unwrap_or(MAX_RESPONSE_BYTES_LIMIT)
                .clamp(MIN_RESPONSE_BYTES, MAX_RESPONSE_BYTES_LIMIT);
            cfg.max_response_bytes = clamped;
        }

        Ok(cfg)
    }

    /// Loads [`McpConfig`] from `path`, rejecting symlinks, non-regular files, and files larger
    /// than [`MAX_CONFIG_BYTES`].
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to read symlinked config file: {}",
                path.display()
            ));
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "config path is not a regular file: {}",
                path.display()
            ));
        }
        if meta.len() > MAX_CONFIG_BYTES {
            return Err(format!(
                "config file {} exceeds {} byte limit",
                path.display(),
                MAX_CONFIG_BYTES
            ));
        }

        let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let mut text = String::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if text.len() as u64 > MAX_CONFIG_BYTES {
            return Err(format!(
                "config file {} exceeds {} byte limit",
                path.display(),
                MAX_CONFIG_BYTES
            ));
        }
        Self::from_json_str(&text)
    }

    /// Loads [`McpConfig`] from `path` if it exists, or returns [`McpConfig::default`] on
    /// `NotFound`.
    pub fn load_optional(path: &Path) -> Result<Self, String> {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            _ => Self::load_from_path(path),
        }
    }
}

/// Read-only MCP server state combining [`SysRoot`], [`CommandRunner`], [`McpConfig`],
/// [`Redactor`], and optional user state/cache/home paths.
pub struct McpServer<'a> {
    /// System root (`/`, or a test [`SysRoot`]).
    pub root: SysRoot,
    /// Read-only command runner.
    pub runner: &'a dyn CommandRunner,
    /// Server configuration (`mcp.json`).
    pub config: McpConfig,
    /// Privacy redactor applied to tool outputs.
    pub redactor: Redactor,
    /// Path to `status.json` (defaults to `<root>/var/cache/debian-update/status.json`).
    pub status_path: PathBuf,
    /// Optional XDG state directory (for reading `rustguard.log`).
    pub state_dir: Option<PathBuf>,
    /// Optional XDG cache directory (for read-only inspection of cached Debian release feeds).
    pub cache_dir: Option<PathBuf>,
    /// Optional user home directory (fallback for locating `~/.local/state/debian-update/rustguard.log`).
    pub home_dir: Option<PathBuf>,
    /// Effective UID of the running user (used for read-only `/proc` ownership filtering).
    pub euid: u32,
}

impl<'a> McpServer<'a> {
    /// Creates an [`McpServer`] with deterministic defaults suitable for both production and tests.
    pub fn new(
        root: SysRoot,
        runner: &'a dyn CommandRunner,
        config: McpConfig,
        mut redactor: Redactor,
    ) -> Self {
        redactor.enabled = redactor.enabled && config.redaction;
        let status_path = root.path(DEFAULT_STATUS_PATH);
        Self {
            root,
            runner,
            config,
            redactor,
            status_path,
            state_dir: None,
            cache_dir: None,
            home_dir: None,
            euid: 1000,
        }
    }

    /// Overrides the `status.json` path.
    pub fn with_status_path(mut self, path: PathBuf) -> Self {
        self.status_path = path;
        self
    }

    /// Sets the XDG state directory used to locate `rustguard.log`.
    pub fn with_state_dir(mut self, path: PathBuf) -> Self {
        self.state_dir = Some(path);
        self
    }

    /// Sets the XDG cache directory used to read cached Debian release feeds.
    pub fn with_cache_dir(mut self, path: PathBuf) -> Self {
        self.cache_dir = Some(path);
        self
    }

    /// Sets the user home directory fallback.
    pub fn with_home_dir(mut self, path: PathBuf) -> Self {
        self.home_dir = Some(path);
        self
    }

    /// Sets the effective UID used for `/proc` user-app queries.
    pub fn with_euid(mut self, euid: u32) -> Self {
        self.euid = euid;
        self
    }

    /// Returns `true` when `name` is not disabled in [`McpConfig::disabled_tools`].
    pub fn is_tool_enabled(&self, name: &str) -> bool {
        !self.config.disabled_tools.contains(name)
    }

    /// Candidate paths where `rustguard.log` may live, in priority order.
    pub fn rustguard_log_candidates(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(state) = &self.state_dir {
            out.push(state.join("rustguard.log"));
            out.push(state.join("debian-update/rustguard.log"));
        }
        if let Some(home) = &self.home_dir {
            out.push(home.join(".local/state/debian-update/rustguard.log"));
        }
        out.push(self.root.path("/var/log/debian-update/rustguard.log"));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TempDir;

    #[test]
    fn refuses_root() {
        assert_eq!(refuse_if_root(0), Err(ROOT_EXIT_CODE));
        assert_eq!(ROOT_EXIT_CODE, 2);
        assert_eq!(refuse_if_root(1000), Ok(()));
    }

    #[test]
    fn parses_effective_uid_from_proc_status() {
        let sample =
            "Name:\tdebian-update\nUid:\t1000\t1001\t1001\t1001\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_euid_from_proc_status(sample), Ok(1001));
        assert!(parse_euid_from_proc_status("Name:\tfoo\n").is_err());
        assert!(parse_euid_from_proc_status("Uid:\t1000\n").is_err());
    }

    #[test]
    fn current_euid_reads_proc_self_status() {
        let uid = current_euid().expect("proc self status");
        // Just verify it parses a valid u32 on Linux.
        let _ = uid;
    }

    #[test]
    fn config_parses_and_rejects_symlinks_and_oversized_files() {
        let cfg = McpConfig::from_json_str(
            r#"{"redaction": false, "disabled_tools": ["doctor", "sources"], "max_response_bytes": 4096}"#,
        )
        .expect("valid config");
        assert!(!cfg.redaction);
        assert!(cfg.disabled_tools.contains("doctor"));
        assert!(cfg.disabled_tools.contains("sources"));
        assert_eq!(cfg.max_response_bytes, 4096);

        let dir = TempDir::new("mcp-cfg").expect("tempdir");
        let real = dir.path().join("mcp.json");
        std::fs::write(&real, r#"{"disabled_tools": ["nvidia"]}"#).expect("write");
        let loaded = McpConfig::load_from_path(&real).expect("load");
        assert!(loaded.redaction);
        assert!(loaded.disabled_tools.contains("nvidia"));

        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(McpConfig::load_from_path(&link).is_err());

        let big = dir.path().join("big.json");
        std::fs::write(&big, vec![b' '; (MAX_CONFIG_BYTES + 16) as usize]).expect("write big");
        assert!(McpConfig::load_from_path(&big).is_err());
    }

    /// Verifies that no non-test source code in `crates/debian-update-core/src/mcp/*.rs`
    /// contains filesystem write calls, process spawning, or privilege escalation primitives.
    #[test]
    fn source_has_no_writer() {
        let mcp_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp");
        let forbidden = [
            concat!("fs::", "write"),
            concat!("Open", "Options"),
            concat!("create_", "dir"),
            concat!("remove_", "file"),
            concat!("remove_", "dir"),
            concat!("Command::", "new"),
            concat!("su", "do"),
            concat!("pk", "exec"),
        ];

        let mut checked = 0usize;
        for entry in fs::read_dir(&mcp_dir).expect("read src/mcp") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            checked += 1;
            let text = fs::read_to_string(&path).expect("read source");
            let non_test = match text.find("#[cfg(test)]") {
                Some(idx) => &text[..idx],
                None => &text,
            };
            for needle in &forbidden {
                assert!(
                    !non_test.contains(needle),
                    "{} contains forbidden token {:?} outside #[cfg(test)]",
                    path.display(),
                    needle
                );
            }
        }
        assert!(
            checked >= 4,
            "expected at least 4 .rs files in src/mcp, found {checked}"
        );
    }
}
