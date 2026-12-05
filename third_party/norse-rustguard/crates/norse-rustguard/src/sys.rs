//! The seam between RustGuard and the machine: clock, environment, `/proc`, state folder.
//!
//! Real runs use [`Sys::real`]. The test kit builds a [`Sys`] that points at a temporary folder and a
//! manual clock, so tests never touch the real system and need no threads.

use crate::recorder::{Record, Redactor};
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Wall and monotonic time.
pub(crate) trait Clock: Send + Sync {
    /// Milliseconds since the Unix epoch (for timestamps).
    fn unix_ms(&self) -> i64;
    /// Milliseconds on a clock that never goes back; always at least 1.
    fn mono_ms(&self) -> u64;
}

pub(crate) struct SystemClock {
    start: Instant,
}

impl SystemClock {
    pub(crate) fn new() -> Self {
        SystemClock {
            start: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn unix_ms(&self) -> i64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
            Err(_) => 0,
        }
    }

    fn mono_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(1)
    }
}

/// Where environment variables come from.
#[derive(Clone)]
#[cfg_attr(not(any(test, feature = "testkit")), allow(dead_code))]
pub(crate) enum Env {
    Real,
    Fake(Arc<Mutex<HashMap<String, String>>>),
}

impl Env {
    pub(crate) fn get(&self, key: &str) -> Option<String> {
        match self {
            Env::Real => std::env::var(key).ok(),
            Env::Fake(map) => map.lock().ok()?.get(key).cloned(),
        }
    }
}

/// Everything RustGuard reads from or writes to outside its own memory goes through here.
#[derive(Clone)]
pub(crate) struct Sys {
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) env: Env,
    /// `/proc` (or a fake one).
    pub(crate) proc_root: PathBuf,
    /// The cgroup v2 mount, `/sys/fs/cgroup` (or a fake one).
    pub(crate) cgroup_root: PathBuf,
    /// Background threads allowed (false in test-kit mode: everything is written synchronously).
    pub(crate) threads: bool,
    /// Test kit: written records are also kept here.
    pub(crate) capture: Option<Arc<Mutex<Vec<Record>>>>,
    /// Test kit: the state folder base that replaces `$XDG_STATE_HOME`.
    pub(crate) state_base: Option<PathBuf>,
    /// Test kit: the `os-release` file to read instead of `/etc/os-release` (then
    /// `/usr/lib/os-release`).
    pub(crate) os_release: Option<PathBuf>,
}

impl Sys {
    pub(crate) fn real() -> Self {
        Sys {
            clock: Arc::new(SystemClock::new()),
            env: Env::Real,
            proc_root: PathBuf::from("/proc"),
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            threads: true,
            capture: None,
            state_base: None,
            os_release: None,
        }
    }

    /// The default state folder of `app`: `$XDG_STATE_HOME/<app>`, else `~/.local/state/<app>`, else a
    /// private folder under the temporary directory. Nothing is created here.
    pub(crate) fn default_state_dir(&self, app: &str) -> PathBuf {
        let app = sanitize(app);
        if let Some(base) = &self.state_base {
            return base.join(app);
        }
        if let Some(x) = self
            .env
            .get("XDG_STATE_HOME")
            .filter(|x| Path::new(x).is_absolute())
        {
            return Path::new(&x).join(app);
        }
        if let Some(h) = self.env.get("HOME").filter(|h| Path::new(h).is_absolute()) {
            return Path::new(&h).join(".local/state").join(app);
        }
        let uid = self
            .euid()
            .map_or_else(|| "user".to_string(), |u| u.to_string());
        std::env::temp_dir()
            .join(format!("rustguard-{uid}"))
            .join(app)
    }

    /// The effective user id of this process, from the owner of `/proc/self`.
    pub(crate) fn euid(&self) -> Option<u32> {
        std::fs::metadata(self.proc_root.join("self"))
            .ok()
            .map(|m| m.uid())
    }

    /// False only when `/proc/<pid>` is known not to exist. Without a readable `/proc` a process counts
    /// as gone, so a crash marker is never ignored for that reason.
    pub(crate) fn pid_alive(&self, pid: u32) -> bool {
        self.proc_root.join(pid.to_string()).exists()
    }

    pub(crate) fn hostname(&self) -> Option<String> {
        let from_proc = std::fs::read_to_string(self.proc_root.join("sys/kernel/hostname")).ok();
        from_proc
            .or_else(|| self.env.get("HOSTNAME"))
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
    }

    /// The operating system in a few words, from `os-release` (`PRETTY_NAME`, else `NAME VERSION_ID`).
    /// Only these keys are read; nothing that identifies the machine.
    pub(crate) fn os_name(&self) -> Option<String> {
        let text = match &self.os_release {
            Some(p) => std::fs::read_to_string(p).ok()?,
            None => std::fs::read_to_string("/etc/os-release")
                .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
                .ok()?,
        };
        let get = |key: &str| {
            text.lines().find_map(|l| {
                let v = l.trim().strip_prefix(key)?.strip_prefix('=')?;
                let v = v.trim().trim_matches('"').trim_matches('\'').trim();
                (!v.is_empty()).then(|| v.to_string())
            })
        };
        get("PRETTY_NAME").or_else(|| match (get("NAME"), get("VERSION_ID")) {
            (Some(n), Some(v)) => Some(format!("{n} {v}")),
            (n, _) => n,
        })
    }

    /// The kernel release (`/proc/sys/kernel/osrelease`, as `uname -r`).
    pub(crate) fn kernel(&self) -> Option<String> {
        std::fs::read_to_string(self.proc_root.join("sys/kernel/osrelease"))
            .ok()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
    }

    /// The redaction context of this machine: home folder, user name, host name.
    pub(crate) fn redactor(&self) -> Redactor {
        let home = self.env.get("HOME").filter(|h| h.len() > 1);
        let user = self.env.get("USER").or_else(|| self.env.get("LOGNAME"));
        Redactor::new(home, user, self.hostname())
    }
}

/// Makes a name safe as a single path component: letters, digits, `.`, `_` and `-` are kept.
pub(crate) fn sanitize(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    match s.as_str() {
        "" | "." | ".." => "app".to_string(),
        _ => s,
    }
}
