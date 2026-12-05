//! inotify watch on the status file's parent directory, with a polling fallback.

use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify, WatchDescriptor};
use std::collections::HashSet;
use std::ffi::OsString;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::path::PathBuf;
use std::time::Duration;

/// Polling interval when inotify is not available.
pub const POLL_FALLBACK: Duration = Duration::from_secs(2);
/// How often missing directories are looked for again while inotify is active.
pub const REARM_EVERY: Duration = Duration::from_secs(30);

/// inotify watcher owned by the tray event loop.
pub struct StatusWatcher {
    inotify: Inotify,
    missing: Vec<PathBuf>,
    names: HashSet<OsString>,
    watched: HashSet<WatchDescriptor>,
}

fn flags() -> AddWatchFlags {
    AddWatchFlags::IN_CLOSE_WRITE
        | AddWatchFlags::IN_MOVED_TO
        | AddWatchFlags::IN_MOVED_FROM
        | AddWatchFlags::IN_CREATE
        | AddWatchFlags::IN_DELETE
        | AddWatchFlags::IN_DELETE_SELF
        | AddWatchFlags::IN_MOVE_SELF
}

impl AsRawFd for StatusWatcher {
    fn as_raw_fd(&self) -> RawFd {
        self.inotify.as_fd().as_raw_fd()
    }
}

impl StatusWatcher {
    /// Watches the parent directory of every file in `files`. `None` when inotify is unavailable or
    /// no directory could be watched yet.
    #[must_use]
    pub fn new(files: &[PathBuf]) -> Option<Self> {
        let inotify = Inotify::init(InitFlags::IN_NONBLOCK | InitFlags::IN_CLOEXEC).ok()?;
        let mut names = HashSet::new();
        let mut dirs: Vec<PathBuf> = Vec::new();
        for f in files {
            if let (Some(dir), Some(name)) = (f.parent(), f.file_name()) {
                names.insert(name.to_os_string());
                if !dirs.iter().any(|d| d == dir) {
                    dirs.push(dir.to_path_buf());
                }
            }
        }
        let mut w = Self {
            inotify,
            missing: dirs,
            names,
            watched: HashSet::new(),
        };
        w.rearm();
        if w.watched.is_empty() {
            return None;
        }
        Some(w)
    }

    /// Tries to watch directories that were missing.
    pub fn rearm(&mut self) -> bool {
        let mut gained = false;
        let pending = std::mem::take(&mut self.missing);
        for d in pending {
            match self.inotify.add_watch(&d, flags()) {
                Ok(wd) => {
                    self.watched.insert(wd);
                    gained = true;
                }
                Err(_) => self.missing.push(d),
            }
        }
        gained
    }

    /// True when every directory is watched.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }

    /// Drains all queued events without blocking; returns true when a watched file changed.
    pub fn drain(&mut self) -> bool {
        let mut relevant = false;
        loop {
            let events = match self.inotify.read_events() {
                Ok(e) if !e.is_empty() => e,
                _ => return relevant,
            };
            for ev in events {
                if ev.mask.contains(AddWatchFlags::IN_Q_OVERFLOW)
                    || ev.mask.contains(AddWatchFlags::IN_IGNORED)
                {
                    relevant = true;
                    if ev.mask.contains(AddWatchFlags::IN_IGNORED) {
                        self.watched.remove(&ev.wd);
                    }
                    continue;
                }
                if ev.mask.contains(AddWatchFlags::IN_DELETE_SELF)
                    || ev.mask.contains(AddWatchFlags::IN_MOVE_SELF)
                {
                    relevant = true;
                    continue;
                }
                if ev.name.as_ref().is_some_and(|n| self.names.contains(n)) {
                    relevant = true;
                }
            }
        }
    }

    /// True when a watched directory disappeared.
    #[must_use]
    pub fn lost_directory(&self, expected: usize) -> bool {
        self.watched.len() + self.missing.len() < expected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::testkit::TempDir;

    fn file(dir: &std::path::Path) -> PathBuf {
        dir.join("status.json")
    }

    #[test]
    fn status_file_writes_and_renames_are_noticed_while_other_files_are_ignored() {
        let d = TempDir::new("du-tray-watch").expect("tempdir");
        let mut w = StatusWatcher::new(&[file(d.path())]).expect("inotify");
        assert!(w.is_complete());
        assert!(!w.drain());
        std::fs::write(d.path().join("other.log"), "x").expect("write");
        assert!(!w.drain());
        std::fs::write(file(d.path()), "{}").expect("write");
        assert!(w.drain());
        assert!(!w.drain());

        let tmp = d.path().join(".status.tmp");
        std::fs::write(&tmp, "{}").expect("write");
        assert!(!w.drain());
        std::fs::rename(&tmp, file(d.path())).expect("rename");
        assert!(w.drain());
    }

    #[test]
    fn missing_directory_rearms_and_empty_gives_none() {
        let d = TempDir::new("du-tray-watch-rearm").expect("tempdir");
        assert!(StatusWatcher::new(&[file(&d.path().join("nope"))]).is_none());
        assert!(StatusWatcher::new(&[]).is_none());

        let later = d.path().join("cache");
        let existing = TempDir::new("du-tray-watch-existing").expect("tempdir");
        let mut w = StatusWatcher::new(&[file(existing.path()), file(&later)]).expect("watch");
        assert!(!w.is_complete());
        assert!(!w.rearm());
        std::fs::create_dir(&later).expect("mkdir");
        assert!(w.rearm());
        assert!(w.is_complete());
        assert!(w.as_raw_fd() >= 0);
    }
}
