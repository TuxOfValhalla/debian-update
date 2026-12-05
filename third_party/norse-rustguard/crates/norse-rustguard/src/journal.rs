//! The crash journal: while a feature is inside native code (or inside a journaled run) its slot in
//! the journal says so. A process that dies there (segfault, abort, out-of-memory kill) leaves the
//! slot marked, so the next start switches the feature off for one run.
//!
//! One file per process, `<state>/journal/<pid>.journal`, made of fixed 128-byte slots, one per
//! feature, written in place with `write_at` (one system call, no allocation after the first mark of
//! a feature):
//!
//! ```text
//! + capture.direct<spaces up to byte 112> 01793534400000\n     (inside native code)
//! - capture.direct<spaces up to byte 112> 01793534400000\n     (left it)
//! ```
//!
//! Byte 0 is `+` or `-`, bytes 2..112 the feature id (longer ids are cut at 110 bytes), bytes
//! 113..127 the time in Unix milliseconds. The file is removed when the guard ends with no slot marked,
//! and at the next start in any case. Markers of the older format (`<feature>.<pid>.native`, one
//! file per marker) are still read.
//!
//! # Ending a process on purpose
//!
//! A process you end yourself (a `--kill` command, a supervisor) dies like a crash, so the features
//! it was inside native code with would start switched off next time. Call [`forgive`] (or
//! [`Guard::forgive_pid`](crate::Guard::forgive_pid)) with its process id **before** sending the
//! signal:
//!
//! ```no_run
//! # fn send_sigterm(_pid: u32) {}
//! # let pid = 4242;
//! // `myapp --kill`: end the running instance without leaving false crash markers.
//! let _ = norse_rustguard::journal::forgive("myapp", pid);
//! send_sigterm(pid);
//! ```
//!
//! Only that process's markers are cleared. A real crash in it between `forgive` and the signal is
//! not remembered; a feature it enters native code with *after* `forgive` is marked again.

use crate::cell::{lock, lock_within};
use crate::recorder::file;
use crate::sys::Sys;
use std::fs::File;
use std::io::ErrorKind;
use std::io::{self, Read};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const SLOT: usize = 128;
const ID_LEN: usize = 110;

#[derive(Default)]
struct Open {
    pid: u32,
    file: Option<File>,
    slots: Vec<&'static str>,
    active: Vec<bool>,
}

pub(crate) struct Journal {
    dir: PathBuf,
    uid: Option<u32>,
    open: Mutex<Open>,
}

/// A marker found at start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Crash {
    pub(crate) feature: String,
    pub(crate) at_ms: Option<i64>,
}

/// The id as stored in a slot (cut at a character boundary).
pub(crate) fn slot_id(id: &str) -> &str {
    if id.len() <= ID_LEN {
        return id;
    }
    let mut cut = ID_LEN;
    while !id.is_char_boundary(cut) {
        cut -= 1;
    }
    &id[..cut]
}

/// Fills `buf` with a slot (no allocation).
fn encode(buf: &mut [u8; SLOT], active: bool, id: &str, ms: i64) {
    buf.fill(b' ');
    buf[0] = if active { b'+' } else { b'-' };
    let id = slot_id(id).as_bytes();
    buf[2..2 + id.len()].copy_from_slice(id);
    let mut v = u64::try_from(ms).unwrap_or(0);
    for b in buf[113..127].iter_mut().rev() {
        *b = b'0' + (v % 10) as u8;
        v /= 10;
    }
    buf[127] = b'\n';
}

/// The features marked active in a journal file's content.
pub(crate) fn parse_active(data: &[u8]) -> Vec<Crash> {
    let mut out = Vec::new();
    for slot in data.as_chunks::<SLOT>().0 {
        if slot[0] != b'+' {
            continue;
        }
        let id = String::from_utf8_lossy(&slot[2..2 + ID_LEN])
            .trim_end()
            .to_string();
        let at_ms = std::str::from_utf8(&slot[113..127])
            .ok()
            .and_then(|t| t.parse().ok());
        if !id.is_empty() {
            out.push(Crash { feature: id, at_ms });
        }
    }
    out
}

impl Journal {
    pub(crate) fn new(dir: PathBuf, uid: Option<u32>) -> Self {
        Journal {
            dir,
            uid,
            open: Mutex::new(Open::default()),
        }
    }

    fn path(&self, pid: u32) -> PathBuf {
        self.dir.join(format!("{pid}.journal"))
    }

    /// Marks `id` as inside native code.
    pub(crate) fn mark(&self, id: &'static str, now_ms: i64) -> io::Result<()> {
        self.mark_in(lock(&self.open), id, now_ms)
    }

    /// Like [`mark`](Self::mark), from the panic hook: gives up (`WouldBlock`) when the journal lock is
    /// not free within `wait`, for example because the panic happened while this thread held it.
    pub(crate) fn mark_within(
        &self,
        id: &'static str,
        now_ms: i64,
        wait: std::time::Duration,
    ) -> io::Result<()> {
        match lock_within(&self.open, wait) {
            Some(o) => self.mark_in(o, id, now_ms),
            None => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn mark_in(
        &self,
        mut o: std::sync::MutexGuard<'_, Open>,
        id: &'static str,
        now_ms: i64,
    ) -> io::Result<()> {
        let pid = std::process::id();
        if o.pid != pid {
            // First mark, or a forked child: the child gets its own file.
            *o = Open {
                pid,
                ..Open::default()
            };
        }
        if o.file.is_none() {
            file::ensure_dir(&self.dir, self.uid)?;
            let path = self.path(pid);
            let _ = std::fs::remove_file(&path);
            o.file = Some(file::create_new(&path)?);
        }
        let idx = match o.slots.iter().position(|s| *s == id) {
            Some(i) => i,
            None => {
                o.slots.push(id);
                o.active.push(false);
                o.slots.len() - 1
            }
        };
        let mut buf = [0u8; SLOT];
        encode(&mut buf, true, id, now_ms);
        if let Some(f) = &o.file {
            f.write_all_at(&buf, (idx * SLOT) as u64)?;
        }
        o.active[idx] = true;
        Ok(())
    }

    /// Clears the mark of `id`.
    pub(crate) fn unmark(&self, id: &str) {
        let mut o = lock(&self.open);
        if o.pid != std::process::id() {
            return;
        }
        if let Some(idx) = o.slots.iter().position(|s| *s == id) {
            if let Some(f) = &o.file {
                let _ = f.write_all_at(b"-", (idx * SLOT) as u64);
            }
            o.active[idx] = false;
        }
    }

    /// Finds markers left by processes that are gone, removes them, and returns them.
    pub(crate) fn take_crashed(&self, sys: &Sys) -> Vec<Crash> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let own = std::process::id();
        let mut out: Vec<Crash> = Vec::new();
        for e in entries.flatten() {
            let name = e.file_name();
            let Some(name) = name.to_str() else { continue };
            let (pid, old) = if let Some(stem) = name.strip_suffix(".journal") {
                (stem.parse::<u32>().ok(), false)
            } else if let Some(stem) = name.strip_suffix(".native") {
                (
                    stem.rsplit('.').next().and_then(|p| p.parse::<u32>().ok()),
                    true,
                )
            } else {
                continue;
            };
            let Some(pid) = pid else { continue };
            if pid != own && sys.pid_alive(pid) {
                continue; // another running instance is inside native code right now
            }
            let path = e.path();
            let found = if old {
                read_old(&path, self.uid)
            } else {
                read_file(&path, self.uid).map(|d| parse_active(&d))
            };
            let Some(found) = found else { continue };
            let _ = std::fs::remove_file(&path);
            for c in found {
                if !out.iter().any(|x| x.feature == c.feature) {
                    out.push(c);
                }
            }
        }
        out
    }
}

impl Journal {
    /// See [`forgive`].
    pub(crate) fn forgive(&self, pid: u32) -> io::Result<usize> {
        forgive_in(&self.dir, self.uid, pid)
    }
}

/// Clears the crash-journal markers of the process `pid` of `app`, so ending that process on purpose
/// does not switch features off at the next start. Call it before you send the signal. Returns how
/// many markers were cleared (0 when the process had none). The journal is looked for where a guard
/// with the default log settings keeps it: `$XDG_STATE_HOME/<app>/journal` (normally
/// `~/.local/state/<app>/journal`). A guard with another folder uses
/// [`Guard::forgive_pid`](crate::Guard::forgive_pid).
///
/// Only markers of that one process are touched. The marks are cleared in place, so a feature the
/// process enters native code with afterwards is marked (and remembered) again.
///
/// ```no_run
/// # fn send_sigterm(_pid: u32) {}
/// let pid = 4242; // the other instance, for example from its lock file
/// let cleared = norse_rustguard::journal::forgive("myapp", pid)?;
/// println!("{cleared} crash markers cleared");
/// send_sigterm(pid);
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn forgive(app: &str, pid: u32) -> io::Result<usize> {
    let sys = Sys::real();
    forgive_in(&sys.default_state_dir(app).join("journal"), sys.euid(), pid)
}

/// Clears the marks of `pid` in `dir`: `+` becomes `-` in its journal file (in place, so the running
/// process keeps writing to the same file), and its older-format marker files are removed.
pub(crate) fn forgive_in(dir: &Path, uid: Option<u32>, pid: u32) -> io::Result<usize> {
    let mut cleared = 0;
    let path = dir.join(format!("{pid}.journal"));
    match file::open_rw(&path, uid) {
        Ok(f) => {
            let mut data = Vec::new();
            (&f).read_to_end(&mut data)?;
            for (i, slot) in data.as_chunks::<SLOT>().0.iter().enumerate() {
                if slot[0] == b'+' {
                    f.write_all_at(b"-", (i * SLOT) as u64)?;
                    cleared += 1;
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(cleared),
        Err(e) => return Err(e),
    };
    let own = pid.to_string();
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(stem) = name.to_str().and_then(|n| n.strip_suffix(".native")) else {
            continue;
        };
        if stem.rsplit('.').next() == Some(own.as_str())
            && read_old(&e.path(), uid).is_some_and(|c| !c.is_empty())
            && std::fs::remove_file(e.path()).is_ok()
        {
            cleared += 1;
        }
    }
    Ok(cleared)
}

impl Drop for Journal {
    fn drop(&mut self) {
        let o = lock(&self.open);
        if o.file.is_some() && o.pid == std::process::id() && !o.active.iter().any(|a| *a) {
            let _ = std::fs::remove_file(self.path(o.pid));
        }
    }
}

fn read_file(path: &Path, uid: Option<u32>) -> Option<Vec<u8>> {
    let mut f = file::open_read(path, uid).ok()?;
    let mut data = Vec::new();
    f.read_to_end(&mut data).ok()?;
    Some(data)
}

/// A marker of the older format: `<feature>\n<pid>\n<unix ms>\n`.
fn read_old(path: &Path, uid: Option<u32>) -> Option<Vec<Crash>> {
    let data = read_file(path, uid)?;
    let text = String::from_utf8_lossy(&data);
    let mut lines = text.lines();
    let feature = lines.next().unwrap_or_default().trim().to_string();
    let at_ms = lines.nth(1).and_then(|t| t.trim().parse().ok());
    Some(if feature.is_empty() {
        Vec::new()
    } else {
        vec![Crash { feature, at_ms }]
    })
}

/// Writes a journal file of a (made-up) process with one marked feature. Used by the test kit.
#[cfg(any(test, feature = "testkit"))]
pub(crate) fn write_marker(dir: &Path, pid: u32, feature: &str, ms: i64) {
    let _ = std::fs::create_dir_all(dir);
    let mut buf = [0u8; SLOT];
    encode(&mut buf, true, feature, ms);
    let _ = std::fs::write(dir.join(format!("{pid}.journal")), buf);
}

/// Every feature marked in the journal folder (any process). Used by the test kit.
#[cfg(any(test, feature = "testkit"))]
pub(crate) fn marked(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".journal") {
            if let Ok(d) = std::fs::read(&p) {
                out.extend(parse_active(&d).into_iter().map(|c| c.feature));
            }
        } else if name.ends_with(".native")
            && let Some(c) = read_old(&p, None)
        {
            out.extend(c.into_iter().map(|c| c.feature));
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_panic_hook_never_hangs_on_the_journal_lock() {
        let dir = std::env::temp_dir().join(format!(
            "norse-rustguard-journal-lock-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let j = Journal::new(dir.clone(), None);
        let wait = std::time::Duration::from_millis(20);
        {
            let _held = lock(&j.open); // as if the panic happened inside `mark` on this thread
            let t = std::time::Instant::now();
            let r = j.mark_within("capture.direct", 1, wait);
            assert_eq!(r.map_err(|e| e.kind()), Err(io::ErrorKind::WouldBlock));
            assert!(
                t.elapsed() >= wait && t.elapsed() < wait * 25,
                "{:?}",
                t.elapsed()
            );
        }
        j.mark_within("capture.direct", 1, wait).unwrap();
        let file = dir.join(format!("{}.journal", std::process::id()));
        assert_eq!(
            parse_active(&std::fs::read(&file).unwrap())[0].feature,
            "capture.direct"
        );
        j.unmark("capture.direct");
        drop(j);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn slots_round_trip_and_long_ids_are_cut() {
        let mut buf = [0u8; SLOT];
        encode(&mut buf, true, "capture.direct", 1_793_534_400_123);
        assert_eq!(buf[0], b'+');
        assert_eq!(buf[127], b'\n');
        let c = parse_active(&buf);
        assert_eq!(c[0].feature, "capture.direct");
        assert_eq!(c[0].at_ms, Some(1_793_534_400_123));
        encode(&mut buf, false, "capture.direct", 1);
        assert!(parse_active(&buf).is_empty());
        let long = "\u{e4}".repeat(80); // 160 bytes
        encode(&mut buf, true, &long, 1);
        let c = parse_active(&buf);
        assert_eq!(c[0].feature, slot_id(&long));
        assert_eq!(c[0].feature.len(), 110);
    }
}
