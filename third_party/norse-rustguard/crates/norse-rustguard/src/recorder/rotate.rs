//! Rotation: drop records older than the retention and keep the newest records under the size cap.
//!
//! Runs only under a non-blocking lock on `<log>.lock` (several processes may share one log), writes a
//! temporary file next to the log, copies whatever was appended meanwhile, and renames it over the log.
//! The size check happens after a write, the age check at most once per run when the writer is idle
//! (or on `Guard::tick_now`). It never runs in `start()`, except for `Profile::Helper` (no writer
//! thread): there the age check runs at start when the helper has an age limit and the oldest record
//! is past it. A helper without limits of its own has no age limit and a 16 MiB size cap.

use super::file;
use super::read::parse_line;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// What a rotation pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Rotation {
    pub(crate) aged_out: usize,
    pub(crate) trimmed: usize,
    pub(crate) rewritten: bool,
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// One rotation pass. `retention`: drop older records (when given). Over `max_bytes`: keep the newest
/// records up to `target_bytes`.
pub(crate) fn rotate(
    path: &Path,
    uid: Option<u32>,
    now_ms: i64,
    retention: Option<Duration>,
    max_bytes: u64,
    target_bytes: u64,
) -> io::Result<Rotation> {
    let mut out = Rotation::default();
    if fs::symlink_metadata(path).is_err() {
        return Ok(out);
    }
    let mut src = file::open_read(path, uid)?;
    let lock = file::open_append(&sibling(path, ".lock"), uid)?;
    if lock.try_lock().is_err() {
        return Ok(out); // another process is rotating
    }

    let mut buf = Vec::new();
    src.read_to_end(&mut buf)?;
    let read_upto = buf.len() as u64;
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<(i64, &str)> = Vec::new();
    let mut bad = 0usize;
    for l in text.lines() {
        if l.trim().is_empty() {
            continue;
        }
        match parse_line(l) {
            Some(r) => lines.push((r.ts_ms, l)),
            None => bad += 1,
        }
    }
    if let Some(keep) = retention {
        let keep_ms = i64::try_from(keep.as_millis()).unwrap_or(i64::MAX);
        let cutoff = now_ms.saturating_sub(keep_ms);
        let before = lines.len();
        lines.retain(|(ts, _)| *ts >= cutoff);
        out.aged_out = before - lines.len();
    }
    let mut keep_from = 0usize;
    if read_upto > max_bytes {
        let mut acc = 0u64;
        keep_from = lines.len();
        for (i, (_, l)) in lines.iter().enumerate().rev() {
            acc += l.len() as u64 + 1;
            if acc > target_bytes {
                break;
            }
            keep_from = i;
        }
        out.trimmed = keep_from;
    }
    if out.aged_out == 0 && out.trimmed == 0 && bad == 0 {
        return Ok(out);
    }

    let mut content = String::with_capacity(text.len());
    for (_, l) in &lines[keep_from..] {
        content.push_str(l);
        content.push('\n');
    }
    let tmp_path = sibling(path, &format!(".rotate-{}", std::process::id()));
    if let Ok(m) = fs::symlink_metadata(&tmp_path)
        && uid.is_none_or(|u| m.uid() == u)
    {
        let _ = fs::remove_file(&tmp_path); // left over from a crashed run of this pid
    }
    let mut tmp = file::create_new(&tmp_path)?;
    let result = (|| -> io::Result<()> {
        tmp.write_all(content.as_bytes())?;
        src.seek(SeekFrom::Start(read_upto))?;
        let mut tail = Vec::new();
        src.read_to_end(&mut tail)?;
        tmp.write_all(&tail)?;
        tmp.sync_all()?;
        let now = fs::symlink_metadata(path)?;
        let ours = src.metadata()?;
        if now.dev() != ours.dev() || now.ino() != ours.ino() {
            return Err(io::Error::other("log changed during rotation"));
        }
        fs::rename(&tmp_path, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result?;
    out.rewritten = true;
    Ok(out)
}
