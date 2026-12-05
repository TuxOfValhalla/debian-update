//! Writing and reading `status.json` safely.
//!
//! 1.0 wrote the file in place with mode 0666, and its package made the folder 1777
//! (`docs/PROJECT_PLAN_2.0.md` §2, finding 2; fixture `sid-container-legacy-20261121`), so anyone could
//! change what the tray shows. 2.0 writes it like this:
//!
//! * a temporary file with an unpredictable name in the same folder, created exclusively
//!   (`O_CREAT|O_EXCL` never follows a planted link), mode 0644 whatever the umask, fsync, then
//!   `rename` over the old file and fsync of the folder. Readers see the old file or the new one,
//!   never half of one;
//! * the folder is 0755 ([`secure_dir`] creates it so, and takes group and world write away from a
//!   folder 1.0 left behind).
//!
//! [`lock`] serialises runs (timer against a run the CLI asked for) with an `flock` on `<dir>/.lock`.
//! [`read`] loads a file of either schema version for the tray and the CLI.

use crate::status::StatusView;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// The mode of `status.json`: readable by the tray, writable only by its owner (root).
pub const STATUS_MODE: u32 = 0o644;

/// The mode of the status folder.
pub const DIR_MODE: u32 = 0o755;

/// The largest status file [`read`] accepts. A real one is a few KiB.
pub const MAX_READ: u64 = 1 << 20;

/// Writes `contents` to `path` atomically with mode 0644. The folder must exist.
pub fn write_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    let (tmp_path, mut file) = create_temp(dir, base)?;
    let result = (|| {
        file.set_permissions(std::fs::Permissions::from_mode(STATUS_MODE))?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        // Make the rename itself durable.
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

fn create_temp(dir: &Path, base: &str) -> io::Result<(PathBuf, File)> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for _ in 0..100 {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = dir.join(format!(".{base}.{}.{nanos:x}.{n}", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
        {
            Ok(f) => return Ok((p, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free temporary name",
    ))
}

/// Makes sure the status folder `dir` exists with mode 0755: creates it (and missing parents)
/// so, or takes group and world write (and the sticky bit 1.0's 1777 had) away from an existing
/// one. A symbolic link is refused: the status folder is a real folder.
pub fn secure_dir(dir: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is a symbolic link", dir.display()),
        )),
        Ok(m) if !m.is_dir() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a folder", dir.display()),
        )),
        Ok(m) => {
            if m.permissions().mode() & 0o7777 != DIR_MODE {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(DIR_MODE))?;
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(DIR_MODE)
                .create(dir)?;
            // The umask may have taken bits away; set the mode exactly.
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(DIR_MODE))
        }
        Err(e) => Err(e),
    }
}

/// Takes the run lock `<dir>/.lock`, waiting at most `wait`. `Ok(None)`: another run holds it.
/// The lock is released when the returned file is dropped (or the process ends).
///
/// A `.lock` that is a symbolic link is refused. That check and the open are two steps, so it is
/// only safe in a folder nobody else can write: call [`secure_dir`] first.
pub fn lock(dir: &Path, wait: Duration) -> io::Result<Option<File>> {
    let path = dir.join(".lock");
    if std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is a symbolic link", path.display()),
        ));
    }
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o644)
        .open(&path)?;
    let started = Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(Some(f)),
            Err(std::fs::TryLockError::WouldBlock) => {
                if started.elapsed() >= wait {
                    return Ok(None);
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}

/// Reads a status file of schema 1 (1.0) or 2. Larger than [`MAX_READ`], or not a JSON object, is
/// `InvalidData`.
pub fn read(path: &Path) -> io::Result<StatusView> {
    let mut text = String::new();
    File::open(path)?
        .take(MAX_READ + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_READ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "status file too large",
        ));
    }
    StatusView::parse(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TempDir;
    use crate::testkit::fixtures::{self, LEGACY_STATUS};

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).expect("meta").permissions().mode() & 0o7777
    }

    #[test]
    fn writes_0644_atomically_and_leaves_no_temp_files() {
        let d = TempDir::new("statusfile").expect("dir");
        let p = d.path().join("status.json");
        write_atomic(&p, b"{\"a\":1}\n").expect("write");
        write_atomic(&p, b"{\"a\":2}\n").expect("write again");
        assert_eq!(std::fs::read_to_string(&p).expect("read"), "{\"a\":2}\n");
        assert_eq!(mode(&p), 0o644);
        let names: Vec<_> = std::fs::read_dir(d.path())
            .expect("ls")
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect();
        assert_eq!(names, ["status.json"]);
    }

    #[test]
    fn replaces_a_1_0_file_with_mode_0666() {
        let d = TempDir::new("statusfile").expect("dir");
        let p = d.path().join("status.json");
        std::fs::write(&p, "{}").expect("w");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        write_atomic(&p, b"{}\n").expect("write");
        assert_eq!(mode(&p), 0o644);
    }

    #[test]
    fn replaces_a_planted_symlink_instead_of_following_it() {
        let d = TempDir::new("statusfile").expect("dir");
        let victim = d.path().join("victim");
        std::fs::write(&victim, "precious").expect("w");
        let p = d.path().join("status.json");
        std::os::unix::fs::symlink(&victim, &p).expect("link");
        write_atomic(&p, b"{}\n").expect("write");
        assert_eq!(std::fs::read_to_string(&victim).expect("r"), "precious");
        assert!(
            !std::fs::symlink_metadata(&p)
                .expect("m")
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn secure_dir_creates_0755_and_tightens_1777() {
        let d = TempDir::new("statusdir").expect("dir");
        let new = d.path().join("var/cache/debian-update");
        secure_dir(&new).expect("create");
        assert_eq!(mode(&new), 0o755);

        let old = d.path().join("legacy");
        std::fs::create_dir(&old).expect("mkdir");
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o1777)).expect("chmod");
        secure_dir(&old).expect("tighten");
        assert_eq!(mode(&old), 0o755);

        let link = d.path().join("link");
        std::os::unix::fs::symlink(&new, &link).expect("link");
        assert!(secure_dir(&link).is_err());
    }

    #[test]
    fn the_lock_is_exclusive_and_never_follows_a_link() {
        let d = TempDir::new("statuslock").expect("dir");
        let first = lock(d.path(), Duration::ZERO).expect("lock").expect("free");
        assert!(
            lock(d.path(), Duration::from_millis(50))
                .expect("lock")
                .is_none()
        );
        drop(first);
        assert!(lock(d.path(), Duration::ZERO).expect("lock").is_some());

        let other = TempDir::new("statuslock").expect("dir");
        let victim = other.path().join("victim");
        std::os::unix::fs::symlink(&victim, other.path().join(".lock")).expect("link");
        assert!(lock(other.path(), Duration::ZERO).is_err());
        assert!(!victim.exists());
    }

    #[test]
    fn missing_folder_is_an_error() {
        let d = TempDir::new("statusfile").expect("dir");
        assert!(write_atomic(&d.path().join("no/such/status.json"), b"{}").is_err());
    }

    #[test]
    fn reads_the_captured_1_0_file_and_refuses_garbage() {
        let legacy = fixtures::dir()
            .join(LEGACY_STATUS)
            .join("legacy_status_json.out");
        let view = read(&legacy).expect("1.0 file");
        assert_eq!(view.schema_version, 1);
        assert_eq!(view.apt_updates.len(), 7);

        let d = TempDir::new("statusread").expect("dir");
        let big = d.path().join("big.json");
        std::fs::write(&big, vec![b' '; (MAX_READ + 10) as usize]).expect("w");
        assert_eq!(
            read(&big).expect_err("too big").kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            read(&d.path().join("none")).expect_err("missing").kind(),
            io::ErrorKind::NotFound
        );
    }
}
