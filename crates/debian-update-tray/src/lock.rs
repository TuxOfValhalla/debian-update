//! Single-instance lock with graceful `--restart` hand-over.
//!
//! Uses `flock` in the user's private runtime directory (never `/tmp`), verifying the lock holder's
//! `/proc/<pid>/exe` before signalling `SIGTERM`.

use nix::fcntl::{Flock, FlockArg};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// File name of the lock.
pub const LOCK_NAME: &str = "debian-update-tray.lock";
/// File name of the tray binary.
pub const TRAY_NAME: &str = "debian-update-tray";
/// Handover attempts and pause (30 x 100 ms).
pub const HANDOVER_ATTEMPTS: u32 = 30;
/// Pause between handover lock attempts.
pub const HANDOVER_PAUSE: Duration = Duration::from_millis(100);

/// `$XDG_RUNTIME_DIR` when it is a real directory owned by `uid` and closed to others, else `fallback`.
#[must_use]
pub fn choose_lock_dir(runtime_dir: Option<&Path>, uid: u32, fallback: &Path) -> PathBuf {
    if let Some(d) = runtime_dir
        && let Ok(m) = std::fs::symlink_metadata(d)
        && m.file_type().is_dir()
        && m.uid() == uid
        && m.mode() & 0o077 == 0
    {
        return d.to_path_buf();
    }
    let _ = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(fallback);
    let _ = std::fs::set_permissions(fallback, std::fs::Permissions::from_mode(0o700));
    fallback.to_path_buf()
}

const DELETED: &str = " (deleted)";

fn exe_path(link: PathBuf) -> PathBuf {
    match link.to_str().and_then(|s| s.strip_suffix(DELETED)) {
        Some(s) => PathBuf::from(s),
        None => link,
    }
}

/// True when `holder_exe` matches `own_exe` (ignoring ` (deleted)`) and ends with [`TRAY_NAME`].
#[must_use]
pub fn exe_is_tray(holder_exe: &Path, own_exe: &Path) -> bool {
    let (holder, own) = (
        exe_path(holder_exe.to_path_buf()),
        exe_path(own_exe.to_path_buf()),
    );
    holder.is_absolute()
        && holder == own
        && holder.file_name().and_then(|n| n.to_str()) == Some(TRAY_NAME)
}

/// True when `pid` is another instance of this user's tray binary.
#[must_use]
pub fn is_our_tray(pid: i32, own_pid: i32, uid: u32) -> bool {
    let Ok(own) = std::fs::read_link("/proc/self/exe") else {
        return false;
    };
    holder_is_tray(pid, own_pid, uid, &own)
}

fn holder_is_tray(pid: i32, own_pid: i32, uid: u32, own_exe: &Path) -> bool {
    if pid <= 1 || pid == own_pid {
        return false;
    }
    let Ok(m) = std::fs::symlink_metadata(format!("/proc/{pid}")) else {
        return false;
    };
    if m.uid() != uid {
        return false;
    }
    std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| exe_is_tray(&exe, own_exe))
}

fn open_lock(path: &Path) -> std::io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(path)
}

fn holder_pid(f: &mut File) -> i32 {
    let mut s = String::new();
    if f.seek(SeekFrom::Start(0)).is_err() {
        return 0;
    }
    let _ = Read::take(&mut *f, 32).read_to_string(&mut s);
    s.trim().parse().unwrap_or(0)
}

/// The held lock; dropping it releases the flock.
pub struct InstanceLock {
    _flock: Flock<File>,
}

/// Takes the lock at `path`, signalling a running tray of the same binary to quit if needed.
pub fn acquire(
    path: &Path,
    own_pid: i32,
    uid: u32,
    attempts: u32,
    pause: Duration,
) -> std::io::Result<Option<InstanceLock>> {
    let mut file = open_lock(path)?;
    for attempt in 0..attempts.max(1) {
        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(mut locked) => {
                locked.set_len(0)?;
                locked.seek(SeekFrom::Start(0))?;
                locked.write_all(own_pid.to_string().as_bytes())?;
                locked.flush()?;
                return Ok(Some(InstanceLock { _flock: locked }));
            }
            Err((f, _)) => {
                file = f;
                if attempt == 0 {
                    let old = holder_pid(&mut file);
                    if is_our_tray(old, own_pid, uid) {
                        let _ = kill(Pid::from_raw(old), Signal::SIGTERM);
                    }
                }
                std::thread::sleep(pause);
            }
        }
    }
    Ok(None)
}

/// `--restart`: asks the running tray (verified lock holder) to quit. Returns true if held.
#[must_use]
pub fn stop_running(path: &Path, own_pid: i32, uid: u32) -> bool {
    let Ok(file) = open_lock(path) else {
        return false;
    };
    match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
        Ok(_free) => false,
        Err((mut f, _)) => {
            let old = holder_pid(&mut f);
            if is_our_tray(old, own_pid, uid) {
                let _ = kill(Pid::from_raw(old), Signal::SIGTERM);
            }
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::testkit::TempDir;

    fn me() -> (i32, u32) {
        (std::process::id() as i32, nix::unistd::geteuid().as_raw())
    }

    #[test]
    fn lock_enforces_single_instance_and_refuses_symlinks() {
        let d = TempDir::new("du-tray-lock").expect("tempdir");
        let p = d.path().join(LOCK_NAME);
        let (pid, uid) = me();
        let first = acquire(&p, pid, uid, 3, Duration::from_millis(5)).expect("lock");
        assert!(first.is_some());
        assert_eq!(std::fs::read_to_string(&p).expect("read"), pid.to_string());
        assert_eq!(std::fs::metadata(&p).expect("meta").mode() & 0o777, 0o600);
        assert!(
            acquire(&p, pid, uid, 2, Duration::from_millis(2))
                .expect("lock")
                .is_none()
        );
        assert!(stop_running(&p, pid, uid));
        drop(first);
        assert!(!stop_running(&p, pid, uid));
        assert!(
            acquire(&p, pid, uid, 2, Duration::from_millis(2))
                .expect("lock")
                .is_some()
        );

        let target = d.path().join("target");
        std::fs::write(&target, "").expect("w");
        let sym = d.path().join("sym.lock");
        std::os::unix::fs::symlink(&target, &sym).expect("symlink");
        assert!(acquire(&sym, pid, uid, 1, Duration::from_millis(1)).is_err());
    }

    #[test]
    fn exe_verification_handles_deleted_upgrade_and_rejects_others() {
        let tray = Path::new("/usr/bin/debian-update-tray");
        assert!(exe_is_tray(tray, tray));
        assert!(exe_is_tray(
            Path::new("/usr/bin/debian-update-tray (deleted)"),
            tray
        ));
        assert!(!exe_is_tray(Path::new("/usr/bin/vim"), tray));
        assert!(!exe_is_tray(
            Path::new("debian-update-tray"),
            Path::new("debian-update-tray")
        ));

        let (pid, uid) = me();
        assert!(!is_our_tray(0, pid, uid));
        assert!(!is_our_tray(1, pid, uid));
        assert!(!is_our_tray(pid, pid, uid));
    }

    #[test]
    fn choose_lock_dir_validates_owner_and_mode() {
        let d = TempDir::new("du-tray-lockdir").expect("tempdir");
        let uid = nix::unistd::geteuid().as_raw();
        let run = d.path().join("run");
        std::fs::create_dir(&run).expect("mkdir");
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let fb = d.path().join("cache").join("debian-update");
        assert_eq!(choose_lock_dir(Some(&run), uid, &fb), run);

        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        assert_eq!(choose_lock_dir(Some(&run), uid, &fb), fb);
        assert_eq!(std::fs::metadata(&fb).expect("meta").mode() & 0o777, 0o700);
    }
}
