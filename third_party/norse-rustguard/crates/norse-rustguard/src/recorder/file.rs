//! Safe opening of the log and journal files without `unsafe` or a C library binding.
//!
//! The folder is created private (`0700`). A file is only used when it is a regular, singly linked
//! file owned by this user and the path still names the same file after opening (so a symlink or a
//! swapped file is refused). Files are created `0600`.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Creates `dir` (and its parents) as a private folder when it is missing, and checks that it is a
/// real folder owned by `uid` when `uid` is known.
pub(crate) fn ensure_dir(dir: &Path, uid: Option<u32>) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) => {
            if !m.file_type().is_dir() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a folder"));
            }
            if let Some(uid) = uid
                && m.uid() != uid
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "folder has another owner",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)
        }
        Err(e) => Err(e),
    }
}

fn refuse(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("refusing file: {what}"),
    )
}

/// Checks an opened file against its path (see the module text).
fn check(file: &File, path: &Path, uid: Option<u32>) -> io::Result<()> {
    let m = file.metadata()?;
    let l = fs::symlink_metadata(path)?;
    if !m.file_type().is_file() || l.file_type().is_symlink() {
        return Err(refuse("not a regular file"));
    }
    if m.nlink() != 1 {
        return Err(refuse("more than one link"));
    }
    if m.dev() != l.dev() || m.ino() != l.ino() {
        return Err(refuse("changed while opening"));
    }
    if let Some(uid) = uid
        && m.uid() != uid
    {
        return Err(refuse("owned by another user"));
    }
    Ok(())
}

/// Before opening: a path that exists must be a regular file (never block on a FIFO or follow a link).
fn precheck(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => Err(refuse("not a regular file")),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Opens for appending, creating the file `0600` when missing.
pub(crate) fn open_append(path: &Path, uid: Option<u32>) -> io::Result<File> {
    precheck(path)?;
    let f = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)?;
    check(&f, path, uid)?;
    Ok(f)
}

/// Opens an existing file for reading.
pub(crate) fn open_read(path: &Path, uid: Option<u32>) -> io::Result<File> {
    precheck(path)?;
    let f = File::open(path)?;
    check(&f, path, uid)?;
    Ok(f)
}

/// Opens an existing file for reading and writing in place (no append, never created).
pub(crate) fn open_rw(path: &Path, uid: Option<u32>) -> io::Result<File> {
    precheck(path)?;
    let f = OpenOptions::new().read(true).write(true).open(path)?;
    check(&f, path, uid)?;
    Ok(f)
}

/// Creates a new file `0600`; fails when something already exists at the path.
pub(crate) fn create_new(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}
