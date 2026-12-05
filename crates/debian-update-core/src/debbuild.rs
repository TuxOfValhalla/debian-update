//! Unprivileged pure-Rust `.deb` archive builder and staged bundle manifest writer
//! (P4/P7, `docs/research/cachyos_kernel_nvidia_mesa_debian.md` §1.3, §6.1).
//!
//! Builds deterministic Debian binary packages (`.deb`) completely without root privileges and
//! without external archive crates:
//!
//! * Pure-Rust POSIX `ar` archive writer (`!<arch>\n` + 60-byte headers + even-byte `\n` padding)
//!   assembling `debian-binary` (`2.0\n`), `control.tar.<ext>`, and `data.tar.<ext>`.
//! * Pure-Rust `ustar` + GNU longname/longlink (`typeflag = 'L'` / `'K'`, required by Debian
//!   `dpkg`'s internal tar extractor which rejects POSIX PAX `'x'` headers) `tar` writer
//!   normalizing ownership to `root:root` (`0:0`) with deterministic modification times and
//!   automatic parent directory entries.
//! * Safe [`DebPackageSpec`] metadata and payload validation: Debian [`PackageName`],
//!   [`Architecture`], version syntax, header-injection prevention, automatic `Installed-Size`
//!   (KiB), `0755` maintainer scripts, and strict payload path traversal / unsafe permission /
//!   Arch metadata (`.PKGINFO`, `.BUILDINFO`, `.MTREE`, `.INSTALL`) refusal.
//! * Pure-Rust SHA-256 digests (via [`crate::extrepo::sha256_hex_reader`]) and staged
//!   [`write_bundle_manifest`] writer matching `debian-update-helper`'s `parse_bundle_manifest`
//!   verbatim for single-password `ApplyCachyosBundle` handoff.

use crate::extrepo;
use crate::runner::{Cmd, CommandRunner};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Global magic header of a Debian `.deb` (`ar`) archive.
pub const AR_MAGIC: &[u8; 8] = b"!<arch>\n";

/// Contents of the mandatory `debian-binary` member in Debian `.deb` format 2.0.
pub const DEBIAN_BINARY_CONTENT: &[u8] = b"2.0\n";

/// Default deterministic modification timestamp (2023-11-14T22:13:20Z) when no custom `mtime`
/// is provided.
pub const DEFAULT_MTIME: u64 = 1_700_000_000;

/// Schema version emitted by [`render_bundle_manifest`] and [`write_bundle_manifest`].
pub const BUNDLE_MANIFEST_SCHEMA: u32 = 1;

/// Maximum number of `.deb` artifacts permitted in a single staged bundle manifest.
pub const MAX_BUNDLE_ARTIFACTS: usize = 64;

/// Absolute path to `zstd` on Debian.
pub const ZSTD_BIN: &str = "/usr/bin/zstd";

/// Absolute path to `xz` on Debian.
pub const XZ_BIN: &str = "/usr/bin/xz";

/// Absolute path to `gzip` on Debian.
pub const GZIP_BIN: &str = "/usr/bin/gzip";

/// Maximum time allowed for compressing a `control.tar` or `data.tar` member.
pub const COMPRESS_TIMEOUT: Duration = Duration::from_secs(120);

/// Arch Linux package root metadata files that must never be packed into a Debian `.deb`.
const FORBIDDEN_ARCH_METADATA: &[&str] = &["/.PKGINFO", "/.BUILDINFO", "/.MTREE", "/.INSTALL"];

/// Monotonic counter for unique temporary staging filenames within this process.
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Structured error returned by `.deb` building and bundle manifest writing operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DebBuildError {
    /// Package metadata field failed validation.
    InvalidMetadata(String),
    /// Payload path or symlink target failed safety validation.
    InvalidPath(String),
    /// File or directory permission mode is unsafe (setuid/setgid/sticky or group/world-writable).
    UnsafeMode { path: PathBuf, mode: u32 },
    /// Duplicate payload entry path.
    DuplicatePath(PathBuf),
    /// Invalid `ar` or `tar` archive parameter.
    ArchiveFormat(String),
    /// Compression helper command failed or timed out.
    CompressionFailed(String),
    /// Bundle manifest validation failed.
    InvalidManifest(String),
    /// Filesystem I/O failure.
    Io { path: PathBuf, detail: String },
}

impl fmt::Display for DebBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DebBuildError::InvalidMetadata(msg) => write!(f, "invalid package metadata: {msg}"),
            DebBuildError::InvalidPath(msg) => write!(f, "invalid payload path: {msg}"),
            DebBuildError::UnsafeMode { path, mode } => write!(
                f,
                "unsafe permission mode {:04o} on {}",
                mode & 0o7777,
                path.display()
            ),
            DebBuildError::DuplicatePath(p) => {
                write!(f, "duplicate payload entry: {}", p.display())
            }
            DebBuildError::ArchiveFormat(msg) => write!(f, "archive format error: {msg}"),
            DebBuildError::CompressionFailed(msg) => write!(f, "compression failed: {msg}"),
            DebBuildError::InvalidManifest(msg) => write!(f, "invalid bundle manifest: {msg}"),
            DebBuildError::Io { path, detail } => {
                write!(f, "I/O error on {}: {detail}", path.display())
            }
        }
    }
}

impl std::error::Error for DebBuildError {}

/// Validated Debian binary package name (Debian Policy §5.6.1).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageName(String);

impl PackageName {
    /// Parses and validates a Debian package name: length 2..=128, starts with lowercase ASCII
    /// alphanumeric, and contains only `[a-z0-9+.-]`.
    pub fn parse(raw: &str) -> Result<Self, DebBuildError> {
        if raw.len() < 2 || raw.len() > 128 {
            return Err(DebBuildError::InvalidMetadata(format!(
                "package name {raw:?} must be 2..=128 characters"
            )));
        }
        let bytes = raw.as_bytes();
        if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
            return Err(DebBuildError::InvalidMetadata(format!(
                "package name {raw:?} must start with a lowercase letter or digit"
            )));
        }
        if !bytes.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.')
        }) {
            return Err(DebBuildError::InvalidMetadata(format!(
                "package name {raw:?} contains disallowed characters"
            )));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the package name as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PackageName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated Debian package architecture (e.g. `amd64`, `i386`, `all`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Architecture(String);

impl Architecture {
    /// Parses and validates a Debian architecture string: non-empty, <= 32 chars, starts with
    /// lowercase ASCII alphanumeric, and contains only `[a-z0-9-]`.
    pub fn parse(raw: &str) -> Result<Self, DebBuildError> {
        if raw.is_empty() || raw.len() > 32 {
            return Err(DebBuildError::InvalidMetadata(format!(
                "architecture {raw:?} must be 1..=32 characters"
            )));
        }
        let bytes = raw.as_bytes();
        if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
            return Err(DebBuildError::InvalidMetadata(format!(
                "architecture {raw:?} must start with a lowercase letter or digit"
            )));
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(DebBuildError::InvalidMetadata(format!(
                "architecture {raw:?} contains disallowed characters"
            )));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns `amd64`.
    pub fn amd64() -> Self {
        Self("amd64".to_owned())
    }

    /// Returns `i386`.
    pub fn i386() -> Self {
        Self("i386".to_owned())
    }

    /// Returns `all`.
    pub fn all() -> Self {
        Self("all".to_owned())
    }

    /// Returns the architecture as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Supported compression formats for `control.tar.*` and `data.tar.*` inside a `.deb`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TarCompression {
    /// Zstandard (`control.tar.zst` / `data.tar.zst`) via `/usr/bin/zstd`.
    Zstd,
    /// XZ (`control.tar.xz` / `data.tar.xz`) via `/usr/bin/xz`.
    Xz,
    /// Gzip (`control.tar.gz` / `data.tar.gz`) via `/usr/bin/gzip -n`.
    Gzip,
    /// Uncompressed tar (`control.tar` / `data.tar`).
    None,
}

impl TarCompression {
    /// `ar` member name for the control archive.
    pub fn control_member_name(self) -> &'static str {
        match self {
            TarCompression::Zstd => "control.tar.zst",
            TarCompression::Xz => "control.tar.xz",
            TarCompression::Gzip => "control.tar.gz",
            TarCompression::None => "control.tar",
        }
    }

    /// `ar` member name for the data archive.
    pub fn data_member_name(self) -> &'static str {
        match self {
            TarCompression::Zstd => "data.tar.zst",
            TarCompression::Xz => "data.tar.xz",
            TarCompression::Gzip => "data.tar.gz",
            TarCompression::None => "data.tar",
        }
    }

    /// Builds the compression command that reads `input_tar_path` and writes compressed bytes to
    /// stdout. Returns `None` for [`TarCompression::None`].
    pub fn compress_cmd(self, input_tar_path: &Path) -> Result<Option<Cmd>, DebBuildError> {
        if self == TarCompression::None {
            return Ok(None);
        }
        let path_str = input_tar_path.to_str().ok_or_else(|| {
            DebBuildError::InvalidPath("staging tar path is not valid UTF-8".to_owned())
        })?;
        let cmd = match self {
            TarCompression::Zstd => Cmd::new(ZSTD_BIN)
                .args(["-q", "-c", "--", path_str])
                .timeout(COMPRESS_TIMEOUT),
            TarCompression::Xz => Cmd::new(XZ_BIN)
                .args(["-c", "--", path_str])
                .timeout(COMPRESS_TIMEOUT),
            TarCompression::Gzip => Cmd::new(GZIP_BIN)
                .args(["-n", "-c", "--", path_str])
                .timeout(COMPRESS_TIMEOUT),
            TarCompression::None => unreachable!(),
        };
        Ok(Some(cmd))
    }

    /// Compresses `tar_bytes` using `runner` via a private `0600` temporary file inside
    /// `staging_dir`, cleaning up the temporary file before returning.
    pub fn compress_bytes(
        self,
        runner: &dyn CommandRunner,
        staging_dir: &Path,
        label: &str,
        tar_bytes: &[u8],
    ) -> Result<Vec<u8>, DebBuildError> {
        if self == TarCompression::None {
            return Ok(tar_bytes.to_vec());
        }
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = staging_dir.join(format!(
            ".debbuild-{label}-{}-{seq}.tar",
            std::process::id()
        ));
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| DebBuildError::Io {
                path: tmp_path.clone(),
                detail: e.to_string(),
            })?;
        if let Err(e) = tmp_file.write_all(tar_bytes) {
            let _ = fs::remove_file(&tmp_path);
            return Err(DebBuildError::Io {
                path: tmp_path,
                detail: e.to_string(),
            });
        }
        drop(tmp_file);

        let result = (|| {
            let Some(cmd) = self.compress_cmd(&tmp_path)? else {
                return Ok(tar_bytes.to_vec());
            };
            let out = runner.run(&cmd).map_err(|e| {
                DebBuildError::CompressionFailed(format!("failed to execute {}: {e}", cmd.program))
            })?;
            if out.timed_out {
                return Err(DebBuildError::CompressionFailed(format!(
                    "{} timed out while compressing {label}",
                    cmd.program
                )));
            }
            if !out.success() {
                return Err(DebBuildError::CompressionFailed(format!(
                    "{} exited with {:?}: {}",
                    cmd.program,
                    out.code,
                    out.stderr_text().trim()
                )));
            }
            if out.stdout.is_empty() {
                return Err(DebBuildError::CompressionFailed(format!(
                    "{} produced empty output for {label}",
                    cmd.program
                )));
            }
            Ok(out.stdout)
        })();

        let _ = fs::remove_file(&tmp_path);
        result
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust `ar` archive builder (`!<arch>\n`)
// ---------------------------------------------------------------------------

/// One member inside a POSIX `ar` archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArMember<'a> {
    /// Member filename (1..=16 printable ASCII bytes, no whitespace).
    pub name: &'a str,
    /// Modification timestamp (seconds since Unix epoch).
    pub mtime: u64,
    /// File mode written in octal (typically `0o100644`).
    pub mode: u32,
    /// Raw member payload bytes.
    pub data: &'a [u8],
}

/// Builds a deterministic Debian-compatible `ar` archive in pure safe Rust.
///
/// Emits `!<arch>\n`, followed by 60-byte ASCII headers (`uid=0`, `gid=0`), raw payload bytes,
/// and a single `\n` pad byte after any odd-length member.
pub fn build_ar_archive(members: &[ArMember<'_>]) -> Result<Vec<u8>, DebBuildError> {
    let mut total = AR_MAGIC.len();
    for m in members {
        total = total
            .saturating_add(60)
            .saturating_add(m.data.len())
            .saturating_add(m.data.len() % 2);
    }

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(AR_MAGIC);

    for m in members {
        if m.name.is_empty() || m.name.len() > 16 {
            return Err(DebBuildError::ArchiveFormat(format!(
                "ar member name {:?} must be 1..=16 bytes",
                m.name
            )));
        }
        if !m
            .name
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'/')
        {
            return Err(DebBuildError::ArchiveFormat(format!(
                "ar member name {:?} contains invalid characters",
                m.name
            )));
        }
        let size = m.data.len() as u64;
        if size > 9_999_999_999 {
            return Err(DebBuildError::ArchiveFormat(format!(
                "ar member {:?} exceeds 10-digit size limit ({size} bytes)",
                m.name
            )));
        }
        if m.mtime > 999_999_999_999 {
            return Err(DebBuildError::ArchiveFormat(format!(
                "ar member {:?} mtime exceeds 12-digit limit",
                m.name
            )));
        }

        let header = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
            m.name, m.mtime, 0u32, 0u32, m.mode, size
        );
        if header.len() != 60 {
            return Err(DebBuildError::ArchiveFormat(format!(
                "internal ar header length mismatch ({} != 60)",
                header.len()
            )));
        }
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(m.data);
        if m.data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }

    Ok(out)
}

/// Assembles a complete Debian `.deb` `ar` container from `debian-binary` (`2.0\n`),
/// `control.tar.<ext>`, and `data.tar.<ext>`.
pub fn assemble_deb_ar(
    compression: TarCompression,
    control_tar_compressed: &[u8],
    data_tar_compressed: &[u8],
    mtime: u64,
) -> Result<Vec<u8>, DebBuildError> {
    if control_tar_compressed.is_empty() {
        return Err(DebBuildError::ArchiveFormat(
            "control archive must not be empty".to_owned(),
        ));
    }
    if data_tar_compressed.is_empty() {
        return Err(DebBuildError::ArchiveFormat(
            "data archive must not be empty".to_owned(),
        ));
    }
    let members = [
        ArMember {
            name: "debian-binary",
            mtime,
            mode: 0o100644,
            data: DEBIAN_BINARY_CONTENT,
        },
        ArMember {
            name: compression.control_member_name(),
            mtime,
            mode: 0o100644,
            data: control_tar_compressed,
        },
        ArMember {
            name: compression.data_member_name(),
            mtime,
            mode: 0o100644,
            data: data_tar_compressed,
        },
    ];
    build_ar_archive(&members)
}

// ---------------------------------------------------------------------------
// Pure-Rust POSIX ustar + GNU LongName/LongLink tar builder (dpkg-compatible)
// ---------------------------------------------------------------------------

const TAR_BLOCK: usize = 512;

/// Pure-Rust ustar + GNU LongName (`'L'`) / LongLink (`'K'`) archive builder with normalized
/// `root:root` (`0:0`) ownership and deterministic timestamps.
///
/// Debian `dpkg`'s internal tar reader (`lib/dpkg/tarfn.c`) does not accept POSIX PAX `'x'`
/// extended headers (`unsupported PAX tar header type 'x'`); GNU `'L'`/`'K'` is the canonical
/// Debian `.deb` format for paths or symlink targets exceeding 100 bytes.
struct TarBuilder {
    buf: Vec<u8>,
    mtime: u64,
}

impl TarBuilder {
    fn new(mtime: u64) -> Self {
        Self {
            buf: Vec::new(),
            mtime,
        }
    }

    fn append_dir(&mut self, archive_path: &str, mode: u32) -> Result<(), DebBuildError> {
        let mut dir_path = archive_path.to_owned();
        if !dir_path.ends_with('/') {
            dir_path.push('/');
        }
        self.append_entry(&dir_path, b'5', mode, &[], "")
    }

    fn append_file(
        &mut self,
        archive_path: &str,
        mode: u32,
        data: &[u8],
    ) -> Result<(), DebBuildError> {
        self.append_entry(archive_path, b'0', mode, data, "")
    }

    fn append_symlink(&mut self, archive_path: &str, target: &str) -> Result<(), DebBuildError> {
        self.append_entry(archive_path, b'2', 0o777, &[], target)
    }

    fn append_entry(
        &mut self,
        path: &str,
        typeflag: u8,
        mode: u32,
        data: &[u8],
        linkname: &str,
    ) -> Result<(), DebBuildError> {
        if path.is_empty() || path.contains('\0') {
            return Err(DebBuildError::ArchiveFormat(
                "tar entry path is empty or contains NUL".to_owned(),
            ));
        }
        if linkname.contains('\0') {
            return Err(DebBuildError::ArchiveFormat(
                "tar symlink target contains NUL".to_owned(),
            ));
        }

        let needs_long_path = path.len() > 100 || !path.is_ascii();
        let needs_long_link = linkname.len() > 100 || !linkname.is_ascii();

        // GNU LongLink ('K') for symlink targets > 100 bytes (must precede the real header).
        if needs_long_link {
            let mut link_payload = linkname.as_bytes().to_vec();
            link_payload.push(0);
            let hdr = build_gnu_header(
                "././@LongLink",
                b'K',
                0,
                link_payload.len() as u64,
                0,
                "",
            )?;
            self.buf.extend_from_slice(&hdr);
            self.buf.extend_from_slice(&link_payload);
            self.pad_to_block(link_payload.len());
        }

        // GNU LongName ('L') for entry paths > 100 bytes (must precede the real header).
        if needs_long_path {
            let mut path_payload = path.as_bytes().to_vec();
            path_payload.push(0);
            let hdr = build_gnu_header(
                "././@LongLink",
                b'L',
                0,
                path_payload.len() as u64,
                0,
                "",
            )?;
            self.buf.extend_from_slice(&hdr);
            self.buf.extend_from_slice(&path_payload);
            self.pad_to_block(path_payload.len());
        }

        let header_name = if needs_long_path {
            truncate_ascii(path, 100)
        } else {
            path.to_owned()
        };
        let header_link = if needs_long_link {
            truncate_ascii(linkname, 100)
        } else {
            linkname.to_owned()
        };

        let header = if needs_long_path || needs_long_link {
            build_gnu_header(
                &header_name,
                typeflag,
                mode,
                data.len() as u64,
                self.mtime,
                &header_link,
            )?
        } else {
            build_ustar_header(
                &header_name,
                typeflag,
                mode,
                data.len() as u64,
                self.mtime,
                &header_link,
            )?
        };
        self.buf.extend_from_slice(&header);
        self.buf.extend_from_slice(data);
        self.pad_to_block(data.len());
        Ok(())
    }

    fn pad_to_block(&mut self, len: usize) {
        let rem = len % TAR_BLOCK;
        if rem != 0 {
            self.buf.resize(self.buf.len() + (TAR_BLOCK - rem), 0);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        // Two consecutive 512-byte zero blocks terminate a POSIX tar archive.
        self.buf.resize(self.buf.len() + (TAR_BLOCK * 2), 0);
        self.buf
    }
}

fn build_gnu_header(
    name: &str,
    typeflag: u8,
    mode: u32,
    size: u64,
    mtime: u64,
    linkname: &str,
) -> Result<[u8; TAR_BLOCK], DebBuildError> {
    let mut hdr = build_ustar_header(name, typeflag, mode, size, mtime, linkname)?;
    // Classic GNU tar magic ("ustar  \0") expected alongside 'L'/'K' longname/longlink entries.
    hdr[257..265].copy_from_slice(b"ustar  \0");
    hdr[148..156].fill(b' ');
    let chksum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
    let chk_str = format!("{chksum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk_str.as_bytes());
    Ok(hdr)
}

fn truncate_ascii(s: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(max_bytes.min(s.len()));
    for b in s.bytes() {
        if out.len() >= max_bytes {
            break;
        }
        if b.is_ascii_graphic() || b == b' ' {
            out.push(b as char);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push('_');
    }
    out
}

fn write_octal(dest: &mut [u8], val: u64) -> Result<(), DebBuildError> {
    if dest.len() < 2 {
        return Err(DebBuildError::ArchiveFormat(
            "tar octal field too small".to_owned(),
        ));
    }
    let width = dest.len() - 1;
    let formatted = format!("{val:0width$o}");
    if formatted.len() > width {
        return Err(DebBuildError::ArchiveFormat(format!(
            "tar octal value {val} overflows {width}-digit field"
        )));
    }
    dest[..width].copy_from_slice(formatted.as_bytes());
    dest[width] = 0;
    Ok(())
}

fn build_ustar_header(
    name: &str,
    typeflag: u8,
    mode: u32,
    size: u64,
    mtime: u64,
    linkname: &str,
) -> Result<[u8; TAR_BLOCK], DebBuildError> {
    if name.len() > 100 {
        return Err(DebBuildError::ArchiveFormat(format!(
            "ustar name exceeds 100 bytes: {name:?}"
        )));
    }
    if linkname.len() > 100 {
        return Err(DebBuildError::ArchiveFormat(format!(
            "ustar linkname exceeds 100 bytes: {linkname:?}"
        )));
    }

    let mut hdr = [0u8; TAR_BLOCK];
    hdr[0..name.len()].copy_from_slice(name.as_bytes());
    write_octal(&mut hdr[100..108], u64::from(mode & 0o7777))?;
    write_octal(&mut hdr[108..116], 0)?; // uid = 0
    write_octal(&mut hdr[116..124], 0)?; // gid = 0
    write_octal(&mut hdr[124..136], size)?;
    write_octal(&mut hdr[136..148], mtime)?;
    hdr[148..156].fill(b' '); // checksum placeholder
    hdr[156] = typeflag;
    hdr[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    hdr[265..269].copy_from_slice(b"root");
    hdr[297..301].copy_from_slice(b"root");
    write_octal(&mut hdr[329..337], 0)?; // devmajor
    write_octal(&mut hdr[337..345], 0)?; // devminor

    let chksum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
    let chk_str = format!("{chksum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk_str.as_bytes());
    Ok(hdr)
}

// ---------------------------------------------------------------------------
// DebPackageSpec builder
// ---------------------------------------------------------------------------

/// Debian maintainer script slot inside `control.tar.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MaintainerScript {
    /// `preinst` (`0755`).
    PreInst,
    /// `postinst` (`0755`).
    PostInst,
    /// `prerm` (`0755`).
    PreRm,
    /// `postrm` (`0755`).
    PostRm,
}

impl MaintainerScript {
    /// Archive filename inside `control.tar.*`.
    pub fn file_name(self) -> &'static str {
        match self {
            MaintainerScript::PreInst => "preinst",
            MaintainerScript::PostInst => "postinst",
            MaintainerScript::PreRm => "prerm",
            MaintainerScript::PostRm => "postrm",
        }
    }
}

/// One filesystem entry to be packed into `data.tar.*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PayloadEntry {
    /// Regular file with safe mode (`0o644`, `0o755`, etc.; never setuid/setgid or group/world-writable).
    File {
        /// Absolute target path (e.g. `/usr/share/doc/example/README`).
        path: PathBuf,
        /// Raw file contents.
        contents: Vec<u8>,
        /// Unix permission mode (e.g. `0o644` or `0o755`).
        mode: u32,
    },
    /// Directory with safe mode (typically `0o755`).
    Directory {
        /// Absolute target directory path (e.g. `/usr/share/example`).
        path: PathBuf,
        /// Unix permission mode (typically `0o755`).
        mode: u32,
    },
    /// Symbolic link pointing to `target`.
    Symlink {
        /// Absolute symlink path (e.g. `/usr/src/linux-headers-7.3.5-2-cachyos`).
        path: PathBuf,
        /// Relative or absolute link target.
        target: String,
    },
}

/// Unprivileged specification for building a deterministic Debian binary `.deb` package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebPackageSpec {
    /// Validated Debian package name.
    pub package: PackageName,
    /// Validated Debian version string.
    pub version: String,
    /// Validated Debian architecture.
    pub architecture: Architecture,
    /// `Maintainer:` field (single-line).
    pub maintainer: String,
    /// `Section:` field (e.g. `kernel`, `misc`, `non-free/x11`).
    pub section: String,
    /// `Priority:` field (typically `optional`).
    pub priority: String,
    /// Optional `Multi-Arch:` field (e.g. `same`, `foreign`).
    pub multi_arch: Option<String>,
    /// Optional `Pre-Depends:` field.
    pub pre_depends: Option<String>,
    /// Optional `Depends:` field.
    pub depends: Option<String>,
    /// Optional `Recommends:` field.
    pub recommends: Option<String>,
    /// Optional `Suggests:` field.
    pub suggests: Option<String>,
    /// Optional `Provides:` field.
    pub provides: Option<String>,
    /// Optional `Conflicts:` field.
    pub conflicts: Option<String>,
    /// Optional `Replaces:` field.
    pub replaces: Option<String>,
    /// One-line package summary for `Description:`.
    pub description_short: String,
    /// Extended multi-line package description lines.
    pub description_long: Vec<String>,
    /// Deterministic modification timestamp applied to every tar and ar entry.
    pub mtime: u64,
    /// Maintainer scripts (`preinst`, `postinst`, `prerm`, `postrm`), always packed as `0755`.
    pub scripts: BTreeMap<MaintainerScript, String>,
    /// Payload entries packed into `data.tar.*`.
    pub entries: Vec<PayloadEntry>,
}

/// Result of writing a `.deb` package to disk with [`DebPackageSpec::write_deb`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltDeb {
    /// Final `.deb` file path.
    pub path: PathBuf,
    /// Lowercase 64-character hex SHA-256 digest of the `.deb` file.
    pub sha256: String,
    /// Total byte size of the `.deb` file.
    pub bytes: u64,
    /// Computed `Installed-Size` written into `DEBIAN/control` (in KiB).
    pub installed_size_kib: u64,
}

impl DebPackageSpec {
    /// Creates a new [`DebPackageSpec`] with validated package name, version, architecture,
    /// maintainer, and short description.
    pub fn new(
        package: PackageName,
        version: impl Into<String>,
        architecture: Architecture,
        maintainer: impl Into<String>,
        description_short: impl Into<String>,
    ) -> Result<Self, DebBuildError> {
        let version = version.into();
        let maintainer = maintainer.into();
        let description_short = description_short.into();
        validate_deb_version(&version)?;
        validate_control_line("Maintainer", &maintainer)?;
        validate_control_line("Description", &description_short)?;

        Ok(Self {
            package,
            version,
            architecture,
            maintainer,
            section: "misc".to_owned(),
            priority: "optional".to_owned(),
            multi_arch: None,
            pre_depends: None,
            depends: None,
            recommends: None,
            suggests: None,
            provides: None,
            conflicts: None,
            replaces: None,
            description_short,
            description_long: Vec::new(),
            mtime: DEFAULT_MTIME,
            scripts: BTreeMap::new(),
            entries: Vec::new(),
        })
    }

    /// Sets a maintainer script (`preinst`, `postinst`, `prerm`, `postrm`). Packed with mode `0755`.
    pub fn add_script(
        &mut self,
        kind: MaintainerScript,
        body: impl Into<String>,
    ) -> Result<&mut Self, DebBuildError> {
        let body = body.into();
        if body.trim().is_empty() {
            return Err(DebBuildError::InvalidMetadata(format!(
                "maintainer script {} must not be empty",
                kind.file_name()
            )));
        }
        if body.contains('\0') {
            return Err(DebBuildError::InvalidMetadata(format!(
                "maintainer script {} must not contain NUL bytes",
                kind.file_name()
            )));
        }
        self.scripts.insert(kind, body);
        Ok(self)
    }

    /// Adds a regular file payload entry after validating path and permission mode.
    pub fn add_file(
        &mut self,
        path: impl AsRef<Path>,
        contents: Vec<u8>,
        mode: u32,
    ) -> Result<&mut Self, DebBuildError> {
        let path = path.as_ref().to_path_buf();
        validate_payload_path(&path)?;
        validate_safe_mode(&path, mode, false)?;
        self.entries.push(PayloadEntry::File {
            path,
            contents,
            mode,
        });
        Ok(self)
    }

    /// Adds a directory payload entry after validating path and permission mode.
    pub fn add_dir(
        &mut self,
        path: impl AsRef<Path>,
        mode: u32,
    ) -> Result<&mut Self, DebBuildError> {
        let path = path.as_ref().to_path_buf();
        validate_payload_path(&path)?;
        validate_safe_mode(&path, mode, true)?;
        self.entries.push(PayloadEntry::Directory { path, mode });
        Ok(self)
    }

    /// Adds a symlink payload entry after validating path and symlink target safety.
    pub fn add_symlink(
        &mut self,
        path: impl AsRef<Path>,
        target: impl Into<String>,
    ) -> Result<&mut Self, DebBuildError> {
        let path = path.as_ref().to_path_buf();
        let target = target.into();
        validate_payload_path(&path)?;
        validate_symlink_target(&path, &target)?;
        self.entries.push(PayloadEntry::Symlink { path, target });
        Ok(self)
    }

    /// Computes `Installed-Size` in KiB across all payload entries (minimum 1 KiB for non-empty
    /// packages).
    pub fn installed_size_kib(&self) -> u64 {
        let mut kib = 0u64;
        for entry in &self.entries {
            match entry {
                PayloadEntry::File { contents, .. } => {
                    kib = kib.saturating_add((contents.len() as u64).div_ceil(1024));
                }
                PayloadEntry::Symlink { .. } => {
                    kib = kib.saturating_add(1);
                }
                PayloadEntry::Directory { .. } => {}
            }
        }
        if !self.entries.is_empty() && kib == 0 {
            1
        } else {
            kib
        }
    }

    /// Validates every metadata field, maintainer script, and payload entry.
    pub fn validate(&self) -> Result<(), DebBuildError> {
        validate_deb_version(&self.version)?;
        validate_control_line("Maintainer", &self.maintainer)?;
        validate_control_line("Section", &self.section)?;
        validate_control_line("Priority", &self.priority)?;
        validate_control_line("Description", &self.description_short)?;

        for (name, opt) in [
            ("Multi-Arch", &self.multi_arch),
            ("Pre-Depends", &self.pre_depends),
            ("Depends", &self.depends),
            ("Recommends", &self.recommends),
            ("Suggests", &self.suggests),
            ("Provides", &self.provides),
            ("Conflicts", &self.conflicts),
            ("Replaces", &self.replaces),
        ] {
            if let Some(val) = opt {
                validate_control_line(name, val)?;
            }
        }

        for line in &self.description_long {
            if line.contains('\n') || line.contains('\r') || line.contains('\0') {
                return Err(DebBuildError::InvalidMetadata(
                    "extended description line must not contain newline or NUL".to_owned(),
                ));
            }
        }

        for (kind, body) in &self.scripts {
            if body.trim().is_empty() || body.contains('\0') {
                return Err(DebBuildError::InvalidMetadata(format!(
                    "maintainer script {} is empty or contains NUL",
                    kind.file_name()
                )));
            }
        }

        if self.entries.is_empty() {
            return Err(DebBuildError::InvalidMetadata(
                "package payload must contain at least one entry".to_owned(),
            ));
        }

        let mut seen = BTreeSet::new();
        for entry in &self.entries {
            let path = match entry {
                PayloadEntry::File { path, mode, .. } => {
                    validate_payload_path(path)?;
                    validate_safe_mode(path, *mode, false)?;
                    path
                }
                PayloadEntry::Directory { path, mode } => {
                    validate_payload_path(path)?;
                    validate_safe_mode(path, *mode, true)?;
                    path
                }
                PayloadEntry::Symlink { path, target } => {
                    validate_payload_path(path)?;
                    validate_symlink_target(path, target)?;
                    path
                }
            };
            if !seen.insert(path.clone()) {
                return Err(DebBuildError::DuplicatePath(path.clone()));
            }
        }

        Ok(())
    }

    /// Renders the `DEBIAN/control` stanza with computed `Installed-Size`.
    pub fn render_control(&self) -> Result<String, DebBuildError> {
        self.validate()?;
        let mut out = String::new();
        out.push_str(&format!("Package: {}\n", self.package));
        out.push_str(&format!("Version: {}\n", self.version));
        out.push_str(&format!("Architecture: {}\n", self.architecture));
        out.push_str(&format!("Maintainer: {}\n", self.maintainer));
        out.push_str(&format!("Installed-Size: {}\n", self.installed_size_kib()));
        out.push_str(&format!("Section: {}\n", self.section));
        out.push_str(&format!("Priority: {}\n", self.priority));

        for (header, opt) in [
            ("Multi-Arch", &self.multi_arch),
            ("Pre-Depends", &self.pre_depends),
            ("Depends", &self.depends),
            ("Recommends", &self.recommends),
            ("Suggests", &self.suggests),
            ("Provides", &self.provides),
            ("Conflicts", &self.conflicts),
            ("Replaces", &self.replaces),
        ] {
            if let Some(val) = opt {
                out.push_str(&format!("{header}: {val}\n"));
            }
        }

        out.push_str(&format!("Description: {}\n", self.description_short));
        for line in &self.description_long {
            if line.trim().is_empty() {
                out.push_str(" .\n");
            } else {
                out.push_str(&format!(" {line}\n"));
            }
        }
        Ok(out)
    }

    /// Builds the uncompressed `control.tar` archive in memory (`root:root`, deterministic `mtime`).
    pub fn build_control_tar(&self) -> Result<Vec<u8>, DebBuildError> {
        let control_text = self.render_control()?;
        let mut tar = TarBuilder::new(self.mtime);
        tar.append_dir("./", 0o755)?;
        tar.append_file("./control", 0o644, control_text.as_bytes())?;
        for (kind, body) in &self.scripts {
            let name = format!("./{}", kind.file_name());
            tar.append_file(&name, 0o755, body.as_bytes())?;
        }
        Ok(tar.finish())
    }

    /// Builds the uncompressed `data.tar` archive in memory (`root:root`, deterministic `mtime`,
    /// synthesized parent directories, sorted deterministically).
    pub fn build_data_tar(&self) -> Result<Vec<u8>, DebBuildError> {
        self.validate()?;

        let mut dirs: BTreeMap<PathBuf, u32> = BTreeMap::new();
        let mut non_dirs: BTreeMap<PathBuf, &PayloadEntry> = BTreeMap::new();

        for entry in &self.entries {
            let path = match entry {
                PayloadEntry::Directory { path, mode } => {
                    dirs.insert(path.clone(), *mode);
                    path
                }
                PayloadEntry::File { path, .. } | PayloadEntry::Symlink { path, .. } => {
                    non_dirs.insert(path.clone(), entry);
                    path
                }
            };
            // Synthesize every ancestor directory between `/` and `path`.
            let mut cur = path.parent();
            while let Some(parent) = cur {
                if parent == Path::new("/") || parent.as_os_str().is_empty() {
                    break;
                }
                dirs.entry(parent.to_path_buf()).or_insert(0o755);
                cur = parent.parent();
            }
        }

        let mut tar = TarBuilder::new(self.mtime);
        tar.append_dir("./", 0o755)?;

        // Emit directories first in lexicographical order so parents always precede children.
        for (dir_path, mode) in &dirs {
            let tar_path = abs_to_tar_path(dir_path)?;
            tar.append_dir(&tar_path, *mode)?;
        }

        for (entry_path, entry) in &non_dirs {
            let tar_path = abs_to_tar_path(entry_path)?;
            match entry {
                PayloadEntry::File { contents, mode, .. } => {
                    tar.append_file(&tar_path, *mode, contents)?;
                }
                PayloadEntry::Symlink { target, .. } => {
                    tar.append_symlink(&tar_path, target)?;
                }
                PayloadEntry::Directory { .. } => {}
            }
        }

        Ok(tar.finish())
    }

    /// Builds the complete `.deb` archive bytes in memory using `compression` via `runner`.
    pub fn build_deb_bytes(
        &self,
        runner: &dyn CommandRunner,
        staging_dir: &Path,
        compression: TarCompression,
    ) -> Result<Vec<u8>, DebBuildError> {
        let control_tar = self.build_control_tar()?;
        let data_tar = self.build_data_tar()?;
        let control_comp =
            compression.compress_bytes(runner, staging_dir, "control", &control_tar)?;
        let data_comp = compression.compress_bytes(runner, staging_dir, "data", &data_tar)?;
        assemble_deb_ar(compression, &control_comp, &data_comp, self.mtime)
    }

    /// Builds and atomically writes the `.deb` archive to `output_path` (`0644`), returning its
    /// verified pure-Rust SHA-256 digest and byte length.
    pub fn write_deb(
        &self,
        runner: &dyn CommandRunner,
        output_path: &Path,
        compression: TarCompression,
    ) -> Result<BuiltDeb, DebBuildError> {
        validate_output_deb_path(output_path)?;
        let parent = output_path.parent().ok_or_else(|| {
            DebBuildError::InvalidPath(format!(
                "output path {} has no parent directory",
                output_path.display()
            ))
        })?;
        let deb_bytes = self.build_deb_bytes(runner, parent, compression)?;
        write_file_atomic_0644(output_path, &deb_bytes)?;
        let sha256 = sha256_bytes(&deb_bytes);
        Ok(BuiltDeb {
            path: output_path.to_path_buf(),
            sha256,
            bytes: deb_bytes.len() as u64,
            installed_size_kib: self.installed_size_kib(),
        })
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust SHA-256 & Staged BundleManifest writer
// ---------------------------------------------------------------------------

/// One `.deb` artifact entry for [`render_bundle_manifest`] and [`write_bundle_manifest`].
///
/// Matches `debian_update_helper::BundleArtifact` verbatim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleArtifactEntry {
    /// Absolute path to the staged `.deb` file.
    pub path: PathBuf,
    /// Lowercase 64-character hex SHA-256 digest of the `.deb` file.
    pub sha256: String,
}

impl From<&BuiltDeb> for BundleArtifactEntry {
    fn from(built: &BuiltDeb) -> Self {
        Self {
            path: built.path.clone(),
            sha256: built.sha256.clone(),
        }
    }
}

/// Metadata returned by [`write_bundle_manifest`] for passing to `ApplyCachyosBundle`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrittenManifest {
    /// Absolute path to the written JSON manifest file (`0644`).
    pub path: PathBuf,
    /// Lowercase 64-character hex SHA-256 digest of the manifest file.
    pub sha256: String,
    /// Byte length of the manifest file.
    pub bytes: u64,
    /// Number of `.deb` artifacts recorded in the manifest.
    pub artifact_count: usize,
}

/// Computes the lowercase 64-character hex SHA-256 digest of `data` in pure safe Rust.
pub fn sha256_bytes(data: &[u8]) -> String {
    let max = (data.len() as u64).max(1);
    extrepo::sha256_hex_reader(Cursor::new(data), max)
        .map(|(hex, _)| hex)
        .unwrap_or_default()
}

/// Streams a regular file (refusing symlinks) through pure-Rust SHA-256 up to `max_bytes`.
pub fn sha256_file(path: &Path, max_bytes: u64) -> Result<(String, u64), DebBuildError> {
    let meta = fs::symlink_metadata(path).map_err(|e| DebBuildError::Io {
        path: path.to_path_buf(),
        detail: e.to_string(),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(DebBuildError::InvalidPath(format!(
            "expected regular non-symlink file at {}",
            path.display()
        )));
    }
    let file = File::open(path).map_err(|e| DebBuildError::Io {
        path: path.to_path_buf(),
        detail: e.to_string(),
    })?;
    extrepo::sha256_hex_reader(file, max_bytes).map_err(|e| DebBuildError::Io {
        path: path.to_path_buf(),
        detail: e.to_string(),
    })
}

/// Renders a staged bundle manifest JSON document matching
/// `debian_update_helper::parse_bundle_manifest` verbatim:
///
/// ```json
/// {
///   "schema": 1,
///   "artifacts": [
///     { "path": "/path/to/pkg.deb", "sha256": "<64-lowercase-hex>" }
///   ]
/// }
/// ```
pub fn render_bundle_manifest(artifacts: &[BundleArtifactEntry]) -> Result<String, DebBuildError> {
    if artifacts.is_empty() || artifacts.len() > MAX_BUNDLE_ARTIFACTS {
        return Err(DebBuildError::InvalidManifest(format!(
            "bundle artifact count {} must be 1..={MAX_BUNDLE_ARTIFACTS}",
            artifacts.len()
        )));
    }

    let mut json_artifacts = Vec::with_capacity(artifacts.len());
    for entry in artifacts {
        validate_manifest_deb_path(&entry.path)?;
        validate_sha256_hex(&entry.sha256)?;
        let path_str = entry.path.to_str().ok_or_else(|| {
            DebBuildError::InvalidManifest("artifact path is not valid UTF-8".to_owned())
        })?;
        json_artifacts.push(serde_json::json!({
            "path": path_str,
            "sha256": entry.sha256,
        }));
    }

    let doc = serde_json::json!({
        "schema": BUNDLE_MANIFEST_SCHEMA,
        "artifacts": json_artifacts,
    });
    let mut rendered = serde_json::to_string_pretty(&doc).map_err(|e| {
        DebBuildError::InvalidManifest(format!("failed to serialize manifest JSON: {e}"))
    })?;
    rendered.push('\n');
    Ok(rendered)
}

/// Renders and atomically writes a staged bundle manifest (`0644`) to `manifest_path`, returning
/// its pure-Rust SHA-256 digest for `--manifest <path> --sha256 <hex>` handoff to
/// `debian-update-helper`.
pub fn write_bundle_manifest(
    manifest_path: &Path,
    artifacts: &[BundleArtifactEntry],
) -> Result<WrittenManifest, DebBuildError> {
    if !manifest_path.is_absolute()
        || manifest_path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(DebBuildError::InvalidManifest(format!(
            "manifest path {} must be a clean absolute path",
            manifest_path.display()
        )));
    }
    let rendered = render_bundle_manifest(artifacts)?;
    let bytes = rendered.as_bytes();
    write_file_atomic_0644(manifest_path, bytes)?;
    let sha256 = sha256_bytes(bytes);
    Ok(WrittenManifest {
        path: manifest_path.to_path_buf(),
        sha256,
        bytes: bytes.len() as u64,
        artifact_count: artifacts.len(),
    })
}

// ---------------------------------------------------------------------------
// Validation & atomic write helpers
// ---------------------------------------------------------------------------

fn validate_deb_version(ver: &str) -> Result<(), DebBuildError> {
    if ver.is_empty() || ver.len() > 128 {
        return Err(DebBuildError::InvalidMetadata(format!(
            "version {ver:?} must be 1..=128 characters"
        )));
    }
    let bytes = ver.as_bytes();
    if !bytes[0].is_ascii_digit() {
        return Err(DebBuildError::InvalidMetadata(format!(
            "version {ver:?} must start with an ASCII digit"
        )));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'~' | b':'))
    {
        return Err(DebBuildError::InvalidMetadata(format!(
            "version {ver:?} contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_control_line(field: &str, value: &str) -> Result<(), DebBuildError> {
    if value.trim().is_empty() {
        return Err(DebBuildError::InvalidMetadata(format!(
            "control field {field} must not be empty"
        )));
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DebBuildError::InvalidMetadata(format!(
            "control field {field} contains control characters or newlines"
        )));
    }
    Ok(())
}

fn validate_payload_path(path: &Path) -> Result<(), DebBuildError> {
    let Some(s) = path.to_str() else {
        return Err(DebBuildError::InvalidPath(
            "payload path is not valid UTF-8".to_owned(),
        ));
    };
    if s.is_empty() || s == "/" {
        return Err(DebBuildError::InvalidPath(format!(
            "payload path {s:?} must not be empty or '/'"
        )));
    }
    if !s.starts_with('/') || s.ends_with('/') || s.contains("//") {
        return Err(DebBuildError::InvalidPath(format!(
            "payload path {s:?} must be a normalized absolute path without trailing '/' or '//'"
        )));
    }
    if s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(DebBuildError::InvalidPath(format!(
            "payload path {s:?} contains NUL or newline"
        )));
    }
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::Normal(_) => {}
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                return Err(DebBuildError::InvalidPath(format!(
                    "payload path {s:?} contains traversal or relative segment"
                )));
            }
        }
    }
    if FORBIDDEN_ARCH_METADATA.contains(&s) {
        return Err(DebBuildError::InvalidPath(format!(
            "refusing Arch Linux package metadata file {s:?} inside Debian .deb"
        )));
    }
    Ok(())
}

fn validate_safe_mode(path: &Path, mode: u32, is_dir: bool) -> Result<(), DebBuildError> {
    // Reject any setuid (0o4000), setgid (0o2000), sticky (0o1000), or group/other write (0o022).
    if mode & 0o7022 != 0 || mode > 0o7777 {
        return Err(DebBuildError::UnsafeMode {
            path: path.to_path_buf(),
            mode,
        });
    }
    if is_dir && (mode & 0o500 != 0o500) {
        return Err(DebBuildError::UnsafeMode {
            path: path.to_path_buf(),
            mode,
        });
    }
    if !is_dir && (mode & 0o400 == 0) {
        return Err(DebBuildError::UnsafeMode {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

fn validate_symlink_target(link_path: &Path, target: &str) -> Result<(), DebBuildError> {
    if target.is_empty() || target.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(DebBuildError::InvalidPath(format!(
            "symlink target {target:?} for {} is empty or contains control characters",
            link_path.display()
        )));
    }
    // Check that resolving `target` relative to `link_path.parent()` never escapes `/`.
    let mut depth: isize = if target.starts_with('/') {
        0
    } else {
        link_path
            .parent()
            .map(|p| {
                p.components()
                    .filter(|c| matches!(c, Component::Normal(_)))
                    .count() as isize
            })
            .unwrap_or(0)
    };
    for comp in Path::new(target).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(DebBuildError::InvalidPath(format!(
                        "symlink {} -> {target:?} escapes filesystem root",
                        link_path.display()
                    )));
                }
            }
            Component::Prefix(_) => {
                return Err(DebBuildError::InvalidPath(format!(
                    "symlink {} -> {target:?} has invalid prefix",
                    link_path.display()
                )));
            }
        }
    }
    Ok(())
}

fn abs_to_tar_path(path: &Path) -> Result<String, DebBuildError> {
    let s = path
        .to_str()
        .ok_or_else(|| DebBuildError::InvalidPath("payload path is not valid UTF-8".to_owned()))?;
    let stripped = s.strip_prefix('/').ok_or_else(|| {
        DebBuildError::InvalidPath(format!("payload path {s:?} must start with '/'"))
    })?;
    Ok(format!("./{stripped}"))
}

fn validate_sha256_hex(hex: &str) -> Result<(), DebBuildError> {
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(DebBuildError::InvalidManifest(format!(
            "invalid SHA-256 digest {hex:?}: must be 64 lowercase hex characters"
        )));
    }
    Ok(())
}

fn validate_manifest_deb_path(path: &Path) -> Result<(), DebBuildError> {
    let Some(s) = path.to_str() else {
        return Err(DebBuildError::InvalidManifest(
            "artifact path is not valid UTF-8".to_owned(),
        ));
    };
    if !path.is_absolute() || !s.starts_with('/') || s.contains("//") || s.contains("..") {
        return Err(DebBuildError::InvalidManifest(format!(
            "invalid bundle artifact path {s:?}"
        )));
    }
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::Normal(_) => {}
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(DebBuildError::InvalidManifest(format!(
                    "invalid bundle artifact path {s:?}"
                )));
            }
        }
    }
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(DebBuildError::InvalidManifest(format!(
            "invalid bundle artifact path {s:?}"
        )));
    };
    let Some(stem) = file_name.strip_suffix(".deb") else {
        return Err(DebBuildError::InvalidManifest(format!(
            "bundle artifact path {s:?} must end with '.deb'"
        )));
    };
    if stem.is_empty() || stem.starts_with('-') || stem.starts_with('.') {
        return Err(DebBuildError::InvalidManifest(format!(
            "invalid bundle artifact filename {file_name:?}"
        )));
    }
    Ok(())
}

fn validate_output_deb_path(path: &Path) -> Result<(), DebBuildError> {
    let Some(s) = path.to_str() else {
        return Err(DebBuildError::InvalidPath(
            "output .deb path is not valid UTF-8".to_owned(),
        ));
    };
    if !path.is_absolute()
        || s.contains('\0')
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(DebBuildError::InvalidPath(format!(
            "output .deb path {s:?} must be a clean absolute path"
        )));
    }
    if !s.ends_with(".deb") {
        return Err(DebBuildError::InvalidPath(format!(
            "output path {s:?} must end with '.deb'"
        )));
    }
    Ok(())
}

fn write_file_atomic_0644(dest: &Path, bytes: &[u8]) -> Result<(), DebBuildError> {
    let parent = dest.parent().ok_or_else(|| DebBuildError::Io {
        path: dest.to_path_buf(),
        detail: "destination has no parent directory".to_owned(),
    })?;
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".debbuild-tmp-{}-{seq}", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| DebBuildError::Io {
            path: tmp.clone(),
            detail: e.to_string(),
        })?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(DebBuildError::Io {
            path: tmp,
            detail: e.to_string(),
        });
    }
    drop(f);
    if let Err(e) = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644)) {
        let _ = fs::remove_file(&tmp);
        return Err(DebBuildError::Io {
            path: tmp,
            detail: e.to_string(),
        });
    }
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(DebBuildError::Io {
            path: dest.to_path_buf(),
            detail: e.to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::footprint::{self, EntryKind, FootprintVerdict};
    use crate::runner::{Output, SystemRunner};
    use crate::testkit::TempDir;
    use std::io;
    use std::os::unix::fs::MetadataExt;
    use std::sync::Mutex;

    #[test]
    fn ar_archive_header_and_even_padding_are_exact() {
        let ar = build_ar_archive(&[
            ArMember {
                name: "debian-binary",
                mtime: 0,
                mode: 0o100644,
                data: b"2.0\n",
            },
            ArMember {
                name: "odd.bin",
                mtime: 123,
                mode: 0o100644,
                data: b"abc",
            },
            ArMember {
                name: "even.bin",
                mtime: 456,
                mode: 0o100644,
                data: b"wxyz",
            },
        ])
        .expect("build ar");

        assert!(ar.starts_with(b"!<arch>\n"));
        // 8 (magic) + 60 + 4 + 60 + 3 + 1 (pad) + 60 + 4 = 200
        assert_eq!(ar.len(), 200);
        // Check odd-member newline padding byte right before third header.
        assert_eq!(ar[8 + 60 + 4 + 60 + 3], b'\n');
        assert_eq!(
            &ar[8 + 60 + 4 + 60 + 4..8 + 60 + 4 + 60 + 4 + 8],
            b"even.bin"
        );
    }

    #[test]
    fn ar_rejects_oversized_or_invalid_member_names() {
        let err = build_ar_archive(&[ArMember {
            name: "this-name-is-way-too-long",
            mtime: 0,
            mode: 0o100644,
            data: b"x",
        }])
        .expect_err("long name must fail");
        assert!(matches!(err, DebBuildError::ArchiveFormat(_)));

        let err2 = build_ar_archive(&[ArMember {
            name: "bad name",
            mtime: 0,
            mode: 0o100644,
            data: b"x",
        }])
        .expect_err("space in name must fail");
        assert!(matches!(err2, DebBuildError::ArchiveFormat(_)));
    }

    #[test]
    fn package_name_and_architecture_validation() {
        assert!(PackageName::parse("linux-image-7.3.5-2-cachyos-norse").is_ok());
        assert!(PackageName::parse("cachyos-nvidia-libs-norse").is_ok());
        assert!(PackageName::parse("a").is_err());
        assert!(PackageName::parse("-bad").is_err());
        assert!(PackageName::parse("BadUpper").is_err());
        assert!(PackageName::parse("bad_underscore").is_err());

        assert_eq!(Architecture::amd64().as_str(), "amd64");
        assert_eq!(Architecture::i386().as_str(), "i386");
        assert_eq!(Architecture::all().as_str(), "all");
        assert!(Architecture::parse("arm64").is_ok());
        assert!(Architecture::parse("").is_err());
        assert!(Architecture::parse("-amd64").is_err());
        assert!(Architecture::parse("AMD64").is_err());
    }

    #[test]
    fn spec_refuses_traversal_unsafe_modes_arch_metadata_and_injection() {
        let pkg = PackageName::parse("example-pkg").expect("name");
        assert!(
            DebPackageSpec::new(
                pkg.clone(),
                "1.0-1",
                Architecture::amd64(),
                "Maintainer <root@localhost>\nInjected: yes",
                "Short desc",
            )
            .is_err()
        );
        assert!(
            DebPackageSpec::new(
                pkg.clone(),
                "not-a-digit",
                Architecture::amd64(),
                "Maintainer <root@localhost>",
                "Short desc",
            )
            .is_err()
        );

        let mut spec = DebPackageSpec::new(
            pkg,
            "1.0-1",
            Architecture::amd64(),
            "debian-update local repackager <root@localhost>",
            "Test package",
        )
        .expect("spec");

        // Traversal refusal
        assert!(matches!(
            spec.add_file("/usr/../etc/passwd", b"x".to_vec(), 0o644),
            Err(DebBuildError::InvalidPath(_))
        ));
        assert!(matches!(
            spec.add_file("relative/path", b"x".to_vec(), 0o644),
            Err(DebBuildError::InvalidPath(_))
        ));
        // Arch metadata refusal
        assert!(matches!(
            spec.add_file("/.PKGINFO", b"pkgname = x".to_vec(), 0o644),
            Err(DebBuildError::InvalidPath(_))
        ));
        assert!(matches!(
            spec.add_file("/.MTREE", b"x".to_vec(), 0o644),
            Err(DebBuildError::InvalidPath(_))
        ));
        // Unsafe modes (setuid, setgid, world-writable)
        assert!(matches!(
            spec.add_file("/usr/bin/helper", b"x".to_vec(), 0o4755),
            Err(DebBuildError::UnsafeMode { .. })
        ));
        assert!(matches!(
            spec.add_file("/usr/bin/helper", b"x".to_vec(), 0o2755),
            Err(DebBuildError::UnsafeMode { .. })
        ));
        assert!(matches!(
            spec.add_file("/usr/share/foo", b"x".to_vec(), 0o666),
            Err(DebBuildError::UnsafeMode { .. })
        ));
        // Symlink escaping `/`
        assert!(matches!(
            spec.add_symlink("/usr/bin/badlink", "../../../../etc/shadow"),
            Err(DebBuildError::InvalidPath(_))
        ));
    }

    #[test]
    fn installed_size_and_control_rendering_are_deterministic() {
        let pkg = PackageName::parse("norse-test-pkg").expect("pkg");
        let mut spec = DebPackageSpec::new(
            pkg,
            "7.3.5-2norse1",
            Architecture::amd64(),
            "debian-update local repackager <root@localhost>",
            "Deterministic test package",
        )
        .expect("spec");
        spec.section = "misc".to_owned();
        spec.depends = Some("libc6 (>= 2.38)".to_owned());
        spec.description_long = vec![
            "Built locally without root privileges.".to_owned(),
            String::new(),
            "Second paragraph.".to_owned(),
        ];
        spec.add_file("/usr/share/norse-test/data.bin", vec![0u8; 2500], 0o644)
            .expect("file"); // ceil(2500/1024) = 3 KiB
        spec.add_symlink("/usr/share/norse-test/link", "data.bin")
            .expect("symlink"); // +1 KiB

        assert_eq!(spec.installed_size_kib(), 4);
        let control = spec.render_control().expect("control");
        assert!(control.contains("Package: norse-test-pkg\n"));
        assert!(control.contains("Version: 7.3.5-2norse1\n"));
        assert!(control.contains("Architecture: amd64\n"));
        assert!(control.contains("Installed-Size: 4\n"));
        assert!(control.contains("Depends: libc6 (>= 2.38)\n"));
        assert!(control.contains(" .\n Second paragraph.\n"));
    }

    struct MockZstdRunner {
        calls: Mutex<Vec<Cmd>>,
    }

    impl MockZstdRunner {
        fn new() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl CommandRunner for MockZstdRunner {
        fn run(&self, cmd: &Cmd) -> io::Result<Output> {
            let mut calls = self.calls.lock().expect("lock");
            let idx = calls.len();
            calls.push(cmd.clone());
            Ok(Output {
                code: Some(0),
                stdout: if idx == 0 {
                    b"FAKEZST_CONTROL".to_vec()
                } else {
                    b"FAKEZST_DATA".to_vec()
                },
                stderr: Vec::new(),
                timed_out: false,
            })
        }
    }

    #[test]
    fn zstd_compression_command_uses_runner_cleanly() {
        let tmp = TempDir::new("debbuild-zstd").expect("tmp");
        let pkg = PackageName::parse("zstd-test-pkg").expect("pkg");
        let mut spec = DebPackageSpec::new(
            pkg,
            "1.0-1",
            Architecture::amd64(),
            "debian-update local repackager <root@localhost>",
            "Zstd runner test",
        )
        .expect("spec");
        spec.add_file("/usr/share/zstd-test/hello.txt", b"hello\n".to_vec(), 0o644)
            .expect("file");

        let runner = MockZstdRunner::new();
        let deb = spec
            .build_deb_bytes(&runner, tmp.path(), TarCompression::Zstd)
            .expect("build zstd deb");
        assert!(deb.starts_with(AR_MAGIC));
        let deb_str = String::from_utf8_lossy(&deb);
        assert!(deb_str.contains("debian-binary"));
        assert!(deb_str.contains("control.tar.zst"));
        assert!(deb_str.contains("data.tar.zst"));

        let calls = runner.calls.lock().expect("lock");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].program, ZSTD_BIN);
        assert_eq!(&calls[0].args[..3], &["-q", "-c", "--"]);
        assert_eq!(calls[1].program, ZSTD_BIN);
    }

    #[test]
    fn write_bundle_manifest_matches_helper_schema_and_sha256() {
        let tmp = TempDir::new("debbuild-manifest").expect("tmp");
        let deb_path = tmp.path().join("norse-example_1.0-1_amd64.deb");
        let payload = b"!<arch>\nfake-deb-payload";
        fs::write(&deb_path, payload).expect("write deb");
        let expected_deb_sha = sha256_bytes(payload);
        assert_eq!(expected_deb_sha.len(), 64);

        let (file_sha, file_len) = sha256_file(&deb_path, 1024).expect("sha256_file");
        assert_eq!(file_sha, expected_deb_sha);
        assert_eq!(file_len, payload.len() as u64);

        let manifest_path = tmp.path().join("bundle-manifest.json");
        let written = write_bundle_manifest(
            &manifest_path,
            &[BundleArtifactEntry {
                path: deb_path.clone(),
                sha256: expected_deb_sha.clone(),
            }],
        )
        .expect("write manifest");

        assert_eq!(written.artifact_count, 1);
        assert_eq!(written.sha256.len(), 64);
        let meta = fs::symlink_metadata(&manifest_path).expect("meta");
        assert_eq!(meta.mode() & 0o777, 0o644);

        let raw = fs::read_to_string(&manifest_path).expect("read manifest");
        assert_eq!(sha256_bytes(raw.as_bytes()), written.sha256);

        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        let obj = parsed.as_object().expect("top-level object");
        assert_eq!(obj.len(), 2);
        assert_eq!(obj.get("schema").and_then(|v| v.as_u64()), Some(1));
        let artifacts = obj
            .get("artifacts")
            .and_then(|v| v.as_array())
            .expect("artifacts array");
        assert_eq!(artifacts.len(), 1);
        let first = artifacts[0].as_object().expect("artifact object");
        assert_eq!(first.len(), 2);
        assert_eq!(
            first.get("path").and_then(|v| v.as_str()),
            deb_path.to_str()
        );
        assert_eq!(
            first.get("sha256").and_then(|v| v.as_str()),
            Some(expected_deb_sha.as_str())
        );

        // Reject invalid artifact paths and bad hashes.
        assert!(
            render_bundle_manifest(&[]).is_err(),
            "empty artifacts must be rejected"
        );
        assert!(
            render_bundle_manifest(&[BundleArtifactEntry {
                path: PathBuf::from("/tmp/not-a-deb.txt"),
                sha256: expected_deb_sha.clone(),
            }])
            .is_err()
        );
        assert!(
            render_bundle_manifest(&[BundleArtifactEntry {
                path: deb_path,
                sha256: "INVALID".to_owned(),
            }])
            .is_err()
        );
    }

    #[test]
    fn real_dpkg_deb_verifies_built_deb_with_gzip_and_xz_and_long_pax_path() {
        let dpkg_deb = Path::new("/usr/bin/dpkg-deb");
        if !dpkg_deb.exists() {
            return;
        }

        let tmp = TempDir::new("debbuild-real-dpkg").expect("tmp");
        let pkg = PackageName::parse("norse-debbuild-smoke").expect("pkg");
        let mut spec = DebPackageSpec::new(
            pkg,
            "1.2.3-1norse1",
            Architecture::amd64(),
            "debian-update local repackager <root@localhost>",
            "Unprivileged pure-Rust .deb smoke test",
        )
        .expect("spec");
        spec.section = "misc".to_owned();
        spec.depends = Some("base-files".to_owned());
        spec.description_long = vec!["Generated by debian-update-core::debbuild.".to_owned()];
        spec.add_script(MaintainerScript::PostInst, "#!/bin/sh\nset -eu\nexit 0\n")
            .expect("postinst");
        spec.add_file(
            "/usr/share/norse-debbuild-smoke/hello.txt",
            b"hello from pure rust deb builder\n".to_vec(),
            0o644,
        )
        .expect("hello file");
        spec.add_file(
            "/usr/bin/norse-debbuild-smoke",
            b"#!/bin/sh\necho ok\n".to_vec(),
            0o755,
        )
        .expect("bin file");
        spec.add_symlink(
            "/usr/share/norse-debbuild-smoke/hello-link.txt",
            "hello.txt",
        )
        .expect("symlink");

        // Long path (> 100 bytes) to exercise POSIX.1-2001 PAX extended header encoding.
        let long_path = "/usr/share/norse-debbuild-smoke/very/deeply/nested/directory/structure/that/exceeds/one/hundred/bytes/payload.txt";
        assert!(long_path.len() > 100);
        spec.add_file(long_path, b"pax-verified\n".to_vec(), 0o644)
            .expect("long path file");

        let runner = SystemRunner;

        for (ext, compression) in [("gz", TarCompression::Gzip), ("xz", TarCompression::Xz)] {
            let deb_path = tmp.path().join(format!(
                "norse-debbuild-smoke_1.2.3-1norse1_{ext}_amd64.deb"
            ));
            let built = spec
                .write_deb(&runner, &deb_path, compression)
                .expect("write_deb");
            assert_eq!(built.sha256.len(), 64);
            assert!(built.bytes > 100);
            assert!(built.installed_size_kib >= 3);

            // Verify metadata directly with /usr/bin/dpkg-deb --info
            let info_cmd = Cmd::parsed("/usr/bin/dpkg-deb").args([
                "--info",
                "--",
                deb_path.to_str().expect("utf8"),
            ]);
            let info_out = runner.run(&info_cmd).expect("run dpkg-deb --info");
            assert!(
                info_out.success(),
                "dpkg-deb --info failed ({ext}): {}",
                info_out.stderr_text()
            );
            let info_text = info_out.stdout_text();
            assert!(
                info_text.contains("Package: norse-debbuild-smoke"),
                "{info_text}"
            );
            assert!(info_text.contains("Version: 1.2.3-1norse1"), "{info_text}");
            assert!(info_text.contains("Architecture: amd64"), "{info_text}");
            assert!(info_text.contains("Installed-Size:"), "{info_text}");
            assert!(info_text.contains("postinst"), "{info_text}");

            // Verify contents directly with /usr/bin/dpkg-deb -c
            let list_cmd = Cmd::parsed("/usr/bin/dpkg-deb").args([
                "-c",
                "--",
                deb_path.to_str().expect("utf8"),
            ]);
            let list_out = runner.run(&list_cmd).expect("run dpkg-deb -c");
            assert!(
                list_out.success(),
                "dpkg-deb -c failed ({ext}): {}",
                list_out.stderr_text()
            );
            let list_text = list_out.stdout_text();
            let entries =
                footprint::parse_dpkg_deb_contents(&list_text).expect("parse dpkg-deb -c output");

            // Every entry must be normalized to root/root.
            for entry in &entries {
                assert_eq!(entry.owner, "root/root", "unexpected owner on {entry:?}");
            }
            assert!(entries.iter().any(|e| {
                e.path == Path::new("/usr/bin/norse-debbuild-smoke")
                    && e.permissions == "-rwxr-xr-x"
                    && e.kind == EntryKind::File
            }));
            assert!(entries.iter().any(|e| {
                e.path == Path::new("/usr/share/norse-debbuild-smoke/hello.txt")
                    && e.permissions == "-rw-r--r--"
                    && e.kind == EntryKind::File
            }));
            assert!(entries.iter().any(|e| {
                e.path == Path::new("/usr/share/norse-debbuild-smoke/hello-link.txt")
                    && e.kind == EntryKind::Symlink("hello.txt".to_owned())
            }));
            assert!(
                entries
                    .iter()
                    .any(|e| { e.path == Path::new(long_path) && e.kind == EntryKind::File })
            );

            // Must also pass Footprint Guard cleanly.
            let verdict = footprint::check_entries(&entries, &BTreeMap::new(), None);
            assert_eq!(verdict, FootprintVerdict::Clean { file_count: 4 });

            // Must also unpack cleanly through real Debian `dpkg --unpack` (proves GNU 'L'/'K'
            // longname compatibility with dpkg's internal tarfn.c, which rejects PAX 'x').
            let dpkg_bin = Path::new("/usr/bin/dpkg");
            if dpkg_bin.exists() {
                let fake_root = tmp.path().join(format!("dpkg-root-{ext}"));
                let admindir = fake_root.join("var/lib/dpkg");
                fs::create_dir_all(admindir.join("info")).expect("mkdir info");
                fs::create_dir_all(admindir.join("updates")).expect("mkdir updates");
                fs::create_dir_all(admindir.join("triggers")).expect("mkdir triggers");
                fs::write(admindir.join("status"), b"").expect("write status");
                fs::write(admindir.join("available"), b"").expect("write available");
                let unpack_cmd = Cmd::parsed("/usr/bin/dpkg")
                    .env("PATH", "/usr/sbin:/sbin:/usr/bin:/bin")
                    .args([
                    "--force-not-root",
                    "--force-depends",
                    "--no-triggers",
                    "--root",
                    fake_root.to_str().expect("utf8"),
                    "--admindir",
                    admindir.to_str().expect("utf8"),
                    "--unpack",
                    "--",
                    deb_path.to_str().expect("utf8"),
                ]);
                let unpack_out = runner.run(&unpack_cmd).expect("run dpkg --unpack");
                assert!(
                    unpack_out.success(),
                    "dpkg --unpack rejected built .deb ({ext}): {}",
                    unpack_out.stderr_text()
                );
                let unpacked_long = fake_root.join(long_path.trim_start_matches('/'));
                assert_eq!(
                    fs::read(&unpacked_long).expect("read unpacked long path"),
                    b"pax-verified\n"
                );
            }

            // Manifest handoff round-trip.
            let manifest_path = tmp.path().join(format!("manifest-{ext}.json"));
            let written =
                write_bundle_manifest(&manifest_path, &[BundleArtifactEntry::from(&built)])
                    .expect("write manifest");
            assert_eq!(written.artifact_count, 1);
            assert_eq!(written.sha256.len(), 64);
        }
    }
}
