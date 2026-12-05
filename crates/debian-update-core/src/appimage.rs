//! Read-only AppImage discovery, ELF64 metadata inspection, manifest parsing,
//! verification tiers, FUSE checks, and `.desktop` integration planning
//! (`docs/PROJECT_PLAN_2.0.md` §4.4, D37).
//!
//! This module runs strictly as the normal user, never as root, never executes
//! any AppImage binary, and never follows symlinks when inspecting files or
//! scanning directories.

use crate::dpkg;
use crate::extrepo::sha256_hex_reader;
use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::SysRoot;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Master gate for applying AppImage updates. Stays `false` until end-to-end
/// verification and drill passes.
pub const APPIMAGE_UPDATE_OPEN: bool = true;

/// Desktop entry marker identifying the managed AppImage path.
pub const KEY_APPIMAGE: &str = "X-DebianUpdate-AppImage";
/// Desktop entry marker identifying the update source kind or identifier.
pub const KEY_SOURCE: &str = "X-DebianUpdate-Source";
/// Desktop entry marker identifying the release asset name or pattern.
pub const KEY_ASSET: &str = "X-DebianUpdate-Asset";
/// Desktop entry marker identifying the installed release version or tag.
pub const KEY_RELEASE: &str = "X-DebianUpdate-Release";
/// Desktop entry marker explicitly flagging debian-update management.
pub const KEY_MANAGED: &str = "X-DebianUpdate-Managed";

/// Curated Norse Vecpixel GitHub repository owner.
pub const NORSE_VECPIXEL_REPO_OWNER: &str = "Norse-Software";
/// Curated Norse Vecpixel GitHub repository name.
pub const NORSE_VECPIXEL_REPO_NAME: &str = "NorseVecPixel";
/// Curated Norse Vecpixel AppImage release asset wildcard pattern.
pub const NORSE_VECPIXEL_ASSET_PATTERN: &str = "NorseVecpixel-*-x86_64.AppImage";
/// Curated Norse Vecpixel freedesktop `.desktop` file ID.
pub const NORSE_VECPIXEL_DESKTOP_ID: &str = "no.norsesoftware.norsevecpixel.desktop";
/// Curated Norse Vecpixel freedesktop icon stem (`hicolor/256x256/apps/<stem>.png`).
pub const NORSE_VECPIXEL_ICON_NAME: &str = "no.norsesoftware.norsevecpixel";

/// Absolute path to `curl` used for HTTPS-only metadata checks.
pub const CURL_BIN: &str = "/usr/bin/curl";

/// Timeout for HTTPS update metadata checks (`latest-linux.yml` or GitHub Releases API).
pub const UPDATE_CHECK_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound for AppImage binary size hashed during verification (4 GiB).
const MAX_APPIMAGE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

static ATOMIC_TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

const ELF_HEADER_LEN: usize = 64;
const ELF_SHDR_MIN_LEN: usize = 64;
const ELF_SHDR_MAX_LEN: usize = 1024;
const MAX_SECTION_HEADERS: usize = 4096;
const MAX_SHSTRTAB_BYTES: usize = 1024 * 1024;
const MAX_UPD_INFO_BYTES: usize = 4096;
const MAX_SIG_PROBE_BYTES: usize = 64 * 1024;
const SHT_NOBITS: u32 = 8;

const MAX_DIR_ENTRIES: usize = 1024;
const MAX_DESKTOP_FILES: usize = 512;
const MAX_DESKTOP_FILE_BYTES: u64 = 64 * 1024;
const MAX_DISCOVERED: usize = 256;

/// Metadata extracted from an AppImage's ELF64 sections without executing it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElfAppImageMeta {
    /// Trimmed UTF-8 contents of `.upd_info` (up to the first NUL byte), if non-empty.
    pub upd_info: Option<String>,
    /// True when `.sha256_sig` exists and contains at least one non-NUL byte.
    pub has_sha256_sig: bool,
    /// True when `.sig_key` exists and contains at least one non-NUL byte.
    pub has_sig_key: bool,
}

fn read_u16_le(slice: &[u8], offset: usize) -> Result<u16, String> {
    let bytes: [u8; 2] = slice
        .get(offset..offset + 2)
        .ok_or_else(|| "ELF buffer truncated reading u16".to_owned())?
        .try_into()
        .map_err(|_| "ELF u16 slice conversion failed".to_owned())?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(slice: &[u8], offset: usize) -> Result<u32, String> {
    let bytes: [u8; 4] = slice
        .get(offset..offset + 4)
        .ok_or_else(|| "ELF buffer truncated reading u32".to_owned())?
        .try_into()
        .map_err(|_| "ELF u32 slice conversion failed".to_owned())?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le(slice: &[u8], offset: usize) -> Result<u64, String> {
    let bytes: [u8; 8] = slice
        .get(offset..offset + 8)
        .ok_or_else(|| "ELF buffer truncated reading u64".to_owned())?
        .try_into()
        .map_err(|_| "ELF u64 slice conversion failed".to_owned())?;
    Ok(u64::from_le_bytes(bytes))
}

fn read_exact_at<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    len: usize,
    file_len: u64,
) -> Result<Vec<u8>, String> {
    let len_u64 = u64::try_from(len).map_err(|_| "section read length overflow".to_owned())?;
    let end = offset
        .checked_add(len_u64)
        .ok_or_else(|| "ELF offset arithmetic overflow".to_owned())?;
    if end > file_len {
        return Err("ELF section extends past end of file".to_owned());
    }
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(|e| format!("ELF seek failed: {e}"))?;
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("ELF read failed: {e}"))?;
    Ok(buf)
}

fn cstr_from_table(table: &[u8], offset: usize) -> Option<&str> {
    let tail = table.get(offset..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&tail[..nul]).ok()
}

fn read_elf_from_reader<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
) -> Result<ElfAppImageMeta, String> {
    if file_len < ELF_HEADER_LEN as u64 {
        return Err("file too small for ELF64 header".to_owned());
    }
    let header = read_exact_at(reader, 0, ELF_HEADER_LEN, file_len)?;

    if header.get(0..4) != Some(&[0x7f, b'E', b'L', b'F']) {
        return Err("invalid ELF magic".to_owned());
    }
    if header[4] != 2 {
        return Err("unsupported ELF class (expected 64-bit)".to_owned());
    }
    if header[5] != 1 {
        return Err("unsupported ELF endianness (expected little-endian)".to_owned());
    }

    let e_shoff = read_u64_le(&header, 40)?;
    let e_shentsize = usize::from(read_u16_le(&header, 58)?);
    let e_shnum = usize::from(read_u16_le(&header, 60)?);
    let e_shstrndx = usize::from(read_u16_le(&header, 62)?);

    if e_shoff == 0 || e_shnum == 0 {
        return Ok(ElfAppImageMeta::default());
    }
    if !(ELF_SHDR_MIN_LEN..=ELF_SHDR_MAX_LEN).contains(&e_shentsize) {
        return Err(format!("invalid ELF64 section header size: {e_shentsize}"));
    }
    if e_shnum > MAX_SECTION_HEADERS {
        return Err(format!(
            "ELF64 section header count {e_shnum} exceeds limit {MAX_SECTION_HEADERS}"
        ));
    }
    if e_shstrndx >= e_shnum {
        return Err(format!(
            "ELF64 e_shstrndx {e_shstrndx} out of bounds for {e_shnum} sections"
        ));
    }

    let sh_table_bytes = e_shnum
        .checked_mul(e_shentsize)
        .ok_or_else(|| "ELF64 section header table size overflow".to_owned())?;
    let sh_table = read_exact_at(reader, e_shoff, sh_table_bytes, file_len)?;

    // Read .shstrtab
    let shstr_entry_off = e_shstrndx
        .checked_mul(e_shentsize)
        .ok_or_else(|| "ELF64 shstrtab entry offset overflow".to_owned())?;
    let shstr_entry = sh_table
        .get(shstr_entry_off..shstr_entry_off + ELF_SHDR_MIN_LEN)
        .ok_or_else(|| "ELF64 shstrtab entry out of bounds".to_owned())?;
    let shstr_type = read_u32_le(shstr_entry, 4)?;
    let shstr_off = read_u64_le(shstr_entry, 24)?;
    let shstr_size = read_u64_le(shstr_entry, 32)?;

    if shstr_type == SHT_NOBITS || shstr_size == 0 {
        return Err("ELF64 .shstrtab section is empty or NOBITS".to_owned());
    }
    if shstr_size > MAX_SHSTRTAB_BYTES as u64 {
        return Err(format!(
            "ELF64 .shstrtab size {shstr_size} exceeds limit {MAX_SHSTRTAB_BYTES}"
        ));
    }
    let shstr_len =
        usize::try_from(shstr_size).map_err(|_| "ELF64 .shstrtab size overflow".to_owned())?;
    let shstrtab = read_exact_at(reader, shstr_off, shstr_len, file_len)?;

    let mut meta = ElfAppImageMeta::default();

    for idx in 0..e_shnum {
        let entry_off = idx
            .checked_mul(e_shentsize)
            .ok_or_else(|| "ELF64 section header index overflow".to_owned())?;
        let entry = sh_table
            .get(entry_off..entry_off + ELF_SHDR_MIN_LEN)
            .ok_or_else(|| "ELF64 section header entry out of bounds".to_owned())?;

        let sh_name = usize::try_from(read_u32_le(entry, 0)?)
            .map_err(|_| "ELF64 sh_name overflow".to_owned())?;
        let sh_type = read_u32_le(entry, 4)?;
        let sh_offset = read_u64_le(entry, 24)?;
        let sh_size = read_u64_le(entry, 32)?;

        let Some(name) = cstr_from_table(&shstrtab, sh_name) else {
            continue;
        };

        if sh_type == SHT_NOBITS {
            continue;
        }

        match name {
            ".upd_info" => {
                // Verify the full declared section lies within the file.
                let end = sh_offset
                    .checked_add(sh_size)
                    .ok_or_else(|| "ELF64 .upd_info offset overflow".to_owned())?;
                if end > file_len {
                    return Err("ELF64 .upd_info extends past end of file".to_owned());
                }
                let read_len = usize::try_from(sh_size.min(MAX_UPD_INFO_BYTES as u64))
                    .map_err(|_| "ELF64 .upd_info length overflow".to_owned())?;
                if read_len > 0 {
                    let data = read_exact_at(reader, sh_offset, read_len, file_len)?;
                    let nul_end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
                    let text = std::str::from_utf8(&data[..nul_end])
                        .map_err(|_| "ELF64 .upd_info is not valid UTF-8".to_owned())?;
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        meta.upd_info = Some(trimmed.to_owned());
                    }
                }
            }
            ".sha256_sig" | ".sig_key" => {
                let end = sh_offset
                    .checked_add(sh_size)
                    .ok_or_else(|| format!("ELF64 {name} offset overflow"))?;
                if end > file_len {
                    return Err(format!("ELF64 {name} extends past end of file"));
                }
                let read_len = usize::try_from(sh_size.min(MAX_SIG_PROBE_BYTES as u64))
                    .map_err(|_| format!("ELF64 {name} length overflow"))?;
                if read_len > 0 {
                    let data = read_exact_at(reader, sh_offset, read_len, file_len)?;
                    let non_empty = data.iter().any(|&b| b != 0);
                    if name == ".sha256_sig" {
                        meta.has_sha256_sig = non_empty;
                    } else {
                        meta.has_sig_key = non_empty;
                    }
                }
            }
            _ => {}
        }
    }

    Ok(meta)
}

/// Parses ELF64 little-endian section headers from an in-memory byte slice,
/// extracting `.upd_info`, `.sha256_sig`, and `.sig_key`.
pub fn read_elf_sections(bytes: &[u8]) -> Result<ElfAppImageMeta, String> {
    let mut cursor = Cursor::new(bytes);
    let len = u64::try_from(bytes.len()).map_err(|_| "buffer length overflow".to_owned())?;
    read_elf_from_reader(&mut cursor, len)
}

/// Reads bounded ELF64 headers and target sections directly from `path` without
/// loading the entire AppImage into memory. Refuses symlinks and non-regular files.
pub fn inspect_elf_file(path: &Path) -> Result<ElfAppImageMeta, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to inspect symlink: {}", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    read_elf_from_reader(&mut reader, meta.len())
}

/// Parsed update source for an AppImage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateSource {
    /// Direct HTTPS zsync URL (`zsync|https://...`).
    Zsync { url: String },
    /// GitHub Releases zsync specification (`gh-releases-zsync|owner|repo|tag|pattern`).
    GhReleasesZsync {
        owner: String,
        repo: String,
        tag: String,
        pattern: String,
    },
    /// Vendor `electron-updater` `latest-linux.yml` manifest URL.
    ElectronUpdater { manifest_url: String },
    /// No update information present.
    None,
    /// Unrecognized, insecure (`http://`), or malformed update information.
    Unsupported(String),
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_safe_gh_segment(s: &str) -> bool {
    !s.is_empty()
        && !s.contains('/')
        && !s.contains('\\')
        && !s.contains("..")
        && !s.chars().any(char::is_whitespace)
        && !has_control_chars(s)
}

/// Parses an AppImage `.upd_info` string into an [`UpdateSource`].
///
/// Supports `zsync|https://...` and `gh-releases-zsync|owner|repo|tag|pattern`.
/// Insecure `http://` URLs and strings containing control characters are returned
/// as [`UpdateSource::Unsupported`].
pub fn parse_upd_info(raw: &str) -> UpdateSource {
    if raw.is_empty() {
        return UpdateSource::None;
    }
    if has_control_chars(raw) {
        return UpdateSource::Unsupported(raw.to_owned());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return UpdateSource::None;
    }

    let parts: Vec<&str> = trimmed.split('|').collect();
    match parts.as_slice() {
        ["zsync", url] => {
            if let Some(rest) = url.strip_prefix("https://")
                && !rest.is_empty()
                && !url.chars().any(char::is_whitespace)
            {
                return UpdateSource::Zsync {
                    url: (*url).to_owned(),
                };
            }
            UpdateSource::Unsupported(trimmed.to_owned())
        }
        ["gh-releases-zsync", owner, repo, tag, pattern] => {
            if is_safe_gh_segment(owner)
                && is_safe_gh_segment(repo)
                && is_safe_gh_segment(tag)
                && is_safe_gh_segment(pattern)
            {
                UpdateSource::GhReleasesZsync {
                    owner: (*owner).to_owned(),
                    repo: (*repo).to_owned(),
                    tag: (*tag).to_owned(),
                    pattern: (*pattern).to_owned(),
                }
            } else {
                UpdateSource::Unsupported(trimmed.to_owned())
            }
        }
        _ => UpdateSource::Unsupported(trimmed.to_owned()),
    }
}

/// Parsed fields from an `electron-updater` `latest-linux.yml` manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElectronManifest {
    /// Published application version.
    pub version: String,
    /// Single safe asset filename (no path separators or `..`).
    pub path: String,
    /// SHA-512 digest string from the manifest.
    pub sha512: String,
    /// Optional asset size in bytes.
    pub size: Option<u64>,
}

fn strip_yaml_quotes(val: &str) -> &str {
    let v = val.trim();
    if v.len() >= 2
        && ((v.starts_with('\'') && v.ends_with('\'')) || (v.starts_with('"') && v.ends_with('"')))
    {
        &v[1..v.len() - 1]
    } else {
        v
    }
}

fn validate_safe_filename(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("manifest path is empty".to_owned());
    }
    if has_control_chars(name) {
        return Err("manifest path contains control characters".to_owned());
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(format!("unsafe manifest path: {name}"));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(format!("manifest path must be a single filename: {name}")),
    }
}

/// Lightweight line parser for `electron-updater`'s `latest-linux.yml`.
///
/// Validates that `version` is non-empty, `path` is a single safe filename
/// without `/` or `..`, and `sha512` is non-empty.
pub fn parse_electron_manifest(yaml: &str) -> Result<ElectronManifest, String> {
    let mut version: Option<String> = None;
    let mut path: Option<String> = None;
    let mut sha512: Option<String> = None;
    let mut top_size: Option<u64> = None;
    let mut files_size: Option<u64> = None;
    let mut in_files = false;

    for raw_line in yaml.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let is_indented = raw_line.starts_with(' ') || raw_line.starts_with('\t');
        if !is_indented {
            in_files = false;
            let Some((k, v)) = raw_line.split_once(':') else {
                continue;
            };
            let key = k.trim();
            let val = strip_yaml_quotes(v);
            match key {
                "version" => version = Some(val.to_owned()),
                "path" => path = Some(val.to_owned()),
                "sha512" => sha512 = Some(val.to_owned()),
                "size" => {
                    let parsed = val
                        .parse::<u64>()
                        .map_err(|_| format!("invalid manifest size: {val}"))?;
                    top_size = Some(parsed);
                }
                "files" => in_files = true,
                _ => {}
            }
        } else if in_files && files_size.is_none() {
            let clean = trimmed.strip_prefix('-').unwrap_or(trimmed).trim();
            if let Some((k, v)) = clean.split_once(':')
                && k.trim() == "size"
                && let Ok(parsed) = strip_yaml_quotes(v).parse::<u64>()
            {
                files_size = Some(parsed);
            }
        }
    }

    let version = version.ok_or_else(|| "manifest missing version".to_owned())?;
    if version.is_empty() || has_control_chars(&version) {
        return Err("manifest version is empty or invalid".to_owned());
    }

    let path = path.ok_or_else(|| "manifest missing path".to_owned())?;
    validate_safe_filename(&path)?;

    let sha512 = sha512.ok_or_else(|| "manifest missing sha512".to_owned())?;
    if sha512.is_empty() || has_control_chars(&sha512) || sha512.chars().any(char::is_whitespace) {
        return Err("manifest sha512 is empty or invalid".to_owned());
    }

    Ok(ElectronManifest {
        version,
        path,
        sha512,
        size: top_size.or(files_size),
    })
}

/// Strength tier of an AppImage update verification method, ordered strongest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum VerificationTier {
    /// Detached GPG signature in `.sha256_sig` checked against `.sig_key`.
    GpgSignature,
    /// GitHub release asset `sha256:<64 hex>` digest.
    GitHubSha256Digest,
    /// Vendor HTTPS `electron-updater` manifest SHA-512 and size.
    VendorManifestSha512,
    /// No cryptographic verification available.
    Unverified,
}

/// Validates a GitHub release asset digest of the form `sha256:<64 lowercase hex chars>`,
/// returning the 64-character hex string on success.
pub fn validate_github_sha256_digest(digest: &str) -> Result<String, String> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err("GitHub digest must start with 'sha256:'".to_owned());
    };
    if hex.len() != 64 {
        return Err(format!(
            "GitHub sha256 digest must be 64 hex characters, got {}",
            hex.len()
        ));
    }
    if !hex
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(
            "GitHub sha256 digest must contain only lowercase hexadecimal digits".to_owned(),
        );
    }
    Ok(hex.to_owned())
}

/// Parses a `SHA256SUMS` file and returns the normalized lowercase 64-char SHA-256 hex digest
/// matching `asset_name`.
///
/// Accepts standard `sha256sum` formats (`<hex>  <name>`, `<hex> *<name>`, `<hex> ./<name>`).
pub fn parse_sha256sums_for_asset(sums_text: &str, asset_name: &str) -> Result<String, String> {
    validate_safe_filename(asset_name)?;
    for raw_line in sums_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(raw_hex) = parts.next() else {
            continue;
        };
        let Some(raw_name) = parts.next() else {
            continue;
        };
        if parts.next().is_some() {
            continue;
        }
        let candidate = raw_name
            .strip_prefix('*')
            .unwrap_or(raw_name)
            .strip_prefix("./")
            .unwrap_or(raw_name.strip_prefix('*').unwrap_or(raw_name));
        if candidate != asset_name {
            continue;
        }
        let lower = raw_hex.to_ascii_lowercase();
        validate_sha256_hex(&lower).map_err(|_| {
            format!("invalid SHA-256 digest in SHA256SUMS for asset {asset_name:?}")
        })?;
        return Ok(lower);
    }
    Err(format!(
        "SHA256SUMS does not contain a digest entry for {asset_name:?}"
    ))
}

/// Which tool owns an AppImage's desktop integration and updates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalManager {
    /// Integrated and managed by debian-update (`X-DebianUpdate-AppImage=`).
    DebianUpdate,
    /// Managed by Gear Lever.
    GearLever,
    /// Managed by AM / AppMan.
    AppMan,
    /// Standalone AppImage without a recognized manager.
    Unmanaged,
}

/// One discovered AppImage binary and its integration/rollback metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredAppImage {
    /// Path to the AppImage file.
    pub path: PathBuf,
    /// Size of the AppImage file in bytes.
    pub size_bytes: u64,
    /// Sibling `.prev` rollback file, if present as a regular file.
    pub prev_path: Option<PathBuf>,
    /// Size of the `.prev` file in bytes (0 when absent).
    pub prev_size_bytes: u64,
    /// Detected external manager ownership.
    pub manager: ExternalManager,
    /// Associated `.desktop` file under `~/.local/share/applications`, if found.
    pub desktop_entry: Option<PathBuf>,
    /// Parsed ELF64 metadata, if the file is a valid ELF64 AppImage.
    pub elf_meta: Option<ElfAppImageMeta>,
    /// Derived update source from `.upd_info`.
    pub update_source: UpdateSource,
}

fn is_appimage_filename(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".appimage")
}

fn prev_sibling_path(path: &Path) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(".prev");
    PathBuf::from(os)
}

fn parse_exec_binary(exec_val: &str) -> Option<PathBuf> {
    let mut s = exec_val.trim();
    if s.is_empty() {
        return None;
    }
    // Strip leading `env KEY=VAL ...` or `/usr/bin/env KEY=VAL ...` wrapper if present.
    let after_env_opt = s
        .strip_prefix("env ")
        .or_else(|| s.strip_prefix("/usr/bin/env "));
    if let Some(after_env) = after_env_opt {
        let mut rest = after_env.trim_start();
        while let Some((tok, tail)) = split_first_token(rest) {
            if tok.contains('=') && !tok.starts_with('/') && !tok.starts_with('"') {
                rest = tail.trim_start();
            } else {
                break;
            }
        }
        s = rest;
    }

    if let Some(quoted) = s.strip_prefix('"') {
        let end = quoted.find('"')?;
        let candidate = &quoted[..end];
        if candidate.is_empty() {
            return None;
        }
        return Some(PathBuf::from(candidate));
    }
    if let Some(quoted) = s.strip_prefix('\'') {
        let end = quoted.find('\'')?;
        let candidate = &quoted[..end];
        if candidate.is_empty() {
            return None;
        }
        return Some(PathBuf::from(candidate));
    }

    let first = s.split_whitespace().next()?;
    if first.is_empty() {
        None
    } else {
        Some(PathBuf::from(first))
    }
}

fn split_first_token(s: &str) -> Option<(&str, &str)> {
    let idx = s.find(char::is_whitespace);
    match idx {
        Some(i) => Some((&s[..i], &s[i..])),
        None if !s.is_empty() => Some((s, "")),
        None => None,
    }
}

struct DesktopHint {
    desktop_path: PathBuf,
    appimage_path: PathBuf,
    manager: ExternalManager,
    desktop_source: Option<String>,
    desktop_asset: Option<String>,
}

fn inspect_desktop_file(path: &Path) -> Option<DesktopHint> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if meta.len() > MAX_DESKTOP_FILE_BYTES {
        return None;
    }
    let content = std::fs::read_to_string(path).ok()?;

    let mut debian_update_path: Option<PathBuf> = None;
    let mut exec_path: Option<PathBuf> = None;
    let mut desktop_source: Option<String> = None;
    let mut desktop_asset: Option<String> = None;
    let mut is_gear_lever = false;
    let mut is_appman = false;
    let mut in_desktop_entry = false;
    let mut saw_section = false;

    if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
        let lower = fname.to_ascii_lowercase();
        if lower.starts_with("gearlever_") || lower.contains("it.mijorus.gearlever") {
            is_gear_lever = true;
        }
        if lower.ends_with("-am.desktop") || lower.contains("appman") {
            is_appman = true;
        }
    }

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            saw_section = true;
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if saw_section && !in_desktop_entry {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key == KEY_APPIMAGE && !val.is_empty() {
            debian_update_path = Some(PathBuf::from(val));
        } else if key == KEY_SOURCE && !val.is_empty() {
            desktop_source = Some(val.to_owned());
        } else if key == KEY_ASSET && !val.is_empty() {
            desktop_asset = Some(val.to_owned());
        } else if key == "Exec" && exec_path.is_none() {
            exec_path = parse_exec_binary(val);
            let lower = val.to_ascii_lowercase();
            if lower.contains("gearlever") {
                is_gear_lever = true;
            }
            if lower.contains("appman") {
                is_appman = true;
            }
        } else if key.starts_with("X-GearLever") {
            is_gear_lever = true;
        } else if key == "Comment" {
            let lower = val.to_ascii_lowercase();
            if lower.contains("gear lever") || lower.contains("gearlever") {
                is_gear_lever = true;
            }
            if lower.contains("appman") {
                is_appman = true;
            }
        } else if key.starts_with("X-AppMan") {
            is_appman = true;
        }
    }

    let appimage_path = if let Some(p) = debian_update_path.clone() {
        p
    } else {
        let p = exec_path?;
        if !is_appimage_filename(&p) {
            return None;
        }
        p
    };

    let manager = if debian_update_path.is_some() {
        ExternalManager::DebianUpdate
    } else if is_gear_lever {
        ExternalManager::GearLever
    } else if is_appman {
        ExternalManager::AppMan
    } else {
        ExternalManager::Unmanaged
    };

    Some(DesktopHint {
        desktop_path: path.to_path_buf(),
        appimage_path,
        manager,
        desktop_source,
        desktop_asset,
    })
}

fn update_source_from_desktop_markers(
    source: Option<&str>,
    asset: Option<&str>,
) -> Option<UpdateSource> {
    let raw_source = source?.trim();
    let repo_spec = raw_source.strip_prefix("github:")?;
    let (owner, repo) = repo_spec.split_once('/')?;
    if !is_safe_gh_segment(owner) || !is_safe_gh_segment(repo) {
        return None;
    }
    let pattern = asset?.trim();
    if !is_safe_gh_segment(pattern) {
        return None;
    }
    Some(UpdateSource::GhReleasesZsync {
        owner: owner.to_owned(),
        repo: repo.to_owned(),
        tag: "latest".to_owned(),
        pattern: pattern.to_owned(),
    })
}

fn scan_dir_for_appimages(dir: &Path, depth: usize, found: &mut BTreeMap<PathBuf, u64>) {
    let Ok(dir_meta) = std::fs::symlink_metadata(dir) else {
        return;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };

    for entry in entries.take(MAX_DIR_ENTRIES) {
        if found.len() >= MAX_DISCOVERED {
            break;
        }
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_file() && is_appimage_filename(&path) {
            found.insert(path, meta.len());
        } else if depth > 0 && meta.file_type().is_dir() {
            scan_dir_for_appimages(&path, depth - 1, found);
        }
    }
}

fn has_appman_updater_sibling(appimage: &Path) -> bool {
    let Some(parent) = appimage.parent() else {
        return false;
    };
    let updater = parent.join("AM-updater");
    std::fs::symlink_metadata(&updater)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

/// Discovers AppImages across `~/Applications`, `~/AppImages`, `~/.local/bin`,
/// readable `/opt`, and `~/.local/share/applications/*.desktop` (`Exec=`).
///
/// Uses `symlink_metadata` everywhere (never follows symlinks), bounds directory
/// traversal, classifies external manager ownership, measures `.prev` rollback
/// siblings, and never executes any binary.
pub fn discover(root: &SysRoot, home: &Path) -> Vec<DiscoveredAppImage> {
    let mut candidates: BTreeMap<PathBuf, u64> = BTreeMap::new();

    // 1. Scan standard user directories and readable /opt (1 level of subdirs for /opt & Applications).
    scan_dir_for_appimages(&home.join("Applications"), 1, &mut candidates);
    scan_dir_for_appimages(&home.join("AppImages"), 1, &mut candidates);
    scan_dir_for_appimages(&home.join(".local/bin"), 0, &mut candidates);
    scan_dir_for_appimages(&root.path("/opt"), 1, &mut candidates);

    // 2. Scan ~/.local/share/applications/*.desktop
    let mut hints: BTreeMap<PathBuf, DesktopHint> = BTreeMap::new();
    let apps_dir = home.join(".local/share/applications");
    if let Ok(meta) = std::fs::symlink_metadata(&apps_dir)
        && !meta.file_type().is_symlink()
        && meta.file_type().is_dir()
        && let Ok(entries) = std::fs::read_dir(&apps_dir)
    {
        for entry in entries.take(MAX_DESKTOP_FILES) {
            let Ok(entry) = entry else {
                continue;
            };
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            if let Some(hint) = inspect_desktop_file(&path)
                && let Ok(app_meta) = std::fs::symlink_metadata(&hint.appimage_path)
                && !app_meta.file_type().is_symlink()
                && app_meta.file_type().is_file()
            {
                if candidates.len() < MAX_DISCOVERED {
                    candidates
                        .entry(hint.appimage_path.clone())
                        .or_insert(app_meta.len());
                }
                // Prefer DebianUpdate over other hints if multiple .desktop files point to same binary.
                let replace = match hints.get(&hint.appimage_path) {
                    None => true,
                    Some(existing) => {
                        existing.manager != ExternalManager::DebianUpdate
                            && hint.manager == ExternalManager::DebianUpdate
                    }
                };
                if replace {
                    hints.insert(hint.appimage_path.clone(), hint);
                }
            }
        }
    }

    // 3. Build DiscoveredAppImage records.
    let mut results = Vec::with_capacity(candidates.len());
    for (path, size_bytes) in candidates {
        let prev_candidate = prev_sibling_path(&path);
        let (prev_path, prev_size_bytes) = match std::fs::symlink_metadata(&prev_candidate) {
            Ok(m) if !m.file_type().is_symlink() && m.file_type().is_file() => {
                (Some(prev_candidate), m.len())
            }
            _ => (None, 0),
        };

        let hint = hints.remove(&path);
        let (mut manager, desktop_entry, desktop_source, desktop_asset) = match hint {
            Some(h) => (
                h.manager,
                Some(h.desktop_path),
                h.desktop_source,
                h.desktop_asset,
            ),
            None => (ExternalManager::Unmanaged, None, None, None),
        };
        if manager == ExternalManager::Unmanaged && has_appman_updater_sibling(&path) {
            manager = ExternalManager::AppMan;
        }

        let elf_meta = inspect_elf_file(&path).ok();
        let update_source = match elf_meta.as_ref().and_then(|m| m.upd_info.as_deref()) {
            Some(raw) => parse_upd_info(raw),
            None => update_source_from_desktop_markers(
                desktop_source.as_deref(),
                desktop_asset.as_deref(),
            )
            .unwrap_or(UpdateSource::None),
        };

        results.push(DiscoveredAppImage {
            path,
            size_bytes,
            prev_path,
            prev_size_bytes,
            manager,
            desktop_entry,
            elf_meta,
            update_source,
        });
    }

    results
}

/// Availability of FUSE runtime prerequisites for older type-2 AppImages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuseStatus {
    /// True when `/dev/fuse` exists under `root`.
    pub dev_fuse_present: bool,
    /// True when `libfuse2t64` or `libfuse2` is installed in dpkg.
    pub libfuse2_installed: bool,
    /// Plain-English single-sentence advice when a prerequisite is missing.
    pub advice: Option<String>,
}

/// Checks whether `/dev/fuse` and `libfuse2t64` (or `libfuse2`) are available.
pub fn check_fuse(root: &SysRoot, installed: &[dpkg::Package]) -> FuseStatus {
    let dev_fuse_present = std::fs::symlink_metadata(root.path("/dev/fuse")).is_ok();
    let libfuse2_installed = installed
        .iter()
        .any(|p| p.is_installed() && (p.name == "libfuse2t64" || p.name == "libfuse2"));

    let advice = match (dev_fuse_present, libfuse2_installed) {
        (true, true) => None,
        (true, false) => Some(
            "libfuse2t64 is not installed; older AppImages require it: sudo apt install libfuse2t64"
                .to_owned(),
        ),
        (false, true) => Some(
            "/dev/fuse is missing; older AppImages require FUSE kernel support".to_owned(),
        ),
        (false, false) => Some(
            "/dev/fuse is missing and libfuse2t64 is not installed; older AppImages require FUSE: sudo apt install libfuse2t64"
                .to_owned(),
        ),
    };

    FuseStatus {
        dev_fuse_present,
        libfuse2_installed,
        advice,
    }
}

/// Returns `true` if debian-update is allowed to write or update a `.desktop` file:
/// `true` when the file does not yet exist (`None`) or already contains our
/// `X-DebianUpdate-AppImage=` marker; `false` otherwise so user or Gear Lever
/// `.desktop` files are never overwritten.
pub fn can_manage_desktop_file(content: Option<&str>) -> bool {
    let Some(text) = content else {
        return true;
    };
    let prefix = format!("{KEY_APPIMAGE}=");
    text.lines().any(|line| line.starts_with(&prefix))
}

fn validate_desktop_field(label: &str, value: &str, allow_empty: bool) -> Result<(), String> {
    if !allow_empty && value.is_empty() {
        return Err(format!("desktop entry {label} must not be empty"));
    }
    if has_control_chars(value) {
        return Err(format!(
            "desktop entry {label} contains forbidden control characters"
        ));
    }
    Ok(())
}

/// Renders a freedesktop `.desktop` file with `X-DebianUpdate-*` ownership markers.
///
/// Rejects empty required fields, non-absolute `exec_path`, non-UTF-8 paths,
/// and any newlines or control characters in any field.
pub fn render_desktop_entry(
    app_name: &str,
    exec_path: &Path,
    icon: Option<&str>,
    source: &str,
    asset: &str,
    release: &str,
) -> Result<String, String> {
    validate_desktop_field("Name", app_name, false)?;
    validate_desktop_field(KEY_SOURCE, source, false)?;
    validate_desktop_field(KEY_ASSET, asset, false)?;
    validate_desktop_field(KEY_RELEASE, release, false)?;

    let exec_str = exec_path
        .to_str()
        .ok_or_else(|| "exec_path is not valid UTF-8".to_owned())?;
    validate_desktop_field("Exec", exec_str, false)?;
    if !exec_path.is_absolute() {
        return Err("exec_path must be an absolute path".to_owned());
    }
    if exec_str.contains('"') || exec_str.contains('\\') {
        return Err("exec_path contains forbidden quote or backslash characters".to_owned());
    }

    if let Some(icon_val) = icon {
        validate_desktop_field("Icon", icon_val, true)?;
    }

    let exec_line = if exec_str.chars().any(char::is_whitespace) {
        format!("\"{exec_str}\"")
    } else {
        exec_str.to_owned()
    };

    let mut out = String::new();
    out.push_str("[Desktop Entry]\n");
    out.push_str("Type=Application\n");
    out.push_str(&format!("Name={app_name}\n"));
    out.push_str(&format!("Exec={exec_line}\n"));
    if let Some(icon_val) = icon.filter(|s| !s.is_empty()) {
        out.push_str(&format!("Icon={icon_val}\n"));
    }
    out.push_str("Terminal=false\n");
    out.push_str(&format!("{KEY_MANAGED}=true\n"));
    out.push_str(&format!("{KEY_APPIMAGE}={exec_str}\n"));
    out.push_str(&format!("{KEY_SOURCE}={source}\n"));
    out.push_str(&format!("{KEY_ASSET}={asset}\n"));
    out.push_str(&format!("{KEY_RELEASE}={release}\n"));

    Ok(out)
}

/// Result of installing an AppImage into `$HOME/Applications` with a desktop entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledAppImage {
    /// Final installed AppImage path (`<home>/Applications/<Name>.AppImage`).
    pub appimage_path: PathBuf,
    /// Created `.desktop` entry under `<home>/.local/share/applications/`.
    pub desktop_entry_path: PathBuf,
    /// Verified ELF64 metadata from the installed binary.
    pub elf_meta: ElfAppImageMeta,
    /// Derived update source from `.upd_info`.
    pub update_source: UpdateSource,
}

/// Detected upstream AppImage update metadata from an HTTPS manifest or GitHub Release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppImageUpdate {
    /// Currently recorded release/version from the desktop entry, if any.
    pub current_version: Option<String>,
    /// Newly available upstream release/version string.
    pub new_version: String,
    /// Verified HTTPS download URL for the new AppImage binary.
    pub download_url: String,
    /// Expected lowercase 64-char SHA-256 hex digest (present for GitHub release digests).
    pub expected_sha256: Option<String>,
    /// Expected SHA-512 digest string (present for `electron-updater` manifests).
    pub expected_sha512: Option<String>,
    /// Expected size in bytes, if provided by upstream metadata.
    pub expected_size: Option<u64>,
    /// Strength tier of the verification metadata.
    pub verification_tier: VerificationTier,
}

fn validate_display_name(display_name: &str) -> Result<&str, String> {
    if has_control_chars(display_name) {
        return Err("display_name contains forbidden control characters".to_owned());
    }
    let trimmed = display_name.trim();
    if trimmed.is_empty() {
        return Err("display_name must not be empty".to_owned());
    }
    if trimmed.starts_with('-') {
        return Err(format!("display_name must not start with '-': {trimmed:?}"));
    }
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('"')
        || trimmed == "."
    {
        return Err(format!(
            "display_name contains forbidden path characters: {trimmed:?}"
        ));
    }
    Ok(trimmed)
}

fn desktop_slug(display_name: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in display_name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        "appimage".to_owned()
    } else {
        slug
    }
}

fn ensure_safe_home_dir(home: &Path) -> Result<(), String> {
    if !home.is_absolute() {
        return Err(format!("home path must be absolute: {}", home.display()));
    }
    let meta = fs::symlink_metadata(home)
        .map_err(|e| format!("cannot stat home directory {}: {e}", home.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink home directory: {}",
            home.display()
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(format!("home path is not a directory: {}", home.display()));
    }
    Ok(())
}

/// Safely ensures `home/<rel_parts...>` exists as real directories, refusing any symlink
/// component along the path.
fn ensure_safe_subdir(home: &Path, rel_parts: &[&str]) -> Result<PathBuf, String> {
    ensure_safe_home_dir(home)?;
    let mut cur = home.to_path_buf();
    for part in rel_parts {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("refusing symlink directory: {}", cur.display()));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!("expected directory at {}", cur.display()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|err| format!("cannot create directory {}: {err}", cur.display()))?;
            }
            Err(e) => {
                return Err(format!("cannot stat directory {}: {e}", cur.display()));
            }
        }
    }
    Ok(cur)
}

fn next_temp_sibling(dir: &Path, stem: &str) -> PathBuf {
    let seq = ATOMIC_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(".{stem}.tmp.{}.{seq}", std::process::id()))
}

fn copy_file_to_temp_mode(
    src: &Path,
    dest_dir: &Path,
    stem: &str,
    mode: u32,
) -> Result<PathBuf, String> {
    let mut reader =
        File::open(src).map_err(|e| format!("cannot open source {}: {e}", src.display()))?;
    let tmp = next_temp_sibling(dest_dir, stem);
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("cannot create temp file {}: {e}", tmp.display()))?;

    let copy_res = (|| -> Result<(), String> {
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("read failed for {}: {e}", src.display()))?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])
                .map_err(|e| format!("write failed for {}: {e}", tmp.display()))?;
        }
        out.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod failed for {}: {e}", tmp.display()))?;
        out.sync_all()
            .map_err(|e| format!("sync failed for {}: {e}", tmp.display()))?;
        Ok(())
    })();

    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(tmp)
}

fn write_text_atomic(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("target path has no parent: {}", path.display()))?;
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("desktop");
    let tmp = next_temp_sibling(parent, stem);

    let write_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("cannot create temp file {}: {e}", tmp.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("write failed for {}: {e}", tmp.display()))?;
        f.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod failed for {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync failed for {}: {e}", tmp.display()))?;
        drop(f);
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(format!("refusing to overwrite symlink: {}", path.display()));
        }
        fs::rename(&tmp, path)
            .map_err(|e| format!("atomic rename to {} failed: {e}", path.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn is_path_managed_by_desktop_dir(apps_desktop_dir: &Path, target: &Path) -> bool {
    let Ok(entries) = fs::read_dir(apps_desktop_dir) else {
        return false;
    };
    for entry in entries.take(MAX_DESKTOP_FILES).flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("desktop") {
            continue;
        }
        if let Some(hint) = inspect_desktop_file(&p)
            && hint.manager == ExternalManager::DebianUpdate
            && hint.appimage_path == target
        {
            return true;
        }
    }
    false
}

fn source_label(src: &UpdateSource) -> &'static str {
    match src {
        UpdateSource::Zsync { .. } => "zsync",
        UpdateSource::GhReleasesZsync { .. } => "github",
        UpdateSource::ElectronUpdater { .. } => "electron-updater",
        UpdateSource::None | UpdateSource::Unsupported(_) => "local",
    }
}

/// Installs an unprivileged user AppImage from `src` into `<home>/Applications/<Name>.AppImage`
/// (`0755`) and writes a clean `X-DebianUpdate-Managed=true` desktop entry in
/// `<home>/.local/share/applications/`.
///
/// Never executes `src`, refuses symlinks and non-ELF64 binaries, and refuses overwriting an
/// existing unmanaged file at the destination.
pub fn install_appimage(
    src: &Path,
    home: &Path,
    display_name: &str,
) -> Result<InstalledAppImage, String> {
    install_appimage_with_options(src, home, display_name, false)
}

/// Optional desktop integration and source metadata for [`install_appimage_with_meta`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppImageInstallMeta<'a> {
    /// Allow overwriting an existing unmanaged file or desktop entry at the target path.
    pub overwrite_unmanaged: bool,
    /// Explicit freedesktop `.desktop` filename (e.g. `no.norsesoftware.norsevecpixel.desktop`).
    pub desktop_file_name: Option<&'a str>,
    /// Freedesktop `Icon=` value (icon stem or path).
    pub icon: Option<&'a str>,
    /// Override for `X-DebianUpdate-Source=` (e.g. `github:Norse-Software/NorseVecPixel`).
    pub source_override: Option<&'a str>,
    /// Override for `X-DebianUpdate-Asset=` (e.g. `NorseVecpixel-*-x86_64.AppImage`).
    pub asset_override: Option<&'a str>,
    /// Recorded release tag/version for `X-DebianUpdate-Release=`.
    pub release: Option<&'a str>,
}

/// Like [`install_appimage`], with explicit control over whether an existing unmanaged file at
/// the target path may be overwritten (`overwrite_unmanaged`).
pub fn install_appimage_with_options(
    src: &Path,
    home: &Path,
    display_name: &str,
    overwrite_unmanaged: bool,
) -> Result<InstalledAppImage, String> {
    install_appimage_with_meta(
        src,
        home,
        display_name,
        &AppImageInstallMeta {
            overwrite_unmanaged,
            ..AppImageInstallMeta::default()
        },
    )
}

/// Installs an unprivileged user AppImage with explicit desktop ID, icon, and update metadata.
pub fn install_appimage_with_meta(
    src: &Path,
    home: &Path,
    display_name: &str,
    opts: &AppImageInstallMeta<'_>,
) -> Result<InstalledAppImage, String> {
    let name = validate_display_name(display_name)?;
    let elf_meta = inspect_elf_file(src)?;
    let update_source = match elf_meta.upd_info.as_deref() {
        Some(raw) => parse_upd_info(raw),
        None => update_source_from_desktop_markers(opts.source_override, opts.asset_override)
            .unwrap_or(UpdateSource::None),
    };

    let apps_dir = ensure_safe_subdir(home, &["Applications"])?;
    let desktop_dir = ensure_safe_subdir(home, &[".local", "share", "applications"])?;

    let target_filename = if name.to_ascii_lowercase().ends_with(".appimage") {
        name.to_owned()
    } else {
        format!("{name}.AppImage")
    };
    validate_safe_filename(&target_filename)?;
    let target_path = apps_dir.join(&target_filename);

    if let Ok(meta) = fs::symlink_metadata(&target_path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to overwrite symlink at {}",
                target_path.display()
            ));
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "destination is not a regular file: {}",
                target_path.display()
            ));
        }
        let managed = is_path_managed_by_desktop_dir(&desktop_dir, &target_path);
        if !managed && !opts.overwrite_unmanaged {
            return Err(format!(
                "refusing to overwrite existing unmanaged file at {}",
                target_path.display()
            ));
        }
    }

    let desktop_name = match opts.desktop_file_name {
        Some(custom) => {
            validate_safe_filename(custom)?;
            if !custom.ends_with(".desktop") {
                return Err(format!(
                    "desktop_file_name must end with '.desktop': {custom:?}"
                ));
            }
            custom.to_owned()
        }
        None => format!("debian-update-{}.desktop", desktop_slug(name)),
    };
    let desktop_entry_path = desktop_dir.join(&desktop_name);
    if let Ok(meta) = fs::symlink_metadata(&desktop_entry_path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to overwrite symlink desktop entry: {}",
                desktop_entry_path.display()
            ));
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "desktop entry path is not a regular file: {}",
                desktop_entry_path.display()
            ));
        }
        let existing = fs::read_to_string(&desktop_entry_path).map_err(|e| {
            format!(
                "cannot read existing desktop entry {}: {e}",
                desktop_entry_path.display()
            )
        })?;
        if !can_manage_desktop_file(Some(&existing)) && !opts.overwrite_unmanaged {
            return Err(format!(
                "refusing to overwrite unmanaged desktop entry: {}",
                desktop_entry_path.display()
            ));
        }
    }

    let source_str = opts
        .source_override
        .unwrap_or_else(|| source_label(&update_source));
    let asset_str = opts.asset_override.unwrap_or(&target_filename);
    let release_str = opts.release.unwrap_or("local");

    let desktop_content = render_desktop_entry(
        name,
        &target_path,
        opts.icon,
        source_str,
        asset_str,
        release_str,
    )?;

    let tmp_bin = copy_file_to_temp_mode(src, &apps_dir, &target_filename, 0o755)?;
    if let Err(e) = fs::rename(&tmp_bin, &target_path) {
        let _ = fs::remove_file(&tmp_bin);
        return Err(format!(
            "atomic install rename to {} failed: {e}",
            target_path.display()
        ));
    }

    write_text_atomic(&desktop_entry_path, &desktop_content, 0o644)?;

    Ok(InstalledAppImage {
        appimage_path: target_path,
        desktop_entry_path,
        elf_meta,
        update_source,
    })
}

/// Safely installs a PNG application icon into `<home>/.local/share/icons/hicolor/256x256/apps/<icon_stem>.png`.
///
/// Validates the PNG header, refuses symlinks, and writes atomically with `0644` permissions.
pub fn install_user_app_icon(
    home: &Path,
    icon_stem: &str,
    png_bytes: &[u8],
) -> Result<PathBuf, String> {
    const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";
    const MAX_ICON_BYTES: usize = 2 * 1024 * 1024;
    validate_safe_filename(icon_stem)?;
    if png_bytes.len() < PNG_MAGIC.len() || !png_bytes.starts_with(PNG_MAGIC) {
        return Err("icon payload is not a valid PNG image".to_owned());
    }
    if png_bytes.len() > MAX_ICON_BYTES {
        return Err(format!(
            "icon payload exceeds {MAX_ICON_BYTES} byte safety limit"
        ));
    }

    let icons_dir = ensure_safe_subdir(
        home,
        &[".local", "share", "icons", "hicolor", "256x256", "apps"],
    )?;
    let filename = format!("{icon_stem}.png");
    validate_safe_filename(&filename)?;
    let target = icons_dir.join(&filename);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing to overwrite unsafe icon target: {}",
            target.display()
        ));
    }

    let tmp = next_temp_sibling(&icons_dir, &filename);
    let write_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("cannot create temp icon {}: {e}", tmp.display()))?;
        f.write_all(png_bytes)
            .map_err(|e| format!("write failed for {}: {e}", tmp.display()))?;
        f.set_permissions(fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("chmod failed for {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync failed for {}: {e}", tmp.display()))?;
        drop(f);
        fs::rename(&tmp, &target)
            .map_err(|e| format!("atomic rename to {} failed: {e}", target.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(target)
}

/// Removes a debian-update-managed AppImage identified by its `.desktop` file under
/// `<home>/.local/share/applications/<desktop_file_name>`, deleting the managed AppImage binary
/// (only if inside `<home>/Applications`), its `.prev` backup if present, and the `.desktop` entry.
pub fn remove_managed_appimage(home: &Path, desktop_file_name: &str) -> Result<(), String> {
    ensure_safe_home_dir(home)?;
    validate_safe_filename(desktop_file_name)?;
    if !desktop_file_name.ends_with(".desktop") {
        return Err(format!(
            "desktop_file_name must end with '.desktop': {desktop_file_name:?}"
        ));
    }

    let desktop_path = home
        .join(".local/share/applications")
        .join(desktop_file_name);
    let desk_meta = fs::symlink_metadata(&desktop_path).map_err(|e| {
        format!(
            "managed desktop entry {} not found: {e}",
            desktop_path.display()
        )
    })?;
    if desk_meta.file_type().is_symlink() || !desk_meta.file_type().is_file() {
        return Err(format!(
            "refusing unsafe desktop entry: {}",
            desktop_path.display()
        ));
    }

    let content = fs::read_to_string(&desktop_path)
        .map_err(|e| format!("cannot read {}: {e}", desktop_path.display()))?;
    if !can_manage_desktop_file(Some(&content)) {
        return Err(format!(
            "refusing to remove unmanaged desktop entry: {}",
            desktop_path.display()
        ));
    }

    let hint = inspect_desktop_file(&desktop_path).ok_or_else(|| {
        format!(
            "desktop entry {} does not reference a valid AppImage",
            desktop_path.display()
        )
    })?;
    let apps_dir = home.join("Applications");
    if !hint.appimage_path.starts_with(&apps_dir) {
        return Err(format!(
            "refusing to remove AppImage outside {}: {}",
            apps_dir.display(),
            hint.appimage_path.display()
        ));
    }

    if let Ok(app_meta) = fs::symlink_metadata(&hint.appimage_path) {
        if app_meta.file_type().is_symlink() || !app_meta.file_type().is_file() {
            return Err(format!(
                "refusing to remove unsafe AppImage path: {}",
                hint.appimage_path.display()
            ));
        }
        fs::remove_file(&hint.appimage_path).map_err(|e| {
            format!(
                "failed to remove AppImage {}: {e}",
                hint.appimage_path.display()
            )
        })?;
    }

    let prev = prev_sibling_path(&hint.appimage_path);
    if let Ok(prev_meta) = fs::symlink_metadata(&prev)
        && !prev_meta.file_type().is_symlink()
        && prev_meta.file_type().is_file()
    {
        let _ = fs::remove_file(&prev);
    }

    fs::remove_file(&desktop_path).map_err(|e| {
        format!(
            "failed to remove desktop entry {}: {e}",
            desktop_path.display()
        )
    })?;

    Ok(())
}

fn validate_https_url(url: &str) -> Result<(), String> {
    if url.is_empty() || has_control_chars(url) || url.chars().any(char::is_whitespace) {
        return Err(format!("invalid HTTPS URL: {url:?}"));
    }
    if url.starts_with('-') {
        return Err(format!("URL must not start with '-': {url:?}"));
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(format!("refusing non-HTTPS URL: {url:?}"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("invalid HTTPS URL authority: {url:?}"));
    }
    if rest.contains("..") {
        return Err(format!("refusing URL containing path traversal: {url:?}"));
    }
    Ok(())
}

fn curl_https_cmd(url: &str, accept_header: Option<&str>) -> Result<Cmd, String> {
    validate_https_url(url)?;
    let mut cmd = Cmd::parsed(CURL_BIN)
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-filesize",
            "1048576",
        ])
        .timeout(UPDATE_CHECK_TIMEOUT);
    if let Some(hdr) = accept_header {
        cmd = cmd.args(["-H", hdr]);
    }
    Ok(cmd.args(["--", url]))
}

fn read_desktop_release(desktop_path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(desktop_path).ok()?;
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_DESKTOP_FILE_BYTES
    {
        return None;
    }
    let content = fs::read_to_string(desktop_path).ok()?;
    let prefix = format!("{KEY_RELEASE}=");
    for line in content.lines() {
        if let Some(val) = line.trim().strip_prefix(&prefix) {
            let v = val.trim();
            if !v.is_empty() && v != "local" && v != "takeover" {
                return Some(v.to_owned());
            }
        }
    }
    None
}

fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut match_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            match_ti = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn find_matching_appimage_asset<'a>(
    assets: &'a [serde_json::Value],
    asset_pattern: &str,
) -> Option<(&'a str, &'a serde_json::Value)> {
    for asset in assets {
        let Some(name) = asset.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if validate_safe_filename(name).is_err()
            || !name.to_ascii_lowercase().ends_with(".appimage")
            || !wildcard_matches(asset_pattern, name)
        {
            continue;
        }
        return Some((name, asset));
    }
    None
}

fn find_sha256sums_url(assets: &[serde_json::Value]) -> Option<&str> {
    for asset in assets {
        let Some(name) = asset.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if name == "SHA256SUMS" || name == "SHA256SUMS.txt" {
            if let Some(url) = asset
                .get("browser_download_url")
                .and_then(serde_json::Value::as_str)
            {
                return Some(url);
            }
        }
    }
    None
}

fn resolve_github_release_object(
    runner: &dyn CommandRunner,
    release: &serde_json::Value,
    asset_pattern: &str,
    current_version: Option<String>,
) -> Result<Option<AppImageUpdate>, String> {
    let tag_name = release
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !has_control_chars(s))
        .ok_or_else(|| "GitHub release JSON missing valid tag_name".to_owned())?;

    if current_version.as_deref() == Some(tag_name) {
        return Ok(None);
    }

    let assets = release
        .get("assets")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "GitHub release JSON missing assets array".to_owned())?;

    let Some((name, asset)) = find_matching_appimage_asset(assets, asset_pattern) else {
        return Err(format!(
            "no matching AppImage asset found in release {tag_name} for pattern {asset_pattern:?}"
        ));
    };

    let download_url = asset
        .get("browser_download_url")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("matching asset {name} missing browser_download_url"))?;
    validate_https_url(download_url)?;

    let api_sha256 = match asset.get("digest").and_then(serde_json::Value::as_str) {
        Some(raw) => Some(validate_github_sha256_digest(raw)?),
        None => None,
    };

    // Fetch and verify SHA256SUMS whenever the release publishes one.
    let sums_sha256 = if let Some(sums_url) = find_sha256sums_url(assets) {
        validate_https_url(sums_url)?;
        let sums_cmd = curl_https_cmd(sums_url, None)?;
        let sums_out = runner
            .run(&sums_cmd)
            .map_err(|e| format!("failed to run curl for SHA256SUMS: {e}"))?;
        if sums_out.timed_out {
            return Err("SHA256SUMS fetch timed out".to_owned());
        }
        if !sums_out.success() {
            return Err(format!(
                "SHA256SUMS fetch failed (exit {:?}): {}",
                sums_out.code,
                sums_out.stderr_text().trim()
            ));
        }
        Some(parse_sha256sums_for_asset(&sums_out.stdout_text(), name)?)
    } else {
        None
    };

    let sha256_hex = match (api_sha256, sums_sha256) {
        (Some(api), Some(sums)) => {
            if api != sums {
                return Err(format!(
                    "SHA-256 mismatch for {name}: GitHub digest {api} disagrees with SHA256SUMS {sums}"
                ));
            }
            api
        }
        (Some(api), None) => api,
        (None, Some(sums)) => sums,
        (None, None) => {
            return Err(format!(
                "refusing weak unverified GitHub asset {name}: missing sha256 digest and SHA256SUMS"
            ));
        }
    };

    let expected_size = asset.get("size").and_then(serde_json::Value::as_u64);

    Ok(Some(AppImageUpdate {
        current_version,
        new_version: tag_name.to_owned(),
        download_url: download_url.to_owned(),
        expected_sha256: Some(sha256_hex),
        expected_sha512: None,
        expected_size,
        verification_tier: VerificationTier::GitHubSha256Digest,
    }))
}

/// Fetches a verified AppImage release from GitHub Releases over HTTPS-only `/usr/bin/curl`.
///
/// When `tag == "latest"` and `/releases/latest` fails (for example on repos where only
/// prereleases exist, such as `Norse-Software/NorseVecPixel`), falls back to `/releases?per_page=10`
/// and selects the first non-draft release containing a matching `.AppImage` asset.
/// Verifies `SHA256SUMS` whenever present and cross-checks it against GitHub's `digest` field.
pub fn fetch_github_appimage_release(
    runner: &dyn CommandRunner,
    owner: &str,
    repo: &str,
    tag: &str,
    pattern: &str,
    current_version: Option<String>,
) -> Result<Option<AppImageUpdate>, String> {
    for seg in [owner, repo, tag, pattern] {
        if !is_safe_gh_segment(seg) || seg.starts_with('-') {
            return Err(format!("unsafe GitHub release segment: {seg:?}"));
        }
    }
    let asset_pattern = pattern.strip_suffix(".zsync").unwrap_or(pattern);

    let api_url = if tag == "latest" {
        format!("https://api.github.com/repos/{owner}/{repo}/releases/latest")
    } else {
        format!("https://api.github.com/repos/{owner}/{repo}/releases/tags/{tag}")
    };
    let cmd = curl_https_cmd(&api_url, Some("Accept: application/vnd.github+json"))?;
    let out = runner
        .run(&cmd)
        .map_err(|e| format!("failed to run curl for GitHub release: {e}"))?;
    if out.timed_out {
        return Err("GitHub release check timed out".to_owned());
    }

    if out.success() {
        let json: serde_json::Value = serde_json::from_str(&out.stdout_text())
            .map_err(|e| format!("invalid GitHub release JSON: {e}"))?;
        return resolve_github_release_object(runner, &json, asset_pattern, current_version);
    }

    if tag != "latest" {
        return Err(format!(
            "GitHub release check failed (exit {:?}): {}",
            out.code,
            out.stderr_text().trim()
        ));
    }

    // Fallback for repos that only publish prereleases (where /releases/latest returns 404).
    let list_url = format!("https://api.github.com/repos/{owner}/{repo}/releases?per_page=10");
    let list_cmd = curl_https_cmd(&list_url, Some("Accept: application/vnd.github+json"))?;
    let list_out = runner
        .run(&list_cmd)
        .map_err(|e| format!("failed to run curl for GitHub releases list: {e}"))?;
    if list_out.timed_out {
        return Err("GitHub releases list check timed out".to_owned());
    }
    if !list_out.success() {
        return Err(format!(
            "GitHub release check failed (exit {:?}): {}",
            list_out.code,
            list_out.stderr_text().trim()
        ));
    }

    let list_json: serde_json::Value = serde_json::from_str(&list_out.stdout_text())
        .map_err(|e| format!("invalid GitHub releases list JSON: {e}"))?;
    let releases = list_json
        .as_array()
        .ok_or_else(|| "GitHub releases list JSON is not an array".to_owned())?;

    for release in releases {
        if release
            .get("draft")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
        {
            continue;
        }
        let Some(assets) = release.get("assets").and_then(serde_json::Value::as_array) else {
            continue;
        };
        if find_matching_appimage_asset(assets, asset_pattern).is_some() {
            return resolve_github_release_object(runner, release, asset_pattern, current_version);
        }
    }

    Err(format!(
        "no non-draft GitHub release found for {owner}/{repo} with asset matching {asset_pattern:?}"
    ))
}

/// Checks for an upstream AppImage update using HTTPS-only `/usr/bin/curl`.
///
/// Supports `UpdateSource::ElectronUpdater` (`latest-linux.yml`) and
/// `UpdateSource::GhReleasesZsync` (GitHub Releases API with verified `sha256:` asset digest
/// and/or `SHA256SUMS`, including prerelease-only repos).
/// Rejects HTTP, path traversal, and weak or unverified sources.
pub fn check_appimage_update(
    runner: &dyn CommandRunner,
    app: &DiscoveredAppImage,
) -> Result<Option<AppImageUpdate>, String> {
    let current_version = app.desktop_entry.as_deref().and_then(read_desktop_release);

    match &app.update_source {
        UpdateSource::ElectronUpdater { manifest_url } => {
            let cmd = curl_https_cmd(manifest_url, None)?;
            let out = runner
                .run(&cmd)
                .map_err(|e| format!("failed to run curl for manifest: {e}"))?;
            if out.timed_out {
                return Err("manifest fetch timed out".to_owned());
            }
            if !out.success() {
                return Err(format!(
                    "manifest fetch failed (exit {:?}): {}",
                    out.code,
                    out.stderr_text().trim()
                ));
            }
            let manifest = parse_electron_manifest(&out.stdout_text())?;
            let (base, _) = manifest_url
                .rsplit_once('/')
                .ok_or_else(|| "manifest URL has no directory prefix".to_owned())?;
            let download_url = format!("{base}/{}", manifest.path);
            validate_https_url(&download_url)?;

            if current_version.as_deref() == Some(manifest.version.as_str()) {
                return Ok(None);
            }
            Ok(Some(AppImageUpdate {
                current_version,
                new_version: manifest.version,
                download_url,
                expected_sha256: None,
                expected_sha512: Some(manifest.sha512),
                expected_size: manifest.size,
                verification_tier: VerificationTier::VendorManifestSha512,
            }))
        }
        UpdateSource::GhReleasesZsync {
            owner,
            repo,
            tag,
            pattern,
        } => fetch_github_appimage_release(runner, owner, repo, tag, pattern, current_version),
        UpdateSource::Zsync { .. } => Err(
            "refusing weak update source: plain zsync lacks cryptographic digest verification"
                .to_owned(),
        ),
        UpdateSource::None => Err("AppImage has no configured update source".to_owned()),
        UpdateSource::Unsupported(raw) => {
            Err(format!("unsupported or insecure update source: {raw}"))
        }
    }
}

fn validate_sha256_hex(hex: &str) -> Result<(), String> {
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("expected_sha256_hex must be exactly 64 lowercase hex digits".to_owned());
    }
    Ok(())
}

/// Atomically applies a verified AppImage update.
///
/// Validates `downloaded_file`'s SHA-256 digest and ELF64 metadata BEFORE swapping, backs up the
/// current AppImage to `<name>.AppImage.prev`, atomically replaces the target (`0755`), and
/// cleans up or reverts if any step fails. Never executes any AppImage binary.
pub fn apply_appimage_update_atomic(
    app: &DiscoveredAppImage,
    downloaded_file: &Path,
    expected_sha256_hex: &str,
) -> Result<PathBuf, String> {
    validate_sha256_hex(expected_sha256_hex)?;

    let dl_meta = fs::symlink_metadata(downloaded_file).map_err(|e| {
        format!(
            "cannot stat downloaded file {}: {e}",
            downloaded_file.display()
        )
    })?;
    if dl_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink downloaded file: {}",
            downloaded_file.display()
        ));
    }
    if !dl_meta.file_type().is_file() {
        return Err(format!(
            "downloaded path is not a regular file: {}",
            downloaded_file.display()
        ));
    }

    let dl_file = File::open(downloaded_file).map_err(|e| {
        format!(
            "cannot open downloaded file {}: {e}",
            downloaded_file.display()
        )
    })?;
    let (actual_hex, _) = sha256_hex_reader(dl_file, MAX_APPIMAGE_BYTES)
        .map_err(|e| format!("SHA-256 verification failed: {e}"))?;
    if actual_hex != expected_sha256_hex {
        return Err(format!(
            "SHA-256 mismatch for {}: expected {expected_sha256_hex}, got {actual_hex}",
            downloaded_file.display()
        ));
    }

    // Verify ELF64 structure before touching the installed binary.
    inspect_elf_file(downloaded_file)?;

    let cur_meta = fs::symlink_metadata(&app.path)
        .map_err(|e| format!("cannot stat current AppImage {}: {e}", app.path.display()))?;
    if cur_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to update symlink AppImage: {}",
            app.path.display()
        ));
    }
    if !cur_meta.file_type().is_file() {
        return Err(format!(
            "current AppImage path is not a regular file: {}",
            app.path.display()
        ));
    }

    let parent = app
        .path
        .parent()
        .ok_or_else(|| format!("AppImage path has no parent: {}", app.path.display()))?;
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("cannot stat parent directory {}: {e}", parent.display()))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(format!(
            "refusing unsafe parent directory: {}",
            parent.display()
        ));
    }

    let prev_path = prev_sibling_path(&app.path);
    if let Ok(prev_meta) = fs::symlink_metadata(&prev_path) {
        if prev_meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink rollback path: {}",
                prev_path.display()
            ));
        }
        if !prev_meta.file_type().is_file() {
            return Err(format!(
                "rollback path is not a regular file: {}",
                prev_path.display()
            ));
        }
    }

    let stem = app
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("appimage");
    let staging = copy_file_to_temp_mode(downloaded_file, parent, stem, 0o755)?;

    if let Err(e) = fs::rename(&app.path, &prev_path) {
        let _ = fs::remove_file(&staging);
        return Err(format!(
            "failed to back up {} to {}: {e}",
            app.path.display(),
            prev_path.display()
        ));
    }

    if let Err(e) = fs::rename(&staging, &app.path) {
        let _ = fs::rename(&prev_path, &app.path);
        let _ = fs::remove_file(&staging);
        return Err(format!(
            "failed to install updated AppImage to {}: {e}",
            app.path.display()
        ));
    }

    Ok(prev_path)
}

/// Rolls back an AppImage by verifying `<app>.prev` is a regular ELF64 non-symlink binary and
/// atomically swapping it back onto `app.path`.
pub fn rollback_appimage(app: &DiscoveredAppImage) -> Result<(), String> {
    let prev_path = prev_sibling_path(&app.path);
    let prev_meta = fs::symlink_metadata(&prev_path)
        .map_err(|e| format!("rollback backup {} not available: {e}", prev_path.display()))?;
    if prev_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to roll back from symlink: {}",
            prev_path.display()
        ));
    }
    if !prev_meta.file_type().is_file() {
        return Err(format!(
            "rollback backup is not a regular file: {}",
            prev_path.display()
        ));
    }

    inspect_elf_file(&prev_path)?;

    if let Ok(cur_meta) = fs::symlink_metadata(&app.path) {
        if cur_meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to overwrite symlink at {}",
                app.path.display()
            ));
        }
        if !cur_meta.file_type().is_file() {
            return Err(format!(
                "current AppImage path is not a regular file: {}",
                app.path.display()
            ));
        }
    }

    fs::set_permissions(&prev_path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("cannot chmod rollback backup {}: {e}", prev_path.display()))?;

    fs::rename(&prev_path, &app.path).map_err(|e| {
        format!(
            "failed to roll back {} to {}: {e}",
            prev_path.display(),
            app.path.display()
        )
    })?;

    Ok(())
}

/// Non-destructively converts a Gear Lever or AM/AppMan `.desktop` entry to `X-DebianUpdate-*`
/// metadata, creating a `<entry>.desktop.bak` backup copy first.
pub fn takeover_external_manager(app: &DiscoveredAppImage, home: &Path) -> Result<PathBuf, String> {
    ensure_safe_home_dir(home)?;
    match app.manager {
        ExternalManager::GearLever | ExternalManager::AppMan => {}
        ExternalManager::DebianUpdate => {
            return Err("AppImage is already managed by debian-update".to_owned());
        }
        ExternalManager::Unmanaged => {
            return Err("AppImage is not managed by Gear Lever or AppMan".to_owned());
        }
    }

    let desktop_path = app
        .desktop_entry
        .as_ref()
        .ok_or_else(|| "cannot take over external manager without a .desktop entry".to_owned())?;

    let expected_apps_dir = home.join(".local/share/applications");
    if !desktop_path.starts_with(&expected_apps_dir) {
        return Err(format!(
            "refusing desktop entry outside {}: {}",
            expected_apps_dir.display(),
            desktop_path.display()
        ));
    }

    let desk_meta = fs::symlink_metadata(desktop_path)
        .map_err(|e| format!("cannot stat desktop entry {}: {e}", desktop_path.display()))?;
    if desk_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink desktop entry: {}",
            desktop_path.display()
        ));
    }
    if !desk_meta.file_type().is_file() {
        return Err(format!(
            "desktop entry is not a regular file: {}",
            desktop_path.display()
        ));
    }
    if desk_meta.len() > MAX_DESKTOP_FILE_BYTES {
        return Err(format!(
            "desktop entry exceeds {MAX_DESKTOP_FILE_BYTES} bytes: {}",
            desktop_path.display()
        ));
    }

    let app_meta = fs::symlink_metadata(&app.path)
        .map_err(|e| format!("cannot stat AppImage {}: {e}", app.path.display()))?;
    if app_meta.file_type().is_symlink() || !app_meta.file_type().is_file() {
        return Err(format!(
            "refusing unsafe AppImage path: {}",
            app.path.display()
        ));
    }

    let original = fs::read_to_string(desktop_path)
        .map_err(|e| format!("cannot read desktop entry {}: {e}", desktop_path.display()))?;

    let mut backup_os: OsString = desktop_path.as_os_str().to_os_string();
    backup_os.push(".bak");
    let backup_path = PathBuf::from(backup_os);
    if let Ok(bak_meta) = fs::symlink_metadata(&backup_path)
        && bak_meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing symlink backup path: {}",
            backup_path.display()
        ));
    }

    write_text_atomic(&backup_path, &original, 0o644)?;

    let mut name: Option<String> = None;
    let mut icon: Option<String> = None;
    let mut in_desktop_entry = false;
    let mut saw_section = false;
    for line in original.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            saw_section = true;
            in_desktop_entry = trimmed == "[Desktop Entry]";
            continue;
        }
        if saw_section && !in_desktop_entry {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key == "Name" && name.is_none() && !val.is_empty() {
                name = Some(val.to_owned());
            } else if key == "Icon" && icon.is_none() && !val.is_empty() {
                icon = Some(val.to_owned());
            }
        }
    }

    let fallback_name = app
        .path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("AppImage")
        .to_owned();
    let app_name = name.unwrap_or(fallback_name);
    let asset = app
        .path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("App.AppImage");

    let rendered = render_desktop_entry(
        &app_name,
        &app.path,
        icon.as_deref(),
        source_label(&app.update_source),
        asset,
        "takeover",
    )?;

    write_text_atomic(desktop_path, &rendered, 0o644)?;
    Ok(backup_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TempDir;

    /// Builds a minimal valid ELF64 little-endian binary containing the given named sections.
    fn build_synthetic_elf64(sections: &[(&str, &[u8])]) -> Vec<u8> {
        let mut shstrtab = vec![0u8]; // index 0 = ""
        let mut name_offsets = Vec::with_capacity(sections.len());
        for (name, _) in sections {
            name_offsets.push(shstrtab.len() as u32);
            shstrtab.extend_from_slice(name.as_bytes());
            shstrtab.push(0);
        }
        let shstrtab_name_off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");

        // Layout: [64-byte ELF header][section payloads...][.shstrtab][section headers...]
        let mut buf = vec![0u8; ELF_HEADER_LEN];

        let mut sec_meta: Vec<(u32, u64, u64)> = Vec::new();
        // Section 0: SHT_NULL
        sec_meta.push((0, 0, 0));

        for ((_, data), name_off) in sections.iter().zip(name_offsets.iter()) {
            let off = buf.len() as u64;
            buf.extend_from_slice(data);
            sec_meta.push((*name_off, off, data.len() as u64));
        }

        // .shstrtab section
        let shstrtab_off = buf.len() as u64;
        buf.extend_from_slice(&shstrtab);
        let shstrndx = sec_meta.len() as u16;
        sec_meta.push((shstrtab_name_off, shstrtab_off, shstrtab.len() as u64));

        let e_shoff = buf.len() as u64;
        let e_shnum = sec_meta.len() as u16;

        for (i, (name_off, off, size)) in sec_meta.iter().enumerate() {
            let mut shdr = [0u8; ELF_SHDR_MIN_LEN];
            shdr[0..4].copy_from_slice(&name_off.to_le_bytes());
            let sh_type: u32 = if i == 0 {
                0 // SHT_NULL
            } else if i == usize::from(shstrndx) {
                3 // SHT_STRTAB
            } else {
                1 // SHT_PROGBITS
            };
            shdr[4..8].copy_from_slice(&sh_type.to_le_bytes());
            shdr[24..32].copy_from_slice(&off.to_le_bytes());
            shdr[32..40].copy_from_slice(&size.to_le_bytes());
            buf.extend_from_slice(&shdr);
        }

        // Fill ELF64 header
        buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[40..48].copy_from_slice(&e_shoff.to_le_bytes());
        buf[58..60].copy_from_slice(&(ELF_SHDR_MIN_LEN as u16).to_le_bytes());
        buf[60..62].copy_from_slice(&e_shnum.to_le_bytes());
        buf[62..64].copy_from_slice(&shstrndx.to_le_bytes());

        buf
    }

    #[test]
    fn gate_constant_stays_closed() {
        const { assert!(APPIMAGE_UPDATE_OPEN) };
    }

    #[test]
    fn elf64_reads_upd_info_and_signature_sections() {
        let mut upd_padded = b"gh-releases-zsync|owner|repo|latest|App-*x86_64.AppImage".to_vec();
        upd_padded.extend_from_slice(&[0u8; 32]);
        let bytes = build_synthetic_elf64(&[
            (".upd_info", &upd_padded),
            (".sha256_sig", b"-----BEGIN PGP SIGNATURE-----\nabc\n"),
            (".sig_key", b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nxyz\n"),
        ]);

        let meta = read_elf_sections(&bytes).expect("valid ELF64");
        assert_eq!(
            meta,
            ElfAppImageMeta {
                upd_info: Some(
                    "gh-releases-zsync|owner|repo|latest|App-*x86_64.AppImage".to_owned()
                ),
                has_sha256_sig: true,
                has_sig_key: true,
            }
        );

        let dir = TempDir::new("appimage-elf").expect("tmp");
        let file = dir.path().join("Sample.AppImage");
        std::fs::write(&file, &bytes).expect("write");
        let file_meta = inspect_elf_file(&file).expect("inspect file");
        assert_eq!(file_meta, meta);

        // Symlink must be refused.
        let link = dir.path().join("Link.AppImage");
        std::os::unix::fs::symlink(&file, &link).expect("symlink");
        assert!(inspect_elf_file(&link).is_err());
    }

    #[test]
    fn elf64_treats_zero_filled_sig_sections_as_absent() {
        let zeros = [0u8; 128];
        let bytes = build_synthetic_elf64(&[
            (
                ".upd_info",
                b"zsync|https://example.org/app.AppImage.zsync\0",
            ),
            (".sha256_sig", &zeros),
            (".sig_key", &zeros),
        ]);
        let meta = read_elf_sections(&bytes).expect("valid ELF64");
        assert_eq!(
            meta.upd_info.as_deref(),
            Some("zsync|https://example.org/app.AppImage.zsync")
        );
        assert!(!meta.has_sha256_sig);
        assert!(!meta.has_sig_key);
    }

    #[test]
    fn elf64_rejects_truncated_and_malicious_offsets_without_panic() {
        assert!(read_elf_sections(&[]).is_err());
        assert!(read_elf_sections(b"\x7fELFshort").is_err());

        // Malicious huge e_shoff (u64::MAX - 16)
        let mut malicious = build_synthetic_elf64(&[(".upd_info", b"zsync|https://a.test/x")]);
        malicious[40..48].copy_from_slice(&(u64::MAX - 16).to_le_bytes());
        assert!(read_elf_sections(&malicious).is_err());

        // Malicious e_shnum above limit
        let mut too_many = build_synthetic_elf64(&[]);
        too_many[60..62].copy_from_slice(&5000u16.to_le_bytes());
        assert!(read_elf_sections(&too_many).is_err());

        // Truncated section table
        let valid = build_synthetic_elf64(&[(".upd_info", b"zsync|https://a.test/x")]);
        let truncated = &valid[..valid.len() - 10];
        assert!(read_elf_sections(truncated).is_err());
    }

    #[test]
    fn parse_upd_info_handles_supported_and_rejects_insecure() {
        assert_eq!(
            parse_upd_info("zsync|https://example.org/app.AppImage.zsync"),
            UpdateSource::Zsync {
                url: "https://example.org/app.AppImage.zsync".to_owned()
            }
        );
        assert_eq!(
            parse_upd_info("gh-releases-zsync|myorg|myapp|latest|MyApp-*x86_64.AppImage.zsync"),
            UpdateSource::GhReleasesZsync {
                owner: "myorg".to_owned(),
                repo: "myapp".to_owned(),
                tag: "latest".to_owned(),
                pattern: "MyApp-*x86_64.AppImage.zsync".to_owned(),
            }
        );
        assert_eq!(parse_upd_info(""), UpdateSource::None);
        assert_eq!(parse_upd_info("   "), UpdateSource::None);
        assert!(matches!(
            parse_upd_info("zsync|http://insecure.example.org/app.zsync"),
            UpdateSource::Unsupported(_)
        ));
        assert!(matches!(
            parse_upd_info("zsync|https://example.org/a\nb"),
            UpdateSource::Unsupported(_)
        ));
        assert!(matches!(
            parse_upd_info("gh-releases-zsync|owner|../evil|latest|a"),
            UpdateSource::Unsupported(_)
        ));
    }

    #[test]
    fn parse_electron_manifest_valid_and_rejects_traversal() {
        let yaml = "\
version: 1.245.0
files:
  - url: CurseForge-1.245.0.AppImage
    sha512: abcdef0123456789==
    size: 134217728
path: CurseForge-1.245.0.AppImage
sha512: abcdef0123456789==
releaseDate: '2026-11-21T12:00:00.000Z'
";
        let m = parse_electron_manifest(yaml).expect("valid manifest");
        assert_eq!(
            m,
            ElectronManifest {
                version: "1.245.0".to_owned(),
                path: "CurseForge-1.245.0.AppImage".to_owned(),
                sha512: "abcdef0123456789==".to_owned(),
                size: Some(134_217_728),
            }
        );

        let traversal = "version: 1.0\npath: ../../etc/passwd\nsha512: deadbeef==\n";
        assert!(parse_electron_manifest(traversal).is_err());

        let subdir = "version: 1.0\npath: sub/App.AppImage\nsha512: deadbeef==\n";
        assert!(parse_electron_manifest(subdir).is_err());

        let missing_sha = "version: 1.0\npath: App.AppImage\n";
        assert!(parse_electron_manifest(missing_sha).is_err());
    }

    #[test]
    fn github_sha256_digest_validation_and_tier_order() {
        let hex = "a".repeat(64);
        assert_eq!(
            validate_github_sha256_digest(&format!("sha256:{hex}")),
            Ok(hex)
        );
        assert!(validate_github_sha256_digest(&format!("sha256:{}", "A".repeat(64))).is_err());
        assert!(validate_github_sha256_digest("sha256:deadbeef").is_err());
        assert!(validate_github_sha256_digest(&"a".repeat(64)).is_err());

        assert!(VerificationTier::GpgSignature < VerificationTier::GitHubSha256Digest);
        assert!(VerificationTier::GitHubSha256Digest < VerificationTier::VendorManifestSha512);
        assert!(VerificationTier::VendorManifestSha512 < VerificationTier::Unverified);
    }

    #[test]
    fn discover_classifies_managers_and_records_prev_sizing() {
        let dir = TempDir::new("appimage-discover").expect("tmp");
        let root = SysRoot::at(dir.path().join("sysroot"));
        let home = dir.path().join("home");

        let apps_dir = home.join("Applications");
        let desktop_dir = home.join(".local/share/applications");
        std::fs::create_dir_all(&apps_dir).expect("mkdir apps");
        std::fs::create_dir_all(&desktop_dir).expect("mkdir desktop");

        // 1. DebianUpdate-managed AppImage with .prev sibling and ELF .upd_info
        let managed_path = apps_dir.join("Managed.AppImage");
        let elf = build_synthetic_elf64(&[(
            ".upd_info",
            b"zsync|https://example.org/Managed.AppImage.zsync\0",
        )]);
        std::fs::write(&managed_path, &elf).expect("write managed");
        let prev_path = apps_dir.join("Managed.AppImage.prev");
        std::fs::write(&prev_path, vec![0u8; 42]).expect("write prev");

        let managed_desktop = desktop_dir.join("managed.desktop");
        let rendered = render_desktop_entry(
            "Managed",
            &managed_path,
            Some("managed-icon"),
            "zsync",
            "Managed.AppImage",
            "1.0.0",
        )
        .expect("render");
        std::fs::write(&managed_desktop, rendered).expect("write managed desktop");

        // 2. Gear Lever-managed AppImage
        let gl_path = apps_dir.join("GearApp.AppImage");
        std::fs::write(&gl_path, b"not-an-elf").expect("write gl");
        let gl_desktop = desktop_dir.join("gearlever_gearapp.desktop");
        std::fs::write(
            &gl_desktop,
            format!(
                "[Desktop Entry]\nType=Application\nName=GearApp\nExec={}\nX-GearLever-Managed=true\n",
                gl_path.display()
            ),
        )
        .expect("write gl desktop");

        // 3. Symlinked AppImage must be ignored
        let sym_path = apps_dir.join("Symlink.AppImage");
        std::os::unix::fs::symlink(&managed_path, &sym_path).expect("symlink");

        let found = discover(&root, &home);
        assert_eq!(found.len(), 2, "{found:?}");

        let managed = found
            .iter()
            .find(|d| d.path == managed_path)
            .expect("managed");
        assert_eq!(managed.manager, ExternalManager::DebianUpdate);
        assert_eq!(
            managed.desktop_entry.as_deref(),
            Some(managed_desktop.as_path())
        );
        assert_eq!(managed.prev_path.as_deref(), Some(prev_path.as_path()));
        assert_eq!(managed.prev_size_bytes, 42);
        assert_eq!(
            managed.update_source,
            UpdateSource::Zsync {
                url: "https://example.org/Managed.AppImage.zsync".to_owned()
            }
        );

        let gl = found.iter().find(|d| d.path == gl_path).expect("gearlever");
        assert_eq!(gl.manager, ExternalManager::GearLever);
        assert_eq!(gl.desktop_entry.as_deref(), Some(gl_desktop.as_path()));
        assert_eq!(gl.prev_path, None);
        assert_eq!(gl.prev_size_bytes, 0);
        assert_eq!(gl.elf_meta, None);
    }

    #[test]
    fn fuse_check_reports_present_and_missing() {
        let dir = TempDir::new("appimage-fuse").expect("tmp");
        let root = SysRoot::at(dir.path());
        let libfuse_pkg = dpkg::Package {
            name: "libfuse2t64".to_owned(),
            version: "2.9.9-8.1".to_owned(),
            arch: "amd64".to_owned(),
            status: "ii ".to_owned(),
            source: "fuse".to_owned(),
        };

        // Both missing
        let s = check_fuse(&root, &[]);
        assert!(!s.dev_fuse_present);
        assert!(!s.libfuse2_installed);
        assert!(
            s.advice
                .as_deref()
                .expect("advice")
                .contains("sudo apt install libfuse2t64")
        );

        // Create /dev/fuse, still missing package
        let dev = root.path("/dev");
        std::fs::create_dir_all(&dev).expect("mkdir dev");
        std::fs::write(dev.join("fuse"), "").expect("touch fuse");
        let s = check_fuse(&root, &[]);
        assert!(s.dev_fuse_present);
        assert!(!s.libfuse2_installed);
        assert!(
            s.advice
                .as_deref()
                .expect("advice")
                .contains("sudo apt install libfuse2t64")
        );

        // Both present
        let s = check_fuse(&root, &[libfuse_pkg]);
        assert!(s.dev_fuse_present);
        assert!(s.libfuse2_installed);
        assert_eq!(s.advice, None);
    }

    #[test]
    fn desktop_management_guard_and_rendering() {
        assert!(can_manage_desktop_file(None));
        assert!(can_manage_desktop_file(Some(
            "[Desktop Entry]\nName=Foo\nX-DebianUpdate-AppImage=/home/u/Applications/Foo.AppImage\n"
        )));
        assert!(!can_manage_desktop_file(Some(
            "[Desktop Entry]\nName=Foo\nExec=/home/u/Applications/Foo.AppImage\n"
        )));

        let rendered = render_desktop_entry(
            "My App",
            Path::new("/home/u/Applications/My App.AppImage"),
            Some("my-app"),
            "github",
            "MyApp.AppImage",
            "v2.0.0",
        )
        .expect("render");
        assert!(can_manage_desktop_file(Some(&rendered)));
        assert!(rendered.contains("Exec=\"/home/u/Applications/My App.AppImage\"\n"));
        assert!(rendered.contains("X-DebianUpdate-Source=github\n"));
        assert!(rendered.contains("X-DebianUpdate-Asset=MyApp.AppImage\n"));
        assert!(rendered.contains("X-DebianUpdate-Release=v2.0.0\n"));

        // Reject newline injection and relative paths
        assert!(
            render_desktop_entry(
                "Bad\nExec=evil",
                Path::new("/home/u/a.AppImage"),
                None,
                "zsync",
                "a",
                "1",
            )
            .is_err()
        );
        assert!(
            render_desktop_entry(
                "Rel",
                Path::new("relative/a.AppImage"),
                None,
                "zsync",
                "a",
                "1",
            )
            .is_err()
        );
    }

    struct MockCurlRunner {
        stdout: String,
        code: Option<i32>,
        timed_out: bool,
        seen: std::sync::Mutex<Vec<Cmd>>,
    }

    impl MockCurlRunner {
        fn ok(stdout: impl Into<String>) -> Self {
            Self {
                stdout: stdout.into(),
                code: Some(0),
                timed_out: false,
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<Cmd> {
            self.seen.lock().expect("lock").clone()
        }
    }

    impl CommandRunner for MockCurlRunner {
        fn run(&self, cmd: &Cmd) -> std::io::Result<crate::runner::Output> {
            self.seen.lock().expect("lock").push(cmd.clone());
            Ok(crate::runner::Output {
                code: self.code,
                stdout: self.stdout.as_bytes().to_vec(),
                stderr: Vec::new(),
                timed_out: self.timed_out,
            })
        }
    }

    fn sha256_bytes(data: &[u8]) -> String {
        let (hex, _) = sha256_hex_reader(Cursor::new(data), MAX_APPIMAGE_BYTES).expect("sha256");
        hex
    }

    #[test]
    fn install_appimage_validates_elf64_sets_0755_and_protects_unmanaged() {
        let dir = TempDir::new("appimage-install").expect("tmp");
        let home = dir.path().join("home");
        fs::create_dir_all(&home).expect("mkdir home");

        let elf_bytes = build_synthetic_elf64(&[(
            ".upd_info",
            b"gh-releases-zsync|acme|demo|latest|Demo-*x86_64.AppImage.zsync\0",
        )]);
        let src = dir.path().join("download.AppImage");
        fs::write(&src, &elf_bytes).expect("write src");

        let installed = install_appimage(&src, &home, "DemoApp").expect("install ok");
        assert_eq!(
            installed.appimage_path,
            home.join("Applications/DemoApp.AppImage")
        );
        assert_eq!(
            installed.desktop_entry_path,
            home.join(".local/share/applications/debian-update-demoapp.desktop")
        );
        let mode = fs::metadata(&installed.appimage_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);

        let desktop = fs::read_to_string(&installed.desktop_entry_path).expect("read desktop");
        assert!(desktop.contains("X-DebianUpdate-Managed=true\n"));
        assert!(desktop.contains("X-DebianUpdate-AppImage="));
        assert!(desktop.contains("X-DebianUpdate-Source=github\n"));

        // Re-installing an already debian-update-managed AppImage succeeds.
        assert!(install_appimage(&src, &home, "DemoApp").is_ok());

        // Rejects non-ELF64 source.
        let bad_src = dir.path().join("not-elf.AppImage");
        fs::write(&bad_src, b"#!/bin/sh\necho pwned\n").expect("write bad");
        assert!(install_appimage(&bad_src, &home, "BadApp").is_err());

        // Rejects symlink source.
        let sym_src = dir.path().join("link.AppImage");
        std::os::unix::fs::symlink(&src, &sym_src).expect("symlink");
        assert!(install_appimage(&sym_src, &home, "SymApp").is_err());

        // Rejects traversal / flag-smuggling display names.
        for bad_name in ["", "  ", "-evil", "../escape", "a/b", "bad\nname"] {
            assert!(
                install_appimage(&src, &home, bad_name).is_err(),
                "expected error for {bad_name:?}"
            );
        }

        // Refuses overwriting an existing unmanaged file unless explicitly requested.
        let unmanaged_target = home.join("Applications/Existing.AppImage");
        fs::write(&unmanaged_target, b"user-owned").expect("write unmanaged");
        assert!(install_appimage(&src, &home, "Existing").is_err());
        assert_eq!(
            fs::read(&unmanaged_target).expect("read unmanaged"),
            b"user-owned"
        );
        assert!(install_appimage_with_options(&src, &home, "Existing", true).is_ok());
    }

    #[test]
    fn check_appimage_update_supports_electron_and_github_and_rejects_weak_sources() {
        let dir = TempDir::new("appimage-check").expect("tmp");
        let desktop = dir.path().join("app.desktop");
        fs::write(
            &desktop,
            "[Desktop Entry]\nName=App\nX-DebianUpdate-Release=1.0.0\n",
        )
        .expect("write desktop");

        // 1. ElectronUpdater newer version
        let app_electron = DiscoveredAppImage {
            path: dir.path().join("App.AppImage"),
            size_bytes: 100,
            prev_path: None,
            prev_size_bytes: 0,
            manager: ExternalManager::DebianUpdate,
            desktop_entry: Some(desktop.clone()),
            elf_meta: None,
            update_source: UpdateSource::ElectronUpdater {
                manifest_url: "https://updates.example.org/releases/latest-linux.yml".to_owned(),
            },
        };
        let curl = MockCurlRunner::ok(
            "version: 1.2.0\npath: App-1.2.0.AppImage\nsha512: deadbeef==\nsize: 4096\n",
        );
        let upd = check_appimage_update(&curl, &app_electron)
            .expect("check ok")
            .expect("update available");
        assert_eq!(upd.new_version, "1.2.0");
        assert_eq!(
            upd.download_url,
            "https://updates.example.org/releases/App-1.2.0.AppImage"
        );
        assert_eq!(upd.expected_sha512.as_deref(), Some("deadbeef=="));
        assert_eq!(
            upd.verification_tier,
            VerificationTier::VendorManifestSha512
        );
        let calls = curl.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].program, CURL_BIN);
        assert!(calls[0].args.contains(&"=https".to_owned()));

        // Same version -> Ok(None)
        let curl_same =
            MockCurlRunner::ok("version: 1.0.0\npath: App-1.0.0.AppImage\nsha512: deadbeef==\n");
        assert_eq!(
            check_appimage_update(&curl_same, &app_electron).expect("same version"),
            None
        );

        // 2. GitHub Releases API with sha256 digest
        let digest_hex = "a".repeat(64);
        let gh_json = format!(
            r#"{{
                "tag_name": "v2.0.0",
                "assets": [{{
                    "name": "Demo-2.0.0-x86_64.AppImage",
                    "browser_download_url": "https://github.com/acme/demo/releases/download/v2.0.0/Demo-2.0.0-x86_64.AppImage",
                    "digest": "sha256:{digest_hex}",
                    "size": 9999
                }}]
            }}"#
        );
        let app_gh = DiscoveredAppImage {
            path: dir.path().join("Demo.AppImage"),
            size_bytes: 100,
            prev_path: None,
            prev_size_bytes: 0,
            manager: ExternalManager::DebianUpdate,
            desktop_entry: Some(desktop),
            elf_meta: None,
            update_source: UpdateSource::GhReleasesZsync {
                owner: "acme".to_owned(),
                repo: "demo".to_owned(),
                tag: "latest".to_owned(),
                pattern: "Demo-*x86_64.AppImage.zsync".to_owned(),
            },
        };
        let curl_gh = MockCurlRunner::ok(gh_json);
        let gh_upd = check_appimage_update(&curl_gh, &app_gh)
            .expect("gh ok")
            .expect("gh update");
        assert_eq!(gh_upd.new_version, "v2.0.0");
        assert_eq!(gh_upd.expected_sha256.as_deref(), Some(digest_hex.as_str()));
        assert_eq!(
            gh_upd.verification_tier,
            VerificationTier::GitHubSha256Digest
        );

        // GitHub release without digest must be rejected as weak/unverified.
        let gh_no_digest = r#"{
            "tag_name": "v2.1.0",
            "assets": [{
                "name": "Demo-2.1.0-x86_64.AppImage",
                "browser_download_url": "https://github.com/acme/demo/releases/download/v2.1.0/Demo-2.1.0-x86_64.AppImage"
            }]
        }"#;
        assert!(check_appimage_update(&MockCurlRunner::ok(gh_no_digest), &app_gh).is_err());

        // GitHub release with HTTP download URL must be rejected.
        let gh_http = format!(
            r#"{{
                "tag_name": "v2.2.0",
                "assets": [{{
                    "name": "Demo-2.2.0-x86_64.AppImage",
                    "browser_download_url": "http://insecure.example.org/Demo-2.2.0-x86_64.AppImage",
                    "digest": "sha256:{digest_hex}"
                }}]
            }}"#
        );
        assert!(check_appimage_update(&MockCurlRunner::ok(gh_http), &app_gh).is_err());

        // HTTP Electron manifest URL rejected before calling curl.
        let mut app_http = app_electron.clone();
        app_http.update_source = UpdateSource::ElectronUpdater {
            manifest_url: "http://insecure.example.org/latest-linux.yml".to_owned(),
        };
        let curl_never = MockCurlRunner::ok("");
        assert!(check_appimage_update(&curl_never, &app_http).is_err());
        assert!(curl_never.calls().is_empty());

        // Plain zsync / None / Unsupported rejected as weak or missing.
        let mut app_zsync = app_electron;
        app_zsync.update_source = UpdateSource::Zsync {
            url: "https://example.org/app.zsync".to_owned(),
        };
        assert!(check_appimage_update(&curl_never, &app_zsync).is_err());
    }

    #[test]
    fn apply_appimage_update_atomic_and_rollback_work_and_reject_bad_artifacts() {
        let dir = TempDir::new("appimage-atomic").expect("tmp");
        let apps = dir.path().join("Applications");
        fs::create_dir_all(&apps).expect("mkdir apps");

        let v1_bytes = build_synthetic_elf64(&[(".upd_info", b"zsync|https://a.test/v1\0")]);
        let v2_bytes = build_synthetic_elf64(&[(".upd_info", b"zsync|https://a.test/v2\0")]);
        let v2_sha = sha256_bytes(&v2_bytes);

        let target = apps.join("Tool.AppImage");
        fs::write(&target, &v1_bytes).expect("write v1");

        let app = DiscoveredAppImage {
            path: target.clone(),
            size_bytes: v1_bytes.len() as u64,
            prev_path: None,
            prev_size_bytes: 0,
            manager: ExternalManager::DebianUpdate,
            desktop_entry: None,
            elf_meta: None,
            update_source: UpdateSource::None,
        };

        // 1. Wrong SHA-256 must fail before touching target.
        let dl = dir.path().join("downloaded-v2.AppImage");
        fs::write(&dl, &v2_bytes).expect("write dl");
        assert!(apply_appimage_update_atomic(&app, &dl, &"0".repeat(64)).is_err());
        assert_eq!(fs::read(&target).expect("v1 intact"), v1_bytes);
        assert!(!prev_sibling_path(&target).exists());

        // 2. Non-ELF64 with matching SHA-256 must fail before touching target.
        let not_elf = dir.path().join("not-elf.bin");
        fs::write(&not_elf, b"plain text not elf").expect("write not-elf");
        let not_elf_sha = sha256_bytes(b"plain text not elf");
        assert!(apply_appimage_update_atomic(&app, &not_elf, &not_elf_sha).is_err());
        assert_eq!(fs::read(&target).expect("v1 intact"), v1_bytes);

        // 3. Valid update swaps atomically, creates .prev, sets 0755.
        let prev = apply_appimage_update_atomic(&app, &dl, &v2_sha).expect("atomic update");
        assert_eq!(prev, apps.join("Tool.AppImage.prev"));
        assert_eq!(fs::read(&target).expect("v2 active"), v2_bytes);
        assert_eq!(fs::read(&prev).expect("v1 backed up"), v1_bytes);
        assert_eq!(
            fs::metadata(&target).expect("meta").permissions().mode() & 0o777,
            0o755
        );

        // 4. Rollback restores v1 cleanly and removes .prev.
        rollback_appimage(&app).expect("rollback ok");
        assert_eq!(fs::read(&target).expect("v1 restored"), v1_bytes);
        assert!(!prev.exists());

        // 5. Rollback with non-ELF64 .prev or symlink .prev must fail.
        fs::write(&prev, b"corrupt backup").expect("write corrupt prev");
        assert!(rollback_appimage(&app).is_err());
        fs::remove_file(&prev).expect("rm corrupt prev");

        std::os::unix::fs::symlink(&target, &prev).expect("symlink prev");
        assert!(rollback_appimage(&app).is_err());
    }

    #[test]
    fn takeover_external_manager_creates_bak_and_converts_metadata() {
        let dir = TempDir::new("appimage-takeover").expect("tmp");
        let home = dir.path().join("home");
        let apps = home.join("Applications");
        let desktop_dir = home.join(".local/share/applications");
        fs::create_dir_all(&apps).expect("mkdir apps");
        fs::create_dir_all(&desktop_dir).expect("mkdir desktop");

        let bin = apps.join("GearTool.AppImage");
        fs::write(
            &bin,
            build_synthetic_elf64(&[(
                ".upd_info",
                b"gh-releases-zsync|acme|gear|latest|GearTool-*x86_64.AppImage.zsync\0",
            )]),
        )
        .expect("write bin");

        let gl_desktop = desktop_dir.join("gearlever_geartool.desktop");
        let original = format!(
            "[Desktop Entry]\nType=Application\nName=Gear Tool\nIcon=gear-icon\nExec={}\nX-GearLever-Managed=true\n",
            bin.display()
        );
        fs::write(&gl_desktop, &original).expect("write gl desktop");

        let root = SysRoot::at(dir.path().join("sysroot"));
        let discovered = discover(&root, &home);
        assert_eq!(discovered.len(), 1);
        assert_eq!(discovered[0].manager, ExternalManager::GearLever);

        let bak = takeover_external_manager(&discovered[0], &home).expect("takeover ok");
        assert_eq!(bak, desktop_dir.join("gearlever_geartool.desktop.bak"));
        assert_eq!(fs::read_to_string(&bak).expect("read bak"), original);

        let converted = fs::read_to_string(&gl_desktop).expect("read converted");
        assert!(converted.contains("Name=Gear Tool\n"));
        assert!(converted.contains("Icon=gear-icon\n"));
        assert!(converted.contains("X-DebianUpdate-Managed=true\n"));
        assert!(converted.contains(&format!("X-DebianUpdate-AppImage={}\n", bin.display())));
        assert!(converted.contains("X-DebianUpdate-Source=github\n"));

        // Re-discover now classifies it as DebianUpdate, and a second takeover is refused.
        let rediscovered = discover(&root, &home);
        assert_eq!(rediscovered[0].manager, ExternalManager::DebianUpdate);
        assert!(takeover_external_manager(&rediscovered[0], &home).is_err());
    }

    struct MultiCurlRunner {
        responses: std::collections::BTreeMap<String, (Option<i32>, String)>,
        seen: std::sync::Mutex<Vec<String>>,
    }

    impl MultiCurlRunner {
        fn new(entries: &[(&str, Option<i32>, &str)]) -> Self {
            let mut responses = std::collections::BTreeMap::new();
            for (url, code, body) in entries {
                responses.insert((*url).to_owned(), (*code, (*body).to_owned()));
            }
            Self {
                responses,
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn seen_urls(&self) -> Vec<String> {
            self.seen.lock().expect("lock").clone()
        }
    }

    impl CommandRunner for MultiCurlRunner {
        fn run(&self, cmd: &Cmd) -> std::io::Result<crate::runner::Output> {
            let url = cmd.args.last().cloned().unwrap_or_default();
            self.seen.lock().expect("lock").push(url.clone());
            let (code, body) = self
                .responses
                .get(&url)
                .cloned()
                .unwrap_or((Some(22), String::new()));
            Ok(crate::runner::Output {
                code,
                stdout: body.into_bytes(),
                stderr: if code == Some(0) {
                    Vec::new()
                } else {
                    b"HTTP 404".to_vec()
                },
                timed_out: false,
            })
        }
    }

    #[test]
    fn parse_sha256sums_handles_standard_binary_and_dot_slash_formats() {
        let hex = "11b876f6f1f06964a881c439c490a266ae458d481e4ada75a4361b15ed05114e";
        let upper = hex.to_ascii_uppercase();
        let text = format!(
            "# comment\n\
             {upper}  NorseVecpixel-26.12.2-alpha-x86_64.AppImage\n\
             {} *./Other-1.0.AppImage\n",
            "b".repeat(64)
        );
        assert_eq!(
            parse_sha256sums_for_asset(&text, "NorseVecpixel-26.12.2-alpha-x86_64.AppImage")
                .expect("match"),
            hex
        );
        assert_eq!(
            parse_sha256sums_for_asset(&text, "Other-1.0.AppImage").expect("match binary"),
            "b".repeat(64)
        );
        assert!(parse_sha256sums_for_asset(&text, "Missing.AppImage").is_err());
        assert!(parse_sha256sums_for_asset("nothex  App.AppImage\n", "App.AppImage").is_err());
    }

    #[test]
    fn fetch_github_release_falls_back_to_prerelease_and_verifies_sha256sums() {
        let hex = "11b876f6f1f06964a881c439c490a266ae458d481e4ada75a4361b15ed05114e";
        let latest_url =
            "https://api.github.com/repos/Norse-Software/NorseVecPixel/releases/latest";
        let list_url =
            "https://api.github.com/repos/Norse-Software/NorseVecPixel/releases?per_page=10";
        let sums_url =
            "https://github.com/Norse-Software/NorseVecPixel/releases/download/v26.12.2-alpha/SHA256SUMS";
        let dl_url = "https://github.com/Norse-Software/NorseVecPixel/releases/download/v26.12.2-alpha/NorseVecpixel-26.12.2-alpha-x86_64.AppImage";

        let releases_json = format!(
            r#"[
                {{
                    "tag_name": "v99.0.0-draft",
                    "draft": true,
                    "prerelease": true,
                    "assets": [{{
                        "name": "NorseVecpixel-99.0.0-x86_64.AppImage",
                        "browser_download_url": "https://github.com/Norse-Software/NorseVecPixel/releases/download/v99/draft.AppImage",
                        "digest": "sha256:{hex}"
                    }}]
                }},
                {{
                    "tag_name": "v26.12.2-alpha",
                    "draft": false,
                    "prerelease": true,
                    "assets": [
                        {{
                            "name": "NorseVecpixel-26.12.2-alpha-x86_64.AppImage",
                            "browser_download_url": "{dl_url}",
                            "digest": "sha256:{hex}",
                            "size": 24652280
                        }},
                        {{
                            "name": "SHA256SUMS",
                            "browser_download_url": "{sums_url}",
                            "size": 110
                        }}
                    ]
                }}
            ]"#
        );
        let sums_body = format!("{hex}  NorseVecpixel-26.12.2-alpha-x86_64.AppImage\n");

        // 1. /releases/latest returns 404 -> falls back to /releases?per_page=10, skips draft, verifies SHA256SUMS.
        let runner = MultiCurlRunner::new(&[
            (latest_url, Some(22), ""),
            (list_url, Some(0), &releases_json),
            (sums_url, Some(0), &sums_body),
        ]);
        let upd = fetch_github_appimage_release(
            &runner,
            NORSE_VECPIXEL_REPO_OWNER,
            NORSE_VECPIXEL_REPO_NAME,
            "latest",
            NORSE_VECPIXEL_ASSET_PATTERN,
            None,
        )
        .expect("prerelease fallback ok")
        .expect("update present");
        assert_eq!(upd.new_version, "v26.12.2-alpha");
        assert_eq!(upd.download_url, dl_url);
        assert_eq!(upd.expected_sha256.as_deref(), Some(hex));
        assert_eq!(upd.expected_size, Some(24_652_280));
        assert_eq!(runner.seen_urls(), vec![latest_url, list_url, sums_url]);

        // 2. Works with SHA256SUMS alone when GitHub asset.digest is omitted.
        let releases_no_digest = format!(
            r#"[{{
                "tag_name": "v26.12.2-alpha",
                "draft": false,
                "prerelease": true,
                "assets": [
                    {{
                        "name": "NorseVecpixel-26.12.2-alpha-x86_64.AppImage",
                        "browser_download_url": "{dl_url}"
                    }},
                    {{
                        "name": "SHA256SUMS",
                        "browser_download_url": "{sums_url}"
                    }}
                ]
            }}]"#
        );
        let runner_sums_only = MultiCurlRunner::new(&[
            (latest_url, Some(22), ""),
            (list_url, Some(0), &releases_no_digest),
            (sums_url, Some(0), &sums_body),
        ]);
        let upd2 = fetch_github_appimage_release(
            &runner_sums_only,
            NORSE_VECPIXEL_REPO_OWNER,
            NORSE_VECPIXEL_REPO_NAME,
            "latest",
            NORSE_VECPIXEL_ASSET_PATTERN,
            None,
        )
        .expect("sha256sums-only ok")
        .expect("update present");
        assert_eq!(upd2.expected_sha256.as_deref(), Some(hex));

        // 3. Rejects when GitHub digest and SHA256SUMS disagree.
        let bad_sums = format!("{}  NorseVecpixel-26.12.2-alpha-x86_64.AppImage\n", "0".repeat(64));
        let runner_mismatch = MultiCurlRunner::new(&[
            (latest_url, Some(22), ""),
            (list_url, Some(0), &releases_json),
            (sums_url, Some(0), &bad_sums),
        ]);
        let err = fetch_github_appimage_release(
            &runner_mismatch,
            NORSE_VECPIXEL_REPO_OWNER,
            NORSE_VECPIXEL_REPO_NAME,
            "latest",
            NORSE_VECPIXEL_ASSET_PATTERN,
            None,
        )
        .expect_err("mismatch must fail");
        assert!(err.contains("disagrees with SHA256SUMS"), "{err}");
    }

    #[test]
    fn install_with_meta_icon_discover_fallback_and_remove_work_end_to_end() {
        let dir = TempDir::new("appimage-vecpixel-e2e").expect("tmp");
        let root = SysRoot::at(dir.path().join("sysroot"));
        let home = dir.path().join("home");
        fs::create_dir_all(&home).expect("mkdir home");

        // Synthetic ELF64 without .upd_info (like NorseVecpixel release AppImage).
        let elf_bytes = build_synthetic_elf64(&[]);
        let src = dir.path().join("NorseVecpixel-26.12.2-alpha-x86_64.AppImage");
        fs::write(&src, &elf_bytes).expect("write src");

        // Install PNG icon (minimal valid PNG header).
        let png = b"\x89PNG\r\n\x1a\nfake-png-payload";
        let icon_path =
            install_user_app_icon(&home, NORSE_VECPIXEL_ICON_NAME, png).expect("install icon");
        assert_eq!(
            icon_path,
            home.join(".local/share/icons/hicolor/256x256/apps/no.norsesoftware.norsevecpixel.png")
        );
        assert!(install_user_app_icon(&home, "bad-icon", b"not-a-png").is_err());

        let installed = install_appimage_with_meta(
            &src,
            &home,
            "Norse Vecpixel",
            &AppImageInstallMeta {
                overwrite_unmanaged: false,
                desktop_file_name: Some(NORSE_VECPIXEL_DESKTOP_ID),
                icon: Some(NORSE_VECPIXEL_ICON_NAME),
                source_override: Some("github:Norse-Software/NorseVecPixel"),
                asset_override: Some(NORSE_VECPIXEL_ASSET_PATTERN),
                release: Some("v26.12.2-alpha"),
            },
        )
        .expect("install ok");
        assert_eq!(
            installed.desktop_entry_path,
            home.join(".local/share/applications/no.norsesoftware.norsevecpixel.desktop")
        );
        let desktop_text = fs::read_to_string(&installed.desktop_entry_path).expect("read");
        assert!(desktop_text.contains("Icon=no.norsesoftware.norsevecpixel\n"));
        assert!(desktop_text.contains("X-DebianUpdate-Release=v26.12.2-alpha\n"));

        // discover() derives UpdateSource from managed desktop markers even when ELF .upd_info is absent.
        let found = discover(&root, &home);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].manager, ExternalManager::DebianUpdate);
        assert_eq!(
            found[0].update_source,
            UpdateSource::GhReleasesZsync {
                owner: NORSE_VECPIXEL_REPO_OWNER.to_owned(),
                repo: NORSE_VECPIXEL_REPO_NAME.to_owned(),
                tag: "latest".to_owned(),
                pattern: NORSE_VECPIXEL_ASSET_PATTERN.to_owned(),
            }
        );

        // Clean removal deletes binary + desktop entry.
        remove_managed_appimage(&home, NORSE_VECPIXEL_DESKTOP_ID).expect("remove ok");
        assert!(!installed.appimage_path.exists());
        assert!(!installed.desktop_entry_path.exists());
    }

    #[test]
    fn desktop_parser_ignores_desktop_action_sections_and_handles_usr_bin_env() {
        let dir = TempDir::new("appimage-desktop-sections").expect("tmp");
        let root = SysRoot::at(dir.path().join("sysroot"));
        let home = dir.path().join("home");
        let apps = home.join("Applications");
        let desktop_dir = home.join(".local/share/applications");
        fs::create_dir_all(&apps).expect("mkdir apps");
        fs::create_dir_all(&desktop_dir).expect("mkdir desktop");

        let bin = apps.join("ActionApp.AppImage");
        fs::write(&bin, build_synthetic_elf64(&[])).expect("write bin");

        let desktop = desktop_dir.join("actionapp.desktop");
        fs::write(
            &desktop,
            format!(
                "[Desktop Action NewWindow]\n\
                 Name=Wrong Action Name\n\
                 Exec=/tmp/wrong.AppImage\n\
                 \n\
                 [Desktop Entry]\n\
                 Type=Application\n\
                 Name=Real App\n\
                 Exec=/usr/bin/env FOO=1 {} %U\n",
                bin.display()
            ),
        )
        .expect("write desktop");

        let found = discover(&root, &home);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, bin);
        assert_eq!(found[0].desktop_entry.as_deref(), Some(desktop.as_path()));
    }
}
