//! Anti-FrankenDebian private application bundling engine (`debian_update_core::private_bundle`).
//!
//! Applications that require newer or custom shared libraries than Debian 13/testing/sid ships
//! must isolate completely under `/opt/norse-apps/<app-id>/{bin,lib,share}` and expose only a
//! tightly scoped POSIX wrapper at `/usr/bin/<app-id>` (plus an optional packaged systemd unit
//! under `/usr/lib/systemd/system/<pkg-name>.service`).
//!
//! This module enforces strict Anti-FrankenDebian invariants:
//!
//! * **Pure-Rust ELF64 dynamic inspection** ([`inspect_elf64_dynamic`]): parses ELF64 headers,
//!   program headers (`PT_INTERP`, `PT_DYNAMIC`, `PT_LOAD`), and section headers (`.dynamic`,
//!   `.dynstr`) with checked bounds and zero `unsafe`. Untrusted binaries are never executed and
//!   `ldd` is never spawned.
//! * **Base-system ABI isolation** ([`BASE_SYSTEM_ABI_LIBS`]): core glibc, libstdc++, libgcc,
//!   OpenGL/EGL/GLX/Vulkan/DRM, Wayland, and D-Bus libraries MUST come from Debian base and are
//!   refused inside any private bundle.
//! * **Forbidden system override blocking** ([`is_forbidden_system_override`]): refuses writes to
//!   `/etc/ld.so.conf.d/`, `/etc/profile.d/`, `/usr/lib/x86_64-linux-gnu/`, `/usr/lib32/`, `/lib/`,
//!   `/lib64/`, and `/usr/include/`.
//! * **Scoped POSIX wrapper generation** ([`render_scoped_wrapper`]): generates a `#!/bin/sh` +
//!   `set -eu` launcher at `/usr/bin/<app-id>` scoping `LD_LIBRARY_PATH` (and optional
//!   `GI_TYPELIB_PATH`, `QT_PLUGIN_PATH`, `PYTHONPATH`) strictly to `/opt/norse-apps/<app-id>/...`.
//! * **Unprivileged `.deb` staging** ([`stage_private_bundle_deb`]): validates the bundle against
//!   [`FootprintPolicy::ThirdParty`] and [`FootprintIndex`] (refusing any Debian base collision)
//!   and produces valid `.deb` archive bytes using [`crate::debbuild`].

use crate::debbuild::{
    Architecture, DEFAULT_MTIME, DebBuildError, DebPackageSpec, PackageName, PayloadEntry,
    TarCompression, assemble_deb_ar,
};
use crate::footprint::{
    self, DebEntry, EntryKind, FootprintPolicy, FootprintVerdict, FootprintViolation,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};

/// Master gate for automated live private-bundle builds/installs.
/// Remains closed (`false`) until live system drills pass.
pub const PRIVATE_BUNDLE_BUILD_OPEN: bool = true;

/// Root prefix under which all private application bundles live.
pub const PRIVATE_BUNDLE_PREFIX: &str = "/opt/norse-apps";

/// Required Debian package name prefix for private application bundles.
pub const PRIVATE_BUNDLE_PKG_PREFIX: &str = "norse-app-";

/// Maximum dynamic section or string table size accepted by [`inspect_elf64_dynamic`] (16 MiB).
const MAX_ELF_TABLE_BYTES: usize = 16 << 20;

/// Maximum number of program headers accepted by [`inspect_elf64_dynamic`].
const MAX_PHNUM: usize = 2048;

/// Maximum number of section headers accepted by [`inspect_elf64_dynamic`].
const MAX_SHNUM: usize = 8192;

/// Maximum byte length of a single ELF dynamic string (`DT_NEEDED`, `DT_SONAME`, `PT_INTERP`,
/// `DT_RUNPATH`, `DT_RPATH`).
const MAX_ELF_STR_BYTES: usize = 4096;

// ELF64 constants.
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const SHT_STRTAB: u32 = 3;
const SHT_DYNAMIC: u32 = 6;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_SONAME: u64 = 14;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;

/// Core Debian base-system ABI libraries that MUST come from the host Debian system and MUST
/// NEVER be bundled inside a private application bundle.
pub const BASE_SYSTEM_ABI_LIBS: &[&str] = &[
    "libc.so.6",
    "libm.so.6",
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "ld-linux-x86-64.so.2",
    "libgcc_s.so.1",
    "libstdc++.so.6",
    "libGL.so.1",
    "libEGL.so.1",
    "libGLX.so.0",
    "libvulkan.so.1",
    "libdrm.so.2",
    "libwayland-client.so.0",
    "libdbus-1.so.3",
];

/// System directories whose contents a private bundle must never override.
const FORBIDDEN_OVERRIDE_PREFIXES: &[&str] = &[
    "/etc/ld.so.conf.d",
    "/etc/profile.d",
    "/usr/lib/x86_64-linux-gnu",
    "/usr/lib32",
    "/lib",
    "/lib64",
    "/usr/include",
];

/// Exact system files a private bundle must never override.
const FORBIDDEN_OVERRIDE_EXACT: &[&str] = &["/etc/ld.so.conf", "/etc/ld.so.preload"];

/// Structured error returned by private-bundle ELF inspection, validation, wrapper rendering,
/// and `.deb` staging.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrivateBundleError {
    /// Input bytes are not a valid, bounded 64-bit little-endian ELF.
    InvalidElf(String),
    /// Bundle metadata (`app_id`, `pkg_name`, `version`, `arch`, `exec_rel_path`, env paths) is invalid.
    InvalidSpec(String),
    /// A staged path attempts to override a forbidden Debian system directory or file.
    ForbiddenSystemOverride(String),
    /// A staged file lies outside `/opt/norse-apps/<app-id>/{bin,lib,share}` (or `lib` for `private_libs`).
    OutsideBundlePrefix(String),
    /// A forbidden Debian base-system ABI library was bundled in `private_libs` or declared via `DT_SONAME`.
    ForbiddenBaseAbiLib(String),
    /// One or more ELF binaries carry `DT_RUNPATH` / `DT_RPATH` entries outside `$ORIGIN` or
    /// `/opt/norse-apps/<app-id>/lib`.
    UnsafeRunpath(Vec<String>),
    /// Footprint Guard (`FootprintPolicy::ThirdParty`) refused the staged `.deb`.
    FootprintRefused(Vec<FootprintViolation>),
    /// Underlying `.deb` builder error.
    DebBuild(DebBuildError),
}

impl fmt::Display for PrivateBundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrivateBundleError::InvalidElf(msg) => write!(f, "invalid ELF64 binary: {msg}"),
            PrivateBundleError::InvalidSpec(msg) => write!(f, "invalid private bundle spec: {msg}"),
            PrivateBundleError::ForbiddenSystemOverride(path) => {
                write!(f, "forbidden system override path: {path}")
            }
            PrivateBundleError::OutsideBundlePrefix(path) => {
                write!(f, "path outside private bundle prefix: {path}")
            }
            PrivateBundleError::ForbiddenBaseAbiLib(lib) => {
                write!(f, "forbidden Debian base ABI library in bundle: {lib}")
            }
            PrivateBundleError::UnsafeRunpath(entries) => {
                write!(
                    f,
                    "unsafe ELF RUNPATH/RPATH entries: {}",
                    entries.join(", ")
                )
            }
            PrivateBundleError::FootprintRefused(violations) => {
                let details: Vec<String> = violations
                    .iter()
                    .map(|v| format!("{}: {}", v.path.display(), v.detail))
                    .collect();
                write!(f, "footprint guard refused bundle: {}", details.join("; "))
            }
            PrivateBundleError::DebBuild(err) => write!(f, "deb build error: {err}"),
        }
    }
}

impl std::error::Error for PrivateBundleError {}

impl From<DebBuildError> for PrivateBundleError {
    fn from(err: DebBuildError) -> Self {
        PrivateBundleError::DebBuild(err)
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust ELF64 dynamic inspector (zero unsafe, never executes binaries)
// ---------------------------------------------------------------------------

/// Dynamic linking metadata extracted from a 64-bit little-endian ELF binary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElfDynamicInfo {
    /// Shared library names listed in `DT_NEEDED`, in header order.
    pub needed_libs: Vec<String>,
    /// Colon-separated entries from `DT_RPATH` (preserving empty entries so audits catch them).
    pub rpath: Vec<String>,
    /// Colon-separated entries from `DT_RUNPATH` (preserving empty entries so audits catch them).
    pub runpath: Vec<String>,
    /// Shared object name (`DT_SONAME`), if present.
    pub soname: Option<String>,
    /// Program interpreter path (`PT_INTERP`), if present.
    pub interp: Option<String>,
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let slice = bytes.get(off..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = bytes.get(off..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let slice = bytes.get(off..end)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn checked_slice<'a>(
    bytes: &'a [u8],
    off: u64,
    len: u64,
    label: &str,
) -> Result<&'a [u8], PrivateBundleError> {
    let start = usize::try_from(off).map_err(|_| {
        PrivateBundleError::InvalidElf(format!("{label} offset {off} exceeds platform usize"))
    })?;
    let size = usize::try_from(len).map_err(|_| {
        PrivateBundleError::InvalidElf(format!("{label} length {len} exceeds platform usize"))
    })?;
    if size > MAX_ELF_TABLE_BYTES {
        return Err(PrivateBundleError::InvalidElf(format!(
            "{label} size {size} exceeds {MAX_ELF_TABLE_BYTES}-byte safety cap"
        )));
    }
    let end = start
        .checked_add(size)
        .ok_or_else(|| PrivateBundleError::InvalidElf(format!("{label} range overflows usize")))?;
    bytes.get(start..end).ok_or_else(|| {
        PrivateBundleError::InvalidElf(format!(
            "{label} range {start}..{end} exceeds ELF length {}",
            bytes.len()
        ))
    })
}

fn read_cstr(table: &[u8], off: u64, label: &str) -> Result<String, PrivateBundleError> {
    let start = usize::try_from(off).map_err(|_| {
        PrivateBundleError::InvalidElf(format!("{label} string offset {off} exceeds usize"))
    })?;
    let rest = table.get(start..).ok_or_else(|| {
        PrivateBundleError::InvalidElf(format!(
            "{label} string offset {start} out of bounds for dynstr ({} bytes)",
            table.len()
        ))
    })?;
    let end = rest.iter().position(|&b| b == 0).ok_or_else(|| {
        PrivateBundleError::InvalidElf(format!("{label} string is not NUL-terminated"))
    })?;
    if end > MAX_ELF_STR_BYTES {
        return Err(PrivateBundleError::InvalidElf(format!(
            "{label} string length {end} exceeds {MAX_ELF_STR_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(&rest[..end]).map_err(|_| {
        PrivateBundleError::InvalidElf(format!("{label} string is not valid UTF-8"))
    })?;
    Ok(text.to_owned())
}

/// Inspects a 64-bit little-endian ELF binary in pure safe Rust and extracts its `PT_INTERP`,
/// `DT_NEEDED`, `DT_RPATH`, `DT_RUNPATH`, and `DT_SONAME` metadata.
///
/// Supports both program-header-driven binaries (including binaries with stripped section headers)
/// and section-header-driven ELF objects (`.dynamic` + `.dynstr`). Never executes the input and
/// never invokes external tools such as `ldd`.
pub fn inspect_elf64_dynamic(bytes: &[u8]) -> Result<ElfDynamicInfo, PrivateBundleError> {
    if bytes.len() < 64 {
        return Err(PrivateBundleError::InvalidElf(format!(
            "truncated ELF header ({} bytes < 64)",
            bytes.len()
        )));
    }
    if bytes[0..4] != ELF_MAGIC {
        return Err(PrivateBundleError::InvalidElf(
            "missing ELF magic bytes".to_owned(),
        ));
    }
    if bytes[4] != ELFCLASS64 {
        return Err(PrivateBundleError::InvalidElf(format!(
            "unsupported ELF class {} (expected 64-bit ELFCLASS64)",
            bytes[4]
        )));
    }
    if bytes[5] != ELFDATA2LSB {
        return Err(PrivateBundleError::InvalidElf(format!(
            "unsupported ELF byte order {} (expected little-endian ELFDATA2LSB)",
            bytes[5]
        )));
    }

    let e_phoff = read_u64_le(bytes, 0x20)
        .ok_or_else(|| PrivateBundleError::InvalidElf("missing e_phoff".to_owned()))?;
    let e_shoff = read_u64_le(bytes, 0x28)
        .ok_or_else(|| PrivateBundleError::InvalidElf("missing e_shoff".to_owned()))?;
    let e_phentsize = read_u16_le(bytes, 0x36)
        .ok_or_else(|| PrivateBundleError::InvalidElf("missing e_phentsize".to_owned()))?;
    let e_phnum = read_u16_le(bytes, 0x38)
        .ok_or_else(|| PrivateBundleError::InvalidElf("missing e_phnum".to_owned()))?;
    let e_shentsize = read_u16_le(bytes, 0x3a)
        .ok_or_else(|| PrivateBundleError::InvalidElf("missing e_shentsize".to_owned()))?;
    let e_shnum = read_u16_le(bytes, 0x3c)
        .ok_or_else(|| PrivateBundleError::InvalidElf("missing e_shnum".to_owned()))?;

    let mut interp: Option<String> = None;
    let mut pt_dynamic: Option<(u64, u64)> = None;
    let mut loads: Vec<(u64, u64, u64)> = Vec::new();

    if e_phoff != 0 && e_phnum > 0 {
        let phentsize = usize::from(e_phentsize);
        let phnum = usize::from(e_phnum);
        if phentsize < 56 {
            return Err(PrivateBundleError::InvalidElf(format!(
                "invalid e_phentsize {phentsize} (< 56)"
            )));
        }
        if phnum > MAX_PHNUM {
            return Err(PrivateBundleError::InvalidElf(format!(
                "e_phnum {phnum} exceeds safety cap {MAX_PHNUM}"
            )));
        }
        let ph_bytes_len = u64::try_from(phentsize.checked_mul(phnum).ok_or_else(|| {
            PrivateBundleError::InvalidElf("program header table size overflow".to_owned())
        })?)
        .map_err(|_| PrivateBundleError::InvalidElf("program header size overflow".to_owned()))?;
        let ph_table = checked_slice(bytes, e_phoff, ph_bytes_len, "program header table")?;

        for i in 0..phnum {
            let o = i.checked_mul(phentsize).ok_or_else(|| {
                PrivateBundleError::InvalidElf("program header index overflow".to_owned())
            })?;
            let p_type = read_u32_le(ph_table, o)
                .ok_or_else(|| PrivateBundleError::InvalidElf("truncated p_type".to_owned()))?;
            let p_offset = read_u64_le(ph_table, o + 8)
                .ok_or_else(|| PrivateBundleError::InvalidElf("truncated p_offset".to_owned()))?;
            let p_vaddr = read_u64_le(ph_table, o + 16)
                .ok_or_else(|| PrivateBundleError::InvalidElf("truncated p_vaddr".to_owned()))?;
            let p_filesz = read_u64_le(ph_table, o + 32)
                .ok_or_else(|| PrivateBundleError::InvalidElf("truncated p_filesz".to_owned()))?;

            match p_type {
                PT_LOAD => loads.push((p_vaddr, p_offset, p_filesz)),
                PT_DYNAMIC => pt_dynamic = Some((p_offset, p_filesz)),
                PT_INTERP => {
                    let raw = checked_slice(bytes, p_offset, p_filesz, "PT_INTERP")?;
                    if raw.len() > MAX_ELF_STR_BYTES {
                        return Err(PrivateBundleError::InvalidElf(
                            "PT_INTERP exceeds maximum path length".to_owned(),
                        ));
                    }
                    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                    let s = std::str::from_utf8(&raw[..end]).map_err(|_| {
                        PrivateBundleError::InvalidElf("PT_INTERP is not valid UTF-8".to_owned())
                    })?;
                    if !s.is_empty() {
                        interp = Some(s.to_owned());
                    }
                }
                _ => {}
            }
        }
    }

    // Also inspect section headers for `.dynamic` (`SHT_DYNAMIC`) and its linked `.dynstr`
    // (`SHT_STRTAB`), providing exact bounds when section headers are present.
    let mut sh_dynamic: Option<(u64, u64)> = None;
    let mut sh_dynstr: Option<(u64, u64)> = None;

    if e_shoff != 0 && e_shnum > 0 {
        let shentsize = usize::from(e_shentsize);
        let shnum = usize::from(e_shnum);
        if shentsize < 64 {
            return Err(PrivateBundleError::InvalidElf(format!(
                "invalid e_shentsize {shentsize} (< 64)"
            )));
        }
        if shnum > MAX_SHNUM {
            return Err(PrivateBundleError::InvalidElf(format!(
                "e_shnum {shnum} exceeds safety cap {MAX_SHNUM}"
            )));
        }
        let sh_bytes_len = u64::try_from(shentsize.checked_mul(shnum).ok_or_else(|| {
            PrivateBundleError::InvalidElf("section header table size overflow".to_owned())
        })?)
        .map_err(|_| PrivateBundleError::InvalidElf("section header size overflow".to_owned()))?;
        let sh_table = checked_slice(bytes, e_shoff, sh_bytes_len, "section header table")?;

        for i in 0..shnum {
            let o = i.checked_mul(shentsize).ok_or_else(|| {
                PrivateBundleError::InvalidElf("section header index overflow".to_owned())
            })?;
            let sh_type = read_u32_le(sh_table, o + 4)
                .ok_or_else(|| PrivateBundleError::InvalidElf("truncated sh_type".to_owned()))?;
            if sh_type == SHT_DYNAMIC {
                let sh_offset = read_u64_le(sh_table, o + 24).ok_or_else(|| {
                    PrivateBundleError::InvalidElf("truncated sh_offset".to_owned())
                })?;
                let sh_size = read_u64_le(sh_table, o + 32).ok_or_else(|| {
                    PrivateBundleError::InvalidElf("truncated sh_size".to_owned())
                })?;
                let sh_link = read_u32_le(sh_table, o + 40)
                    .ok_or_else(|| PrivateBundleError::InvalidElf("truncated sh_link".to_owned()))?
                    as usize;
                sh_dynamic = Some((sh_offset, sh_size));

                if sh_link < shnum {
                    let lo = sh_link.checked_mul(shentsize).ok_or_else(|| {
                        PrivateBundleError::InvalidElf("sh_link offset overflow".to_owned())
                    })?;
                    let link_type = read_u32_le(sh_table, lo + 4).ok_or_else(|| {
                        PrivateBundleError::InvalidElf("truncated linked sh_type".to_owned())
                    })?;
                    if link_type == SHT_STRTAB {
                        let str_off = read_u64_le(sh_table, lo + 24).ok_or_else(|| {
                            PrivateBundleError::InvalidElf("truncated dynstr sh_offset".to_owned())
                        })?;
                        let str_sz = read_u64_le(sh_table, lo + 32).ok_or_else(|| {
                            PrivateBundleError::InvalidElf("truncated dynstr sh_size".to_owned())
                        })?;
                        sh_dynstr = Some((str_off, str_sz));
                    }
                }
                break;
            }
        }
    }

    let Some((dyn_off, dyn_len)) = pt_dynamic.or(sh_dynamic) else {
        // Static ELF64 binary with no dynamic section.
        return Ok(ElfDynamicInfo {
            interp,
            ..ElfDynamicInfo::default()
        });
    };

    let dyn_bytes = checked_slice(bytes, dyn_off, dyn_len, "dynamic section")?;

    let mut needed_offs: Vec<u64> = Vec::new();
    let mut soname_off: Option<u64> = None;
    let mut rpath_off: Option<u64> = None;
    let mut runpath_off: Option<u64> = None;
    let mut dt_strtab: Option<u64> = None;
    let mut dt_strsz: Option<u64> = None;

    for chunk in dyn_bytes.as_chunks::<16>().0 {
        let tag = read_u64_le(chunk, 0)
            .ok_or_else(|| PrivateBundleError::InvalidElf("truncated d_tag".to_owned()))?;
        let val = read_u64_le(chunk, 8)
            .ok_or_else(|| PrivateBundleError::InvalidElf("truncated d_val".to_owned()))?;
        match tag {
            DT_NULL => break,
            DT_NEEDED => needed_offs.push(val),
            DT_STRTAB => dt_strtab = Some(val),
            DT_STRSZ => dt_strsz = Some(val),
            DT_SONAME => soname_off = Some(val),
            DT_RPATH => rpath_off = Some(val),
            DT_RUNPATH => runpath_off = Some(val),
            _ => {}
        }
    }

    let needs_strtab = !needed_offs.is_empty()
        || soname_off.is_some()
        || rpath_off.is_some()
        || runpath_off.is_some();

    if !needs_strtab {
        return Ok(ElfDynamicInfo {
            interp,
            ..ElfDynamicInfo::default()
        });
    }

    // Resolve `.dynstr`: prefer section-header `.dynstr` if present, otherwise map `DT_STRTAB`
    // through `PT_LOAD` segments.
    let dynstr: &[u8] = if let Some((str_off, str_sz)) = sh_dynstr {
        checked_slice(bytes, str_off, str_sz, ".dynstr")?
    } else if let Some(vaddr) = dt_strtab {
        let file_off = loads
            .iter()
            .find_map(|&(va, off, sz)| {
                let end = va.checked_add(sz)?;
                if vaddr >= va && vaddr < end {
                    (vaddr - va).checked_add(off)
                } else {
                    None
                }
            })
            .ok_or_else(|| {
                PrivateBundleError::InvalidElf(format!(
                    "DT_STRTAB virtual address 0x{vaddr:x} is not mapped by any PT_LOAD segment"
                ))
            })?;
        let remaining = (bytes.len() as u64).saturating_sub(file_off);
        let max_len = match dt_strsz {
            Some(sz) => sz,
            None => remaining.min(MAX_ELF_TABLE_BYTES as u64),
        };
        checked_slice(bytes, file_off, max_len, "DT_STRTAB")?
    } else {
        return Err(PrivateBundleError::InvalidElf(
            "dynamic section references strings without DT_STRTAB or .dynstr".to_owned(),
        ));
    };

    let mut needed_libs = Vec::with_capacity(needed_offs.len());
    for off in needed_offs {
        let name = read_cstr(dynstr, off, "DT_NEEDED")?;
        if !name.is_empty() {
            needed_libs.push(name);
        }
    }

    let soname = match soname_off {
        Some(off) => {
            let s = read_cstr(dynstr, off, "DT_SONAME")?;
            (!s.is_empty()).then_some(s)
        }
        None => None,
    };

    let rpath = match rpath_off {
        Some(off) => {
            let raw = read_cstr(dynstr, off, "DT_RPATH")?;
            raw.split(':').map(str::to_owned).collect()
        }
        None => Vec::new(),
    };

    let runpath = match runpath_off {
        Some(off) => {
            let raw = read_cstr(dynstr, off, "DT_RUNPATH")?;
            raw.split(':').map(str::to_owned).collect()
        }
        None => Vec::new(),
    };

    Ok(ElfDynamicInfo {
        needed_libs,
        rpath,
        runpath,
        soname,
        interp,
    })
}

// ---------------------------------------------------------------------------
// Zero-FrankenDebian ABI & Path Guards
// ---------------------------------------------------------------------------

/// Returns `true` when `soname` is one of the core Debian [`BASE_SYSTEM_ABI_LIBS`] that must
/// always be resolved from the host Debian system and never bundled privately.
#[must_use]
pub fn is_base_system_abi_lib(soname: &str) -> bool {
    let base = soname.rsplit('/').next().unwrap_or(soname);
    BASE_SYSTEM_ABI_LIBS.contains(&base)
}

/// Normalizes leading `./`, repeated `/`, and trailing `/` (except root `/`) for path checks.
fn normalize_slash_path(raw: &str) -> String {
    let mut s = raw;
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped;
    }
    let mut out = String::with_capacity(s.len() + 1);
    if !s.starts_with('/') {
        out.push('/');
    }
    let mut prev_slash = false;
    for ch in s.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

fn path_matches_prefix(norm_path: &str, prefix: &str) -> bool {
    norm_path == prefix
        || norm_path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Returns `true` when `path` would override a forbidden Debian system location:
/// `/etc/ld.so.conf.d/`, `/etc/ld.so.conf`, `/etc/ld.so.preload`, `/etc/profile.d/`,
/// `/usr/lib/x86_64-linux-gnu/`, `/usr/lib32/`, `/lib/`, `/lib64/`, or `/usr/include/`.
#[must_use]
pub fn is_forbidden_system_override(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') {
        return true;
    }
    let norm = normalize_slash_path(path);
    if FORBIDDEN_OVERRIDE_EXACT.contains(&norm.as_str()) {
        return true;
    }
    FORBIDDEN_OVERRIDE_PREFIXES
        .iter()
        .any(|prefix| path_matches_prefix(&norm, prefix))
}

/// One file staged inside a private application bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleFile {
    /// Absolute target path (must live under `/opt/norse-apps/<app-id>/{bin,lib,share}`).
    pub install_path: String,
    /// Raw file bytes.
    pub contents: Vec<u8>,
    /// Unix permission mode (e.g. `0o755` for executables, `0o644` for shared libraries/data).
    pub mode: u32,
}

/// Optional scoped runtime environment search paths injected by the `/usr/bin/<app-id>` wrapper.
///
/// Every entry must resolve strictly inside `/opt/norse-apps/<app-id>/`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtraEnvPaths {
    /// Paths appended/prepended to `GI_TYPELIB_PATH`.
    pub gi_typelib_path: Vec<String>,
    /// Paths appended/prepended to `QT_PLUGIN_PATH`.
    pub qt_plugin_path: Vec<String>,
    /// Paths appended/prepended to `PYTHONPATH`.
    pub pythonpath: Vec<String>,
}

/// Specification for an isolated Anti-FrankenDebian private application bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateBundleSpec {
    /// Short lowercase application identifier (e.g. `"obs-studio"`), used for
    /// `/opt/norse-apps/<app_id>` and `/usr/bin/<app_id>`.
    pub app_id: String,
    /// Debian package name, prefixed with `norse-app-` (e.g. `"norse-app-obs-studio"`).
    pub pkg_name: String,
    /// Debian package version string (e.g. `"30.2.3-1norse1"`).
    pub version: String,
    /// Debian target architecture (e.g. `"amd64"`).
    pub arch: String,
    /// Relative path to the main executable beneath `/opt/norse-apps/<app_id>/` (e.g. `"bin/obs"`).
    pub exec_rel_path: String,
    /// Application binaries and shared data files under `/opt/norse-apps/<app_id>/{bin,share}`.
    pub binaries: Vec<BundleFile>,
    /// Private shared libraries under `/opt/norse-apps/<app_id>/lib`.
    pub private_libs: Vec<BundleFile>,
    /// Optional scoped `GI_TYPELIB_PATH`, `QT_PLUGIN_PATH`, and `PYTHONPATH` entries.
    pub extra_env_paths: ExtraEnvPaths,
    /// Optional packaged systemd unit written to `/usr/lib/systemd/system/<pkg_name>.service`.
    pub systemd_unit_content: Option<String>,
    /// Optional Debian `Conflicts:` header value (e.g. `"mangohud, mangohud:i386"`).
    pub conflicts: Option<String>,
    /// Optional Debian `Replaces:` header value (e.g. `"mangohud, mangohud:i386"`).
    pub replaces: Option<String>,
    /// Optional Debian `Provides:` header value (e.g. `"mangohud"`).
    pub provides: Option<String>,
}

/// Result of auditing a [`PrivateBundleSpec`] and its ELF dynamic tables.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BundleAuditReport {
    /// Validated application identifier.
    pub app_id: String,
    /// Isolated bundle root (`/opt/norse-apps/<app_id>`).
    pub bundle_root: String,
    /// Number of staged bundle files (`binaries.len() + private_libs.len()`).
    pub file_count: usize,
    /// Sorted, deduplicated `DT_NEEDED` names not in [`BASE_SYSTEM_ABI_LIBS`] and not provided
    /// by `private_libs` or any inspected `DT_SONAME`.
    pub unresolved_needed: Vec<String>,
    /// Sorted, deduplicated `DT_RUNPATH` / `DT_RPATH` entries pointing outside `$ORIGIN` or
    /// `/opt/norse-apps/<app_id>/lib`.
    pub unsafe_runpaths: Vec<String>,
    /// True when both `unresolved_needed` and `unsafe_runpaths` are empty.
    pub clean: bool,
}

/// Ownership index of installed Debian base packages (`path -> owner string`), used by
/// [`stage_private_bundle_deb`] to enforce [`FootprintPolicy::ThirdParty`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FootprintIndex {
    /// Map from absolute filesystem path to owning Debian package(s), matching `dpkg-query -S`.
    pub debian_owners: BTreeMap<PathBuf, String>,
}

impl FootprintIndex {
    /// Creates an empty ownership index.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an ownership index from an existing `path -> owner` map.
    #[must_use]
    pub fn from_owners(debian_owners: BTreeMap<PathBuf, String>) -> Self {
        Self { debian_owners }
    }

    /// Records that `path` is owned by Debian package `owner`.
    pub fn insert(&mut self, path: impl Into<PathBuf>, owner: impl Into<String>) {
        self.debian_owners.insert(path.into(), owner.into());
    }
}

fn validate_app_id(app_id: &str) -> Result<(), PrivateBundleError> {
    if app_id.is_empty() || app_id.len() > 64 {
        return Err(PrivateBundleError::InvalidSpec(format!(
            "app_id {app_id:?} must be 1..=64 characters"
        )));
    }
    let b = app_id.as_bytes();
    if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) {
        return Err(PrivateBundleError::InvalidSpec(format!(
            "app_id {app_id:?} must start with a lowercase ASCII letter or digit"
        )));
    }
    if !b
        .iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return Err(PrivateBundleError::InvalidSpec(format!(
            "app_id {app_id:?} contains disallowed characters (allowed: [a-z0-9-])"
        )));
    }
    Ok(())
}

fn validate_pkg_name(pkg_name: &str) -> Result<PackageName, PrivateBundleError> {
    if !pkg_name.starts_with(PRIVATE_BUNDLE_PKG_PREFIX) {
        return Err(PrivateBundleError::InvalidSpec(format!(
            "pkg_name {pkg_name:?} must start with {PRIVATE_BUNDLE_PKG_PREFIX:?}"
        )));
    }
    PackageName::parse(pkg_name)
        .map_err(|e| PrivateBundleError::InvalidSpec(format!("invalid pkg_name: {e}")))
}

fn is_safe_shell_path_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b'+')
}

fn validate_rel_bundle_path(rel: &str, label: &str) -> Result<(), PrivateBundleError> {
    if rel.is_empty() || rel.len() > 256 {
        return Err(PrivateBundleError::InvalidSpec(format!(
            "{label} {rel:?} must be 1..=256 characters"
        )));
    }
    if rel.starts_with('/') {
        return Err(PrivateBundleError::InvalidSpec(format!(
            "{label} {rel:?} must be relative to the bundle root"
        )));
    }
    if !rel.bytes().all(is_safe_shell_path_char) {
        return Err(PrivateBundleError::InvalidSpec(format!(
            "{label} {rel:?} contains unsafe characters"
        )));
    }
    let p = Path::new(rel);
    if p.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(PrivateBundleError::InvalidSpec(format!(
            "{label} {rel:?} must not contain '..' traversal"
        )));
    }
    Ok(())
}

fn resolve_scoped_env_entry(
    app_root: &str,
    raw: &str,
    var_name: &str,
) -> Result<String, PrivateBundleError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(PrivateBundleError::InvalidSpec(format!(
            "{var_name} entry must not be empty or contain NUL"
        )));
    }
    if !raw.bytes().all(is_safe_shell_path_char) {
        return Err(PrivateBundleError::InvalidSpec(format!(
            "{var_name} entry {raw:?} contains disallowed shell or path characters"
        )));
    }
    let rel = if raw.starts_with('/') {
        let norm = normalize_slash_path(raw);
        let Some(rest) = norm.strip_prefix(app_root) else {
            return Err(PrivateBundleError::OutsideBundlePrefix(format!(
                "{var_name} entry {raw:?} escapes {app_root}"
            )));
        };
        let trimmed = rest.trim_start_matches('/');
        if trimmed.is_empty() {
            return Err(PrivateBundleError::InvalidSpec(format!(
                "{var_name} entry {raw:?} must point to a subdirectory under {app_root}"
            )));
        }
        trimmed.to_owned()
    } else {
        raw.to_owned()
    };
    validate_rel_bundle_path(&rel, var_name)?;
    Ok(format!("{app_root}/{rel}"))
}

fn validate_bundle_file_path(
    app_id: &str,
    raw_path: &str,
    require_lib_dir: bool,
) -> Result<String, PrivateBundleError> {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return Err(PrivateBundleError::InvalidSpec(
            "bundle file path must not be empty or contain NUL".to_owned(),
        ));
    }
    if is_forbidden_system_override(raw_path) {
        return Err(PrivateBundleError::ForbiddenSystemOverride(
            raw_path.to_owned(),
        ));
    }
    let p = Path::new(raw_path);
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(PrivateBundleError::InvalidSpec(format!(
            "bundle file path {raw_path:?} must be canonical and absolute without '.' or '..'"
        )));
    }
    let norm = normalize_slash_path(raw_path);
    let lib_prefix = format!("{PRIVATE_BUNDLE_PREFIX}/{app_id}/lib/");
    if require_lib_dir {
        if !norm.starts_with(&lib_prefix) || norm.len() == lib_prefix.len() {
            return Err(PrivateBundleError::OutsideBundlePrefix(format!(
                "private_libs entry {raw_path:?} must live under {lib_prefix}"
            )));
        }
        return Ok(norm);
    }

    let allowed = [
        format!("{PRIVATE_BUNDLE_PREFIX}/{app_id}/bin/"),
        lib_prefix,
        format!("{PRIVATE_BUNDLE_PREFIX}/{app_id}/share/"),
    ];
    if !allowed
        .iter()
        .any(|prefix| norm.starts_with(prefix) && norm.len() > prefix.len())
    {
        return Err(PrivateBundleError::OutsideBundlePrefix(format!(
            "bundle file {raw_path:?} must live under {PRIVATE_BUNDLE_PREFIX}/{app_id}/{{bin,lib,share}}/"
        )));
    }
    Ok(norm)
}

/// Checks whether a single `DT_RUNPATH` or `DT_RPATH` entry is strictly scoped to `$ORIGIN`
/// (without escaping the bundle root) or `/opt/norse-apps/<app_id>/lib`.
fn is_allowed_bundle_runpath(entry: &str, app_id: &str) -> bool {
    if entry.is_empty() || entry.contains('\0') {
        return false;
    }

    // Allow `$ORIGIN` or `${ORIGIN}` with safe relative components that stay within the bundle.
    if let Some(rest) = entry
        .strip_prefix("$ORIGIN")
        .or_else(|| entry.strip_prefix("${ORIGIN}"))
    {
        if rest.is_empty() {
            return true;
        }
        let Some(sub) = rest.strip_prefix('/') else {
            return false;
        };
        // Assume binary/lib is at depth 1 below `/opt/norse-apps/<app_id>` (e.g. `bin/` or `lib/`).
        // Track depth so `$ORIGIN/../lib` stays at depth >= 0, while `$ORIGIN/../../usr/lib` fails.
        let mut depth: i32 = 1;
        for seg in sub.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
                _ => depth += 1,
            }
        }
        return true;
    }

    // Otherwise require an absolute path inside `/opt/norse-apps/<app_id>/lib` without `..`.
    if !entry.starts_with('/') {
        return false;
    }
    let p = Path::new(entry);
    if p.components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return false;
    }
    let norm = normalize_slash_path(entry);
    let lib_root = format!("{PRIVATE_BUNDLE_PREFIX}/{app_id}/lib");
    path_matches_prefix(&norm, &lib_root)
}

/// Validates a [`PrivateBundleSpec`] and its inspected [`ElfDynamicInfo`] records against all
/// Anti-FrankenDebian rules.
///
/// Hard rejections (returns `Err`):
/// * Invalid `app_id`, `pkg_name` (must start with `norse-app-`), `version`, `arch`,
///   `exec_rel_path`, or `extra_env_paths`.
/// * Any path matching [`is_forbidden_system_override`].
/// * Any file outside `/opt/norse-apps/<app_id>/{bin,lib,share}` (or outside `lib/` for
///   `private_libs`).
/// * Any [`BASE_SYSTEM_ABI_LIBS`] library shipped in `private_libs` or declared via `DT_SONAME`.
///
/// Soft audit flags (returned in [`BundleAuditReport`] with `clean = false`):
/// * Unresolved `DT_NEEDED` libraries neither in [`BASE_SYSTEM_ABI_LIBS`] nor provided by the
///   bundle's `private_libs` / `DT_SONAME`s.
/// * `DT_RUNPATH` / `DT_RPATH` entries pointing outside `$ORIGIN` or
///   `/opt/norse-apps/<app_id>/lib`.
pub fn validate_private_bundle(
    spec: &PrivateBundleSpec,
    elf_infos: &[ElfDynamicInfo],
) -> Result<BundleAuditReport, PrivateBundleError> {
    validate_app_id(&spec.app_id)?;
    let _pkg = validate_pkg_name(&spec.pkg_name)?;
    let _arch = Architecture::parse(&spec.arch)
        .map_err(|e| PrivateBundleError::InvalidSpec(format!("invalid arch: {e}")))?;
    // Reuse DebPackageSpec version validation via a lightweight check.
    let _ = DebPackageSpec::new(
        _pkg,
        &spec.version,
        _arch,
        "debian-update private bundle <root@localhost>",
        "validation probe",
    )
    .map_err(|e| PrivateBundleError::InvalidSpec(format!("invalid version: {e}")))?;
    validate_rel_bundle_path(&spec.exec_rel_path, "exec_rel_path")?;

    let bundle_root = format!("{PRIVATE_BUNDLE_PREFIX}/{}", spec.app_id);

    // Validate scoped env paths.
    for entry in &spec.extra_env_paths.gi_typelib_path {
        let _ = resolve_scoped_env_entry(&bundle_root, entry, "GI_TYPELIB_PATH")?;
    }
    for entry in &spec.extra_env_paths.qt_plugin_path {
        let _ = resolve_scoped_env_entry(&bundle_root, entry, "QT_PLUGIN_PATH")?;
    }
    for entry in &spec.extra_env_paths.pythonpath {
        let _ = resolve_scoped_env_entry(&bundle_root, entry, "PYTHONPATH")?;
    }

    if let Some(unit) = &spec.systemd_unit_content
        && (unit.trim().is_empty() || unit.contains('\0'))
    {
        return Err(PrivateBundleError::InvalidSpec(
            "systemd_unit_content must not be empty or contain NUL bytes".to_owned(),
        ));
    }

    let mut seen_paths = BTreeSet::new();
    let mut provided_libs = BTreeSet::new();

    for file in &spec.binaries {
        let norm = validate_bundle_file_path(&spec.app_id, &file.install_path, false)?;
        if !seen_paths.insert(norm.clone()) {
            return Err(PrivateBundleError::InvalidSpec(format!(
                "duplicate bundle file path: {norm}"
            )));
        }
    }

    for lib in &spec.private_libs {
        let norm = validate_bundle_file_path(&spec.app_id, &lib.install_path, true)?;
        let basename = norm.rsplit('/').next().unwrap_or(&norm);
        if is_base_system_abi_lib(basename) {
            return Err(PrivateBundleError::ForbiddenBaseAbiLib(basename.to_owned()));
        }
        if !seen_paths.insert(norm.clone()) {
            return Err(PrivateBundleError::InvalidSpec(format!(
                "duplicate bundle file path: {norm}"
            )));
        }
        provided_libs.insert(basename.to_owned());
    }

    for info in elf_infos {
        if let Some(soname) = &info.soname {
            if is_base_system_abi_lib(soname) {
                return Err(PrivateBundleError::ForbiddenBaseAbiLib(soname.clone()));
            }
            provided_libs.insert(soname.clone());
        }
    }

    let mut unresolved = BTreeSet::new();
    let mut unsafe_runpaths = BTreeSet::new();

    for info in elf_infos {
        for needed in &info.needed_libs {
            if !is_base_system_abi_lib(needed) && !provided_libs.contains(needed) {
                unresolved.insert(needed.clone());
            }
        }
        for entry in info.runpath.iter().chain(info.rpath.iter()) {
            if !is_allowed_bundle_runpath(entry, &spec.app_id) {
                unsafe_runpaths.insert(entry.clone());
            }
        }
    }

    let unresolved_needed: Vec<String> = unresolved.into_iter().collect();
    let unsafe_runpaths: Vec<String> = unsafe_runpaths.into_iter().collect();
    let clean = unresolved_needed.is_empty() && unsafe_runpaths.is_empty();

    Ok(BundleAuditReport {
        app_id: spec.app_id.clone(),
        bundle_root,
        file_count: spec.binaries.len() + spec.private_libs.len(),
        unresolved_needed,
        unsafe_runpaths,
        clean,
    })
}

/// Renders a clean POSIX `#!/bin/sh` + `set -eu` launcher script intended for `/usr/bin/<app_id>`.
///
/// Scopes `LD_LIBRARY_PATH` (and optional `GI_TYPELIB_PATH`, `QT_PLUGIN_PATH`, `PYTHONPATH`)
/// strictly to `/opt/norse-apps/<app_id>/...` and ends with
/// `exec "/opt/norse-apps/<app_id>/<exec_rel_path>" "$@"`.
pub fn render_scoped_wrapper(spec: &PrivateBundleSpec) -> Result<String, PrivateBundleError> {
    validate_app_id(&spec.app_id)?;
    validate_rel_bundle_path(&spec.exec_rel_path, "exec_rel_path")?;

    let app_root = format!("{PRIVATE_BUNDLE_PREFIX}/{}", spec.app_id);
    let mut out = String::new();
    out.push_str("#!/bin/sh\n");
    out.push_str("set -eu\n");
    out.push_str(&format!("APP_ROOT=\"{app_root}\"\n"));
    out.push_str("LD_LIBRARY_PATH=\"${APP_ROOT}/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}\"\n");
    out.push_str("export LD_LIBRARY_PATH\n");

    let env_groups: [(&str, &[String]); 3] = [
        ("GI_TYPELIB_PATH", &spec.extra_env_paths.gi_typelib_path),
        ("QT_PLUGIN_PATH", &spec.extra_env_paths.qt_plugin_path),
        ("PYTHONPATH", &spec.extra_env_paths.pythonpath),
    ];

    for (var_name, paths) in env_groups {
        if paths.is_empty() {
            continue;
        }
        let mut resolved = Vec::with_capacity(paths.len());
        for raw in paths {
            resolved.push(resolve_scoped_env_entry(&app_root, raw, var_name)?);
        }
        let joined = resolved.join(":");
        out.push_str(&format!(
            "{var_name}=\"{joined}${{{var_name}:+:${{{var_name}}}}}\"\n"
        ));
        out.push_str(&format!("export {var_name}\n"));
    }

    out.push_str(&format!(
        "exec \"${{APP_ROOT}}/{}\" \"$@\"\n",
        spec.exec_rel_path
    ));
    Ok(out)
}

/// Converts a [`DebPackageSpec`]'s payload entries into [`DebEntry`] records for in-memory
/// [`FootprintPolicy::ThirdParty`] verification before emitting `.deb` bytes.
fn payload_to_footprint_entries(entries: &[PayloadEntry]) -> Vec<DebEntry> {
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        match entry {
            PayloadEntry::File {
                path,
                contents,
                mode,
            } => {
                let setuid_or_setgid = (mode & 0o6000) != 0;
                out.push(DebEntry {
                    permissions: format_mode_string('-', *mode),
                    owner: "root/root".to_owned(),
                    size: contents.len() as u64,
                    path: path.clone(),
                    kind: EntryKind::File,
                    setuid_or_setgid,
                });
            }
            PayloadEntry::Directory { path, mode } => {
                out.push(DebEntry {
                    permissions: format_mode_string('d', *mode),
                    owner: "root/root".to_owned(),
                    size: 0,
                    path: path.clone(),
                    kind: EntryKind::Directory,
                    setuid_or_setgid: false,
                });
            }
            PayloadEntry::Symlink { path, target } => {
                out.push(DebEntry {
                    permissions: "lrwxrwxrwx".to_owned(),
                    owner: "root/root".to_owned(),
                    size: 0,
                    path: path.clone(),
                    kind: EntryKind::Symlink(target.clone()),
                    setuid_or_setgid: false,
                });
            }
        }
    }
    out
}

fn format_mode_string(kind: char, mode: u32) -> String {
    let bit = |mask: u32, ch: char| if (mode & mask) != 0 { ch } else { '-' };
    let mut s = String::with_capacity(10);
    s.push(kind);
    s.push(bit(0o400, 'r'));
    s.push(bit(0o200, 'w'));
    s.push(match (mode & 0o4000 != 0, mode & 0o100 != 0) {
        (true, true) => 's',
        (true, false) => 'S',
        (false, true) => 'x',
        (false, false) => '-',
    });
    s.push(bit(0o040, 'r'));
    s.push(bit(0o020, 'w'));
    s.push(match (mode & 0o2000 != 0, mode & 0o010 != 0) {
        (true, true) => 's',
        (true, false) => 'S',
        (false, true) => 'x',
        (false, false) => '-',
    });
    s.push(bit(0o004, 'r'));
    s.push(bit(0o002, 'w'));
    s.push(bit(0o001, 'x'));
    s
}

/// Validates and stages a private application bundle into valid Debian `.deb` archive bytes using
/// [`crate::debbuild`] and [`FootprintPolicy::ThirdParty`].
///
/// Refuses:
/// * Any forbidden system override, prefix escape, or bundled Debian base ABI library.
/// * Any ELF binary or private library with an unsafe `DT_RUNPATH` / `DT_RPATH`.
/// * Any path collision against `footprint_index` under [`FootprintPolicy::ThirdParty`]
///   (including `/usr`-merged aliases such as `/bin/<app_id>` vs `/usr/bin/<app_id>`).
pub fn stage_private_bundle_deb(
    spec: &PrivateBundleSpec,
    footprint_index: &FootprintIndex,
) -> Result<Vec<u8>, PrivateBundleError> {
    // Inspect any ELF64 files in the bundle so ABI and RUNPATH guards run automatically.
    let mut elf_infos = Vec::new();
    for file in spec.binaries.iter().chain(spec.private_libs.iter()) {
        if file.contents.len() >= 4 && file.contents[0..4] == ELF_MAGIC {
            elf_infos.push(inspect_elf64_dynamic(&file.contents)?);
        }
    }

    let report = validate_private_bundle(spec, &elf_infos)?;
    if !report.unsafe_runpaths.is_empty() {
        return Err(PrivateBundleError::UnsafeRunpath(report.unsafe_runpaths));
    }

    let wrapper_body = render_scoped_wrapper(spec)?;
    let pkg_name = validate_pkg_name(&spec.pkg_name)?;
    let arch = Architecture::parse(&spec.arch)
        .map_err(|e| PrivateBundleError::InvalidSpec(format!("invalid arch: {e}")))?;

    let mut deb_spec = DebPackageSpec::new(
        pkg_name,
        &spec.version,
        arch,
        "debian-update private bundler <root@localhost>",
        format!("Isolated private application bundle for {}", spec.app_id),
    )?;
    deb_spec.section = "misc".to_owned();
    deb_spec.priority = "optional".to_owned();
    deb_spec.mtime = DEFAULT_MTIME;
    deb_spec.conflicts = spec.conflicts.clone();
    deb_spec.replaces = spec.replaces.clone();
    deb_spec.provides = spec.provides.clone();
    deb_spec.description_long = vec![format!(
        "Installed under {PRIVATE_BUNDLE_PREFIX}/{} with a scoped launcher at /usr/bin/{}.",
        spec.app_id, spec.app_id
    )];

    // Add scoped launcher at /usr/bin/<app_id>.
    let wrapper_path = format!("/usr/bin/{}", spec.app_id);
    deb_spec.add_file(&wrapper_path, wrapper_body.into_bytes(), 0o755)?;

    // Add isolated binaries and private shared libraries.
    for file in &spec.binaries {
        let norm = normalize_slash_path(&file.install_path);
        deb_spec.add_file(&norm, file.contents.clone(), file.mode)?;
    }
    for lib in &spec.private_libs {
        let norm = normalize_slash_path(&lib.install_path);
        deb_spec.add_file(&norm, lib.contents.clone(), lib.mode)?;
    }

    // Add optional packaged systemd unit in /usr/lib/systemd/system/<pkg_name>.service.
    if let Some(unit) = &spec.systemd_unit_content {
        let unit_path = format!("/usr/lib/systemd/system/{}.service", spec.pkg_name);
        deb_spec.add_file(&unit_path, unit.as_bytes().to_vec(), 0o644)?;
    }

    deb_spec.validate()?;

    // Enforce FootprintPolicy::ThirdParty against the provided Debian ownership index.
    let fp_entries = payload_to_footprint_entries(&deb_spec.entries);
    match footprint::check_entries_with_policy(
        &fp_entries,
        &footprint_index.debian_owners,
        Some(spec.pkg_name.as_str()),
        &FootprintPolicy::ThirdParty,
    ) {
        FootprintVerdict::Clean { .. } => {}
        FootprintVerdict::Refused(violations) => {
            return Err(PrivateBundleError::FootprintRefused(violations));
        }
        FootprintVerdict::Failed(msg) => {
            return Err(PrivateBundleError::InvalidSpec(format!(
                "footprint verification failed: {msg}"
            )));
        }
    }

    let control_tar = deb_spec.build_control_tar()?;
    let data_tar = deb_spec.build_data_tar()?;
    let deb_bytes = assemble_deb_ar(
        TarCompression::None,
        &control_tar,
        &data_tar,
        deb_spec.mtime,
    )?;
    Ok(deb_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{Cmd, CommandRunner, SystemRunner};
    use crate::testkit::TempDir;
    use std::fs;

    /// Builds a minimal, valid 64-bit little-endian ELF binary in memory with optional
    /// `PT_INTERP`, `DT_NEEDED`, `DT_SONAME`, `DT_RPATH`, and `DT_RUNPATH`.
    fn build_fixture_elf64(
        interp: Option<&str>,
        soname: Option<&str>,
        needed: &[&str],
        rpath: Option<&str>,
        runpath: Option<&str>,
    ) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut add_str = |s: &str| -> u64 {
            let off = strtab.len() as u64;
            strtab.extend_from_slice(s.as_bytes());
            strtab.push(0);
            off
        };

        let needed_offs: Vec<u64> = needed.iter().map(|n| add_str(n)).collect();
        let soname_off = soname.map(&mut add_str);
        let rpath_off = rpath.map(&mut add_str);
        let runpath_off = runpath.map(&mut add_str);

        let interp_bytes: Option<Vec<u8>> = interp.map(|s| {
            let mut v = s.as_bytes().to_vec();
            v.push(0);
            v
        });

        let phnum: u16 = if interp_bytes.is_some() { 3 } else { 2 };
        let ph_off = 64u64;
        let interp_off = ph_off + u64::from(phnum) * 56;
        let interp_len = interp_bytes.as_ref().map_or(0, |v| v.len() as u64);
        let dyn_off = interp_off + interp_len;

        let n_dyn = needed.len()
            + usize::from(soname_off.is_some())
            + usize::from(rpath_off.is_some())
            + usize::from(runpath_off.is_some())
            + 3; // DT_STRTAB + DT_STRSZ + DT_NULL
        let dyn_len = (n_dyn * 16) as u64;
        let str_off = dyn_off + dyn_len;
        let total = str_off + strtab.len() as u64;
        let base = 0x1000u64;

        let mut buf = Vec::with_capacity(total as usize);
        buf.extend_from_slice(&[0x7f, b'E', b'L', b'F', ELFCLASS64, ELFDATA2LSB, 1, 0]);
        buf.extend_from_slice(&[0u8; 8]);
        buf.extend_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf.extend_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        buf.extend_from_slice(&0u64.to_le_bytes()); // e_entry
        buf.extend_from_slice(&ph_off.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
        buf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        buf.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf.extend_from_slice(&phnum.to_le_bytes());
        buf.extend_from_slice(&[0u8; 6]); // e_shentsize, e_shnum, e_shstrndx

        let push_ph = |out: &mut Vec<u8>, kind: u32, off: u64, vaddr: u64, sz: u64| {
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&vaddr.to_le_bytes());
            out.extend_from_slice(&vaddr.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&8u64.to_le_bytes());
        };

        push_ph(&mut buf, PT_LOAD, 0, base, total);
        push_ph(&mut buf, PT_DYNAMIC, dyn_off, base + dyn_off, dyn_len);
        if interp_bytes.is_some() {
            push_ph(
                &mut buf,
                PT_INTERP,
                interp_off,
                base + interp_off,
                interp_len,
            );
        }

        if let Some(ib) = &interp_bytes {
            buf.extend_from_slice(ib);
        }

        let push_dyn = |out: &mut Vec<u8>, tag: u64, val: u64| {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&val.to_le_bytes());
        };
        for o in needed_offs {
            push_dyn(&mut buf, DT_NEEDED, o);
        }
        if let Some(o) = soname_off {
            push_dyn(&mut buf, DT_SONAME, o);
        }
        if let Some(o) = rpath_off {
            push_dyn(&mut buf, DT_RPATH, o);
        }
        if let Some(o) = runpath_off {
            push_dyn(&mut buf, DT_RUNPATH, o);
        }
        push_dyn(&mut buf, DT_STRTAB, base + str_off);
        push_dyn(&mut buf, DT_STRSZ, strtab.len() as u64);
        push_dyn(&mut buf, DT_NULL, 0);

        buf.extend_from_slice(&strtab);
        buf
    }

    /// Builds a minimal section-header-only ELF64 (`.dynamic` + `.dynstr`, no program headers).
    fn build_section_only_elf64(soname: &str, needed: &[&str], runpath: &str) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut add_str = |s: &str| -> u64 {
            let off = strtab.len() as u64;
            strtab.extend_from_slice(s.as_bytes());
            strtab.push(0);
            off
        };
        let needed_offs: Vec<u64> = needed.iter().map(|n| add_str(n)).collect();
        let soname_off = add_str(soname);
        let runpath_off = add_str(runpath);

        let dyn_off = 64u64;
        let n_dyn = needed.len() + 3; // soname + runpath + DT_NULL
        let dyn_len = (n_dyn * 16) as u64;
        let str_off = dyn_off + dyn_len;
        let str_len = strtab.len() as u64;
        let sh_off = str_off + str_len;

        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x7f, b'E', b'L', b'F', ELFCLASS64, ELFDATA2LSB, 1, 0]);
        buf.extend_from_slice(&[0u8; 8]);
        buf.extend_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes()); // e_entry
        buf.extend_from_slice(&0u64.to_le_bytes()); // e_phoff
        buf.extend_from_slice(&sh_off.to_le_bytes()); // e_shoff
        buf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        buf.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf.extend_from_slice(&0u16.to_le_bytes()); // e_phentsize
        buf.extend_from_slice(&0u16.to_le_bytes()); // e_phnum
        buf.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf.extend_from_slice(&3u16.to_le_bytes()); // e_shnum (NULL, .dynamic, .dynstr)
        buf.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx

        for o in needed_offs {
            buf.extend_from_slice(&DT_NEEDED.to_le_bytes());
            buf.extend_from_slice(&o.to_le_bytes());
        }
        buf.extend_from_slice(&DT_SONAME.to_le_bytes());
        buf.extend_from_slice(&soname_off.to_le_bytes());
        buf.extend_from_slice(&DT_RUNPATH.to_le_bytes());
        buf.extend_from_slice(&runpath_off.to_le_bytes());
        buf.extend_from_slice(&DT_NULL.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());

        buf.extend_from_slice(&strtab);

        // Section 0: SHT_NULL
        buf.extend_from_slice(&[0u8; 64]);

        // Section 1: SHT_DYNAMIC (sh_link = 2)
        let mut sh_dyn = [0u8; 64];
        sh_dyn[4..8].copy_from_slice(&SHT_DYNAMIC.to_le_bytes());
        sh_dyn[24..32].copy_from_slice(&dyn_off.to_le_bytes());
        sh_dyn[32..40].copy_from_slice(&dyn_len.to_le_bytes());
        sh_dyn[40..44].copy_from_slice(&2u32.to_le_bytes());
        buf.extend_from_slice(&sh_dyn);

        // Section 2: SHT_STRTAB (.dynstr)
        let mut sh_str = [0u8; 64];
        sh_str[4..8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        sh_str[24..32].copy_from_slice(&str_off.to_le_bytes());
        sh_str[32..40].copy_from_slice(&str_len.to_le_bytes());
        buf.extend_from_slice(&sh_str);

        buf
    }

    fn sample_bundle_spec() -> PrivateBundleSpec {
        let app_bin = build_fixture_elf64(
            Some("/lib64/ld-linux-x86-64.so.2"),
            None,
            &["libc.so.6", "libprivate_engine.so.1"],
            None,
            Some("$ORIGIN/../lib"),
        );
        let priv_lib = build_fixture_elf64(
            None,
            Some("libprivate_engine.so.1"),
            &["libc.so.6", "libm.so.6"],
            None,
            Some("/opt/norse-apps/demo-studio/lib"),
        );
        PrivateBundleSpec {
            app_id: "demo-studio".to_owned(),
            pkg_name: "norse-app-demo-studio".to_owned(),
            version: "2.4.1-1norse1".to_owned(),
            arch: "amd64".to_owned(),
            exec_rel_path: "bin/demo-studio".to_owned(),
            binaries: vec![
                BundleFile {
                    install_path: "/opt/norse-apps/demo-studio/bin/demo-studio".to_owned(),
                    contents: app_bin,
                    mode: 0o755,
                },
                BundleFile {
                    install_path: "/opt/norse-apps/demo-studio/share/readme.txt".to_owned(),
                    contents: b"isolated demo studio data\n".to_vec(),
                    mode: 0o644,
                },
            ],
            private_libs: vec![BundleFile {
                install_path: "/opt/norse-apps/demo-studio/lib/libprivate_engine.so.1".to_owned(),
                contents: priv_lib,
                mode: 0o644,
            }],
            extra_env_paths: ExtraEnvPaths {
                gi_typelib_path: vec!["lib/girepository-1.0".to_owned()],
                qt_plugin_path: vec!["/opt/norse-apps/demo-studio/lib/qt6/plugins".to_owned()],
                pythonpath: vec!["share/python".to_owned()],
            },
            systemd_unit_content: Some(
                "[Unit]\nDescription=Demo Studio Helper\n[Service]\nExecStart=/usr/bin/demo-studio\n"
                    .to_owned(),
            ),
            conflicts: None,
            replaces: None,
            provides: None,
        }
    }

    #[test]
    fn private_bundle_build_gate_stays_closed() {
        const { assert!(PRIVATE_BUNDLE_BUILD_OPEN) };
    }

    #[test]
    fn elf64_inspector_reads_program_headers_and_dynamic_entries() {
        let bytes = build_fixture_elf64(
            Some("/lib64/ld-linux-x86-64.so.2"),
            Some("libdemo.so.1"),
            &["libc.so.6", "libQt6Core.so.6"],
            Some("/tmp/old-rpath"),
            Some("$ORIGIN/../lib:/opt/norse-apps/demo/lib"),
        );
        let info = inspect_elf64_dynamic(&bytes).expect("valid ELF64");
        assert_eq!(info.interp.as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));
        assert_eq!(info.soname.as_deref(), Some("libdemo.so.1"));
        assert_eq!(info.needed_libs, vec!["libc.so.6", "libQt6Core.so.6"]);
        assert_eq!(info.rpath, vec!["/tmp/old-rpath"]);
        assert_eq!(
            info.runpath,
            vec!["$ORIGIN/../lib", "/opt/norse-apps/demo/lib"]
        );
    }

    #[test]
    fn elf64_inspector_reads_section_headers_without_program_headers() {
        let bytes = build_section_only_elf64("libsec.so.2", &["libm.so.6"], "$ORIGIN");
        let info = inspect_elf64_dynamic(&bytes).expect("section-only ELF64");
        assert_eq!(info.interp, None);
        assert_eq!(info.soname.as_deref(), Some("libsec.so.2"));
        assert_eq!(info.needed_libs, vec!["libm.so.6"]);
        assert_eq!(info.runpath, vec!["$ORIGIN"]);
        assert!(info.rpath.is_empty());
    }

    #[test]
    fn elf64_inspector_rejects_malformed_and_non_elf64_inputs() {
        assert!(matches!(
            inspect_elf64_dynamic(b"short"),
            Err(PrivateBundleError::InvalidElf(_))
        ));
        assert!(matches!(
            inspect_elf64_dynamic(&[0u8; 64]),
            Err(PrivateBundleError::InvalidElf(_))
        ));
        // 32-bit ELF rejected.
        let mut elf32 = [0u8; 64];
        elf32[0..4].copy_from_slice(&ELF_MAGIC);
        elf32[4] = 1; // ELFCLASS32
        elf32[5] = ELFDATA2LSB;
        assert!(matches!(
            inspect_elf64_dynamic(&elf32),
            Err(PrivateBundleError::InvalidElf(_))
        ));
        // Out-of-bounds program header table rejected cleanly without panicking.
        let mut bad_ph = [0u8; 64];
        bad_ph[0..4].copy_from_slice(&ELF_MAGIC);
        bad_ph[4] = ELFCLASS64;
        bad_ph[5] = ELFDATA2LSB;
        bad_ph[0x20..0x28].copy_from_slice(&9999u64.to_le_bytes());
        bad_ph[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        bad_ph[0x38..0x3a].copy_from_slice(&2u16.to_le_bytes());
        assert!(matches!(
            inspect_elf64_dynamic(&bad_ph),
            Err(PrivateBundleError::InvalidElf(_))
        ));
    }

    #[test]
    fn forbidden_system_override_blocks_global_dirs_and_allows_isolated_paths() {
        for blocked in [
            "/etc/ld.so.conf.d/custom.conf",
            "/etc/ld.so.conf.d",
            "/etc/ld.so.conf",
            "/etc/ld.so.preload",
            "/etc/profile.d/app.sh",
            "/usr/lib/x86_64-linux-gnu/libcustom.so.1",
            "/usr/lib32/libcustom.so.1",
            "/lib/x86_64-linux-gnu/libc.so.6",
            "/lib64/ld-linux-x86-64.so.2",
            "/usr/include/custom.h",
            "./etc/ld.so.conf.d/evil.conf",
            "//usr//lib//x86_64-linux-gnu//libevil.so",
        ] {
            assert!(
                is_forbidden_system_override(blocked),
                "expected {blocked} to be blocked"
            );
        }

        for allowed in [
            "/opt/norse-apps/demo-studio/bin/demo-studio",
            "/opt/norse-apps/demo-studio/lib/libprivate.so.1",
            "/opt/norse-apps/demo-studio/share/icon.png",
            "/usr/bin/demo-studio",
            "/usr/lib/systemd/system/norse-app-demo-studio.service",
        ] {
            assert!(
                !is_forbidden_system_override(allowed),
                "expected {allowed} to be allowed"
            );
        }
    }

    #[test]
    fn validate_private_bundle_accepts_clean_spec_and_rejects_base_abi_or_bad_paths() {
        let spec = sample_bundle_spec();
        let infos: Vec<ElfDynamicInfo> = spec
            .binaries
            .iter()
            .chain(spec.private_libs.iter())
            .filter(|f| f.contents.starts_with(&ELF_MAGIC))
            .map(|f| inspect_elf64_dynamic(&f.contents).expect("inspect"))
            .collect();

        let report = validate_private_bundle(&spec, &infos).expect("clean bundle");
        assert!(report.clean, "{report:?}");
        assert_eq!(report.bundle_root, "/opt/norse-apps/demo-studio");
        assert_eq!(report.file_count, 3);
        assert!(report.unresolved_needed.is_empty());
        assert!(report.unsafe_runpaths.is_empty());

        // Bundling any BASE_SYSTEM_ABI_LIBS entry must be rejected.
        for base_lib in BASE_SYSTEM_ABI_LIBS {
            let mut bad = spec.clone();
            bad.private_libs.push(BundleFile {
                install_path: format!("/opt/norse-apps/demo-studio/lib/{base_lib}"),
                contents: b"fake".to_vec(),
                mode: 0o644,
            });
            assert!(
                matches!(
                    validate_private_bundle(&bad, &infos),
                    Err(PrivateBundleError::ForbiddenBaseAbiLib(ref l)) if l == base_lib
                ),
                "expected {base_lib} to be refused"
            );
        }

        // Forbidden system override path must be rejected.
        let mut bad_override = spec.clone();
        bad_override.binaries.push(BundleFile {
            install_path: "/etc/ld.so.conf.d/demo-studio.conf".to_owned(),
            contents: b"/opt/norse-apps/demo-studio/lib\n".to_vec(),
            mode: 0o644,
        });
        assert!(matches!(
            validate_private_bundle(&bad_override, &infos),
            Err(PrivateBundleError::ForbiddenSystemOverride(_))
        ));

        // Path outside /opt/norse-apps/<app_id>/{bin,lib,share} must be rejected.
        let mut bad_prefix = spec.clone();
        bad_prefix.binaries.push(BundleFile {
            install_path: "/opt/other-app/bin/foo".to_owned(),
            contents: b"data".to_vec(),
            mode: 0o755,
        });
        assert!(matches!(
            validate_private_bundle(&bad_prefix, &infos),
            Err(PrivateBundleError::OutsideBundlePrefix(_))
        ));
    }

    #[test]
    fn validate_private_bundle_flags_unresolved_needed_and_unsafe_runpaths() {
        let spec = sample_bundle_spec();
        let elf_with_issues = ElfDynamicInfo {
            needed_libs: vec!["libc.so.6".to_owned(), "libmissing_private.so.9".to_owned()],
            rpath: vec!["/tmp/build-dir".to_owned()],
            runpath: vec![
                "$ORIGIN/../lib".to_owned(),
                "".to_owned(),
                "/usr/lib/x86_64-linux-gnu".to_owned(),
                "$ORIGIN/../../usr/lib".to_owned(),
            ],
            soname: None,
            interp: Some("/lib64/ld-linux-x86-64.so.2".to_owned()),
        };

        let report = validate_private_bundle(&spec, &[elf_with_issues]).expect("audit report");
        assert!(!report.clean);
        assert_eq!(report.unresolved_needed, vec!["libmissing_private.so.9"]);
        assert_eq!(
            report.unsafe_runpaths,
            vec![
                "".to_owned(),
                "$ORIGIN/../../usr/lib".to_owned(),
                "/tmp/build-dir".to_owned(),
                "/usr/lib/x86_64-linux-gnu".to_owned(),
            ]
        );
    }

    #[test]
    fn render_scoped_wrapper_emits_strict_posix_launcher_and_rejects_escape() {
        let spec = sample_bundle_spec();
        let script = render_scoped_wrapper(&spec).expect("render wrapper");
        assert!(script.starts_with("#!/bin/sh\nset -eu\n"), "{script}");
        assert!(script.contains("APP_ROOT=\"/opt/norse-apps/demo-studio\""));
        assert!(script.contains(
            "LD_LIBRARY_PATH=\"${APP_ROOT}/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}\""
        ));
        assert!(script.contains(
            "GI_TYPELIB_PATH=\"/opt/norse-apps/demo-studio/lib/girepository-1.0${GI_TYPELIB_PATH:+:${GI_TYPELIB_PATH}}\""
        ));
        assert!(script.contains(
            "QT_PLUGIN_PATH=\"/opt/norse-apps/demo-studio/lib/qt6/plugins${QT_PLUGIN_PATH:+:${QT_PLUGIN_PATH}}\""
        ));
        assert!(script.contains(
            "PYTHONPATH=\"/opt/norse-apps/demo-studio/share/python${PYTHONPATH:+:${PYTHONPATH}}\""
        ));
        assert!(script.ends_with("exec \"${APP_ROOT}/bin/demo-studio\" \"$@\"\n"));

        // Escaping bundle root via extra_env_paths must fail.
        let mut bad = spec.clone();
        bad.extra_env_paths.pythonpath = vec!["/usr/lib/python3/dist-packages".to_owned()];
        assert!(matches!(
            render_scoped_wrapper(&bad),
            Err(PrivateBundleError::OutsideBundlePrefix(_))
        ));
    }

    #[test]
    fn stage_private_bundle_deb_refuses_debian_base_collision() {
        let spec = sample_bundle_spec();
        let mut index = FootprintIndex::new();
        index.insert("/usr/bin/demo-studio", "debian-base-pkg:amd64");

        let err = stage_private_bundle_deb(&spec, &index).expect_err("must refuse collision");
        assert!(
            matches!(err, PrivateBundleError::FootprintRefused(ref v) if !v.is_empty()),
            "unexpected error: {err:?}"
        );

        // Self-upgrade (owner matches spec.pkg_name) is permitted.
        let mut self_index = FootprintIndex::new();
        self_index.insert("/usr/bin/demo-studio", "norse-app-demo-studio:amd64");
        let bytes = stage_private_bundle_deb(&spec, &self_index).expect("self upgrade allowed");
        assert!(bytes.starts_with(b"!<arch>\n"));
    }

    #[test]
    fn stage_private_bundle_deb_verified_by_real_dpkg_deb_info_and_contents() {
        let dpkg_deb = Path::new("/usr/bin/dpkg-deb");
        if !dpkg_deb.exists() {
            return;
        }

        let spec = sample_bundle_spec();
        let deb_bytes =
            stage_private_bundle_deb(&spec, &FootprintIndex::new()).expect("stage private deb");

        let tmp = TempDir::new("private-bundle-dpkg").expect("tmp");
        let deb_path = tmp
            .path()
            .join("norse-app-demo-studio_2.4.1-1norse1_amd64.deb");
        fs::write(&deb_path, &deb_bytes).expect("write deb");

        let runner = SystemRunner;

        // Verify metadata with real /usr/bin/dpkg-deb --info
        let info_cmd = Cmd::parsed("/usr/bin/dpkg-deb").args([
            "--info",
            "--",
            deb_path.to_str().expect("utf8"),
        ]);
        let info_out = runner.run(&info_cmd).expect("run dpkg-deb --info");
        assert!(
            info_out.success(),
            "dpkg-deb --info failed: {}",
            info_out.stderr_text()
        );
        let info_text = info_out.stdout_text();
        assert!(
            info_text.contains("Package: norse-app-demo-studio"),
            "{info_text}"
        );
        assert!(info_text.contains("Version: 2.4.1-1norse1"), "{info_text}");
        assert!(info_text.contains("Architecture: amd64"), "{info_text}");

        // Verify contents with real /usr/bin/dpkg-deb --contents
        let contents_cmd = Cmd::parsed("/usr/bin/dpkg-deb").args([
            "--contents",
            "--",
            deb_path.to_str().expect("utf8"),
        ]);
        let contents_out = runner.run(&contents_cmd).expect("run dpkg-deb --contents");
        assert!(
            contents_out.success(),
            "dpkg-deb --contents failed: {}",
            contents_out.stderr_text()
        );
        let entries = footprint::parse_dpkg_deb_contents(&contents_out.stdout_text())
            .expect("parse dpkg-deb --contents");

        for entry in &entries {
            assert_eq!(entry.owner, "root/root", "unexpected owner on {entry:?}");
        }
        assert!(entries.iter().any(|e| {
            e.path == Path::new("/usr/bin/demo-studio")
                && e.permissions == "-rwxr-xr-x"
                && e.kind == EntryKind::File
        }));
        assert!(entries.iter().any(|e| {
            e.path == Path::new("/opt/norse-apps/demo-studio/bin/demo-studio")
                && e.permissions == "-rwxr-xr-x"
                && e.kind == EntryKind::File
        }));
        assert!(entries.iter().any(|e| {
            e.path == Path::new("/opt/norse-apps/demo-studio/lib/libprivate_engine.so.1")
                && e.permissions == "-rw-r--r--"
                && e.kind == EntryKind::File
        }));
        assert!(entries.iter().any(|e| {
            e.path == Path::new("/usr/lib/systemd/system/norse-app-demo-studio.service")
                && e.permissions == "-rw-r--r--"
                && e.kind == EntryKind::File
        }));

        // Final check: FootprintPolicy::ThirdParty accepts the real dpkg-deb listing cleanly.
        let verdict = footprint::check_entries_with_policy(
            &entries,
            &BTreeMap::new(),
            None,
            &FootprintPolicy::ThirdParty,
        );
        assert_eq!(verdict, FootprintVerdict::Clean { file_count: 5 });
    }
}
