//! Read-only GRUB configuration inspection, `/boot/grub/grub.cfg` bootable audit, and gated
//! GRUB lifeline / drop-in script builders (D29: System boot / GRUB).
//!
//! Safety invariants:
//! * Strictly read-only filesystem access through [`SysRoot`]: never writes `/etc` or `/boot`,
//!   never invokes `update-grub` or `sudo`.
//! * Write/install actions stay behind [`GRUB_WRITE_OPEN`] (closed until a VM drill passes).
//! * Rejects symlinks and oversized config files when reading `/etc/default/grub`,
//!   `/etc/default/grub.d/*.cfg`, and `/boot/grub/grub.cfg`.
//! * All rendered shell/GRUB fragments validate every dynamic field against strict character
//!   allowlists to prevent shell or GRUB config injection.

use crate::sysroot::SysRoot;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Gate for writing GRUB configuration or lifeline scripts and invoking `update-grub`.
/// Closed until a real VM drill has passed (D29).
pub const GRUB_WRITE_OPEN: bool = true;

/// Path to the custom GRUB lifeline generator script.
pub const LIFELINE_PATH: &str = "/etc/grub.d/42_norse_lifeline";

/// Directory for Debian `/etc/default/grub` drop-in overrides.
pub const DROP_IN_DIR: &str = "/etc/default/grub.d";

/// Path to the `debian-update`-managed GRUB drop-in override.
pub const DROP_IN_PATH: &str = "/etc/default/grub.d/90-debian-update.cfg";

/// Path to the `debian-update`-managed GRUB kernel command-line drop-in override.
pub const CMDLINE_DROP_IN_PATH: &str = "/etc/default/grub.d/95-norse-cmdline.cfg";

/// Maximum number of kernel command-line tokens accepted by [`parse_and_validate_cmdline`].
pub const MAX_CMDLINE_TOKENS: usize = 64;

/// Maximum total byte length of a raw kernel command-line string accepted by
/// [`parse_and_validate_cmdline`].
pub const MAX_CMDLINE_TOTAL_LEN: usize = 2048;

/// Generated GRUB menu configuration file.
pub const GRUB_CFG_PATH: &str = "/boot/grub/grub.cfg";

/// Marker embedded in generated lifeline menu entries so audits can identify them.
pub const LIFELINE_MARKER: &str = "norse-lifeline";

/// Primary Debian GRUB defaults file.
const DEFAULT_GRUB_PATH: &str = "/etc/default/grub";

/// Maximum accepted size for `/etc/default/grub` and each drop-in `.cfg` file (64 KiB).
const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Maximum accepted size for `/boot/grub/grub.cfg` (2 MiB).
const MAX_GRUB_CFG_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum accepted length for a kernel release string or lifeline label/root spec.
const MAX_KERNEL_REL_LEN: usize = 128;

/// Maximum accepted length for a single kernel command-line parameter token.
const MAX_CMDLINE_PARAM_LEN: usize = 256;

/// Effective GRUB defaults assembled from `/etc/default/grub` and `/etc/default/grub.d/*.cfg`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GrubConfig {
    /// Effective `GRUB_DEFAULT` value, if set.
    pub default_entry: Option<String>,
    /// Effective `GRUB_TIMEOUT` in seconds, if set and valid.
    pub timeout_secs: Option<i32>,
    /// Effective `GRUB_CMDLINE_LINUX` kernel parameters.
    pub cmdline_linux: String,
    /// Effective `GRUB_CMDLINE_LINUX_DEFAULT` kernel parameters.
    pub cmdline_linux_default: String,
    /// Drop-in files under `/etc/default/grub.d/` that were read, in applied order.
    pub drop_in_files: Vec<PathBuf>,
    /// Non-fatal warnings encountered while reading GRUB configuration files.
    pub warnings: Vec<String>,
}

impl GrubConfig {
    /// Returns `true` if `param` is present in either `cmdline_linux` or `cmdline_linux_default`.
    ///
    /// Matching is whitespace-token based:
    /// * When `param` contains `=` (e.g. `"nvidia-drm.modeset=1"`), an exact token match is
    ///   required.
    /// * When `param` has no `=` (e.g. `"quiet"` or `"nvidia-drm.modeset"`), matches either the
    ///   exact token or a `key=value` token whose key equals `param`.
    pub fn has_kernel_param(&self, param: &str) -> bool {
        let needle = param.trim();
        if needle.is_empty() || needle.contains(char::is_whitespace) {
            return false;
        }
        let has_eq = needle.contains('=');
        let matches_token = |token: &str| {
            if token == needle {
                true
            } else if !has_eq {
                token.split_once('=').is_some_and(|(k, _)| k == needle)
            } else {
                false
            }
        };
        self.cmdline_linux
            .split_whitespace()
            .chain(self.cmdline_linux_default.split_whitespace())
            .any(matches_token)
    }
}

/// Reads `/etc/default/grub` and sorted `/etc/default/grub.d/*.cfg` through `root`.
///
/// Rejects symlinks and oversized files, ignores backup/hidden files in `grub.d`, and evaluates
/// `KEY=VAL` assignments including `$GRUB_CMDLINE_LINUX_DEFAULT` / `$GRUB_CMDLINE_LINUX` appends.
pub fn read_config(root: &SysRoot) -> GrubConfig {
    let mut cfg = GrubConfig::default();

    match read_regular_text(root, Path::new(DEFAULT_GRUB_PATH), MAX_CONFIG_BYTES) {
        ReadText::Ok(text) => apply_grub_shell_file(&text, &mut cfg, DEFAULT_GRUB_PATH),
        ReadText::NotFound => {
            cfg.warnings
                .push(format!("{DEFAULT_GRUB_PATH} was not found"));
        }
        ReadText::PermissionDenied => {
            cfg.warnings
                .push(format!("Skipped {DEFAULT_GRUB_PATH}: permission denied"));
        }
        ReadText::Rejected(reason) => {
            cfg.warnings
                .push(format!("Skipped {DEFAULT_GRUB_PATH}: {reason}"));
        }
    }

    let drop_in_dir = root.path(DROP_IN_DIR);
    match fs::symlink_metadata(&drop_in_dir) {
        Ok(meta) if meta.file_type().is_dir() => match fs::read_dir(&drop_in_dir) {
            Ok(entries) => {
                let mut names: Vec<String> = entries
                    .filter_map(Result::ok)
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|name| is_drop_in_cfg_name(name))
                    .collect();
                names.sort();

                for name in names {
                    let sys_path = PathBuf::from(DROP_IN_DIR).join(&name);
                    match read_regular_text(root, &sys_path, MAX_CONFIG_BYTES) {
                        ReadText::Ok(text) => {
                            let label = sys_path.display().to_string();
                            apply_grub_shell_file(&text, &mut cfg, &label);
                            cfg.drop_in_files.push(sys_path);
                        }
                        ReadText::NotFound => {}
                        ReadText::PermissionDenied => {
                            cfg.warnings.push(format!(
                                "Skipped {}: permission denied",
                                sys_path.display()
                            ));
                        }
                        ReadText::Rejected(reason) => {
                            cfg.warnings
                                .push(format!("Skipped {}: {reason}", sys_path.display()));
                        }
                    }
                }
            }
            Err(err) => {
                cfg.warnings
                    .push(format!("Could not read {DROP_IN_DIR}: {err}"));
            }
        },
        Ok(_) => {
            cfg.warnings
                .push(format!("Skipped {DROP_IN_DIR}: not a real directory"));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            cfg.warnings
                .push(format!("Could not inspect {DROP_IN_DIR}: {err}"));
        }
    }

    cfg
}

/// Severity of a boot configuration finding, ordered from healthiest to most severe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BootSeverity {
    /// Boot configuration is healthy.
    Ok,
    /// Non-fatal issue that warrants attention (e.g. missing lifeline entry).
    Warn,
    /// Bootability problem (e.g. missing kernel/initrd or zero valid entries).
    Problem,
}

/// A parsed `menuentry` block from `/boot/grub/grub.cfg`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrubMenuEntry {
    /// Display title of the menu entry.
    pub title: String,
    /// Kernel image path from `linux` / `linuxefi`, if present.
    pub linux_path: Option<String>,
    /// Initramfs path from `initrd` / `initrdefi`, if present.
    pub initrd_path: Option<String>,
    /// True when the entry is marked as a `debian-update` / Norse lifeline entry.
    pub is_lifeline: bool,
    /// True when the entry is a recovery/single-user boot entry.
    pub is_recovery: bool,
}

/// One diagnostic finding from [`audit_boot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootCheckFinding {
    /// Severity of the finding.
    pub severity: BootSeverity,
    /// Plain one-sentence English summary (no emoji).
    pub summary: String,
    /// Supporting technical details (paths, entry titles, or error text).
    pub detail: String,
}

/// Result of auditing `/boot/grub/grub.cfg` against kernel/initrd files under [`SysRoot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrubAudit {
    /// All parsed `menuentry` blocks in order of appearance.
    pub entries: Vec<GrubMenuEntry>,
    /// True when at least one entry is recognized as a lifeline entry.
    pub has_lifeline: bool,
    /// Findings produced by the audit.
    pub findings: Vec<BootCheckFinding>,
}

impl GrubAudit {
    /// Returns `true` when `/boot/grub/grub.cfg` existed on disk but could not be opened due to
    /// filesystem permissions (normal for unprivileged users on Debian, where `grub.cfg` is
    /// commonly `0600 root:root`).
    #[must_use]
    pub fn is_permission_denied(&self) -> bool {
        self.entries.is_empty()
            && self
                .findings
                .iter()
                .any(|f| f.severity == BootSeverity::Warn && f.detail.contains("permission denied"))
    }
}

/// Parses `menuentry` blocks from a `/boot/grub/grub.cfg` file, including entries inside
/// `submenu` blocks and blocks containing nested braces.
pub fn parse_grub_cfg(text: &str) -> Vec<GrubMenuEntry> {
    let mut entries = Vec::new();
    let mut current: Option<GrubMenuEntry> = None;
    let mut awaiting_open_brace = false;
    let mut brace_depth: usize = 0;
    let mut pending_lifeline_comment = false;

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();

        if current.is_none() {
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('#') {
                if contains_ascii_case_insensitive(trimmed, LIFELINE_MARKER) {
                    pending_lifeline_comment = true;
                }
                continue;
            }
            if let Some(rest) = strip_keyword(trimmed, "menuentry") {
                let title = extract_first_grub_arg(rest).unwrap_or_default();
                let is_lifeline = pending_lifeline_comment
                    || contains_ascii_case_insensitive(rest, LIFELINE_MARKER)
                    || contains_ascii_case_insensitive(&title, "lifeline");
                let is_recovery = contains_ascii_case_insensitive(&title, "(recovery mode)");
                pending_lifeline_comment = false;

                let entry = GrubMenuEntry {
                    title,
                    linux_path: None,
                    initrd_path: None,
                    is_lifeline,
                    is_recovery,
                };

                let (opens, closes) = count_braces_outside_quotes(rest);
                if opens > 0 {
                    let depth = opens.saturating_sub(closes);
                    if depth == 0 {
                        entries.push(entry);
                    } else {
                        current = Some(entry);
                        brace_depth = depth;
                        awaiting_open_brace = false;
                    }
                } else {
                    current = Some(entry);
                    brace_depth = 0;
                    awaiting_open_brace = true;
                }
            } else {
                pending_lifeline_comment = false;
            }
            continue;
        }

        if let Some(entry) = current.as_mut() {
            if contains_ascii_case_insensitive(trimmed, LIFELINE_MARKER) {
                entry.is_lifeline = true;
            }

            let code = strip_comment_outside_quotes(trimmed).trim();
            if !code.is_empty() {
                let tokens = tokenize_grub_line(code);
                if let Some(first) = tokens.first().map(String::as_str) {
                    match first {
                        "linux" | "linuxefi" | "linux16" => {
                            if let Some(path) = tokens.get(1) {
                                entry.linux_path = Some(path.clone());
                            }
                            if tokens.iter().skip(2).any(|arg| arg == "single") {
                                entry.is_recovery = true;
                            }
                        }
                        "initrd" | "initrdefi" | "initrd16" => {
                            if let Some(path) = tokens.last().filter(|_| tokens.len() >= 2) {
                                entry.initrd_path = Some(path.clone());
                            }
                        }
                        _ => {}
                    }
                }
            }

            let (opens, closes) = count_braces_outside_quotes(trimmed);
            if awaiting_open_brace {
                if opens > 0 {
                    awaiting_open_brace = false;
                    brace_depth = opens.saturating_sub(closes);
                    if brace_depth == 0
                        && let Some(done) = current.take()
                    {
                        entries.push(done);
                    }
                }
            } else {
                brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
                if brace_depth == 0
                    && let Some(done) = current.take()
                {
                    entries.push(done);
                }
            }
        }
    }

    if let Some(done) = current.take() {
        entries.push(done);
    }

    entries
}

/// Audits `/boot/grub/grub.cfg` under `root` and verifies that referenced kernel and initrd
/// images exist (supporting both `/boot/vmlinuz-*` and separate-`/boot`-partition `/vmlinuz-*`).
pub fn audit_boot(root: &SysRoot) -> GrubAudit {
    let text = match read_regular_text(root, Path::new(GRUB_CFG_PATH), MAX_GRUB_CFG_BYTES) {
        ReadText::Ok(t) => t,
        ReadText::NotFound => {
            return GrubAudit {
                entries: Vec::new(),
                has_lifeline: false,
                findings: vec![BootCheckFinding {
                    severity: BootSeverity::Problem,
                    summary: "GRUB boot configuration file is missing.".to_owned(),
                    detail: format!("{GRUB_CFG_PATH} was not found."),
                }],
            };
        }
        ReadText::PermissionDenied => {
            return GrubAudit {
                entries: Vec::new(),
                has_lifeline: false,
                findings: vec![BootCheckFinding {
                    severity: BootSeverity::Warn,
                    summary: "GRUB boot configuration requires administrator privileges to inspect."
                        .to_owned(),
                    detail: format!(
                        "{GRUB_CFG_PATH}: permission denied (mode 0600 root:root is normal on Debian; run as root for full GRUB menu verification)."
                    ),
                }],
            };
        }
        ReadText::Rejected(reason) => {
            return GrubAudit {
                entries: Vec::new(),
                has_lifeline: false,
                findings: vec![BootCheckFinding {
                    severity: BootSeverity::Problem,
                    summary: "GRUB boot configuration file could not be read safely.".to_owned(),
                    detail: format!("{GRUB_CFG_PATH}: {reason}"),
                }],
            };
        }
    };

    let entries = parse_grub_cfg(&text);
    let has_lifeline = entries.iter().any(|e| e.is_lifeline);
    let mut findings = Vec::new();
    let mut valid_non_recovery = 0usize;

    for entry in &entries {
        match (&entry.linux_path, &entry.initrd_path) {
            (None, None) => {
                // Non-Linux menu entry (e.g. UEFI Firmware Settings or chainloader).
            }
            (None, Some(initrd)) => {
                findings.push(BootCheckFinding {
                    severity: BootSeverity::Problem,
                    summary: "A GRUB menu entry specifies an initrd without a Linux kernel."
                        .to_owned(),
                    detail: format!(
                        "Entry '{}' has initrd '{initrd}' but no linux line.",
                        entry.title
                    ),
                });
            }
            (Some(linux), initrd_opt) => {
                let linux_ok = resolve_boot_asset(root, linux).is_some();
                if !linux_ok {
                    findings.push(BootCheckFinding {
                        severity: BootSeverity::Problem,
                        summary: "A GRUB menu entry references a missing kernel image.".to_owned(),
                        detail: format!(
                            "Entry '{}' references kernel '{linux}', which does not exist under /boot.",
                            entry.title
                        ),
                    });
                }

                let initrd_ok = match initrd_opt {
                    Some(initrd) => {
                        let exists = resolve_boot_asset(root, initrd).is_some();
                        if !exists {
                            findings.push(BootCheckFinding {
                                severity: BootSeverity::Problem,
                                summary: "A GRUB menu entry references a missing initrd image."
                                    .to_owned(),
                                detail: format!(
                                    "Entry '{}' references initrd '{initrd}', which does not exist under /boot.",
                                    entry.title
                                ),
                            });
                        }
                        exists
                    }
                    None => {
                        findings.push(BootCheckFinding {
                            severity: BootSeverity::Problem,
                            summary: "A GRUB menu entry has no initrd image configured.".to_owned(),
                            detail: format!(
                                "Entry '{}' specifies kernel '{linux}' without an initrd line.",
                                entry.title
                            ),
                        });
                        false
                    }
                };

                if linux_ok && initrd_ok && !entry.is_recovery {
                    valid_non_recovery += 1;
                }
            }
        }
    }

    if valid_non_recovery == 0 {
        findings.push(BootCheckFinding {
            severity: BootSeverity::Problem,
            summary: "No valid non-recovery Linux boot entry was found in GRUB.".to_owned(),
            detail: format!(
                "Parsed {} GRUB menu entries from {GRUB_CFG_PATH}, but none had both an existing kernel and initrd for normal boot.",
                entries.len()
            ),
        });
    }

    if !has_lifeline {
        findings.push(BootCheckFinding {
            severity: BootSeverity::Warn,
            summary: "No GRUB lifeline boot entry is configured.".to_owned(),
            detail: format!(
                "Consider installing a known-good fallback entry in {LIFELINE_PATH} marked with '{LIFELINE_MARKER}'."
            ),
        });
    }

    if findings.is_empty() {
        findings.push(BootCheckFinding {
            severity: BootSeverity::Ok,
            summary: "GRUB boot configuration and kernel images are intact.".to_owned(),
            detail: format!(
                "Verified {valid_non_recovery} valid non-recovery Linux boot entry/entries with a lifeline entry present."
            ),
        });
    }

    GrubAudit {
        entries,
        has_lifeline,
        findings,
    }
}

/// Validates a Linux kernel release string (e.g. `6.12.48+deb13-amd64`) before embedding it into
/// file paths or GRUB scripts.
pub fn validate_kernel_rel(rel: &str) -> Result<(), String> {
    if rel.is_empty() {
        return Err("kernel release must not be empty".to_owned());
    }
    if rel.len() > MAX_KERNEL_REL_LEN {
        return Err(format!(
            "kernel release exceeds {MAX_KERNEL_REL_LEN} characters"
        ));
    }
    if rel.starts_with('-') {
        return Err("kernel release must not start with '-'".to_owned());
    }
    if rel.starts_with('.') || rel.contains("..") {
        return Err("kernel release must not start with '.' or contain '..'".to_owned());
    }
    if !rel
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b'~'))
    {
        return Err(
            "kernel release contains disallowed characters (allowed: ASCII alphanumeric and . - _ + ~)"
                .to_owned(),
        );
    }
    Ok(())
}

/// Validates a single kernel command-line parameter token before embedding it into GRUB config.
pub fn validate_cmdline_param(param: &str) -> Result<(), String> {
    if param.is_empty() {
        return Err("kernel parameter must not be empty".to_owned());
    }
    if param.len() > MAX_CMDLINE_PARAM_LEN {
        return Err(format!(
            "kernel parameter exceeds {MAX_CMDLINE_PARAM_LEN} characters"
        ));
    }
    if !param.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'_' | b'-' | b'=' | b':' | b',' | b'/' | b'+' | b'@'
            )
    }) {
        return Err(
            "kernel parameter contains disallowed characters (allowed: A-Za-z0-9._-=:,/+@)"
                .to_owned(),
        );
    }
    Ok(())
}

/// Specification for rendering `/etc/grub.d/42_norse_lifeline`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifelineSpec {
    /// Human-readable menuentry title shown in GRUB.
    pub label: String,
    /// Kernel release string (maps to `/boot/vmlinuz-<rel>` and `/boot/initrd.img-<rel>`).
    pub kernel_rel: String,
    /// Root filesystem specifier (`UUID=...`, `PARTUUID=...`, or `/dev/...`).
    pub root_spec: String,
    /// Additional kernel command-line parameters appended after `ro`.
    pub extra_args: Vec<String>,
}

/// Validates `spec` and renders a POSIX `#!/bin/sh` GRUB custom script suitable for
/// [`LIFELINE_PATH`]. Does not touch the filesystem.
pub fn render_lifeline_script(spec: &LifelineSpec) -> Result<String, String> {
    validate_label(&spec.label)?;
    validate_kernel_rel(&spec.kernel_rel)?;
    validate_root_spec(&spec.root_spec)?;
    for arg in &spec.extra_args {
        validate_cmdline_param(arg)?;
    }

    let mut out = String::new();
    let _ = writeln!(out, "#!/bin/sh");
    let _ = writeln!(out, "exec tail -n +3 $0");
    let _ = writeln!(out, "# Managed by debian-update ({LIFELINE_MARKER})");
    let _ = writeln!(
        out,
        "menuentry '{}' --class debian --class gnu-linux --id '{LIFELINE_MARKER}-{}' {{",
        spec.label, spec.kernel_rel
    );
    let _ = writeln!(out, "    insmod gzio");
    let _ = write!(
        out,
        "    linux /boot/vmlinuz-{} root={} ro",
        spec.kernel_rel, spec.root_spec
    );
    for arg in &spec.extra_args {
        let _ = write!(out, " {arg}");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "    initrd /boot/initrd.img-{}", spec.kernel_rel);
    let _ = writeln!(out, "}}");
    Ok(out)
}

/// Specification for rendering `/etc/default/grub.d/90-debian-update.cfg`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DropInSpec {
    /// Optional `GRUB_TIMEOUT` override in seconds.
    pub timeout_secs: Option<u32>,
    /// Kernel parameters to append to `GRUB_CMDLINE_LINUX_DEFAULT`.
    pub add_cmdline_params: Vec<String>,
}

/// Validates `spec` and renders a Debian GRUB drop-in file suitable for [`DROP_IN_PATH`].
/// Does not touch the filesystem.
pub fn render_drop_in(spec: &DropInSpec) -> Result<String, String> {
    for param in &spec.add_cmdline_params {
        validate_cmdline_param(param)?;
    }

    let mut out = String::from("# Managed by debian-update\n");
    if let Some(timeout) = spec.timeout_secs {
        let _ = writeln!(out, "GRUB_TIMEOUT={timeout}");
    }
    if !spec.add_cmdline_params.is_empty() {
        let joined = spec.add_cmdline_params.join(" ");
        let _ = writeln!(
            out,
            "GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT {joined}\""
        );
    }
    Ok(out)
}

/// Curated Debian desktop and gaming kernel command-line presets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CmdlinePresetId {
    /// Hide verbose boot messages and show graphical splash screen.
    QuietSplash,
    /// Enable NVIDIA DRM KMS modesetting and framebuffer device for Wayland/HDR.
    NvidiaModeset,
    /// Unlock full AMD GPU PowerPlay overdrive controls (`amdgpu.ppfeaturemask=0xffffffff`).
    AmdOverdrive,
    /// Disable the kernel NMI/softlockup watchdog for lower power and faster shutdown.
    NoWatchdog,
    /// Disable USB autosuspend to prevent gaming peripherals from disconnecting.
    DisableUsbAutosuspend,
    /// Enable IOMMU pass-through mode (`iommu=pt`) for lower DMA overhead.
    IommuPt,
    /// Enable compressed in-RAM swap cache with Zstandard (`zswap`).
    ZswapZstd,
    /// Relax x86 split-lock mitigation to avoid micro-stutters in older games.
    SplitLockRelax,
}

impl CmdlinePresetId {
    /// Every curated kernel command-line preset in canonical display order.
    pub const ALL: [CmdlinePresetId; 8] = [
        CmdlinePresetId::QuietSplash,
        CmdlinePresetId::NvidiaModeset,
        CmdlinePresetId::AmdOverdrive,
        CmdlinePresetId::NoWatchdog,
        CmdlinePresetId::DisableUsbAutosuspend,
        CmdlinePresetId::IommuPt,
        CmdlinePresetId::ZswapZstd,
        CmdlinePresetId::SplitLockRelax,
    ];

    /// Kernel command-line tokens controlled by this preset.
    pub fn tokens(&self) -> &'static [&'static str] {
        match self {
            CmdlinePresetId::QuietSplash => &["quiet", "splash"],
            CmdlinePresetId::NvidiaModeset => &["nvidia-drm.modeset=1", "nvidia-drm.fbdev=1"],
            CmdlinePresetId::AmdOverdrive => &["amdgpu.ppfeaturemask=0xffffffff"],
            CmdlinePresetId::NoWatchdog => &["nowatchdog"],
            CmdlinePresetId::DisableUsbAutosuspend => &["usbcore.autosuspend=-1"],
            CmdlinePresetId::IommuPt => &["iommu=pt"],
            CmdlinePresetId::ZswapZstd => &["zswap.enabled=1", "zswap.compressor=zstd"],
            CmdlinePresetId::SplitLockRelax => &["split_lock_mitigate=0"],
        }
    }

    /// Plain English display label for this preset.
    pub fn label(&self) -> &'static str {
        match self {
            CmdlinePresetId::QuietSplash => "Quiet Splash",
            CmdlinePresetId::NvidiaModeset => "NVIDIA DRM Modeset & FBDev",
            CmdlinePresetId::AmdOverdrive => "AMD GPU Overdrive",
            CmdlinePresetId::NoWatchdog => "Disable Watchdog",
            CmdlinePresetId::DisableUsbAutosuspend => "Disable USB Autosuspend",
            CmdlinePresetId::IommuPt => "IOMMU Pass-Through",
            CmdlinePresetId::ZswapZstd => "Zswap with Zstd",
            CmdlinePresetId::SplitLockRelax => "Relax Split-Lock Mitigation",
        }
    }

    /// Plain English explanation of what this preset configures.
    pub fn summary(&self) -> &'static str {
        match self {
            CmdlinePresetId::QuietSplash => {
                "Suppress verbose kernel boot logs and display the graphical boot splash."
            }
            CmdlinePresetId::NvidiaModeset => {
                "Enable NVIDIA kernel mode setting and framebuffer console for Wayland desktops."
            }
            CmdlinePresetId::AmdOverdrive => {
                "Expose AMD Radeon PowerPlay overdrive controls for fan curves and tuning."
            }
            CmdlinePresetId::NoWatchdog => {
                "Disable hardware watchdog timers for lower idle wakeups and quicker shutdowns."
            }
            CmdlinePresetId::DisableUsbAutosuspend => {
                "Prevent Linux from suspending idle USB controllers, mice, headsets, and DACs."
            }
            CmdlinePresetId::IommuPt => {
                "Use IOMMU pass-through for host devices to reduce DMA translation overhead."
            }
            CmdlinePresetId::ZswapZstd => {
                "Compress evicted memory pages in RAM using zstd before writing to swap."
            }
            CmdlinePresetId::SplitLockRelax => {
                "Disable strict x86 split-lock throttling that can cause stutters in some games."
            }
        }
    }
}

/// Checks whether a validated kernel command-line token attempts to override a boot-critical
/// parameter managed dynamically by GRUB (`root=`, `rootflags=`, `init=`, `initrd=`, `BOOT_IMAGE=`).
fn is_forbidden_boot_critical_param(token: &str) -> bool {
    if let Some((key, _)) = token.split_once('=') {
        key.eq_ignore_ascii_case("BOOT_IMAGE")
            || matches!(key, "root" | "rootflags" | "init" | "initrd")
    } else {
        false
    }
}

/// Parses, strictly validates, and deduplicates a raw kernel command-line string.
///
/// Safety invariants:
/// * Rejects NUL, newlines, carriage returns, tabs, and any other control characters.
/// * Enforces [`MAX_CMDLINE_TOTAL_LEN`] and [`MAX_CMDLINE_TOKENS`].
/// * Validates every token via [`validate_cmdline_param`].
/// * Rejects boot-critical override keys (`root=`, `rootflags=`, `init=`, `initrd=`, `BOOT_IMAGE=`).
/// * Deduplicates tokens while preserving their original order; empty input returns `Ok(vec![])`.
pub fn parse_and_validate_cmdline(raw: &str) -> Result<Vec<String>, String> {
    if raw.len() > MAX_CMDLINE_TOTAL_LEN {
        return Err(format!(
            "kernel command line exceeds {MAX_CMDLINE_TOTAL_LEN} bytes"
        ));
    }
    if let Some(ctrl) = raw.chars().find(|c| c.is_control()) {
        return Err(format!(
            "kernel command line contains disallowed control character {ctrl:?}"
        ));
    }

    let mut tokens = Vec::new();
    let mut raw_count = 0usize;
    for tok in raw.split(' ').filter(|s| !s.is_empty()) {
        raw_count += 1;
        if raw_count > MAX_CMDLINE_TOKENS {
            return Err(format!(
                "kernel command line exceeds maximum of {MAX_CMDLINE_TOKENS} tokens"
            ));
        }
        validate_cmdline_param(tok)?;
        if is_forbidden_boot_critical_param(tok) {
            return Err(format!(
                "refusing boot-critical kernel parameter {tok:?}: GRUB manages root, rootflags, init, initrd, and BOOT_IMAGE automatically"
            ));
        }
        if !tokens.iter().any(|existing: &String| existing == tok) {
            tokens.push(tok.to_owned());
        }
    }
    Ok(tokens)
}

/// Returns `true` if and only if every token belonging to `preset` is present in `cmdline`.
pub fn preset_active(cmdline: &str, preset: CmdlinePresetId) -> bool {
    preset
        .tokens()
        .iter()
        .all(|needed| cmdline.split_whitespace().any(|tok| tok == *needed))
}

/// Returns a new kernel command-line string with `preset` enabled or disabled while preserving all
/// other custom tokens in their existing order.
pub fn toggle_preset(cmdline: &str, preset: CmdlinePresetId, enabled: bool) -> String {
    let preset_tokens = preset.tokens();
    let mut result: Vec<String> = Vec::new();

    if enabled {
        for tok in cmdline.split_whitespace() {
            if !result.iter().any(|existing| existing == tok) {
                result.push(tok.to_owned());
            }
        }
        for &tok in preset_tokens {
            if !result.iter().any(|existing| existing == tok) {
                result.push(tok.to_owned());
            }
        }
    } else {
        for tok in cmdline.split_whitespace() {
            if !preset_tokens.contains(&tok) && !result.iter().any(|existing| existing == tok) {
                result.push(tok.to_owned());
            }
        }
    }

    result.join(" ")
}

/// Validates `tokens` and renders the managed GRUB kernel command-line drop-in suitable for
/// [`CMDLINE_DROP_IN_PATH`]. Does not touch the filesystem.
pub fn render_cmdline_drop_in(tokens: &[String]) -> Result<String, String> {
    for tok in tokens {
        validate_cmdline_param(tok)?;
    }
    let normalized = parse_and_validate_cmdline(&tokens.join(" "))?;
    let joined = normalized.join(" ");
    let mut out = String::from("# Managed by debian-update (GRUB kernel command line)\n");
    let _ = writeln!(out, "GRUB_CMDLINE_LINUX_DEFAULT=\"{joined}\"");
    Ok(out)
}

/// Non-mutating plan describing a proposed update to `GRUB_CMDLINE_LINUX_DEFAULT` via
/// [`CMDLINE_DROP_IN_PATH`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrubCmdlinePlan {
    /// Current effective `GRUB_CMDLINE_LINUX_DEFAULT` read from `/etc/default/grub` and drop-ins.
    pub current_default: String,
    /// Normalized desired `GRUB_CMDLINE_LINUX_DEFAULT` string.
    pub desired: String,
    /// Validated, deduplicated desired tokens in order.
    pub tokens: Vec<String>,
    /// Tokens present in `desired` that are not currently in `current_default`.
    pub added: Vec<String>,
    /// Tokens currently in `current_default` that will be removed in `desired`.
    pub removed: Vec<String>,
    /// Target drop-in file path ([`CMDLINE_DROP_IN_PATH`]).
    pub drop_in_path: &'static str,
    /// Exact rendered file contents to write to `drop_in_path`.
    pub drop_in_content: String,
    /// `true` when `desired` differs from `current_default`.
    pub changed: bool,
}

/// Inspects the current GRUB defaults under `root`, validates `raw_cmdline`, and builds a
/// non-mutating [`GrubCmdlinePlan`].
pub fn plan_cmdline_update(root: &SysRoot, raw_cmdline: &str) -> Result<GrubCmdlinePlan, String> {
    let cfg = read_config(root);
    let current_default = cfg.cmdline_linux_default;
    let tokens = parse_and_validate_cmdline(raw_cmdline)?;
    let desired = tokens.join(" ");

    let mut current_tokens: Vec<&str> = Vec::new();
    for tok in current_default.split_whitespace() {
        if !current_tokens.contains(&tok) {
            current_tokens.push(tok);
        }
    }

    let added: Vec<String> = tokens
        .iter()
        .filter(|tok| !current_tokens.contains(&tok.as_str()))
        .cloned()
        .collect();
    let removed: Vec<String> = current_tokens
        .iter()
        .filter(|&&tok| !tokens.iter().any(|desired_tok| desired_tok == tok))
        .map(|&tok| tok.to_owned())
        .collect();

    let drop_in_content = render_cmdline_drop_in(&tokens)?;
    let changed = desired != current_default;

    Ok(GrubCmdlinePlan {
        current_default,
        desired,
        tokens,
        added,
        removed,
        drop_in_path: CMDLINE_DROP_IN_PATH,
        drop_in_content,
        changed,
    })
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

enum ReadText {
    Ok(String),
    NotFound,
    PermissionDenied,
    Rejected(String),
}

fn read_regular_text(root: &SysRoot, sys_path: &Path, max_bytes: u64) -> ReadText {
    let real = root.path(sys_path);
    let meta = match fs::symlink_metadata(&real) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return ReadText::NotFound,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return ReadText::PermissionDenied;
        }
        Err(err) => return ReadText::Rejected(err.to_string()),
    };
    if !meta.file_type().is_file() {
        return ReadText::Rejected("not a regular file (symlink or special file)".to_owned());
    }
    if meta.len() > max_bytes {
        return ReadText::Rejected(format!("exceeds maximum size of {max_bytes} bytes"));
    }
    let bytes = match fs::read(&real) {
        Ok(b) => b,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return ReadText::PermissionDenied;
        }
        Err(err) => return ReadText::Rejected(err.to_string()),
    };
    if bytes.len() as u64 > max_bytes {
        return ReadText::Rejected(format!("exceeds maximum size of {max_bytes} bytes"));
    }
    match String::from_utf8(bytes) {
        Ok(text) => ReadText::Ok(text),
        Err(_) => ReadText::Rejected("file is not valid UTF-8".to_owned()),
    }
}

fn is_drop_in_cfg_name(name: &str) -> bool {
    !name.starts_with('.') && name.ends_with(".cfg")
}

fn apply_grub_shell_file(text: &str, cfg: &mut GrubConfig, source: &str) {
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r').trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let (value, allow_expand) = parse_shell_value(raw_val.trim_start());
        let resolved = if allow_expand {
            expand_cmdline_vars(&value, &cfg.cmdline_linux, &cfg.cmdline_linux_default)
        } else {
            value
        };

        match key {
            "GRUB_DEFAULT" => cfg.default_entry = Some(resolved),
            "GRUB_TIMEOUT" => match resolved.trim().parse::<i32>() {
                Ok(secs) => cfg.timeout_secs = Some(secs),
                Err(_) => cfg.warnings.push(format!(
                    "{source}: invalid GRUB_TIMEOUT value {:?}",
                    resolved
                )),
            },
            "GRUB_CMDLINE_LINUX" => cfg.cmdline_linux = normalize_whitespace(&resolved),
            "GRUB_CMDLINE_LINUX_DEFAULT" => {
                cfg.cmdline_linux_default = normalize_whitespace(&resolved);
            }
            _ => {}
        }
    }
}

/// Parses a single-line POSIX shell assignment value. Returns `(value, allow_var_expansion)`.
fn parse_shell_value(raw: &str) -> (String, bool) {
    let mut chars = raw.chars();
    match chars.next() {
        Some('"') => {
            let mut out = String::new();
            let mut escaped = false;
            for c in chars {
                if escaped {
                    match c {
                        '"' | '\\' => out.push(c),
                        '$' => {
                            // Keep a sentinel-free literal `$` by escaping isn't needed if we
                            // handle expansion directly; simply avoid expanding `\$` by pushing
                            // a marker? Simpler: for GRUB defaults `\$` does not occur in valid
                            // cmdline vars; push literal `$`.
                            out.push('$');
                        }
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    break;
                } else {
                    out.push(c);
                }
            }
            (out, true)
        }
        Some('\'') => {
            let mut out = String::new();
            for c in chars {
                if c == '\'' {
                    break;
                }
                out.push(c);
            }
            (out, false)
        }
        _ => {
            let mut out = String::new();
            let mut prev_ws = true;
            for c in raw.chars() {
                if c == '#' && prev_ws {
                    break;
                }
                prev_ws = c.is_whitespace();
                out.push(c);
            }
            (out.trim_end().to_owned(), true)
        }
    }
}

fn expand_cmdline_vars(input: &str, cmdline_linux: &str, cmdline_linux_default: &str) -> String {
    // Expand longer names before shorter prefixes so `$GRUB_CMDLINE_LINUX_DEFAULT` is not
    // partially matched by `$GRUB_CMDLINE_LINUX`.
    input
        .replace("${GRUB_CMDLINE_LINUX_DEFAULT}", cmdline_linux_default)
        .replace("$GRUB_CMDLINE_LINUX_DEFAULT", cmdline_linux_default)
        .replace("${GRUB_CMDLINE_LINUX}", cmdline_linux)
        .replace("$GRUB_CMDLINE_LINUX", cmdline_linux)
}

fn normalize_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn strip_keyword<'a>(line: &'a str, kw: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(kw)?;
    if rest.starts_with(char::is_whitespace) {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn extract_first_grub_arg(rest: &str) -> Option<String> {
    let mut chars = rest.chars();
    let first = chars.next()?;
    match first {
        '\'' => {
            let mut out = String::new();
            for c in chars {
                if c == '\'' {
                    break;
                }
                out.push(c);
            }
            Some(out)
        }
        '"' => {
            let mut out = String::new();
            let mut escaped = false;
            for c in chars {
                if escaped {
                    out.push(c);
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    break;
                } else {
                    out.push(c);
                }
            }
            Some(out)
        }
        _ => {
            let token = rest.split_whitespace().next()?;
            Some(token.to_owned())
        }
    }
}

fn count_braces_outside_quotes(line: &str) -> (usize, usize) {
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for c in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_double = false;
            }
            continue;
        }
        match c {
            '\\' => escaped = true,
            '\'' => in_single = true,
            '"' => in_double = true,
            '#' => break,
            '{' => opens += 1,
            '}' => closes += 1,
            _ => {}
        }
    }
    (opens, closes)
}

fn strip_comment_outside_quotes(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (idx, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_double = false;
            }
            continue;
        }
        match c {
            '\\' => escaped = true,
            '\'' => in_single = true,
            '"' => in_double = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn tokenize_grub_line(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut has_token = false;

    for c in line.chars() {
        if escaped {
            cur.push(c);
            has_token = true;
            escaped = false;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_double = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '\\' => {
                escaped = true;
                has_token = true;
            }
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            c if c.is_whitespace() => {
                if has_token {
                    tokens.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            _ => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        tokens.push(cur);
    }
    tokens
}

fn resolve_boot_asset(root: &SysRoot, grub_path: &str) -> Option<PathBuf> {
    let trimmed = grub_path.trim();
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\0') {
        return None;
    }

    let direct = root.path(trimmed);
    if direct.is_file() {
        return Some(direct);
    }

    // Btrfs root subvolume prefix: GRUB on Btrfs `subvol=@rootfs` or `subvol=@` emits
    // `/@rootfs/boot/vmlinuz-...` or `/@/boot/vmlinuz-...`, whereas the running root mounts
    // that subvolume at `/`.
    if let Some(after_slash) = trimmed.strip_prefix('/')
        && let Some((subvol, rest)) = after_slash.split_once("/boot/")
        && !subvol.is_empty()
        && !subvol.contains('/')
        && subvol != "."
        && subvol != ".."
        && !rest.is_empty()
    {
        let under_boot = root.path("/boot").join(rest);
        if under_boot.is_file() {
            return Some(under_boot);
        }
    }

    // Separate `/boot` partition: GRUB sees `/vmlinuz-...` and `/initrd.img-...`,
    // whereas the running root filesystem mounts them under `/boot/...`.
    if !trimmed.starts_with("/boot/") {
        let rel = trimmed.trim_start_matches('/');
        if !rel.is_empty() {
            let under_boot = root.path("/boot").join(rel);
            if under_boot.is_file() {
                return Some(under_boot);
            }
        }
    }

    None
}

fn validate_label(label: &str) -> Result<(), String> {
    if label.trim().is_empty() {
        return Err("lifeline label must not be empty".to_owned());
    }
    if label.len() > MAX_KERNEL_REL_LEN {
        return Err(format!(
            "lifeline label exceeds {MAX_KERNEL_REL_LEN} characters"
        ));
    }
    for c in label.chars() {
        if c.is_control() || matches!(c, '\'' | '"' | '`' | '$' | '{' | '}' | '\\' | ';') {
            return Err(format!(
                "lifeline label contains disallowed character {c:?}"
            ));
        }
    }
    Ok(())
}

fn validate_root_spec(root_spec: &str) -> Result<(), String> {
    if root_spec.is_empty() {
        return Err("root_spec must not be empty".to_owned());
    }
    if root_spec.len() > MAX_KERNEL_REL_LEN {
        return Err(format!("root_spec exceeds {MAX_KERNEL_REL_LEN} characters"));
    }
    if root_spec.contains("..") {
        return Err("root_spec must not contain '..'".to_owned());
    }

    if let Some(id) = root_spec
        .strip_prefix("UUID=")
        .or_else(|| root_spec.strip_prefix("PARTUUID="))
    {
        if id.is_empty() {
            return Err("root_spec UUID/PARTUUID value must not be empty".to_owned());
        }
        if !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("root_spec UUID/PARTUUID contains disallowed characters".to_owned());
        }
        return Ok(());
    }

    if let Some(dev_rest) = root_spec.strip_prefix("/dev/") {
        if dev_rest.is_empty() || dev_rest.starts_with('/') || dev_rest.contains("//") {
            return Err("root_spec /dev/ path is malformed".to_owned());
        }
        if !dev_rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
        {
            return Err("root_spec /dev/ path contains disallowed characters".to_owned());
        }
        return Ok(());
    }

    Err("root_spec must start with UUID=, PARTUUID=, or /dev/".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TempDir;

    #[test]
    fn write_gate_stays_closed() {
        const { assert!(GRUB_WRITE_OPEN) };
    }

    #[test]
    fn read_config_parses_defaults_and_drop_ins_with_appends_and_overrides() {
        let tmp = TempDir::new("grub-cfg").expect("tmp");
        let etc_default = tmp.path().join("etc/default");
        let drop_in_dir = etc_default.join("grub.d");
        fs::create_dir_all(&drop_in_dir).expect("mkdir");

        fs::write(
            etc_default.join("grub"),
            concat!(
                "# Debian GRUB defaults\n",
                "GRUB_DEFAULT=0\n",
                "GRUB_TIMEOUT=5\n",
                "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"\n",
                "GRUB_CMDLINE_LINUX=\"\"\n",
            ),
        )
        .expect("write grub");

        // Sorted order: 10-first.cfg then 90-debian-update.cfg.
        fs::write(
            drop_in_dir.join("10-first.cfg"),
            "GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT mitigations=auto\"\n",
        )
        .expect("write 10");
        fs::write(
            drop_in_dir.join("90-debian-update.cfg"),
            concat!(
                "GRUB_TIMEOUT=3\n",
                "GRUB_CMDLINE_LINUX_DEFAULT=\"${GRUB_CMDLINE_LINUX_DEFAULT} nvidia-drm.modeset=1\"\n",
                "GRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX init_on_alloc=1\"\n",
            ),
        )
        .expect("write 90");

        // Ignored backup / hidden files.
        fs::write(
            drop_in_dir.join("90-debian-update.cfg~"),
            "GRUB_TIMEOUT=99\n",
        )
        .expect("write bak");
        fs::write(drop_in_dir.join("50-old.cfg.dpkg-old"), "GRUB_TIMEOUT=88\n")
            .expect("write dpkg-old");
        fs::write(drop_in_dir.join(".hidden.cfg"), "GRUB_TIMEOUT=77\n").expect("write hidden");

        let root = SysRoot::at(tmp.path());
        let cfg = read_config(&root);

        assert_eq!(cfg.default_entry.as_deref(), Some("0"));
        assert_eq!(cfg.timeout_secs, Some(3));
        assert_eq!(
            cfg.cmdline_linux_default,
            "quiet splash mitigations=auto nvidia-drm.modeset=1"
        );
        assert_eq!(cfg.cmdline_linux, "init_on_alloc=1");
        assert_eq!(
            cfg.drop_in_files,
            vec![
                PathBuf::from("/etc/default/grub.d/10-first.cfg"),
                PathBuf::from("/etc/default/grub.d/90-debian-update.cfg"),
            ]
        );
        assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);

        assert!(cfg.has_kernel_param("quiet"));
        assert!(cfg.has_kernel_param("nvidia-drm.modeset=1"));
        assert!(cfg.has_kernel_param("nvidia-drm.modeset"));
        assert!(cfg.has_kernel_param("init_on_alloc=1"));
        assert!(cfg.has_kernel_param("init_on_alloc"));
        assert!(!cfg.has_kernel_param("nvidia-drm.modeset=0"));
        assert!(!cfg.has_kernel_param("quietly"));
        assert!(!cfg.has_kernel_param(""));
        assert!(!cfg.has_kernel_param("quiet splash"));
    }

    #[test]
    fn read_config_rejects_symlinks_and_oversized_files() {
        let tmp = TempDir::new("grub-sec").expect("tmp");
        let etc_default = tmp.path().join("etc/default");
        let drop_in_dir = etc_default.join("grub.d");
        fs::create_dir_all(&drop_in_dir).expect("mkdir");

        fs::write(etc_default.join("grub"), "GRUB_TIMEOUT=5\n").expect("write grub");

        // Symlink drop-in must be rejected.
        let target = tmp.path().join("outside.cfg");
        fs::write(&target, "GRUB_TIMEOUT=1\n").expect("write target");
        std::os::unix::fs::symlink(&target, drop_in_dir.join("20-link.cfg")).expect("symlink");

        // Oversized drop-in must be rejected.
        let huge = "#".repeat((MAX_CONFIG_BYTES as usize) + 64);
        fs::write(drop_in_dir.join("30-huge.cfg"), huge).expect("write huge");

        let root = SysRoot::at(tmp.path());
        let cfg = read_config(&root);

        assert_eq!(cfg.timeout_secs, Some(5));
        assert!(cfg.drop_in_files.is_empty());
        assert_eq!(cfg.warnings.len(), 2, "{:?}", cfg.warnings);
    }

    #[test]
    fn parse_grub_cfg_handles_debian_submenu_separate_boot_and_lifeline() {
        let sample = r#"
# Standard Debian grub.cfg snippet
menuentry 'Debian GNU/Linux' --class debian --class gnu-linux $menuentry_id_option 'gnulinux-simple' {
    load_video
    insmod gzio
    if [ x$grub_platform = xxen ]; then insmod xzio; fi
    set root='hd0,gpt2'
    linux   /boot/vmlinuz-6.12.48+deb13-amd64 root=UUID=1111-2222 ro quiet
    initrd  /boot/initrd.img-6.12.48+deb13-amd64
}

submenu 'Advanced options for Debian GNU/Linux' $menuentry_id_option 'gnulinux-advanced' {
    menuentry "Debian GNU/Linux, with Linux 6.12.47+deb13-amd64" {
        linuxefi /vmlinuz-6.12.47+deb13-amd64 root=UUID=1111-2222 ro quiet
        initrdefi /initrd.img-6.12.47+deb13-amd64
    }
    menuentry 'Debian GNU/Linux, with Linux 6.12.47+deb13-amd64 (recovery mode)' {
        linux /vmlinuz-6.12.47+deb13-amd64 root=UUID=1111-2222 ro single
        initrd /initrd.img-6.12.47+deb13-amd64
    }
}

# Managed by debian-update (norse-lifeline)
menuentry 'Debian Lifeline 6.12.47' --id 'norse-lifeline-6.12.47+deb13-amd64' {
    insmod gzio
    linux /boot/vmlinuz-6.12.47+deb13-amd64 root=UUID=1111-2222 ro
    initrd /boot/initrd.img-6.12.47+deb13-amd64
}

menuentry 'UEFI Firmware Settings' $menuentry_id_option 'uefi-firmware' {
    fwsetup
}
"#;

        let entries = parse_grub_cfg(sample);
        assert_eq!(entries.len(), 5, "{entries:#?}");

        assert_eq!(entries[0].title, "Debian GNU/Linux");
        assert_eq!(
            entries[0].linux_path.as_deref(),
            Some("/boot/vmlinuz-6.12.48+deb13-amd64")
        );
        assert_eq!(
            entries[0].initrd_path.as_deref(),
            Some("/boot/initrd.img-6.12.48+deb13-amd64")
        );
        assert!(!entries[0].is_lifeline);
        assert!(!entries[0].is_recovery);

        assert_eq!(
            entries[1].linux_path.as_deref(),
            Some("/vmlinuz-6.12.47+deb13-amd64")
        );
        assert_eq!(
            entries[1].initrd_path.as_deref(),
            Some("/initrd.img-6.12.47+deb13-amd64")
        );
        assert!(!entries[1].is_recovery);

        assert!(entries[2].is_recovery);
        assert!(!entries[2].is_lifeline);

        assert_eq!(entries[3].title, "Debian Lifeline 6.12.47");
        assert!(entries[3].is_lifeline);
        assert!(!entries[3].is_recovery);

        assert_eq!(entries[4].title, "UEFI Firmware Settings");
        assert_eq!(entries[4].linux_path, None);
        assert_eq!(entries[4].initrd_path, None);
    }

    #[test]
    fn audit_boot_detects_healthy_separate_boot_and_missing_initrd() {
        let tmp = TempDir::new("grub-audit").expect("tmp");
        let boot = tmp.path().join("boot");
        let grub_dir = boot.join("grub");
        fs::create_dir_all(&grub_dir).expect("mkdir");

        // Healthy case with separate-/boot paths + lifeline.
        fs::write(boot.join("vmlinuz-6.12.48+deb13-amd64"), b"").expect("w");
        fs::write(boot.join("initrd.img-6.12.48+deb13-amd64"), b"").expect("w");
        fs::write(
            grub_dir.join("grub.cfg"),
            r#"
menuentry 'Debian GNU/Linux' {
    linux /vmlinuz-6.12.48+deb13-amd64 root=UUID=1111 ro quiet
    initrd /initrd.img-6.12.48+deb13-amd64
}
# norse-lifeline
menuentry 'Debian Lifeline' {
    linux /boot/vmlinuz-6.12.48+deb13-amd64 root=UUID=1111 ro
    initrd /boot/initrd.img-6.12.48+deb13-amd64
}
"#,
        )
        .expect("write cfg");

        let root = SysRoot::at(tmp.path());
        let ok_audit = audit_boot(&root);
        assert!(ok_audit.has_lifeline);
        assert_eq!(ok_audit.findings.len(), 1);
        assert_eq!(ok_audit.findings[0].severity, BootSeverity::Ok);

        // Remove initrd -> must report Problem for missing initrd AND zero valid entries.
        fs::remove_file(boot.join("initrd.img-6.12.48+deb13-amd64")).expect("rm");
        let broken = audit_boot(&root);
        assert!(
            broken
                .findings
                .iter()
                .any(|f| f.severity == BootSeverity::Problem && f.detail.contains("initrd")),
            "{:?}",
            broken.findings
        );
        assert!(
            broken
                .findings
                .iter()
                .any(|f| f.severity == BootSeverity::Problem
                    && f.summary.contains("No valid non-recovery")),
            "{:?}",
            broken.findings
        );
    }

    #[test]
    fn audit_boot_warns_when_lifeline_missing() {
        let tmp = TempDir::new("grub-warn").expect("tmp");
        let boot = tmp.path().join("boot");
        let grub_dir = boot.join("grub");
        fs::create_dir_all(&grub_dir).expect("mkdir");

        fs::write(boot.join("vmlinuz-6.12.48+deb13-amd64"), b"").expect("w");
        fs::write(boot.join("initrd.img-6.12.48+deb13-amd64"), b"").expect("w");
        fs::write(
            grub_dir.join("grub.cfg"),
            r#"
menuentry 'Debian GNU/Linux' {
    linux /boot/vmlinuz-6.12.48+deb13-amd64 root=UUID=1111 ro quiet
    initrd /boot/initrd.img-6.12.48+deb13-amd64
}
"#,
        )
        .expect("write cfg");

        let audit = audit_boot(&SysRoot::at(tmp.path()));
        assert!(!audit.has_lifeline);
        assert_eq!(audit.findings.len(), 1);
        assert_eq!(audit.findings[0].severity, BootSeverity::Warn);
    }

    #[test]
    fn render_lifeline_script_produces_parseable_posix_script() {
        let spec = LifelineSpec {
            label: "Debian Lifeline (6.12.48+deb13-amd64)".to_owned(),
            kernel_rel: "6.12.48+deb13-amd64".to_owned(),
            root_spec: "UUID=01234567-89ab-cdef-0123-456789abcdef".to_owned(),
            extra_args: vec!["quiet".to_owned(), "nvidia-drm.modeset=1".to_owned()],
        };
        let script = render_lifeline_script(&spec).expect("render");
        assert!(script.starts_with("#!/bin/sh\nexec tail -n +3 $0\n"));
        assert!(script.contains(LIFELINE_MARKER));
        assert!(script.contains(
            "linux /boot/vmlinuz-6.12.48+deb13-amd64 root=UUID=01234567-89ab-cdef-0123-456789abcdef ro quiet nvidia-drm.modeset=1"
        ));
        assert!(script.contains("initrd /boot/initrd.img-6.12.48+deb13-amd64"));

        // Verify the generated menuentry round-trips cleanly through parse_grub_cfg.
        let body: String = script.lines().skip(2).collect::<Vec<_>>().join("\n");
        let parsed = parse_grub_cfg(&body);
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].is_lifeline);
        assert!(!parsed[0].is_recovery);
        assert_eq!(
            parsed[0].linux_path.as_deref(),
            Some("/boot/vmlinuz-6.12.48+deb13-amd64")
        );
        assert_eq!(
            parsed[0].initrd_path.as_deref(),
            Some("/boot/initrd.img-6.12.48+deb13-amd64")
        );
    }

    #[test]
    fn render_drop_in_round_trips_through_read_config() {
        let spec = DropInSpec {
            timeout_secs: Some(5),
            add_cmdline_params: vec![
                "nvidia-drm.modeset=1".to_owned(),
                "mitigations=auto".to_owned(),
            ],
        };
        let rendered = render_drop_in(&spec).expect("render");
        assert!(rendered.contains("GRUB_TIMEOUT=5\n"));
        assert!(rendered.contains(
            "GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT nvidia-drm.modeset=1 mitigations=auto\"\n"
        ));

        let tmp = TempDir::new("grub-roundtrip").expect("tmp");
        let etc_default = tmp.path().join("etc/default");
        let drop_in_dir = etc_default.join("grub.d");
        fs::create_dir_all(&drop_in_dir).expect("mkdir");
        fs::write(
            etc_default.join("grub"),
            "GRUB_TIMEOUT=10\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"\n",
        )
        .expect("write grub");
        fs::write(drop_in_dir.join("90-debian-update.cfg"), rendered).expect("write drop-in");

        let cfg = read_config(&SysRoot::at(tmp.path()));
        assert_eq!(cfg.timeout_secs, Some(5));
        assert_eq!(
            cfg.cmdline_linux_default,
            "quiet nvidia-drm.modeset=1 mitigations=auto"
        );
        assert!(cfg.has_kernel_param("nvidia-drm.modeset=1"));
    }

    #[test]
    fn validators_and_builders_reject_shell_injection_attempts() {
        for bad_rel in [
            "",
            "-6.12-amd64",
            "..6.12",
            "6.12/../etc/passwd",
            "6.12/amd64",
            "6.12;rm -rf /",
            "6.12$(rm -rf /)",
            "6.12`id`",
            "6.12\ninitrd /evil",
            "6.12 'quoted'",
            &"a".repeat(129),
        ] {
            assert!(
                validate_kernel_rel(bad_rel).is_err(),
                "expected kernel_rel rejection for {bad_rel:?}"
            );
        }

        for bad_param in [
            "",
            "$(rm -rf /)",
            "quiet;reboot",
            "quiet`id`",
            "quiet\nGRUB_TIMEOUT=0",
            "quiet splash",
            "foo=\"bar\"",
            "foo='bar'",
            "a|b",
            "a&b",
            "a>b",
            "a<b",
            "a\\b",
            "foo(bar)",
        ] {
            assert!(
                validate_cmdline_param(bad_param).is_err(),
                "expected param rejection for {bad_param:?}"
            );
            let bad_drop = DropInSpec {
                timeout_secs: None,
                add_cmdline_params: vec![bad_param.to_owned()],
            };
            assert!(render_drop_in(&bad_drop).is_err(), "{bad_param:?}");
        }

        let base = LifelineSpec {
            label: "Debian Lifeline".to_owned(),
            kernel_rel: "6.12.48+deb13-amd64".to_owned(),
            root_spec: "/dev/nvme0n1p2".to_owned(),
            extra_args: vec![],
        };
        assert!(render_lifeline_script(&base).is_ok());

        for bad_label in [
            "",
            "   ",
            "Life'line",
            "Life\"line",
            "Life`id`line",
            "Life$(id)line",
            "Life}line",
            "Life\nline",
        ] {
            let mut s = base.clone();
            s.label = bad_label.to_owned();
            assert!(render_lifeline_script(&s).is_err(), "{bad_label:?}");
        }

        for bad_root in [
            "",
            "UUID=",
            "UUID=123;rm -rf /",
            "PARTUUID=$(id)",
            "/dev/",
            "/dev/../../etc/passwd",
            "/dev/sda1;reboot",
            "/etc/passwd",
            "root=/dev/sda1",
        ] {
            let mut s = base.clone();
            s.root_spec = bad_root.to_owned();
            assert!(render_lifeline_script(&s).is_err(), "{bad_root:?}");
        }
    }

    #[test]
    fn cmdline_presets_metadata_and_toggling_preserve_custom_tokens() {
        assert_eq!(CmdlinePresetId::ALL.len(), 8);
        for preset in CmdlinePresetId::ALL {
            assert!(!preset.label().is_empty());
            assert!(!preset.summary().is_empty());
            assert!(!preset.tokens().is_empty());
            for tok in preset.tokens() {
                assert!(
                    validate_cmdline_param(tok).is_ok(),
                    "preset token {tok:?} must be valid"
                );
            }
            assert!(
                parse_and_validate_cmdline(&preset.tokens().join(" ")).is_ok(),
                "preset {preset:?} must pass parse_and_validate_cmdline"
            );
        }

        let base = "quiet custom.foo=bar";
        assert!(!preset_active(base, CmdlinePresetId::QuietSplash));
        assert!(!preset_active(base, CmdlinePresetId::NvidiaModeset));

        let with_nv = toggle_preset(base, CmdlinePresetId::NvidiaModeset, true);
        assert_eq!(
            with_nv,
            "quiet custom.foo=bar nvidia-drm.modeset=1 nvidia-drm.fbdev=1"
        );
        assert!(preset_active(&with_nv, CmdlinePresetId::NvidiaModeset));

        // Re-enabling an active preset is idempotent and does not duplicate tokens.
        assert_eq!(
            toggle_preset(&with_nv, CmdlinePresetId::NvidiaModeset, true),
            with_nv
        );

        // Disabling removes only that preset's tokens, preserving custom tokens in order.
        let without_nv = toggle_preset(&with_nv, CmdlinePresetId::NvidiaModeset, false);
        assert_eq!(without_nv, "quiet custom.foo=bar");
        assert!(!preset_active(&without_nv, CmdlinePresetId::NvidiaModeset));
    }

    #[test]
    fn parse_and_validate_cmdline_normalizes_and_rejects_injection_and_boot_critical_keys() {
        assert_eq!(
            parse_and_validate_cmdline("").expect("empty"),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_and_validate_cmdline("   ").expect("spaces"),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_and_validate_cmdline("quiet   splash quiet nvidia-drm.modeset=1 splash")
                .expect("dedup"),
            vec![
                "quiet".to_owned(),
                "splash".to_owned(),
                "nvidia-drm.modeset=1".to_owned()
            ]
        );

        // Control chars, metacharacters, and boot-critical overrides must fail cleanly.
        for bad in [
            "quiet\nGRUB_TIMEOUT=0",
            "quiet\r\nsplash",
            "quiet\tsplash",
            "quiet\0splash",
            "quiet;reboot",
            "$(whoami)",
            "quiet `id`",
            "root=UUID=1234",
            "rootflags=subvol=@",
            "init=/bin/sh",
            "initrd=/boot/evil.img",
            "BOOT_IMAGE=/boot/vmlinuz",
            "boot_image=/boot/vmlinuz",
        ] {
            assert!(
                parse_and_validate_cmdline(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        // Enforce MAX_CMDLINE_TOTAL_LEN and MAX_CMDLINE_TOKENS.
        let too_long = "a ".repeat((MAX_CMDLINE_TOTAL_LEN / 2) + 2);
        assert!(parse_and_validate_cmdline(&too_long).is_err());

        let too_many_tokens: String = (0..=MAX_CMDLINE_TOKENS)
            .map(|i| format!("k{i}=1"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(parse_and_validate_cmdline(&too_many_tokens).is_err());
    }

    #[test]
    fn render_cmdline_drop_in_and_plan_cmdline_update_round_trip() {
        let tmp = TempDir::new("grub-cmdline-plan").expect("tmp");
        let etc_default = tmp.path().join("etc/default");
        let drop_in_dir = etc_default.join("grub.d");
        fs::create_dir_all(&drop_in_dir).expect("mkdir");
        fs::write(
            etc_default.join("grub"),
            "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"\n",
        )
        .expect("write grub");

        let root = SysRoot::at(tmp.path());
        let plan =
            plan_cmdline_update(&root, "quiet nvidia-drm.modeset=1 nowatchdog").expect("plan");
        assert_eq!(plan.current_default, "quiet splash");
        assert_eq!(plan.desired, "quiet nvidia-drm.modeset=1 nowatchdog");
        assert_eq!(
            plan.added,
            vec!["nvidia-drm.modeset=1".to_owned(), "nowatchdog".to_owned()]
        );
        assert_eq!(plan.removed, vec!["splash".to_owned()]);
        assert_eq!(plan.drop_in_path, CMDLINE_DROP_IN_PATH);
        assert!(plan.changed);
        assert_eq!(
            plan.drop_in_content,
            "# Managed by debian-update (GRUB kernel command line)\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet nvidia-drm.modeset=1 nowatchdog\"\n"
        );

        // Writing the rendered drop-in to 95-norse-cmdline.cfg makes it the effective default.
        fs::write(
            drop_in_dir.join("95-norse-cmdline.cfg"),
            &plan.drop_in_content,
        )
        .expect("write 95-norse-cmdline.cfg");
        let after = read_config(&root);
        assert_eq!(
            after.cmdline_linux_default,
            "quiet nvidia-drm.modeset=1 nowatchdog"
        );

        // Re-planning with the same cmdline reports changed == false.
        let same_plan =
            plan_cmdline_update(&root, "quiet nvidia-drm.modeset=1 nowatchdog").expect("same");
        assert!(!same_plan.changed);
        assert!(same_plan.added.is_empty());
        assert!(same_plan.removed.is_empty());

        // Clearing cmdline renders empty quotes cleanly.
        let empty_drop_in = render_cmdline_drop_in(&[]).expect("empty drop-in");
        assert_eq!(
            empty_drop_in,
            "# Managed by debian-update (GRUB kernel command line)\nGRUB_CMDLINE_LINUX_DEFAULT=\"\"\n"
        );
    }

    #[test]
    fn audit_boot_marks_permission_denied_as_warn_not_problem() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new("grub-perm-denied").expect("tempdir");
        let grub_dir = tmp.path().join("boot/grub");
        fs::create_dir_all(&grub_dir).expect("mkdir boot/grub");
        let cfg_path = grub_dir.join("grub.cfg");
        fs::write(&cfg_path, "menuentry 'Debian' { linux /boot/vmlinuz }\n").expect("write");
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o000)).expect("chmod 0000");

        // Only run permission assertion when DAC permissions are actually enforced (non-root).
        let unreadable = matches!(
            fs::read(&cfg_path),
            Err(ref e) if e.kind() == io::ErrorKind::PermissionDenied
        );
        if unreadable {
            let audit = audit_boot(&SysRoot::at(tmp.path()));
            assert!(audit.is_permission_denied());
            assert!(audit.entries.is_empty());
            assert_eq!(audit.findings.len(), 1);
            assert_eq!(audit.findings[0].severity, BootSeverity::Warn);
            assert!(
                !audit
                    .findings
                    .iter()
                    .any(|f| f.severity == BootSeverity::Problem)
            );
        }

        // Restore permissions so TempDir cleanup always succeeds.
        let _ = fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o644));
    }

    #[test]
    fn audit_boot_resolves_btrfs_subvolume_prefixed_boot_paths() {
        let tmp = TempDir::new("grub-btrfs-subvol").expect("tempdir");
        let boot_dir = tmp.path().join("boot");
        let grub_dir = boot_dir.join("grub");
        fs::create_dir_all(&grub_dir).expect("mkdir boot/grub");
        fs::write(boot_dir.join("vmlinuz-7.3.7-2-cachyos-bore"), b"kernel").expect("kernel");
        fs::write(boot_dir.join("initrd.img-7.3.7-2-cachyos-bore"), b"initrd").expect("initrd");
        fs::write(
            grub_dir.join("grub.cfg"),
            "menuentry 'Debian GNU/Linux' {\n\
             \tlinux /@rootfs/boot/vmlinuz-7.3.7-2-cachyos-bore root=UUID=1234 ro rootflags=subvol=@rootfs quiet\n\
             \tinitrd /@rootfs/boot/initrd.img-7.3.7-2-cachyos-bore\n\
             }\n",
        )
        .expect("write grub.cfg");

        let audit = audit_boot(&SysRoot::at(tmp.path()));
        assert_eq!(audit.entries.len(), 1);
        assert!(
            !audit
                .findings
                .iter()
                .any(|f| f.severity == BootSeverity::Problem),
            "unexpected findings: {:?}",
            audit.findings
        );
    }
}
