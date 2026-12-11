//! Read-only Missing Firmware scanner for Debian Sid/testing.
//!
//! Probes kernel logs for missing firmware messages (`Direct firmware load for <blob> failed`,
//! `failed to load <blob>`) via `/usr/bin/journalctl -k -b --no-pager -q` with fallback to
//! `/usr/bin/dmesg --level=err,warn` when readable.
//!
//! **Fail-closed:** When the current unprivileged user cannot read kernel logs (for example,
//! not in `adm` or `systemd-journal` while `kernel.dmesg_restrict=1`), [`FirmwareReport::log_access`]
//! is [`LogAccess::PermissionDenied`] and [`FirmwareReport::is_clean`] returns `false` — never
//! falsely claiming zero missing firmware.
//!
//! Discovered firmware blobs are mapped to official Debian `non-free-firmware` packages,
//! cross-checked against the installed [`dpkg::Package`] list, and paired with whether the
//! `non-free-firmware` component is enabled in [`sources::inspect`].

use crate::distro::{self, DistroProfile};
use crate::dpkg;
use crate::runner::{Cmd, CommandRunner, Output};
use crate::sources;
use crate::sysroot::SysRoot;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::time::Duration;

/// `journalctl` binary on Debian.
pub const JOURNALCTL: &str = "/usr/bin/journalctl";

/// `dmesg` binary on Debian.
pub const DMESG: &str = "/usr/bin/dmesg";

/// Default timeout for kernel log probes.
pub const LOG_PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// `journalctl -k -b --no-pager -q` command used to inspect kernel messages for the current boot.
pub fn journalctl_cmd() -> Cmd {
    Cmd::parsed(JOURNALCTL)
        .args(["-k", "-b", "--no-pager", "-q"])
        .timeout(LOG_PROBE_TIMEOUT)
}

/// Fallback `dmesg --level=err,warn` command when `journalctl` is unavailable or unreadable.
pub fn dmesg_cmd() -> Cmd {
    Cmd::parsed(DMESG)
        .args(["--level=err,warn"])
        .timeout(LOG_PROBE_TIMEOUT)
}

/// Which kernel log tool provided the scanned messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogSource {
    /// `/usr/bin/journalctl -k -b --no-pager -q`.
    Journalctl,
    /// `/usr/bin/dmesg --level=err,warn`.
    Dmesg,
}

/// Result of attempting to read kernel logs (fail-closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogAccess {
    /// Kernel logs were successfully read from `source`.
    Readable { source: LogSource },
    /// The unprivileged user lacks permission to read kernel logs (e.g. not in `adm` /
    /// `systemd-journal` and `kernel.dmesg_restrict=1`). Missing firmware status is unknown.
    PermissionDenied { detail: String },
    /// Kernel logs could not be read for another reason (tools missing, timed out, container
    /// without kernel ring buffer, etc.). Missing firmware status is unknown.
    Unavailable { detail: String },
}

impl LogAccess {
    /// Returns `true` only when kernel logs were actually read.
    pub fn is_readable(&self) -> bool {
        matches!(self, LogAccess::Readable { .. })
    }

    /// Returns `true` when access was explicitly denied due to insufficient permissions.
    pub fn is_permission_denied(&self) -> bool {
        matches!(self, LogAccess::PermissionDenied { .. })
    }
}

/// One raw missing-firmware hit extracted from kernel log text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingFirmwareHit {
    /// Firmware blob path/name reported by the kernel (e.g. `iwlwifi-ty-a0-gf-a0-89.ucode`).
    pub blob: String,
    /// First representative kernel log line mentioning this blob.
    pub sample_line: String,
    /// Number of log lines reporting this blob as missing.
    pub occurrences: usize,
}

/// A missing firmware blob enriched with its recommended Debian package and install state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingFirmware {
    /// Firmware blob path/name reported by the kernel.
    pub blob: String,
    /// Recommended Debian `non-free-firmware` package for this blob.
    pub recommended_package: String,
    /// `true` if `recommended_package` is already fully installed according to `dpkg`.
    pub package_installed: bool,
    /// First representative kernel log line mentioning this blob.
    pub sample_line: String,
    /// Number of log lines reporting this blob as missing.
    pub occurrences: usize,
}

/// Deduplicated recommended Debian firmware package summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirmwarePackageStatus {
    /// Debian package name (e.g. `firmware-iwlwifi`).
    pub package: String,
    /// `true` if the package is already installed according to `dpkg`.
    pub installed: bool,
    /// Sorted list of missing blobs mapped to this package.
    pub blobs: Vec<String>,
}

/// Complete read-only Missing Firmware scan report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirmwareReport {
    /// Whether kernel logs were readable, permission-denied, or unavailable (fail-closed).
    pub log_access: LogAccess,
    /// Distinct missing firmware blobs discovered in the kernel logs, sorted by blob name.
    pub missing: Vec<MissingFirmware>,
    /// Deduplicated recommended Debian firmware packages, sorted by package name.
    pub recommended_packages: Vec<FirmwarePackageStatus>,
    /// Whether any enabled binary (`deb`) APT source under `root` includes `non-free-firmware`.
    pub non_free_firmware_enabled: bool,
    /// Whether `sources::inspect(root)` reported [`sources::FindingKind::MissingNonFreeFirmware`].
    pub sources_missing_firmware_component: bool,
}

impl FirmwareReport {
    /// Returns `true` ONLY when kernel logs were successfully read AND zero missing firmware
    /// blobs were found. Always returns `false` on [`LogAccess::PermissionDenied`] or
    /// [`LogAccess::Unavailable`] (fail-closed).
    pub fn is_clean(&self) -> bool {
        self.log_access.is_readable() && self.missing.is_empty()
    }

    /// Returns the names of recommended firmware packages that are not yet installed.
    pub fn uninstalled_packages(&self) -> Vec<&str> {
        self.recommended_packages
            .iter()
            .filter(|p| !p.installed)
            .map(|p| p.package.as_str())
            .collect()
    }
}

/// Maps a missing firmware blob path to its official Debian `non-free-firmware` package.
///
/// Leading `./`, `/lib/firmware/`, and `/usr/lib/firmware/` prefixes are stripped before matching.
/// Unrecognized blobs fall back to `firmware-misc-nonfree`.
pub fn map_blob_to_package(blob: &str) -> &'static str {
    let lower = normalize_blob_lower(blob);

    if lower == "regulatory.db" || lower == "regulatory.db.p7s" {
        "wireless-regdb"
    } else if lower.starts_with("iwlwifi") || lower.starts_with("intel/ibt-") {
        "firmware-iwlwifi"
    } else if lower.starts_with("amdgpu/") || lower.starts_with("radeon/") {
        "firmware-amd-graphics"
    } else if lower.starts_with("rtl_nic/")
        || lower.starts_with("rtl_bt/")
        || lower.starts_with("rtw88/")
        || lower.starts_with("rtw89/")
        || lower.starts_with("rtlwifi/")
    {
        "firmware-realtek"
    } else if lower.starts_with("ath10k/")
        || lower.starts_with("ath11k/")
        || lower.starts_with("ath12k/")
        || lower.starts_with("qca/")
    {
        "firmware-atheros"
    } else if lower.starts_with("intel/sof") {
        "firmware-sof-signed"
    } else if lower.starts_with("intel/dsp_fw")
        || lower.starts_with("intel/fw_sst")
        || lower.starts_with("intel/intcsst")
        || lower.starts_with("intel/avs/")
    {
        "firmware-intel-sound"
    } else if lower.starts_with("intel/ice/")
        || lower.starts_with("intel/ipu")
        || lower.starts_with("intel/vsc")
    {
        "firmware-intel-misc"
    } else if lower.starts_with("i915/") || lower.starts_with("xe/") {
        "firmware-intel-graphics"
    } else if lower.starts_with("nvidia/") {
        "firmware-nvidia-graphics"
    } else if lower.starts_with("mediatek/") {
        "firmware-mediatek"
    } else if lower.starts_with("brcm/") {
        "firmware-brcm80211"
    } else if lower.starts_with("cirrus/") {
        "firmware-cirrus"
    } else if lower.starts_with("bnx2x/") {
        "firmware-bnx2x"
    } else if lower.starts_with("bnx2/") {
        "firmware-bnx2"
    } else if lower.starts_with("ti-connectivity/") {
        "firmware-ti-connectivity"
    } else if lower.starts_with("qcom/") {
        "firmware-qcom-soc"
    } else {
        "firmware-misc-nonfree"
    }
}

/// Distro-aware firmware blob mapping.
///
/// On Ubuntu-family distributions (`is_ubuntu_family == true`), maps missing firmware blobs to
/// Ubuntu's unified `linux-firmware` (`main`) package, preserving `firmware-sof-signed` for Intel
/// SOF audio blobs and `wireless-regdb` for `regulatory.db`. On pure Debian and direct Debian
/// derivatives (`is_ubuntu_family == false`), delegates unchanged to [`map_blob_to_package`].
#[must_use]
pub fn map_blob_to_package_for_distro(blob: &str, is_ubuntu_family: bool) -> &'static str {
    if !is_ubuntu_family {
        return map_blob_to_package(blob);
    }
    let lower = normalize_blob_lower(blob);
    if lower == "regulatory.db" || lower == "regulatory.db.p7s" {
        "wireless-regdb"
    } else if lower.starts_with("intel/sof") {
        "firmware-sof-signed"
    } else {
        "linux-firmware"
    }
}

fn normalize_blob_lower(blob: &str) -> String {
    blob.trim()
        .trim_start_matches("/usr/lib/firmware/")
        .trim_start_matches("/lib/firmware/")
        .trim_start_matches("./")
        .to_ascii_lowercase()
}

/// Parses kernel log text (`journalctl -k` or `dmesg`) for missing firmware blobs.
///
/// Recognizes `Direct firmware load for <blob> failed` and `failed to load [firmware] <blob>`
/// patterns. Returns deduplicated entries sorted by blob name.
pub fn parse_missing_firmware(log_text: &str) -> Vec<MissingFirmwareHit> {
    let mut hits: BTreeMap<String, MissingFirmwareHit> = BTreeMap::new();

    for raw_line in log_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(blob) = extract_blob_from_line(line) else {
            continue;
        };
        hits.entry(blob.clone())
            .and_modify(|h| h.occurrences += 1)
            .or_insert_with(|| MissingFirmwareHit {
                blob,
                sample_line: line.to_owned(),
                occurrences: 1,
            });
    }

    hits.into_values().collect()
}

fn extract_blob_from_line(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();

    // Pattern 1: "Direct firmware load for <blob> failed..."
    const DIRECT_MARKER: &str = "direct firmware load for ";
    if let Some(idx) = lower.find(DIRECT_MARKER) {
        let rest = &line[idx + DIRECT_MARKER.len()..];
        let rest_lower = &lower[idx + DIRECT_MARKER.len()..];
        if rest_lower.contains("failed")
            && let Some(token) = rest.split_whitespace().next()
        {
            return sanitize_blob_token(token);
        }
    }

    // Pattern 2: "failed to load [Intel] [firmware] [file] <blob>..."
    // Require the extracted candidate to look like a real firmware blob (relative firmware subpath
    // or `/[usr/]lib/firmware/...` or known firmware extension) so non-firmware kernel lines such
    // as `failed to load /etc/apparmor.d/...` or `failed to load firmware chunk` never false-match.
    const FAILED_MARKER: &str = "failed to load ";
    if let Some(idx) = lower.find(FAILED_MARKER) {
        let rest = &line[idx + FAILED_MARKER.len()..];
        for raw_tok in rest.split_whitespace().take(5) {
            let Some(candidate) = sanitize_blob_token(raw_tok) else {
                continue;
            };
            if is_firmware_filler_word(&candidate) {
                continue;
            }
            if looks_like_firmware_blob(&candidate) {
                return Some(candidate);
            }
            break;
        }
    }

    None
}

fn is_firmware_filler_word(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "firmware" | "file" | "image" | "ucode" | "microcode" | "intel" | "bluetooth" | "for"
    )
}

fn sanitize_blob_token(raw: &str) -> Option<String> {
    let cleaned = raw
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | '(' | ')' | '[' | ']'))
        .trim_end_matches(|c: char| matches!(c, ',' | ';' | ':' | '.'));

    if cleaned.is_empty() {
        return None;
    }
    // Reject obvious non-blob tokens like error numbers or keywords.
    if cleaned.starts_with('-')
        || cleaned.eq_ignore_ascii_case("failed")
        || cleaned.eq_ignore_ascii_case("firmware")
        || cleaned.eq_ignore_ascii_case("error")
        || cleaned.eq_ignore_ascii_case("file")
    {
        return None;
    }
    // Blob paths must contain at least one alphanumeric character and no control characters.
    if !cleaned.chars().any(|c| c.is_ascii_alphanumeric())
        || cleaned.chars().any(|c| c.is_control())
    {
        return None;
    }
    Some(cleaned.to_owned())
}

fn looks_like_firmware_blob(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    if lower.contains("..") {
        return false;
    }
    if lower.starts_with('/') {
        return lower.starts_with("/lib/firmware/") || lower.starts_with("/usr/lib/firmware/");
    }
    lower.contains('/')
        || lower.ends_with(".fw")
        || lower.ends_with(".bin")
        || lower.ends_with(".ucode")
        || lower.ends_with(".hcd")
        || lower.ends_with(".sfi")
        || lower.ends_with(".tplg")
        || lower.ends_with(".ri")
        || lower.ends_with(".db")
        || lower.ends_with(".p7s")
        || lower.ends_with(".zst")
        || lower.ends_with(".xz")
        || lower.ends_with(".inp")
        || lower.ends_with(".rom")
        || lower.ends_with(".elf")
        || lower.ends_with(".dat")
        || lower.ends_with(".cis")
        || lower.ends_with(".dsp")
        || lower.ends_with(".mdt")
        || lower.ends_with(".mbn")
        || lower.ends_with(".jsn")
        || lower.ends_with(".b00")
}

/// Runs the read-only Missing Firmware scan using `runner`, `root`, and an already-queried
/// `installed` package list from [`dpkg::installed`].
pub fn scan(
    runner: &dyn CommandRunner,
    root: &SysRoot,
    installed: &[dpkg::Package],
) -> FirmwareReport {
    let (log_access, log_text) = probe_kernel_logs(runner);
    let hits = match &log_text {
        Some(text) => parse_missing_firmware(text),
        None => Vec::new(),
    };

    let installed_set: BTreeSet<&str> = installed
        .iter()
        .filter(|p| p.is_installed())
        .map(|p| p.name.as_str())
        .collect();

    let sources_report = sources::inspect(root);
    let is_ubuntu_family = distro::has_os_identity(root)
        && DistroProfile::detect_with_sources(root, Some(&sources_report))
            .kind
            .is_ubuntu_family();

    let mut missing = Vec::with_capacity(hits.len());
    let mut pkg_blobs: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for hit in hits {
        let pkg = map_blob_to_package_for_distro(&hit.blob, is_ubuntu_family).to_owned();
        let package_installed = installed_set.contains(pkg.as_str());
        pkg_blobs
            .entry(pkg.clone())
            .or_default()
            .push(hit.blob.clone());
        missing.push(MissingFirmware {
            blob: hit.blob,
            recommended_package: pkg,
            package_installed,
            sample_line: hit.sample_line,
            occurrences: hit.occurrences,
        });
    }

    let recommended_packages = pkg_blobs
        .into_iter()
        .map(|(package, blobs)| {
            let is_installed = installed_set.contains(package.as_str());
            FirmwarePackageStatus {
                package,
                installed: is_installed,
                blobs,
            }
        })
        .collect();

    let (non_free_firmware_enabled, sources_missing_firmware_component) = if is_ubuntu_family {
        (true, false)
    } else {
        let nff_enabled = sources_report.entries.iter().any(|entry| {
            entry.enabled
                && entry.has_deb()
                && entry
                    .components
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case("non-free-firmware"))
        });
        let missing_comp = sources_report
            .findings
            .iter()
            .any(|f| f.kind == sources::FindingKind::MissingNonFreeFirmware);
        (nff_enabled, missing_comp)
    };

    FirmwareReport {
        log_access,
        missing,
        recommended_packages,
        non_free_firmware_enabled,
        sources_missing_firmware_component,
    }
}

/// Convenience wrapper around [`scan`] that queries installed packages via [`dpkg::installed`].
///
/// If `dpkg-query` fails, `installed` defaults to empty rather than aborting the firmware scan.
pub fn scan_with_dpkg(runner: &dyn CommandRunner, root: &SysRoot) -> FirmwareReport {
    let installed = dpkg::installed(runner).unwrap_or_default();
    scan(runner, root, &installed)
}

enum ProbeOutcome {
    Readable(String),
    PermissionDenied(String),
    Unavailable(String),
}

fn probe_kernel_logs(runner: &dyn CommandRunner) -> (LogAccess, Option<String>) {
    let journal_res = probe_single(runner, &journalctl_cmd(), "journalctl");
    match journal_res {
        ProbeOutcome::Readable(text) => {
            return (
                LogAccess::Readable {
                    source: LogSource::Journalctl,
                },
                Some(text),
            );
        }
        ProbeOutcome::PermissionDenied(j_detail) => {
            // Fallback to dmesg: some systems have kernel.dmesg_restrict=0 even when the user
            // is not in systemd-journal/adm.
            match probe_single(runner, &dmesg_cmd(), "dmesg") {
                ProbeOutcome::Readable(text) => (
                    LogAccess::Readable {
                        source: LogSource::Dmesg,
                    },
                    Some(text),
                ),
                ProbeOutcome::PermissionDenied(d_detail) => (
                    LogAccess::PermissionDenied {
                        detail: format!("{j_detail}; {d_detail}"),
                    },
                    None,
                ),
                ProbeOutcome::Unavailable(_) => {
                    (LogAccess::PermissionDenied { detail: j_detail }, None)
                }
            }
        }
        ProbeOutcome::Unavailable(j_detail) => match probe_single(runner, &dmesg_cmd(), "dmesg") {
            ProbeOutcome::Readable(text) => (
                LogAccess::Readable {
                    source: LogSource::Dmesg,
                },
                Some(text),
            ),
            ProbeOutcome::PermissionDenied(d_detail) => {
                (LogAccess::PermissionDenied { detail: d_detail }, None)
            }
            ProbeOutcome::Unavailable(d_detail) => (
                LogAccess::Unavailable {
                    detail: format!("{j_detail}; {d_detail}"),
                },
                None,
            ),
        },
    }
}

fn probe_single(runner: &dyn CommandRunner, cmd: &Cmd, label: &str) -> ProbeOutcome {
    let out = match runner.run(cmd) {
        Ok(o) => o,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return ProbeOutcome::PermissionDenied(format!("{label}: {e}"));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return ProbeOutcome::Unavailable(format!("{label} is not installed"));
        }
        Err(e) => {
            return ProbeOutcome::Unavailable(format!("{label} could not run: {e}"));
        }
    };

    classify_log_output(out, label)
}

fn classify_log_output(out: Output, label: &str) -> ProbeOutcome {
    if out.timed_out {
        return ProbeOutcome::Unavailable(format!("{label} timed out"));
    }

    let stdout = out.stdout_text();
    let stderr = out.stderr_text();
    let stderr_trim = stderr.trim();
    let stdout_trim = stdout.trim();

    if out.success() {
        // Fail-closed: `journalctl -k -b -q` may exit 0 with empty stdout when the user is not
        // in `adm` or `systemd-journal` and prints a permission hint on stderr.
        if stdout_trim.is_empty() && looks_like_permission_denied(stderr_trim) {
            return ProbeOutcome::PermissionDenied(format!("{label}: {stderr_trim}"));
        }
        return ProbeOutcome::Readable(stdout);
    }

    let detail = if !stderr_trim.is_empty() {
        stderr_trim.to_owned()
    } else if !stdout_trim.is_empty() {
        stdout_trim.to_owned()
    } else {
        format!(
            "{label} exited with code {}",
            out.code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_owned())
        )
    };

    if looks_like_permission_denied(&detail) {
        ProbeOutcome::PermissionDenied(format!("{label}: {detail}"))
    } else {
        ProbeOutcome::Unavailable(format!("{label}: {detail}"))
    }
}

fn looks_like_permission_denied(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("permission denied")
        || lower.contains("operation not permitted")
        || lower.contains("insufficient permissions")
        || lower.contains("not seeing messages from other users")
        || lower.contains("no journal files were opened due to insufficient permissions")
        || lower.contains("access denied")
        || lower.contains("must be root")
        || lower.contains("dmesg_restrict")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{FakeRunner, Fixture, TempDir};
    use std::fs;

    fn fx(stdout: &str, stderr: &str, code: i32) -> Fixture {
        Fixture {
            id: "test".to_owned(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            code,
        }
    }

    fn pkg(name: &str, status: &str) -> dpkg::Package {
        dpkg::Package {
            name: name.to_owned(),
            version: "20260101-1".to_owned(),
            arch: "all".to_owned(),
            status: status.to_owned(),
            source: "firmware-nonfree".to_owned(),
        }
    }

    #[test]
    fn maps_all_known_debian_firmware_prefixes() {
        let cases = [
            ("iwlwifi-ty-a0-gf-a0-89.ucode", "firmware-iwlwifi"),
            ("iwlwifi-cc-a0-77.ucode", "firmware-iwlwifi"),
            ("amdgpu/gc_11_0_0_mes.bin", "firmware-amd-graphics"),
            ("radeon/polaris10_mc.bin", "firmware-amd-graphics"),
            ("rtl_nic/rtl8125b-2.fw", "firmware-realtek"),
            ("rtl_bt/rtl8852bu_fw.bin", "firmware-realtek"),
            ("rtw88/rtw8822c_fw.bin", "firmware-realtek"),
            ("rtw89/rtw8852c_fw.bin", "firmware-realtek"),
            ("ath10k/QCA6174/hw3.0/firmware-6.bin", "firmware-atheros"),
            ("ath11k/WCN6855/hw2.0/amss.bin", "firmware-atheros"),
            ("ath12k/WCN7850/hw2.0/amss.bin", "firmware-atheros"),
            ("qca/rampatch_usb_00000302.bin", "firmware-atheros"),
            ("intel/ibt-0040-0041.sfi", "firmware-iwlwifi"),
            ("intel/sof/sof-adl.ri", "firmware-sof-signed"),
            ("intel/sof-tplg/sof-hda-generic.tplg", "firmware-sof-signed"),
            ("intel/dsp_fw_cnl.bin", "firmware-intel-sound"),
            ("intel/ipu/irci_irci_ecr-master_20161208_0213_20170112_1500.bin", "firmware-intel-misc"),
            ("i915/adlp_dmc.bin", "firmware-intel-graphics"),
            ("xe/lnl_guc_70.bin", "firmware-intel-graphics"),
            ("nvidia/ad102/gsp/gsp-535.113.01.bin", "firmware-nvidia-graphics"),
            ("mediatek/WIFI_RAM_CODE_MT7961_1.bin", "firmware-mediatek"),
            ("brcm/brcmfmac43455-sdio.bin", "firmware-brcm80211"),
            ("cirrus/cs35l41-dsp1-spk-prot.bin", "firmware-cirrus"),
            ("bnx2/bnx2-mips-09-6.2.1b.fw", "firmware-bnx2"),
            ("bnx2x/bnx2x-e2-7.13.15.0.fw", "firmware-bnx2x"),
            ("ti-connectivity/wl18xx-fw-4.bin", "firmware-ti-connectivity"),
            ("qcom/a650_sqe.fw", "firmware-qcom-soc"),
            ("regulatory.db", "wireless-regdb"),
            ("regulatory.db.p7s", "wireless-regdb"),
            ("cxgb4/t6fw.bin", "firmware-misc-nonfree"),
            ("/lib/firmware/amdgpu/navi10_smc.bin", "firmware-amd-graphics"),
        ];
        for (blob, expected) in cases {
            assert_eq!(
                map_blob_to_package(blob),
                expected,
                "unexpected mapping for {blob}"
            );
        }
    }

    #[test]
    fn parses_direct_and_failed_to_load_messages_and_deduplicates() {
        let log = "\
Dec 04 10:00:01 sid kernel: iwlwifi 0000:00:14.3: Direct firmware load for iwlwifi-ty-a0-gf-a0-89.ucode failed with error -2
Dec 04 10:00:01 sid kernel: iwlwifi 0000:00:14.3: Direct firmware load for iwlwifi-ty-a0-gf-a0-89.ucode failed with error -2
Dec 04 10:00:02 sid kernel: r8169 0000:03:00.0: firmware: failed to load rtl_nic/rtl8125b-2.fw (-2)
Dec 04 10:00:03 sid kernel: amdgpu 0000:01:00.0: Direct firmware load for amdgpu/gc_11_0_0_mes.bin failed with error -2
Dec 04 10:00:04 sid kernel: bluetooth hci0: Failed to load firmware \"intel/ibt-0040-0041.sfi\" (-2)
Dec 04 10:00:05 sid kernel: iwlwifi 0000:00:14.3: loaded firmware version 86.fb5c9aeb.0
";
        let hits = parse_missing_firmware(log);
        assert_eq!(hits.len(), 4);

        assert_eq!(hits[0].blob, "amdgpu/gc_11_0_0_mes.bin");
        assert_eq!(hits[0].occurrences, 1);

        assert_eq!(hits[1].blob, "intel/ibt-0040-0041.sfi");
        assert_eq!(hits[1].occurrences, 1);

        assert_eq!(hits[2].blob, "iwlwifi-ty-a0-gf-a0-89.ucode");
        assert_eq!(hits[2].occurrences, 2);

        assert_eq!(hits[3].blob, "rtl_nic/rtl8125b-2.fw");
        assert_eq!(hits[3].occurrences, 1);
    }

    #[test]
    fn fail_closed_on_permission_denied_for_journalctl_and_dmesg() {
        let dir = TempDir::new("fw-perm-denied").expect("tempdir");
        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new()
            .on(
                &["journalctl", "-k", "-b", "--no-pager", "-q"],
                fx(
                    "",
                    "Hint: You are currently not seeing messages from other users and the system.\nNo journal files were opened due to insufficient permissions.\n",
                    1,
                ),
            )
            .on(
                &["dmesg", "--level=err,warn"],
                fx("", "dmesg: read kernel buffer failed: Operation not permitted\n", 1),
            );

        let report = scan(&runner, &root, &[]);
        assert!(report.log_access.is_permission_denied());
        assert!(!report.log_access.is_readable());
        assert!(!report.is_clean(), "must never claim clean when permission denied");
        assert!(report.missing.is_empty());
    }

    #[test]
    fn fail_closed_when_journalctl_exits_zero_with_permission_hint() {
        let dir = TempDir::new("fw-perm-zero").expect("tempdir");
        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new()
            .on(
                &["journalctl", "-k", "-b", "--no-pager", "-q"],
                fx(
                    "",
                    "Hint: You are currently not seeing messages from other users and the system.\n",
                    0,
                ),
            )
            .not_installed("dmesg");

        let report = scan(&runner, &root, &[]);
        assert!(report.log_access.is_permission_denied());
        assert!(!report.is_clean());
    }

    #[test]
    fn falls_back_to_dmesg_when_journalctl_permission_denied_but_dmesg_readable() {
        let dir = TempDir::new("fw-dmesg-fallback").expect("tempdir");
        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new()
            .on(
                &["journalctl", "-k", "-b", "--no-pager", "-q"],
                fx("", "No journal files were opened due to insufficient permissions.\n", 1),
            )
            .on(
                &["dmesg", "--level=err,warn"],
                fx(
                    "[    3.123456] r8169 0000:03:00.0: firmware: failed to load rtl_nic/rtl8125b-2.fw (-2)\n",
                    "",
                    0,
                ),
            );

        let report = scan(&runner, &root, &[]);
        assert_eq!(
            report.log_access,
            LogAccess::Readable {
                source: LogSource::Dmesg
            }
        );
        assert!(!report.is_clean());
        assert_eq!(report.missing.len(), 1);
        assert_eq!(report.missing[0].recommended_package, "firmware-realtek");
        assert!(!report.missing[0].package_installed);
    }

    #[test]
    fn cross_checks_dpkg_and_sources_non_free_firmware_component() {
        let dir = TempDir::new("fw-cross-check").expect("tempdir");
        let sources_d = dir.path().join("etc/apt/sources.list.d");
        fs::create_dir_all(&sources_d).expect("mkdir sources.list.d");
        fs::write(
            sources_d.join("debian.sources"),
            "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: sid\nComponents: main non-free-firmware\n",
        )
        .expect("write debian.sources");

        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new().on(
            &["journalctl", "-k", "-b", "--no-pager", "-q"],
            fx(
                "Dec 04 10:00:01 sid kernel: iwlwifi 0000:00:14.3: Direct firmware load for iwlwifi-ty-a0-gf-a0-89.ucode failed with error -2\n\
                 Dec 04 10:00:02 sid kernel: amdgpu 0000:01:00.0: Direct firmware load for amdgpu/gc_11_0_0_mes.bin failed with error -2\n",
                "",
                0,
            ),
        );

        let installed = vec![
            pkg("firmware-iwlwifi", "ii "),
            pkg("firmware-amd-graphics", "rc "),
        ];

        let report = scan(&runner, &root, &installed);
        assert_eq!(
            report.log_access,
            LogAccess::Readable {
                source: LogSource::Journalctl
            }
        );
        assert!(report.non_free_firmware_enabled);
        assert!(!report.sources_missing_firmware_component);
        assert!(!report.is_clean());
        assert_eq!(report.recommended_packages.len(), 2);
        assert_eq!(report.uninstalled_packages(), vec!["firmware-amd-graphics"]);
    }

    #[test]
    fn detects_missing_non_free_firmware_component_and_clean_logs() {
        let dir = TempDir::new("fw-clean-no-nff").expect("tempdir");
        let sources_d = dir.path().join("etc/apt/sources.list.d");
        fs::create_dir_all(&sources_d).expect("mkdir sources.list.d");
        fs::write(
            sources_d.join("debian.sources"),
            "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: sid\nComponents: main\n",
        )
        .expect("write debian.sources");

        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new().on(
            &["journalctl", "-k", "-b", "--no-pager", "-q"],
            fx("Dec 04 10:00:01 sid kernel: Linux version 6.12.0-amd64\n", "", 0),
        );

        let report = scan(&runner, &root, &[]);
        assert!(report.is_clean());
        assert!(!report.non_free_firmware_enabled);
        assert!(report.sources_missing_firmware_component);
        assert!(report.uninstalled_packages().is_empty());
    }

    #[test]
    fn unavailable_when_neither_tool_is_installed() {
        let dir = TempDir::new("fw-unavailable").expect("tempdir");
        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new()
            .not_installed("journalctl")
            .not_installed("dmesg");

        let report = scan(&runner, &root, &[]);
        assert!(matches!(report.log_access, LogAccess::Unavailable { .. }));
        assert!(!report.is_clean());
    }

    #[test]
    fn btintel_filler_words_extracted_cleanly_and_non_firmware_paths_ignored() {
        let log = "\
Dec 05 11:00:01 sid kernel: Bluetooth: hci0: Failed to load Intel firmware file intel/ibt-0040-0041.sfi (-2)
Dec 05 11:00:02 sid kernel: audit: apparmor=\"STATUS\" info=\"Failed to load /etc/apparmor.d/usr.bin.foo\"
Dec 05 11:00:03 sid kernel: mydrv 0000:04:00.0: failed to load firmware chunk (-110)
Dec 05 11:00:04 sid kernel: snd_sof: Direct firmware load for intel/sof/sof-mtl.ri failed with error -2
";
        let hits = parse_missing_firmware(log);
        assert_eq!(hits.len(), 2, "unexpected hits: {hits:?}");
        assert_eq!(hits[0].blob, "intel/ibt-0040-0041.sfi");
        assert_eq!(map_blob_to_package(&hits[0].blob), "firmware-iwlwifi");
        assert_eq!(hits[1].blob, "intel/sof/sof-mtl.ri");
        assert_eq!(map_blob_to_package(&hits[1].blob), "firmware-sof-signed");
    }

    #[test]
    fn ubuntu_family_maps_firmware_to_linux_firmware_and_skips_non_free_firmware_nag() {
        assert_eq!(
            map_blob_to_package_for_distro("iwlwifi-ty-a0-gf-a0-89.ucode", true),
            "linux-firmware"
        );
        assert_eq!(
            map_blob_to_package_for_distro("amdgpu/gc_11_0_0_mes.bin", true),
            "linux-firmware"
        );
        assert_eq!(
            map_blob_to_package_for_distro("rtl_nic/rtl8125b-2.fw", true),
            "linux-firmware"
        );
        assert_eq!(
            map_blob_to_package_for_distro("cxgb4/t6fw.bin", true),
            "linux-firmware"
        );
        assert_eq!(
            map_blob_to_package_for_distro("intel/sof/sof-mtl.ri", true),
            "firmware-sof-signed"
        );
        assert_eq!(
            map_blob_to_package_for_distro("regulatory.db", true),
            "wireless-regdb"
        );

        let dir = TempDir::new("fw-ubuntu-scan").expect("tempdir");
        fs::create_dir_all(dir.path().join("etc/apt/sources.list.d")).expect("mkdir");
        fs::write(
            dir.path().join("etc/os-release"),
            "ID=ubuntu\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\n",
        )
        .expect("write os-release");
        fs::write(
            dir.path().join("etc/apt/sources.list.d/ubuntu.sources"),
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: noble noble-updates\nComponents: main universe restricted\n",
        )
        .expect("write ubuntu.sources");

        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new().on(
            &["journalctl", "-k", "-b", "--no-pager", "-q"],
            fx(
                "Dec 04 10:00:01 ubuntu kernel: iwlwifi 0000:00:14.3: Direct firmware load for iwlwifi-ty-a0-gf-a0-89.ucode failed with error -2\n\
                 Dec 04 10:00:02 ubuntu kernel: amdgpu 0000:01:00.0: Direct firmware load for amdgpu/gc_11_0_0_mes.bin failed with error -2\n\
                 Dec 04 10:00:03 ubuntu kernel: snd_sof: Direct firmware load for intel/sof/sof-mtl.ri failed with error -2\n\
                 Dec 04 10:00:04 ubuntu kernel: cfg80211: Direct firmware load for regulatory.db failed with error -2\n",
                "",
                0,
            ),
        );

        let report = scan(&runner, &root, &[]);
        assert!(report.non_free_firmware_enabled);
        assert!(!report.sources_missing_firmware_component);
        assert_eq!(
            report.uninstalled_packages(),
            vec!["firmware-sof-signed", "linux-firmware", "wireless-regdb"]
        );

        // Pure Debian / LMDE still uses Debian package names unchanged.
        let deb_dir = TempDir::new("fw-lmde-scan").expect("tempdir");
        fs::create_dir_all(deb_dir.path().join("etc/apt/sources.list.d")).expect("mkdir");
        fs::write(
            deb_dir.path().join("etc/os-release"),
            "ID=linuxmint\nDEBIAN_CODENAME=trixie\n",
        )
        .expect("write os-release");
        fs::write(
            deb_dir.path().join("etc/apt/sources.list.d/debian.sources"),
            "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: trixie\nComponents: main\n",
        )
        .expect("write debian.sources");
        let deb_report = scan(&runner, &SysRoot::at(deb_dir.path()), &[]);
        assert!(!deb_report.non_free_firmware_enabled);
        assert!(deb_report.sources_missing_firmware_component);
        assert_eq!(
            deb_report.uninstalled_packages(),
            vec![
                "firmware-amd-graphics",
                "firmware-iwlwifi",
                "firmware-sof-signed",
                "wireless-regdb"
            ]
        );
    }
}
