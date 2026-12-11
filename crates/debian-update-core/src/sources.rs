//! Read-only inspector for APT software sources (System: software sources).
//!
//! Reads `/etc/apt/sources.list` and `/etc/apt/sources.list.d/*.{list,sources}` through a
//! [`SysRoot`], parses both legacy one-line `.list` files and deb822 `.sources` stanzas, and
//! reports common configuration risks (FrankenDebian, Ubuntu repositories or PPAs, backports on
//! testing/sid, missing `non-free-firmware`, explicit insecure options, legacy format, and
//! malformed or unreadable files).
//!
//! This module is strictly read-only and never modifies any file on disk.

use crate::distro::{self, DistroKind, DistroProfile};
use crate::plan;
use crate::sysroot::SysRoot;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Primary legacy APT sources file.
pub const SOURCES_LIST: &str = "/etc/apt/sources.list";

/// Drop-in directory for `.list` and `.sources` files.
pub const SOURCES_LIST_D: &str = "/etc/apt/sources.list.d";

/// Maximum bytes read from a single source file (1 MiB).
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum number of source files inspected in a single run.
const MAX_FILES: usize = 256;

/// On-disk syntax of an APT source file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceFormat {
    /// Legacy one-line `sources.list` format (`*.list`).
    OneLine,
    /// RFC822-style deb822 stanza format (`*.sources`).
    Deb822,
}

/// APT repository type (`deb` binary packages or `deb-src` source packages).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepoType {
    /// Binary packages (`deb`).
    Deb,
    /// Source packages (`deb-src`).
    DebSrc,
}

/// A normalized APT software source entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceEntry {
    /// Logical system path of the source file (e.g. `/etc/apt/sources.list.d/debian.sources`).
    pub path: PathBuf,
    /// File format this entry was parsed from.
    pub format: SourceFormat,
    /// Whether this entry is active (`Enabled: no`/`false`/`0` sets this to `false`).
    pub enabled: bool,
    /// Repository types declared by this entry (`deb`, `deb-src`).
    pub types: Vec<RepoType>,
    /// Repository URIs.
    pub uris: Vec<String>,
    /// Suites / distributions (e.g. `sid`, `trixie-updates`, or `./` for flat repos).
    pub suites: Vec<String>,
    /// Components (e.g. `main`, `non-free-firmware`); empty for flat repos.
    pub components: Vec<String>,
    /// Optional `Signed-By` keyring path(s) or inline PGP public key block.
    pub signed_by: Option<String>,
    /// Explicit `trusted=yes` / `Trusted: yes` option.
    pub trusted: bool,
    /// Explicit `allow-insecure=yes` / `Allow-Insecure: yes` option.
    pub allow_insecure: bool,
    /// Explicit `check-valid-until=no` / `Check-Valid-Until: no` option.
    pub check_valid_until_disabled: bool,
}

impl SourceEntry {
    /// Returns `true` if this entry includes binary packages (`deb`).
    pub fn has_deb(&self) -> bool {
        self.types.contains(&RepoType::Deb)
    }

    /// Returns `true` if any explicit security-weakening option is set on this entry.
    pub fn has_explicit_insecure_option(&self) -> bool {
        self.trusted || self.allow_insecure || self.check_valid_until_disabled
    }
}

/// Severity of a diagnostic finding, ordered from lowest (`Info`) to highest (`Error`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingSeverity {
    /// Informational suggestion (e.g. legacy `.list` format).
    Info,
    /// Risky or incomplete configuration that deserves attention.
    Warning,
    /// Dangerous or broken configuration likely to break upgrades.
    Error,
}

/// Category of a software-sources diagnostic finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingKind {
    /// Mixing incompatible Debian suites (e.g. stable with testing/sid, or testing with sid).
    MixedSuites,
    /// An Ubuntu archive or Ubuntu release suite configured on a Debian system.
    UbuntuReleaseOnDebian,
    /// An Ubuntu Launchpad PPA configured on a Debian system.
    UbuntuPpa,
    /// A `*-backports` suite enabled alongside Debian testing or sid.
    BackportsOnTestingOrSid,
    /// Official Debian `main` repository enabled without `non-free-firmware`.
    MissingNonFreeFirmware,
    /// Explicit security-weakening option (`trusted=yes`, `allow-insecure=yes`, `check-valid-until=no`).
    InsecureRepo,
    /// Enabled legacy one-line `.list` file that can be modernized to deb822.
    LegacyFormat,
    /// Source file could not be read safely or contained malformed syntax.
    UnreadableOrMalformed,
}

/// A single diagnostic finding produced during parsing or analysis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceFinding {
    /// Severity level (`Info`, `Warning`, or `Error`).
    pub severity: FindingSeverity,
    /// Machine-readable category of the finding.
    pub kind: FindingKind,
    /// Logical path of the relevant source file, if specific to one file.
    pub source_path: Option<PathBuf>,
    /// Plain non-technical English summary, one clear sentence, without emoji.
    pub summary: String,
    /// Additional technical detail (file path, line/stanza, offending suites/URIs).
    pub detail: String,
}

/// Complete read-only inspection report for APT software sources.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourcesReport {
    /// All parsed source entries (including disabled `Enabled: no` stanzas).
    pub entries: Vec<SourceEntry>,
    /// All parse and diagnostic findings.
    pub findings: Vec<SourceFinding>,
    /// Distinct recognized distribution suites found across enabled entries, sorted.
    pub detected_debian_suites: Vec<String>,
}

impl SourcesReport {
    /// Returns the distinct recognized distribution suites found across enabled entries.
    #[must_use]
    pub fn detected_suites(&self) -> &[String] {
        &self.detected_debian_suites
    }
}

/// Parses a legacy one-line APT `.list` file.
///
/// Supports `#` comments, `[opt=val ...]` option brackets (including spaces inside brackets),
/// `deb` and `deb-src`, flat repositories whose suite ends with `/`, and explicit insecure
/// options (`trusted=yes`, `allow-insecure=yes`, `check-valid-until=no`). Malformed lines produce
/// [`FindingKind::UnreadableOrMalformed`] findings without aborting remaining lines.
pub fn parse_list(path: &Path, content: &str) -> (Vec<SourceEntry>, Vec<SourceFinding>) {
    let mut entries = Vec::new();
    let mut findings = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_list_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        match parse_list_line(path, line, line_no) {
            Ok(entry) => entries.push(entry),
            Err(finding) => findings.push(finding),
        }
    }

    (entries, findings)
}

/// Parses a deb822 `.sources` file.
///
/// Stanzas are separated by blank lines. Comment lines beginning with `#` are ignored, folded
/// multi-line continuations (including inline PGP `Signed-By:` blocks) are supported, and keys
/// are matched case-insensitively. Stanzas with `Enabled: no` (or `false`/`0`) are preserved in
/// `entries` with `enabled: false`.
pub fn parse_deb822(path: &Path, content: &str) -> (Vec<SourceEntry>, Vec<SourceFinding>) {
    let mut entries = Vec::new();
    let mut findings = Vec::new();

    let mut current_fields: Vec<(String, String)> = Vec::new();
    let mut stanza_index: usize = 0;
    let mut stanza_start_line: usize = 0;
    let mut stanza_has_error = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        if line.trim_start().starts_with('#') {
            continue;
        }

        if line.trim().is_empty() {
            if !current_fields.is_empty() || stanza_has_error {
                if !current_fields.is_empty() {
                    stanza_index += 1;
                    finalize_deb822_stanza(
                        path,
                        stanza_index,
                        stanza_start_line,
                        &current_fields,
                        &mut entries,
                        &mut findings,
                    );
                    current_fields.clear();
                }
                stanza_has_error = false;
                stanza_start_line = 0;
            }
            continue;
        }

        if stanza_start_line == 0 {
            stanza_start_line = line_no;
        }

        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, last_val)) = current_fields.last_mut() {
                let cont = line.strip_prefix(' ').unwrap_or_else(|| line.trim_start());
                if !last_val.is_empty() {
                    last_val.push('\n');
                }
                last_val.push_str(cont);
            } else {
                stanza_has_error = true;
                findings.push(malformed_finding(
                    path,
                    format!(
                        "{}:{line_no}: continuation line without a preceding field",
                        path.display()
                    ),
                ));
            }
            continue;
        }

        if let Some((raw_key, raw_val)) = line.split_once(':') {
            let key = raw_key.trim();
            if key.is_empty() || key.chars().any(char::is_whitespace) {
                stanza_has_error = true;
                findings.push(malformed_finding(
                    path,
                    format!("{}:{line_no}: invalid deb822 field name", path.display()),
                ));
                continue;
            }
            current_fields.push((key.to_ascii_lowercase(), raw_val.trim().to_string()));
        } else {
            stanza_has_error = true;
            findings.push(malformed_finding(
                path,
                format!(
                    "{}:{line_no}: expected 'Key: Value' in deb822 stanza",
                    path.display()
                ),
            ));
        }
    }

    if !current_fields.is_empty() {
        stanza_index += 1;
        finalize_deb822_stanza(
            path,
            stanza_index,
            stanza_start_line,
            &current_fields,
            &mut entries,
            &mut findings,
        );
    }

    (entries, findings)
}

/// Analyzes parsed [`SourceEntry`] values under pure Debian rules and combines them with any
/// parse findings into a [`SourcesReport`].
///
/// Only enabled entries (`entry.enabled == true`) participate in active risk rules.
/// For distribution-aware inspection, see [`analyze_for_distro`] and [`inspect`].
pub fn analyze(entries: &[SourceEntry], parse_findings: Vec<SourceFinding>) -> SourcesReport {
    analyze_for_distro_with_codename(entries, parse_findings, DistroKind::Debian, None)
}

/// Analyzes parsed [`SourceEntry`] values using distribution-aware two-way isolation rules for
/// `distro`.
///
/// * On [`DistroKind::Debian`] (and [`DistroKind::UnknownDebianLike`]), pure Debian rules apply
///   strictly and unchanged.
/// * On Ubuntu, official Ubuntu flavors, Ubuntu-based Linux Mint, Pop!_OS, and Zorin OS, official
///   Ubuntu/Mint/Pop!_OS archives and Launchpad PPAs are accepted cleanly, Debian's
///   `non-free-firmware` component is NOT demanded, and foreign Debian or cross-distro archives
///   are flagged as errors.
/// * On MX Linux (`mx.list`) and LMDE (`official-package-repositories.list`), each distribution's
///   official repositories are accepted alongside Debian while Ubuntu/PPAs remain hard errors.
pub fn analyze_for_distro(
    entries: &[SourceEntry],
    parse_findings: Vec<SourceFinding>,
    distro: DistroKind,
) -> SourcesReport {
    analyze_for_distro_with_codename(entries, parse_findings, distro, None)
}

/// Distro-aware variant of [`analyze_for_distro`] that also validates Launchpad PPA suite targets
/// against `host_ubuntu_codename` (e.g. `"resolute"` or `"noble"`) when running on an
/// Ubuntu-family host.
pub fn analyze_for_distro_with_codename(
    entries: &[SourceEntry],
    parse_findings: Vec<SourceFinding>,
    distro: DistroKind,
    host_ubuntu_codename: Option<&str>,
) -> SourcesReport {
    if distro.is_ubuntu_family() {
        return analyze_ubuntu_family(entries, parse_findings, distro, host_ubuntu_codename);
    }

    let mut findings = parse_findings;
    let mut detected_suites = BTreeSet::new();

    let mut has_stable_deb = false;
    let mut has_testing_deb = false;
    let mut has_sid_deb = false;
    let mut has_testing_or_sid_any = false;
    let mut stable_suites_seen = BTreeSet::new();
    let mut testing_suites_seen = BTreeSet::new();
    let mut sid_suites_seen = BTreeSet::new();
    let mut debian_deb_suites_by_path: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();

    let mut has_official_debian_main = false;
    let mut has_official_debian_firmware = false;

    let mut legacy_paths = BTreeSet::new();
    // `apt modernize-sources` is permitted ONLY on pure Debian (`AptModernizeSourcesWrite` in shield.rs).
    let suppress_legacy_modernize = distro != DistroKind::Debian;

    for entry in entries {
        if !entry.enabled {
            continue;
        }

        if entry.format == SourceFormat::OneLine && !suppress_legacy_modernize {
            legacy_paths.insert(entry.path.clone());
        }

        // Check Ubuntu PPA first so a PPA with an Ubuntu codename does not double-report.
        let is_ppa = entry.uris.iter().any(|u| is_ubuntu_ppa_uri(u));
        if is_ppa {
            findings.push(SourceFinding {
                severity: FindingSeverity::Error,
                kind: FindingKind::UbuntuPpa,
                source_path: Some(entry.path.clone()),
                summary: "An Ubuntu PPA is configured on this Debian system, which is not compatible with Debian.".to_string(),
                detail: format!("{}: Ubuntu PPA URI(s): {}", entry.path.display(), entry.uris.join(", ")),
            });
        } else {
            let has_ubuntu_uri = entry
                .uris
                .iter()
                .filter_map(|u| extract_uri_host(u))
                .any(is_ubuntu_archive_host);
            let ubuntu_suites: Vec<&str> = entry
                .suites
                .iter()
                .map(String::as_str)
                .filter(|s| is_ubuntu_suite(s))
                .collect();
            if has_ubuntu_uri || !ubuntu_suites.is_empty() {
                findings.push(SourceFinding {
                    severity: FindingSeverity::Error,
                    kind: FindingKind::UbuntuReleaseOnDebian,
                    source_path: Some(entry.path.clone()),
                    summary: "An Ubuntu repository is configured on this Debian system, which can break updates.".to_string(),
                    detail: format!(
                        "{}: Ubuntu URIs [{}] / suites [{}]",
                        entry.path.display(),
                        entry.uris.join(", "),
                        entry.suites.join(", ")
                    ),
                });
            }
        }

        // Classify Debian suites only on Debian archive/mirror entries so third-party
        // vendor repos using release channels named `stable` (e.g. Google Chrome, VS Code)
        // do not trigger false MixedSuites errors.
        if is_debian_archive_entry(entry) {
            for suite in &entry.suites {
                let lower = suite.to_ascii_lowercase();
                if let Some(family) = classify_debian_suite(&lower) {
                    detected_suites.insert(lower.clone());
                    match family {
                        DebianSuiteFamily::Stable => {
                            if entry.has_deb() {
                                has_stable_deb = true;
                                stable_suites_seen.insert(lower.clone());
                                push_unique_suite(
                                    debian_deb_suites_by_path
                                        .entry(entry.path.clone())
                                        .or_default(),
                                    &lower,
                                );
                            }
                        }
                        DebianSuiteFamily::Testing => {
                            has_testing_or_sid_any = true;
                            if entry.has_deb() {
                                has_testing_deb = true;
                                testing_suites_seen.insert(lower.clone());
                                push_unique_suite(
                                    debian_deb_suites_by_path
                                        .entry(entry.path.clone())
                                        .or_default(),
                                    &lower,
                                );
                            }
                        }
                        DebianSuiteFamily::Sid => {
                            has_testing_or_sid_any = true;
                            if entry.has_deb() {
                                has_sid_deb = true;
                                sid_suites_seen.insert(lower.clone());
                                push_unique_suite(
                                    debian_deb_suites_by_path
                                        .entry(entry.path.clone())
                                        .or_default(),
                                    &lower,
                                );
                            }
                        }
                        DebianSuiteFamily::Experimental | DebianSuiteFamily::Backports => {}
                    }
                }
            }
        }

        // Debian binary repo check for non-free-firmware (official hosts and Debian mirrors).
        if entry.has_deb() && is_debian_archive_entry(entry) {
            if entry
                .components
                .iter()
                .any(|c| c.eq_ignore_ascii_case("main"))
            {
                has_official_debian_main = true;
            }
            if entry
                .components
                .iter()
                .any(|c| c.eq_ignore_ascii_case("non-free-firmware"))
            {
                has_official_debian_firmware = true;
            }
        }

        // Explicit insecure options.
        push_insecure_option_finding(entry, &mut findings);
    }

    // Rule 1: MixedSuites (FrankenDebian Error, or testing + sid Warning).
    if has_stable_deb && (has_testing_deb || has_sid_deb) {
        let mut combined: Vec<String> = stable_suites_seen.into_iter().collect();
        combined.extend(testing_suites_seen);
        combined.extend(sid_suites_seen);
        let (source_path, sources_detail) = format_source_suite_map(&debian_deb_suites_by_path);
        findings.push(SourceFinding {
            severity: FindingSeverity::Error,
            kind: FindingKind::MixedSuites,
            source_path,
            summary: "Your system mixes Debian stable with testing or unstable repositories, which can break updates.".to_string(),
            detail: format!(
                "Enabled Debian binary suites: {} — {}",
                combined.join(", "),
                sources_detail
            ),
        });
    } else if has_testing_deb && has_sid_deb {
        let mut combined: Vec<String> = testing_suites_seen.into_iter().collect();
        combined.extend(sid_suites_seen);
        let (source_path, sources_detail) = format_source_suite_map(&debian_deb_suites_by_path);
        findings.push(SourceFinding {
            severity: FindingSeverity::Warning,
            kind: FindingKind::MixedSuites,
            source_path,
            summary: "Your system mixes Debian testing and unstable repositories, which can cause unexpected upgrades.".to_string(),
            detail: format!(
                "Enabled Debian binary suites: {} — {}",
                combined.join(", "),
                sources_detail
            ),
        });
    }

    // Rule 4: BackportsOnTestingOrSid.
    if has_testing_or_sid_any {
        for entry in entries {
            if !entry.enabled {
                continue;
            }
            let backport_suites: Vec<&str> = entry
                .suites
                .iter()
                .map(String::as_str)
                .filter(|s| is_backports_suite(&s.to_ascii_lowercase()))
                .collect();
            if !backport_suites.is_empty() {
                findings.push(SourceFinding {
                    severity: FindingSeverity::Warning,
                    kind: FindingKind::BackportsOnTestingOrSid,
                    source_path: Some(entry.path.clone()),
                    summary: "A backports repository is enabled alongside Debian testing or unstable, where backports are not supported.".to_string(),
                    detail: format!(
                        "{}: backports suite(s): {}",
                        entry.path.display(),
                        backport_suites.join(", ")
                    ),
                });
            }
        }
    }

    // Rule 5: MissingNonFreeFirmware.
    if has_official_debian_main && !has_official_debian_firmware {
        findings.push(SourceFinding {
            severity: FindingSeverity::Warning,
            kind: FindingKind::MissingNonFreeFirmware,
            source_path: None,
            summary: "Firmware packages are not enabled in your Debian software sources."
                .to_string(),
            detail: "Enabled official Debian main repositories do not include the non-free-firmware component.".to_string(),
        });
    }

    // Rule 7: LegacyFormat (Info, once per legacy .list file).
    for path in legacy_paths {
        findings.push(SourceFinding {
            severity: FindingSeverity::Info,
            kind: FindingKind::LegacyFormat,
            source_path: Some(path.clone()),
            summary: "This software source uses the older one-line list format, which can be upgraded later with apt modernize-sources.".to_string(),
            detail: format!("{}: legacy one-line format (.list)", path.display()),
        });
    }

    SourcesReport {
        entries: entries.to_vec(),
        findings,
        detected_debian_suites: detected_suites.into_iter().collect(),
    }
}

fn is_mint_archive_entry(entry: &SourceEntry) -> bool {
    entry.uris.iter().any(|u| {
        extract_uri_host(u).is_some_and(|host| {
            let h = host.to_ascii_lowercase();
            h == "packages.linuxmint.com" || h.ends_with(".linuxmint.com")
        })
    })
}

fn is_pop_archive_entry(entry: &SourceEntry) -> bool {
    entry.uris.iter().any(|u| {
        extract_uri_host(u).is_some_and(|host| {
            let h = host.to_ascii_lowercase();
            h == "apt.pop-os.org" || h.ends_with(".pop-os.org")
        })
    })
}

fn is_zorin_archive_entry(entry: &SourceEntry) -> bool {
    entry.uris.iter().any(|u| {
        extract_uri_host(u).is_some_and(|host| {
            let h = host.to_ascii_lowercase();
            h == "packages.zorinos.com" || h.ends_with(".zorinos.com")
        })
    })
}

fn analyze_ubuntu_family(
    entries: &[SourceEntry],
    parse_findings: Vec<SourceFinding>,
    distro: DistroKind,
    host_ubuntu_codename: Option<&str>,
) -> SourcesReport {
    let mut findings = parse_findings;
    let mut detected_suites = BTreeSet::new();
    let mut ubuntu_base_suites_seen = BTreeSet::new();
    let mut ubuntu_deb_suites_by_path: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
    let mut legacy_paths = BTreeSet::new();

    // `AptModernizeSourcesWrite` is hard-blocked on all Ubuntu-family distros (Mint, Pop!_OS,
    // Zorin, Ubuntu, and all official Ubuntu flavors). Never emit LegacyFormat modernize hints.
    let suppress_legacy_modernize = distro != DistroKind::Debian;
    let expected_ubuntu_base = host_ubuntu_codename
        .map(|s| strip_known_suite_suffix(&s.to_ascii_lowercase()).to_owned())
        .filter(|s| is_ubuntu_suite(s));

    for entry in entries {
        if !entry.enabled {
            continue;
        }

        if entry.format == SourceFormat::OneLine && !suppress_legacy_modernize {
            legacy_paths.insert(entry.path.clone());
        }

        let is_ppa = entry.uris.iter().any(|u| is_ubuntu_ppa_uri(u));
        if is_ppa {
            // PPAs are first-class third-party repositories on Ubuntu/Mint/Pop!_OS.
            // Only emit a Warning when a PPA targets a different Ubuntu codename than the host.
            if let Some(ref expected) = expected_ubuntu_base {
                let mismatched: Vec<&str> = entry
                    .suites
                    .iter()
                    .map(String::as_str)
                    .filter(|s| {
                        let lower = s.to_ascii_lowercase();
                        let base = strip_known_suite_suffix(&lower);
                        is_ubuntu_suite(base) && base != expected.as_str()
                    })
                    .collect();
                if !mismatched.is_empty() {
                    findings.push(SourceFinding {
                        severity: FindingSeverity::Warning,
                        kind: FindingKind::UbuntuPpa,
                        source_path: Some(entry.path.clone()),
                        summary: "A Launchpad PPA targets a different Ubuntu release than this system."
                            .to_string(),
                        detail: format!(
                            "{}: PPA suite(s) [{}] do not match host Ubuntu release '{expected}'",
                            entry.path.display(),
                            mismatched.join(", ")
                        ),
                    });
                }
            }
        } else {
            let has_debian_uri = is_debian_archive_entry(entry);
            let debian_exclusive_suites: Vec<&str> = entry
                .suites
                .iter()
                .map(String::as_str)
                .filter(|s| is_debian_exclusive_suite(s))
                .collect();
            if has_debian_uri || !debian_exclusive_suites.is_empty() {
                findings.push(SourceFinding {
                    severity: FindingSeverity::Error,
                    kind: FindingKind::MixedSuites,
                    source_path: Some(entry.path.clone()),
                    summary: format!(
                        "A Debian repository is configured on this {} system, which can break updates.",
                        distro.display_name()
                    ),
                    detail: format!(
                        "{}: foreign Debian URIs [{}] / suites [{}]",
                        entry.path.display(),
                        entry.uris.join(", "),
                        entry.suites.join(", ")
                    ),
                });
            } else {
                let foreign_uris: Vec<&str> = entry
                    .uris
                    .iter()
                    .map(String::as_str)
                    .filter(|u| plan::is_foreign_apt_origin_for_distro(u, distro))
                    .collect();
                if !foreign_uris.is_empty() {
                    findings.push(SourceFinding {
                        severity: FindingSeverity::Error,
                        kind: FindingKind::MixedSuites,
                        source_path: Some(entry.path.clone()),
                        summary: format!(
                            "A repository from another Linux distribution is configured on this {} system, which can break updates.",
                            distro.display_name()
                        ),
                        detail: format!(
                            "{}: foreign repository URI(s): {}",
                            entry.path.display(),
                            foreign_uris.join(", ")
                        ),
                    });
                }
            }

            let has_ubuntu_uri = is_ubuntu_archive_entry(entry);
            let is_mint_repo = distro == DistroKind::LinuxMint && is_mint_archive_entry(entry);
            let is_pop_repo = distro == DistroKind::PopOs && is_pop_archive_entry(entry);
            let is_zorin_repo = distro == DistroKind::Zorin && is_zorin_archive_entry(entry);

            if entry.has_deb() && has_ubuntu_uri {
                for suite in &entry.suites {
                    let lower = suite.to_ascii_lowercase();
                    let base = strip_known_suite_suffix(&lower);
                    if is_ubuntu_suite(base) {
                        ubuntu_base_suites_seen.insert(base.to_owned());
                        detected_suites.insert(lower.clone());
                        push_unique_suite(
                            ubuntu_deb_suites_by_path
                                .entry(entry.path.clone())
                                .or_default(),
                            &lower,
                        );
                    }
                }
            }
            if entry.has_deb() && (is_mint_repo || is_pop_repo || is_zorin_repo) {
                for suite in &entry.suites {
                    let lower = suite.to_ascii_lowercase();
                    if !lower.is_empty() && !lower.ends_with('/') {
                        detected_suites.insert(lower);
                    }
                }
            }
        }

        push_insecure_option_finding(entry, &mut findings);
    }

    if ubuntu_base_suites_seen.len() > 1 {
        let combined: Vec<String> = ubuntu_base_suites_seen.into_iter().collect();
        let (source_path, sources_detail) = format_source_suite_map(&ubuntu_deb_suites_by_path);
        findings.push(SourceFinding {
            severity: FindingSeverity::Error,
            kind: FindingKind::MixedSuites,
            source_path,
            summary: "Your system mixes multiple Ubuntu releases in APT sources, which can break updates."
                .to_string(),
            detail: format!(
                "Enabled Ubuntu binary suites: {} — {}",
                combined.join(", "),
                sources_detail
            ),
        });
    }

    for path in legacy_paths {
        findings.push(SourceFinding {
            severity: FindingSeverity::Info,
            kind: FindingKind::LegacyFormat,
            source_path: Some(path.clone()),
            summary: "This software source uses the older one-line list format, which can be upgraded later with apt modernize-sources.".to_string(),
            detail: format!("{}: legacy one-line format (.list)", path.display()),
        });
    }

    SourcesReport {
        entries: entries.to_vec(),
        findings,
        detected_debian_suites: detected_suites.into_iter().collect(),
    }
}

fn push_unique_suite(list: &mut Vec<String>, suite: &str) {
    if !list.iter().any(|existing| existing == suite) {
        list.push(suite.to_owned());
    }
}

fn format_source_suite_map(by_path: &BTreeMap<PathBuf, Vec<String>>) -> (Option<PathBuf>, String) {
    let single_path = (by_path.len() == 1)
        .then(|| by_path.keys().next().cloned())
        .flatten();
    let parts: Vec<String> = by_path
        .iter()
        .map(|(path, suites)| format!("{} ({})", path.display(), suites.join(", ")))
        .collect();
    (single_path, parts.join("; "))
}

/// Returns concise formatted lines (e.g.
/// `"/etc/apt/sources.list.d/ubuntu.sources (stonking, resolute-proposed)"`) for offending source
/// files responsible for mixed-suite or foreign-archive findings in `report`.
#[must_use]
pub fn mixed_archive_source_details(report: &SourcesReport) -> Vec<String> {
    let has_relevant_finding = report.findings.iter().any(|f| {
        matches!(
            f.kind,
            FindingKind::MixedSuites
                | FindingKind::UbuntuReleaseOnDebian
                | FindingKind::UbuntuPpa
        )
    });
    if !has_relevant_finding {
        return Vec::new();
    }

    let mut by_path: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();

    // 1. Offending Debian archive files when incompatible Debian suites are mixed.
    let mut has_stable_deb = false;
    let mut has_testing_deb = false;
    let mut has_sid_deb = false;
    let mut debian_by_path: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
    for entry in &report.entries {
        if !entry.enabled || !entry.has_deb() || !is_debian_archive_entry(entry) {
            continue;
        }
        for suite in &entry.suites {
            let lower = suite.to_ascii_lowercase();
            match classify_debian_suite(&lower) {
                Some(DebianSuiteFamily::Stable) => {
                    has_stable_deb = true;
                    push_unique_suite(debian_by_path.entry(entry.path.clone()).or_default(), &lower);
                }
                Some(DebianSuiteFamily::Testing) => {
                    has_testing_deb = true;
                    push_unique_suite(debian_by_path.entry(entry.path.clone()).or_default(), &lower);
                }
                Some(DebianSuiteFamily::Sid) => {
                    has_sid_deb = true;
                    push_unique_suite(debian_by_path.entry(entry.path.clone()).or_default(), &lower);
                }
                _ => {}
            }
        }
    }
    if (has_stable_deb && (has_testing_deb || has_sid_deb)) || (has_testing_deb && has_sid_deb) {
        for (path, suites) in debian_by_path {
            let dst = by_path.entry(path).or_default();
            for suite in suites {
                push_unique_suite(dst, &suite);
            }
        }
    }

    // 2. Offending Ubuntu archive files when multiple Ubuntu releases are mixed.
    let mut ubuntu_bases = BTreeSet::new();
    let mut ubuntu_by_path: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
    for entry in &report.entries {
        if !entry.enabled || !entry.has_deb() || !is_ubuntu_archive_entry(entry) {
            continue;
        }
        for suite in &entry.suites {
            let lower = suite.to_ascii_lowercase();
            let base = strip_known_suite_suffix(&lower);
            if is_ubuntu_suite(base) {
                ubuntu_bases.insert(base.to_owned());
                push_unique_suite(ubuntu_by_path.entry(entry.path.clone()).or_default(), &lower);
            }
        }
    }
    if ubuntu_bases.len() > 1 {
        for (path, suites) in ubuntu_by_path {
            let dst = by_path.entry(path).or_default();
            for suite in suites {
                push_unique_suite(dst, &suite);
            }
        }
    }

    // 3. Fall back to any MixedSuites / foreign findings carrying `source_path`.
    let mut fallback_lines = Vec::new();
    for finding in &report.findings {
        if !matches!(
            finding.kind,
            FindingKind::MixedSuites
                | FindingKind::UbuntuReleaseOnDebian
                | FindingKind::UbuntuPpa
        ) {
            continue;
        }
        let Some(path) = &finding.source_path else {
            continue;
        };
        if by_path.contains_key(path) {
            continue;
        }
        let mut entry_suites = Vec::new();
        for entry in &report.entries {
            if entry.enabled && &entry.path == path {
                for suite in &entry.suites {
                    let trimmed = suite.trim();
                    if !trimmed.is_empty() {
                        push_unique_suite(&mut entry_suites, trimmed);
                    }
                }
            }
        }
        if !entry_suites.is_empty() {
            by_path.insert(path.clone(), entry_suites);
        } else {
            let line = if finding.detail.trim().is_empty() {
                path.display().to_string()
            } else {
                format!("{} ({})", path.display(), finding.detail.trim())
            };
            if !fallback_lines.contains(&line) {
                fallback_lines.push(line);
            }
        }
    }

    let mut out: Vec<String> = by_path
        .into_iter()
        .map(|(path, suites)| format!("{} ({})", path.display(), suites.join(", ")))
        .collect();
    out.extend(fallback_lines);
    out
}

fn push_insecure_option_finding(entry: &SourceEntry, findings: &mut Vec<SourceFinding>) {
    if !entry.has_explicit_insecure_option() {
        return;
    }
    let mut flags = Vec::new();
    if entry.trusted {
        flags.push("trusted=yes");
    }
    if entry.allow_insecure {
        flags.push("allow-insecure=yes");
    }
    if entry.check_valid_until_disabled {
        flags.push("check-valid-until=no");
    }
    findings.push(SourceFinding {
        severity: FindingSeverity::Warning,
        kind: FindingKind::InsecureRepo,
        source_path: Some(entry.path.clone()),
        summary: "A software source disables security checks for package verification.".to_string(),
        detail: format!(
            "{}: insecure option(s): {}",
            entry.path.display(),
            flags.join(", ")
        ),
    });
}

/// Inspects APT software sources under `root` (`/etc/apt/sources.list` and
/// `/etc/apt/sources.list.d/*.{list,sources}`) without modifying any files.
pub fn inspect(root: &SysRoot) -> SourcesReport {
    let mut entries = Vec::new();
    let mut parse_findings = Vec::new();
    let mut files_inspected: usize = 0;

    let canonical_root = fs::canonicalize(root.base()).ok();

    // 1. /etc/apt/sources.list (optional on modern Debian).
    let main_logical = PathBuf::from(SOURCES_LIST);
    let main_real = root.path(SOURCES_LIST);
    match fs::symlink_metadata(&main_real) {
        Ok(_) => {
            files_inspected += 1;
            inspect_file(
                &main_real,
                &main_logical,
                SourceFormat::OneLine,
                canonical_root.as_deref(),
                &mut entries,
                &mut parse_findings,
            );
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            parse_findings.push(unreadable_finding(
                &main_logical,
                format!("{}: {e}", main_logical.display()),
            ));
        }
    }

    // 2. /etc/apt/sources.list.d/ (sorted, filtered per sources.list(5)).
    let dir_logical = PathBuf::from(SOURCES_LIST_D);
    let dir_real = root.path(SOURCES_LIST_D);
    match fs::read_dir(&dir_real) {
        Ok(read_dir) => {
            let mut names = Vec::new();
            for item in read_dir {
                match item {
                    Ok(dir_entry) => {
                        let os_name = dir_entry.file_name();
                        if let Some(name) = os_name.to_str()
                            && is_valid_sources_list_d_filename(name)
                        {
                            names.push(name.to_string());
                        }
                    }
                    Err(e) => {
                        parse_findings.push(unreadable_finding(
                            &dir_logical,
                            format!(
                                "{}: failed to read directory entry: {e}",
                                dir_logical.display()
                            ),
                        ));
                    }
                }
            }
            names.sort();

            for name in names {
                let real_path = dir_real.join(&name);
                let logical_path = dir_logical.join(&name);

                // Ignore subdirectories in sources.list.d.
                if let Ok(meta) = fs::symlink_metadata(&real_path)
                    && meta.file_type().is_dir()
                {
                    continue;
                }

                if files_inspected >= MAX_FILES {
                    parse_findings.push(unreadable_finding(
                        &dir_logical,
                        format!(
                            "{}: exceeded maximum of {MAX_FILES} source files; remaining files skipped",
                            dir_logical.display()
                        ),
                    ));
                    break;
                }
                files_inspected += 1;

                let format = if name.ends_with(".sources") {
                    SourceFormat::Deb822
                } else {
                    SourceFormat::OneLine
                };

                inspect_file(
                    &real_path,
                    &logical_path,
                    format,
                    canonical_root.as_deref(),
                    &mut entries,
                    &mut parse_findings,
                );
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            parse_findings.push(unreadable_finding(
                &dir_logical,
                format!("{}: {e}", dir_logical.display()),
            ));
        }
    }

    if !distro::has_os_identity(root) {
        return analyze(&entries, parse_findings);
    }

    // Pass parsed entries directly to `DistroProfile::detect_with_sources` to avoid re-entering
    // `sources::inspect` while still letting Mint vs LMDE disambiguation inspect URIs if needed.
    let raw_report = SourcesReport {
        entries: entries.clone(),
        findings: Vec::new(),
        detected_debian_suites: Vec::new(),
    };
    let profile = DistroProfile::detect_with_sources(root, Some(&raw_report));
    let host_ubuntu_codename = if profile.kind.is_ubuntu_family() {
        read_host_ubuntu_codename(root)
    } else {
        None
    };

    analyze_for_distro_with_codename(
        &entries,
        parse_findings,
        profile.kind,
        host_ubuntu_codename.as_deref(),
    )
}

fn read_host_ubuntu_codename(root: &SysRoot) -> Option<String> {
    const MAX_OS_RELEASE_BYTES: u64 = 16 * 1024;
    let text = ["/etc/os-release", "/usr/lib/os-release"]
        .into_iter()
        .find_map(|rel| {
            let path = root.path(rel);
            let file = fs::File::open(&path).ok()?;
            let meta = file.metadata().ok()?;
            if !meta.file_type().is_file() {
                return None;
            }
            let mut buf = Vec::new();
            file.take(MAX_OS_RELEASE_BYTES + 1)
                .read_to_end(&mut buf)
                .ok()?;
            if buf.len() as u64 > MAX_OS_RELEASE_BYTES {
                return None;
            }
            String::from_utf8(buf).ok()
        })?;
    let mut ubuntu_codename = None;
    let mut version_codename = None;
    for raw in text.lines() {
        let line = raw.trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"').trim_matches('\'').to_ascii_lowercase();
        if val.is_empty() {
            continue;
        }
        if key == "UBUNTU_CODENAME" {
            ubuntu_codename = Some(val);
        } else if key == "VERSION_CODENAME" {
            version_codename = Some(val);
        }
    }
    ubuntu_codename.or(version_codename)
}

fn inspect_file(
    real_path: &Path,
    logical_path: &Path,
    format: SourceFormat,
    canonical_root: Option<&Path>,
    entries: &mut Vec<SourceEntry>,
    findings: &mut Vec<SourceFinding>,
) {
    let content = match read_bounded_file(real_path, logical_path, canonical_root) {
        Ok(text) => text,
        Err(finding) => {
            findings.push(finding);
            return;
        }
    };

    let (parsed_entries, parsed_findings) = match format {
        SourceFormat::OneLine => parse_list(logical_path, &content),
        SourceFormat::Deb822 => parse_deb822(logical_path, &content),
    };
    entries.extend(parsed_entries);
    findings.extend(parsed_findings);
}

fn read_bounded_file(
    real_path: &Path,
    logical_path: &Path,
    canonical_root: Option<&Path>,
) -> Result<String, SourceFinding> {
    let meta = fs::symlink_metadata(real_path).map_err(|e| {
        unreadable_finding(logical_path, format!("{}: {e}", logical_path.display()))
    })?;

    let target_meta = if meta.file_type().is_symlink() {
        let Some(root_canon) = canonical_root else {
            return Err(unreadable_finding(
                logical_path,
                format!(
                    "{}: cannot verify symlink target inside sysroot",
                    logical_path.display()
                ),
            ));
        };
        let resolved = fs::canonicalize(real_path).map_err(|e| {
            unreadable_finding(
                logical_path,
                format!(
                    "{}: broken or unreadable symlink: {e}",
                    logical_path.display()
                ),
            )
        })?;
        if !resolved.starts_with(root_canon) {
            return Err(unreadable_finding(
                logical_path,
                format!("{}: symlink points outside sysroot", logical_path.display()),
            ));
        }
        fs::metadata(&resolved).map_err(|e| {
            unreadable_finding(logical_path, format!("{}: {e}", logical_path.display()))
        })?
    } else {
        meta
    };

    if !target_meta.is_file() {
        return Err(unreadable_finding(
            logical_path,
            format!("{}: not a regular file", logical_path.display()),
        ));
    }

    if target_meta.len() > MAX_FILE_BYTES {
        return Err(unreadable_finding(
            logical_path,
            format!(
                "{}: file size {} bytes exceeds {MAX_FILE_BYTES} byte limit",
                logical_path.display(),
                target_meta.len()
            ),
        ));
    }

    let file = fs::File::open(real_path).map_err(|e| {
        unreadable_finding(logical_path, format!("{}: {e}", logical_path.display()))
    })?;
    let mut buf = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            unreadable_finding(logical_path, format!("{}: {e}", logical_path.display()))
        })?;

    if buf.len() as u64 > MAX_FILE_BYTES {
        return Err(unreadable_finding(
            logical_path,
            format!(
                "{}: file exceeds {MAX_FILE_BYTES} byte limit",
                logical_path.display()
            ),
        ));
    }

    String::from_utf8(buf).map_err(|e| {
        unreadable_finding(
            logical_path,
            format!("{}: file is not valid UTF-8: {e}", logical_path.display()),
        )
    })
}

fn is_valid_sources_list_d_filename(name: &str) -> bool {
    if name.is_empty() || name.starts_with('.') {
        return false;
    }
    if !(name.ends_with(".list") || name.ends_with(".sources")) {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn strip_list_comment(line: &str) -> &str {
    let mut in_brackets = false;
    let mut in_quotes = false;
    for (i, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '[' if !in_quotes => in_brackets = true,
            ']' if !in_quotes => in_brackets = false,
            '#' if !in_brackets && !in_quotes => return &line[..i],
            _ => {}
        }
    }
    line
}

fn find_option_bracket_end(s: &str) -> Option<usize> {
    let mut in_quotes = false;
    for (i, ch) in s.char_indices().skip(1) {
        match ch {
            '"' => in_quotes = !in_quotes,
            ']' if !in_quotes => return Some(i),
            _ => {}
        }
    }
    None
}

fn split_quoted_whitespace(s: &str) -> Result<Vec<String>, &'static str> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in s.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if in_quotes {
        return Err("unclosed '\"' quote");
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn split_list_body_tokens(s: &str) -> Result<Vec<String>, &'static str> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut bracket_depth: usize = 0;
    for ch in s.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '[' if !in_quotes => {
                bracket_depth += 1;
                cur.push(ch);
            }
            ']' if !in_quotes => {
                if bracket_depth == 0 {
                    return Err("unexpected ']' in URI or suite");
                }
                bracket_depth -= 1;
                cur.push(ch);
            }
            c if c.is_whitespace() && !in_quotes && bracket_depth == 0 => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if in_quotes {
        return Err("unclosed '\"' quote");
    }
    if bracket_depth != 0 {
        return Err("unclosed '[' bracket in URI");
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn parse_list_line(path: &Path, line: &str, line_no: usize) -> Result<SourceEntry, SourceFinding> {
    let mut rest = line.trim();

    // First token: deb or deb-src.
    let (type_tok, after_type) = split_first_ws(rest);
    let repo_type = match type_tok {
        "deb" => RepoType::Deb,
        "deb-src" => RepoType::DebSrc,
        other => {
            return Err(malformed_finding(
                path,
                format!(
                    "{}:{line_no}: expected 'deb' or 'deb-src', found '{other}'",
                    path.display()
                ),
            ));
        }
    };
    rest = after_type.trim_start();

    let mut signed_by: Option<String> = None;
    let mut trusted = false;
    let mut allow_insecure = false;
    let mut check_valid_until_disabled = false;

    // Optional [opt=val ...] bracket block(s).
    while rest.starts_with('[') {
        let Some(end_idx) = find_option_bracket_end(rest) else {
            return Err(malformed_finding(
                path,
                format!("{}:{line_no}: unclosed '[' option bracket", path.display()),
            ));
        };
        let opts_str = &rest[1..end_idx];
        let opt_tokens = split_quoted_whitespace(opts_str).map_err(|why| {
            malformed_finding(path, format!("{}:{line_no}: {why}", path.display()))
        })?;
        for tok in &opt_tokens {
            let Some((raw_k, raw_v)) = tok.split_once('=') else {
                return Err(malformed_finding(
                    path,
                    format!(
                        "{}:{line_no}: malformed option '{tok}' (expected key=value)",
                        path.display()
                    ),
                ));
            };
            if raw_k.is_empty() || raw_v.is_empty() {
                return Err(malformed_finding(
                    path,
                    format!(
                        "{}:{line_no}: empty option key or value in '{tok}'",
                        path.display()
                    ),
                ));
            }
            match raw_k.to_ascii_lowercase().as_str() {
                "signed-by" => {
                    signed_by = Some(match signed_by {
                        Some(prev) => format!("{prev} {raw_v}"),
                        None => raw_v.to_string(),
                    });
                }
                "trusted" if parse_apt_bool(raw_v) == Some(true) => {
                    trusted = true;
                }
                "allow-insecure" if parse_apt_bool(raw_v) == Some(true) => {
                    allow_insecure = true;
                }
                "check-valid-until" if parse_apt_bool(raw_v) == Some(false) => {
                    check_valid_until_disabled = true;
                }
                _ => {}
            }
        }
        rest = rest[end_idx + 1..].trim_start();
    }

    let tokens = split_list_body_tokens(rest).map_err(|why| {
        malformed_finding(path, format!("{}:{line_no}: {why}", path.display()))
    })?;
    if tokens.len() < 2 {
        return Err(malformed_finding(
            path,
            format!("{}:{line_no}: missing URI or suite", path.display()),
        ));
    }

    let uri = tokens[0].as_str();
    if !uri.contains(':') {
        return Err(malformed_finding(
            path,
            format!("{}:{line_no}: invalid URI '{uri}'", path.display()),
        ));
    }

    let suite = tokens[1].as_str();
    let components: Vec<String> = tokens[2..].to_vec();
    let is_flat = suite.ends_with('/');

    if is_flat && !components.is_empty() {
        return Err(malformed_finding(
            path,
            format!(
                "{}:{line_no}: flat repository suite '{suite}' must not specify components",
                path.display()
            ),
        ));
    }
    if !is_flat && components.is_empty() {
        return Err(malformed_finding(
            path,
            format!(
                "{}:{line_no}: non-flat repository suite '{suite}' requires at least one component",
                path.display()
            ),
        ));
    }

    Ok(SourceEntry {
        path: path.to_path_buf(),
        format: SourceFormat::OneLine,
        enabled: true,
        types: vec![repo_type],
        uris: vec![uri.to_string()],
        suites: vec![suite.to_string()],
        components,
        signed_by,
        trusted,
        allow_insecure,
        check_valid_until_disabled,
    })
}

fn finalize_deb822_stanza(
    path: &Path,
    stanza_index: usize,
    start_line: usize,
    fields: &[(String, String)],
    entries: &mut Vec<SourceEntry>,
    findings: &mut Vec<SourceFinding>,
) {
    let mut types = Vec::new();
    let mut uris = Vec::new();
    let mut suites = Vec::new();
    let mut components = Vec::new();
    let mut enabled = true;
    let mut signed_by: Option<String> = None;
    let mut trusted = false;
    let mut allow_insecure = false;
    let mut check_valid_until_disabled = false;
    let mut invalid = false;

    for (key, val) in fields {
        match key.as_str() {
            "types" => {
                for tok in val.split_whitespace() {
                    match tok {
                        "deb" => {
                            if !types.contains(&RepoType::Deb) {
                                types.push(RepoType::Deb);
                            }
                        }
                        "deb-src" => {
                            if !types.contains(&RepoType::DebSrc) {
                                types.push(RepoType::DebSrc);
                            }
                        }
                        other => {
                            invalid = true;
                            findings.push(malformed_finding(
                                path,
                                format!(
                                    "{}:{start_line}: stanza {stanza_index} has unknown Type '{other}'",
                                    path.display()
                                ),
                            ));
                        }
                    }
                }
            }
            "uris" => {
                for tok in val.split_whitespace() {
                    if !tok.contains(':') {
                        invalid = true;
                        findings.push(malformed_finding(
                            path,
                            format!(
                                "{}:{start_line}: stanza {stanza_index} has invalid URI '{tok}'",
                                path.display()
                            ),
                        ));
                    } else {
                        uris.push(tok.to_string());
                    }
                }
            }
            "suites" => {
                suites.extend(val.split_whitespace().map(str::to_string));
            }
            "components" => {
                components.extend(val.split_whitespace().map(str::to_string));
            }
            "enabled" => match parse_apt_bool(val) {
                Some(b) => enabled = b,
                None => {
                    invalid = true;
                    findings.push(malformed_finding(
                        path,
                        format!(
                            "{}:{start_line}: stanza {stanza_index} has invalid Enabled value '{val}'",
                            path.display()
                        ),
                    ));
                }
            },
            "signed-by" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    signed_by = Some(trimmed.to_string());
                }
            }
            "trusted" => match parse_apt_bool(val) {
                Some(true) => trusted = true,
                Some(false) => trusted = false,
                None => {
                    invalid = true;
                    findings.push(malformed_finding(
                        path,
                        format!(
                            "{}:{start_line}: stanza {stanza_index} has invalid Trusted value '{val}'",
                            path.display()
                        ),
                    ));
                }
            },
            "allow-insecure" => match parse_apt_bool(val) {
                Some(true) => allow_insecure = true,
                Some(false) => allow_insecure = false,
                None => {
                    invalid = true;
                    findings.push(malformed_finding(
                        path,
                        format!(
                            "{}:{start_line}: stanza {stanza_index} has invalid Allow-Insecure value '{val}'",
                            path.display()
                        ),
                    ));
                }
            },
            "check-valid-until" => match parse_apt_bool(val) {
                Some(false) => check_valid_until_disabled = true,
                Some(true) => check_valid_until_disabled = false,
                None => {
                    invalid = true;
                    findings.push(malformed_finding(
                        path,
                        format!(
                            "{}:{start_line}: stanza {stanza_index} has invalid Check-Valid-Until value '{val}'",
                            path.display()
                        ),
                    ));
                }
            },
            _ => {}
        }
    }

    if types.is_empty() || uris.is_empty() || suites.is_empty() {
        findings.push(malformed_finding(
            path,
            format!(
                "{}:{start_line}: stanza {stanza_index} missing required Types, URIs, or Suites field",
                path.display()
            ),
        ));
        return;
    }

    let all_flat = suites.iter().all(|s| s.ends_with('/'));
    if !all_flat && components.is_empty() {
        findings.push(malformed_finding(
            path,
            format!(
                "{}:{start_line}: stanza {stanza_index} has non-flat suite(s) without Components",
                path.display()
            ),
        ));
        return;
    }

    if invalid {
        return;
    }

    entries.push(SourceEntry {
        path: path.to_path_buf(),
        format: SourceFormat::Deb822,
        enabled,
        types,
        uris,
        suites,
        components,
        signed_by,
        trusted,
        allow_insecure,
        check_valid_until_disabled,
    });
}

fn split_first_ws(s: &str) -> (&str, &str) {
    match s.find(char::is_whitespace) {
        Some(idx) => (&s[..idx], &s[idx..]),
        None => (s, ""),
    }
}

fn parse_apt_bool(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn extract_uri_host(uri: &str) -> Option<&str> {
    let (_, after_scheme) = uri.split_once("://")?;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    if host.is_empty() { None } else { Some(host) }
}

fn is_official_debian_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    matches!(
        h.as_str(),
        "deb.debian.org" | "security.debian.org" | "snapshot.debian.org" | "ftp.debian.org"
    ) || (h.starts_with("ftp.") && h.ends_with(".debian.org") && h.len() > "ftp..debian.org".len())
}

pub(crate) fn is_debian_archive_entry(entry: &SourceEntry) -> bool {
    entry.uris.iter().any(|u| is_debian_archive_uri(u))
}

/// True when an entry targets Debian itself OR a Debian-derivative OS archive
/// (Devuan, MX Linux, LMDE/Linux Mint), preventing third-party vendor channels
/// like Google Chrome or Syncthing `stable` from being misclassified as OS suites.
pub(crate) fn is_debian_os_or_derivative_archive_entry(entry: &SourceEntry) -> bool {
    is_debian_archive_entry(entry)
        || entry.uris.iter().any(|u| {
            extract_uri_host(u).is_some_and(|host| {
                let h = host.to_ascii_lowercase();
                h == "devuan.org"
                    || h.ends_with(".devuan.org")
                    || h == "mxrepo.com"
                    || h.ends_with(".mxrepo.com")
                    || h == "mxlinux.org"
                    || h.ends_with(".mxlinux.org")
                    || h == "packages.linuxmint.com"
            })
        })
}

/// True when an entry points at an official Ubuntu archive mirror.
pub(crate) fn is_ubuntu_archive_entry(entry: &SourceEntry) -> bool {
    entry.uris.iter().any(|u| {
        if extract_uri_host(u).is_some_and(|h| is_ubuntu_archive_host(&h)) {
            return true;
        }
        let Some((_, after_scheme)) = u.split_once("://") else {
            return false;
        };
        let path = after_scheme
            .find('/')
            .map(|idx| &after_scheme[idx..])
            .unwrap_or("");
        let path_clean = path
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        matches!(
            path_clean.as_str(),
            "/ubuntu"
                | "/ubuntu-ports"
                | "/pub/ubuntu"
                | "/pub/linux/ubuntu"
                | "/mirror/ubuntu"
                | "/mirrors/ubuntu"
        )
    })
}

fn is_debian_archive_uri(uri: &str) -> bool {
    let Some(host) = extract_uri_host(uri) else {
        return false;
    };
    let h = host.to_ascii_lowercase();
    if is_official_debian_host(&h)
        || h == "debian.org"
        || h.ends_with(".debian.org")
        || h.starts_with("debian.")
        || h.contains(".debian.")
    {
        return true;
    }
    let Some((_, after_scheme)) = uri.split_once("://") else {
        return false;
    };
    let path = after_scheme
        .find('/')
        .map(|idx| &after_scheme[idx..])
        .unwrap_or("");
    let path_clean = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    matches!(
        path_clean.as_str(),
        "/debian"
            | "/debian-security"
            | "/debian-ports"
            | "/pub/debian"
            | "/pub/linux/debian"
            | "/mirror/debian"
            | "/mirrors/debian"
    )
}

fn is_ubuntu_archive_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    matches!(
        h.as_str(),
        "archive.ubuntu.com"
            | "security.ubuntu.com"
            | "ports.ubuntu.com"
            | "old-releases.ubuntu.com"
    ) || h.ends_with(".archive.ubuntu.com")
}

fn is_ubuntu_ppa_uri(uri: &str) -> bool {
    let Some(host) = extract_uri_host(uri) else {
        return false;
    };
    let h = host.to_ascii_lowercase();
    if h == "ppa.launchpad.net" || h == "ppa.launchpadcontent.net" {
        return true;
    }
    if h == "launchpadcontent.net" || h.ends_with(".launchpadcontent.net") {
        let lower_uri = uri.to_ascii_lowercase();
        return lower_uri.contains("/ppa/") || h.starts_with("ppa.");
    }
    false
}

fn is_ubuntu_suite(suite: &str) -> bool {
    let lower = suite.to_ascii_lowercase();
    let base = strip_known_suite_suffix(&lower);
    matches!(
        base,
        "focal"
            | "jammy"
            | "noble"
            | "oracular"
            | "plucky"
            | "questing"
            | "resolute"
            | "stonking"
    )
}

fn is_debian_exclusive_suite(suite: &str) -> bool {
    let lower = suite.to_ascii_lowercase();
    if matches!(lower.as_str(), "sid" | "unstable" | "experimental" | "rc-buggy") {
        return true;
    }
    let base = strip_known_suite_suffix(&lower);
    matches!(
        base,
        "buster"
            | "bullseye"
            | "bookworm"
            | "trixie"
            | "forky"
            | "duke"
            | "testing"
            | "oldstable"
            | "oldoldstable"
    )
}

fn is_backports_suite(lower_suite: &str) -> bool {
    lower_suite.ends_with("-backports") || lower_suite.ends_with("-backports-sloppy")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DebianSuiteFamily {
    Stable,
    Testing,
    Sid,
    Experimental,
    Backports,
}

fn classify_debian_suite(lower_suite: &str) -> Option<DebianSuiteFamily> {
    if is_backports_suite(lower_suite) {
        let base = lower_suite
            .strip_suffix("-backports-sloppy")
            .or_else(|| lower_suite.strip_suffix("-backports"))
            .unwrap_or(lower_suite);
        if is_debian_stable_base(base) {
            return Some(DebianSuiteFamily::Backports);
        }
        return None;
    }

    if matches!(lower_suite, "sid" | "unstable") {
        return Some(DebianSuiteFamily::Sid);
    }

    if matches!(lower_suite, "experimental" | "rc-buggy") {
        return Some(DebianSuiteFamily::Experimental);
    }

    let base = strip_known_suite_suffix(lower_suite);
    if is_debian_stable_base(base) {
        return Some(DebianSuiteFamily::Stable);
    }
    if matches!(base, "testing" | "forky" | "duke") {
        return Some(DebianSuiteFamily::Testing);
    }
    None
}

fn is_debian_stable_base(base: &str) -> bool {
    matches!(
        base,
        "stable" | "oldstable" | "oldoldstable" | "trixie" | "bookworm" | "bullseye" | "buster"
    )
}

fn strip_known_suite_suffix(lower_suite: &str) -> &str {
    for suffix in [
        "-proposed-updates",
        "-backports-sloppy",
        "-backports",
        "-security",
        "-updates",
        "-proposed",
        "/updates",
    ] {
        if let Some(base) = lower_suite.strip_suffix(suffix) {
            return base;
        }
    }
    lower_suite
}

fn malformed_finding(path: &Path, detail: String) -> SourceFinding {
    SourceFinding {
        severity: FindingSeverity::Warning,
        kind: FindingKind::UnreadableOrMalformed,
        source_path: Some(path.to_path_buf()),
        summary: "A software source file contains malformed syntax that could not be understood."
            .to_string(),
        detail,
    }
}

fn unreadable_finding(path: &Path, detail: String) -> SourceFinding {
    SourceFinding {
        severity: FindingSeverity::Warning,
        kind: FindingKind::UnreadableOrMalformed,
        source_path: Some(path.to_path_buf()),
        summary: "A software source file could not be read safely.".to_string(),
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TempDir;
    use std::os::unix::fs::symlink;

    const SID_FIXTURE_RAW: &str = "\
== /etc/apt/sources.list.d/debian.sources
Types: deb
# http://snapshot.debian.org/archive/debian/20261104T212339Z
URIs: http://deb.debian.org/debian
Suites: sid
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp
";

    fn fixture_debian_sources_body() -> String {
        let mut lines = SID_FIXTURE_RAW.lines();
        let header = lines.next().expect("fixture header line");
        assert!(
            header.starts_with("== /etc/apt/sources.list.d/debian.sources"),
            "unexpected fixture header: {header}"
        );
        lines.collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn parses_sid_container_fixture_and_flags_only_missing_firmware() {
        let body = fixture_debian_sources_body();
        let path = Path::new("/etc/apt/sources.list.d/debian.sources");
        let (entries, parse_findings) = parse_deb822(path, &body);

        assert!(
            parse_findings.is_empty(),
            "unexpected parse findings: {parse_findings:?}"
        );
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].format, SourceFormat::Deb822);
        assert!(entries[0].enabled);
        assert_eq!(entries[0].types, vec![RepoType::Deb]);
        assert_eq!(entries[0].uris, vec!["http://deb.debian.org/debian"]);
        assert_eq!(entries[0].suites, vec!["sid"]);
        assert_eq!(entries[0].components, vec!["main"]);
        assert_eq!(
            entries[0].signed_by.as_deref(),
            Some("/usr/share/keyrings/debian-archive-keyring.pgp")
        );
        assert!(!entries[0].has_explicit_insecure_option());

        let report = analyze(&entries, parse_findings);
        assert_eq!(report.detected_debian_suites, vec!["sid"]);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].kind, FindingKind::MissingNonFreeFirmware);
        assert_eq!(report.findings[0].severity, FindingSeverity::Warning);
    }

    #[test]
    fn sid_fixture_with_non_free_firmware_is_completely_clean() {
        let body = fixture_debian_sources_body()
            .replace("Components: main", "Components: main non-free-firmware");
        let path = Path::new("/etc/apt/sources.list.d/debian.sources");
        let (entries, parse_findings) = parse_deb822(path, &body);
        let report = analyze(&entries, parse_findings);

        assert!(
            report.findings.is_empty(),
            "expected no findings, got: {:?}",
            report.findings
        );
        assert_eq!(report.detected_debian_suites, vec!["sid"]);
    }

    #[test]
    fn deb822_supports_inline_pgp_signed_by_block() {
        let content = "\
Types: deb
URIs: https://deb.debian.org/debian
Suites: sid
Components: main non-free-firmware
Signed-By:
 -----BEGIN PGP PUBLIC KEY BLOCK-----
 .
 mQINBFtestkeydata12345
 -----END PGP PUBLIC KEY BLOCK-----
";
        let (entries, findings) =
            parse_deb822(Path::new("/etc/apt/sources.list.d/inline.sources"), content);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
        assert_eq!(entries.len(), 1);
        let signed = entries[0].signed_by.as_deref().expect("inline signed_by");
        assert!(signed.contains("BEGIN PGP PUBLIC KEY BLOCK"));
        assert!(signed.contains("END PGP PUBLIC KEY BLOCK"));
    }

    #[test]
    fn disabled_deb822_stanzas_are_kept_but_excluded_from_risk_rules() {
        let content = "\
Types: deb
URIs: http://deb.debian.org/debian
Suites: sid
Components: main non-free-firmware

Types: deb
URIs: http://archive.ubuntu.com/ubuntu
Suites: noble
Components: main
Enabled: no

Types: deb
URIs: https://ppa.launchpadcontent.net/example/ppa/ubuntu
Suites: jammy
Components: main
Enabled: false
Trusted: yes
";
        let (entries, parse_findings) =
            parse_deb822(Path::new("/etc/apt/sources.list.d/mixed.sources"), content);
        assert!(parse_findings.is_empty());
        assert_eq!(entries.len(), 3);
        assert!(entries[0].enabled);
        assert!(!entries[1].enabled);
        assert!(!entries[2].enabled);

        let report = analyze(&entries, parse_findings);
        assert!(
            report.findings.is_empty(),
            "disabled stanzas should not trigger findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn frankendebian_mixing_stable_and_sid_is_error() {
        let content = "\
Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main non-free-firmware

Types: deb
URIs: http://deb.debian.org/debian
Suites: sid
Components: main non-free-firmware
";
        let (entries, parse_findings) =
            parse_deb822(Path::new("/etc/apt/sources.list.d/debian.sources"), content);
        let report = analyze(&entries, parse_findings);

        let mixed = report
            .findings
            .iter()
            .find(|f| f.kind == FindingKind::MixedSuites)
            .expect("MixedSuites finding");
        assert_eq!(mixed.severity, FindingSeverity::Error);
    }

    #[test]
    fn mixing_testing_and_sid_is_warning() {
        let content = "\
Types: deb
URIs: http://deb.debian.org/debian
Suites: forky
Components: main non-free-firmware

Types: deb
URIs: http://deb.debian.org/debian
Suites: sid
Components: main non-free-firmware
";
        let (entries, parse_findings) =
            parse_deb822(Path::new("/etc/apt/sources.list.d/debian.sources"), content);
        let report = analyze(&entries, parse_findings);

        let mixed = report
            .findings
            .iter()
            .find(|f| f.kind == FindingKind::MixedSuites)
            .expect("MixedSuites finding");
        assert_eq!(mixed.severity, FindingSeverity::Warning);
    }

    #[test]
    fn experimental_alongside_sid_is_clean() {
        let content = "\
Types: deb
URIs: http://deb.debian.org/debian
Suites: sid experimental
Components: main non-free-firmware
";
        let (entries, parse_findings) =
            parse_deb822(Path::new("/etc/apt/sources.list.d/debian.sources"), content);
        let report = analyze(&entries, parse_findings);

        assert!(
            report.findings.is_empty(),
            "experimental+sid should be clean, got: {:?}",
            report.findings
        );
        assert_eq!(report.detected_debian_suites, vec!["experimental", "sid"]);
    }

    #[test]
    fn detects_ubuntu_release_and_ubuntu_ppa() {
        let content = "\
Types: deb
URIs: http://archive.ubuntu.com/ubuntu
Suites: noble noble-updates
Components: main universe

Types: deb
URIs: https://ppa.launchpadcontent.net/mozillateam/ppa/ubuntu
Suites: noble
Components: main
";
        let (entries, parse_findings) =
            parse_deb822(Path::new("/etc/apt/sources.list.d/ubuntu.sources"), content);
        let report = analyze(&entries, parse_findings);

        let ubuntu_rel = report
            .findings
            .iter()
            .find(|f| f.kind == FindingKind::UbuntuReleaseOnDebian)
            .expect("UbuntuReleaseOnDebian finding");
        assert_eq!(ubuntu_rel.severity, FindingSeverity::Error);

        let ubuntu_ppa = report
            .findings
            .iter()
            .find(|f| f.kind == FindingKind::UbuntuPpa)
            .expect("UbuntuPpa finding");
        assert_eq!(ubuntu_ppa.severity, FindingSeverity::Error);
    }

    #[test]
    fn detects_backports_on_sid() {
        let content = "\
Types: deb
URIs: http://deb.debian.org/debian
Suites: sid
Components: main non-free-firmware

Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie-backports
Components: main non-free-firmware
";
        let (entries, parse_findings) =
            parse_deb822(Path::new("/etc/apt/sources.list.d/debian.sources"), content);
        let report = analyze(&entries, parse_findings);

        let bp = report
            .findings
            .iter()
            .find(|f| f.kind == FindingKind::BackportsOnTestingOrSid)
            .expect("BackportsOnTestingOrSid finding");
        assert_eq!(bp.severity, FindingSeverity::Warning);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.kind == FindingKind::MixedSuites),
            "backports on sid should report BackportsOnTestingOrSid without double MixedSuites"
        );
    }

    #[test]
    fn explicit_insecure_options_flagged_while_plain_http_is_not() {
        let content = "\
Types: deb
URIs: http://deb.debian.org/debian
Suites: sid
Components: main non-free-firmware

Types: deb
URIs: https://example.org/apt
Suites: sid
Components: main
Trusted: yes
Allow-Insecure: yes
Check-Valid-Until: no
";
        let (entries, parse_findings) =
            parse_deb822(Path::new("/etc/apt/sources.list.d/repos.sources"), content);
        let report = analyze(&entries, parse_findings);

        let insecure: Vec<&SourceFinding> = report
            .findings
            .iter()
            .filter(|f| f.kind == FindingKind::InsecureRepo)
            .collect();
        assert_eq!(insecure.len(), 1);
        assert_eq!(insecure[0].severity, FindingSeverity::Warning);
        assert!(insecure[0].detail.contains("trusted=yes"));
        assert!(insecure[0].detail.contains("allow-insecure=yes"));
        assert!(insecure[0].detail.contains("check-valid-until=no"));
    }

    #[test]
    fn parses_legacy_list_with_options_flat_repo_and_malformed_lines() {
        let content = "\
# Comment line
deb [arch=amd64 signed-by=/usr/share/keyrings/example.gpg trusted=yes] https://deb.debian.org/debian sid main non-free-firmware # trailing comment
deb-src http://deb.debian.org/debian sid main
deb https://example.org/flat ./
not-a-valid-line
deb [unclosed https://example.org/bad sid main
";
        let path = Path::new("/etc/apt/sources.list");
        let (entries, parse_findings) = parse_list(path, content);

        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].types, vec![RepoType::Deb]);
        assert_eq!(
            entries[0].signed_by.as_deref(),
            Some("/usr/share/keyrings/example.gpg")
        );
        assert!(entries[0].trusted);
        assert_eq!(entries[1].types, vec![RepoType::DebSrc]);
        assert_eq!(entries[2].suites, vec!["./"]);
        assert!(entries[2].components.is_empty());

        assert_eq!(parse_findings.len(), 2);
        assert!(
            parse_findings
                .iter()
                .all(|f| f.kind == FindingKind::UnreadableOrMalformed)
        );

        let report = analyze(&entries, parse_findings);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == FindingKind::InsecureRepo)
        );
        let legacy: Vec<&SourceFinding> = report
            .findings
            .iter()
            .filter(|f| f.kind == FindingKind::LegacyFormat)
            .collect();
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].severity, FindingSeverity::Info);
    }

    #[test]
    fn sysroot_traversal_ignores_backups_dotfiles_and_escaping_symlinks() {
        let tmp = TempDir::new("sources-test").expect("tempdir");
        let apt_dir = tmp.path().join("etc/apt/sources.list.d");
        fs::create_dir_all(&apt_dir).expect("mkdir sources.list.d");

        // Valid deb822 file.
        fs::write(
            apt_dir.join("debian.sources"),
            "Types: deb\nURIs: http://deb.debian.org/debian\nSuites: sid\nComponents: main non-free-firmware\n",
        )
        .expect("write debian.sources");

        // Ignored files: dotfile, .save, .bak, ~, .dpkg-dist, invalid chars.
        fs::write(
            apt_dir.join(".hidden.sources"),
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: noble\nComponents: main\n",
        )
        .expect("write hidden");
        fs::write(
            apt_dir.join("old.list.save"),
            "deb http://archive.ubuntu.com/ubuntu noble main\n",
        )
        .expect("write save");
        fs::write(
            apt_dir.join("old.list.bak"),
            "deb http://archive.ubuntu.com/ubuntu noble main\n",
        )
        .expect("write bak");
        fs::write(
            apt_dir.join("old.list~"),
            "deb http://archive.ubuntu.com/ubuntu noble main\n",
        )
        .expect("write tilde");
        fs::write(
            apt_dir.join("old.list.dpkg-dist"),
            "deb http://archive.ubuntu.com/ubuntu noble main\n",
        )
        .expect("write dpkg-dist");
        fs::write(
            apt_dir.join("bad name.list"),
            "deb http://archive.ubuntu.com/ubuntu noble main\n",
        )
        .expect("write invalid name");

        // Escaping symlink outside sysroot.
        let outside = TempDir::new("sources-outside").expect("outside tempdir");
        let outside_file = outside.path().join("secret.sources");
        fs::write(
            &outside_file,
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: noble\nComponents: main\n",
        )
        .expect("write outside");
        symlink(&outside_file, apt_dir.join("escape.sources")).expect("symlink");

        let root = SysRoot::at(tmp.path());
        let report = inspect(&root);

        assert_eq!(report.entries.len(), 1);
        assert_eq!(
            report.entries[0].path,
            PathBuf::from("/etc/apt/sources.list.d/debian.sources")
        );
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].kind, FindingKind::UnreadableOrMalformed);
        assert_eq!(
            report.findings[0].source_path,
            Some(PathBuf::from("/etc/apt/sources.list.d/escape.sources"))
        );
    }

    #[test]
    fn malformed_deb822_stanza_does_not_abort_valid_following_stanza() {
        let content = "\
Types: deb
URIs: http://deb.debian.org/debian

Types: deb
URIs: http://deb.debian.org/debian
Suites: sid
Components: main non-free-firmware
";
        let (entries, parse_findings) = parse_deb822(
            Path::new("/etc/apt/sources.list.d/partial.sources"),
            content,
        );
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].suites, vec!["sid"]);
        assert_eq!(parse_findings.len(), 1);
        assert_eq!(parse_findings[0].kind, FindingKind::UnreadableOrMalformed);
    }

    #[test]
    fn deb_src_only_does_not_trigger_missing_firmware_or_mixed_suites() {
        let content = "\
Types: deb
URIs: http://deb.debian.org/debian
Suites: sid
Components: main non-free-firmware

Types: deb-src
URIs: http://deb.debian.org/debian
Suites: trixie
Components: main
";
        let (entries, parse_findings) =
            parse_deb822(Path::new("/etc/apt/sources.list.d/src.sources"), content);
        let report = analyze(&entries, parse_findings);
        assert!(
            report.findings.is_empty(),
            "deb-src-only entry should not trigger MixedSuites or MissingNonFreeFirmware: {:?}",
            report.findings
        );
    }

    #[test]
    fn inspect_reads_primary_sources_list_and_marks_legacy_format() {
        let tmp = TempDir::new("sources-main-list").expect("tempdir");
        let apt_dir = tmp.path().join("etc/apt");
        fs::create_dir_all(&apt_dir).expect("mkdir etc/apt");
        fs::write(
            apt_dir.join("sources.list"),
            "deb http://deb.debian.org/debian sid main non-free-firmware\n",
        )
        .expect("write sources.list");

        let report = inspect(&SysRoot::at(tmp.path()));
        assert_eq!(report.entries.len(), 1);
        assert_eq!(
            report.entries[0].path,
            PathBuf::from("/etc/apt/sources.list")
        );
        assert_eq!(report.entries[0].format, SourceFormat::OneLine);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].kind, FindingKind::LegacyFormat);
        assert_eq!(report.findings[0].severity, FindingSeverity::Info);
    }

    #[test]
    fn third_party_stable_repos_do_not_trigger_mixed_suites_on_sid() {
        let content = "\
Types: deb
URIs: http://deb.debian.org/debian/
Suites: sid experimental
Components: main contrib non-free non-free-firmware

Types: deb
URIs: https://dl.google.com/linux/chrome-stable/deb/
Suites: stable
Components: main

Types: deb
URIs: https://packages.microsoft.com/repos/code
Suites: stable
Components: main

Types: deb
URIs: https://download.docker.com/linux/debian
Suites: trixie
Components: stable
";
        let (entries, parse_findings) =
            parse_deb822(Path::new("/etc/apt/sources.list.d/all.sources"), content);
        let report = analyze(&entries, parse_findings);

        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.kind == FindingKind::MixedSuites),
            "third-party repos with 'stable' or 'trixie' suites must not trigger MixedSuites: {:?}",
            report.findings
        );
        assert_eq!(report.detected_debian_suites, vec!["experimental", "sid"]);
    }

    #[test]
    fn custom_debian_mirror_mixing_stable_and_sid_still_triggers_mixed_suites() {
        let content = "\
Types: deb
URIs: https://mirrors.kernel.org/debian
Suites: trixie
Components: main non-free-firmware

Types: deb
URIs: http://ftp.no.debian.org/debian/
Suites: sid
Components: main non-free-firmware
";
        let (entries, parse_findings) = parse_deb822(
            Path::new("/etc/apt/sources.list.d/mirrors.sources"),
            content,
        );
        let report = analyze(&entries, parse_findings);

        let mixed = report
            .findings
            .iter()
            .find(|f| f.kind == FindingKind::MixedSuites)
            .expect("custom Debian mirror mixing trixie + sid must still report MixedSuites");
        assert_eq!(mixed.severity, FindingSeverity::Error);
    }

    #[test]
    fn parses_cdrom_brackets_quoted_list_options_and_indented_deb822_comments() {
        let list_content = "\
deb cdrom:[Debian GNU/Linux 13.0.0 _Trixie_ - Official amd64 NETINST 20260801-10:00]/ trixie main non-free-firmware
deb [signed-by=\"/etc/apt/keyrings/my repo.gpg\" trusted=\"yes\"] https://deb.debian.org/debian trixie main
";
        let (list_entries, list_findings) =
            parse_list(Path::new("/etc/apt/sources.list"), list_content);
        assert!(
            list_findings.is_empty(),
            "unexpected list parse findings: {list_findings:?}"
        );
        assert_eq!(list_entries.len(), 2);
        assert!(list_entries[0].uris[0].starts_with("cdrom:[Debian GNU/Linux 13.0.0"));
        assert_eq!(list_entries[0].suites, vec!["trixie"]);
        assert_eq!(
            list_entries[1].signed_by.as_deref(),
            Some("/etc/apt/keyrings/my repo.gpg")
        );
        assert!(list_entries[1].trusted);

        let deb822_content = "\
Types: deb
URIs: https://deb.debian.org/debian
Suites: sid
Components:
 main
 # indented comment inside folded field must be ignored
 non-free-firmware
";
        let (deb_entries, deb_findings) = parse_deb822(
            Path::new("/etc/apt/sources.list.d/debian.sources"),
            deb822_content,
        );
        assert!(
            deb_findings.is_empty(),
            "unexpected deb822 findings: {deb_findings:?}"
        );
        assert_eq!(deb_entries.len(), 1);
        assert_eq!(
            deb_entries[0].components,
            vec!["main".to_owned(), "non-free-firmware".to_owned()]
        );
    }

    #[test]
    fn custom_debian_mirror_with_non_free_firmware_does_not_false_positive_on_security_repo() {
        let content = "\
Types: deb
URIs: https://mirrors.kernel.org/debian
Suites: trixie
Components: main non-free-firmware

Types: deb
URIs: https://security.debian.org/debian-security
Suites: trixie-security
Components: main
";
        let (entries, parse_findings) = parse_deb822(
            Path::new("/etc/apt/sources.list.d/debian.sources"),
            content,
        );
        let report = analyze(&entries, parse_findings);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.kind == FindingKind::MissingNonFreeFirmware),
            "custom Debian mirror with non-free-firmware must satisfy firmware check: {:?}",
            report.findings
        );
    }

    #[test]
    fn ubuntu_family_populates_suites_covers_regional_mirrors_and_suppresses_legacy_hint() {
        // 1. Regional Ubuntu mirror mixing noble + jammy triggers MixedSuites and populates suites.
        let mixed_content = "\
deb https://mirrors.kernel.org/ubuntu noble main restricted universe
deb https://mirror.init7.net/mirror/ubuntu jammy-updates main universe
";
        let (mixed_entries, parse_findings) =
            parse_list(Path::new("/etc/apt/sources.list"), mixed_content);
        let mixed_report =
            analyze_for_distro(&mixed_entries, parse_findings, DistroKind::Ubuntu);
        assert!(
            mixed_report
                .findings
                .iter()
                .any(|f| f.kind == FindingKind::MixedSuites && f.severity == FindingSeverity::Error),
            "regional Ubuntu mirror mixing noble + jammy must report MixedSuites: {:?}",
            mixed_report.findings
        );
        assert_eq!(
            mixed_report.detected_debian_suites,
            vec!["jammy-updates", "noble"]
        );

        // 2. LegacyFormat is suppressed on all non-pure-Debian distros where modernize-sources is
        //    hard-blocked (Ubuntu flavors, Pop!_OS, Linux Mint, LMDE, MX Linux).
        let legacy_ubuntu = "deb https://mirrors.kernel.org/ubuntu noble main universe\n";
        let (u_entries, u_parse) = parse_list(Path::new("/etc/apt/sources.list"), legacy_ubuntu);
        for kind in [
            DistroKind::Ubuntu,
            DistroKind::Kubuntu,
            DistroKind::PopOs,
            DistroKind::LinuxMint,
        ] {
            let rep = analyze_for_distro(&u_entries, u_parse.clone(), kind);
            assert!(
                !rep.findings
                    .iter()
                    .any(|f| f.kind == FindingKind::LegacyFormat),
                "{kind:?} must suppress LegacyFormat hint: {:?}",
                rep.findings
            );
            assert_eq!(rep.detected_debian_suites, vec!["noble"]);
        }

        let legacy_debian = "deb http://deb.debian.org/debian trixie main non-free-firmware\n";
        let (d_entries, d_parse) = parse_list(Path::new("/etc/apt/sources.list"), legacy_debian);
        for kind in [DistroKind::Lmde, DistroKind::MxLinux, DistroKind::Devuan] {
            let rep = analyze_for_distro(&d_entries, d_parse.clone(), kind);
            assert!(
                !rep.findings
                    .iter()
                    .any(|f| f.kind == FindingKind::LegacyFormat),
                "{kind:?} must suppress LegacyFormat hint: {:?}",
                rep.findings
            );
        }
        let pure_deb = analyze_for_distro(&d_entries, d_parse, DistroKind::Debian);
        assert!(
            pure_deb
                .findings
                .iter()
                .any(|f| f.kind == FindingKind::LegacyFormat),
            "pure Debian must still emit LegacyFormat info hint"
        );
    }

    #[test]
    fn mixed_archive_source_details_reports_offending_sources_files_and_suites() {
        let ubuntu_path = Path::new("/etc/apt/sources.list.d/ubuntu.sources");
        let ubuntu_mixed = "\
Types: deb
URIs: http://archive.ubuntu.com/ubuntu
Suites: stonking resolute-proposed
Components: main universe
";
        let (entries, parse_findings) = parse_deb822(ubuntu_path, ubuntu_mixed);
        let report = analyze_for_distro(&entries, parse_findings, DistroKind::Kubuntu);
        let mixed = report
            .findings
            .iter()
            .find(|f| f.kind == FindingKind::MixedSuites)
            .expect("MixedSuites finding");
        assert_eq!(mixed.source_path.as_deref(), Some(ubuntu_path));
        assert!(mixed.detail.contains("/etc/apt/sources.list.d/ubuntu.sources"));
        assert!(mixed.detail.contains("stonking"));
        assert!(mixed.detail.contains("resolute-proposed"));
        assert_eq!(
            mixed_archive_source_details(&report),
            vec!["/etc/apt/sources.list.d/ubuntu.sources (stonking, resolute-proposed)".to_owned()]
        );

        let clean = "\
Types: deb
URIs: http://archive.ubuntu.com/ubuntu
Suites: stonking stonking-updates
Components: main universe
";
        let (clean_entries, clean_parse) = parse_deb822(ubuntu_path, clean);
        let clean_report = analyze_for_distro(&clean_entries, clean_parse, DistroKind::Kubuntu);
        assert!(mixed_archive_source_details(&clean_report).is_empty());
    }
}
