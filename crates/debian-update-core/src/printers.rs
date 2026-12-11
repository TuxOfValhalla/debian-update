//! Read-only CUPS / Avahi printer discovery, RustGuard validation, and pure command planning
//! for Debian 13/Sid (driverless IPP Everywhere + USB).
//!
//! Strictly pure and non-mutating: this module inspects `/var/lib/dpkg/status`, `systemctl`,
//! `lpstat`, `lpinfo`, and `avahi-browse` via [`SysRoot`] and [`CommandRunner`], validates printer
//! queue names and device URIs against injection and flag smuggling, and plans exact privileged
//! commands for `debian-update-helper`.

use crate::apt;
use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::SysRoot;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::Duration;

/// Master domain write gate for printer setup and queue management (`cups`, `lpadmin`).
/// Opened so printer setup and driverless queue actions work cleanly via Polkit helper.
pub const PRINTER_WRITE_OPEN: bool = true;

/// Official Debian 13/Sid packages required for full driverless printing (CUPS + Avahi + IPP-USB).
pub const CUPS_STACK_PACKAGES: [&str; 4] = ["cups", "avahi-daemon", "cups-browsed", "ipp-usb"];

/// Systemd service units managed by the Debian printing stack.
pub const CUPS_SERVICES: [&str; 3] = [
    "cups.service",
    "avahi-daemon.service",
    "cups-browsed.service",
];

/// SysVinit service names corresponding to [`CUPS_SERVICES`] on non-systemd hosts.
pub const CUPS_SYSV_SERVICES: [&str; 3] = ["cups", "avahi-daemon", "cups-browsed"];

/// Allowlisted CUPS device URI schemes accepted across the privileged helper boundary.
pub const ALLOWED_URI_SCHEMES: [&str; 6] = [
    "ipp://",
    "ipps://",
    "usb://",
    "dnssd://",
    "socket://",
    "lpd://",
];

/// Maximum byte length of a validated CUPS printer queue name.
pub const MAX_PRINTER_NAME_LEN: usize = 64;

/// Maximum byte length of a validated CUPS device URI.
pub const MAX_DEVICE_URI_LEN: usize = 512;

/// Maximum byte length of optional printer description (`-D`) or location (`-L`) metadata.
pub const MAX_PRINTER_TEXT_LEN: usize = 128;

/// Absolute binary paths on Debian 13/Sid.
pub const SYSTEMCTL_BIN: &str = "/usr/bin/systemctl";
pub const SERVICE_BIN: &str = "/usr/sbin/service";
pub const LPSTAT_BIN: &str = "/usr/bin/lpstat";
pub const LPINFO_BIN: &str = "/usr/sbin/lpinfo";
pub const LPADMIN_BIN: &str = "/usr/sbin/lpadmin";
pub const CUPSENABLE_BIN: &str = "/usr/sbin/cupsenable";
pub const CUPSDISABLE_BIN: &str = "/usr/sbin/cupsdisable";
pub const CANCEL_BIN: &str = "/usr/bin/cancel";
pub const LP_BIN: &str = "/usr/bin/lp";
pub const AVAHI_BROWSE_BIN: &str = "/usr/bin/avahi-browse";
pub const TEST_PAGE_PATH: &str = "/usr/share/cups/data/testprint";

const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// Observed systemd activation state of a printing service unit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServiceState {
    Active,
    Inactive,
    Failed,
    NotFound,
    #[default]
    Unknown,
}

impl ServiceState {
    /// Parses one line of `systemctl is-active` output.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "active" => Self::Active,
            "inactive" | "deactivating" => Self::Inactive,
            "failed" => Self::Failed,
            "not-found" => Self::NotFound,
            _ => Self::Unknown,
        }
    }

    /// Returns `true` only when the unit is actively running.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Human-readable short ASCII status label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Active => "Running",
            Self::Inactive => "Stopped",
            Self::Failed => "Failed",
            Self::NotFound => "Not installed",
            Self::Unknown => "Unknown",
        }
    }
}

/// Package installation and systemd service readiness of the Debian CUPS printing stack.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CupsStackStatus {
    pub cups_installed: bool,
    pub avahi_installed: bool,
    pub cups_browsed_installed: bool,
    pub ipp_usb_installed: bool,
    pub cups_service: ServiceState,
    pub avahi_service: ServiceState,
    pub cups_browsed_service: ServiceState,
}

impl CupsStackStatus {
    /// Returns the official Debian packages from [`CUPS_STACK_PACKAGES`] not yet installed.
    #[must_use]
    pub fn missing_packages(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !self.cups_installed {
            out.push("cups");
        }
        if !self.avahi_installed {
            out.push("avahi-daemon");
        }
        if !self.cups_browsed_installed {
            out.push("cups-browsed");
        }
        if !self.ipp_usb_installed {
            out.push("ipp-usb");
        }
        out
    }

    /// Returns `true` when CUPS and Avahi are installed and running (driverless stack ready).
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.cups_installed
            && self.avahi_installed
            && self.cups_browsed_installed
            && self.ipp_usb_installed
            && self.cups_service.is_active()
            && self.avahi_service.is_active()
    }

    /// Returns `true` when packages are missing or core printing services are stopped/failed.
    #[must_use]
    pub fn needs_setup(&self) -> bool {
        !self.is_ready()
    }
}

/// Queue state parsed from `lpstat -p`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrinterState {
    Idle,
    Printing,
    Paused,
    #[default]
    Unknown,
}

impl PrinterState {
    /// Human-readable short ASCII state label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Printing => "Printing",
            Self::Paused => "Paused",
            Self::Unknown => "Unknown",
        }
    }
}

/// One printer queue configured in CUPS (`lpstat -p -d -v -a` + `lpstat -o`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfiguredPrinter {
    pub name: String,
    pub state: PrinterState,
    pub state_detail: String,
    pub device_uri: String,
    pub accepting_jobs: bool,
    pub is_default: bool,
    pub active_jobs: usize,
}

/// One active CUPS print job parsed from `lpstat -o`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrintJob {
    pub job_id: String,
    pub printer_name: String,
    pub user: String,
    pub size_bytes: Option<u64>,
    pub submitted: String,
}

/// Transport classification for a discovered printer URI, ordered by driverless preference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiscoveryTransport {
    Ipps,
    Ipp,
    Dnssd,
    Usb,
    Socket,
    Lpd,
}

impl DiscoveryTransport {
    /// Classifies an allowlisted URI scheme.
    #[must_use]
    pub fn from_uri(uri: &str) -> Option<Self> {
        if uri.starts_with("ipps://") {
            Some(Self::Ipps)
        } else if uri.starts_with("ipp://") {
            Some(Self::Ipp)
        } else if uri.starts_with("dnssd://") {
            Some(Self::Dnssd)
        } else if uri.starts_with("usb://") {
            Some(Self::Usb)
        } else if uri.starts_with("socket://") {
            Some(Self::Socket)
        } else if uri.starts_with("lpd://") {
            Some(Self::Lpd)
        } else {
            None
        }
    }

    /// Lower rank is preferred when deduplicating the same physical printer across transports.
    #[must_use]
    pub const fn preference_rank(self) -> u8 {
        match self {
            Self::Ipps => 0,
            Self::Ipp => 1,
            Self::Dnssd => 2,
            Self::Usb => 3,
            Self::Socket => 4,
            Self::Lpd => 5,
        }
    }

    /// True when the transport supports driverless IPP Everywhere (`-m everywhere`).
    #[must_use]
    pub const fn is_driverless(self) -> bool {
        matches!(self, Self::Ipps | Self::Ipp | Self::Dnssd)
    }

    /// Short ASCII badge label for the GUI.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ipps => "IPPS (Driverless)",
            Self::Ipp => "IPP (Driverless)",
            Self::Dnssd => "mDNS (Driverless)",
            Self::Usb => "USB",
            Self::Socket => "AppSocket",
            Self::Lpd => "LPD",
        }
    }
}

/// One network or USB printer discovered via `lpinfo -v` and/or `avahi-browse`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredPrinter {
    pub suggested_name: String,
    pub display_name: String,
    pub device_uri: String,
    pub transport: DiscoveryTransport,
    pub driverless: bool,
    pub model_hint: Option<String>,
    pub already_configured: bool,
}

/// Complete read-only printer & scanner system snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrintersReport {
    pub stack: CupsStackStatus,
    pub scanner_stack: crate::scanner::ScannerStackStatus,
    pub configured: Vec<ConfiguredPrinter>,
    pub jobs: Vec<PrintJob>,
    pub discovered: Vec<DiscoveredPrinter>,
    pub discovery_notes: Vec<String>,
    /// Enriched per-printer IPP/SNMP/history telemetry keyed by CUPS queue name.
    pub telemetry: BTreeMap<String, crate::printer_maint::PrinterTelemetry>,
    /// Recent local printer maintenance ledger entries (oldest -> newest).
    pub maintenance_log: Vec<crate::printer_maint::MaintenanceLogEntry>,
    /// True when Debian's `hplip` maintenance tool (`hp-clean`) is present.
    pub hplip_available: bool,
}

/// Privileged queue management action for [`plan_manage_printer`] and helper `printer-manage`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrinterManageAction {
    SetDefault,
    Enable,
    Disable,
    Remove,
    CancelJobs,
    TestPage,
}

impl PrinterManageAction {
    /// All supported queue management actions.
    pub const ALL: [Self; 6] = [
        Self::SetDefault,
        Self::Enable,
        Self::Disable,
        Self::Remove,
        Self::CancelJobs,
        Self::TestPage,
    ];

    /// Stable kebab-case wire name for helper `--action`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SetDefault => "set-default",
            Self::Enable => "enable",
            Self::Disable => "disable",
            Self::Remove => "remove",
            Self::CancelJobs => "cancel-jobs",
            Self::TestPage => "test-page",
        }
    }

    /// Parses a kebab-case wire action name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.as_str() == raw)
    }

    /// Plain English description of this management action.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::SetDefault => "Set printer as system default",
            Self::Enable => "Resume printer queue",
            Self::Disable => "Pause printer queue",
            Self::Remove => "Remove printer queue",
            Self::CancelJobs => "Cancel all active print jobs",
            Self::TestPage => "Print CUPS test page",
        }
    }
}

// ------------------------------------------------------------------ strict RustGuard validation

/// Strictly validates a CUPS printer queue name (`[A-Za-z0-9_-]{1,64}`, never starting with `'-'`).
pub fn validate_printer_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_PRINTER_NAME_LEN {
        return Err(format!(
            "printer name {name:?} must be 1..={MAX_PRINTER_NAME_LEN} characters"
        ));
    }
    if name.starts_with('-') {
        return Err(format!(
            "printer name {name:?} must not start with '-' (flag smuggling prevented)"
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "printer name {name:?} must contain only ASCII letters, digits, '_' or '-'"
        ));
    }
    Ok(())
}

/// Strictly validates a CUPS device URI against the allowlisted schemes (`ipp://`, `ipps://`,
/// `usb://`, `dnssd://`, `socket://`, `lpd://`) with zero whitespace, control chars, or shell
/// metacharacters.
pub fn validate_device_uri(uri: &str) -> Result<(), String> {
    if uri.is_empty() || uri.len() > MAX_DEVICE_URI_LEN {
        return Err(format!(
            "device URI must be 1..={MAX_DEVICE_URI_LEN} characters"
        ));
    }
    if uri.starts_with('-') {
        return Err("device URI must not start with '-'".to_owned());
    }
    let matched_scheme = ALLOWED_URI_SCHEMES
        .iter()
        .find(|&&scheme| uri.starts_with(scheme))
        .copied();
    let Some(scheme) = matched_scheme else {
        return Err(format!(
            "device URI must start with one of {}",
            ALLOWED_URI_SCHEMES.join(", ")
        ));
    };
    let rest = &uri[scheme.len()..];
    if rest.is_empty() || rest.starts_with('/') {
        return Err("device URI must include a non-empty host or device identifier".to_owned());
    }
    for b in uri.bytes() {
        if b <= 0x20 || b >= 0x7f {
            return Err("device URI must not contain whitespace or control characters".to_owned());
        }
        if matches!(
            b,
            b';' | b'|'
                | b'&'
                | b'$'
                | b'`'
                | b'('
                | b')'
                | b'<'
                | b'>'
                | b'\\'
                | b'\''
                | b'"'
                | b'!'
                | b'*'
                | b'{'
                | b'}'
                | b'['
                | b']'
        ) {
            return Err(format!(
                "device URI contains forbidden shell metacharacter '{}'",
                b as char
            ));
        }
    }
    if rest.contains("..") {
        return Err("device URI must not contain '..' path traversal".to_owned());
    }
    Ok(())
}

/// Strictly validates optional printer description (`-D`) or location (`-L`) metadata text.
pub fn validate_printer_text(text: &str, field: &str) -> Result<(), String> {
    if text.len() > MAX_PRINTER_TEXT_LEN {
        return Err(format!(
            "{field} must be at most {MAX_PRINTER_TEXT_LEN} characters"
        ));
    }
    if text.starts_with('-') {
        return Err(format!("{field} must not start with '-'"));
    }
    for b in text.bytes() {
        if !(0x20..=0x7e).contains(&b) {
            return Err(format!(
                "{field} must contain only printable ASCII characters"
            ));
        }
        if matches!(
            b,
            b';' | b'|' | b'&' | b'$' | b'`' | b'\\' | b'"' | b'\'' | b'<' | b'>'
        ) {
            return Err(format!(
                "{field} contains forbidden character '{}'",
                b as char
            ));
        }
    }
    Ok(())
}

/// Sanitizes an arbitrary display name or host into a valid CUPS queue name passing
/// [`validate_printer_name`].
#[must_use]
pub fn suggest_queue_name(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_sep = false;
        } else if matches!(ch, '_' | '-' | ' ' | '.' | '/') {
            if !out.is_empty() && !prev_sep {
                out.push('_');
                prev_sep = true;
            }
        }
        if out.len() >= MAX_PRINTER_NAME_LEN {
            break;
        }
    }
    let trimmed = out.trim_matches(|c| c == '_' || c == '-').to_owned();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        "Printer".to_owned()
    } else {
        trimmed
    }
}

// ------------------------------------------------------------------ read-only discovery

/// Parses installed package names (`Status: install ok installed`) from `/var/lib/dpkg/status`.
#[must_use]
pub fn parse_dpkg_status_installed(text: &str) -> BTreeSet<String> {
    let mut installed = BTreeSet::new();
    let mut current_pkg: Option<String> = None;
    let mut is_installed = false;

    let flush = |pkg: &mut Option<String>, ok: &mut bool, set: &mut BTreeSet<String>| {
        if *ok
            && let Some(name) = pkg.take()
        {
            set.insert(name);
        } else {
            *pkg = None;
        }
        *ok = false;
    };

    for line in text.lines() {
        if line.trim().is_empty() {
            flush(&mut current_pkg, &mut is_installed, &mut installed);
            continue;
        }
        if let Some(val) = line.strip_prefix("Package:") {
            current_pkg = Some(val.trim().to_owned());
        } else if let Some(val) = line.strip_prefix("Status:") {
            is_installed = val.trim() == "install ok installed";
        }
    }
    flush(&mut current_pkg, &mut is_installed, &mut installed);
    installed
}

/// Inspects CUPS stack package installation (from `/var/lib/dpkg/status`) and systemd unit states.
#[must_use]
pub fn inspect_stack(root: &SysRoot, runner: &dyn CommandRunner) -> CupsStackStatus {
    let status_path = root.path("/var/lib/dpkg/status");
    let installed = fs::read_to_string(&status_path)
        .map(|s| parse_dpkg_status_installed(&s))
        .unwrap_or_default();

    let (cups_service, avahi_service, cups_browsed_service) =
        if crate::distro::effective_systemd(root) {
            inspect_services(runner)
        } else {
            inspect_services_sysv(runner)
        };

    CupsStackStatus {
        cups_installed: installed.contains("cups"),
        avahi_installed: installed.contains("avahi-daemon"),
        cups_browsed_installed: installed.contains("cups-browsed"),
        ipp_usb_installed: installed.contains("ipp-usb"),
        cups_service,
        avahi_service,
        cups_browsed_service,
    }
}

fn inspect_services(runner: &dyn CommandRunner) -> (ServiceState, ServiceState, ServiceState) {
    let cmd = Cmd::new(SYSTEMCTL_BIN)
        .args([
            "is-active",
            "cups.service",
            "avahi-daemon.service",
            "cups-browsed.service",
        ])
        .env("LC_ALL", "C")
        .timeout(PROBE_TIMEOUT);

    let Ok(out) = runner.run(&cmd) else {
        return (
            ServiceState::Unknown,
            ServiceState::Unknown,
            ServiceState::Unknown,
        );
    };
    if out.timed_out {
        return (
            ServiceState::Unknown,
            ServiceState::Unknown,
            ServiceState::Unknown,
        );
    }
    let text = out.stdout_text();
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let state_at = |idx: usize| {
        lines
            .get(idx)
            .map(|s| ServiceState::parse(s))
            .unwrap_or(ServiceState::Unknown)
    };
    (state_at(0), state_at(1), state_at(2))
}

fn inspect_services_sysv(runner: &dyn CommandRunner) -> (ServiceState, ServiceState, ServiceState) {
    let probe = |svc: &str| {
        let cmd = Cmd::new(SERVICE_BIN)
            .args([svc, "status"])
            .env("LC_ALL", "C")
            .timeout(PROBE_TIMEOUT);
        match runner.run(&cmd) {
            Ok(out) if !out.timed_out && out.success() => ServiceState::Active,
            Ok(out) if !out.timed_out => ServiceState::Inactive,
            _ => ServiceState::Unknown,
        }
    };
    (
        probe(CUPS_SYSV_SERVICES[0]),
        probe(CUPS_SYSV_SERVICES[1]),
        probe(CUPS_SYSV_SERVICES[2]),
    )
}

/// Parses combined `lpstat -p -d -v -a` output into [`ConfiguredPrinter`] records.
#[must_use]
pub fn parse_lpstat_summary(text: &str) -> Vec<ConfiguredPrinter> {
    let mut printers: BTreeMap<String, ConfiguredPrinter> = BTreeMap::new();
    let mut default_name: Option<String> = None;

    fn ensure<'a>(
        map: &'a mut BTreeMap<String, ConfiguredPrinter>,
        name: &str,
    ) -> &'a mut ConfiguredPrinter {
        map.entry(name.to_owned())
            .or_insert_with(|| ConfiguredPrinter {
                name: name.to_owned(),
                state: PrinterState::Unknown,
                state_detail: String::new(),
                device_uri: String::new(),
                accepting_jobs: true,
                is_default: false,
                active_jobs: 0,
            })
    }

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("system default destination:") {
            let name = rest.trim();
            if validate_printer_name(name).is_ok() {
                default_name = Some(name.to_owned());
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("device for ") {
            if let Some((name, uri)) = rest.split_once(':') {
                let name = name.trim();
                let uri = uri.trim();
                if validate_printer_name(name).is_ok() {
                    let entry = ensure(&mut printers, name);
                    entry.device_uri = uri.to_owned();
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("printer ") {
            let mut parts = rest.splitn(2, char::is_whitespace);
            if let (Some(name), Some(detail)) = (parts.next(), parts.next())
                && validate_printer_name(name).is_ok()
            {
                let detail = detail.trim();
                let entry = ensure(&mut printers, name);
                entry.state_detail = detail.to_owned();
                if detail.starts_with("is idle") {
                    entry.state = PrinterState::Idle;
                } else if detail.starts_with("now printing") {
                    entry.state = PrinterState::Printing;
                } else if detail.starts_with("disabled") {
                    entry.state = PrinterState::Paused;
                }
            }
            continue;
        }
        if let Some((name, _)) = line.split_once(" not accepting requests since ") {
            let name = name.trim();
            if validate_printer_name(name).is_ok() {
                let entry = ensure(&mut printers, name);
                entry.accepting_jobs = false;
            }
            continue;
        }
        if let Some((name, _)) = line.split_once(" accepting requests since ") {
            let name = name.trim();
            if validate_printer_name(name).is_ok() {
                let entry = ensure(&mut printers, name);
                entry.accepting_jobs = true;
            }
        }
    }

    if let Some(def) = default_name
        && let Some(p) = printers.get_mut(&def)
    {
        p.is_default = true;
    }

    printers.into_values().collect()
}

/// Parses `lpstat -o` output into [`PrintJob`] records.
#[must_use]
pub fn parse_lpstat_jobs(text: &str) -> Vec<PrintJob> {
    let mut jobs = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(job_id) = tokens.next() else {
            continue;
        };
        let Some((printer_name, num_part)) = job_id.rsplit_once('-') else {
            continue;
        };
        if !num_part.bytes().all(|b| b.is_ascii_digit())
            || validate_printer_name(printer_name).is_err()
        {
            continue;
        }
        let user = tokens.next().unwrap_or("unknown").to_owned();
        let size_bytes = tokens.next().and_then(|s| s.parse::<u64>().ok());
        let submitted = tokens.collect::<Vec<_>>().join(" ");
        jobs.push(PrintJob {
            job_id: job_id.to_owned(),
            printer_name: printer_name.to_owned(),
            user,
            size_bytes,
            submitted,
        });
    }
    jobs
}

/// Unescapes Avahi parseable (`-p`) decimal escape sequences such as `\032` (space).
#[must_use]
pub fn unescape_avahi_field(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
            && let Ok(code_str) = std::str::from_utf8(&bytes[i + 1..i + 4])
            && let Ok(val) = code_str.parse::<u8>()
        {
            out.push(val);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out)
        .chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control())
        .collect()
}

/// Extracts key/value pairs from an Avahi TXT field like `"rp=ipp/print" "ty=Brother HL-L2350DW"`.
fn parse_avahi_txt(txt: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut in_quotes = false;
    let mut current = String::new();

    for ch in txt.chars() {
        match ch {
            '"' => {
                if in_quotes {
                    if let Some((k, v)) = current.split_once('=') {
                        map.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                    }
                    current.clear();
                    in_quotes = false;
                } else {
                    in_quotes = true;
                }
            }
            _ if in_quotes => current.push(ch),
            _ => {}
        }
    }
    map
}

/// Parses `lpinfo -v` output into candidate [`DiscoveredPrinter`] entries.
#[must_use]
pub fn parse_lpinfo_output(text: &str) -> Vec<DiscoveredPrinter> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let (Some(_class), Some(uri_raw)) = (parts.next(), parts.next()) else {
            continue;
        };
        let uri = strip_usb_interface_param(uri_raw.trim());
        let Some(transport) = DiscoveryTransport::from_uri(&uri) else {
            continue;
        };
        if validate_device_uri(&uri).is_err() {
            continue;
        }
        let display_name = display_name_from_uri(&uri, transport);
        let suggested_name = suggest_queue_name(&display_name);
        out.push(DiscoveredPrinter {
            suggested_name,
            display_name,
            device_uri: uri,
            transport,
            driverless: transport.is_driverless(),
            model_hint: None,
            already_configured: false,
        });
    }
    out
}

/// Strips `&interface=<n>` from a USB CUPS URI if present so it satisfies strict URI safety
/// without losing the USB device serial number.
fn strip_usb_interface_param(uri: &str) -> String {
    if uri.starts_with("usb://")
        && let Some((head, _)) = uri.split_once("&interface=")
    {
        return head.to_owned();
    }
    uri.to_owned()
}

fn percent_decode_ascii(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out)
        .chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control())
        .collect()
}

fn display_name_from_uri(uri: &str, transport: DiscoveryTransport) -> String {
    let without_scheme = uri
        .split_once("://")
        .map_or(uri, |(_, rest)| rest)
        .split('?')
        .next()
        .unwrap_or(uri);
    let decoded = percent_decode_ascii(without_scheme);
    match transport {
        DiscoveryTransport::Dnssd => {
            let service = decoded.split('/').next().unwrap_or(&decoded);
            service
                .split("._ipp")
                .next()
                .unwrap_or(service)
                .trim()
                .to_owned()
        }
        DiscoveryTransport::Usb => decoded.replace('/', " ").trim().to_owned(),
        _ => decoded
            .split('/')
            .next()
            .unwrap_or(&decoded)
            .trim()
            .to_owned(),
    }
}

/// Parses `avahi-browse -r -t -p _ipp._tcp` or `_ipps._tcp` output into candidate
/// [`DiscoveredPrinter`] entries.
#[must_use]
pub fn parse_avahi_browse_output(text: &str) -> Vec<DiscoveredPrinter> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if !line.starts_with("=;") {
            continue;
        }
        let fields: Vec<&str> = line.splitn(10, ';').collect();
        if fields.len() < 10 {
            continue;
        }
        let proto = fields[2].trim();
        // Prefer IPv4 addresses (IPv6 literals require brackets which are disallowed in URIs).
        if proto != "IPv4" {
            continue;
        }
        let service_name = unescape_avahi_field(fields[3].trim());
        let service_type = fields[4].trim();
        let hostname = fields[6].trim();
        let address = fields[7].trim();
        let port = fields[8].trim();
        let txt = parse_avahi_txt(fields[9]);

        let (scheme, transport) = if service_type.contains("_ipps._tcp") {
            ("ipps", DiscoveryTransport::Ipps)
        } else if service_type.contains("_ipp._tcp") {
            ("ipp", DiscoveryTransport::Ipp)
        } else {
            continue;
        };

        let rp = txt
            .get("rp")
            .map(|s| s.trim_start_matches('/'))
            .filter(|s| !s.is_empty())
            .unwrap_or("ipp/print");
        let host = if !address.is_empty() && !address.contains(':') {
            address
        } else {
            hostname
        };
        if host.is_empty() || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }

        let uri = format!("{scheme}://{host}:{port}/{rp}");
        if validate_device_uri(&uri).is_err() {
            continue;
        }

        let model_hint = txt
            .get("ty")
            .or_else(|| txt.get("product"))
            .map(|s| unescape_avahi_field(s).trim_matches(|c| c == '(' || c == ')').to_owned())
            .filter(|s| !s.is_empty());
        let display_name = if !service_name.is_empty() {
            service_name
        } else if let Some(m) = &model_hint {
            m.clone()
        } else {
            host.to_owned()
        };
        let suggested_name = suggest_queue_name(&display_name);

        out.push(DiscoveredPrinter {
            suggested_name,
            display_name,
            device_uri: uri,
            transport,
            driverless: true,
            model_hint,
            already_configured: false,
        });
    }
    out
}

/// Deduplicates discovered printers, preferring higher-priority driverless URIs
/// (`ipps://` > `ipp://` > `dnssd://` > `usb://` > `socket://` > `lpd://`), and marks any
/// entry that matches an already-configured printer.
#[must_use]
pub fn deduplicate_discovered(
    candidates: Vec<DiscoveredPrinter>,
    configured: &[ConfiguredPrinter],
) -> Vec<DiscoveredPrinter> {
    let configured_uris: BTreeSet<&str> = configured
        .iter()
        .map(|p| p.device_uri.as_str())
        .filter(|u| !u.is_empty())
        .collect();
    let configured_names: BTreeSet<String> = configured
        .iter()
        .map(|p| p.name.to_ascii_lowercase())
        .collect();

    let mut by_key: BTreeMap<String, DiscoveredPrinter> = BTreeMap::new();
    for mut item in candidates {
        item.already_configured = configured_uris.contains(item.device_uri.as_str())
            || configured_names.contains(&item.suggested_name.to_ascii_lowercase());

        // Group same printer by normalized suggested queue name or host/IP so IPPS beats IPP/socket.
        let key = dedup_key(&item);
        match by_key.get_mut(&key) {
            Some(existing) => {
                let replace = item.transport.preference_rank()
                    < existing.transport.preference_rank()
                    || (item.transport.preference_rank() == existing.transport.preference_rank()
                        && item.model_hint.is_some()
                        && existing.model_hint.is_none());
                if replace {
                    if item.model_hint.is_none() {
                        item.model_hint = existing.model_hint.clone();
                    }
                    item.already_configured = item.already_configured || existing.already_configured;
                    *existing = item;
                } else {
                    if existing.model_hint.is_none() && item.model_hint.is_some() {
                        existing.model_hint = item.model_hint;
                    }
                    existing.already_configured =
                        existing.already_configured || item.already_configured;
                }
            }
            None => {
                by_key.insert(key, item);
            }
        }
    }

    let mut list: Vec<DiscoveredPrinter> = by_key.into_values().collect();
    list.sort_by(|a, b| {
        a.transport
            .preference_rank()
            .cmp(&b.transport.preference_rank())
            .then_with(|| a.display_name.to_ascii_lowercase().cmp(&b.display_name.to_ascii_lowercase()))
            .then_with(|| a.device_uri.cmp(&b.device_uri))
    });
    list
}

fn dedup_key(item: &DiscoveredPrinter) -> String {
    if matches!(
        item.transport,
        DiscoveryTransport::Ipps
            | DiscoveryTransport::Ipp
            | DiscoveryTransport::Socket
            | DiscoveryTransport::Lpd
    ) && let Some(host) = extract_uri_host(&item.device_uri)
        && host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return format!("ip:{host}");
    }
    format!("name:{}", item.suggested_name.to_ascii_lowercase())
}

fn extract_uri_host(uri: &str) -> Option<&str> {
    let rest = uri.split_once("://")?.1;
    let authority = rest.split('/').next()?;
    let host = authority.split(':').next()?;
    (!host.is_empty()).then_some(host)
}

/// Runs full read-only printer discovery (stack status, configured printers, active jobs,
/// and optionally USB/network device scanning).
#[must_use]
pub fn inspect_with_discovery(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    run_discovery: bool,
) -> PrintersReport {
    let stack = inspect_stack(root, runner);
    let mut discovery_notes = Vec::new();

    let mut configured = Vec::new();
    let mut jobs = Vec::new();

    if stack.cups_installed {
        let lpstat_cmd = Cmd::new(LPSTAT_BIN)
            .args(["-p", "-d", "-v", "-a"])
            .env("LC_ALL", "C")
            .timeout(PROBE_TIMEOUT);
        if let Ok(out) = runner.run(&lpstat_cmd)
            && !out.timed_out
        {
            configured = parse_lpstat_summary(&out.stdout_text());
        }

        let jobs_cmd = Cmd::new(LPSTAT_BIN)
            .arg("-o")
            .env("LC_ALL", "C")
            .timeout(PROBE_TIMEOUT);
        if let Ok(out) = runner.run(&jobs_cmd)
            && !out.timed_out
        {
            jobs = parse_lpstat_jobs(&out.stdout_text());
        }

        let mut job_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for job in &jobs {
            *job_counts.entry(job.printer_name.as_str()).or_insert(0) += 1;
        }
        for printer in &mut configured {
            printer.active_jobs = job_counts.get(printer.name.as_str()).copied().unwrap_or(0);
        }
    }

    let mut discovered = Vec::new();
    if run_discovery {
        let mut candidates = Vec::new();

        if stack.cups_installed {
            let lpinfo_cmd = Cmd::new(LPINFO_BIN)
                .arg("-v")
                .env("LC_ALL", "C")
                .timeout(PROBE_TIMEOUT);
            match runner.run(&lpinfo_cmd) {
                Ok(out) if !out.timed_out && out.success() => {
                    candidates.extend(parse_lpinfo_output(&out.stdout_text()));
                }
                Ok(_) | Err(_) => {
                    discovery_notes.push(
                        "lpinfo -v was unavailable; showing Avahi network discovery results only."
                            .to_owned(),
                    );
                }
            }
        }

        for svc_type in ["_ipps._tcp", "_ipp._tcp"] {
            let avahi_cmd = Cmd::new(AVAHI_BROWSE_BIN)
                .args(["-r", "-t", "-p", svc_type])
                .env("LC_ALL", "C")
                .timeout(PROBE_TIMEOUT);
            if let Ok(out) = runner.run(&avahi_cmd)
                && !out.timed_out
                && out.success()
            {
                candidates.extend(parse_avahi_browse_output(&out.stdout_text()));
            }
        }

        discovered = deduplicate_discovered(candidates, &configured);
    }

    let scanner_stack = crate::scanner::inspect_scanner_stack(root);
    let hplip_available = root.path(crate::printer_maint::HP_CLEAN_BIN).exists();

    PrintersReport {
        stack,
        scanner_stack,
        configured,
        jobs,
        discovered,
        discovery_notes,
        telemetry: BTreeMap::new(),
        maintenance_log: Vec::new(),
        hplip_available,
    }
}

/// Runs full read-only printer inspection including local USB and network discovery.
#[must_use]
pub fn inspect(root: &SysRoot, runner: &dyn CommandRunner) -> PrintersReport {
    inspect_with_discovery(root, runner, true)
}

// ------------------------------------------------------------------ pure command planners

/// Plans the privileged commands to install missing CUPS/Avahi packages and enable printing
/// services on Debian 13/Sid (systemd).
#[must_use]
pub fn plan_setup_cups(stack: &CupsStackStatus) -> Vec<Cmd> {
    plan_setup_cups_for_init(stack, true)
}

/// Plans the privileged commands to install missing CUPS/Avahi packages and start printing
/// services, branching between `systemctl enable --now` (systemd) and `/usr/sbin/service`
/// (non-systemd SysVinit/OpenRC/runit hosts).
#[must_use]
pub fn plan_setup_cups_for_init(stack: &CupsStackStatus, is_systemd: bool) -> Vec<Cmd> {
    let mut cmds = Vec::new();
    let missing = stack.missing_packages();
    if !missing.is_empty() {
        cmds.push(
            Cmd::new(apt::APT_GET)
                .args([
                    "install",
                    "-y",
                    "-o",
                    "Dpkg::Options::=--force-confdef",
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "--",
                ])
                .args(missing)
                .env("DEBIAN_FRONTEND", "noninteractive")
                .env("NEEDRESTART_SUSPEND", "1"),
        );
    }
    if is_systemd {
        cmds.push(
            Cmd::new(SYSTEMCTL_BIN)
                .args(["enable", "--now"])
                .args(CUPS_SERVICES),
        );
    } else {
        for svc in CUPS_SYSV_SERVICES {
            cmds.push(Cmd::new(SERVICE_BIN).args([svc, "start"]));
        }
    }
    cmds
}

/// Plans the privileged `lpadmin` command to add a driverless IPP Everywhere printer queue.
pub fn plan_add_printer(
    name: &str,
    uri: &str,
    description: Option<&str>,
    location: Option<&str>,
) -> Result<Vec<Cmd>, String> {
    validate_printer_name(name)?;
    validate_device_uri(uri)?;

    let mut cmd = Cmd::new(LPADMIN_BIN).args(["-p", name, "-E", "-v", uri, "-m", "everywhere"]);
    if let Some(desc) = description.map(str::trim).filter(|s| !s.is_empty()) {
        validate_printer_text(desc, "description")?;
        cmd = cmd.args(["-D", desc]);
    }
    if let Some(loc) = location.map(str::trim).filter(|s| !s.is_empty()) {
        validate_printer_text(loc, "location")?;
        cmd = cmd.args(["-L", loc]);
    }
    Ok(vec![cmd])
}

/// Plans the privileged command(s) for managing an existing CUPS printer queue.
pub fn plan_manage_printer(action: PrinterManageAction, name: &str) -> Result<Vec<Cmd>, String> {
    validate_printer_name(name)?;
    let cmd = match action {
        PrinterManageAction::SetDefault => Cmd::new(LPADMIN_BIN).args(["-d", name]),
        PrinterManageAction::Enable => Cmd::new(CUPSENABLE_BIN).arg(name),
        PrinterManageAction::Disable => Cmd::new(CUPSDISABLE_BIN).arg(name),
        PrinterManageAction::Remove => Cmd::new(LPADMIN_BIN).args(["-x", name]),
        PrinterManageAction::CancelJobs => Cmd::new(CANCEL_BIN).args(["-a", name]),
        PrinterManageAction::TestPage => Cmd::new(LP_BIN).args(["-d", name, TEST_PAGE_PATH]),
    };
    Ok(vec![cmd])
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::fixtures::Fixture;
    use crate::testkit::{FakeRunner, TempDir};

    fn fixture_ok(stdout: &str) -> Fixture {
        Fixture {
            id: "printers-ok".into(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            code: 0,
        }
    }

    fn fixture_code(stdout: &str, code: i32) -> Fixture {
        Fixture {
            id: "printers-code".into(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            code,
        }
    }

    #[test]
    fn validates_printer_names_strictly() {
        for good in ["Office_Laser", "Brother-HL-L2350DW", "a", "HP_2700_01"] {
            assert!(
                validate_printer_name(good).is_ok(),
                "expected valid name {good:?}"
            );
        }
        let too_long = "a".repeat(65);
        for bad in [
            "",
            "-flag",
            "--all",
            "My Printer",
            "desk;id",
            "a/b",
            "a.b",
            "a\nb",
            too_long.as_str(),
        ] {
            assert!(
                validate_printer_name(bad).is_err(),
                "expected invalid name {bad:?}"
            );
        }
    }

    #[test]
    fn validates_device_uris_strictly() {
        for good in [
            "ipp://192.168.1.50/ipp/print",
            "ipps://192.168.1.50:443/ipp/print",
            "usb://Brother/HL-L2350DW%20series?serial=E78223C0N123456",
            "dnssd://Brother%20HL._ipp._tcp.local/?uuid=e3248000-80ce-11db-8000-3c2af4123456",
            "socket://192.168.1.50:9100",
            "lpd://192.168.1.50/BINARY_P1",
        ] {
            assert!(
                validate_device_uri(good).is_ok(),
                "expected valid URI {good:?}"
            );
        }

        for bad in [
            "",
            "-v",
            "http://192.168.1.50/ipp",
            "file:///etc/shadow",
            "smb://server/share",
            "ipp://",
            "ipp:///path",
            "ipp://192.168.1.50/ipp print",
            "ipp://192.168.1.50/ipp;id",
            "ipp://192.168.1.50/ipp|cat",
            "ipp://192.168.1.50/ipp&bg",
            "ipp://192.168.1.50/$(whoami)",
            "ipp://192.168.1.50/../etc",
            "ipp://192.168.1.50/\n",
        ] {
            assert!(
                validate_device_uri(bad).is_err(),
                "expected invalid URI {bad:?}"
            );
        }
    }

    #[test]
    fn parses_dpkg_status_and_service_states() {
        let tmp = TempDir::new("printers-dpkg").expect("tmp");
        let dpkg_dir = tmp.path().join("var/lib/dpkg");
        fs::create_dir_all(&dpkg_dir).expect("mkdir");
        fs::write(
            dpkg_dir.join("status"),
            "\
Package: cups
Status: install ok installed
Version: 2.4.11-1

Package: avahi-daemon
Status: install ok installed
Version: 0.8-13

Package: cups-browsed
Status: deinstall ok config-files
Version: 2.0.1-1

Package: ipp-usb
Status: install ok installed
Version: 0.9.28-1
",
        )
        .expect("write dpkg status");

        let root = SysRoot::at(tmp.path());
        let fake = FakeRunner::new().on(
            &[
                SYSTEMCTL_BIN,
                "is-active",
                "cups.service",
                "avahi-daemon.service",
                "cups-browsed.service",
            ],
            fixture_code("active\nactive\ninactive\n", 3),
        );

        let stack = inspect_stack(&root, &fake);
        assert!(stack.cups_installed);
        assert!(stack.avahi_installed);
        assert!(!stack.cups_browsed_installed);
        assert!(stack.ipp_usb_installed);
        assert_eq!(stack.cups_service, ServiceState::Active);
        assert_eq!(stack.avahi_service, ServiceState::Active);
        assert_eq!(stack.cups_browsed_service, ServiceState::Inactive);
        assert_eq!(stack.missing_packages(), vec!["cups-browsed"]);
        assert!(stack.needs_setup());
    }

    #[test]
    fn parses_lpstat_printers_and_jobs() {
        let lpstat_out = "\
printer Office_Laser is idle.  enabled since Fri 04 Dec 2026 10:15:00 CET
printer Photo_Inkjet disabled since Fri 04 Dec 2026 11:00:00 CET -
\tPaused by user
printer Desk_Mono now printing Desk_Mono-44.  enabled since Fri 04 Dec 2026 12:00:00 CET
system default destination: Office_Laser
device for Office_Laser: ipps://192.168.1.50:443/ipp/print
device for Photo_Inkjet: usb://Canon/PIXMA?serial=ABC123
device for Desk_Mono: ipp://192.168.1.60:631/ipp/print
Office_Laser accepting requests since Fri 04 Dec 2026 10:15:00 CET
Photo_Inkjet not accepting requests since Fri 04 Dec 2026 11:00:00 CET
Desk_Mono accepting requests since Fri 04 Dec 2026 12:00:00 CET
";
        let printers = parse_lpstat_summary(lpstat_out);
        assert_eq!(printers.len(), 3);

        let office = printers.iter().find(|p| p.name == "Office_Laser").unwrap();
        assert_eq!(office.state, PrinterState::Idle);
        assert!(office.is_default);
        assert!(office.accepting_jobs);
        assert_eq!(office.device_uri, "ipps://192.168.1.50:443/ipp/print");

        let photo = printers.iter().find(|p| p.name == "Photo_Inkjet").unwrap();
        assert_eq!(photo.state, PrinterState::Paused);
        assert!(!photo.is_default);
        assert!(!photo.accepting_jobs);

        let desk = printers.iter().find(|p| p.name == "Desk_Mono").unwrap();
        assert_eq!(desk.state, PrinterState::Printing);

        let jobs_out = "\
Desk_Mono-44            alice            102400   Fri 04 Dec 2026 12:01:00 CET
Desk_Mono-45            alice            20480    Fri 04 Dec 2026 12:02:00 CET
";
        let jobs = parse_lpstat_jobs(jobs_out);
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].job_id, "Desk_Mono-44");
        assert_eq!(jobs[0].printer_name, "Desk_Mono");
        assert_eq!(jobs[0].size_bytes, Some(102400));
    }

    #[test]
    fn parses_and_deduplicates_lpinfo_and_avahi_preferring_driverless_ipps() {
        let lpinfo_out = "\
network socket://192.168.1.50:9100
network ipp
direct usb://Brother/HL-L2350DW?serial=E78223C0N123456&interface=1
network dnssd://HP%20DeskJet%202700._ipp._tcp.local/?uuid=1111-2222
";
        let avahi_ipp = "\
=;eth0;IPv4;Brother\\032HL-L2350DW;_ipp._tcp;local;brw.local;192.168.1.50;631;\"rp=ipp/print\" \"ty=Brother HL-L2350DW series\"
";
        let avahi_ipps = "\
=;eth0;IPv4;Brother\\032HL-L2350DW;_ipps._tcp;local;brw.local;192.168.1.50;443;\"rp=ipp/print\" \"ty=Brother HL-L2350DW series\"
";
        let mut all = parse_lpinfo_output(lpinfo_out);
        all.extend(parse_avahi_browse_output(avahi_ipp));
        all.extend(parse_avahi_browse_output(avahi_ipps));

        let deduped = deduplicate_discovered(all, &[]);
        // 192.168.1.50 appeared as socket://, ipp://, and ipps:// — must deduplicate to ipps://
        let brother = deduped
            .iter()
            .find(|d| d.device_uri.contains("192.168.1.50"))
            .expect("brother printer present");
        assert_eq!(brother.transport, DiscoveryTransport::Ipps);
        assert_eq!(brother.device_uri, "ipps://192.168.1.50:443/ipp/print");
        assert_eq!(
            brother.model_hint.as_deref(),
            Some("Brother HL-L2350DW series")
        );
        assert!(brother.driverless);

        // USB printer should have `&interface=1` stripped so it validates cleanly.
        let usb = deduped
            .iter()
            .find(|d| d.transport == DiscoveryTransport::Usb)
            .expect("usb printer present");
        assert_eq!(usb.device_uri, "usb://Brother/HL-L2350DW?serial=E78223C0N123456");
    }

    #[test]
    fn plans_setup_add_and_manage_commands() {
        let missing_stack = CupsStackStatus {
            cups_installed: false,
            avahi_installed: true,
            cups_browsed_installed: false,
            ipp_usb_installed: true,
            cups_service: ServiceState::NotFound,
            avahi_service: ServiceState::Active,
            cups_browsed_service: ServiceState::NotFound,
        };
        let setup_cmds = plan_setup_cups(&missing_stack);
        assert_eq!(setup_cmds.len(), 2);
        assert_eq!(setup_cmds[0].program, apt::APT_GET);
        assert!(setup_cmds[0].args.contains(&"cups".to_owned()));
        assert!(setup_cmds[0].args.contains(&"cups-browsed".to_owned()));
        assert!(!setup_cmds[0].args.contains(&"avahi-daemon".to_owned()));
        assert_eq!(setup_cmds[1].program, SYSTEMCTL_BIN);
        assert_eq!(
            setup_cmds[1].args,
            vec![
                "enable",
                "--now",
                "cups.service",
                "avahi-daemon.service",
                "cups-browsed.service"
            ]
        );

        let add_cmds = plan_add_printer(
            "Office_Laser",
            "ipps://192.168.1.50:443/ipp/print",
            Some("Brother Laser"),
            Some("Studio"),
        )
        .expect("plan add");
        assert_eq!(add_cmds.len(), 1);
        assert_eq!(add_cmds[0].program, LPADMIN_BIN);
        assert_eq!(
            add_cmds[0].args,
            vec![
                "-p",
                "Office_Laser",
                "-E",
                "-v",
                "ipps://192.168.1.50:443/ipp/print",
                "-m",
                "everywhere",
                "-D",
                "Brother Laser",
                "-L",
                "Studio",
            ]
        );

        for (action, expected_prog, expected_args) in [
            (
                PrinterManageAction::SetDefault,
                LPADMIN_BIN,
                vec!["-d", "Office_Laser"],
            ),
            (
                PrinterManageAction::Enable,
                CUPSENABLE_BIN,
                vec!["Office_Laser"],
            ),
            (
                PrinterManageAction::Disable,
                CUPSDISABLE_BIN,
                vec!["Office_Laser"],
            ),
            (
                PrinterManageAction::Remove,
                LPADMIN_BIN,
                vec!["-x", "Office_Laser"],
            ),
            (
                PrinterManageAction::CancelJobs,
                CANCEL_BIN,
                vec!["-a", "Office_Laser"],
            ),
            (
                PrinterManageAction::TestPage,
                LP_BIN,
                vec!["-d", "Office_Laser", TEST_PAGE_PATH],
            ),
        ] {
            let cmds = plan_manage_printer(action, "Office_Laser").expect("plan manage");
            assert_eq!(cmds.len(), 1);
            assert_eq!(cmds[0].program, expected_prog);
            assert_eq!(cmds[0].args, expected_args);
        }
    }

    #[test]
    fn full_inspect_combines_stack_printers_jobs_and_discovery() {
        let tmp = TempDir::new("printers-full").expect("tmp");
        let dpkg_dir = tmp.path().join("var/lib/dpkg");
        fs::create_dir_all(&dpkg_dir).expect("mkdir");
        fs::write(
            dpkg_dir.join("status"),
            "Package: cups\nStatus: install ok installed\n\n\
             Package: avahi-daemon\nStatus: install ok installed\n\n\
             Package: cups-browsed\nStatus: install ok installed\n\n\
             Package: ipp-usb\nStatus: install ok installed\n",
        )
        .expect("write");

        let root = SysRoot::at(tmp.path());
        let fake = FakeRunner::new()
            .on(
                &[
                    SYSTEMCTL_BIN,
                    "is-active",
                    "cups.service",
                    "avahi-daemon.service",
                    "cups-browsed.service",
                ],
                fixture_ok("active\nactive\nactive\n"),
            )
            .on(
                &[LPSTAT_BIN, "-p", "-d", "-v", "-a"],
                fixture_ok(
                    "printer Home_Laser is idle.  enabled since Fri 04 Dec 2026\n\
                     system default destination: Home_Laser\n\
                     device for Home_Laser: ipp://192.168.1.40:631/ipp/print\n\
                     Home_Laser accepting requests since Fri 04 Dec 2026\n",
                ),
            )
            .on(
                &[LPSTAT_BIN, "-o"],
                fixture_ok("Home_Laser-7 alice 4096 Fri 04 Dec 2026\n"),
            )
            .on(
                &[LPINFO_BIN, "-v"],
                fixture_ok("network ipp://192.168.1.40:631/ipp/print\n"),
            )
            .on(
                &[AVAHI_BROWSE_BIN, "-r", "-t", "-p", "_ipps._tcp"],
                fixture_ok(""),
            )
            .on(
                &[AVAHI_BROWSE_BIN, "-r", "-t", "-p", "_ipp._tcp"],
                fixture_ok(
                    "=;eth0;IPv4;Home\\032Laser;_ipp._tcp;local;hl.local;192.168.1.40;631;\"rp=ipp/print\"\n",
                ),
            );

        let report = inspect(&root, &fake);
        assert!(report.stack.is_ready());
        assert_eq!(report.configured.len(), 1);
        assert_eq!(report.configured[0].active_jobs, 1);
        assert_eq!(report.discovered.len(), 1);
        assert!(report.discovered[0].already_configured);
    }
}
