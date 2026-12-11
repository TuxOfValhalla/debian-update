//! Printer telemetry (IPP, SNMP RFC 3805, Epson `@BDC ST2`, completed jobs), local maintenance
//! history ledger, and multi-vendor printer maintenance engine.
//!
//! Safety & architecture invariants:
//! - Zero `unsafe` code (`unsafe_code = "forbid"`).
//! - Direct network probes (SNMP UDP:161, ESC/P2 TCP:9100, Epson scan TCP:1865) are strictly
//!   restricted to RFC 1918 private LAN, link-local, or loopback IPv4 addresses (SSRF guard).
//! - Never writes to printer EEPROM or sends unverified factory-reset / waste-ink reset commands.
//! - Epson ESC/P2 Remote Mode nozzle check includes the verified trailing `0x0C` (Form Feed) so
//!   modern EcoTank printers cleanly eject the test sheet.
//! - Per-channel `DeviceCMYK` A4 ink-purge PDF generation is 100% pure Rust with zero external
//!   dependencies and works generically on every CUPS color/monochrome inkjet printer.

use crate::printers::{self, ConfiguredPrinter, LP_BIN, LPSTAT_BIN};
use crate::runner::{Cmd, CommandRunner};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Absolute path to CUPS `ipptool` on Debian 13/Sid.
pub const IPPTOOL_BIN: &str = "/usr/bin/ipptool";
/// Standard CUPS `ipptool` attribute query template shipped by `cups-client`.
pub const IPPTOOL_ATTRS_TEST: &str = "/usr/share/cups/ipptool/get-printer-attributes.test";
/// Optional HP Linux Imaging and Printing (`hplip`) maintenance CLI binaries.
pub const HP_CLEAN_BIN: &str = "/usr/bin/hp-clean";
pub const HP_ALIGN_BIN: &str = "/usr/bin/hp-align";
pub const HP_TESTPAGE_BIN: &str = "/usr/bin/hp-testpage";
/// Optional `xdg-open` for opening a printer's embedded web server (EWS).
pub const XDG_OPEN_BIN: &str = "/usr/bin/xdg-open";

const IPP_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const SNMP_TIMEOUT: Duration = Duration::from_millis(900);
const TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(350);
const RAW_SEND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HISTORY_ENTRIES: usize = 64;

// ------------------------------------------------------------------ telemetry & history types

/// Classification of a reported printer supply (ink bottle/cartridge, toner, drum, waste box).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SupplyKind {
    #[default]
    Ink,
    Toner,
    WasteInk,
    Drum,
    Other,
}

impl SupplyKind {
    #[must_use]
    pub fn classify(name: &str, ipp_type: Option<&str>) -> Self {
        let low = name.to_ascii_lowercase();
        let t = ipp_type.unwrap_or("").to_ascii_lowercase();
        if t.contains("waste") || low.contains("waste") || low.contains("maintenance") {
            Self::WasteInk
        } else if t.contains("opc") || low.contains("drum") {
            Self::Drum
        } else if t.contains("toner") || low.contains("toner") {
            Self::Toner
        } else if t.contains("ink")
            || low.contains("ink")
            || low.contains("cyan")
            || low.contains("magenta")
            || low.contains("yellow")
            || low.contains("black")
        {
            Self::Ink
        } else {
            Self::Other
        }
    }
}

/// One ink/toner/maintenance supply reported by IPP or SNMP Printer MIB (RFC 3805).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrinterSupply {
    pub name: String,
    /// Percentage `0..=100` when reported by a hardware/firmware level sensor.
    pub level_pct: Option<u8>,
    /// True when the printer explicitly reported `-2` (unknown/physical tank without level sensor,
    /// such as Epson EcoTank visual ink bottles).
    pub sensorless: bool,
    pub kind: SupplyKind,
    /// Optional color key (`"cyan"`, `"magenta"`, `"yellow"`, `"black"`, or hex hint).
    pub color_hint: Option<String>,
}

/// Live Epson status decoded from SNMP `@BDC ST2` (`tag 0x01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpsonLiveStatus {
    Idle,
    Cleaning,
    Busy,
    SelfTest,
    Waiting,
    Error,
    Unknown(u8),
}

impl EpsonLiveStatus {
    #[must_use]
    pub const fn from_code(code: u8) -> Self {
        match code {
            0x00 => Self::Error,
            0x01 => Self::SelfTest,
            0x02 => Self::Busy,
            0x03 => Self::Waiting,
            0x04 => Self::Idle,
            0x07 => Self::Cleaning,
            other => Self::Unknown(other),
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Cleaning => "Cleaning printhead...",
            Self::Busy => "Busy",
            Self::SelfTest => "Self-test",
            Self::Waiting => "Waiting",
            Self::Error => "Printer error",
            Self::Unknown(_) => "Unknown",
        }
    }

    #[must_use]
    pub const fn is_cleaning(self) -> bool {
        matches!(self, Self::Cleaning)
    }
}

/// Enriched read-only telemetry for one configured CUPS printer queue.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrinterTelemetry {
    pub make_and_model: Option<String>,
    pub serial_number: Option<String>,
    /// Embedded Web Server URL (from IPP `printer-more-info` or validated LAN IP).
    pub ews_url: Option<String>,
    /// Total lifetime pages printed (`prtMarkerLifeCount` via SNMP RFC 3805).
    pub total_pages: Option<u64>,
    pub supplies: Vec<PrinterSupply>,
    pub live_status: Option<EpsonLiveStatus>,
    pub last_printed: Option<String>,
    pub last_printed_epoch: Option<u64>,
    pub last_maintained: Option<String>,
    pub last_maintained_epoch: Option<u64>,
    pub last_maintenance_action: Option<String>,
    pub cups_commands: Vec<String>,
    pub lan_ipv4: Option<String>,
    pub port_9100_open: bool,
    pub port_1865_open: bool,
}

impl PrinterTelemetry {
    /// Returns the number of whole days since the most recent print or maintenance activity.
    #[must_use]
    pub fn days_since_activity(&self, now_epoch: u64) -> Option<u64> {
        let latest = match (self.last_printed_epoch, self.last_maintained_epoch) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }?;
        now_epoch.checked_sub(latest).map(|secs| secs / 86_400)
    }

    /// True if all reported ink supplies are sensorless visual tanks (e.g. Epson EcoTank bottles).
    #[must_use]
    pub fn has_sensorless_tanks(&self) -> bool {
        !self.supplies.is_empty() && self.supplies.iter().all(|s| s.sensorless)
    }
}

/// One recorded printer maintenance event in the local user state ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaintenanceLogEntry {
    pub timestamp_epoch: u64,
    pub timestamp_label: String,
    pub printer_key: String,
    pub printer_name: String,
    pub action: String,
    pub detail: String,
    pub ok: bool,
}

/// Persistent per-user printer print/maintenance ledger stored under
/// `$HOME/.local/state/debian-update/printer_history.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrinterHistory {
    pub last_printed: BTreeMap<String, (u64, String)>,
    pub log: Vec<MaintenanceLogEntry>,
}

// ------------------------------------------------------------------ maintenance capabilities

/// Primary maintenance execution backend detected for a configured printer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaintenanceBackendKind {
    /// Direct Epson ESC/P2 Remote Mode over LAN TCP port 9100 (`NC + 0x0C`, `CH`).
    EpsonEscpRemote,
    /// CUPS `#CUPS-COMMAND` queue filter (`Clean`, `PrintSelfTestPage`).
    CupsCommand,
    /// Official Debian `hplip` tools (`hp-clean`, `hp-align`, `hp-testpage`).
    Hplip,
    /// No direct hardware cleaning backend detected; CMYK purge page and/or EWS remain available.
    GenericOnly,
}

impl MaintenanceBackendKind {
    #[must_use]
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::EpsonEscpRemote => "Epson ESC/P2",
            Self::CupsCommand => "CUPS Command",
            Self::Hplip => "HPLIP",
            Self::GenericOnly => "CUPS / Generic",
        }
    }
}

/// Head cleaning channel selector for Epson ESC/P2 `CH`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HeadCleanChannel {
    #[default]
    All,
    BlackOnly,
    ColorOnly,
}

impl HeadCleanChannel {
    #[must_use]
    pub const fn escp_byte(self) -> u8 {
        match self {
            Self::All => 0x00,
            Self::BlackOnly => 0x01,
            Self::ColorOnly => 0x02,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All nozzles",
            Self::BlackOnly => "Black only",
            Self::ColorOnly => "Color only",
        }
    }
}

/// Per-channel selector for pure `DeviceCMYK` A4 ink purge pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PurgeChannels {
    pub cyan: bool,
    pub magenta: bool,
    pub yellow: bool,
    pub black: bool,
}

impl Default for PurgeChannels {
    fn default() -> Self {
        Self {
            cyan: true,
            magenta: true,
            yellow: true,
            black: true,
        }
    }
}

impl PurgeChannels {
    #[must_use]
    pub const fn any_selected(self) -> bool {
        self.cyan || self.magenta || self.yellow || self.black
    }

    #[must_use]
    pub fn short_label(self) -> String {
        let mut parts = Vec::new();
        if self.cyan {
            parts.push("C");
        }
        if self.magenta {
            parts.push("M");
        }
        if self.yellow {
            parts.push("Y");
        }
        if self.black {
            parts.push("K");
        }
        if parts.is_empty() {
            "None".to_owned()
        } else {
            parts.join("+")
        }
    }
}

/// Capability summary for one configured printer in the Maintenance tab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaintenanceCapabilities {
    pub backend: MaintenanceBackendKind,
    pub can_nozzle_check: bool,
    pub can_head_clean: bool,
    pub can_cmyk_purge: bool,
    pub can_align: bool,
    pub supports_live_cleaning_status: bool,
    pub ews_url: Option<String>,
    pub notes: Vec<String>,
}

/// Detects maintenance capabilities cleanly from queue metadata and live telemetry.
#[must_use]
pub fn detect_capabilities(
    printer: &ConfiguredPrinter,
    telemetry: Option<&PrinterTelemetry>,
    hplip_available: bool,
) -> MaintenanceCapabilities {
    let model_haystack = format!(
        "{} {} {}",
        printer.name,
        printer.device_uri,
        telemetry
            .and_then(|t| t.make_and_model.as_deref())
            .unwrap_or("")
    )
    .to_ascii_lowercase();

    let is_epson = model_haystack.contains("epson")
        || model_haystack.contains("ecotank")
        || model_haystack.contains("et-");
    let is_hp = model_haystack.contains("hp ")
        || model_haystack.contains("hp_")
        || model_haystack.contains("hp-")
        || model_haystack.contains("hewlett")
        || model_haystack.contains("deskjet")
        || model_haystack.contains("officejet")
        || model_haystack.contains("envy")
        || model_haystack.contains("laserjet");

    let ews_url = telemetry.and_then(|t| t.ews_url.clone());
    let has_9100 = telemetry.is_some_and(|t| t.port_9100_open && t.lan_ipv4.is_some());
    let has_cups_clean = telemetry.is_some_and(|t| {
        t.cups_commands
            .iter()
            .any(|c| c.eq_ignore_ascii_case("clean") || c.eq_ignore_ascii_case("clean-print-head"))
    });
    let has_cups_selftest = telemetry.is_some_and(|t| {
        t.cups_commands.iter().any(|c| {
            c.eq_ignore_ascii_case("printselftestpage")
                || c.eq_ignore_ascii_case("print-self-test-page")
        })
    });

    let mut notes = Vec::new();
    if is_epson && has_9100 {
        notes.push(
            "Direct Epson ESC/P2 maintenance over Wi-Fi/LAN (port 9100) is available without root."
                .to_owned(),
        );
        return MaintenanceCapabilities {
            backend: MaintenanceBackendKind::EpsonEscpRemote,
            can_nozzle_check: true,
            can_head_clean: true,
            can_cmyk_purge: true,
            can_align: false,
            supports_live_cleaning_status: true,
            ews_url,
            notes,
        };
    }

    if is_hp && hplip_available {
        notes.push("HP Linux Imaging and Printing (HPLIP) maintenance tools detected.".to_owned());
        return MaintenanceCapabilities {
            backend: MaintenanceBackendKind::Hplip,
            can_nozzle_check: true,
            can_head_clean: true,
            can_cmyk_purge: true,
            can_align: true,
            supports_live_cleaning_status: false,
            ews_url,
            notes,
        };
    }

    if has_cups_clean || has_cups_selftest {
        notes.push("CUPS command filter maintenance supported by this queue.".to_owned());
        return MaintenanceCapabilities {
            backend: MaintenanceBackendKind::CupsCommand,
            can_nozzle_check: has_cups_selftest,
            can_head_clean: has_cups_clean,
            can_cmyk_purge: true,
            can_align: false,
            supports_live_cleaning_status: false,
            ews_url,
            notes,
        };
    }

    if is_epson && printer.device_uri.starts_with("usb://") {
        notes.push(
            "USB Epson printers managed by ipp-usb do not expose raw port 9100. Connect over Wi-Fi/LAN for direct head cleaning, or use the CMYK Ink Purge page below."
                .to_owned(),
        );
    } else if is_hp && !hplip_available {
        notes.push(
            "Install Debian's 'hplip' package for native HP head cleaning and alignment, or use the CMYK Ink Purge page below."
                .to_owned(),
        );
    } else {
        notes.push(
            "Generic CMYK Ink Purge works on every CUPS inkjet printer without touching the waste ink pad."
                .to_owned(),
        );
    }

    MaintenanceCapabilities {
        backend: MaintenanceBackendKind::GenericOnly,
        can_nozzle_check: false,
        can_head_clean: false,
        can_cmyk_purge: true,
        can_align: false,
        supports_live_cleaning_status: false,
        ews_url,
        notes,
    }
}

// ------------------------------------------------------------------ private LAN IPv4 SSRF guard

/// Extracts a validated private/link-local/loopback IPv4 address from a CUPS device URI.
/// Returns `None` for public internet IPs, non-IPv4 hosts, or malformed URIs (SSRF protection).
#[must_use]
pub fn extract_private_ipv4(uri: &str) -> Option<Ipv4Addr> {
    let rest = uri.split_once("://")?.1;
    let authority = rest.split('/').next()?;
    let host = authority.split(':').next()?;
    let ip: Ipv4Addr = host.parse().ok()?;
    if is_private_or_loopback_ipv4(ip) {
        Some(ip)
    } else {
        None
    }
}

/// Strictly allows RFC 1918 private LAN (`10/8`, `172.16/12`, `192.168/16`), link-local
/// (`169.254/16`), and loopback (`127/8`) IPv4 addresses only.
#[must_use]
pub const fn is_private_or_loopback_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local()
}

/// Validates an Embedded Web Server URL so `xdg-open` can never launch non-HTTP(S) schemes or
/// public hosts via a crafted IPP attribute.
#[must_use]
pub fn validate_local_ews_url(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return None;
    }
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return None;
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return None;
    }
    let rest = trimmed.split_once("://")?.1;
    let authority = rest.split('/').next()?;
    let host = authority.split(':').next()?;
    if host.eq_ignore_ascii_case("localhost")
        || host.ends_with(".local")
        || host.ends_with(".local.")
    {
        return Some(trimmed.to_owned());
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>()
        && is_private_or_loopback_ipv4(ip)
    {
        return Some(trimmed.to_owned());
    }
    None
}

// ------------------------------------------------------------------ IPP & completed-job parsers

/// Parsed subset of `ipptool -t -v <uri> get-printer-attributes.test` output.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IppAttributes {
    pub make_and_model: Option<String>,
    pub more_info: Option<String>,
    pub supply_info_uri: Option<String>,
    pub marker_names: Vec<String>,
    pub marker_levels: Vec<i32>,
    pub marker_colors: Vec<String>,
    pub marker_types: Vec<String>,
    pub cups_commands: Vec<String>,
}

/// Parses `ipptool -t -v` output lines into structured [`IppAttributes`].
#[must_use]
pub fn parse_ipptool_attributes(text: &str) -> IppAttributes {
    let mut attrs = IppAttributes::default();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        let Some((lhs, rhs)) = line.split_once(" = ") else {
            continue;
        };
        let key = lhs.split_whitespace().next().unwrap_or("");
        let val = rhs.trim();
        if val.is_empty() || val == "no-value" || val == "none" {
            continue;
        }
        match key {
            "printer-make-and-model" => attrs.make_and_model = Some(val.to_owned()),
            "printer-more-info" => attrs.more_info = validate_local_ews_url(val),
            "printer-supply-info-uri" => attrs.supply_info_uri = validate_local_ews_url(val),
            "marker-names" => {
                attrs.marker_names = val.split(',').map(|s| s.trim().to_owned()).collect();
            }
            "marker-levels" => {
                attrs.marker_levels = val
                    .split(',')
                    .filter_map(|s| s.trim().parse::<i32>().ok())
                    .collect();
            }
            "marker-colors" => {
                attrs.marker_colors = val.split(',').map(|s| s.trim().to_owned()).collect();
            }
            "marker-types" => {
                attrs.marker_types = val.split(',').map(|s| s.trim().to_owned()).collect();
            }
            "cups-commands-supported" => {
                attrs.cups_commands = val
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            _ => {}
        }
    }
    attrs
}

/// Converts parsed [`IppAttributes`] marker arrays into [`PrinterSupply`] entries.
#[must_use]
pub fn supplies_from_ipp(attrs: &IppAttributes) -> Vec<PrinterSupply> {
    let count = attrs.marker_names.len().max(attrs.marker_levels.len());
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let name = attrs
            .marker_names
            .get(i)
            .cloned()
            .unwrap_or_else(|| format!("Supply {}", i + 1));
        let raw_level = attrs.marker_levels.get(i).copied().unwrap_or(-2);
        let (level_pct, sensorless) = match raw_level {
            0..=100 => (Some(raw_level as u8), false),
            -2 => (None, true),
            _ => (None, false),
        };
        let ipp_type = attrs.marker_types.get(i).map(String::as_str);
        let color_hint = attrs
            .marker_colors
            .get(i)
            .cloned()
            .filter(|c| !c.is_empty() && c != "none")
            .or_else(|| infer_color_hint(&name));
        out.push(PrinterSupply {
            kind: SupplyKind::classify(&name, ipp_type),
            name,
            level_pct,
            sensorless,
            color_hint,
        });
    }
    out
}

/// Infers a canonical color hint (`"cyan"`, `"magenta"`, `"yellow"`, `"black"`) from a supply name.
#[must_use]
pub fn infer_color_hint(name: &str) -> Option<String> {
    let low = name.to_ascii_lowercase();
    if low.contains("cyan") {
        Some("cyan".to_owned())
    } else if low.contains("magenta") {
        Some("magenta".to_owned())
    } else if low.contains("yellow") {
        Some("yellow".to_owned())
    } else if low.contains("black") || low.contains("bk") {
        Some("black".to_owned())
    } else {
        None
    }
}

/// Parses `LC_ALL=C lpstat -W completed -o` output and returns the newest completed job timestamp
/// `(display_label, optional_unix_epoch)` for each printer queue.
#[must_use]
pub fn parse_lpstat_completed(text: &str) -> BTreeMap<String, (String, Option<u64>)> {
    let mut latest: BTreeMap<String, (String, Option<u64>)> = BTreeMap::new();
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
            || printers::validate_printer_name(printer_name).is_err()
        {
            continue;
        }
        let _user = tokens.next();
        let _size = tokens.next();
        let ts_str = tokens.collect::<Vec<_>>().join(" ");
        if ts_str.is_empty() {
            continue;
        }
        let parsed_epoch = parse_ctime_to_epoch(&ts_str);
        match latest.get(printer_name) {
            Some((_, Some(prev_ep))) => {
                if let Some(ep) = parsed_epoch
                    && ep >= *prev_ep
                {
                    latest.insert(printer_name.to_owned(), (ts_str, Some(ep)));
                }
            }
            Some((_, None)) => {
                if parsed_epoch.is_some() {
                    latest.insert(printer_name.to_owned(), (ts_str, parsed_epoch));
                }
            }
            None => {
                latest.insert(printer_name.to_owned(), (ts_str, parsed_epoch));
            }
        }
    }
    latest
}

/// Parses standard C `LC_ALL=C` `lpstat` timestamps (such as `Mon Feb 16 12:03:40 2026`,
/// `Tue 28 Jan 2014 01:19:34 AM EST`, or `Fri 04 Dec 2026 14:22:10 UTC`) into an approximate
/// UTC Unix epoch (used for ordering and whole-day age display).
#[must_use]
pub fn parse_ctime_to_epoch(raw: &str) -> Option<u64> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() < 5 {
        return None;
    }

    let parse_month = |s: &str| -> Option<u32> {
        match s {
            "Jan" => Some(1),
            "Feb" => Some(2),
            "Mar" => Some(3),
            "Apr" => Some(4),
            "May" => Some(5),
            "Jun" => Some(6),
            "Jul" => Some(7),
            "Aug" => Some(8),
            "Sep" => Some(9),
            "Oct" => Some(10),
            "Nov" => Some(11),
            "Dec" => Some(12),
            _ => None,
        }
    };

    let (year, month, day, time_str, ampm) = if let Some(m) = parse_month(parts[1]) {
        // Format: "Mon Feb 16 12:03:40 2026"
        let d: u32 = parts[2].parse().ok()?;
        let t = parts[3];
        let y: i64 = parts[4].parse().ok()?;
        (y, m, d, t, None)
    } else {
        // Format: "Tue 28 Jan 2014 01:19:34 [AM|PM] [TZ]"
        let m = parse_month(parts[2])?;
        let d: u32 = parts[1].parse().ok()?;
        let y: i64 = parts[3].parse().ok()?;
        let t = parts[4];
        let ap = parts.get(5).copied().filter(|&s| s == "AM" || s == "PM");
        (y, m, d, t, ap)
    };

    if !(1970..=2100).contains(&year) || !(1..=31).contains(&day) {
        return None;
    }

    let mut hms = time_str.split(':');
    let mut hour: u32 = hms.next()?.parse().ok()?;
    let min: u32 = hms.next()?.parse().ok()?;
    let sec: u32 = hms.next()?.parse().ok()?;
    if let Some(ap) = ampm {
        if ap == "PM" && hour < 12 {
            hour += 12;
        } else if ap == "AM" && hour == 12 {
            hour = 0;
        }
    }
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return None;
    }
    Some(
        (days as u64)
            .saturating_mul(86_400)
            .saturating_add(u64::from(hour) * 3600)
            .saturating_add(u64::from(min) * 60)
            .saturating_add(u64::from(sec)),
    )
}

/// Howard Hinnant's civil-date to days-since-1970-01-01 algorithm (pure integer math).
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

/// Formats a UTC Unix epoch into a compact ASCII `YYYY-MM-DD HH:MM UTC` string without external
/// datetime crates.
#[must_use]
pub fn format_epoch_utc(epoch: u64) -> String {
    let days = (epoch / 86_400) as i64;
    let rem = epoch % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02} UTC")
}

/// Current Unix epoch in seconds.
#[must_use]
pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ------------------------------------------------------------------ pure-Rust SNMP v1 client

/// Minimal ASN.1 BER value returned from an SNMP v1 read-only query.
#[derive(Clone, Debug, PartialEq, Eq)]
enum SnmpVal {
    Int(i64),
    Bytes(Vec<u8>),
    Other,
}

fn ber_encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
}

fn ber_wrap(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(tag);
    ber_encode_len(payload.len(), &mut out);
    out.extend_from_slice(payload);
    out
}

fn ber_encode_oid(oid: &[u32]) -> Option<Vec<u8>> {
    if oid.len() < 2 {
        return None;
    }
    let mut body = Vec::with_capacity(oid.len() * 2);
    body.push((oid[0].checked_mul(40)?.checked_add(oid[1])?) as u8);
    for &arc in &oid[2..] {
        if arc == 0 {
            body.push(0);
            continue;
        }
        let mut tmp = Vec::with_capacity(5);
        let mut v = arc;
        while v > 0 {
            tmp.push((v & 0x7f) as u8);
            v >>= 7;
        }
        tmp.reverse();
        let high_count = tmp.len().saturating_sub(1);
        for b in tmp.iter_mut().take(high_count) {
            *b |= 0x80;
        }
        body.extend_from_slice(&tmp);
    }
    Some(ber_wrap(0x06, &body))
}

fn ber_decode_tlv(buf: &[u8], pos: usize) -> Option<(u8, &[u8], usize)> {
    let &tag = buf.get(pos)?;
    let &first_len = buf.get(pos + 1)?;
    let (len, val_start) = if first_len & 0x80 == 0 {
        (usize::from(first_len), pos + 2)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let len_bytes = buf.get(pos + 2..pos + 2 + count)?;
        let mut l = 0usize;
        for &b in len_bytes {
            l = (l << 8) | usize::from(b);
        }
        (l, pos + 2 + count)
    };
    let val_end = val_start.checked_add(len)?;
    let val = buf.get(val_start..val_end)?;
    Some((tag, val, val_end))
}

fn ber_decode_oid(val: &[u8]) -> Option<Vec<u32>> {
    let &first = val.first()?;
    let mut out = vec![u32::from(first / 40), u32::from(first % 40)];
    let mut cur = 0u32;
    let mut in_arc = false;
    for &b in &val[1..] {
        cur = cur.checked_shl(7)?.checked_add(u32::from(b & 0x7f))?;
        in_arc = true;
        if b & 0x80 == 0 {
            out.push(cur);
            cur = 0;
            in_arc = false;
        }
    }
    if in_arc {
        return None;
    }
    Some(out)
}

fn ber_decode_int(val: &[u8], signed: bool) -> Option<i64> {
    if val.is_empty() || val.len() > 8 {
        return None;
    }
    let mut acc: i64 = if signed && (val[0] & 0x80 != 0) {
        -1
    } else {
        0
    };
    for &b in val {
        acc = (acc << 8) | i64::from(b);
    }
    Some(acc)
}

fn build_snmp_v1_request(oid: &[u32], req_id: u8, get_next: bool) -> Option<Vec<u8>> {
    let oid_tlv = ber_encode_oid(oid)?;
    let mut vb_body = oid_tlv;
    vb_body.extend_from_slice(&[0x05, 0x00]); // NULL
    let vb = ber_wrap(0x30, &vb_body);
    let vbl = ber_wrap(0x30, &vb);

    let mut pdu_body = vec![
        0x02,
        0x01,
        req_id & 0x7f,
        0x02,
        0x01,
        0x00,
        0x02,
        0x01,
        0x00,
    ];
    pdu_body.extend_from_slice(&vbl);
    let pdu = ber_wrap(if get_next { 0xa1 } else { 0xa0 }, &pdu_body);

    let mut msg_body = vec![0x02, 0x01, 0x00]; // version = SNMPv1 (0)
    msg_body.extend_from_slice(&ber_wrap(0x04, b"public"));
    msg_body.extend_from_slice(&pdu);
    Some(ber_wrap(0x30, &msg_body))
}

fn parse_snmp_v1_response(packet: &[u8]) -> Option<(Vec<u32>, SnmpVal)> {
    let (msg_tag, msg_val, _) = ber_decode_tlv(packet, 0)?;
    if msg_tag != 0x30 {
        return None;
    }
    let (_, _, p) = ber_decode_tlv(msg_val, 0)?; // version
    let (_, _, p) = ber_decode_tlv(msg_val, p)?; // community
    let (pdu_tag, pdu_val, _) = ber_decode_tlv(msg_val, p)?;
    if pdu_tag != 0xa2 {
        return None;
    }
    let (_, _, q) = ber_decode_tlv(pdu_val, 0)?; // req-id
    let (_, err_b, q) = ber_decode_tlv(pdu_val, q)?; // error-status
    if ber_decode_int(err_b, true).unwrap_or(1) != 0 {
        return None;
    }
    let (_, _, q) = ber_decode_tlv(pdu_val, q)?; // error-index
    let (_, vbl_val, _) = ber_decode_tlv(pdu_val, q)?;
    let (_, vb_val, _) = ber_decode_tlv(vbl_val, 0)?;
    let (oid_tag, oid_b, r) = ber_decode_tlv(vb_val, 0)?;
    if oid_tag != 0x06 {
        return None;
    }
    let oid = ber_decode_oid(oid_b)?;
    let (vtag, val_b, _) = ber_decode_tlv(vb_val, r)?;
    let val = match vtag {
        0x02 => SnmpVal::Int(ber_decode_int(val_b, true)?),
        0x41 | 0x42 => SnmpVal::Int(ber_decode_int(val_b, false)?),
        0x04 => SnmpVal::Bytes(val_b.to_vec()),
        _ => SnmpVal::Other,
    };
    Some((oid, val))
}

fn snmp_query_once(
    ip: Ipv4Addr,
    oid: &[u32],
    req_id: u8,
    get_next: bool,
) -> Option<(Vec<u32>, SnmpVal)> {
    if !is_private_or_loopback_ipv4(ip) {
        return None;
    }
    let req = build_snmp_v1_request(oid, req_id, get_next)?;
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.set_read_timeout(Some(SNMP_TIMEOUT)).ok()?;
    sock.set_write_timeout(Some(SNMP_TIMEOUT)).ok()?;
    sock.send_to(&req, SocketAddrV4::new(ip, 161)).ok()?;
    let mut buf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    parse_snmp_v1_response(&buf[..n])
}

/// Decoded Epson `@BDC ST2` real-time status packet (returned over SNMP `1.3.6.1.4.1.1248.1.2.2.1.1.1.4.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EpsonBdcSt2 {
    pub status: Option<EpsonLiveStatus>,
    pub serial_number: Option<String>,
}

/// Pure parser for Epson `@BDC ST2\r\n` binary TLV payload.
#[must_use]
pub fn parse_epson_bdc_st2(raw: &[u8]) -> Option<EpsonBdcSt2> {
    let marker = b"@BDC ST2\r\n";
    let start = raw.windows(marker.len()).position(|w| w == marker)?;
    let payload = raw.get(start + marker.len()..)?;
    if payload.len() < 2 {
        return None;
    }
    let declared_len = usize::from(u16::from_le_bytes([payload[0], payload[1]]));
    let body = payload.get(2..2 + declared_len.min(payload.len() - 2))?;

    let mut out = EpsonBdcSt2::default();
    let mut pos = 0usize;
    while pos + 2 <= body.len() {
        let tag = body[pos];
        let len = usize::from(body[pos + 1]);
        let Some(data) = body.get(pos + 2..pos + 2 + len) else {
            break;
        };
        pos += 2 + len;
        match tag {
            0x01 if !data.is_empty() => {
                out.status = Some(EpsonLiveStatus::from_code(data[0]));
            }
            0x40 if !data.is_empty() => {
                let s: String = data
                    .iter()
                    .copied()
                    .filter(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
                    .map(char::from)
                    .collect();
                if !s.is_empty() {
                    out.serial_number = Some(s);
                }
            }
            _ => {}
        }
    }
    Some(out)
}

/// Polls only Epson's live `@BDC ST2` status byte over SNMP (used to display live `Cleaning` ->
/// `Idle` transitions in the Maintenance tab).
#[must_use]
pub fn poll_epson_live_status(ip: Ipv4Addr) -> Option<EpsonLiveStatus> {
    const EPSON_ST2_OID: &[u32] = &[1, 3, 6, 1, 4, 1, 1248, 1, 2, 2, 1, 1, 1, 4, 1];
    let (_, val) = snmp_query_once(ip, EPSON_ST2_OID, 77, false)?;
    let SnmpVal::Bytes(raw) = val else {
        return None;
    };
    parse_epson_bdc_st2(&raw).and_then(|s| s.status)
}

fn snmp_walk_column(ip: Ipv4Addr, base: &[u32]) -> Vec<(u32, SnmpVal)> {
    let mut cur = base.to_vec();
    let mut rows = Vec::new();
    for step in 0u8..12 {
        let Some((nxt, val)) = snmp_query_once(ip, &cur, step.wrapping_add(10), true) else {
            break;
        };
        if nxt.len() <= base.len() || &nxt[..base.len()] != base {
            break;
        }
        if let Some(&idx) = nxt.last() {
            rows.push((idx, val));
        }
        cur = nxt;
    }
    rows
}

/// Queries standard SNMP RFC 3805 Printer MIB supplies, lifetime page count, and Epson `@BDC ST2`
/// status for a private-LAN printer IP.
fn probe_snmp_for_ip(ip: Ipv4Addr, is_epson: bool, out: &mut PrinterTelemetry) {
    const LIFE_COUNT_OID: &[u32] = &[1, 3, 6, 1, 2, 1, 43, 10, 2, 1, 4, 1, 1];
    const SUPPLY_DESC_BASE: &[u32] = &[1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 6];
    const SUPPLY_MAX_BASE: &[u32] = &[1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 8];
    const SUPPLY_LVL_BASE: &[u32] = &[1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 9];
    const EPSON_ST2_OID: &[u32] = &[1, 3, 6, 1, 4, 1, 1248, 1, 2, 2, 1, 1, 1, 4, 1];

    if let Some((_, SnmpVal::Int(pages))) = snmp_query_once(ip, LIFE_COUNT_OID, 1, false)
        && pages >= 0
    {
        out.total_pages = Some(pages as u64);
    }

    if out.supplies.is_empty() {
        let descs = snmp_walk_column(ip, SUPPLY_DESC_BASE);
        if !descs.is_empty() {
            let max_map: BTreeMap<u32, i64> = snmp_walk_column(ip, SUPPLY_MAX_BASE)
                .into_iter()
                .filter_map(|(k, v)| match v {
                    SnmpVal::Int(n) => Some((k, n)),
                    _ => None,
                })
                .collect();
            let lvl_map: BTreeMap<u32, i64> = snmp_walk_column(ip, SUPPLY_LVL_BASE)
                .into_iter()
                .filter_map(|(k, v)| match v {
                    SnmpVal::Int(n) => Some((k, n)),
                    _ => None,
                })
                .collect();

            for (idx, desc_val) in descs {
                let name = match desc_val {
                    SnmpVal::Bytes(b) => String::from_utf8_lossy(&b)
                        .trim_matches('\0')
                        .trim()
                        .to_owned(),
                    _ => format!("Supply {idx}"),
                };
                if name.is_empty() {
                    continue;
                }
                let max_cap = max_map.get(&idx).copied().unwrap_or(-2);
                let lvl = lvl_map.get(&idx).copied().unwrap_or(-2);
                let (level_pct, sensorless) = if lvl == -2 {
                    (None, true)
                } else if lvl >= 0 && max_cap > 0 {
                    let pct = ((lvl.saturating_mul(100)) / max_cap).clamp(0, 100) as u8;
                    (Some(pct), false)
                } else if (0..=100).contains(&lvl) {
                    (Some(lvl as u8), false)
                } else {
                    (None, false)
                };
                out.supplies.push(PrinterSupply {
                    kind: SupplyKind::classify(&name, None),
                    color_hint: infer_color_hint(&name),
                    name,
                    level_pct,
                    sensorless,
                });
            }
        }
    }

    if is_epson
        && let Some((_, SnmpVal::Bytes(raw))) = snmp_query_once(ip, EPSON_ST2_OID, 2, false)
        && let Some(st2) = parse_epson_bdc_st2(&raw)
    {
        out.live_status = st2.status;
        if st2.serial_number.is_some() {
            out.serial_number = st2.serial_number;
        }
    }
}

/// Fast, non-blocking private-LAN TCP reachability check (used for port 9100 and port 1865).
#[must_use]
pub fn probe_lan_tcp_port(ip: Ipv4Addr, port: u16) -> bool {
    if !is_private_or_loopback_ipv4(ip) {
        return false;
    }
    let addr = SocketAddrV4::new(ip, port);
    TcpStream::connect_timeout(&addr.into(), TCP_PROBE_TIMEOUT).is_ok()
}

// ------------------------------------------------------------------ full live telemetry probe

/// Probes IPP attributes, completed CUPS jobs, SNMP RFC 3805 telemetry, LAN ports `9100`/`1865`,
/// and merges the local user history ledger for all configured printers.
#[must_use]
pub fn probe_all_telemetry(
    configured: &[ConfiguredPrinter],
    runner: &dyn CommandRunner,
    history_path: Option<&Path>,
) -> (BTreeMap<String, PrinterTelemetry>, Vec<MaintenanceLogEntry>) {
    let mut history = history_path.map(load_history).unwrap_or_default();

    let completed_cmd = Cmd::new(LPSTAT_BIN)
        .args(["-W", "completed", "-o"])
        .env("LC_ALL", "C")
        .timeout(IPP_PROBE_TIMEOUT);
    let completed_map = runner
        .run(&completed_cmd)
        .ok()
        .filter(|o| !o.timed_out)
        .map(|o| parse_lpstat_completed(&o.stdout_text()))
        .unwrap_or_default();

    let mut telemetry_map = BTreeMap::new();
    let mut history_dirty = false;

    for printer in configured {
        let mut tel = PrinterTelemetry::default();

        // 1. Query IPP attributes via `ipptool` if available.
        let ipp_target = if printer.device_uri.starts_with("ipp://")
            || printer.device_uri.starts_with("ipps://")
        {
            printer.device_uri.clone()
        } else {
            format!("ipp://localhost:631/printers/{}", printer.name)
        };
        if Path::new(IPPTOOL_BIN).exists() && Path::new(IPPTOOL_ATTRS_TEST).exists() {
            let ipp_cmd = Cmd::new(IPPTOOL_BIN)
                .args(["-t", "-v", &ipp_target, IPPTOOL_ATTRS_TEST])
                .env("LC_ALL", "C")
                .timeout(IPP_PROBE_TIMEOUT);
            if let Ok(out) = runner.run(&ipp_cmd)
                && !out.timed_out
            {
                let attrs = parse_ipptool_attributes(&out.stdout_text());
                tel.make_and_model = attrs.make_and_model.clone();
                tel.ews_url = attrs
                    .more_info
                    .clone()
                    .or_else(|| attrs.supply_info_uri.clone());
                tel.supplies = supplies_from_ipp(&attrs);
                tel.cups_commands = attrs.cups_commands;
            }
        }

        // 2. Private-LAN IPv4 SNMP + port 9100/1865 probe.
        if let Some(ip) = extract_private_ipv4(&printer.device_uri) {
            tel.lan_ipv4 = Some(ip.to_string());
            if tel.ews_url.is_none() {
                tel.ews_url = Some(format!("http://{ip}/"));
            }
            let hay = format!(
                "{} {} {}",
                printer.name,
                printer.device_uri,
                tel.make_and_model.as_deref().unwrap_or("")
            )
            .to_ascii_lowercase();
            let is_epson = hay.contains("epson") || hay.contains("ecotank") || hay.contains("et-");
            probe_snmp_for_ip(ip, is_epson, &mut tel);
            tel.port_9100_open = probe_lan_tcp_port(ip, 9100);
            tel.port_1865_open = probe_lan_tcp_port(ip, 1865);
        }

        let stable_key = stable_printer_key(printer, &tel);

        // 3. Merge "last printed" from live `lpstat -W completed` and local cache.
        if let Some((label, ep)) = completed_map.get(&printer.name) {
            tel.last_printed = Some(label.clone());
            tel.last_printed_epoch = *ep;
            if let Some(new_ep) = ep {
                let prev = history
                    .last_printed
                    .get(&stable_key)
                    .map(|(e, _)| *e)
                    .unwrap_or(0);
                if *new_ep > prev {
                    history
                        .last_printed
                        .insert(stable_key.clone(), (*new_ep, label.clone()));
                    history_dirty = true;
                }
            }
        } else if let Some((ep, label)) = history.last_printed.get(&stable_key) {
            tel.last_printed = Some(label.clone());
            tel.last_printed_epoch = Some(*ep);
        }

        // 4. Merge "last maintained" from local ledger.
        if let Some(entry) = history
            .log
            .iter()
            .rev()
            .find(|e| e.ok && (e.printer_key == stable_key || e.printer_name == printer.name))
        {
            tel.last_maintained = Some(entry.timestamp_label.clone());
            tel.last_maintained_epoch = Some(entry.timestamp_epoch);
            tel.last_maintenance_action = Some(entry.action.clone());
        }

        telemetry_map.insert(printer.name.clone(), tel);
    }

    if history_dirty && let Some(path) = history_path {
        let _ = save_history(path, &history);
    }

    (telemetry_map, history.log)
}

/// Stable identifier for a printer across queue renames or DHCP changes (prefers serial number).
#[must_use]
pub fn stable_printer_key(printer: &ConfiguredPrinter, tel: &PrinterTelemetry) -> String {
    if let Some(serial) = &tel.serial_number
        && !serial.is_empty()
    {
        return format!("serial:{serial}");
    }
    format!("queue:{}", printer.name)
}

// ------------------------------------------------------------------ local history ledger

/// Default per-user history file path: `$HOME/.local/state/debian-update/printer_history.json`.
#[must_use]
pub fn default_history_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local/state"))
        })?;
    Some(base.join("debian-update/printer_history.json"))
}

/// Reads the local printer history JSON file (returns empty default if missing or malformed).
#[must_use]
pub fn load_history(path: &Path) -> PrinterHistory {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return PrinterHistory::default();
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return PrinterHistory::default();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return PrinterHistory::default();
    };

    let mut out = PrinterHistory::default();
    if let Some(obj) = val.get("last_printed").and_then(Value::as_object) {
        for (k, v) in obj {
            if let (Some(ep), Some(label)) = (
                v.get("epoch").and_then(Value::as_u64),
                v.get("label").and_then(Value::as_str),
            ) {
                out.last_printed.insert(k.clone(), (ep, label.to_owned()));
            }
        }
    }
    if let Some(arr) = val.get("log").and_then(Value::as_array) {
        for item in arr {
            let (Some(ep), Some(ts), Some(pk), Some(pn), Some(act), Some(det), Some(ok)) = (
                item.get("epoch").and_then(Value::as_u64),
                item.get("timestamp").and_then(Value::as_str),
                item.get("printer_key").and_then(Value::as_str),
                item.get("printer_name").and_then(Value::as_str),
                item.get("action").and_then(Value::as_str),
                item.get("detail").and_then(Value::as_str),
                item.get("ok").and_then(Value::as_bool),
            ) else {
                continue;
            };
            out.log.push(MaintenanceLogEntry {
                timestamp_epoch: ep,
                timestamp_label: ts.to_owned(),
                printer_key: pk.to_owned(),
                printer_name: pn.to_owned(),
                action: act.to_owned(),
                detail: det.to_owned(),
                ok,
            });
        }
    }
    out
}

/// Atomically writes [`PrinterHistory`] with `0700` dir / `0600` file permissions (refusing symlinks).
pub fn save_history(path: &Path, history: &PrinterHistory) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "history path has no parent directory".to_owned())?;
    fs::create_dir_all(parent).map_err(|e| format!("create state dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err("refusing to overwrite symlinked printer history file".to_owned());
    }

    let mut lp_obj = serde_json::Map::new();
    for (k, (ep, label)) in &history.last_printed {
        lp_obj.insert(k.clone(), json!({ "epoch": ep, "label": label }));
    }
    let trimmed_log: Vec<Value> = history
        .log
        .iter()
        .rev()
        .take(MAX_HISTORY_ENTRIES)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|e| {
            json!({
                "epoch": e.timestamp_epoch,
                "timestamp": e.timestamp_label,
                "printer_key": e.printer_key,
                "printer_name": e.printer_name,
                "action": e.action,
                "detail": e.detail,
                "ok": e.ok,
            })
        })
        .collect();

    let payload = serde_json::to_string_pretty(&json!({
        "version": 1,
        "last_printed": Value::Object(lp_obj),
        "log": trimmed_log,
    }))
    .map_err(|e| format!("serialize history: {e}"))?;

    let tmp_path = parent.join(format!(".printer_history.tmp.{}", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)
        .map_err(|e| format!("open temp history: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    f.write_all(payload.as_bytes())
        .map_err(|e| format!("write temp history: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("sync temp history: {e}"))?;
    drop(f);

    fs::rename(&tmp_path, path).map_err(|e| format!("commit history: {e}"))
}

/// Appends one maintenance event to the local history file and returns the updated log.
pub fn record_maintenance_event(
    path: &Path,
    printer_key: &str,
    printer_name: &str,
    action: &str,
    detail: &str,
    ok: bool,
) -> Result<Vec<MaintenanceLogEntry>, String> {
    let mut history = load_history(path);
    let ep = now_epoch_secs();
    history.log.push(MaintenanceLogEntry {
        timestamp_epoch: ep,
        timestamp_label: format_epoch_utc(ep),
        printer_key: printer_key.to_owned(),
        printer_name: printer_name.to_owned(),
        action: action.to_owned(),
        detail: detail.to_owned(),
        ok,
    });
    if history.log.len() > MAX_HISTORY_ENTRIES {
        let excess = history.log.len() - MAX_HISTORY_ENTRIES;
        history.log.drain(0..excess);
    }
    save_history(path, &history)?;
    Ok(history.log)
}

// ------------------------------------------------------------------ Epson ESC/P2 Remote Mode

/// Exact Gutenprint `escputil.c` + verified Epson EcoTank Form Feed (`0x0C`) byte sequence for a
/// hardware Nozzle Check over raw TCP port 9100.
#[must_use]
pub fn build_epson_nozzle_check_bytes() -> Vec<u8> {
    let mut out = Vec::with_capacity(69);
    // EJL 1284.4 exit-packet-mode header + ESC @
    out.extend_from_slice(b"\x00\x00\x00\x1b\x01@EJL 1284.4\n@EJL     \n\x1b@");
    // Enter ESC/P2 Remote Mode
    out.extend_from_slice(b"\x1b@\x1b(R\x08\x00\x00REMOTE1");
    // VI + extended & standard NC commands (matching upstream Gutenprint escputil.c)
    out.extend_from_slice(b"VI\x02\x00\x00\x00");
    out.extend_from_slice(b"NC\x02\x00\x00\x10");
    out.extend_from_slice(b"NC\x02\x00\x00\x00");
    // Exit Remote Mode + Form Feed (0x0C) required to cleanly eject sheet on EcoTank printers
    out.extend_from_slice(b"\x1b\x00\x00\x00\x1b\x00\x0c");
    out
}

/// Exact verified Epson ESC/P2 Remote Mode byte sequence for a hardware Printhead Cleaning cycle
/// (`CH`). Does NOT feed paper or append `0x0C`.
#[must_use]
pub fn build_epson_head_clean_bytes(channel: HeadCleanChannel) -> Vec<u8> {
    let mut out = Vec::with_capacity(56);
    out.extend_from_slice(b"\x00\x00\x00\x1b\x01@EJL 1284.4\n@EJL     \n\x1b@");
    out.extend_from_slice(b"\x1b@\x1b(R\x08\x00\x00REMOTE1");
    out.extend_from_slice(&[b'C', b'H', 0x02, 0x00, 0x00, channel.escp_byte()]);
    out.extend_from_slice(b"\x1b\x00\x00\x00\x1b\x00");
    out
}

/// Sends a small, validated maintenance payload to a private-LAN printer's raw TCP port 9100.
pub fn send_raw_tcp_9100(ip: Ipv4Addr, payload: &[u8]) -> Result<(), String> {
    if !is_private_or_loopback_ipv4(ip) {
        return Err(format!(
            "refusing raw TCP:9100 maintenance to non-private IP {ip}"
        ));
    }
    let addr = SocketAddrV4::new(ip, 9100);
    let mut stream = TcpStream::connect_timeout(&addr.into(), RAW_SEND_TIMEOUT)
        .map_err(|e| format!("failed to connect to {ip}:9100: {e}"))?;
    stream
        .set_write_timeout(Some(RAW_SEND_TIMEOUT))
        .map_err(|e| format!("set write timeout: {e}"))?;
    stream
        .write_all(payload)
        .map_err(|e| format!("failed sending maintenance command to {ip}:9100: {e}"))?;
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

// ------------------------------------------------------------------ DeviceCMYK A4 Purge PDF

/// Generates a crisp, self-contained A4 (`595 x 842 pt`) pure-vector PDF 1.4 using native
/// `DeviceCMYK` color operators (`1 0 0 0 k`, `0 1 0 0 k`, `0 0 1 0 k`, `0 0 0 1 k`).
///
/// Only the selected channels are rendered, dividing the printable A4 area evenly so a single
/// selected channel (e.g. Cyan only) gets the entire page with zero ink used from other channels.
pub fn generate_cmyk_purge_pdf(channels: PurgeChannels) -> Result<Vec<u8>, String> {
    let mut active: Vec<(&str, &str)> = Vec::with_capacity(4);
    if channels.cyan {
        active.push(("CYAN (100% C)", "1 0 0 0"));
    }
    if channels.magenta {
        active.push(("MAGENTA (100% M)", "0 1 0 0"));
    }
    if channels.yellow {
        active.push(("YELLOW (100% Y)", "0 0 1 0"));
    }
    if channels.black {
        active.push(("BLACK (100% K)", "0 0 0 1"));
    }
    if active.is_empty() {
        return Err("select at least one ink channel (Cyan, Magenta, Yellow, or Black)".to_owned());
    }

    let mut lines: Vec<String> = Vec::new();
    // Use the first active channel's color for header text so single-channel purges truly use 0%
    // ink from any unselected channel!
    let header_cmyk = if active.len() == 1 {
        active[0].1
    } else {
        "0 0 0 1"
    };
    lines.push(format!(
        "BT /F1 13 Tf {header_cmyk} k 48 802 Td (CMYK Ink Purge Page - {}) Tj ET",
        channels.short_label()
    ));
    lines.push(format!(
        "BT /F1 9 Tf {header_cmyk} k 48 786 Td (Pure DeviceCMYK 100% channel flush + nozzle check hairlines) Tj ET"
    ));

    let top_y: f32 = 766.0;
    let bottom_y: f32 = 54.0;
    let total_h = top_y - bottom_y;
    let gap: f32 = 16.0;
    let n = active.len() as f32;
    let slot_h = (total_h - gap * (n - 1.0)) / n;

    for (idx, (label, cmyk)) in active.iter().enumerate() {
        let slot_top = top_y - (idx as f32) * (slot_h + gap);
        let slot_bot = slot_top - slot_h;
        let label_y = slot_top - 12.0;
        let lines_zone = if active.len() == 1 { 42.0 } else { 22.0 };
        let bar_bot = slot_bot + lines_zone;
        let bar_h = (label_y - 6.0 - bar_bot).max(24.0);

        lines.push(format!(
            "BT /F1 10 Tf {cmyk} k 48 {label_y:.1} Td ({label}) Tj ET"
        ));
        lines.push(format!("{cmyk} k 48 {bar_bot:.1} 499 {bar_h:.1} re f"));
        lines.push(format!("{cmyk} K 0.7 w"));

        let line_count = if active.len() == 1 { 5 } else { 3 };
        let step = if active.len() == 1 { 7.5 } else { 5.5 };
        for li in 0..line_count {
            let ly = bar_bot - 8.0 - (li as f32) * step;
            if ly >= slot_bot {
                lines.push(format!("48 {ly:.1} m 547 {ly:.1} l S"));
            }
        }
    }

    let stream = format!("{}\n", lines.join("\n"));
    let stream_bytes = stream.as_bytes();

    let objs: Vec<Vec<u8>> = vec![
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_vec(),
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_vec(),
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n".to_vec(),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_vec(),
        {
            let mut v = format!("5 0 obj\n<< /Length {} >>\nstream\n", stream_bytes.len())
                .into_bytes();
            v.extend_from_slice(stream_bytes);
            v.extend_from_slice(b"endstream\nendobj\n");
            v
        },
    ];

    let mut pdf = Vec::with_capacity(1024 + stream_bytes.len());
    pdf.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets = vec![0usize];
    for obj in &objs {
        offsets.push(pdf.len());
        pdf.extend_from_slice(obj);
    }
    let xref_pos = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for &off in &offsets[1..] {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            objs.len() + 1
        )
        .as_bytes(),
    );
    Ok(pdf)
}

/// Writes the generated DeviceCMYK purge PDF to a private temp file, submits it to CUPS via
/// unprivileged `lp`, and cleans up the temp file.
pub fn submit_cmyk_purge_page(
    runner: &dyn CommandRunner,
    printer_name: &str,
    channels: PurgeChannels,
    copies: u8,
) -> Result<String, String> {
    printers::validate_printer_name(printer_name)?;
    let clamped_copies = copies.clamp(1, 3);
    let pdf = generate_cmyk_purge_pdf(channels)?;

    let tmp_path = std::env::temp_dir().join(format!(
        "debian-update-cmyk-purge-{}-{}.pdf",
        std::process::id(),
        now_epoch_secs()
    ));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| format!("create temp purge PDF: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        f.write_all(&pdf)
            .map_err(|e| format!("write temp purge PDF: {e}"))?;
    }

    let title = format!("CMYK-Purge-{}", channels.short_label());
    let copies_str = clamped_copies.to_string();
    let path_str = tmp_path.to_string_lossy().into_owned();
    let cmd = Cmd::new(LP_BIN)
        .args([
            "-d",
            printer_name,
            "-n",
            &copies_str,
            "-t",
            &title,
            "-o",
            "media=iso_a4_210x297mm",
            "-o",
            "print-quality=5",
            &path_str,
        ])
        .env("LC_ALL", "C")
        .timeout(Duration::from_secs(10));

    let res = runner.run(&cmd);
    let _ = fs::remove_file(&tmp_path);

    match res {
        Ok(out) if !out.timed_out && out.success() => Ok(out.stdout_text().trim().to_owned()),
        Ok(out) if out.timed_out => Err("CUPS lp command timed out".to_owned()),
        Ok(out) => {
            let err = out.stderr_text();
            Err(format!("CUPS lp failed: {}", err.trim()))
        }
        Err(e) => Err(format!("failed to launch lp: {e}")),
    }
}

/// Builds a standard CUPS `#CUPS-COMMAND` payload (`Clean all` or `PrintSelfTestPage`).
#[must_use]
pub fn build_cups_command_bytes(command: &str) -> Vec<u8> {
    format!("#CUPS-COMMAND\n{command}\n").into_bytes()
}

/// Submits a `#CUPS-COMMAND` file (`Clean all` or `PrintSelfTestPage`) to a CUPS queue that
/// advertises `cups-commands-supported`.
pub fn submit_cups_command(
    runner: &dyn CommandRunner,
    printer_name: &str,
    command: &str,
) -> Result<String, String> {
    printers::validate_printer_name(printer_name)?;
    if !matches!(command, "Clean all" | "PrintSelfTestPage") {
        return Err(format!("unsupported CUPS maintenance command: {command}"));
    }
    let bytes = build_cups_command_bytes(command);
    let tmp_path = std::env::temp_dir().join(format!(
        "debian-update-cups-cmd-{}-{}.txt",
        std::process::id(),
        now_epoch_secs()
    ));
    fs::write(&tmp_path, &bytes).map_err(|e| format!("write temp cups command: {e}"))?;
    let path_str = tmp_path.to_string_lossy().into_owned();
    let cmd = Cmd::new(LP_BIN)
        .args([
            "-d",
            printer_name,
            "-o",
            "document-format=application/vnd.cups-command",
            &path_str,
        ])
        .env("LC_ALL", "C")
        .timeout(Duration::from_secs(10));
    let res = runner.run(&cmd);
    let _ = fs::remove_file(&tmp_path);

    match res {
        Ok(out) if !out.timed_out && out.success() => Ok(out.stdout_text().trim().to_owned()),
        Ok(out) => Err(format!(
            "CUPS maintenance command failed: {}",
            out.stderr_text().trim()
        )),
        Err(e) => Err(format!("failed to invoke lp: {e}")),
    }
}

/// Plans an HPLIP maintenance CLI invocation (`hp-clean`, `hp-align`, or `hp-testpage`).
pub fn plan_hplip_command(printer_name: &str, binary: &str) -> Result<Cmd, String> {
    printers::validate_printer_name(printer_name)?;
    if !matches!(binary, HP_CLEAN_BIN | HP_ALIGN_BIN | HP_TESTPAGE_BIN) {
        return Err(format!("unsupported HPLIP binary: {binary}"));
    }
    Ok(Cmd::new(binary)
        .args(["-p", printer_name, "-i"])
        .env("LC_ALL", "C")
        .timeout(Duration::from_secs(30)))
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::printers::PrinterState;
    use crate::testkit::TempDir;

    #[test]
    fn epson_nozzle_check_and_head_clean_bytes_match_verified_protocol() {
        let nc = build_epson_nozzle_check_bytes();
        assert!(nc.starts_with(b"\x00\x00\x00\x1b\x01@EJL 1284.4\n@EJL     \n\x1b@"));
        assert!(nc.windows(7).any(|w| w == b"REMOTE1"));
        assert!(nc.windows(6).any(|w| w == b"NC\x02\x00\x00\x10"));
        assert!(nc.windows(6).any(|w| w == b"NC\x02\x00\x00\x00"));
        // Verified critical fix for EcoTank: ends with exit Remote Mode + 0x0C Form Feed.
        assert!(nc.ends_with(b"\x1b\x00\x00\x00\x1b\x00\x0c"));
        assert_eq!(nc.len(), 69);

        let ch_all = build_epson_head_clean_bytes(HeadCleanChannel::All);
        assert!(ch_all.windows(6).any(|w| w == b"CH\x02\x00\x00\x00"));
        // Head clean must NOT append Form Feed (0x0C).
        assert!(ch_all.ends_with(b"\x1b\x00\x00\x00\x1b\x00"));
        assert_eq!(ch_all.len(), 56);

        let ch_black = build_epson_head_clean_bytes(HeadCleanChannel::BlackOnly);
        assert!(ch_black.windows(6).any(|w| w == b"CH\x02\x00\x00\x01"));
    }

    #[test]
    fn cmyk_purge_pdf_is_valid_and_isolates_selected_channels() {
        let cyan_only = PurgeChannels {
            cyan: true,
            magenta: false,
            yellow: false,
            black: false,
        };
        let pdf = generate_cmyk_purge_pdf(cyan_only).expect("cyan pdf");
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.starts_with("%PDF-1.4\n"));
        assert!(text.contains("1 0 0 0 k"));
        assert!(!text.contains("0 1 0 0 k"));
        assert!(!text.contains("0 0 1 0 k"));
        assert!(!text.contains("0 0 0 1 k"));
        assert!(text.contains("%%EOF"));

        let all = generate_cmyk_purge_pdf(PurgeChannels::default()).expect("all pdf");
        let all_text = String::from_utf8_lossy(&all);
        assert!(all_text.contains("1 0 0 0 k"));
        assert!(all_text.contains("0 1 0 0 k"));
        assert!(all_text.contains("0 0 1 0 k"));
        assert!(all_text.contains("0 0 0 1 k"));

        let empty = PurgeChannels {
            cyan: false,
            magenta: false,
            yellow: false,
            black: false,
        };
        assert!(generate_cmyk_purge_pdf(empty).is_err());
    }

    #[test]
    fn parses_ipptool_attributes_and_supplies() {
        let sample = "\
            printer-make-and-model (textWithoutLanguage) = EPSON ET-2810 Series\n\
            printer-more-info (uri) = http://192.168.50.222:80/PRESENTATION/\n\
            marker-names (1setOf nameWithoutLanguage) = Black,Cyan,Magenta,Yellow\n\
            marker-levels (1setOf integer) = 78,64,52,-2\n\
            marker-colors (1setOf nameWithoutLanguage) = #000000,#00FFFF,#FF00FF,#FFFF00\n\
            marker-types (1setOf keyword) = ink,ink,ink,ink\n\
            cups-commands-supported (1setOf keyword) = Clean,PrintSelfTestPage\n";
        let attrs = parse_ipptool_attributes(sample);
        assert_eq!(
            attrs.make_and_model.as_deref(),
            Some("EPSON ET-2810 Series")
        );
        assert_eq!(
            attrs.more_info.as_deref(),
            Some("http://192.168.50.222:80/PRESENTATION/")
        );
        let supplies = supplies_from_ipp(&attrs);
        assert_eq!(supplies.len(), 4);
        assert_eq!(supplies[0].level_pct, Some(78));
        assert!(!supplies[0].sensorless);
        assert_eq!(supplies[3].level_pct, None);
        assert!(supplies[3].sensorless);
        assert_eq!(attrs.cups_commands, vec!["Clean", "PrintSelfTestPage"]);
    }

    #[test]
    fn parses_lpstat_completed_and_picks_newest_job() {
        let sample = "\
            Epson-15 agnar 1024 Wed Dec 31 11:44:03 2025\n\
            Epson-17 agnar 116736 Mon Feb 16 12:03:40 2026\n\
            Epson-16 agnar 847872 Wed Jan 14 09:52:31 2026\n";
        let map = parse_lpstat_completed(sample);
        let (label, ep) = map.get("Epson").expect("epson completed");
        assert_eq!(label, "Mon Feb 16 12:03:40 2026");
        assert!(ep.is_some());
    }

    #[test]
    fn parses_epson_bdc_st2_cleaning_status_and_serial() {
        // Real @BDC ST2 structure: header + len(LE) + tag 0x01 (0x07 Cleaning) + tag 0x40 (serial)
        let mut raw = b"junk@BDC ST2\r\n".to_vec();
        let body = [
            0x01, 0x01, 0x07, // Cleaning
            0x40, 0x0a, b'X', b'A', b'H', b'K', b'0', b'6', b'6', b'9', b'3', b'5',
        ];
        raw.extend_from_slice(&(body.len() as u16).to_le_bytes());
        raw.extend_from_slice(&body);

        let parsed = parse_epson_bdc_st2(&raw).expect("parse st2");
        assert_eq!(parsed.status, Some(EpsonLiveStatus::Cleaning));
        assert_eq!(parsed.serial_number.as_deref(), Some("XAHK066935"));
    }

    #[test]
    fn private_ipv4_and_ews_url_block_public_internet_hosts() {
        assert_eq!(
            extract_private_ipv4("ipp://192.168.50.222/ipp/print"),
            Some(Ipv4Addr::new(192, 168, 50, 222))
        );
        assert_eq!(extract_private_ipv4("ipp://8.8.8.8/ipp/print"), None);
        assert!(validate_local_ews_url("http://192.168.50.222/PRESENTATION/").is_some());
        assert!(validate_local_ews_url("http://EPSON388187.local/").is_some());
        assert!(validate_local_ews_url("https://example.com/").is_none());
        assert!(validate_local_ews_url("file:///etc/passwd").is_none());
    }

    #[test]
    fn history_roundtrips_cleanly_on_disk() {
        let tmp = TempDir::new("printer-history").expect("tmp");
        let path = tmp.path().join("state/printer_history.json");
        let log = record_maintenance_event(
            &path,
            "serial:XAHK066935",
            "Epson",
            "Head clean",
            "Completed (0x04 Idle)",
            true,
        )
        .expect("record");
        assert_eq!(log.len(), 1);
        let reloaded = load_history(&path);
        assert_eq!(reloaded.log.len(), 1);
        assert_eq!(reloaded.log[0].action, "Head clean");
    }

    #[test]
    fn capability_detection_identifies_epson_lan_and_hp_hplip() {
        let epson = ConfiguredPrinter {
            name: "Epson".to_owned(),
            state: PrinterState::Idle,
            state_detail: "is idle".to_owned(),
            device_uri: "ipp://192.168.50.222/ipp/print".to_owned(),
            accepting_jobs: true,
            is_default: true,
            active_jobs: 0,
        };
        let tel = PrinterTelemetry {
            make_and_model: Some("EPSON ET-2810 Series".to_owned()),
            lan_ipv4: Some("192.168.50.222".to_owned()),
            port_9100_open: true,
            ..PrinterTelemetry::default()
        };
        let caps = detect_capabilities(&epson, Some(&tel), false);
        assert_eq!(caps.backend, MaintenanceBackendKind::EpsonEscpRemote);
        assert!(caps.can_nozzle_check);
        assert!(caps.can_head_clean);
        assert!(caps.can_cmyk_purge);
        assert!(caps.supports_live_cleaning_status);
    }

    #[test]
    fn snmp_ber_roundtrip_encodes_and_parses_int_and_bytes() {
        let oid = [1, 3, 6, 1, 2, 1, 43, 10, 2, 1, 4, 1, 1];
        let req = build_snmp_v1_request(&oid, 5, false).expect("build");
        assert_eq!(req[0], 0x30);

        // Craft a synthetic SNMPv1 GetResponse for life count = 533 (0x0215)
        let mut vb_body = ber_encode_oid(&oid).expect("oid");
        vb_body.extend_from_slice(&[0x02, 0x02, 0x02, 0x15]);
        let vbl = ber_wrap(0x30, &ber_wrap(0x30, &vb_body));
        let mut pdu_body = vec![0x02, 0x01, 0x05, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00];
        pdu_body.extend_from_slice(&vbl);
        let mut msg_body = vec![0x02, 0x01, 0x00];
        msg_body.extend_from_slice(&ber_wrap(0x04, b"public"));
        msg_body.extend_from_slice(&ber_wrap(0xa2, &pdu_body));
        let resp = ber_wrap(0x30, &msg_body);

        let (parsed_oid, val) = parse_snmp_v1_response(&resp).expect("parse");
        assert_eq!(parsed_oid, oid);
        assert_eq!(val, SnmpVal::Int(533));
    }
}
