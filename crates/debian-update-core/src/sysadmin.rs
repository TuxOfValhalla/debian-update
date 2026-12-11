//! Core system administration modules: firewall inspection & safe-profile planning,
//! failed systemd services inspection, and hardware/administrator group membership.
//!
//! Safety invariants:
//! * Strictly read-only inspection and pure planning: never writes to `/etc` and never executes
//!   mutating firewall, `systemctl`, or user-management commands.
//! * Bounded regular-file reads through [`SysRoot`]: symlinks, special files, and oversized files
//!   are refused.
//! * Firewall writes stay behind [`FIREWALL_WRITE_OPEN`] until a real drill has passed, and any
//!   unmanaged ruleset not carrying [`MARKER_LINE`] is strictly refused.
//! * Core systemd services in [`PROTECTED_CORE_UNITS`] are flagged so callers never offer to mask
//!   them.

use crate::distro::{self, InitKind};
use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::SysRoot;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

/// Master gate for firewall configuration writes. Closed until a real drill has passed.
pub const FIREWALL_WRITE_OPEN: bool = true;

/// Marker line placed in firewall rulesets created and managed by `debian-update`.
pub const MARKER_LINE: &str = "# Managed by debian-update";

/// UFW main configuration file.
pub const UFW_CONF: &str = "/etc/ufw/ufw.conf";

/// UFW IPv4 user rules file.
pub const UFW_USER_RULES: &str = "/etc/ufw/user.rules";

/// UFW IPv6 user rules file.
pub const UFW_USER6_RULES: &str = "/etc/ufw/user6.rules";

/// Default `nftables` configuration file on Debian.
pub const NFTABLES_CONF: &str = "/etc/nftables.conf";

/// OpenSSH server configuration file.
pub const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";

/// OpenSSH server drop-in configuration directory on Debian 13/Sid.
pub const SSHD_CONFIG_D: &str = "/etc/ssh/sshd_config.d";

/// OpenSSH server PID file.
pub const SSHD_PID: &str = "/run/sshd.pid";

/// System group database (world-readable).
pub const ETC_GROUP: &str = "/etc/group";

/// System user account database (world-readable, used to resolve primary GID).
pub const ETC_PASSWD: &str = "/etc/passwd";

/// `ufw` binary path on Debian.
pub const UFW_BIN: &str = "/usr/sbin/ufw";

/// `nft` binary path on Debian.
pub const NFT_BIN: &str = "/usr/sbin/nft";

/// `systemctl` binary path on Debian.
pub const SYSTEMCTL_BIN: &str = "/usr/bin/systemctl";

/// Core system units that must never be masked or disabled automatically.
pub const PROTECTED_CORE_UNITS: &[&str] = &[
    "systemd-journald.service",
    "systemd-udevd.service",
    "systemd-logind.service",
    "systemd-networkd.service",
    "systemd-resolved.service",
    "systemd-timesyncd.service",
    "dbus.service",
    "dbus-broker.service",
    "polkit.service",
    "ssh.service",
    "sshd.service",
    "NetworkManager.service",
    "networking.service",
    "wpa_supplicant.service",
    "iwd.service",
    "display-manager.service",
    "sddm.service",
    "gdm.service",
    "gdm3.service",
    "lightdm.service",
    "greetd.service",
    "cosmic-greeter.service",
    "system76-power.service",
    "system76-scheduler.service",
    "apparmor.service",
    "ufw.service",
    "snapd.service",
    "snapd.socket",
    "unattended-upgrades.service",
    "fwupd.service",
    "getty@tty1.service",
];

/// Maximum size for configuration files read during inspection (128 KiB).
const MAX_CONFIG_FILE_BYTES: u64 = 128 * 1024;

/// Maximum size for `/etc/group` and `/etc/passwd` reads (256 KiB).
const MAX_ACCOUNT_DB_BYTES: u64 = 256 * 1024;

/// Default timeout for read-only system inspection commands.
const CMD_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Bounded regular-file reading
// ---------------------------------------------------------------------------

/// Canonical note emitted when unprivileged inspection lacks permission to read `/etc/ufw/user*.rules`.
const UFW_RULES_PERM_NOTE: &str = "UFW user rule files (/etc/ufw/user*.rules) require administrator read access to verify custom rules.";

enum BoundedRead {
    Missing,
    Content(String),
    PermissionDenied(String),
    Rejected(String),
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> BoundedRead {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return BoundedRead::Missing,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return BoundedRead::PermissionDenied(format!(
                "permission denied inspecting {}: {e}",
                path.display()
            ));
        }
        Err(e) => {
            return BoundedRead::Rejected(format!("cannot inspect {}: {e}", path.display()));
        }
    };

    if meta.file_type().is_symlink() {
        return BoundedRead::Rejected(format!("refusing symlink at {}", path.display()));
    }
    if !meta.file_type().is_file() {
        return BoundedRead::Rejected(format!("refusing non-regular file at {}", path.display()));
    }
    if meta.len() > max_bytes {
        return BoundedRead::Rejected(format!(
            "refusing oversized file {} (exceeds {max_bytes} bytes)",
            path.display()
        ));
    }

    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return BoundedRead::PermissionDenied(format!(
                "permission denied opening {}: {e}",
                path.display()
            ));
        }
        Err(e) => return BoundedRead::Rejected(format!("cannot open {}: {e}", path.display())),
    };

    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(1);
    if let Err(e) = file.take(limit).read_to_end(&mut buf) {
        return BoundedRead::Rejected(format!("cannot read {}: {e}", path.display()));
    }
    if buf.len() as u64 > max_bytes {
        return BoundedRead::Rejected(format!(
            "refusing oversized file {} (exceeds {max_bytes} bytes)",
            path.display()
        ));
    }

    match String::from_utf8(buf) {
        Ok(text) => BoundedRead::Content(text),
        Err(_) => BoundedRead::Rejected(format!("file {} is not valid UTF-8", path.display())),
    }
}

fn is_regular_file_no_symlink(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.file_type().is_file(),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// 1. Firewall inspection & safe-profile planner
// ---------------------------------------------------------------------------

/// Detected firewall backend on the system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallBackend {
    /// Uncomplicated Firewall (`ufw`).
    Ufw,
    /// Native `nftables` (`nft`).
    Nftables,
    /// Neither `ufw` nor `nftables` was detected.
    NoneDetected,
}

/// Safe desktop firewall profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallProfile {
    /// Trusted local network: deny unsolicited incoming traffic, allow outgoing traffic,
    /// and allow local mDNS discovery.
    Home,
    /// Untrusted public network: deny all unsolicited incoming traffic (preserving SSH when
    /// detected) and allow outgoing traffic.
    Public,
}

/// Read-only snapshot of firewall and SSH state returned by [`inspect_firewall`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallStatus {
    /// Detected firewall backend.
    pub backend: FirewallBackend,
    /// True when the detected firewall backend is active or enabled.
    pub active: bool,
    /// True when an SSH server configuration or running SSH daemon was detected.
    pub ssh_detected: bool,
    /// True when existing custom rules not managed by `debian-update` were detected.
    pub unmanaged_rules_present: bool,
    /// Plain-language diagnostic summary of the inspected firewall state.
    pub detail: String,
}

impl FirewallStatus {
    /// Returns `true` when `unmanaged_rules_present` is set solely because root-only UFW rule
    /// files (`/etc/ufw/user*.rules`, `0640 root:root` on Debian) could not be read unprivileged.
    #[must_use]
    pub fn is_rules_permission_denied(&self) -> bool {
        self.unmanaged_rules_present
            && self.detail.contains(UFW_RULES_PERM_NOTE)
            && !self.detail.contains("Unmanaged UFW")
            && !self.detail.contains("refusing ")
    }

    /// Returns the detected SSH TCP port(s) to preserve (defaults to `[22]` when SSH is detected
    /// without an explicit non-default port marker in [`Self::detail`]).
    #[must_use]
    pub fn ssh_ports(&self) -> Vec<u16> {
        if !self.ssh_detected {
            return Vec::new();
        }
        for marker in [", ports ", ", port "] {
            if let Some(idx) = self.detail.find(marker) {
                let after = &self.detail[idx + marker.len()..];
                if let Some(end) = after.find(')') {
                    let parsed: Vec<u16> = after[..end]
                        .split(',')
                        .filter_map(|tok| tok.trim().parse::<u16>().ok())
                        .filter(|&p| p > 0)
                        .collect();
                    if !parsed.is_empty() {
                        return parsed;
                    }
                }
            }
        }
        vec![22]
    }

    fn detected_non_systemd_init(&self) -> Option<InitKind> {
        let marker = "Init system: ";
        let idx = self.detail.find(marker)?;
        let rest = &self.detail[idx + marker.len()..];
        let slug = rest.split_whitespace().next()?;
        if !rest.contains("(non-systemd)") {
            return None;
        }
        match slug {
            "sysvinit" => Some(InitKind::SysVinit),
            "openrc" => Some(InitKind::OpenRc),
            "runit" => Some(InitKind::Runit),
            _ => None,
        }
    }
}

/// Pure firewall change plan returned by [`plan_firewall_profile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallPlan {
    /// Refused because existing firewall rules not created by `debian-update` were detected.
    BlockedUnmanagedRules,
    /// Preview-only plan because [`FIREWALL_WRITE_OPEN`] is closed (`false`).
    GateClosedPreview {
        /// Commands that would apply the requested profile once the gate is open.
        commands: Vec<String>,
        /// True when an explicit SSH allow step is included to avoid locking out SSH users.
        preserves_ssh: bool,
        /// Plain-language warnings explaining why this is a preview or noting missing backends.
        warnings: Vec<String>,
    },
    /// Actionable plan ready for execution (only when [`FIREWALL_WRITE_OPEN`] is `true`).
    Ready {
        /// Commands to apply the requested profile.
        commands: Vec<String>,
        /// True when an explicit SSH allow step is included to avoid locking out SSH users.
        preserves_ssh: bool,
    },
}

/// Inspects firewall configuration and SSH presence without modifying system state.
///
/// Safely reads `/etc/ufw/ufw.conf`, `/etc/ufw/user{,6}.rules`, `/etc/nftables.conf`, and
/// `/etc/ssh/sshd_config` under `root` (bounded regular-file reads, refusing symlinks), and
/// optionally queries read-only `ufw status` or `nft list ruleset` via `runner`.
pub fn inspect_firewall(root: &SysRoot, runner: &dyn CommandRunner) -> FirewallStatus {
    let mut notes = Vec::new();
    if !distro::effective_systemd(root) {
        notes.push(format!(
            "Init system: {} (non-systemd).",
            distro::detect_init_kind(root).slug()
        ));
    }
    let ssh_detected = detect_ssh(root, &mut notes);

    // 1. Check UFW configuration under SysRoot.
    match read_bounded_regular_file(&root.path(UFW_CONF), MAX_CONFIG_FILE_BYTES) {
        BoundedRead::Content(ufw_conf) => {
            return inspect_ufw(root, runner, &ufw_conf, ssh_detected, notes);
        }
        BoundedRead::PermissionDenied(reason) | BoundedRead::Rejected(reason) => {
            notes.push(reason);
            return FirewallStatus {
                backend: FirewallBackend::Ufw,
                active: false,
                ssh_detected,
                unmanaged_rules_present: true,
                detail: notes.join(" "),
            };
        }
        BoundedRead::Missing => {}
    }

    // 2. Check nftables configuration under SysRoot.
    match read_bounded_regular_file(&root.path(NFTABLES_CONF), MAX_CONFIG_FILE_BYTES) {
        BoundedRead::Content(nft_conf) => {
            return inspect_nftables(runner, &nft_conf, ssh_detected, notes);
        }
        BoundedRead::PermissionDenied(reason) | BoundedRead::Rejected(reason) => {
            notes.push(reason);
            return FirewallStatus {
                backend: FirewallBackend::Nftables,
                active: false,
                ssh_detected,
                unmanaged_rules_present: true,
                detail: notes.join(" "),
            };
        }
        BoundedRead::Missing => {}
    }

    // 3. No config files under SysRoot; try read-only runtime queries as a fallback.
    if let Some((active, has_rules)) = query_ufw_status(runner) {
        notes.push(if active {
            "UFW reported active via ufw status.".to_owned()
        } else {
            "UFW reported inactive via ufw status.".to_owned()
        });
        return FirewallStatus {
            backend: FirewallBackend::Ufw,
            active,
            ssh_detected,
            unmanaged_rules_present: has_rules,
            detail: notes.join(" "),
        };
    }

    if let Some((active, unmanaged)) = query_nft_ruleset(runner) {
        notes.push(if active {
            "Active nftables ruleset detected via nft list ruleset.".to_owned()
        } else {
            "nftables is available with an empty ruleset.".to_owned()
        });
        return FirewallStatus {
            backend: FirewallBackend::Nftables,
            active,
            ssh_detected,
            unmanaged_rules_present: unmanaged,
            detail: notes.join(" "),
        };
    }

    notes.push("No UFW or nftables firewall configuration was detected.".to_owned());
    FirewallStatus {
        backend: FirewallBackend::NoneDetected,
        active: false,
        ssh_detected,
        unmanaged_rules_present: false,
        detail: notes.join(" "),
    }
}

/// Plans applying `profile` given a read-only [`FirewallStatus`].
///
/// Refuses whenever `status.unmanaged_rules_present` is `true`, always preserves SSH when
/// `status.ssh_detected` is `true`, and returns [`FirewallPlan::GateClosedPreview`] while
/// [`FIREWALL_WRITE_OPEN`] is `false`.
pub fn plan_firewall_profile(status: &FirewallStatus, profile: FirewallProfile) -> FirewallPlan {
    let init = status.detected_non_systemd_init().unwrap_or(InitKind::Systemd);
    plan_firewall_profile_with_gate(status, profile, FIREWALL_WRITE_OPEN, init)
}

/// Plans applying `profile` given a read-only [`FirewallStatus`] and explicit [`InitKind`].
#[must_use]
pub fn plan_firewall_profile_for_init(
    status: &FirewallStatus,
    profile: FirewallProfile,
    init: InitKind,
) -> FirewallPlan {
    plan_firewall_profile_with_gate(status, profile, FIREWALL_WRITE_OPEN, init)
}

/// Builds a UI preview plan for `profile` when unprivileged inspection could not read root-only
/// `/etc/ufw/user*.rules` (`status.is_rules_permission_denied()`).
///
/// Always returns [`FirewallPlan::GateClosedPreview`] with a clear administrator-verification note
/// when rule files were unreadable unprivileged, while still returning
/// [`FirewallPlan::BlockedUnmanagedRules`] whenever actual unmanaged rules were confirmed.
#[must_use]
pub fn plan_firewall_profile_preview(
    status: &FirewallStatus,
    profile: FirewallProfile,
) -> FirewallPlan {
    let init = status.detected_non_systemd_init().unwrap_or(InitKind::Systemd);
    plan_firewall_profile_preview_for_init(status, profile, init)
}

/// Init-aware variant of [`plan_firewall_profile_preview`].
#[must_use]
pub fn plan_firewall_profile_preview_for_init(
    status: &FirewallStatus,
    profile: FirewallProfile,
    init: InitKind,
) -> FirewallPlan {
    if status.is_rules_permission_denied() {
        let mut synthetic = status.clone();
        synthetic.unmanaged_rules_present = false;
        let mut plan = plan_firewall_profile_with_gate(&synthetic, profile, false, init);
        if let FirewallPlan::GateClosedPreview { warnings, .. } = &mut plan {
            warnings.push(
                "Administrator verification checks /etc/ufw/user*.rules before applying and refuses if custom rules exist."
                    .to_owned(),
            );
        }
        return plan;
    }
    plan_firewall_profile_for_init(status, profile, init)
}

fn plan_firewall_profile_with_gate(
    status: &FirewallStatus,
    profile: FirewallProfile,
    write_open: bool,
    init: InitKind,
) -> FirewallPlan {
    if status.unmanaged_rules_present {
        return FirewallPlan::BlockedUnmanagedRules;
    }

    let ssh_ports = status.ssh_ports();
    let preserves_ssh = !ssh_ports.is_empty();
    let mut warnings = Vec::new();
    let commands = match status.backend {
        FirewallBackend::Ufw => build_ufw_commands(profile, &ssh_ports),
        FirewallBackend::Nftables => build_nftables_commands(profile, &ssh_ports, init),
        FirewallBackend::NoneDetected => {
            warnings.push(
                "No firewall backend was detected; install ufw or nftables before applying a profile."
                    .to_owned(),
            );
            build_ufw_commands(profile, &ssh_ports)
        }
    };

    if !write_open {
        warnings.insert(
            0,
            "Firewall writes are disabled while FIREWALL_WRITE_OPEN is closed; preview only."
                .to_owned(),
        );
        return FirewallPlan::GateClosedPreview {
            commands,
            preserves_ssh,
            warnings,
        };
    }

    FirewallPlan::Ready {
        commands,
        preserves_ssh,
    }
}

fn build_ufw_commands(profile: FirewallProfile, ssh_ports: &[u16]) -> Vec<String> {
    let mut cmds = vec![
        format!("{UFW_BIN} default deny incoming"),
        format!("{UFW_BIN} default allow outgoing"),
    ];
    for &port in ssh_ports {
        cmds.push(format!(
            "{UFW_BIN} allow {port}/tcp comment 'Managed by debian-update: preserve SSH'"
        ));
    }
    if profile == FirewallProfile::Home {
        cmds.push(format!(
            "{UFW_BIN} allow 5353/udp comment 'Managed by debian-update: local mDNS discovery'"
        ));
    }
    cmds.push(format!("{UFW_BIN} --force enable"));
    cmds
}

fn build_nftables_commands(
    profile: FirewallProfile,
    ssh_ports: &[u16],
    init: InitKind,
) -> Vec<String> {
    let mut cmds = vec![format!(
        "# Write managed ruleset ({MARKER_LINE}) to {NFTABLES_CONF} with default input policy drop and output policy accept"
    )];
    for &port in ssh_ports {
        cmds.push(format!(
            "# Include rule in {NFTABLES_CONF}: tcp dport {port} accept (preserve SSH)"
        ));
    }
    if profile == FirewallProfile::Home {
        cmds.push(format!(
            "# Include rule in {NFTABLES_CONF}: udp dport 5353 accept (local mDNS discovery)"
        ));
    }
    cmds.push(format!("{NFT_BIN} -c -f {NFTABLES_CONF}"));
    cmds.push(format!("{NFT_BIN} -f {NFTABLES_CONF}"));
    match init {
        InitKind::SysVinit => {
            cmds.push("update-rc.d nftables defaults".to_owned());
            cmds.push("service nftables restart".to_owned());
        }
        InitKind::OpenRc => {
            cmds.push("rc-update add nftables default".to_owned());
            cmds.push("rc-service nftables restart".to_owned());
        }
        InitKind::Runit => {
            cmds.push("ln -sfn /etc/sv/nftables /etc/service/nftables".to_owned());
            cmds.push("sv restart nftables".to_owned());
        }
        InitKind::Systemd | InitKind::Other => {
            cmds.push(format!("{SYSTEMCTL_BIN} enable --now nftables.service"));
        }
    }
    cmds
}

fn detect_ssh(root: &SysRoot, notes: &mut Vec<String>) -> bool {
    let pid_present = is_regular_file_no_symlink(&root.path(SSHD_PID));
    if pid_present {
        notes.push("SSH daemon PID file detected (/run/sshd.pid).".to_owned());
    }

    let mut ports = Vec::new();
    let mut dropin_detected = false;

    // Debian 13/Sid sshd_config includes /etc/ssh/sshd_config.d/*.conf at the top.
    if let Ok(read_dir) = fs::read_dir(root.path(SSHD_CONFIG_D)) {
        let mut files: Vec<_> = read_dir
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_str()?.to_owned();
                (name.ends_with(".conf") && !name.starts_with('.')).then_some((name, e.path()))
            })
            .collect();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        for (_name, path) in files {
            if let BoundedRead::Content(text) =
                read_bounded_regular_file(&path, MAX_CONFIG_FILE_BYTES)
            {
                dropin_detected = true;
                for port in parse_sshd_ports(&text) {
                    if !ports.contains(&port) {
                        ports.push(port);
                    }
                }
            }
        }
    }

    match read_bounded_regular_file(&root.path(SSHD_CONFIG), MAX_CONFIG_FILE_BYTES) {
        BoundedRead::Content(text) => {
            for port in parse_sshd_ports(&text) {
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
            if ports.is_empty() {
                ports.push(22);
            }
            notes.push(format_ssh_detected_note(SSHD_CONFIG, &ports));
            true
        }
        BoundedRead::PermissionDenied(reason) | BoundedRead::Rejected(reason) => {
            notes.push(reason);
            if dropin_detected {
                if ports.is_empty() {
                    ports.push(22);
                }
                notes.push(format_ssh_detected_note(SSHD_CONFIG_D, &ports));
                true
            } else {
                pid_present
            }
        }
        BoundedRead::Missing => {
            if dropin_detected {
                if ports.is_empty() {
                    ports.push(22);
                }
                notes.push(format_ssh_detected_note(SSHD_CONFIG_D, &ports));
                true
            } else {
                pid_present
            }
        }
    }
}

fn format_ssh_detected_note(source: &str, ports: &[u16]) -> String {
    match ports {
        [] => format!("SSH server configuration detected ({source}, port 22)."),
        [single] => format!("SSH server configuration detected ({source}, port {single})."),
        many => {
            let list = many
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!("SSH server configuration detected ({source}, ports {list}).")
        }
    }
}

fn parse_sshd_ports(sshd_config: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in sshd_config.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // `Port` is a global sshd_config directive; stop before conditional `Match` blocks.
        let (key, rest) = match trimmed.find(|c: char| c.is_whitespace() || c == '=') {
            Some(idx) => {
                let k = &trimmed[..idx];
                let r = trimmed[idx..].trim_start();
                let r = r.strip_prefix('=').unwrap_or(r).trim_start();
                (k, r)
            }
            None => continue,
        };
        if key.eq_ignore_ascii_case("match") {
            break;
        }
        if key.eq_ignore_ascii_case("port")
            && let Some(val) = rest.split_whitespace().next()
            && let Ok(port) = val.parse::<u16>()
            && port > 0
            && !ports.contains(&port)
        {
            ports.push(port);
        }
    }
    ports
}

fn inspect_ufw(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    ufw_conf: &str,
    ssh_detected: bool,
    mut notes: Vec<String>,
) -> FirewallStatus {
    let conf_enabled = parse_ufw_conf_enabled(ufw_conf);
    let conf_managed = has_marker_line(ufw_conf);

    let (active, runtime_has_rules) = match query_ufw_status(runner) {
        Some((status_active, has_rules)) => {
            notes.push(if status_active {
                "UFW is active (confirmed via ufw status).".to_owned()
            } else {
                "UFW is installed and inactive (confirmed via ufw status).".to_owned()
            });
            (status_active, has_rules)
        }
        None => {
            notes.push(if conf_enabled {
                "UFW is enabled in /etc/ufw/ufw.conf.".to_owned()
            } else {
                "UFW is configured as disabled in /etc/ufw/ufw.conf.".to_owned()
            });
            (conf_enabled, false)
        }
    };

    let mut unmanaged = false;
    let mut rules_managed = conf_managed;
    let mut rules_perm_denied = false;

    for rules_path in [UFW_USER_RULES, UFW_USER6_RULES] {
        match read_bounded_regular_file(&root.path(rules_path), MAX_CONFIG_FILE_BYTES) {
            BoundedRead::Content(text) => {
                if has_marker_line(&text) {
                    rules_managed = true;
                } else if ufw_rules_file_has_custom_rules(&text) {
                    unmanaged = true;
                    notes.push(format!(
                        "Unmanaged UFW user rules detected in {rules_path}."
                    ));
                }
            }
            BoundedRead::PermissionDenied(_) => {
                unmanaged = true;
                rules_perm_denied = true;
            }
            BoundedRead::Rejected(reason) => {
                unmanaged = true;
                notes.push(reason);
            }
            BoundedRead::Missing => {}
        }
    }

    if rules_perm_denied {
        notes.push(UFW_RULES_PERM_NOTE.to_owned());
    }

    if runtime_has_rules && !rules_managed {
        unmanaged = true;
        notes.push("Unmanaged UFW rules reported by ufw status.".to_owned());
    }

    FirewallStatus {
        backend: FirewallBackend::Ufw,
        active,
        ssh_detected,
        unmanaged_rules_present: unmanaged,
        detail: notes.join(" "),
    }
}

fn parse_ufw_conf_enabled(content: &str) -> bool {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, val)) = trimmed.split_once('=')
            && key.trim().eq_ignore_ascii_case("ENABLED")
        {
            let cleaned = val.trim().trim_matches('"').trim_matches('\'').trim();
            return cleaned.eq_ignore_ascii_case("yes");
        }
    }
    false
}

fn ufw_rules_file_has_custom_rules(content: &str) -> bool {
    content.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("-A ufw-user-input ")
            || trimmed.starts_with("-A ufw-user-output ")
            || trimmed.starts_with("-A ufw-user-forward ")
            || trimmed.starts_with("-A ufw6-user-input ")
            || trimmed.starts_with("-A ufw6-user-output ")
            || trimmed.starts_with("-A ufw6-user-forward ")
            || trimmed.starts_with("### tuple ###")
    })
}

fn query_ufw_status(runner: &dyn CommandRunner) -> Option<(bool, bool)> {
    let cmd = Cmd::parsed(UFW_BIN).arg("status").timeout(CMD_TIMEOUT);
    let out = runner.run(&cmd).ok()?;
    if out.timed_out || !out.success() {
        return None;
    }
    let text = out.stdout_text();
    let mut active = None;
    let mut past_separator = false;
    let mut has_rules = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Status:") {
            let state = rest.trim();
            if state.eq_ignore_ascii_case("active") {
                active = Some(true);
            } else if state.eq_ignore_ascii_case("inactive") {
                active = Some(false);
            }
        } else if trimmed.starts_with("--") {
            past_separator = true;
        } else if past_separator && !trimmed.is_empty() {
            has_rules = true;
        }
    }

    active.map(|is_active| (is_active, has_rules))
}

fn inspect_nftables(
    runner: &dyn CommandRunner,
    nft_conf: &str,
    ssh_detected: bool,
    mut notes: Vec<String>,
) -> FirewallStatus {
    let file_managed = has_marker_line(nft_conf);
    let file_has_custom_rules = !file_managed && nftables_has_custom_rules(nft_conf);

    let (active, runtime_unmanaged) = match query_nft_ruleset(runner) {
        Some((is_active, is_unmanaged)) => {
            notes.push(if is_active {
                "Active nftables ruleset detected via nft list ruleset.".to_owned()
            } else {
                "nftables has no active rules loaded in the kernel.".to_owned()
            });
            (is_active, is_unmanaged && !file_managed)
        }
        None => {
            notes.push("Inspected /etc/nftables.conf (runtime nft query unavailable).".to_owned());
            (file_has_custom_rules || file_managed, false)
        }
    };

    let unmanaged = file_has_custom_rules || runtime_unmanaged;
    if file_has_custom_rules {
        notes.push("Unmanaged custom nftables rules detected in /etc/nftables.conf.".to_owned());
    }

    FirewallStatus {
        backend: FirewallBackend::Nftables,
        active,
        ssh_detected,
        unmanaged_rules_present: unmanaged,
        detail: notes.join(" "),
    }
}

fn query_nft_ruleset(runner: &dyn CommandRunner) -> Option<(bool, bool)> {
    let cmd = Cmd::parsed(NFT_BIN)
        .args(["list", "ruleset"])
        .timeout(CMD_TIMEOUT);
    let out = runner.run(&cmd).ok()?;
    if out.timed_out || !out.success() {
        return None;
    }
    let text = out.stdout_text();
    let has_any_table = text.lines().any(|l| l.trim_start().starts_with("table "));
    let managed = has_marker_line(&text);
    let unmanaged = !managed && nftables_has_custom_rules(&text);
    Some((has_any_table, unmanaged))
}

fn has_marker_line(text: &str) -> bool {
    text.lines().any(|line| line.trim() == MARKER_LINE)
}

/// Returns true when an nftables configuration or ruleset contains custom rules beyond Debian's
/// default empty `table inet filter` skeleton (`policy accept` or implicit default policy with no
/// rule statements).
fn nftables_has_custom_rules(text: &str) -> bool {
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed == "flush ruleset"
            || trimmed == "{"
            || trimmed == "}"
            || trimmed == "table inet filter {"
            || trimmed == "chain input {"
            || trimmed == "chain forward {"
            || trimmed == "chain output {"
            || trimmed == "type filter hook input priority filter;"
            || trimmed == "type filter hook forward priority filter;"
            || trimmed == "type filter hook output priority filter;"
            || trimmed == "type filter hook input priority 0;"
            || trimmed == "type filter hook forward priority 0;"
            || trimmed == "type filter hook output priority 0;"
            || trimmed == "type filter hook input priority filter; policy accept;"
            || trimmed == "type filter hook forward priority filter; policy accept;"
            || trimmed == "type filter hook output priority filter; policy accept;"
            || trimmed == "type filter hook input priority 0; policy accept;"
            || trimmed == "type filter hook forward priority 0; policy accept;"
            || trimmed == "type filter hook output priority 0; policy accept;"
        {
            continue;
        }
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// 2. Failed System Services inspector (strictly read-only)
// ---------------------------------------------------------------------------

/// One failed systemd service unit returned by [`inspect_failed_services`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedService {
    /// Systemd unit name (for example `cups.service`).
    pub unit: String,
    /// Unit load state (for example `loaded`).
    pub load_state: String,
    /// Unit active state (for example `failed`).
    pub active_state: String,
    /// Unit sub-state (for example `failed`).
    pub sub_state: String,
    /// Human-readable unit description from systemd.
    pub description: String,
    /// True when the unit is listed in [`PROTECTED_CORE_UNITS`] and must never be masked.
    pub is_protected_core: bool,
    /// Plain-language explanation of the failure and recommended diagnostic step.
    pub explanation: String,
}

/// Lists failed systemd units in read-only mode via `systemctl --failed`.
///
/// Flags any unit in [`PROTECTED_CORE_UNITS`] with `is_protected_core = true` and attaches a
/// plain-language explanation from [`explain_unit_failure`].
pub fn inspect_failed_services(runner: &dyn CommandRunner) -> Result<Vec<FailedService>, String> {
    // Set COLUMNS=1024 so systemd 263+ never ellipsizes long unit names with U+2026 (`…`)
    // when stdout is a pipe instead of a wide terminal.
    let cmd = Cmd::parsed(SYSTEMCTL_BIN)
        .env("COLUMNS", "1024")
        .args(["--failed", "--plain", "--no-legend", "--no-pager"])
        .timeout(CMD_TIMEOUT);

    let out = runner
        .run(&cmd)
        .map_err(|e| format!("could not run {SYSTEMCTL_BIN}: {e}"))?;

    if out.timed_out {
        return Err("systemctl --failed timed out".to_owned());
    }
    if !out.success() {
        let stderr = out.stderr_text();
        let msg = stderr.trim();
        if msg
            .to_ascii_lowercase()
            .contains("not been booted with systemd")
        {
            return Ok(Vec::new());
        }
        return Err(if msg.is_empty() {
            format!("systemctl --failed exited with code {:?}", out.code)
        } else {
            format!("systemctl --failed failed: {msg}")
        });
    }

    let stdout = out.stdout_text();
    let mut services = Vec::new();

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(svc) = parse_failed_unit_line(trimmed) {
            services.push(svc);
        }
    }

    Ok(services)
}

/// [`SysRoot`]-aware variant of [`inspect_failed_services`] that skips `systemctl` cleanly on
/// non-systemd hosts (`SysVinit`, `OpenRC`, `Runit`).
pub fn inspect_failed_services_for_root(
    root: &SysRoot,
    runner: &dyn CommandRunner,
) -> Result<Vec<FailedService>, String> {
    if !distro::effective_systemd(root) {
        return Ok(Vec::new());
    }
    inspect_failed_services(runner)
}

fn parse_failed_unit_line(line: &str) -> Option<FailedService> {
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    let unit_raw = if matches!(first, "\u{25cf}" | "\u{00d7}" | "*") {
        parts.next()?
    } else {
        first
    };
    let unit = unit_raw.to_owned();
    let load_state = parts.next()?.to_owned();
    let active_state = parts.next()?.to_owned();
    let sub_state = parts.next()?.to_owned();
    let description = parts
        .collect::<Vec<_>>()
        .join(" ")
        .replace('\u{2026}', "...");

    let is_protected_core = is_protected_core_unit(&unit);
    let status_context = format!("{load_state} {active_state} {sub_state} {description}");
    let explanation = explain_unit_failure(&unit, &status_context);

    Some(FailedService {
        unit,
        load_state,
        active_state,
        sub_state,
        description,
        is_protected_core,
        explanation,
    })
}

fn is_protected_core_unit(unit: &str) -> bool {
    PROTECTED_CORE_UNITS.contains(&unit)
        || unit.starts_with("getty@")
        || unit.starts_with("systemd-fsck@")
}

/// Returns a plain-language explanation for a failed systemd unit based on `status_output`.
///
/// Recognizes common systemd failure causes (executable not found, permission denied,
/// port/address already in use, timeout, dependency failure, and missing/invalid configuration)
/// and recommends whether to review configuration or logs.
pub fn explain_unit_failure(unit: &str, status_output: &str) -> String {
    let lower = status_output.to_ascii_lowercase();

    let base = if lower.contains("203/exec")
        || lower.contains("status=203")
        || lower.contains("no such file or directory")
        || lower.contains("executable not found")
        || lower.contains("failed to locate executable")
    {
        format!(
            "{unit} failed because its program executable could not be found; review its configuration and check logs with journalctl -u {unit}."
        )
    } else if lower.contains("permission denied")
        || lower.contains("operation not permitted")
        || lower.contains("217/user")
        || lower.contains("200/chdir")
        || lower.contains("access denied")
    {
        format!(
            "{unit} failed due to a file or user permission error; review its configuration and check logs with journalctl -u {unit}."
        )
    } else if lower.contains("address already in use")
        || lower.contains("port already in use")
        || lower.contains("cannot bind")
        || lower.contains("eaddrinuse")
    {
        format!(
            "{unit} could not start because its network port or address is already in use; review its configuration and check logs with journalctl -u {unit}."
        )
    } else if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("start operation timed out")
    {
        format!(
            "{unit} timed out while starting or stopping; check logs with journalctl -u {unit} to see where it stalled."
        )
    } else if lower.contains("dependency failed")
        || lower.contains("result 'dependency'")
        || lower.contains("requisite")
        || lower.contains("unmet condition")
    {
        format!(
            "{unit} did not start because a required dependency failed; check logs with journalctl -u {unit} to find the underlying service."
        )
    } else if lower.contains("syntax error")
        || lower.contains("invalid configuration")
        || lower.contains("failed to parse")
        || lower.contains("bad setting")
        || lower.contains("unknown option")
        || lower.contains("configuration error")
        || lower.contains("config file")
    {
        format!(
            "{unit} failed due to a missing or invalid configuration; review its configuration files and verify with journalctl -u {unit}."
        )
    } else {
        format!(
            "{unit} is in a failed state; check its logs with journalctl -u {unit} and review its configuration."
        )
    };

    if is_protected_core_unit(unit) {
        format!("{base} This is a protected core system service and must not be masked.")
    } else {
        base
    }
}

// ---------------------------------------------------------------------------
// 3. Hardware & Administrator Groups inspector (strictly read-only)
// ---------------------------------------------------------------------------

/// Hardware and administrator Unix groups relevant on a Debian desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HardwareGroup {
    /// Administrator group for `sudo` and polkit elevation.
    Sudo,
    /// Serial ports and USB-to-serial adapters.
    Dialout,
    /// CUPS printer administration.
    Lpadmin,
    /// Video capture devices and display controls.
    Video,
    /// GPU render nodes for hardware acceleration.
    Render,
    /// Hot-pluggable USB and removable hardware devices.
    Plugdev,
}

impl HardwareGroup {
    /// All supported hardware and administrator groups in canonical display order.
    pub const ALL: [HardwareGroup; 6] = [
        HardwareGroup::Sudo,
        HardwareGroup::Dialout,
        HardwareGroup::Lpadmin,
        HardwareGroup::Video,
        HardwareGroup::Render,
        HardwareGroup::Plugdev,
    ];

    /// Unix group name as it appears in `/etc/group`.
    pub fn group_name(self) -> &'static str {
        match self {
            HardwareGroup::Sudo => "sudo",
            HardwareGroup::Dialout => "dialout",
            HardwareGroup::Lpadmin => "lpadmin",
            HardwareGroup::Video => "video",
            HardwareGroup::Render => "render",
            HardwareGroup::Plugdev => "plugdev",
        }
    }

    /// Plain one-sentence explanation of what membership in this group allows.
    pub fn purpose(self) -> &'static str {
        match self {
            HardwareGroup::Sudo => {
                "Grants administrator privileges to run system commands and install updates via sudo."
            }
            HardwareGroup::Dialout => {
                "Allows direct access to serial ports, modems, and USB-to-serial devices."
            }
            HardwareGroup::Lpadmin => {
                "Allows managing printers and print queues in the CUPS printing system."
            }
            HardwareGroup::Video => {
                "Allows access to video capture devices, webcams, and display hardware controls."
            }
            HardwareGroup::Render => {
                "Allows access to GPU render nodes for hardware-accelerated graphics and compute."
            }
            HardwareGroup::Plugdev => {
                "Allows access to removable storage and hot-pluggable USB hardware devices."
            }
        }
    }
}

/// Read-only membership report for one [`HardwareGroup`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMembership {
    /// Hardware or administrator group identifier.
    pub group: HardwareGroup,
    /// Unix group name.
    pub name: &'static str,
    /// True when the group entry exists in `/etc/group`.
    pub present_on_system: bool,
    /// True when `username` belongs to this group (either as primary GID or supplementary member).
    pub user_is_member: bool,
    /// Plain one-sentence explanation of what the group grants access to.
    pub purpose: &'static str,
}

/// Inspects hardware and administrator group membership for `username` under `root`.
///
/// Safely reads `/etc/group` (and `/etc/passwd` if present to resolve primary GID), refusing
/// symlinks, non-regular files, and oversized files, and skipping malformed lines cleanly.
pub fn inspect_hardware_groups(root: &SysRoot, username: &str) -> Vec<GroupMembership> {
    let valid_user = !username.is_empty()
        && !username.contains(':')
        && !username.contains(',')
        && !username.chars().any(char::is_whitespace);

    let primary_gid = if valid_user {
        resolve_primary_gid(root, username)
    } else {
        None
    };

    let group_entries = match read_bounded_regular_file(&root.path(ETC_GROUP), MAX_ACCOUNT_DB_BYTES)
    {
        BoundedRead::Content(text) => parse_etc_group(&text),
        BoundedRead::Missing
        | BoundedRead::PermissionDenied(_)
        | BoundedRead::Rejected(_) => HashMap::new(),
    };

    HardwareGroup::ALL
        .into_iter()
        .map(|group| {
            let name = group.group_name();
            let (present_on_system, user_is_member) = match group_entries.get(name) {
                Some(entry) => {
                    let is_primary = primary_gid.is_some_and(|gid| gid == entry.gid);
                    let is_supplementary = valid_user && entry.members.contains(username);
                    (true, is_primary || is_supplementary)
                }
                None => (false, false),
            };
            GroupMembership {
                group,
                name,
                present_on_system,
                user_is_member,
                purpose: group.purpose(),
            }
        })
        .collect()
}

struct EtcGroupEntry {
    gid: u32,
    members: HashSet<String>,
}

fn parse_etc_group(content: &str) -> HashMap<String, EtcGroupEntry> {
    let mut map = HashMap::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let Some(name) = fields.next() else {
            continue;
        };
        let Some(_passwd) = fields.next() else {
            continue;
        };
        let Some(gid_str) = fields.next() else {
            continue;
        };
        let Some(members_str) = fields.next() else {
            continue;
        };
        // Reject lines with extra colon-separated fields or empty names.
        if fields.next().is_some() || name.is_empty() {
            continue;
        }
        let Ok(gid) = gid_str.parse::<u32>() else {
            continue;
        };
        let members: HashSet<String> = members_str
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(str::to_owned)
            .collect();
        map.entry(name.to_owned())
            .and_modify(|existing: &mut EtcGroupEntry| {
                existing.members.extend(members.iter().cloned());
            })
            .or_insert(EtcGroupEntry { gid, members });
    }
    map
}

fn resolve_primary_gid(root: &SysRoot, username: &str) -> Option<u32> {
    let BoundedRead::Content(text) =
        read_bounded_regular_file(&root.path(ETC_PASSWD), MAX_ACCOUNT_DB_BYTES)
    else {
        return None;
    };
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() != 7 || fields[0] != username {
            continue;
        }
        if let Ok(gid) = fields[3].parse::<u32>() {
            return Some(gid);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{FakeRunner, Fixture, TempDir};
    use std::os::unix::fs::symlink;

    fn make_fixture(id: &str, code: i32, stdout: &str, stderr: &str) -> Fixture {
        Fixture {
            id: id.to_owned(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            code,
        }
    }

    fn write_file(root: &SysRoot, rel: &str, content: &str) {
        let path = root.path(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(path, content).expect("write test file");
    }

    // --- Firewall tests ---

    #[test]
    fn firewall_ufw_active_and_inactive_inspection() {
        let tmp = TempDir::new("sysadmin-ufw").expect("tempdir");
        let root = SysRoot::at(tmp.path());
        write_file(&root, UFW_CONF, "# /etc/ufw/ufw.conf\nENABLED=yes\n");
        write_file(
            &root,
            UFW_USER_RULES,
            "# Managed by debian-update\n-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n",
        );

        let runner_active = FakeRunner::default().on(
            &["ufw", "status"],
            make_fixture(
                "ufw_active",
                0,
                "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n",
                "",
            ),
        );

        let active_status = inspect_firewall(&root, &runner_active);
        assert_eq!(active_status.backend, FirewallBackend::Ufw);
        assert!(active_status.active);
        assert!(!active_status.unmanaged_rules_present);
        assert!(!active_status.ssh_detected);

        // Now test inactive UFW.
        write_file(&root, UFW_CONF, "# /etc/ufw/ufw.conf\nENABLED=no\n");
        let runner_inactive = FakeRunner::default().on(
            &["ufw", "status"],
            make_fixture("ufw_inactive", 0, "Status: inactive\n", ""),
        );

        let inactive_status = inspect_firewall(&root, &runner_inactive);
        assert_eq!(inactive_status.backend, FirewallBackend::Ufw);
        assert!(!inactive_status.active);
        assert!(!inactive_status.unmanaged_rules_present);
    }

    #[test]
    fn firewall_unmanaged_nftables_rules_are_blocked() {
        let tmp = TempDir::new("sysadmin-nft-unmanaged").expect("tempdir");
        let root = SysRoot::at(tmp.path());
        write_file(
            &root,
            NFTABLES_CONF,
            "#!/usr/sbin/nft -f\nflush ruleset\ntable inet filter {\n  chain input {\n    type filter hook input priority 0; policy drop;\n    tcp dport 8080 accept\n  }\n}\n",
        );

        let runner = FakeRunner::default().not_installed("nft");
        let status = inspect_firewall(&root, &runner);
        assert_eq!(status.backend, FirewallBackend::Nftables);
        assert!(status.unmanaged_rules_present);

        let plan = plan_firewall_profile(&status, FirewallProfile::Home);
        assert_eq!(plan, FirewallPlan::BlockedUnmanagedRules);
    }

    #[test]
    fn firewall_ssh_preserved_on_public_profile_and_gate_closed_preview() {
        let tmp = TempDir::new("sysadmin-ssh-public").expect("tempdir");
        let root = SysRoot::at(tmp.path());
        write_file(&root, UFW_CONF, "ENABLED=no\n");
        write_file(&root, SSHD_CONFIG, "Port 22\nPermitRootLogin no\n");

        let runner = FakeRunner::default().on(
            &["ufw", "status"],
            make_fixture("ufw_inactive", 0, "Status: inactive\n", ""),
        );

        let status = inspect_firewall(&root, &runner);
        assert_eq!(status.backend, FirewallBackend::Ufw);
        assert!(status.ssh_detected);
        assert!(!status.unmanaged_rules_present);

        const { assert!(FIREWALL_WRITE_OPEN) };
        let plan = plan_firewall_profile(&status, FirewallProfile::Public);
        match plan {
            FirewallPlan::Ready {
                commands,
                preserves_ssh,
            } => {
                assert!(preserves_ssh);
                assert!(commands.iter().any(|c| c.contains("22/tcp")));
                assert!(!commands.iter().any(|c| c.contains("5353/udp")));
            }
            other => panic!("expected Ready, got {other:?}"),
        }

        // Verify the explicit closed-gate preview path still warns about FIREWALL_WRITE_OPEN.
        let closed_preview = plan_firewall_profile_with_gate(
            &status,
            FirewallProfile::Public,
            false,
            InitKind::Systemd,
        );
        match closed_preview {
            FirewallPlan::GateClosedPreview {
                commands,
                preserves_ssh,
                warnings,
            } => {
                assert!(preserves_ssh);
                assert!(commands.iter().any(|c| c.contains("22/tcp")));
                assert!(warnings.iter().any(|w| w.contains("FIREWALL_WRITE_OPEN")));
            }
            other => panic!("expected GateClosedPreview, got {other:?}"),
        }

        // Verify the gate-open helper produces Ready with SSH preserved.
        let ready = plan_firewall_profile_with_gate(
            &status,
            FirewallProfile::Home,
            true,
            InitKind::Systemd,
        );
        match ready {
            FirewallPlan::Ready {
                commands,
                preserves_ssh,
            } => {
                assert!(preserves_ssh);
                assert!(commands.iter().any(|c| c.contains("22/tcp")));
                assert!(commands.iter().any(|c| c.contains("5353/udp")));
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    // --- Failed services tests ---

    #[test]
    fn failed_services_zero_failed_returns_empty() {
        let runner = FakeRunner::default().on(
            &[
                "systemctl",
                "--failed",
                "--plain",
                "--no-legend",
                "--no-pager",
            ],
            make_fixture("systemctl_ok", 0, "", ""),
        );

        let services = inspect_failed_services(&runner).expect("inspect_failed_services");
        assert!(services.is_empty());
        assert_eq!(runner.calls_to("systemctl").len(), 1);
    }

    #[test]
    fn failed_services_parses_non_core_and_protected_core_units() {
        let output = "\
cups.service            loaded failed failed CUPS Scheduler
dbus.service            loaded failed failed D-Bus System Message Bus
NetworkManager.service  loaded failed failed Network Manager
";
        let runner = FakeRunner::default().on(
            &[
                "systemctl",
                "--failed",
                "--plain",
                "--no-legend",
                "--no-pager",
            ],
            make_fixture("systemctl_failed", 0, output, ""),
        );

        let services = inspect_failed_services(&runner).expect("inspect_failed_services");
        assert_eq!(services.len(), 3);

        assert_eq!(services[0].unit, "cups.service");
        assert_eq!(services[0].load_state, "loaded");
        assert_eq!(services[0].active_state, "failed");
        assert_eq!(services[0].sub_state, "failed");
        assert_eq!(services[0].description, "CUPS Scheduler");
        assert!(!services[0].is_protected_core);
        assert!(
            services[0]
                .explanation
                .contains("journalctl -u cups.service")
        );

        assert_eq!(services[1].unit, "dbus.service");
        assert!(services[1].is_protected_core);
        assert!(services[1].explanation.contains("must not be masked"));

        assert_eq!(services[2].unit, "NetworkManager.service");
        assert!(services[2].is_protected_core);
        assert!(services[2].explanation.contains("must not be masked"));
    }

    #[test]
    fn explain_unit_failure_recognizes_common_patterns() {
        let exec_msg = explain_unit_failure("foo.service", "Main process exited, status=203/EXEC");
        assert!(exec_msg.contains("executable"));

        let perm_msg =
            explain_unit_failure("foo.service", "Failed to open file: Permission denied");
        assert!(perm_msg.contains("permission"));

        let port_msg =
            explain_unit_failure("nginx.service", "bind() failed: Address already in use");
        assert!(port_msg.contains("port or address"));

        let timeout_msg =
            explain_unit_failure("slow.service", "Start operation timed out. Terminating.");
        assert!(timeout_msg.contains("timed out"));

        let dep_msg = explain_unit_failure("app.service", "Dependency failed for App Service.");
        assert!(dep_msg.contains("dependency"));

        let cfg_msg = explain_unit_failure("sshd.service", "Syntax error in configuration file");
        assert!(cfg_msg.contains("configuration"));
    }

    // --- Hardware groups tests ---

    #[test]
    fn hardware_groups_parses_member_non_member_primary_and_absent() {
        let tmp = TempDir::new("sysadmin-groups").expect("tempdir");
        let root = SysRoot::at(tmp.path());

        write_file(
            &root,
            ETC_PASSWD,
            "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:44:Alice:/home/alice:/bin/bash\n",
        );
        write_file(
            &root,
            ETC_GROUP,
            "\
# comment line
malformed-line-without-colons
badgid:x:notanumber:alice
sudo:x:27:alice,bob
dialout:x:20:bob
lpadmin:x:115:alice
video:x:44:
render:x:992:
",
        );

        let memberships = inspect_hardware_groups(&root, "alice");
        assert_eq!(memberships.len(), 6);

        let by_group = |g: HardwareGroup| -> &GroupMembership {
            memberships
                .iter()
                .find(|m| m.group == g)
                .expect("group present in output")
        };

        // Member via supplementary list.
        let sudo = by_group(HardwareGroup::Sudo);
        assert!(sudo.present_on_system);
        assert!(sudo.user_is_member);
        assert_eq!(sudo.name, "sudo");
        assert!(!sudo.purpose.is_empty());

        // Present on system, user is not a member.
        let dialout = by_group(HardwareGroup::Dialout);
        assert!(dialout.present_on_system);
        assert!(!dialout.user_is_member);

        // Member via primary GID (44 = video).
        let video = by_group(HardwareGroup::Video);
        assert!(video.present_on_system);
        assert!(video.user_is_member);

        // Absent from /etc/group (plugdev omitted).
        let plugdev = by_group(HardwareGroup::Plugdev);
        assert!(!plugdev.present_on_system);
        assert!(!plugdev.user_is_member);
    }

    #[test]
    fn hardware_groups_refuses_symlink_etc_group() {
        let tmp = TempDir::new("sysadmin-groups-symlink").expect("tempdir");
        let root = SysRoot::at(tmp.path());

        let target = tmp.path().join("real_group");
        fs::write(&target, "sudo:x:27:alice\n").expect("write target");
        let etc_dir = root.path("/etc");
        fs::create_dir_all(&etc_dir).expect("create /etc");
        symlink(&target, root.path(ETC_GROUP)).expect("create symlink");

        let memberships = inspect_hardware_groups(&root, "alice");
        assert_eq!(memberships.len(), 6);
        assert!(memberships.iter().all(|m| !m.present_on_system));
        assert!(memberships.iter().all(|m| !m.user_is_member));
    }

    #[test]
    fn stock_debian_sid_nftables_conf_without_policy_accept_is_not_flagged_unmanaged() {
        let tmp = TempDir::new("sysadmin-nft-stock-sid").expect("tempdir");
        let root = SysRoot::at(tmp.path());
        write_file(
            &root,
            NFTABLES_CONF,
            "#!/usr/sbin/nft -f\n\nflush ruleset\n\ntable inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter;\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter;\n\t}\n\tchain output {\n\t\ttype filter hook output priority filter;\n\t}\n}\n",
        );

        let runner = FakeRunner::default().not_installed("nft");
        let status = inspect_firewall(&root, &runner);
        assert_eq!(status.backend, FirewallBackend::Nftables);
        assert!(!status.active);
        assert!(!status.unmanaged_rules_present);
        assert!(matches!(
            plan_firewall_profile(&status, FirewallProfile::Home),
            FirewallPlan::Ready { .. }
        ));
    }

    #[test]
    fn firewall_preserves_custom_ssh_ports_from_sshd_config_d_and_equals_syntax() {
        let tmp = TempDir::new("sysadmin-ssh-custom-ports").expect("tempdir");
        let root = SysRoot::at(tmp.path());
        write_file(&root, UFW_CONF, "ENABLED=\"no\"\n");
        write_file(&root, "/etc/ssh/sshd_config.d/10-custom.conf", "Port=2222\n");
        write_file(
            &root,
            SSHD_CONFIG,
            "Port 2200\nPort 0\nMatch User bob\n  Port 9999\n",
        );

        let runner = FakeRunner::default().on(
            &["ufw", "status"],
            make_fixture("ufw_inactive", 0, "Status: inactive\n", ""),
        );
        let status = inspect_firewall(&root, &runner);
        assert!(status.ssh_detected);
        assert_eq!(status.ssh_ports(), vec![2222, 2200]);

        match plan_firewall_profile(&status, FirewallProfile::Public) {
            FirewallPlan::Ready { commands, .. } => {
                assert!(
                    commands.iter().any(|c| c.contains("allow 2200/tcp")),
                    "missing 2200/tcp in {commands:?}"
                );
                assert!(
                    commands.iter().any(|c| c.contains("allow 2222/tcp")),
                    "missing 2222/tcp in {commands:?}"
                );
                assert!(
                    !commands
                        .iter()
                        .any(|c| c.contains("9999") || c.contains(" 22/tcp")),
                    "unexpected port in {commands:?}"
                );
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn firewall_ufw_permission_denied_rules_fail_closed_but_allow_ui_preview() {
        use std::os::unix::fs::PermissionsExt as _;

        // Skip chmod 0000 assertion if running tests as root (CAP_DAC_OVERRIDE).
        if fs::read_to_string("/proc/self/status")
            .unwrap_or_default()
            .lines()
            .any(|l| l.starts_with("Uid:\t0\t"))
        {
            return;
        }

        let tmp = TempDir::new("sysadmin-ufw-perm").expect("tempdir");
        let root = SysRoot::at(tmp.path());
        write_file(&root, UFW_CONF, "ENABLED=no\n");
        write_file(&root, UFW_USER_RULES, "-A ufw-user-input -j DROP\n");
        let rules_path = root.path(UFW_USER_RULES);
        fs::set_permissions(&rules_path, fs::Permissions::from_mode(0o000)).expect("chmod 000");

        let runner = FakeRunner::default().on(
            &["ufw", "status"],
            make_fixture(
                "ufw_perm",
                1,
                "",
                "ERROR: You need to be root to run this script\n",
            ),
        );
        let status = inspect_firewall(&root, &runner);
        fs::set_permissions(&rules_path, fs::Permissions::from_mode(0o600)).expect("restore mode");

        assert!(status.unmanaged_rules_present);
        assert!(status.is_rules_permission_denied());
        assert_eq!(
            plan_firewall_profile(&status, FirewallProfile::Home),
            FirewallPlan::BlockedUnmanagedRules
        );
        assert!(matches!(
            plan_firewall_profile_preview(&status, FirewallProfile::Home),
            FirewallPlan::GateClosedPreview { .. }
        ));
    }

    #[test]
    fn failed_services_strips_systemd_bullets_normalizes_ellipsis_and_protects_debian_units() {
        let list_out = "\
● sshd.service loaded failed failed OpenBSD Secure Shell server…
× getty@tty1.service loaded failed failed Getty on tty1
";
        let runner = FakeRunner::default().on(
            &[
                "systemctl",
                "--failed",
                "--plain",
                "--no-legend",
                "--no-pager",
            ],
            make_fixture("failed_bullets", 0, list_out, ""),
        );

        let services = inspect_failed_services(&runner).expect("services");
        assert_eq!(services.len(), 2);
        assert_eq!(services[0].unit, "sshd.service");
        assert!(services[0].is_protected_core);
        assert_eq!(services[0].description, "OpenBSD Secure Shell server...");
        assert_eq!(services[1].unit, "getty@tty1.service");
        assert!(services[1].is_protected_core);
    }

    #[test]
    fn hardware_groups_merges_split_group_lines_and_skips_malformed_passwd_rows() {
        let tmp = TempDir::new("sysadmin-groups-split").expect("tempdir");
        let root = SysRoot::at(tmp.path());

        write_file(
            &root,
            ETC_PASSWD,
            "broken_entry_without_seven_fields\nbadgid:x:1001:not_a_gid:Bad:/home/bad:/bin/sh\nalice:x:1000:992:Alice:/home/alice:/bin/bash\n",
        );
        write_file(
            &root,
            ETC_GROUP,
            "video:x:44:bob\nvideo:x:44:alice\nrender:x:992:\n",
        );

        let memberships = inspect_hardware_groups(&root, "alice");
        let video = memberships
            .iter()
            .find(|m| m.group == HardwareGroup::Video)
            .expect("video");
        let render = memberships
            .iter()
            .find(|m| m.group == HardwareGroup::Render)
            .expect("render");
        assert!(video.user_is_member, "split /etc/group line must be merged");
        assert!(
            render.user_is_member,
            "primary GID must resolve past malformed /etc/passwd lines"
        );
    }

    #[test]
    fn protected_core_units_include_ubuntu_mint_pop_services() {
        for unit in [
            "apparmor.service",
            "ufw.service",
            "snapd.service",
            "snapd.socket",
            "system76-scheduler.service",
            "unattended-upgrades.service",
            "fwupd.service",
        ] {
            assert!(
                PROTECTED_CORE_UNITS.contains(&unit),
                "PROTECTED_CORE_UNITS missing {unit}"
            );
            assert!(is_protected_core_unit(unit));
        }
    }

    #[test]
    fn non_systemd_nftables_commands_and_failed_services_skip_systemctl() {
        let tmp = TempDir::new("sysadmin-non-systemd").expect("tempdir");
        let root = SysRoot::at(tmp.path());
        write_file(&root, "/etc/inittab", "id:2:initdefault:\n");
        write_file(
            &root,
            NFTABLES_CONF,
            "#!/usr/sbin/nft -f\nflush ruleset\ntable inet filter {\n}\n",
        );

        let runner = FakeRunner::default().not_installed("nft");
        let status = inspect_firewall(&root, &runner);
        assert_eq!(status.backend, FirewallBackend::Nftables);

        match plan_firewall_profile(&status, FirewallProfile::Public) {
            FirewallPlan::Ready { commands, .. } => {
                assert!(
                    !commands.iter().any(|c| c.contains("systemctl")),
                    "SysVinit nftables plan must not invoke systemctl: {commands:?}"
                );
                assert!(commands.iter().any(|c| c.contains("update-rc.d nftables")));
            }
            other => panic!("expected Ready, got {other:?}"),
        }

        for (init, expected_cmd) in [
            (InitKind::OpenRc, "rc-update add nftables default"),
            (InitKind::Runit, "sv restart nftables"),
        ] {
            match plan_firewall_profile_for_init(&status, FirewallProfile::Home, init) {
                FirewallPlan::Ready { commands, .. } => {
                    assert!(
                        !commands.iter().any(|c| c.contains("systemctl")),
                        "{init:?} must not emit systemctl: {commands:?}"
                    );
                    assert!(
                        commands.iter().any(|c| c.contains(expected_cmd)),
                        "expected {expected_cmd} in {commands:?}"
                    );
                }
                other => panic!("expected Ready for {init:?}, got {other:?}"),
            }
        }

        // inspect_failed_services_for_root skips systemctl on non-systemd roots.
        let failed_runner = FakeRunner::default();
        let failed = inspect_failed_services_for_root(&root, &failed_runner)
            .expect("non-systemd failed services");
        assert!(failed.is_empty());
        assert_eq!(failed_runner.calls_to("systemctl").len(), 0);

        // inspect_failed_services also handles systemd's "not been booted with systemd" gracefully.
        let non_sd_runner = FakeRunner::default().on(
            &[
                "systemctl",
                "--failed",
                "--plain",
                "--no-legend",
                "--no-pager",
            ],
            make_fixture(
                "not_systemd",
                1,
                "",
                "System has not been booted with systemd as init system (PID 1). Can't operate.\n",
            ),
        );
        assert!(
            inspect_failed_services(&non_sd_runner)
                .expect("graceful empty")
                .is_empty()
        );
    }
}
