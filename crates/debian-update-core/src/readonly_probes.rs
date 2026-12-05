//! Opt-in least-privilege read-only diagnostic probe contract (`debian-update-probe`).
//!
//! Defines the 6 fixed read-only inspection categories that users may optionally grant
//! passwordless read access to (opt-in, default-deny), the root-owned allowlist config
//! (`/etc/debian-update/readonly-probes.json`), and the matching Polkit rules / policy XML
//! renderers.
//!
//! Hard red lines enforced by design:
//! - Zero arbitrary path operands (only the 6 fixed enum slugs).
//! - Zero private key reads (`*.key`, `MOK.priv`, `sbctl/keys/**/*.key`, `/etc/ssl/private`).
//! - Zero credential/secret/home reads (`/etc/shadow`, `/etc/sudoers*`, NetworkManager, WireGuard).
//! - Zero writes or system mutations (physically impossible in `/usr/libexec/debian-update-probe`).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde_json::{Map, Value};

use crate::sysroot::SysRoot;

/// Installed path of the dedicated strictly-read-only diagnostic probe binary.
pub const PROBE_BIN: &str = "/usr/libexec/debian-update-probe";

/// Root-owned canonical opt-in allowlist file (`0644 root:root`).
pub const CONFIG_PATH: &str = "/etc/debian-update/readonly-probes.json";

/// Managed Polkit rules file granting `polkit.Result.YES` strictly for user-selected probe IDs.
/// Prefixed `45-` so Polkit evaluates it BEFORE `50-debian-update.rules` (`AUTH_ADMIN_KEEP` for
/// mutating helper verbs). Removed completely when all categories are disabled or revoked.
pub const POLKIT_RULES_PATH: &str = "/etc/polkit-1/rules.d/45-debian-update-probes.rules";

/// Legacy rules path (`55-` sorted after `50-debian-update.rules`), cleaned up automatically.
pub const LEGACY_POLKIT_RULES_PATH: &str = "/etc/polkit-1/rules.d/55-debian-update-probes.rules";

/// Static Polkit action definitions for `/usr/libexec/debian-update-probe` (default `auth_admin_keep`).
pub const POLKIT_POLICY_PATH: &str =
    "/usr/share/polkit-1/actions/org.norse.debian-update-probe.policy";

/// Maximum accepted size for [`CONFIG_PATH`] (8 KiB).
pub const MAX_CONFIG_BYTES: u64 = 8 * 1024;

/// Fixed allowlisted read-only diagnostic probe categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProbeCategory {
    /// ESP mount/free space, Limine config & BLAKE2b hashes, shadowing files, GRUB menu lifeline.
    BootloaderEsp,
    /// Snapper Btrfs snapshots, Snapper config subvolume path, root-owned APT txlog.
    Snapshots,
    /// Missing hardware firmware blob names extracted from kernel ring buffer / boot journal.
    KernelLogs,
    /// Firewall active/unmanaged summary from UFW / live nftables ruleset (never raw IPs/rules).
    Firewall,
    /// BitLocker/ESP check, EAC staged boot entry, TPM2 event log, LUKS PCR options, key existence boolean.
    SecurebootEac,
    /// Outdated running services & CPU microcode revision via `needrestart -b`.
    Needrestart,
}

impl ProbeCategory {
    /// Every supported read-only probe category in canonical display order.
    pub const ALL: [ProbeCategory; 6] = [
        ProbeCategory::BootloaderEsp,
        ProbeCategory::Snapshots,
        ProbeCategory::KernelLogs,
        ProbeCategory::Firewall,
        ProbeCategory::SecurebootEac,
        ProbeCategory::Needrestart,
    ];

    /// Stable kebab-case CLI slug passed as `argv[1]` to [`PROBE_BIN`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ProbeCategory::BootloaderEsp => "bootloader-esp",
            ProbeCategory::Snapshots => "snapshots",
            ProbeCategory::KernelLogs => "kernel-logs",
            ProbeCategory::Firewall => "firewall",
            ProbeCategory::SecurebootEac => "secureboot-eac",
            ProbeCategory::Needrestart => "needrestart",
        }
    }

    /// Parses a kebab-case slug into a [`ProbeCategory`].
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "bootloader-esp" => Some(Self::BootloaderEsp),
            "snapshots" => Some(Self::Snapshots),
            "kernel-logs" => Some(Self::KernelLogs),
            "firewall" => Some(Self::Firewall),
            "secureboot-eac" => Some(Self::SecurebootEac),
            "needrestart" => Some(Self::Needrestart),
            _ => None,
        }
    }

    /// Canonical Polkit action ID for this probe category.
    #[must_use]
    pub const fn polkit_action_id(self) -> &'static str {
        match self {
            ProbeCategory::BootloaderEsp => "org.norse.debian-update.probe.bootloader-esp",
            ProbeCategory::Snapshots => "org.norse.debian-update.probe.snapshots",
            ProbeCategory::KernelLogs => "org.norse.debian-update.probe.kernel-logs",
            ProbeCategory::Firewall => "org.norse.debian-update.probe.firewall",
            ProbeCategory::SecurebootEac => "org.norse.debian-update.probe.secureboot-eac",
            ProbeCategory::Needrestart => "org.norse.debian-update.probe.needrestart",
        }
    }

    /// Plain-language title shown in the opt-in checklist UI.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            ProbeCategory::BootloaderEsp => "Bootloader, ESP & BLAKE2b integrity",
            ProbeCategory::Snapshots => "Snapper snapshots & update log",
            ProbeCategory::KernelLogs => "Missing hardware firmware (kernel log)",
            ProbeCategory::Firewall => "Firewall status (UFW / nftables)",
            ProbeCategory::SecurebootEac => "Secure Boot, BitLocker & EAC readiness",
            ProbeCategory::Needrestart => "Services & CPU microcode (needrestart)",
        }
    }

    /// Concise disclosure of what this probe reads (and why it increases safety).
    #[must_use]
    pub const fn disclosure(self) -> &'static str {
        match self {
            ProbeCategory::BootloaderEsp => {
                "Reads /boot/efi free space, limine.conf, BLAKE2b-512 hashes, and GRUB menu titles so hash drift or low ESP space is caught before reboot."
            }
            ProbeCategory::Snapshots => {
                "Reads Snapper snapshot list and update history so rollback safety and snapshot boot locks stay accurate."
            }
            ProbeCategory::KernelLogs => {
                "Extracts only missing firmware blob names from kernel boot logs without adding your account to adm/systemd-journal."
            }
            ProbeCategory::Firewall => {
                "Reads active/unmanaged summary from UFW and nftables (never exposes raw rules or IP addresses) to avoid false lockouts."
            }
            ProbeCategory::SecurebootEac => {
                "Checks ESP for Windows Boot Manager (BitLocker risk), EAC boot entry, TPM2 event log, and key existence booleans (never reads private keys)."
            }
            ProbeCategory::Needrestart => {
                "Runs needrestart -b to alert when updated security libraries or CPU microcode need a restart."
            }
        }
    }
}

/// Canonical opt-in allowlist stored at [`CONFIG_PATH`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProbePolicyConfig {
    /// Enabled read-only probe categories (empty by default).
    pub enabled: BTreeSet<ProbeCategory>,
}

impl ProbePolicyConfig {
    /// Creates a policy with every category enabled.
    #[must_use]
    pub fn all_enabled() -> Self {
        Self {
            enabled: ProbeCategory::ALL.into_iter().collect(),
        }
    }

    /// Returns `true` when `cat` is opted in.
    #[must_use]
    pub fn is_enabled(&self, cat: ProbeCategory) -> bool {
        self.enabled.contains(&cat)
    }

    /// Returns `true` when zero categories are enabled.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.enabled.is_empty()
    }

    /// Parses a comma-separated list of category slugs (`"none"` or `""` yields empty set).
    pub fn parse_csv(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            return Ok(Self::default());
        }
        let mut enabled = BTreeSet::new();
        for part in trimmed.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            let cat = ProbeCategory::parse(p)
                .ok_or_else(|| format!("Unknown read-only probe category {p:?}."))?;
            enabled.insert(cat);
        }
        Ok(Self { enabled })
    }

    /// Formats enabled categories as canonical comma-separated slugs (or `"none"` if empty).
    #[must_use]
    pub fn to_csv(&self) -> String {
        if self.enabled.is_empty() {
            return "none".to_owned();
        }
        self.enabled
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Parses JSON bytes from [`CONFIG_PATH`], ignoring unknown entries safely.
    pub fn parse_json(bytes: &[u8]) -> Result<Self, String> {
        let val: Value =
            serde_json::from_slice(bytes).map_err(|e| format!("Invalid probe config JSON: {e}"))?;
        let obj = val
            .as_object()
            .ok_or_else(|| "Probe config JSON root must be an object.".to_owned())?;
        let mut enabled = BTreeSet::new();
        if let Some(arr) = obj.get("enabled").and_then(Value::as_array) {
            for item in arr {
                if let Some(slug) = item.as_str()
                    && let Some(cat) = ProbeCategory::parse(slug)
                {
                    enabled.insert(cat);
                }
            }
        }
        Ok(Self { enabled })
    }

    /// Serializes this allowlist to deterministic pretty JSON for [`CONFIG_PATH`].
    #[must_use]
    pub fn render_config_json(&self) -> String {
        let mut map = Map::new();
        map.insert("schema_version".to_owned(), Value::from(1u64));
        let arr: Vec<Value> = self
            .enabled
            .iter()
            .map(|c| Value::String(c.as_str().to_owned()))
            .collect();
        map.insert("enabled".to_owned(), Value::Array(arr));
        let mut out = serde_json::to_string_pretty(&Value::Object(map))
            .unwrap_or_else(|_| "{\"schema_version\":1,\"enabled\":[]}".to_owned());
        out.push('\n');
        out
    }

    /// Renders `/etc/polkit-1/rules.d/45-debian-update-probes.rules` for the enabled categories,
    /// or `None` when no categories are enabled (caller removes the rules file).
    #[must_use]
    pub fn render_polkit_rules(&self) -> Option<String> {
        if self.enabled.is_empty() {
            return None;
        }
        let mut entries = String::new();
        for cat in &self.enabled {
            entries.push_str(&format!("        \"{}\": true,\n", cat.polkit_action_id()));
        }
        Some(format!(
            "// Managed by debian-update (opt-in passwordless read-only diagnostic probes).\n\
             // Only applies to active, local users in the 'sudo' group for strictly read-only\n\
             // /usr/libexec/debian-update-probe queries. All writes still require auth_admin_keep.\n\
             polkit.addRule(function(action, subject) {{\n\
                 var allowed = {{\n\
             {entries}\
                 }};\n\
                 if (allowed[action.id] === true) {{\n\
                     if (subject.active && subject.local && subject.isInGroup(\"sudo\")) {{\n\
                         return polkit.Result.YES;\n\
                     }}\n\
                     return polkit.Result.NO;\n\
                 }}\n\
             }});\n"
        ))
    }
}

/// Loads [`CONFIG_PATH`] unprivileged (bounded, symlink-refusing), failing closed to empty set.
#[must_use]
pub fn load_from_root(root: &SysRoot) -> ProbePolicyConfig {
    let path = root.path(CONFIG_PATH);
    let Ok(bytes) = read_regular_bounded(&path, MAX_CONFIG_BYTES) else {
        return ProbePolicyConfig::default();
    };
    ProbePolicyConfig::parse_json(&bytes).unwrap_or_default()
}

/// Loads [`CONFIG_PATH`] with strict root-ownership & mode verification (`uid == 0`, not group/world
/// writable, regular non-symlink file) for in-binary belt-and-suspenders enforcement inside
/// `/usr/libexec/debian-update-probe`.
pub fn load_verified_root_owned(
    root: &SysRoot,
    require_uid_zero: bool,
) -> Result<ProbePolicyConfig, String> {
    let path = root.path(CONFIG_PATH);
    let meta = fs::symlink_metadata(&path)
        .map_err(|e| format!("Read-only probe config missing or unreadable ({}): {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("Refusing symlink or non-regular read-only probe config.".to_owned());
    }
    if require_uid_zero && meta.uid() != 0 {
        return Err(format!(
            "Refusing read-only probe config not owned by root (uid={}).",
            meta.uid()
        ));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(format!(
            "Refusing group/world-writable read-only probe config (mode={:o}).",
            meta.mode() & 0o777
        ));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err("Read-only probe config exceeds 8 KiB limit.".to_owned());
    }
    let bytes = read_regular_bounded(&path, MAX_CONFIG_BYTES)?;
    ProbePolicyConfig::parse_json(&bytes)
}

fn read_regular_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("Refusing symlink or non-regular file.".to_owned());
    }
    if meta.len() > max_bytes {
        return Err("File exceeds size cap.".to_owned());
    }
    let f = File::open(path).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > max_bytes {
        return Err("File exceeds size cap.".to_owned());
    }
    Ok(buf)
}

/// Renders the static Polkit policy XML for `/usr/libexec/debian-update-probe` (every action
/// defaults to `auth_admin_keep` until the user explicitly opts in).
#[must_use]
pub fn render_polkit_policy_xml() -> String {
    let mut actions = String::new();
    for cat in ProbeCategory::ALL {
        actions.push_str(&format!(
            "  <action id=\"{id}\">\n\
             \x20   <description>Read-only diagnostic probe: {title}</description>\n\
             \x20   <message>Authentication is required to inspect {title}</message>\n\
             \x20   <defaults>\n\
             \x20     <allow_any>no</allow_any>\n\
             \x20     <allow_inactive>no</allow_inactive>\n\
             \x20     <allow_active>auth_admin_keep</allow_active>\n\
             \x20   </defaults>\n\
             \x20   <annotate key=\"org.freedesktop.policykit.exec.path\">{bin}</annotate>\n\
             \x20   <annotate key=\"org.freedesktop.policykit.exec.argv1\">{slug}</annotate>\n\
             \x20 </action>\n",
            id = cat.polkit_action_id(),
            title = cat.title().replace('&', "&amp;"),
            bin = PROBE_BIN,
            slug = cat.as_str(),
        ));
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE policyconfig PUBLIC\n\
           \"-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN\"\n\
           \"http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd\">\n\
         <policyconfig>\n\
           <vendor>debian-update</vendor>\n\
           <vendor_url>https://github.com/TuxOfValhalla/debian-update</vendor_url>\n\
         {actions}\
         </policyconfig>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn csv_and_json_round_trip_all_six_categories() {
        let all = ProbePolicyConfig::all_enabled();
        assert_eq!(all.enabled.len(), 6);
        let csv = all.to_csv();
        let parsed_csv = ProbePolicyConfig::parse_csv(&csv).expect("parse csv");
        assert_eq!(parsed_csv, all);

        let json = all.render_config_json();
        let parsed_json = ProbePolicyConfig::parse_json(json.as_bytes()).expect("parse json");
        assert_eq!(parsed_json, all);

        assert!(ProbePolicyConfig::parse_csv("none").expect("none").is_empty());
        assert!(ProbePolicyConfig::parse_csv("evil-probe").is_err());
    }

    #[test]
    fn polkit_rules_absent_when_empty_and_strict_when_enabled() {
        let empty = ProbePolicyConfig::default();
        assert!(empty.render_polkit_rules().is_none());

        let mut cfg = ProbePolicyConfig::default();
        cfg.enabled.insert(ProbeCategory::BootloaderEsp);
        cfg.enabled.insert(ProbeCategory::Firewall);
        let rules = cfg.render_polkit_rules().expect("rules present");
        assert!(rules.contains("org.norse.debian-update.probe.bootloader-esp"));
        assert!(rules.contains("org.norse.debian-update.probe.firewall"));
        assert!(!rules.contains("org.norse.debian-update.probe.snapshots"));
        assert!(rules.contains("subject.active && subject.local && subject.isInGroup(\"sudo\")"));
    }

    #[test]
    fn verified_loader_rejects_world_writable_and_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "debian-update-readonly-probes-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let etc_dir = dir.join("etc/debian-update");
        fs::create_dir_all(&etc_dir).expect("mkdir");
        let file = etc_dir.join("readonly-probes.json");
        let cfg = ProbePolicyConfig::all_enabled();
        fs::write(&file, cfg.render_config_json()).expect("write");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).expect("chmod 644");

        let root = SysRoot::at(&dir);
        let loaded = load_verified_root_owned(&root, false).expect("valid 0644 config");
        assert_eq!(loaded, cfg);

        fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).expect("chmod 666");
        assert!(load_verified_root_owned(&root, false).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn polkit_policy_xml_lists_all_six_categories_with_auth_admin_keep_default() {
        let xml = render_polkit_policy_xml();
        for cat in ProbeCategory::ALL {
            assert!(xml.contains(cat.polkit_action_id()));
            assert!(xml.contains(&format!(
                "<annotate key=\"org.freedesktop.policykit.exec.argv1\">{}</annotate>",
                cat.as_str()
            )));
        }
        assert!(xml.contains("<allow_active>auth_admin_keep</allow_active>"));
        assert!(!xml.contains("<allow_active>yes</allow_active>"));
        assert!(
            POLKIT_RULES_PATH < "/etc/polkit-1/rules.d/50-debian-update.rules",
            "opt-in probe rules must sort lexicographically BEFORE 50-debian-update.rules so Polkit evaluates them first"
        );
    }
}
