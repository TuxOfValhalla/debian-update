//! Dedicated strictly-read-only diagnostic probe binary (`/usr/libexec/debian-update-probe`).
//!
//! Security invariants (enforced at compile time and runtime):
//! - Zero mutating verbs, zero filesystem writes, zero arbitrary path arguments.
//! - Accepts strictly ONE argument: one of the 6 fixed [`ProbeCategory`] slugs.
//! - When invoked through `pkexec` (`PKEXEC_UID` present), independently verifies that
//!   `/etc/debian-update/readonly-probes.json` is root-owned, non-symlink, non-group/world-writable,
//!   and explicitly enables the requested category (exits `3` if denied).
//! - Emits bounded, sanitized JSON summaries only (never private keys, credentials, or raw logs).

use std::path::PathBuf;
use std::process::ExitCode;

use debian_update_core::eac;
use debian_update_core::firmware::{self, LogAccess};
use debian_update_core::grub;
use debian_update_core::limine::{self, EspProbe};
use debian_update_core::needrestart::{self, NeedRestartCheck};
use debian_update_core::readonly_probes::{self, ProbeCategory};
use debian_update_core::refind;
use debian_update_core::runner::{CommandRunner, SystemRunner};
use debian_update_core::sdboot;
use debian_update_core::secureboot;
use debian_update_core::snapshots::{self, SnapshotBackend};
use debian_update_core::sysadmin::{self, FirewallBackend};
use debian_update_core::sysroot::SysRoot;
use serde_json::{Map, Value};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 1 {
        eprintln!(
            "Usage: debian-update-probe <bootloader-esp|snapshots|kernel-logs|firewall|secureboot-eac|needrestart>"
        );
        return ExitCode::from(2);
    }

    let Some(category) = ProbeCategory::parse(&args[0]) else {
        eprintln!("Refused unknown read-only probe category {:?}.", args[0]);
        return ExitCode::from(2);
    };

    let root = SysRoot::real();

    // Belt-and-suspenders in-binary authorization check when invoked via pkexec.
    if std::env::var_os("PKEXEC_UID").is_some() {
        match readonly_probes::load_verified_root_owned(&root, true) {
            Ok(policy) if policy.is_enabled(category) => {}
            Ok(_) => {
                eprintln!(
                    "Read-only probe '{}' is not enabled in {}.",
                    category.as_str(),
                    readonly_probes::CONFIG_PATH
                );
                return ExitCode::from(3);
            }
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(3);
            }
        }
    }

    let runner = SystemRunner;
    let payload = execute_probe(category, &root, &runner);
    println!("{payload}");
    ExitCode::SUCCESS
}

fn execute_probe(category: ProbeCategory, root: &SysRoot, runner: &dyn CommandRunner) -> Value {
    match category {
        ProbeCategory::BootloaderEsp => probe_bootloader_esp(root, runner),
        ProbeCategory::Snapshots => probe_snapshots(root, runner),
        ProbeCategory::KernelLogs => probe_kernel_logs(root, runner),
        ProbeCategory::Firewall => probe_firewall(root, runner),
        ProbeCategory::SecurebootEac => probe_secureboot_eac(root, runner),
        ProbeCategory::Needrestart => probe_needrestart(runner),
    }
}

fn probe_bootloader_esp(root: &SysRoot, runner: &dyn CommandRunner) -> Value {
    let esp = limine::probe_esp_with_df(root, runner);
    let mut obj = Map::new();
    let esp_logical = match &esp {
        EspProbe::Present(info) => {
            let mut e = Map::new();
            e.insert("status".to_owned(), Value::String("present".to_owned()));
            e.insert(
                "mount_point".to_owned(),
                Value::String(info.mount_point.display().to_string()),
            );
            e.insert("device".to_owned(), Value::String(info.device.clone()));
            e.insert("fs_type".to_owned(), Value::String(info.fs_type.clone()));
            e.insert(
                "total_mb".to_owned(),
                info.total_mb.map_or(Value::Null, Value::from),
            );
            e.insert(
                "free_mb".to_owned(),
                info.free_mb.map_or(Value::Null, Value::from),
            );
            obj.insert("esp".to_owned(), Value::Object(e));
            info.mount_point.clone()
        }
        EspProbe::Absent => {
            let mut e = Map::new();
            e.insert("status".to_owned(), Value::String("absent".to_owned()));
            obj.insert("esp".to_owned(), Value::Object(e));
            PathBuf::from("/boot/efi")
        }
        EspProbe::CannotLook(why) => {
            let mut e = Map::new();
            e.insert("status".to_owned(), Value::String("cannot_look".to_owned()));
            e.insert("reason".to_owned(), Value::String(why.clone()));
            obj.insert("esp".to_owned(), Value::Object(e));
            PathBuf::from("/boot/efi")
        }
    };

    let esp_host = root.path(&esp_logical);
    let shadowing: Vec<Value> = limine::find_shadowing_menus(&esp_host)
        .into_iter()
        .map(|p| {
            let rel = p.strip_prefix(&esp_host).unwrap_or(&p);
            Value::String(esp_logical.join(rel).display().to_string())
        })
        .collect();
    let limine_conf_exists = root.path(esp_logical.join(limine::LIMINE_CONF_REL)).is_file();
    let limine_efi_exists = root.path(esp_logical.join(limine::LIMINE_EFI_REL)).is_file()
        || root
            .path(esp_logical.join(limine::LIMINE_SHIM_SECOND_STAGE_REL))
            .is_file();
    let limine_deployed = limine_conf_exists || limine_efi_exists;

    let blake2b = limine::verify_limine_blake2b(root, &esp_logical, runner);
    let grub_audit = grub::audit_boot(root);

    let failed_details: Vec<String> = blake2b
        .items
        .iter()
        .filter(|i| !i.ok)
        .map(|i| format!("{}: {}", i.target, i.detail))
        .collect();
    let blake2b_detail = if blake2b.ok {
        "All Limine assets and EFI enrollment match BLAKE2b-512.".to_owned()
    } else if !failed_details.is_empty() {
        failed_details.join("; ")
    } else {
        "Limine BLAKE2b integrity check failed.".to_owned()
    };

    obj.insert("limine_deployed".to_owned(), Value::Bool(limine_deployed));
    obj.insert("shadowing_menus".to_owned(), Value::Array(shadowing));
    obj.insert("blake2b_ok".to_owned(), Value::Bool(blake2b.ok));
    obj.insert("blake2b_detail".to_owned(), Value::String(blake2b_detail));
    obj.insert(
        "fat32_verified".to_owned(),
        Value::Bool(blake2b.fat32_verified),
    );
    obj.insert(
        "grub_present".to_owned(),
        Value::Bool(!grub_audit.entries.is_empty() || root.path(grub::GRUB_CFG_PATH).is_file()),
    );
    obj.insert(
        "grub_entry_count".to_owned(),
        Value::from(grub_audit.entries.len() as u64),
    );
    obj.insert(
        "grub_has_lifeline".to_owned(),
        Value::Bool(grub_audit.has_lifeline),
    );

    // Unified Norse systemd-boot read-only status summary.
    // Must NEVER false-positive on isolated CachyOS EAC (`EFI/cachyos-eac/` + `loader/loader.conf`)
    // or a foreign OS `EFI/systemd/systemd-bootx64.efi` on a shared multiboot ESP.
    let sdboot_loader_conf_present = root
        .path(esp_logical.join(sdboot::SDBOOT_LOADER_CONF_REL))
        .is_file();
    let sdboot_defaults_present = root.path(sdboot::SDBOOT_DEFAULTS_FILE).is_file();
    let sdboot_efi_present = root.path(esp_logical.join(sdboot::SDBOOT_EFI_REL)).is_file()
        || root.path(esp_logical.join(sdboot::SDBOOT_SHIM_REL)).is_file()
        || root
            .path(esp_logical.join(sdboot::SDBOOT_SHIM_SECOND_STAGE_REL))
            .is_file();
    let sdboot_deployed =
        sdboot_efi_present || (sdboot_loader_conf_present && sdboot_defaults_present);
    let sdboot_active = sdboot_deployed
        && std::fs::read(root.path(
            "/sys/firmware/efi/efivars/LoaderImageIdentifier-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f",
        ))
        .ok()
        .is_some_and(|raw| {
            decode_efi_utf16_ascii(&raw)
                .to_ascii_lowercase()
                .contains("norse-sdboot")
        });
    let sdboot_defaults =
        std::fs::read_to_string(root.path(sdboot::SDBOOT_DEFAULTS_FILE)).unwrap_or_default();
    let sdboot_profile = sdboot::SdBootConfig::parse_defaults(&sdboot_defaults)
        .profile
        .as_str()
        .to_owned();
    let sdboot_report = sdboot::verify_sdboot_state(root, &esp_logical, runner);
    let sdboot_failed: Vec<String> = sdboot_report
        .items
        .iter()
        .filter(|i| !i.ok)
        .map(|i| format!("{}: {}", i.target, i.detail))
        .collect();
    let sdboot_check_detail = if sdboot_report.ok {
        "All systemd-boot ESP assets, loader.conf, and signatures verified.".to_owned()
    } else if !sdboot_failed.is_empty() {
        sdboot_failed.join("; ")
    } else {
        "systemd-boot ESP integrity check failed.".to_owned()
    };

    let mut sd = Map::new();
    sd.insert("deployed".to_owned(), Value::Bool(sdboot_deployed));
    sd.insert("active".to_owned(), Value::Bool(sdboot_active));
    sd.insert("profile".to_owned(), Value::String(sdboot_profile));
    sd.insert(
        "entry_count".to_owned(),
        Value::from(sdboot_report.entry_count as u64),
    );
    sd.insert("check_ok".to_owned(), Value::Bool(sdboot_report.ok));
    sd.insert(
        "check_detail".to_owned(),
        Value::String(sdboot_check_detail),
    );
    sd.insert(
        "loader_conf_present".to_owned(),
        Value::Bool(sdboot_loader_conf_present),
    );
    obj.insert("sdboot".to_owned(), Value::Object(sd));

    // rEFInd read-only status summary.
    let refind_report = refind::verify_refind_state(root, &esp_logical, runner);
    let refind_deployed = refind_report.efi_present || refind_report.conf_present;
    let refind_active = root
        .path("/sys/firmware/efi/efivars/PreviousBoot-36d08fa7-cf0b-42f5-8f14-68df73ed3740")
        .is_file();
    let refind_failed: Vec<String> = refind_report
        .items
        .iter()
        .filter(|i| !i.ok)
        .map(|i| format!("{}: {}", i.target, i.detail))
        .collect();
    let refind_check_detail = if refind_report.ok {
        "All rEFInd ESP assets, Btrfs driver, EAC hygiene, and signatures verified.".to_owned()
    } else if !refind_failed.is_empty() {
        refind_failed.join("; ")
    } else {
        "rEFInd ESP integrity check failed.".to_owned()
    };

    let mut rf = Map::new();
    rf.insert("deployed".to_owned(), Value::Bool(refind_deployed));
    rf.insert("active".to_owned(), Value::Bool(refind_active));
    rf.insert(
        "btrfs_driver".to_owned(),
        Value::Bool(refind_report.btrfs_driver_present),
    );
    rf.insert(
        "eac_hidden".to_owned(),
        Value::Bool(refind_report.eac_hidden),
    );
    rf.insert("check_ok".to_owned(), Value::Bool(refind_report.ok));
    rf.insert(
        "check_detail".to_owned(),
        Value::String(refind_check_detail),
    );
    obj.insert("refind".to_owned(), Value::Object(rf));

    Value::Object(obj)
}

fn probe_snapshots(root: &SysRoot, runner: &dyn CommandRunner) -> Value {
    let tx_state_dir = root.path("/var/lib/debian-update");
    let report = snapshots::inspect_with_state_dir(runner, root, &tx_state_dir);
    let snap_dir = limine::discover_root_snapper_config(root)
        .map(|c| c.snapshot_dir().to_string_lossy().into_owned());
    let backend_str = match &report.backend {
        SnapshotBackend::Snapper { .. } => "available",
        SnapshotBackend::PermissionDenied { .. } => "permission_denied",
        SnapshotBackend::Unavailable { .. } => "unavailable",
    };
    let rows: Vec<Value> = report
        .snapshots
        .iter()
        .map(|s| {
            let mut m = Map::new();
            m.insert("number".to_owned(), Value::from(s.number));
            m.insert("kind".to_owned(), Value::String(s.kind.as_str().to_owned()));
            m.insert(
                "pre_number".to_owned(),
                s.pre_number.map_or(Value::Null, Value::from),
            );
            m.insert(
                "date".to_owned(),
                s.date.clone().map_or(Value::Null, Value::String),
            );
            m.insert(
                "cleanup".to_owned(),
                s.cleanup.clone().map_or(Value::Null, Value::String),
            );
            m.insert("description".to_owned(), Value::String(s.description.clone()));
            Value::Object(m)
        })
        .collect();

    let mut obj = Map::new();
    obj.insert("backend".to_owned(), Value::String(backend_str.to_owned()));
    obj.insert(
        "snapper_root_config_present".to_owned(),
        Value::Bool(report.snapper_root_config_present),
    );
    obj.insert(
        "snapper_subvolume_dir".to_owned(),
        snap_dir.map_or(Value::Null, Value::String),
    );
    obj.insert("snapshots".to_owned(), Value::Array(rows));
    obj.insert(
        "transaction_count".to_owned(),
        Value::from(report.transactions.len() as u64),
    );
    Value::Object(obj)
}

fn probe_kernel_logs(root: &SysRoot, runner: &dyn CommandRunner) -> Value {
    let report = firmware::scan_with_dpkg(runner, root);
    let access_str = match &report.log_access {
        LogAccess::Readable { .. } => "ok",
        LogAccess::PermissionDenied { .. } => "permission_denied",
        LogAccess::Unavailable { .. } => "unavailable",
    };
    // Emit strictly parsed firmware blob names & recommended Debian packages — never raw logs.
    let items: Vec<Value> = report
        .missing
        .iter()
        .map(|m| {
            let mut row = Map::new();
            row.insert("blob".to_owned(), Value::String(m.blob.clone()));
            row.insert(
                "recommended_package".to_owned(),
                Value::String(m.recommended_package.clone()),
            );
            row.insert(
                "package_installed".to_owned(),
                Value::Bool(m.package_installed),
            );
            row.insert("occurrences".to_owned(), Value::from(m.occurrences as u64));
            Value::Object(row)
        })
        .collect();

    let mut obj = Map::new();
    obj.insert("log_access".to_owned(), Value::String(access_str.to_owned()));
    obj.insert("missing".to_owned(), Value::Array(items));
    Value::Object(obj)
}

fn probe_firewall(root: &SysRoot, runner: &dyn CommandRunner) -> Value {
    let st = sysadmin::inspect_firewall(root, runner);
    let backend_str = match st.backend {
        FirewallBackend::Ufw => "ufw",
        FirewallBackend::Nftables => "nftables",
        FirewallBackend::NoneDetected => "none_detected",
    };
    let mut obj = Map::new();
    obj.insert("backend".to_owned(), Value::String(backend_str.to_owned()));
    obj.insert("active".to_owned(), Value::Bool(st.active));
    obj.insert("ssh_detected".to_owned(), Value::Bool(st.ssh_detected));
    obj.insert(
        "unmanaged_rules_present".to_owned(),
        Value::Bool(st.unmanaged_rules_present),
    );
    obj.insert("detail".to_owned(), Value::String(st.detail));
    Value::Object(obj)
}

fn probe_secureboot_eac(root: &SysRoot, runner: &dyn CommandRunner) -> Value {
    let snap = eac::probe_eac_readiness(root, runner);
    let eac_staged = root
        .path("/boot/efi/EFI/cachyos-eac/systemd-bootx64.efi")
        .is_file();
    // Existence boolean ONLY — never reads private key file bytes!
    let mok_keypair_present = secureboot::discover_keypair(root).is_some();
    let sbctl_keys_present = root.path("/var/lib/sbctl/keys/db/db.key").is_file();

    let mut obj = Map::new();
    obj.insert(
        "esp_free_mb".to_owned(),
        snap.esp_free_mb.map_or(Value::Null, Value::from),
    );
    obj.insert(
        "active_bootloader".to_owned(),
        Value::String(format!("{:?}", snap.bootloader)),
    );
    obj.insert(
        "windows_bitlocker_risk".to_owned(),
        Value::Bool(snap.windows_bitlocker_risk),
    );
    obj.insert(
        "tpm_event_log_readable".to_owned(),
        Value::Bool(snap.tpm_event_log_readable),
    );
    obj.insert(
        "eac_boot_entry_staged".to_owned(),
        Value::Bool(eac_staged),
    );
    obj.insert(
        "mok_keypair_present".to_owned(),
        Value::Bool(mok_keypair_present),
    );
    obj.insert(
        "sbctl_keys_present".to_owned(),
        Value::Bool(sbctl_keys_present),
    );
    Value::Object(obj)
}

fn probe_needrestart(runner: &dyn CommandRunner) -> Value {
    let mut obj = Map::new();
    match needrestart::check(runner) {
        NeedRestartCheck::Ok(rep) => {
            obj.insert("status".to_owned(), Value::String("checked".to_owned()));
            let services: Vec<Value> = rep
                .services
                .into_iter()
                .map(Value::String)
                .collect();
            obj.insert("services".to_owned(), Value::Array(services));
            obj.insert(
                "kernel_status".to_owned(),
                rep.kernel_status
                    .map_or(Value::Null, |k| Value::String(format!("{k:?}"))),
            );
            obj.insert(
                "ucode_status".to_owned(),
                rep.ucode_status
                    .map_or(Value::Null, |u| Value::String(format!("{u:?}"))),
            );
        }
        NeedRestartCheck::NotInstalled => {
            obj.insert(
                "status".to_owned(),
                Value::String("not_installed".to_owned()),
            );
        }
        NeedRestartCheck::Failed(why) => {
            obj.insert("status".to_owned(), Value::String("failed".to_owned()));
            obj.insert("reason".to_owned(), Value::String(why));
        }
    }
    Value::Object(obj)
}

fn decode_efi_utf16_ascii(raw: &[u8]) -> String {
    // Skip the 4-byte efivarfs attribute prefix when present.
    let payload = if raw.len() >= 4 { &raw[4..] } else { raw };
    let mut out = String::new();
    for chunk in payload.chunks_exact(2) {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            break;
        }
        if let Some(ch) = char::from_u32(u32::from(code)) {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::runner::Output;
    use std::io;

    struct NullRunner;
    impl CommandRunner for NullRunner {
        fn run(&self, _cmd: &debian_update_core::runner::Cmd) -> io::Result<Output> {
            Ok(Output {
                code: Some(1),
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
            })
        }
    }

    #[test]
    fn every_probe_category_returns_valid_json_without_panicking() {
        let dir = std::env::temp_dir().join(format!(
            "debian-update-probe-bin-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let root = SysRoot::at(&dir);
        for cat in ProbeCategory::ALL {
            let val = execute_probe(cat, &root, &NullRunner);
            assert!(val.is_object(), "expected JSON object for {}", cat.as_str());
        }
        let esp_val = execute_probe(ProbeCategory::BootloaderEsp, &root, &NullRunner);
        let sd = esp_val
            .get("sdboot")
            .and_then(Value::as_object)
            .expect("sdboot object in bootloader-esp probe");
        for key in [
            "deployed",
            "active",
            "profile",
            "entry_count",
            "check_ok",
            "check_detail",
            "loader_conf_present",
        ] {
            assert!(sd.contains_key(key), "missing sdboot.{key}");
        }
        let rf = esp_val
            .get("refind")
            .and_then(Value::as_object)
            .expect("refind object in bootloader-esp probe");
        for key in [
            "deployed",
            "active",
            "btrfs_driver",
            "eac_hidden",
            "check_ok",
            "check_detail",
        ] {
            assert!(rf.contains_key(key), "missing refind.{key}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sdboot_probe_ignores_eac_loader_conf_and_foreign_systemd_boot() {
        let dir = std::env::temp_dir().join(format!(
            "debian-update-probe-sdboot-eac-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("boot/efi/loader")).expect("mkdir loader");
        std::fs::create_dir_all(dir.join("boot/efi/EFI/cachyos-eac")).expect("mkdir eac");
        std::fs::create_dir_all(dir.join("boot/efi/EFI/systemd")).expect("mkdir foreign sdboot");
        std::fs::create_dir_all(dir.join("sys/firmware/efi/efivars")).expect("mkdir efivars");

        // Isolated CachyOS EAC + foreign Arch systemd-boot + active EAC LoaderImageIdentifier.
        std::fs::write(dir.join("boot/efi/loader/loader.conf"), "timeout 3\n").expect("loader");
        std::fs::write(
            dir.join("boot/efi/EFI/cachyos-eac/systemd-bootx64.efi"),
            b"MZ",
        )
        .expect("eac efi");
        std::fs::write(dir.join("boot/efi/EFI/systemd/systemd-bootx64.efi"), b"MZ")
            .expect("foreign efi");
        let mut efivar = vec![0x06, 0x00, 0x00, 0x00];
        for ch in "\\EFI\\cachyos-eac\\systemd-bootx64.efi\0".encode_utf16() {
            efivar.extend_from_slice(&ch.to_le_bytes());
        }
        std::fs::write(
            dir.join(
                "sys/firmware/efi/efivars/LoaderImageIdentifier-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f",
            ),
            &efivar,
        )
        .expect("efivar");

        let root = SysRoot::at(&dir);
        let esp_val = execute_probe(ProbeCategory::BootloaderEsp, &root, &NullRunner);
        let sd = esp_val
            .get("sdboot")
            .and_then(Value::as_object)
            .expect("sdboot object");
        assert_eq!(sd.get("deployed").and_then(Value::as_bool), Some(false));
        assert_eq!(sd.get("active").and_then(Value::as_bool), Some(false));
        assert_eq!(
            sd.get("loader_conf_present").and_then(Value::as_bool),
            Some(true)
        );

        // Once Norse systemd-boot is actually staged AND booted via EFI/norse-sdboot:
        std::fs::create_dir_all(dir.join("boot/efi/EFI/norse-sdboot")).expect("mkdir norse-sdboot");
        std::fs::write(
            dir.join("boot/efi/EFI/norse-sdboot/systemd-bootx64.efi"),
            b"MZ",
        )
        .expect("norse sdboot efi");
        let mut norse_efivar = vec![0x06, 0x00, 0x00, 0x00];
        for ch in "\\EFI\\norse-sdboot\\systemd-bootx64.efi\0".encode_utf16() {
            norse_efivar.extend_from_slice(&ch.to_le_bytes());
        }
        std::fs::write(
            dir.join(
                "sys/firmware/efi/efivars/LoaderImageIdentifier-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f",
            ),
            &norse_efivar,
        )
        .expect("norse efivar");

        let esp_val2 = execute_probe(ProbeCategory::BootloaderEsp, &root, &NullRunner);
        let sd2 = esp_val2
            .get("sdboot")
            .and_then(Value::as_object)
            .expect("sdboot object");
        assert_eq!(sd2.get("deployed").and_then(Value::as_bool), Some(true));
        assert_eq!(sd2.get("active").and_then(Value::as_bool), Some(true));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
