//! Integration tests for the standalone `/usr/libexec/debian-update-helper` binary.

use debian_update_core::apt;
use debian_update_core::bootverify;
use debian_update_core::dpkg;
use debian_update_core::extrepo;
use debian_update_core::gates::{self, Day};
use debian_update_core::grub;
use debian_update_core::helper::HelperVerb;
use debian_update_core::helper_dispatch::{
    EFIBOOTMGR_BIN, FINDMNT_BIN, FSTAB_BACKUP_PATH, FSTAB_PATH, GPASSWD_BIN, MOUNT_BIN, SBSIGN_BIN,
    SETUP_MODE_EFIVAR, SYSTEMCTL_BIN, UMOUNT_BIN, UPDATE_GRUB_BIN, USERMOD_BIN,
};
use debian_update_core::limine;
use debian_update_core::plan::PlanFingerprint;
use debian_update_core::runner::{Cmd, CommandRunner, Output as RunnerOutput};
use debian_update_core::secureboot;
use debian_update_core::sysadmin;
use debian_update_core::tweaks::{self, TweakId};
use debian_update_helper::{
    DKMS_BIN, EXIT_ERROR, EXIT_OK, EXIT_USAGE, ExecConfig, run_with_config,
};
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "debian-update-helper-it-{tag}-{}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create tempdir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod tempdir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_bin(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_debian-update-helper"))
        .args(args)
        .output()
        .expect("spawn debian-update-helper")
}

fn assert_valid_jsonl_lines(stdout: &str) -> Vec<&str> {
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines.len() >= 2,
        "expected at least 2 JSONL event lines, got {stdout:?}"
    );
    for line in &lines {
        assert!(
            line.starts_with('{') && line.ends_with('}'),
            "expected compact JSON object line, got {line:?}"
        );
    }
    lines
}

#[test]
fn help_and_version_flags_exit_zero_and_report_metadata() {
    for flag in ["--help", "-h"] {
        let out = run_bin(&[flag]);
        assert_eq!(out.status.code(), Some(EXIT_OK), "flag {flag}");
        let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
        let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
        assert!(stderr.is_empty(), "unexpected stderr for {flag}: {stderr}");
        for verb in HelperVerb::ALL {
            assert!(
                stdout.contains(verb.as_str()),
                "{flag} output missing verb {}",
                verb.as_str()
            );
        }
    }

    for flag in ["--version", "-V"] {
        let out = run_bin(&[flag]);
        assert_eq!(out.status.code(), Some(EXIT_OK), "flag {flag}");
        let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
        assert_eq!(
            stdout.trim(),
            format!("debian-update-helper {}", debian_update_core::VERSION)
        );
    }
}

#[test]
fn invalid_argv_and_flag_smuggling_exit_usage() {
    let cases: Vec<Vec<&str>> = vec![
        vec![],
        vec!["--unknown-flag"],
        vec!["--dry-run"],
        vec!["--root"],
        vec!["not-a-verb"],
        vec!["install", "--", "-y"],
        vec!["install", "--", "--force-yes"],
        vec![
            "apply-conffile",
            "--choice",
            "keep-mine",
            "--",
            "/etc/../shadow",
        ],
        vec![
            "mok-enroll",
            "--cert",
            "/var/lib/dkms/mok.pub",
            "--password",
            "secret123",
        ],
        vec![
            "apply-cachyos-bundle",
            "--manifest",
            "/var/cache/debian-update/bundle.json",
        ],
        vec!["setup-multilib"],
        vec!["setup-multilib", "--", "curl:i386"],
        vec!["setup-multilib", "--enable-i386", "--", "libc6"],
        vec!["limine-deploy", "--signer-mode", "invalid"],
        vec!["limine-commit", "--kernel", "6.18.2;id"],
        vec!["limine-snapper-sync", "--depth", "0"],
        vec!["limine-snapper-sync", "--depth", "11"],
        vec!["limine-sbctl-setup"],
        vec!["limine-sbctl-setup", "--yes-this-might-brick-my-machine"],
        vec!["grub-update-cmdline"],
        vec!["grub-update-cmdline", "--cmdline", "quiet;reboot"],
        vec!["grub-update-cmdline", "--cmdline", "root=UUID=1234"],
        vec![
            "disk-mount-add",
            "--uuid",
            "ABCD-1234",
            "--fs-type",
            "ntfs3",
            "--mount-point",
            "/mnt/games",
            "--preset",
            "gaming",
            "--timeout",
            "10",
        ],
        vec![
            "disk-mount-add",
            "--uuid",
            "ABCD-1234",
            "--fs-type",
            "ext4",
            "--mount-point",
            "/etc/fstab",
            "--preset",
            "storage",
            "--timeout",
            "10",
        ],
        vec!["disk-mount-unmount", "--mount-point", "/"],
        vec!["printer-setup", "--extra"],
        vec!["printer-add", "--name", "-bad", "--uri", "ipp://192.168.1.50/ipp/print"],
        vec!["printer-add", "--name", "Office_Laser", "--uri", "http://192.168.1.50/ipp"],
        vec!["printer-add", "--name", "Office_Laser", "--uri", "ipp://192.168.1.50/ipp;id"],
        vec!["printer-manage", "--name", "Office_Laser", "--action", "drop-table"],
    ];

    for args in cases {
        let out = run_bin(&args);
        assert_eq!(
            out.status.code(),
            Some(EXIT_USAGE),
            "expected EXIT_USAGE for {args:?}, got status {:?} stderr={:?}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.stderr.is_empty(),
            "expected diagnostic on stderr for {args:?}"
        );
    }
}

#[test]
fn open_gate_dry_run_previews_without_mutating_root() {
    let root = TempRoot::new("open-gate-dry-run");
    let root_str = root.path().to_str().expect("utf8 root");

    let cases: Vec<Vec<&str>> = vec![
        vec!["--dry-run", "--root", root_str, "restart-services", "--", "ssh.service"],
        vec![
            "--dry-run",
            "--root",
            root_str,
            "setup-multilib",
            "--enable-i386",
            "--",
            "libc6:i386",
        ],
        vec![
            "--dry-run",
            "--root",
            root_str,
            "grub-update-cmdline",
            "--cmdline",
            "quiet splash",
        ],
    ];

    for args in cases {
        let out = run_bin(&args);
        assert_eq!(
            out.status.code(),
            Some(EXIT_OK),
            "expected EXIT_OK for dry-run {args:?}, got {:?} stderr={:?}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
        let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
        assert!(stderr.is_empty(), "expected empty stderr, got {stderr:?}");
        let lines = assert_valid_jsonl_lines(&stdout);
        assert!(lines.iter().any(|l| l.contains("run_started")));
        assert!(!lines.iter().any(|l| l.contains("gate_closed")));
        assert!(lines.iter().any(|l| l.contains("run_finished")));
    }

    // Confirm zero files were created inside the temporary root.
    let entries: Vec<_> = fs::read_dir(root.path()).expect("read_dir").collect();
    assert!(
        entries.is_empty(),
        "closed-gate helper must not create or mutate any files under --root"
    );
}

#[test]
fn dry_run_emits_valid_jsonl_and_exits_zero_for_valid_verbs() {
    let root = TempRoot::new("dry-run");
    let root_str = root.path().to_str().expect("utf8 root");
    let sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    let cases: Vec<Vec<&str>> = vec![
        vec![
            "--dry-run",
            "--root",
            root_str,
            "restart-services",
            "--",
            "ssh.service",
        ],
        vec![
            "--dry-run",
            "--root",
            root_str,
            "apply-cachyos-bundle",
            "--manifest",
            "/var/cache/debian-update/bundle.json",
            "--sha256",
            sha,
        ],
        vec![
            "--dry-run",
            "--root",
            root_str,
            "mok-enroll",
            "--cert",
            "/var/lib/shim-signed/mok/MOK.der",
        ],
        vec![
            "--dry-run",
            "--root",
            root_str,
            "setup-multilib",
            "--enable-i386",
            "--",
            "libc6:i386",
        ],
        vec![
            "--dry-run",
            "--root",
            root_str,
            "grub-update-cmdline",
            "--cmdline",
            "quiet splash nvidia-drm.modeset=1",
        ],
    ];

    for args in cases {
        let out = run_bin(&args);
        assert_eq!(
            out.status.code(),
            Some(EXIT_OK),
            "expected EXIT_OK for dry-run {args:?}, got {:?} stderr={:?}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
        let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
        assert!(stderr.is_empty(), "expected empty stderr, got {stderr:?}");
        let lines = assert_valid_jsonl_lines(&stdout);
        assert!(lines.iter().any(|l| l.contains("run_started")));
        assert!(!lines.iter().any(|l| l.contains("gate_closed")));
        assert!(lines.iter().any(|l| l.contains("run_finished")));
    }

    let open_disk_cases: Vec<Vec<&str>> = vec![
        vec![
            "--dry-run",
            "--root",
            root_str,
            "disk-mount-add",
            "--uuid",
            "a1b2c3d4-e5f6-4789-abcd-0123456789ef",
            "--fs-type",
            "ext4",
            "--mount-point",
            "/mnt/Games",
            "--preset",
            "auto",
            "--timeout",
            "10",
        ],
        vec![
            "--dry-run",
            "--root",
            root_str,
            "disk-mount-remove",
            "--uuid",
            "a1b2c3d4-e5f6-4789-abcd-0123456789ef",
            "--mount-point",
            "/mnt/Games",
        ],
        vec![
            "--dry-run",
            "--root",
            root_str,
            "disk-mount-unmount",
            "--mount-point",
            "/mnt/Games",
        ],
    ];

    for args in open_disk_cases {
        let out = run_bin(&args);
        assert_eq!(
            out.status.code(),
            Some(EXIT_OK),
            "expected EXIT_OK for dry-run {args:?}, got {:?} stderr={:?}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
        let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
        assert!(stderr.is_empty(), "expected empty stderr, got {stderr:?}");
        let lines = assert_valid_jsonl_lines(&stdout);
        assert!(lines.iter().any(|l| l.contains("run_started")));
        assert!(lines.iter().any(|l| l.contains("drill_open")));
        assert!(lines.iter().any(|l| l.contains("run_finished")));
    }
}

struct RecordingFakeRunner {
    responses: Vec<(Vec<String>, RunnerOutput)>,
    default_ok: bool,
    calls: Mutex<Vec<Cmd>>,
}

impl RecordingFakeRunner {
    fn new(default_ok: bool) -> Self {
        Self {
            responses: Vec::new(),
            default_ok,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn on(mut self, argv: &[&str], code: i32, stdout: &str, stderr: &str) -> Self {
        self.responses.push((
            argv.iter().map(|s| (*s).to_owned()).collect(),
            RunnerOutput {
                code: Some(code),
                stdout: stdout.as_bytes().to_vec(),
                stderr: stderr.as_bytes().to_vec(),
                timed_out: false,
            },
        ));
        self
    }

    fn calls(&self) -> Vec<Cmd> {
        self.calls.lock().expect("lock calls").clone()
    }
}

impl CommandRunner for RecordingFakeRunner {
    fn run(&self, cmd: &Cmd) -> io::Result<RunnerOutput> {
        self.calls.lock().expect("lock calls").push(cmd.clone());
        let argv = cmd.argv();
        for (pattern, resp) in &self.responses {
            if *pattern == argv {
                return Ok(resp.clone());
            }
        }
        if self.default_ok {
            Ok(RunnerOutput {
                code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
            })
        } else {
            Ok(RunnerOutput {
                code: Some(1),
                stdout: Vec::new(),
                stderr: format!("unexpected command: {argv:?}").into_bytes(),
                timed_out: false,
            })
        }
    }
}

fn svec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn write_drill(root: &Path, groups: &[&str]) -> ExecConfig {
    let etc = root.join("etc/debian-update");
    fs::create_dir_all(&etc).expect("mkdir etc/debian-update");
    for d in [root, &root.join("etc"), &etc] {
        fs::set_permissions(d, fs::Permissions::from_mode(0o755)).expect("chmod dir");
    }
    let drill_path = etc.join("drill");
    let content: String = groups.iter().map(|g| format!("{g} 2026-11-25\n")).collect();
    fs::write(&drill_path, content).expect("write drill");
    fs::set_permissions(&drill_path, fs::Permissions::from_mode(0o644)).expect("chmod drill");
    let uid = fs::metadata(root).expect("root meta").uid();
    ExecConfig {
        today: Day::parse("2026-11-21").expect("day"),
        expected_uid: uid,
    }
}

fn sha256_bytes(data: &[u8]) -> String {
    extrepo::sha256_hex_reader(io::Cursor::new(data), u64::MAX)
        .expect("sha256")
        .0
}

fn assert_sanitized_env(cmd: &Cmd) {
    assert_eq!(cmd.env_value("PATH"), Some("/usr/bin:/usr/sbin"));
    assert_eq!(cmd.env_value("LC_ALL"), Some("C.UTF-8"));
    assert_eq!(cmd.env_value("NEEDRESTART_SUSPEND"), Some("1"));
}

#[test]
fn drill_open_apply_plan_verifies_fingerprint_and_executes_upgrade() {
    let root = TempRoot::new("exec-apply-plan");
    let cfg = write_drill(root.path(), &["update-run"]);
    let root_str = root.path().to_str().expect("utf8 root");

    let sim_text = "\
Reading package lists...
Building dependency tree...
1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst curl [8.10.0-1] (8.11.0-1 Debian:unstable [amd64])
Conf curl (8.11.0-1 Debian:unstable [amd64])
";
    let sim_runner = RecordingFakeRunner::new(false).on(
        &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
        0,
        sim_text,
        "",
    );
    let apt::AptCheck::Ok(sim) = apt::simulate(&sim_runner, &apt::Action::Upgrade) else {
        panic!("expected valid simulation");
    };
    let fp = PlanFingerprint::from_simulation(&sim);

    // 1. Matching fingerprint executes non-interactive apt-get upgrade with sanitized env.
    let upgrade_argv = [
        apt::APT_GET,
        "-y",
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
        "upgrade",
        "--with-new-pkgs",
    ];
    let runner = RecordingFakeRunner::new(false)
        .on(
            &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
            0,
            sim_text,
            "",
        )
        .on(
            &[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT],
            0,
            "curl\t8.10.0-1\tamd64\tii \tcurl\n",
            "",
        )
        .on(&upgrade_argv, 0, "Upgraded curl\n", "");

    let res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "apply-plan",
            "--fingerprint",
            fp.as_str(),
        ]),
        &runner,
        &cfg,
    );
    assert_eq!(res.exit_code, EXIT_OK, "stderr={}", res.stderr);
    let lines = assert_valid_jsonl_lines(&res.stdout);
    assert!(lines.iter().any(|l| l.contains("step_started")));
    assert!(lines.iter().any(|l| l.contains("step_done")));

    let calls: Vec<_> = runner
        .calls()
        .into_iter()
        .filter(|c| c.program != dpkg::DPKG_QUERY)
        .collect();
    let upgrade_cmd = calls
        .iter()
        .find(|c| c.argv() == upgrade_argv)
        .expect("expected non-interactive apt-get upgrade call");
    assert_eq!(
        upgrade_cmd.env_value("DEBIAN_FRONTEND"),
        Some("noninteractive")
    );
    assert_eq!(upgrade_cmd.env_value("NEEDRESTART_SUSPEND"), Some("1"));

    // 2. Drifted fingerprint refuses with EXIT_ERROR and zero apt-get upgrade calls.
    let stale_fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let drift_runner = RecordingFakeRunner::new(false).on(
        &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
        0,
        sim_text,
        "",
    );
    let drift_res = run_with_config(
        &svec(&["--root", root_str, "apply-plan", "--fingerprint", stale_fp]),
        &drift_runner,
        &cfg,
    );
    assert_eq!(drift_res.exit_code, EXIT_ERROR);
    assert!(drift_res.stdout.contains("plan_changed"));
    assert!(
        !drift_runner
            .calls()
            .iter()
            .any(|c| c.argv() == upgrade_argv),
        "drifted plan must never execute apt-get upgrade"
    );
}

#[test]
fn drill_open_apply_cachyos_bundle_verifies_toctou_skips_cachyos_dkms_and_checks_triad() {
    let root = TempRoot::new("exec-bundle");
    let cfg = write_drill(root.path(), &["kernel-install"]);
    let root_str = root.path().to_str().expect("utf8 root");

    // Stage two .deb artifacts and a verified manifest.
    let stage = root.path().join("var/cache/debian-update");
    fs::create_dir_all(&stage).expect("mkdir stage");
    let deb1 = stage.join("linux-image-6.18.2-cachyos_6.18.2-1_amd64.deb");
    let deb2 = stage.join("cachyos-nvidia-open_570.86-1_amd64.deb");
    fs::write(&deb1, b"kernel-deb-bytes").expect("write deb1");
    fs::write(&deb2, b"nvidia-deb-bytes").expect("write deb2");
    fs::set_permissions(&deb1, fs::Permissions::from_mode(0o644)).expect("chmod deb1");
    fs::set_permissions(&deb2, fs::Permissions::from_mode(0o644)).expect("chmod deb2");

    let manifest_json = format!(
        "{{\"schema\":1,\"artifacts\":[{{\"path\":\"{}\",\"sha256\":\"{}\"}},{{\"path\":\"{}\",\"sha256\":\"{}\"}}]}}",
        deb1.display(),
        sha256_bytes(b"kernel-deb-bytes"),
        deb2.display(),
        sha256_bytes(b"nvidia-deb-bytes"),
    );
    let manifest_path = stage.join("bundle.json");
    fs::write(&manifest_path, manifest_json.as_bytes()).expect("write manifest");
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).expect("chmod manifest");
    let manifest_sha = sha256_bytes(manifest_json.as_bytes());

    // Populate /boot with both a stock kernel and a CachyOS kernel + complete GRUB triad.
    let boot = root.path().join("boot");
    let grub_dir = boot.join("grub");
    fs::create_dir_all(&grub_dir).expect("mkdir boot/grub");
    fs::write(boot.join("vmlinuz-6.12.48+deb13-amd64"), b"stock-kern").expect("stock vmlinuz");
    fs::write(boot.join("initrd.img-6.12.48+deb13-amd64"), b"stock-initrd").expect("stock initrd");
    fs::write(boot.join("vmlinuz-6.18.2-2-cachyos"), b"cachy-kern").expect("cachy vmlinuz");
    fs::write(boot.join("initrd.img-6.18.2-2-cachyos"), b"cachy-initrd").expect("cachy initrd");
    fs::write(
        grub_dir.join("grub.cfg"),
        "menuentry 'Debian CachyOS' {\n  linux /boot/vmlinuz-6.18.2-2-cachyos root=/dev/nvme0n1p2\n  initrd /boot/initrd.img-6.18.2-2-cachyos\n}\n",
    )
    .expect("write grub.cfg");

    let runner = RecordingFakeRunner::new(true);
    let res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "apply-cachyos-bundle",
            "--manifest",
            manifest_path.to_str().expect("utf8 manifest"),
            "--sha256",
            &manifest_sha,
        ]),
        &runner,
        &cfg,
    );
    assert_eq!(res.exit_code, EXIT_OK, "stderr={}", res.stderr);

    let calls: Vec<_> = runner
        .calls()
        .into_iter()
        .filter(|c| c.program != dpkg::DPKG_QUERY)
        .collect();
    assert_eq!(
        calls[0].argv(),
        vec![
            apt::APT_GET,
            "install",
            "-y",
            "-f",
            "--allow-downgrades",
            "--",
            deb1.to_str().expect("deb1"),
            deb2.to_str().expect("deb2")
        ]
    );
    assert_sanitized_env(&calls[0]);
    assert_eq!(calls[1].argv(), vec![apt::APT_GET, "-f", "-y", "install"]);
    assert_sanitized_env(&calls[1]);

    // Selective DKMS: runs for stock kernel ONLY, never for CachyOS prebuilt kernel.
    assert!(
        calls
            .iter()
            .any(|c| c.argv() == vec![DKMS_BIN, "autoinstall", "-k", "6.12.48+deb13-amd64"]),
        "expected selective DKMS autoinstall for stock kernel, got {calls:?}"
    );
    assert!(
        !calls
            .iter()
            .any(|c| c.program == DKMS_BIN && c.args.iter().any(|a| a.contains("cachyos"))),
        "DKMS must NEVER run for prebuilt CachyOS kernels"
    );

    // Tampered manifest sha256 fails before running dpkg.
    let bad_runner = RecordingFakeRunner::new(true);
    let bad_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "apply-cachyos-bundle",
            "--manifest",
            manifest_path.to_str().expect("utf8 manifest"),
            "--sha256",
            &"f".repeat(64),
        ]),
        &bad_runner,
        &cfg,
    );
    assert_eq!(bad_res.exit_code, EXIT_ERROR);
    assert!(
        bad_runner
            .calls()
            .iter()
            .all(|c| c.program == dpkg::DPKG_QUERY)
    );

    // Missing CachyOS initrd fails triad verification.
    fs::remove_file(boot.join("initrd.img-6.18.2-2-cachyos")).expect("rm initrd");
    let triad_runner = RecordingFakeRunner::new(true);
    let triad_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "apply-cachyos-bundle",
            "--manifest",
            manifest_path.to_str().expect("utf8 manifest"),
            "--sha256",
            &manifest_sha,
        ]),
        &triad_runner,
        &cfg,
    );
    assert_eq!(triad_res.exit_code, EXIT_ERROR);
    assert!(
        triad_res
            .stderr
            .contains("kernel triad verification failed")
    );
}

#[test]
fn drill_open_executes_all_remaining_verbs_and_reports_command_failures() {
    let root = TempRoot::new("exec-all-verbs");
    let all_groups: Vec<&str> = gates::Group::ALL.iter().map(|g| g.name()).collect();
    let cfg = write_drill(root.path(), &all_groups);
    let root_str = root.path().to_str().expect("utf8 root");

    // Prepare an applied tweak so revert-tweak succeeds too.
    let tweak_spec = tweaks::spec(TweakId::TcpBbr);
    let tweak_file = root.path().join(
        tweak_spec
            .target_path
            .strip_prefix('/')
            .unwrap_or(tweak_spec.target_path),
    );
    fs::create_dir_all(tweak_file.parent().expect("parent")).expect("mkdir tweak");
    fs::write(&tweak_file, format!("{}\n", tweaks::MARKER_LINE)).expect("write tweak");

    // Prepare UFW config so apply-firewall selects the UFW backend cleanly.
    let ufw_conf = root.path().join("etc/ufw/ufw.conf");
    fs::create_dir_all(ufw_conf.parent().expect("parent")).expect("mkdir ufw");
    fs::write(&ufw_conf, "ENABLED=no\n").expect("write ufw.conf");

    // Prepare a verified local .deb file.
    let local_deb = root
        .path()
        .join("var/cache/debian-update/local_1.0_amd64.deb");
    fs::create_dir_all(local_deb.parent().expect("parent")).expect("mkdir local deb");
    fs::write(&local_deb, b"local-deb-data").expect("write local deb");
    fs::set_permissions(&local_deb, fs::Permissions::from_mode(0o644)).expect("chmod deb");
    let local_sha = sha256_bytes(b"local-deb-data");
    let local_deb_str = local_deb.to_str().expect("utf8 deb");

    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["repair"], dpkg::DPKG),
        (vec!["install", "--", "curl"], apt::APT_GET),
        (vec!["remove", "--", "curl"], apt::APT_GET),
        (vec!["restart-services", "--", "ssh.service"], SYSTEMCTL_BIN),
        (
            vec![
                "apply-conffile",
                "--choice",
                "keep-mine",
                "--",
                "/etc/default/grub",
            ],
            "/usr/bin/rm",
        ),
        (
            vec!["apply-tweak", "--tweak", tweak_spec.key],
            "/usr/sbin/sysctl",
        ),
        (
            vec!["revert-tweak", "--tweak", tweak_spec.key],
            "/usr/sbin/sysctl",
        ),
        (
            vec!["enable-extrepo", "--repo", "mozilla"],
            extrepo::EXTREPO_BIN,
        ),
        (
            vec!["kernel-install", "--", "6.18.2-2-cachyos"],
            apt::APT_GET,
        ),
        (
            vec!["kernel-remove", "--", "6.12.48+deb13-amd64"],
            apt::APT_GET,
        ),
        (
            vec![
                "sign-mok",
                "--",
                "/lib/modules/6.12.48+deb13-amd64/updates/dkms/nvidia.ko.xz",
            ],
            "/usr/bin/kmodsign",
        ),
        (
            vec!["nvidia-apply", "--version", "550.144.03-1"],
            apt::APT_GET,
        ),
        (
            vec!["mok-enroll", "--cert", "/var/lib/dkms/mok.pub"],
            secureboot::MOKUTIL,
        ),
        (
            vec!["apply-firewall", "--profile", "home"],
            sysadmin::UFW_BIN,
        ),
        (
            vec![
                "manage-group",
                "--user",
                "alice",
                "--group",
                "video",
                "--action",
                "add",
            ],
            USERMOD_BIN,
        ),
        (
            vec![
                "manage-group",
                "--user",
                "alice",
                "--group",
                "video",
                "--action",
                "remove",
            ],
            GPASSWD_BIN,
        ),
        (vec!["modernize-sources", "--assume-no"], bootverify::APT),
        (
            vec![
                "install-local-deb",
                "--deb",
                local_deb_str,
                "--sha256",
                &local_sha,
            ],
            apt::APT_GET,
        ),
        (
            vec!["setup-multilib", "--enable-i386", "--", "libc6:i386"],
            dpkg::DPKG,
        ),
    ];

    for (verb_args, expected_prog) in cases {
        let runner = RecordingFakeRunner::new(true);
        let mut full_args = vec!["--root", root_str];
        full_args.extend(verb_args.iter().copied());
        let res = run_with_config(&svec(&full_args), &runner, &cfg);
        assert_eq!(
            res.exit_code, EXIT_OK,
            "verb {verb_args:?} failed: stderr={}",
            res.stderr
        );
        let lines = assert_valid_jsonl_lines(&res.stdout);
        assert!(lines.iter().any(|l| l.contains("step_done")));
        let calls: Vec<_> = runner
        .calls()
        .into_iter()
        .filter(|c| c.program != dpkg::DPKG_QUERY)
        .collect();
        let mutating_calls: Vec<&Cmd> = calls
            .iter()
            .filter(|c| c.program == expected_prog && c.args.as_slice() != ["status"])
            .collect();
        assert!(
            !mutating_calls.is_empty(),
            "verb {verb_args:?} expected mutating call to {expected_prog}, got {calls:?}"
        );
        for call in mutating_calls {
            assert_sanitized_env(call);
        }
    }

    // Command failure emits step_failed and exits EXIT_ERROR.
    let fail_runner = RecordingFakeRunner::new(false).on(
        &[SYSTEMCTL_BIN, "restart", "--", "ssh.service"],
        1,
        "",
        "Unit ssh.service failed",
    );
    let fail_res = run_with_config(
        &svec(&["--root", root_str, "restart-services", "--", "ssh.service"]),
        &fail_runner,
        &cfg,
    );
    assert_eq!(fail_res.exit_code, EXIT_ERROR);
    assert!(fail_res.stdout.contains("step_failed"));
    assert!(fail_res.stderr.contains("Unit ssh.service failed"));
}

#[test]
fn drill_open_setup_multilib_executes_exact_three_step_sequence() {
    let root = TempRoot::new("exec-setup-multilib");
    let cfg = write_drill(root.path(), &["helper-exec"]);
    let root_str = root.path().to_str().expect("utf8 root");

    // 1. Full 3-step sequence: enable i386 + apt-get update + apt-get install -y -- <pkgs>
    let runner = RecordingFakeRunner::new(false)
        .on(&[dpkg::DPKG, "--add-architecture", "i386"], 0, "", "")
        .on(&[apt::APT_GET, "update"], 0, "Hit:1 deb.debian.org\n", "")
        .on(
            &[
                apt::APT_GET,
                "install",
                "-y",
                "--",
                "libc6:i386",
                "libvulkan1:i386",
            ],
            0,
            "Setting up libc6:i386\n",
            "",
        );

    let res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "setup-multilib",
            "--enable-i386",
            "--",
            "libc6:i386",
            "libvulkan1:i386",
        ]),
        &runner,
        &cfg,
    );
    assert_eq!(res.exit_code, EXIT_OK, "stderr={}", res.stderr);
    let calls: Vec<_> = runner
        .calls()
        .into_iter()
        .filter(|c| c.program != dpkg::DPKG_QUERY)
        .collect();
    assert_eq!(calls.len(), 3);
    assert_eq!(
        calls[0].argv(),
        vec![dpkg::DPKG, "--add-architecture", "i386"]
    );
    assert_eq!(calls[1].argv(), vec![apt::APT_GET, "update"]);
    assert_eq!(
        calls[2].argv(),
        vec![
            apt::APT_GET,
            "install",
            "-y",
            "--",
            "libc6:i386",
            "libvulkan1:i386"
        ]
    );
    for call in &calls {
        assert_sanitized_env(call);
    }

    // 2. Enable i386 only (2 steps: dpkg --add-architecture i386 + apt-get update)
    let arch_only_runner = RecordingFakeRunner::new(false)
        .on(&[dpkg::DPKG, "--add-architecture", "i386"], 0, "", "")
        .on(&[apt::APT_GET, "update"], 0, "", "");
    let arch_only_res = run_with_config(
        &svec(&["--root", root_str, "setup-multilib", "--enable-i386"]),
        &arch_only_runner,
        &cfg,
    );
    assert_eq!(
        arch_only_res.exit_code, EXIT_OK,
        "stderr={}",
        arch_only_res.stderr
    );
    let arch_calls = arch_only_runner.calls();
    assert_eq!(arch_calls.len(), 2);
    assert_eq!(
        arch_calls[0].argv(),
        vec![dpkg::DPKG, "--add-architecture", "i386"]
    );
    assert_eq!(arch_calls[1].argv(), vec![apt::APT_GET, "update"]);

    // 3. Packages only without --enable-i386 (2 steps: apt-get update + apt-get install -y --)
    let pkgs_only_runner = RecordingFakeRunner::new(false)
        .on(&[apt::APT_GET, "update"], 0, "", "")
        .on(
            &[apt::APT_GET, "install", "-y", "--", "libgl1-mesa-dri:i386"],
            0,
            "",
            "",
        );
    let pkgs_only_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "setup-multilib",
            "--",
            "libgl1-mesa-dri:i386",
        ]),
        &pkgs_only_runner,
        &cfg,
    );
    assert_eq!(
        pkgs_only_res.exit_code, EXIT_OK,
        "stderr={}",
        pkgs_only_res.stderr
    );
    let pkgs_calls = pkgs_only_runner.calls();
    assert_eq!(pkgs_calls.len(), 2);
    assert_eq!(pkgs_calls[0].argv(), vec![apt::APT_GET, "update"]);
    assert_eq!(
        pkgs_calls[1].argv(),
        vec![apt::APT_GET, "install", "-y", "--", "libgl1-mesa-dri:i386"]
    );
}

#[test]
fn drill_open_limine_write_verbs_execute_and_reject_foreign_esp_and_overlay() {
    let root = TempRoot::new("exec-limine-write");
    let root_str = root.path().to_str().expect("utf8 root");

    // 1. Limine write gates are now permanently open after QEMU/OVMF + swtpm drills passed.
    let cfg = ExecConfig {
        today: Day::parse("2026-11-21").expect("day"),
        expected_uid: fs::metadata(root.path()).expect("meta").uid(),
    };

    let efibootmgr_with_limine = "\
BootCurrent: 0001
BootOrder: 0001,0002
Boot0001* debian\tHD(1,GPT,11111111-2222-3333-4444-555555555555,0x800,0x100000)/File(\\EFI\\debian\\shimx64.efi)
Boot0004* Debian Limine (Norse)\tHD(1,GPT,11111111-2222-3333-4444-555555555555,0x800,0x100000)/File(\\EFI\\limine\\shimx64.efi)
";
    let esp_mount_str = root.path().join("boot/efi").to_string_lossy().into_owned();

    // 2a. limine-deploy --signer-mode shim-mok --test-once
    let deploy_runner = RecordingFakeRunner::new(true)
        .on(
            &["/usr/bin/findmnt", "-nr", "-o", "SOURCE", "--target", esp_mount_str.as_str()],
            0,
            "/dev/nvme0n1p1\n",
            "",
        )
        .on(
            &["/usr/bin/lsblk", "-nr", "-o", "PKNAME,PARTN,PARTUUID", "/dev/nvme0n1p1"],
            0,
            "nvme0n1 1 11111111-2222-3333-4444-555555555555\n",
            "",
        )
        .on(&[EFIBOOTMGR_BIN, "-v"], 0, efibootmgr_with_limine, "");
    let deploy_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "limine-deploy",
            "--signer-mode",
            "shim-mok",
            "--test-once",
        ]),
        &deploy_runner,
        &cfg,
    );
    assert_eq!(
        deploy_res.exit_code, EXIT_OK,
        "stderr={}",
        deploy_res.stderr
    );
    let deploy_calls = deploy_runner.calls();
    // Non-in-place sbsign + sbverify.
    let sbsign_call = deploy_calls
        .iter()
        .find(|c| c.program == SBSIGN_BIN)
        .expect("expected sbsign call");
    let out_pos = sbsign_call
        .args
        .iter()
        .position(|a| a == "--output")
        .expect("sbsign --output");
    assert_ne!(
        &sbsign_call.args[out_pos + 1],
        sbsign_call.args.last().expect("sbsign in"),
        "sbsign must be non-in-place"
    );
    assert!(deploy_calls.iter().any(|c| c.program == "/usr/bin/sbverify"));

    // enroll-config must receive 128-hex BLAKE2b digest (never a file path).
    let enroll_call = deploy_calls
        .iter()
        .find(|c| {
            c.program == limine::CLEAN_LIMINE_BIN
                && c.args.first().map(String::as_str) == Some("enroll-config")
        })
        .expect("expected limine enroll-config call");
    assert!(
        limine::is_valid_blake2b_hex(&enroll_call.args[2]),
        "enroll-config arg2 must be 128-hex BLAKE2b, got {:?}",
        enroll_call.args[2]
    );

    // Dynamic BootNext (0004, never 0000) and never alters BootOrder in --test-once.
    assert!(
        deploy_calls
            .iter()
            .any(|c| c.program == EFIBOOTMGR_BIN && c.args == vec!["--bootnext", "0004"]),
        "expected efibootmgr --bootnext 0004 in {deploy_calls:?}"
    );
    assert!(
        !deploy_calls
            .iter()
            .any(|c| c.program == EFIBOOTMGR_BIN && c.args.iter().any(|a| a == "--bootorder")),
        "--test-once must never touch BootOrder"
    );
    assert!(root.path().join("etc/kernel/postinst.d/zzz-norse-limine").is_file());
    assert!(root.path().join("etc/initramfs/post-update.d/95-norse-limine").is_file());
    assert!(root.path().join("boot/efi/EFI/limine/limine.conf").is_file());
    assert!(!root.path().join("var/lib/debian-update/limine/reseal-pending").exists());
    for c in &deploy_calls {
        assert_sanitized_env(c);
        assert!(!c.args.iter().any(|a| a == "sign-all"));
    }

    // 2b. limine-commit --kernel 6.18.2-2-cachyos
    let commit_runner = RecordingFakeRunner::new(true);
    let commit_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "limine-commit",
            "--kernel",
            "6.18.2-2-cachyos",
        ]),
        &commit_runner,
        &cfg,
    );
    assert_eq!(
        commit_res.exit_code, EXIT_OK,
        "stderr={}",
        commit_res.stderr
    );
    assert!(
        commit_runner
            .calls()
            .iter()
            .any(|c| c.program == limine::CLEAN_LIMINE_BIN
                && c.args.first().map(String::as_str) == Some("enroll-config")
                && limine::is_valid_blake2b_hex(&c.args[2]))
    );
    assert_sanitized_env(&commit_runner.calls()[0]);

    // 2c. limine-rollback-grub --purge-limine-dir
    let rb_runner = RecordingFakeRunner::new(true)
        .on(
            &["/usr/bin/findmnt", "-nr", "-o", "SOURCE", "--target", esp_mount_str.as_str()],
            0,
            "/dev/nvme0n1p1\n",
            "",
        )
        .on(
            &["/usr/bin/lsblk", "-nr", "-o", "PKNAME,PARTN,PARTUUID", "/dev/nvme0n1p1"],
            0,
            "nvme0n1 1 11111111-2222-3333-4444-555555555555\n",
            "",
        )
        .on(&[EFIBOOTMGR_BIN, "-v"], 0, efibootmgr_with_limine, "");
    let rb_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "limine-rollback-grub",
            "--purge-limine-dir",
        ]),
        &rb_runner,
        &cfg,
    );
    assert_eq!(rb_res.exit_code, EXIT_OK, "stderr={}", rb_res.stderr);
    let rb_calls = rb_runner.calls();
    assert!(
        rb_calls
            .iter()
            .any(|c| c.program == EFIBOOTMGR_BIN && c.args == vec!["--bootorder", "0001,0002"]),
        "expected dynamic GRUB-first BootOrder in {rb_calls:?}"
    );
    assert!(!root.path().join("boot/efi/EFI/limine").exists());
    for c in &rb_calls {
        assert_sanitized_env(c);
    }

    // 2d. limine-snapper-sync --depth 4
    let sync_runner = RecordingFakeRunner::new(true);
    let sync_res = run_with_config(
        &svec(&["--root", root_str, "limine-snapper-sync", "--depth", "4"]),
        &sync_runner,
        &cfg,
    );
    assert_eq!(sync_res.exit_code, EXIT_OK, "stderr={}", sync_res.stderr);
    assert!(
        sync_runner
            .calls()
            .iter()
            .any(|c| c.program == limine::CLEAN_LIMINE_BIN
                && c.args.first().map(String::as_str) == Some("enroll-config"))
    );

    // 3. Foreign ESP path in /etc/default/norse-limine is refused before any command runs.
    let defaults = root.path().join("etc/default/norse-limine");
    fs::create_dir_all(defaults.parent().expect("parent")).expect("mkdir etc/default");
    for foreign in [
        "/boot/efi/EFI/debian",
        "/boot/efi/EFI/BOOT",
        "/boot/efi/EFI/Microsoft",
        "/boot/efi/EFI/refind",
        "/boot/grub",
    ] {
        fs::write(&defaults, format!("ESP_PATH={foreign}\n")).expect("write foreign ESP_PATH");
        let bad_runner = RecordingFakeRunner::new(true);
        let bad_res = run_with_config(
            &svec(&["--root", root_str, "limine-commit"]),
            &bad_runner,
            &cfg,
        );
        assert_eq!(
            bad_res.exit_code, EXIT_ERROR,
            "foreign ESP {foreign} must be refused"
        );
        assert!(
            bad_runner.calls().is_empty(),
            "foreign ESP {foreign} must make zero runner calls"
        );
    }
    fs::remove_file(&defaults).expect("rm defaults");

    // 4. Ephemeral overlay root refuses limine-commit with zero runner calls.
    let mountinfo = root.path().join("proc/self/mountinfo");
    fs::create_dir_all(mountinfo.parent().expect("parent")).expect("mkdir proc/self");
    fs::write(
        &mountinfo,
        "28 1 0:25 / / rw,relatime - overlay LiveOS_rootfs rw\n",
    )
    .expect("write overlay mountinfo");
    let ovl_runner = RecordingFakeRunner::new(true);
    let ovl_res = run_with_config(
        &svec(&["--root", root_str, "limine-commit"]),
        &ovl_runner,
        &cfg,
    );
    assert_eq!(ovl_res.exit_code, EXIT_ERROR);
    assert!(ovl_runner.calls().is_empty());
}

#[test]
fn drill_open_limine_sbctl_setup_enforces_gate_uefi_setup_mode_and_microsoft() {
    let root = TempRoot::new("exec-limine-sbctl");
    let root_str = root.path().to_str().expect("utf8 root");

    let setup_mode_path = root
        .path()
        .join(SETUP_MODE_EFIVAR.strip_prefix('/').expect("rel efivar"));
    fs::create_dir_all(setup_mode_path.parent().expect("efivars dir")).expect("mkdir efivars");
    fs::write(&setup_mode_path, [0x06, 0x00, 0x00, 0x00, 0x01]).expect("write SetupMode=1");

    // 1. Limine sbctl gate is now permanently open after QEMU/OVMF drills passed;
    //    SetupMode=0 without local sbctl keys MUST still be refused with zero runner calls.
    let cfg = ExecConfig {
        today: Day::parse("2026-11-21").expect("day"),
        expected_uid: fs::metadata(root.path()).expect("meta").uid(),
    };
    fs::write(&setup_mode_path, [0x06, 0x00, 0x00, 0x00, 0x00]).expect("write SetupMode=0");
    let sm0_runner = RecordingFakeRunner::new(true);
    let sm0_res = run_with_config(
        &svec(&["--root", root_str, "limine-sbctl-setup", "--microsoft"]),
        &sm0_runner,
        &cfg,
    );
    assert_eq!(sm0_res.exit_code, EXIT_ERROR);
    assert!(sm0_runner.calls().is_empty());

    // 4. UEFI + SetupMode=1 + --microsoft executes create-keys + enroll-keys --microsoft --custom --firmware-builtin.
    fs::write(&setup_mode_path, [0x06, 0x00, 0x00, 0x00, 0x01]).expect("write SetupMode=1");
    let ok_runner = RecordingFakeRunner::new(true);
    let ok_res = run_with_config(
        &svec(&["--root", root_str, "limine-sbctl-setup", "--microsoft"]),
        &ok_runner,
        &cfg,
    );
    assert_eq!(ok_res.exit_code, EXIT_OK, "stderr={}", ok_res.stderr);
    let calls = ok_runner.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].argv(), vec![limine::SBCTL_BIN, "create-keys"]);
    assert_eq!(
        calls[1].argv(),
        vec![
            limine::SBCTL_BIN,
            "enroll-keys",
            "--microsoft",
            "--custom",
            "--firmware-builtin"
        ]
    );
    assert!(root.path().join("var/lib/debian-update/secureboot").is_dir());
    for c in &calls {
        assert_sanitized_env(c);
        assert!(!c.args.iter().any(|a| a == "sign-all"));
        assert!(!c.args.iter().any(|a| a.contains("brick")));
    }

    // 4b. ASUS/Gigabyte board omits --firmware-builtin while preserving --microsoft --custom.
    let board_vendor = root.path().join("sys/devices/virtual/dmi/id/board_vendor");
    fs::create_dir_all(board_vendor.parent().expect("dmi parent")).expect("mkdir dmi");
    fs::write(&board_vendor, "ASUSTeK COMPUTER INC.\n").expect("write vendor");
    let asus_runner = RecordingFakeRunner::new(true);
    let asus_res = run_with_config(
        &svec(&["--root", root_str, "limine-sbctl-setup", "--microsoft"]),
        &asus_runner,
        &cfg,
    );
    assert_eq!(asus_res.exit_code, EXIT_OK, "stderr={}", asus_res.stderr);
    assert!(asus_runner.calls().iter().any(|c| {
        c.argv() == vec![limine::SBCTL_BIN, "enroll-keys", "--microsoft", "--custom"]
    }));

    // 5. Missing /sys/firmware/efi is refused with zero runner calls.
    fs::remove_dir_all(root.path().join("sys")).expect("rm sys");
    let no_uefi_runner = RecordingFakeRunner::new(true);
    let no_uefi_res = run_with_config(
        &svec(&["--root", root_str, "limine-sbctl-setup", "--microsoft"]),
        &no_uefi_runner,
        &cfg,
    );
    assert_eq!(no_uefi_res.exit_code, EXIT_ERROR);
    assert!(no_uefi_runner.calls().is_empty());
}

#[test]
fn limine_boot_commit_preserves_live_files_on_failure_and_never_signs_eac_kernels() {
    let root = TempRoot::new("limine-bootcommit-safety");
    let root_str = root.path().to_str().expect("utf8 root");
    let cfg = write_drill(root.path(), &["limine-write"]);

    // Seed existing live Limine files and both a normal CachyOS kernel + protected EAC kernel.
    let limine_dir = root.path().join("boot/efi/EFI/limine");
    fs::create_dir_all(&limine_dir).expect("mkdir EFI/limine");
    let orig_conf = b"timeout: 5\n# ORIGINAL LIVE LIMINE CONF\n";
    let orig_efi = b"ORIGINAL-LIVE-LIMINE-EFI";
    fs::write(limine_dir.join("limine.conf"), orig_conf).expect("write live conf");
    fs::write(limine_dir.join("limine_x64.efi"), orig_efi).expect("write live efi");

    let defaults = root.path().join("etc/default/norse-limine");
    fs::create_dir_all(defaults.parent().expect("parent")).expect("mkdir etc/default");
    fs::write(&defaults, "LIMINE_ENABLED=yes\nSIGNER_MODE=sbctl\n").expect("write defaults");

    let boot_dir = root.path().join("boot");
    fs::create_dir_all(&boot_dir).expect("mkdir boot");
    fs::write(boot_dir.join("vmlinuz-6.18.2-2-cachyos"), b"NORMAL-CACHYOS-KERNEL").expect("k");
    fs::write(boot_dir.join("initrd.img-6.18.2-2-cachyos"), b"NORMAL-CACHYOS-INITRD").expect("i");
    fs::write(boot_dir.join("vmlinuz-7.3.5-2-cachyos-eac"), b"UNTOUCHED-EAC-SIGNED-KERNEL").expect("ek");
    fs::write(boot_dir.join("initrd.img-7.3.5-2-cachyos-eac"), b"EAC-INITRD").expect("ei");

    // 1. Simulated failure (default_ok = false -> enroll-config / sign fails) leaves live files untouched.
    let fail_runner = RecordingFakeRunner::new(false);
    let fail_res = run_with_config(
        &svec(&["--root", root_str, "limine-commit"]),
        &fail_runner,
        &cfg,
    );
    assert_eq!(fail_res.exit_code, EXIT_ERROR);
    assert_eq!(
        fs::read(limine_dir.join("limine.conf")).expect("live conf intact"),
        orig_conf
    );
    assert_eq!(
        fs::read(limine_dir.join("limine_x64.efi")).expect("live efi intact"),
        orig_efi
    );

    // 2. Successful sbctl commit signs ONLY the normal kernel + Limine EFI, NEVER the EAC kernel.
    let ok_runner = RecordingFakeRunner::new(true);
    let ok_res = run_with_config(
        &svec(&["--root", root_str, "limine-commit"]),
        &ok_runner,
        &cfg,
    );
    assert_eq!(ok_res.exit_code, EXIT_OK, "stderr={}", ok_res.stderr);
    let calls = ok_runner.calls();
    assert!(
        calls.iter().any(|c| c.program == limine::SBCTL_BIN
            && c.args.iter().any(|a| a.contains("vmlinuz-6.18.2-2-cachyos"))),
        "expected sbctl sign for normal kernel in {calls:?}"
    );
    assert!(
        !calls
            .iter()
            .any(|c| c.args.iter().any(|a| a.to_ascii_lowercase().contains("cachyos-eac"))),
        "sbctl must NEVER touch any cachyos-eac kernel or binary: {calls:?}"
    );
    // Live .prev backups were created and live limine.conf contains BLAKE2b hash for normal kernel only.
    assert_eq!(
        fs::read(limine_dir.join("limine.conf.prev")).expect("conf.prev"),
        orig_conf
    );
    assert_eq!(
        fs::read(limine_dir.join("limine_x64.efi.prev")).expect("efi.prev"),
        orig_efi
    );
    let new_conf = fs::read_to_string(limine_dir.join("limine.conf")).expect("new conf");
    assert!(new_conf.contains("vmlinuz-6.18.2-2-cachyos#"));
    assert!(!new_conf.contains("cachyos-eac"));
}

#[test]
fn drill_open_grub_update_cmdline_writes_drop_in_audits_and_rolls_back_on_failure() {
    let root = TempRoot::new("exec-grub-cmdline");
    let root_str = root.path().to_str().expect("utf8 root");

    // Populate healthy /boot/grub/grub.cfg + kernel + initrd.
    let boot = root.path().join("boot");
    let grub_dir = boot.join("grub");
    fs::create_dir_all(&grub_dir).expect("mkdir boot/grub");
    fs::write(boot.join("vmlinuz-6.12.48+deb13-amd64"), b"kern").expect("vmlinuz");
    fs::write(boot.join("initrd.img-6.12.48+deb13-amd64"), b"initrd").expect("initrd");
    fs::write(
        grub_dir.join("grub.cfg"),
        "menuentry 'Debian GNU/Linux' {\n  linux /boot/vmlinuz-6.12.48+deb13-amd64 root=UUID=1111 ro quiet\n  initrd /boot/initrd.img-6.12.48+deb13-amd64\n}\n",
    )
    .expect("grub.cfg");

    let drop_in_host = root
        .path()
        .join(grub::CMDLINE_DROP_IN_PATH.strip_prefix('/').expect("rel"));

    // 1. Happy path in Public Beta without needing any drill file: writes 95-norse-cmdline.cfg (0o644), runs update-grub, passes audit_boot.
    let cfg = ExecConfig {
        today: Day::parse("2026-11-21").expect("day"),
        expected_uid: fs::metadata(root.path()).expect("meta").uid(),
    };
    let ok_runner = RecordingFakeRunner::new(false).on(
        &[UPDATE_GRUB_BIN],
        0,
        "Generating grub configuration file ...\n",
        "",
    );
    let ok_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "grub-update-cmdline",
            "--cmdline",
            "quiet nvidia-drm.modeset=1 nowatchdog",
        ]),
        &ok_runner,
        &cfg,
    );
    assert_eq!(ok_res.exit_code, EXIT_OK, "stderr={}", ok_res.stderr);
    let ok_calls = ok_runner.calls();
    assert_eq!(ok_calls.len(), 1);
    assert_eq!(ok_calls[0].argv(), vec![UPDATE_GRUB_BIN]);
    assert_sanitized_env(&ok_calls[0]);
    let expected_first = "# Managed by debian-update (GRUB kernel command line)\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet nvidia-drm.modeset=1 nowatchdog\"\n";
    assert_eq!(
        fs::read_to_string(&drop_in_host).expect("read drop-in"),
        expected_first
    );
    let mode = fs::metadata(&drop_in_host).expect("meta").mode() & 0o777;
    assert_eq!(mode, 0o644);

    // 4. Rollback on update-grub failure: restores prior 95-norse-cmdline.cfg and re-runs update-grub.
    let fail_runner = RecordingFakeRunner::new(false).on(
        &[UPDATE_GRUB_BIN],
        1,
        "",
        "grub-mkconfig: syntax error",
    );
    let fail_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "grub-update-cmdline",
            "--cmdline",
            "quiet iommu=pt",
        ]),
        &fail_runner,
        &cfg,
    );
    assert_eq!(fail_res.exit_code, EXIT_ERROR);
    assert!(fail_res.stderr.contains("update-grub failed"));
    assert_eq!(
        fail_runner.calls().len(),
        2,
        "must invoke update-grub once for apply and once for rollback"
    );
    assert_eq!(
        fs::read_to_string(&drop_in_host).expect("restored drop-in"),
        expected_first,
        "prior 95-norse-cmdline.cfg must be restored after update-grub failure"
    );

    // 5. Rollback on broken grub::audit_boot (missing initrd): restores prior file and re-runs update-grub.
    fs::remove_file(boot.join("initrd.img-6.12.48+deb13-amd64")).expect("rm initrd");
    let audit_runner = RecordingFakeRunner::new(false).on(&[UPDATE_GRUB_BIN], 0, "", "");
    let audit_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "grub-update-cmdline",
            "--cmdline",
            "quiet zswap.enabled=1",
        ]),
        &audit_runner,
        &cfg,
    );
    assert_eq!(audit_res.exit_code, EXIT_ERROR);
    assert!(
        audit_res
            .stderr
            .contains("GRUB boot audit reported problem"),
        "stderr={}",
        audit_res.stderr
    );
    assert_eq!(
        audit_runner.calls().len(),
        2,
        "must invoke update-grub once for apply and once for rollback on audit failure"
    );
    assert_eq!(
        fs::read_to_string(&drop_in_host).expect("restored after audit fail"),
        expected_first
    );

    // 6. Rollback when no prior 95-norse-cmdline.cfg existed removes the newly created file.
    fs::remove_file(&drop_in_host).expect("rm drop-in");
    let fresh_fail_runner = RecordingFakeRunner::new(false).on(&[UPDATE_GRUB_BIN], 0, "", "");
    let fresh_fail_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "grub-update-cmdline",
            "--cmdline",
            "quiet splash",
        ]),
        &fresh_fail_runner,
        &cfg,
    );
    assert_eq!(fresh_fail_res.exit_code, EXIT_ERROR);
    assert!(
        !drop_in_host.exists(),
        "95-norse-cmdline.cfg must be removed on rollback when it did not exist previously"
    );
    assert_eq!(fresh_fail_runner.calls().len(), 2);

    // 7. Symlink at 95-norse-cmdline.cfg is refused with zero runner calls.
    let outside = root.path().join("outside.cfg");
    fs::write(&outside, "GRUB_TIMEOUT=0\n").expect("write outside");
    std::os::unix::fs::symlink(&outside, &drop_in_host).expect("symlink drop-in");
    let sym_runner = RecordingFakeRunner::new(true);
    let sym_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "grub-update-cmdline",
            "--cmdline",
            "quiet",
        ]),
        &sym_runner,
        &cfg,
    );
    assert_eq!(sym_res.exit_code, EXIT_ERROR);
    assert!(sym_runner.calls().is_empty());
}

#[test]
fn eac_setup_boot_next_and_rollback_enforce_safety_and_never_wipe_foreign_pk() {
    use debian_update_core::eac;

    let root = TempRoot::new("eac-verbs");
    let root_str = root.path().to_str().expect("utf8 root");
    let uid = fs::metadata(root.path()).expect("meta").uid();
    let today = Day::parse("2026-12-04").expect("day");
    let cfg = ExecConfig {
        today,
        expected_uid: uid,
    };

    // Write valid drill file for eac-setup.
    let drill_dir = root.path().join("etc/debian-update");
    fs::create_dir_all(&drill_dir).expect("mkdir drill");
    fs::set_permissions(&drill_dir, fs::Permissions::from_mode(0o755)).expect("chmod etc/du");
    fs::set_permissions(root.path().join("etc"), fs::Permissions::from_mode(0o755))
        .expect("chmod etc");
    let drill_file = drill_dir.join("drill");
    fs::write(&drill_file, "eac-setup 2026-12-10\n").expect("write drill");
    fs::set_permissions(&drill_file, fs::Permissions::from_mode(0o644)).expect("chmod drill");

    // Populate synthetic UEFI + CachyOS EAC root (with CA already enrolled in UEFI db).
    fs::create_dir_all(root.path().join("sys/firmware/efi/efivars")).expect("mkdir efivars");
    fs::write(
        root.path().join(eac::UEFI_DB_EFIVAR.trim_start_matches('/')),
        b"\x06\x00\x00\x00CachyOS-EAC-CA",
    )
    .expect("write db");
    fs::create_dir_all(root.path().join("boot")).expect("mkdir boot");
    fs::write(
        root.path().join("boot/vmlinuz-6.18.0-2-cachyos-eac"),
        b"cachyos-signed-kernel",
    )
    .expect("write eac vmlinuz");
    fs::write(
        root.path().join("boot/initrd.img-6.18.0-2-cachyos-eac"),
        b"initramfs-bytes",
    )
    .expect("write eac initrd");
    fs::write(
        root.path().join("boot/vmlinuz-7.3.3+deb14-amd64"),
        b"debian-kernel",
    )
    .expect("write debian vmlinuz");
    fs::create_dir_all(root.path().join("usr/share/norse-eac")).expect("mkdir norse-eac");
    fs::write(
        root.path().join("usr/share/norse-eac/systemd-bootx64.efi"),
        b"cachyos-signed-sdboot",
    )
    .expect("write sdboot");
    fs::write(
        root.path().join("etc/machine-id"),
        b"0123456789abcdef0123456789abcdef\n",
    )
    .expect("write machine-id");
    fs::create_dir_all(root.path().join("proc")).expect("mkdir proc");
    fs::write(
        root.path().join("proc/cmdline"),
        b"BOOT_IMAGE=/boot/vmlinuz-7.3.3+deb14-amd64 root=UUID=1234 ro rootflags=subvol=@rootfs iommu=pt\n",
    )
    .expect("write cmdline");

    // Stage a verified EAC bundle manifest.
    let deb_path = root.path().join("linux-image-6.18.0-2-cachyos-eac-norse.deb");
    fs::write(&deb_path, b"synthetic-eac-deb").expect("write deb");
    fs::set_permissions(&deb_path, fs::Permissions::from_mode(0o644)).expect("chmod deb");
    let deb_sha = extrepo::sha256_hex_reader(io::Cursor::new(b"synthetic-eac-deb"), u64::MAX)
        .expect("sha")
        .0;
    let manifest_json = format!(
        "{{\"schema\":1,\"artifacts\":[{{\"path\":\"{}\",\"sha256\":\"{}\"}}]}}\n",
        deb_path.display(),
        deb_sha
    );
    let manifest_path = root.path().join("eac-bundle.json");
    fs::write(&manifest_path, manifest_json.as_bytes()).expect("write manifest");
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o644)).expect("chmod manifest");
    let manifest_sha =
        extrepo::sha256_hex_reader(io::Cursor::new(manifest_json.as_bytes()), u64::MAX)
            .expect("sha")
            .0;

    // 1. eac-setup-grub succeeds, stages ESP + hook + GRUB drop-in + efibootmgr --create-only --disk --part.
    let esp_mount_str = root.path().join("boot/efi").to_string_lossy().into_owned();
    let setup_runner = RecordingFakeRunner::new(false)
        .on(
            &[
                apt::APT_GET,
                "install",
                "-y",
                "-f",
                "--allow-downgrades",
                "--",
                deb_path.to_str().expect("deb str"),
            ],
            0,
            "",
            "",
        )
        .on(
            &[
                debian_update_core::helper_dispatch::FINDMNT_BIN,
                "-nr",
                "-o",
                "SOURCE",
                "--target",
                esp_mount_str.as_str(),
            ],
            0,
            "/dev/nvme0n1p1\n",
            "",
        )
        .on(
            &[
                debian_update_core::disks::LSBLK_BIN,
                "-nr",
                "-o",
                "PKNAME,PARTN,PARTUUID",
                "/dev/nvme0n1p1",
            ],
            0,
            "nvme0n1 1 d6bc1b31-77e8-4808-92dc-cdeac0e8cb80\n",
            "",
        )
        .on(
            &[EFIBOOTMGR_BIN, "-v"],
            0,
            "Boot0003* debian\nBoot0005* CachyOS EAC\tHD(1,GPT,121a9e5a-cd31-468c-a14a-abd5c445a3af,0x800,0xe8e08000)/\\EFI\\cachyos-eac\\systemd-bootx64.efi\n",
            "",
        )
        .on(
            &[
                EFIBOOTMGR_BIN,
                "--create-only",
                "--disk",
                "/dev/nvme0n1",
                "--part",
                "1",
                "--label",
                eac::EAC_UEFI_LABEL,
                "--loader",
                r"\EFI\cachyos-eac\systemd-bootx64.efi",
            ],
            0,
            "",
            "",
        )
        .on(
            &[
                debian_update_core::helper_dispatch::UPDATE_RC_D_BIN,
                "norse-eac-service",
                "defaults",
            ],
            0,
            "",
            "",
        )
        .on(
            &[
                debian_update_core::helper_dispatch::SERVICE_BIN,
                "norse-eac-service",
                "start",
            ],
            0,
            "",
            "",
        );
    let setup_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "eac-setup-grub",
            "--manifest",
            manifest_path.to_str().expect("manifest str"),
            "--sha256",
            &manifest_sha,
        ]),
        &setup_runner,
        &cfg,
    );
    assert_eq!(setup_res.exit_code, EXIT_OK, "stderr={}", setup_res.stderr);
    assert!(
        root.path()
            .join("boot/efi/EFI/cachyos-eac/systemd-bootx64.efi")
            .is_file()
    );
    let entry_txt = fs::read_to_string(
        root.path()
            .join("boot/efi/loader/entries/cachyos-eac.conf"),
    )
    .expect("entry conf");
    assert!(entry_txt.contains("version 6.18.0-2-cachyos-eac"));
    assert!(entry_txt.contains("lockdown=integrity"));
    assert!(!entry_txt.contains("iommu=pt"));
    assert!(
        root.path()
            .join(eac::EAC_INITRAMFS_HOOK_PATH.trim_start_matches('/'))
            .is_file()
    );
    let grub_dropin = fs::read_to_string(
        root.path()
            .join(eac::EAC_GRUB_ORDER_DROPIN_PATH.trim_start_matches('/')),
    )
    .expect("grub dropin");
    assert!(grub_dropin.contains("/boot/vmlinuz-7.3.3+deb14-amd64"));
    assert!(
        root.path()
            .join(eac::NORSE_EAC_ACTIVATE_PATH.trim_start_matches('/'))
            .is_file()
    );
    assert!(
        root.path()
            .join(eac::NORSE_EAC_SYSVINIT_PATH.trim_start_matches('/'))
            .is_file()
    );

    // 2. eac-boot-next resolves Boot0007 and arms --bootnext without reboot.
    let bootnext_runner = RecordingFakeRunner::new(false)
        .on(
            &[EFIBOOTMGR_BIN, "-v"],
            0,
            "Boot0003* debian\nBoot0007* CachyOS EAC\tHD(1)/File(\\EFI\\cachyos-eac\\systemd-bootx64.efi)\n",
            "",
        )
        .on(&[EFIBOOTMGR_BIN, "--quiet", "--bootnext", "0007"], 0, "", "");
    let bootnext_res = run_with_config(
        &svec(&["--root", root_str, "eac-boot-next"]),
        &bootnext_runner,
        &cfg,
    );
    assert_eq!(
        bootnext_res.exit_code, EXIT_OK,
        "stderr={}",
        bootnext_res.stderr
    );

    // 3. eac-rollback removes ESP artifacts, hook, drop-in, deletes Boot0007 without touching db,
    //    purges installed EAC .deb packages + orphans, and runs update-grub.
    fs::create_dir_all(root.path().join("proc/sys/kernel")).expect("mkdir proc/sys/kernel");
    fs::write(
        root.path().join("proc/sys/kernel/osrelease"),
        "7.3.3+deb14-amd64\n",
    )
    .expect("write normal osrelease");
    fs::write(
        root.path().join("boot/initrd.img-6.18.0-2-cachyos-eac.bak"),
        b"bak",
    )
    .expect("write orphan bak");
    fs::create_dir_all(root.path().join("usr/lib/modules/6.18.0-2-cachyos-eac"))
        .expect("mkdir eac modules");
    fs::create_dir_all(root.path().join("usr/sbin")).expect("mkdir usr/sbin");
    fs::write(
        root.path().join(UPDATE_GRUB_BIN.trim_start_matches('/')),
        b"#!/bin/sh\n",
    )
    .expect("write update-grub");
    let dpkg_eac_out = "\
linux-image-6.18.0-2-cachyos-eac-norse\t6.18.0-2\tamd64\tii \tkernel
cachyos-nvidia-6.18.0-2-cachyos-eac\t570.0-1\tamd64\tii \tnvidia
norse-cachyos-eac-runtime\t1.0-1\tamd64\tii \truntime
";
    let rb_runner = RecordingFakeRunner::new(false)
        .on(
            &[EFIBOOTMGR_BIN, "-v"],
            0,
            "Boot0007* CachyOS EAC\tHD(1)/File(\\EFI\\cachyos-eac\\systemd-bootx64.efi)\n",
            "",
        )
        .on(
            &[
                EFIBOOTMGR_BIN,
                "--quiet",
                "--delete-bootnum",
                "--bootnum",
                "0007",
            ],
            0,
            "",
            "",
        )
        .on(&[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT], 0, dpkg_eac_out, "")
        .on(
            &[
                apt::APT_GET,
                "purge",
                "-y",
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
                "--",
                "cachyos-nvidia-6.18.0-2-cachyos-eac",
                "linux-image-6.18.0-2-cachyos-eac-norse",
                "norse-cachyos-eac-runtime",
            ],
            0,
            "",
            "",
        )
        .on(&[UPDATE_GRUB_BIN], 0, "", "");
    let rb_res = run_with_config(
        &svec(&["--root", root_str, "eac-rollback"]),
        &rb_runner,
        &cfg,
    );
    assert_eq!(rb_res.exit_code, EXIT_OK, "stderr={}", rb_res.stderr);
    let rb_calls = rb_runner.calls();
    assert!(
        rb_calls
            .iter()
            .any(|c| c.program == apt::APT_GET && c.args.contains(&"purge".to_owned())),
        "expected apt-get purge of all 3 EAC packages, got: {rb_calls:?}"
    );
    assert!(
        rb_calls.iter().any(|c| c.program == UPDATE_GRUB_BIN),
        "expected update-grub call after EAC purge"
    );
    assert!(!root.path().join("boot/efi/EFI/cachyos-eac").exists());
    assert!(
        !root
            .path()
            .join("boot/initrd.img-6.18.0-2-cachyos-eac")
            .exists()
    );
    assert!(
        !root
            .path()
            .join("boot/initrd.img-6.18.0-2-cachyos-eac.bak")
            .exists()
    );
    assert!(
        !root
            .path()
            .join("usr/lib/modules/6.18.0-2-cachyos-eac")
            .exists()
    );
    assert!(
        !root
            .path()
            .join(eac::EAC_INITRAMFS_HOOK_PATH.trim_start_matches('/'))
            .exists()
    );
    assert!(
        !root
            .path()
            .join(eac::NORSE_EAC_SYSVINIT_PATH.trim_start_matches('/'))
            .exists()
    );
    assert!(
        !root
            .path()
            .join(eac::NORSE_EAC_LIBEXEC_DIR.trim_start_matches('/'))
            .exists()
    );
    assert!(
        root.path()
            .join(eac::UEFI_DB_EFIVAR.trim_start_matches('/'))
            .is_file(),
        "rollback must never delete UEFI db keys"
    );

    // 3b. eac-rollback refuses safely when currently booted into the CachyOS EAC kernel.
    fs::write(
        root.path().join("proc/sys/kernel/osrelease"),
        "6.18.0-2-cachyos-eac\n",
    )
    .expect("write eac osrelease");
    let booted_eac_runner = RecordingFakeRunner::new(false);
    let booted_eac_res = run_with_config(
        &svec(&["--root", root_str, "eac-rollback"]),
        &booted_eac_runner,
        &cfg,
    );
    assert_eq!(booted_eac_res.exit_code, EXIT_ERROR);
    assert!(
        booted_eac_res.stderr.contains("CachyOS EAC kernel"),
        "stderr={}",
        booted_eac_res.stderr
    );
    assert!(booted_eac_runner.calls().is_empty());
    fs::write(
        root.path().join("proc/sys/kernel/osrelease"),
        "7.3.3+deb14-amd64\n",
    )
    .expect("restore normal osrelease");

    // 4. Foreign custom PK (SetupMode=0, no local KEK, CA not in db) refuses safely without wiping PK.
    fs::write(
        root.path().join("boot/initrd.img-6.18.0-2-cachyos-eac"),
        b"initramfs-bytes",
    )
    .expect("recreate eac initrd for step 4");
    fs::write(
        root.path().join(eac::UEFI_DB_EFIVAR.trim_start_matches('/')),
        b"\x06\x00\x00\x00Microsoft-Only",
    )
    .expect("write db without eac");
    fs::write(
        root.path().join(SETUP_MODE_EFIVAR.trim_start_matches('/')),
        [0x06, 0, 0, 0, 0],
    )
    .expect("write SetupMode=0");
    fs::create_dir_all(root.path().join("usr/bin")).expect("mkdir usr/bin");
    fs::write(root.path().join("usr/bin/sbctl"), b"fake-sbctl").expect("write sbctl");
    let foreign_runner = RecordingFakeRunner::new(false).on(
        &[
            apt::APT_GET,
            "install",
            "-y",
            "-f",
            "--allow-downgrades",
            "--",
            deb_path.to_str().expect("deb str"),
        ],
        0,
        "",
        "",
    );
    let foreign_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "eac-setup-grub",
            "--manifest",
            manifest_path.to_str().expect("manifest str"),
            "--sha256",
            &manifest_sha,
        ]),
        &foreign_runner,
        &cfg,
    );
    assert_eq!(foreign_res.exit_code, EXIT_ERROR);
    assert!(
        foreign_res.stderr.contains("Refusing to reset PK"),
        "expected safe multi-boot PK refusal, got: {}",
        foreign_res.stderr
    );
}

#[test]
fn clean_cachyos_kernel_remove_purges_matching_set_without_touching_nvidia_userspace() {
    let root = TempRoot::new("clean-kernel-remove");
    let root_str = root.path().to_str().expect("utf8 root");
    let uid = fs::metadata(root.path()).expect("meta").uid();
    let today = Day::parse("2026-12-04").expect("day");
    let cfg = ExecConfig {
        today,
        expected_uid: uid,
    };

    let drill_dir = root.path().join("etc/debian-update");
    fs::create_dir_all(&drill_dir).expect("mkdir drill");
    fs::set_permissions(&drill_dir, fs::Permissions::from_mode(0o755)).expect("chmod etc/du");
    fs::set_permissions(root.path().join("etc"), fs::Permissions::from_mode(0o755))
        .expect("chmod etc");
    let drill_file = drill_dir.join("drill");
    fs::write(&drill_file, "kernel-install 2026-12-10\n").expect("write drill");
    fs::set_permissions(&drill_file, fs::Permissions::from_mode(0o644)).expect("chmod drill");

    // Running kernel is 6.18.3-1-cachyos; we want to cleanly remove older 6.18.2-1-cachyos.
    fs::create_dir_all(root.path().join("proc/sys/kernel")).expect("mkdir proc");
    fs::write(
        root.path().join("proc/sys/kernel/osrelease"),
        b"6.18.3-1-cachyos\n",
    )
    .expect("write osrelease");
    fs::create_dir_all(root.path().join("boot")).expect("mkdir boot");
    fs::write(
        root.path().join("boot/initrd.img-6.18.2-1-cachyos"),
        b"old-initrd",
    )
    .expect("write old initrd");
    fs::create_dir_all(
        root.path()
            .join("usr/lib/modules/6.18.2-1-cachyos/extramodules"),
    )
    .expect("mkdir old mods");
    fs::create_dir_all(root.path().join("usr/sbin")).expect("mkdir sbin");
    fs::write(root.path().join("usr/sbin/update-grub"), b"#!/bin/sh\n").expect("write update-grub");

    let dpkg_out = "\
linux-image-6.18.2-1-cachyos-norse\t6.18.2-1\tamd64\tii \tlinux-image-6.18.2-1-cachyos-norse
linux-headers-6.18.2-1-cachyos-norse\t6.18.2-1\tamd64\tii \tlinux-headers-6.18.2-1-cachyos-norse
cachyos-nvidia-open-6.18.2-1-cachyos-norse\t620.73.04-1\tamd64\tii \tcachyos-nvidia-open-6.18.2-1-cachyos-norse
cachyos-nvidia-userspace-norse\t620.73.04-1\tamd64\tii \tcachyos-nvidia-userspace-norse
cachyos-nvidia-open-dkms-norse\t620.73.04-1\tamd64\tii \tcachyos-nvidia-open-dkms-norse
";
    let runner = RecordingFakeRunner::new(false)
        .on(&[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT], 0, dpkg_out, "")
        .on(
            &[
                apt::APT_GET,
                "purge",
                "-y",
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
                "--",
                "linux-image-6.18.2-1-cachyos-norse",
                "linux-headers-6.18.2-1-cachyos-norse",
                "cachyos-nvidia-open-6.18.2-1-cachyos-norse",
            ],
            0,
            "",
            "",
        )
        .on(&[UPDATE_GRUB_BIN], 0, "", "");

    // 1. Removing the running kernel is strictly refused.
    let refuse = run_with_config(
        &svec(&["--root", root_str, "kernel-remove", "--", "6.18.3-1-cachyos"]),
        &runner,
        &cfg,
    );
    assert_eq!(refuse.exit_code, EXIT_ERROR);
    assert!(refuse.stderr.contains("currently running kernel"));

    // 2. Removing the older CachyOS kernel purges ONLY its 3 matching packages + cleans orphans.
    let ok = run_with_config(
        &svec(&["--root", root_str, "kernel-remove", "--", "6.18.2-1-cachyos"]),
        &runner,
        &cfg,
    );
    assert_eq!(ok.exit_code, EXIT_OK, "stderr={}", ok.stderr);
    assert!(!root.path().join("boot/initrd.img-6.18.2-1-cachyos").exists());
    assert!(!root.path().join("usr/lib/modules/6.18.2-1-cachyos").exists());
    let calls: Vec<_> = runner
        .calls()
        .into_iter()
        .filter(|c| c.program != dpkg::DPKG_QUERY)
        .collect();
    assert!(calls.iter().any(|c| c.argv() == vec![UPDATE_GRUB_BIN]));
    for call in &calls {
        let joined = call.argv().join(" ");
        assert!(!joined.contains("cachyos-nvidia-userspace-norse"));
        assert!(!joined.contains("cachyos-nvidia-open-dkms-norse"));
    }
}

#[test]
fn drill_open_disk_mount_add_remove_unmount_and_rollback() {
    let root = TempRoot::new("exec-disk-mount");
    let cfg = write_drill(root.path(), &["disk-mount"]);
    let root_str = root.path().to_str().expect("utf8 root");

    let orig_fstab = "\
# Unmanaged system fstab header
UUID=0000-1111 /boot/efi vfat umask=0077 0 1
UUID=root-uuid-1234 / ext4 errors=remount-ro 0 1
";
    let fstab_host = root.path().join(FSTAB_PATH.trim_start_matches('/'));
    let backup_host = root.path().join(FSTAB_BACKUP_PATH.trim_start_matches('/'));
    fs::write(&fstab_host, orig_fstab).expect("write fstab");

    let uuid = "a1b2c3d4-e5f6-4789-abcd-0123456789ef";

    // 1. disk-mount-add succeeds: stages, verifies with findmnt, backs up, swaps, creates dir,
    // reloads systemd, and mounts.
    let runner_ok = RecordingFakeRunner::new(true);
    let add_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "disk-mount-add",
            "--uuid",
            uuid,
            "--fs-type",
            "ext4",
            "--mount-point",
            "/mnt/games",
            "--preset",
            "gaming",
            "--timeout",
            "10",
        ]),
        &runner_ok,
        &cfg,
    );
    assert_eq!(add_res.exit_code, EXIT_OK, "stderr={}", add_res.stderr);

    let after_add = fs::read_to_string(&fstab_host).expect("read fstab");
    assert!(
        after_add.starts_with(orig_fstab),
        "unmanaged lines must be preserved verbatim: {after_add:?}"
    );
    assert!(after_add.contains("#Generated by debian-update\n"));
    assert!(after_add.contains(&format!(
        "UUID={uuid}  /mnt/games  ext4  rw,exec,noatime,nofail,x-systemd.device-timeout=10s  0  0\n"
    )));
    assert_eq!(
        fs::read_to_string(&backup_host).expect("read backup"),
        orig_fstab
    );
    let mp_host = root.path().join("mnt/games");
    assert!(mp_host.is_dir());
    assert_eq!(
        fs::metadata(&mp_host).expect("mp meta").mode() & 0o777,
        0o755
    );

    let calls = runner_ok.calls();
    assert!(calls.iter().any(|c| {
        c.program == FINDMNT_BIN
            && c.args.first().map(String::as_str) == Some("--verify")
            && c.args.get(1).map(String::as_str) == Some("--tab-file")
    }));
    assert!(
        calls
            .iter()
            .any(|c| c.argv() == vec![SYSTEMCTL_BIN, "daemon-reload"])
    );
    assert!(
        calls
            .iter()
            .any(|c| c.argv() == vec![MOUNT_BIN, "/mnt/games"])
    );

    // 2. disk-mount-add rolls back /etc/fstab from backup on mount failure and cleans up new dir.
    let before_fail = fs::read_to_string(&fstab_host).expect("read fstab before fail");
    let runner_mount_fail = RecordingFakeRunner::new(true).on(
        &[MOUNT_BIN, "/mnt/broken"],
        32,
        "",
        "mount: /mnt/broken: wrong fs type\n",
    );
    let fail_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "disk-mount-add",
            "--uuid",
            "deadbeef-1234-5678-abcd-0123456789ab",
            "--fs-type",
            "xfs",
            "--mount-point",
            "/mnt/broken",
            "--preset",
            "storage",
            "--timeout",
            "8",
        ]),
        &runner_mount_fail,
        &cfg,
    );
    assert_eq!(fail_res.exit_code, EXIT_ERROR);
    assert!(fail_res.stderr.contains("rolled back /etc/fstab"));
    assert_eq!(
        fs::read_to_string(&fstab_host).expect("read rolled-back fstab"),
        before_fail
    );
    assert!(
        !root.path().join("mnt/broken").exists(),
        "newly created mount point must be removed on rollback"
    );

    // 3. disk-mount-remove refuses to touch unmanaged foreign entries.
    let runner_unmanaged = RecordingFakeRunner::new(true);
    let unm_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "disk-mount-remove",
            "--uuid",
            "root-uuid-1234",
            "--mount-point",
            "/mnt/games",
        ]),
        &runner_unmanaged,
        &cfg,
    );
    assert_eq!(unm_res.exit_code, EXIT_ERROR);
    assert!(unm_res.stderr.contains("unmanaged or missing"));
    assert!(runner_unmanaged.calls().is_empty());

    // 4. disk-mount-remove unmounts when active in /proc/self/mountinfo, removes ONLY managed stanza.
    let proc_self = root.path().join("proc/self");
    fs::create_dir_all(&proc_self).expect("mkdir proc/self");
    fs::write(
        proc_self.join("mountinfo"),
        "42 1 259:5 / /mnt/games rw,noatime - ext4 /dev/nvme1n1p1 rw\n",
    )
    .expect("write mountinfo");

    let runner_rm = RecordingFakeRunner::new(true);
    let rm_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "disk-mount-remove",
            "--uuid",
            uuid,
            "--mount-point",
            "/mnt/games",
        ]),
        &runner_rm,
        &cfg,
    );
    assert_eq!(rm_res.exit_code, EXIT_OK, "stderr={}", rm_res.stderr);
    assert_eq!(
        fs::read_to_string(&fstab_host).expect("read fstab after remove"),
        orig_fstab
    );
    let rm_calls = runner_rm.calls();
    assert_eq!(rm_calls[0].argv(), vec![UMOUNT_BIN, "--", "/mnt/games"]);
    assert!(rm_calls.iter().any(|c| c.program == FINDMNT_BIN));
    assert!(
        rm_calls
            .iter()
            .any(|c| c.argv() == vec![SYSTEMCTL_BIN, "daemon-reload"])
    );

    // 5. disk-mount-unmount runs /usr/bin/umount -- <mount_point>.
    let runner_umount = RecordingFakeRunner::new(true);
    let um_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "disk-mount-unmount",
            "--mount-point",
            "/media/usb-drive",
        ]),
        &runner_umount,
        &cfg,
    );
    assert_eq!(um_res.exit_code, EXIT_OK, "stderr={}", um_res.stderr);
    assert_eq!(
        runner_umount.calls()[0].argv(),
        vec![UMOUNT_BIN, "--", "/media/usb-drive"]
    );

    // 6. Easy Mode ("auto") + editing an existing managed mount + legacy "# Managed by debian-update" removal.
    let legacy_fstab = format!(
        "{orig_fstab}# Managed by debian-update: id=1111-2222 preset=shared\nUUID=1111-2222 /mnt/legacy exfat rw,nofail,x-systemd.device-timeout=5s 0 0\n"
    );
    fs::write(&fstab_host, &legacy_fstab).expect("write legacy fstab");

    let runner_easy = RecordingFakeRunner::new(true);
    let easy_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "disk-mount-add",
            "--uuid",
            "ABCD-9876",
            "--fs-type",
            "exfat",
            "--mount-point",
            "/mnt/DataDrive",
            "--preset",
            "auto",
            "--timeout",
            "10",
        ]),
        &runner_easy,
        &cfg,
    );
    assert_eq!(easy_res.exit_code, EXIT_OK, "stderr={}", easy_res.stderr);
    let after_easy = fs::read_to_string(&fstab_host).expect("read after easy");
    assert!(after_easy.contains("#Generated by debian-update\nUUID=ABCD-9876  /mnt/DataDrive  exfat  rw,exec,noatime,uid="));
    assert!(after_easy.contains(",dmask=022,fmask=022,iocharset=utf8,nofail,x-systemd.device-timeout=10s,x-gvfs-show,x-gvfs-name=DataDrive  0  0\n"));

    // Edit the existing managed mount in-place (changing mountpoint /mnt/DataDrive -> /mnt/Media and passno on f2fs)
    let edit_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "disk-mount-add",
            "--uuid",
            "ABCD-9876",
            "--fs-type",
            "f2fs",
            "--mount-point",
            "/mnt/Media",
            "--preset",
            "auto",
            "--timeout",
            "10",
            "--mount-options",
            "rw,exec,noatime,nofail,x-systemd.device-timeout=10s,x-gvfs-show,x-gvfs-name=Media",
            "--passno",
            "2",
        ]),
        &runner_easy,
        &cfg,
    );
    assert_eq!(edit_res.exit_code, EXIT_OK, "stderr={}", edit_res.stderr);
    let after_edit = fs::read_to_string(&fstab_host).expect("read after edit");
    assert!(!after_edit.contains("/mnt/DataDrive"), "old managed stanza must be replaced in-place");
    assert!(after_edit.contains("#Generated by debian-update\nUUID=ABCD-9876  /mnt/Media  f2fs  rw,exec,noatime,nofail,x-systemd.device-timeout=10s,x-gvfs-show,x-gvfs-name=Media  0  2\n"));

    // Remove legacy "# Managed by debian-update" stanza cleanly (backward compatibility!)
    let rm_legacy = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "disk-mount-remove",
            "--uuid",
            "1111-2222",
            "--mount-point",
            "/mnt/legacy",
        ]),
        &runner_easy,
        &cfg,
    );
    assert_eq!(rm_legacy.exit_code, EXIT_OK, "stderr={}", rm_legacy.stderr);
    let after_rm_legacy = fs::read_to_string(&fstab_host).expect("read after rm legacy");
    assert!(!after_rm_legacy.contains("/mnt/legacy"));
    assert!(after_rm_legacy.contains("/mnt/Media"));
}

#[test]
fn printer_verbs_execute_sanitized_commands_with_jsonl_progress() {
    use debian_update_core::printers;

    let root = TempRoot::new("printers-exec");
    let root_str = root.path().to_str().expect("utf8");
    let dpkg_dir = root.path().join("var/lib/dpkg");
    fs::create_dir_all(&dpkg_dir).expect("mkdir dpkg");
    // Only avahi-daemon installed; cups, cups-browsed, ipp-usb missing.
    fs::write(
        dpkg_dir.join("status"),
        "Package: avahi-daemon\nStatus: install ok installed\n",
    )
    .expect("write dpkg status");

    let cfg = ExecConfig {
        today: Day::parse("2026-12-05").expect("day"),
        expected_uid: fs::metadata(root.path()).expect("meta").uid(),
    };

    // 1. printer-setup installs missing CUPS stack packages and enables services.
    let runner_setup = RecordingFakeRunner::new(true);
    let setup_res = run_with_config(
        &svec(&["--root", root_str, "printer-setup"]),
        &runner_setup,
        &cfg,
    );
    assert_eq!(setup_res.exit_code, EXIT_OK, "stderr={}", setup_res.stderr);
    let _ = assert_valid_jsonl_lines(&setup_res.stdout);
    let setup_cmds = runner_setup.calls();
    assert!(
        setup_cmds
            .iter()
            .any(|c| c.program == apt::APT_GET && c.args.contains(&"cups".to_owned()) && c.args.contains(&"ipp-usb".to_owned())),
        "expected apt-get install for missing CUPS packages, got {setup_cmds:?}"
    );
    assert!(
        setup_cmds
            .iter()
            .any(|c| c.program == SYSTEMCTL_BIN && c.args.contains(&"cups.service".to_owned())),
        "expected systemctl enable --now for cups services, got {setup_cmds:?}"
    );

    // 2. printer-add invokes lpadmin -p <name> -E -v <uri> -m everywhere with optional metadata.
    let runner_add = RecordingFakeRunner::new(true);
    let add_res = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "printer-add",
            "--name",
            "Office_Laser",
            "--uri",
            "ipps://192.168.1.50:443/ipp/print",
            "--description",
            "Brother Laser",
            "--location",
            "Office",
        ]),
        &runner_add,
        &cfg,
    );
    assert_eq!(add_res.exit_code, EXIT_OK, "stderr={}", add_res.stderr);
    let _ = assert_valid_jsonl_lines(&add_res.stdout);
    let add_cmds = runner_add.calls();
    assert_eq!(add_cmds.len(), 1);
    assert_eq!(add_cmds[0].program, printers::LPADMIN_BIN);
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
            "Office",
        ]
    );

    // 3. printer-manage supports all 6 queue management actions.
    for (action, expected_prog) in [
        ("set-default", printers::LPADMIN_BIN),
        ("enable", printers::CUPSENABLE_BIN),
        ("disable", printers::CUPSDISABLE_BIN),
        ("remove", printers::LPADMIN_BIN),
        ("cancel-jobs", printers::CANCEL_BIN),
        ("test-page", printers::LP_BIN),
    ] {
        let runner_mgr = RecordingFakeRunner::new(true);
        let res = run_with_config(
            &svec(&[
                "--root",
                root_str,
                "printer-manage",
                "--name",
                "Office_Laser",
                "--action",
                action,
            ]),
            &runner_mgr,
            &cfg,
        );
        assert_eq!(
            res.exit_code, EXIT_OK,
            "action={action} stderr={}",
            res.stderr
        );
        let _ = assert_valid_jsonl_lines(&res.stdout);
        let cmds = runner_mgr.calls();
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].program, expected_prog);
    }
}

#[test]
fn manage_group_blocks_sudo_removal_at_helper_boundary() {
    let root = TempRoot::new("manage-group-sudo-lockout");
    let root_str = root.path().to_str().expect("utf8 root");
    let cfg = ExecConfig {
        today: Day::parse("2026-12-05").expect("day"),
        expected_uid: fs::metadata(root.path()).expect("meta").uid(),
    };

    // 1. Removing any user from `sudo` must be rejected with zero commands executed.
    let runner_rm_sudo = RecordingFakeRunner::new(true);
    let rm_sudo = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "manage-group",
            "--user",
            "alice",
            "--group",
            "sudo",
            "--action",
            "remove",
        ]),
        &runner_rm_sudo,
        &cfg,
    );
    assert_eq!(rm_sudo.exit_code, EXIT_USAGE, "stderr={}", rm_sudo.stderr);
    assert!(
        runner_rm_sudo.calls().is_empty(),
        "sudo removal must never invoke gpasswd"
    );

    // 2. Adding a user to `sudo` remains allowed.
    let runner_add_sudo = RecordingFakeRunner::new(true);
    let add_sudo = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "manage-group",
            "--user",
            "alice",
            "--group",
            "sudo",
            "--action",
            "add",
        ]),
        &runner_add_sudo,
        &cfg,
    );
    assert_eq!(add_sudo.exit_code, EXIT_OK, "stderr={}", add_sudo.stderr);
    let _ = assert_valid_jsonl_lines(&add_sudo.stdout);
    let add_cmds = runner_add_sudo.calls();
    assert_eq!(add_cmds.len(), 1);
    assert_eq!(add_cmds[0].program, USERMOD_BIN);
    assert_eq!(add_cmds[0].args, vec!["-aG", "sudo", "--", "alice"]);

    // 3. Removing a user from a non-admin allowlisted group remains allowed.
    let runner_rm_dialout = RecordingFakeRunner::new(true);
    let rm_dialout = run_with_config(
        &svec(&[
            "--root",
            root_str,
            "manage-group",
            "--user",
            "alice",
            "--group",
            "dialout",
            "--action",
            "remove",
        ]),
        &runner_rm_dialout,
        &cfg,
    );
    assert_eq!(
        rm_dialout.exit_code, EXIT_OK,
        "stderr={}",
        rm_dialout.stderr
    );
    let _ = assert_valid_jsonl_lines(&rm_dialout.stdout);
    let rm_cmds = runner_rm_dialout.calls();
    assert_eq!(rm_cmds.len(), 1);
    assert_eq!(rm_cmds[0].program, GPASSWD_BIN);
    assert_eq!(rm_cmds[0].args, vec!["-d", "alice", "dialout"]);
}
