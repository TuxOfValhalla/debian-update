//! Reading `needrestart -b` (D18) and finding user apps still running deleted `.so` files (I91).
//!
//! In 1.0 LTS, `NEEDRESTART_MODE=a` restarted services silently without asking. Here the install
//! runs with `NEEDRESTART_SUSPEND=1` so the apt hook stays quiet, and afterwards this module runs
//! `needrestart -b` (read-only batch mode, `LC_ALL=C`):
//! * Services are validated with [`is_safe_unit`] (never an option or path) and split into
//!   offer-to-restart (`services`) and session-killing (`kept`, shown separately and never
//!   included in `0 = all`, plan §4.7).
//! * Kernel and microcode lines (`NEEDRESTART-KSTA:`, `NEEDRESTART-UCSTA:`) feed [`crate::reboot`].
//! * Session hints (`NEEDRESTART-SESS:`) prompt [`user_apps_with_old_libs`], a read-only scan of
//!   `/proc/<pid>/maps` for the user's own open apps (no root, no signals).

use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::SysRoot;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::time::Duration;

/// `needrestart` on Debian.
pub const NEEDRESTART: &str = "/usr/sbin/needrestart";

/// Time limit for `needrestart -b`.
pub const TIMEOUT: Duration = Duration::from_secs(60);

/// `needrestart -b` with `LC_ALL=C`. Batch mode prints `NEEDRESTART-*:` lines and changes nothing.
pub fn batch_cmd() -> Cmd {
    Cmd::parsed(NEEDRESTART).arg("-b").timeout(TIMEOUT)
}

/// Kernel check state from `NEEDRESTART-KSTA:`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelStatus {
    /// `0`: unknown / could not determine.
    Unknown,
    /// `1`: running kernel is current.
    Current,
    /// `2`: ABI upgrade of the running kernel.
    AbiUpgrade,
    /// `3`: a newer kernel version is installed.
    VersionUpgrade,
    /// Any other code printed by a newer `needrestart`.
    Other(String),
}

impl KernelStatus {
    fn parse(s: &str) -> Self {
        match s.trim() {
            "0" => KernelStatus::Unknown,
            "1" => KernelStatus::Current,
            "2" => KernelStatus::AbiUpgrade,
            "3" => KernelStatus::VersionUpgrade,
            other => KernelStatus::Other(other.to_owned()),
        }
    }
}

/// CPU microcode check state from `NEEDRESTART-UCSTA:`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UcodeStatus {
    /// `0`: unknown / unsupported.
    Unknown,
    /// `1`: microcode is current.
    Current,
    /// `2`: newer microcode is available and requires a reboot.
    Obsolete,
    /// Any other code printed by a newer `needrestart`.
    Other(String),
}

impl UcodeStatus {
    fn parse(s: &str) -> Self {
        match s.trim() {
            "0" => UcodeStatus::Unknown,
            "1" => UcodeStatus::Current,
            "2" => UcodeStatus::Obsolete,
            other => UcodeStatus::Other(other.to_owned()),
        }
    }
}

/// Parsed `needrestart -b` report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// `NEEDRESTART-VER:` (e.g. `"3.11"`).
    pub version: Option<String>,
    /// `NEEDRESTART-KCUR:`: running kernel release.
    pub kernel_current: Option<String>,
    /// `NEEDRESTART-KEXP:`: expected kernel release.
    pub kernel_expected: Option<String>,
    /// `NEEDRESTART-KSTA:`.
    pub kernel_status: Option<KernelStatus>,
    /// `NEEDRESTART-UCSTA:`.
    pub ucode_status: Option<UcodeStatus>,
    /// `NEEDRESTART-UCCUR:`.
    pub ucode_current: Option<String>,
    /// `NEEDRESTART-UCEXP:`.
    pub ucode_expected: Option<String>,
    /// Safe, non-session-killing systemd units from `NEEDRESTART-SVC:`, deduplicated in order.
    pub services: Vec<String>,
    /// Safe, session-killing units from `NEEDRESTART-SVC:`, deduplicated in order (never in `0 = all`).
    pub kept: Vec<String>,
    /// `NEEDRESTART-CONT:`, deduplicated in order.
    pub containers: Vec<String>,
    /// `NEEDRESTART-SESS:`, deduplicated in order.
    pub sessions: Vec<String>,
    /// Units from `NEEDRESTART-SVC:` that failed [`is_safe_unit`].
    pub rejected_units: Vec<String>,
}

/// The result of [`check`].
// Kept unboxed (`Ok(Report)`) to match the other core `*Check` enums (such as `AptCheck`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum NeedRestartCheck {
    /// `needrestart -b` succeeded and parsed cleanly.
    Ok(Report),
    /// `needrestart` is not installed.
    NotInstalled,
    /// `needrestart` failed, timed out, or printed unparseable output.
    Failed(String),
}

/// Validates a systemd unit name before passing it to `systemctl restart`.
///
/// Must be non-empty, at most 256 bytes, not starting with `'-'` or `'.'`, without `".."` or `'/'`,
/// and consisting solely of ASCII alphanumeric characters plus `'.'`, `'-'`, `'_'`, `'@'`, `':'`.
pub fn is_safe_unit(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.starts_with(['-', '.'])
        && !name.contains("..")
        && !name.contains('/')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@' | b':'))
}

const SESSION_EXACT: &[&str] = &[
    // Display managers
    "display-manager",
    "gdm",
    "gdm3",
    "sddm",
    "lightdm",
    "lxdm",
    "xdm",
    "wdm",
    "nodm",
    "greetd",
    "ly",
    "plasma-login-manager",
    // Session / bus / single-instance console
    "systemd-logind",
    "dbus",
    "dbus-broker",
    "dbus-daemon",
    "seatd",
    "elogind",
    "console-getty",
];

const SESSION_PREFIXES: &[&str] = &[
    "user@",
    "user-runtime-dir@",
    "session-",
    "getty@",
    "autovt@",
    "serial-getty@",
    "console-getty@",
    "container-getty@",
];

/// Returns `true` when restarting `unit` would kill or disrupt the user's graphical or login
/// session. Such units are kept out of `0 = all`.
pub fn is_session_unit(unit: &str) -> bool {
    let lower = unit.to_ascii_lowercase();
    let stem = lower.strip_suffix(".service").unwrap_or(&lower);
    SESSION_EXACT.contains(&stem) || SESSION_PREFIXES.iter().any(|p| stem.starts_with(p))
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// Parses `needrestart -b` output. Requires a non-empty `NEEDRESTART-VER:` line so arbitrary text
/// is never mistaken for "0 services". Unknown `NEEDRESTART-*` lines are ignored.
pub fn parse(text: &str) -> Result<Report, String> {
    let mut report = Report::default();
    for line in text.lines() {
        let line = line.trim();
        let Some((key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "NEEDRESTART-VER" => report.version = Some(val.to_owned()),
            "NEEDRESTART-KCUR" => report.kernel_current = Some(val.to_owned()),
            "NEEDRESTART-KEXP" => report.kernel_expected = Some(val.to_owned()),
            "NEEDRESTART-KSTA" => report.kernel_status = Some(KernelStatus::parse(val)),
            "NEEDRESTART-UCSTA" => report.ucode_status = Some(UcodeStatus::parse(val)),
            "NEEDRESTART-UCCUR" => report.ucode_current = Some(val.to_owned()),
            "NEEDRESTART-UCEXP" => report.ucode_expected = Some(val.to_owned()),
            "NEEDRESTART-SVC" => {
                if !is_safe_unit(val) {
                    push_unique(&mut report.rejected_units, val.to_owned());
                } else if is_session_unit(val) {
                    push_unique(&mut report.kept, val.to_owned());
                } else {
                    push_unique(&mut report.services, val.to_owned());
                }
            }
            "NEEDRESTART-CONT" => push_unique(&mut report.containers, val.to_owned()),
            "NEEDRESTART-SESS" => push_unique(&mut report.sessions, val.to_owned()),
            _ => {}
        }
    }
    if report.version.is_none() {
        return Err("missing NEEDRESTART-VER line".to_owned());
    }
    Ok(report)
}

/// Runs `needrestart -b` through `runner` and parses its report.
pub fn check(runner: &dyn CommandRunner) -> NeedRestartCheck {
    let out = match runner.run(&batch_cmd()) {
        Ok(out) => out,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return NeedRestartCheck::NotInstalled,
        Err(e) => return NeedRestartCheck::Failed(format!("needrestart could not run: {e}")),
    };
    if out.timed_out {
        return NeedRestartCheck::Failed(format!(
            "needrestart timed out after {} s",
            TIMEOUT.as_secs()
        ));
    }
    if !out.success() {
        let stderr = out.stderr_text();
        let detail = stderr.lines().find(|l| !l.trim().is_empty()).map(str::trim);
        let msg = match (detail, out.code) {
            (Some(d), _) => format!("needrestart failed: {d}"),
            (None, Some(c)) => format!("needrestart exited with code {c}"),
            (None, None) => "needrestart was ended by a signal".to_owned(),
        };
        return NeedRestartCheck::Failed(msg);
    }
    match parse(&out.stdout_text()) {
        Ok(report) => NeedRestartCheck::Ok(report),
        Err(e) => NeedRestartCheck::Failed(format!("needrestart: {e}")),
    }
}

const INFRA_COMMS: &[&str] = &[
    "systemd",
    "dbus-daemon",
    "dbus-broker",
    "bash",
    "zsh",
    "fish",
    "sh",
    "dash",
    "sshd",
    "sudo",
    "su",
    "login",
    "debian-update",
    "konsole",
    "foot",
    "kitty",
    "alacritty",
    "xfce4-terminal",
    "kwin_wayland",
    "kwin_x11",
    "plasmashell",
    "gnome-shell",
    "Hyprland",
    "sway",
    "pipewire",
    "wireplumber",
];

fn is_infra_comm(name: &str) -> bool {
    INFRA_COMMS.contains(&name)
        || name == "xdg-desktop-por"
        || name.starts_with("xdg-desktop-portal")
}

fn real_uid(status_path: &Path) -> Option<u32> {
    let text = fs::read_to_string(status_path).ok()?;
    let line = text.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    line.split_whitespace().next()?.parse().ok()
}

fn has_deleted_so(maps_path: &Path) -> bool {
    let Ok(file) = File::open(maps_path) else {
        return false;
    };
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {
                let s = String::from_utf8_lossy(&line);
                if s.contains(".so") && s.trim_end().ends_with(" (deleted)") {
                    return true;
                }
            }
        }
    }
}

fn read_comm(comm_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(comm_path).ok()?;
    let clean: String = raw.trim().chars().filter(|c| !c.is_control()).collect();
    (!clean.is_empty()).then_some(clean)
}

/// Scans `/proc` under `root` for processes owned by real `uid` (excluding `self_pid`) that still
/// map deleted `.so` files (I91). Read-only, never needs root, and never sends signals.
///
/// Core shell, terminal, compositor, and session infrastructure names are filtered out; remaining
/// app names are returned deduplicated and sorted.
pub fn user_apps_with_old_libs(root: &SysRoot, uid: u32, self_pid: u32) -> Vec<String> {
    let Ok(entries) = fs::read_dir(root.path("/proc")) else {
        return Vec::new();
    };
    let mut apps = BTreeSet::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        let dir = entry.path();
        if real_uid(&dir.join("status")) != Some(uid) {
            continue;
        }
        if !has_deleted_so(&dir.join("maps")) {
            continue;
        }
        if let Some(comm) = read_comm(&dir.join("comm"))
            && !is_infra_comm(&comm)
        {
            apps.insert(comm);
        }
    }
    apps.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use crate::testkit::fixtures::SID_CONTAINER;
    use crate::testkit::{FakeRunner, Fixture, TempDir};

    #[test]
    fn unit_validation_rejects_flags_and_paths() {
        for good in [
            "cups.service",
            "NetworkManager.service",
            "user@1000.service",
            "php8.2-fpm.service",
            "foo:bar_1.service",
        ] {
            assert!(is_safe_unit(good), "{good}");
        }
        for bad in [
            "",
            "-o",
            "--force",
            ".hidden",
            "foo/../bar.service",
            "foo/bar.service",
            "foo bar.service",
            "foo\nbar.service",
            &"a".repeat(257),
        ] {
            assert!(!is_safe_unit(bad), "{bad}");
        }
        assert!(is_safe_unit(&"a".repeat(256)));
    }

    #[test]
    fn session_unit_filter_keeps_system_services_and_catches_session_ones() {
        for keep_out in [
            "display-manager.service",
            "gdm.service",
            "gdm3",
            "SDDM.SERVICE",
            "lightdm.service",
            "lxdm.service",
            "xdm.service",
            "wdm.service",
            "nodm.service",
            "greetd.service",
            "ly.service",
            "plasma-login-manager.service",
            "systemd-logind.service",
            "dbus.service",
            "dbus-broker.service",
            "dbus-daemon.service",
            "seatd.service",
            "elogind.service",
            "user@1000.service",
            "user-runtime-dir@1000.service",
            "session-2.scope",
            "getty@tty1.service",
            "autovt@tty2.service",
            "serial-getty@ttyS0.service",
            "console-getty.service",
            "console-getty@0.service",
            "container-getty@0.service",
        ] {
            assert!(is_session_unit(keep_out), "{keep_out}");
        }
        for restartable in [
            "NetworkManager.service",
            "cups.service",
            "polkit.service",
            "ssh.service",
            "udisks2.service",
            "dbus-org.freedesktop.nm-dispatcher.service",
            "cron.service",
        ] {
            assert!(!is_session_unit(restartable), "{restartable}");
        }
    }

    #[test]
    fn real_sid_fixture_parses_cleanly() {
        let fake = FakeRunner::from_capture(SID_CONTAINER).expect("sid capture");
        let res = check(&fake);
        assert_eq!(
            res,
            NeedRestartCheck::Ok(Report {
                version: Some("3.11".to_owned()),
                ..Report::default()
            })
        );
        let calls = fake.calls_to("needrestart");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].argv, [NEEDRESTART, "-b"]);
        assert_eq!(calls[0].env, [("LC_ALL".to_owned(), "C".to_owned())]);
    }

    #[test]
    fn parses_full_batch_output_and_filters_units() {
        let raw = "\
NEEDRESTART-VER: 3.11
NEEDRESTART-KCUR: 6.17.7+deb14-amd64
NEEDRESTART-KEXP: 6.17.8+deb14-amd64
NEEDRESTART-KSTA: 3
NEEDRESTART-UCSTA: 2
NEEDRESTART-UCCUR: 0x0000001c
NEEDRESTART-UCEXP: 0x0000001d
NEEDRESTART-PID: 1234
NEEDRESTART-SVC: cups.service
NEEDRESTART-SVC: --evil
NEEDRESTART-SVC: sddm.service
NEEDRESTART-SVC: NetworkManager.service
NEEDRESTART-SVC: cups.service
NEEDRESTART-SVC: ../bad.service
NEEDRESTART-SVC: dbus-broker.service
NEEDRESTART-SVC: sddm.service
NEEDRESTART-SVC: ssh.service
NEEDRESTART-CONT: lxc-web
NEEDRESTART-CONT: lxc-web
NEEDRESTART-SESS: user@1000.service
NEEDRESTART-SESS: session-2.scope
NEEDRESTART-SESS: user@1000.service
";
        let r = parse(raw).expect("valid report");
        assert_eq!(r.version.as_deref(), Some("3.11"));
        assert_eq!(r.kernel_current.as_deref(), Some("6.17.7+deb14-amd64"));
        assert_eq!(r.kernel_expected.as_deref(), Some("6.17.8+deb14-amd64"));
        assert_eq!(r.kernel_status, Some(KernelStatus::VersionUpgrade));
        assert_eq!(r.ucode_status, Some(UcodeStatus::Obsolete));
        assert_eq!(r.ucode_current.as_deref(), Some("0x0000001c"));
        assert_eq!(r.ucode_expected.as_deref(), Some("0x0000001d"));
        assert_eq!(
            r.services,
            ["cups.service", "NetworkManager.service", "ssh.service"]
        );
        assert_eq!(r.kept, ["sddm.service", "dbus-broker.service"]);
        assert_eq!(r.rejected_units, ["--evil", "../bad.service"]);
        assert_eq!(r.containers, ["lxc-web"]);
        assert_eq!(r.sessions, ["user@1000.service", "session-2.scope"]);
    }

    #[test]
    fn parses_ksta_and_ucsta_codes_and_rejects_garbage() {
        for (code, want) in [
            ("0", KernelStatus::Unknown),
            ("1", KernelStatus::Current),
            ("2", KernelStatus::AbiUpgrade),
            ("3", KernelStatus::VersionUpgrade),
            ("9", KernelStatus::Other("9".to_owned())),
        ] {
            let r = parse(&format!(
                "NEEDRESTART-VER: 3.11\nNEEDRESTART-KSTA: {code}\n"
            ))
            .expect("ksta");
            assert_eq!(r.kernel_status, Some(want));
        }
        for (code, want) in [
            ("0", UcodeStatus::Unknown),
            ("1", UcodeStatus::Current),
            ("2", UcodeStatus::Obsolete),
            ("4", UcodeStatus::Other("4".to_owned())),
        ] {
            let r = parse(&format!(
                "NEEDRESTART-VER: 3.11\nNEEDRESTART-UCSTA: {code}\n"
            ))
            .expect("ucsta");
            assert_eq!(r.ucode_status, Some(want));
        }
        for bad in ["", "garbage output", "NEEDRESTART-SVC: cups.service\n"] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn check_reports_not_installed_and_failures() {
        let missing = FakeRunner::new().not_installed("needrestart");
        assert_eq!(check(&missing), NeedRestartCheck::NotInstalled);

        struct Fixed(Output);
        impl CommandRunner for Fixed {
            fn run(&self, _: &Cmd) -> io::Result<Output> {
                Ok(self.0.clone())
            }
        }
        assert!(matches!(
            check(&Fixed(Output {
                timed_out: true,
                ..Output::default()
            })),
            NeedRestartCheck::Failed(_)
        ));
        assert!(matches!(
            check(&Fixed(Output {
                code: Some(2),
                stderr: b"Permission denied\n".to_vec(),
                ..Output::default()
            })),
            NeedRestartCheck::Failed(msg) if msg.contains("Permission denied")
        ));
        let bad_out = FakeRunner::new().on(
            &["needrestart", "-b"],
            Fixture {
                id: "bad".into(),
                stdout: b"no header\n".to_vec(),
                stderr: Vec::new(),
                code: 0,
            },
        );
        assert!(matches!(check(&bad_out), NeedRestartCheck::Failed(_)));
    }

    fn write_proc(root: &Path, pid: u32, uid: u32, comm: &str, maps: &str) {
        let d = root.join(format!("proc/{pid}"));
        fs::create_dir_all(&d).expect("mkdir");
        fs::write(
            d.join("status"),
            format!("Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .expect("status");
        fs::write(d.join("comm"), format!("{comm}\n")).expect("comm");
        fs::write(d.join("maps"), maps).expect("maps");
    }

    #[test]
    fn user_apps_with_old_libs_filters_uid_self_infra_and_dedups() {
        let tmp = TempDir::new("i91").expect("tmp");
        let p = tmp.path();
        let deleted = "7f000000-7f001000 r-xp 00000000 08:01 123 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)\n";
        let current =
            "7f000000-7f001000 r-xp 00000000 08:01 123 /usr/lib/x86_64-linux-gnu/libssl.so.3\n";
        let memfd = "7f000000-7f001000 rw-s 00000000 00:01 999 /memfd:wayland-cursor (deleted)\n";

        // Matching user apps (including helper processes of the same app).
        write_proc(p, 100, 1000, "firefox", deleted);
        write_proc(p, 101, 1000, "firefox", deleted);
        write_proc(p, 102, 1000, "thunderbird", deleted);
        // Same uid, no deleted .so (current or memfd only).
        write_proc(p, 103, 1000, "gimp", current);
        write_proc(p, 104, 1000, "vlc", memfd);
        // Self pid is excluded.
        write_proc(p, 200, 1000, "self-app", deleted);
        // Other uids are excluded.
        write_proc(p, 300, 0, "root-app", deleted);
        write_proc(p, 301, 1001, "other-user-app", deleted);
        // Shells, terminals, compositors, audio and portals are excluded.
        for (i, infra) in [
            "bash",
            "zsh",
            "konsole",
            "foot",
            "kwin_wayland",
            "plasmashell",
            "gnome-shell",
            "Hyprland",
            "pipewire",
            "wireplumber",
            "xdg-desktop-portal-kde",
            "xdg-desktop-por",
            "debian-update",
        ]
        .iter()
        .enumerate()
        {
            write_proc(p, 400 + i as u32, 1000, infra, deleted);
        }
        // Vanished/empty comm process is skipped cleanly.
        write_proc(p, 500, 1000, "", deleted);
        fs::create_dir_all(p.join("proc/501")).expect("mkdir");
        fs::write(p.join("proc/501/status"), "Uid:\t1000\t1000\t1000\t1000\n").expect("st");

        let apps = user_apps_with_old_libs(&SysRoot::at(p), 1000, 200);
        assert_eq!(apps, ["firefox", "thunderbird"]);
    }
}
