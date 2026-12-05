//! Gates and drill mode (`docs/PROJECT_PLAN_2.0.md` §3.4, Slacky `docs/drill_mode.md`).
//!
//! Every action that changes the system has a named constant that stays `false` until a real drill
//! has passed. The constant is the master value: a gate is open when its constant is `true`, **or**
//! when a drill entry for its group is honoured. A drill opens one group for a few days through a
//! root-owned file that the owner writes with sudo and removes again, so no special build is needed.
//!
//! **The file** is [`DRILL_FILE`], one entry per line, `<group> <YYYY-MM-DD>`; empty lines and `#`
//! comments are allowed. The date is the last day (UTC, inclusive) the entry is honoured. An entry
//! counts only when the date is today or later, at most [`MAX_DAYS`] ahead, and the group is on the
//! allowlist ([`Group`]). Anything else is a bad line and is ignored, never guessed.
//!
//! **The whole file is ignored** ([`Ignored`]) when it is not a regular file (a symlink, a folder),
//! not owned by root, writable by group or others, larger than 4 KiB or not UTF-8, or when one of the
//! folders above it (`/etc/debian-update`, `/etc`, `/`) is a symlink, not owned by root or writable
//! by group or others. So a normal user can never open a gate; only someone who already is root can.
//!
//! **Where it counts:** only in an explicit run ([`Context::Explicit`]: a person at a terminal, stdin
//! and stdout are terminals). Background checks, the tray and runs without a terminal get
//! [`Context::Background`] and never a drill. The context is decided once, in `main`.
//!
//! A drill does not skip any check inside a feature; it only lets the feature start.

use crate::sysroot::SysRoot;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// The update run's changing part (D16): `sudo -v`, `apt-get update`, `--download-only`, the
/// install, Flatpak and Snap. Opened for Public Beta 26.12.1.
pub const UPDATE_RUN_OPEN: bool = true;

/// MOK signing of DKMS kernel modules (D17): staged signing and atomic replacement of unsigned or
/// untrusted modules under `/lib/modules/*/{updates,extra}`. Opened for Public Beta 26.12.1.
pub const MOK_SIGN_OPEN: bool = true;

/// CachyOS kernel installation and repackaged `.deb` writes (P4, D31–D33). Opened for Public Beta 26.12.1.
pub const KERNEL_INSTALL_GATE_OPEN: bool = true;

/// Automated NVIDIA driver installation and changes (P4, D30, D34). Opened for Public Beta 26.12.1.
pub const NVIDIA_INSTALL_GATE_OPEN: bool = true;

/// Automated kernel image Secure Boot signing via `sbsign` (D41). Opened for Public Beta 26.12.1.
pub const KERNEL_SIGN_GATE_OPEN: bool = true;

/// Privileged Polkit helper live execution (P7, D81a, D81b). Opened for Public Beta 26.12.1.
pub const HELPER_EXEC_GATE_OPEN: bool = true;

/// Limine bootloader ESP, `/etc/default/norse-limine`, and UEFI NVRAM writes (Phase 13B).
/// Opened after unit, container, and 4-case QEMU/OVMF + swtpm 2.0 drills passed.
pub const LIMINE_WRITE_GATE_OPEN: bool = true;

/// Mode 2 `sbctl` Secure Boot key creation and UEFI firmware enrollment (Phase 13B).
/// Opened after Setup Mode, User Mode append, Option ROM `--microsoft`, and QEMU/OVMF drills passed.
pub const LIMINE_SBCTL_GATE_OPEN: bool = true;

/// Easy Anti-Cheat (EAC) Linux v2 kernel/cert/boot setup writes (Wave 17).
/// Opened for Public Beta 26.12.1.
pub const EAC_SETUP_GATE_OPEN: bool = true;

/// Persistent secondary disk mounting and `/etc/fstab` writes (`core::disks`).
pub const DISK_MOUNT_WRITE_OPEN: bool = crate::disks::DISK_MOUNT_WRITE_OPEN;

/// Unified `systemd-boot` ESP, `/etc/default/norse-sdboot`, `/etc/kernel/cmdline`, and NVRAM writes.
pub const SDBOOT_WRITE_GATE_OPEN: bool = true;

/// `rEFInd` ESP, `/etc/default/norse-refind`, and UEFI NVRAM writes.
pub const REFIND_WRITE_GATE_OPEN: bool = true;

/// CUPS printer stack setup and queue management (`core::printers`).
pub const PRINTER_WRITE_OPEN: bool = crate::printers::PRINTER_WRITE_OPEN;

/// The drill file.
pub const DRILL_FILE: &str = "/etc/debian-update/drill";

/// An entry may end at most this many days ahead: drills are short on purpose.
pub const MAX_DAYS: i64 = 14;

/// The drill file may not be larger than this.
pub const MAX_FILE_BYTES: u64 = 4096;

/// A group of gates a drill may open together (the allowlist).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Group {
    /// `update-run`: [`UPDATE_RUN_OPEN`].
    UpdateRun,
    /// `mok-sign`: [`MOK_SIGN_OPEN`].
    MokSign,
    /// `kernel-install`: [`KERNEL_INSTALL_GATE_OPEN`].
    KernelInstall,
    /// `nvidia-install`: [`NVIDIA_INSTALL_GATE_OPEN`].
    NvidiaInstall,
    /// `kernel-sign`: [`KERNEL_SIGN_GATE_OPEN`].
    KernelSign,
    /// `helper-exec`: [`HELPER_EXEC_GATE_OPEN`].
    HelperExec,
    /// `limine-write`: [`LIMINE_WRITE_GATE_OPEN`].
    LimineWrite,
    /// `limine-sbctl`: [`LIMINE_SBCTL_GATE_OPEN`].
    LimineSbctl,
    /// `grub-write`: [`crate::grub::GRUB_WRITE_OPEN`].
    GrubWrite,
    /// `eac-setup`: [`EAC_SETUP_GATE_OPEN`].
    EacSetup,
    /// `disk-mount`: [`DISK_MOUNT_WRITE_OPEN`].
    DiskMount,
    /// `sdboot-write`: [`SDBOOT_WRITE_GATE_OPEN`].
    SdbootWrite,
    /// `refind-write`: [`REFIND_WRITE_GATE_OPEN`].
    RefindWrite,
    /// `printer-write`: [`PRINTER_WRITE_OPEN`].
    PrinterWrite,
}

impl Group {
    /// Every group on the allowlist.
    pub const ALL: [Group; 14] = [
        Group::UpdateRun,
        Group::MokSign,
        Group::KernelInstall,
        Group::NvidiaInstall,
        Group::KernelSign,
        Group::HelperExec,
        Group::LimineWrite,
        Group::LimineSbctl,
        Group::GrubWrite,
        Group::EacSetup,
        Group::DiskMount,
        Group::SdbootWrite,
        Group::RefindWrite,
        Group::PrinterWrite,
    ];

    /// The name in the drill file.
    pub fn name(self) -> &'static str {
        match self {
            Group::UpdateRun => "update-run",
            Group::MokSign => "mok-sign",
            Group::KernelInstall => "kernel-install",
            Group::NvidiaInstall => "nvidia-install",
            Group::KernelSign => "kernel-sign",
            Group::HelperExec => "helper-exec",
            Group::LimineWrite => "limine-write",
            Group::LimineSbctl => "limine-sbctl",
            Group::GrubWrite => "grub-write",
            Group::EacSetup => "eac-setup",
            Group::DiskMount => "disk-mount",
            Group::SdbootWrite => "sdboot-write",
            Group::RefindWrite => "refind-write",
            Group::PrinterWrite => "printer-write",
        }
    }

    /// The group with this name, if it is on the allowlist.
    pub fn parse(name: &str) -> Option<Group> {
        Group::ALL.into_iter().find(|g| g.name() == name)
    }

    /// True when every constant of the group is `true` in this build (no drill is needed).
    pub fn open_for_good(self) -> bool {
        match self {
            Group::UpdateRun => UPDATE_RUN_OPEN,
            Group::MokSign => MOK_SIGN_OPEN,
            Group::KernelInstall => KERNEL_INSTALL_GATE_OPEN,
            Group::NvidiaInstall => NVIDIA_INSTALL_GATE_OPEN,
            Group::KernelSign => KERNEL_SIGN_GATE_OPEN,
            Group::HelperExec => HELPER_EXEC_GATE_OPEN,
            Group::LimineWrite => LIMINE_WRITE_GATE_OPEN,
            Group::LimineSbctl => LIMINE_SBCTL_GATE_OPEN,
            Group::GrubWrite => crate::grub::GRUB_WRITE_OPEN,
            Group::EacSetup => EAC_SETUP_GATE_OPEN,
            Group::DiskMount => DISK_MOUNT_WRITE_OPEN,
            Group::SdbootWrite => SDBOOT_WRITE_GATE_OPEN,
            Group::RefindWrite => REFIND_WRITE_GATE_OPEN,
            Group::PrinterWrite => PRINTER_WRITE_OPEN,
        }
    }
}

/// Who is asking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    /// The default: no drill is ever honoured.
    Background,
    /// A person at a terminal started the run.
    Explicit,
}

impl Context {
    /// `Explicit` only when stdin and stdout are both terminals.
    pub fn from_terminals(stdin_tty: bool, stdout_tty: bool) -> Context {
        if stdin_tty && stdout_tty {
            Context::Explicit
        } else {
            Context::Background
        }
    }
}

/// A calendar day (UTC), as days since 1970-01-01.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Day(pub i64);

impl Day {
    /// Today in UTC.
    pub fn today() -> Day {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Day::from_unix(secs)
    }

    /// The day of a Unix time.
    pub fn from_unix(secs: u64) -> Day {
        Day(i64::try_from(secs / 86_400).unwrap_or(i64::MAX))
    }

    /// `YYYY-MM-DD` (a real date in the proleptic Gregorian calendar), else `None`.
    pub fn parse(text: &str) -> Option<Day> {
        let b = text.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return None;
        }
        let num = |r: std::ops::Range<usize>| -> Option<i64> {
            let s = text.get(r)?;
            s.bytes()
                .all(|c| c.is_ascii_digit())
                .then(|| s.parse().ok())?
        };
        let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
        if !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
            return None;
        }
        Some(Day(days_from_civil(y, m, d)))
    }
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 (Howard Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Why the whole drill file was ignored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ignored {
    /// A symlink, a folder or anything but a regular file.
    NotRegular,
    /// Not owned by root.
    NotRoot,
    /// Group or others may write it.
    Writable,
    /// One of the folders above it is a symlink, not root's or writable by others.
    UnsafeFolder(PathBuf),
    /// Larger than [`MAX_FILE_BYTES`].
    TooLarge,
    /// Not UTF-8.
    NotText,
    /// It could not be read.
    Unreadable(String),
}

/// One honoured entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The group.
    pub group: Group,
    /// The last day it is honoured.
    pub until: Day,
}

/// What the drill file says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Drill {
    /// There is no drill file (the usual case).
    Missing,
    /// The file is there and was ignored as a whole.
    Ignored(Ignored),
    /// The file was read.
    Read {
        /// The honoured entries.
        entries: Vec<Entry>,
        /// Lines that were not honoured (bad form, unknown group, expired, too far ahead).
        ignored_lines: usize,
    },
}

impl Drill {
    /// True when an honoured entry names `group`.
    pub fn opens(&self, group: Group) -> bool {
        matches!(self, Drill::Read { entries, .. } if entries.iter().any(|e| e.group == group))
    }
}

/// Reads the entries of a drill file's text for `today`.
pub fn parse_entries(text: &str, today: Day) -> (Vec<Entry>, usize) {
    let mut entries = Vec::new();
    let mut bad = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut f = line.split_whitespace();
        let entry = match (f.next(), f.next(), f.next()) {
            (Some(g), Some(d), None) => Group::parse(g).zip(Day::parse(d)),
            _ => None,
        };
        match entry {
            Some((group, until)) if until >= today && until.0 - today.0 <= MAX_DAYS => {
                if !entries.iter().any(|e: &Entry| e.group == group) {
                    entries.push(Entry { group, until });
                }
            }
            _ => bad += 1,
        }
    }
    (entries, bad)
}

/// Checks the file's own metadata (see the module text). `owner` is root (0) in production.
fn check_file(meta: &std::fs::Metadata, owner: u32) -> Result<(), Ignored> {
    if !meta.file_type().is_file() {
        return Err(Ignored::NotRegular);
    }
    if meta.uid() != owner {
        return Err(Ignored::NotRoot);
    }
    if meta.mode() & 0o022 != 0 {
        return Err(Ignored::Writable);
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(Ignored::TooLarge);
    }
    Ok(())
}

/// Checks every folder from the file's parent up to the root of `root`.
fn check_folders(root: &SysRoot, file: &Path, owner: u32) -> Result<(), Ignored> {
    let mut dir = file.parent();
    while let Some(d) = dir {
        let real = root.path(d);
        let bad = || Ignored::UnsafeFolder(d.to_path_buf());
        let meta = std::fs::symlink_metadata(&real).map_err(|_| bad())?;
        if !meta.file_type().is_dir() || meta.uid() != owner || meta.mode() & 0o022 != 0 {
            return Err(bad());
        }
        dir = d.parent();
    }
    Ok(())
}

/// Reads [`DRILL_FILE`] under `root` with the owner check for `owner` (root, 0, in production;
/// tests pass their own uid because they cannot make root-owned files).
pub fn read_drill_owned_by(root: &SysRoot, today: Day, owner: u32) -> Drill {
    let file = Path::new(DRILL_FILE);
    let real = root.path(file);
    let meta = match std::fs::symlink_metadata(&real) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Drill::Missing,
        Err(e) => return Drill::Ignored(Ignored::Unreadable(e.to_string())),
    };
    if let Err(why) = check_file(&meta, owner).and_then(|()| check_folders(root, file, owner)) {
        return Drill::Ignored(why);
    }
    let bytes = match std::fs::read(&real) {
        Ok(b) => b,
        Err(e) => return Drill::Ignored(Ignored::Unreadable(e.to_string())),
    };
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Drill::Ignored(Ignored::TooLarge);
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return Drill::Ignored(Ignored::NotText);
    };
    let (entries, ignored_lines) = parse_entries(&text, today);
    Drill::Read {
        entries,
        ignored_lines,
    }
}

/// Reads [`DRILL_FILE`] under `root`; it must belong to root.
pub fn read_drill(root: &SysRoot, today: Day) -> Drill {
    read_drill_owned_by(root, today, 0)
}

/// The state of one gate group for this run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gate {
    /// The group.
    pub group: Group,
    /// The gate is open (constant or drill).
    pub open: bool,
    /// It is open only because of a drill entry: say so once (`Note::DrillOpen`).
    pub by_drill: bool,
    /// What the drill file said (for the run log and the flight recorder).
    pub drill: Drill,
}

/// Decides `group` for a run in `ctx`. A background context never reads the drill file.
pub fn decide(group: Group, ctx: Context, drill: impl FnOnce() -> Drill) -> Gate {
    decide_for_state(group, group.open_for_good(), ctx, drill)
}

fn decide_for_state(
    group: Group,
    open_for_good: bool,
    ctx: Context,
    drill: impl FnOnce() -> Drill,
) -> Gate {
    if open_for_good {
        return Gate {
            group,
            open: true,
            by_drill: false,
            drill: Drill::Missing,
        };
    }
    if ctx == Context::Background {
        return Gate {
            group,
            open: false,
            by_drill: false,
            drill: Drill::Missing,
        };
    }
    let d = drill();
    let open = d.opens(group);
    Gate {
        group,
        open,
        by_drill: open,
        drill: d,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TempDir;
    use std::os::unix::fs::PermissionsExt;

    fn day(s: &str) -> Day {
        Day::parse(s).expect(s)
    }

    #[test]
    fn public_beta_gates_are_open() {
        const { assert!(UPDATE_RUN_OPEN) };
        const { assert!(MOK_SIGN_OPEN) };
        assert!(Group::UpdateRun.open_for_good());
        assert!(Group::MokSign.open_for_good());
        assert_eq!(Group::parse("update-run"), Some(Group::UpdateRun));
        assert_eq!(Group::parse("mok-sign"), Some(Group::MokSign));
        assert_eq!(Group::MokSign.name(), "mok-sign");
    }

    #[test]
    fn mok_sign_drill_opens_only_mok_sign_in_explicit_context() {
        let (t, r) = root_with(Some("mok-sign 2026-11-25\n"), 0o644);
        let d = read_drill_owned_by(&r, day("2026-11-21"), me(t.path()));
        assert!(d.opens(Group::MokSign), "{d:?}");
        assert!(!d.opens(Group::UpdateRun));

        // Verify drill-override semantics when a gate is closed.
        let g = decide_for_state(Group::MokSign, false, Context::Explicit, || d.clone());
        assert!(g.open && g.by_drill);
        assert_eq!(g.group, Group::MokSign);

        let g_update = decide_for_state(Group::UpdateRun, false, Context::Explicit, || d.clone());
        assert!(!g_update.open && !g_update.by_drill);

        let g_bg = decide_for_state(Group::MokSign, false, Context::Background, || {
            panic!("background run must not read drill file")
        });
        assert!(!g_bg.open && !g_bg.by_drill);
    }

    #[test]
    fn dates_are_real_days() {
        assert_eq!(day("1970-01-01"), Day(0));
        assert_eq!(day("2026-11-21"), Day::from_unix(1_795_219_200));
        assert_eq!(day("2028-02-29").0 - day("2028-02-28").0, 1);
        for bad in [
            "2026-02-29",
            "2026-13-01",
            "2026-00-10",
            "2026-1-01",
            "26-11-21",
            "2026-11-32",
            "2026/11/21",
            "+026-11-21",
        ] {
            assert_eq!(Day::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn entries_follow_the_rules() {
        let today = day("2026-11-21");
        let text = "# a drill\n\nupdate-run 2026-11-25\nupdate-run 2026-11-20\nkernel 2026-11-25\nupdate-run 2026-12-30\nupdate-run\nupdate-run 2026-11-25 extra\n";
        let (e, bad) = parse_entries(text, today);
        assert_eq!(
            e,
            [Entry {
                group: Group::UpdateRun,
                until: day("2026-11-25")
            }]
        );
        assert_eq!(bad, 5);
        // Today is still honoured, 14 days ahead too, 15 not.
        assert_eq!(parse_entries("update-run 2026-11-21", today).0.len(), 1);
        assert_eq!(parse_entries("update-run 2026-12-05", today).0.len(), 1);
        assert_eq!(parse_entries("update-run 2026-12-06", today).0.len(), 0);
    }

    fn me(dir: &Path) -> u32 {
        std::fs::metadata(dir).expect("meta").uid()
    }

    fn root_with(text: Option<&str>, mode: u32) -> (TempDir, SysRoot) {
        let t = TempDir::new("gates").expect("tmp");
        let etc = t.path().join("etc/debian-update");
        std::fs::create_dir_all(&etc).expect("mkdir");
        for d in [t.path(), &t.path().join("etc"), &etc] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        if let Some(text) = text {
            let f = etc.join("drill");
            std::fs::write(&f, text).expect("write");
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).expect("chmod");
        }
        let r = SysRoot::at(t.path());
        (t, r)
    }

    #[test]
    fn a_safe_file_opens_the_group() {
        let (t, r) = root_with(Some("update-run 2026-11-25\n"), 0o644);
        let d = read_drill_owned_by(&r, day("2026-11-21"), me(t.path()));
        assert!(d.opens(Group::UpdateRun), "{d:?}");
        let g = decide_for_state(Group::UpdateRun, false, Context::Explicit, || d.clone());
        assert!(g.open && g.by_drill);
        // After the end date it is closed again.
        let d = read_drill_owned_by(&r, day("2026-11-26"), me(t.path()));
        assert!(!d.opens(Group::UpdateRun));
    }

    #[test]
    fn a_file_the_user_owns_is_ignored_in_production() {
        // The test's files belong to the test user, not root: exactly what an attacker could write.
        let (t, r) = root_with(Some("update-run 2026-11-25\n"), 0o644);
        if me(t.path()) == 0 {
            return; // running as root: the files are root's
        }
        assert_eq!(
            read_drill(&r, day("2026-11-21")),
            Drill::Ignored(Ignored::NotRoot)
        );
    }

    #[test]
    fn unsafe_files_and_folders_are_ignored() {
        let today = day("2026-11-21");
        let (t, r) = root_with(Some("update-run 2026-11-25\n"), 0o664);
        let uid = me(t.path());
        assert_eq!(
            read_drill_owned_by(&r, today, uid),
            Drill::Ignored(Ignored::Writable)
        );

        let (t, r) = root_with(Some("update-run 2026-11-25\n"), 0o644);
        let etc = t.path().join("etc");
        std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        assert_eq!(
            read_drill_owned_by(&r, today, uid),
            Drill::Ignored(Ignored::UnsafeFolder(PathBuf::from("/etc")))
        );

        let (t, r) = root_with(None, 0o644);
        let target = t.path().join("elsewhere");
        std::fs::write(&target, "update-run 2026-11-25\n").expect("write");
        std::os::unix::fs::symlink(&target, t.path().join("etc/debian-update/drill"))
            .expect("symlink");
        assert_eq!(
            read_drill_owned_by(&r, today, uid),
            Drill::Ignored(Ignored::NotRegular)
        );

        let (t, r) = root_with(Some(&"#".repeat(5000)), 0o644);
        assert_eq!(
            read_drill_owned_by(&r, today, me(t.path())),
            Drill::Ignored(Ignored::TooLarge)
        );

        let (_t, r) = root_with(None, 0o644);
        assert_eq!(read_drill_owned_by(&r, today, uid), Drill::Missing);
    }

    #[test]
    fn a_background_run_never_reads_the_file() {
        let g = decide_for_state(Group::UpdateRun, false, Context::Background, || {
            panic!("the drill file must not be read")
        });
        assert!(!g.open && !g.by_drill);
        let g_open = decide(Group::UpdateRun, Context::Background, || {
            panic!("an open gate must not read the drill file")
        });
        assert!(g_open.open && !g_open.by_drill);
        assert_eq!(Context::from_terminals(true, false), Context::Background);
        assert_eq!(Context::from_terminals(false, true), Context::Background);
        assert_eq!(Context::from_terminals(true, true), Context::Explicit);
    }

    #[test]
    fn all_fourteen_gate_constants_are_open_and_parse_roundtrip() {
        const { assert!(UPDATE_RUN_OPEN) };
        const { assert!(MOK_SIGN_OPEN) };
        const { assert!(KERNEL_INSTALL_GATE_OPEN) };
        const { assert!(NVIDIA_INSTALL_GATE_OPEN) };
        const { assert!(KERNEL_SIGN_GATE_OPEN) };
        const { assert!(HELPER_EXEC_GATE_OPEN) };
        const { assert!(LIMINE_WRITE_GATE_OPEN) };
        const { assert!(LIMINE_SBCTL_GATE_OPEN) };
        const { assert!(crate::grub::GRUB_WRITE_OPEN) };
        const { assert!(EAC_SETUP_GATE_OPEN) };
        const { assert!(DISK_MOUNT_WRITE_OPEN) };
        const { assert!(SDBOOT_WRITE_GATE_OPEN) };
        const { assert!(REFIND_WRITE_GATE_OPEN) };
        const { assert!(PRINTER_WRITE_OPEN) };

        assert_eq!(Group::ALL.len(), 14);
        let expected = [
            (Group::UpdateRun, "update-run"),
            (Group::MokSign, "mok-sign"),
            (Group::KernelInstall, "kernel-install"),
            (Group::NvidiaInstall, "nvidia-install"),
            (Group::KernelSign, "kernel-sign"),
            (Group::HelperExec, "helper-exec"),
            (Group::LimineWrite, "limine-write"),
            (Group::LimineSbctl, "limine-sbctl"),
            (Group::GrubWrite, "grub-write"),
            (Group::EacSetup, "eac-setup"),
            (Group::DiskMount, "disk-mount"),
            (Group::SdbootWrite, "sdboot-write"),
            (Group::RefindWrite, "refind-write"),
            (Group::PrinterWrite, "printer-write"),
        ];
        for (group, name) in expected {
            assert!(
                group.open_for_good(),
                "{group:?} gate should be open in Public Beta"
            );
            assert_eq!(group.name(), name);
            assert_eq!(Group::parse(name), Some(group));
        }
    }

    #[test]
    fn each_of_the_nine_groups_opens_only_itself_with_valid_drill() {
        let today = day("2026-11-21");
        for target in Group::ALL {
            let line = format!("{} 2026-11-25\n", target.name());
            let (t, r) = root_with(Some(&line), 0o644);
            let d = read_drill_owned_by(&r, today, me(t.path()));

            for other in Group::ALL {
                let g = decide(other, Context::Explicit, || d.clone());
                if other.open_for_good() {
                    assert!(g.open && !g.by_drill, "{other:?} is open permanently");
                } else if other == target {
                    assert!(g.open && g.by_drill, "{target:?} should be open");
                } else {
                    assert!(
                        !g.open && !g.by_drill,
                        "{other:?} must stay closed when only {target:?} is drilled"
                    );
                }

                let bg = decide(other, Context::Background, || {
                    panic!("background run must not read drill file for {other:?}")
                });
                assert_eq!(bg.open, other.open_for_good());
                assert!(!bg.by_drill);
            }
        }
    }

    #[test]
    fn all_nine_groups_ignore_user_owned_and_world_writable_drill_files() {
        let today = day("2026-11-21");
        let all_lines: String = Group::ALL
            .iter()
            .map(|g| format!("{} 2026-11-25\n", g.name()))
            .collect();

        // World-writable (0o666) drill file must be ignored for all 9 groups even if owner matches.
        let (t_world, r_world) = root_with(Some(&all_lines), 0o666);
        let d_world = read_drill_owned_by(&r_world, today, me(t_world.path()));
        assert_eq!(d_world, Drill::Ignored(Ignored::Writable));
        for group in Group::ALL {
            let g = decide(group, Context::Explicit, || d_world.clone());
            assert_eq!(
                g.open,
                group.open_for_good(),
                "{group:?} must not open via world-writable drill file"
            );
            assert!(!g.by_drill);
        }

        // Group-writable (0o664) drill file must also be ignored.
        let (t_grp, r_grp) = root_with(Some(&all_lines), 0o664);
        let d_grp = read_drill_owned_by(&r_grp, today, me(t_grp.path()));
        assert_eq!(d_grp, Drill::Ignored(Ignored::Writable));
        for group in Group::ALL {
            assert!(!d_grp.opens(group));
        }

        // User-owned drill file (non-root) must be ignored in production `read_drill`.
        let (t_user, r_user) = root_with(Some(&all_lines), 0o644);
        if me(t_user.path()) != 0 {
            let d_user = read_drill(&r_user, today);
            assert_eq!(d_user, Drill::Ignored(Ignored::NotRoot));
            for group in Group::ALL {
                let g = decide(group, Context::Explicit, || d_user.clone());
                assert_eq!(
                    g.open,
                    group.open_for_good(),
                    "{group:?} must not open via user-owned drill file"
                );
                assert!(!g.by_drill);
            }
        }
    }
}
