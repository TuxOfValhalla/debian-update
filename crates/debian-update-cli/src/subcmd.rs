//! Read-only CLI subcommands (`mcp`, `doctor`, `sources`, `held`, `conffiles`, `status`,
//! `repair-check`, `plan`, `tweaks`, `appimages`, `nvidia`, `amd`, `sysadmin`, `boot-check`,
//! `bootloader`) and top-level argument parsing for `debian-update`.
//!
//! Safety invariants:
//! * Every subcommand in this module is strictly read-only on system state (never runs `sudo`,
//!   never modifies `/etc`, never installs or removes packages).
//! * `mcp` never writes anything to stdout outside the JSON-RPC 2.0 stdio transport
//!   ([`debian_update_core::mcp::protocol::serve`]), never spawns a dot-clock thread, and refuses
//!   to run as root (`euid == 0`, exit code [`mcp::ROOT_EXIT_CODE`]).
//! * `conffiles` reports metadata and recommendations only and never reads or prints the contents
//!   of sensitive files.
//!
//! Exit codes:
//! * `mcp`: `0` on clean EOF, `2` (`mcp::ROOT_EXIT_CODE`) if run as root, `1` on config/I/O error.
//! * `doctor`: `0` on `Ok`/`Info`/`Unknown`/`Warn`, `1` on `Problem`.
//! * `sources`: `0` when no `FindingSeverity::Error` is present, `1` if any error finding exists.
//! * `held`: `0` on successful simulation, `1` if `apt-get -s upgrade` failed.
//! * `conffiles`: `0`.
//! * `status`: `0`.
//! * `repair-check`: `0` on `RepairRisk::NotNeeded`, `1` when repair is needed, blocked, or unknown.
//! * `plan`: `0` on `UpToDate`/`Ready`, `1` on `BlockedVeto`/`NeedsRepairFirst`/`LockBusy`/`NeedsConsentOverride`.
//! * `tweaks`: `0`.
//! * `appimages`: `0`.
//! * `nvidia`: `0` on `NoNvidiaHardware`/`Coherent`, `1` on conflict, mismatch, missing modules, or missing userspace.
//! * `amd`: `0` when no AMD/Mesa/ROCm conflict or broken state is detected, `1` otherwise.
//! * `sysadmin`: `0`.
//! * `boot-check`: `0` when all inspected kernels are `BootReady` (or none present), `1` if any defect is detected.
//! * `bootloader`: `0` when no shadowing menus, overlay lock, or dual-loader triad defects are detected, `1` otherwise.

use crate::exec::{Exec, SystemExec};
use crate::run::exit;
use debian_update_core::amd::{self, AmdComputeRecommendation};
use debian_update_core::appimage::{self, ExternalManager, UpdateSource};
use debian_update_core::apt::{self, AptCheck};
use debian_update_core::bootverify::{
    self, DualLoaderVerdict, LimineCheckItem, LimineTriadInput, TriadCheckItem, TriadVerdict,
};
use debian_update_core::conffiles::{self, ConffileGroup, Recommendation};
use debian_update_core::doctor::{self, CheckStatus, DoctorContext};
use debian_update_core::dpkg;
use debian_update_core::eac::{self, EacVerdict};
use debian_update_core::engine::{self, PreRunConfig, PreRunVerdict};
use debian_update_core::grub::{self, BootSeverity};
use debian_update_core::held::{self, JudgeInputs, Verdict};
use debian_update_core::kernel;
use debian_update_core::limine::{
    self, Enrollment, EspCapacityTier, EspProbe, OverlayBootLock, SignerMode,
};
use debian_update_core::mcp::redact::Redactor;
use debian_update_core::mcp::{self, McpConfig, McpServer};
use debian_update_core::nvidia::{self, ModuleSource, TrinityVerdict};
use debian_update_core::plan::{Decision, FindingCategory, Mode};
use debian_update_core::refind;
use debian_update_core::runner::{Cmd, CommandRunner, Output};
use debian_update_core::sdboot;
use debian_update_core::sources::{self, FindingKind, FindingSeverity, RepoType, SourceFormat};
use debian_update_core::status;
use debian_update_core::statusfile;
use debian_update_core::sysadmin::{self, FirewallBackend};
use debian_update_core::sysroot::SysRoot;
use debian_update_core::transitions::{self, ExcuseInfo, FeedResult, TransitionInfo};
use debian_update_core::tweaks::{self, TweakScope, TweakState};
use debian_update_core::txlog::{self, RepairRisk};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Concise plain-English subcommand usage appended to `--help`.
pub const SUBCOMMAND_HELP: &str = "\nSubcommands (read-only):\n\
  debian-update mcp                          Start the read-only JSON-RPC 2.0 MCP server on stdio\n\
  debian-update doctor [--json]              Run system and desktop health checks\n\
  debian-update sources [--json]             Inspect APT software sources and diagnostics\n\
  debian-update held [--json]                Explain held-back APT packages\n\
  debian-update conffiles [--json]           Scan /etc for leftover configuration files (metadata only)\n\
  debian-update status [--json]              Show cached update status\n\
  debian-update repair-check [--json]        Check whether dpkg/apt repair is needed and safe\n\
  debian-update plan [--expert] [--json]     Assess pre-run update plan, fingerprint, and safety guards\n\
  debian-update tweaks [--json]              Inspect system and user drop-in tweaks\n\
  debian-update appimages [--json]           Discover AppImages, managers, rollback files, and FUSE status\n\
  debian-update nvidia [--json]              Inspect NVIDIA hardware, i386 readiness, and kernel coherence\n\
  debian-update amd [--json]                 Inspect AMD GPUs, Mesa multiarch parity, ROCm, and dmem readiness\n\
  debian-update sysadmin [--json]            Inspect firewall, failed systemd services, and hardware groups\n\
  debian-update boot-check [--json]          Audit GRUB configuration and kernel boot triads\n\
  debian-update bootloader [--json]          Inspect ESP, GRUB/Limine coexistence, and dual-loader boot triads\n\
  debian-update hash-check [--json]          Verify FAT32 ESP mount and Limine BLAKE2b hashes\n\
  debian-update limine-edit                  Safely edit Limine Zone 1 in $EDITOR and auto-enroll\n\
  debian-update limine-update                Regenerate Limine Zone 2, hash assets, and re-enroll\n\
  debian-update sdboot-status [--json]       Inspect unified systemd-boot deployment and Snapper overlay state\n\
  debian-update sdboot-check [--json]        Verify FAT32 ESP, loader.conf, BLS assets, and PE signatures\n\
  debian-update sdboot-update                Sync unified systemd-boot entries, pool, and Snapper via helper\n\
  debian-update refind-status [--json]       Inspect rEFInd deployment, Btrfs driver, and EAC PCR 7 hygiene\n\
  debian-update refind-check [--json]        Verify rEFInd FAT32 ESP, binary, Btrfs driver, and PE signatures\n\
  debian-update eac [--json]                 Inspect Easy Anti-Cheat (EAC) Linux v2 readiness and boot chain\n\
  debian-update eac-run [--dry-run] -- CMD   Launch game directly on EAC kernel, or queue + BootNext reboot into EAC\n\
  debian-update eac-resume [--dry-run]       Auto-resume queued norse-eac-run launch after booting into EAC";

/// Parsed CLI invocation for `debian-update`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Interactive update run (`debian-update [--pause-at-exit]`).
    Update {
        /// Wait for Enter before exiting when stdin is a terminal.
        pause_at_exit: bool,
    },
    /// Print program version and exit 0.
    Version,
    /// Print usage and exit 0.
    Help,
    /// Start the read-only JSON-RPC 2.0 MCP server over stdio.
    Mcp,
    /// Run read-only system and desktop health checks.
    Doctor {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Inspect APT software sources.
    Sources {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Explain held-back APT packages.
    Held {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Scan `/etc` for leftover dpkg/ucf configuration files (metadata only).
    Conffiles {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Show cached `status.json` summary.
    Status {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Assess whether dpkg/apt repair is needed and safe (strictly read-only).
    RepairCheck {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Assess pre-run update plan, fingerprint, and safety guards (strictly read-only).
    Plan {
        /// Evaluate removals with [`Mode::Expert`] instead of [`Mode::Simple`].
        expert: bool,
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Inspect system and user performance/usability drop-in tweaks.
    Tweaks {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Discover AppImages, managers, rollback `.prev` files, and FUSE readiness.
    AppImages {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Inspect NVIDIA hardware, `i386` Steam readiness, and Holy Trinity kernel coherence.
    Nvidia {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Inspect AMD GPUs, Mesa multiarch parity, ROCm state, and `dmem` VRAM cgroup readiness.
    Amd {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Inspect firewall, failed systemd services, and hardware/administrator groups.
    Sysadmin {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Audit GRUB configuration and kernel boot triads.
    BootCheck {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Inspect ESP, GRUB/Limine coexistence, shadowing menus, overlay locks, and dual-loader triads.
    Bootloader {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Verify FAT32 ESP mount, enrolled Limine config BLAKE2b hash, and all asset hashes.
    HashCheck {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Safely edit Limine Zone 1 (above NORSE-LIMINE-MANAGED) in `$EDITOR` and auto-enroll via helper.
    LimineEdit,
    /// Regenerate Limine Zone 2, hash assets, enroll config, and sign via helper.
    LimineUpdate,
    /// Inspect unified `systemd-boot` deployment, profile, and Snapper overlay readiness.
    SdbootStatus {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Verify FAT32 ESP mount, `loader.conf`, BLS Type #1 assets, and PE signatures.
    SdbootCheck {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Sync unified `systemd-boot` entries, deduplicated pool, and Snapper snapshots via helper.
    SdbootUpdate,
    /// Inspect `rEFInd` deployment, Btrfs driver, and EAC PCR 7 scan hygiene.
    RefindStatus {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Verify `rEFInd` FAT32 ESP mount, binary, `refind.conf`, Btrfs driver, EAC hygiene, and PE signatures.
    RefindCheck {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Inspect Easy Anti-Cheat (EAC) Linux v2 readiness, bootloader tier, NVIDIA ABI, and recovery risks.
    Eac {
        /// Emit structured JSON instead of plain English text.
        json: bool,
    },
    /// Steam / Heroic / Lutris game wrapper (`norse-eac-run %command%`): runs immediately on EAC
    /// kernel, or queues pending launch + triggers UEFI BootNext reboot into CachyOS EAC.
    EacRun {
        /// Validate and stage without rebooting or executing the game.
        dry_run: bool,
        /// Command and arguments to launch.
        argv: Vec<String>,
    },
    /// One-shot login resume invoked by `norse-eac-resume.desktop` to auto-launch a queued EAC game.
    EacResume {
        /// Inspect and consume state without spawning the game.
        dry_run: bool,
    },
}

impl Command {
    /// Returns `true` when this command is a read-only diagnostic subcommand handled by
    /// [`run_diagnostic`].
    pub fn is_diagnostic(&self) -> bool {
        matches!(
            self,
            Command::Doctor { .. }
                | Command::Sources { .. }
                | Command::Held { .. }
                | Command::Conffiles { .. }
                | Command::Status { .. }
                | Command::RepairCheck { .. }
                | Command::Plan { .. }
                | Command::Tweaks { .. }
                | Command::AppImages { .. }
                | Command::Nvidia { .. }
                | Command::Amd { .. }
                | Command::Sysadmin { .. }
                | Command::BootCheck { .. }
                | Command::Bootloader { .. }
                | Command::HashCheck { .. }
                | Command::SdbootStatus { .. }
                | Command::SdbootCheck { .. }
                | Command::RefindStatus { .. }
                | Command::RefindCheck { .. }
                | Command::Eac { .. }
        )
    }
}

/// Parses command-line arguments after `argv[0]`.
///
/// Preserves existing flags (`--pause-at-exit`, `--version`, `--help`/`-h`) while adding the
/// read-only subcommands and rejecting invalid combinations (such as `mcp --json` or
/// `--pause-at-exit doctor`).
pub fn parse(args: &[String]) -> Result<Command, String> {
    let Some((first, rest)) = args.split_first() else {
        return Ok(Command::Update {
            pause_at_exit: false,
        });
    };

    match first.as_str() {
        "mcp" => {
            if let Some(extra) = rest.first() {
                return Err(extra.clone());
            }
            return Ok(Command::Mcp);
        }
        "doctor" => {
            return Ok(Command::Doctor {
                json: parse_json_flag(rest)?,
            });
        }
        "sources" => {
            return Ok(Command::Sources {
                json: parse_json_flag(rest)?,
            });
        }
        "held" => {
            return Ok(Command::Held {
                json: parse_json_flag(rest)?,
            });
        }
        "conffiles" => {
            return Ok(Command::Conffiles {
                json: parse_json_flag(rest)?,
            });
        }
        "status" => {
            return Ok(Command::Status {
                json: parse_json_flag(rest)?,
            });
        }
        "repair-check" => {
            return Ok(Command::RepairCheck {
                json: parse_json_flag(rest)?,
            });
        }
        "plan" => {
            let (expert, json) = parse_plan_flags(rest)?;
            return Ok(Command::Plan { expert, json });
        }
        "tweaks" => {
            return Ok(Command::Tweaks {
                json: parse_json_flag(rest)?,
            });
        }
        "appimages" => {
            return Ok(Command::AppImages {
                json: parse_json_flag(rest)?,
            });
        }
        "nvidia" => {
            return Ok(Command::Nvidia {
                json: parse_json_flag(rest)?,
            });
        }
        "amd" => {
            return Ok(Command::Amd {
                json: parse_json_flag(rest)?,
            });
        }
        "sysadmin" => {
            return Ok(Command::Sysadmin {
                json: parse_json_flag(rest)?,
            });
        }
        "boot-check" => {
            return Ok(Command::BootCheck {
                json: parse_json_flag(rest)?,
            });
        }
        "bootloader" => {
            return Ok(Command::Bootloader {
                json: parse_json_flag(rest)?,
            });
        }
        "hash-check" => {
            return Ok(Command::HashCheck {
                json: parse_json_flag(rest)?,
            });
        }
        "limine-edit" => {
            if let Some(extra) = rest.first() {
                return Err(extra.clone());
            }
            return Ok(Command::LimineEdit);
        }
        "limine-update" => {
            if let Some(extra) = rest.first() {
                return Err(extra.clone());
            }
            return Ok(Command::LimineUpdate);
        }
        "sdboot-status" => {
            return Ok(Command::SdbootStatus {
                json: parse_json_flag(rest)?,
            });
        }
        "sdboot-check" => {
            return Ok(Command::SdbootCheck {
                json: parse_json_flag(rest)?,
            });
        }
        "sdboot-update" => {
            if let Some(extra) = rest.first() {
                return Err(extra.clone());
            }
            return Ok(Command::SdbootUpdate);
        }
        "refind-status" => {
            return Ok(Command::RefindStatus {
                json: parse_json_flag(rest)?,
            });
        }
        "refind-check" => {
            return Ok(Command::RefindCheck {
                json: parse_json_flag(rest)?,
            });
        }
        "eac" => {
            return Ok(Command::Eac {
                json: parse_json_flag(rest)?,
            });
        }
        "eac-run" => {
            let mut dry_run = false;
            let mut idx = 0usize;
            while idx < rest.len() {
                match rest[idx].as_str() {
                    "--dry-run" => {
                        dry_run = true;
                        idx += 1;
                    }
                    "--" => {
                        idx += 1;
                        break;
                    }
                    _ => break,
                }
            }
            let argv = rest[idx..].to_vec();
            if argv.is_empty() {
                return Err("eac-run requires a command after '--' (e.g. norse-eac-run %command%)"
                    .to_owned());
            }
            return Ok(Command::EacRun { dry_run, argv });
        }
        "eac-resume" => {
            let mut dry_run = false;
            for arg in rest {
                match arg.as_str() {
                    "--dry-run" => dry_run = true,
                    other => return Err(other.to_owned()),
                }
            }
            return Ok(Command::EacResume { dry_run });
        }
        _ => {}
    }

    let mut pause_at_exit = false;
    let mut version = false;
    let mut help = false;
    for arg in args {
        match arg.as_str() {
            "--pause-at-exit" => pause_at_exit = true,
            "--version" => version = true,
            "--help" | "-h" => help = true,
            other => return Err(other.to_owned()),
        }
    }
    if version {
        Ok(Command::Version)
    } else if help {
        Ok(Command::Help)
    } else {
        Ok(Command::Update { pause_at_exit })
    }
}

fn parse_json_flag(rest: &[String]) -> Result<bool, String> {
    match rest {
        [] => Ok(false),
        [flag] if flag == "--json" => Ok(true),
        [other, ..] => Err(other.clone()),
    }
}

fn parse_plan_flags(rest: &[String]) -> Result<(bool, bool), String> {
    let mut expert = false;
    let mut json = false;
    for arg in rest {
        match arg.as_str() {
            "--expert" if !expert => expert = true,
            "--json" if !json => json = true,
            _ => return Err(arg.clone()),
        }
    }
    Ok((expert, json))
}

/// Read-only [`CommandRunner`] adapter over [`SystemExec::direct`] (scrubs environment, writes no
/// run log).
struct DirectRunner(SystemExec);

impl CommandRunner for DirectRunner {
    fn run(&self, cmd: &Cmd) -> io::Result<Output> {
        self.0.query(cmd)
    }
}

fn env_home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn env_xdg_dir(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

fn default_cache_dir() -> Option<PathBuf> {
    env_xdg_dir("XDG_CACHE_HOME")
        .or_else(|| env_home().map(|h| h.join(".cache")))
        .map(|base| base.join("debian-update"))
}

/// Runs `debian-update mcp` on stdio.
///
/// Refuses to start as root (`euid == 0`) with exit code [`mcp::ROOT_EXIT_CODE`] (`2`), writing
/// only to stderr on errors so stdout remains strictly reserved for JSON-RPC 2.0 messages.
pub fn run_mcp() -> i32 {
    let euid = match mcp::current_euid() {
        Ok(uid) => uid,
        Err(msg) => {
            eprintln!("Cannot start MCP server: {msg}");
            return exit::ERROR;
        }
    };
    if let Err(code) = mcp::refuse_if_root(euid) {
        eprintln!("The MCP server refuses to run as root; run it as a normal user.");
        return code;
    }

    let home = env_home();
    let config = match &home {
        Some(h) => match McpConfig::load_optional(&McpConfig::default_path(h)) {
            Ok(cfg) => cfg,
            Err(msg) => {
                eprintln!("Cannot load MCP configuration: {msg}");
                return exit::ERROR;
            }
        },
        None => McpConfig::default(),
    };

    let root = SysRoot::real();
    let redactor = Redactor::from_system(&root, config.redaction);
    let runner = DirectRunner(SystemExec::direct());

    let mut server = McpServer::new(root, &runner, config, redactor).with_euid(euid);
    if let Some(h) = home {
        server = server.with_home_dir(h);
    }
    if let Some(state_dir) = env_xdg_dir("XDG_STATE_HOME") {
        server = server.with_state_dir(state_dir);
    }
    if let Some(cache_dir) = default_cache_dir() {
        server = server.with_cache_dir(cache_dir);
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    match mcp::protocol::serve(stdin.lock(), stdout.lock(), &server) {
        Ok(()) => exit::OK,
        Err(e) => {
            eprintln!("MCP server I/O error: {e}");
            exit::ERROR
        }
    }
}

/// Runs one of the read-only diagnostic subcommands against the real system and writes the report
/// to stdout.
pub fn run_diagnostic(cmd: &Command) -> i32 {
    let root = SysRoot::real();
    let runner = DirectRunner(SystemExec::direct());
    let home = env_home();
    let cache_dir = default_cache_dir();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let code = run_diagnostic_with_home(
        cmd,
        &root,
        &runner,
        home.as_deref(),
        cache_dir.as_deref(),
        &mut out,
    );
    let _ = out.flush();
    code
}

/// Runs a diagnostic subcommand against an explicit [`SysRoot`], [`CommandRunner`], optional cache
/// directory, and output writer.
pub fn run_diagnostic_with(
    cmd: &Command,
    root: &SysRoot,
    runner: &dyn CommandRunner,
    cache_dir: Option<&Path>,
    out: &mut dyn Write,
) -> i32 {
    let home = env_home();
    run_diagnostic_with_home(cmd, root, runner, home.as_deref(), cache_dir, out)
}

/// Runs a diagnostic subcommand against an explicit [`SysRoot`], [`CommandRunner`], optional user
/// home directory, optional cache directory, and output writer.
pub fn run_diagnostic_with_home(
    cmd: &Command,
    root: &SysRoot,
    runner: &dyn CommandRunner,
    home: Option<&Path>,
    cache_dir: Option<&Path>,
    out: &mut dyn Write,
) -> i32 {
    match cmd {
        Command::Doctor { json } => run_doctor(root, runner, *json, out),
        Command::Sources { json } => run_sources(root, *json, out),
        Command::Held { json } => run_held(runner, cache_dir, *json, out),
        Command::Conffiles { json } => run_conffiles(root, runner, *json, out),
        Command::Status { json } => run_status(root, *json, out),
        Command::RepairCheck { json } => run_repair_check(root, runner, *json, out),
        Command::Plan { expert, json } => run_plan(root, runner, *expert, *json, out),
        Command::Tweaks { json } => run_tweaks(root, home, *json, out),
        Command::AppImages { json } => run_appimages(root, runner, home, *json, out),
        Command::Nvidia { json } => run_nvidia(root, runner, *json, out),
        Command::Amd { json } => run_amd(root, runner, *json, out),
        Command::Sysadmin { json } => run_sysadmin(root, runner, *json, out),
        Command::BootCheck { json } => run_boot_check(root, *json, out),
        Command::Bootloader { json } => run_bootloader(root, runner, *json, out),
        Command::HashCheck { json } => run_hash_check(root, runner, *json, out),
        Command::SdbootStatus { json } => run_sdboot_status(root, runner, *json, out),
        Command::SdbootCheck { json } => run_sdboot_check(root, runner, *json, out),
        Command::RefindStatus { json } => run_refind_status(root, runner, *json, out),
        Command::RefindCheck { json } => run_refind_check(root, runner, *json, out),
        Command::Eac { json } => run_eac(root, runner, *json, out),
        Command::Update { .. }
        | Command::Version
        | Command::Help
        | Command::Mcp
        | Command::LimineEdit
        | Command::LimineUpdate
        | Command::SdbootUpdate
        | Command::EacRun { .. }
        | Command::EacResume { .. } => exit::ERROR,
    }
}

// ---------------------------------------------------------------------------
// doctor
// ---------------------------------------------------------------------------

fn detect_doctor_context() -> DoctorContext {
    let username = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let graphical_session = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var("XDG_SESSION_TYPE").is_ok_and(|t| matches!(t.as_str(), "wayland" | "x11"));

    DoctorContext {
        username,
        graphical_session,
    }
}

fn run_doctor(root: &SysRoot, runner: &dyn CommandRunner, json: bool, out: &mut dyn Write) -> i32 {
    let ctx = detect_doctor_context();
    let report = doctor::run(root, runner, &ctx);
    let write_res = if json {
        writeln!(out, "{:#}", report.to_json())
    } else {
        write!(out, "{}", report.format_plain())
    };
    if let Err(e) = write_res {
        eprintln!("Failed to write doctor report: {e}");
        return exit::ERROR;
    }
    match report.overall {
        CheckStatus::Problem => exit::ERROR,
        CheckStatus::Ok | CheckStatus::Info | CheckStatus::Unknown | CheckStatus::Warn => exit::OK,
    }
}

// ---------------------------------------------------------------------------
// sources
// ---------------------------------------------------------------------------

fn source_format_str(f: SourceFormat) -> &'static str {
    match f {
        SourceFormat::OneLine => "one_line",
        SourceFormat::Deb822 => "deb822",
    }
}

fn repo_type_str(t: RepoType) -> &'static str {
    match t {
        RepoType::Deb => "deb",
        RepoType::DebSrc => "deb-src",
    }
}

fn finding_severity_str(s: FindingSeverity) -> &'static str {
    match s {
        FindingSeverity::Info => "info",
        FindingSeverity::Warning => "warning",
        FindingSeverity::Error => "error",
    }
}

fn finding_severity_label(s: FindingSeverity) -> &'static str {
    match s {
        FindingSeverity::Info => "INFO",
        FindingSeverity::Warning => "WARN",
        FindingSeverity::Error => "ERROR",
    }
}

fn finding_kind_str(k: FindingKind) -> &'static str {
    match k {
        FindingKind::MixedSuites => "mixed_suites",
        FindingKind::UbuntuReleaseOnDebian => "ubuntu_release_on_debian",
        FindingKind::UbuntuPpa => "ubuntu_ppa",
        FindingKind::BackportsOnTestingOrSid => "backports_on_testing_or_sid",
        FindingKind::MissingNonFreeFirmware => "missing_non_free_firmware",
        FindingKind::InsecureRepo => "insecure_repo",
        FindingKind::LegacyFormat => "legacy_format",
        FindingKind::UnreadableOrMalformed => "unreadable_or_malformed",
    }
}

fn run_sources(root: &SysRoot, json: bool, out: &mut dyn Write) -> i32 {
    let report = sources::inspect(root);
    let has_error = report
        .findings
        .iter()
        .any(|f| f.severity == FindingSeverity::Error);

    let text = if json {
        let entries = report
            .entries
            .iter()
            .map(|e| {
                let signed_by = e.signed_by.as_deref().map(|sb| {
                    if sb.contains("BEGIN PGP PUBLIC KEY BLOCK") {
                        "<inline-pgp-key>".to_owned()
                    } else {
                        sb.to_owned()
                    }
                });
                Json::obj(vec![
                    ("path", Json::str(e.path.display().to_string())),
                    ("format", Json::str(source_format_str(e.format))),
                    ("enabled", Json::Bool(e.enabled)),
                    (
                        "types",
                        Json::Array(
                            e.types
                                .iter()
                                .map(|t| Json::str(repo_type_str(*t)))
                                .collect(),
                        ),
                    ),
                    ("uris", Json::str_array(&e.uris)),
                    ("suites", Json::str_array(&e.suites)),
                    ("components", Json::str_array(&e.components)),
                    ("signed_by", Json::opt_str(signed_by)),
                    ("trusted", Json::Bool(e.trusted)),
                    ("allow_insecure", Json::Bool(e.allow_insecure)),
                    (
                        "check_valid_until_disabled",
                        Json::Bool(e.check_valid_until_disabled),
                    ),
                ])
            })
            .collect();

        let findings = report
            .findings
            .iter()
            .map(|f| {
                Json::obj(vec![
                    ("severity", Json::str(finding_severity_str(f.severity))),
                    ("kind", Json::str(finding_kind_str(f.kind))),
                    (
                        "source_path",
                        Json::opt_str(f.source_path.as_ref().map(|p| p.display().to_string())),
                    ),
                    ("summary", Json::str(&f.summary)),
                    ("detail", Json::str(&f.detail)),
                ])
            })
            .collect();

        Json::obj(vec![
            (
                "detected_debian_suites",
                Json::str_array(&report.detected_debian_suites),
            ),
            ("entries", Json::Array(entries)),
            ("findings", Json::Array(findings)),
        ])
        .to_pretty_string()
    } else {
        format_sources_plain(&report)
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write software sources report: {e}");
        return exit::ERROR;
    }
    if has_error { exit::ERROR } else { exit::OK }
}

fn format_sources_plain(report: &sources::SourcesReport) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "Software Sources");
    let suites = if report.detected_debian_suites.is_empty() {
        "none".to_owned()
    } else {
        report.detected_debian_suites.join(", ")
    };
    let enabled_count = report.entries.iter().filter(|e| e.enabled).count();
    let _ = writeln!(s, "Detected Debian suites: {suites}");
    let _ = writeln!(
        s,
        "Configured entries: {} ({enabled_count} enabled)",
        report.entries.len()
    );

    for entry in &report.entries {
        let state = if entry.enabled { "enabled" } else { "disabled" };
        let types: Vec<&str> = entry.types.iter().map(|t| repo_type_str(*t)).collect();
        let _ = writeln!(
            s,
            "  - {} [{} | {}] {} {} ({}) [{}]",
            entry.path.display(),
            source_format_str(entry.format),
            state,
            types.join(","),
            entry.uris.join(", "),
            entry.suites.join(", "),
            entry.components.join(", ")
        );
    }

    if report.findings.is_empty() {
        let _ = write!(s, "\nNo software source issues found.");
    } else {
        let _ = writeln!(s, "\nFindings ({}):", report.findings.len());
        for f in &report.findings {
            let _ = writeln!(
                s,
                "  [{}] {}: {}",
                finding_severity_label(f.severity),
                finding_kind_str(f.kind),
                f.summary
            );
            if !f.detail.is_empty() {
                let _ = writeln!(s, "    Detail: {}", f.detail);
            }
        }
        if s.ends_with('\n') {
            s.pop();
        }
    }
    s
}

// ---------------------------------------------------------------------------
// held
// ---------------------------------------------------------------------------

fn verdict_to_json(verdict: &Verdict) -> Json {
    match verdict {
        Verdict::HeldByUser => Json::obj(vec![("kind", Json::str("held_by_user"))]),
        Verdict::Pinned { priority } => Json::obj(vec![
            ("kind", Json::str("pinned")),
            (
                "priority",
                priority.map_or(Json::Null, |p| Json::Int(i64::from(p))),
            ),
        ]),
        Verdict::Phased { percent } => Json::obj(vec![
            ("kind", Json::str("phased")),
            (
                "percent",
                percent.map_or(Json::Null, |p| Json::Uint(u64::from(p))),
            ),
        ]),
        Verdict::Transition {
            transition,
            affected,
            removes,
        } => Json::obj(vec![
            ("kind", Json::str("transition")),
            ("transition", Json::str(transition)),
            ("affected", Json::Uint(*affected as u64)),
            ("removes", Json::str_array(removes)),
        ]),
        Verdict::RcBug { bugs } => Json::obj(vec![
            ("kind", Json::str("rc_bug")),
            (
                "bugs",
                Json::Array(
                    bugs.iter()
                        .map(|b| {
                            Json::obj(vec![
                                ("number", Json::Uint(u64::from(b.number))),
                                ("package", Json::str(&b.package)),
                                ("title", Json::str(&b.title)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]),
        Verdict::WouldRemove { removes } => Json::obj(vec![
            ("kind", Json::str("would_remove")),
            ("removes", Json::str_array(removes)),
        ]),
        Verdict::CanInstallNow {
            adds,
            upgrades,
            command,
        } => Json::obj(vec![
            ("kind", Json::str("can_install_now")),
            ("adds", Json::str_array(adds)),
            ("upgrades", Json::str_array(upgrades)),
            ("command", Json::str(command)),
        ]),
        Verdict::CouldNotCheck { reason } => Json::obj(vec![
            ("kind", Json::str("could_not_check")),
            ("reason", Json::str(reason)),
        ]),
    }
}

fn verdict_summary(verdict: &Verdict) -> String {
    match verdict {
        Verdict::HeldByUser => "held by user (apt-mark hold)".to_owned(),
        Verdict::Pinned { priority: Some(p) } => format!("pinned by APT policy (priority {p})"),
        Verdict::Pinned { priority: None } => "pinned by APT policy".to_owned(),
        Verdict::Phased { percent: Some(p) } => format!("phased rollout ({p}%)"),
        Verdict::Phased { percent: None } => "phased rollout".to_owned(),
        Verdict::Transition {
            transition,
            affected,
            removes,
        } => {
            if removes.is_empty() {
                format!("part of active Debian transition {transition} ({affected} packages)")
            } else {
                format!(
                    "part of active Debian transition {transition} ({affected} packages; would remove: {})",
                    removes.join(", ")
                )
            }
        }
        Verdict::RcBug { bugs } => {
            let nums: Vec<String> = bugs.iter().map(|b| format!("#{}", b.number)).collect();
            format!("release-critical bug(s): {}", nums.join(", "))
        }
        Verdict::WouldRemove { removes } => {
            format!("installing would remove: {}", removes.join(", "))
        }
        Verdict::CanInstallNow { command, .. } => {
            format!("can be installed now ({command})")
        }
        Verdict::CouldNotCheck { reason } => format!("could not check ({reason})"),
    }
}

fn run_held(
    runner: &dyn CommandRunner,
    cache_dir: Option<&Path>,
    json: bool,
    out: &mut dyn Write,
) -> i32 {
    let sim_res = apt::simulate(runner, &apt::Action::Upgrade);
    let (kept_back, phased_vec, sim_error) = match sim_res {
        AptCheck::Ok(sim) => (sim.kept_back, sim.phased, None),
        AptCheck::Failed(e) | AptCheck::Unknown(e) => (Vec::new(), Vec::new(), Some(e)),
    };

    let held_res = apt::held(runner);
    let held_list: Vec<String> = held_res.as_ref().cloned().unwrap_or_default();
    let held_set_res: Result<BTreeSet<String>, String> = held_res.map(|v| v.into_iter().collect());

    let installed_pkgs = dpkg::installed(runner).unwrap_or_default();
    let binary_to_source = held::source_map(&installed_pkgs);

    let transitions_feed: FeedResult<Vec<TransitionInfo>> = if kept_back.is_empty() {
        FeedResult::Unavailable("no kept-back packages to check".into())
    } else if let Some(dir) = cache_dir {
        transitions::fetch_transitions(runner, dir)
    } else {
        FeedResult::Unavailable("cache directory unavailable".into())
    };

    let wanted_sources: BTreeSet<String> = kept_back
        .iter()
        .map(|p| {
            let bare = p.split_once(':').map_or(p.as_str(), |(n, _)| n);
            binary_to_source
                .get(p)
                .or_else(|| binary_to_source.get(bare))
                .cloned()
                .unwrap_or_else(|| bare.to_owned())
        })
        .collect();

    let excuses_feed: FeedResult<BTreeMap<String, ExcuseInfo>> = if wanted_sources.is_empty() {
        FeedResult::Unavailable("no kept-back packages to check".into())
    } else if let Some(dir) = cache_dir {
        transitions::fetch_excuses(runner, dir, &wanted_sources)
    } else {
        FeedResult::Unavailable("cache directory unavailable".into())
    };

    let phased_packages: BTreeSet<String> = phased_vec.into_iter().collect();
    let inputs = JudgeInputs {
        held_by_user: held_set_res,
        binary_to_source,
        transitions: &transitions_feed,
        excuses: &excuses_feed,
        phased_packages,
        listbugs: None,
    };

    let judgements = held::judge_all(runner, &kept_back, &inputs);

    let text = if json {
        let j_arr = judgements
            .iter()
            .map(|j| {
                Json::obj(vec![
                    ("package", Json::str(&j.package)),
                    ("source", Json::opt_str(j.source.clone())),
                    ("verdict", verdict_to_json(&j.verdict)),
                    ("feed_unchecked", Json::Bool(j.feed_unchecked)),
                    (
                        "age_days",
                        j.age_days.map_or(Json::Null, |d| Json::Uint(u64::from(d))),
                    ),
                    ("why_not", Json::opt_str(j.why_not.clone())),
                ])
            })
            .collect();

        Json::obj(vec![
            ("simulation_error", Json::opt_str(sim_error.clone())),
            ("held_by_user", Json::str_array(&held_list)),
            ("kept_back", Json::str_array(&kept_back)),
            ("judgements", Json::Array(j_arr)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(s, "Held-Back Packages");
        if let Some(err) = &sim_error {
            let _ = writeln!(s, "APT simulation failed: {err}");
        }
        if !held_list.is_empty() {
            let _ = writeln!(s, "User holds: {}", held_list.join(", "));
        }
        if judgements.is_empty() {
            if sim_error.is_none() {
                let _ = write!(s, "No packages are currently held back.");
            }
        } else {
            for j in &judgements {
                let src = j
                    .source
                    .as_deref()
                    .map(|src| format!(" (source: {src})"))
                    .unwrap_or_default();
                let _ = writeln!(s, "  - {}{src}: {}", j.package, verdict_summary(&j.verdict));
                if let Some(days) = j.age_days {
                    let _ = writeln!(s, "    Upload age: {days} day(s)");
                }
                if let Some(why) = &j.why_not {
                    let _ = writeln!(s, "    Detail: {why}");
                }
                if j.feed_unchecked {
                    let _ = writeln!(
                        s,
                        "    Note: upstream transition or excuses feed could not be checked."
                    );
                }
            }
            if s.ends_with('\n') {
                s.pop();
            }
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write held packages report: {e}");
        return exit::ERROR;
    }
    if sim_error.is_some() {
        exit::ERROR
    } else {
        exit::OK
    }
}

// ---------------------------------------------------------------------------
// conffiles (strictly metadata only; never reads sensitive file contents)
// ---------------------------------------------------------------------------

fn conffile_group_str(g: ConffileGroup) -> &'static str {
    match g {
        ConffileGroup::AuthAndAccess => "auth_and_access",
        ConffileGroup::Boot => "boot",
        ConffileGroup::Network => "network",
        ConffileGroup::Services => "services",
        ConffileGroup::Desktop => "desktop",
        ConffileGroup::Other => "other",
    }
}

fn conffile_group_title(g: ConffileGroup) -> &'static str {
    match g {
        ConffileGroup::AuthAndAccess => "Authentication and Access",
        ConffileGroup::Boot => "Boot",
        ConffileGroup::Network => "Network",
        ConffileGroup::Services => "Services",
        ConffileGroup::Desktop => "Desktop",
        ConffileGroup::Other => "Other",
    }
}

fn conffile_rec_str(r: Recommendation) -> &'static str {
    match r {
        Recommendation::KeepMine => "keep_mine",
        Recommendation::TakeNew => "take_new",
        Recommendation::ReviewMerge => "review_merge",
        Recommendation::CleanOldBackup => "clean_old_backup",
    }
}

fn conffile_rec_label(r: Recommendation) -> &'static str {
    match r {
        Recommendation::KeepMine => "keep current file",
        Recommendation::TakeNew => "use package version",
        Recommendation::ReviewMerge => "review and merge",
        Recommendation::CleanOldBackup => "clean old backup",
    }
}

fn run_conffiles(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    json: bool,
    out: &mut dyn Write,
) -> i32 {
    let scan = conffiles::scan_with_owners(root, runner);

    let text = if json {
        let entries = scan
            .entries
            .iter()
            .map(|e| {
                Json::obj(vec![
                    (
                        "artifact_path",
                        Json::str(e.artifact_path.display().to_string()),
                    ),
                    ("base_path", Json::str(e.base_path.display().to_string())),
                    ("base_exists", Json::Bool(e.base_exists)),
                    ("kind", Json::str(e.kind.suffix())),
                    ("group", Json::str(conffile_group_str(e.group))),
                    ("sensitive", Json::Bool(e.sensitive)),
                    ("owner", Json::opt_str(e.owner.clone())),
                    (
                        "recommendation",
                        Json::str(conffile_rec_str(e.recommendation)),
                    ),
                    ("reason", Json::str(&e.reason)),
                ])
            })
            .collect();

        Json::obj(vec![
            ("entries", Json::Array(entries)),
            ("warnings", Json::str_array(&scan.warnings)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(s, "Configuration Files");
        let groups = scan.grouped();
        if groups.is_empty() {
            let _ = writeln!(s, "No leftover configuration files found under /etc.");
        } else {
            for grp in &groups {
                let _ = writeln!(s, "\n{}:", conffile_group_title(grp.group));
                for e in &grp.entries {
                    let owner = e
                        .owner
                        .as_deref()
                        .map(|o| format!(" [package: {o}]"))
                        .unwrap_or_default();
                    let sens = if e.sensitive { " [sensitive]" } else { "" };
                    let _ = writeln!(
                        s,
                        "  - {}{owner}{sens} ({})",
                        e.artifact_path.display(),
                        conffile_rec_label(e.recommendation)
                    );
                    let _ = writeln!(s, "    {}", e.reason);
                }
            }
        }
        if !scan.warnings.is_empty() {
            let _ = writeln!(s, "\nWarnings:");
            for w in &scan.warnings {
                let _ = writeln!(s, "  - {w}");
            }
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write configuration files report: {e}");
        return exit::ERROR;
    }
    exit::OK
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

fn run_status(root: &SysRoot, json: bool, out: &mut dyn Write) -> i32 {
    let status_path = if root.base() == Path::new("/") {
        debian_update_core::apt::user_status_path()
            .filter(|p| p.is_file())
            .unwrap_or_else(|| root.path(mcp::DEFAULT_STATUS_PATH))
    } else {
        root.path(mcp::DEFAULT_STATUS_PATH)
    };
    let interrupted = dpkg::interrupted(root).ok();
    let lock_holders = dpkg::lock_holders(root).ok();
    let locked = lock_holders.as_ref().map(|h| !h.is_empty());

    let view_res = statusfile::read(&status_path);

    let text = if json {
        let holders_json = lock_holders
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|h| {
                Json::obj(vec![
                    ("path", Json::str(h.path.display().to_string())),
                    (
                        "pid",
                        h.pid.map_or(Json::Null, |p| Json::Uint(u64::from(p))),
                    ),
                    ("command", Json::opt_str(h.command.clone())),
                ])
            })
            .collect();
        let dpkg_json = Json::obj(vec![
            ("interrupted", interrupted.map_or(Json::Null, Json::Bool)),
            ("locked", locked.map_or(Json::Null, Json::Bool)),
            ("lock_holders", Json::Array(holders_json)),
        ]);

        match &view_res {
            Ok(view) => {
                let checks = view
                    .checks
                    .iter()
                    .map(|(k, v)| (k.clone(), Json::str(v.as_str())))
                    .collect();
                Json::obj(vec![
                    ("available", Json::Bool(true)),
                    ("schema_version", Json::Uint(u64::from(view.schema_version))),
                    ("apt_updates", Json::str_array(&view.apt_updates)),
                    ("flatpak_updates", Json::str_array(&view.flatpak_updates)),
                    ("snap_updates", Json::str_array(&view.snap_updates)),
                    ("kept_back", Json::str_array(&view.kept_back)),
                    ("held", Json::str_array(&view.held)),
                    (
                        "reboot_required",
                        view.reboot_required.map_or(Json::Null, Json::Bool),
                    ),
                    (
                        "last_check",
                        Json::opt_str(view.last_check_ts.map(status::iso8601)),
                    ),
                    (
                        "last_check_ts",
                        view.last_check_ts.map_or(Json::Null, Json::Uint),
                    ),
                    ("checks", Json::Object(checks)),
                    ("dpkg", dpkg_json),
                ])
                .to_pretty_string()
            }
            Err(e) => Json::obj(vec![
                ("available", Json::Bool(false)),
                ("reason", Json::str(e.to_string())),
                ("dpkg", dpkg_json),
            ])
            .to_pretty_string(),
        }
    } else {
        let mut s = String::new();
        let _ = writeln!(s, "Update Status");
        match &view_res {
            Ok(view) => {
                let checked_at = view
                    .last_check_ts
                    .map(status::iso8601)
                    .unwrap_or_else(|| "unknown".to_owned());
                let reboot = match view.reboot_required {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "unknown",
                };
                let _ = writeln!(s, "Last check: {checked_at}");
                let _ = writeln!(s, "APT updates: {}", view.apt_updates.len());
                let _ = writeln!(s, "Held back: {}", view.kept_back.len());
                let _ = writeln!(s, "Held by user: {}", view.held.len());
                let _ = writeln!(s, "Flatpak updates: {}", view.flatpak_updates.len());
                let _ = writeln!(s, "Snap updates: {}", view.snap_updates.len());
                let _ = writeln!(s, "Restart required: {reboot}");
                if !view.checks.is_empty() {
                    let _ = writeln!(s, "Checks:");
                    for (part, state) in &view.checks {
                        let _ = writeln!(s, "  - {part}: {}", state.as_str());
                    }
                }
            }
            Err(e) => {
                let _ = writeln!(s, "Cached status file is not available: {e}");
            }
        }
        if interrupted == Some(true) {
            let _ = writeln!(s, "Warning: an earlier dpkg run was interrupted.");
        }
        if locked == Some(true) {
            let _ = writeln!(
                s,
                "Warning: another process currently holds a package lock."
            );
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write status report: {e}");
        return exit::ERROR;
    }
    exit::OK
}

// ---------------------------------------------------------------------------
// repair-check
// ---------------------------------------------------------------------------

fn repair_risk_to_json(risk: &RepairRisk) -> Json {
    match risk {
        RepairRisk::NotNeeded => Json::obj(vec![("kind", Json::str("not_needed"))]),
        RepairRisk::SafeAutoRepair => Json::obj(vec![("kind", Json::str("safe_auto_repair"))]),
        RepairRisk::NeedsConsentRemoval { removals } => Json::obj(vec![
            ("kind", Json::str("needs_consent_removal")),
            ("removals", Json::str_array(removals)),
        ]),
        RepairRisk::BlockedLocked { holders } => Json::obj(vec![
            ("kind", Json::str("blocked_locked")),
            ("holders", Json::str_array(holders)),
        ]),
        RepairRisk::Unknown(reason) => Json::obj(vec![
            ("kind", Json::str("unknown")),
            ("reason", Json::str(reason)),
        ]),
    }
}

fn repair_risk_label(risk: &RepairRisk) -> &'static str {
    match risk {
        RepairRisk::NotNeeded => "not needed",
        RepairRisk::SafeAutoRepair => "safe repair available",
        RepairRisk::NeedsConsentRemoval { .. } => "requires user consent (would remove packages)",
        RepairRisk::BlockedLocked { .. } => "blocked by active package lock",
        RepairRisk::Unknown(_) => "unknown",
    }
}

fn run_repair_check(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    json: bool,
    out: &mut dyn Write,
) -> i32 {
    let plan = txlog::assess_repair(root, runner);
    let clean = matches!(plan.risk, RepairRisk::NotNeeded);

    let text = if json {
        Json::obj(vec![
            ("risk", repair_risk_to_json(&plan.risk)),
            ("interrupted_journal", Json::Bool(plan.interrupted_journal)),
            ("audit_problems", Json::opt_str(plan.audit_problems.clone())),
            ("steps", Json::str_array(&plan.steps)),
            ("summary", Json::str(&plan.summary)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(s, "Repair Check");
        let _ = writeln!(s, "Risk: {}", repair_risk_label(&plan.risk));
        let _ = writeln!(s, "Summary: {}", plan.summary);
        let _ = writeln!(
            s,
            "Interrupted dpkg journal: {}",
            if plan.interrupted_journal {
                "yes"
            } else {
                "no"
            }
        );
        match &plan.risk {
            RepairRisk::NeedsConsentRemoval { removals } if !removals.is_empty() => {
                let _ = writeln!(s, "Packages that would be removed: {}", removals.join(", "));
            }
            RepairRisk::BlockedLocked { holders } if !holders.is_empty() => {
                let _ = writeln!(s, "Lock holders: {}", holders.join("; "));
            }
            RepairRisk::Unknown(reason) => {
                let _ = writeln!(s, "Reason: {reason}");
            }
            _ => {}
        }
        if let Some(audit) = &plan.audit_problems {
            let _ = writeln!(s, "dpkg audit output:\n{audit}");
        }
        if !plan.steps.is_empty() {
            let _ = writeln!(s, "Suggested steps:");
            for (idx, step) in plan.steps.iter().enumerate() {
                let _ = writeln!(s, "  {}. {step}", idx + 1);
            }
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write repair check report: {e}");
        return exit::ERROR;
    }
    if clean { exit::OK } else { exit::ERROR }
}

// ---------------------------------------------------------------------------
// plan
// ---------------------------------------------------------------------------

fn pre_run_verdict_str(v: PreRunVerdict) -> &'static str {
    match v {
        PreRunVerdict::NeedsRepairFirst => "needs_repair_first",
        PreRunVerdict::LockBusy => "lock_busy",
        PreRunVerdict::BlockedVeto => "blocked_veto",
        PreRunVerdict::NeedsConsentOverride => "needs_consent_override",
        PreRunVerdict::Ready => "ready",
        PreRunVerdict::UpToDate => "up_to_date",
    }
}

fn pre_run_verdict_label(v: PreRunVerdict) -> &'static str {
    match v {
        PreRunVerdict::NeedsRepairFirst => "needs repair first",
        PreRunVerdict::LockBusy => "package lock busy",
        PreRunVerdict::BlockedVeto => "blocked by safety veto",
        PreRunVerdict::NeedsConsentOverride => "requires explicit confirmation",
        PreRunVerdict::Ready => "ready to update",
        PreRunVerdict::UpToDate => "up to date",
    }
}

fn decision_str(d: Decision) -> &'static str {
    match d {
        Decision::Allow => "allow",
        Decision::Warn => "warn",
        Decision::Hold => "hold",
        Decision::Veto => "veto",
    }
}

fn decision_label(d: Decision) -> &'static str {
    match d {
        Decision::Allow => "ALLOW",
        Decision::Warn => "WARN",
        Decision::Hold => "HOLD",
        Decision::Veto => "VETO",
    }
}

fn finding_category_str(c: FindingCategory) -> &'static str {
    match c {
        FindingCategory::DesktopMetapackageRemoval => "desktop_metapackage_removal",
        FindingCategory::DisplayManagerRemoval => "display_manager_removal",
        FindingCategory::EssentialSystemRemoval => "essential_system_removal",
        FindingCategory::UnexpectedRemoval => "unexpected_removal",
        FindingCategory::PackageDowngrade => "package_downgrade",
        FindingCategory::ReleaseCriticalBug => "release_critical_bug",
        FindingCategory::InterruptedDpkg => "interrupted_dpkg",
        FindingCategory::PlanDrift => "plan_drift",
        FindingCategory::UserHeldChanged => "user_held_changed",
        FindingCategory::ActiveTransition => "active_transition",
        FindingCategory::NvidiaVersionMismatch => "nvidia_version_mismatch",
        FindingCategory::FrankenDebianRisk => "franken_debian_risk",
        FindingCategory::MultilibSkew => "multilib_skew",
        FindingCategory::DmemVramPrereq => "dmem_vram_prereq",
        FindingCategory::NoctaliaHyprlandSkew => "noctalia_hyprland_skew",
        FindingCategory::AmdGpuDkmsConflict => "amd_gpu_dkms_conflict",
        FindingCategory::MesaMultiarchSkew => "mesa_multiarch_skew",
        FindingCategory::RocmTransitionBreakage => "rocm_transition_breakage",
        FindingCategory::EacSignatureOverwriteVeto => "eac_signature_overwrite_veto",
        FindingCategory::EacNvidiaAbiSkew => "eac_nvidia_abi_skew",
        FindingCategory::EacDkmsLockdownConflict => "eac_dkms_lockdown_conflict",
        FindingCategory::EacUnsupportedBootloader => "eac_unsupported_bootloader",
        FindingCategory::EacLuksPcrWarning => "eac_luks_pcr_warning",
    }
}

fn run_plan(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    expert: bool,
    json: bool,
    out: &mut dyn Write,
) -> i32 {
    let cfg = PreRunConfig {
        mode: if expert { Mode::Expert } else { Mode::Simple },
        allow_network_feeds: false,
        ..PreRunConfig::default()
    };
    let assessment = engine::assess_pre_run(root, runner, &cfg);
    let mode_str = if expert { "expert" } else { "simple" };

    let upgradable: Vec<String> = assessment
        .simulation
        .as_ref()
        .map(|sim| sim.changes.iter().map(|c| c.name.clone()).collect())
        .unwrap_or_default();
    let removals: Vec<String> = assessment
        .simulation
        .as_ref()
        .map(|sim| sim.removals.iter().map(|r| r.name.clone()).collect())
        .unwrap_or_default();
    let kept_back: Vec<String> = assessment
        .simulation
        .as_ref()
        .map(|sim| sim.kept_back.clone())
        .unwrap_or_default();

    let text = if json {
        let findings_json = assessment
            .plan_eval
            .as_ref()
            .map(|eval| {
                eval.findings
                    .iter()
                    .map(|f| {
                        Json::obj(vec![
                            ("decision", Json::str(decision_str(f.decision))),
                            ("category", Json::str(finding_category_str(f.category))),
                            ("packages", Json::str_array(&f.packages)),
                            ("summary", Json::str(&f.summary)),
                            ("detail", Json::str(&f.detail)),
                        ])
                    })
                    .collect()
            })
            .unwrap_or_default();

        let holders_json = assessment
            .lock_holders
            .iter()
            .map(|h| {
                Json::obj(vec![
                    ("path", Json::str(h.path.display().to_string())),
                    (
                        "pid",
                        h.pid.map_or(Json::Null, |p| Json::Uint(u64::from(p))),
                    ),
                    ("command", Json::opt_str(h.command.clone())),
                ])
            })
            .collect();

        Json::obj(vec![
            (
                "verdict",
                Json::str(pre_run_verdict_str(assessment.verdict)),
            ),
            ("mode", Json::str(mode_str)),
            (
                "fingerprint",
                Json::opt_str(
                    assessment
                        .fingerprint
                        .as_ref()
                        .map(|fp| fp.as_str().to_owned()),
                ),
            ),
            (
                "overall_decision",
                Json::opt_str(
                    assessment
                        .plan_eval
                        .as_ref()
                        .map(|e| decision_str(e.overall).to_owned()),
                ),
            ),
            (
                "plan_summary",
                Json::opt_str(assessment.plan_eval.as_ref().map(|e| e.summary.clone())),
            ),
            ("dpkg_interrupted", Json::Bool(assessment.dpkg_interrupted)),
            ("lock_holders", Json::Array(holders_json)),
            ("battery_ok", Json::Bool(assessment.battery_ok)),
            ("upgradable", Json::str_array(&upgradable)),
            ("removals", Json::str_array(&removals)),
            ("kept_back", Json::str_array(&kept_back)),
            ("findings", Json::Array(findings_json)),
            ("warnings", Json::str_array(&assessment.warnings)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(s, "Update Plan");
        let _ = writeln!(s, "Verdict: {}", pre_run_verdict_label(assessment.verdict));
        let _ = writeln!(s, "Mode: {mode_str}");
        if let Some(fp) = &assessment.fingerprint {
            let _ = writeln!(s, "Plan fingerprint: {}", fp.as_str());
        }
        if let Some(eval) = &assessment.plan_eval {
            let _ = writeln!(s, "Summary: {}", eval.summary);
        }
        let _ = writeln!(
            s,
            "Packages: {} upgradable, {} to remove, {} kept back",
            upgradable.len(),
            removals.len(),
            kept_back.len()
        );
        if !upgradable.is_empty() {
            let _ = writeln!(s, "Upgradable: {}", upgradable.join(", "));
        }
        if !removals.is_empty() {
            let _ = writeln!(s, "Removals: {}", removals.join(", "));
        }
        if !kept_back.is_empty() {
            let _ = writeln!(s, "Kept back: {}", kept_back.join(", "));
        }
        if let Some(eval) = &assessment.plan_eval
            && !eval.findings.is_empty()
        {
            let _ = writeln!(s, "\nFindings ({}):", eval.findings.len());
            for f in &eval.findings {
                let _ = writeln!(
                    s,
                    "  [{}] {}: {}",
                    decision_label(f.decision),
                    finding_category_str(f.category),
                    f.summary
                );
                if !f.packages.is_empty() {
                    let _ = writeln!(s, "    Packages: {}", f.packages.join(", "));
                }
                if !f.detail.is_empty() {
                    let _ = writeln!(s, "    Detail: {}", f.detail);
                }
            }
        }
        if !assessment.warnings.is_empty() {
            let _ = writeln!(s, "\nWarnings:");
            for w in &assessment.warnings {
                let _ = writeln!(s, "  - {w}");
            }
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write update plan report: {e}");
        return exit::ERROR;
    }
    match assessment.verdict {
        PreRunVerdict::UpToDate | PreRunVerdict::Ready => exit::OK,
        PreRunVerdict::BlockedVeto
        | PreRunVerdict::NeedsRepairFirst
        | PreRunVerdict::LockBusy
        | PreRunVerdict::NeedsConsentOverride => exit::ERROR,
    }
}

// ---------------------------------------------------------------------------
// tweaks
// ---------------------------------------------------------------------------

fn tweak_scope_str(scope: TweakScope) -> &'static str {
    match scope {
        TweakScope::System => "system",
        TweakScope::User => "user",
    }
}

fn tweak_state_str(state: &TweakState) -> &'static str {
    match state {
        TweakState::Applied => "applied",
        TweakState::ActiveExternally { .. } => "active_externally",
        TweakState::NotApplied => "not_applied",
        TweakState::ModifiedByUsOutdated => "modified_by_us_outdated",
        TweakState::UnmanagedConflict => "unmanaged_conflict",
        TweakState::Unreadable(_) => "unreadable",
    }
}

fn tweak_state_label(state: &TweakState) -> &'static str {
    match state {
        TweakState::Applied => "applied",
        TweakState::ActiveExternally { .. } => "active (existing config)",
        TweakState::NotApplied => "not applied",
        TweakState::ModifiedByUsOutdated => "outdated (managed)",
        TweakState::UnmanagedConflict => "unmanaged conflict",
        TweakState::Unreadable(_) => "unreadable",
    }
}

fn run_tweaks(root: &SysRoot, home: Option<&Path>, json: bool, out: &mut dyn Write) -> i32 {
    let statuses = tweaks::inspect_all(root, home);

    let text = if json {
        let items = statuses
            .iter()
            .map(|st| {
                let state_detail = match &st.state {
                    TweakState::Unreadable(reason) => Some(reason.clone()),
                    _ => None,
                };
                Json::obj(vec![
                    ("key", Json::str(st.spec.key)),
                    ("title", Json::str(st.spec.title)),
                    ("scope", Json::str(tweak_scope_str(st.spec.scope))),
                    ("target_path", Json::str(st.spec.target_path)),
                    (
                        "resolved_path",
                        Json::str(st.resolved_path.display().to_string()),
                    ),
                    ("state", Json::str(tweak_state_str(&st.state))),
                    ("state_detail", Json::opt_str(state_detail)),
                    ("summary", Json::str(st.spec.summary)),
                    ("post_apply_hint", Json::str(st.spec.post_apply_hint)),
                ])
            })
            .collect();

        Json::obj(vec![
            (
                "system_write_open",
                Json::Bool(tweaks::TWEAKS_SYSTEM_WRITE_OPEN),
            ),
            ("tweaks", Json::Array(items)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(s, "System and User Tweaks");
        let _ = writeln!(
            s,
            "System tweak writes: {}",
            if tweaks::TWEAKS_SYSTEM_WRITE_OPEN {
                "open"
            } else {
                "closed (read-only gate)"
            }
        );
        for st in &statuses {
            let _ = writeln!(
                s,
                "  - {} [{} | {}]: {} ({})",
                st.spec.key,
                tweak_scope_str(st.spec.scope),
                tweak_state_label(&st.state),
                st.spec.title,
                st.resolved_path.display()
            );
            if let TweakState::Unreadable(reason) = &st.state {
                let _ = writeln!(s, "    Detail: {reason}");
            }
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write tweaks report: {e}");
        return exit::ERROR;
    }
    exit::OK
}

// ---------------------------------------------------------------------------
// appimages
// ---------------------------------------------------------------------------

fn manager_str(m: ExternalManager) -> &'static str {
    match m {
        ExternalManager::DebianUpdate => "debian_update",
        ExternalManager::GearLever => "gear_lever",
        ExternalManager::AppMan => "appman",
        ExternalManager::Unmanaged => "unmanaged",
    }
}

fn manager_label(m: ExternalManager) -> &'static str {
    match m {
        ExternalManager::DebianUpdate => "debian-update",
        ExternalManager::GearLever => "Gear Lever",
        ExternalManager::AppMan => "AM / AppMan",
        ExternalManager::Unmanaged => "unmanaged",
    }
}

fn update_source_to_json(src: &UpdateSource) -> Json {
    match src {
        UpdateSource::Zsync { url } => {
            Json::obj(vec![("kind", Json::str("zsync")), ("url", Json::str(url))])
        }
        UpdateSource::GhReleasesZsync {
            owner,
            repo,
            tag,
            pattern,
        } => Json::obj(vec![
            ("kind", Json::str("gh_releases_zsync")),
            ("owner", Json::str(owner)),
            ("repo", Json::str(repo)),
            ("tag", Json::str(tag)),
            ("pattern", Json::str(pattern)),
        ]),
        UpdateSource::ElectronUpdater { manifest_url } => Json::obj(vec![
            ("kind", Json::str("electron_updater")),
            ("manifest_url", Json::str(manifest_url)),
        ]),
        UpdateSource::None => Json::obj(vec![("kind", Json::str("none"))]),
        UpdateSource::Unsupported(raw) => Json::obj(vec![
            ("kind", Json::str("unsupported")),
            ("raw", Json::str(raw)),
        ]),
    }
}

fn run_appimages(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    home: Option<&Path>,
    json: bool,
    out: &mut dyn Write,
) -> i32 {
    let discovered = match home {
        Some(h) => appimage::discover(root, h),
        None => Vec::new(),
    };
    let installed = dpkg::installed(runner).unwrap_or_default();
    let fuse = appimage::check_fuse(root, &installed);
    let fuse_ready = fuse.dev_fuse_present && fuse.libfuse2_installed;
    let total_prev_bytes: u64 = discovered
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.prev_size_bytes));

    let text = if json {
        let items = discovered
            .iter()
            .map(|a| {
                Json::obj(vec![
                    ("path", Json::str(a.path.display().to_string())),
                    ("size_bytes", Json::Uint(a.size_bytes)),
                    ("manager", Json::str(manager_str(a.manager))),
                    (
                        "desktop_entry",
                        Json::opt_str(a.desktop_entry.as_ref().map(|p| p.display().to_string())),
                    ),
                    (
                        "prev_path",
                        Json::opt_str(a.prev_path.as_ref().map(|p| p.display().to_string())),
                    ),
                    ("prev_size_bytes", Json::Uint(a.prev_size_bytes)),
                    ("has_elf_meta", Json::Bool(a.elf_meta.is_some())),
                    (
                        "has_sha256_sig",
                        Json::Bool(a.elf_meta.as_ref().is_some_and(|m| m.has_sha256_sig)),
                    ),
                    (
                        "has_sig_key",
                        Json::Bool(a.elf_meta.as_ref().is_some_and(|m| m.has_sig_key)),
                    ),
                    ("update_source", update_source_to_json(&a.update_source)),
                ])
            })
            .collect();

        Json::obj(vec![
            (
                "appimage_update_open",
                Json::Bool(appimage::APPIMAGE_UPDATE_OPEN),
            ),
            (
                "fuse",
                Json::obj(vec![
                    ("dev_fuse_present", Json::Bool(fuse.dev_fuse_present)),
                    ("libfuse2_installed", Json::Bool(fuse.libfuse2_installed)),
                    ("ready", Json::Bool(fuse_ready)),
                    ("advice", Json::opt_str(fuse.advice.clone())),
                ]),
            ),
            ("total_prev_bytes", Json::Uint(total_prev_bytes)),
            ("appimages", Json::Array(items)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(s, "AppImages");
        let _ = writeln!(
            s,
            "FUSE readiness: {} (/dev/fuse: {}, libfuse2: {})",
            if fuse_ready {
                "ready"
            } else {
                "needs attention"
            },
            if fuse.dev_fuse_present {
                "present"
            } else {
                "missing"
            },
            if fuse.libfuse2_installed {
                "installed"
            } else {
                "missing"
            }
        );
        if let Some(advice) = &fuse.advice {
            let _ = writeln!(s, "FUSE note: {advice}");
        }
        let _ = writeln!(
            s,
            "Discovered AppImages: {} (rollback .prev total: {} bytes)",
            discovered.len(),
            total_prev_bytes
        );
        if discovered.is_empty() {
            let _ = writeln!(s, "No AppImages found.");
        } else {
            for a in &discovered {
                let prev_note = if a.prev_path.is_some() {
                    format!(", .prev: {} bytes", a.prev_size_bytes)
                } else {
                    String::new()
                };
                let _ = writeln!(
                    s,
                    "  - {} [{}] ({} bytes{prev_note})",
                    a.path.display(),
                    manager_label(a.manager),
                    a.size_bytes
                );
            }
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write AppImages report: {e}");
        return exit::ERROR;
    }
    exit::OK
}

// ---------------------------------------------------------------------------
// nvidia
// ---------------------------------------------------------------------------

fn upstream_deb_version(version: &str) -> &str {
    let without_epoch = version.split_once(':').map_or(version, |(_, rest)| rest);
    without_epoch
        .split_once('-')
        .map_or(without_epoch, |(upstream, _)| upstream)
}

fn detect_nvidia_userspace_version(installed: &[dpkg::Package]) -> Option<String> {
    nvidia::detect_nvidia_userspace_version(installed)
}

fn scan_dkms_nvidia_versions(
    root: &SysRoot,
    kernels: &[kernel::KernelRelease],
) -> BTreeMap<String, String> {
    let mut built = BTreeMap::new();
    let dkms_dir = root.path("/var/lib/dkms");
    let Ok(modules) = std::fs::read_dir(&dkms_dir) else {
        return built;
    };
    for mod_entry in modules.flatten() {
        let Ok(mod_name) = mod_entry.file_name().into_string() else {
            continue;
        };
        if !mod_name.to_ascii_lowercase().starts_with("nvidia") {
            continue;
        }
        let Ok(versions) = std::fs::read_dir(mod_entry.path()) else {
            continue;
        };
        for ver_entry in versions.flatten() {
            let Ok(ver_name) = ver_entry.file_name().into_string() else {
                continue;
            };
            let ver_path = ver_entry.path();
            if !ver_path.is_dir() {
                continue;
            }
            for k in kernels {
                if ver_path.join(&k.release).is_dir() {
                    built
                        .entry(k.release.clone())
                        .or_insert_with(|| ver_name.clone());
                }
            }
        }
    }
    built
}

fn scan_cachyos_prebuilt_versions(
    installed: &[dpkg::Package],
    kernels: &[kernel::KernelRelease],
) -> BTreeMap<String, String> {
    let mut prebuilt = BTreeMap::new();
    for k in kernels {
        let is_cachy = k.flavor.to_ascii_lowercase().contains("cachyos")
            || k.release.to_ascii_lowercase().contains("cachyos");
        if !is_cachy {
            continue;
        }
        for pkg in installed {
            if !pkg.is_installed() {
                continue;
            }
            if pkg.name.to_ascii_lowercase().contains("nvidia") && pkg.name.contains(&k.release) {
                let ver = upstream_deb_version(&pkg.version);
                if !ver.is_empty() {
                    prebuilt
                        .entry(k.release.clone())
                        .or_insert_with(|| ver.to_owned());
                }
            }
        }
    }
    prebuilt
}

fn module_source_str(src: ModuleSource) -> &'static str {
    match src {
        ModuleSource::CachyOsPrebuilt => "cachyos_prebuilt",
        ModuleSource::Dkms => "dkms",
        ModuleSource::Missing => "missing",
    }
}

fn trinity_verdict_to_json(verdict: &TrinityVerdict) -> Json {
    match verdict {
        TrinityVerdict::NoNvidiaHardware => {
            Json::obj(vec![("kind", Json::str("no_nvidia_hardware"))])
        }
        TrinityVerdict::Coherent => Json::obj(vec![("kind", Json::str("coherent"))]),
        TrinityVerdict::WaitForModules { missing_kernels } => Json::obj(vec![
            ("kind", Json::str("wait_for_modules")),
            ("missing_kernels", Json::str_array(missing_kernels)),
        ]),
        TrinityVerdict::VersionMismatch {
            userspace,
            mismatches,
        } => Json::obj(vec![
            ("kind", Json::str("version_mismatch")),
            ("userspace", Json::str(userspace)),
            (
                "mismatches",
                Json::Array(
                    mismatches
                        .iter()
                        .map(|(k, v)| {
                            Json::obj(vec![("kernel", Json::str(k)), ("version", Json::str(v))])
                        })
                        .collect(),
                ),
            ),
        ]),
        TrinityVerdict::MissingUserspace => {
            Json::obj(vec![("kind", Json::str("missing_userspace"))])
        }
        TrinityVerdict::RunInstallerConflict => {
            Json::obj(vec![("kind", Json::str("run_installer_conflict"))])
        }
    }
}

fn trinity_verdict_label(verdict: &TrinityVerdict) -> &'static str {
    match verdict {
        TrinityVerdict::NoNvidiaHardware => "no NVIDIA hardware detected",
        TrinityVerdict::Coherent => "coherent",
        TrinityVerdict::WaitForModules { .. } => "waiting for kernel modules",
        TrinityVerdict::VersionMismatch { .. } => "version mismatch",
        TrinityVerdict::MissingUserspace => "missing userspace driver",
        TrinityVerdict::RunInstallerConflict => "standalone .run installer conflict",
    }
}

fn run_nvidia(root: &SysRoot, runner: &dyn CommandRunner, json: bool, out: &mut dyn Write) -> i32 {
    let hardware = nvidia::probe_hardware(root);
    let mut warnings = Vec::new();
    let installed = match dpkg::installed(runner) {
        Ok(pkgs) => pkgs,
        Err(e) => {
            warnings.push(e);
            Vec::new()
        }
    };
    let i386_res = nvidia::check_i386_readiness(runner, &installed);
    let kernels = kernel::installed(root).unwrap_or_default();
    let userspace_version = detect_nvidia_userspace_version(&installed);
    let cachyos_prebuilt = scan_cachyos_prebuilt_versions(&installed, &kernels);
    let dkms_built = scan_dkms_nvidia_versions(root, &kernels);
    let trinity = nvidia::assess_trinity(
        &hardware,
        userspace_version.as_deref(),
        &kernels,
        &cachyos_prebuilt,
        &dkms_built,
    );

    let healthy = matches!(
        trinity.verdict,
        TrinityVerdict::NoNvidiaHardware | TrinityVerdict::Coherent
    );

    let text = if json {
        let i386_json = match &i386_res {
            Ok(st) => Json::obj(vec![
                ("available", Json::Bool(true)),
                ("i386_enabled", Json::Bool(st.i386_enabled)),
                (
                    "nvidia_i386_libs_installed",
                    Json::Bool(st.nvidia_i386_libs_installed),
                ),
                ("missing_i386_libs", Json::str_array(&st.missing_i386_libs)),
                ("steam_ready_note", Json::str(&st.steam_ready_note)),
                ("error", Json::Null),
            ]),
            Err(err) => Json::obj(vec![
                ("available", Json::Bool(false)),
                ("i386_enabled", Json::Bool(false)),
                ("nvidia_i386_libs_installed", Json::Bool(false)),
                ("missing_i386_libs", Json::Array(vec![])),
                ("steam_ready_note", Json::Null),
                ("error", Json::str(err)),
            ]),
        };

        let per_kernel_json = trinity
            .per_kernel
            .iter()
            .map(|k| {
                Json::obj(vec![
                    ("kernel_release", Json::str(&k.kernel_release)),
                    ("is_cachyos", Json::Bool(k.is_cachyos)),
                    (
                        "required_source",
                        Json::str(module_source_str(k.required_source)),
                    ),
                    ("module_present", Json::Bool(k.module_present)),
                    ("module_version", Json::opt_str(k.module_version.clone())),
                    ("ok", Json::Bool(k.ok)),
                    ("reason", Json::str(&k.reason)),
                ])
            })
            .collect();

        Json::obj(vec![
            (
                "nvidia_install_open",
                Json::Bool(nvidia::NVIDIA_INSTALL_OPEN),
            ),
            (
                "hardware",
                Json::obj(vec![
                    ("pci_gpu_present", Json::Bool(hardware.pci_gpu_present)),
                    (
                        "loaded_version",
                        Json::opt_str(hardware.loaded_version.clone()),
                    ),
                    (
                        "modeset_enabled",
                        hardware.modeset_enabled.map_or(Json::Null, Json::Bool),
                    ),
                    (
                        "run_installer_detected",
                        Json::Bool(hardware.run_installer_detected),
                    ),
                ]),
            ),
            ("i386", i386_json),
            (
                "trinity",
                Json::obj(vec![
                    ("verdict", trinity_verdict_to_json(&trinity.verdict)),
                    (
                        "userspace_version",
                        Json::opt_str(trinity.userspace_version.clone()),
                    ),
                    ("summary", Json::str(&trinity.summary)),
                    ("per_kernel", Json::Array(per_kernel_json)),
                ]),
            ),
            ("warnings", Json::str_array(&warnings)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(s, "NVIDIA Driver and Coherence");
        let _ = writeln!(
            s,
            "PCI GPU present: {}",
            if hardware.pci_gpu_present {
                "yes"
            } else {
                "no"
            }
        );
        let _ = writeln!(
            s,
            "Loaded kernel module: {}",
            hardware.loaded_version.as_deref().unwrap_or("none")
        );
        let modeset_str = match hardware.modeset_enabled {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "unknown",
        };
        let _ = writeln!(s, "DRM modeset: {modeset_str}");
        let _ = writeln!(
            s,
            "Standalone .run installer conflict: {}",
            if hardware.run_installer_detected {
                "yes"
            } else {
                "no"
            }
        );
        match &i386_res {
            Ok(st) => {
                let _ = writeln!(s, "i386 Steam readiness: {}", st.steam_ready_note);
            }
            Err(err) => {
                let _ = writeln!(s, "i386 Steam readiness: unavailable ({err})");
            }
        }
        let _ = writeln!(
            s,
            "Holy Trinity coherence: {} ({})",
            trinity_verdict_label(&trinity.verdict),
            trinity.summary
        );
        if !trinity.per_kernel.is_empty() {
            let _ = writeln!(s, "Installed kernels:");
            for k in &trinity.per_kernel {
                let status = if k.ok { "OK" } else { "ISSUE" };
                let _ = writeln!(s, "  - [{}] {}: {}", status, k.kernel_release, k.reason);
            }
        }
        if !warnings.is_empty() {
            let _ = writeln!(s, "Warnings:");
            for w in &warnings {
                let _ = writeln!(s, "  - {w}");
            }
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write NVIDIA report: {e}");
        return exit::ERROR;
    }
    if healthy { exit::OK } else { exit::ERROR }
}

// ---------------------------------------------------------------------------
// sysadmin
// ---------------------------------------------------------------------------

fn firewall_backend_str(b: FirewallBackend) -> &'static str {
    match b {
        FirewallBackend::Ufw => "ufw",
        FirewallBackend::Nftables => "nftables",
        FirewallBackend::NoneDetected => "none_detected",
    }
}

fn firewall_backend_label(b: FirewallBackend) -> &'static str {
    match b {
        FirewallBackend::Ufw => "UFW",
        FirewallBackend::Nftables => "nftables",
        FirewallBackend::NoneDetected => "none detected",
    }
}

fn detect_username() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_default()
}

fn run_sysadmin(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    json: bool,
    out: &mut dyn Write,
) -> i32 {
    let firewall = sysadmin::inspect_firewall(root, runner);
    let failed_res = sysadmin::inspect_failed_services(runner);
    let username = detect_username();
    let groups = sysadmin::inspect_hardware_groups(root, &username);
    let protected_units: Vec<String> = sysadmin::PROTECTED_CORE_UNITS
        .iter()
        .map(|u| (*u).to_owned())
        .collect();

    let text = if json {
        let failed_json = match &failed_res {
            Ok(units) => Json::obj(vec![
                ("available", Json::Bool(true)),
                ("error", Json::Null),
                (
                    "units",
                    Json::Array(
                        units
                            .iter()
                            .map(|u| {
                                Json::obj(vec![
                                    ("unit", Json::str(&u.unit)),
                                    ("load_state", Json::str(&u.load_state)),
                                    ("active_state", Json::str(&u.active_state)),
                                    ("sub_state", Json::str(&u.sub_state)),
                                    ("description", Json::str(&u.description)),
                                    ("is_protected_core", Json::Bool(u.is_protected_core)),
                                    ("explanation", Json::str(&u.explanation)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]),
            Err(err) => Json::obj(vec![
                ("available", Json::Bool(false)),
                ("error", Json::str(err)),
                ("units", Json::Array(vec![])),
            ]),
        };

        let groups_json = groups
            .iter()
            .map(|g| {
                Json::obj(vec![
                    ("name", Json::str(g.name)),
                    ("present_on_system", Json::Bool(g.present_on_system)),
                    ("user_is_member", Json::Bool(g.user_is_member)),
                    ("purpose", Json::str(g.purpose)),
                ])
            })
            .collect();

        Json::obj(vec![
            (
                "firewall_write_open",
                Json::Bool(sysadmin::FIREWALL_WRITE_OPEN),
            ),
            (
                "firewall",
                Json::obj(vec![
                    ("backend", Json::str(firewall_backend_str(firewall.backend))),
                    ("active", Json::Bool(firewall.active)),
                    ("ssh_detected", Json::Bool(firewall.ssh_detected)),
                    (
                        "unmanaged_rules_present",
                        Json::Bool(firewall.unmanaged_rules_present),
                    ),
                    ("detail", Json::str(&firewall.detail)),
                ]),
            ),
            ("failed_services", failed_json),
            ("protected_core_units", Json::str_array(&protected_units)),
            (
                "username",
                Json::opt_str((!username.is_empty()).then_some(username.clone())),
            ),
            ("groups", Json::Array(groups_json)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(s, "System Administration");
        let _ = writeln!(
            s,
            "Firewall: {} (active: {}, SSH detected: {}, unmanaged rules: {})",
            firewall_backend_label(firewall.backend),
            if firewall.active { "yes" } else { "no" },
            if firewall.ssh_detected { "yes" } else { "no" },
            if firewall.unmanaged_rules_present {
                "yes"
            } else {
                "no"
            }
        );
        if !firewall.detail.is_empty() {
            let _ = writeln!(s, "  Detail: {}", firewall.detail);
        }

        match &failed_res {
            Ok(units) if units.is_empty() => {
                let _ = writeln!(s, "Failed services: none");
            }
            Ok(units) => {
                let _ = writeln!(s, "Failed services ({}):", units.len());
                for u in units {
                    let prot = if u.is_protected_core {
                        " [protected core]"
                    } else {
                        ""
                    };
                    let _ = writeln!(s, "  - {}{prot}: {}", u.unit, u.explanation);
                }
            }
            Err(err) => {
                let _ = writeln!(s, "Failed services: unavailable ({err})");
            }
        }
        let _ = writeln!(
            s,
            "Protected core units: {}",
            sysadmin::PROTECTED_CORE_UNITS.join(", ")
        );

        let user_label = if username.is_empty() {
            "unknown"
        } else {
            username.as_str()
        };
        let _ = writeln!(s, "Hardware and administrator groups (user: {user_label}):");
        for g in &groups {
            let status = if !g.present_on_system {
                "not present"
            } else if g.user_is_member {
                "member"
            } else {
                "not a member"
            };
            let _ = writeln!(s, "  - {} [{}]: {}", g.name, status, g.purpose);
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write sysadmin report: {e}");
        return exit::ERROR;
    }
    exit::OK
}

// ---------------------------------------------------------------------------
// boot-check
// ---------------------------------------------------------------------------

fn boot_severity_str(s: BootSeverity) -> &'static str {
    match s {
        BootSeverity::Ok => "ok",
        BootSeverity::Warn => "warn",
        BootSeverity::Problem => "problem",
    }
}

fn boot_severity_label(s: BootSeverity) -> &'static str {
    match s {
        BootSeverity::Ok => "OK",
        BootSeverity::Warn => "WARN",
        BootSeverity::Problem => "PROBLEM",
    }
}

fn triad_item_str(item: TriadCheckItem) -> &'static str {
    match item {
        TriadCheckItem::KernelImage => "kernel_image",
        TriadCheckItem::InitrdImage => "initrd_image",
        TriadCheckItem::GrubEntry => "grub_entry",
        TriadCheckItem::SecureBootSignature => "secure_boot_signature",
        TriadCheckItem::NvidiaModule => "nvidia_module",
    }
}

fn run_boot_check(root: &SysRoot, json: bool, out: &mut dyn Write) -> i32 {
    let grub_cfg = grub::read_config(root);
    let grub_audit = grub::audit_boot(root);
    let grub_audit_ref = (!grub_audit.is_permission_denied()).then_some(&grub_audit);
    let running = kernel::running(root);
    let installed = kernel::installed(root).unwrap_or_default();

    let triads: Vec<bootverify::TriadReport> = installed
        .iter()
        .map(|k| bootverify::verify_kernel_triad(root, &k.release, grub_audit_ref, None, None))
        .collect();

    let all_boot_ready = triads
        .iter()
        .all(|t| matches!(t.verdict, TriadVerdict::BootReady));

    let running_rel = running.as_ref().map(|k| k.release.clone());

    let text = if json {
        let drop_ins: Vec<String> = grub_cfg
            .drop_in_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let grub_entries_json = grub_audit
            .entries
            .iter()
            .map(|e| {
                Json::obj(vec![
                    ("title", Json::str(&e.title)),
                    ("linux_path", Json::opt_str(e.linux_path.clone())),
                    ("initrd_path", Json::opt_str(e.initrd_path.clone())),
                    ("is_lifeline", Json::Bool(e.is_lifeline)),
                    ("is_recovery", Json::Bool(e.is_recovery)),
                ])
            })
            .collect();
        let grub_findings_json = grub_audit
            .findings
            .iter()
            .map(|f| {
                Json::obj(vec![
                    ("severity", Json::str(boot_severity_str(f.severity))),
                    ("summary", Json::str(&f.summary)),
                    ("detail", Json::str(&f.detail)),
                ])
            })
            .collect();
        let kernels_json = triads
            .iter()
            .map(|t| {
                let verdict_str = match &t.verdict {
                    TriadVerdict::BootReady => "boot_ready",
                    TriadVerdict::Incomplete { .. } => "incomplete",
                };
                let defects_json = t
                    .defects
                    .iter()
                    .map(|d| {
                        Json::obj(vec![
                            ("item", Json::str(triad_item_str(d.item))),
                            ("message", Json::str(&d.message)),
                        ])
                    })
                    .collect();
                Json::obj(vec![
                    ("release", Json::str(&t.release)),
                    (
                        "is_running",
                        Json::Bool(running_rel.as_deref() == Some(t.release.as_str())),
                    ),
                    (
                        "vmlinuz_path",
                        Json::str(t.vmlinuz_path.display().to_string()),
                    ),
                    (
                        "initrd_path",
                        Json::str(t.initrd_path.display().to_string()),
                    ),
                    ("verdict", Json::str(verdict_str)),
                    ("defects", Json::Array(defects_json)),
                ])
            })
            .collect();

        Json::obj(vec![
            ("all_boot_ready", Json::Bool(all_boot_ready)),
            ("running_kernel", Json::opt_str(running_rel.clone())),
            (
                "grub_config",
                Json::obj(vec![
                    (
                        "default_entry",
                        Json::opt_str(grub_cfg.default_entry.clone()),
                    ),
                    (
                        "timeout_secs",
                        grub_cfg
                            .timeout_secs
                            .map_or(Json::Null, |t| Json::Int(i64::from(t))),
                    ),
                    ("cmdline_linux", Json::str(&grub_cfg.cmdline_linux)),
                    (
                        "cmdline_linux_default",
                        Json::str(&grub_cfg.cmdline_linux_default),
                    ),
                    ("drop_in_files", Json::str_array(&drop_ins)),
                    ("warnings", Json::str_array(&grub_cfg.warnings)),
                ]),
            ),
            (
                "grub_audit",
                Json::obj(vec![
                    ("has_lifeline", Json::Bool(grub_audit.has_lifeline)),
                    ("entries", Json::Array(grub_entries_json)),
                    ("findings", Json::Array(grub_findings_json)),
                ]),
            ),
            ("kernels", Json::Array(kernels_json)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(s, "Boot Check");
        let _ = writeln!(
            s,
            "Running kernel: {}",
            running_rel.as_deref().unwrap_or("unknown")
        );
        let _ = writeln!(
            s,
            "GRUB lifeline entry: {}",
            if grub_audit.has_lifeline {
                "present"
            } else {
                "not found"
            }
        );
        let _ = writeln!(s, "GRUB menu entries: {}", grub_audit.entries.len());
        if !grub_audit.findings.is_empty() {
            let _ = writeln!(s, "GRUB findings:");
            for f in &grub_audit.findings {
                let _ = writeln!(s, "  [{}] {}", boot_severity_label(f.severity), f.summary);
                if !f.detail.is_empty() {
                    let _ = writeln!(s, "    Detail: {}", f.detail);
                }
            }
        }
        if triads.is_empty() {
            let _ = writeln!(s, "Installed kernels: none found under /boot.");
        } else {
            let _ = writeln!(s, "Installed kernel triads ({}):", triads.len());
            for t in &triads {
                let running_tag = if running_rel.as_deref() == Some(t.release.as_str()) {
                    " [running]"
                } else {
                    ""
                };
                let state = match &t.verdict {
                    TriadVerdict::BootReady => "boot ready",
                    TriadVerdict::Incomplete { .. } => "incomplete",
                };
                let _ = writeln!(s, "  - {}{running_tag}: {state}", t.release);
                for d in &t.defects {
                    let _ = writeln!(s, "    Defect ({}): {}", triad_item_str(d.item), d.message);
                }
            }
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write boot check report: {e}");
        return exit::ERROR;
    }
    if all_boot_ready {
        exit::OK
    } else {
        exit::ERROR
    }
}

// ---------------------------------------------------------------------------
// amd
// ---------------------------------------------------------------------------

fn amd_recommendation_str(rec: AmdComputeRecommendation) -> &'static str {
    match rec {
        AmdComputeRecommendation::PureDebianMesaGamingDefault => "pure_debian_mesa_gaming_default",
        AmdComputeRecommendation::RootlessPodmanDistrobox => "rootless_podman_distrobox",
        AmdComputeRecommendation::NativeDebianRocmOptIn => "native_debian_rocm_opt_in",
        AmdComputeRecommendation::ProhibitForeignRepoOrDkms => "prohibit_foreign_repo_or_dkms",
    }
}

fn amd_recommendation_label(rec: AmdComputeRecommendation) -> &'static str {
    match rec {
        AmdComputeRecommendation::PureDebianMesaGamingDefault => {
            "pure Debian Mesa + in-tree amdgpu (gaming/desktop default)"
        }
        AmdComputeRecommendation::RootlessPodmanDistrobox => {
            "rootless Podman/Distrobox ROCm container"
        }
        AmdComputeRecommendation::NativeDebianRocmOptIn => "native Debian ROCm Team packages",
        AmdComputeRecommendation::ProhibitForeignRepoOrDkms => {
            "prohibited foreign AMD repository or amdgpu-dkms detected"
        }
    }
}

fn run_amd(root: &SysRoot, runner: &dyn CommandRunner, json: bool, out: &mut dyn Write) -> i32 {
    let installed = dpkg::installed(runner).unwrap_or_default();
    let running = kernel::running(root);
    let running_rel = running.as_ref().map(|k| k.release.as_str());
    let username = detect_username();
    let current_user = (!username.is_empty()).then_some(username.as_str());
    let env_hsa = std::env::var("HSA_OVERRIDE_GFX_VERSION")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let report = amd::probe_amd_hardware(
        root,
        &installed,
        running_rel,
        current_user,
        env_hsa.as_deref(),
    );

    let healthy = report.recommendation != AmdComputeRecommendation::ProhibitForeignRepoOrDkms
        && !report.libamdhip64_5_broken
        && report.global_rocm_ld_so_conf.is_empty()
        && report.mesa_multiarch_coherent != Some(false);

    let text = if json {
        let gpus_json = report
            .gpus
            .iter()
            .map(|g| {
                Json::obj(vec![
                    ("pci_slot", Json::str(&g.pci_slot)),
                    ("device_id", Json::str(&g.device_id)),
                    ("kernel_driver", Json::opt_str(g.kernel_driver.clone())),
                ])
            })
            .collect();

        Json::obj(vec![
            ("schema_version", Json::Uint(2)),
            ("rocm_install_open", Json::Bool(amd::ROCM_INSTALL_OPEN)),
            ("gpus", Json::Array(gpus_json)),
            ("kfd_present", Json::Bool(report.kfd_present)),
            ("firmware_installed", Json::Bool(report.firmware_installed)),
            (
                "amdgpu_dkms_installed",
                Json::Bool(report.amdgpu_dkms_installed),
            ),
            (
                "foreign_amd_repos",
                Json::str_array(&report.foreign_amd_repos),
            ),
            (
                "mesa_multiarch_coherent",
                report
                    .mesa_multiarch_coherent
                    .map_or(Json::Null, Json::Bool),
            ),
            ("opencl_icds", Json::str_array(&report.opencl_icds)),
            (
                "global_rocm_ld_so_conf",
                Json::str_array(&report.global_rocm_ld_so_conf),
            ),
            ("dmem_cgroup_active", Json::Bool(report.dmem_cgroup_active)),
            (
                "hsa_override_gfx_version",
                Json::opt_str(report.hsa_override_gfx_version.clone()),
            ),
            (
                "compute_groups_missing",
                Json::str_array(&report.compute_groups_missing),
            ),
            (
                "rocm_pkgs_present",
                Json::str_array(&report.rocm_pkgs_present),
            ),
            (
                "libamdhip64_5_broken",
                Json::Bool(report.libamdhip64_5_broken),
            ),
            (
                "recommendation",
                Json::str(amd_recommendation_str(report.recommendation)),
            ),
            ("notes", Json::str_array(&report.notes)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(s, "AMD GPU, Mesa Multiarch, and ROCm Diagnostics");
        if report.gpus.is_empty() {
            let _ = writeln!(s, "AMD PCI GPUs: none detected");
        } else {
            let _ = writeln!(s, "AMD PCI GPUs ({}):", report.gpus.len());
            for gpu in &report.gpus {
                let drv = gpu.kernel_driver.as_deref().unwrap_or("unbound");
                let _ = writeln!(
                    s,
                    "  - {} [{}] (driver: {drv})",
                    gpu.pci_slot, gpu.device_id
                );
            }
        }
        let _ = writeln!(
            s,
            "KFD (/dev/kfd): {}",
            if report.kfd_present {
                "present"
            } else {
                "absent"
            }
        );
        let _ = writeln!(
            s,
            "firmware-amd-graphics: {}",
            if report.firmware_installed {
                "installed"
            } else {
                "not installed"
            }
        );
        let _ = writeln!(
            s,
            "amdgpu-dkms / amdgpu-core: {}",
            if report.amdgpu_dkms_installed {
                "installed (conflict)"
            } else {
                "not installed"
            }
        );
        let _ = writeln!(
            s,
            "Foreign AMD/Mesa repos: {}",
            if report.foreign_amd_repos.is_empty() {
                "none".to_owned()
            } else {
                report.foreign_amd_repos.join(", ")
            }
        );
        let parity_str = match report.mesa_multiarch_coherent {
            Some(true) => "coherent",
            Some(false) => "incoherent (missing or skewed i386 packages)",
            None => "not applicable (i386 not active)",
        };
        let _ = writeln!(s, "Mesa amd64/i386 multiarch parity: {parity_str}");
        let _ = writeln!(
            s,
            "OpenCL ICDs: {}",
            if report.opencl_icds.is_empty() {
                "none".to_owned()
            } else {
                report.opencl_icds.join(", ")
            }
        );
        if !report.global_rocm_ld_so_conf.is_empty() {
            let _ = writeln!(
                s,
                "Global /opt/rocm ld.so.conf leakage: {}",
                report.global_rocm_ld_so_conf.join(", ")
            );
        }
        let _ = writeln!(
            s,
            "dmem VRAM cgroup controller: {}",
            if report.dmem_cgroup_active {
                "active"
            } else {
                "inactive"
            }
        );
        if let Some(val) = &report.hsa_override_gfx_version {
            let _ = writeln!(s, "HSA_OVERRIDE_GFX_VERSION: {val}");
        }
        if !report.compute_groups_missing.is_empty() {
            let _ = writeln!(
                s,
                "Missing compute groups: {}",
                report.compute_groups_missing.join(", ")
            );
        }
        if !report.rocm_pkgs_present.is_empty() {
            let _ = writeln!(
                s,
                "Debian ROCm packages: {}",
                report.rocm_pkgs_present.join(", ")
            );
        }
        if report.libamdhip64_5_broken {
            let _ = writeln!(s, "Legacy libamdhip64-5 / OpenCL ICD state: broken");
        }
        let _ = writeln!(
            s,
            "Recommendation: {}",
            amd_recommendation_label(report.recommendation)
        );
        let _ = writeln!(
            s,
            "ROCm automated install gate: {}",
            if amd::ROCM_INSTALL_OPEN {
                "open"
            } else {
                "closed"
            }
        );
        if !report.notes.is_empty() {
            let _ = writeln!(s, "Notes:");
            for note in &report.notes {
                let _ = writeln!(s, "  - {note}");
            }
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write AMD report: {e}");
        return exit::ERROR;
    }
    if healthy { exit::OK } else { exit::ERROR }
}

// ---------------------------------------------------------------------------
// bootloader
// ---------------------------------------------------------------------------

const NORSE_LIMINE_DEFAULT_PATH: &str = "/etc/default/norse-limine";
const MAX_LIMINE_DEFAULT_BYTES: u64 = 64 * 1024;
const MAX_LIMINE_CONF_BYTES: u64 = 1024 * 1024;
const MAX_LIMINE_EFI_BYTES: u64 = 16 * 1024 * 1024;

fn esp_capacity_tier_str(tier: EspCapacityTier) -> &'static str {
    match tier {
        EspCapacityTier::RefuseUnder256MiB => "refuse_under_256_mib",
        EspCapacityTier::Tight256To511MiB => "tight_256_to_511_mib",
        EspCapacityTier::Standard512To1023MiB => "standard_512_to_1023_mib",
        EspCapacityTier::Optimal1GiBPlus => "optimal_1_gib_plus",
    }
}

fn signer_mode_str(mode: SignerMode) -> &'static str {
    match mode {
        SignerMode::ShimMok => "shim_mok",
        SignerMode::Sbctl => "sbctl",
        SignerMode::Unsigned => "unsigned",
    }
}

fn signer_mode_label(mode: SignerMode) -> &'static str {
    match mode {
        SignerMode::ShimMok => "Mode 1 (Shim + MOK)",
        SignerMode::Sbctl => "Mode 2 (sbctl)",
        SignerMode::Unsigned => "Unsigned (Secure Boot off)",
    }
}

fn limine_item_str(item: LimineCheckItem) -> &'static str {
    match item {
        LimineCheckItem::LimineEntry => "limine_entry",
        LimineCheckItem::LimineBlake2bHash => "limine_blake2b_hash",
        LimineCheckItem::LimineEfiEnrollment => "limine_efi_enrollment",
    }
}

fn read_regular_bytes_bounded(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut buf).ok()?;
    if (buf.len() as u64) > max_bytes {
        return None;
    }
    Some(buf)
}

fn read_regular_utf8_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    let bytes = read_regular_bytes_bounded(path, max_bytes)?;
    String::from_utf8(bytes).ok()
}

fn parse_norse_limine_defaults(text: &str) -> (bool, Option<SignerMode>) {
    let mut enabled = false;
    let mut signer_mode = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let Some((key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = raw_val
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim()
            .to_ascii_lowercase();
        match key {
            "LIMINE_ENABLED" | "ENABLE_LIMINE" | "NORSE_LIMINE_ENABLED" => {
                enabled = matches!(val.as_str(), "1" | "true" | "yes" | "on");
            }
            "SIGNER_MODE" | "LIMINE_SIGNER_MODE" => {
                signer_mode = match val.as_str() {
                    "shim" | "shim_mok" | "shim-mok" | "mok" => Some(SignerMode::ShimMok),
                    "sbctl" => Some(SignerMode::Sbctl),
                    "unsigned" | "none" | "off" => Some(SignerMode::Unsigned),
                    _ => signer_mode,
                };
            }
            _ => {}
        }
    }
    (enabled, signer_mode)
}

fn verify_limine_conf_kernel_assets(
    root: &SysRoot,
    esp_logical: &Path,
    conf_text: &str,
    release: &str,
) -> (bool, bool) {
    let vmlinuz_name = format!("vmlinuz-{release}");
    let initrd_name = format!("initrd.img-{release}");
    let mut vmlinuz_entry = false;
    let mut initrd_entry = false;
    let mut vmlinuz_hash_ok = false;
    let mut initrd_hash_ok = false;

    for raw_line in conf_text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("path:") {
            let spec = rest.trim();
            if let Some(after_boot) = spec.strip_prefix("boot():/") {
                let (rel, hash_opt) = match after_boot.split_once('#') {
                    Some((r, h)) => (r.trim(), Some(h.trim())),
                    None => (after_boot.trim(), None),
                };
                if rel.ends_with(&format!("/{vmlinuz_name}")) || rel == vmlinuz_name {
                    vmlinuz_entry = true;
                    if let Some(hash) = hash_opt {
                        let asset_host = root.path(esp_logical.join(rel));
                        if limine::verify_blake2b_asset(&asset_host, hash).unwrap_or(false) {
                            vmlinuz_hash_ok = true;
                        }
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("module_path:") {
            let spec = rest.trim();
            if let Some(after_boot) = spec.strip_prefix("boot():/") {
                let (rel, hash_opt) = match after_boot.split_once('#') {
                    Some((r, h)) => (r.trim(), Some(h.trim())),
                    None => (after_boot.trim(), None),
                };
                if rel.ends_with(&format!("/{initrd_name}")) || rel == initrd_name {
                    initrd_entry = true;
                    if let Some(hash) = hash_opt {
                        let asset_host = root.path(esp_logical.join(rel));
                        if limine::verify_blake2b_asset(&asset_host, hash).unwrap_or(false) {
                            initrd_hash_ok = true;
                        }
                    }
                }
            }
        }
    }

    (
        vmlinuz_entry && initrd_entry,
        vmlinuz_hash_ok && initrd_hash_ok,
    )
}

fn run_bootloader(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    json: bool,
    out: &mut dyn Write,
) -> i32 {
    let mut notes = Vec::new();

    let esp_probe = limine::probe_esp_with_df(root, runner);
    let (esp_logical, esp_capacity_tier, scan_shadowing) = match &esp_probe {
        EspProbe::Present(info) => (info.mount_point.clone(), info.capacity_tier, true),
        EspProbe::Absent => {
            let default_esp = PathBuf::from("/boot/efi");
            let dir_exists = root.path(&default_esp).is_dir();
            (default_esp, None, dir_exists)
        }
        EspProbe::CannotLook(reason) => {
            notes.push(reason.clone());
            (PathBuf::from("/boot/efi"), None, false)
        }
    };

    let (limine_enabled_in_default, configured_signer) = match read_regular_utf8_bounded(
        &root.path(NORSE_LIMINE_DEFAULT_PATH),
        MAX_LIMINE_DEFAULT_BYTES,
    ) {
        Some(text) => parse_norse_limine_defaults(&text),
        None => (false, None),
    };

    let limine_conf_logical = esp_logical.join(limine::LIMINE_CONF_REL);
    if let Err(err) = limine::validate_foreign_esp_isolation(&limine_conf_logical) {
        notes.push(err.to_string());
    }

    let limine_conf_bytes =
        read_regular_bytes_bounded(&root.path(&limine_conf_logical), MAX_LIMINE_CONF_BYTES);
    let limine_conf_text = limine_conf_bytes
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(str::to_owned);
    let limine_conf_hash = limine_conf_bytes.as_deref().map(limine::blake2b_512_hex);

    let shim_efi_logical = esp_logical.join(limine::LIMINE_SHIM_SECOND_STAGE_REL);
    let direct_efi_logical = esp_logical.join(limine::LIMINE_EFI_REL);
    let shim_efi_exists = root.path(&shim_efi_logical).is_file();
    let direct_efi_exists = root.path(&direct_efi_logical).is_file();

    let signer_mode = configured_signer.unwrap_or(if shim_efi_exists {
        SignerMode::ShimMok
    } else if direct_efi_exists {
        SignerMode::Unsigned
    } else {
        SignerMode::ShimMok
    });

    let active_efi_logical = match signer_mode {
        SignerMode::ShimMok if shim_efi_exists => Some(shim_efi_logical),
        SignerMode::Sbctl | SignerMode::Unsigned if direct_efi_exists => Some(direct_efi_logical),
        _ if shim_efi_exists => Some(shim_efi_logical),
        _ if direct_efi_exists => Some(direct_efi_logical),
        _ => None,
    };

    let limine_deployed = limine_conf_text.is_some() || active_efi_logical.is_some();

    let enrollment = active_efi_logical
        .as_deref()
        .and_then(|p| read_regular_bytes_bounded(&root.path(p), MAX_LIMINE_EFI_BYTES))
        .map(|bytes| limine::inspect_enrollment(&bytes));

    let efi_enrolled_and_matches = match (&enrollment, &limine_conf_hash) {
        (Some(Enrollment::Enrolled(enrolled_hex)), Some(conf_hex)) => enrolled_hex == conf_hex,
        _ => false,
    };

    let enrollment_note = match &enrollment {
        Some(Enrollment::Unenrolled) => {
            let msg =
                "Active Limine EFI binary is unenrolled (zeros in config hash slot)".to_owned();
            notes.push(msg.clone());
            Some(msg)
        }
        Some(Enrollment::MissingMarker) => {
            let msg =
                "Active Limine EFI binary is missing the Limine config signature marker".to_owned();
            notes.push(msg.clone());
            Some(msg)
        }
        Some(Enrollment::Enrolled(_))
            if limine_conf_hash.is_some() && !efi_enrolled_and_matches =>
        {
            let msg =
                "Active Limine EFI binary enrolled hash does not match live limine.conf".to_owned();
            notes.push(msg.clone());
            Some(msg)
        }
        None if limine_deployed => {
            let msg = "Limine configuration exists, but no Limine EFI binary was found".to_owned();
            notes.push(msg.clone());
            Some(msg)
        }
        _ => None,
    };

    let shadowing_menus: Vec<String> = if scan_shadowing {
        let esp_host = root.path(&esp_logical);
        limine::find_shadowing_menus(&esp_host)
            .into_iter()
            .map(|p| {
                let rel = p.strip_prefix(&esp_host).unwrap_or(&p);
                esp_logical.join(rel).display().to_string()
            })
            .collect()
    } else {
        Vec::new()
    };
    if !shadowing_menus.is_empty() {
        notes.push(format!(
            "Shadowing limine.conf file(s) detected on ESP: {}",
            shadowing_menus.join(", ")
        ));
    }

    let mountinfo = fs::read_to_string(root.path("/proc/self/mountinfo")).unwrap_or_default();
    let snap_dir = limine::discover_root_snapper_config(root)
        .map(|c| c.snapshot_dir().to_string_lossy().into_owned())
        .unwrap_or_else(|| "/.snapshots".to_owned());
    let overlay_boot_lock = limine::detect_booted_snapshot_or_overlay(&mountinfo, &snap_dir);
    if let Some(reason) = overlay_boot_lock.reason() {
        notes.push(reason);
    }

    let grub_audit = grub::audit_boot(root);
    let grub_audit_ref = (!grub_audit.is_permission_denied()).then_some(&grub_audit);
    if grub_audit.is_permission_denied() {
        notes.push(
            "/boot/grub/grub.cfg requires administrator privileges to inspect GRUB menu entries (mode 0600 root:root is normal on Debian)"
                .to_owned(),
        );
    }
    let grub_present = !grub_audit.entries.is_empty() || root.path(grub::GRUB_CFG_PATH).is_file();
    let installed_kernels = kernel::installed(root).unwrap_or_default();

    let dual_reports: Vec<bootverify::DualLoaderTriadReport> = installed_kernels
        .iter()
        .map(|k| {
            let grub_report =
                bootverify::verify_kernel_triad(root, &k.release, grub_audit_ref, None, None);
            if limine_deployed {
                let (entry_present, hashes_verified) = limine_conf_text
                    .as_deref()
                    .map(|conf| {
                        verify_limine_conf_kernel_assets(root, &esp_logical, conf, &k.release)
                    })
                    .unwrap_or((false, false));
                let limine_input = LimineTriadInput {
                    entry_present,
                    hashes_verified,
                    efi_enrolled_and_signed: efi_enrolled_and_matches,
                    detail_note: enrollment_note.clone(),
                };
                bootverify::verify_dual_loader_triad(grub_report, Some(&limine_input))
            } else {
                bootverify::verify_dual_loader_triad(grub_report, None)
            }
        })
        .collect();

    let has_incomplete = dual_reports
        .iter()
        .any(|r| matches!(r.verdict, DualLoaderVerdict::Incomplete { .. }));
    let dual_loader_verdict_str = if dual_reports.is_empty() {
        "no_kernels"
    } else if has_incomplete {
        "incomplete"
    } else if dual_reports
        .iter()
        .all(|r| matches!(r.verdict, DualLoaderVerdict::DualBootReady))
    {
        "dual_boot_ready"
    } else {
        "grub_only_ready"
    };

    let healthy = shadowing_menus.is_empty() && !overlay_boot_lock.is_locked() && !has_incomplete;

    let text = if json {
        let esp_probe_json = match &esp_probe {
            EspProbe::Present(info) => Json::obj(vec![
                ("status", Json::str("present")),
                (
                    "mount_point",
                    Json::str(info.mount_point.display().to_string()),
                ),
                ("device", Json::str(&info.device)),
                ("fs_type", Json::str(&info.fs_type)),
                ("total_mb", info.total_mb.map_or(Json::Null, Json::Uint)),
                ("free_mb", info.free_mb.map_or(Json::Null, Json::Uint)),
            ]),
            EspProbe::Absent => Json::obj(vec![("status", Json::str("absent"))]),
            EspProbe::CannotLook(reason) => Json::obj(vec![
                ("status", Json::str("cannot_look")),
                ("reason", Json::str(reason)),
            ]),
        };

        let overlay_json = match &overlay_boot_lock {
            OverlayBootLock::WritableRoot => Json::obj(vec![
                ("status", Json::str("writable_root")),
                ("locked", Json::Bool(false)),
            ]),
            OverlayBootLock::EphemeralOverlay {
                source,
                snapshot_id,
            } => Json::obj(vec![
                ("status", Json::str("ephemeral_overlay")),
                ("locked", Json::Bool(true)),
                ("source", Json::str(source)),
                (
                    "snapshot_id",
                    snapshot_id.map_or(Json::Null, |id| Json::Uint(u64::from(id))),
                ),
                ("reason", Json::opt_str(overlay_boot_lock.reason())),
            ]),
            OverlayBootLock::BootedSnapshot {
                snapshot_id,
                fs_root,
            } => Json::obj(vec![
                ("status", Json::str("booted_snapshot")),
                ("locked", Json::Bool(true)),
                ("snapshot_id", Json::Uint(u64::from(*snapshot_id))),
                ("fs_root", Json::str(fs_root)),
                ("reason", Json::opt_str(overlay_boot_lock.reason())),
            ]),
        };

        let kernels_json = dual_reports
            .iter()
            .map(|r| {
                let (v_str, g_defects, l_defects) = match &r.verdict {
                    DualLoaderVerdict::DualBootReady => ("dual_boot_ready", Vec::new(), Vec::new()),
                    DualLoaderVerdict::GrubOnlyReady => ("grub_only_ready", Vec::new(), Vec::new()),
                    DualLoaderVerdict::Incomplete {
                        grub_defects,
                        limine_defects,
                    } => (
                        "incomplete",
                        grub_defects
                            .iter()
                            .map(|d| {
                                Json::obj(vec![
                                    ("item", Json::str(triad_item_str(d.item))),
                                    ("message", Json::str(&d.message)),
                                ])
                            })
                            .collect(),
                        limine_defects
                            .iter()
                            .map(|d| {
                                Json::obj(vec![
                                    ("item", Json::str(limine_item_str(d.item))),
                                    ("detail", Json::str(&d.detail)),
                                ])
                            })
                            .collect(),
                    ),
                };
                Json::obj(vec![
                    ("kernel", Json::str(&r.kernel)),
                    ("limine_checked", Json::Bool(r.limine_checked)),
                    ("verdict", Json::str(v_str)),
                    ("grub_defects", Json::Array(g_defects)),
                    ("limine_defects", Json::Array(l_defects)),
                ])
            })
            .collect();

        Json::obj(vec![
            ("limine_write_open", Json::Bool(limine::LIMINE_WRITE_OPEN)),
            ("limine_sbctl_open", Json::Bool(limine::LIMINE_SBCTL_OPEN)),
            (
                "dracut_migrate_open",
                Json::Bool(limine::DRACUT_MIGRATE_OPEN),
            ),
            ("esp_probe", esp_probe_json),
            (
                "esp_capacity_tier",
                Json::opt_str(esp_capacity_tier.map(|t| esp_capacity_tier_str(t).to_owned())),
            ),
            ("grub_present", Json::Bool(grub_present)),
            ("limine_deployed", Json::Bool(limine_deployed)),
            (
                "limine_enabled_in_default",
                Json::Bool(limine_enabled_in_default),
            ),
            ("signer_mode", Json::str(signer_mode_str(signer_mode))),
            ("shadowing_menus", Json::str_array(&shadowing_menus)),
            ("overlay_boot_lock", overlay_json),
            ("dual_loader_verdict", Json::str(dual_loader_verdict_str)),
            ("kernels", Json::Array(kernels_json)),
            ("notes", Json::str_array(&notes)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(s, "Bootloader & Dual-Loader Diagnostics");
        match &esp_probe {
            EspProbe::Present(info) => {
                let cap = match (info.total_mb, info.free_mb) {
                    (Some(total), Some(free)) => format!(" ({free} MiB free / {total} MiB total)"),
                    _ => String::new(),
                };
                let _ = writeln!(
                    s,
                    "ESP: {} ({}, {}){cap}",
                    info.mount_point.display(),
                    info.device,
                    info.fs_type
                );
            }
            EspProbe::Absent => {
                let _ = writeln!(s, "ESP: absent");
            }
            EspProbe::CannotLook(reason) => {
                let _ = writeln!(s, "ESP: unreadable ({reason})");
            }
        }
        if let Some(tier) = esp_capacity_tier {
            let _ = writeln!(s, "ESP capacity tier: {}", esp_capacity_tier_str(tier));
        }
        let _ = writeln!(
            s,
            "GRUB present: {}",
            if grub_present { "yes" } else { "no" }
        );
        let _ = writeln!(
            s,
            "Limine deployed: {}",
            if limine_deployed { "yes" } else { "no" }
        );
        let _ = writeln!(
            s,
            "Limine enabled in {NORSE_LIMINE_DEFAULT_PATH}: {}",
            if limine_enabled_in_default {
                "yes"
            } else {
                "no"
            }
        );
        let _ = writeln!(s, "Signer mode: {}", signer_mode_label(signer_mode));
        let _ = writeln!(
            s,
            "Shadowing limine.conf menus: {}",
            if shadowing_menus.is_empty() {
                "none".to_owned()
            } else {
                shadowing_menus.join(", ")
            }
        );
        match &overlay_boot_lock {
            OverlayBootLock::WritableRoot => {
                let _ = writeln!(s, "Overlay/snapshot boot lock: none (writable root)");
            }
            _ => {
                let _ = writeln!(
                    s,
                    "Overlay/snapshot boot lock: LOCKED ({})",
                    overlay_boot_lock.reason().unwrap_or_default()
                );
            }
        }
        let _ = writeln!(s, "Dual-loader verdict: {dual_loader_verdict_str}");
        if !dual_reports.is_empty() {
            let _ = writeln!(s, "Evaluated kernels ({}):", dual_reports.len());
            for r in &dual_reports {
                let label = match &r.verdict {
                    DualLoaderVerdict::DualBootReady => "dual boot ready",
                    DualLoaderVerdict::GrubOnlyReady => "GRUB-only ready",
                    DualLoaderVerdict::Incomplete { .. } => "incomplete",
                };
                let _ = writeln!(s, "  - {}: {label}", r.kernel);
                if let DualLoaderVerdict::Incomplete {
                    grub_defects,
                    limine_defects,
                } = &r.verdict
                {
                    for d in grub_defects {
                        let _ = writeln!(
                            s,
                            "    GRUB defect ({}): {}",
                            triad_item_str(d.item),
                            d.message
                        );
                    }
                    for d in limine_defects {
                        let _ = writeln!(
                            s,
                            "    Limine defect ({}): {}",
                            limine_item_str(d.item),
                            d.detail
                        );
                    }
                }
            }
        }
        let _ = writeln!(
            s,
            "Write gates: limine_write={} limine_sbctl={} dracut_migrate={}",
            limine::LIMINE_WRITE_OPEN,
            limine::LIMINE_SBCTL_OPEN,
            limine::DRACUT_MIGRATE_OPEN
        );
        if !notes.is_empty() {
            let _ = writeln!(s, "Notes:");
            for note in &notes {
                let _ = writeln!(s, "  - {note}");
            }
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write bootloader report: {e}");
        return exit::ERROR;
    }
    if healthy { exit::OK } else { exit::ERROR }
}

// ---------------------------------------------------------------------------
// hash-check, limine-edit, limine-update
// ---------------------------------------------------------------------------

fn run_hash_check(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    json: bool,
    out: &mut dyn Write,
) -> i32 {
    let esp_root = match limine::probe_esp(root) {
        limine::EspProbe::Present(info) => info.mount_point,
        _ => PathBuf::from("/boot/efi"),
    };
    let report = limine::verify_limine_blake2b(root, &esp_root, runner);
    let text = if json {
        let items = report
            .items
            .iter()
            .map(|i| {
                Json::obj(vec![
                    ("target", Json::str(&i.target)),
                    ("ok", Json::Bool(i.ok)),
                    ("detail", Json::str(&i.detail)),
                ])
            })
            .collect();
        Json::obj(vec![
            ("ok", Json::Bool(report.ok)),
            ("fat32_verified", Json::Bool(report.fat32_verified)),
            ("esp_path", Json::str(esp_root.to_string_lossy())),
            ("items", Json::Array(items)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(
            s,
            "{}",
            if report.ok {
                "BLAKE2B OK"
            } else {
                "BLAKE2B NOT OK"
            }
        );
        for item in &report.items {
            let tag = if item.ok { "OK" } else { "ERROR" };
            let _ = writeln!(s, "  [{tag}] {}: {}", item.target, item.detail);
        }
        if !report.ok {
            let _ = writeln!(s, "Fix: sudo debian-update limine-update");
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write hash-check report: {e}");
        return exit::ERROR;
    }
    if report.ok { exit::OK } else { exit::ERROR }
}

/// Runs `debian-update limine-update` by invoking the privileged helper (`limine-commit`).
pub fn run_limine_update() -> i32 {
    let status = std::process::Command::new(debian_update_core::helper::HELPER_BIN)
        .arg("limine-commit")
        .status();
    match status {
        Ok(s) if s.success() => exit::OK,
        Ok(s) => s.code().unwrap_or(exit::ERROR),
        Err(err) => {
            eprintln!(
                "Failed to run {} limine-commit (run with sudo): {err}",
                debian_update_core::helper::HELPER_BIN
            );
            exit::ERROR
        }
    }
}

// ---------------------------------------------------------------------------
// sdboot-status, sdboot-check, sdboot-update
// ---------------------------------------------------------------------------

fn run_sdboot_status(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    json: bool,
    out: &mut dyn Write,
) -> i32 {
    let esp_root = match limine::probe_esp(root) {
        EspProbe::Present(info) => info.mount_point,
        _ => PathBuf::from("/boot/efi"),
    };
    let loader_conf_present = root
        .path(esp_root.join(sdboot::SDBOOT_LOADER_CONF_REL))
        .is_file();
    let efi_present = root.path(esp_root.join(sdboot::SDBOOT_EFI_REL)).is_file()
        || root.path(esp_root.join(sdboot::SDBOOT_SHIM_REL)).is_file()
        || root
            .path(esp_root.join("EFI/systemd/systemd-bootx64.efi"))
            .is_file();
    let deployed = loader_conf_present || efi_present;
    let active = root
        .path("/sys/firmware/efi/efivars/LoaderImageIdentifier-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f")
        .is_file()
        || root
            .path("/sys/firmware/efi/efivars/LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f")
            .is_file();
    let defaults_raw = fs::read_to_string(root.path(sdboot::SDBOOT_DEFAULTS_FILE)).unwrap_or_default();
    let cfg = sdboot::SdBootConfig::parse_defaults(&defaults_raw);
    let overlay = sdboot::detect_initramfs_overlay_support(root);
    let report = sdboot::verify_sdboot_state(root, &esp_root, runner);

    let text = if json {
        Json::obj(vec![
            ("esp_path", Json::str(esp_root.to_string_lossy())),
            ("deployed", Json::Bool(deployed)),
            ("active", Json::Bool(active)),
            ("profile", Json::str(cfg.profile.as_str())),
            ("loader_conf_present", Json::Bool(loader_conf_present)),
            ("entry_count", Json::Uint(report.entry_count as u64)),
            ("overlay_support", Json::str(overlay.as_str())),
            ("check_ok", Json::Bool(report.ok)),
            ("fat32_verified", Json::Bool(report.fat32_verified)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(
            s,
            "systemd-boot: {}",
            if deployed { "deployed" } else { "not deployed" }
        );
        let _ = writeln!(s, "  active:       {}", if active { "yes" } else { "no" });
        let _ = writeln!(s, "  profile:      {}", cfg.profile.as_str());
        let _ = writeln!(s, "  esp_path:     {}", esp_root.display());
        let _ = writeln!(s, "  loader.conf:  {}", if loader_conf_present { "present" } else { "missing" });
        let _ = writeln!(s, "  entries:      {}", report.entry_count);
        let _ = writeln!(s, "  snapshots:    {}", overlay.as_str());
        let _ = writeln!(s, "  check:        {}", if report.ok { "OK" } else { "FAILED" });
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write sdboot-status report: {e}");
        return exit::ERROR;
    }
    exit::OK
}

fn run_sdboot_check(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    json: bool,
    out: &mut dyn Write,
) -> i32 {
    let esp_root = match limine::probe_esp(root) {
        EspProbe::Present(info) => info.mount_point,
        _ => PathBuf::from("/boot/efi"),
    };
    let report = sdboot::verify_sdboot_state(root, &esp_root, runner);
    let text = if json {
        let items = report
            .items
            .iter()
            .map(|i| {
                Json::obj(vec![
                    ("target", Json::str(&i.target)),
                    ("ok", Json::Bool(i.ok)),
                    ("detail", Json::str(&i.detail)),
                ])
            })
            .collect();
        Json::obj(vec![
            ("ok", Json::Bool(report.ok)),
            ("fat32_verified", Json::Bool(report.fat32_verified)),
            ("loader_conf_ok", Json::Bool(report.loader_conf_ok)),
            ("entry_count", Json::Uint(report.entry_count as u64)),
            ("esp_path", Json::str(esp_root.to_string_lossy())),
            ("items", Json::Array(items)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(
            s,
            "{}",
            if report.ok {
                "SDBOOT CHECK OK"
            } else {
                "SDBOOT CHECK FAILED"
            }
        );
        for item in &report.items {
            let tag = if item.ok { "OK" } else { "ERROR" };
            let _ = writeln!(s, "  [{tag}] {}: {}", item.target, item.detail);
        }
        if !report.ok {
            let _ = writeln!(s, "Fix: sudo debian-update sdboot-update");
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write sdboot-check report: {e}");
        return exit::ERROR;
    }
    if report.ok { exit::OK } else { exit::ERROR }
}

// ---------------------------------------------------------------------------
// refind-status, refind-check
// ---------------------------------------------------------------------------

fn run_refind_status(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    json: bool,
    out: &mut dyn Write,
) -> i32 {
    let esp_root = match limine::probe_esp(root) {
        EspProbe::Present(info) => info.mount_point,
        _ => PathBuf::from("/boot/efi"),
    };
    let report = refind::verify_refind_state(root, &esp_root, runner);
    let deployed = report.efi_present || report.conf_present;
    let active = root
        .path("/sys/firmware/efi/efivars/PreviousBoot-36d08fa7-cf0b-42f5-8f14-68df73ed3740")
        .is_file();
    let defaults_raw =
        fs::read_to_string(root.path(refind::REFIND_DEFAULTS_FILE)).unwrap_or_default();
    let cfg = refind::RefindConfig::parse_defaults(&defaults_raw);

    let text = if json {
        Json::obj(vec![
            ("esp_path", Json::str(esp_root.to_string_lossy())),
            ("deployed", Json::Bool(deployed)),
            ("active", Json::Bool(active)),
            ("theme_preset", Json::str(&cfg.theme_preset)),
            ("btrfs_driver", Json::Bool(report.btrfs_driver_present)),
            ("eac_hidden", Json::Bool(report.eac_hidden)),
            ("dropin_included", Json::Bool(report.dropin_included)),
            ("check_ok", Json::Bool(report.ok)),
            ("fat32_verified", Json::Bool(report.fat32_verified)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(
            s,
            "rEFInd: {}",
            if deployed { "deployed" } else { "not deployed" }
        );
        let _ = writeln!(s, "  active:       {}", if active { "yes" } else { "no" });
        let _ = writeln!(s, "  esp_path:     {}", esp_root.display());
        let _ = writeln!(s, "  theme:        {}", cfg.theme_preset);
        let _ = writeln!(
            s,
            "  btrfs_driver: {}",
            if report.btrfs_driver_present {
                "present"
            } else {
                "missing"
            }
        );
        let _ = writeln!(
            s,
            "  eac_hidden:   {}",
            if report.eac_hidden { "yes" } else { "no" }
        );
        let _ = writeln!(
            s,
            "  check:        {}",
            if report.ok { "OK" } else { "FAILED" }
        );
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write refind-status report: {e}");
        return exit::ERROR;
    }
    exit::OK
}

fn run_refind_check(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    json: bool,
    out: &mut dyn Write,
) -> i32 {
    let esp_root = match limine::probe_esp(root) {
        EspProbe::Present(info) => info.mount_point,
        _ => PathBuf::from("/boot/efi"),
    };
    let report = refind::verify_refind_state(root, &esp_root, runner);
    let text = if json {
        let items = report
            .items
            .iter()
            .map(|i| {
                Json::obj(vec![
                    ("target", Json::str(&i.target)),
                    ("ok", Json::Bool(i.ok)),
                    ("detail", Json::str(&i.detail)),
                ])
            })
            .collect();
        Json::obj(vec![
            ("ok", Json::Bool(report.ok)),
            ("fat32_verified", Json::Bool(report.fat32_verified)),
            ("efi_present", Json::Bool(report.efi_present)),
            ("conf_present", Json::Bool(report.conf_present)),
            ("dropin_included", Json::Bool(report.dropin_included)),
            ("btrfs_driver", Json::Bool(report.btrfs_driver_present)),
            ("eac_hidden", Json::Bool(report.eac_hidden)),
            ("esp_path", Json::str(esp_root.to_string_lossy())),
            ("items", Json::Array(items)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(
            s,
            "{}",
            if report.ok {
                "REFIND CHECK OK"
            } else {
                "REFIND CHECK FAILED"
            }
        );
        for item in &report.items {
            let tag = if item.ok { "OK" } else { "ERROR" };
            let _ = writeln!(s, "  [{tag}] {}: {}", item.target, item.detail);
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write refind-check report: {e}");
        return exit::ERROR;
    }
    if report.ok { exit::OK } else { exit::ERROR }
}

/// Runs `debian-update sdboot-update` by invoking the privileged helper (`sdboot-apply-config`
/// when `/etc/default/norse-sdboot` exists, otherwise `sdboot-sync-snapper`).
pub fn run_sdboot_update() -> i32 {
    let defaults_path = Path::new(sdboot::SDBOOT_DEFAULTS_FILE);
    let mut cmd = std::process::Command::new(debian_update_core::helper::HELPER_BIN);
    if let Ok(bytes) = fs::read(defaults_path) {
        let sha = debian_update_core::debbuild::sha256_bytes(&bytes);
        cmd.args([
            "sdboot-apply-config",
            "--config-path",
            sdboot::SDBOOT_DEFAULTS_FILE,
            "--config-sha256",
            &sha,
        ]);
    } else {
        cmd.args(["sdboot-sync-snapper", "--depth", "5"]);
    }
    match cmd.status() {
        Ok(s) if s.success() => exit::OK,
        Ok(s) => s.code().unwrap_or(exit::ERROR),
        Err(err) => {
            eprintln!(
                "Failed to run {} for sdboot-update (run with sudo): {err}",
                debian_update_core::helper::HELPER_BIN
            );
            exit::ERROR
        }
    }
}

/// Runs `debian-update limine-edit`: opens ONLY Zone 1 (lines above `NORSE-LIMINE-MANAGED`) in
/// `$VISUAL`/`$EDITOR`/`nano`, validates that no `/` boot stanzas were injected into Zone 1,
/// writes Zone 1 back safely, and automatically runs `limine-commit` to re-hash and re-enroll.
pub fn run_limine_edit() -> i32 {
    let root = SysRoot::real();
    let esp_root = match limine::probe_esp(&root) {
        limine::EspProbe::Present(info) => info.mount_point,
        _ => PathBuf::from("/boot/efi"),
    };
    if !limine::is_esp_mounted_fat32(&root, &esp_root) {
        eprintln!(
            "Refusing limine-edit: {} is not mounted as FAT32 (vfat).",
            esp_root.display()
        );
        return exit::ERROR;
    }
    let conf_path = esp_root.join(limine::LIMINE_CONF_REL);
    let existing = match fs::read_to_string(&conf_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Cannot read {} (run with sudo): {err}", conf_path.display());
            return exit::ERROR;
        }
    };
    let (zone1, zone2) = match existing.find(limine::MATRIX_MARKER) {
        Some(idx) => (existing[..idx].trim_end().to_owned(), existing[idx..].to_owned()),
        None => (
            existing.trim_end().to_owned(),
            format!("{}\n", limine::MATRIX_MARKER),
        ),
    };

    let tmp_path = std::env::temp_dir().join(format!(
        "norse-limine-zone1-{}.conf",
        std::process::id()
    ));
    let draft = format!(
        "# Edit ONLY Limine Zone 1 options below. Save & exit to auto-hash and enroll.\n\
         # Kernel entries (Zone 2) are managed automatically and will not be lost.\n\n\
         {zone1}\n"
    );
    if let Err(err) = fs::write(&tmp_path, &draft) {
        eprintln!("Failed to create temporary Zone 1 file: {err}");
        return exit::ERROR;
    }

    let editor = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| "nano".to_owned());
    let edit_status = std::process::Command::new(&editor).arg(&tmp_path).status();
    let edited = fs::read_to_string(&tmp_path);
    let _ = fs::remove_file(&tmp_path);

    match edit_status {
        Ok(s) if s.success() => {}
        Ok(s) => {
            eprintln!("Editor '{editor}' exited with status {:?}; no changes applied.", s.code());
            return exit::ERROR;
        }
        Err(err) => {
            eprintln!("Failed to launch editor '{editor}': {err}");
            return exit::ERROR;
        }
    }

    let Ok(new_zone1) = edited else {
        eprintln!("Failed to read edited Zone 1 file; no changes applied.");
        return exit::ERROR;
    };
    // Strip our helper instruction comment header if unchanged.
    let cleaned_zone1: Vec<&str> = new_zone1
        .lines()
        .filter(|l| {
            !l.starts_with("# Edit ONLY Limine Zone 1 options below.")
                && !l.starts_with("# Kernel entries (Zone 2) are managed automatically")
        })
        .collect();
    for line in &cleaned_zone1 {
        let trimmed = line.trim_start();
        if trimmed.starts_with('/') {
            eprintln!(
                "Refusing Zone 1 edit: boot entry line {:?} belongs to Zone 2 (managed automatically).",
                trimmed
            );
            return exit::ERROR;
        }
    }
    let merged = format!("{}\n\n{zone2}", cleaned_zone1.join("\n").trim_end());
    if let Err(err) = fs::write(&conf_path, merged.as_bytes()) {
        eprintln!("Failed to write {}: {err}", conf_path.display());
        return exit::ERROR;
    }
    println!("Zone 1 saved. Running Limine hash & enroll...");
    run_limine_update()
}

// ---------------------------------------------------------------------------
// eac
// ---------------------------------------------------------------------------

fn run_eac(root: &SysRoot, runner: &dyn CommandRunner, json: bool, out: &mut dyn Write) -> i32 {
    let snap = eac::probe_eac_readiness(root, runner);
    let plan = eac::plan_eac_setup(&snap);

    let text = if json {
        let luks_pcrs_json = match &snap.luks_tpm_pcr_bound {
            Some(pcrs) => Json::Array(pcrs.iter().map(|&p| Json::Uint(u64::from(p))).collect()),
            None => Json::Null,
        };
        let findings_json = plan
            .findings
            .iter()
            .map(|f| {
                Json::obj(vec![
                    ("kind", Json::str(f.kind.as_str())),
                    ("severity", Json::str(f.severity.as_str())),
                    ("summary", Json::str(&f.summary)),
                    ("detail", Json::str(&f.detail)),
                ])
            })
            .collect();
        let steps_json = plan
            .steps
            .iter()
            .map(|st| {
                Json::obj(vec![
                    ("id", Json::str(&st.id)),
                    ("title", Json::str(&st.title)),
                    ("automated", Json::Bool(st.automated)),
                    ("requires_firmware", Json::Bool(st.requires_firmware)),
                    ("detail", Json::str(&st.detail)),
                ])
            })
            .collect();

        let nvidia_abi_matched = match (
            snap.nvidia_userspace_version.as_deref(),
            snap.nvidia_eac_module_version.as_deref(),
        ) {
            (Some(u), Some(m)) => Json::Bool(u == m),
            _ => Json::Null,
        };

        Json::obj(vec![
            ("verdict", Json::str(plan.verdict.as_str())),
            ("eac_write_open", Json::Bool(plan.write_gate_open)),
            ("bootloader", Json::str(snap.bootloader.as_str())),
            ("bootloader_tier", Json::str(plan.bootloader_tier.as_str())),
            ("eac_cert_trust", Json::str(snap.eac_cert_trust.as_str())),
            (
                "eac_cert_path",
                Json::opt_str(snap.eac_cert_path.as_ref().map(|p| p.display().to_string())),
            ),
            (
                "readiness",
                Json::obj(vec![
                    ("uefi_booted", Json::Bool(snap.uefi_booted)),
                    ("secure_boot_enabled", Json::Bool(snap.secure_boot_enabled)),
                    ("setup_mode", Json::Bool(snap.setup_mode)),
                    ("tpm2_present", Json::Bool(snap.tpm2_present)),
                    (
                        "tpm_event_log_readable",
                        Json::Bool(snap.tpm_event_log_readable),
                    ),
                    ("iommu_enabled", Json::Bool(snap.iommu_enabled)),
                    (
                        "iommu_passthrough_active",
                        Json::Bool(snap.iommu_passthrough_active),
                    ),
                    ("lockdown_mode", Json::str(snap.lockdown_mode.as_str())),
                    (
                        "kexec_disabled",
                        match snap.kexec_disabled {
                            Some(b) => Json::Bool(b),
                            None => Json::Null,
                        },
                    ),
                    ("bpf_lsm_active", Json::Bool(snap.bpf_lsm_active)),
                    ("init_is_systemd", Json::Bool(snap.init_is_systemd)),
                    ("init_runtime", Json::str(snap.init_runtime.as_str())),
                    ("securityfs_mounted", Json::Bool(snap.securityfs_mounted)),
                    ("eac_socket_listening", Json::Bool(snap.eac_socket_listening)),
                    ("eac_daemon_installed", Json::Bool(snap.eac_daemon_installed)),
                    (
                        "esp_mount",
                        Json::opt_str(snap.esp_mount.as_ref().map(|p| p.display().to_string())),
                    ),
                    (
                        "esp_free_mb",
                        match snap.esp_free_mb {
                            Some(mb) => Json::Uint(mb),
                            None => Json::Null,
                        },
                    ),
                    ("running_kernel", Json::opt_str(snap.running_kernel.clone())),
                    (
                        "installed_eac_kernel",
                        Json::opt_str(snap.installed_eac_kernel.clone()),
                    ),
                    (
                        "cachyos_recovery_present",
                        Json::Bool(snap.cachyos_recovery_present),
                    ),
                ]),
            ),
            (
                "nvidia",
                Json::obj(vec![
                    ("gpu_present", Json::Bool(snap.nvidia_gpu_present)),
                    (
                        "branch",
                        Json::opt_str(snap.nvidia_gpu_branch.map(|b| b.as_str().to_owned())),
                    ),
                    (
                        "userspace_version",
                        Json::opt_str(snap.nvidia_userspace_version.clone()),
                    ),
                    (
                        "eac_module_version",
                        Json::opt_str(snap.nvidia_eac_module_version.clone()),
                    ),
                    ("abi_matched", nvidia_abi_matched),
                ]),
            ),
            (
                "recovery_risks",
                Json::obj(vec![
                    ("luks_tpm_pcrs", luks_pcrs_json),
                    (
                        "windows_bitlocker_risk",
                        Json::Bool(snap.windows_bitlocker_risk),
                    ),
                ]),
            ),
            ("findings", Json::Array(findings_json)),
            ("steps", Json::Array(steps_json)),
        ])
        .to_pretty_string()
    } else {
        let mut s = String::new();
        let _ = writeln!(s, "Easy Anti-Cheat (EAC) Linux v2 Readiness");
        let _ = writeln!(s, "Verdict: {}", plan.verdict.as_str());
        let _ = writeln!(s, "Write gate: eac_write_open={}", plan.write_gate_open);
        let _ = writeln!(
            s,
            "Bootloader: {} (tier: {})",
            snap.bootloader.as_str(),
            plan.bootloader_tier.as_str()
        );
        let _ = writeln!(s, "EAC CA trust: {}", snap.eac_cert_trust.as_str());
        let _ = writeln!(
            s,
            "Checklist: uefi={} secure_boot={} tpm2={} iommu={} iommu_pt={} lockdown={} bpf_lsm={} securityfs={} init={}",
            snap.uefi_booted,
            snap.secure_boot_enabled,
            snap.tpm2_present,
            snap.iommu_enabled,
            snap.iommu_passthrough_active,
            snap.lockdown_mode.as_str(),
            snap.bpf_lsm_active,
            snap.securityfs_mounted,
            snap.init_runtime.as_str()
        );
        let kexec_str = match snap.kexec_disabled {
            Some(true) => "disabled",
            Some(false) => "enabled",
            None => "unknown",
        };
        let _ = writeln!(s, "kexec: {kexec_str}");
        if let Some(free_mb) = snap.esp_free_mb {
            let _ = writeln!(s, "ESP free space: {free_mb} MiB");
        }
        if let Some(eac_k) = &snap.installed_eac_kernel {
            let _ = writeln!(s, "Installed EAC kernel: {eac_k}");
        } else {
            let _ = writeln!(s, "Installed EAC kernel: none");
        }
        if snap.nvidia_gpu_present {
            let _ = writeln!(
                s,
                "NVIDIA: branch={} userspace={} eac_module={}",
                snap.nvidia_gpu_branch.map_or("unknown", |b| b.as_str()),
                snap.nvidia_userspace_version
                    .as_deref()
                    .unwrap_or("unknown"),
                snap.nvidia_eac_module_version.as_deref().unwrap_or("none")
            );
        } else {
            let _ = writeln!(s, "NVIDIA: no NVIDIA GPU detected");
        }
        if let Some(pcrs) = &snap.luks_tpm_pcr_bound {
            let joined = pcrs
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                s,
                "LUKS TPM2 recovery warning: PCR(s) [{joined}] bound — back up your LUKS passphrase before changing Secure Boot keys."
            );
        }
        if snap.windows_bitlocker_risk {
            let _ = writeln!(
                s,
                "Windows BitLocker recovery warning: Windows Boot Manager detected on ESP — keep your 48-digit BitLocker recovery key ready."
            );
        }
        if !plan.findings.is_empty() {
            let _ = writeln!(s, "Findings ({}):", plan.findings.len());
            for f in &plan.findings {
                let _ = writeln!(
                    s,
                    "  - [{}] {}: {}",
                    f.severity.as_str(),
                    f.kind.as_str(),
                    f.summary
                );
            }
        }
        if !plan.steps.is_empty() {
            let _ = writeln!(s, "Planned steps ({}):", plan.steps.len());
            for st in &plan.steps {
                let _ = writeln!(s, "  - {}: {}", st.id, st.title);
            }
        }
        if s.ends_with('\n') {
            s.pop();
        }
        s
    };

    if let Err(e) = writeln!(out, "{text}") {
        eprintln!("Failed to write EAC report: {e}");
        return exit::ERROR;
    }
    if plan.verdict == EacVerdict::Ready {
        exit::OK
    } else {
        exit::ERROR
    }
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency RFC 8259 JSON pretty-printer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn str(s: impl Into<String>) -> Self {
        Json::Str(s.into())
    }

    fn opt_str(s: Option<String>) -> Self {
        match s {
            Some(v) => Json::Str(v),
            None => Json::Null,
        }
    }

    fn str_array(items: &[String]) -> Self {
        Json::Array(items.iter().map(|s| Json::Str(s.clone())).collect())
    }

    fn obj(pairs: Vec<(&str, Json)>) -> Self {
        Json::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    }

    fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out
    }

    fn write_pretty(&self, out: &mut String, indent: usize) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(true) => out.push_str("true"),
            Json::Bool(false) => out.push_str("false"),
            Json::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Json::Uint(n) => {
                let _ = write!(out, "{n}");
            }
            Json::Str(s) => write_json_string(out, s),
            Json::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                let child_indent = indent + 2;
                for (i, item) in items.iter().enumerate() {
                    push_spaces(out, child_indent);
                    item.write_pretty(out, child_indent);
                    if i + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_spaces(out, indent);
                out.push(']');
            }
            Json::Object(entries) => {
                if entries.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                let child_indent = indent + 2;
                for (i, (k, v)) in entries.iter().enumerate() {
                    push_spaces(out, child_indent);
                    write_json_string(out, k);
                    out.push_str(": ");
                    v.write_pretty(out, child_indent);
                    if i + 1 < entries.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_spaces(out, indent);
                out.push('}');
            }
        }
    }
}

fn push_spaces(out: &mut String, count: usize) {
    for _ in 0..count {
        out.push(' ');
    }
}

fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_default_and_top_level_flags() {
        assert_eq!(
            parse(&sv(&[])),
            Ok(Command::Update {
                pause_at_exit: false
            })
        );
        assert_eq!(
            parse(&sv(&["--pause-at-exit"])),
            Ok(Command::Update {
                pause_at_exit: true
            })
        );
        assert_eq!(parse(&sv(&["--version"])), Ok(Command::Version));
        assert_eq!(parse(&sv(&["--help"])), Ok(Command::Help));
        assert_eq!(parse(&sv(&["-h"])), Ok(Command::Help));
    }

    #[test]
    fn parse_all_seven_subcommands_plain_and_json() {
        assert_eq!(parse(&sv(&["mcp"])), Ok(Command::Mcp));

        assert_eq!(parse(&sv(&["doctor"])), Ok(Command::Doctor { json: false }));
        assert_eq!(
            parse(&sv(&["doctor", "--json"])),
            Ok(Command::Doctor { json: true })
        );

        assert_eq!(
            parse(&sv(&["sources"])),
            Ok(Command::Sources { json: false })
        );
        assert_eq!(
            parse(&sv(&["sources", "--json"])),
            Ok(Command::Sources { json: true })
        );

        assert_eq!(parse(&sv(&["held"])), Ok(Command::Held { json: false }));
        assert_eq!(
            parse(&sv(&["held", "--json"])),
            Ok(Command::Held { json: true })
        );

        assert_eq!(
            parse(&sv(&["conffiles"])),
            Ok(Command::Conffiles { json: false })
        );
        assert_eq!(
            parse(&sv(&["conffiles", "--json"])),
            Ok(Command::Conffiles { json: true })
        );

        assert_eq!(parse(&sv(&["status"])), Ok(Command::Status { json: false }));
        assert_eq!(
            parse(&sv(&["status", "--json"])),
            Ok(Command::Status { json: true })
        );

        assert_eq!(
            parse(&sv(&["repair-check"])),
            Ok(Command::RepairCheck { json: false })
        );
        assert_eq!(
            parse(&sv(&["repair-check", "--json"])),
            Ok(Command::RepairCheck { json: true })
        );
    }

    #[test]
    fn parse_rejects_invalid_combinations_and_unknown_options() {
        assert_eq!(parse(&sv(&["mcp", "--json"])), Err("--json".to_owned()));
        assert_eq!(
            parse(&sv(&["--pause-at-exit", "doctor"])),
            Err("doctor".to_owned())
        );
        assert_eq!(
            parse(&sv(&["doctor", "--pause-at-exit"])),
            Err("--pause-at-exit".to_owned())
        );
        assert_eq!(
            parse(&sv(&["sources", "--json", "--extra"])),
            Err("--json".to_owned())
        );
        assert_eq!(parse(&sv(&["--bogus"])), Err("--bogus".to_owned()));
        assert_eq!(
            parse(&sv(&["unknown-subcmd"])),
            Err("unknown-subcmd".to_owned())
        );
    }

    #[test]
    fn json_string_escaping_handles_quotes_backslashes_and_control_chars() {
        let val = Json::obj(vec![
            ("text", Json::str("line1\n\"quoted\"\\path\t\x01")),
            ("empty_arr", Json::Array(vec![])),
            ("empty_obj", Json::Object(vec![])),
            ("flag", Json::Bool(true)),
            ("num", Json::Int(-42)),
            ("none", Json::Null),
        ]);
        let rendered = val.to_pretty_string();
        assert!(rendered.contains(r#""text": "line1\n\"quoted\"\\path\t\u0001""#));
        assert!(rendered.contains("\"empty_arr\": []"));
        assert!(rendered.contains("\"empty_obj\": {}"));
        assert!(rendered.contains("\"flag\": true"));
        assert!(rendered.contains("\"num\": -42"));
        assert!(rendered.contains("\"none\": null"));
    }

    #[test]
    fn parse_all_six_new_subcommands_plain_json_and_expert() {
        assert_eq!(
            parse(&sv(&["plan"])),
            Ok(Command::Plan {
                expert: false,
                json: false
            })
        );
        assert_eq!(
            parse(&sv(&["plan", "--expert"])),
            Ok(Command::Plan {
                expert: true,
                json: false
            })
        );
        assert_eq!(
            parse(&sv(&["plan", "--json"])),
            Ok(Command::Plan {
                expert: false,
                json: true
            })
        );
        assert_eq!(
            parse(&sv(&["plan", "--expert", "--json"])),
            Ok(Command::Plan {
                expert: true,
                json: true
            })
        );
        assert_eq!(
            parse(&sv(&["plan", "--json", "--expert"])),
            Ok(Command::Plan {
                expert: true,
                json: true
            })
        );

        assert_eq!(parse(&sv(&["tweaks"])), Ok(Command::Tweaks { json: false }));
        assert_eq!(
            parse(&sv(&["tweaks", "--json"])),
            Ok(Command::Tweaks { json: true })
        );

        assert_eq!(
            parse(&sv(&["appimages"])),
            Ok(Command::AppImages { json: false })
        );
        assert_eq!(
            parse(&sv(&["appimages", "--json"])),
            Ok(Command::AppImages { json: true })
        );

        assert_eq!(parse(&sv(&["nvidia"])), Ok(Command::Nvidia { json: false }));
        assert_eq!(
            parse(&sv(&["nvidia", "--json"])),
            Ok(Command::Nvidia { json: true })
        );

        assert_eq!(
            parse(&sv(&["sysadmin"])),
            Ok(Command::Sysadmin { json: false })
        );
        assert_eq!(
            parse(&sv(&["sysadmin", "--json"])),
            Ok(Command::Sysadmin { json: true })
        );

        assert_eq!(
            parse(&sv(&["boot-check"])),
            Ok(Command::BootCheck { json: false })
        );
        assert_eq!(
            parse(&sv(&["boot-check", "--json"])),
            Ok(Command::BootCheck { json: true })
        );
    }

    #[test]
    fn parse_rejects_duplicate_and_invalid_flags_on_new_subcommands() {
        assert_eq!(
            parse(&sv(&["plan", "--json", "--json"])),
            Err("--json".to_owned())
        );
        assert_eq!(
            parse(&sv(&["plan", "--expert", "--expert"])),
            Err("--expert".to_owned())
        );
        assert_eq!(parse(&sv(&["plan", "--bogus"])), Err("--bogus".to_owned()));
        assert_eq!(
            parse(&sv(&["tweaks", "--expert"])),
            Err("--expert".to_owned())
        );
        assert_eq!(
            parse(&sv(&["boot-check", "--extra"])),
            Err("--extra".to_owned())
        );
    }

    #[test]
    fn is_diagnostic_matches_all_twelve_diagnostic_subcommands() {
        assert!(Command::Doctor { json: false }.is_diagnostic());
        assert!(Command::Sources { json: false }.is_diagnostic());
        assert!(Command::Held { json: false }.is_diagnostic());
        assert!(Command::Conffiles { json: false }.is_diagnostic());
        assert!(Command::Status { json: false }.is_diagnostic());
        assert!(Command::RepairCheck { json: false }.is_diagnostic());
        assert!(
            Command::Plan {
                expert: false,
                json: false
            }
            .is_diagnostic()
        );
        assert!(Command::Tweaks { json: false }.is_diagnostic());
        assert!(Command::AppImages { json: false }.is_diagnostic());
        assert!(Command::Nvidia { json: false }.is_diagnostic());
        assert!(Command::Sysadmin { json: false }.is_diagnostic());
        assert!(Command::BootCheck { json: false }.is_diagnostic());

        assert!(
            !Command::Update {
                pause_at_exit: false
            }
            .is_diagnostic()
        );
        assert!(!Command::Version.is_diagnostic());
        assert!(!Command::Help.is_diagnostic());
        assert!(!Command::Mcp.is_diagnostic());
    }

    #[test]
    fn finding_category_str_maps_new_rustguard_categories() {
        assert_eq!(
            finding_category_str(FindingCategory::FrankenDebianRisk),
            "franken_debian_risk"
        );
        assert_eq!(
            finding_category_str(FindingCategory::MultilibSkew),
            "multilib_skew"
        );
        assert_eq!(
            finding_category_str(FindingCategory::DmemVramPrereq),
            "dmem_vram_prereq"
        );
        assert_eq!(
            finding_category_str(FindingCategory::NoctaliaHyprlandSkew),
            "noctalia_hyprland_skew"
        );
        assert_eq!(
            finding_category_str(FindingCategory::AmdGpuDkmsConflict),
            "amd_gpu_dkms_conflict"
        );
        assert_eq!(
            finding_category_str(FindingCategory::MesaMultiarchSkew),
            "mesa_multiarch_skew"
        );
        assert_eq!(
            finding_category_str(FindingCategory::RocmTransitionBreakage),
            "rocm_transition_breakage"
        );
        assert_eq!(
            finding_category_str(FindingCategory::EacSignatureOverwriteVeto),
            "eac_signature_overwrite_veto"
        );
        assert_eq!(
            finding_category_str(FindingCategory::EacNvidiaAbiSkew),
            "eac_nvidia_abi_skew"
        );
        assert_eq!(
            finding_category_str(FindingCategory::EacDkmsLockdownConflict),
            "eac_dkms_lockdown_conflict"
        );
        assert_eq!(
            finding_category_str(FindingCategory::EacUnsupportedBootloader),
            "eac_unsupported_bootloader"
        );
        assert_eq!(
            finding_category_str(FindingCategory::EacLuksPcrWarning),
            "eac_luks_pcr_warning"
        );
    }

    #[test]
    fn parse_amd_and_bootloader_subcommands_plain_json_and_errors() {
        assert_eq!(parse(&sv(&["amd"])), Ok(Command::Amd { json: false }));
        assert_eq!(
            parse(&sv(&["amd", "--json"])),
            Ok(Command::Amd { json: true })
        );
        assert_eq!(parse(&sv(&["amd", "--extra"])), Err("--extra".to_owned()));

        assert_eq!(
            parse(&sv(&["bootloader"])),
            Ok(Command::Bootloader { json: false })
        );
        assert_eq!(
            parse(&sv(&["bootloader", "--json"])),
            Ok(Command::Bootloader { json: true })
        );
        assert_eq!(
            parse(&sv(&["bootloader", "--extra"])),
            Err("--extra".to_owned())
        );

        assert_eq!(parse(&sv(&["eac"])), Ok(Command::Eac { json: false }));
        assert_eq!(
            parse(&sv(&["eac", "--json"])),
            Ok(Command::Eac { json: true })
        );
        assert_eq!(parse(&sv(&["eac", "--extra"])), Err("--extra".to_owned()));

        assert!(Command::Amd { json: false }.is_diagnostic());
        assert!(Command::Amd { json: true }.is_diagnostic());
        assert!(Command::Bootloader { json: false }.is_diagnostic());
        assert!(Command::Bootloader { json: true }.is_diagnostic());
        assert!(Command::Eac { json: false }.is_diagnostic());
        assert!(Command::Eac { json: true }.is_diagnostic());
    }

    #[test]
    fn parse_and_run_sdboot_subcommands() {
        assert_eq!(
            parse(&sv(&["sdboot-status"])),
            Ok(Command::SdbootStatus { json: false })
        );
        assert_eq!(
            parse(&sv(&["refind-status"])),
            Ok(Command::RefindStatus { json: false })
        );
        assert_eq!(
            parse(&sv(&["refind-status", "--json"])),
            Ok(Command::RefindStatus { json: true })
        );
        assert_eq!(
            parse(&sv(&["refind-check"])),
            Ok(Command::RefindCheck { json: false })
        );
        assert_eq!(
            parse(&sv(&["refind-check", "--json"])),
            Ok(Command::RefindCheck { json: true })
        );
        assert_eq!(
            parse(&sv(&["sdboot-status", "--json"])),
            Ok(Command::SdbootStatus { json: true })
        );
        assert_eq!(
            parse(&sv(&["sdboot-status", "--bad"])),
            Err("--bad".to_owned())
        );

        assert_eq!(
            parse(&sv(&["sdboot-check"])),
            Ok(Command::SdbootCheck { json: false })
        );
        assert_eq!(
            parse(&sv(&["sdboot-check", "--json"])),
            Ok(Command::SdbootCheck { json: true })
        );
        assert_eq!(
            parse(&sv(&["sdboot-check", "--bad"])),
            Err("--bad".to_owned())
        );

        assert_eq!(parse(&sv(&["sdboot-update"])), Ok(Command::SdbootUpdate));
        assert_eq!(
            parse(&sv(&["sdboot-update", "--json"])),
            Err("--json".to_owned())
        );

        assert!(Command::SdbootStatus { json: false }.is_diagnostic());
        assert!(Command::SdbootCheck { json: true }.is_diagnostic());
        assert!(!Command::SdbootUpdate.is_diagnostic());

        // Exercise sdboot-status and sdboot-check on a synthetic SysRoot
        let td = std::env::temp_dir().join(format!(
            "debian-update-cli-sdboot-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&td);
        fs::create_dir_all(td.join("boot/efi/EFI/norse-sdboot/pool")).expect("mkdir pool");
        fs::create_dir_all(td.join("boot/efi/loader/entries")).expect("mkdir entries");
        fs::write(
            td.join("boot/efi/EFI/norse-sdboot/systemd-bootx64.efi"),
            b"efi",
        )
        .expect("write efi");
        fs::write(
            td.join("boot/efi/EFI/norse-sdboot/pool/vmlinuz-0123456789abcdef"),
            b"kern",
        )
        .expect("write kern");
        fs::write(
            td.join("boot/efi/EFI/norse-sdboot/pool/initrd-fedcba9876543210"),
            b"initrd",
        )
        .expect("write initrd");
        fs::write(
            td.join("boot/efi/loader/loader.conf"),
            "default @saved\ntimeout 5\nconsole-mode max\neditor no\n",
        )
        .expect("write loader.conf");
        fs::write(
            td.join("boot/efi/loader/entries/norse-debian-6.12.10-amd64.conf"),
            "title Debian\nversion 6.12.10-amd64\nsort-key norse-010\nlinux /EFI/norse-sdboot/pool/vmlinuz-0123456789abcdef\ninitrd /EFI/norse-sdboot/pool/initrd-fedcba9876543210\noptions root=UUID=1111 ro\n",
        )
        .expect("write entry");

        struct NullRunner;
        impl CommandRunner for NullRunner {
            fn run(&self, _cmd: &Cmd) -> io::Result<Output> {
                Ok(Output {
                    code: Some(1),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: false,
                })
            }
        }

        let root = SysRoot::at(&td);
        let runner = NullRunner;

        let mut status_buf = Vec::new();
        let rc_status = run_diagnostic_with_home(
            &Command::SdbootStatus { json: true },
            &root,
            &runner,
            None,
            None,
            &mut status_buf,
        );
        assert_eq!(rc_status, exit::OK);
        let status_out = String::from_utf8(status_buf).expect("utf8");
        assert!(status_out.contains("\"deployed\": true"), "out: {status_out}");
        assert!(status_out.contains("\"check_ok\": true"), "out: {status_out}");
        assert!(status_out.contains("\"entry_count\": 1"), "out: {status_out}");

        let mut check_buf = Vec::new();
        let rc_check = run_diagnostic_with_home(
            &Command::SdbootCheck { json: false },
            &root,
            &runner,
            None,
            None,
            &mut check_buf,
        );
        assert_eq!(rc_check, exit::OK);
        let check_out = String::from_utf8(check_buf).expect("utf8");
        assert!(check_out.contains("SDBOOT CHECK OK"), "out: {check_out}");
        let _ = fs::remove_dir_all(&td);
    }

    #[test]
    fn eac_run_and_resume_queue_pending_launch_and_consume_atomically() {
        assert_eq!(
            parse(&sv(&["eac-run", "--dry-run", "--", "/usr/bin/true", "--arg"])),
            Ok(Command::EacRun {
                dry_run: true,
                argv: sv(&["/usr/bin/true", "--arg"]),
            })
        );
        assert_eq!(
            parse(&sv(&["eac-resume", "--dry-run"])),
            Ok(Command::EacResume { dry_run: true })
        );
        assert!(parse(&sv(&["eac-run"])).is_err());

        let td = std::env::temp_dir().join(format!(
            "debian-update-eac-run-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&td);
        let home = td.join("home");
        fs::create_dir_all(&home).expect("mkdir home");

        // 1. On daily non-EAC kernel: queues pending-launch.json (0600) with SteamAppId.
        let mut out = Vec::new();
        let rc = run_eac_run_inner(
            &sv(&["/usr/bin/env", "game"]),
            true,
            "7.3.7+deb14-amd64",
            &home,
            None,
            Some("1172470"),
            1_700_000_000,
            &mut out,
        );
        assert_eq!(rc, exit::OK);
        let pending_path = eac::pending_eac_launch_path(&home, None);
        assert!(pending_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&pending_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 2. After rebooting into cachyos-eac: eac-resume consumes file atomically & launches Steam URL.
        let mut resume_out = Vec::new();
        let rc_res = run_eac_resume_inner(
            true,
            "7.3.7-3-cachyos-eac",
            &home,
            None,
            1_700_000_120,
            &mut resume_out,
        );
        assert_eq!(rc_res, exit::OK);
        assert!(!pending_path.exists(), "pending file must be deleted before launch");
        let resume_text = String::from_utf8(resume_out).expect("utf8");
        assert!(
            resume_text.contains("steam://rungameid/1172470"),
            "resume_text: {resume_text}"
        );

        // 3. Already on EAC kernel: eac-run runs directly without queuing a reboot.
        let mut direct_out = Vec::new();
        let rc_direct = run_eac_run_inner(
            &sv(&["/usr/bin/true"]),
            true,
            "7.3.7-3-cachyos-eac",
            &home,
            None,
            None,
            1_700_000_200,
            &mut direct_out,
        );
        assert_eq!(rc_direct, exit::OK);
        assert!(!pending_path.exists());
        assert!(
            String::from_utf8(direct_out)
                .expect("utf8")
                .contains("already on EAC kernel")
        );

        let _ = fs::remove_dir_all(&td);
    }

    #[test]
    fn prepare_nonsystemd_eac_child_env_checks_socket_and_prepends_scoped_paths() {
        let td = std::env::temp_dir().join(format!(
            "debian-update-eac-nonsystemd-env-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&td);
        let root = SysRoot::at(&td);

        // 1. Systemd host: returns empty overrides without requiring /proc/net/unix.
        fs::create_dir_all(root.path("/run/systemd/system")).expect("mkdir systemd");
        let sd_env = prepare_nonsystemd_eac_child_env(&root, Some("/usr/bin"), None)
            .expect("systemd ok");
        assert!(sd_env.is_empty());

        // 2. Non-systemd without @easyanticheat_eos listener: fails with actionable hint.
        fs::remove_dir_all(root.path("/run/systemd/system")).expect("rm systemd");
        let err = prepare_nonsystemd_eac_child_env(&root, Some("/usr/bin"), None)
            .expect_err("missing socket must error");
        assert!(err.contains("@easyanticheat_eos"));
        assert!(err.contains("norse-eac-service"));

        // 3. Non-systemd with active listener, no private libsystemd.so.0: prepends PATH only.
        fs::create_dir_all(root.path("/proc/net")).expect("mkdir proc/net");
        fs::write(
            root.path("/proc/net/unix"),
            "Num       RefCount Protocol Flags    Type St Inode Path\n\
             0000000000000000: 00000002 00000000 00010000 0005 01 12345 @easyanticheat_eos\n",
        )
        .expect("write proc/net/unix");
        let env_path_only =
            prepare_nonsystemd_eac_child_env(&root, Some("/usr/bin:/bin"), None)
                .expect("listener ok");
        assert_eq!(
            env_path_only,
            vec![("PATH", "/usr/libexec/norse-eac/bin:/usr/bin:/bin".to_owned())]
        );

        // 4. With private libsystemd.so.0 present: also prepends LD_LIBRARY_PATH.
        fs::create_dir_all(root.path(eac::NORSE_EAC_LIB_DIR)).expect("mkdir lib");
        fs::write(root.path(eac::NORSE_EAC_LIBSYSTEMD_SYMLINK_PATH), b"elf")
            .expect("write libsystemd");
        let env_both = prepare_nonsystemd_eac_child_env(
            &root,
            Some("/usr/bin:/bin"),
            Some("/opt/custom/lib"),
        )
        .expect("listener + lib ok");
        assert_eq!(
            env_both,
            vec![
                ("PATH", "/usr/libexec/norse-eac/bin:/usr/bin:/bin".to_owned()),
                (
                    "LD_LIBRARY_PATH",
                    "/usr/libexec/norse-eac/lib:/opt/custom/lib".to_owned()
                ),
            ]
        );

        let _ = fs::remove_dir_all(&td);
    }
}

/// Runs `debian-update eac-run` (`norse-eac-run %command%`).
pub fn run_eac_run(dry_run: bool, argv: &[String]) -> i32 {
    let kernel_release = kernel::running(&SysRoot::real())
        .map(|k| k.release)
        .unwrap_or_default();
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        eprintln!("eac-run: HOME is not set.");
        return exit::ERROR;
    };
    let xdg_state = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from);
    let steam_app_id = std::env::var("SteamAppId")
        .or_else(|_| std::env::var("SteamGameId"))
        .ok()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut stdout = io::stdout();
    run_eac_run_inner(
        argv,
        dry_run,
        &kernel_release,
        &home,
        xdg_state.as_deref(),
        steam_app_id.as_deref(),
        now_unix,
        &mut stdout,
    )
}

/// Computes child environment overrides for launching a game under `*cachyos-eac*` on a
/// non-systemd host (`!/run/systemd/system`):
/// * Verifies `@easyanticheat_eos` is listening in `/proc/net/unix`.
/// * Prepends `/usr/libexec/norse-eac/bin` to `PATH`.
/// * Prepends `/usr/libexec/norse-eac/lib` to `LD_LIBRARY_PATH` ONLY if
///   `/usr/libexec/norse-eac/lib/libsystemd.so.0` exists.
fn prepare_nonsystemd_eac_child_env(
    root: &SysRoot,
    current_path: Option<&str>,
    current_ld_library_path: Option<&str>,
) -> Result<Vec<(&'static str, String)>, String> {
    if root.path("/run/systemd/system").is_dir() {
        return Ok(Vec::new());
    }
    if !eac::is_eac_socket_listening(root) {
        return Err(
            "non-systemd host has no active @easyanticheat_eos listener in /proc/net/unix; \
             run `service norse-eac-service start` and verify /usr/local/bin/easyanticheat_eos is installed."
                .to_owned(),
        );
    }

    let mut env_overrides = Vec::new();
    let new_path = match current_path.filter(|p| !p.is_empty()) {
        Some(existing)
            if existing
                .split(':')
                .next()
                .is_some_and(|first| first == eac::NORSE_EAC_BIN_DIR) =>
        {
            existing.to_owned()
        }
        Some(existing) => format!("{}:{existing}", eac::NORSE_EAC_BIN_DIR),
        None => format!("{}:/usr/local/bin:/usr/bin:/bin", eac::NORSE_EAC_BIN_DIR),
    };
    env_overrides.push(("PATH", new_path));

    if root.path(eac::NORSE_EAC_LIBSYSTEMD_SYMLINK_PATH).exists() {
        let new_ld = match current_ld_library_path.filter(|p| !p.is_empty()) {
            Some(existing)
                if existing
                    .split(':')
                    .next()
                    .is_some_and(|first| first == eac::NORSE_EAC_LIB_DIR) =>
            {
                existing.to_owned()
            }
            Some(existing) => format!("{}:{existing}", eac::NORSE_EAC_LIB_DIR),
            None => eac::NORSE_EAC_LIB_DIR.to_owned(),
        };
        env_overrides.push(("LD_LIBRARY_PATH", new_ld));
    }

    Ok(env_overrides)
}

#[allow(clippy::too_many_arguments)]
fn run_eac_run_inner(
    argv: &[String],
    dry_run: bool,
    kernel_release: &str,
    home: &Path,
    xdg_state_home: Option<&Path>,
    steam_app_id: Option<&str>,
    now_unix: u64,
    out: &mut dyn Write,
) -> i32 {
    if argv.is_empty() {
        let _ = writeln!(out, "eac-run: missing game command.");
        return exit::ERROR;
    }

    if eac::is_eac_kernel_release(kernel_release) {
        let host_root = SysRoot::real();
        let cur_path = std::env::var("PATH").ok();
        let cur_ld = std::env::var("LD_LIBRARY_PATH").ok();
        let env_overrides = match prepare_nonsystemd_eac_child_env(
            &host_root,
            cur_path.as_deref(),
            cur_ld.as_deref(),
        ) {
            Ok(overrides) => overrides,
            Err(err) => {
                let _ = writeln!(out, "eac-run: {err}");
                if !dry_run {
                    return exit::ERROR;
                }
                Vec::new()
            }
        };
        if dry_run {
            let _ = writeln!(
                out,
                "eac-run (dry-run): already on EAC kernel ({kernel_release}); would run {:?}",
                argv
            );
            return exit::OK;
        }
        let mut cmd = std::process::Command::new(&argv[0]);
        cmd.args(&argv[1..]);
        for (k, v) in env_overrides {
            cmd.env(k, v);
        }
        return match cmd.status() {
            Ok(status) => status.code().unwrap_or(exit::ERROR),
            Err(err) => {
                let _ = writeln!(out, "eac-run: failed to launch '{}': {err}", argv[0]);
                exit::ERROR
            }
        };
    }

    let pending_path = eac::pending_eac_launch_path(home, xdg_state_home);
    let Some(parent) = pending_path.parent() else {
        return exit::ERROR;
    };
    if fs::symlink_metadata(parent).is_ok_and(|m| m.file_type().is_symlink())
        || fs::symlink_metadata(&pending_path).is_ok_and(|m| m.file_type().is_symlink())
    {
        let _ = writeln!(
            out,
            "eac-run: refusing to write symlinked state path {}",
            pending_path.display()
        );
        return exit::ERROR;
    }
    if let Err(err) = fs::create_dir_all(parent) {
        let _ = writeln!(out, "eac-run: failed to create {}: {err}", parent.display());
        return exit::ERROR;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }

    let pending = eac::PendingEacLaunch {
        argv: argv.to_vec(),
        cwd: std::env::current_dir()
            .ok()
            .and_then(|p| p.to_str().map(ToOwned::to_owned)),
        steam_app_id: steam_app_id.map(ToOwned::to_owned),
        created_at_unix: now_unix,
    };
    let tmp_path = parent.join(format!(".pending-launch.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp_path);
    if let Err(err) = fs::write(&tmp_path, pending.to_json().as_bytes()) {
        let _ = writeln!(out, "eac-run: failed to stage pending launch: {err}");
        return exit::ERROR;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    if let Err(err) = fs::rename(&tmp_path, &pending_path) {
        let _ = fs::remove_file(&tmp_path);
        let _ = writeln!(out, "eac-run: failed to commit pending launch: {err}");
        return exit::ERROR;
    }

    if dry_run {
        let _ = writeln!(
            out,
            "eac-run (dry-run): queued {} and would trigger pkexec /usr/libexec/debian-update-helper eac-boot-next --reboot",
            pending_path.display()
        );
        return exit::OK;
    }

    match std::process::Command::new("/usr/bin/pkexec")
        .args([
            debian_update_core::helper::HELPER_BIN,
            "eac-boot-next",
            "--reboot",
        ])
        .status()
    {
        Ok(st) if st.success() => exit::OK,
        Ok(st) => {
            let _ = fs::remove_file(&pending_path);
            st.code().unwrap_or(exit::ERROR)
        }
        Err(err) => {
            let _ = fs::remove_file(&pending_path);
            let _ = writeln!(out, "eac-run: failed to invoke pkexec helper: {err}");
            exit::ERROR
        }
    }
}

/// Runs `debian-update eac-resume` (called once on login by `norse-eac-resume.desktop`).
pub fn run_eac_resume(dry_run: bool) -> i32 {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return exit::OK;
    };
    let xdg_state = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from);
    let kernel_release = kernel::running(&SysRoot::real())
        .map(|k| k.release)
        .unwrap_or_default();
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut stdout = io::stdout();
    run_eac_resume_inner(
        dry_run,
        &kernel_release,
        &home,
        xdg_state.as_deref(),
        now_unix,
        &mut stdout,
    )
}

fn run_eac_resume_inner(
    dry_run: bool,
    kernel_release: &str,
    home: &Path,
    xdg_state_home: Option<&Path>,
    now_unix: u64,
    out: &mut dyn Write,
) -> i32 {
    let pending_path = eac::pending_eac_launch_path(home, xdg_state_home);
    let Ok(meta) = fs::symlink_metadata(&pending_path) else {
        return exit::OK;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 64 * 1024 {
        return exit::OK;
    }

    let bytes = match fs::read(&pending_path) {
        Ok(b) => b,
        Err(_) => return exit::OK,
    };
    // Delete atomically BEFORE launching so crashes or retries can never loop.
    let _ = fs::remove_file(&pending_path);

    let Ok(pending) = eac::PendingEacLaunch::from_json(&bytes) else {
        return exit::OK;
    };
    if !pending.is_fresh(now_unix) || !eac::is_eac_kernel_release(kernel_release) {
        return exit::OK;
    }

    if let Some(app_id) = pending.steam_app_id.as_deref() {
        let uri = format!("steam://rungameid/{app_id}");
        if dry_run {
            let _ = writeln!(out, "eac-resume (dry-run): would launch steam {uri}");
            return exit::OK;
        }
        let _ = std::process::Command::new("steam").arg(&uri).spawn();
        return exit::OK;
    }

    if dry_run {
        let _ = writeln!(
            out,
            "eac-resume (dry-run): would launch {:?}",
            pending.argv
        );
        return exit::OK;
    }
    let mut cmd = std::process::Command::new(&pending.argv[0]);
    cmd.args(&pending.argv[1..]);
    if let Some(cwd) = pending.cwd.as_deref() {
        cmd.current_dir(cwd);
    }
    let _ = cmd.spawn();
    exit::OK
}
