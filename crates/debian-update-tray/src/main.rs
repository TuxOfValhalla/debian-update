//! `debian-update-tray`: the system tray indicator (StatusNotifierItem).

use debian_update_core::guard::{self, Role};
use debian_update_i18n::I18n;
use debian_update_i18n::config::Config;
use debian_update_tray::config;
use debian_update_tray::icons::{self, IconSet};
use debian_update_tray::run::{self, Options};
use debian_update_tray::selftest::{self, Facts, Owner};
use debian_update_tray::{lock, status, systemd, terminal};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const HELP: &str = "Usage: debian-update-tray [OPTIONS]
System tray indicator of debian-update

Options:
  -f, --foreground    Run in the foreground (the default)
  -r, --restart       Ask a running tray to quit and take over
      --self-test     Print a read-only report (icons, status file, launch mode, tray host) and exit
      --version       Print the version
  -h, --help          Show this help
      --rustguard-*   NorseRustGuard options (--rustguard-doctor, --rustguard-log, ...)";

#[derive(Default)]
struct DevOptions {
    status_file: Option<PathBuf>,
    session_bus: bool,
}

fn dev_options(args: &[String]) -> Result<DevOptions, String> {
    let mut dev = DevOptions::default();
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--status-file" | "--systemd-bus" => {
                if cfg!(not(debug_assertions)) {
                    return Err(format!("unknown option {a}"));
                }
                let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
                if a == "--status-file" {
                    dev.status_file = Some(PathBuf::from(v));
                } else if v == "session" {
                    dev.session_bus = true;
                } else if v != "system" {
                    return Err("--systemd-bus takes system or session".to_owned());
                }
            }
            "-f" | "--foreground" | "-r" | "--restart" | "--self-test" | "--selftest"
            | "--version" | "-V" | "--help" | "-h" => {}
            other if other.starts_with("--rustguard-") => {}
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(dev)
}

fn options(dev: &DevOptions) -> Options {
    let mut o = Options::production();
    if let Some(f) = &dev.status_file {
        o.status_path = f.clone();
        o.trust = status::Trust::Any;
    }
    if dev.session_bus {
        o.bus = systemd::Bus::Session;
    }
    if cfg!(debug_assertions)
        && let Some(f) = std::env::var_os("DEBIAN_UPDATE_BOOT_ID_FILE")
    {
        o.boot_id_file = PathBuf::from(f);
    }
    if cfg!(debug_assertions)
        && let Some(d) = std::env::var_os("DEBIAN_UPDATE_TRAY_ASSETS")
    {
        o.assets_dir = Some(PathBuf::from(d));
    }
    o
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))
}

fn run_self_test(opts: &Options) -> ExitCode {
    let cfg = opts.config_path.clone().map(Config::load_or_default);
    let i18n = I18n::detect(cfg.as_ref().and_then(Config::language_override));
    let launch_mode = cfg
        .as_ref()
        .map_or(config::LaunchMode::Cli, config::launch_mode);
    let Ok(rt) = runtime() else {
        return ExitCode::from(2);
    };
    let facts = rt.block_on(async {
        let session = zbus::Connection::session().await.ok();
        let sys = systemd::connect(opts.bus).await.ok();
        let assets = opts.assets();
        let icons_ready = IconSet::load_or_embedded(assets.as_deref()).is_some();
        let icons_found = assets.map(|dir| {
            let n = icons::strobe_dir(&dir).map_or(0, |s| icons::png_files(&s).len());
            (dir, n)
        });
        let desktop = terminal::detect_desktop(
            &opts.desktop,
            &std::env::var("DESKTOP_SESSION").unwrap_or_default(),
        );
        let custom = std::env::var("TERMINAL").ok();
        let have = terminal::have_program;
        let terminal_name = terminal_name(custom.as_deref(), desktop, &have);
        let gui_bin = terminal::gui_path(opts.exe_dir.as_deref(), &terminal::is_executable);
        Facts {
            icons: icons_found,
            icons_ready,
            status: status::read(&opts.status_path, opts.trust),
            launch_mode,
            gui_bin,
            terminal: terminal_name,
            watcher: match &session {
                Some(c) => selftest::owner_of(c, "org.kde.StatusNotifierWatcher").await,
                None => Owner::Unknown,
            },
            next_check: match &sys {
                Some(c) => systemd::next_check_in(c).await,
                None => None,
            },
            notify: match &session {
                Some(c) => selftest::owner_of(c, "org.freedesktop.Notifications").await,
                None => Owner::Unknown,
            },
        }
    });
    let lines = selftest::report(&i18n, &facts);
    print!("{}", selftest::render(&i18n, &lines));
    ExitCode::from(selftest::exit_code(&lines))
}

fn terminal_name(
    custom: Option<&str>,
    desktop: terminal::Desktop,
    have: &dyn Fn(&str) -> bool,
) -> Option<String> {
    if have("xdg-terminal-exec") {
        return Some("xdg-terminal-exec".to_owned());
    }
    if let Some(t) = custom.filter(|t| !t.is_empty() && have(t)) {
        return Some(t.to_owned());
    }
    terminal::terminal_candidates(desktop)
        .into_iter()
        .map(|(n, _)| n)
        .find(|n| have(n))
        .map(str::to_owned)
}

fn lock_path() -> PathBuf {
    let uid = nix::unistd::geteuid().as_raw();
    let fallback = std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".cache").join(guard::APP))
        .unwrap_or_else(|| PathBuf::from("/nonexistent"));
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    lock::choose_lock_dir(runtime.as_deref(), uid, &fallback).join(lock::LOCK_NAME)
}

fn main() -> ExitCode {
    let guard = guard::start(Role::Tray);
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = guard::handle_cli(&guard, &args) {
        guard::exit(guard, code);
    }
    let has = |a: &str, b: &str| args.iter().skip(1).any(|x| x == a || x == b);
    if has("--version", "-V") {
        println!("debian-update-tray {}", debian_update_core::VERSION);
        guard::exit(guard, 0);
    }
    if has("--help", "-h") {
        println!("{HELP}");
        guard::exit(guard, 0);
    }
    let dev = match dev_options(&args) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("debian-update-tray: {e}");
            guard::exit(guard, 2);
        }
    };
    let opts = options(&dev);
    if has("--self-test", "--selftest") {
        let code = run_self_test(&opts);
        drop(guard);
        return code;
    }
    let has_session = ["DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS"]
        .iter()
        .any(|v| std::env::var_os(v).is_some());
    if !has_session {
        guard::exit(guard, 0);
    }

    let uid = nix::unistd::geteuid().as_raw();
    let own_pid = std::process::id() as i32;
    let path = lock_path();
    if has("--restart", "-r") && lock::stop_running(&path, own_pid, uid) {
        std::thread::sleep(Duration::from_millis(300));
    }
    let _lock = match lock::acquire(
        &path,
        own_pid,
        uid,
        lock::HANDOVER_ATTEMPTS,
        lock::HANDOVER_PAUSE,
    ) {
        Ok(Some(l)) => l,
        Ok(None) | Err(_) => guard::exit(guard, 0),
    };

    let result = match runtime() {
        Ok(rt) => rt.block_on(run::run(opts, &guard)),
        Err(e) => Err(e),
    };
    match result {
        Ok(()) => {
            drop(_lock);
            guard::exit(guard, 0)
        }
        Err(e) => {
            eprintln!("debian-update-tray: {e}");
            drop(_lock);
            guard::exit(guard, 1)
        }
    }
}
