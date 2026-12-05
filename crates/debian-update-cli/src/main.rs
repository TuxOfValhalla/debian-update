//! `debian-update`: the interactive update run (D16). The tray starts it in a terminal window, as
//! 1.0 started `debian-update-cli`.
//!
//! ```text
//! debian-update [--pause-at-exit]
//! debian-update --version | --help | --rustguard-<option>
//! ```
//!
//! `--pause-at-exit` is for the tray's terminal window, which would otherwise close at once. There
//! is no `-y`: without a terminal every question is No.
//!
//! Ctrl-C, TERM, HUP and QUIT are blocked first, before any thread exists, and read by a watcher
//! thread (RG-26, `debian_update_core::signals`). Before the first change a stop request ends the
//! running step (the download), says "Nothing was changed." and exits with 130. Children are started
//! through this binary in its internal launcher mode, so they get an empty signal mask.

use debian_update_cli::answer::{Input, Stdin};
use debian_update_cli::exec::{RunLog, SystemExec};
use debian_update_cli::run::{self, Ctx, exit};
use debian_update_cli::subcmd::{self, Command};
use debian_update_cli::ui::{DOT_INTERVAL, Renderer, TermCaps};
use debian_update_core::gates::Context;
use debian_update_core::guard::{self, Role};
use debian_update_core::progress::{End, Event, Sink, Summary};
use debian_update_core::signals::{self, Hooks, Stop};
use debian_update_core::sysroot::SysRoot;
use debian_update_core::terminal;
use debian_update_i18n::config::{Config, default_path};
use debian_update_i18n::{I18n, Key};
use std::io::Stdout;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The renderer, shared by the run, the dot clock and the signal watcher.
#[derive(Clone)]
struct Shared(Arc<Mutex<Renderer<Stdout>>>);

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Renderer<Stdout>> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl Sink for Shared {
    fn event(&mut self, event: &Event) {
        self.lock().event(event);
    }
}

fn main() {
    // Launcher mode first: no guard, no log, nothing but unblock and exec (RG-26).
    let argv_os: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if let Some(code) = signals::launch_if_asked(&argv_os) {
        std::process::exit(code);
    }
    // Before any thread (the guard may start one): every later thread inherits the mask.
    let blocked = signals::block();
    let g = guard::start(Role::Cli);
    let argv: Vec<String> = std::env::args().collect();
    if let Some(code) = guard::handle_cli(&g, &argv) {
        guard::exit(g, code);
    }

    let parsed = subcmd::parse(&argv[1.min(argv.len())..]);

    // Dispatch read-only subcommands BEFORE constructing Renderer or spawning the dot-clock thread:
    // `mcp` owns stdout strictly for JSON-RPC 2.0 frames.
    match &parsed {
        Ok(Command::Mcp) => {
            let _ = signals::set().thread_unblock();
            let code = subcmd::run_mcp();
            guard::exit(g, code);
        }
        Ok(Command::LimineEdit) => {
            let _ = signals::set().thread_unblock();
            let code = subcmd::run_limine_edit();
            guard::exit(g, code);
        }
        Ok(Command::LimineUpdate) => {
            let _ = signals::set().thread_unblock();
            let code = subcmd::run_limine_update();
            guard::exit(g, code);
        }
        Ok(Command::SdbootUpdate) => {
            let _ = signals::set().thread_unblock();
            let code = subcmd::run_sdboot_update();
            guard::exit(g, code);
        }
        Ok(Command::EacRun { dry_run, argv }) => {
            let _ = signals::set().thread_unblock();
            let code = subcmd::run_eac_run(*dry_run, argv);
            guard::exit(g, code);
        }
        Ok(Command::EacResume { dry_run }) => {
            let _ = signals::set().thread_unblock();
            let code = subcmd::run_eac_resume(*dry_run);
            guard::exit(g, code);
        }
        Ok(cmd) if cmd.is_diagnostic() => {
            let _ = signals::set().thread_unblock();
            let code = subcmd::run_diagnostic(cmd);
            guard::exit(g, code);
        }
        _ => {}
    }

    let config = default_path().map(Config::load_or_default);
    let i18n = I18n::detect(config.as_ref().and_then(Config::language_override));
    let term = terminal::TermCaps::detect();
    let caps = TermCaps {
        width: term.width,
        colour: term.colour,
        tty: term.tty,
    };
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let shared = Shared(Arc::new(Mutex::new(
        Renderer::new(std::io::stdout(), caps, i18n).with_home(home),
    )));

    let pause_at_exit = match parsed {
        Ok(Command::Update { pause_at_exit }) => pause_at_exit,
        Ok(Command::Version) => {
            shared
                .lock()
                .plain(&format!("debian-update {}", debian_update_core::VERSION));
            guard::exit(g, exit::OK);
        }
        Ok(Command::Help) => {
            let usage = format!("{}{}", i18n.get(Key::UPD_USAGE), subcmd::SUBCOMMAND_HELP);
            shared.lock().plain(&usage);
            guard::exit(g, exit::OK);
        }
        Err(opt) => {
            let text = i18n.fmt(Key::UPD_UNKNOWN_OPTION, &[("option", &opt)]);
            shared.lock().plain(&text);
            guard::exit(g, exit::ERROR);
        }
        Ok(_) => unreachable!("read-only subcommands handled above"),
    };

    let stop = Stop::new();
    let mut exec = SystemExec::direct();
    if let Some(b) = blocked {
        let launched = SystemExec::launched(signals::SELF_EXE);
        let running = launched.running();
        let screen = shared.clone();
        let log_path = RunLog::default_path();
        let hooks = Hooks {
            // Before the first change: end the running step (the download), one sentence, then the
            // watcher restores the terminal and exits with 130.
            quit: Box::new(move || {
                running.stop(Duration::from_secs(5));
                let mut r = screen.lock();
                r.stop_line();
                r.event(&Event::RunFinished(Summary {
                    end: End::NothingChanged,
                    done: 0,
                    failed: 0,
                    skipped: 0,
                }));
            }),
            noted: Box::new(move |sig| {
                if let Some(p) = &log_path {
                    RunLog::at(p).note(&format!("== {sig} received"));
                }
            }),
        };
        if b.watch(stop.clone(), hooks).is_ok() {
            exec = launched;
        } else {
            // No watcher: let the signals act as before rather than swallow them.
            let _ = signals::set().thread_unblock();
        }
    }

    // The dot clock: one more dot every 1.5 s while a work line is open (and none while dpkg has
    // the terminal).
    let clock = shared.clone();
    let _ = std::thread::Builder::new()
        .name("dots".into())
        .spawn(move || {
            loop {
                std::thread::sleep(DOT_INTERVAL);
                clock.lock().tick();
            }
        });

    let root = SysRoot::real();
    let gate = run::gate(&root, Context::from_terminals(term.stdin_tty, term.tty));
    let log = RunLog::at(RunLog::default_path().unwrap_or_else(|| {
        std::env::temp_dir()
            .join("debian-update")
            .join("update-run.log")
    }));
    let mut lock_paths = vec![PathBuf::from("/run/lock/debian-update.lock")];
    if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        lock_paths.push(PathBuf::from(rt).join("debian-update.lock"));
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let sudo_prompt = shared.lock().sudo_prompt();
    let mut input = Stdin;
    let mut sink = shared.clone();
    let code = {
        let mut ctx = Ctx {
            root: &root,
            exec: &exec,
            input: &mut input,
            sink: &mut sink,
            guard: &g,
            log,
            gate,
            now,
            stop,
            lock_paths,
            sudo_prompt,
        };
        run::run(&mut ctx)
    };
    if pause_at_exit && input.is_terminal() {
        shared.lock().prompt(i18n.get(Key::PRESS_ENTER_EXIT));
        let _ = input.read_line();
    }
    guard::exit(g, code);
}
