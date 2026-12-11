//! Event loop and `ksni` StatusNotifierItem glue for `debian-update-tray`.
//!
//! All state decisions live in [`crate::model`]; this module wires them to `ksni`, `zbus`,
//! `inotify`, and tokio timers. Never runs `sudo` or `pkexec`.

use crate::config::{self, LaunchMode, Switches};
use crate::icons::{self, IconSet, Pixmap};
use crate::model::{
    self, Action, Ctx, Frame, MenuEntry, MenuInput, Notice, NoticeKind, Sni, TrayCore, Verdict,
    Wake,
};
use crate::status::{self, Fingerprint, Snapshot, Trust};
use crate::systemd::{self, Bus};
use crate::watch::{self, StatusWatcher};
use crate::{notify, terminal};
use debian_update_core::flatpak::{self, NvidiaFlatpakSyncOutcome};
use debian_update_core::guard::{Feature, Guard, features};
use debian_update_core::runner::SystemRunner;
use debian_update_core::sysroot::SysRoot;
use debian_update_i18n::config::Config;
use debian_update_i18n::{I18n, Key};
use ksni::menu::{CheckmarkItem, StandardItem, SubMenu};
use ksni::{Icon, MenuItem, ToolTip, TrayMethods};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio::time::{MissedTickBehavior, interval, sleep};

/// Paths and session context. Production values come from [`Options::production`].
#[derive(Clone, Debug)]
pub struct Options {
    /// Primary `status.json` path (per-user cache in production).
    pub status_path: PathBuf,
    /// Whose primary status files are trusted.
    pub trust: Trust,
    /// Optional fallback `status.json` path and trust (system cache `/var/cache/debian-update/status.json`).
    pub fallback_status_path: Option<(PathBuf, Trust)>,
    /// `/proc/sys/kernel/random/boot_id`.
    pub boot_id_file: PathBuf,
    /// Which bus systemd is on.
    pub bus: Bus,
    /// `~/.config/debian-update/config.json`.
    pub config_path: Option<PathBuf>,
    /// `~/.cache/debian-update/reboot-notified`.
    pub reboot_notified_file: Option<PathBuf>,
    /// Directory containing the tray binary.
    pub exe_dir: Option<PathBuf>,
    /// Override artwork directory (tests / dev).
    pub assets_dir: Option<PathBuf>,
    /// `XDG_CURRENT_DESKTOP`.
    pub desktop: String,
}

impl Options {
    /// Standard production paths (100% unprivileged user cache + `systemd --user`).
    pub fn production() -> Options {
        let status_path = status::default_path();
        let fallback_status_path = (status_path != Path::new(status::DEFAULT_PATH))
            .then(|| (PathBuf::from(status::DEFAULT_PATH), Trust::Root));
        Options {
            status_path,
            trust: Trust::CurrentUser,
            fallback_status_path,
            boot_id_file: PathBuf::from(status::BOOT_ID_FILE),
            bus: Bus::Session,
            config_path: debian_update_i18n::config::default_path(),
            reboot_notified_file: reboot_notified_path(
                std::env::var_os("XDG_CACHE_HOME")
                    .map(PathBuf::from)
                    .as_deref(),
                std::env::var_os("HOME").map(PathBuf::from).as_deref(),
            ),
            exe_dir: std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf)),
            assets_dir: None,
            desktop: std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default(),
        }
    }

    /// Resolves the on-disk artwork folder if present.
    pub fn assets(&self) -> Option<PathBuf> {
        self.assets_dir
            .clone()
            .or_else(|| icons::asset_dir(self.exe_dir.as_deref(), &|p| p.is_file()))
    }
}

/// `$XDG_CACHE_HOME/debian-update/reboot-notified`, else `$HOME/.cache/debian-update/reboot-notified`.
pub fn reboot_notified_path(xdg_cache: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    let base = xdg_cache
        .filter(|p| p.is_absolute())
        .map(Path::to_path_buf)
        .or_else(|| home.filter(|p| p.is_absolute()).map(|h| h.join(".cache")))?;
    Some(base.join("debian-update").join("reboot-notified"))
}

/// `path` with the home folder shortened to `~`.
pub fn tilde(path: &Path, home: Option<&Path>) -> String {
    match home
        .filter(|h| h.is_absolute() && h.as_os_str().len() > 1)
        .and_then(|h| path.strip_prefix(h).ok())
    {
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

/// True when `boot_id` matches the stored file.
pub fn reboot_already_notified(file: &Path, boot_id: &str) -> bool {
    !boot_id.is_empty() && std::fs::read_to_string(file).is_ok_and(|s| s.trim() == boot_id)
}

/// Remembers that reboot was notified in this boot.
pub fn remember_reboot_notified(file: &Path, boot_id: &str) {
    if boot_id.is_empty() {
        return;
    }
    if let Some(dir) = file.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(file, boot_id);
}

enum Cmd {
    Do(Action),
    Refresh,
    Next(Option<Duration>),
    CheckDone { manual: bool, started: bool },
    Reboot,
}

#[derive(Clone)]
struct View {
    frame: Frame,
    sni: Sni,
    title: String,
    desc: String,
    menu: Vec<MenuEntry>,
}

struct DebianTray {
    tx: UnboundedSender<Cmd>,
    icons: Option<Arc<IconSet>>,
    theme_path: String,
    symbolic: bool,
    view: View,
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn to_icon(p: &Pixmap) -> Icon {
    Icon {
        width: p.width,
        height: p.height,
        data: p.data.clone(),
    }
}

fn to_items(entries: &[MenuEntry]) -> Vec<MenuItem<DebianTray>> {
    model::visible_menu(entries)
        .into_iter()
        .map(|e| match e {
            MenuEntry::Item {
                label,
                enabled,
                action,
                ..
            } => StandardItem {
                label,
                enabled,
                visible: true,
                activate: Box::new(move |t: &mut DebianTray| {
                    let _ = t.tx.send(Cmd::Do(action.clone()));
                }),
                ..Default::default()
            }
            .into(),
            MenuEntry::Check {
                label,
                checked,
                action,
                ..
            } => CheckmarkItem {
                label,
                checked,
                visible: true,
                activate: Box::new(move |t: &mut DebianTray| {
                    let _ = t.tx.send(Cmd::Do(action.clone()));
                }),
                ..Default::default()
            }
            .into(),
            MenuEntry::Separator => MenuItem::Separator,
            MenuEntry::Sub {
                label, children, ..
            } => SubMenu {
                label,
                visible: true,
                submenu: to_items(&children),
                ..Default::default()
            }
            .into(),
        })
        .collect()
}

impl DebianTray {
    fn pixmaps(&self) -> Vec<Icon> {
        if self.symbolic {
            return Vec::new();
        }
        let Some(set) = &self.icons else {
            return Vec::new();
        };
        let pix: &[Pixmap] = match self.view.frame {
            Frame::Strobe(i) => set
                .strobe
                .get(i)
                .or_else(|| set.strobe.last())
                .map_or(&[], Vec::as_slice),
            Frame::Status { kind, scale } => set.status(kind, scale),
        };
        pix.iter().map(to_icon).collect()
    }
}

impl ksni::Tray for DebianTray {
    fn id(&self) -> String {
        crate::TRAY_ID.into()
    }

    fn title(&self) -> String {
        "Debian Update".into()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::SystemServices
    }

    fn status(&self) -> ksni::Status {
        match self.view.sni {
            Sni::Passive => ksni::Status::Passive,
            Sni::Active => ksni::Status::Active,
            Sni::Attention => ksni::Status::NeedsAttention,
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.send(Cmd::Do(Action::Update));
    }

    fn secondary_activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.send(Cmd::Do(Action::CheckNow));
    }

    fn icon_theme_path(&self) -> String {
        self.theme_path.clone()
    }

    fn icon_name(&self) -> String {
        if self.symbolic {
            icons::symbolic_name(self.view.frame).into()
        } else if self.pixmaps().is_empty() {
            "debian-update".into()
        } else {
            String::new()
        }
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        self.pixmaps()
    }

    fn attention_icon_pixmap(&self) -> Vec<Icon> {
        self.pixmaps()
    }

    fn attention_icon_name(&self) -> String {
        self.icon_name()
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            title: self.view.title.clone(),
            description: self.view.desc.clone(),
            ..Default::default()
        }
    }

    fn menu_about_to_show(&mut self) {
        let _ = self.tx.send(Cmd::Refresh);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        to_items(&self.view.menu)
    }
}

struct Controller {
    core: TrayCore,
    snap: Snapshot,
    verdict: Verdict,
    i18n: I18n,
    cfg: Option<Config>,
    manual_lang: Option<String>,
    langs: Vec<(String, String)>,
    switches: Switches,
    first_ts: Option<f64>,
    opts: Options,
    boot_now: String,
    fingerprint: (Fingerprint, Fingerprint),
    last_check_ts: Option<f64>,
    next_at: Option<Instant>,
    pulse_deadline: Option<Instant>,
    last_count: u64,
    icon_files: (Option<PathBuf>, Option<PathBuf>),
    state_notice_id: u32,
    reboot_notice_id: Arc<AtomicU32>,
    cli: PathBuf,
    gui: Option<PathBuf>,
    pulse: Feature,
    wake: Wake,
}

impl Controller {
    fn pulse_allowed(&self) -> bool {
        !self.switches.symbolic
            && self.pulse.is_enabled()
            && self.pulse.step_name() != Some("no-animation")
    }

    fn current_fingerprints(&self) -> (Fingerprint, Fingerprint) {
        (
            status::fingerprint(&self.opts.status_path),
            self.opts
                .fallback_status_path
                .as_ref()
                .and_then(|(p, _)| status::fingerprint(p)),
        )
    }

    fn boot_started_ts(&self, now: f64) -> Option<f64> {
        (self.opts.boot_id_file == Path::new(status::BOOT_ID_FILE))
            .then(|| status::boot_started_ts(Path::new(status::UPTIME_FILE), now))
            .flatten()
    }

    fn refresh_status(&mut self) {
        self.boot_now = status::current_boot_id(&self.opts.boot_id_file);
        self.snap = status::read_best(
            &self.opts.status_path,
            self.opts.trust,
            self.opts
                .fallback_status_path
                .as_ref()
                .map(|(p, t)| (p.as_path(), *t)),
        );
        self.fingerprint = self.current_fingerprints();
        self.last_check_ts = match &self.snap {
            Snapshot::Data(s) => s.last_check_ts,
            _ => None,
        };
        self.rejudge();
    }

    fn rejudge(&mut self) {
        let (mono, now) = (Instant::now(), now_secs());
        self.wake.observe(mono, now);
        self.verdict = model::judge(
            &self.snap,
            &Ctx {
                boot_now: &self.boot_now,
                boot_started_ts: self.boot_started_ts(now),
                passive_when_ok: self.switches.passive_when_ok,
                now,
                settling: self.wake.settling(mono),
            },
        );
        let started = self.core.refresh(self.verdict.kind, self.verdict.count());
        if started {
            if self.pulse_allowed() {
                self.pulse_deadline =
                    Some(Instant::now() + Duration::from_millis(model::PULSE_DURATION_MS));
            } else {
                self.core.stop_pulse();
            }
        }
    }

    fn notices(&mut self, manual: bool) -> Vec<Notice> {
        let reboot_unseen = self.verdict.reboot
            && self
                .opts
                .reboot_notified_file
                .as_deref()
                .is_none_or(|f| !reboot_already_notified(f, &self.boot_now));
        let out = model::notices(
            &self.verdict,
            &self.i18n,
            &mut self.last_count,
            manual,
            reboot_unseen,
        );
        if out.iter().any(|n| n.kind == NoticeKind::Reboot)
            && let Some(f) = &self.opts.reboot_notified_file
        {
            remember_reboot_notified(f, &self.boot_now);
        }
        out
    }

    fn view(&self) -> View {
        let (title, desc) = model::tooltip(&self.verdict, &self.i18n, self.core.is_checking);
        let (apt, flatpak, snap, held_back) = match &self.snap {
            Snapshot::Data(s) => (
                s.apt.as_slice(),
                s.flatpak.as_slice(),
                s.snap.as_slice(),
                s.held_back(),
            ),
            _ => (&[][..], &[][..], &[][..], Vec::new()),
        };
        let menu = model::build_menu(&MenuInput {
            i18n: &self.i18n,
            verdict: &self.verdict,
            apt,
            flatpak,
            snap,
            held_back: &held_back,
            checking: self.core.is_checking,
            last_check_ts: self.last_check_ts,
            now: now_secs(),
            next_check_in: self
                .next_at
                .map(|d| d.saturating_duration_since(Instant::now())),
            manual_lang: self.manual_lang.as_deref(),
            langs: &self.langs,
            launch_mode: self.switches.launch_mode,
            kofi: model::kofi_visible(self.first_ts, now_secs()),
            flat: self.switches.flat_menu,
        });
        View {
            frame: self.core.frame(),
            sni: if self.core.is_checking && self.verdict.sni == Sni::Passive {
                Sni::Active
            } else {
                self.verdict.sni
            },
            title,
            desc,
            menu,
        }
    }

    fn set_language(&mut self, code: Option<String>) {
        if let Some(cfg) = &mut self.cfg {
            cfg.set_language_override(code.as_deref());
            let _ = cfg.save();
        }
        self.manual_lang = code;
        self.i18n = I18n::detect(self.manual_lang.as_deref());
    }

    fn set_launch_mode(&mut self, mode: LaunchMode) {
        if let Some(cfg) = &mut self.cfg {
            config::set_launch_mode(cfg, mode);
            let _ = cfg.save();
        }
        self.switches.launch_mode = mode;
    }

    fn refresh_gui_path(&mut self) {
        self.gui = terminal::gui_path(self.opts.exe_dir.as_deref(), &terminal::is_executable);
    }

    /// Reloads `config.json` from disk so settings changed in `debian-update-gui`
    /// (such as `tray_launch_mode` or `language_override`) take effect immediately
    /// without restarting the tray. Returns `true` when visible menu state changed.
    fn reload_config_from_disk(&mut self) -> bool {
        let Some(path) = &self.opts.config_path else {
            return false;
        };
        let cfg = Config::load_or_default(path);
        let new_mode = config::launch_mode(&cfg);
        let new_lang = cfg.language_override().map(str::to_owned);
        let changed = new_mode != self.switches.launch_mode || new_lang != self.manual_lang;
        self.switches.launch_mode = new_mode;
        if new_lang != self.manual_lang {
            self.manual_lang = new_lang;
            self.i18n = I18n::detect(self.manual_lang.as_deref());
        }
        self.cfg = Some(cfg);
        changed
    }
}

async fn push(handle: &ksni::Handle<DebianTray>, c: &Controller) {
    let v = c.view();
    handle.update(move |t| t.view = v).await;
}

#[allow(deprecated)]
fn make_watch(path: &Path) -> Option<AsyncFd<StatusWatcher>> {
    let w = StatusWatcher::new(&[path.to_path_buf()])?;
    AsyncFd::with_interest(w, tokio::io::Interest::READABLE).ok()
}

async fn watch_ready(afd: Option<&AsyncFd<StatusWatcher>>) {
    match afd {
        Some(a) => match a.readable().await {
            Ok(mut g) => g.clear_ready(),
            Err(_) => std::future::pending().await,
        },
        None => std::future::pending().await,
    }
}

async fn signal_or_pending(s: &mut Option<tokio::signal::unix::Signal>) {
    match s.as_mut() {
        Some(s) => {
            s.recv().await;
        }
        None => std::future::pending().await,
    }
}

async fn wait_for_check(conn: &zbus::Connection) {
    let begun = Instant::now();
    let mut seen_running = false;
    let mut silent = 0u32;
    loop {
        sleep(Duration::from_secs(1)).await;
        match systemd::check_running(conn).await {
            Some(true) => {
                seen_running = true;
                silent = 0;
            }
            Some(false) => {
                if seen_running || begun.elapsed() >= Duration::from_secs(4) {
                    return;
                }
            }
            None => {
                silent += 1;
                if silent >= 5 {
                    return;
                }
            }
        }
        if begun.elapsed() >= Duration::from_secs(model::CHECK_TIMEOUT_SECS) {
            return;
        }
    }
}

fn checker_bin_path(exe_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = exe_dir {
        let sibling = dir.join("debian-update-check");
        if terminal::is_executable(&sibling) {
            return Some(sibling);
        }
    }
    let installed = PathBuf::from("/usr/libexec/debian-update-check");
    if terminal::is_executable(&installed) {
        return Some(installed);
    }
    None
}

fn start_check(
    c: &mut Controller,
    tx: &UnboundedSender<Cmd>,
    sys: &Option<zbus::Connection>,
    manual: bool,
) -> bool {
    if c.core.is_checking {
        return false;
    }
    let conn = sys.clone();
    let checker_bin = checker_bin_path(c.opts.exe_dir.as_deref());
    if conn.is_none() && (!manual || checker_bin.is_none()) {
        let _ = tx.send(Cmd::CheckDone {
            manual,
            started: false,
        });
        return false;
    }
    if !c.core.begin_check() {
        return false;
    }
    c.pulse_deadline = None;
    let tx = tx.clone();
    tokio::spawn(async move {
        let begun = Instant::now();
        let mut started = false;
        if let Some(conn) = conn {
            if !manual {
                started = true;
                wait_for_check(&conn).await;
            } else if systemd::start_check(&conn).await.is_ok() {
                started = true;
                wait_for_check(&conn).await;
            }
        }
        // Fallback when systemd --user does not have debian-update-check.service active:
        // run the unprivileged checker directly as the current user (zero root, zero Polkit).
        if manual
            && !started
            && let Some(bin) = checker_bin
        {
            started = tokio::task::spawn_blocking(move || {
                std::process::Command::new(bin)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            })
            .await
            .unwrap_or(false);
        }
        if let Some(rest) =
            Duration::from_millis(model::MIN_CHECK_VISUAL_MS).checked_sub(begun.elapsed())
        {
            sleep(rest).await;
        }
        let _ = tx.send(Cmd::CheckDone { manual, started });
    });
    true
}

fn spawn_next_check(tx: &UnboundedSender<Cmd>, sys: &Option<zbus::Connection>, bus: systemd::Bus) {
    if sys.is_none() && bus != systemd::Bus::Session {
        return;
    }
    let (conn, tx) = (sys.clone(), tx.clone());
    tokio::spawn(async move {
        let _ = tx.send(Cmd::Next(
            systemd::next_check_in_with_fallback(conn.as_ref(), bus).await,
        ));
    });
}

/// Runs the tray event loop until quit or signal.
pub async fn run(opts: Options, guard: &Guard) -> Result<(), String> {
    let f_icon = guard
        .feature(features::TRAY_ICON, "Shows the tray icon")
        .register();
    let f_pulse = guard
        .feature(
            features::TRAY_PULSE,
            "Animates the icon when the state changes",
        )
        .ladder(&["no-animation"])
        .register();
    let f_notify = guard
        .feature(features::TRAY_NOTIFY, "Sends desktop notifications")
        .register();
    let f_watch = guard
        .feature(features::TRAY_WATCH, "Watches the status file")
        .register();

    let mut cfg = opts.config_path.clone().map(Config::load_or_default);
    let hyprland = terminal::is_hyprland(&opts.desktop);
    let sw = cfg.as_ref().map_or(Switches::defaults(hyprland), |c| {
        config::switches(c, hyprland)
    });
    if let Some(c) = cfg.as_mut() {
        config::remember_first_start(c, now_secs());
    }
    let first_ts = cfg.as_ref().and_then(config::first_installed);
    let manual_lang = cfg
        .as_ref()
        .and_then(|c| c.language_override().map(str::to_owned));
    let i18n = I18n::detect(manual_lang.as_deref());

    let assets = opts.assets();
    let icon_set = IconSet::load_or_embedded(assets.as_deref()).map(Arc::new);
    if assets.is_none() {
        guard.warn(
            "tray.icons",
            "on-disk artwork not found; using built-in embedded icons",
        );
    }
    let icon_files = icon_set.as_ref().map_or((None, None), |s| {
        (s.ok_file.clone(), s.pending_file.clone())
    });
    let strobe_len = icon_set.as_ref().map_or(0, |s| s.strobe.len());
    let cli = terminal::cli_path(opts.exe_dir.as_deref(), &terminal::is_executable);
    let gui = terminal::gui_path(opts.exe_dir.as_deref(), &terminal::is_executable);

    // Ensure the user's status directory exists before setting up inotify watch.
    if opts.trust == Trust::CurrentUser
        && let Some(parent) = opts.status_path.parent()
    {
        let _ = debian_update_core::statusfile::secure_dir(parent);
    }

    let mut sys = systemd::connect(opts.bus).await.ok();
    if sys.is_none() && checker_bin_path(opts.exe_dir.as_deref()).is_none() {
        guard.warn(
            "tray.systemd",
            "no connection to systemd --user and checker binary not found",
        );
    }
    let notify_conn = zbus::Connection::session().await.ok();

    let langs: Vec<(String, String)> = debian_update_i18n::languages()
        .into_iter()
        .map(|(code, name)| (code.to_owned(), name.to_owned()))
        .collect();
    let core = TrayCore::new(strobe_len);
    let mut c = Controller {
        verdict: model::judge(
            &Snapshot::Missing,
            &Ctx {
                boot_now: "",
                boot_started_ts: None,
                passive_when_ok: sw.passive_when_ok,
                now: now_secs(),
                settling: true,
            },
        ),
        wake: Wake::new(Instant::now(), now_secs()),
        snap: Snapshot::Missing,
        core,
        i18n,
        cfg,
        manual_lang,
        langs,
        switches: sw,
        first_ts,
        boot_now: String::new(),
        fingerprint: (None, None),
        last_check_ts: None,
        next_at: None,
        pulse_deadline: None,
        last_count: 0,
        icon_files,
        state_notice_id: 0,
        reboot_notice_id: Arc::new(AtomicU32::new(0)),
        cli,
        gui,
        pulse: f_pulse,
        opts,
    };
    c.refresh_status();

    let (tx, mut rx) = unbounded_channel();
    let theme_path = assets
        .as_deref()
        .filter(|d| d.join("hicolor").is_dir())
        .map(|d| d.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tray = DebianTray {
        tx: tx.clone(),
        icons: icon_set,
        theme_path,
        symbolic: c.switches.symbolic,
        view: c.view(),
    };
    if let Some(conn) = &notify_conn {
        let (tx, id) = (tx.clone(), c.reboot_notice_id.clone());
        tokio::spawn(notify::watch_actions(conn.clone(), move |nid, key| {
            if key == notify::ACTION_RESTART && nid != 0 && nid == id.load(Ordering::Relaxed) {
                let _ = tx.send(Cmd::Reboot);
            }
        }));
    }
    let handle = match tray.assume_sni_available(true).spawn().await {
        Ok(h) => h,
        Err(e) => {
            f_icon.fail(&e);
            return Err(e.to_string());
        }
    };

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

    let mut strobe = interval(Duration::from_micros(model::STROBE_MICROS));
    let mut pulse = interval(Duration::from_millis(model::PULSE_TICK_MS));
    let mut clock = interval(Duration::from_secs(model::CLOCK_SECS));
    let mut poll = interval(watch::POLL_FALLBACK);
    let mut rearm = interval(watch::REARM_EVERY);
    for i in [&mut strobe, &mut pulse, &mut clock, &mut poll, &mut rearm] {
        i.set_missed_tick_behavior(MissedTickBehavior::Delay);
    }

    let mut watcher = make_watch(&c.opts.status_path);
    let mut fallback_watcher = c
        .opts
        .fallback_status_path
        .as_ref()
        .and_then(|(p, _)| make_watch(p));
    if watcher.is_none() || (c.opts.fallback_status_path.is_some() && fallback_watcher.is_none()) {
        f_watch.fail(&std::io::Error::other(
            "inotify not available; polling every 2 s",
        ));
    }

    spawn_next_check(&tx, &sys, c.opts.bus);
    if let Some(conn) = &sys
        && systemd::check_running(conn).await == Some(true)
    {
        start_check(&mut c, &tx, &sys, false);
    }
    let first = c.notices(false);
    push(&handle, &c).await;
    for n in first {
        send_notice(&notify_conn, &f_notify, &mut c, &n).await;
    }

    // One-shot unprivileged post-boot Flatpak NVIDIA GL runtime sync (never root, never sudo):
    // waits briefly for network after login, checks `/sys/module/nvidia/version` against installed
    // Flatpak runtimes, and silently runs `flatpak update --system --noninteractive -y` only when
    // mismatched (relying on Flatpak's own unprivileged `runtime-update` permission). Zero idle
    // wakeups after this single startup check.
    tokio::spawn(async move {
        sleep(Duration::from_secs(10)).await;
        let _ = tokio::task::spawn_blocking(|| {
            let root = SysRoot::real();
            if let Ok(NvidiaFlatpakSyncOutcome::Synced {
                driver_version,
                expected_ext,
                ..
            }) = flatpak::sync_nvidia_gl_if_mismatched(&root, &SystemRunner)
            {
                eprintln!(
                    "debian-update-tray: RustGuard synced Flatpak NVIDIA GL runtime for driver {driver_version} ({expected_ext})"
                );
            }
        })
        .await;
    });

    loop {
        tokio::select! {
            () = signal_or_pending(&mut sigterm) => break,
            () = signal_or_pending(&mut sigint) => break,
            () = signal_or_pending(&mut sighup) => {}
            _ = strobe.tick(), if c.core.is_checking => {
                if c.core.tick_strobe() { push(&handle, &c).await; }
            }
            _ = pulse.tick(), if c.core.pulse_active() => {
                if c.pulse_deadline.is_some_and(|d| Instant::now() >= d) || !c.pulse_allowed() {
                    c.core.stop_pulse();
                    c.pulse_deadline = None;
                    push(&handle, &c).await;
                } else if c.core.tick_pulse() {
                    push(&handle, &c).await;
                }
            }
            () = watch_ready(watcher.as_ref()), if watcher.is_some() => {
                let hit = watcher.as_mut().is_some_and(|w| w.get_mut().drain());
                if hit {
                    if watcher.as_ref().is_some_and(|w| w.get_ref().lost_directory(1)) {
                        watcher = make_watch(&c.opts.status_path);
                    }
                    if c.current_fingerprints() != c.fingerprint {
                        on_status_changed(&mut c, &handle, &notify_conn, &f_notify).await;
                    }
                }
            }
            () = watch_ready(fallback_watcher.as_ref()), if fallback_watcher.is_some() => {
                let hit = fallback_watcher.as_mut().is_some_and(|w| w.get_mut().drain());
                if hit {
                    if fallback_watcher.as_ref().is_some_and(|w| w.get_ref().lost_directory(1)) {
                        fallback_watcher = c
                            .opts
                            .fallback_status_path
                            .as_ref()
                            .and_then(|(p, _)| make_watch(p));
                    }
                    if c.current_fingerprints() != c.fingerprint {
                        on_status_changed(&mut c, &handle, &notify_conn, &f_notify).await;
                    }
                }
            }
            _ = poll.tick(), if watcher.is_none() || (c.opts.fallback_status_path.is_some() && fallback_watcher.is_none()) => {
                if c.current_fingerprints() != c.fingerprint {
                    on_status_changed(&mut c, &handle, &notify_conn, &f_notify).await;
                }
            }
            _ = rearm.tick(), if watcher.as_ref().is_some_and(|w| !w.get_ref().is_complete()) || fallback_watcher.as_ref().is_some_and(|w| !w.get_ref().is_complete()) => {
                let primary_rearmed = watcher
                    .as_mut()
                    .is_some_and(|w| !w.get_ref().is_complete() && w.get_mut().rearm());
                let fallback_rearmed = fallback_watcher
                    .as_mut()
                    .is_some_and(|w| !w.get_ref().is_complete() && w.get_mut().rearm());
                if (primary_rearmed || fallback_rearmed)
                    && c.current_fingerprints() != c.fingerprint
                {
                    on_status_changed(&mut c, &handle, &notify_conn, &f_notify).await;
                }
            }
            _ = clock.tick() => {
                if c.current_fingerprints() != c.fingerprint {
                    on_status_changed(&mut c, &handle, &notify_conn, &f_notify).await;
                } else {
                    c.rejudge();
                }
                spawn_next_check(&tx, &sys, c.opts.bus);
                if !c.core.is_checking
                    && let Some(conn) = &sys
                    && systemd::check_running(conn).await == Some(true)
                {
                    start_check(&mut c, &tx, &sys, false);
                }
                push(&handle, &c).await;
            }
            msg = rx.recv() => {
                let Some(msg) = msg else { break };
                match msg {
                    Cmd::Refresh => {
                        c.reload_config_from_disk();
                        c.refresh_status();
                        spawn_next_check(&tx, &sys, c.opts.bus);
                        push(&handle, &c).await;
                    }
                    Cmd::Next(left) => {
                        c.next_at = left.map(|d| Instant::now() + d);
                        push(&handle, &c).await;
                    }
                    Cmd::CheckDone { manual, started } => {
                        c.core.finish_check();
                        strobe.reset();
                        c.refresh_status();
                        spawn_next_check(&tx, &sys, c.opts.bus);
                        push(&handle, &c).await;
                        let mut out = Vec::new();
                        if started {
                            out = c.notices(manual);
                        } else if manual {
                            out.push(Notice {
                                kind: NoticeKind::Failed,
                                body: model::plain(c.i18n.get(Key::TRAY_CHECK_START_FAILED)),
                                timeout_ms: 5000,
                            });
                        }
                        for n in out {
                            send_notice(&notify_conn, &f_notify, &mut c, &n).await;
                        }
                    }
                    Cmd::Reboot => {
                        on_status_changed(&mut c, &handle, &notify_conn, &f_notify).await;
                        if c.verdict.reboot {
                            terminal::spawn_reboot(
                                c.i18n.get(Key::PROMPT_REBOOT_NOW),
                                c.i18n.get(Key::YES_CHARS),
                                c.i18n.get(Key::YES_WORDS),
                                c.i18n.get(Key::TRAY_PRESS_ENTER),
                            );
                        }
                    }
                    Cmd::Do(action) => match action {
                        Action::None => {}
                        Action::CheckNow => {
                            if sys.is_none() {
                                sys = systemd::connect(c.opts.bus).await.ok();
                            }
                            if start_check(&mut c, &tx, &sys, true) {
                                push(&handle, &c).await;
                            }
                        }
                        Action::Update => {
                            if c.reload_config_from_disk() {
                                push(&handle, &c).await;
                            }
                            c.refresh_gui_path();
                            terminal::launch_for_mode(
                                c.switches.launch_mode,
                                &c.cli,
                                c.gui.as_deref(),
                            );
                        }
                        Action::LaunchCli => terminal::spawn_cli_terminal(&c.cli),
                        Action::LaunchGui => {
                            c.refresh_gui_path();
                            if let Some(gui) = &c.gui {
                                terminal::spawn_gui(gui);
                            } else if c.switches.launch_mode == LaunchMode::Both {
                                terminal::spawn_cli_terminal(&c.cli);
                            }
                        }
                        Action::SetLaunchMode(mode) => {
                            c.set_launch_mode(mode);
                            push(&handle, &c).await;
                        }
                        Action::SetLang(code) => {
                            c.set_language(code);
                            push(&handle, &c).await;
                        }
                        Action::SaveReport => {
                            let home = std::env::var_os("HOME").map(PathBuf::from);
                            let n = match guard.report().save() {
                                Ok(p) => model::report_notice(
                                    Ok(&tilde(&p, home.as_deref())),
                                    &c.i18n,
                                ),
                                Err(e) => model::report_notice(Err(&e.to_string()), &c.i18n),
                            };
                            send_notice(&notify_conn, &f_notify, &mut c, &n).await;
                        }
                        Action::Kofi => terminal::open_url("https://ko-fi.com/tuxofvalhalla"),
                        Action::Quit => break,
                    },
                }
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), handle.shutdown()).await;
    Ok(())
}

async fn on_status_changed(
    c: &mut Controller,
    handle: &ksni::Handle<DebianTray>,
    notify_conn: &Option<zbus::Connection>,
    f_notify: &Feature,
) {
    c.refresh_status();
    push(handle, c).await;
    if !c.core.is_checking {
        for n in c.notices(false) {
            send_notice(notify_conn, f_notify, c, &n).await;
        }
    }
}

async fn send_notice(conn: &Option<zbus::Connection>, f: &Feature, c: &mut Controller, n: &Notice) {
    let Some(conn) = conn else { return };
    if !f.is_enabled() {
        return;
    }
    let icon_file = if matches!(n.kind, NoticeKind::UpToDate) {
        c.icon_files.0.as_deref()
    } else {
        c.icon_files.1.as_deref()
    };
    let title = c.i18n.get(Key::DEBIAN_UPDATE_TITLE);
    let icon = notify::icon_arg(icon_file);
    let reboot = n.kind == NoticeKind::Reboot;
    let replaces_id = match n.kind {
        NoticeKind::Reboot => c.reboot_notice_id.load(Ordering::Relaxed),
        NoticeKind::Report => 0,
        NoticeKind::Updates | NoticeKind::UpToDate | NoticeKind::Failed => c.state_notice_id,
    };
    let note = notify::Notification {
        title,
        body: &n.body,
        icon: &icon,
        timeout_ms: n.timeout_ms,
        sync_key: match n.kind {
            NoticeKind::Reboot => notify::SYNC_REBOOT,
            NoticeKind::Report => notify::SYNC_REPORT,
            NoticeKind::Updates | NoticeKind::UpToDate | NoticeKind::Failed => notify::SYNC_STATE,
        },
        replaces_id,
        actions: if reboot {
            vec![(notify::ACTION_RESTART, c.i18n.get(Key::TRAY_RESTART))]
        } else {
            Vec::new()
        },
        transient: n.kind == NoticeKind::UpToDate,
    };
    match notify::send(conn, &note).await {
        Ok(id) => match n.kind {
            NoticeKind::Reboot => c.reboot_notice_id.store(id, Ordering::Relaxed),
            NoticeKind::Report => {}
            NoticeKind::Updates | NoticeKind::UpToDate | NoticeKind::Failed => {
                c.state_notice_id = id;
            }
        },
        Err(e) => f.fail(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::testkit::TempDir;

    #[test]
    fn reboot_notified_path_and_tilde_helper() {
        assert_eq!(
            reboot_notified_path(Some(Path::new("/cache")), Some(Path::new("/h"))),
            Some(PathBuf::from("/cache/debian-update/reboot-notified"))
        );
        assert_eq!(
            reboot_notified_path(Some(Path::new("rel")), Some(Path::new("/h"))),
            Some(PathBuf::from("/h/.cache/debian-update/reboot-notified"))
        );
        assert_eq!(reboot_notified_path(None, None), None);
        assert_eq!(
            tilde(
                Path::new("/u/me/.local/state/r.txt"),
                Some(Path::new("/u/me"))
            ),
            "~/.local/state/r.txt"
        );
    }

    #[test]
    fn reboot_already_notified_tracks_boot_id() {
        let d = TempDir::new("du-tray-rb").expect("dir");
        let f = d.path().join("sub").join("reboot-notified");
        assert!(!reboot_already_notified(&f, "boot-1"));
        remember_reboot_notified(&f, "boot-1");
        assert!(reboot_already_notified(&f, "boot-1"));
        assert!(!reboot_already_notified(&f, "boot-2"));
    }

    fn assert_ksni_items_visible_and_labeled(items: &[MenuItem<DebianTray>]) {
        for item in items {
            match item {
                MenuItem::Standard(s) => {
                    assert!(s.visible, "hidden StandardItem leaked: {:?}", s.label);
                    assert!(!s.label.is_empty(), "empty StandardItem label");
                }
                MenuItem::Checkmark(c) => {
                    assert!(c.visible, "hidden CheckmarkItem leaked: {:?}", c.label);
                    assert!(!c.label.is_empty(), "empty CheckmarkItem label");
                }
                MenuItem::SubMenu(sub) => {
                    assert!(sub.visible, "hidden SubMenu leaked: {:?}", sub.label);
                    assert!(!sub.label.is_empty(), "empty SubMenu label");
                    assert_ksni_items_visible_and_labeled(&sub.submenu);
                }
                MenuItem::Separator => {}
                MenuItem::RadioGroup(rg) => {
                    for opt in &rg.options {
                        assert!(opt.visible, "hidden RadioItem leaked: {:?}", opt.label);
                        assert!(!opt.label.is_empty(), "empty RadioItem label");
                    }
                }
            }
        }
    }

    #[test]
    fn to_items_filters_hidden_entries_recursively_for_waybar_and_noctalia() {
        let i18n = I18n::new("en");
        let verdict = model::judge(
            &Snapshot::Missing,
            &Ctx {
                boot_now: "b",
                boot_started_ts: None,
                passive_when_ok: false,
                now: 1_795_274_407.0,
                settling: false,
            },
        );
        for mode in [LaunchMode::Cli, LaunchMode::Gui, LaunchMode::Both] {
            for flat in [false, true] {
                let menu = model::build_menu(&MenuInput {
                    i18n: &i18n,
                    verdict: &verdict,
                    apt: &[],
                    flatpak: &[],
                    snap: &[],
                    held_back: &[],
                    checking: false,
                    last_check_ts: None,
                    now: 1_795_274_407.0,
                    next_check_in: None,
                    manual_lang: None,
                    langs: &[("en".into(), "English".into())],
                    launch_mode: mode,
                    kofi: false,
                    flat,
                });
                let items = to_items(&menu);
                assert!(!items.is_empty());
                assert_ksni_items_visible_and_labeled(&items);
            }
        }
    }

    #[test]
    fn secondary_activate_triggers_check_now_and_icon_name_falls_back_safely() {
        use ksni::Tray;

        let (tx, mut rx) = unbounded_channel();
        let mut tray = DebianTray {
            tx,
            icons: None,
            theme_path: String::new(),
            symbolic: false,
            view: View {
                frame: Frame::Status {
                    kind: model::Kind::Ok,
                    scale: 100,
                },
                sni: Sni::Active,
                title: "Debian Update".into(),
                desc: String::new(),
                menu: Vec::new(),
            },
        };

        // Fallback icon name when pixmaps are absent (Noctalia / Waybar safety).
        assert_eq!(tray.icon_name(), "debian-update");
        assert_eq!(tray.attention_icon_name(), "debian-update");

        // Symbolic mode always returns a non-empty symbolic icon name.
        tray.symbolic = true;
        assert!(!tray.icon_name().is_empty());
        assert_eq!(tray.icon_name(), icons::symbolic_name(tray.view.frame));

        // Middle-click (secondary_activate) dispatches Action::CheckNow.
        tray.secondary_activate(0, 0);
        let cmd = rx.try_recv().expect("expected CheckNow command");
        assert!(matches!(cmd, Cmd::Do(Action::CheckNow)));
    }

    fn test_controller(config_path: Option<PathBuf>, symbolic: bool) -> Controller {
        let guard = debian_update_core::guard::start(debian_update_core::guard::Role::Tray);
        let pulse = guard.feature(features::TRAY_PULSE, "test pulse").register();
        let cfg = config_path.clone().map(Config::load_or_default);
        let mut switches = cfg
            .as_ref()
            .map_or(Switches::defaults(false), |c| config::switches(c, false));
        switches.symbolic = symbolic;
        let manual_lang = cfg
            .as_ref()
            .and_then(|c| c.language_override().map(str::to_owned));
        let i18n = I18n::detect(manual_lang.as_deref());
        let opts = Options {
            status_path: PathBuf::from("/nonexistent/status.json"),
            trust: Trust::Any,
            fallback_status_path: None,
            boot_id_file: PathBuf::from("/nonexistent/boot_id"),
            bus: Bus::System,
            config_path,
            reboot_notified_file: None,
            exe_dir: None,
            assets_dir: None,
            desktop: String::new(),
        };
        Controller {
            core: TrayCore::new(1),
            snap: Snapshot::Missing,
            verdict: model::judge(
                &Snapshot::Missing,
                &Ctx {
                    boot_now: "",
                    boot_started_ts: None,
                    passive_when_ok: switches.passive_when_ok,
                    now: 1_795_274_407.0,
                    settling: false,
                },
            ),
            i18n,
            cfg,
            manual_lang,
            langs: vec![("en".into(), "English".into())],
            switches,
            first_ts: None,
            opts,
            boot_now: String::new(),
            fingerprint: (None, None),
            last_check_ts: None,
            next_at: None,
            pulse_deadline: None,
            last_count: 0,
            icon_files: (None, None),
            state_notice_id: 0,
            reboot_notice_id: Arc::new(AtomicU32::new(0)),
            cli: PathBuf::from("/usr/bin/debian-update"),
            gui: None,
            pulse,
            wake: Wake::new(Instant::now(), 1_795_274_407.0),
        }
    }

    #[test]
    fn reload_config_from_disk_picks_up_launch_mode_and_language_live() {
        let d = TempDir::new("du-tray-reload").expect("dir");
        let cfg_path = d.path().join("debian-update").join("config.json");
        std::fs::create_dir_all(cfg_path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&cfg_path, r#"{"tray_launch_mode":"cli"}"#).expect("write initial");

        let mut c = test_controller(Some(cfg_path.clone()), true);
        assert_eq!(c.switches.launch_mode, LaunchMode::Cli);
        assert!(c.switches.symbolic);
        assert!(!c.reload_config_from_disk(), "no change on identical file");

        // Simulate debian-update-gui changing tray_launch_mode to "gui" and tray_symbolic to false.
        std::fs::write(
            &cfg_path,
            r#"{"tray_launch_mode":"gui","language_override":"nb","tray_symbolic":false}"#,
        )
        .expect("write gui");
        assert!(c.reload_config_from_disk(), "should detect config change");
        assert_eq!(c.switches.launch_mode, LaunchMode::Gui);
        assert_eq!(c.manual_lang.as_deref(), Some("nb"));
        assert!(
            c.switches.symbolic,
            "live reload must not mutate cached symbolic mode mid-flight"
        );

        // Menu order reflects updated mode: LaunchGui before LaunchCli.
        let view = c.view();
        let gui_idx = view
            .menu
            .iter()
            .position(|e| {
                matches!(
                    e,
                    MenuEntry::Item {
                        visible: true,
                        action: Action::LaunchGui,
                        ..
                    }
                )
            })
            .expect("LaunchGui visible");
        let cli_idx = view
            .menu
            .iter()
            .position(|e| {
                matches!(
                    e,
                    MenuEntry::Item {
                        visible: true,
                        action: Action::LaunchCli,
                        ..
                    }
                )
            })
            .expect("LaunchCli visible");
        assert!(gui_idx < cli_idx, "Gui mode places LaunchGui first");

        // Second reload without disk changes reports false.
        assert!(!c.reload_config_from_disk());

        // Switching back to cli updates live again.
        std::fs::write(&cfg_path, r#"{"tray_launch_mode":"cli"}"#).expect("write cli");
        assert!(c.reload_config_from_disk());
        assert_eq!(c.switches.launch_mode, LaunchMode::Cli);
        assert_eq!(c.manual_lang, None);

        // No config_path is a clean no-op.
        let mut no_cfg = test_controller(None, false);
        assert!(!no_cfg.reload_config_from_disk());
    }
}
