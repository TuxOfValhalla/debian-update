//! Tray model: the verdict (which icon, which SNI status, which tooltip), pulse/strobe state,
//! notification policy, and the menu. Pure and I/O-free: `run` only draws what this module
//! decides.

use crate::config::LaunchMode;
use crate::status::{Snapshot, Summary};
use debian_update_i18n::{I18n, Key};
use std::time::{Duration, Instant};

/// Strobe frame cadence: 32 frames in 3.5 s, one revolution (109.375 ms per frame).
pub const STROBE_MICROS: u64 = 109_375;
/// Pulse tick (a 1 s heartbeat is 10 ticks).
pub const PULSE_TICK_MS: u64 = 100;
/// A pulse runs this long (8 beats), then rests at full size.
pub const PULSE_DURATION_MS: u64 = 8000;
/// The strobe is shown at least this long, even when the check is instant.
pub const MIN_CHECK_VISUAL_MS: u64 = 1200;
/// A check that takes longer than this is no longer waited for.
pub const CHECK_TIMEOUT_SECS: u64 = 11 * 60;
/// Menu timestamp refresh and safety-net re-read.
pub const CLOCK_SECS: u64 = 30;
/// Longest package list shown in one submenu section (keeps the D-Bus menu small).
pub const MAX_MENU_PACKAGES: usize = 300;

fn is_symbol(c: char) -> bool {
    matches!(c as u32,
        0x1F000..=0x1FAFF | 0x2139 | 0x2190..=0x21FF | 0x2300..=0x23FF | 0x25A0..=0x27BF
        | 0x2B00..=0x2BFF | 0xFE0E | 0xFE0F | 0x200D)
}

/// Menu text is plain words only: no emoji, pictographs or decorative symbols.
pub fn plain(text: &str) -> String {
    text.chars()
        .filter(|c| !is_symbol(*c))
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn plain_keep_bullet(s: &str) -> String {
    match s.strip_prefix('\u{2022}') {
        Some(rest) => format!("\u{2022} {}", plain(rest)),
        None => plain(s),
    }
}

// -------------------------------------------------------------------------------------------------
// Verdict & freshness
// -------------------------------------------------------------------------------------------------

/// Which artwork a status uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Up to date (or nothing known yet).
    Ok,
    /// Updates or something else to attend to.
    Pending,
    /// A reboot is needed (own art, else pending).
    Reboot,
    /// The check failed, status unreadable, stale, or dpkg interrupted.
    Error,
}

/// The StatusNotifierItem `Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sni {
    /// Nothing to say; panels that hide passive items hide it.
    Passive,
    /// Shown normally.
    Active,
    /// Needs attention: reboot, failed check, stale, interrupted dpkg.
    Attention,
}

/// The first line of the tooltip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Headline {
    /// No status file yet: never says "up to date".
    NoCheckYet,
    /// The status file exists but is not trusted or not readable.
    Unreadable,
    /// `error` or a failed/unknown check part.
    CheckFailed,
    /// This many updates available.
    Updates(u64),
    /// Verified up to date.
    UpToDate,
    /// Nothing pending, but the last check is older than [`STALE_AFTER_SECS`] while settling.
    NotRecent(Option<u64>),
    /// Last check is older than [`STALE_AFTER_SECS`] (or has no time) and machine has settled.
    Stale(Option<u64>),
    /// `last_check_ts` lies more than [`FUTURE_SLACK_SECS`] in the future.
    ClockAhead,
}

/// A check older than 3 hours is not trusted as "up to date".
pub const STALE_AFTER_SECS: f64 = 3.0 * 3600.0;
/// `last_check_ts` more than 5 minutes ahead of the tray's clock means a wrong clock.
pub const FUTURE_SLACK_SECS: f64 = 300.0;
/// Grace window after tray start or resume from suspend before declaring an old check stale.
pub const SETTLE_SECS: u64 = 15 * 60;
/// Wall clock running ahead of monotonic clock by this much signals resume from suspend.
pub const WAKE_JUMP_SECS: f64 = 60.0;

/// How old the status is, judged against the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Younger than [`STALE_AFTER_SECS`].
    Fresh,
    /// Old (or without a time), but the machine just started or woke up.
    Settling,
    /// Old (or without a time) and the timer had its chance.
    Stale,
    /// Dated in the future: the clock is wrong.
    Future,
}

/// The freshness of a check written at `ts`, at `now` (both seconds since the epoch).
pub fn freshness(ts: Option<f64>, now: f64, settling: bool) -> Freshness {
    let old = match ts {
        Some(ts) if ts > now + FUTURE_SLACK_SECS => return Freshness::Future,
        Some(ts) => now - ts > STALE_AFTER_SECS,
        None => true,
    };
    match (old, settling) {
        (false, _) => Freshness::Fresh,
        (true, true) => Freshness::Settling,
        (true, false) => Freshness::Stale,
    }
}

/// Tracks start and wake-up from suspend so an old status right after resume is not marked stale
/// before the timer had a chance to run.
#[derive(Debug, Clone, Copy)]
pub struct Wake {
    mono: Instant,
    wall: f64,
    since: Instant,
}

impl Wake {
    /// The tray starts: settling begins now.
    pub fn new(mono: Instant, wall: f64) -> Self {
        Wake {
            mono,
            wall,
            since: mono,
        }
    }

    /// Observes the monotonic and wall clocks; a wall jump above [`WAKE_JUMP_SECS`] restarts settling.
    pub fn observe(&mut self, mono: Instant, wall: f64) {
        let dm = mono.saturating_duration_since(self.mono).as_secs_f64();
        if (wall - self.wall) - dm > WAKE_JUMP_SECS {
            self.since = mono;
        }
        self.mono = mono;
        self.wall = wall;
    }

    /// Less than [`SETTLE_SECS`] since start or last wake-up.
    pub fn settling(&self, mono: Instant) -> bool {
        mono.saturating_duration_since(self.since) < Duration::from_secs(SETTLE_SECS)
    }
}

/// What [`judge`] needs besides the status.
#[derive(Debug, Clone, Copy)]
pub struct Ctx<'a> {
    /// The running boot id (empty when unreadable).
    pub boot_now: &'a str,
    /// Approximate epoch timestamp when the current boot started.
    pub boot_started_ts: Option<f64>,
    /// "Verified up to date and nothing to do" becomes SNI `Passive`.
    pub passive_when_ok: bool,
    /// Now, seconds since the epoch.
    pub now: f64,
    /// [`Wake::settling`].
    pub settling: bool,
}

/// Everything the icon, status, tooltip, and menu need to know about the system state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// Artwork.
    pub kind: Kind,
    /// SNI status.
    pub sni: Sni,
    /// First tooltip line.
    pub headline: Headline,
    /// APT updates.
    pub apt: usize,
    /// Flatpak updates.
    pub flatpak: usize,
    /// Snap updates.
    pub snap: usize,
    /// Held-back / held APT packages.
    pub held_back: usize,
    /// Reboot needed.
    pub reboot: bool,
    /// Reboot check result unknown.
    pub reboot_unknown: bool,
    /// Earlier dpkg run interrupted.
    pub dpkg_interrupted: bool,
    /// Another package manager holds an apt/dpkg lock.
    pub dpkg_locked: bool,
    /// NVIDIA Flatpak GL runtime mismatch.
    pub nvidia: bool,
}

impl Verdict {
    /// Pending updates (`apt + flatpak + snap`).
    pub fn count(&self) -> u64 {
        (self.apt + self.flatpak + self.snap) as u64
    }

    /// Whether the check could not be done/read or is stale/future-dated.
    pub fn failed(&self) -> bool {
        matches!(
            self.headline,
            Headline::CheckFailed
                | Headline::Unreadable
                | Headline::Stale(_)
                | Headline::ClockAhead
        )
    }
}

/// Decides everything from a status snapshot.
pub fn judge(snap: &Snapshot, ctx: &Ctx<'_>) -> Verdict {
    let base = Verdict {
        kind: Kind::Ok,
        sni: Sni::Active,
        headline: Headline::NoCheckYet,
        apt: 0,
        flatpak: 0,
        snap: 0,
        held_back: 0,
        reboot: false,
        reboot_unknown: false,
        dpkg_interrupted: false,
        dpkg_locked: false,
        nvidia: false,
    };
    match snap {
        Snapshot::Missing => base,
        Snapshot::Unusable(_) => Verdict {
            kind: Kind::Error,
            sni: Sni::Attention,
            headline: Headline::Unreadable,
            ..base
        },
        Snapshot::Data(s) => judge_data(s, ctx, base),
    }
}

fn judge_data(s: &Summary, ctx: &Ctx<'_>, base: Verdict) -> Verdict {
    let fresh = freshness(s.last_check_ts, ctx.now, ctx.settling);
    let age = s.last_check_ts.map(|t| (ctx.now - t).max(0.0) as u64);
    let held_back = s.held_back().len();
    let mut v = Verdict {
        apt: s.apt.len(),
        flatpak: s.flatpak.len(),
        snap: s.snap.len(),
        held_back,
        reboot: s.reboot_pending_at(ctx.boot_now, ctx.boot_started_ts),
        reboot_unknown: s.reboot_unknown_now(ctx.boot_now),
        dpkg_interrupted: s.dpkg_interrupted,
        dpkg_locked: s.dpkg_locked,
        nvidia: s.nvidia_gl_mismatch,
        ..base
    };
    v.headline = match fresh {
        Freshness::Stale => Headline::Stale(age),
        Freshness::Future => Headline::ClockAhead,
        _ if s.check_failed => Headline::CheckFailed,
        _ if v.count() > 0 => Headline::Updates(v.count()),
        Freshness::Settling => Headline::NotRecent(age),
        Freshness::Fresh => Headline::UpToDate,
    };
    let untrusted = matches!(fresh, Freshness::Stale | Freshness::Future);
    v.kind = if s.check_failed || untrusted || v.dpkg_interrupted {
        Kind::Error
    } else if v.reboot {
        Kind::Reboot
    } else if v.count() > 0 || v.nvidia || v.dpkg_locked {
        Kind::Pending
    } else {
        Kind::Ok
    };
    v.sni = if s.check_failed || v.reboot || untrusted || v.dpkg_interrupted {
        Sni::Attention
    } else if v.count() > 0
        || v.nvidia
        || v.dpkg_locked
        || v.reboot_unknown
        || fresh != Freshness::Fresh
    {
        Sni::Active
    } else if ctx.passive_when_ok {
        Sni::Passive
    } else {
        Sni::Active
    };
    v
}

/// The tooltip as `(title, description)`. While a check runs, only the title is shown.
pub fn tooltip(v: &Verdict, i18n: &I18n, checking: bool) -> (String, String) {
    if checking {
        return (plain(i18n.get(Key::CHECKING_FOR_UPDATES)), String::new());
    }
    let title = match v.headline {
        Headline::NoCheckYet => i18n.fmt(
            Key::TIME_SINCE_LAST_CHECK,
            &[("time", &i18n.get(Key::NEVER))],
        ),
        Headline::Unreadable | Headline::CheckFailed => i18n.get(Key::CHECK_FAILED).to_owned(),
        Headline::Updates(n) => i18n.fmt(Key::UPDATES_AVAILABLE, &[("count", &n)]),
        Headline::UpToDate => i18n.get(Key::SYSTEM_UP_TO_DATE).to_owned(),
        Headline::NotRecent(age) => i18n.fmt(
            Key::TIME_SINCE_LAST_CHECK,
            &[("time", &age_text(i18n, age))],
        ),
        Headline::Stale(age) => i18n.fmt(Key::TRAY_CHECK_STALE, &[("time", &age_text(i18n, age))]),
        Headline::ClockAhead => i18n.get(Key::TRAY_CHECK_CLOCK_AHEAD).to_owned(),
    };
    let mut lines: Vec<String> = Vec::new();
    if v.apt > 0 {
        lines.push(format!("{}: {}", i18n.get(Key::CAT_APT), v.apt));
    }
    if v.flatpak > 0 {
        lines.push(format!("{}: {}", i18n.get(Key::CAT_FLATPAK), v.flatpak));
    }
    if v.snap > 0 {
        lines.push(format!("{}: {}", i18n.get(Key::CAT_SNAP), v.snap));
    }
    if v.held_back > 0 {
        lines.push(format!(
            "{}: {}",
            i18n.get(Key::TRAY_HELD_BACK),
            v.held_back
        ));
    }
    let mut desc: Vec<String> = lines.iter().map(|l| format!("\u{2022} {l}")).collect();
    for (on, key) in status_lines(v) {
        if on {
            desc.push(i18n.get(key).to_owned());
        }
    }
    (
        plain(&title),
        desc.iter()
            .map(|d| plain_keep_bullet(d))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// The hint lines, in order, with whether each applies.
pub fn status_lines(v: &Verdict) -> [(bool, Key); 5] {
    [
        (v.reboot, Key::TOOLTIP_REBOOT),
        (v.dpkg_interrupted, Key::TRAY_DPKG_INTERRUPTED),
        (v.dpkg_locked, Key::TRAY_DPKG_LOCKED),
        (v.nvidia, Key::TRAY_NVIDIA_MISMATCH),
        (v.reboot_unknown && !v.reboot, Key::REBOOT_CHECK_UNKNOWN),
    ]
}

fn age_text(i18n: &I18n, age: Option<u64>) -> String {
    match age {
        Some(a) => last_check_text(i18n, a as f64, Some(0.0)),
        None => i18n.get(Key::UNKNOWN).to_owned(),
    }
}

// -------------------------------------------------------------------------------------------------
// Icon state: rest / pulse / strobe
// -------------------------------------------------------------------------------------------------

/// Which picture the tray shows right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    /// Checking: strobe frame `n`.
    Strobe(usize),
    /// Resting or pulsing status icon; `scale` is 75, 87, or 100 percent.
    Status {
        /// Which art.
        kind: Kind,
        /// Pulse size.
        scale: u8,
    },
}

/// Scale of the heartbeat at tick `step` (mod 10): 0-1 -> 75, 2-3 -> 87, 4-9 -> 100.
pub fn pulse_scale(step: u32) -> u8 {
    match step % 10 {
        0..=1 => 75,
        2..=3 => 87,
        _ => 100,
    }
}

/// Pure state of the tray icon (kind, heartbeat, strobe).
#[derive(Debug, Clone)]
pub struct TrayCore {
    /// A check runs: the strobe/checking frame shows.
    pub is_checking: bool,
    kind: Kind,
    count: u64,
    seen: bool,
    pulse_active: bool,
    pulse_phase: u32,
    pulse_scale: u8,
    strobe_idx: usize,
    strobe_len: usize,
}

impl TrayCore {
    /// `strobe_len` = number of loaded strobe frames.
    pub fn new(strobe_len: usize) -> Self {
        TrayCore {
            is_checking: false,
            kind: Kind::Ok,
            count: 0,
            seen: false,
            pulse_active: false,
            pulse_phase: 0,
            pulse_scale: 100,
            strobe_idx: 0,
            strobe_len,
        }
    }

    /// Whether the heartbeat pulse is active.
    pub fn pulse_active(&self) -> bool {
        self.pulse_active
    }

    /// Takes the new kind and count. Returns true when the heartbeat should start.
    pub fn refresh(&mut self, kind: Kind, count: u64) -> bool {
        let start = self.seen && ((kind != self.kind) || (count > 0 && count != self.count));
        self.kind = kind;
        self.count = count;
        self.seen = true;
        if self.is_checking || !start {
            return false;
        }
        self.start_pulse();
        true
    }

    /// Starts the heartbeat (not while checking).
    pub fn start_pulse(&mut self) {
        if self.is_checking {
            return;
        }
        self.pulse_phase = 0;
        self.pulse_active = true;
    }

    /// Stops the heartbeat at 100 percent.
    pub fn stop_pulse(&mut self) {
        self.pulse_active = false;
        self.pulse_scale = 100;
    }

    /// One 100 ms heartbeat tick. Returns true when the picture changed.
    pub fn tick_pulse(&mut self) -> bool {
        if self.is_checking {
            self.stop_pulse();
            return true;
        }
        if !self.pulse_active {
            return false;
        }
        let step = self.pulse_phase % 10;
        self.pulse_phase = (self.pulse_phase + 1) % 10;
        let s = pulse_scale(step);
        let changed = s != self.pulse_scale;
        self.pulse_scale = s;
        changed
    }

    /// Starts the checking state. Returns false when one is already running.
    pub fn begin_check(&mut self) -> bool {
        if self.is_checking {
            return false;
        }
        self.stop_pulse();
        self.is_checking = true;
        self.strobe_idx = 0;
        true
    }

    /// Ends the checking state.
    pub fn finish_check(&mut self) {
        self.is_checking = false;
    }

    /// One strobe tick. Returns true when the picture changed.
    pub fn tick_strobe(&mut self) -> bool {
        if !self.is_checking || self.strobe_len <= 1 {
            return false;
        }
        self.strobe_idx = (self.strobe_idx + 1) % self.strobe_len;
        true
    }

    /// The picture to show.
    pub fn frame(&self) -> Frame {
        if self.is_checking && self.strobe_len > 0 {
            return Frame::Strobe(self.strobe_idx);
        }
        Frame::Status {
            kind: self.kind,
            scale: if self.pulse_active {
                self.pulse_scale
            } else {
                100
            },
        }
    }
}

// -------------------------------------------------------------------------------------------------
// Times & Ko-fi cycle
// -------------------------------------------------------------------------------------------------

/// "Just now", "5m ago", "2h 5m ago", "3d 4h ago", or "Never" without a known check.
pub fn last_check_text(i18n: &I18n, now: f64, ts: Option<f64>) -> String {
    let Some(ts) = ts else {
        return i18n.get(Key::NEVER).to_owned();
    };
    if ts > now + FUTURE_SLACK_SECS {
        return i18n.get(Key::UNKNOWN).to_owned();
    }
    let diff = (now - ts).max(0.0) as u64;
    let (mins, hours, days) = (diff / 60, diff / 3600, diff / 86_400);
    if diff < 60 {
        i18n.get(Key::JUST_NOW).to_owned()
    } else if days > 0 {
        i18n.fmt(
            Key::AGO_DAYS_HOURS,
            &[("days", &days), ("hours", &(hours % 24))],
        )
    } else if hours > 0 {
        i18n.fmt(
            Key::AGO_HOURS_MINS,
            &[("hours", &hours), ("mins", &(mins % 60))],
        )
    } else {
        i18n.fmt(Key::AGO_MINS, &[("mins", &mins)])
    }
}

/// "2h 5m", "7m", "< 1m", or `fallback` when the timer has no next elapse.
pub fn next_check_text_or(i18n: &I18n, remaining: Option<Duration>, fallback: Key) -> String {
    let Some(rem) = remaining else {
        return i18n.get(fallback).to_owned();
    };
    let s = rem.as_secs();
    let (d, h, m) = (s / 86_400, (s % 86_400) / 3600, (s % 3600) / 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m")
    } else {
        "< 1m".to_owned()
    }
}

/// Menu helper: "2h 5m", "7m", "< 1m", or "Soon" (`TRAY_NEXT_CHECK_SOON`, never the missing 1.0 `"SOON"` key).
pub fn next_check_text(i18n: &I18n, remaining: Option<Duration>) -> String {
    next_check_text_or(i18n, remaining, Key::TRAY_NEXT_CHECK_SOON)
}

const DAY: f64 = 86_400.0;

/// 1.0 Ko-fi cycle: active in the first 24 hours after `first_installed_ts`, then 24 hours every 30 days.
pub fn kofi_visible(first_installed_ts: Option<f64>, now: f64) -> bool {
    let Some(first) = first_installed_ts else {
        return true;
    };
    let elapsed = (now - first).max(0.0);
    elapsed < DAY || elapsed % (30.0 * DAY) < DAY
}

// -------------------------------------------------------------------------------------------------
// Notifications
// -------------------------------------------------------------------------------------------------

/// What a notification is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    /// N updates available.
    Updates,
    /// Answer to a manual check: up to date.
    UpToDate,
    /// Answer to a manual check: failed or stale.
    Failed,
    /// Reboot recommended (once per boot).
    Reboot,
    /// Answer to "Save bug report".
    Report,
}

/// A desktop notification to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// Category.
    pub kind: NoticeKind,
    /// Plain body text.
    pub body: String,
    /// Show time in milliseconds.
    pub timeout_ms: i32,
}

/// The notifications after a status was read.
pub fn notices(
    v: &Verdict,
    i18n: &I18n,
    last_count: &mut u64,
    manual: bool,
    reboot_unseen: bool,
) -> Vec<Notice> {
    let mut out = Vec::new();
    let count = v.count();
    if v.failed() {
        if manual {
            out.push(Notice {
                kind: NoticeKind::Failed,
                body: plain(i18n.get(Key::CHECK_FAILED)),
                timeout_ms: 5000,
            });
        }
    } else if matches!(v.headline, Headline::NoCheckYet) {
        // Nothing is known yet.
    } else if count > 0 {
        if manual || count != *last_count {
            out.push(Notice {
                kind: NoticeKind::Updates,
                body: plain(&i18n.fmt(Key::UPDATES_AVAILABLE_COUNT, &[("count", &count)])),
                timeout_ms: 5000,
            });
        }
        *last_count = count;
    } else {
        *last_count = 0;
        if v.dpkg_interrupted && manual {
            out.push(Notice {
                kind: NoticeKind::Failed,
                body: plain(i18n.get(Key::TRAY_DPKG_INTERRUPTED)),
                timeout_ms: 6000,
            });
        } else if manual && matches!(v.headline, Headline::NotRecent(_)) {
            out.push(Notice {
                kind: NoticeKind::Failed,
                body: plain(&tooltip(v, i18n, false).0),
                timeout_ms: 5000,
            });
        } else if manual {
            out.push(Notice {
                kind: NoticeKind::UpToDate,
                body: plain(i18n.get(Key::SYSTEM_UP_TO_DATE)),
                timeout_ms: 3000,
            });
        }
    }
    if v.reboot && reboot_unseen {
        out.push(Notice {
            kind: NoticeKind::Reboot,
            body: plain(i18n.get(Key::TOOLTIP_REBOOT)),
            timeout_ms: 8000,
        });
    }
    out
}

/// Answer to "Save bug report": where it is, or why it could not be saved.
pub fn report_notice(saved: Result<&str, &str>, i18n: &I18n) -> Notice {
    let body = match saved {
        Ok(path) => i18n.fmt(Key::TRAY_REPORT_SAVED, &[("path", &path)]),
        Err(reason) => i18n.fmt(Key::TRAY_REPORT_FAILED, &[("reason", &reason)]),
    };
    Notice {
        kind: NoticeKind::Report,
        body: plain(&body),
        timeout_ms: 10_000,
    }
}

// -------------------------------------------------------------------------------------------------
// Menu
// -------------------------------------------------------------------------------------------------

/// What a menu entry or tray activation does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Nothing (informational lines).
    None,
    /// Start `debian-update-check.service`.
    CheckNow,
    /// Tray left-click (`activate`): respects `tray_launch_mode`.
    Update,
    /// Explicitly launch `debian-update --pause-at-exit` in a terminal.
    LaunchCli,
    /// Explicitly launch `debian-update-gui` directly.
    LaunchGui,
    /// Switch `tray_launch_mode` and persist to `config.json`.
    SetLaunchMode(LaunchMode),
    /// `None` = system default.
    SetLang(Option<String>),
    /// `guard.report().save()`.
    SaveReport,
    /// Open Ko-fi page.
    Kofi,
    /// Quit the tray.
    Quit,
}

/// One menu entry. The top-level structure stays fixed so D-Bus menu IDs remain stable while open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuEntry {
    /// A standard line or clickable button.
    Item {
        /// Text.
        label: String,
        /// Clickable.
        enabled: bool,
        /// Shown.
        visible: bool,
        /// On click.
        action: Action,
    },
    /// A radio/checkmark line.
    Check {
        /// Text.
        label: String,
        /// Ticked.
        checked: bool,
        /// Shown.
        visible: bool,
        /// On click.
        action: Action,
    },
    /// A separator line.
    Separator,
    /// A submenu.
    Sub {
        /// Text.
        label: String,
        /// Shown.
        visible: bool,
        /// Children.
        children: Vec<MenuEntry>,
    },
}

/// Everything the menu text depends on.
pub struct MenuInput<'a> {
    /// Language catalog.
    pub i18n: &'a I18n,
    /// Verdict.
    pub verdict: &'a Verdict,
    /// APT updates.
    pub apt: &'a [String],
    /// Flatpak updates.
    pub flatpak: &'a [String],
    /// Snap updates.
    pub snap: &'a [String],
    /// Combined held-back / held APT packages.
    pub held_back: &'a [String],
    /// Whether a check is currently running.
    pub checking: bool,
    /// `last_check_ts`.
    pub last_check_ts: Option<f64>,
    /// Current wall clock seconds.
    pub now: f64,
    /// Time to next check.
    pub next_check_in: Option<Duration>,
    /// Explicit language override (`None` = system default).
    pub manual_lang: Option<&'a str>,
    /// `(code, display name)` pairs from `debian-update-i18n`.
    pub langs: &'a [(String, String)],
    /// Active launch mode.
    pub launch_mode: LaunchMode,
    /// Show Ko-fi link.
    pub kofi: bool,
    /// Flat menu (Hyprland / panels without submenu support).
    pub flat: bool,
}

fn non_empty_label(text: &str) -> String {
    let cleaned = plain(text);
    if cleaned.is_empty() {
        "-".to_owned()
    } else {
        cleaned
    }
}

fn item(label: &str, enabled: bool, visible: bool, action: Action) -> MenuEntry {
    MenuEntry::Item {
        label: non_empty_label(label),
        enabled,
        visible,
        action,
    }
}

/// Recursively strips entries with `visible == false` and collapses leading, trailing, or
/// consecutive separators so Waybar, Noctalia, and KDE Plasma DBusMenu hosts never render
/// invisible or blank rows.
pub fn visible_menu(entries: &[MenuEntry]) -> Vec<MenuEntry> {
    let mut out: Vec<MenuEntry> = Vec::with_capacity(entries.len());
    for entry in entries {
        match entry {
            MenuEntry::Item {
                label,
                enabled,
                visible: true,
                action,
            } => out.push(MenuEntry::Item {
                label: non_empty_label(label),
                enabled: *enabled,
                visible: true,
                action: action.clone(),
            }),
            MenuEntry::Check {
                label,
                checked,
                visible: true,
                action,
            } => out.push(MenuEntry::Check {
                label: non_empty_label(label),
                checked: *checked,
                visible: true,
                action: action.clone(),
            }),
            MenuEntry::Sub {
                label,
                visible: true,
                children,
            } => out.push(MenuEntry::Sub {
                label: non_empty_label(label),
                visible: true,
                children: visible_menu(children),
            }),
            MenuEntry::Separator => {
                if !out.is_empty() && !matches!(out.last(), Some(MenuEntry::Separator)) {
                    out.push(MenuEntry::Separator);
                }
            }
            MenuEntry::Item { visible: false, .. }
            | MenuEntry::Check { visible: false, .. }
            | MenuEntry::Sub { visible: false, .. } => {}
        }
    }
    while matches!(out.last(), Some(MenuEntry::Separator)) {
        out.pop();
    }
    out
}

fn package_lines(out: &mut Vec<MenuEntry>, pkgs: &[String]) {
    for p in pkgs.iter().take(MAX_MENU_PACKAGES) {
        out.push(item(&format!("  {p}"), false, true, Action::None));
    }
    if pkgs.len() > MAX_MENU_PACKAGES {
        out.push(item(
            &format!("  +{}", pkgs.len() - MAX_MENU_PACKAGES),
            false,
            true,
            Action::None,
        ));
    }
}

fn pending_children(m: &MenuInput<'_>) -> Vec<MenuEntry> {
    let i = m.i18n;
    let mut out = Vec::new();
    for (title, pkgs) in [
        (i.get(Key::CAT_APT), m.apt),
        (i.get(Key::CAT_FLATPAK), m.flatpak),
        (i.get(Key::CAT_SNAP), m.snap),
        (i.get(Key::TRAY_HELD_BACK), m.held_back),
    ] {
        if pkgs.is_empty() {
            continue;
        }
        out.push(item(
            &format!("{title} ({})", pkgs.len()),
            false,
            true,
            Action::None,
        ));
        package_lines(&mut out, pkgs);
    }
    if out.is_empty() {
        out.push(item(
            i.get(Key::ALL_PACKAGES_UP_TO_DATE),
            false,
            true,
            Action::None,
        ));
    }
    out
}

/// The headline as menu text.
pub fn headline_text(v: &Verdict, i18n: &I18n) -> String {
    tooltip(v, i18n, false).0
}

fn launch_mode_checks(i: &I18n, active: LaunchMode, visible: bool) -> Vec<MenuEntry> {
    [
        (Key::TRAY_LAUNCH_CLI, LaunchMode::Cli),
        (Key::TRAY_LAUNCH_GUI, LaunchMode::Gui),
        (Key::TRAY_LAUNCH_BOTH, LaunchMode::Both),
    ]
    .into_iter()
    .map(|(key, mode)| MenuEntry::Check {
        label: non_empty_label(i.get(key)),
        checked: active == mode,
        visible,
        action: Action::SetLaunchMode(mode),
    })
    .collect()
}

/// Builds the full menu honoring `LaunchMode`, `flat_menu`, held-back packages, and 20 languages.
pub fn build_menu(m: &MenuInput<'_>) -> Vec<MenuEntry> {
    let i = m.i18n;
    let v = m.verdict;
    let count = v.count();

    let mut lang_children = vec![
        MenuEntry::Check {
            label: non_empty_label(i.get(Key::SYSTEM_DEFAULT_LANG)),
            checked: m.manual_lang.is_none(),
            visible: true,
            action: Action::SetLang(None),
        },
        MenuEntry::Separator,
    ];
    for (code, name) in m.langs {
        lang_children.push(MenuEntry::Check {
            label: non_empty_label(name),
            checked: m.manual_lang == Some(code.as_str()),
            visible: true,
            action: Action::SetLang(Some(code.clone())),
        });
    }

    let show_updates_sub = !m.flat && (count > 0 || !m.held_back.is_empty());
    let updates_sub_label = if count > 0 {
        i.fmt(Key::UPDATES_AVAILABLE, &[("count", &count)])
    } else {
        format!("{} ({})", i.get(Key::TRAY_HELD_BACK), m.held_back.len())
    };
    let mut menu = vec![
        item(
            &headline_text(v, i),
            false,
            m.flat || count == 0,
            Action::None,
        ),
        MenuEntry::Sub {
            label: non_empty_label(&updates_sub_label),
            visible: show_updates_sub,
            children: if show_updates_sub {
                pending_children(m)
            } else {
                Vec::new()
            },
        },
        // Flat rows when `tray_flat_menu` is true (always present as fixed slots for stable IDs).
        item(
            &format!("\u{2022} {}: {}", i.get(Key::CAT_APT), m.apt.len()),
            false,
            m.flat && !m.apt.is_empty(),
            Action::None,
        ),
        item(
            &format!("\u{2022} {}: {}", i.get(Key::CAT_FLATPAK), m.flatpak.len()),
            false,
            m.flat && !m.flatpak.is_empty(),
            Action::None,
        ),
        item(
            &format!("\u{2022} {}: {}", i.get(Key::CAT_SNAP), m.snap.len()),
            false,
            m.flat && !m.snap.is_empty(),
            Action::None,
        ),
        item(
            &format!(
                "\u{2022} {}: {}",
                i.get(Key::TRAY_HELD_BACK),
                m.held_back.len()
            ),
            false,
            m.flat && !m.held_back.is_empty(),
            Action::None,
        ),
    ];

    for (on, key) in status_lines(v) {
        menu.push(item(i.get(key), false, on, Action::None));
    }

    menu.push(item(
        &i.fmt(
            Key::TIME_SINCE_LAST_CHECK,
            &[("time", &last_check_text(i, m.now, m.last_check_ts))],
        ),
        false,
        true,
        Action::None,
    ));
    menu.push(item(
        &i.fmt(
            Key::NEXT_CHECK_IN,
            &[("time", &next_check_text(i, m.next_check_in))],
        ),
        false,
        true,
        Action::None,
    ));
    menu.push(MenuEntry::Separator);

    menu.push(item(
        i.get(Key::CHECK_FOR_UPDATES),
        !m.checking,
        true,
        Action::CheckNow,
    ));

    // Right-click menu always offers BOTH GUI and CLI launch items in every `LaunchMode`,
    // placing the user's configured left-click target first:
    // - Cli: "Update in terminal" -> LaunchCli, then "Open Debian Update" -> LaunchGui
    // - Gui | Both: "Open Debian Update" -> LaunchGui, then "Update in terminal" -> LaunchCli
    let ((primary_label, primary_action), (secondary_label, secondary_action)) = match m.launch_mode
    {
        LaunchMode::Cli => (
            (i.get(Key::TRAY_UPDATE_TERMINAL), Action::LaunchCli),
            (i.get(Key::TRAY_OPEN_GUI), Action::LaunchGui),
        ),
        LaunchMode::Gui | LaunchMode::Both => (
            (i.get(Key::TRAY_OPEN_GUI), Action::LaunchGui),
            (i.get(Key::TRAY_UPDATE_TERMINAL), Action::LaunchCli),
        ),
    };
    menu.push(item(primary_label, true, true, primary_action));
    menu.push(item(secondary_label, true, true, secondary_action));

    menu.push(item(
        i.get(Key::TRAY_SAVE_REPORT),
        true,
        true,
        Action::SaveReport,
    ));
    menu.push(MenuEntry::Separator);

    // "Open with" launch-mode switcher (submenu when `!flat`, flat radio items when `flat`).
    menu.push(MenuEntry::Sub {
        label: non_empty_label(i.get(Key::TRAY_LAUNCH_MODE)),
        visible: !m.flat,
        children: if m.flat {
            Vec::new()
        } else {
            launch_mode_checks(i, m.launch_mode, true)
        },
    });
    menu.push(item(
        i.get(Key::TRAY_LAUNCH_MODE),
        false,
        m.flat,
        Action::None,
    ));
    menu.extend(launch_mode_checks(i, m.launch_mode, m.flat));

    menu.push(MenuEntry::Sub {
        label: non_empty_label(i.get(Key::LANGUAGE_SELECTION)),
        visible: !m.flat,
        children: lang_children,
    });
    menu.push(item(
        i.get(Key::TRAY_KOFI_HEADER),
        false,
        m.kofi,
        Action::None,
    ));
    menu.push(item(i.get(Key::TRAY_KOFI), true, m.kofi, Action::Kofi));
    menu.push(MenuEntry::Separator);
    menu.push(item(i.get(Key::QUIT), true, true, Action::Quit));
    menu
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::parse;
    use serde_json::json;

    const NOW: f64 = 1_795_274_407.0;

    fn snap(mut v: serde_json::Value) -> Snapshot {
        if let Some(o) = v.as_object_mut() {
            o.entry("last_check_ts").or_insert(json!(NOW - 60.0));
        }
        parse(&v.to_string())
    }

    fn raw(v: serde_json::Value) -> Snapshot {
        parse(&v.to_string())
    }

    fn judge_now(s: &Snapshot, boot: &str, passive: bool) -> Verdict {
        judge(
            s,
            &Ctx {
                boot_now: boot,
                boot_started_ts: None,
                passive_when_ok: passive,
                now: NOW,
                settling: false,
            },
        )
    }

    fn en() -> I18n {
        I18n::new("en")
    }

    fn visible_labels(entries: &[MenuEntry]) -> Vec<String> {
        let mut out = Vec::new();
        for e in entries {
            match e {
                MenuEntry::Item {
                    label,
                    visible: true,
                    ..
                } => out.push(label.clone()),
                MenuEntry::Check {
                    label,
                    visible: true,
                    ..
                } => out.push(label.clone()),
                MenuEntry::Sub {
                    label,
                    visible: true,
                    children,
                } => {
                    out.push(label.clone());
                    out.extend(visible_labels(children));
                }
                _ => {}
            }
        }
        out
    }

    #[test]
    fn plain_strips_emoji_and_normalizes_whitespace() {
        assert_eq!(
            plain(" \u{1F504}  Update   now \u{26A0}\u{FE0F} "),
            "Update now"
        );
        assert_eq!(plain("APT Packages"), "APT Packages");
    }

    #[test]
    fn missing_and_unusable_never_report_up_to_date() {
        let m = judge_now(&Snapshot::Missing, "b", true);
        assert_eq!(m.headline, Headline::NoCheckYet);
        assert_eq!(m.sni, Sni::Active);
        assert_eq!(tooltip(&m, &en(), false).0, "Time since last check: Never");

        let u = judge_now(&Snapshot::Unusable("bad".into()), "b", true);
        assert_eq!(u.headline, Headline::Unreadable);
        assert_eq!((u.kind, u.sni), (Kind::Error, Sni::Attention));
        assert!(u.failed());
    }

    #[test]
    fn failed_check_and_stale_and_future_never_say_up_to_date() {
        let f = judge_now(
            &snap(json!({"schema_version": 2, "checks": {"apt": {"state": "failed"}}})),
            "b",
            true,
        );
        assert_eq!(
            (f.kind, f.sni, f.headline),
            (Kind::Error, Sni::Attention, Headline::CheckFailed)
        );
        assert!(f.failed());

        let old = raw(json!({"apt_updates": [], "last_check_ts": NOW - 4.0 * 3600.0}));
        let stale = judge_now(&old, "b", true);
        assert_eq!((stale.kind, stale.sni), (Kind::Error, Sni::Attention));
        assert!(matches!(stale.headline, Headline::Stale(_)));

        let settling = judge(
            &old,
            &Ctx {
                boot_now: "b",
                boot_started_ts: None,
                passive_when_ok: true,
                now: NOW,
                settling: true,
            },
        );
        assert_eq!((settling.kind, settling.sni), (Kind::Ok, Sni::Active));
        assert!(matches!(settling.headline, Headline::NotRecent(_)));

        let future = judge_now(
            &raw(json!({"apt_updates": [], "last_check_ts": NOW + 600.0})),
            "b",
            true,
        );
        assert_eq!(
            (future.kind, future.sni, future.headline),
            (Kind::Error, Sni::Attention, Headline::ClockAhead)
        );
    }

    #[test]
    fn updates_reboot_and_dpkg_interrupted() {
        let s = snap(json!({
            "apt_updates": ["bash"],
            "flatpak_updates": ["org.foo"],
            "snap_updates": ["bar"],
            "apt": {"kept_back": ["linux-image-amd64"]},
            "reboot_required": true
        }));
        let v = judge_now(&s, "b", true);
        assert_eq!(v.count(), 3);
        assert_eq!(v.held_back, 1);
        assert_eq!((v.kind, v.sni), (Kind::Reboot, Sni::Attention));
        let (title, desc) = tooltip(&v, &en(), false);
        assert_eq!(title, "Updates available: 3");
        assert!(desc.contains("APT Packages: 1"));
        assert!(desc.contains("Flatpak Applications: 1"));
        assert!(desc.contains("Snap Packages: 1"));
        assert!(desc.contains("Held back: 1"));
        assert!(desc.contains("System Reboot Recommended!"));

        let interrupted = judge_now(&snap(json!({"dpkg": {"interrupted": true}})), "b", true);
        assert_eq!(
            (interrupted.kind, interrupted.sni),
            (Kind::Error, Sni::Attention)
        );
        assert!(interrupted.dpkg_interrupted);
    }

    #[test]
    fn held_back_keeps_icon_quiet_and_counted_even_with_zero_updates() {
        let s = snap(json!({"apt_updates": [], "apt": {"kept_back": ["a"], "held": ["b"]}}));
        let v = judge_now(&s, "b", true);
        assert_eq!(v.count(), 0);
        assert_eq!(v.held_back, 2);
        assert_eq!(v.kind, Kind::Ok);
        assert_eq!(v.sni, Sni::Passive);

        let i = en();
        let menu = build_menu(&MenuInput {
            i18n: &i,
            verdict: &v,
            apt: &[],
            flatpak: &[],
            snap: &[],
            held_back: &["a".into(), "b".into()],
            checking: false,
            last_check_ts: Some(NOW - 60.0),
            now: NOW,
            next_check_in: None,
            manual_lang: None,
            langs: &[],
            launch_mode: LaunchMode::Cli,
            kofi: false,
            flat: false,
        });
        let labels = visible_labels(&menu);
        assert!(labels.iter().any(|l| l == "Held back (2)"), "{labels:?}");
        assert!(
            !labels.iter().any(|l| l.contains("Updates available")),
            "held-back-only state must not show 'Updates available': {labels:?}"
        );
        assert!(labels.iter().any(|l| l == "a"));
        assert!(labels.iter().any(|l| l == "b"));
        assert!(
            labels.iter().any(|l| l == "Next check in: Soon"),
            "{labels:?}"
        );
    }

    #[test]
    fn menu_caps_packages_at_300_with_plus_n() {
        let pkgs: Vec<String> = (0..305).map(|n| format!("pkg-{n}")).collect();
        let v = judge_now(&snap(json!({"apt_updates": pkgs})), "b", false);
        let i = en();
        let menu = build_menu(&MenuInput {
            i18n: &i,
            verdict: &v,
            apt: &pkgs,
            flatpak: &[],
            snap: &[],
            held_back: &[],
            checking: false,
            last_check_ts: Some(NOW - 60.0),
            now: NOW,
            next_check_in: Some(Duration::from_secs(300)),
            manual_lang: None,
            langs: &[],
            launch_mode: LaunchMode::Cli,
            kofi: false,
            flat: false,
        });
        let labels = visible_labels(&menu);
        assert!(labels.iter().any(|l| l == "pkg-299"));
        assert!(!labels.iter().any(|l| l == "pkg-300"));
        assert!(labels.iter().any(|l| l == "+5"));
    }

    #[test]
    fn launch_mode_controls_menu_items_and_radio_selection() {
        let v = judge_now(&snap(json!({})), "b", false);
        let i = en();
        let build = |mode: LaunchMode, flat: bool| {
            build_menu(&MenuInput {
                i18n: &i,
                verdict: &v,
                apt: &[],
                flatpak: &[],
                snap: &[],
                held_back: &[],
                checking: false,
                last_check_ts: Some(NOW - 60.0),
                now: NOW,
                next_check_in: None,
                manual_lang: None,
                langs: &[
                    ("en".into(), "English".into()),
                    ("nb".into(), "Norsk (Bokmål)".into()),
                ],
                launch_mode: mode,
                kofi: false,
                flat,
            })
        };

        let launch_pos = |menu: &[MenuEntry], want_action: &Action, want_label: &str| {
            menu.iter().position(|e| {
                matches!(
                    e,
                    MenuEntry::Item {
                        label,
                        enabled: true,
                        visible: true,
                        action,
                    } if action == want_action && label == want_label
                )
            })
        };

        // CLI mode: BOTH actions visible; CLI ("Update in terminal") placed first.
        let cli_menu = build(LaunchMode::Cli, false);
        let cli_pos = launch_pos(&cli_menu, &Action::LaunchCli, "Update in terminal")
            .expect("CLI item visible in Cli mode");
        let gui_pos = launch_pos(&cli_menu, &Action::LaunchGui, "Open Debian Update")
            .expect("GUI item visible in Cli mode");
        assert!(cli_pos < gui_pos, "Cli mode must put LaunchCli first");

        // GUI mode: BOTH actions visible; GUI ("Open Debian Update") placed first.
        let gui_menu = build(LaunchMode::Gui, false);
        let gui_pos = launch_pos(&gui_menu, &Action::LaunchGui, "Open Debian Update")
            .expect("GUI item visible in Gui mode");
        let cli_pos = launch_pos(&gui_menu, &Action::LaunchCli, "Update in terminal")
            .expect("CLI item visible in Gui mode");
        assert!(gui_pos < cli_pos, "Gui mode must put LaunchGui first");

        // Both mode: BOTH actions visible; GUI ("Open Debian Update") placed first.
        let both_menu = build(LaunchMode::Both, false);
        let gui_pos = launch_pos(&both_menu, &Action::LaunchGui, "Open Debian Update")
            .expect("GUI item visible in Both mode");
        let cli_pos = launch_pos(&both_menu, &Action::LaunchCli, "Update in terminal")
            .expect("CLI item visible in Both mode");
        assert!(gui_pos < cli_pos, "Both mode must put LaunchGui first");

        // Open with submenu has checked radio matching active mode
        let open_with = both_menu
            .iter()
            .find_map(|e| match e {
                MenuEntry::Sub {
                    label,
                    visible: true,
                    children,
                } if label == "Open with" => Some(children),
                _ => None,
            })
            .expect("Open with submenu");
        assert!(open_with.iter().any(|e| matches!(
            e,
            MenuEntry::Check {
                checked: true,
                action: Action::SetLaunchMode(LaunchMode::Both),
                ..
            }
        )));
        assert!(open_with.iter().any(|e| matches!(
            e,
            MenuEntry::Check {
                checked: false,
                action: Action::SetLaunchMode(LaunchMode::Cli),
                ..
            }
        )));

        // Flat mode exposes both launch actions in mode order, radio buttons, and zero visible submenus
        for mode in [LaunchMode::Cli, LaunchMode::Gui, LaunchMode::Both] {
            let flat_menu = build(mode, true);
            assert!(
                !flat_menu
                    .iter()
                    .any(|e| matches!(e, MenuEntry::Sub { visible: true, .. })),
                "flat mode must not emit visible submenus for {mode:?}"
            );
            let gui_pos = launch_pos(&flat_menu, &Action::LaunchGui, "Open Debian Update")
                .expect("GUI item visible in flat mode");
            let cli_pos = launch_pos(&flat_menu, &Action::LaunchCli, "Update in terminal")
                .expect("CLI item visible in flat mode");
            if mode == LaunchMode::Cli {
                assert!(cli_pos < gui_pos, "flat Cli mode must put LaunchCli first");
            } else {
                assert!(
                    gui_pos < cli_pos,
                    "flat {mode:?} mode must put LaunchGui first"
                );
            }
            assert!(flat_menu.iter().any(|e| matches!(
                e,
                MenuEntry::Check {
                    visible: true,
                    checked: true,
                    action,
                    ..
                } if *action == Action::SetLaunchMode(mode)
            )));
        }
    }

    #[test]
    fn kofi_cycle_matches_1_0_24h_every_30_days() {
        assert!(kofi_visible(None, 1000.0));
        assert!(kofi_visible(Some(1000.0), 1000.0 + 3600.0));
        assert!(!kofi_visible(Some(1000.0), 1000.0 + 2.0 * DAY));
        assert!(kofi_visible(Some(1000.0), 1000.0 + 30.0 * DAY + 60.0));
        assert!(!kofi_visible(Some(1000.0), 1000.0 + 31.0 * DAY + 60.0));
    }

    #[test]
    fn notices_never_say_up_to_date_on_failure_and_reboot_once() {
        let i = en();
        let failed = judge_now(&Snapshot::Unusable("x".into()), "b", false);
        let n = notices(&failed, &i, &mut 0, true, true);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].kind, NoticeKind::Failed);

        let ok = judge_now(&snap(json!({"reboot_required": true})), "b", false);
        let mut last = 0;
        let first = notices(&ok, &i, &mut last, false, true);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].kind, NoticeKind::Reboot);
        let second = notices(&ok, &i, &mut last, false, false);
        assert!(second.is_empty());
    }

    #[test]
    fn tray_core_pulse_and_strobe_transitions() {
        let mut core = TrayCore::new(1);
        assert!(!core.refresh(Kind::Ok, 0));
        assert!(core.refresh(Kind::Pending, 2));
        assert!(core.pulse_active());
        assert!(core.begin_check());
        assert!(!core.pulse_active());
        assert_eq!(core.frame(), Frame::Strobe(0));
        assert!(!core.tick_strobe(), "single frame does not rotate");
        core.finish_check();
        assert_eq!(
            core.frame(),
            Frame::Status {
                kind: Kind::Pending,
                scale: 100
            }
        );
    }

    fn assert_all_visible_and_non_empty(entries: &[MenuEntry]) {
        for entry in entries {
            match entry {
                MenuEntry::Item { label, visible, .. } => {
                    assert!(*visible, "hidden item leaked: {label:?}");
                    assert!(!label.is_empty(), "blank item label");
                }
                MenuEntry::Check { label, visible, .. } => {
                    assert!(*visible, "hidden check leaked: {label:?}");
                    assert!(!label.is_empty(), "blank check label");
                }
                MenuEntry::Sub {
                    label,
                    visible,
                    children,
                } => {
                    assert!(*visible, "hidden submenu leaked: {label:?}");
                    assert!(!label.is_empty(), "blank submenu label");
                    assert_all_visible_and_non_empty(children);
                }
                MenuEntry::Separator => {}
            }
        }
    }

    #[test]
    fn visible_menu_strips_all_hidden_entries_and_never_emits_empty_labels() {
        let v = judge_now(&snap(json!({"apt_updates": ["curl"]})), "b", false);
        let i = en();
        for mode in [LaunchMode::Cli, LaunchMode::Gui, LaunchMode::Both] {
            for flat in [false, true] {
                for kofi in [false, true] {
                    let raw_menu = build_menu(&MenuInput {
                        i18n: &i,
                        verdict: &v,
                        apt: &["curl".into()],
                        flatpak: &[],
                        snap: &[],
                        held_back: &[],
                        checking: false,
                        last_check_ts: Some(NOW - 60.0),
                        now: NOW,
                        next_check_in: None,
                        manual_lang: None,
                        langs: &[("en".into(), "   \u{1F504} ".into())],
                        launch_mode: mode,
                        kofi,
                        flat,
                    });
                    let filtered = visible_menu(&raw_menu);
                    assert_all_visible_and_non_empty(&filtered);
                    assert!(!matches!(filtered.first(), Some(MenuEntry::Separator)));
                    assert!(!matches!(filtered.last(), Some(MenuEntry::Separator)));
                }
            }
        }
    }

    #[test]
    fn preboot_reboot_flag_without_boot_id_clears_when_up_to_date() {
        let stale_reboot = raw(json!({
            "schema_version": 2,
            "apt_updates": [],
            "reboot_required": true,
            "last_check_ts": NOW - 600.0
        }));
        let v = judge(
            &stale_reboot,
            &Ctx {
                boot_now: "current-boot",
                boot_started_ts: Some(NOW - 120.0),
                passive_when_ok: false,
                now: NOW,
                settling: false,
            },
        );
        assert!(!v.reboot);
        assert_eq!(v.kind, Kind::Ok);
        assert_eq!(v.headline, Headline::UpToDate);
    }
}
