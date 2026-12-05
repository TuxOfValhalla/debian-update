//! `--self-test`: read-only report of what the tray needs (icons, status file, launch mode,
//! GUI/terminal binaries, tray host, systemd timer, notification server).

use crate::config::LaunchMode;
use crate::model;
use crate::status::Snapshot;
use debian_update_i18n::{I18n, Key};
use std::path::PathBuf;
use std::time::Duration;

/// Whether something owns a well-known bus name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    /// Yes.
    Present,
    /// No.
    Absent,
    /// The bus did not answer.
    Unknown,
}

/// What `--self-test` gathered.
#[derive(Clone, Debug)]
pub struct Facts {
    /// Artwork folder and number of strobe frames (`None` when using built-in embedded icons).
    pub icons: Option<(PathBuf, usize)>,
    /// Whether built-in embedded icons decoded cleanly.
    pub icons_ready: bool,
    /// The status file as read.
    pub status: Snapshot,
    /// Configured launch mode.
    pub launch_mode: LaunchMode,
    /// GUI binary path if found and executable.
    pub gui_bin: Option<PathBuf>,
    /// Terminal emulator that would be used.
    pub terminal: Option<String>,
    /// `org.kde.StatusNotifierWatcher` on the session bus.
    pub watcher: Owner,
    /// Time to the next timer run.
    pub next_check: Option<Duration>,
    /// `org.freedesktop.Notifications` on the session bus.
    pub notify: Owner,
}

/// One line of the report; `ok == false` makes `--self-test` exit non-zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// Counts for the exit code.
    pub ok: bool,
    /// Formatted text.
    pub text: String,
}

fn owner_text(i18n: &I18n, o: &Owner, what: &str) -> String {
    match o {
        Owner::Present => i18n.fmt(Key::TRAY_ST_FOUND, &[("what", &what)]),
        Owner::Absent => i18n.get(Key::TRAY_ST_NOT_FOUND).to_owned(),
        Owner::Unknown => i18n.get(Key::UNKNOWN).to_owned(),
    }
}

/// Builds the read-only self-test report lines.
pub fn report(i18n: &I18n, f: &Facts) -> Vec<Line> {
    let mut out = Vec::new();
    let line = |ok: bool, key: Key, detail: String| Line {
        ok,
        text: i18n.fmt(key, &[("detail", &detail)]),
    };

    out.push(match &f.icons {
        Some((dir, n)) => line(
            true,
            Key::TRAY_ST_ICONS,
            i18n.fmt(
                Key::TRAY_ST_FOUND,
                &[("what", &format!("{} ({n})", dir.display()))],
            ),
        ),
        None if f.icons_ready => line(
            true,
            Key::TRAY_ST_ICONS,
            i18n.fmt(Key::TRAY_ST_FOUND, &[("what", &"built-in (1)")]),
        ),
        None => line(
            false,
            Key::TRAY_ST_ICONS,
            i18n.get(Key::TRAY_ST_NOT_FOUND).to_owned(),
        ),
    });

    out.push(match &f.status {
        Snapshot::Data(s) => line(
            true,
            Key::TRAY_ST_STATUS,
            i18n.fmt(Key::TRAY_ST_FOUND, &[("what", &s.count())]),
        ),
        Snapshot::Missing => line(
            true,
            Key::TRAY_ST_STATUS,
            i18n.get(Key::TRAY_NO_CHECK_YET).to_owned(),
        ),
        Snapshot::Unusable(why) => line(false, Key::TRAY_ST_STATUS, why.clone()),
    });

    out.push(line(
        true,
        Key::TRAY_ST_LAUNCH_MODE,
        f.launch_mode.as_str().to_owned(),
    ));

    let gui_ok = f.launch_mode != LaunchMode::Gui || f.gui_bin.is_some();
    out.push(match &f.gui_bin {
        Some(p) => line(
            true,
            Key::TRAY_ST_GUI,
            i18n.fmt(Key::TRAY_ST_FOUND, &[("what", &p.display())]),
        ),
        None => line(
            gui_ok,
            Key::TRAY_ST_GUI,
            i18n.get(Key::TRAY_ST_NOT_FOUND).to_owned(),
        ),
    });

    let term_ok = match f.launch_mode {
        LaunchMode::Cli => f.terminal.is_some(),
        LaunchMode::Gui => true,
        LaunchMode::Both => f.terminal.is_some() || f.gui_bin.is_some(),
    };
    out.push(match &f.terminal {
        Some(t) => line(
            true,
            Key::TRAY_ST_TERMINAL,
            i18n.fmt(Key::TRAY_ST_FOUND, &[("what", t)]),
        ),
        None => line(
            term_ok,
            Key::TRAY_ST_TERMINAL,
            i18n.get(Key::TRAY_ST_NOT_FOUND).to_owned(),
        ),
    });

    out.push(line(
        true,
        Key::TRAY_ST_WATCHER,
        owner_text(i18n, &f.watcher, "org.kde.StatusNotifierWatcher"),
    ));
    out.push(line(
        true,
        Key::TRAY_ST_SYSTEMD,
        model::next_check_text_or(i18n, f.next_check, Key::UNKNOWN),
    ));
    out.push(line(
        true,
        Key::TRAY_ST_NOTIFY,
        owner_text(i18n, &f.notify, "org.freedesktop.Notifications"),
    ));
    out
}

/// Renders the full self-test report text.
pub fn render(i18n: &I18n, lines: &[Line]) -> String {
    let mut s = format!("{}\n", i18n.get(Key::TRAY_ST_TITLE));
    for l in lines {
        s.push_str("  ");
        s.push_str(&l.text);
        s.push('\n');
    }
    s
}

/// `0` when every required line is ok, else `1`.
pub fn exit_code(lines: &[Line]) -> u8 {
    u8::from(lines.iter().any(|l| !l.ok))
}

/// Queries the session bus for whether `name` currently has an owner.
pub async fn owner_of(conn: &zbus::Connection, name: &'static str) -> Owner {
    let Ok(proxy) = zbus::fdo::DBusProxy::new(conn).await else {
        return Owner::Unknown;
    };
    let Ok(bus_name) = zbus::names::BusName::try_from(name) else {
        return Owner::Unknown;
    };
    match tokio::time::timeout(Duration::from_secs(3), proxy.name_has_owner(bus_name)).await {
        Ok(Ok(true)) => Owner::Present,
        Ok(Ok(false)) => Owner::Absent,
        _ => Owner::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::parse;

    fn facts() -> Facts {
        Facts {
            icons: Some((PathBuf::from("/usr/share/debian-update/assets"), 1)),
            icons_ready: true,
            status: parse(r#"{"apt_updates": ["bash"]}"#),
            launch_mode: LaunchMode::Cli,
            gui_bin: None,
            terminal: Some("konsole".into()),
            watcher: Owner::Present,
            next_check: Some(Duration::from_secs(600)),
            notify: Owner::Present,
        }
    }

    #[test]
    fn healthy_cli_and_gui_modes_exit_zero() {
        let i = I18n::new("en");
        let lines = report(&i, &facts());
        assert_eq!(lines.len(), 8);
        assert_eq!(exit_code(&lines), 0);
        let text = render(&i, &lines);
        assert!(text.starts_with("Tray self-test (read-only)\n"));
        assert!(text.contains("Launch mode: cli"));
        assert!(text.contains("Next check (systemd timer): 10m"));

        // GUI mode succeeds without a terminal when debian-update-gui is present
        let mut gui_facts = facts();
        gui_facts.launch_mode = LaunchMode::Gui;
        gui_facts.terminal = None;
        gui_facts.gui_bin = Some(PathBuf::from("/usr/bin/debian-update-gui"));
        assert_eq!(exit_code(&report(&i, &gui_facts)), 0);
    }

    #[test]
    fn missing_required_binaries_or_unusable_status_fail() {
        let i = I18n::new("en");

        let mut f = facts();
        f.watcher = Owner::Absent;
        f.notify = Owner::Unknown;
        f.next_check = None;
        assert_eq!(exit_code(&report(&i, &f)), 0);

        let mut no_term = facts();
        no_term.terminal = None;
        assert_eq!(exit_code(&report(&i, &no_term)), 1);

        let mut no_gui = facts();
        no_gui.launch_mode = LaunchMode::Gui;
        no_gui.gui_bin = None;
        assert_eq!(exit_code(&report(&i, &no_gui)), 1);

        let mut bad_status = facts();
        bad_status.status = Snapshot::Unusable("bad".into());
        assert_eq!(exit_code(&report(&i, &bad_status)), 1);
    }

    #[test]
    fn embedded_icons_keep_exit_zero_even_without_disk_folder() {
        let i = I18n::new("nb");
        let mut f = facts();
        f.icons = None;
        f.icons_ready = true;
        let lines = report(&i, &f);
        assert_eq!(exit_code(&lines), 0);
        assert!(lines[0].text.starts_with("Ikoner:"));
    }
}
