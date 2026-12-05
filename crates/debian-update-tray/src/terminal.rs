//! Terminal launching, GUI launching, and `xdg-open`.
//!
//! The tray never runs `sudo` or `pkexec` and never asks for a password.
//! - In `Cli` mode, left-click / "Update now" starts `debian-update --pause-at-exit` inside a
//!   terminal window, where the CLI asks for consent and administrator authentication.
//! - In `Gui` mode, left-click / "Update now" launches `debian-update-gui` directly (detached, no
//!   terminal).
//! - In `Both` mode, left-click launches `debian-update-gui` (falling back to the CLI in a terminal
//!   if `debian-update-gui` is absent).

use crate::config::LaunchMode;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The installed CLI binary.
pub const CLI_INSTALLED: &str = "/usr/bin/debian-update";

/// The installed GUI binary.
pub const GUI_INSTALLED: &str = "/usr/bin/debian-update-gui";

/// Window title used where the terminal supports one.
pub const TITLE: &str = "Debian Update";

/// Optional Konsole profile name for clean borderless terminal launches.
pub const KONSOLE_PROFILE: &str = "NorseGlass";

/// Desktop family, used to order terminal candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Desktop {
    /// KDE Plasma.
    Kde,
    /// GNOME.
    Gnome,
    /// Xfce.
    Xfce,
    /// Hyprland, sway, and other Wayland compositors.
    Wayland,
    /// Anything else.
    Other,
}

/// Detects the desktop from `XDG_CURRENT_DESKTOP` / `DESKTOP_SESSION`.
pub fn detect_desktop(current: &str, session: &str) -> Desktop {
    let (d, s) = (current.to_lowercase(), session.to_lowercase());
    let has = |w: &str| d.contains(w) || s.contains(w);
    if has("hyprland") || has("sway") || has("wayfire") || has("niri") {
        Desktop::Wayland
    } else if has("kde") || has("plasma") {
        Desktop::Kde
    } else if has("gnome") || has("unity") || has("cosmic") {
        Desktop::Gnome
    } else if has("xfce") {
        Desktop::Xfce
    } else {
        Desktop::Other
    }
}

/// True when `XDG_CURRENT_DESKTOP` names Hyprland.
pub fn is_hyprland(current: &str) -> bool {
    current.to_lowercase().split(':').any(|p| p == "hyprland")
}

fn v(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_owned()).collect()
}

/// True when the `NorseGlass` Konsole profile is installed for the current user.
pub fn has_norse_glass_profile(xdg_data_home: Option<&Path>, home: Option<&Path>) -> bool {
    let base = xdg_data_home
        .filter(|p| p.is_absolute())
        .map(Path::to_path_buf)
        .or_else(|| {
            home.filter(|p| p.is_absolute())
                .map(|h| h.join(".local/share"))
        });
    base.is_some_and(|d| {
        d.join("konsole")
            .join(format!("{KONSOLE_PROFILE}.profile"))
            .is_file()
    })
}

/// Konsole invocation with clean flags and optional `NorseGlass` profile.
pub fn konsole_prefix(norse_glass: bool) -> Vec<String> {
    let mut cmd = vec!["konsole".to_owned()];
    if norse_glass {
        cmd.push("--profile".to_owned());
        cmd.push(KONSOLE_PROFILE.to_owned());
    }
    cmd.extend(v(&["--hide-menubar", "--separate", "-e"]));
    cmd
}

/// Terminal command prefixes in preference order for `desktop`.
pub fn terminal_candidates(desktop: Desktop) -> Vec<(&'static str, Vec<String>)> {
    terminal_candidates_with(desktop, false)
}

/// Terminal command prefixes with optional `NorseGlass` Konsole profile.
pub fn terminal_candidates_with(
    desktop: Desktop,
    norse_glass: bool,
) -> Vec<(&'static str, Vec<String>)> {
    let title = format!("--title={TITLE}");
    let konsole = konsole_prefix(norse_glass);
    let ptyxis = vec![
        "ptyxis".to_owned(),
        "--new-window".to_owned(),
        title.clone(),
        "--".to_owned(),
    ];
    let gnome = vec!["gnome-terminal".to_owned(), title.clone(), "--".to_owned()];
    let xfce = vec![
        "xfce4-terminal".to_owned(),
        title,
        "--hide-menubar".to_owned(),
        "-x".to_owned(),
    ];
    let foot = v(&["foot", "-T", TITLE]);
    let kitty = v(&["kitty", "-T", TITLE]);
    let alacritty = v(&["alacritty", "-T", TITLE, "-e"]);
    let ghostty = v(&["ghostty", "-e"]);
    let wezterm = v(&["wezterm", "start", "--"]);
    let xterm = v(&["xterm", "-T", TITLE, "-e"]);
    let rest = |first: Vec<(&'static str, Vec<String>)>| {
        let mut all = vec![
            ("kitty", kitty.clone()),
            ("foot", foot.clone()),
            ("alacritty", alacritty.clone()),
            ("wezterm", wezterm.clone()),
            ("ghostty", ghostty.clone()),
            ("konsole", konsole.clone()),
            ("ptyxis", ptyxis.clone()),
            ("gnome-terminal", gnome.clone()),
            ("xfce4-terminal", xfce.clone()),
            ("xterm", xterm.clone()),
        ];
        let mut out = first;
        all.retain(|(n, _)| !out.iter().any(|(m, _)| m == n));
        out.extend(all);
        out
    };
    match desktop {
        Desktop::Kde => rest(vec![("konsole", konsole.clone())]),
        Desktop::Gnome => rest(vec![
            ("ptyxis", ptyxis.clone()),
            ("gnome-terminal", gnome.clone()),
        ]),
        Desktop::Xfce => rest(vec![("xfce4-terminal", xfce.clone())]),
        Desktop::Wayland | Desktop::Other => rest(vec![]),
    }
}

/// Full argv for running `cmd` in a terminal: `xdg-terminal-exec`, `$TERMINAL -e`, desktop
/// candidates, or `xterm -e`.
pub fn terminal_argv(
    custom_terminal: Option<&str>,
    desktop: Desktop,
    cmd: &[String],
    have: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    terminal_argv_with(custom_terminal, desktop, false, cmd, have)
}

/// Same as [`terminal_argv`], with explicit `norse_glass` Konsole profile flag.
pub fn terminal_argv_with(
    custom_terminal: Option<&str>,
    desktop: Desktop,
    norse_glass: bool,
    cmd: &[String],
    have: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    if have("xdg-terminal-exec") {
        let mut out = vec!["xdg-terminal-exec".to_owned()];
        out.extend_from_slice(cmd);
        return out;
    }
    if let Some(t) = custom_terminal.filter(|t| !t.is_empty() && have(t)) {
        let mut out = vec![t.to_owned(), "-e".to_owned()];
        out.extend_from_slice(cmd);
        return out;
    }
    let mut out = terminal_candidates_with(desktop, norse_glass)
        .into_iter()
        .find(|(name, _)| have(name))
        .map_or_else(|| v(&["xterm", "-T", TITLE, "-e"]), |(_, prefix)| prefix);
    out.extend_from_slice(cmd);
    out
}

/// The program `name` on `path`, if it is an executable file.
pub fn find_in_path(name: &str, path: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    if name.contains('/') {
        return None;
    }
    path.split(':')
        .filter(|d| !d.is_empty())
        .map(|d| Path::new(d).join(name))
        .find(|p| {
            std::fs::metadata(p)
                .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        })
}

/// True when `name` is an executable on `$PATH`.
pub fn have_program(name: &str) -> bool {
    std::env::var("PATH")
        .ok()
        .and_then(|p| find_in_path(name, &p))
        .is_some()
}

/// True when `p` is an executable regular file.
pub fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// The CLI binary: sibling of the tray binary first (dev builds), else `/usr/bin/debian-update`.
pub fn cli_path(exe_dir: Option<&Path>, is_exec: &dyn Fn(&Path) -> bool) -> PathBuf {
    if let Some(d) = exe_dir {
        let dev = d.join("debian-update");
        if is_exec(&dev) {
            return dev;
        }
    }
    PathBuf::from(CLI_INSTALLED)
}

/// The GUI binary if present and executable: sibling of the tray binary first, else `/usr/bin/debian-update-gui`.
pub fn gui_path(exe_dir: Option<&Path>, is_exec: &dyn Fn(&Path) -> bool) -> Option<PathBuf> {
    if let Some(d) = exe_dir {
        let dev = d.join("debian-update-gui");
        if is_exec(&dev) {
            return Some(dev);
        }
    }
    let installed = PathBuf::from(GUI_INSTALLED);
    is_exec(&installed).then_some(installed)
}

/// Environment for spawned desktop processes: Wayland hints for Qt/GTK apps.
pub fn terminal_env(base: &HashMap<String, String>) -> HashMap<String, String> {
    let mut env = base.clone();
    if env.get("XDG_SESSION_TYPE").map(String::as_str) == Some("wayland")
        || env.contains_key("WAYLAND_DISPLAY")
    {
        env.entry("QT_QPA_PLATFORM".to_owned())
            .or_insert_with(|| "wayland;xcb".to_owned());
    }
    env
}

/// Runs `argv` detached; a helper thread reaps the child (no zombies).
pub fn spawn_detached(argv: &[String], env: Option<&HashMap<String, String>>) {
    let Some((prog, args)) = argv.split_first() else {
        return;
    };
    let mut c = Command::new(prog);
    c.args(args).stdin(Stdio::null());
    if let Some(e) = env {
        c.env_clear().envs(e);
    }
    if let Ok(mut child) = c.spawn() {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

/// Builds the argv to run `cli --pause-at-exit` inside a terminal.
pub fn cli_terminal_argv(
    cli: &Path,
    custom_terminal: Option<&str>,
    desktop: Desktop,
    norse_glass: bool,
    have: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let cmd = vec![
        cli.to_string_lossy().into_owned(),
        "--pause-at-exit".to_owned(),
    ];
    terminal_argv_with(custom_terminal, desktop, norse_glass, &cmd, have)
}

/// Opens `debian-update --pause-at-exit` in a terminal window.
pub fn spawn_cli_terminal(cli: &Path) {
    let base: HashMap<String, String> = std::env::vars().collect();
    let desktop = detect_desktop(
        base.get("XDG_CURRENT_DESKTOP").map_or("", String::as_str),
        base.get("DESKTOP_SESSION").map_or("", String::as_str),
    );
    let custom = std::env::var("TERMINAL")
        .ok()
        .filter(|t| !t.is_empty() && have_program(t));
    let norse_glass = has_norse_glass_profile(
        base.get("XDG_DATA_HOME").map(Path::new),
        base.get("HOME").map(Path::new),
    );
    let argv = cli_terminal_argv(cli, custom.as_deref(), desktop, norse_glass, &have_program);
    spawn_detached(&argv, Some(&terminal_env(&base)));
}

/// Launches `debian-update-gui` directly (detached, NO terminal).
pub fn spawn_gui(gui: &Path) {
    let base: HashMap<String, String> = std::env::vars().collect();
    let argv = vec![gui.to_string_lossy().into_owned()];
    spawn_detached(&argv, Some(&terminal_env(&base)));
}

/// Plans what [`launch_for_mode`] spawns: either a direct GUI invocation or a terminal CLI run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchTarget {
    /// Direct GUI launch (no terminal).
    Gui(PathBuf),
    /// CLI `--pause-at-exit` in a terminal.
    CliTerminal(PathBuf),
    /// GUI mode selected, but `debian-update-gui` is missing (never falls back to terminal).
    Unavailable,
}

/// Resolves which binary to launch for a given `LaunchMode` and left-click / primary update action.
pub fn resolve_launch(mode: LaunchMode, cli: &Path, gui: Option<&Path>) -> LaunchTarget {
    match mode {
        LaunchMode::Cli => LaunchTarget::CliTerminal(cli.to_path_buf()),
        LaunchMode::Gui => match gui {
            Some(g) => LaunchTarget::Gui(g.to_path_buf()),
            None => LaunchTarget::Unavailable,
        },
        LaunchMode::Both => match gui {
            Some(g) => LaunchTarget::Gui(g.to_path_buf()),
            None => LaunchTarget::CliTerminal(cli.to_path_buf()),
        },
    }
}

/// Executes the resolved launch for `mode`.
pub fn launch_for_mode(mode: LaunchMode, cli: &Path, gui: Option<&Path>) {
    match resolve_launch(mode, cli, gui) {
        LaunchTarget::Gui(g) => spawn_gui(&g),
        LaunchTarget::CliTerminal(c) => spawn_cli_terminal(&c),
        LaunchTarget::Unavailable => {}
    }
}

/// What the "Restart" action runs in the terminal: its own `[y/N]` question, then `systemctl reboot`.
const REBOOT_SCRIPT: &str = r#"q=$1; yc=$2; yw=$3; printf '%s' "$q"; read -r a || exit 0; a=$(printf '%s' "$a" | tr '[:upper:]' '[:lower:]'); yes=0; case "$a" in y|yes) yes=1;; esac; if [ "${#a}" -eq 1 ] && [ -n "$yc" ]; then case "$yc" in *"$a"*) yes=1;; esac; fi; for w in $yw; do [ "$a" = "$w" ] && yes=1; done; [ "$yes" -eq 1 ] || exit 0; exec systemctl reboot"#;

const WINDOW_SCRIPT: &str = r#"msg=$1; shift; "$@"; rc=$?; if [ "$rc" -ne 0 ] && [ "$rc" -ne 130 ]; then printf '\n%s ' "$msg"; read -r _ || true; fi; exit "$rc""#;

/// `cmd` wrapped in [`WINDOW_SCRIPT`].
pub fn window_argv(cmd: &[String], press_enter: &str) -> Vec<String> {
    let mut out = v(&["sh", "-c", WINDOW_SCRIPT, "debian-update-window"]);
    out.push(press_enter.to_owned());
    out.extend_from_slice(cmd);
    out
}

/// The command line for [`REBOOT_SCRIPT`].
pub fn reboot_argv(question: &str, yes_chars: &str, yes_words: &str) -> Vec<String> {
    let mut out = v(&["sh", "-c", REBOOT_SCRIPT, "debian-update-reboot"]);
    out.push(question.to_owned());
    out.push(yes_chars.to_lowercase());
    out.push(yes_words.to_lowercase());
    out
}

/// Opens a terminal asking whether to reboot now (`systemctl reboot`, never `sudo`/`pkexec`).
pub fn spawn_reboot(question: &str, yes_chars: &str, yes_words: &str, press_enter: &str) {
    let base: HashMap<String, String> = std::env::vars().collect();
    let desktop = detect_desktop(
        base.get("XDG_CURRENT_DESKTOP").map_or("", String::as_str),
        base.get("DESKTOP_SESSION").map_or("", String::as_str),
    );
    let custom = std::env::var("TERMINAL")
        .ok()
        .filter(|t| !t.is_empty() && have_program(t));
    let norse_glass = has_norse_glass_profile(
        base.get("XDG_DATA_HOME").map(Path::new),
        base.get("HOME").map(Path::new),
    );
    let wrapped = window_argv(&reboot_argv(question, yes_chars, yes_words), press_enter);
    let argv = terminal_argv_with(
        custom.as_deref(),
        desktop,
        norse_glass,
        &wrapped,
        &have_program,
    );
    spawn_detached(&argv, Some(&terminal_env(&base)));
}

/// Opens a web page in the user's browser.
pub fn open_url(url: &str) {
    spawn_detached(&["xdg-open".to_owned(), url.to_owned()], None);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn have_only(names: &'static [&'static str]) -> impl Fn(&str) -> bool {
        move |n| names.contains(&n)
    }

    #[test]
    fn desktops_and_hyprland_detection() {
        assert_eq!(detect_desktop("KDE", ""), Desktop::Kde);
        assert_eq!(detect_desktop("GNOME", ""), Desktop::Gnome);
        assert_eq!(detect_desktop("X-Cinnamon", "xfce"), Desktop::Xfce);
        assert_eq!(detect_desktop("Hyprland", ""), Desktop::Wayland);
        assert_eq!(detect_desktop("", ""), Desktop::Other);
        assert!(is_hyprland("Hyprland"));
        assert!(is_hyprland("hyprland:wlroots"));
        assert!(!is_hyprland("KDE"));
    }

    #[test]
    fn cli_terminal_argv_passes_pause_at_exit_and_never_uses_sudo_or_pkexec() {
        let banned = [
            concat!("su", "do"),
            concat!("pk", "exec"),
            concat!("do", "as"),
        ];
        let cli = Path::new("/usr/bin/debian-update");
        for d in [
            Desktop::Kde,
            Desktop::Gnome,
            Desktop::Xfce,
            Desktop::Wayland,
            Desktop::Other,
        ] {
            for have in [&have_only(&[]) as &dyn Fn(&str) -> bool, &|_: &str| true] {
                let argv = cli_terminal_argv(cli, Some("kitty"), d, true, have);
                assert_eq!(
                    &argv[argv.len() - 2..],
                    ["/usr/bin/debian-update", "--pause-at-exit"]
                );
                for word in banned {
                    assert!(
                        !argv
                            .iter()
                            .any(|a| a == word || a.split_whitespace().any(|w| w == word)),
                        "{argv:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn konsole_flags_support_norse_glass_when_present() {
        assert_eq!(
            konsole_prefix(false),
            ["konsole", "--hide-menubar", "--separate", "-e"]
        );
        assert_eq!(
            konsole_prefix(true),
            [
                "konsole",
                "--profile",
                "NorseGlass",
                "--hide-menubar",
                "--separate",
                "-e"
            ]
        );
    }

    #[test]
    fn xdg_terminal_exec_and_terminal_and_desktop_ordering() {
        let cmd = vec!["/usr/bin/debian-update".to_owned()];
        assert_eq!(
            terminal_argv(
                Some("kitty"),
                Desktop::Kde,
                &cmd,
                &have_only(&["xdg-terminal-exec", "kitty", "konsole"])
            ),
            ["xdg-terminal-exec", "/usr/bin/debian-update"]
        );
        assert_eq!(
            terminal_argv(
                Some("kitty"),
                Desktop::Kde,
                &cmd,
                &have_only(&["kitty", "konsole"])
            ),
            ["kitty", "-e", "/usr/bin/debian-update"]
        );
        assert_eq!(
            terminal_argv(None, Desktop::Kde, &cmd, &have_only(&["ptyxis", "konsole"]))[0],
            "konsole"
        );
        assert_eq!(
            terminal_argv(
                None,
                Desktop::Gnome,
                &cmd,
                &have_only(&["ptyxis", "konsole"])
            )[0],
            "ptyxis"
        );
        assert_eq!(
            terminal_argv(
                None,
                Desktop::Wayland,
                &cmd,
                &have_only(&["konsole", "foot"])
            )[0],
            "foot"
        );
    }

    #[test]
    fn candidate_lists_cover_all_terminals_without_duplicates() {
        for d in [
            Desktop::Kde,
            Desktop::Gnome,
            Desktop::Xfce,
            Desktop::Wayland,
            Desktop::Other,
        ] {
            let names: Vec<&str> = terminal_candidates(d).iter().map(|(n, _)| *n).collect();
            let mut sorted = names.clone();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(sorted.len(), names.len(), "{d:?}");
            assert_eq!(names.len(), 10);
        }
    }

    #[test]
    fn cli_and_gui_paths_prefer_sibling_then_installed() {
        let dir = Path::new("/dev/repo/target/debug");
        assert_eq!(
            cli_path(Some(dir), &|p| p == dir.join("debian-update")),
            dir.join("debian-update")
        );
        assert_eq!(cli_path(Some(dir), &|_| false), Path::new(CLI_INSTALLED));
        assert_eq!(
            gui_path(Some(dir), &|p| p == dir.join("debian-update-gui")),
            Some(dir.join("debian-update-gui"))
        );
        assert_eq!(
            gui_path(None, &|p| p == Path::new(GUI_INSTALLED)),
            Some(PathBuf::from(GUI_INSTALLED))
        );
        assert_eq!(gui_path(Some(dir), &|_| false), None);
    }

    #[test]
    fn resolve_launch_honors_all_three_launch_modes() {
        let cli = Path::new("/usr/bin/debian-update");
        let gui = Path::new("/usr/bin/debian-update-gui");

        assert_eq!(
            resolve_launch(LaunchMode::Cli, cli, Some(gui)),
            LaunchTarget::CliTerminal(cli.to_path_buf())
        );
        assert_eq!(
            resolve_launch(LaunchMode::Gui, cli, Some(gui)),
            LaunchTarget::Gui(gui.to_path_buf())
        );
        assert_eq!(
            resolve_launch(LaunchMode::Gui, cli, None),
            LaunchTarget::Unavailable
        );
        assert_eq!(
            resolve_launch(LaunchMode::Both, cli, Some(gui)),
            LaunchTarget::Gui(gui.to_path_buf())
        );
        assert_eq!(
            resolve_launch(LaunchMode::Both, cli, None),
            LaunchTarget::CliTerminal(cli.to_path_buf())
        );
    }

    #[test]
    fn reboot_command_is_never_sudo_or_pkexec() {
        let argv = reboot_argv("q", "j", "ja");
        let text = argv.join(" ");
        for word in [
            concat!("su", "do"),
            concat!("pk", "exec"),
            concat!("do", "as"),
        ] {
            assert!(!text.split_whitespace().any(|w| w == word), "{text}");
        }
        assert!(text.contains("exec systemctl reboot"));
    }
}
