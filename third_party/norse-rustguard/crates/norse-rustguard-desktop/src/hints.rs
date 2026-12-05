//! Environment variables that hint at the desktop. They are hints, never proof: users set
//! `XDG_CURRENT_DESKTOP` by hand, and a nested compositor inherits its parent's variables.
//! Socket paths and signatures are never copied into a fact; only whether they are set.

/// The hints found: `(fact key, value)` and the compositor ids they point to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Hints {
    pub(crate) facts: Vec<(&'static str, String)>,
    pub(crate) ids: Vec<&'static str>,
}

/// A value safe to keep: letters, digits and `: . _ - +`, at most 64 characters; anything else
/// (a path, spaces) becomes `other`, so a value can never carry a user or folder name.
fn clean(v: &str) -> Option<String> {
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    let ok = v.len() <= 64
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-' | '+'));
    Some(if ok { v.to_string() } else { "other".into() })
}

/// The compositor id a desktop name in `XDG_CURRENT_DESKTOP` points to.
fn desktop_id(token: &str) -> Option<&'static str> {
    Some(match token.to_ascii_lowercase().as_str() {
        "hyprland" => "hyprland",
        "sway" => "sway",
        "kde" => "kwin",
        "gnome" => "gnome-shell",
        "niri" => "niri",
        "labwc" => "labwc",
        "river" => "river",
        "wayfire" => "wayfire",
        "cosmic" => "cosmic",
        _ => return None,
    })
}

/// Reads the hints through `var`.
pub(crate) fn read(var: &dyn Fn(&str) -> Option<String>) -> Hints {
    let mut h = Hints::default();
    let set = |k: &str| var(k).is_some_and(|v| !v.trim().is_empty());
    let flag = |h: &mut Hints, env: &str, key: &'static str, id: Option<&'static str>| {
        if set(env) {
            h.facts.push((key, "yes".into()));
            h.ids.extend(id);
        }
    };
    flag(
        &mut h,
        "HYPRLAND_INSTANCE_SIGNATURE",
        "desktop.hint.hyprland",
        Some("hyprland"),
    );
    flag(&mut h, "SWAYSOCK", "desktop.hint.sway", Some("sway"));
    flag(&mut h, "NIRI_SOCKET", "desktop.hint.niri", Some("niri"));
    // Sway sets I3SOCK too, and i3 itself is an X11 window manager: no compositor id.
    flag(&mut h, "I3SOCK", "desktop.hint.i3", None);
    if var("KDE_FULL_SESSION").is_some_and(|v| v.trim().eq_ignore_ascii_case("true")) {
        h.facts.push(("desktop.hint.kde", "yes".into()));
        h.ids.push("kwin");
    }
    if let Some(v) = var("KDE_SESSION_VERSION").filter(|v| {
        let v = v.trim();
        !v.is_empty() && v.len() <= 4 && v.bytes().all(|b| b.is_ascii_digit())
    }) {
        h.facts
            .push(("desktop.hint.kde_session_version", v.trim().to_string()));
    }
    if let Some(v) = var("XDG_CURRENT_DESKTOP").as_deref().and_then(clean) {
        h.ids.extend(v.split(':').filter_map(desktop_id));
        h.facts.push(("desktop.hint.current_desktop", v));
    }
    // DESKTOP_SESSION is sometimes a path to a session file: only its last part is kept.
    if let Some(v) = var("DESKTOP_SESSION")
        .as_deref()
        .map(|v| v.rsplit('/').next().unwrap_or(v))
        .and_then(clean)
    {
        h.facts.push(("desktop.hint.desktop_session", v));
    }
    if let Some(v) = var("XDG_SESSION_TYPE").as_deref().and_then(clean) {
        h.facts.push(("desktop.hint.session_type", v));
    }
    h.ids.sort_unstable();
    h.ids.dedup();
    h
}

/// The hinted compositor ids that disagree with the identified compositor, joined with `,`.
pub(crate) fn mismatch(h: &Hints, compositor: &str) -> Option<String> {
    let other: Vec<&str> = h
        .ids
        .iter()
        .copied()
        .filter(|id| *id != compositor)
        .collect();
    (!other.is_empty()).then(|| other.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn hints(vars: &[(&str, &str)]) -> Hints {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        read(&|k| map.get(k).cloned())
    }

    #[test]
    fn each_variable_gives_its_hint_and_never_its_value() {
        let h = hints(&[
            ("HYPRLAND_INSTANCE_SIGNATURE", "abc_1700000000_123"),
            ("SWAYSOCK", "/run/user/1000/sway-ipc.sock"),
            ("NIRI_SOCKET", "/run/user/1000/niri.sock"),
            ("I3SOCK", "/run/user/1000/i3.sock"),
            ("KDE_FULL_SESSION", "true"),
            ("KDE_SESSION_VERSION", "6"),
            ("XDG_CURRENT_DESKTOP", "ubuntu:GNOME"),
            ("DESKTOP_SESSION", "/usr/share/wayland-sessions/plasma"),
            ("XDG_SESSION_TYPE", "wayland"),
        ]);
        let want: Vec<(&str, String)> = vec![
            ("desktop.hint.hyprland", "yes".into()),
            ("desktop.hint.sway", "yes".into()),
            ("desktop.hint.niri", "yes".into()),
            ("desktop.hint.i3", "yes".into()),
            ("desktop.hint.kde", "yes".into()),
            ("desktop.hint.kde_session_version", "6".into()),
            ("desktop.hint.current_desktop", "ubuntu:GNOME".into()),
            ("desktop.hint.desktop_session", "plasma".into()),
            ("desktop.hint.session_type", "wayland".into()),
        ];
        assert_eq!(h.facts, want);
        assert_eq!(h.ids, ["gnome-shell", "hyprland", "kwin", "niri", "sway"]);
    }

    #[test]
    fn odd_values_are_cleaned_or_left_out() {
        let h = hints(&[
            ("HYPRLAND_INSTANCE_SIGNATURE", "  "),
            ("KDE_FULL_SESSION", "false"),
            ("KDE_SESSION_VERSION", "six"),
            ("XDG_CURRENT_DESKTOP", "/home/exampleuser/x"),
            ("DESKTOP_SESSION", "my session"),
            ("XDG_SESSION_TYPE", &"x".repeat(65)),
        ]);
        assert_eq!(
            h.facts,
            [
                ("desktop.hint.current_desktop", "other".to_string()),
                ("desktop.hint.desktop_session", "other".to_string()),
                ("desktop.hint.session_type", "other".to_string()),
            ]
        );
        assert!(h.ids.is_empty());
        assert_eq!(hints(&[]), Hints::default());
    }

    #[test]
    fn a_mismatch_lists_the_hints_that_disagree() {
        let h = hints(&[
            ("XDG_CURRENT_DESKTOP", "sway"),
            ("HYPRLAND_INSTANCE_SIGNATURE", "x"),
        ]);
        assert_eq!(mismatch(&h, "hyprland").as_deref(), Some("sway"));
        assert_eq!(mismatch(&h, "kwin").as_deref(), Some("hyprland,sway"));
        let h = hints(&[("XDG_CURRENT_DESKTOP", "Hyprland"), ("I3SOCK", "x")]);
        assert_eq!(mismatch(&h, "hyprland"), None);
        assert_eq!(mismatch(&hints(&[]), "hyprland"), None);
    }
}
