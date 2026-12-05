//! Who is on the other end of the Wayland socket: the peer process (from `SO_PEERCRED` with the
//! `peercred` feature, else from `/proc`), and from it only the process name (`/proc/<pid>/comm`),
//! never the program path or the command line, which can hold a home folder.

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Instant;

/// How sure the probe is about the compositor's identity.
///
/// ```
/// use norse_rustguard_desktop::Confidence;
///
/// assert_eq!(Confidence::Low.as_str(), "low");
/// assert_eq!(Confidence::default(), Confidence::Unknown);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Confidence {
    /// The process that owns the socket was found and is not a sandbox helper or a proxy.
    High,
    /// Connected, but the owner could not be found, or it is a proxy (a sandbox helper, a remote
    /// display forwarder) and not the compositor itself.
    Low,
    /// No Wayland connection, so nothing to identify.
    #[default]
    Unknown,
}

impl Confidence {
    /// `high`, `low` or `unknown`.
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::High => "high",
            Confidence::Low => "low",
            Confidence::Unknown => "unknown",
        }
    }
}

/// What kind of process a name is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Known,
    Unknown,
    Proxy,
}

/// The stable id of a compositor process name: `Hyprland` -> `hyprland`, `kwin_wayland` -> `kwin`;
/// anything else becomes `unknown:<name>` (cleaned and cut to 32 characters).
pub(crate) fn normalize(comm: &str) -> (String, Kind) {
    let c = comm.trim();
    let lower = c.to_ascii_lowercase();
    let known = match lower.as_str() {
        "hyprland" => Some("hyprland"),
        "sway" => Some("sway"),
        // `kwin_wayland_wrapper` (cut to 15 bytes by the kernel) creates the socket and hands it to
        // `kwin_wayland`, so either may be the one found.
        "kwin_wayland" | "kwin_wayland_wr" => Some("kwin"),
        "gnome-shell" => Some("gnome-shell"),
        "niri" => Some("niri"),
        "labwc" => Some("labwc"),
        "river" => Some("river"),
        "wayfire" => Some("wayfire"),
        "cosmic-comp" => Some("cosmic"),
        "weston" => Some("weston"),
        g if g.starts_with("gamescope") => Some("gamescope"),
        _ => None,
    };
    if let Some(id) = known {
        return (id.to_string(), Kind::Known);
    }
    let proxy = matches!(
        lower.as_str(),
        "xdg-dbus-proxy" | "bwrap" | "waypipe" | "sommelier" | "wl-proxy"
    ) || lower.starts_with("flatpak")
        || lower.starts_with("wayland-proxy");
    let clean: String = c
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '+') {
                ch
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    let clean = if clean.is_empty() {
        "unnamed".to_string()
    } else {
        clean
    };
    (
        format!("unknown:{clean}"),
        if proxy { Kind::Proxy } else { Kind::Unknown },
    )
}

/// The process name of `pid`, from `<proc>/<pid>/comm` (at most 64 bytes are read).
pub(crate) fn comm(proc: &Path, pid: u32) -> Option<String> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(proc.join(pid.to_string()).join("comm"))
        .ok()?
        .take(64)
        .read_to_end(&mut buf)
        .ok()?;
    let s = String::from_utf8_lossy(&buf).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// True when this process looks like it runs in a sandbox or container whose pid namespace hides the
/// compositor. Then `SO_PEERCRED` would report pid 0, which the optional `rustix` dependency cannot
/// represent, so the probe does not ask.
pub(crate) fn sandboxed(root: &Path) -> bool {
    if [".flatpak-info", "run/.containerenv", ".dockerenv"]
        .iter()
        .any(|f| root.join(f).exists())
    {
        return true;
    }
    // `NSpid:` lists one id per pid namespace this process belongs to: more than one = nested.
    std::fs::read_to_string(root.join("proc/self/status"))
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("NSpid:")
                    .map(|v| v.split_whitespace().count())
            })
        })
        .is_some_and(|n| n > 1)
}

/// The peer process of a connected Unix socket (`SO_PEERCRED`).
#[cfg(feature = "peercred")]
pub(crate) fn peer_pid(s: &std::os::unix::net::UnixStream) -> Option<u32> {
    let cred = rustix::net::sockopt::socket_peercred(s).ok()?;
    u32::try_from(cred.pid.as_raw_pid()).ok().filter(|p| *p > 0)
}

/// Without the `peercred` feature the peer is found through `/proc` instead.
#[cfg(not(feature = "peercred"))]
pub(crate) fn peer_pid(_s: &std::os::unix::net::UnixStream) -> Option<u32> {
    None
}

/// The inode of the listening socket bound to `path`, from `<proc>/net/unix` (at most 8 MiB read).
fn listener_inode(proc: &Path, path: &Path) -> Option<u64> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(proc.join("net/unix"))
        .ok()?
        .take(8 << 20)
        .read_to_string(&mut text)
        .ok()?;
    let want = path.to_str()?;
    // Num RefCount Protocol Flags Type St Inode Path; __SO_ACCEPTCON (0x10000) = listening.
    text.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let flags = u32::from_str_radix(f.get(3)?, 16).ok()?;
        (f.get(7) == Some(&want) && flags & 0x1_0000 != 0)
            .then(|| f.get(6)?.parse().ok())
            .flatten()
    })
}

/// At most this many processes are looked at.
const MAX_PIDS: usize = 4096;
/// At most this many open files per process are looked at.
const MAX_FDS: usize = 4096;

/// The processes of this user that hold the listening socket bound to `path` (found through
/// `<proc>/*/fd`). Processes with a compositor's name are looked at first; the search stops at the
/// deadline.
pub(crate) fn listener_holders(proc: &Path, path: &Path, deadline: Instant) -> Vec<u32> {
    let Some(inode) = listener_inode(proc, path) else {
        return Vec::new();
    };
    let target = format!("socket:[{inode}]");
    let me = std::process::id();
    let uid = std::fs::metadata(proc.join("self")).ok().map(|m| m.uid());
    let Ok(dir) = std::fs::read_dir(proc) else {
        return Vec::new();
    };
    let mut pids: Vec<(bool, u32)> = dir
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|p| *p != me)
        .take(MAX_PIDS)
        .filter(|p| {
            uid.is_none_or(|u| {
                std::fs::metadata(proc.join(p.to_string())).is_ok_and(|m| m.uid() == u)
            })
        })
        .map(|p| {
            let likely = comm(proc, p).is_some_and(|c| normalize(&c).1 != Kind::Unknown);
            (!likely, p)
        })
        .collect();
    pids.sort_unstable();
    let mut found = Vec::new();
    for (unlikely, pid) in pids {
        if Instant::now() >= deadline || (unlikely && !found.is_empty()) {
            break;
        }
        let Ok(fds) = std::fs::read_dir(proc.join(pid.to_string()).join("fd")) else {
            continue;
        };
        let holds = fds.filter_map(Result::ok).take(MAX_FDS).any(|fd| {
            std::fs::read_link(fd.path()).is_ok_and(|t| t.as_os_str() == target.as_str())
        });
        if holds {
            found.push(pid);
        }
    }
    found
}

/// The compositor id and how sure the probe is, from the processes found.
pub(crate) fn decide(names: &[String]) -> (Option<String>, Confidence) {
    let ids: Vec<(String, Kind)> = names.iter().map(|n| normalize(n)).collect();
    let mut known: Vec<&String> = ids
        .iter()
        .filter(|(_, k)| *k == Kind::Known)
        .map(|(id, _)| id)
        .collect();
    known.dedup();
    match (known.as_slice(), ids.first()) {
        ([one], _) => (Some((*one).clone()), Confidence::High),
        ([first, ..], _) => (Some((*first).clone()), Confidence::Low),
        ([], Some((id, kind))) => {
            let single = ids.iter().all(|(i, _)| i == id);
            let sure = *kind == Kind::Unknown && single;
            (
                Some(id.clone()),
                if sure {
                    Confidence::High
                } else {
                    Confidence::Low
                },
            )
        }
        ([], None) => (None, Confidence::Low),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_names_become_stable_ids() {
        let cases = [
            ("Hyprland", "hyprland", Kind::Known),
            ("hyprland", "hyprland", Kind::Known),
            ("sway", "sway", Kind::Known),
            ("kwin_wayland", "kwin", Kind::Known),
            ("kwin_wayland_wr", "kwin", Kind::Known),
            ("gnome-shell", "gnome-shell", Kind::Known),
            ("niri", "niri", Kind::Known),
            ("labwc", "labwc", Kind::Known),
            ("river", "river", Kind::Known),
            ("wayfire", "wayfire", Kind::Known),
            ("cosmic-comp", "cosmic", Kind::Known),
            ("gamescope", "gamescope", Kind::Known),
            ("gamescope-wl", "gamescope", Kind::Known),
            ("weston", "weston", Kind::Known),
            ("mycomp", "unknown:mycomp", Kind::Unknown),
            ("my comp/../x", "unknown:my_comp_.._x", Kind::Unknown),
            ("", "unknown:unnamed", Kind::Unknown),
            ("xdg-dbus-proxy", "unknown:xdg-dbus-proxy", Kind::Proxy),
            ("flatpak-session", "unknown:flatpak-session", Kind::Proxy),
            ("waypipe", "unknown:waypipe", Kind::Proxy),
            ("bwrap", "unknown:bwrap", Kind::Proxy),
        ];
        for (comm, id, kind) in cases {
            assert_eq!(normalize(comm), (id.to_string(), kind), "{comm:?}");
        }
        let long = normalize(&"x".repeat(100)).0;
        assert_eq!(long.len(), "unknown:".len() + 32);
    }

    #[test]
    fn a_sandbox_or_nested_pid_namespace_is_noticed() {
        let root = std::env::temp_dir().join(format!("rg-desktop-sandbox-{}", std::process::id()));
        let reset = || {
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("proc/self")).unwrap();
            std::fs::create_dir_all(root.join("run")).unwrap();
        };
        let status = |nspid: &str| {
            std::fs::write(
                root.join("proc/self/status"),
                format!("Name:\tx\nNSpid:\t{nspid}\n"),
            )
            .unwrap()
        };
        reset();
        assert!(!sandboxed(&root)); // no status file at all
        status("4321");
        assert!(!sandboxed(&root));
        status("4321\t2");
        assert!(sandboxed(&root));
        for marker in [".flatpak-info", "run/.containerenv", ".dockerenv"] {
            reset();
            status("4321");
            std::fs::write(root.join(marker), "").unwrap();
            assert!(sandboxed(&root), "{marker}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_decision_prefers_one_known_compositor() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let cases = [
            (s(&["Hyprland"]), Some("hyprland"), Confidence::High),
            (
                s(&["kwin_wayland_wr", "kwin_wayland"]),
                Some("kwin"),
                Confidence::High,
            ),
            (s(&["bwrap", "sway"]), Some("sway"), Confidence::High),
            (s(&["sway", "Hyprland"]), Some("sway"), Confidence::Low),
            (s(&["mycomp"]), Some("unknown:mycomp"), Confidence::High),
            (
                s(&["mycomp", "other"]),
                Some("unknown:mycomp"),
                Confidence::Low,
            ),
            (s(&["waypipe"]), Some("unknown:waypipe"), Confidence::Low),
            (s(&[]), None, Confidence::Low),
        ];
        for (names, id, conf) in cases {
            assert_eq!(decide(&names), (id.map(String::from), conf), "{names:?}");
        }
    }
}
