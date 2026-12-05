//! The probe against fake Wayland servers (a `UnixListener` in a temporary folder) and a fake `/proc`
//! (an injected root). No real desktop is touched.
//!
//! The registry lists imitate real compositors. Versions marked "4.3" are the ones in the project's
//! capability table (taken from wayland.app for Hyprland 0.52.1, Sway 1.11, KWin 6.7, Mutter 51,
//! Weston 15, Gamescope 3.15). Every other version, and the exact set of the common globals, is
//! SYNTHETIC: plausible, not copied from a running compositor.

use norse_rustguard::{Class, GuardBuilder, Matrix, Require, Source, State, testkit::FakeSystem};
use norse_rustguard_desktop::{Confidence, DesktopFacts, Probe, Session};
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MATRIX: &str = include_str!("../examples/desktop_matrix.json");

// ---- fake registries ---------------------------------------------------------------------------

/// Globals most compositors offer (SYNTHETIC versions).
const COMMON: &[(&str, u32)] = &[
    ("wl_compositor", 6),
    ("wl_subcompositor", 1),
    ("wl_shm", 2),
    ("wl_seat", 9),
    ("wl_output", 4),
    ("wl_data_device_manager", 3),
    ("xdg_wm_base", 6),
    ("zxdg_output_manager_v1", 3),
    ("wp_viewporter", 1),
    ("zwp_linux_dmabuf_v1", 5),
];

fn list(extra: &[(&'static str, u32)], without: &[&str]) -> Vec<(&'static str, u32)> {
    COMMON
        .iter()
        .copied()
        .filter(|(i, _)| !without.contains(i))
        .chain(extra.iter().copied())
        .collect()
}

fn hyprland() -> Vec<(&'static str, u32)> {
    list(
        &[
            ("zwlr_layer_shell_v1", 5),        // 4.3
            ("zwlr_screencopy_manager_v1", 3), // 4.3
            ("zwlr_data_control_manager_v1", 2),
            ("ext_data_control_manager_v1", 1),
            ("ext_foreign_toplevel_list_v1", 1),
            ("hyprland_toplevel_export_manager_v1", 2),
            ("wp_fractional_scale_manager_v1", 1),
            ("wl_output", 4), // a second output: one fact, the highest version
        ],
        &[],
    )
}

fn sway() -> Vec<(&'static str, u32)> {
    list(
        &[
            ("zwlr_layer_shell_v1", 4), // 4.3
            ("zwlr_screencopy_manager_v1", 3),
            ("ext_image_copy_capture_manager_v1", 1),
            ("ext_output_image_capture_source_manager_v1", 1),
            ("zwlr_data_control_manager_v1", 2),
            ("ext_data_control_manager_v1", 1),
            ("ext_foreign_toplevel_list_v1", 1),
        ],
        &[],
    )
}

fn kwin() -> Vec<(&'static str, u32)> {
    list(
        &[
            ("zwlr_layer_shell_v1", 5), // 4.3
            ("ext_data_control_manager_v1", 1),
            ("org_kde_plasma_shell", 8),
            ("org_kde_kwin_server_decoration_manager", 1),
            ("zkde_screencast_unstable_v1", 4),
        ],
        &[],
    )
}

fn mutter() -> Vec<(&'static str, u32)> {
    // 4.3: no layer shell, no screencopy, no data control.
    list(&[("gtk_shell1", 5), ("wp_drm_lease_device_v1", 1)], &[])
}

fn weston() -> Vec<(&'static str, u32)> {
    list(&[("weston_capture_v1", 1)], &["zxdg_output_manager_v1"])
}

fn gamescope() -> Vec<(&'static str, u32)> {
    // 4.3: layer shell v4, no xdg-output (which libwayshot needs).
    list(
        &[("zwlr_layer_shell_v1", 4), ("gamescope_xwayland", 1)],
        &["zxdg_output_manager_v1"],
    )
}

fn unknown() -> Vec<(&'static str, u32)> {
    list(&[("mycomp_private_v1", 1)], &[])
}

// ---- the wire ----------------------------------------------------------------------------------

fn msg(obj: u32, opcode: u32, args: &[u8]) -> Vec<u8> {
    let size = 8 + args.len() as u32;
    let mut m = obj.to_ne_bytes().to_vec();
    m.extend_from_slice(&((size << 16) | opcode).to_ne_bytes());
    m.extend_from_slice(args);
    m
}

fn global(name: u32, iface: &str, version: u32) -> Vec<u8> {
    let mut a = name.to_ne_bytes().to_vec();
    a.extend_from_slice(&(iface.len() as u32 + 1).to_ne_bytes());
    a.extend_from_slice(iface.as_bytes());
    a.push(0);
    while !a.len().is_multiple_of(4) {
        a.push(0);
    }
    a.extend_from_slice(&version.to_ne_bytes());
    msg(2, 0, &a)
}

fn globals(list: &[(&str, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (n, (i, v)) in list.iter().enumerate() {
        out.extend(global(n as u32 + 1, i, *v));
    }
    out
}

fn done() -> Vec<u8> {
    msg(3, 0, &1u32.to_ne_bytes())
}

/// The registry answer of a well-behaved compositor.
fn answer(list: &[(&str, u32)]) -> Vec<u8> {
    let mut out = globals(list);
    out.extend(done());
    out.extend(msg(1, 1, &3u32.to_ne_bytes())); // delete_id(3), as libwayland servers send
    out
}

// ---- fake server and fake /proc ----------------------------------------------------------------

/// What the fake server does after accepting the connection.
enum Reply {
    /// Reads the two requests, then sends these bytes.
    Send(Vec<u8>),
    /// Reads the requests, sends the bytes one at a time, 1 ms apart.
    Trickle(Vec<u8>),
    /// Reads the requests and waits this long before closing, sending nothing.
    Silent(Duration),
    /// Closes the connection at once.
    Close,
    /// Never accepts the connection (it stays in the listen queue).
    NeverAccept,
}

static N: AtomicUsize = AtomicUsize::new(0);

/// A temporary folder (removed when dropped) with room for a socket and a fake root.
struct Scene {
    dir: PathBuf,
    server: Option<JoinHandle<Result<(), String>>>,
    _listener: Option<UnixListener>,
}

impl Scene {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "rg-desktop-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("root/proc/self")).unwrap();
        // One pid namespace: SO_PEERCRED may be asked (feature `peercred`).
        std::fs::write(
            dir.join("root/proc/self/status"),
            "Name:\ttest\nNSpid:\t4321\n",
        )
        .unwrap();
        Scene {
            dir,
            server: None,
            _listener: None,
        }
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("wayland-1")
    }

    fn root(&self) -> PathBuf {
        self.dir.join("root")
    }

    /// Starts a fake server on `wayland-1`.
    fn serve(&mut self, reply: Reply) -> &mut Self {
        let listener = UnixListener::bind(self.socket()).unwrap();
        if matches!(reply, Reply::NeverAccept) {
            self._listener = Some(listener);
            return self;
        }
        self.server = Some(std::thread::spawn(move || {
            listener.set_nonblocking(true).map_err(|e| e.to_string())?;
            let t0 = Instant::now();
            let (mut s, _) = loop {
                match listener.accept() {
                    Ok(c) => break c,
                    Err(_) if t0.elapsed() < Duration::from_secs(3) => {
                        std::thread::sleep(Duration::from_millis(1))
                    }
                    Err(e) => return Err(format!("no client: {e}")),
                }
            };
            s.set_nonblocking(false).map_err(|e| e.to_string())?;
            if matches!(reply, Reply::Close) {
                return Ok(());
            }
            s.set_read_timeout(Some(Duration::from_secs(3)))
                .map_err(|e| e.to_string())?;
            let mut req = [0u8; 24];
            s.read_exact(&mut req).map_err(|e| e.to_string())?;
            check_requests(&req)?;
            match reply {
                Reply::Send(bytes) => {
                    let _ = s.write_all(&bytes);
                }
                Reply::Trickle(bytes) => {
                    for b in bytes {
                        if s.write_all(&[b]).is_err() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                Reply::Silent(d) => std::thread::sleep(d),
                Reply::Close | Reply::NeverAccept => {}
            }
            Ok(())
        }));
        self
    }

    /// The fake `/proc`: the process `pid` named `comm` holds the listening socket (found by the
    /// `/proc` search), and, when `as_peer`, this test process is named `comm` too (what
    /// `SO_PEERCRED` finds, because the fake server runs in this process).
    fn process(&self, pid: u32, comm: &str, as_peer: bool) -> &Self {
        let proc = self.root().join("proc");
        let inode = 900_000 + pid;
        let mut unix = std::fs::read_to_string(proc.join("net/unix")).unwrap_or_else(|_| {
            "Num       RefCount Protocol Flags    Type St Inode Path\n".to_string()
        });
        unix.push_str(&format!(
            "0000000000000000: 00000002 00000000 00010000 0001 01 {inode} {}\n",
            self.socket().display()
        ));
        // Noise: a connected socket on the same path and an unrelated listener.
        unix.push_str(&format!(
            "0000000000000000: 00000003 00000000 00000000 0001 03 1{inode} {}\n",
            self.socket().display()
        ));
        unix.push_str("0000000000000000: 00000002 00000000 00010000 0001 01 77 /tmp/other.sock\n");
        std::fs::create_dir_all(proc.join("net")).unwrap();
        std::fs::write(proc.join("net/unix"), unix).unwrap();
        let p = proc.join(pid.to_string());
        std::fs::create_dir_all(p.join("fd")).unwrap();
        std::fs::write(p.join("comm"), format!("{comm}\n")).unwrap();
        std::os::unix::fs::symlink("/dev/null", p.join("fd/0")).unwrap();
        std::os::unix::fs::symlink(format!("socket:[{inode}]"), p.join("fd/7")).unwrap();
        if as_peer {
            let me = proc.join(std::process::id().to_string());
            std::fs::create_dir_all(&me).unwrap();
            std::fs::write(me.join("comm"), format!("{comm}\n")).unwrap();
        }
        self
    }

    /// A probe of this scene: only the given variables exist, `/proc` is the fake one.
    fn probe(&self, vars: &[(&str, &str)]) -> Probe {
        let mut p = Probe::new()
            .empty_env()
            .root(self.root())
            .env("WAYLAND_DISPLAY", &self.socket().display().to_string());
        for (k, v) in vars {
            p = p.env(k, v);
        }
        p
    }

    fn finish(&mut self) {
        if let Some(h) = self.server.take() {
            h.join().unwrap().unwrap();
        }
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn check_requests(req: &[u8; 24]) -> Result<(), String> {
    let w: Vec<u32> = req
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_ne_bytes(*c))
        .collect();
    if w == [1, (12 << 16) | 1, 2, 1, 12 << 16, 3] {
        Ok(())
    } else {
        Err(format!("unexpected requests {w:?}"))
    }
}

fn sorted(list: &[(&str, u32)]) -> Vec<(String, u32)> {
    let mut m = std::collections::BTreeMap::new();
    for (i, v) in list {
        let e = m.entry(i.to_string()).or_insert(*v);
        *e = (*e).max(*v);
    }
    m.into_iter().collect()
}

fn class(found: &DesktopFacts) -> Class {
    Matrix::from_json(MATRIX)
        .unwrap()
        .classify(&found.facts())
        .class
}

// ---- tests -------------------------------------------------------------------------------------

#[test]
fn each_compositor_is_identified_with_its_globals_and_class() {
    type List = fn() -> Vec<(&'static str, u32)>;
    let cases: [(&str, List, &str, &str, Class); 7] = [
        ("Hyprland", hyprland, "hyprland", "Hyprland", Class::Green),
        ("sway", sway, "sway", "sway", Class::Yellow),
        ("kwin_wayland", kwin, "kwin", "KDE", Class::Yellow),
        (
            "gnome-shell",
            mutter,
            "gnome-shell",
            "GNOME",
            Class::Unknown,
        ),
        ("weston", weston, "weston", "", Class::Red),
        ("gamescope", gamescope, "gamescope", "", Class::Red),
        ("mycomp", unknown, "unknown:mycomp", "", Class::Unknown),
    ];
    for (comm, list, id, desktop, want_class) in cases {
        let mut scene = Scene::new();
        scene
            .serve(Reply::Send(answer(&list())))
            .process(4242, comm, true);
        let mut vars = vec![("XDG_SESSION_TYPE", "wayland")];
        if !desktop.is_empty() {
            vars.push(("XDG_CURRENT_DESKTOP", desktop));
        }
        let found = scene.probe(&vars).run();
        scene.finish();
        assert_eq!(found.session, Session::Wayland, "{comm}");
        assert_eq!(found.session_source, Source::Socket, "{comm}");
        assert_eq!(found.compositor.as_deref(), Some(id), "{comm}");
        assert_eq!(found.confidence, Confidence::High, "{comm}");
        assert_eq!(found.globals, sorted(&list()), "{comm}");
        assert_eq!(found.env_mismatch, None, "{comm}");
        assert_eq!(found.problem, None, "{comm}");
        let want_method = if cfg!(feature = "peercred") {
            "peercred"
        } else {
            "proc"
        };
        assert_eq!(found.identity_method, Some(want_method), "{comm}");
        assert_eq!(class(&found), want_class, "{comm}");
        let facts = found.facts();
        let get = |k: &str| facts.iter().find(|f| f.key == k).cloned();
        let c = get("desktop.compositor").unwrap();
        assert_eq!((c.value.as_ref(), c.source), (id, Source::Socket));
        let shm = get("wayland.wl_shm").unwrap();
        assert_eq!((shm.value.as_ref(), shm.source), ("2", Source::Registry));
        assert_eq!(
            get("desktop.hint.session_type").map(|f| f.source),
            Some(Source::Env)
        );
    }
}

#[test]
fn the_proc_search_finds_the_owner_without_the_peer() {
    let mut scene = Scene::new();
    scene
        .serve(Reply::Send(answer(&kwin())))
        .process(4242, "kwin_wayland_wr", false)
        .process(4243, "kwin_wayland", false);
    let found = scene.probe(&[]).run();
    scene.finish();
    assert_eq!(found.compositor.as_deref(), Some("kwin"));
    assert_eq!(found.confidence, Confidence::High);
    assert_eq!(found.identity_method, Some("proc"));
}

#[test]
fn a_proxy_or_no_owner_gives_low_confidence_and_never_a_wrong_name() {
    let mut scene = Scene::new();
    scene
        .serve(Reply::Send(answer(&hyprland())))
        .process(4242, "waypipe", true);
    let found = scene.probe(&[("XDG_CURRENT_DESKTOP", "Hyprland")]).run();
    scene.finish();
    assert_eq!(found.compositor.as_deref(), Some("unknown:waypipe"));
    assert_eq!(found.confidence, Confidence::Low);
    assert_eq!(found.env_mismatch, None); // not compared when the identity is not sure
    assert_eq!(class(&found), Class::Unknown);

    let mut scene = Scene::new();
    scene.serve(Reply::Send(answer(&hyprland()))); // no fake /proc entries at all
    let found = scene.probe(&[]).run();
    scene.finish();
    assert_eq!(found.session, Session::Wayland);
    assert_eq!(
        (found.compositor, found.confidence),
        (None, Confidence::Low)
    );
    assert_eq!(found.globals.len(), sorted(&hyprland()).len());
}

#[test]
fn hints_that_disagree_with_the_compositor_are_reported() {
    let mut scene = Scene::new();
    scene
        .serve(Reply::Send(answer(&hyprland())))
        .process(4242, "Hyprland", true);
    let found = scene
        .probe(&[
            ("XDG_CURRENT_DESKTOP", "sway"),
            ("HYPRLAND_INSTANCE_SIGNATURE", "abc"),
            ("SWAYSOCK", "/run/user/1000/sway.sock"),
        ])
        .run();
    scene.finish();
    assert_eq!(found.env_mismatch.as_deref(), Some("sway"));
    let facts = found.facts();
    let m = facts
        .iter()
        .find(|f| f.key == "desktop.env_mismatch")
        .unwrap();
    assert_eq!((m.value.as_ref(), m.source), ("sway", Source::Probe));
    // The socket path in SWAYSOCK is never copied.
    assert!(facts.iter().all(|f| !f.value.contains('/')), "{facts:?}");
}

#[test]
fn without_a_wayland_connection_the_session_comes_from_variables() {
    let none = Path::new("/nonexistent-rustguard-root");
    let probe = |vars: &[(&str, &str)]| {
        let mut p = Probe::new().empty_env().root(none);
        for (k, v) in vars {
            p = p.env(k, v);
        }
        p.run()
    };
    type Case<'a> = (&'a [(&'a str, &'a str)], Session, Source, Option<&'a str>);
    let cases: [Case; 6] = [
        (&[], Session::None, Source::Probe, None),
        (&[("DISPLAY", ":0")], Session::X11, Source::Env, None),
        (
            &[("XDG_SESSION_TYPE", "wayland")],
            Session::Wayland,
            Source::Env,
            None,
        ),
        (
            &[("XDG_SESSION_TYPE", "x11")],
            Session::X11,
            Source::Env,
            None,
        ),
        (
            &[("WAYLAND_DISPLAY", "wayland-1")],
            Session::None,
            Source::Probe,
            Some("XDG_RUNTIME_DIR is not set, so the Wayland socket cannot be found"),
        ),
        (
            &[("WAYLAND_SOCKET", "5")],
            Session::None,
            Source::Probe,
            Some("only WAYLAND_SOCKET is set, which the probe does not use"),
        ),
    ];
    for (vars, session, source, problem) in cases {
        let found = probe(vars);
        assert_eq!(
            (found.session, found.session_source, found.problem),
            (session, source, problem),
            "{vars:?}"
        );
        assert_eq!(found.confidence, Confidence::Unknown);
        assert!(found.globals.is_empty());
    }
}

#[test]
fn a_relative_display_name_is_found_in_the_runtime_folder() {
    let mut scene = Scene::new();
    scene
        .serve(Reply::Send(answer(&sway())))
        .process(4242, "sway", true);
    let found = Probe::new()
        .empty_env()
        .root(scene.root())
        .env("WAYLAND_DISPLAY", "wayland-1")
        .env("XDG_RUNTIME_DIR", &scene.dir.display().to_string())
        .run();
    scene.finish();
    assert_eq!(found.compositor.as_deref(), Some("sway"));
}

#[test]
fn a_missing_or_dead_socket_is_not_a_session() {
    let scene = Scene::new(); // no server: the socket file does not exist
    let found = scene.probe(&[("DISPLAY", ":1")]).run();
    assert_eq!(found.session, Session::X11);
    assert_eq!(
        found.problem,
        Some("the Wayland socket could not be reached")
    );

    let scene = Scene::new();
    drop(UnixListener::bind(scene.socket()).unwrap()); // the file stays, nobody listens
    let found = scene.probe(&[]).run();
    assert_eq!(found.session, Session::None);
    assert_eq!(
        found.problem,
        Some("the Wayland socket could not be reached")
    );

    let scene = Scene::new();
    std::fs::write(scene.socket(), "").unwrap(); // a plain file
    assert_eq!(scene.probe(&[]).run().session, Session::None);
}

#[test]
fn a_server_that_closes_or_never_answers_ends_within_the_deadline() {
    let cases: [(&str, Reply, &str); 3] = [
        (
            "closes at once",
            Reply::Close,
            "the compositor closed the connection early",
        ),
        (
            "never answers",
            Reply::Silent(Duration::from_millis(700)),
            "the compositor did not answer in time",
        ),
        (
            "never accepts",
            Reply::NeverAccept,
            "the compositor did not answer in time",
        ),
    ];
    for (name, reply, problem) in cases {
        let mut scene = Scene::new();
        scene.serve(reply).process(4242, "Hyprland", true);
        let t0 = Instant::now();
        let found = scene.probe(&[]).timeout(Duration::from_millis(150)).run();
        let took = t0.elapsed();
        scene.finish();
        assert!(took < Duration::from_millis(500), "{name}: {took:?}");
        assert_eq!(found.session, Session::Wayland, "{name}");
        assert!(found.globals.is_empty(), "{name}");
        // "closes at once" can also be seen as a failed write.
        let ok = found.problem == Some(problem)
            || (name == "closes at once"
                && found.problem == Some("the connection to the compositor failed"));
        assert!(ok, "{name}: {:?}", found.problem);
    }
}

#[test]
fn noise_wrong_objects_and_trickled_bytes_do_not_disturb_the_list() {
    let mut noisy = Vec::new();
    noisy.extend(msg(9, 0, &[1, 2, 3, 4])); // an object the client never made
    noisy.extend(msg(2, 7, &[])); // an opcode the registry does not have
    noisy.extend(global(90, "has-dash", 1)); // not an interface name
    noisy.extend(globals(&sway()));
    noisy.extend(msg(3, 5, &[0; 8])); // the callback with an opcode it does not have
    noisy.extend(done());
    for reply in [Reply::Send(noisy.clone()), Reply::Trickle(noisy.clone())] {
        let mut scene = Scene::new();
        scene.serve(reply).process(4242, "sway", true);
        let found = scene.probe(&[]).timeout(Duration::from_secs(2)).run();
        scene.finish();
        assert_eq!(found.globals, sorted(&sway()));
        assert_eq!(found.problem, None);
    }
}

#[test]
fn a_huge_list_is_cut_and_said_so() {
    let big: Vec<(String, u32)> = (0..10_000).map(|n| (format!("big_iface_{n}"), 1)).collect();
    let refs: Vec<(&str, u32)> = big.iter().map(|(i, v)| (i.as_str(), *v)).collect();
    let mut scene = Scene::new();
    scene
        .serve(Reply::Send(answer(&refs)))
        .process(4242, "Hyprland", true);
    let found = scene.probe(&[]).timeout(Duration::from_secs(2)).run();
    // The server may still be writing when the probe stops reading: the probe closes its end.
    drop(scene.server.take());
    assert_eq!(found.globals.len(), 512);
    assert!(
        matches!(
            found.problem,
            Some("the compositor announced too many globals" | "the compositor sent too much data")
        ),
        "{:?}",
        found.problem
    );
    assert_eq!(found.compositor.as_deref(), Some("hyprland"));
}

#[test]
fn a_cut_message_an_error_or_garbage_ends_the_reading_cleanly() {
    let mut cut = globals(&hyprland()[..3]);
    let half = global(99, "wl_output", 4);
    cut.extend_from_slice(&half[..half.len() - 5]);
    let mut error = globals(&hyprland()[..2]);
    let mut e = 2u32.to_ne_bytes().to_vec();
    e.extend_from_slice(&1u32.to_ne_bytes());
    e.extend_from_slice(&6u32.to_ne_bytes());
    e.extend_from_slice(b"oops\0\0\0\0");
    error.extend(msg(1, 0, &e));
    let garbage: Vec<u8> = (0..64u8).map(|b| b.wrapping_mul(37)).collect();
    let cases = [
        (
            "cut message",
            cut,
            "the compositor closed the connection early",
            3,
        ),
        (
            "protocol error",
            error,
            "the compositor reported a protocol error",
            2,
        ),
        (
            "garbage",
            garbage,
            "the compositor sent a malformed message",
            0,
        ),
    ];
    for (name, bytes, problem, n) in cases {
        let mut scene = Scene::new();
        scene
            .serve(Reply::Send(bytes))
            .process(4242, "Hyprland", true);
        let found = scene.probe(&[]).run();
        scene.finish();
        assert_eq!(found.problem, Some(problem), "{name}");
        assert_eq!(found.globals.len(), n, "{name}");
        assert_eq!(found.session, Session::Wayland, "{name}");
        let facts = found.facts();
        assert!(
            facts
                .iter()
                .any(|f| f.key == "desktop.probe_problem" && f.value == problem),
            "{name}"
        );
    }
}

#[test]
fn probe_into_feeds_known_good_in_one_step() {
    let mut scene = Scene::new();
    scene
        .serve(Reply::Send(answer(&hyprland())))
        .process(4242, "Hyprland", true);
    let fake = FakeSystem::new();
    let guard = GuardBuilder::new("demo").testkit(&fake).start_detached();
    let matrix = Matrix::from_json(MATRIX).unwrap();
    let direct = guard
        .feature(
            "capture.direct",
            "Takes screenshots directly from the compositor",
        )
        .requires(Require::known_good(&matrix))
        .register();
    assert_eq!(direct.state(), State::Off); // nothing known yet
    let found = scene.probe(&[]).run_into(&guard);
    scene.finish();
    assert_eq!(found.compositor.as_deref(), Some("hyprland"));
    assert_eq!(direct.state(), State::On);
    let evs: Vec<String> = fake.records().iter().map(|r| r.ev.clone()).collect();
    assert_eq!(evs, ["feature.off", "feature.on"]); // no flapping while the facts arrived
    assert_eq!(
        guard
            .get_fact("wayland.zwlr_layer_shell_v1")
            .unwrap()
            .source,
        Source::Registry
    );
}

#[test]
fn a_sandbox_never_asks_for_the_peer_and_still_finds_the_owner() {
    let mut scene = Scene::new();
    std::fs::write(scene.root().join(".flatpak-info"), "[Application]\n").unwrap();
    scene
        .serve(Reply::Send(answer(&sway())))
        .process(4242, "sway", true);
    let found = scene.probe(&[]).run();
    scene.finish();
    assert_eq!(found.identity_method, Some("proc"));
    assert_eq!(found.compositor.as_deref(), Some("sway"));
}

#[test]
fn facts_never_hold_paths() {
    let mut scene = Scene::new();
    scene
        .serve(Reply::Send(answer(&hyprland())))
        .process(4242, "Hyprland", true);
    let found = scene
        .probe(&[
            ("XDG_CURRENT_DESKTOP", "/home/exampleuser/evil"),
            ("DESKTOP_SESSION", "/usr/share/wayland-sessions/hyprland"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
        ])
        .run();
    scene.finish();
    for f in found.facts() {
        assert!(!f.value.contains('/'), "{} = {}", f.key, f.value);
        assert!(!f.value.contains("exampleuser"), "{} = {}", f.key, f.value);
    }
}

#[test]
fn a_probe_with_nothing_to_find_is_quick() {
    let found = Probe::new()
        .empty_env()
        .root("/nonexistent-rustguard-root")
        .run();
    assert!(
        found.elapsed < Duration::from_millis(50),
        "{:?}",
        found.elapsed
    );
}

/// Measurement (not a check): typical time of a probe against the fake Hyprland, both identity
/// methods. Run with `cargo test --release -p norse-rustguard-desktop -- --ignored --nocapture measure`.
#[test]
#[ignore = "measurement"]
fn measure_fake_probe_time() {
    let mut times = Vec::new();
    for _ in 0..50 {
        let mut scene = Scene::new();
        scene
            .serve(Reply::Send(answer(&hyprland())))
            .process(4242, "Hyprland", true);
        let found = scene.probe(&[]).run();
        scene.finish();
        times.push(found.elapsed);
    }
    times.sort();
    println!(
        "fake probe, {} runs: min {:?}, median {:?}, max {:?} (identity {})",
        times.len(),
        times[0],
        times[times.len() / 2],
        times[times.len() - 1],
        if cfg!(feature = "peercred") {
            "peercred"
        } else {
            "proc"
        }
    );
}
