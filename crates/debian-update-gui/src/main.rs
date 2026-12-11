//! `debian-update-gui`: the window (phase P7, D84). Runs as the normal user; refuses
//! nothing and changes nothing. Settings and language persist via `config.json` (preserving
//! unknown tray keys), and live page models are loaded read-only through `debian-update-core`.

use debian_update_core::distro::DistroProfile;
use debian_update_core::sysroot::SysRoot;
use debian_update_gui::{App, crisp, measure, theme};
use eframe::egui;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Instant;

fn main() -> eframe::Result {
    let start = Instant::now();
    let measuring = measure::on();
    if !measuring {
        ensure_tray_running();
    }
    let distro_kind = DistroProfile::detect(&SysRoot::real()).kind;
    let title = crisp::distro_wordmark_name(distro_kind);
    let mut viewport = egui::ViewportBuilder::default()
        .with_title(title)
        .with_app_id("debian-update-gui")
        .with_inner_size([theme::size::WINDOW_W, theme::size::WINDOW_H])
        .with_min_inner_size([theme::size::WINDOW_MIN_W, theme::size::WINDOW_MIN_H]);
    if let Some(icon) = crisp::distro_window_icon(distro_kind) {
        viewport = viewport.with_icon(Arc::new(icon));
    }
    let options = eframe::NativeOptions {
        viewport,
        renderer: renderer(),
        ..Default::default()
    };
    eframe::run_native(
        "debian-update-gui",
        options,
        Box::new(move |cc| {
            if measuring {
                eprintln!("renderer={}", describe(cc));
            }
            theme::fonts::install(&cc.egui_ctx);
            let mut app = App::new_live_async(cc.egui_ctx.clone());
            app.measure = measuring.then_some(start);
            Ok(Box::new(app))
        }),
    )
}

/// wgpu by default (the owner's choice); glow when only it is built, or when both are and
/// `DEBIAN_UPDATE_GUI_RENDERER=glow`.
fn renderer() -> eframe::Renderer {
    #[cfg(all(feature = "wgpu", feature = "glow"))]
    {
        if std::env::var("DEBIAN_UPDATE_GUI_RENDERER").as_deref() == Ok("glow") {
            return eframe::Renderer::Glow;
        }
        eframe::Renderer::Wgpu
    }
    #[cfg(all(feature = "wgpu", not(feature = "glow")))]
    {
        eframe::Renderer::Wgpu
    }
    #[cfg(all(feature = "glow", not(feature = "wgpu")))]
    {
        eframe::Renderer::Glow
    }
}

/// The renderer and adapter in use, for spike S1's notes.
fn describe(cc: &eframe::CreationContext<'_>) -> String {
    #[cfg(feature = "wgpu")]
    if let Some(rs) = cc.wgpu_render_state.as_ref() {
        let i = rs.adapter.get_info();
        return format!(
            "wgpu backend={:?} adapter={:?} type={:?} driver={:?} {:?}",
            i.backend, i.name, i.device_type, i.driver, i.driver_info
        );
    }
    #[cfg(feature = "glow")]
    if cc.gl.is_some() {
        // glow's `get_parameter_string` is `unsafe`, and the workspace forbids unsafe code: the
        // GL renderer's name is not read here (the measurement notes take it from Mesa's log).
        return "glow (OpenGL through glutin)".to_owned();
    }
    let _ = cc;
    "unknown".to_owned()
}

/// Ensures `/usr/bin/debian-update-tray` is running for the current desktop user on first launch
/// after `.deb` installation so the tray indicator appears immediately without requiring logout.
fn ensure_tray_running() {
    const TRAY_BIN: &str = "/usr/bin/debian-update-tray";
    if !Path::new(TRAY_BIN).is_file() {
        return;
    }
    let my_uid = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| parse_uid_line(&s));
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let p = entry.path();
            let Ok(comm) = std::fs::read_to_string(p.join("comm")) else {
                continue;
            };
            // Linux /proc/<pid>/comm is truncated to 15 chars ("debian-update-t"); verify full
            // cmdline basename to avoid false positives.
            if !comm.trim().starts_with("debian-update-t") {
                continue;
            }
            let Ok(cmdline) = std::fs::read(p.join("cmdline")) else {
                continue;
            };
            let first_arg = cmdline.split(|&b| b == 0).next().unwrap_or_default();
            let exe_name = String::from_utf8_lossy(first_arg);
            if !exe_name.ends_with("debian-update-tray") {
                continue;
            }
            if let Some(uid) = my_uid {
                let proc_uid = std::fs::read_to_string(p.join("status"))
                    .ok()
                    .and_then(|s| parse_uid_line(&s));
                if proc_uid != Some(uid) {
                    continue;
                }
            }
            return;
        }
    }
    let _ = Command::new(TRAY_BIN)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

fn parse_uid_line(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|tok| tok.parse::<u32>().ok())
}
