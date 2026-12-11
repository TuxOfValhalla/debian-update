//! The pages. Overview, Updates (the plan) and Settings follow the mockups
//! (`docs/research/gui/mockups/home.html`, `updates-plan.html`, `settings.html`); the other
//! menu entries show which task brings them ([`later`]).

pub mod amd;
pub mod appimages;
pub mod bootloader;
pub mod conffiles;
pub mod curated;
pub mod disks;
pub mod doctor;
pub mod doctor_hub;
pub mod firmware;
pub mod kernels;
pub mod later;
pub mod nvidia;
pub mod overview;
pub mod printers;
pub mod settings;
pub mod snapshots;
pub mod software;
pub mod sources;
pub mod sysadmin;
pub mod tweaks;
pub mod updates;
pub mod updates_states;

use eframe::egui::{
    Align, Align2, Area, CursorIcon, Frame, Id, Layout, Margin, Order, Role, ScrollArea, Sense,
    Stroke, Ui, WidgetInfo, pos2, vec2,
};

use crate::icons::{self, Icon};
use crate::theme::{self, radius, size, space};
use crate::widgets::{self, Txt};

/// The head of a page (`.head`): the title, an optional line under it, and the actions on the
/// right.
pub fn head(ui: &mut Ui, title: &str, sub: Option<&str>, actions: impl FnOnce(&mut Ui)) {
    let t = theme::tokens_of(ui);
    egui_frame(Margin {
        left: size::PAGE_PAD_X as i8,
        right: size::PAGE_PAD_X as i8,
        top: size::PAGE_PAD_TOP as i8,
        bottom: space::XL as i8,
    })
    .show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_top(|ui| {
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                actions(ui);
                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, title, Txt::Heading, t.text);
                    if let Some(s) = sub {
                        widgets::label(ui, s, Txt::Body, t.text_muted);
                    }
                });
            });
        });
    });
}

fn egui_frame(m: Margin) -> eframe::egui::Frame {
    eframe::egui::Frame::new().inner_margin(m)
}

/// Minimum vertical scroll offset (logical points) before the floating "Back to top" pill appears.
const BACK_TO_TOP_THRESHOLD_PX: f32 = 180.0;

/// The scrolling body of a page (`.scroll`): 28 points in from the sides, 28 at the bottom.
/// Automatically shows a calm Norse Calm Glass floating "Back to top" pill near the top-center
/// of the scroll viewport whenever the user scrolls down past [`BACK_TO_TOP_THRESHOLD_PX`].
pub fn body(ui: &mut Ui, id: &str, add: impl FnOnce(&mut Ui)) {
    let reset_key = Id::unique(("page-scroll-to-top", id));
    let pending_reset = ui
        .ctx()
        .data_mut(|d| d.get_temp::<bool>(reset_key).unwrap_or(false));
    if pending_reset {
        ui.ctx().data_mut(|d| d.remove::<bool>(reset_key));
    }

    let mut scroll = ScrollArea::vertical()
        .id_salt(id)
        .auto_shrink([false, false]);
    if pending_reset {
        scroll = scroll.vertical_scroll_offset(0.0);
    }

    let out = scroll.show(ui, |ui| {
        egui_frame(Margin {
            left: size::PAGE_PAD_X as i8,
            right: size::PAGE_PAD_X as i8,
            top: 0,
            bottom: size::PAGE_PAD_X as i8,
        })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = space::LG;
            add(ui);
        });
    });

    if out.state.clamped_offset().y >= BACK_TO_TOP_THRESHOLD_PX
        && out.content_size.y > out.inner_rect.height() + BACK_TO_TOP_THRESHOLD_PX * 0.5
    {
        let t = theme::tokens_of(ui);
        let pill_anchor = pos2(out.inner_rect.center().x, out.inner_rect.top() + 10.0);
        let pill_id = Id::unique(("page-back-to-top", id));
        let mut clicked = false;
        Area::new(pill_id)
            .order(Order::Foreground)
            .fixed_pos(pill_anchor)
            .pivot(Align2::CENTER_TOP)
            .interactable(true)
            .show(ui.ctx(), |ui| {
                let r = t.r(radius::PILL);
                let frame = Frame::new()
                    .fill(t.overlay)
                    .stroke(Stroke::new(t.line, t.border_strong))
                    .corner_radius(theme::paint::corner(r))
                    .shadow(eframe::egui::Shadow {
                        offset: [0, 6],
                        blur: 18,
                        spread: 0,
                        color: t.shadow_popup,
                    })
                    .inner_margin(Margin::symmetric(14, 6));
                let back_to_top = crate::tr(ui, debian_update_i18n::Key::GUI_COMMON_BACK_TO_TOP);
                let resp = frame.show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        let (icon_rect, _) =
                            ui.allocate_exact_size(vec2(14.0, 14.0), Sense::hover());
                        icons::paint(ui, Icon::ArrowUp, icon_rect, 14.0, t.accent);
                        widgets::label_line(ui, back_to_top, Txt::Small, t.text);
                    });
                });
                widgets::pearl(ui, resp.response.rect, r, &t);
                let hit = ui
                    .interact(resp.response.rect, pill_id.with("btn"), Sense::click())
                    .on_hover_cursor(CursorIcon::PointingHand);
                hit.widget_info(|| WidgetInfo::labeled(Role::Button, true, back_to_top));
                if hit.hovered() {
                    ui.painter().rect_stroke(
                        resp.response.rect,
                        theme::paint::corner(r),
                        Stroke::new(t.line, t.accent),
                        eframe::egui::StrokeKind::Inside,
                    );
                }
                if hit.clicked() {
                    clicked = true;
                }
            });
        if clicked {
            ui.ctx().data_mut(|d| d.insert_temp(reset_key, true));
            ui.ctx().request_repaint();
        }
    }
}

/// Bytes as the plan shows them: "18 GB", "410 MB" (powers of 1000, as apt and df -H).
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "kB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1000.0 && u + 1 < UNITS.len() {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 || v >= 10.0 {
        format!("{:.0} {}", v, UNITS[u])
    } else {
        format!("{:.1} {}", v, UNITS[u])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    #[test]
    fn bytes_are_shown_as_apt_shows_them() {
        assert_eq!(super::bytes(512), "512 B");
        assert_eq!(super::bytes(191_204_712_448), "191 GB");
        assert_eq!(super::bytes(4_300_000), "4.3 MB");
    }

    #[test]
    fn body_back_to_top_pill_appears_when_scrolled_and_resets_to_top() {
        let mut h = Harness::builder().with_size([800.0, 400.0]).build_ui(|ui| {
            super::body(ui, "long-test-page", |ui| {
                for i in 0..40 {
                    ui.label(format!("Scrollable row {i}"));
                    ui.add_space(20.0);
                }
            });
        });
        h.run_steps(2);
        // Hidden while at top of page.
        assert!(
            h.query_by_role_and_label(Role::Button, "Back to top")
                .is_none()
        );

        // Simulate mouse wheel scroll down inside the viewport.
        h.hover_at(pos2(400.0, 200.0));
        h.step();
        h.input_mut().events.push(eframe::egui::Event::MouseWheel {
            unit: eframe::egui::MouseWheelUnit::Point,
            delta: vec2(0.0, -400.0),
            phase: eframe::egui::TouchPhase::Move,
            modifiers: eframe::egui::Modifiers::NONE,
            source: eframe::egui::MouseWheelSource::Wheel,
        });
        h.run_steps(2);

        // Floating Back to top button is now visible and clicking it returns to top.
        h.get_by_role_and_label(Role::Button, "Back to top").click();
        h.run_steps(3);
        assert!(
            h.query_by_role_and_label(Role::Button, "Back to top")
                .is_none(),
            "Back to top button should disappear after scrolling back to top"
        );
    }

    #[test]
    fn body_back_to_top_pill_renders_norwegian_when_nb_installed() {
        use eframe::egui::{Role, pos2, vec2};
        use egui_kittest::Harness;
        use egui_kittest::kittest::Queryable as _;

        let mut h = Harness::builder().with_size([800.0, 400.0]).build_ui(|ui| {
            crate::install_i18n(ui.ctx(), debian_update_i18n::I18n::new("nb"));
            super::body(ui, "long-test-page-nb", |ui| {
                for i in 0..40 {
                    ui.label(format!("Rad {i}"));
                    ui.add_space(20.0);
                }
            });
        });
        h.run_steps(2);
        h.hover_at(pos2(400.0, 200.0));
        h.step();
        h.input_mut().events.push(eframe::egui::Event::MouseWheel {
            unit: eframe::egui::MouseWheelUnit::Point,
            delta: vec2(0.0, -400.0),
            phase: eframe::egui::TouchPhase::Move,
            modifiers: eframe::egui::Modifiers::NONE,
            source: eframe::egui::MouseWheelSource::Wheel,
        });
        h.run_steps(2);

        h.get_by_role_and_label(Role::Button, "Tilbake til toppen")
            .click();
        h.run_steps(3);
        assert!(
            h.query_by_role_and_label(Role::Button, "Tilbake til toppen")
                .is_none(),
            "Norwegian back-to-top pill should disappear after scrolling back to top"
        );
    }
}
