//! Unified weighted progress calculator and progress bar widget (no ETA).
//!
//! Design rules (`SLACKY_GUI_SPEC.md` §5):
//! * Total weight across all segments normalizes to `100.0`.
//! * Progress is strictly monotonic: `percent()` never decreases.
//! * If bytes within the active segment exceed its initial estimate, progress advances
//!   asymptotically inside that segment's own slice and never borrows weight from later segments.
//! * `percent()` stays capped at `<= 99.0` while any verification segment is unfinished and
//!   reaches `100.0` only when [`WeightedProgress::finish_verification`] succeeds.
//! * [`WeightedProgress::fail`] freezes `percent()` strictly below `100.0`.
//! * Every colour comes from [`crate::theme::Tokens`] (`tests/no_colours.rs`).

use eframe::egui::{Align, Layout, Rect, Role, Sense, Stroke, StrokeKind, Ui, WidgetInfo, vec2};

use crate::theme::paint::corner;
use crate::theme::{self, radius, space};
use crate::widgets::{self, Txt};

/// Specification for one weighted step in an update run.
#[derive(Debug, Clone, PartialEq)]
pub struct SegmentSpec {
    pub id: String,
    pub label: String,
    pub bytes_weight: u64,
    pub fixed_weight: f64,
    pub is_verification: bool,
}

/// Lifecycle state of a weighted progress run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgressState {
    Running,
    VerifiedDone,
    Failed(String),
}

/// Strictly monotonic weighted progress tracker across ordered segments.
#[derive(Debug, Clone, PartialEq)]
pub struct WeightedProgress {
    segments: Vec<SegmentSpec>,
    normalized_weights: Vec<f64>,
    active_index: usize,
    active_fraction: f64,
    completed_count: usize,
    high_water_percent: f64,
    state: ProgressState,
}

impl WeightedProgress {
    /// Create a new tracker normalizing all segment weights to `100.0`.
    pub fn new(segments: Vec<SegmentSpec>) -> Self {
        let raw_weights: Vec<f64> = segments
            .iter()
            .map(|seg| {
                let w = (seg.bytes_weight as f64) + seg.fixed_weight.max(0.0);
                if w > 0.0 { w } else { 1.0 }
            })
            .collect();
        let total: f64 = raw_weights.iter().sum();
        let normalized_weights = if total > 0.0 {
            raw_weights.iter().map(|w| (w / total) * 100.0).collect()
        } else {
            Vec::new()
        };

        Self {
            segments,
            normalized_weights,
            active_index: 0,
            active_fraction: 0.0,
            completed_count: 0,
            high_water_percent: 0.0,
            state: ProgressState::Running,
        }
    }

    pub fn segments(&self) -> &[SegmentSpec] {
        &self.segments
    }

    pub fn normalized_weights(&self) -> &[f64] {
        &self.normalized_weights
    }

    pub fn state(&self) -> &ProgressState {
        &self.state
    }

    pub fn active_index(&self) -> usize {
        self.active_index
    }

    pub fn active_fraction(&self) -> f64 {
        self.active_fraction
    }

    /// Human-readable label of the current step (or status when finished/failed).
    pub fn active_label(&self) -> &str {
        match &self.state {
            ProgressState::Running => self
                .segments
                .get(self.active_index)
                .map_or("Working", |seg| seg.label.as_str()),
            ProgressState::VerifiedDone => "Verified and complete",
            ProgressState::Failed(msg) => msg.as_str(),
        }
    }

    /// Current overall percentage in `[0.0, 100.0]`.
    ///
    /// Strictly monotonic; capped at `<= 99.0` while running or failed, and reaches `100.0` only
    /// in [`ProgressState::VerifiedDone`].
    pub fn percent(&self) -> f64 {
        self.high_water_percent
    }

    /// Integer percentage for display: `0..=99` while running/failed, `100` only when verified.
    pub fn percent_int(&self) -> u8 {
        match self.state {
            ProgressState::VerifiedDone => 100,
            ProgressState::Running | ProgressState::Failed(_) => {
                (self.high_water_percent.floor().clamp(0.0, 99.0)) as u8
            }
        }
    }

    /// Advance to segment `index`, marking earlier segments complete. Never moves backwards.
    pub fn set_active_segment(&mut self, index: usize) {
        if self.state != ProgressState::Running || self.segments.is_empty() {
            return;
        }
        let target = index.min(self.segments.len() - 1);
        if target <= self.active_index {
            return;
        }
        self.completed_count = self.completed_count.max(target);
        self.active_index = target;
        self.active_fraction = 0.0;
        self.recompute();
    }

    /// Advance to the segment with `id` if it is at or after the current active segment.
    pub fn set_segment_by_id(&mut self, id: &str) -> bool {
        if let Some(idx) = self.segments.iter().position(|seg| seg.id == id) {
            if idx > self.active_index {
                self.set_active_segment(idx);
            }
            return true;
        }
        false
    }

    /// Update the active segment's completion fraction in `[0.0, 1.0]`. Strictly monotonic.
    pub fn update_fraction(&mut self, fraction: f64) {
        if self.state != ProgressState::Running || self.segments.is_empty() {
            return;
        }
        let clamped = if fraction.is_finite() {
            fraction.clamp(0.0, 1.0)
        } else {
            return;
        };
        if clamped > self.active_fraction {
            self.active_fraction = clamped;
            self.recompute();
        }
    }

    /// Update the active segment from observed completed bytes.
    ///
    /// Linear up to 95% of `bytes_weight`; beyond that (including when bytes exceed the initial
    /// estimate), advances smoothly and asymptotically toward `0.999` inside the active segment's
    /// own slice, never borrowing weight from later segments.
    pub fn update_bytes(&mut self, completed_bytes: u64) {
        if self.state != ProgressState::Running {
            return;
        }
        let Some(seg) = self.segments.get(self.active_index) else {
            return;
        };
        let expected = seg.bytes_weight.max(1) as f64;
        let ratio = (completed_bytes as f64) / expected;
        let frac = if ratio <= 0.95 {
            ratio.max(0.0)
        } else {
            let excess = ratio - 0.95;
            0.95 + 0.049 * (excess / (0.049 + excess))
        };
        self.update_fraction(frac);
    }

    /// Mark the active segment complete and move to the next segment if one exists.
    pub fn complete_active_segment(&mut self) {
        if self.state != ProgressState::Running || self.segments.is_empty() {
            return;
        }
        self.active_fraction = 1.0;
        self.completed_count = self.completed_count.max(self.active_index + 1);
        if self.active_index + 1 < self.segments.len() {
            self.active_index += 1;
            self.active_fraction = 0.0;
        }
        self.recompute();
    }

    /// Mark verification complete and transition to `100.0%` (`VerifiedDone`).
    ///
    /// Has no effect if the run has already failed.
    pub fn finish_verification(&mut self) {
        if self.state != ProgressState::Running {
            return;
        }
        self.completed_count = self.segments.len();
        if !self.segments.is_empty() {
            self.active_index = self.segments.len() - 1;
            self.active_fraction = 1.0;
        }
        self.high_water_percent = 100.0;
        self.state = ProgressState::VerifiedDone;
    }

    /// Freeze progress strictly below `100.0%` in [`ProgressState::Failed`].
    pub fn fail(&mut self, message: impl Into<String>) {
        if self.state != ProgressState::Running {
            return;
        }
        self.high_water_percent = self.high_water_percent.min(99.0);
        self.state = ProgressState::Failed(message.into());
    }

    /// Whether any verification segment has not yet been completed.
    pub fn has_unfinished_verification(&self) -> bool {
        self.state != ProgressState::VerifiedDone
            && self
                .segments
                .iter()
                .enumerate()
                .any(|(idx, seg)| seg.is_verification && idx >= self.completed_count)
    }

    fn recompute(&mut self) {
        if self.state != ProgressState::Running {
            return;
        }
        let completed_sum: f64 = self
            .normalized_weights
            .iter()
            .take(self.completed_count)
            .sum();
        let active_contrib = if self.active_index >= self.completed_count {
            self.normalized_weights
                .get(self.active_index)
                .copied()
                .unwrap_or(0.0)
                * self.active_fraction
        } else {
            0.0
        };
        // Never reach 100% while running (and strictly <= 99% until `finish_verification()`).
        let bounded = (completed_sum + active_contrib).clamp(0.0, 99.0);
        if bounded > self.high_water_percent {
            self.high_water_percent = bounded;
        }
    }
}

/// Height of the rounded progress track in points.
const BAR_HEIGHT: f32 = 10.0;

/// Paint the unified weighted progress bar using only theme tokens (no ETA text).
pub fn show_progress_bar(ui: &mut Ui, progress: &WeightedProgress, reduced_motion: bool) {
    let _ = reduced_motion;
    let t = theme::tokens_of(ui);
    let label = progress.active_label();
    let pct_int = progress.percent_int();
    let pct_text = format!("{pct_int}%");

    let (fill_colour, label_colour) = match progress.state() {
        ProgressState::Running => (t.accent, t.text),
        ProgressState::VerifiedDone => (t.success, t.text),
        ProgressState::Failed(_) => (t.danger, t.danger),
    };

    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = space::SM;
        ui.horizontal(|ui| {
            widgets::label(ui, label, Txt::Label, label_colour);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                widgets::label_line(ui, &pct_text, Txt::Label, t.text_strong);
            });
        });

        let w = ui.available_width().max(1.0);
        let (rect, resp) = ui.allocate_exact_size(vec2(w, BAR_HEIGHT), Sense::hover());
        let accessible = format!("{label}: {pct_text}");
        resp.widget_info(|| WidgetInfo::labeled(Role::ProgressIndicator, true, &accessible));

        if ui.is_rect_visible(rect) {
            let p = ui.painter();
            let rr = corner(t.r(radius::PILL));
            p.rect(
                rect,
                rr,
                t.well,
                Stroke::new(t.line, t.border),
                StrokeKind::Inside,
            );
            let frac = (progress.percent() as f32 / 100.0).clamp(0.0, 1.0);
            let fill_w = (rect.width() * frac).clamp(0.0, rect.width());
            if fill_w > 0.5 {
                let fill_rect = Rect::from_min_size(rect.min, vec2(fill_w, rect.height()));
                p.rect_filled(fill_rect, rr, fill_colour);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT as _, Queryable as _};

    fn sample_segments() -> Vec<SegmentSpec> {
        vec![
            SegmentSpec {
                id: "download".to_owned(),
                label: "Downloading packages".to_owned(),
                bytes_weight: 600,
                fixed_weight: 0.0,
                is_verification: false,
            },
            SegmentSpec {
                id: "install".to_owned(),
                label: "Installing packages".to_owned(),
                bytes_weight: 300,
                fixed_weight: 0.0,
                is_verification: false,
            },
            SegmentSpec {
                id: "verify".to_owned(),
                label: "Verifying system".to_owned(),
                bytes_weight: 0,
                fixed_weight: 100.0,
                is_verification: true,
            },
        ]
    }

    #[test]
    fn multi_segment_weights_normalize_to_100() {
        let p = WeightedProgress::new(sample_segments());
        let sum: f64 = p.normalized_weights().iter().sum();
        assert!((sum - 100.0).abs() < 1e-6);
        assert!((p.normalized_weights()[0] - 60.0).abs() < 1e-6);
        assert!((p.normalized_weights()[1] - 30.0).abs() < 1e-6);
        assert!((p.normalized_weights()[2] - 10.0).abs() < 1e-6);
    }

    #[test]
    fn bytes_exceeding_estimate_stay_monotonic_and_never_borrow_weight() {
        let mut p = WeightedProgress::new(sample_segments());
        let mut prev = p.percent();

        for bytes in [100, 300, 570, 600, 900, 2_000, 50_000] {
            p.update_bytes(bytes);
            let now = p.percent();
            assert!(now >= prev, "percent decreased: {now} < {prev}");
            assert!(
                now < 60.0,
                "segment 0 borrowed from later segments: {now} >= 60.0"
            );
            prev = now;
        }

        // Smaller byte reports must never reduce percent.
        p.update_bytes(50);
        assert_eq!(p.percent(), prev);
    }

    #[test]
    fn never_reaches_100_before_finish_verification() {
        let mut p = WeightedProgress::new(sample_segments());
        p.complete_active_segment(); // download -> 60%
        assert!((p.percent() - 60.0).abs() < 1e-6);

        p.complete_active_segment(); // install -> 90%
        assert!((p.percent() - 90.0).abs() < 1e-6);

        // Even at 100% of the verification segment, percent stays <= 99% until finish_verification().
        p.update_fraction(1.0);
        assert!(p.percent() <= 99.0);
        assert!(p.percent_int() <= 99);
        assert_eq!(*p.state(), ProgressState::Running);

        p.finish_verification();
        assert_eq!(p.percent(), 100.0);
        assert_eq!(p.percent_int(), 100);
        assert_eq!(*p.state(), ProgressState::VerifiedDone);
    }

    #[test]
    fn fail_freezes_progress_strictly_below_100() {
        let mut p = WeightedProgress::new(sample_segments());
        p.update_bytes(300);
        let at_fail = p.percent();
        assert!(at_fail > 0.0 && at_fail < 100.0);

        p.fail("Package check failed");
        assert_eq!(
            *p.state(),
            ProgressState::Failed("Package check failed".to_owned())
        );
        assert_eq!(p.percent(), at_fail);
        assert!(p.percent() < 100.0);

        // Subsequent updates or finish_verification must not change failed state.
        p.complete_active_segment();
        p.finish_verification();
        assert_eq!(p.percent(), at_fail);
        assert!(matches!(p.state(), ProgressState::Failed(_)));
    }

    #[test]
    fn verification_only_single_segment_works() {
        let mut p = WeightedProgress::new(vec![SegmentSpec {
            id: "verify".to_owned(),
            label: "Verifying boot files".to_owned(),
            bytes_weight: 0,
            fixed_weight: 1.0,
            is_verification: true,
        }]);
        assert_eq!(p.percent(), 0.0);
        p.update_fraction(0.5);
        assert!((p.percent() - 50.0).abs() < 1e-6);
        p.update_fraction(1.0);
        assert!(p.percent() <= 99.0);
        p.finish_verification();
        assert_eq!(p.percent(), 100.0);
        assert_eq!(*p.state(), ProgressState::VerifiedDone);
    }

    #[test]
    fn progress_bar_renders_with_accessible_label_and_no_eta() {
        let mut p = WeightedProgress::new(sample_segments());
        p.update_bytes(300); // 30%

        let mut h = Harness::builder().with_size([500.0, 120.0]).build_ui(|ui| {
            show_progress_bar(ui, &p, true);
        });
        h.step();

        let indicator = h
            .root()
            .children_recursive()
            .find(|n| n.accesskit_node().role() == Role::ProgressIndicator)
            .expect("progress indicator node");
        assert_eq!(
            indicator.accesskit_node().label().as_deref(),
            Some("Downloading packages: 30%")
        );
        assert!(h.query_by_label("30%").is_some());
        assert!(!h.ctx.has_requested_repaint());
    }
}
