//! The `RUSTGUARD` environment variable. It can only make things stricter:
//!
//! * `RUSTGUARD=off`: RustGuard does nothing (every feature is on, no log, no hook), so a user can rule
//!   it out while looking for a problem;
//! * `RUSTGUARD="sound=off,capture.*=off"`: these features (or groups) start switched off.
//!
//! Anything else is ignored and reported by `doctor()`. Nothing can switch on what a guard switched off.

/// The parsed variable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Overrides {
    /// The raw value, when the variable was set.
    pub(crate) raw: Option<String>,
    pub(crate) all_off: bool,
    /// Feature ids or group patterns (`capture.*`) to switch off.
    pub(crate) off: Vec<String>,
    /// Parts that were not understood.
    pub(crate) ignored: Vec<String>,
}

impl Overrides {
    pub(crate) fn parse(raw: Option<String>) -> Self {
        let mut o = Overrides {
            raw: raw.clone(),
            ..Overrides::default()
        };
        let Some(raw) = raw else { return o };
        for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            if part.eq_ignore_ascii_case("off") {
                o.all_off = true;
                continue;
            }
            match part.split_once('=') {
                Some((id, v)) if v.trim().eq_ignore_ascii_case("off") && !id.trim().is_empty() => {
                    o.off.push(id.trim().to_string());
                }
                _ => o.ignored.push(part.to_string()),
            }
        }
        o
    }

    /// True when the variable switches `id` off.
    pub(crate) fn switches_off(&self, id: &'static str) -> bool {
        self.off.iter().any(|p| {
            if let Some(g) = p.strip_suffix(".*") {
                id == g || (id.starts_with(g) && id.as_bytes().get(g.len()) == Some(&b'.'))
            } else {
                p == id
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_off_lists_and_ignores_the_rest() {
        let o = Overrides::parse(Some(
            " sound=off , capture.*=OFF, ui.glass=on, weird ".into(),
        ));
        assert!(!o.all_off);
        assert!(o.switches_off("sound"));
        assert!(o.switches_off("capture.direct"));
        assert!(o.switches_off("capture"));
        assert!(!o.switches_off("capturex"));
        assert!(!o.switches_off("ui.glass"));
        assert_eq!(o.ignored, ["ui.glass=on", "weird"]);
        assert!(Overrides::parse(Some("off".into())).all_off);
        assert_eq!(Overrides::parse(None), Overrides::default());
    }
}
