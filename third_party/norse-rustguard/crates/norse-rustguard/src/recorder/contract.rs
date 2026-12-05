//! The shared log contract (format `v1`): the small, neutral list of contract categories. Categories
//! are open: a record keeps its category as written ([`Record::cat`](super::Record::cat)), and a
//! conforming reader maps every category outside this list to `SYSTEM` (see `conformance/README.md`).
//! There are no category aliases; matching is trimmed and case-insensitive.

/// The contract categories (the `Category` constants).
const CATEGORIES: &[&str] = &[
    "SYSTEM", "APP", "FEATURE", "PANIC", "MEMORY", "CPU", "THREAD", "ENV", "LIB", "CONFIG",
];

/// The contract category of a category text; anything else is `SYSTEM`.
pub(crate) fn category(s: &str) -> &'static str {
    let t = s.trim();
    CATEGORIES
        .iter()
        .find(|c| c.eq_ignore_ascii_case(t))
        .copied()
        .unwrap_or("SYSTEM")
}

#[cfg(test)]
mod tests {
    #[test]
    fn known_categories_are_kept_and_everything_else_is_system() {
        for c in super::CATEGORIES {
            assert_eq!(super::category(c), *c);
            assert_eq!(super::category(&format!(" {} ", c.to_lowercase())), *c);
        }
        for other in ["CAPTURE", "capture", "", "SYSTEMS", "BOOT"] {
            assert_eq!(super::category(other), "SYSTEM", "{other}");
        }
    }
}
