//! Read-only dpkg dependency and reverse-dependency index (D24).
//!
//! Parses `/var/lib/dpkg/status` via [`SysRoot`] into an in-memory [`NeedsIndex`] for querying:
//! - direct and transitive removal impact (handling OR-alternatives, virtual `Provides`, and cycles),
//! - essential / `Priority: required` protection chains,
//! - shortest `why_installed` dependency paths, and
//! - unreachable orphan packages (with or without `Recommends`).

use crate::sysroot::SysRoot;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;

/// Default system path of dpkg's installed-package status database.
pub const DPKG_STATUS_PATH: &str = "/var/lib/dpkg/status";

/// Upper bound on `/var/lib/dpkg/status` size when loaded from disk (64 MiB).
pub const MAX_STATUS_BYTES: u64 = 64 * 1024 * 1024;

/// One AND-clause of a Debian dependency field, holding one or more OR-alternatives (`a | b`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepClause {
    /// Normalized package names (version constraints, arch qualifiers, and build profiles stripped).
    pub alternatives: Vec<String>,
}

/// Metadata extracted for one installed package stanza from `/var/lib/dpkg/status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledMeta {
    /// Package name (`Package:`).
    pub name: String,
    /// Package architecture (`Architecture:`).
    pub arch: String,
    /// Installed version (`Version:`).
    pub version: String,
    /// Source package name (`Source:` without optional `(ver)` suffix; defaults to `name`).
    pub source: String,
    /// True when `Essential: yes`.
    pub essential: bool,
    /// Package priority (`Priority:`), e.g. `required`, `important`, `optional`.
    pub priority: Option<String>,
    /// Package section (`Section:`), e.g. `admin`, `libs`.
    pub section: Option<String>,
    /// Parsed `Pre-Depends:` clauses.
    pub pre_depends: Vec<DepClause>,
    /// Parsed `Depends:` clauses.
    pub depends: Vec<DepClause>,
    /// Parsed `Recommends:` clauses.
    pub recommends: Vec<DepClause>,
    /// Virtual package names from `Provides:` (version constraints stripped).
    pub provides: Vec<String>,
}

/// Read-only index of installed Debian packages and their dependency relationships.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NeedsIndex {
    packages: BTreeMap<String, InstalledMeta>,
    /// Virtual package name -> sorted, deduplicated list of installed packages that `Provide` it.
    providers: BTreeMap<String, Vec<String>>,
}

impl NeedsIndex {
    /// Parses the contents of a `/var/lib/dpkg/status` file into a [`NeedsIndex`].
    ///
    /// Only stanzas whose `Status:` third word is `installed` (such as `install ok installed` or
    /// `hold ok installed`) are included.
    pub fn parse_status(text: &str) -> NeedsIndex {
        let mut packages = BTreeMap::new();
        let mut stanza = RawStanza::default();

        for raw_line in text.lines() {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if line.trim().is_empty() {
                if let Some(meta) = stanza.take_installed() {
                    packages.insert(meta.name.clone(), meta);
                }
                continue;
            }
            if line.starts_with(' ') || line.starts_with('\t') {
                stanza.append_continuation(line);
            } else {
                stanza.start_field(line);
            }
        }
        if let Some(meta) = stanza.take_installed() {
            packages.insert(meta.name.clone(), meta);
        }

        let mut provider_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (pkg_name, meta) in &packages {
            for provided in &meta.provides {
                provider_sets
                    .entry(provided.clone())
                    .or_default()
                    .insert(pkg_name.clone());
            }
        }
        let providers = provider_sets
            .into_iter()
            .map(|(virt, set)| (virt, set.into_iter().collect()))
            .collect();

        NeedsIndex {
            packages,
            providers,
        }
    }

    /// Loads and parses `/var/lib/dpkg/status` under `root`.
    ///
    /// Rejects symlinks, non-regular files, and files exceeding [`MAX_STATUS_BYTES`].
    pub fn load(root: &SysRoot) -> Result<NeedsIndex, String> {
        let path = root.path(DPKG_STATUS_PATH);
        let sym_meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        if sym_meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to read symlinked dpkg status file: {}",
                path.display()
            ));
        }
        if !sym_meta.file_type().is_file() {
            return Err(format!(
                "dpkg status path is not a regular file: {}",
                path.display()
            ));
        }
        if sym_meta.len() > MAX_STATUS_BYTES {
            return Err(format!(
                "dpkg status file {} exceeds {} byte limit ({} bytes)",
                path.display(),
                MAX_STATUS_BYTES,
                sym_meta.len()
            ));
        }

        let file = File::open(&path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let file_meta = file
            .metadata()
            .map_err(|e| format!("cannot stat open {}: {e}", path.display()))?;
        if !file_meta.file_type().is_file() {
            return Err(format!(
                "dpkg status path is not a regular file: {}",
                path.display()
            ));
        }

        let mut buf = Vec::with_capacity(usize::try_from(file_meta.len()).unwrap_or(0));
        file.take(MAX_STATUS_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if (buf.len() as u64) > MAX_STATUS_BYTES {
            return Err(format!(
                "dpkg status file {} exceeds {} byte limit",
                path.display(),
                MAX_STATUS_BYTES
            ));
        }

        let text = String::from_utf8_lossy(&buf);
        Ok(Self::parse_status(&text))
    }

    /// Number of installed packages in the index.
    pub fn len(&self) -> usize {
        self.packages.len()
    }

    /// True when no installed packages are indexed.
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }

    /// Looks up metadata for an installed package by name.
    pub fn get(&self, pkg: &str) -> Option<&InstalledMeta> {
        self.packages.get(pkg)
    }

    /// Sorted names of installed packages (excluding `pkg`) that have at least one `Pre-Depends`
    /// or `Depends` clause which is currently satisfied and would become unsatisfied if `pkg`
    /// (along with its `Provides`) were removed.
    pub fn direct_dependents(&self, pkg: &str) -> Vec<String> {
        if !self.packages.contains_key(pkg) {
            return Vec::new();
        }
        let empty = BTreeSet::new();
        let mut removed = BTreeSet::new();
        removed.insert(pkg);

        let mut out = Vec::new();
        for (name, meta) in &self.packages {
            if name == pkg {
                continue;
            }
            if self.breaks_under(meta, &empty, &removed) {
                out.push(name.clone());
            }
        }
        out
    }

    /// Sorted names of installed packages (excluding `removing`) that break directly or
    /// transitively when removing all packages in `removing` simultaneously.
    ///
    /// Handles OR-alternatives (where removing all alternatives breaks a dependent) and cyclic
    /// dependencies via fixed-point propagation.
    pub fn transitive_impact(&self, removing: &[&str]) -> Vec<String> {
        let initial: BTreeSet<&str> = removing
            .iter()
            .copied()
            .filter(|p| self.packages.contains_key(*p))
            .collect();
        if initial.is_empty() {
            return Vec::new();
        }

        let empty = BTreeSet::new();
        let mut gone = initial.clone();

        loop {
            let mut newly_broken = Vec::new();
            for (name, meta) in &self.packages {
                if gone.contains(name.as_str()) {
                    continue;
                }
                if self.breaks_under(meta, &empty, &gone) {
                    newly_broken.push(name.as_str());
                }
            }
            if newly_broken.is_empty() {
                break;
            }
            gone.extend(newly_broken);
        }

        gone.into_iter()
            .filter(|name| !initial.contains(name))
            .map(str::to_owned)
            .collect()
    }

    /// True if `pkg` is `Essential: yes` or `Priority: required`, or if removing `pkg` would
    /// transitively break any `Essential` or `required` package.
    pub fn is_protected_by_essential(&self, pkg: &str) -> bool {
        let Some(meta) = self.packages.get(pkg) else {
            return false;
        };
        if is_essential_or_required(meta) {
            return true;
        }
        self.transitive_impact(&[pkg])
            .iter()
            .any(|dep| self.packages.get(dep).is_some_and(is_essential_or_required))
    }

    /// Deterministic BFS shortest dependency chain `[root, ..., pkg]` from an essential/required
    /// or `manual` package down to `pkg`.
    ///
    /// Returns `Some(vec![pkg.to_owned()])` when `pkg` is itself essential, required, or manual,
    /// and `None` when `pkg` is not installed or is unreachable (orphaned).
    pub fn why_installed(&self, pkg: &str, manual: &BTreeSet<String>) -> Option<Vec<String>> {
        let target_meta = self.packages.get(pkg)?;
        if is_root(target_meta, manual) {
            return Some(vec![pkg.to_owned()]);
        }

        let mut queue: VecDeque<&str> = VecDeque::new();
        let mut parent: BTreeMap<&str, Option<&str>> = BTreeMap::new();

        for (name, meta) in &self.packages {
            if is_root(meta, manual) {
                parent.insert(name.as_str(), None);
                queue.push_back(name.as_str());
            }
        }

        while let Some(curr) = queue.pop_front() {
            let Some(meta) = self.packages.get(curr) else {
                continue;
            };
            let neighbors = self.installed_targets(meta, false);
            for next in neighbors {
                if parent.contains_key(next) {
                    continue;
                }
                parent.insert(next, Some(curr));
                if next == pkg {
                    let mut chain = Vec::new();
                    let mut node = Some(next);
                    while let Some(n) = node {
                        chain.push(n.to_owned());
                        node = parent.get(n).copied().flatten();
                    }
                    chain.reverse();
                    return Some(chain);
                }
                queue.push_back(next);
            }
        }

        None
    }

    /// Sorted names of installed packages not reachable via `Pre-Depends`/`Depends` (and
    /// `Recommends` when `keep_recommended` is true) from essential/required or `manual` packages.
    pub fn orphans(&self, manual: &BTreeSet<String>, keep_recommended: bool) -> Vec<String> {
        let mut reachable: BTreeSet<&str> = BTreeSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();

        for (name, meta) in &self.packages {
            if is_root(meta, manual) {
                reachable.insert(name.as_str());
                queue.push_back(name.as_str());
            }
        }

        while let Some(curr) = queue.pop_front() {
            let Some(meta) = self.packages.get(curr) else {
                continue;
            };
            for next in self.installed_targets(meta, keep_recommended) {
                if reachable.insert(next) {
                    queue.push_back(next);
                }
            }
        }

        self.packages
            .keys()
            .filter(|name| !reachable.contains(name.as_str()))
            .cloned()
            .collect()
    }

    fn is_clause_satisfied(&self, clause: &DepClause, removed: &BTreeSet<&str>) -> bool {
        clause.alternatives.iter().any(|alt| {
            let direct = self.packages.contains_key(alt) && !removed.contains(alt.as_str());
            if direct {
                return true;
            }
            self.providers
                .get(alt)
                .is_some_and(|provs| provs.iter().any(|p| !removed.contains(p.as_str())))
        })
    }

    fn breaks_under(
        &self,
        meta: &InstalledMeta,
        baseline: &BTreeSet<&str>,
        removed: &BTreeSet<&str>,
    ) -> bool {
        meta.pre_depends
            .iter()
            .chain(meta.depends.iter())
            .any(|clause| {
                self.is_clause_satisfied(clause, baseline)
                    && !self.is_clause_satisfied(clause, removed)
            })
    }

    /// Sorted set of installed package names referenced by `meta`'s dependency clauses (directly
    /// or via `Provides`).
    fn installed_targets(&self, meta: &InstalledMeta, include_recommends: bool) -> BTreeSet<&str> {
        let mut targets = BTreeSet::new();
        let extra = if include_recommends {
            meta.recommends.as_slice()
        } else {
            &[]
        };
        for clause in meta
            .pre_depends
            .iter()
            .chain(meta.depends.iter())
            .chain(extra.iter())
        {
            for alt in &clause.alternatives {
                if let Some((key, _)) = self.packages.get_key_value(alt) {
                    targets.insert(key.as_str());
                }
                if let Some(provs) = self.providers.get(alt) {
                    for p in provs {
                        targets.insert(p.as_str());
                    }
                }
            }
        }
        targets
    }
}

fn is_essential_or_required(meta: &InstalledMeta) -> bool {
    meta.essential
        || meta
            .priority
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("required"))
}

fn is_root(meta: &InstalledMeta, manual: &BTreeSet<String>) -> bool {
    is_essential_or_required(meta) || manual.contains(&meta.name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActiveField {
    Package,
    Status,
    Architecture,
    Version,
    Source,
    Priority,
    Essential,
    Section,
    PreDepends,
    Depends,
    Recommends,
    Provides,
}

#[derive(Default)]
struct RawStanza {
    active: Option<ActiveField>,
    package: String,
    status: String,
    arch: String,
    version: String,
    source: String,
    priority: String,
    essential: String,
    section: String,
    pre_depends: String,
    depends: String,
    recommends: String,
    provides: String,
}

impl RawStanza {
    fn start_field(&mut self, line: &str) {
        let Some((key, value)) = line.split_once(':') else {
            self.active = None;
            return;
        };
        let key = key.trim();
        let val = value.trim();
        let field = if key.eq_ignore_ascii_case("Package") {
            Some(ActiveField::Package)
        } else if key.eq_ignore_ascii_case("Status") {
            Some(ActiveField::Status)
        } else if key.eq_ignore_ascii_case("Architecture") {
            Some(ActiveField::Architecture)
        } else if key.eq_ignore_ascii_case("Version") {
            Some(ActiveField::Version)
        } else if key.eq_ignore_ascii_case("Source") {
            Some(ActiveField::Source)
        } else if key.eq_ignore_ascii_case("Priority") {
            Some(ActiveField::Priority)
        } else if key.eq_ignore_ascii_case("Essential") {
            Some(ActiveField::Essential)
        } else if key.eq_ignore_ascii_case("Section") {
            Some(ActiveField::Section)
        } else if key.eq_ignore_ascii_case("Pre-Depends") {
            Some(ActiveField::PreDepends)
        } else if key.eq_ignore_ascii_case("Depends") {
            Some(ActiveField::Depends)
        } else if key.eq_ignore_ascii_case("Recommends") {
            Some(ActiveField::Recommends)
        } else if key.eq_ignore_ascii_case("Provides") {
            Some(ActiveField::Provides)
        } else {
            None
        };
        self.active = field;
        if let Some(f) = field {
            let slot = self.slot_mut(f);
            slot.clear();
            slot.push_str(val);
        }
    }

    fn append_continuation(&mut self, line: &str) {
        let Some(f) = self.active else {
            return;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        let slot = self.slot_mut(f);
        if !slot.is_empty() {
            slot.push(' ');
        }
        slot.push_str(trimmed);
    }

    fn slot_mut(&mut self, field: ActiveField) -> &mut String {
        match field {
            ActiveField::Package => &mut self.package,
            ActiveField::Status => &mut self.status,
            ActiveField::Architecture => &mut self.arch,
            ActiveField::Version => &mut self.version,
            ActiveField::Source => &mut self.source,
            ActiveField::Priority => &mut self.priority,
            ActiveField::Essential => &mut self.essential,
            ActiveField::Section => &mut self.section,
            ActiveField::PreDepends => &mut self.pre_depends,
            ActiveField::Depends => &mut self.depends,
            ActiveField::Recommends => &mut self.recommends,
            ActiveField::Provides => &mut self.provides,
        }
    }

    fn take_installed(&mut self) -> Option<InstalledMeta> {
        let stanza = std::mem::take(self);
        let name = stanza.package.trim();
        if name.is_empty() {
            return None;
        }
        let third_word = stanza.status.split_whitespace().nth(2);
        if third_word != Some("installed") {
            return None;
        }

        let source = parse_source_name(&stanza.source, name);
        let essential = stanza.essential.trim().eq_ignore_ascii_case("yes");
        let priority = non_empty_trimmed(&stanza.priority);
        let section = non_empty_trimmed(&stanza.section);

        Some(InstalledMeta {
            name: name.to_owned(),
            arch: stanza.arch.trim().to_owned(),
            version: stanza.version.trim().to_owned(),
            source,
            essential,
            priority,
            section,
            pre_depends: parse_dep_clauses(&stanza.pre_depends),
            depends: parse_dep_clauses(&stanza.depends),
            recommends: parse_dep_clauses(&stanza.recommends),
            provides: parse_provides(&stanza.provides),
        })
    }
}

fn non_empty_trimmed(s: &str) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

fn parse_source_name(raw: &str, fallback_pkg: &str) -> String {
    let before_ver = raw.split('(').next().unwrap_or("").trim();
    if before_ver.is_empty() {
        fallback_pkg.to_owned()
    } else {
        before_ver.to_owned()
    }
}

/// Extracts the bare Debian package name from a single dependency or provides item.
///
/// Strips version constraints `(...)`, build-profile/arch restrictions `<...>` / `[...]`,
/// and `:arch` qualifiers (`:any`, `:native`, `:amd64`).
fn normalize_pkg_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let head = trimmed
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '(' | '<' | '['))
        .next()
        .unwrap_or("");
    let bare = head.split(':').next().unwrap_or("").trim();
    (!bare.is_empty()).then(|| bare.to_owned())
}

fn parse_dep_clauses(raw: &str) -> Vec<DepClause> {
    let mut clauses = Vec::new();
    for part in raw.split(',') {
        let mut alternatives = Vec::new();
        for alt in part.split('|') {
            if let Some(pkg) = normalize_pkg_token(alt)
                && !alternatives.contains(&pkg)
            {
                alternatives.push(pkg);
            }
        }
        if !alternatives.is_empty() {
            clauses.push(DepClause { alternatives });
        }
    }
    clauses
}

fn parse_provides(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        if let Some(pkg) = normalize_pkg_token(part)
            && !out.contains(&pkg)
        {
            out.push(pkg);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TempDir;

    fn manual_set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    const SAMPLE_STATUS: &str = "\
Package: base-files
Essential: yes
Status: install ok installed
Priority: required
Section: admin
Architecture: amd64
Version: 13.6
Description: Debian base system miscellaneous files
 This package contains the basic filesystem hierarchy.
 Depends: should-be-ignored-in-description
 .
 Another paragraph.

Package: libc6
Status: install ok installed
Priority: required
Section: libs
Source: glibc (2.40-4)
Architecture: amd64
Version: 2.40-4
Depends: libgcc-s1

Package: libgcc-s1
Status: install ok installed
Priority: optional
Section: libs
Source: gcc-14
Architecture: amd64
Version: 14.2.0-12

Package: old-removed
Status: deinstall ok config-files
Priority: optional
Architecture: amd64
Version: 1.0-1
Depends: libc6

Package: postfix
Status: hold ok installed
Priority: optional
Section: mail
Architecture: amd64
Version: 3.9.1-1
Pre-Depends: libc6 (>= 2.38)
Depends: libssl3t64 (>= 3.0.0),
 python3:any (>= 3.11) <!nocheck>
Provides: mail-transport-agent (= 3.9.1-1), default-mta

Package: libssl3t64
Status: install ok installed
Priority: optional
Section: libs
Architecture: amd64
Version: 3.4.0-2
Depends: libc6 (>= 2.38)

Package: python3
Status: install ok installed
Priority: standard
Section: python
Architecture: amd64
Version: 3.12.8-1
Depends: libc6 (>= 2.38)

Package: bsd-mailx
Status: install ok installed
Priority: optional
Section: mail
Architecture: amd64
Version: 8.1.2-0.20220412cvs-1
Depends: default-mta | mail-transport-agent,
 libc6 (>= 2.34)
Recommends: doc-helper

Package: doc-helper
Status: install ok installed
Priority: optional
Section: doc
Architecture: all
Version: 1.0
";

    #[test]
    fn parses_real_stanzas_skips_config_files_and_unfolds_lines() {
        let idx = NeedsIndex::parse_status(SAMPLE_STATUS);
        assert_eq!(idx.len(), 8);
        assert!(!idx.is_empty());
        assert!(idx.get("old-removed").is_none());

        let base = idx.get("base-files").expect("base-files");
        assert!(base.essential);
        assert_eq!(base.priority.as_deref(), Some("required"));
        assert_eq!(base.section.as_deref(), Some("admin"));
        assert_eq!(base.source, "base-files");
        assert!(base.depends.is_empty());

        let libc = idx.get("libc6").expect("libc6");
        assert_eq!(libc.source, "glibc");
        assert_eq!(libc.priority.as_deref(), Some("required"));
        assert!(!libc.essential);

        let postfix = idx.get("postfix").expect("postfix (hold ok installed)");
        assert_eq!(
            postfix.pre_depends,
            vec![DepClause {
                alternatives: vec!["libc6".into()]
            }]
        );
        assert_eq!(
            postfix.depends,
            vec![
                DepClause {
                    alternatives: vec!["libssl3t64".into()]
                },
                DepClause {
                    alternatives: vec!["python3".into()]
                },
            ]
        );
        assert_eq!(
            postfix.provides,
            vec!["mail-transport-agent".to_owned(), "default-mta".to_owned()]
        );

        let mailx = idx.get("bsd-mailx").expect("bsd-mailx");
        assert_eq!(
            mailx.depends,
            vec![
                DepClause {
                    alternatives: vec!["default-mta".into(), "mail-transport-agent".into()]
                },
                DepClause {
                    alternatives: vec!["libc6".into()]
                },
            ]
        );
    }

    #[test]
    fn direct_dependents_and_transitive_impact_respect_or_clauses_and_provides() {
        let status = "\
Package: a
Status: install ok installed
Version: 1

Package: b
Status: install ok installed
Version: 1

Package: c
Status: install ok installed
Version: 1
Depends: a | b

Package: d
Status: install ok installed
Version: 1
Depends: c

Package: provider1
Status: install ok installed
Version: 1
Provides: virt (= 1.0)

Package: provider2
Status: install ok installed
Version: 1
Provides: virt

Package: consumer
Status: install ok installed
Version: 1
Depends: virt
";
        let idx = NeedsIndex::parse_status(status);

        // Removing only `a` leaves `b` satisfying `a | b`.
        assert!(idx.direct_dependents("a").is_empty());
        assert!(idx.transitive_impact(&["a"]).is_empty());

        // Removing both `a` and `b` breaks `c`, and transitively `d`.
        assert_eq!(idx.transitive_impact(&["a", "b"]), vec!["c", "d"]);

        // Virtual package with two providers: removing one is safe, removing both breaks consumer.
        assert!(idx.direct_dependents("provider1").is_empty());
        assert!(idx.transitive_impact(&["provider1"]).is_empty());
        assert_eq!(
            idx.transitive_impact(&["provider1", "provider2"]),
            vec!["consumer"]
        );

        // Single provider in SAMPLE_STATUS: removing postfix breaks bsd-mailx.
        let sample = NeedsIndex::parse_status(SAMPLE_STATUS);
        assert_eq!(sample.direct_dependents("postfix"), vec!["bsd-mailx"]);
    }

    #[test]
    fn handles_cyclic_dependencies_without_looping() {
        let status = "\
Package: x
Status: install ok installed
Version: 1
Depends: y

Package: y
Status: install ok installed
Version: 1
Depends: x

Package: z
Status: install ok installed
Version: 1
Depends: y
";
        let idx = NeedsIndex::parse_status(status);
        assert_eq!(idx.direct_dependents("x"), vec!["y"]);
        assert_eq!(idx.transitive_impact(&["x"]), vec!["y", "z"]);
        assert_eq!(idx.transitive_impact(&["y"]), vec!["x", "z"]);
        assert_eq!(
            idx.why_installed("x", &manual_set(&["z"])),
            Some(vec!["z".into(), "y".into(), "x".into()])
        );
        assert_eq!(idx.why_installed("x", &BTreeSet::new()), None);
        assert_eq!(idx.orphans(&BTreeSet::new(), false), vec!["x", "y", "z"]);
        assert!(idx.orphans(&manual_set(&["z"]), false).is_empty());
    }

    #[test]
    fn essential_protection_follows_transitive_dependents() {
        let idx = NeedsIndex::parse_status(SAMPLE_STATUS);
        // Directly essential / required.
        assert!(idx.is_protected_by_essential("base-files"));
        assert!(idx.is_protected_by_essential("libc6"));
        // libgcc-s1 is optional, but libc6 (Priority: required) depends on it.
        assert!(idx.is_protected_by_essential("libgcc-s1"));
        // Optional leaf / non-essential chain.
        assert!(!idx.is_protected_by_essential("postfix"));
        assert!(!idx.is_protected_by_essential("bsd-mailx"));
        assert!(!idx.is_protected_by_essential("not-installed"));
    }

    #[test]
    fn why_installed_and_orphans_with_and_without_recommends() {
        let idx = NeedsIndex::parse_status(SAMPLE_STATUS);
        let manual = manual_set(&["bsd-mailx"]);

        // Root itself returns singleton chain.
        assert_eq!(
            idx.why_installed("base-files", &manual),
            Some(vec!["base-files".into()])
        );
        assert_eq!(
            idx.why_installed("bsd-mailx", &manual),
            Some(vec!["bsd-mailx".into()])
        );
        // Transitive via virtual Provides: bsd-mailx -> postfix -> python3.
        assert_eq!(
            idx.why_installed("postfix", &manual),
            Some(vec!["bsd-mailx".into(), "postfix".into()])
        );
        assert_eq!(
            idx.why_installed("python3", &manual),
            Some(vec!["bsd-mailx".into(), "postfix".into(), "python3".into()])
        );
        // Reachable from required libc6.
        assert_eq!(
            idx.why_installed("libgcc-s1", &manual),
            Some(vec!["libc6".into(), "libgcc-s1".into()])
        );
        // Only recommended by bsd-mailx, not hard-depended.
        assert_eq!(idx.why_installed("doc-helper", &manual), None);
        assert_eq!(idx.why_installed("missing", &manual), None);

        // Orphans: without recommends, doc-helper is orphaned; with recommends, none are.
        assert_eq!(idx.orphans(&manual, false), vec!["doc-helper"]);
        assert!(idx.orphans(&manual, true).is_empty());
    }

    #[test]
    fn load_from_sysroot_tempdir_and_reject_symlink() {
        let tmp = TempDir::new("needs").expect("tmp");
        let root = SysRoot::at(tmp.path());

        // Missing file fails cleanly.
        assert!(NeedsIndex::load(&root).is_err());

        // Valid status file loads.
        let status_path = root.path(DPKG_STATUS_PATH);
        fs::create_dir_all(status_path.parent().expect("parent")).expect("mkdir");
        fs::write(&status_path, SAMPLE_STATUS).expect("write status");

        let loaded = NeedsIndex::load(&root).expect("load status");
        assert_eq!(loaded, NeedsIndex::parse_status(SAMPLE_STATUS));

        // Symlinked status file is rejected.
        let real_copy = tmp.path().join("real-status");
        fs::write(&real_copy, SAMPLE_STATUS).expect("write real copy");
        fs::remove_file(&status_path).expect("remove status");
        std::os::unix::fs::symlink(&real_copy, &status_path).expect("symlink");
        let err = NeedsIndex::load(&root).expect_err("symlink should fail");
        assert!(err.contains("symlink"), "unexpected error: {err}");
    }
}
