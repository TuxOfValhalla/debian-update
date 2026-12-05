# Vendored: Norse RustGuard

## In debian-update

debian-update builds NorseRustGuard from this copy (D11, 2026-11-21, `docs/PROJECT_PLAN_2.0.md` §3.1–3.2).

| | |
|---|---|
| Copied from | fedora-update's vendored copy, `third_party/norse-rustguard/` at fedora-update commit `5c5cd5a` (2026-11-12), the newest commit that touches it. The fedora-update tree was clean there when copied. |
| Why that copy | It is upstream 0.0.1 plus V-1 to V-8 below (instance scopes, durable holds, the program's own doctor findings). The NorseRustGuard repository (`13_NorseRustGuard`) still has none of them and no commits. |
| Copied | 2026-11-21 |
| Content hash | `sha256:4a90d1e82c8a81dd96ca19de270447b605466b3409e6133de2ac46bb93dad7a8` (the command under "How the hash is made", run in this folder; byte-identical to fedora-update's copy) |
| Licence | MIT OR Apache-2.0, unchanged. debian-update itself is GPL-3.0-or-later. |

How it is built here: the same as in fedora-update (below), with debian-update's names. The root
`Cargo.toml` excludes `third_party/`, depends on the crates by path, and only
`crates/debian-update-core/src/guard.rs` names the crate (`crates/debian-update-core/tests/guard_boundary.rs`).
The vendored suite runs with `tools/container/sid.sh sh -c 'cd third_party/norse-rustguard && cargo test --workspace'`.

Local changes in debian-update:

| Id | File | Change | Why |
|---|---|---|---|
| V-9 | `VENDORED.md` | Added this section | Records where debian-update's copy came from. Everything below it is fedora-update's record, kept unchanged so V-1 to V-8 stay traceable. |

---

fedora-update builds NorseRustGuard from this copy (decision B1, 2026-11-11, `docs/MIGRATION_PLAN.md`).
It is a path dependency of the workspace, so Copr can build offline from git without a published crate.

## Source

| | |
|---|---|
| Project | Norse RustGuard (`norse-rustguard` 0.0.1, `norse-rustguard-desktop` 0.0.1), by Norse Software |
| Source | the NorseRustGuard repository (upstream URL in its `Cargo.toml`: `https://github.com/TuxOfValhalla/norse-rustguard`) |
| Commit | none: the source repository had no commits when it was copied |
| Copied | 2026-11-11 (newest source file dated 2026-11-02) |
| Licence | MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`, kept unchanged here and in each crate) |
| Content hash | `sha256:455b1fece6e0823406bac93ae5de4d383e04c6581f016233088c912fbec54c09` |

### What was copied (94 files)

From the source repository root, without `target/`:

- `crates/norse-rustguard/` (sources, tests, examples, licence files)
- `crates/norse-rustguard-desktop/`
- `conformance/` (the log-format fixture the integration tests read as `../../conformance`)
- `Cargo.toml` (the workspace root the crates inherit `version`, `edition`, `license`, lints from), `Cargo.lock`
- `README.md` (the crate's `readme = "../../README.md"`), `CHANGELOG.md`, `LICENSE-MIT`, `LICENSE-APACHE`
- `rustfmt.toml`, `.cargo/config.toml` (sets `--cfg rustguard_repo_tests` so the full unit tests run here)

Not copied: `crates/alloc-check`, `crates/doc-check` (repository tools), `docs/`, `tools/`, `branding/`,
`.github/`, and the private planning files.

### How the hash is made

Run in the source repository root:

```sh
{ find crates/norse-rustguard crates/norse-rustguard-desktop conformance -path '*/target' -prune -o -type f -print
  printf '%s\n' Cargo.toml Cargo.lock README.md CHANGELOG.md LICENSE-MIT LICENSE-APACHE rustfmt.toml .cargo/config.toml
} | LC_ALL=C sort | xargs -d '\n' sha256sum | sha256sum
```

That is the sha256 of the sorted `sha256sum` list (hash and relative path per file). The same command
in this folder gives a different hash because of the local changes below; undo them to compare.

## How it is built here

- The fedora-update workspace excludes `third_party/` (`exclude = ["third_party"]` in the root
  `Cargo.toml`). This folder stays its own small workspace, so the crate manifests are unchanged and
  still inherit from `Cargo.toml` here.
- fedora-update depends on it by path (`[workspace.dependencies]` in the root `Cargo.toml`), and only
  `fedora-update-core::guard` uses it (enforced by `crates/fedora-update-core/tests/guard_boundary.rs`).
- None of its optional Cargo features (`tracing`, `log`, `clap`, `peercred`) are enabled, so it adds no
  crates to fedora-update's `Cargo.lock`. `testkit` is enabled only for fedora-update's tests.
- Its own test suite runs from this folder:
  `cd third_party/norse-rustguard && cargo test --workspace` (green on 2026-11-12 with V-4 to V-8, CI runs it too).

## Local changes

Each change has an id, so it can be carried back to the NorseRustGuard repository later
(`docs/rustguard-requests.md`).

| Id | File | Change | Why |
|---|---|---|---|
| V-1 | `Cargo.toml` | `members` lists only `crates/norse-rustguard` and `crates/norse-rustguard-desktop` (a comment says so) | `crates/alloc-check` and `crates/doc-check` are repository tools and were not vendored; the workspace would not load with them listed. |
| V-2 | `Cargo.lock` | Cargo removed the entries of `norse-rustguard-alloc-check` and `norse-rustguard-doc-check` | Follows from V-1 (written by the first `cargo test` here). No version changed. |
| V-3 | `VENDORED.md` | Added (this file) | Records source, hash and changes. |
| V-4 | `crates/norse-rustguard/src/verdict.rs`, `src/lib.rs` | **G2, dynamic scopes** (2026-11-12): `Scope::Instance(Instance)` and `Scope::instance(group, id)` (`kernel:<release>`); `Instance::parse` (strict), `group()`, `id()`; `MAX_INSTANCE_GROUP` (64), `MAX_INSTANCE_ID` (128); only plain ASCII (`a-z 0-9 _ . -` for the group, `A-Z a-z 0-9 _ . + ~ ^ -` for the id), anything else becomes `_` in `Scope::instance` and is refused by `parse`. `Scope::group("kernel")` also matches `kernel:<id>`. **API changes:** `Scope` is no longer `Copy` (it is `Clone`); `Scope::as_str` returns `&str` borrowed from the scope (was `&'static str`); `held_scopes` and `EventReport::held_scopes` return `Vec<&str>` borrowed from the holds. `Instance` is exported. | fedora-update holds one kernel (`docs/rustguard-requests.md` G2, decision T-01). |
| V-5 | `crates/norse-rustguard/src/holds.rs` (new), `src/lib.rs` | **G3, durable holds** (2026-11-12): `HoldStore` and `DurableHold` (scope, reason, `since`, `checked`; `age(now)`), `hold` (keeps `since`), `release`, `reevaluate(now, still_held)` (never released by time), `instances(group)`; JSON file `{"format":"norse-rustguard.holds","version":1,"holds":[...]}` through the crate's own `json` module (no new dependency). File safety as in `recorder/file.rs`: a missing file is an empty store; anything else must be a regular, singly linked file whose owner is in the given list (`trusted_owners()`: root and the effective user), not group/other-writable, at most 64 KiB, the same inode after opening; otherwise an error (`PermissionDenied`, or `InvalidData` for any other format: fail closed, never "empty"). At most 64 holds, reasons ≤ 300 characters without control characters. `save(path, mode)`: `O_CREAT\|O_EXCL` temporary file in the same folder, the mode without group/other write bits, fsync, rename (a planted link is replaced, never followed), fsync of the folder. Unit tests in `holds.rs` (age, re-evaluation, symlink, hard link, other owner, writable by others, folder, size, eleven corrupt forms, bounds, strict instance names). | fedora-update keeps a failed kernel bake across runs (`docs/rustguard-requests.md` G3, decision T-01). |
| V-6 | `crates/norse-rustguard/src/core_tests.rs` | `[self.2]` became `[self.2.clone()]` in one test | Follows from V-4 (`Scope` is no longer `Copy`). |
| V-7 | `crates/norse-rustguard/src/guard.rs`, `src/builder.rs`, `src/doctor.rs` | **The program's own doctor findings** (2026-11-12): `Guard::set_finding(key, level, sentence, fix)` and `Guard::clear_finding(key)`. Kept by key (setting a key again replaces it), shown by `Guard::doctor()` after RustGuard's own findings, so also by `--rustguard-doctor` and in the report's `--- doctor ---`. Nothing is logged; a no-op guard ignores them. New field `Inner::app_findings`. Additive: no existing signature changed. Doctest in `guard.rs`. | fedora-update shows the durable kernel holds and a `/boot` that cannot take a startup image in `--rustguard-doctor` (A9). Facts alone appear only in the report. |
| V-8 | `conformance/verdicts.json`, `conformance/README.md`, `crates/norse-rustguard/tests/conformance.rs` | **Instance scope cases** (2026-11-12): `scope_cases` S6-S13 for `kernel:<release>`: exact holding (S6-S8), aggregation (S9), a group scope matching its instances and not look-alikes (S10), an instance matching only itself (S11), which names a reader accepts and refuses (S12), and the writer's `_` replacement (S13). The test reads `group:id` as `Scope::Instance` (`Instance::parse`) and runs the new case kinds (`scope` + `matches`/`does_not_match`, `parse_valid`/`parse_invalid`, `instance` + `as_str`). The README describes the instance names. S1-S5 are unchanged. | So the G2 format is part of the shared contract and can be taken back to `13_NorseRustGuard` with its cases. |

Only the files named in V-4 to V-8 differ from the source. G1 and G4–G8 from
`docs/rustguard-requests.md` are not implemented here.

## Incompatible API changes (to carry back upstream)

These are breaking changes against the published `norse-rustguard` 0.0.1 API. A program written for the
original crate can fail to compile against this copy. They must go back to `13_NorseRustGuard` as a
**new minor version** (0.1.0 under Cargo's 0.x rules), with a CHANGELOG entry, not as a patch.

| Id | Before (upstream 0.0.1) | Now (this copy) | What breaks | Migration |
|---|---|---|---|---|
| V-4a | `Scope` is `Copy` | `Scope` is only `Clone` (`Scope::Instance` owns a `Box<str>`) | Code that uses a `Scope` after moving it (`[s, s]`, passing it by value twice, `*scope_ref`) | `.clone()` where a second copy is needed (V-6 is the one place in the crate itself) |
| V-4b | `Scope::as_str(&self) -> &'static str` | `Scope::as_str(&self) -> &str`, borrowed from the scope | Code that keeps the string beyond the scope (`let s: &'static str = scope.as_str();`, storing it in a `'static` struct) | Keep the `Scope`, or `to_string()` / `to_owned()` |
| V-4c | `held_scopes(...) -> Vec<&'static str>`, `EventReport::held_scopes() -> Vec<&'static str>` | `Vec<&str>` borrowed from the holds | Code that keeps the list after the holds or the report are dropped | Collect into `Vec<String>` |
| V-4d | `Scope` has two variants, `Feature` and `Group` | A third variant, `Scope::Instance(Instance)` | An exhaustive `match` on `Scope` outside the crate | Add an arm (the enum is not `#[non_exhaustive]`; upstream may want to make it so in the same release) |
| V-4e | `Scope::Group("kernel")` matched `kernel` and `kernel.<x>` | It also matches `kernel:<id>` | Only behaviour: a group hold now also covers its instances | Intended (a group hold covers every instance) |

V-5, V-7 and V-8 are additive (new types, new methods, new fixture cases) and break nothing.
