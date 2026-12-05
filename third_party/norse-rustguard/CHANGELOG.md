# Changelog

All notable changes to Norse RustGuard are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> Draft: nothing has been published yet. The first release will be `0.1.0-alpha`; until then the
> version in `Cargo.toml` stays `0.0.1`, so a build from the repository is never mistaken for it.

## [Unreleased]

Nothing yet.

## [0.1.0-alpha] - not released yet

The first version.

### Added

- **Guard and features.** `init!()` and `builder!()`; `GuardBuilder` with profiles (`Cli`,
  `Desktop`, `Service`, and `Helper` for small helper processes: no threads, and it never removes
  what its main program keeps in a shared log), `start()`, `try_start()` and `start_detached()`; a
  process default for libraries (`Guard::current()`) and `as_application()`; features with a
  one-sentence explanation and the states `On`, `Reduced`, `Paused` and `Off`; `run` and `try_run`
  that catch panics; essential features; the `RUSTGUARD` environment variable, which can only make
  things stricter.
- **Breakers and the crash journal.** `Breaker` with `off_for_session`, `retry_after`,
  `trips_after`, `reenable` and `remember_crashes`; `enter_native()` markers that start a feature
  switched off after a crash in native code; `journal::forgive` and `Guard::forgive_pid` for ending
  another instance on purpose.
- **Resources.** Budgets on memory, processor time, threads, open files, reserved memory and values
  of the program's own; ladders of reduced modes; `reserve()` before large allocations; memory
  pressure of the computer (free memory, pressure stall information, cgroup v2) in four levels;
  hysteresis; a sampler thread only when a budget needs it; watched threads (`spawn`,
  `spawn_watched`, `StallGuard`, `Heartbeat`).
- **Checks.** The `Check` trait; guards that may hold or veto and checks that only give notes;
  facts with their source and requirements on them (`Require`).
- **The log.** One JSON object per line (format `v` 1) in `$XDG_STATE_HOME/<app>/rustguard.log`;
  important records written at once (after the records queued before them, so the file keeps the
  order in which they were made), others through a bounded queue; size and age limits per
  profile (`LogConfig::limits_of` borrows another profile's); shared by several processes;
  redaction of home folders, user and host names (as whole words); `sensitive()` and `Redactor`; `write`,
  `write_now` and record builders.
- **Self-description.** `describe()` and `doctor()`, with doctor warnings on stderr in debug builds.
- **Command line and bug reports.** `cli::handle` with `--rustguard-log`, `--rustguard-report`,
  `--rustguard-features`, `--rustguard-doctor`, `--rustguard-version` and `--rustguard-help`,
  optional short names; `Guard::report()` saves a redacted plain-text report under 60 000
  characters; nothing is ever sent.
- **Optional Cargo features.** `tracing` (a layer for warnings and errors of every crate), `log`
  (a bridge for `log`), `clap` (`cli::Args`), `testkit` (a fake system for tests).
- **Conformance fixtures** in `conformance/` for the log format and the verdict rules.
- **Documentation.** A guide (`docs/guide/`), a cookbook (`docs/cookbook/`), and an example for every
  public type and function.

### Fixed

Found in testing before the first release:

- **Redaction of a user name between hyphens.** A hyphen now ends a word, like `.`, `/`, `:`, `=` or
  a space, so the user name inside a folder such as `/tmp/-home-<name>-project/` or in
  `<name>-photos` is replaced; before, it reached the log and a bug report's `Log:` line. Letters,
  digits and `_` still belong to a word (`<name>s` is left alone). The same rule applies to the host
  name. Two lines were added to the conformance fixture (`word_rule` in `expected.json`).
  `--rustguard-report` now prints the report's real path (only the home folder shortened to `~`),
  so it can be opened; the report itself stays redacted.
- **The panic hook and the log lock.** A panic in the middle of a write (or the crash journal's
  marker) on the same thread made the hook wait for a lock its own thread held, and a thread stuck
  holding the log made it wait as long. The hook now waits at most 0.1 s, never for its own thread,
  and then appends its record without the lock. A lock left poisoned by a panic no longer stops
  later records from being written.
