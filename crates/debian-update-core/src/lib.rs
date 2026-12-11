//! Shared core of debian-update 2.0 (`docs/PROJECT_PLAN_2.0.md` §3.1).
//!
//! * [`guard`]: the only module that talks to NorseRustGuard (vendored in
//!   `third_party/norse-rustguard/`). Everything else goes through it, so a change in the RustGuard
//!   API touches one file.
//! * [`runner`]: the [`CommandRunner`](runner::CommandRunner) seam. Production code never builds a
//!   `std::process::Command` itself; tests swap in the fixture-replaying
//!   [`FakeRunner`](testkit::FakeRunner).
//! * [`sysroot`]: where `/proc` and `/var/lib/dpkg` are read from, so tests can point it elsewhere.
//! * The apt/dpkg back end (D10): [`apt`] (simulations as the normal user, holds), [`dpkg`]
//!   (installed packages, audit, interrupted runs, lock holders) and [`debver`] (dpkg's version
//!   order). It only reads; nothing here installs or removes a package.
//! * The background check (D13): [`check`] (every part in its own guard feature), [`status`]
//!   (`status.json` schema v2, and reading a 1.0 file), [`statusfile`] (atomic 0644 write, 0755
//!   folder, run lock), [`flatpak`] and [`snap`] (report only).
//! * [`progress`] (D15): the run's progress as events (plain data) and the [`Sink`](progress::Sink)
//!   they go to. The terminal renderer lives in `debian-update-cli`; a GUI can use the same events.
//! * The terminal layer (D15): [`terminal`] (what the terminal can do: TTY, width, colour) and
//!   [`signals`] (Ctrl-C/TERM/HUP recorded and checked between steps, exit 130, and the dpkg Ctrl-C
//!   lock: `ISIG` off while apt/dpkg run in the foreground).
//! * The update run's core parts (D16): [`gates`] (the `*_OPEN` constants and drill mode, plan
//!   §3.4) and [`preflight`] (download size, free space, power, sleep inhibition, before dpkg).
//! * News and RC bugs before the install (D16a): [`listbugs`] (`apt-listbugs` before the download,
//!   bugs of the planned versions) and [`listchanges`] (`apt-listchanges` after it, NEWS.Debian as
//!   plain text), both read-only as the normal user, plus the environment that keeps their apt
//!   hooks quiet during the install.
//! * For the graphical window (P7): [`jsonl`] (the events as JSON lines, D85), [`statusfd`] (apt's
//!   `APT::Status-Fd` and dpkg's `--status-fd` into events with an overall percentage, D86) and
//!   [`debconf`] (spike S4: the other end of debconf's passthrough frontend).
//! * Service restarts and reboot advice (D18, D19): [`needrestart`] (`needrestart -b` and I91 open
//!   user apps with deleted libraries), [`kernel`] (running and installed kernels, procfs boot
//!   helpers) and [`reboot`] (whether a reboot or logout is advised, and why).
//! * Secure Boot and MOK signing (D17): [`secureboot`] (passive efivar check, keypair discovery,
//!   `mokutil` state) and [`mok`] (DKMS module scan and gated staged signing).
//! * Held-back package judgement (D22, D23): [`transitions`] (Debian `transitions` and `excuses`
//!   feeds with 6 h cache) and [`held`] (`held::judge` combining local holds/policy/simulations and
//!   upstream feeds).
//! * Software sources inspection (System): [`sources`] (read-only `.list` and deb822
//!   `.sources` parser and FrankenDebian/PPA/backports/firmware diagnostics).
//! * RustGuard plan evaluation and desktop guard (D20): [`plan`] (hold/veto decisions,
//!   desktop/display-manager/essential metapackage protection, drift fingerprint, and consent).
//! * Post-upgrade configuration files (D26): [`conffiles`] (read-only `/etc` scanner for
//!   `.dpkg-*`/`.ucf-*` artifacts, grouping, strict auth/secret redaction, and safe action plans).
//! * Dependency/needs index (D24): [`needs`] (read-only `/var/lib/dpkg/status` graph for
//!   reverse dependents, `Provides`, OR-alternatives, essential protection, and orphan/why queries).
//! * Footprint Guard (D25): [`footprint`] (read-only third-party `.deb` verification against
//!   forbidden system paths, `/usr`-merge aliases, and `dpkg-query -S` Debian ownership).
//! * System & desktop Doctor (D28): [`doctor`] (read-only health checks for
//!   dpkg, sound/session/display manager, NVIDIA `modeset`, `sudo` group, boot, and printing).
//! * Boot safety & GRUB lifeline (D29): [`grub`] (read-only `/etc/default/grub` + drop-in parser,
//!   `/boot/grub/grub.cfg` verification, and shell-injection-safe lifeline/drop-in builders).
//! * Safety without snapshots & package backups (D21, D21a, D63): [`txlog`] (optional snapper
//!   detection, JSONL transaction history, single-package downgrade plans, read-only repair
//!   assessment, and manual/held/Flatpak package list backups).
//! * Read-only MCP server engine (P6, D70–D74): [`mcp`] (`norse-rustguard` stdio JSON-RPC 2.0
//!   server, root refusal, automatic path/host/user/UUID/email redaction, and 12 fixed tools).
//! * System & user tweaks (P3, D36): [`tweaks`] (9 marker-line drop-ins under user/system paths,
//!   unmanaged conflict protection, and gated system writes).
//! * AppImages discovery & verification (P3, D37): [`appimage`] (pure-Rust ELF64 section
//!   inspector, `latest-linux.yml` manifest parser, verification tiers, FUSE check, and integration).
//! * External APT sources & third-party .deb verification (P3, D39, D40): [`extrepo`] (`extrepo`
//!   catalog, read-only `deb-get` inspection, and pure-Rust FIPS 180-4 `VendorPin` SHA-256 verifier).
//! * CachyOS kernels & retention (P4, D31–D33): [`cachyos`] (`/proc/cpuinfo` feature-level
//!   detection, `gpgv` batch verification, `.deb` control/postinst builders, and retention plans).
//! * Live CachyOS Pacman `.db` mirror client & `.pkg.tar.zst` -> `.deb` staging: [`cachyos_mirror`]
//!   (tier-locked HTTPS `curl` builders, pure-Rust `.db` parser, safe staging, and bundle manifests).
//! * NVIDIA driver & Holy Trinity guard (P4, D30, D34): [`nvidia`] (PCI hardware & `.run` probe,
//!   `i386` Steam multiarch readiness, and single-version kernel coherence verification).
//! * Curated apps, Resolve & Hyprland (P5, D50, D51, D53, D58, D59): [`curated`] (ranked 1–4
//!   catalog, DaVinci Resolve archive validation & reversible setup plans, and Hyprland readiness
//!   and critical-app guard).
//! * Privileged helper protocol & Polkit policy (P7, D81a, D81b): [`helper`] (bounded helper verb
//!   argv codec, strict argument validation, plan-drift checks, and Polkit XML/rules generation)
//!   and [`helper_dispatch`] (gate-enforced, non-mutating dispatch & command preview state machine).
//! * Core system administration modules: [`sysadmin`] (read-only firewall inspection and
//!   SSH-preserving profile planner, failed systemd services inspector, and hardware/administrator
//!   group membership).
//! * Core run orchestration engine: [`engine`] (shared read-only pre-run assessment, plan building,
//!   pre-root drift verification, post-run aggregation, and structured event emission).
//! * Kernel boot triad, signing & sources modernization (D41, D42, Module 10): [`bootverify`]
//!   (read-only `sbverify` kernel signature check, gated atomic `sbsign` planner, boot triad
//!   verifier, and gated `apt modernize-sources --assume-no` dry-run planner).
//! * Unprivileged `.deb` archive builder & staged bundle manifest (P4/P7): [`debbuild`]
//!   (pure-Rust `ar` + `ustar`/PAX `tar` builder with `0:0` ownership normalization, `Installed-Size`
//!   computation, safe payload validation, and SHA-256 `BundleManifest` writer).
//! * [`testkit`] (Cargo feature `testkit`): the N1 test foundation.

pub mod amd;
pub mod appimage;
pub mod apt;
pub mod bootverify;
pub mod cachyos;
pub mod cachyos_mirror;
pub mod check;
pub mod conffiles;
pub mod curated;
pub mod curated_apps;
pub mod debbuild;
pub mod debconf;
pub mod debver;
pub mod disks;
pub mod distro;
pub mod doctor;
pub mod dpkg;
pub mod eac;
pub mod engine;
pub mod extrepo;
pub mod firmware;
pub mod flatpak;
pub mod footprint;
pub mod gates;
pub mod grub;
pub mod guard;
pub mod held;
pub mod helper;
pub mod helper_dispatch;
pub mod jsonl;
pub mod kernel;
pub mod limine;
pub mod listbugs;
pub mod listchanges;
pub mod mcp;
pub mod mok;
pub mod multilib;
pub mod needrestart;
pub mod needs;
pub mod noctalia_sync;
pub mod nvidia;
pub mod plan;
pub mod preflight;
pub mod printer_maint;
pub mod printers;
pub mod private_bundle;
pub mod progress;
pub mod readonly_probes;
pub mod reboot;
pub mod refind;
pub mod runner;
pub mod scanner;
pub mod sdboot;
pub mod secureboot;
pub mod self_update;
pub mod shield;
pub mod signals;
pub mod snap;
pub mod snapshots;
pub mod sources;
pub mod status;
pub mod statusfd;
pub mod statusfile;
pub mod sysadmin;
pub mod sysroot;
pub mod terminal;
pub mod transitions;
pub mod tweaks;
pub mod txlog;
pub mod update_order;

#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

/// The version of this build, from `[workspace.package] version` in the workspace `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
