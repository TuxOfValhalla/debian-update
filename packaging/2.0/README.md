# Debian Update 2.0 Packaging Assets (D9)

This directory contains the Debian 13/testing/sid packaging, Polkit, systemd,
desktop, manual page, and migration assets for **debian-update 2.0**
(`26.12.1-1`).

These files live under `packaging/2.0/` so the 1.0 packaging files remain
untouched until the 2.0 cutover.

## Binary and File Layout

| Installed Path | Source / Purpose |
| --- | --- |
| `/usr/bin/debian-update` | Interactive CLI updater and read-only subcommands (`mcp`, `doctor`, `sources`, `held`, `conffiles`, `status`, `repair-check`) |
| `/usr/bin/debian-update-gui` | Unprivileged native desktop GUI (`eframe`/`wgpu`) |
| `/usr/bin/debian-update-tray` | StatusNotifierItem system tray indicator (`--restart`, `--self-test`) |
| `/usr/libexec/debian-update-check` | Hardened root oneshot checker writing `/var/cache/debian-update/status.json` (0644 in 0755 dir) |
| `/usr/libexec/debian-update-helper` | Bounded `pkexec` privileged helper (13 fixed verbs) |
| `/usr/lib/systemd/system/debian-update-check.service` | Hardened systemd oneshot unit (`ProtectSystem=strict`, `CacheDirectory=debian-update`, `LogsDirectory=debian-update`, `UMask=0022`, `TimeoutStartSec=10min`) |
| `/usr/lib/systemd/system/debian-update-check.timer` | Boot + hourly background checker timer (`OnBootSec=30s`, `OnUnitActiveSec=1h`) |
| `/usr/share/polkit-1/actions/org.norse.debian-update.policy` | Polkit XML policy for all 13 `HelperVerb`s (`allow_any=no`, `allow_inactive=no`, `allow_active=auth_admin_keep`) |
| `/etc/polkit-1/rules.d/50-debian-update.rules` | Conffile scoping `org.norse.debian-update.*` and `StartUnit` on `debian-update-check.service` to active local `sudo` group members |
| `/usr/share/applications/debian-update-gui.desktop` | Desktop menu launcher (`Categories=System;Settings;PackageManager;`) |
| `/etc/xdg/autostart/debian-update-tray.desktop` | Conffile tray autostart entry (`Categories=System;Monitor;`) |
| `/usr/share/man/man1/debian-update.1.gz` | CLI manual page |
| `/usr/share/man/man1/debian-update-gui.1.gz` | GUI manual page |
| `/usr/share/doc/debian-update/changelog.Debian.gz` | Debian package changelog |

## 1.0 to 2.0 Migration

- **Version ordering without epoch:** The package name stays `debian-update`.
  `dpkg --compare-versions 26.12.1-1 gt 1.0.1-1` evaluates true, so APT
  upgrades directly from `1.0.x` to `26.12.1-1` with no epoch.
- **Legacy script cleanup:** On upgrade from `< 26.0.0`, `debian/postinst`
  removes the 1.0 Python/bash scripts (`/usr/bin/debian-update-cli`,
  `/usr/lib/debian-update/debian-update-tray`,
  `/usr/share/debian-update/lib/{check_backend.sh,debian-update-sign,debian_update_i18n.py}`,
  and the deprecated `/usr/share/applications/debian-update-tray.desktop`),
  prunes empty legacy directories, and stops any running 1.0 Python tray.
- **Permission hardening:** `postinst` tightens `/var/cache/debian-update`
  from `1777` to `0755` (`root:root`), tightens `status.json` from `0666` to
  `0644` (if it is a regular file), and sets `/var/log/debian-update` to `0700`.
- **User configuration preserved:** Per-user
  `$HOME/.config/debian-update/config.json` (including `language_override` and
  `tray_launch_mode`) is never modified or removed by `postinst`, `prerm`, or
  `postrm`.
- **Container safety:** All systemd operations in `postinst`, `prerm`, and
  `postrm` use `deb-systemd-helper` and `deb-systemd-invoke` guarded by
  `[ -d /run/systemd/system ]` and `command -v` checks so package installation
  succeeds cleanly inside chroots and containers.
- **Tray restart:** Users in an active desktop session can run
  `debian-update-tray --restart` to replace a running tray instance cleanly;
  new logins start `/usr/bin/debian-update-tray` via
  `/etc/xdg/autostart/debian-update-tray.desktop`.

## Offline APT Repository Key Model (`norse-archive-keyring`)

`debian-update` is distributed through a signed APT repository configured with
a dedicated keyring file rather than global `apt-key` trust:

```text
deb [signed-by=/usr/share/keyrings/norse-archive-keyring.gpg] https://<repo-host>/debian sid main
```

- **Dedicated OpenPGP key:** APT verifies `InRelease` using an OpenPGP signing
  key packaged in `norse-archive-keyring` (separate from application Ed25519
  keys).
- **Offline key custody:** Because anyone who holds the APT repository signing
  key can deliver packages with root privileges, the private signing key is
  kept offline and used only during release signing.
- **Key rotation and revocation:** Key rollover is shipped through a new
  `norse-archive-keyring` package version; broken releases are superseded by a
  higher Debian version number.

## Lintian Resolution Matrix (1.0 -> 2.0)

All 6 lintian findings from the 1.0 package are resolved in `packaging/2.0/`:

| # | 1.0 Lintian Tag | Severity | 2.0 Resolution |
| --- | --- | --- | --- |
| 1 | `bogus-mail-host` (`tux@localhost`) | Error | Replaced with `Tux of Valhalla <tuxofvalhalla@proton.me>` in `debian/control` and `debian/changelog`. |
| 2 | `file-in-etc-not-marked-as-conffile` | Error | Added explicit `debian/conffiles` listing `/etc/polkit-1/rules.d/50-debian-update.rules` and `/etc/xdg/autostart/debian-update-tray.desktop`. |
| 3 | `no-changelog` | Error | Added Debian-policy-compliant `debian/changelog` (installed as `changelog.Debian.gz`). |
| 4 | `desktop-entry-uses-reserved-category TrayIcon` | Warning | Removed `TrayIcon`; `debian-update-gui.desktop` uses `System;Settings;PackageManager;` and `debian-update-tray.desktop` uses `System;Monitor;`. |
| 5 | `maintainer-script-calls-systemctl` (4) | Warning | Replaced all direct `systemctl` calls in `postinst`, `prerm`, and `postrm` with guarded `deb-systemd-helper` / `deb-systemd-invoke` and `#DEBHELPER#`. |
| 6 | `no-manual-page` | Warning | Added troff manual pages `man/debian-update.1` and `man/debian-update-gui.1`. |

## Validation

Run the packaging validator inside the Debian sid container:

```bash
./tools/container/sid.sh ./packaging/2.0/scripts/validate-packaging.sh
```
