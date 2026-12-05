#!/usr/bin/env bash
set -euo pipefail

# Local test-bench installer/uninstaller for debian-update 2.0.
# Stages release-built binaries, Polkit policy/rules, systemd units, desktop
# entries, manual pages, and the Norse-Cursor-Type-1 icon theme onto a Debian
# test machine (or into --destdir) without invoking sudo itself.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PKG_DIR}/../.." && pwd)"

TARGET_DIR="${REPO_ROOT}/target/release"
DESTDIR=""
DRY_RUN=0
UNINSTALL=0

usage() {
    cat <<'EOF'
Usage: install-local-test.sh [OPTIONS]

Install or remove debian-update 2.0 local test-bench artifacts without invoking
sudo. Run as root (or pass --dry-run / --destdir DIR) to stage files.

Options:
  --target-dir DIR   Directory containing compiled binaries
                     (default: <repo>/target/release)
  --destdir DIR      Optional staging root prefix instead of /
  --dry-run          Preview every install or uninstall action without writing
  --uninstall        Remove previously installed test-bench artifacts
  -h, --help         Show this help text and exit

Installed layout (under DESTDIR or /):
  /usr/bin/debian-update
  /usr/bin/debian-update-gui
  /usr/bin/debian-update-tray
  /usr/libexec/debian-update-check
  /usr/libexec/debian-update-helper
  /usr/share/polkit-1/actions/org.norse.debian-update.policy
  /etc/polkit-1/rules.d/50-debian-update.rules
  /usr/lib/systemd/system/debian-update-check.service
  /usr/lib/systemd/system/debian-update-check.timer
  /usr/share/applications/debian-update-gui.desktop
  /etc/xdg/autostart/debian-update-tray.desktop
  /usr/share/man/man1/debian-update.1
  /usr/share/man/man1/debian-update-gui.1
  /usr/share/icons/hicolor/128x128/apps/debian-update-*.png
  /usr/share/icons/Norse-Cursor-Type-1/
  /usr/share/debian-update/scripts/build-noctalia-deb.sh
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --target-dir)
            if [ "$#" -lt 2 ]; then
                printf 'Error: --target-dir requires a directory argument.\n' >&2
                exit 2
            fi
            TARGET_DIR="$2"
            shift 2
            ;;
        --target-dir=*)
            TARGET_DIR="${1#*=}"
            shift
            ;;
        --destdir)
            if [ "$#" -lt 2 ]; then
                printf 'Error: --destdir requires a directory argument.\n' >&2
                exit 2
            fi
            DESTDIR="$2"
            shift 2
            ;;
        --destdir=*)
            DESTDIR="${1#*=}"
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Error: unknown option %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

# Strip any trailing slash from DESTDIR so "${DESTDIR}/usr/..." is always clean.
DESTDIR="${DESTDIR%/}"

# Refuse to invoke sudo ourselves; require root only when writing to live /.
require_root_if_live() {
    if [ "$DRY_RUN" -eq 1 ]; then
        return 0
    fi
    if [ -z "$DESTDIR" ] && [ "$(id -u)" -ne 0 ]; then
        printf 'Error: installing or uninstalling under / requires root privileges.\n' >&2
        printf 'This script never invokes sudo itself. Re-run as root, or pass --dry-run or --destdir DIR.\n' >&2
        if [ "$UNINSTALL" -eq 1 ]; then
            printf 'Example: su -c "%s --uninstall"\n' "$0" >&2
        else
            printf 'Example: su -c "%s --target-dir %s"\n' "$0" "$TARGET_DIR" >&2
        fi
        exit 1
    fi
}

install_file() {
    local mode="$1"
    local src="$2"
    local dest="${DESTDIR}$3"
    local label="${4:-file}"

    if [ "$DRY_RUN" -eq 1 ]; then
        if [ -f "$src" ]; then
            printf '[DRY-RUN] install -D -m %s %s -> %s (%s: present)\n' "$mode" "$src" "$dest" "$label"
        else
            printf '[DRY-RUN] install -D -m %s %s -> %s (%s: missing; build with cargo build --release --workspace)\n' "$mode" "$src" "$dest" "$label"
        fi
        return 0
    fi

    if [ ! -f "$src" ]; then
        printf 'Error: required %s not found: %s\n' "$label" "$src" >&2
        printf 'Build first with: cargo build --release --workspace\n' >&2
        exit 1
    fi

    install -d -m 0755 "$(dirname "$dest")"
    install -m "$mode" "$src" "$dest"
    printf '[OK] Installed %s (%s)\n' "$dest" "$mode"
}

ensure_dir() {
    local mode="$1"
    local dest="${DESTDIR}$2"

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[DRY-RUN] install -d -m %s %s\n' "$mode" "$dest"
        return 0
    fi

    install -d -m "$mode" "$dest"
    chmod "$mode" "$dest"
    printf '[OK] Ensured directory %s (%s)\n' "$dest" "$mode"
}

install_cursor_theme() {
    local src_dir="${REPO_ROOT}/assets/cursors/Norse-Cursor-Type-1"
    local dest_dir="${DESTDIR}/usr/share/icons/Norse-Cursor-Type-1"

    if [ ! -d "$src_dir" ]; then
        printf 'Error: cursor theme directory not found: %s\n' "$src_dir" >&2
        exit 1
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[DRY-RUN] sync directory %s -> %s (dirs 0755, files 0644)\n' "$src_dir" "$dest_dir"
        return 0
    fi

    rm -rf "$dest_dir"
    install -d -m 0755 "$(dirname "$dest_dir")"
    cp -a "$src_dir" "$dest_dir"
    find "$dest_dir" -type d -exec chmod 0755 {} +
    find "$dest_dir" -type f -exec chmod 0644 {} +
    printf '[OK] Installed cursor theme %s\n' "$dest_dir"
}

remove_path() {
    local dest="${DESTDIR}$1"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[DRY-RUN] remove %s\n' "$dest"
        return 0
    fi
    if [ -e "$dest" ] || [ -L "$dest" ]; then
        rm -rf "$dest"
        printf '[OK] Removed %s\n' "$dest"
    else
        printf '[SKIP] Not present: %s\n' "$dest"
    fi
}

do_install() {
    printf '==> Installing debian-update 2.0 local test artifacts\n'
    printf '    target-dir: %s\n' "$TARGET_DIR"
    printf '    destdir:    %s\n' "${DESTDIR:-/}"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '    mode:       dry-run (no filesystem changes)\n'
    fi

    # 1. Workspace binaries
    install_file 0755 "${TARGET_DIR}/debian-update"        "/usr/bin/debian-update"            "binary"
    install_file 0755 "${TARGET_DIR}/debian-update-gui"    "/usr/bin/debian-update-gui"        "binary"
    install_file 0755 "${TARGET_DIR}/debian-update-tray"   "/usr/bin/debian-update-tray"       "binary"
    install_file 0755 "${TARGET_DIR}/debian-update-check"  "/usr/libexec/debian-update-check"  "binary"
    install_file 0755 "${TARGET_DIR}/debian-update-helper" "/usr/libexec/debian-update-helper" "binary"

    # 2. Polkit policy and rules
    install_file 0644 "${PKG_DIR}/polkit/org.norse.debian-update.policy" "/usr/share/polkit-1/actions/org.norse.debian-update.policy" "polkit policy"
    install_file 0644 "${PKG_DIR}/polkit/50-debian-update.rules"         "/etc/polkit-1/rules.d/50-debian-update.rules"               "polkit rules"

    # 3. Systemd service and timer
    install_file 0644 "${PKG_DIR}/systemd/debian-update-check.service" "/usr/lib/systemd/system/debian-update-check.service" "systemd service"
    install_file 0644 "${PKG_DIR}/systemd/debian-update-check.timer"   "/usr/lib/systemd/system/debian-update-check.timer"   "systemd timer"

    # 4. Desktop launchers
    install_file 0644 "${PKG_DIR}/desktop/debian-update-gui.desktop"  "/usr/share/applications/debian-update-gui.desktop" "desktop entry"
    install_file 0644 "${PKG_DIR}/desktop/debian-update-tray.desktop" "/etc/xdg/autostart/debian-update-tray.desktop"     "autostart entry"

    # 5. Manual pages
    install_file 0644 "${PKG_DIR}/man/debian-update.1"     "/usr/share/man/man1/debian-update.1"     "manpage"
    install_file 0644 "${PKG_DIR}/man/debian-update-gui.1" "/usr/share/man/man1/debian-update-gui.1" "manpage"

    # 6. Application icons for desktop entries
    install_file 0644 "${REPO_ROOT}/assets/debian-update-ok.png"       "/usr/share/icons/hicolor/128x128/apps/debian-update-ok.png"       "app icon"
    install_file 0644 "${REPO_ROOT}/assets/debian-update-pending.png"  "/usr/share/icons/hicolor/128x128/apps/debian-update-pending.png"  "app icon"
    install_file 0644 "${REPO_ROOT}/assets/debian-update-checking.png" "/usr/share/icons/hicolor/128x128/apps/debian-update-checking.png" "app icon"

    # 7. Bundled Norse-Cursor-Type-1 icon theme
    install_cursor_theme

    # 8. Local helper scripts and bundled CachyOS keyring
    install_file 0755 "${PKG_DIR}/scripts/build-noctalia-deb.sh" "/usr/share/debian-update/scripts/build-noctalia-deb.sh" "noctalia builder script"
    install_file 0644 "${REPO_ROOT}/crates/debian-update-core/assets/cachyos-keyring.gpg" "/usr/share/keyrings/cachyos-keyring.gpg" "cachyos keyring"

    # 9. Hardened runtime directories
    ensure_dir 0755 "/var/cache/debian-update"
    ensure_dir 0700 "/var/log/debian-update"
    ensure_dir 0755 "/etc/debian-update"

    if [ "$DRY_RUN" -eq 0 ] && [ -z "$DESTDIR" ]; then
        if command -v update-desktop-database >/dev/null 2>&1 && [ -d /usr/share/applications ]; then
            update-desktop-database -q /usr/share/applications || true
        fi
        if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d /usr/share/icons/hicolor ]; then
            gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
        fi
        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
            systemctl daemon-reload || true
            systemctl start --no-block debian-update-check.service || true
        fi
        printf '\nSystemd units reloaded and debian-update-check.service refreshed.\n'
    fi
}

do_uninstall() {
    printf '==> Removing debian-update 2.0 local test artifacts\n'
    printf '    destdir: %s\n' "${DESTDIR:-/}"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '    mode:    dry-run (no filesystem changes)\n'
    fi

    remove_path "/usr/bin/debian-update"
    remove_path "/usr/bin/debian-update-gui"
    remove_path "/usr/bin/debian-update-tray"
    remove_path "/usr/libexec/debian-update-check"
    remove_path "/usr/libexec/debian-update-helper"
    remove_path "/usr/share/polkit-1/actions/org.norse.debian-update.policy"
    remove_path "/etc/polkit-1/rules.d/50-debian-update.rules"
    remove_path "/usr/lib/systemd/system/debian-update-check.service"
    remove_path "/usr/lib/systemd/system/debian-update-check.timer"
    remove_path "/usr/share/applications/debian-update-gui.desktop"
    remove_path "/etc/xdg/autostart/debian-update-tray.desktop"
    remove_path "/usr/share/man/man1/debian-update.1"
    remove_path "/usr/share/man/man1/debian-update-gui.1"
    remove_path "/usr/share/icons/hicolor/128x128/apps/debian-update-ok.png"
    remove_path "/usr/share/icons/hicolor/128x128/apps/debian-update-pending.png"
    remove_path "/usr/share/icons/hicolor/128x128/apps/debian-update-checking.png"
    remove_path "/usr/share/icons/Norse-Cursor-Type-1"
    remove_path "/usr/share/debian-update/scripts/build-noctalia-deb.sh"
    remove_path "/usr/share/keyrings/cachyos-keyring.gpg"

    printf '\nPreserved state (remove manually if desired):\n'
    printf '  - User config:  $HOME/.config/debian-update/config.json\n'
    printf '  - Drill file:   /etc/debian-update/drill\n'
    printf '  - Cache/logs:   /var/cache/debian-update and /var/log/debian-update\n'
    if [ "$DRY_RUN" -eq 0 ] && [ -z "$DESTDIR" ]; then
        printf '  - Reload units: systemctl daemon-reload\n'
    fi
}

require_root_if_live
if [ "$UNINSTALL" -eq 1 ]; then
    do_uninstall
else
    do_install
fi
