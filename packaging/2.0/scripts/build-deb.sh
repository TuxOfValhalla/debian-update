#!/usr/bin/env bash
set -euo pipefail

# Build a Debian Policy-compliant 2.0 .deb package for debian-update.
# Stages all files under SSD1/target (never /tmp), runs dpkg-shlibdeps to
# compute real shared library dependencies, generates DEBIAN/md5sums and
# Installed-Size, and writes releases/debian-update_<ver>_<arch>.deb + SHA256SUMS.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PKG_DIR}/../.." && pwd)"

if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    TARGET_DIR="${CARGO_TARGET_DIR}"
elif [ -d "/home/tux/SSD1/Coding/21_debian-update/target" ]; then
    TARGET_DIR="/home/tux/SSD1/Coding/21_debian-update/target"
else
    TARGET_DIR="${REPO_ROOT}/target"
fi

STAGE_DIR=""
OUT_DIR="${REPO_ROOT}/releases"
SKIP_BUILD=0

usage() {
    cat <<'EOF'
Usage: build-deb.sh [OPTIONS]

Build a Debian Policy-compliant debian-update 2.0 .deb package.

Options:
  --skip-build       Use already-compiled binaries in <target-dir>/release
  --target-dir DIR   Cargo target directory (default: CARGO_TARGET_DIR or SSD1/target)
  --stage-dir DIR    Staging directory (default: <target-dir>/deb-stage)
  --out-dir DIR      Output directory for .deb and SHA256SUMS (default: <repo>/releases)
  -h, --help         Show this help text and exit
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        --target-dir)
            [ "$#" -ge 2 ] || { echo "Error: --target-dir requires a value" >&2; exit 2; }
            TARGET_DIR="$2"
            shift 2
            ;;
        --target-dir=*)
            TARGET_DIR="${1#*=}"
            shift
            ;;
        --stage-dir)
            [ "$#" -ge 2 ] || { echo "Error: --stage-dir requires a value" >&2; exit 2; }
            STAGE_DIR="$2"
            shift 2
            ;;
        --stage-dir=*)
            STAGE_DIR="${1#*=}"
            shift
            ;;
        --out-dir)
            [ "$#" -ge 2 ] || { echo "Error: --out-dir requires a value" >&2; exit 2; }
            OUT_DIR="$2"
            shift 2
            ;;
        --out-dir=*)
            OUT_DIR="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ -z "${STAGE_DIR}" ]; then
    STAGE_DIR="${TARGET_DIR}/deb-stage"
fi
SHLIBS_DIR="${STAGE_DIR}.shlibs"

cleanup() {
    rm -rf "${STAGE_DIR}" "${SHLIBS_DIR}"
}
trap cleanup EXIT

CTRL_SRC="${PKG_DIR}/debian/control"
CHANGELOG_SRC="${PKG_DIR}/debian/changelog"
CONFFILES_SRC="${PKG_DIR}/debian/conffiles"

PKG_NAME="$(awk -F': ' '/^Package:/ {print $2; exit}' "${CTRL_SRC}")"
VERSION="$(awk -F': ' '/^Version:/ {print $2; exit}' "${CTRL_SRC}")"
ARCH="$(awk -F': ' '/^Architecture:/ {print $2; exit}' "${CTRL_SRC}")"

if [ -z "${PKG_NAME}" ] || [ -z "${VERSION}" ] || [ -z "${ARCH}" ]; then
    echo "Error: failed to parse Package/Version/Architecture from ${CTRL_SRC}" >&2
    exit 1
fi

if command -v dpkg-parsechangelog >/dev/null 2>&1; then
    CHANGELOG_VER="$(dpkg-parsechangelog -l "${CHANGELOG_SRC}" -S Version)"
    if [ "${CHANGELOG_VER}" != "${VERSION}" ]; then
        echo "Error: control Version (${VERSION}) != changelog Version (${CHANGELOG_VER})" >&2
        exit 1
    fi
fi

CARGO_VER="$(awk -F'"' '/^version = "/ {print $2; exit}' "${REPO_ROOT}/Cargo.toml")"
UPSTREAM_VER="${VERSION%-*}"
if [ "${CARGO_VER}" != "${UPSTREAM_VER}" ]; then
    echo "Error: Cargo.toml version (${CARGO_VER}) != upstream version (${UPSTREAM_VER})" >&2
    exit 1
fi

RELEASE_DIR="${TARGET_DIR}/release"
ELF_BINS=(
    debian-update
    debian-update-gui
    debian-update-tray
    debian-update-helper
    debian-update-check
    debian-update-probe
)

if [ "${SKIP_BUILD}" -eq 0 ]; then
    echo "==> Building all 6 release binaries (target-dir: ${TARGET_DIR})..."
    cargo build --release --workspace --manifest-path "${REPO_ROOT}/Cargo.toml" --target-dir "${TARGET_DIR}"
else
    echo "==> --skip-build: using existing binaries in ${RELEASE_DIR}"
fi

for bin in "${ELF_BINS[@]}"; do
    if [ ! -x "${RELEASE_DIR}/${bin}" ]; then
        echo "Error: missing release binary: ${RELEASE_DIR}/${bin}" >&2
        echo "Run without --skip-build or build with: cargo build --release --workspace --target-dir ${TARGET_DIR}" >&2
        exit 1
    fi
done

echo "==> Staging ${PKG_NAME}_${VERSION}_${ARCH} in ${STAGE_DIR}..."
rm -rf "${STAGE_DIR}" "${SHLIBS_DIR}"
mkdir -p \
    "${STAGE_DIR}/DEBIAN" \
    "${STAGE_DIR}/usr/bin" \
    "${STAGE_DIR}/usr/libexec" \
    "${STAGE_DIR}/usr/share/polkit-1/actions" \
    "${STAGE_DIR}/etc/polkit-1/rules.d" \
    "${STAGE_DIR}/usr/lib/systemd/system" \
    "${STAGE_DIR}/usr/share/applications" \
    "${STAGE_DIR}/etc/xdg/autostart" \
    "${STAGE_DIR}/usr/share/icons/hicolor/128x128/apps" \
    "${STAGE_DIR}/usr/share/icons/hicolor/scalable/apps" \
    "${STAGE_DIR}/usr/share/debian-update/locales" \
    "${STAGE_DIR}/usr/share/debian-update/scripts" \
    "${STAGE_DIR}/usr/share/man/man1" \
    "${STAGE_DIR}/usr/share/doc/${PKG_NAME}" \
    "${OUT_DIR}"

# 1. Binaries (strip staged ELF copies; never mutate target/release)
install -m 0755 "${RELEASE_DIR}/debian-update"        "${STAGE_DIR}/usr/bin/debian-update"
install -m 0755 "${RELEASE_DIR}/debian-update-gui"    "${STAGE_DIR}/usr/bin/debian-update-gui"
install -m 0755 "${RELEASE_DIR}/debian-update-tray"   "${STAGE_DIR}/usr/bin/debian-update-tray"
install -m 0755 "${RELEASE_DIR}/debian-update-helper" "${STAGE_DIR}/usr/libexec/debian-update-helper"
install -m 0755 "${RELEASE_DIR}/debian-update-check"  "${STAGE_DIR}/usr/libexec/debian-update-check"
install -m 0755 "${RELEASE_DIR}/debian-update-probe"  "${STAGE_DIR}/usr/libexec/debian-update-probe"

STAGED_ELFS=(
    "${STAGE_DIR}/usr/bin/debian-update"
    "${STAGE_DIR}/usr/bin/debian-update-gui"
    "${STAGE_DIR}/usr/bin/debian-update-tray"
    "${STAGE_DIR}/usr/libexec/debian-update-helper"
    "${STAGE_DIR}/usr/libexec/debian-update-check"
    "${STAGE_DIR}/usr/libexec/debian-update-probe"
)
strip --strip-unneeded --remove-section=.comment --remove-section=.note "${STAGED_ELFS[@]}"

# Shell wrapper in /usr/bin
install -m 0755 "${PKG_DIR}/scripts/norse-eac-run" "${STAGE_DIR}/usr/bin/norse-eac-run"

# 2. Polkit actions & rules
install -m 0644 "${PKG_DIR}/polkit/org.norse.debian-update.policy" \
    "${STAGE_DIR}/usr/share/polkit-1/actions/org.norse.debian-update.policy"
if [ -f "${PKG_DIR}/polkit/org.norse.debian-update-probe.policy" ]; then
    install -m 0644 "${PKG_DIR}/polkit/org.norse.debian-update-probe.policy" \
        "${STAGE_DIR}/usr/share/polkit-1/actions/org.norse.debian-update-probe.policy"
fi
install -m 0644 "${PKG_DIR}/polkit/50-debian-update.rules" \
    "${STAGE_DIR}/etc/polkit-1/rules.d/50-debian-update.rules"

# 3. Systemd units
install -m 0644 "${PKG_DIR}/systemd/debian-update-check.service" \
    "${STAGE_DIR}/usr/lib/systemd/system/debian-update-check.service"
install -m 0644 "${PKG_DIR}/systemd/debian-update-check.timer" \
    "${STAGE_DIR}/usr/lib/systemd/system/debian-update-check.timer"

# 4. Desktop & autostart entries
install -m 0644 "${PKG_DIR}/desktop/debian-update-gui.desktop" \
    "${STAGE_DIR}/usr/share/applications/debian-update-gui.desktop"
install -m 0644 "${PKG_DIR}/desktop/debian-update-tray.desktop" \
    "${STAGE_DIR}/etc/xdg/autostart/debian-update-tray.desktop"
if [ -f "${PKG_DIR}/desktop/norse-eac-resume.desktop" ]; then
    install -m 0644 "${PKG_DIR}/desktop/norse-eac-resume.desktop" \
        "${STAGE_DIR}/etc/xdg/autostart/norse-eac-resume.desktop"
fi

# 5. Icons (keep untouched Debian PNGs in 128x128 + install color distro SVGs in scalable)
for icon in "${REPO_ROOT}"/assets/debian-update-*.png; do
    install -m 0644 "${icon}" "${STAGE_DIR}/usr/share/icons/hicolor/128x128/apps/"
done
for svg in "${REPO_ROOT}"/crates/debian-update-gui/assets/brand/distros/*.svg; do
    base="$(basename "${svg}")"
    install -m 0644 "${svg}" "${STAGE_DIR}/usr/share/icons/hicolor/scalable/apps/debian-update-${base}"
done

# 5b. Bundled Norse-Cursor-Type-1 cursor theme (Hyprcursor + XCursor)
CURSOR_SRC="${REPO_ROOT}/assets/cursors/Norse-Cursor-Type-1"
CURSOR_DST="${STAGE_DIR}/usr/share/icons/Norse-Cursor-Type-1"
cp -a "${CURSOR_SRC}" "${CURSOR_DST}"
find "${CURSOR_DST}" -type d -exec chmod 0755 {} +
find "${CURSOR_DST}" -type f -exec chmod 0644 {} +

# 6. Locales
for loc in "${REPO_ROOT}"/locales/*.json; do
    install -m 0644 "${loc}" "${STAGE_DIR}/usr/share/debian-update/locales/"
done

# 6b. Bundled Noctalia v5 + Noble builder scripts (0755 root-owned)
install -m 0755 "${PKG_DIR}/scripts/build-noctalia-deb.sh" \
    "${STAGE_DIR}/usr/share/debian-update/scripts/build-noctalia-deb.sh"
install -m 0755 "${PKG_DIR}/scripts/build-noble-hyprland-noctalia-opt.sh" \
    "${STAGE_DIR}/usr/share/debian-update/scripts/build-noble-hyprland-noctalia-opt.sh"

# 7. Bundled CachyOS keyring (if present)
if [ -f "${REPO_ROOT}/crates/debian-update-core/assets/cachyos-keyring.gpg" ]; then
    mkdir -p "${STAGE_DIR}/usr/share/keyrings"
    install -m 0644 "${REPO_ROOT}/crates/debian-update-core/assets/cachyos-keyring.gpg" \
        "${STAGE_DIR}/usr/share/keyrings/cachyos-keyring.gpg"
fi

# 8. Manual pages (compressed with gzip -9n for reproducible builds)
for manpage in "${PKG_DIR}"/man/*.1; do
    base="$(basename "${manpage}")"
    gzip -9n -c "${manpage}" > "${STAGE_DIR}/usr/share/man/man1/${base}.gz"
    chmod 0644 "${STAGE_DIR}/usr/share/man/man1/${base}.gz"
done

# 9. Documentation (copyright + changelog.Debian.gz)
install -m 0644 "${REPO_ROOT}/LICENSE" "${STAGE_DIR}/usr/share/doc/${PKG_NAME}/copyright"
gzip -9n -c "${CHANGELOG_SRC}" > "${STAGE_DIR}/usr/share/doc/${PKG_NAME}/changelog.Debian.gz"
chmod 0644 "${STAGE_DIR}/usr/share/doc/${PKG_NAME}/changelog.Debian.gz"

# 10. Compute real ${shlibs:Depends} with dpkg-shlibdeps
echo "==> Computing shared library dependencies via dpkg-shlibdeps..."
mkdir -p "${SHLIBS_DIR}/debian"
{
    printf 'Source: %s\n\n' "${PKG_NAME}"
    cat "${CTRL_SRC}"
} > "${SHLIBS_DIR}/debian/control"

SHLIBS_LINE="$(cd "${SHLIBS_DIR}" && dpkg-shlibdeps -O "${STAGED_ELFS[@]}" | grep '^shlibs:Depends=' || true)"
SHLIBS_DEPENDS="${SHLIBS_LINE#shlibs:Depends=}"
if [ -z "${SHLIBS_DEPENDS}" ]; then
    echo "Error: dpkg-shlibdeps produced empty shlibs:Depends" >&2
    exit 1
fi
echo "    shlibs:Depends = ${SHLIBS_DEPENDS}"

# 11. Compute Installed-Size (KiB, excluding DEBIAN)
INSTALLED_SIZE="$(du -sk --exclude=DEBIAN "${STAGE_DIR}" | awk '{print $1}')"

# 12. Render DEBIAN/control with substituted shlibs:Depends and Installed-Size
awk -v shlibs="${SHLIBS_DEPENDS}" -v size="${INSTALLED_SIZE}" '
    {
        gsub(/\$\{shlibs:Depends\}/, shlibs)
        gsub(/\$\{misc:Depends\}[[:space:]]*,?[[:space:]]*/, "")
        print
        if ($0 ~ /^Architecture:/) {
            print "Installed-Size: " size
        }
    }
' "${CTRL_SRC}" > "${STAGE_DIR}/DEBIAN/control"
chmod 0644 "${STAGE_DIR}/DEBIAN/control"

if grep -Fq '${' "${STAGE_DIR}/DEBIAN/control"; then
    echo "Error: unexpanded substitution variable remains in DEBIAN/control:" >&2
    grep -F '${' "${STAGE_DIR}/DEBIAN/control" >&2
    exit 1
fi

# 13. Conffiles & maintainer scripts
install -m 0644 "${CONFFILES_SRC}" "${STAGE_DIR}/DEBIAN/conffiles"

for script in postinst prerm postrm; do
    grep -v '^#DEBHELPER#$' "${PKG_DIR}/debian/${script}" > "${STAGE_DIR}/DEBIAN/${script}"
    chmod 0755 "${STAGE_DIR}/DEBIAN/${script}"
done

# 14. Normalize directory permissions and generate DEBIAN/md5sums
find "${STAGE_DIR}" -type d -exec chmod 0755 {} +
(
    cd "${STAGE_DIR}"
    find . -path './DEBIAN' -prune -o -type f -print \
        | sed 's|^\./||' \
        | LC_ALL=C sort \
        | xargs -r md5sum > DEBIAN/md5sums
)
chmod 0644 "${STAGE_DIR}/DEBIAN/md5sums"

# 15. Build .deb and SHA256SUMS
DEB_FILE="${PKG_NAME}_${VERSION}_${ARCH}.deb"
OUT_DEB="${OUT_DIR}/${DEB_FILE}"
echo "==> Building ${OUT_DEB}..."
dpkg-deb --root-owner-group -Zxz --build "${STAGE_DIR}" "${OUT_DEB}"

(
    cd "${OUT_DIR}"
    sha256sum "${DEB_FILE}" > SHA256SUMS
)

echo "==> Built: ${OUT_DEB}"
echo "==> SHA256: $(cat "${OUT_DIR}/SHA256SUMS")"
