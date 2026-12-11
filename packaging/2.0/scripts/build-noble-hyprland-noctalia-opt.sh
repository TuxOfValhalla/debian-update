#!/usr/bin/env bash
set -euo pipefail

# Reproducible rootless Podman Ubuntu 24.04 (noble, GLIBC_2.39) container builder
# for the isolated `/opt/norse-apps/hyprland-noctalia/` bundle.
#
# Compiles:
#   - sdbus-c++ 2.x
#   - WirePlumber 0.5.x
#   - Hyprland (plus isolated Hypr* ecosystem libs)
#   - Noctalia v5
# strictly under `/opt/norse-apps/hyprland-noctalia/{bin,lib,libexec,share}` using
# `g++-14`, `-Wl,-rpath,$ORIGIN/../lib`, and host `GLIBC_2.39` ABI bounds, without
# modifying `/usr/lib/` or `/etc/ld.so.conf.d/`.
#
# Packages `norse-hyprland-noctalia_<ver>_amd64.deb` containing:
#   - `/opt/norse-apps/hyprland-noctalia/{bin,lib,libexec,share}/**`
#   - `/usr/share/wayland-sessions/norse-hyprland.desktop`
#   - `/usr/share/xdg-desktop-portal/portals/hyprland.portal`

OPT_PREFIX="/opt/norse-apps/hyprland-noctalia"
HYPRLAND_VERSION="${HYPRLAND_VERSION:-0.57.2}"
NOCTALIA_VERSION="${NOCTALIA_VERSION:-5.6.0}"
WIREPLUMBER_VERSION="${WIREPLUMBER_VERSION:-0.5.8}"
SDBUS_CPP_VERSION="${SDBUS_CPP_VERSION:-2.1.0}"
BUNDLE_VERSION="${BUNDLE_VERSION:-${HYPRLAND_VERSION}+noctalia${NOCTALIA_VERSION}-1~noble1}"
TARGET_ARCH="${TARGET_ARCH:-amd64}"
BASE_IMAGE="${BASE_IMAGE:-docker.io/library/ubuntu:24.04}"
OUTPUT_DIR="${OUTPUT_DIR:-./dist}"
PRINT_PLAN=0
WORKDIR=""

cleanup() {
    if [[ -n "${WORKDIR:-}" && -d "${WORKDIR}" ]]; then
        rm -rf "${WORKDIR}"
    fi
}

readonly NOBLE_HOST_RUNTIME_DEPENDS=(
    "libc6 (>= 2.39)"
    "xwayland"
    "xdg-desktop-portal-gtk"
    "wl-clipboard"
    "grim"
    "slurp"
    "playerctl"
    "brightnessctl"
    "ddcutil"
    "wireplumber"
    "pipewire-pulse"
    "kitty"
    "fonts-inter"
    "fonts-jetbrains-mono"
)

readonly BASE_ABI_FORBIDDEN_LIBS=(
    "libc.so.6"
    "libm.so.6"
    "libpthread.so.0"
    "libdl.so.2"
    "librt.so.1"
    "ld-linux-x86-64.so.2"
    "libgcc_s.so.1"
    "libstdc++.so.6"
    "libGL.so.1"
    "libEGL.so.1"
    "libGLX.so.0"
    "libvulkan.so.1"
    "libdrm.so.2"
    "libwayland-client.so.0"
    "libdbus-1.so.3"
)

usage() {
    cat <<'EOF'
Usage: build-noble-hyprland-noctalia-opt.sh [OPTIONS]

Build an isolated `/opt/norse-apps/hyprland-noctalia/` Ubuntu 24.04 (noble)
.deb package (`norse-hyprland-noctalia_<ver>_amd64.deb`) inside a rootless Podman
container with g++-14, `$ORIGIN/../lib` rpath, and GLIBC_2.39 verification.

Options:
  --bundle-version <ver>       Debian package version (default: <hypr>+noctalia<noc>-1~noble1)
  --hyprland-version <ver>     Hyprland upstream version tag (default: 0.57.2)
  --noctalia-version <ver>     Noctalia v5 upstream version tag (default: 5.6.0)
  --wireplumber-version <ver>  WirePlumber 0.5 upstream version tag (default: 0.5.8)
  --sdbus-cpp-version <ver>    sdbus-c++ 2.x upstream version tag (default: 2.1.0)
  --arch <arch>                Target Debian architecture (default: amd64)
  --base-image <image>         Rootless Podman base image (default: docker.io/library/ubuntu:24.04)
  --output-dir <dir>           Output directory for .deb + SHA-256 (default: ./dist)
  --print-plan                 Print the rootless Podman build & packaging plan and exit 0
  -h, --help                   Show this help message and exit 0
EOF
}

validate_inputs() {
    if [[ "${TARGET_ARCH}" != "amd64" ]]; then
        printf 'Error: unsupported architecture "%s" (expected amd64 for Noble bundle).\n' \
            "${TARGET_ARCH}" >&2
        exit 1
    fi

    if [[ ! "${NOCTALIA_VERSION}" =~ ^5\.[0-9]+(\.[0-9]+)?$ ]]; then
        printf 'Error: unsupported Noctalia version "%s" (expected 5.x.y).\n' \
            "${NOCTALIA_VERSION}" >&2
        exit 1
    fi

    if [[ ! "${HYPRLAND_VERSION}" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
        printf 'Error: unsupported Hyprland version "%s".\n' "${HYPRLAND_VERSION}" >&2
        exit 1
    fi

    if [[ ! "${WIREPLUMBER_VERSION}" =~ ^0\.5\.[0-9]+$ ]]; then
        printf 'Error: unsupported WirePlumber version "%s" (expected 0.5.x).\n' \
            "${WIREPLUMBER_VERSION}" >&2
        exit 1
    fi

    if [[ ! "${SDBUS_CPP_VERSION}" =~ ^2\.[0-9]+(\.[0-9]+)?$ ]]; then
        printf 'Error: unsupported sdbus-c++ version "%s" (expected 2.x).\n' \
            "${SDBUS_CPP_VERSION}" >&2
        exit 1
    fi

    if [[ -z "${BUNDLE_VERSION}" || "${BUNDLE_VERSION}" =~ [[:space:]] ]]; then
        printf 'Error: invalid --bundle-version "%s".\n' "${BUNDLE_VERSION}" >&2
        exit 1
    fi
}

join_by_comma() {
    local IFS=', '
    local out=""
    local item
    for item in "$@"; do
        if [[ -z "${out}" ]]; then
            out="${item}"
        else
            out="${out}, ${item}"
        fi
    done
    printf '%s' "${out}"
}

render_control_file() {
    local depends_line
    depends_line="$(join_by_comma "${NOBLE_HOST_RUNTIME_DEPENDS[@]}")"
    cat <<EOF
Package: norse-hyprland-noctalia
Version: ${BUNDLE_VERSION}
Section: x11
Priority: optional
Architecture: ${TARGET_ARCH}
Maintainer: debian-update local builder <root@localhost>
Depends: ${depends_line}
Homepage: https://github.com/noctalia-dev/noctalia
Description: Isolated Hyprland + Noctalia v5 bundle for Ubuntu 24.04 LTS (noble)
 Self-contained Hyprland ${HYPRLAND_VERSION}, WirePlumber ${WIREPLUMBER_VERSION},
 sdbus-c++ ${SDBUS_CPP_VERSION}, and Noctalia ${NOCTALIA_VERSION} compiled inside
 Ubuntu 24.04 (GLIBC_2.39) with g++-14 and installed under
 ${OPT_PREFIX} with zero /usr/lib/ modifications.
EOF
}

render_session_wrapper() {
    cat <<'EOF'
#!/bin/sh
# Managed by debian-update
set -eu

OPT_ROOT="/opt/norse-apps/hyprland-noctalia"
export PATH="${OPT_ROOT}/bin:${PATH:-/usr/local/bin:/usr/bin:/bin}"
export XDG_DATA_DIRS="${OPT_ROOT}/share:${XDG_DATA_DIRS:-/usr/local/share:/usr/share}"
export XDG_CURRENT_DESKTOP=Hyprland
export XDG_SESSION_TYPE=wayland
export XDG_SESSION_DESKTOP=Hyprland
export QT_QPA_PLATFORM="wayland;xcb"
export GDK_BACKEND="wayland,x11,*"
export MOZ_ENABLE_WAYLAND=1

exec "${OPT_ROOT}/bin/Hyprland" "$@"
EOF
}

render_wayland_session_desktop() {
    cat <<EOF
[Desktop Entry]
Name=Norse Hyprland (Isolated /opt)
Comment=Hyprland + Noctalia v5 isolated bundle for Ubuntu 24.04 LTS
Exec=${OPT_PREFIX}/bin/norse-hyprland-session
TryExec=${OPT_PREFIX}/bin/Hyprland
Type=Application
DesktopNames=Hyprland
Keywords=tiling;wayland;compositor;
EOF
}

render_hyprland_portal() {
    cat <<'EOF'
[portal]
DBusName=org.freedesktop.impl.portal.desktop.hyprland
Interfaces=org.freedesktop.impl.portal.Screenshot;org.freedesktop.impl.portal.ScreenCast;org.freedesktop.impl.portal.GlobalShortcuts;
UseIn=Hyprland
EOF
}

print_plan() {
    local deb_name="norse-hyprland-noctalia_${BUNDLE_VERSION}_${TARGET_ARCH}.deb"
    cat <<EOF
Ubuntu 24.04 (noble) Isolated Hyprland + Noctalia v5 Bundle Build Plan
=======================================================================
Package:          norse-hyprland-noctalia
Version:          ${BUNDLE_VERSION}
Architecture:     ${TARGET_ARCH}
Base Image:       ${BASE_IMAGE} (GLIBC_2.39)
Compiler:         g++-14 / gcc-14
RPATH:            -Wl,-rpath,\$ORIGIN/../lib
Install Prefix:   ${OPT_PREFIX}/{bin,lib,libexec,share}
Output .deb:      ${OUTPUT_DIR}/${deb_name}

Bundled Components:
  - sdbus-c++     ${SDBUS_CPP_VERSION}
  - WirePlumber   ${WIREPLUMBER_VERSION}
  - Hyprland      ${HYPRLAND_VERSION}
  - Noctalia v5   ${NOCTALIA_VERSION}

Session & Portal Integration:
  - ${OPT_PREFIX}/bin/norse-hyprland-session
  - /usr/share/wayland-sessions/norse-hyprland.desktop
  - /usr/share/xdg-desktop-portal/portals/hyprland.portal

Stages:
  1. Launch rootless Podman container (${BASE_IMAGE}) with --userns=keep-id.
  2. Install Ubuntu 24.04 toolchain (g++-14, cmake, meson, ninja-build, pkgconf, wayland/mesa/pipewire-dev).
  3. Compile sdbus-c++ ${SDBUS_CPP_VERSION}, WirePlumber ${WIREPLUMBER_VERSION}, Hyprland ${HYPRLAND_VERSION}, and Noctalia ${NOCTALIA_VERSION}
     targeting ${OPT_PREFIX} with -Wl,-rpath,\$ORIGIN/../lib.
  4. Verify ELF GLIBC_* ceiling <= GLIBC_2.39 and reject any forbidden base-system ABI libs in ${OPT_PREFIX}/lib.
  5. Enforce Footprint Guard (zero /etc/, /usr/lib/, /lib/, /usr/include/ files) and build ${deb_name}.
  6. Print SHA-256 checksums for the generated .deb archive.

DEBIAN/control Template:
EOF
    render_control_file
}

verify_stage_footprint_and_abi() {
    local stage_dir="$1"
    local rel_path
    local base_name

    while IFS= read -r -d '' abs_path; do
        rel_path="/${abs_path#"${stage_dir}/"}"
        case "${rel_path}" in
            /DEBIAN|/DEBIAN/*)
                continue
                ;;
            ${OPT_PREFIX}/bin/*|${OPT_PREFIX}/lib/*|${OPT_PREFIX}/libexec/*|${OPT_PREFIX}/share/*)
                ;;
            /usr/share/wayland-sessions/norse-hyprland.desktop)
                ;;
            /usr/share/xdg-desktop-portal/portals/hyprland.portal)
                ;;
            *)
                printf 'Footprint Guard FAILED: path outside allowlist: %s\n' "${rel_path}" >&2
                return 1
                ;;
        esac

        if [[ "${rel_path}" == "${OPT_PREFIX}/lib/"* ]]; then
            base_name="$(basename "${rel_path}")"
            local forbidden
            for forbidden in "${BASE_ABI_FORBIDDEN_LIBS[@]}"; do
                if [[ "${base_name}" == "${forbidden}" ]]; then
                    printf 'ABI Guard FAILED: forbidden base-system library bundled: %s\n' "${rel_path}" >&2
                    return 1
                fi
            done
        fi
    done < <(find "${stage_dir}" -mindepth 1 \( -type f -o -type l \) -print0)

    local required
    for required in \
        "${stage_dir}${OPT_PREFIX}/bin/Hyprland" \
        "${stage_dir}${OPT_PREFIX}/bin/noctalia" \
        "${stage_dir}${OPT_PREFIX}/bin/norse-hyprland-session" \
        "${stage_dir}/usr/share/wayland-sessions/norse-hyprland.desktop" \
        "${stage_dir}/usr/share/xdg-desktop-portal/portals/hyprland.portal"; do
        if [[ ! -e "${required}" ]]; then
            printf 'Footprint Guard FAILED: missing required artifact: %s\n' "${required#"${stage_dir}"}" >&2
            return 1
        fi
    done
}

build_container_script() {
    cat <<EOF
#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
export CC=gcc-14
export CXX=g++-14
export CFLAGS="-O2 -pipe"
export CXXFLAGS="-O2 -pipe"
export LDFLAGS="-Wl,-rpath,\$ORIGIN/../lib"
export PKG_CONFIG_PATH="${OPT_PREFIX}/lib/pkgconfig:${OPT_PREFIX}/lib/x86_64-linux-gnu/pkgconfig:${OPT_PREFIX}/share/pkgconfig:\${PKG_CONFIG_PATH:-}"
export CMAKE_PREFIX_PATH="${OPT_PREFIX}"

apt-get update
apt-get install -y --no-install-recommends \
    ca-certificates curl git pkgconf cmake meson ninja-build \
    g++-14 gcc-14 patchelf python3-pip \
    libwayland-dev wayland-protocols libegl-dev libgles-dev libepoxy-dev \
    libxkbcommon-dev libxkbcommon-x11-dev libdrm-dev libgbm-dev libinput-dev \
    libudev-dev libdisplay-info-dev libliftoff-dev libseat-dev libpixman-1-dev \
    libcairo2-dev libpango1.0-dev libharfbuzz-dev libfreetype-dev libfontconfig-dev \
    librsvg2-dev libmd4c-dev libtomlplusplus-dev nlohmann-json3-dev libstb-dev \
    libglib2.0-dev libsecret-1-dev libsodium-dev libpam0g-dev \
    libpolkit-agent-1-dev libpolkit-gobject-1-dev libpipewire-0.3-dev \
    libcurl4-gnutls-dev libqalculate-dev libxml2-dev libical-dev \
    libwebp-dev libjxl-dev libsndfile1-dev libjemalloc-dev \
    libsystemd-dev libexpat1-dev uuid-dev libmagic-dev \
    libxcb-composite0-dev libxcb-ewmh-dev libxcb-icccm4-dev libxcb-res0-dev \
    libxcb-errors-dev libxcb-xfixes0-dev libpugixml-dev libre2-dev \
    libzip-dev libjpeg-dev liblcms2-dev libglaze-dev

mkdir -p /src "${OPT_PREFIX}"/{bin,lib,libexec,share} /stage

fetch_tarball() {
    local url="\$1"
    local dest="\$2"
    curl --silent --show-error --fail --location --proto '=https' --tlsv1.2 \
        --max-filesize 134217728 --output "\${dest}" "\${url}"
}

# 1. sdbus-c++ ${SDBUS_CPP_VERSION}
fetch_tarball "https://github.com/Kistler-Group/sdbus-cpp/archive/refs/tags/v${SDBUS_CPP_VERSION}.tar.gz" /src/sdbus-cpp.tar.gz
tar -xzf /src/sdbus-cpp.tar.gz -C /src
cmake -S "/src/sdbus-cpp-${SDBUS_CPP_VERSION}" -B /src/build-sdbus -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="${OPT_PREFIX}" \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_RPATH='$ORIGIN/../lib' \
    -DBUILD_SHARED_LIBS=ON \
    -DSDBUSCPP_BUILD_CODEGEN=ON
cmake --build /src/build-sdbus
cmake --install /src/build-sdbus

# 2. WirePlumber ${WIREPLUMBER_VERSION}
fetch_tarball "https://gitlab.freedesktop.org/pipewire/wireplumber/-/archive/${WIREPLUMBER_VERSION}/wireplumber-${WIREPLUMBER_VERSION}.tar.gz" /src/wireplumber.tar.gz
tar -xzf /src/wireplumber.tar.gz -C /src
meson setup /src/build-wp "/src/wireplumber-${WIREPLUMBER_VERSION}" \
    --prefix="${OPT_PREFIX}" --libdir=lib --buildtype=release \
    -Dsystem-lua=false -Ddoc=disabled -Dtests=false -Dintrospection=disabled
ninja -C /src/build-wp install

# 3. Hyprland ${HYPRLAND_VERSION} (with bundled subprojects isolated under ${OPT_PREFIX})
fetch_tarball "https://github.com/hyprwm/Hyprland/releases/download/v${HYPRLAND_VERSION}/source-v${HYPRLAND_VERSION}.tar.gz" /src/hyprland.tar.gz
tar -xzf /src/hyprland.tar.gz -C /src
HYPR_SRC="/src/hyprland-source"
if [[ ! -d "\${HYPR_SRC}" ]]; then
    HYPR_SRC="/src/Hyprland-${HYPRLAND_VERSION}"
fi
cmake -S "\${HYPR_SRC}" -B /src/build-hyprland -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="${OPT_PREFIX}" \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_RPATH='$ORIGIN/../lib' \
    -DNO_HYPRPM=ON
cmake --build /src/build-hyprland
cmake --install /src/build-hyprland

# 4. Noctalia v5 ${NOCTALIA_VERSION}
fetch_tarball "https://github.com/noctalia-dev/noctalia/archive/refs/tags/v${NOCTALIA_VERSION}.tar.gz" /src/noctalia.tar.gz
tar -xzf /src/noctalia.tar.gz -C /src
meson setup /src/build-noctalia "/src/noctalia-${NOCTALIA_VERSION}" \
    --prefix="${OPT_PREFIX}" --libdir=lib --libexecdir=libexec --buildtype=release \
    -Dsystem_libraries=false -Dtests=disabled \
    -Dcpp_link_args="-Wl,-rpath,\$ORIGIN/../lib"
ninja -C /src/build-noctalia install

# Verify all compiled ELF binaries stay <= GLIBC_2.39 (Noble host ceiling) and patch RPATHs.
for bin in "${OPT_PREFIX}/bin/"* "${OPT_PREFIX}/libexec/"* "${OPT_PREFIX}/lib/"*.so*; do
    [[ -f "\${bin}" && ! -L "\${bin}" ]] || continue
    if file "\${bin}" | grep -q "ELF "; then
        patchelf --set-rpath '$ORIGIN/../lib' "\${bin}" 2>/dev/null || true
        if readelf --version-info "\${bin}" 2>/dev/null | grep -E 'GLIBC_2\.(4[0-9]|[5-9][0-9])' >/dev/null; then
            echo "Error: ELF binary \${bin} exceeds GLIBC_2.39 ceiling!" >&2
            exit 1
        fi
    fi
done

cp -a "${OPT_PREFIX}" "/stage${OPT_PREFIX%/*}/"
EOF
}

run_build() {
    local tool
    for tool in podman dpkg-deb sha256sum find; do
        if ! command -v "${tool}" >/dev/null 2>&1; then
            printf 'Error: required build tool not found on PATH: %s\n' "${tool}" >&2
            exit 1
        fi
    done

    local deb_name="norse-hyprland-noctalia_${BUNDLE_VERSION}_${TARGET_ARCH}.deb"
    WORKDIR="$(mktemp -d)"
    trap cleanup EXIT

    local stage_dir="${WORKDIR}/stage"
    local container_script="${WORKDIR}/build-in-noble.sh"
    mkdir -p "${stage_dir}/DEBIAN" \
        "${stage_dir}${OPT_PREFIX}" \
        "${stage_dir}/usr/share/wayland-sessions" \
        "${stage_dir}/usr/share/xdg-desktop-portal/portals" \
        "${OUTPUT_DIR}"

    build_container_script > "${container_script}"
    chmod 0755 "${container_script}"

    podman run --rm --userns=keep-id \
        -v "${stage_dir}:/stage:rw" \
        -v "${container_script}:/tmp/build-in-noble.sh:ro" \
        "${BASE_IMAGE}" \
        /bin/bash /tmp/build-in-noble.sh

    render_session_wrapper > "${stage_dir}${OPT_PREFIX}/bin/norse-hyprland-session"
    chmod 0755 "${stage_dir}${OPT_PREFIX}/bin/norse-hyprland-session"

    render_wayland_session_desktop > "${stage_dir}/usr/share/wayland-sessions/norse-hyprland.desktop"
    chmod 0644 "${stage_dir}/usr/share/wayland-sessions/norse-hyprland.desktop"

    render_hyprland_portal > "${stage_dir}/usr/share/xdg-desktop-portal/portals/hyprland.portal"
    chmod 0644 "${stage_dir}/usr/share/xdg-desktop-portal/portals/hyprland.portal"

    render_control_file > "${stage_dir}/DEBIAN/control"
    chmod 0644 "${stage_dir}/DEBIAN/control"

    verify_stage_footprint_and_abi "${stage_dir}"

    local abs_output_dir
    abs_output_dir="$(cd "${OUTPUT_DIR}" && pwd)"
    local deb_path="${abs_output_dir}/${deb_name}"
    dpkg-deb --root-owner-group --build "${stage_dir}" "${deb_path}"
    chmod 0644 "${deb_path}"

    local deb_sha256
    deb_sha256="$(sha256sum "${deb_path}" | awk '{print $1}')"
    printf 'Built %s\n' "${deb_path}"
    printf 'SHA-256: %s\n' "${deb_sha256}"
    printf 'DEBIAN_UPDATE_NOBLE_HYPRLAND_DEB=%s\n' "${deb_path}"
    printf 'DEBIAN_UPDATE_NOBLE_HYPRLAND_SHA256=%s\n' "${deb_sha256}"
}

main() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --bundle-version)
                BUNDLE_VERSION="${2:-}"
                shift 2
                ;;
            --hyprland-version)
                HYPRLAND_VERSION="${2:-}"
                shift 2
                ;;
            --noctalia-version)
                NOCTALIA_VERSION="${2:-}"
                shift 2
                ;;
            --wireplumber-version)
                WIREPLUMBER_VERSION="${2:-}"
                shift 2
                ;;
            --sdbus-cpp-version)
                SDBUS_CPP_VERSION="${2:-}"
                shift 2
                ;;
            --arch)
                TARGET_ARCH="${2:-}"
                shift 2
                ;;
            --base-image)
                BASE_IMAGE="${2:-}"
                shift 2
                ;;
            --output-dir)
                OUTPUT_DIR="${2:-}"
                shift 2
                ;;
            --print-plan)
                PRINT_PLAN=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                printf 'Error: unknown option "%s". Use --help for usage.\n' "$1" >&2
                exit 1
                ;;
        esac
    done

    validate_inputs

    if [[ "${PRINT_PLAN}" -eq 1 ]]; then
        print_plan
        exit 0
    fi

    run_build
}

main "$@"
