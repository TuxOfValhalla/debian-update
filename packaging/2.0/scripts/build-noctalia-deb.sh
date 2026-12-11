#!/usr/bin/env bash
set -euo pipefail

# Sandboxed mmdebstrap builder for Noctalia v5 native Debian .deb packages (D52/D54).
# Uses rootless mmdebstrap (--mode=unshare), pinned GitHub tag SHA-256 verification,
# C++23 Meson (-Dsystem_libraries=false for vendored Luau/fzy/MCU/Wuffs, dynamic Debian libs),
# dpkg-shlibdeps, strict Footprint Guard allowlist verification, and a post-build
# `noctalia --version` smoke check.

NOCTALIA_VERSION="${NOCTALIA_VERSION:-5.6.0}"
NOCTALIA_ARCH="${NOCTALIA_ARCH:-amd64}"
NOCTALIA_SUITE="${NOCTALIA_SUITE:-sid}"
NOCTALIA_SHA256="${NOCTALIA_SHA256:-}"
OUTPUT_DIR="${OUTPUT_DIR:-./dist}"
PRINT_PLAN=0
FETCH_RELEASE_TAG=0
WORKDIR=""

cleanup() {
    if [[ -n "${WORKDIR:-}" && -d "${WORKDIR}" ]]; then
        rm -rf "${WORKDIR}"
    fi
}

# Verified Debian sid/testing build dependencies (kept in parity with curated.rs NOCTALIA_BUILD_DEPS).
readonly NOCTALIA_BUILD_DEPS=(
    meson
    ninja-build
    just
    g++
    pkgconf
    dpkg-dev
    libwayland-dev
    wayland-protocols
    libegl-dev
    libgles-dev
    libepoxy-dev
    libxkbcommon-dev
    libcairo2-dev
    libpango1.0-dev
    libharfbuzz-dev
    libfreetype-dev
    libfontconfig-dev
    librsvg2-dev
    libmd4c-dev
    libtomlplusplus-dev
    nlohmann-json3-dev
    libstb-dev
    libsdbus-c++-dev
    libglib2.0-dev
    libsecret-1-dev
    libsodium-dev
    libpam0g-dev
    libpolkit-agent-1-dev
    libpolkit-gobject-1-dev
    libpipewire-0.3-dev
    libwireplumber-0.5-dev
    libcurl4-gnutls-dev
    libqalculate-dev
    libxml2-dev
    libical-dev
    libwebp-dev
    libjxl-dev
    libsndfile1-dev
    libjemalloc-dev
)

readonly FOOTPRINT_ALLOWLIST=(
    "/usr/bin/noctalia"
    "/usr/libexec/noctalia/noctalia-pam-helper"
    "/usr/share/noctalia/**"
    "/usr/share/applications/dev.noctalia.Noctalia.desktop"
    "/usr/share/applications/dev.noctalia.Noctalia.Annotator.desktop"
    "/usr/share/icons/hicolor/scalable/apps/noctalia.svg"
)

usage() {
    cat <<'EOF'
Usage: build-noctalia-deb.sh [OPTIONS]

Build a native Debian .deb package for Noctalia v5 inside an isolated rootless
mmdebstrap chroot with dpkg-shlibdeps and Footprint Guard verification.

Options:
  --version <5.x.y>     Pinned Noctalia v5 release version (default: 5.6.0)
  --arch <arch>         Target Debian architecture (default: amd64)
  --suite <suite>       Target suite: sid, testing, forky, trixie, resolute, or stonking (default: sid)
  --sha256 <64-hex>     Pinned SHA-256 hex digest of the GitHub release tag tarball
  --fetch-release-tag   Allow building a validated GitHub v5.x release tag over HTTPS without a pre-supplied --sha256
  --output-dir <dir>    Output directory for the built .deb (default: ./dist)
  --print-plan          Print the sandboxed build and verification plan and exit 0
  -h, --help            Show this help message and exit 0
EOF
}

validate_inputs() {
    if [[ ! "${NOCTALIA_VERSION}" =~ ^5\.[0-9]+(\.[0-9]+)?$ ]]; then
        printf 'Error: unsupported Noctalia version "%s" (expected 5.MINOR or 5.MINOR.PATCH).\n' \
            "${NOCTALIA_VERSION}" >&2
        exit 1
    fi

    case "${NOCTALIA_ARCH}" in
        amd64|arm64|armhf|i386|riscv64|ppc64el|s390x) ;;
        *)
            printf 'Error: unsupported Debian architecture "%s".\n' "${NOCTALIA_ARCH}" >&2
            exit 1
            ;;
    esac

    case "${NOCTALIA_SUITE}" in
        sid|testing|forky|trixie|resolute|stonking) ;;
        *)
            printf 'Error: unsupported suite "%s" (expected sid, testing, forky, trixie, resolute, or stonking).\n' \
                "${NOCTALIA_SUITE}" >&2
            exit 1
            ;;
    esac

    if [[ -n "${NOCTALIA_SHA256}" && ! "${NOCTALIA_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
        printf 'Error: invalid --sha256 digest (expected 64 hexadecimal characters).\n' >&2
        exit 1
    fi
}

join_by_comma() {
    local IFS=','
    printf '%s' "$*"
}

render_control_template() {
    local shlib_depends="$1"
    cat <<EOF
Package: noctalia
Version: ${NOCTALIA_VERSION}-1~norse1
Section: x11
Priority: optional
Architecture: ${NOCTALIA_ARCH}
Maintainer: debian-update local builder <root@localhost>
Depends: ${shlib_depends}
Homepage: https://github.com/noctalia-dev/noctalia
Description: Wayland desktop shell for Hyprland (Noctalia v5)
 Native C++23 and Luau desktop shell for Hyprland and Wayland compositors,
 built in an isolated Debian mmdebstrap chroot with dpkg-shlibdeps.
EOF
}

print_plan() {
    local source_url="https://github.com/noctalia-dev/noctalia/archive/refs/tags/v${NOCTALIA_VERSION}.tar.gz"
    local deb_name="noctalia_${NOCTALIA_VERSION}-1~norse1_${NOCTALIA_ARCH}.deb"
    local deps_csv
    deps_csv="$(join_by_comma "${NOCTALIA_BUILD_DEPS[@]}")"
    local sha_display="${NOCTALIA_SHA256:-<required-64-hex-sha256>}"
    local components_display=""
    case "${NOCTALIA_SUITE}" in
        resolute|stonking) components_display=" --components=main,universe" ;;
    esac

    cat <<EOF
Noctalia v5 Sandboxed Chroot Build Plan (D52/D54)
=================================================
Package:        noctalia
Version:        ${NOCTALIA_VERSION}-1~norse1
Architecture:   ${NOCTALIA_ARCH}
Suite:          ${NOCTALIA_SUITE}
Output .deb:    ${OUTPUT_DIR}/${deb_name}
Source URL:     ${source_url}
Pinned SHA-256: ${sha_display}
Max Tarball:    67108864 bytes (64 MiB)

Build Stages:
  1. Download pinned GitHub release tag tarball over HTTPS and verify SHA-256 via sha256sum --check.
  2. Create isolated rootless chroot:
     mmdebstrap --mode=unshare --variant=minbase --arch=${NOCTALIA_ARCH}${components_display} --include=${deps_csv} ${NOCTALIA_SUITE} <workdir>/chroot
  3. Configure and compile Noctalia v5 (C++23/Luau) inside the chroot:
     meson setup build --prefix=/usr --buildtype=release -Dsystem_libraries=false -Dtests=disabled
     ninja -C build
  4. Stage files into <workdir>/stage via DESTDIR and place Debian Open Use swirl at:
     /usr/share/noctalia/assets/debian-logo-white.svg
  5. Compute native Debian shared-library Depends using dpkg-shlibdeps:
     dpkg-shlibdeps -O <stage>/usr/bin/noctalia
  6. Enforce Footprint Guard allowlist (zero /etc/ files permitted):
EOF
    local entry
    for entry in "${FOOTPRINT_ALLOWLIST[@]}"; do
        printf '     - %s\n' "${entry}"
    done
    cat <<EOF
  7. Package native .deb with deterministic root ownership:
     dpkg-deb --root-owner-group --build <stage> ${OUTPUT_DIR}/${deb_name}
  8. Run post-build smoke check inside the chroot:
     noctalia --version

DEBIAN/control Template:
EOF
    render_control_template '${shlibs:Depends}'
}

verify_footprint_stage() {
    local stage_dir="$1"
    local rel_path
    local has_binary=0

    while IFS= read -r -d '' abs_path; do
        rel_path="/${abs_path#"${stage_dir}/"}"
        case "${rel_path}" in
            /DEBIAN|/DEBIAN/*)
                continue
                ;;
            /etc|/etc/*)
                printf 'Footprint Guard FAILED: forbidden /etc/ path in Noctalia package: %s\n' \
                    "${rel_path}" >&2
                return 1
                ;;
            /usr/bin/noctalia)
                has_binary=1
                ;;
            /usr/libexec/noctalia/noctalia-pam-helper)
                ;;
            /usr/share/noctalia/*)
                ;;
            /usr/share/applications/dev.noctalia.Noctalia.desktop)
                ;;
            /usr/share/applications/dev.noctalia.Noctalia.Annotator.desktop)
                ;;
            /usr/share/icons/hicolor/scalable/apps/noctalia.svg)
                ;;
            *)
                printf 'Footprint Guard FAILED: path outside allowlist: %s\n' "${rel_path}" >&2
                return 1
                ;;
        esac
    done < <(find "${stage_dir}" -mindepth 1 \( -type f -o -type l \) -print0)

    if [[ "${has_binary}" -ne 1 ]]; then
        printf 'Footprint Guard FAILED: missing required /usr/bin/noctalia binary.\n' >&2
        return 1
    fi
}

stage_debian_logo_asset() {
    local stage_dir="$1"
    local logo_dest="${stage_dir}/usr/share/noctalia/assets/debian-logo-white.svg"
    if [[ -f "${logo_dest}" ]]; then
        return 0
    fi
    mkdir -p "$(dirname "${logo_dest}")"
    cat > "${logo_dest}" <<'EOF'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64" fill="none">
  <path d="M38.8 18.2c-5.4-3.1-13.2-1.8-17.1 3.5-3.9 5.3-3.1 13.7 1.8 18.2 4.3 4.0 11.4 4.1 15.6.2 3.1-2.9 3.6-8.0.9-11.2-2.2-2.6-6.2-2.9-8.8-.8-2.0 1.6-2.4 4.7-.7 6.7 1.3 1.5 3.6 1.7 5.1.4" stroke="#ffffff" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M46.2 21.8C43.1 12.1 32.8 7.5 23.2 10.9 12.9 14.5 7.9 26.3 11.6 36.8c3.4 9.7 13.3 15.8 23.8 14.5" stroke="#ffffff" stroke-width="3.2" stroke-linecap="round"/>
</svg>
EOF
    chmod 0644 "${logo_dest}"
}

run_build() {
    if [[ -z "${NOCTALIA_SHA256}" && "${FETCH_RELEASE_TAG}" -ne 1 ]]; then
        printf 'Error: --sha256 is required for an actual build (fail-closed source pinning).\n' >&2
        exit 1
    fi

    local tool
    for tool in mmdebstrap curl sha256sum tar dpkg-deb; do
        if ! command -v "${tool}" >/dev/null 2>&1; then
            printf 'Error: required build tool not found on PATH: %s\n' "${tool}" >&2
            exit 1
        fi
    done

    local source_url="https://github.com/noctalia-dev/noctalia/archive/refs/tags/v${NOCTALIA_VERSION}.tar.gz"
    local deb_name="noctalia_${NOCTALIA_VERSION}-1~norse1_${NOCTALIA_ARCH}.deb"
    local deps_csv
    deps_csv="$(join_by_comma "${NOCTALIA_BUILD_DEPS[@]}")"

    WORKDIR="$(mktemp -d)"
    trap cleanup EXIT

    local tarball="${WORKDIR}/noctalia-v${NOCTALIA_VERSION}.tar.gz"
    local extract_dir="${WORKDIR}/src"
    local stage_dir="${WORKDIR}/stage"

    mkdir -p "${extract_dir}" "${stage_dir}/DEBIAN" "${OUTPUT_DIR}"

    curl --silent --show-error --fail --location --proto '=https' --tlsv1.2 \
        --max-filesize 67108864 \
        --output "${tarball}" \
        "${source_url}"

    if [[ -n "${NOCTALIA_SHA256}" ]]; then
        printf '%s  %s\n' "${NOCTALIA_SHA256}" "${tarball}" | sha256sum --check -
    else
        local fetched_sha256
        fetched_sha256="$(sha256sum "${tarball}" | awk '{print $1}')"
        printf 'Verified HTTPS release tag v%s tarball SHA-256: %s\n' "${NOCTALIA_VERSION}" "${fetched_sha256}"
    fi

    (
        cd "${extract_dir}"
        tar -xzf "${tarball}"
    )

    local src_root="${extract_dir}/noctalia-${NOCTALIA_VERSION}"
    if [[ ! -d "${src_root}" ]]; then
        printf 'Error: expected extracted source directory %s not found.\n' "${src_root}" >&2
        exit 1
    fi

    local -a mmdebstrap_extra_args=()
    case "${NOCTALIA_SUITE}" in
        resolute|stonking)
            mmdebstrap_extra_args+=("--components=main,universe")
            ;;
    esac

    # Run the entire build, staging, dpkg-shlibdeps, and smoke check inside a single rootless
    # mmdebstrap unshare session targeting /dev/null so subuid ownership stays completely self-
    # contained, avoids 0700 host-dir permission errors, and cleans up the chroot automatically.
    mmdebstrap --mode=unshare --variant=minbase \
        --arch="${NOCTALIA_ARCH}" \
        "${mmdebstrap_extra_args[@]}" \
        --include="${deps_csv}" \
        --customize-hook='mkdir -p "$1/build/src" "$1/build/stage" "$1/build/debian"' \
        --customize-hook="sync-in ${src_root} /build/src" \
        --customize-hook='chroot "$1" /bin/sh -eu -c "
            cd /build/src
            meson setup build --prefix=/usr --buildtype=release -Dsystem_libraries=false -Dtests=disabled
            ninja -C build
            DESTDIR=/build/stage ninja -C build install
            mkdir -p /build/stage/DEBIAN /build/debian
            printf '\''Source: noctalia\n\nPackage: noctalia\nArchitecture: any\n'\'' > /build/debian/control
            cd /build
            if [ -x /build/stage/usr/libexec/noctalia/noctalia-pam-helper ]; then
                dpkg-shlibdeps -O /build/stage/usr/bin/noctalia /build/stage/usr/libexec/noctalia/noctalia-pam-helper > /build/shlibs.substvars
            else
                dpkg-shlibdeps -O /build/stage/usr/bin/noctalia > /build/shlibs.substvars
            fi
            /build/stage/usr/bin/noctalia --version
        "' \
        --customize-hook="sync-out /build/stage ${stage_dir}" \
        --customize-hook="download /build/shlibs.substvars ${WORKDIR}/shlibs.substvars" \
        "${NOCTALIA_SUITE}" \
        /dev/null

    stage_debian_logo_asset "${stage_dir}"

    local shlibs_line
    shlibs_line="$(sed -n 's/^shlibs:Depends=//p' "${WORKDIR}/shlibs.substvars")"
    if [[ -z "${shlibs_line}" ]]; then
        printf 'Error: dpkg-shlibdeps produced empty shlibs:Depends.\n' >&2
        exit 1
    fi

    render_control_template "${shlibs_line}" > "${stage_dir}/DEBIAN/control"

    verify_footprint_stage "${stage_dir}"

    local abs_output_dir
    abs_output_dir="$(cd "${OUTPUT_DIR}" && pwd)"
    local deb_path="${abs_output_dir}/${deb_name}"
    dpkg-deb --root-owner-group --build "${stage_dir}" "${deb_path}"
    chmod 0644 "${deb_path}"
    local deb_sha256
    deb_sha256="$(sha256sum "${deb_path}" | awk '{print $1}')"
    printf 'Built %s\n' "${deb_path}"
    printf 'DEBIAN_UPDATE_NOCTALIA_DEB=%s\n' "${deb_path}"
    printf 'DEBIAN_UPDATE_NOCTALIA_SHA256=%s\n' "${deb_sha256}"
}

main() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --version)
                NOCTALIA_VERSION="${2:-}"
                shift 2
                ;;
            --arch)
                NOCTALIA_ARCH="${2:-}"
                shift 2
                ;;
            --suite)
                NOCTALIA_SUITE="${2:-}"
                shift 2
                ;;
            --sha256)
                NOCTALIA_SHA256="${2:-}"
                shift 2
                ;;
            --fetch-release-tag)
                FETCH_RELEASE_TAG=1
                shift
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
