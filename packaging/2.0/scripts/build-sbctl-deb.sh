#!/usr/bin/env bash
set -euo pipefail

# Isolated Debian .deb builder for norse-sbctl-bin (Phase 13B).
# Packages upstream Foxboron/sbctl strictly under /opt/norse-apps/sbctl/ for
# opt-in Secure Boot Mode 2 ONLY, with zero Conflicts/Replaces/Provides against
# grub-efi-amd64 or shim-signed, zero pacman/systemd/kernel auto-hooks, and
# strict Footprint Guard allowlist enforcement before dpkg-deb --build.

SBCTL_VERSION="${SBCTL_VERSION:-0.18}"
SBCTL_ARCH="${SBCTL_ARCH:-amd64}"
SBCTL_SHA256="${SBCTL_SHA256:-}"
OUTPUT_DIR="${OUTPUT_DIR:-./dist}"
PRINT_PLAN=0

readonly SBCTL_PREFIX="/opt/norse-apps/sbctl"
readonly FOOTPRINT_ALLOWLIST=(
    "${SBCTL_PREFIX}/bin/sbctl"
    "${SBCTL_PREFIX}/share/LICENSE"
)

usage() {
    cat <<'EOF'
Usage: build-sbctl-deb.sh [OPTIONS]

Build an isolated Debian .deb package (norse-sbctl-bin) installing upstream
Foxboron/sbctl strictly under /opt/norse-apps/sbctl/ with zero auto-hooks.

Options:
  --version <x.y[.z]>   Pinned upstream sbctl release version (default: 0.18)
  --arch <arch>         Target Debian architecture (default: amd64)
  --sha256 <64-hex>     Pinned SHA-256 hex digest of the upstream release tarball
  --output-dir <dir>    Output directory for the built .deb (default: ./dist)
  --print-plan          Print the isolated build and verification plan and exit 0
  -h, --help            Show this help message and exit 0
EOF
}

validate_inputs() {
    if [[ ! "${SBCTL_VERSION}" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
        printf 'Error: unsupported sbctl version "%s" (expected MAJOR.MINOR or MAJOR.MINOR.PATCH).\n' \
            "${SBCTL_VERSION}" >&2
        exit 1
    fi

    case "${SBCTL_ARCH}" in
        amd64|arm64|riscv64) ;;
        *)
            printf 'Error: unsupported Debian architecture "%s" for sbctl.\n' "${SBCTL_ARCH}" >&2
            exit 1
            ;;
    esac

    if [[ -n "${SBCTL_SHA256}" && ! "${SBCTL_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
        printf 'Error: invalid --sha256 digest (expected 64 hexadecimal characters).\n' >&2
        exit 1
    fi
}

render_control_template() {
    cat <<EOF
Package: norse-sbctl-bin
Version: ${SBCTL_VERSION}-1~norse1
Section: admin
Priority: optional
Architecture: ${SBCTL_ARCH}
Maintainer: Tux of Valhalla <tuxofvalhalla@proton.me>
Recommends: efibootmgr, sbsigntool
Homepage: https://github.com/Foxboron/sbctl
Description: Isolated sbctl UEFI Secure Boot key manager (Norse, Mode 2 opt-in)
 Upstream Foxboron/sbctl CLI packaged strictly under /opt/norse-apps/sbctl/
 for opt-in custom PK/KEK/db Secure Boot management without pacman, systemd,
 or kernel auto-signing hooks.
EOF
}

print_plan() {
    local source_url="https://github.com/Foxboron/sbctl/archive/refs/tags/${SBCTL_VERSION}.tar.gz"
    local deb_name="norse-sbctl-bin_${SBCTL_VERSION}-1~norse1_${SBCTL_ARCH}.deb"
    local sha_display="${SBCTL_SHA256:-<required-64-hex-sha256>}"

    cat <<EOF
sbctl Isolated Debian Package Build Plan (norse-sbctl-bin)
==========================================================
Package:        norse-sbctl-bin
Version:        ${SBCTL_VERSION}-1~norse1
Architecture:   ${SBCTL_ARCH}
Prefix:         ${SBCTL_PREFIX}
Output .deb:    ${OUTPUT_DIR}/${deb_name}
Source URL:     ${source_url}
Pinned SHA-256: ${sha_display}
Max Tarball:    33554432 bytes (32 MiB)

Build Stages:
  1. Download pinned upstream Foxboron/sbctl release tarball over HTTPS and verify SHA-256 via sha256sum --check.
  2. Extract tarball inside a private temporary workdir (never changing directory via tar flag).
  3. Build static Go CLI binary (CGO_ENABLED=0 GOOS=linux GOARCH=${SBCTL_ARCH}) from ./cmd/sbctl.
  4. Stage files strictly under ${SBCTL_PREFIX}/ (zero pacman, systemd, or kernel auto-hooks):
     - ${SBCTL_PREFIX}/bin/sbctl (0755)
     - ${SBCTL_PREFIX}/share/LICENSE (0644)
  5. Enforce Footprint Guard allowlist (zero /usr, /etc, /boot, /EFI, or setuid/setgid entries):
EOF
    local entry
    for entry in "${FOOTPRINT_ALLOWLIST[@]}"; do
        printf '     - %s\n' "${entry}"
    done
    cat <<EOF
  6. Package native .deb with deterministic root ownership:
     dpkg-deb --root-owner-group --build <stage> ${OUTPUT_DIR}/${deb_name}

DEBIAN/control Template:
EOF
    render_control_template
}

verify_footprint_stage() {
    local stage_dir="$1"
    local rel_path
    local has_bin=0
    local has_license=0

    if [[ -n "$(find "${stage_dir}" -mindepth 1 -perm /6000 -print -quit)" ]]; then
        printf 'Footprint Guard FAILED: setuid/setgid entry detected in staged package.\n' >&2
        return 1
    fi

    while IFS= read -r -d '' abs_path; do
        rel_path="/${abs_path#"${stage_dir}/"}"
        case "${rel_path}" in
            /DEBIAN|/DEBIAN/*)
                continue
                ;;
            "${SBCTL_PREFIX}/bin/sbctl")
                has_bin=1
                ;;
            "${SBCTL_PREFIX}/share/LICENSE")
                has_license=1
                ;;
            *)
                printf 'Footprint Guard FAILED: path outside LocalBootloader allowlist: %s\n' \
                    "${rel_path}" >&2
                return 1
                ;;
        esac
    done < <(find "${stage_dir}" -mindepth 1 \( -type f -o -type l \) -print0)

    if [[ "${has_bin}" -ne 1 || "${has_license}" -ne 1 ]]; then
        printf 'Footprint Guard FAILED: missing required payload file(s) under %s/.\n' \
            "${SBCTL_PREFIX}" >&2
        return 1
    fi
}

BUILD_WORKDIR=""
cleanup() {
    if [[ -n "${BUILD_WORKDIR}" && -d "${BUILD_WORKDIR}" ]]; then
        rm -rf "${BUILD_WORKDIR}"
    fi
}
trap cleanup EXIT

run_build() {
    if [[ -z "${SBCTL_SHA256}" ]]; then
        printf 'Error: --sha256 is required for an actual build (fail-closed source pinning).\n' >&2
        exit 1
    fi

    local tool
    for tool in curl sha256sum tar go dpkg-deb; do
        if ! command -v "${tool}" >/dev/null 2>&1; then
            printf 'Error: required build tool not found on PATH: %s\n' "${tool}" >&2
            exit 1
        fi
    done

    local source_url="https://github.com/Foxboron/sbctl/archive/refs/tags/${SBCTL_VERSION}.tar.gz"
    local deb_name="norse-sbctl-bin_${SBCTL_VERSION}-1~norse1_${SBCTL_ARCH}.deb"

    BUILD_WORKDIR="$(mktemp -d)"
    local workdir="${BUILD_WORKDIR}"

    local tarball="${workdir}/sbctl-${SBCTL_VERSION}.tar.gz"
    local extract_dir="${workdir}/src"
    local stage_dir="${workdir}/stage"

    mkdir -p "${extract_dir}" \
        "${stage_dir}/DEBIAN" \
        "${stage_dir}${SBCTL_PREFIX}/bin" \
        "${stage_dir}${SBCTL_PREFIX}/share" \
        "${OUTPUT_DIR}"

    curl --fail --location --proto '=https' --tlsv1.2 \
        --max-filesize 33554432 \
        --output "${tarball}" \
        "${source_url}"

    printf '%s  %s\n' "${SBCTL_SHA256}" "${tarball}" | sha256sum --check -

    (
        cd "${extract_dir}"
        tar -xzf "${tarball}"
    )

    local src_root="${extract_dir}/sbctl-${SBCTL_VERSION}"
    if [[ ! -d "${src_root}" ]]; then
        printf 'Error: expected extracted source directory %s not found.\n' "${src_root}" >&2
        exit 1
    fi

    local built_bin="${workdir}/sbctl"
    (
        cd "${src_root}"
        CGO_ENABLED=0 GOOS=linux GOARCH="${SBCTL_ARCH}" \
            go build -trimpath -ldflags="-s -w" -o "${built_bin}" ./cmd/sbctl
    )

    local license_file=""
    local candidate
    for candidate in "${src_root}/LICENSE" "${src_root}/LICENSE.md" "${src_root}/COPYING"; do
        if [[ -f "${candidate}" ]]; then
            license_file="${candidate}"
            break
        fi
    done
    if [[ -z "${license_file}" ]]; then
        printf 'Error: upstream LICENSE file not found under %s.\n' "${src_root}" >&2
        exit 1
    fi

    install -m 0755 "${built_bin}" "${stage_dir}${SBCTL_PREFIX}/bin/sbctl"
    install -m 0644 "${license_file}" "${stage_dir}${SBCTL_PREFIX}/share/LICENSE"

    render_control_template > "${stage_dir}/DEBIAN/control"

    verify_footprint_stage "${stage_dir}"

    dpkg-deb --root-owner-group --build "${stage_dir}" "${OUTPUT_DIR}/${deb_name}"
    printf 'Built %s/%s\n' "${OUTPUT_DIR}" "${deb_name}"
}

main() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --version)
                SBCTL_VERSION="${2:-}"
                shift 2
                ;;
            --arch)
                SBCTL_ARCH="${2:-}"
                shift 2
                ;;
            --sha256)
                SBCTL_SHA256="${2:-}"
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
