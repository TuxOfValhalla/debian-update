#!/usr/bin/env bash
set -euo pipefail

# Isolated Debian .deb builder for norse-limine-bin (Wave 13).
# Packages upstream Limine strictly under /opt/norse-apps/limine/ with zero
# Conflicts/Replaces/Provides against grub-efi-amd64 or shim-signed, verifies
# Enrollment::Unenrolled (++CONFIG_B2SUM_SIGNATURE++ + 128 ASCII '0's) on
# BOOTX64.EFI, and enforces the strict Footprint Guard allowlist before
# running dpkg-deb --root-owner-group --build.

LIMINE_VERSION="${LIMINE_VERSION:-12.11.3}"
LIMINE_ARCH="${LIMINE_ARCH:-amd64}"
LIMINE_SHA256="${LIMINE_SHA256:-}"
# Pinned official Limine v12.11.3 limine-binary.tar.gz SHA-256 (prebuilt BOOTX64.EFI + host limine.c)
readonly DEFAULT_LIMINE_12_11_3_SHA256="1bd3116e73f58024abd4b288e6045aa5b2b74a3be5326820c7b06a0a9a6d30e6"
OUTPUT_DIR="${OUTPUT_DIR:-./dist}"
PRINT_PLAN=0

readonly LIMINE_PREFIX="/opt/norse-apps/limine"
readonly FOOTPRINT_ALLOWLIST=(
    "${LIMINE_PREFIX}/bin/limine"
    "${LIMINE_PREFIX}/share/BOOTX64.EFI"
    "${LIMINE_PREFIX}/share/LICENSE"
)

usage() {
    cat <<'EOF'
Usage: build-limine-deb.sh [OPTIONS]

Build an isolated Debian .deb package (norse-limine-bin) installing Limine
strictly under /opt/norse-apps/limine/ with zero GRUB/shim collisions.

Options:
  --version <x.y.z>     Pinned upstream Limine release version (default: 12.11.3)
  --arch <arch>         Target Debian architecture (default: amd64)
  --sha256 <64-hex>     Pinned SHA-256 hex digest of the upstream release tarball
  --output-dir <dir>    Output directory for the built .deb (default: ./dist)
  --print-plan          Print the isolated build and verification plan and exit 0
  -h, --help            Show this help message and exit 0
EOF
}

validate_inputs() {
    if [[ ! "${LIMINE_VERSION}" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
        printf 'Error: unsupported Limine version "%s" (expected MAJOR.MINOR or MAJOR.MINOR.PATCH).\n' \
            "${LIMINE_VERSION}" >&2
        exit 1
    fi

    case "${LIMINE_ARCH}" in
        amd64|arm64|riscv64) ;;
        *)
            printf 'Error: unsupported Debian architecture "%s" for Limine.\n' "${LIMINE_ARCH}" >&2
            exit 1
            ;;
    esac

    if [[ -n "${LIMINE_SHA256}" && ! "${LIMINE_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
        printf 'Error: invalid --sha256 digest (expected 64 hexadecimal characters).\n' >&2
        exit 1
    fi
}

render_control_template() {
    local depends_line="$1"
    cat <<EOF
Package: norse-limine-bin
Version: ${LIMINE_VERSION}-1~norse1
Section: admin
Priority: optional
Architecture: ${LIMINE_ARCH}
Maintainer: Tux of Valhalla <tuxofvalhalla@proton.me>
Depends: ${depends_line}
Recommends: efibootmgr, sbsigntool
Homepage: https://github.com/limine-bootloader/limine
Description: Isolated Limine UEFI bootloader runtime and CLI (Norse)
 Upstream Limine host CLI and unenrolled UEFI binary packaged strictly under
 /opt/norse-apps/limine/ for zero-conflict coexistence with Debian GRUB,
 shim-signed, and rEFInd.
EOF
}

print_plan() {
    local source_url="https://github.com/limine-bootloader/limine/releases/download/v${LIMINE_VERSION}/limine-binary.tar.gz"
    local deb_name="norse-limine-bin_${LIMINE_VERSION}-1~norse1_${LIMINE_ARCH}.deb"
    local sha_display="${LIMINE_SHA256}"
    if [[ -z "${sha_display}" && "${LIMINE_VERSION}" == "12.11.3" ]]; then
        sha_display="${DEFAULT_LIMINE_12_11_3_SHA256}"
    fi
    sha_display="${sha_display:-<required-64-hex-sha256>}"

    cat <<EOF
Limine Isolated Debian Package Build Plan (norse-limine-bin)
============================================================
Package:        norse-limine-bin
Version:        ${LIMINE_VERSION}-1~norse1
Architecture:   ${LIMINE_ARCH}
Prefix:         ${LIMINE_PREFIX}
Output .deb:    ${OUTPUT_DIR}/${deb_name}
Source URL:     ${source_url}
Pinned SHA-256: ${sha_display}
Max Tarball:    33554432 bytes (32 MiB)

Build Stages:
  1. Download pinned upstream Limine release tarball over HTTPS and verify SHA-256 via sha256sum --check.
  2. Extract tarball inside a private temporary workdir (never using tar -C).
  3. Compile host limine CLI and UEFI x86_64 binary (--enable-uefi-x86-64 or prebuilt BOOTX64.EFI) against Debian libc6.
  4. Stage files strictly under ${LIMINE_PREFIX}/:
     - ${LIMINE_PREFIX}/bin/limine (0755)
     - ${LIMINE_PREFIX}/share/BOOTX64.EFI (0644)
     - ${LIMINE_PREFIX}/share/LICENSE (0644)
  5. Post-build Enrollment::Unenrolled validation on BOOTX64.EFI:
     Assert ASCII marker ++CONFIG_B2SUM_SIGNATURE++ followed by 128 ASCII '0' bytes.
  6. Enforce Footprint Guard allowlist (zero /usr, /etc, /boot, /EFI, or setuid/setgid entries):
EOF
    local entry
    for entry in "${FOOTPRINT_ALLOWLIST[@]}"; do
        printf '     - %s\n' "${entry}"
    done
    cat <<EOF
  7. Package native .deb with deterministic root ownership:
     dpkg-deb --root-owner-group --build <stage> ${OUTPUT_DIR}/${deb_name}

DEBIAN/control Template:
EOF
    render_control_template 'libc6'
}

verify_unenrolled_efi() {
    local efi_path="$1"
    local zeros
    zeros="$(printf '0%.0s' {1..128})"
    local expected_marker="++CONFIG_B2SUM_SIGNATURE++${zeros}"

    if [[ ! -f "${efi_path}" || ! -s "${efi_path}" ]]; then
        printf 'Enrollment check FAILED: missing or empty UEFI binary %s\n' "${efi_path}" >&2
        return 1
    fi

    if ! LC_ALL=C grep -a -F -q -- "${expected_marker}" "${efi_path}"; then
        printf 'Enrollment check FAILED: %s does not match Enrollment::Unenrolled (++CONFIG_B2SUM_SIGNATURE++ + 128 ASCII 0s).\n' \
            "${efi_path}" >&2
        return 1
    fi
}

verify_footprint_stage() {
    local stage_dir="$1"
    local rel_path
    local has_bin=0
    local has_efi=0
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
            "${LIMINE_PREFIX}/bin/limine")
                has_bin=1
                ;;
            "${LIMINE_PREFIX}/share/BOOTX64.EFI")
                has_efi=1
                ;;
            "${LIMINE_PREFIX}/share/LICENSE")
                has_license=1
                ;;
            *)
                printf 'Footprint Guard FAILED: path outside LocalBootloader allowlist: %s\n' \
                    "${rel_path}" >&2
                return 1
                ;;
        esac
    done < <(find "${stage_dir}" -mindepth 1 \( -type f -o -type l \) -print0)

    if [[ "${has_bin}" -ne 1 || "${has_efi}" -ne 1 || "${has_license}" -ne 1 ]]; then
        printf 'Footprint Guard FAILED: missing required payload file(s) under %s/.\n' \
            "${LIMINE_PREFIX}" >&2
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
    if [[ -z "${LIMINE_SHA256}" && "${LIMINE_VERSION}" == "12.11.3" ]]; then
        LIMINE_SHA256="${DEFAULT_LIMINE_12_11_3_SHA256}"
    fi
    if [[ -z "${LIMINE_SHA256}" ]]; then
        printf 'Error: --sha256 is required for an actual build (fail-closed source pinning).\n' >&2
        exit 1
    fi

    local tool
    for tool in curl sha256sum tar make dpkg-deb; do
        if ! command -v "${tool}" >/dev/null 2>&1; then
            printf 'Error: required build tool not found on PATH: %s\n' "${tool}" >&2
            exit 1
        fi
    done

    local source_url="https://github.com/limine-bootloader/limine/releases/download/v${LIMINE_VERSION}/limine-binary.tar.gz"
    local deb_name="norse-limine-bin_${LIMINE_VERSION}-1~norse1_${LIMINE_ARCH}.deb"

    BUILD_WORKDIR="$(mktemp -d)"
    local workdir="${BUILD_WORKDIR}"

    local tarball="${workdir}/limine-binary-${LIMINE_VERSION}.tar.gz"
    local extract_dir="${workdir}/src"
    local stage_dir="${workdir}/stage"

    mkdir -p "${extract_dir}" \
        "${stage_dir}/DEBIAN" \
        "${stage_dir}${LIMINE_PREFIX}/bin" \
        "${stage_dir}${LIMINE_PREFIX}/share" \
        "${OUTPUT_DIR}"

    curl --fail --location --proto '=https' --tlsv1.2 \
        --max-filesize 33554432 \
        --output "${tarball}" \
        "${source_url}"

    printf '%s  %s\n' "${LIMINE_SHA256}" "${tarball}" | sha256sum --check -

    (
        cd "${extract_dir}"
        tar -xzf "${tarball}"
    )

    local src_root=""
    for candidate_dir in "${extract_dir}/limine-binary" "${extract_dir}/limine-${LIMINE_VERSION}"; do
        if [[ -d "${candidate_dir}" ]]; then
            src_root="${candidate_dir}"
            break
        fi
    done
    if [[ -z "${src_root}" ]]; then
        printf 'Error: expected extracted Limine directory not found under %s.\n' "${extract_dir}" >&2
        exit 1
    fi

    (
        cd "${src_root}"
        if [[ -x ./configure ]]; then
            ./configure --prefix="${LIMINE_PREFIX}" --enable-uefi-x86-64
            make -j"$(nproc)"
        else
            make -j"$(nproc)"
        fi
    )

    local efi_basename="BOOTX64.EFI"
    case "${LIMINE_ARCH}" in
        amd64) efi_basename="BOOTX64.EFI" ;;
        arm64) efi_basename="BOOTAA64.EFI" ;;
        riscv64) efi_basename="BOOTRISCV64.EFI" ;;
    esac

    local built_cli=""
    for candidate in "${src_root}/bin/limine" "${src_root}/limine"; do
        if [[ -x "${candidate}" ]]; then
            built_cli="${candidate}"
            break
        fi
    done
    if [[ -z "${built_cli}" ]]; then
        printf 'Error: compiled limine CLI binary not found under %s.\n' "${src_root}" >&2
        exit 1
    fi

    local built_efi=""
    for candidate in \
        "${src_root}/bin/${efi_basename}" \
        "${src_root}/share/limine/${efi_basename}" \
        "${src_root}/${efi_basename}"; do
        if [[ -f "${candidate}" ]]; then
            built_efi="${candidate}"
            break
        fi
    done
    if [[ -z "${built_efi}" ]]; then
        printf 'Error: BOOTX64.EFI not found under %s.\n' "${src_root}" >&2
        exit 1
    fi

    local license_file=""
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

    install -m 0755 "${built_cli}" "${stage_dir}${LIMINE_PREFIX}/bin/limine"
    install -m 0644 "${built_efi}" "${stage_dir}${LIMINE_PREFIX}/share/BOOTX64.EFI"
    install -m 0644 "${license_file}" "${stage_dir}${LIMINE_PREFIX}/share/LICENSE"

    verify_unenrolled_efi "${stage_dir}${LIMINE_PREFIX}/share/BOOTX64.EFI"

    local depends_line="libc6"
    if command -v dpkg-shlibdeps >/dev/null 2>&1; then
        local shlibs_out
        shlibs_out="$(cd "${workdir}" && dpkg-shlibdeps -O "${stage_dir}${LIMINE_PREFIX}/bin/limine" 2>/dev/null || true)"
        local parsed_deps
        parsed_deps="$(printf '%s\n' "${shlibs_out}" | sed -n 's/^shlibs:Depends=//p')"
        if [[ -n "${parsed_deps}" ]]; then
            depends_line="${parsed_deps}"
        fi
    fi

    render_control_template "${depends_line}" > "${stage_dir}/DEBIAN/control"

    verify_footprint_stage "${stage_dir}"

    dpkg-deb --root-owner-group --build "${stage_dir}" "${OUTPUT_DIR}/${deb_name}"
    printf 'Built %s/%s\n' "${OUTPUT_DIR}" "${deb_name}"
}

main() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --version)
                LIMINE_VERSION="${2:-}"
                shift 2
                ;;
            --arch)
                LIMINE_ARCH="${2:-}"
                shift 2
                ;;
            --sha256)
                LIMINE_SHA256="${2:-}"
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
