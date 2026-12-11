#!/usr/bin/env bash
set -euo pipefail

# Build a portable .deb package inside an Ubuntu 22.04 (glibc 2.35) Podman container.
# Keeps host Sid target/ untouched by building inside target-jammy/.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PKG_DIR}/../.." && pwd)"
IMAGE_NAME="debian-update-jammy-builder"
CONTAINERFILE="${PKG_DIR}/Containerfile.jammy"
TARGET_DIR="${REPO_ROOT}/target-jammy"

REBUILD=0
PASS_ARGS=()

for arg in "$@"; do
    case "${arg}" in
        --rebuild)
            REBUILD=1
            ;;
        -h|--help)
            cat <<'EOF'
Usage: build-deb-podman.sh [--rebuild] [build-deb.sh options...]

Builds debian-update_<ver>_amd64.deb inside an Ubuntu 22.04 Podman container
so the resulting binaries link against glibc 2.35 instead of Debian Sid's glibc.

Options:
  --rebuild   Rebuild the Ubuntu 22.04 builder image from Containerfile.jammy
  -h, --help  Show this help message and exit
EOF
            exit 0
            ;;
        *)
            PASS_ARGS+=("${arg}")
            ;;
    esac
done

if ! command -v podman >/dev/null 2>&1; then
    echo "Error: podman is not installed." >&2
    echo "Install podman first: sudo apt install podman" >&2
    exit 1
fi

if [ "${REBUILD}" -eq 1 ] || ! podman image exists "${IMAGE_NAME}"; then
    echo "==> Building container image ${IMAGE_NAME} from ${CONTAINERFILE}..."
    podman build -t "${IMAGE_NAME}" -f "${CONTAINERFILE}" "${REPO_ROOT}"
fi

mkdir -p "${TARGET_DIR}/.cargo-home"

echo "==> Running build_deb.sh inside ${IMAGE_NAME}..."
podman run --rm \
    --userns=keep-id \
    -v "${REPO_ROOT}:/src" \
    -w /src \
    -e CARGO_TARGET_DIR=/src/target-jammy \
    -e CARGO_HOME=/src/target-jammy/.cargo-home \
    "${IMAGE_NAME}" \
    ./build_deb.sh "${PASS_ARGS[@]}"

if command -v dpkg-deb >/dev/null 2>&1; then
    VERSION="$(awk -F': ' '/^Version:/ {print $2; exit}' "${PKG_DIR}/debian/control")"
    ARCH="$(awk -F': ' '/^Architecture:/ {print $2; exit}' "${PKG_DIR}/debian/control")"
    DEB_PATH="${REPO_ROOT}/releases/debian-update_${VERSION}_${ARCH}.deb"
    if [ -f "${DEB_PATH}" ]; then
        echo "==> Computed package dependencies:"
        dpkg-deb -f "${DEB_PATH}" Package Version Depends
    fi
fi
