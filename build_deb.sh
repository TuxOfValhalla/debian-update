#!/usr/bin/env bash
# --- [ build_deb.sh: Debian Update 2.0 Package Builder Wrapper ] ---
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${SRC_DIR}/packaging/2.0/scripts/build-deb.sh" "$@"
