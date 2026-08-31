#!/usr/bin/env bash
# --- [ check_backend.sh: Parallel Background Worker ] ---

set -euo pipefail

STATUS_DIR="/var/cache/debian-update"
STATUS_FILE="${STATUS_DIR}/status.json"
mkdir -p "$STATUS_DIR"

TMP_DIR=$(mktemp -d /tmp/debian-update-check.XXXXXX)
trap 'rm -rf "$TMP_DIR"' EXIT

echo "false" > "$TMP_DIR/snap_installed"

# --- [ Parallel Package Managers Check ] ---

# 1. APT
(
    if command -v apt-get >/dev/null 2>&1; then
        if [ "$(id -u)" -eq 0 ]; then
            timeout 30s apt-get update -qq >/dev/null 2>&1 || true
        fi
        timeout 15s apt-get -s upgrade 2>/dev/null | grep -E '^Inst ' | awk '{print $2}' > "$TMP_DIR/apt_updates" || true
    fi
) &

# 2. Flatpak
(
    if command -v flatpak >/dev/null 2>&1; then
        timeout 25s flatpak update --appstream --noninteractive >/dev/null 2>&1 || true
        timeout 20s flatpak remote-ls --updates --columns=ref 2>/dev/null > "$TMP_DIR/flatpak_updates" || true
    fi
) &

# 3. Snap
(
    if command -v snap >/dev/null 2>&1; then
        echo "true" > "$TMP_DIR/snap_installed"
        timeout 20s snap refresh --list 2>/dev/null | tail -n +2 | awk '{print $1}' > "$TMP_DIR/snap_updates" || true
    fi
) &

wait

# --- [ Status Cache Export & Passive Secure Boot Detection ] ---

REBOOT_REQ="false"
[ -f /var/run/reboot-required ] || [ -f /run/reboot-required ] && REBOOT_REQ="true"

# Passive Secure Boot check via sysfs efivars (read-only, no external commands)
SB_STATE="disabled"
for sb_var in /sys/firmware/efi/efivars/SecureBoot-*; do
    if [ -f "$sb_var" ]; then
        sb_val=$(od -An -t u1 "$sb_var" 2>/dev/null | awk '{print $NF}')
        if [ "$sb_val" = "1" ]; then
            SB_STATE="enabled"
        fi
    fi
    break
done

APT_UPDATES_RAW=$(cat "$TMP_DIR/apt_updates" 2>/dev/null || true)
FLATPAK_UPDATES_RAW=$(cat "$TMP_DIR/flatpak_updates" 2>/dev/null || true)
SNAP_UPDATES_RAW=$(cat "$TMP_DIR/snap_updates" 2>/dev/null || true)
SNAP_INSTALLED=$(cat "$TMP_DIR/snap_installed")

# NVIDIA version check
NVIDIA_ACTIVE_VER=""
if [ -f "/sys/module/nvidia/version" ]; then
    NVIDIA_ACTIVE_VER=$(cat /sys/module/nvidia/version 2>/dev/null || true)
elif [ -f "/proc/driver/nvidia/version" ]; then
    NVIDIA_ACTIVE_VER=$(head -n 1 /proc/driver/nvidia/version | awk '{print $8}' 2>/dev/null || true)
fi

export APT_UPDATES_RAW FLATPAK_UPDATES_RAW SNAP_UPDATES_RAW SNAP_INSTALLED
export REBOOT_REQ SB_STATE STATUS_FILE NVIDIA_ACTIVE_VER

python3 - << 'PYJSON'
import os, json, time
from datetime import datetime, timezone

def to_list(env_key):
    return [x.strip() for x in os.environ.get(env_key, "").splitlines() if x.strip()]

now_dt = datetime.now(timezone.utc)
data = {
    "apt_updates": to_list("APT_UPDATES_RAW"),
    "flatpak_updates": to_list("FLATPAK_UPDATES_RAW"),
    "snap_updates": to_list("SNAP_UPDATES_RAW"),
    "snap_installed": os.environ.get("SNAP_INSTALLED", "false").lower() == "true",
    "reboot_required": os.environ.get("REBOOT_REQ", "false").lower() == "true",
    "nvidia_driver_version": os.environ.get("NVIDIA_ACTIVE_VER", ""),
    "secure_boot": {
        "state": os.environ.get("SB_STATE", "disabled"),
        "warnings": []
    },
    "last_check": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
    "last_check_ts": int(time.time())
}

status_file = os.environ.get("STATUS_FILE", "/var/cache/debian-update/status.json")
try:
    with open(status_file, "w") as f:
        json.dump(data, f, indent=2)
    os.chmod(status_file, 0o666)
except Exception:
    pass
PYJSON
