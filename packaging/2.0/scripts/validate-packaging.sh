#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PKG_DIR}/../.." && pwd)"
HELPER_RS="${REPO_ROOT}/crates/debian-update-core/src/helper.rs"

POLICY_XML="${PKG_DIR}/polkit/org.norse.debian-update.policy"
POLKIT_RULES="${PKG_DIR}/polkit/50-debian-update.rules"
SERVICE_UNIT="${PKG_DIR}/systemd/debian-update-check.service"
TIMER_UNIT="${PKG_DIR}/systemd/debian-update-check.timer"
GUI_DESKTOP="${PKG_DIR}/desktop/debian-update-gui.desktop"
TRAY_DESKTOP="${PKG_DIR}/desktop/debian-update-tray.desktop"
MAN_CLI="${PKG_DIR}/man/debian-update.1"
MAN_GUI="${PKG_DIR}/man/debian-update-gui.1"
CTRL_FILE="${PKG_DIR}/debian/control"
CHANGELOG_FILE="${PKG_DIR}/debian/changelog"
CONFFILES_FILE="${PKG_DIR}/debian/conffiles"
POSTINST="${PKG_DIR}/debian/postinst"
PRERM="${PKG_DIR}/debian/prerm"
POSTRM="${PKG_DIR}/debian/postrm"
README_FILE="${PKG_DIR}/README.md"

failures=0

pass() {
    printf '[PASS] %s\n' "$1"
}

warn() {
    printf '[SKIP] %s\n' "$1"
}

fail() {
    printf '[FAIL] %s\n' "$1" >&2
    failures=$((failures + 1))
}

require_grep() {
    local pattern="$1"
    local file="$2"
    local desc="$3"
    if grep -Fq -- "$pattern" "$file"; then
        pass "$desc"
    else
        fail "$desc (missing '$pattern' in ${file#"${REPO_ROOT}/"})"
    fi
}

forbid_grep() {
    local pattern="$1"
    local file="$2"
    local desc="$3"
    if grep -Fq -- "$pattern" "$file"; then
        fail "$desc (found forbidden '$pattern' in ${file#"${REPO_ROOT}/"})"
    else
        pass "$desc"
    fi
}

echo "==> Validating packaging/2.0 assets..."

# 1. Required files exist
required_files=(
    "$README_FILE"
    "$SERVICE_UNIT"
    "$TIMER_UNIT"
    "$POLICY_XML"
    "$POLKIT_RULES"
    "$GUI_DESKTOP"
    "$TRAY_DESKTOP"
    "$MAN_CLI"
    "$MAN_GUI"
    "$CTRL_FILE"
    "$CHANGELOG_FILE"
    "$CONFFILES_FILE"
    "$POSTINST"
    "$PRERM"
    "$POSTRM"
    "${SCRIPT_DIR}/validate-packaging.sh"
)
for f in "${required_files[@]}"; do
    if [ -s "$f" ]; then
        pass "File exists and is non-empty: ${f#"${REPO_ROOT}/"}"
    else
        fail "Missing or empty file: ${f#"${REPO_ROOT}/"}"
    fi
done

# 2. Shell syntax (bash -n), strict mode (set -euo pipefail), and optional shellcheck
shell_scripts=(
    "${SCRIPT_DIR}/validate-packaging.sh"
    "$POSTINST"
    "$PRERM"
    "$POSTRM"
)
for s in "${shell_scripts[@]}"; do
    if bash -n "$s"; then
        pass "bash -n syntax OK: ${s#"${REPO_ROOT}/"}"
    else
        fail "bash -n failed: ${s#"${REPO_ROOT}/"}"
    fi
    require_grep "set -euo pipefail" "$s" "Strict mode present in ${s#"${REPO_ROOT}/"}"
done

if command -v shellcheck >/dev/null 2>&1; then
    if shellcheck -S warning "${shell_scripts[@]}"; then
        pass "shellcheck -S warning passed on all shell scripts"
    else
        fail "shellcheck -S warning failed"
    fi
else
    warn "shellcheck not installed in this environment"
fi

# 3. XML well-formedness on Polkit policy
if command -v xmllint >/dev/null 2>&1; then
    if xmllint --noout "$POLICY_XML"; then
        pass "Polkit policy XML well-formed (xmllint)"
    else
        fail "Polkit policy XML failed xmllint"
    fi
elif command -v python3 >/dev/null 2>&1; then
    if python3 -c 'import sys, xml.etree.ElementTree as ET; ET.parse(sys.argv[1])' "$POLICY_XML"; then
        pass "Polkit policy XML well-formed (python3 ElementTree)"
    else
        fail "Polkit policy XML failed python3 ElementTree"
    fi
elif command -v perl >/dev/null 2>&1; then
    if perl -e '
        use strict;
        use warnings;
        local $/;
        open my $fh, "<", $ARGV[0] or die "open: $!";
        my $xml = <$fh>;
        close $fh;
        die "missing xml decl" unless $xml =~ /\A<\?xml\s+version="1\.0"\s+encoding="UTF-8"\?>/;
        $xml =~ s/<\?.*?\?>//gs;
        $xml =~ s/<!DOCTYPE[^>]*>//gs;
        $xml =~ s/<!--.*?-->//gs;
        my @stack;
        while ($xml =~ m{<(/?)([A-Za-z_][\w.-]*)([^>]*)>}gs) {
            my ($closing, $tag, $attrs) = ($1, $2, $3);
            if ($closing eq "/") {
                my $top = pop @stack;
                die "mismatched closing tag </$tag>" unless defined $top && $top eq $tag;
            } elsif ($attrs !~ m{/\s*\z}) {
                push @stack, $tag;
            }
        }
        die "unclosed tags: @stack" if @stack;
    ' "$POLICY_XML"; then
        pass "Polkit policy XML well-formed (perl tag-balance check)"
    else
        fail "Polkit policy XML failed perl tag-balance check"
    fi
else
    fail "No XML validator available (need xmllint, python3, or perl)"
fi

# 4. Polkit policy verb parity against crates/debian-update-core/src/helper.rs
if [ ! -f "$HELPER_RS" ]; then
    fail "Cannot locate crates/debian-update-core/src/helper.rs"
else
    mapfile -t rs_verbs < <(
        awk '
            /pub fn as_str\(self\)/ { in_fn=1; next }
            in_fn && /^    \}/ { in_fn=0 }
            in_fn && /HelperVerb::[A-Za-z0-9_]+[[:space:]]*=>[[:space:]]*"[a-z0-9-]+"/ {
                if (match($0, /"[a-z0-9-]+"/)) {
                    v = substr($0, RSTART + 1, RLENGTH - 2)
                    print v
                }
            }
        ' "$HELPER_RS"
    )

    mapfile -t xml_action_verbs < <(
        grep -oE 'id="org\.norse\.debian-update\.[a-z0-9-]+"' "$POLICY_XML" \
            | sed -E 's/^id="org\.norse\.debian-update\.([a-z0-9-]+)"$/\1/'
    )

    mapfile -t xml_argv1_verbs < <(
        grep -oE '<annotate key="org\.freedesktop\.policykit\.exec\.argv1">[a-z0-9-]+</annotate>' "$POLICY_XML" \
            | sed -E 's/^.*>([a-z0-9-]+)<\/annotate>$/\1/'
    )

    if [ "${#rs_verbs[@]}" -ne 48 ]; then
        fail "Expected 48 HelperVerb entries in helper.rs, found ${#rs_verbs[@]}"
    else
        pass "Found all 48 HelperVerb entries in helper.rs"
    fi

    if [ "${#xml_action_verbs[@]}" -ne "${#rs_verbs[@]}" ] || [ "${#xml_argv1_verbs[@]}" -ne "${#rs_verbs[@]}" ]; then
        fail "Polkit XML action/argv1 count (${#xml_action_verbs[@]}/${#xml_argv1_verbs[@]}) does not match helper.rs (${#rs_verbs[@]})"
    else
        parity_ok=1
        for i in "${!rs_verbs[@]}"; do
            if [ "${rs_verbs[$i]}" != "${xml_action_verbs[$i]}" ] || [ "${rs_verbs[$i]}" != "${xml_argv1_verbs[$i]}" ]; then
                fail "Polkit verb mismatch at index $i: rs=${rs_verbs[$i]} xml_id=${xml_action_verbs[$i]} xml_argv1=${xml_argv1_verbs[$i]}"
                parity_ok=0
            fi
        done
        if [ "$parity_ok" -eq 1 ]; then
            pass "Polkit policy XML matches all 48 HelperVerbs in exact order"
        fi
    fi

    exec_path_count="$(grep -Fc '<annotate key="org.freedesktop.policykit.exec.path">/usr/libexec/debian-update-helper</annotate>' "$POLICY_XML")"
    allow_any_count="$(grep -Fc '<allow_any>no</allow_any>' "$POLICY_XML")"
    allow_inactive_count="$(grep -Fc '<allow_inactive>no</allow_inactive>' "$POLICY_XML")"
    allow_active_count="$(grep -Fc '<allow_active>auth_admin_keep</allow_active>' "$POLICY_XML")"
    if [ "$exec_path_count" -eq 48 ] && [ "$allow_any_count" -eq 48 ] && [ "$allow_inactive_count" -eq 48 ] && [ "$allow_active_count" -eq 48 ]; then
        pass "All 48 Polkit actions enforce exec.path, allow_any=no, allow_inactive=no, allow_active=auth_admin_keep"
    else
        fail "Polkit action defaults/exec.path count mismatch (exec=$exec_path_count any=$allow_any_count inactive=$allow_inactive_count active=$allow_active_count)"
    fi
fi

# 5. Polkit JS rules verification (zero passwordless rules allowed)
require_grep 'org.norse.debian-update.' "$POLKIT_RULES" "Polkit rules match org.norse.debian-update.* prefix"
forbid_grep 'polkit.Result.YES' "$POLKIT_RULES" "Zero passwordless Polkit rules (no polkit.Result.YES)"
require_grep 'subject.active && subject.local && subject.isInGroup("sudo")' "$POLKIT_RULES" "Polkit rules enforce active local sudo user"
require_grep 'polkit.Result.AUTH_ADMIN_KEEP' "$POLKIT_RULES" "Polkit rules require AUTH_ADMIN_KEEP for helper verbs"
require_grep 'polkit.Result.NO' "$POLKIT_RULES" "Polkit rules deny non-matching subjects"

# 6. Unprivileged systemd --user unit alignment
require_grep 'ExecStart=/usr/libexec/debian-update-check' "$SERVICE_UNIT" "Service ExecStart points to /usr/libexec/debian-update-check"
require_grep 'NoNewPrivileges=yes' "$SERVICE_UNIT" "Service enforces NoNewPrivileges=yes"
require_grep 'CacheDirectory=debian-update' "$SERVICE_UNIT" "Service CacheDirectory=debian-update"
require_grep 'CacheDirectoryMode=0755' "$SERVICE_UNIT" "Service CacheDirectoryMode=0755"
require_grep 'LogsDirectory=debian-update' "$SERVICE_UNIT" "Service LogsDirectory=debian-update"
require_grep 'LogsDirectoryMode=0700' "$SERVICE_UNIT" "Service LogsDirectoryMode=0700"
require_grep 'UMask=0022' "$SERVICE_UNIT" "Service UMask=0022"
require_grep 'TimeoutStartSec=10min' "$SERVICE_UNIT" "Service TimeoutStartSec=10min"
require_grep 'Unit=debian-update-check.service' "$TIMER_UNIT" "Timer targets debian-update-check.service"

# 7. Desktop entry checks (and Lintian #4: no TrayIcon)
for d in "$GUI_DESKTOP" "$TRAY_DESKTOP"; do
    require_grep '[Desktop Entry]' "$d" "Desktop entry header present in ${d#"${REPO_ROOT}/"}"
    require_grep 'Type=Application' "$d" "Desktop entry Type=Application in ${d#"${REPO_ROOT}/"}"
    forbid_grep 'TrayIcon' "$d" "No reserved TrayIcon category in ${d#"${REPO_ROOT}/"}"
    if command -v desktop-file-validate >/dev/null 2>&1; then
        if desktop-file-validate "$d"; then
            pass "desktop-file-validate passed: ${d#"${REPO_ROOT}/"}"
        else
            fail "desktop-file-validate failed: ${d#"${REPO_ROOT}/"}"
        fi
    fi
done
if ! command -v desktop-file-validate >/dev/null 2>&1; then
    warn "desktop-file-validate not installed in this environment"
fi
require_grep 'Categories=Settings;PackageManager;' "$GUI_DESKTOP" "GUI desktop categories clean"
require_grep 'Categories=System;Monitor;' "$TRAY_DESKTOP" "Tray desktop categories clean"

# 8. Man page checks (Lintian #6: no-manual-page)
for m in "$MAN_CLI" "$MAN_GUI"; do
    require_grep '.TH ' "$m" "Troff .TH header present in ${m#"${REPO_ROOT}/"}"
    require_grep '.SH NAME' "$m" "Troff .SH NAME section present in ${m#"${REPO_ROOT}/"}"
    if command -v groff >/dev/null 2>&1; then
        groff_err="$(groff -man -Tutf8 -ww "$m" 2>&1 >/dev/null || true)"
        if [ -z "$groff_err" ]; then
            pass "groff -man -Tutf8 -ww clean: ${m#"${REPO_ROOT}/"}"
        else
            fail "groff warnings in ${m#"${REPO_ROOT}/"}: $groff_err"
        fi
    fi
done

# 9. Lintian #1, #2, #3, #5 checks
forbid_grep 'tux@localhost' "$CTRL_FILE" "Lintian #1: no bogus-mail-host in debian/control"
forbid_grep 'tux@localhost' "$CHANGELOG_FILE" "Lintian #1: no bogus-mail-host in debian/changelog"
require_grep 'Maintainer: Tux of Valhalla <tuxofvalhalla@proton.me>' "$CTRL_FILE" "Lintian #1: valid Maintainer in debian/control"

require_grep '/etc/polkit-1/rules.d/50-debian-update.rules' "$CONFFILES_FILE" "Lintian #2: polkit rules listed in debian/conffiles"
require_grep '/etc/xdg/autostart/debian-update-tray.desktop' "$CONFFILES_FILE" "Lintian #2: tray autostart listed in debian/conffiles"

if command -v dpkg-parsechangelog >/dev/null 2>&1; then
    if dpkg-parsechangelog -l "$CHANGELOG_FILE" >/dev/null; then
        pass "Lintian #3: debian/changelog parses cleanly with dpkg-parsechangelog"
    else
        fail "Lintian #3: dpkg-parsechangelog rejected debian/changelog"
    fi
else
    warn "dpkg-parsechangelog not installed in this environment"
fi

for ms in "$POSTINST" "$PRERM" "$POSTRM"; do
    if grep -Eq '(^|[[:space:];|&])systemctl([[:space:]]|$)' "$ms"; then
        fail "Lintian #5: direct systemctl invocation found in ${ms#"${REPO_ROOT}/"}"
    else
        pass "Lintian #5: no direct systemctl invocation in ${ms#"${REPO_ROOT}/"}"
    fi
    require_grep '#DEBHELPER#' "$ms" "#DEBHELPER# token present in ${ms#"${REPO_ROOT}/"}"
done

# 9b. Bundled Noctalia v5 builder script must exist, parse cleanly, and be staged in .deb
NOCTALIA_BUILDER="${SCRIPT_DIR}/build-noctalia-deb.sh"
BUILD_DEB_SCRIPT="${SCRIPT_DIR}/build-deb.sh"
if [ -s "$NOCTALIA_BUILDER" ]; then
    pass "File exists and is non-empty: ${NOCTALIA_BUILDER#"${REPO_ROOT}/"}"
    if bash -n "$NOCTALIA_BUILDER"; then
        pass "bash -n syntax OK: ${NOCTALIA_BUILDER#"${REPO_ROOT}/"}"
    else
        fail "bash -n syntax failed: ${NOCTALIA_BUILDER#"${REPO_ROOT}/"}"
    fi
else
    fail "Missing or empty file: ${NOCTALIA_BUILDER#"${REPO_ROOT}/"}"
fi
require_grep '/usr/share/debian-update/scripts/build-noctalia-deb.sh' "$BUILD_DEB_SCRIPT" \
    "build-deb.sh stages build-noctalia-deb.sh into /usr/share/debian-update/scripts/"

NOBLE_BUILDER="${SCRIPT_DIR}/build-noble-hyprland-noctalia-opt.sh"
if [ -s "$NOBLE_BUILDER" ]; then
    pass "File exists and is non-empty: ${NOBLE_BUILDER#"${REPO_ROOT}/"}"
    if bash -n "$NOBLE_BUILDER"; then
        pass "bash -n syntax OK: ${NOBLE_BUILDER#"${REPO_ROOT}/"}"
    else
        fail "bash -n syntax failed: ${NOBLE_BUILDER#"${REPO_ROOT}/"}"
    fi
else
    fail "Missing or empty file: ${NOBLE_BUILDER#"${REPO_ROOT}/"}"
fi
require_grep '/usr/share/debian-update/scripts/build-noble-hyprland-noctalia-opt.sh' "$BUILD_DEB_SCRIPT" \
    "build-deb.sh stages build-noble-hyprland-noctalia-opt.sh into /usr/share/debian-update/scripts/"

# 9c. Bundled Norse-Cursor-Type-1 cursor theme must exist and be staged in .deb
CURSOR_MANIFEST="${REPO_ROOT}/assets/cursors/Norse-Cursor-Type-1/manifest.hl"
if [ -s "$CURSOR_MANIFEST" ]; then
    pass "File exists and is non-empty: ${CURSOR_MANIFEST#"${REPO_ROOT}/"}"
else
    fail "Missing or empty file: ${CURSOR_MANIFEST#"${REPO_ROOT}/"}"
fi
require_grep '/usr/share/icons/Norse-Cursor-Type-1' "$BUILD_DEB_SCRIPT" \
    "build-deb.sh stages Norse-Cursor-Type-1 into /usr/share/icons/"

# 10. Zero YaST branding anywhere in packaging/2.0/
if grep -Riq 'yast' "$PKG_DIR" --exclude='validate-packaging.sh'; then
    fail "Forbidden branding reference found under packaging/2.0/"
else
    pass "Zero forbidden branding under packaging/2.0/"
fi

if [ "$failures" -gt 0 ]; then
    printf '\nValidation FAILED with %d error(s).\n' "$failures" >&2
    exit 1
fi

printf '\nAll packaging/2.0 validation checks PASSED.\n'
exit 0
