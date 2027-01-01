#!/usr/bin/env bash
# Read-only diagnostics and QA readiness helper for a dedicated iOS/iPadOS test device.
# Verifies usbmuxd reachability, Personalized DDI cache, signing tools, optional PapzIosRunner
# health, and Safari Web Inspector targets via papz-mobile (zero destructive mutations).
set -euo pipefail

# 1. Parse arguments and locate papz-mobile.
UDID="${PAPZ_MOBILE_SERIAL:-}"
IPA_PATH=""
PROFILE_PATH=""
CHECK_WEBVIEWS=false
START_RUNNER=false

usage() {
    cat <<'EOF'
Usage: provision-ios-dev.sh [-s <udid|alias>] [--ipa <path>] [--profile <path>] [--check-webviews] [--start-runner]

Audits a dedicated physical iOS/iPadOS test device and host stack for touchless
papz-mobile automation (usbmuxd, Personalized DDI, signing health, runner health,
Web Inspector readiness) and prints the verified iOS/iPadOS QA tuning checklist.

Options:
  -s, --serial <udid|alias>   Target iOS UDID or inventory alias. Defaults to
                              $PAPZ_MOBILE_SERIAL or the sole USB iOS device.
  --ipa <path>                Optional signed PapzIosRunner .ipa to inspect with ios sign-check.
  --profile <path>            Optional .mobileprovision file to inspect with ios sign-check.
  --check-webviews            Probe Safari/WKWebView targets over WebInspector (ios webviews).
  --start-runner              Start (or reuse) the managed background PapzIosRunner daemon.
  -h, --help                  Show this help message.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -s|--serial)
            if [[ $# -lt 2 ]]; then
                echo "ERROR: $1 requires an argument" >&2
                exit 2
            fi
            UDID="$2"
            shift 2
            ;;
        --ipa)
            if [[ $# -lt 2 ]]; then
                echo "ERROR: $1 requires an argument" >&2
                exit 2
            fi
            IPA_PATH="$2"
            shift 2
            ;;
        --profile)
            if [[ $# -lt 2 ]]; then
                echo "ERROR: $1 requires an argument" >&2
                exit 2
            fi
            PROFILE_PATH="$2"
            shift 2
            ;;
        --check-webviews)
            CHECK_WEBVIEWS=true
            shift
            ;;
        --start-runner)
            START_RUNNER=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

PAPZ_BIN=""
if command -v papz-mobile >/dev/null 2>&1; then
    PAPZ_BIN="$(command -v papz-mobile)"
elif [[ -x "${HOME}/.local/bin/papz-mobile" ]]; then
    PAPZ_BIN="${HOME}/.local/bin/papz-mobile"
else
    echo "ERROR: papz-mobile not found in PATH or ~/.local/bin/papz-mobile" >&2
    exit 1
fi

SERIAL_ARGS=()
if [[ -n "${UDID}" ]]; then
    SERIAL_ARGS=(-s "${UDID}")
fi

# 2. Check USB device visibility via usbmuxd.
echo "==> [1/5] Checking USB iOS/iPadOS devices (usbmuxd)..."
"${PAPZ_BIN}" ios devices --ai

# 3. Check Personalized Developer Disk Image (DDI) cache health.
echo ""
echo "==> [2/5] Checking Personalized DDI cache (ios ddi-status)..."
"${PAPZ_BIN}" ios ddi-status --ai

# 4. Check signing tools and optional IPA / provisioning profile expiry.
echo ""
echo "==> [3/5] Checking iOS signing tools and profile health (ios sign-check)..."
SIGN_ARGS=()
if [[ -n "${IPA_PATH}" ]]; then
    SIGN_ARGS+=(--ipa "${IPA_PATH}")
fi
if [[ -n "${PROFILE_PATH}" ]]; then
    SIGN_ARGS+=(--profile "${PROFILE_PATH}")
fi
"${PAPZ_BIN}" ios sign-check "${SIGN_ARGS[@]}" --ai

# 5. Check managed PapzIosRunner daemon status (optionally start it).
echo ""
echo "==> [4/5] Checking PapzIosRunner daemon status..."
if [[ "${START_RUNNER}" == "true" ]]; then
    "${PAPZ_BIN}" "${SERIAL_ARGS[@]}" ios start --daemon --ai
else
    "${PAPZ_BIN}" "${SERIAL_ARGS[@]}" ios status --ai || true
fi

# 6. Probe live device info and optional WebInspector targets.
echo ""
echo "==> [5/5] Probing live iOS device details..."
if [[ -n "${UDID}" ]]; then
    "${PAPZ_BIN}" "${SERIAL_ARGS[@]}" info --ai || true
else
    "${PAPZ_BIN}" info --ai || true
fi

if [[ "${CHECK_WEBVIEWS}" == "true" ]]; then
    echo ""
    echo "==> Probing Safari / WKWebView WebInspector targets..."
    "${PAPZ_BIN}" "${SERIAL_ARGS[@]}" ios webviews --ai || true
fi

# 7. Print verified on-device iOS/iPadOS QA tuning checklist (Apple restricts remote mutation).
cat <<'EOF'

==> Recommended on-device iOS/iPadOS QA settings checklist:
  1. Settings -> Privacy & Security -> Developer Mode -> ON (reboot once).
  2. Settings -> Display & Brightness -> Auto-Lock -> Never (or 5 min on OLED iPhones) + Dark Appearance.
  3. Settings -> Passcode -> Turn Passcode Off (dedicated lab devices only) so touchless runs never lock.
  4. Settings -> Safari -> Advanced -> Web Inspector -> ON (required for `ios webviews` and `ios webkit-bridge`).
  5. Settings -> General -> Software Update -> Automatic Updates -> OFF (prevents surprise DDI train drift).
  6. Settings -> Notifications -> disable consumer banners on lab devices to avoid covering tap targets.
  7. Keep the device on a stable powered USB hub; on Windows + WSL2 hosts, run
     scripts/wsl2-usbipd-farm-rebind.ps1 to restore usbipd attachment and LAN portproxy after reboots.
EOF
