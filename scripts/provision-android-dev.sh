#!/usr/bin/env bash
# Idempotent provisioning script for a dedicated Android dev target phone (e.g., Pixel 8a).
# Applies OLED auto-sleep, quiet-desk, automation-safe, and stability settings via papz-mobile + adb.
set -euo pipefail

# 1. Parse arguments and locate required CLI tools.
SERIAL="${ANDROID_SERIAL:-}"
COMPANION_PKG="com.gtfostudios.papzmobile.beta"
SCREEN_TIMEOUT_MS=120000
BRIGHTNESS_LEVEL=55

usage() {
    cat <<'EOF'
Usage: provision-android-dev.sh [-s <serial>] [--companion-pkg <pkg>]

Idempotently configures a dedicated Android dev device for touchless papz-mobile
automation, OLED burn-in protection, quiet desk operation, and background stability.

Options:
  -s, --serial <serial>         Target ADB serial (IP:port or USB serial). Defaults to
                                $ANDROID_SERIAL or the sole connected ADB device.
  --companion-pkg <pkg>         Companion package to Doze-whitelist
                                (default: com.gtfostudios.papzmobile.beta).
  -h, --help                    Show this help message.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -s|--serial)
            if [[ $# -lt 2 ]]; then
                echo "ERROR: $1 requires an argument" >&2
                exit 2
            fi
            SERIAL="$2"
            shift 2
            ;;
        --companion-pkg)
            if [[ $# -lt 2 ]]; then
                echo "ERROR: $1 requires an argument" >&2
                exit 2
            fi
            COMPANION_PKG="$2"
            shift 2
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

if ! command -v adb >/dev/null 2>&1; then
    echo "ERROR: adb not found in PATH" >&2
    exit 1
fi

if [[ -z "${SERIAL}" ]]; then
    mapfile -t connected_devices < <(adb devices | awk 'NR>1 && $2=="device" {print $1}')
    if [[ "${#connected_devices[@]}" -eq 1 ]]; then
        SERIAL="${connected_devices[0]}"
    elif [[ "${#connected_devices[@]}" -eq 0 ]]; then
        echo "ERROR: No online ADB devices found. Reconnect with 'papz-mobile companion-status --connect' or pass -s <serial>." >&2
        exit 1
    else
        echo "ERROR: Multiple ADB devices online (${connected_devices[*]}). Pass -s <serial>." >&2
        exit 1
    fi
fi

adb_sh() {
    adb -s "${SERIAL}" shell "$@"
}

# Verify device reachability before mutating settings.
if [[ "$(adb -s "${SERIAL}" get-state 2>/dev/null || true)" != "device" ]]; then
    echo "ERROR: ADB device '${SERIAL}' is not in 'device' state." >&2
    exit 1
fi

echo "==> Provisioning Android dev target: ${SERIAL}"

# 2. Automation determinism: animations off (0.0x) and locked portrait orientation.
"${PAPZ_BIN}" -s "${SERIAL}" animations off --ai
"${PAPZ_BIN}" -s "${SERIAL}" orientation portrait --ai
adb_sh settings put system accelerometer_rotation 0
adb_sh settings put system user_rotation 0

# 3. OLED auto-sleep & burn-in protection (screen sleeps after 2m even while plugged in).
adb_sh settings put global stay_on_while_plugged_in 0
adb_sh settings put system screen_off_timeout "${SCREEN_TIMEOUT_MS}"
# cmd uimode applies Dark Theme live immediately; mirror secure ui_night_mode=2 explicitly.
adb_sh cmd uimode night yes >/dev/null
adb_sh settings put secure ui_night_mode 2
adb_sh settings put secure doze_always_on 0
adb_sh settings put system screen_brightness_mode 0
adb_sh settings put system screen_brightness "${BRIGHTNESS_LEVEL}"
adb_sh settings put secure screensaver_enabled 0
adb_sh settings put secure screensaver_activate_on_dock 0
adb_sh settings put secure screensaver_activate_on_sleep 0

# 4. Demo mode, ADB install verification, and popup suppression (autofill + spell checker).
adb_sh settings put secure sysui_demo_allowed 1
adb_sh settings put global verifier_verify_adb_installs 0
# Removing autofill_service prevents GMS autofill overlays from intercepting automated text input.
adb_sh settings delete secure autofill_service >/dev/null
adb_sh settings put secure spell_checker_enabled 0

# 5. Quiet desk: silence haptics/clicks/DTMF and enable Priority DND (keeps notifications readable).
adb_sh settings put system haptic_feedback_enabled 0
adb_sh settings put system sound_effects_enabled 0
adb_sh settings put system dtmf_tone 0
adb_sh cmd notification set_dnd priority >/dev/null

# 6. Diagnostics, phantom process killer bypass, wireless ADB persistence, and Doze whitelist.
# Android 17 SELinux blocks shell writes to persist.logd.size; fall back to live logcat -G 4M.
adb_sh setprop persist.logd.size 4M >/dev/null 2>&1 || true
adb_sh logcat -G 4M
adb_sh settings put global settings_enable_monitor_phantom_procs false
adb_sh device_config put activity_manager max_phantom_processes 2147483647
# Persist device_config flag against Phenotype/GMS server resets across Android 12-17.
adb_sh device_config set_sync_disabled_for_tests persistent
adb_sh device_config override activity_manager max_phantom_processes 2147483647 >/dev/null 2>&1 || true
adb_sh settings put global adb_allowed_connection_time 0
adb_sh settings put global wifi_sleep_policy 2
# Keep global Doze enabled for battery longevity; whitelist only the Companion app.
if adb_sh pm path "${COMPANION_PKG}" >/dev/null 2>&1; then
    adb_sh dumpsys deviceidle whitelist "+${COMPANION_PKG}" >/dev/null
else
    echo "WARN: Companion package '${COMPANION_PKG}' not installed; skipping Doze whitelist." >&2
fi

# 7. Dedicated test-hardware Developer Settings (vdisplay multi-window, fast debug installs,
#    OTA reboot prevention, unthrottled LAN Wi-Fi scans, and mock-location support).
adb_sh settings put global force_resizable_activities 1
adb_sh settings put global enable_freeform_support 1
adb_sh settings put global enable_non_resizable_multi_window 1
adb_sh settings put global art_verifier_verify_debuggable 0
adb_sh settings put global ota_disable_automatic_update 1
adb_sh settings put global wifi_scan_throttle_enabled 0
adb_sh settings put global mobile_data_always_active 0
if adb_sh pm path "${COMPANION_PKG}" >/dev/null 2>&1; then
    # Allow Companion app to drive mock GPS for `papz-mobile location` without manual UI selection.
    adb_sh appops set "${COMPANION_PKG}" android:mock_location allow >/dev/null 2>&1 || true
fi

# 8. Keep visual/modal debug noise OFF so automated QA and screenshots remain clean.
adb_sh settings put system show_touches 0
adb_sh settings put system pointer_location 0
adb_sh settings put secure anr_show_background 0
adb_sh settings put global always_finish_activities 0

# 9. Print concise verification summary.
echo "==> Verification summary (${SERIAL}):"
adb_sh "
printf '  stay_on_while_plugged_in=%s screen_off_timeout=%s ui_night_mode=%s doze_always_on=%s\n' \
  \"\$(settings get global stay_on_while_plugged_in)\" \
  \"\$(settings get system screen_off_timeout)\" \
  \"\$(settings get secure ui_night_mode)\" \
  \"\$(settings get secure doze_always_on)\"
printf '  brightness_mode=%s brightness=%s screensaver=%s rotation_auto=%s\n' \
  \"\$(settings get system screen_brightness_mode)\" \
  \"\$(settings get system screen_brightness)\" \
  \"\$(settings get secure screensaver_enabled)\" \
  \"\$(settings get system accelerometer_rotation)\"
printf '  anim=%s/%s/%s sysui_demo_allowed=%s verify_adb_installs=%s\n' \
  \"\$(settings get global window_animation_scale)\" \
  \"\$(settings get global transition_animation_scale)\" \
  \"\$(settings get global animator_duration_scale)\" \
  \"\$(settings get secure sysui_demo_allowed)\" \
  \"\$(settings get global verifier_verify_adb_installs)\"
printf '  autofill=%s spell_checker=%s haptic=%s sound_fx=%s dtmf=%s zen_mode=%s\n' \
  \"\$(settings get secure autofill_service)\" \
  \"\$(settings get secure spell_checker_enabled)\" \
  \"\$(settings get system haptic_feedback_enabled)\" \
  \"\$(settings get system sound_effects_enabled)\" \
  \"\$(settings get system dtmf_tone)\" \
  \"\$(settings get global zen_mode)\"
printf '  logd_main=%s monitor_phantom=%s max_phantom=%s sync_disabled=%s\n' \
  \"\$(logcat -g | awk -F'ring buffer is ' '/^main:/ {sub(/ \(.*/, \"\", \$2); print \$2}')\" \
  \"\$(settings get global settings_enable_monitor_phantom_procs)\" \
  \"\$(device_config get activity_manager max_phantom_processes)\" \
  \"\$(device_config get_sync_disabled_for_tests)\"
printf '  adb_conn_time=%s wifi_sleep=%s show_touches=%s pointer_loc=%s anr_bg=%s always_finish=%s\n' \
  \"\$(settings get global adb_allowed_connection_time)\" \
  \"\$(settings get global wifi_sleep_policy)\" \
  \"\$(settings get system show_touches)\" \
  \"\$(settings get system pointer_location)\" \
  \"\$(settings get secure anr_show_background)\" \
  \"\$(settings get global always_finish_activities)\"
printf '  resizable=%s freeform=%s non_resiz_mw=%s art_verify_dbg=%s ota_disable=%s\n' \
  \"\$(settings get global force_resizable_activities)\" \
  \"\$(settings get global enable_freeform_support)\" \
  \"\$(settings get global enable_non_resizable_multi_window)\" \
  \"\$(settings get global art_verifier_verify_debuggable)\" \
  \"\$(settings get global ota_disable_automatic_update)\"
printf '  wifi_scan_throttle=%s mobile_data_always=%s mock_loc=%s\n' \
  \"\$(settings get global wifi_scan_throttle_enabled)\" \
  \"\$(settings get global mobile_data_always_active)\" \
  \"\$(appops get '${COMPANION_PKG}' android:mock_location 2>/dev/null | awk '{print \$NF}' || echo n/a)\"
printf '  doze_deep=%s companion_whitelisted=%s\n' \
  \"\$(dumpsys deviceidle get deep)\" \
  \"\$(dumpsys deviceidle whitelist | grep -q '${COMPANION_PKG}' && echo yes || echo no)\"
"
echo "==> Done."
