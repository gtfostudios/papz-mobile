#!/usr/bin/env bash
# Idempotent provisioning script for a dedicated Android dev target phone (e.g., Pixel 8a).
# Applies OLED auto-sleep, quiet-desk, automation-safe, and stability settings via papz-mobile + adb.
set -euo pipefail

# 1. Parse arguments and locate required CLI tools.
SERIAL="${ANDROID_SERIAL:-}"
COMPANION_PKG="com.gtfostudios.papzmobile.beta"
SCREEN_TIMEOUT_MS=120000
BRIGHTNESS_LEVEL=55
DEBLOAT_LAB=false
RESTORE_LAB=false

# Tier 2 device-local lab debloat lists (zero Google Account cloud mutations).
# NEVER add com.google.android.gms, com.android.vending, or any com.gtfostudios.* package here.
LAB_DISABLE_PKGS=(
    com.google.android.apps.magazines
    com.google.android.googlequicksearchbox
    com.google.android.gm
    com.google.android.apps.youtube.music
    com.google.android.apps.photos
    com.google.android.calendar
    com.google.android.keep
    com.google.android.apps.weather
    com.google.android.apps.tips
    com.google.android.apps.wellbeing
    com.google.android.apps.walletnfcrel
    com.google.android.apps.chromecast.app
    com.google.android.apps.docs
    com.google.android.apps.docs.editors.docs
    com.google.android.apps.pixel.relationships
    com.google.android.apps.pixel.creativeassistant
    com.google.android.apps.pixel.familyspace
)

# Kept enabled for intent/WebView/device testing, but silenced locally via appops + permission revoke.
LAB_SILENCE_PKGS=(
    com.google.android.apps.maps
    com.google.android.youtube
    com.android.chrome
    com.google.android.apps.messaging
    com.google.android.pixel.setupwizard
    com.google.android.setupwizard
    com.google.android.settings.intelligence
    com.google.android.apps.dreamliner
)

usage() {
    cat <<'EOF'
Usage: provision-android-dev.sh [-s <serial>] [--companion-pkg <pkg>] [--debloat-lab | --restore-lab]

Idempotently configures a dedicated Android dev device for touchless papz-mobile
automation, OLED burn-in protection, quiet desk operation, and background stability.

Options:
  -s, --serial <serial>         Target ADB serial (IP:port or USB serial). Defaults to
                                $ANDROID_SERIAL or the sole connected ADB device.
  --companion-pkg <pkg>         Companion package to Doze-whitelist
                                (default: com.gtfostudios.papzmobile.beta).
  --debloat-lab                 Also apply Tier 2 device-local consumer debloat (pm disable-user)
                                and local notification silencing (keeps gms, vending, maps,
                                youtube, chrome, and com.gtfostudios.* enabled).
  --restore-lab                 Re-enable Tier 2 debloated packages and reset POST_NOTIFICATION
                                appops back to default, then exit.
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
        --debloat-lab)
            DEBLOAT_LAB=true
            shift
            ;;
        --restore-lab)
            RESTORE_LAB=true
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

if [[ "${DEBLOAT_LAB}" == "true" && "${RESTORE_LAB}" == "true" ]]; then
    echo "ERROR: --debloat-lab and --restore-lab are mutually exclusive." >&2
    exit 2
fi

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

is_pkg_installed() {
    adb_sh pm path "$1" >/dev/null 2>&1
}

silence_pkg_notifications() {
    local pkg="$1"
    adb_sh appops set "${pkg}" POST_NOTIFICATION ignore >/dev/null 2>&1 || true
    adb_sh pm revoke "${pkg}" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
}

restore_lab_packages() {
    local restored=0
    local reset_notif=0
    local pkg
    echo "==> Restoring Tier 2 lab-debloated packages on ${SERIAL}..."
    for pkg in "${LAB_DISABLE_PKGS[@]}"; do
        if is_pkg_installed "${pkg}"; then
            adb_sh pm enable "${pkg}" >/dev/null 2>&1 || true
            adb_sh appops set "${pkg}" POST_NOTIFICATION default >/dev/null 2>&1 || true
            restored=$((restored + 1))
        fi
    done
    for pkg in "${LAB_SILENCE_PKGS[@]}"; do
        if is_pkg_installed "${pkg}"; then
            adb_sh appops set "${pkg}" POST_NOTIFICATION default >/dev/null 2>&1 || true
            reset_notif=$((reset_notif + 1))
        fi
    done
    echo "==> Restore complete: re-enabled=${restored} notification_defaults_reset=$((restored + reset_notif))"
}

apply_lab_debloat() {
    local disabled=0
    local silenced=0
    local skipped=0
    local gqsb_fallback="no"
    local pkg
    echo "==> Applying Tier 2 device-local lab debloat on ${SERIAL}..."

    for pkg in "${LAB_DISABLE_PKGS[@]}"; do
        if ! is_pkg_installed "${pkg}"; then
            skipped=$((skipped + 1))
            continue
        fi
        silence_pkg_notifications "${pkg}"
        if [[ "${pkg}" == "com.google.android.googlequicksearchbox" ]]; then
            # Guard Pixel Launcher against crashes when Google App is disabled per-user.
            adb_sh logcat -c >/dev/null 2>&1 || true
            adb_sh pm disable-user --user 0 "${pkg}" >/dev/null
            "${PAPZ_BIN}" -s "${SERIAL}" key home --ai >/dev/null 2>&1 || true
            sleep 1.2
            if adb_sh logcat -d -b crash | grep -q "com.google.android.apps.nexuslauncher" \
                || ! "${PAPZ_BIN}" -s "${SERIAL}" --display-id 0 snap --ai >/dev/null 2>&1; then
                echo "WARN: Pixel Launcher glitched after disabling ${pkg}; re-enabling and keeping notifications silenced." >&2
                adb_sh pm enable "${pkg}" >/dev/null 2>&1 || true
                silence_pkg_notifications "${pkg}"
                gqsb_fallback="yes"
                silenced=$((silenced + 1))
            else
                disabled=$((disabled + 1))
            fi
        else
            adb_sh pm disable-user --user 0 "${pkg}" >/dev/null
            disabled=$((disabled + 1))
        fi
    done

    for pkg in "${LAB_SILENCE_PKGS[@]}"; do
        if is_pkg_installed "${pkg}"; then
            silence_pkg_notifications "${pkg}"
            silenced=$((silenced + 1))
        fi
    done

    echo "  lab_debloat: disabled=${disabled} silenced_only=${silenced} not_installed=${skipped} gqsb_fallback=${gqsb_fallback}"
}

if [[ "${RESTORE_LAB}" == "true" ]]; then
    restore_lab_packages
    exit 0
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
# Prevent Wi-Fi APF/DTIM suspend and Adaptive Connectivity from dropping LAN ARP/TCP
# while the OLED screen sleeps; paired with Companion's PARTIAL_WAKE_LOCK + WIFI_MODE_FULL_LOW_LATENCY.
adb_sh settings put global wifi_suspend_optimizations_enabled 0
adb_sh settings put secure adaptive_connectivity_enabled 0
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

# 9. Optional Tier 2 device-local lab debloat + notification silencing.
if [[ "${DEBLOAT_LAB}" == "true" ]]; then
    apply_lab_debloat
fi

# 10. Print concise verification summary.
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
printf '  wifi_scan_throttle=%s wifi_suspend_opt=%s adaptive_conn=%s mobile_data_always=%s mock_loc=%s\n' \
  \"\$(settings get global wifi_scan_throttle_enabled)\" \
  \"\$(settings get global wifi_suspend_optimizations_enabled)\" \
  \"\$(settings get secure adaptive_connectivity_enabled)\" \
  \"\$(settings get global mobile_data_always_active)\" \
  \"\$(appops get '${COMPANION_PKG}' android:mock_location 2>/dev/null | awk '{print \$NF}' || echo n/a)\"
printf '  doze_deep=%s companion_whitelisted=%s\n' \
  \"\$(dumpsys deviceidle get deep)\" \
  \"\$(dumpsys deviceidle whitelist | grep -q '${COMPANION_PKG}' && echo yes || echo no)\"
"
echo "==> Done."
