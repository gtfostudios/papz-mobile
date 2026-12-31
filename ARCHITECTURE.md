# `papz-mobile` — Architecture & Technical Blueprint

> **Status:** Phase 1 (`v0.1.0`, Private GTFO Workspace)  
> **Family:** Sister project to [`papz`](../papz) (Web) and [`lemmein`](../lemmein) / [`lemmein-mate`](../lemmein-mate) (Desktop)  
> **Safety Posture:** `#![forbid(unsafe_code)]` across all workspace crates

---

## 1. Purpose — The Mobile Pillar of the GTFO Automation Stack

| Pillar | Project | Target | Primary Protocol |
| :--- | :--- | :--- | :--- |
| **Web** | `papz` | Built-in Rust browser, Chrome, Firefox, WebKit | CDP / WebDriver BiDi / Built-in DOM |
| **Desktop / VM** | `lemmein` + `lemmein-mate` | Linux, Windows, macOS, VMs | `LMI1` / RDP / VNC / SSH |
| **Mobile** | **`papz-mobile`** | **Android (USB + Wireless + Emulator) & future iOS (iPhone/iPad)** | **ADB Smart-Socket, Dart VM Service, `app_process`, future `usbmuxd`/`CoreDevice`** |

`papz-mobile` gives AI coding agents (Antigravity, Claude Code, local agents, or `lemmein-mate`) eyes, taps, gestures, semantic UI snapshots, Set-of-Mark annotations, visual regression heatmaps, APK installs, `logcat`, and Flutter/Compose dev tooling on dedicated development phones and simulators.

---

## 2. Workspace Layout

```text
papz-mobile/
├── config/papz-mobile.example.toml   # TOML v1.1 reference config
└── crates/
    ├── papz-mobile-core/             # Platform-agnostic types, MobileConfig (gtfo-config),
    │                                 # PolicyGuard (gtfo-sec + gtfo-net), DeviceLease (gtfo-os)
    ├── papz-mobile-adb/              # Pure-Rust async ADB wire protocol (USB + Wireless + Emulator)
    ├── papz-mobile-ui/               # yabby-xml tree parser, snapshot diffing, piccy resize/WebP/
    │                                 # dHash/SSIM heatmaps, gtfo-font Set-of-Mark, mobile UI audits
    └── papz-mobile/                  # Single native binary: stdio MCP server + --ai/--json QA CLI
```

### Future Platform & Capability Crates (Phases 2–4)
- `crates/papz-mobile-flutter` — Direct **Dart VM Service** WebSocket JSON-RPC client (`jarrah-json`) over ADB port forwarding: Flutter Widget/RenderObject tree, `hot_reload`, `hot_restart`, and RenderFlex overflow/exception capture.
- `crates/papz-mobile-media` — Fast `app_process` on-device helper (`shell` UID, zero APK install) + `lemmein-proto` (`LMI1`) frame streaming to `lemmein` `/ws/watch` (live browser viewing, Pause/Takeover, `.lmirec` audit recordings, `.mp4`/`.webm` video capture).
- `crates/papz-mobile-ios` — iPhone & iPad backend via `usbmuxd` / `CoreDevice` / `xcrun simctl` / `WebDriverAgent` implementing the exact same `UiSnapshot`, `DeviceInfo`, and action contracts.

---

## 3. GTFO Library Reuse Map

- **`yabby-xml`**: Zero-copy flat-arena XML 1.0 parser for Android `uiautomator` accessibility hierarchies (replaces `quick-xml`/`roxmltree`).
- **`piccy`**: SIMD Lanczos3 downscaling, WebP/PNG encoding, 64-bit `dHash` settle/stuck-screen detection, `8×8` SSIM visual-regression thermal heatmaps, and WCAG 2.1 contrast math.
- **`gtfo-font`**: Pure-Rust TrueType `glyf` rasterizer for crisp Set-of-Mark `[1]..[N]` overlay badges (with an embedded 5×7 bitmap fallback when no system TTF is installed).
- **`gtfo-config`**: 4-tier TOML v1.1 config discovery, strict `PAPZ_MOBILE_*` env overrides, fail-closed `ValidationReport`, and secret-redacted `--dump-config`.
- **`gtfo-sec`**: Credential/secret redaction (`redact_secrets`), Trojan-Source bidi/zero-width/Unicode-tag scrubbing (`scrub_untrusted_text`), path confinement (`ensure_confined_output_path`), and atomic file writes (`atomic_write_file`).
- **`gtfo-net`**: `CidrSet` LAN-only guardrails preventing Wireless ADB `connect`/`pair` from ever targeting public internet IPs.
- **`gtfo-os`**: Exclusive per-device `flock` RAII leases (`FileLock`) so concurrent agents never stomp on the same physical phone, plus bounded shell-free `run_cmd` for `adb start-server` / fallback pairing.

---

## 4. Wire & Security Invariants

1. **Zero subprocess spam on hot paths:** All device listing, shell execution, screenshots (`exec:screencap -p`), UI dumps, input, port forwards, and APK push (`sync:SEND`) speak the ADB smart-socket binary TCP protocol directly (`127.0.0.1:5037`).
2. **LAN-only Wireless ADB:** `connect` and `pair` validate target IPs against `[network].allowed_wireless_cidrs` via `gtfo-net::CidrSet`.
3. **Secret & prompt-injection defense:**
   - Android accessibility nodes with `password="true"` have their text replaced with `"[PASSWORD]"` before formatting.
   - All untrusted on-screen labels and `logcat` output pass through `gtfo-sec::scrub_untrusted_text` and `redact_secrets`.
4. **Read-Only & Package Allowlist policies:** Configurable hard gates block mutating actions globally (`read_only = true`) or outside allowlisted dev packages (`enforce_package_allowlist = true`).
5. **MCP stdout isolation:** In MCP mode, `stdout` carries strictly line-delimited JSON-RPC 2.0 frames; all diagnostics go to `stderr`.
6. **Three-mode CLI contract (`AGENT_CLI_OUTPUT_STANDARD`):** Human readable default, `--json` for scripts, and `--ai` (`@papz-mobile ...`, `#section[shown/total]\t...`, `> omitted=...`, `!err <slug>: ...`) for token-lean agent shell calls.
