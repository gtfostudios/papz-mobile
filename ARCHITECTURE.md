# `papz-mobile` — Architecture & Technical Blueprint

> **Status:** Alpha (`v0.1.8`, 100% Standalone Public Workspace)  
> **Family:** Sister project to [`papz`](https://github.com/gtfostudios/papz) (Web)  
> **Safety Posture:** `#![forbid(unsafe_code)]` across all workspace crates

---

## 1. Workspace Layout

```text
papz-mobile/
├── android/                          # Jetpack Compose Companion App (beta & play flavors)
├── helper/                           # ~33 KB embedded app_process DEX helper v0.2 (localabstract socket)
├── config/papz-mobile.example.toml   # TOML v1.1 reference config
└── crates/
    ├── papz-mobile-core/             # Platform-agnostic types, DeviceDriver traits, 4-tier TOML config,
    │                                 # PolicyGuard, ECDSA P-256 session leases, standalone CIDR/GCRA/sec/lock
    ├── papz-mobile-adb/              # Pure-Rust async ADB wire protocol (USB + Wireless + Emulator) + HelperClient v0.2
    ├── papz-mobile-ui/               # Multi-window roxmltree snapshots, byte-smallest action deltas, UiSelector,
    │                                 # cropped CoordScaleHint screenshots, WebP/dHash/SSIM, Set-of-Mark, UI audits
    ├── papz-mobile-flutter/          # Direct Dart VM Service WebSocket JSON-RPC client (widget tree + hot reload)
    ├── papz-mobile-media/            # Live browser watch + human takeover server, LMI1 framing & .lmirec recordings
    ├── papz-mobile-proto/            # 3-tier LAN discovery, pinned-TLS :8466 companion client, and serve-apk server
    └── papz-mobile/                  # Single native binary: modular --caps stdio MCP server + --ai/--json QA CLI
```

---

## 2. Wire & Security Invariants

1. **Zero subprocess spam on hot paths:** Device listing, shell execution, screenshots (`exec:screencap -p`), UI dumps, input, port forwards, and file/APK sync (`sync:SEND`/`sync:RECV`) speak the ADB smart-socket binary TCP protocol directly (`127.0.0.1:5037`), accelerated by the embedded `app_process` helper `papz-helper.dex` v0.2 (`localabstract:papz_mobile_helper`).
2. **`papz-helper.dex` v0.2 on-device fast path:** Runs as `shell` UID with a bounded 4-thread `LocalSocket` executor, FNV-1a auto-refreshing `PING`, multi-window `UI_XML [display_id]` (`getWindowsOnAllDisplays`), 3-tier Unicode/emoji `TYPE` (`ACTION_SET_TEXT` / `KeyCharacterMap` / atomic clipboard paste), `DOUBLE_TAP`/`DRAG`/`PINCH`, `ShellContext` clipboard R/W, `HIDE_KEYBOARD`, and a 32-item `OnAccessibilityEventListener` ring buffer (`EVENTS_GET`) for ephemeral Toasts.
3. **Token-lean MCP & Action-Returns-Delta:** `--caps` keeps the default MCP surface at **19** `core` tools (opt-in `device` +3, `flutter` +2, `webview` +1, `media` +3, `all` = 28; `--mode code` = 2 tools over the full catalog). Interactive actions support `return_snapshot: true`, combining bounded `gfxinfo` frame-idle settling, empty-transition re-read, UTF-8 byte-smallest diff-vs-full selection, and sanitized Toast piggybacking. Cropped screenshots emit a deterministic 1-line `CoordScaleHint`.
4. **Host → Phone pinned TLS 1.3 (`:8466`):** Companion pairing and status queries originate from the host so macOS, Linux, Windows, WSL2 NAT, and Docker work with zero PC firewall rules. The phone enforces its Allowed IP/CIDR allowlist at `ServerSocket.accept()` before the TLS handshake and pins its AndroidKeyStore ECDSA P-256 cert via SHA-256 DER fingerprint.
5. **Dual-mode safety boundary:** Controller / Approver Mode on everyday personal phones keeps `:8466` strictly closed and signs time-boxed Session Leases (`papz-lease-v1`) and replay-protected Admin commands (`papz-admin-v1`) using hardware-backed `AndroidKeyStore` ECDSA P-256 (`BiometricPrompt.CryptoObject`).
6. **LAN-only Wireless ADB:** `connect` and `pair` validate target IPs against `[network].allowed_wireless_cidrs` via `papz_mobile_core::CidrSet`.
7. **Secret & prompt-injection defense:**
   - Android accessibility nodes with `password="true"` have their text replaced with `"[PASSWORD]"` before formatting.
   - Untrusted on-screen labels, `logcat`, clipboard reads, notifications, accessibility Toast events, and `.lmirec` notes pass through `scrub_untrusted_text` and `redact_secrets`.
   - Companion paired-device queries (`mobile_companion` / `paired-devices`) ALWAYS redact `client_token` before returning records.
8. **Read-Only, Lease & Package Allowlist policies:** Hard gates block mutating actions globally (`read_only = true`), outside allowlisted dev packages (`enforce_package_allowlist = true`), or without a verified Approver-signed lease (`--require-lease`, `--require-biometric-lease`), including package-scoped gates on `app_clear`, `uninstall`, `permission`, and `locale`, and read-policy gates on snapshots, screenshots, clipboard reads, notifications, and file pulls.
9. **MCP stdout isolation:** In MCP mode, `stdout` carries strictly line-delimited JSON-RPC 2.0 frames; all diagnostics go to `stderr`.
10. **Three-mode CLI contract:** Human readable default, `--json` for scripts, and `--ai` (`@papz-mobile ...`, `#section[shown/total]\t...`, `> omitted=...`, `!err <slug>: ...`) for token-lean agent shell calls.
