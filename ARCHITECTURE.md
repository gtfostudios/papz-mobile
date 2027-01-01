# `papz-mobile` — Architecture & Technical Blueprint

> **Status:** Alpha (`v0.1.8`, 100% Standalone Public Workspace)  
> **Family:** Sister project to [`papz`](https://github.com/gtfostudios/papz) (Web)  
> **Safety Posture:** `#![forbid(unsafe_code)]` across all workspace crates

---

## 1. Workspace Layout

```text
papz-mobile/
├── android/                          # Jetpack Compose Companion App (beta & play flavors)
├── helper/                           # ~105 KiB embedded app_process DEX helper v0.5.0 (control + PMV1 video + PMA1 audio + on-device TTS/STT)
├── ios/PapzIosRunner/                # Clean-room Swift XCTest loopback runner (:8468) + native Apple AVSpeechSynthesizer TTS & SpeechAnalyzer/SFSpeechRecognizer STT
├── config/papz-mobile.example.toml   # TOML v1.1 reference config
└── crates/
    ├── papz-mobile-core/             # Platform-agnostic types, DeviceDriver traits, 4-tier TOML config,
    │                                 # PolicyGuard, ECDSA P-256 session leases, RAII fleet locks/sharding, standalone CIDR/GCRA/sec/lock
    ├── papz-mobile-adb/              # Pure-Rust async ADB wire protocol (USB + Wireless + Emulator) + HelperClient v0.5.0
    ├── papz-mobile-emu/              # Emulator pid_*.ini discovery, pure-Rust protobuf/gRPC framing & console controller
    ├── papz-mobile-ui/               # Multi-window roxmltree snapshots, relational/regex UiSelector, WCAG 2.1 contrast,
    │                                 # cropped CoordScaleHint shots, piccy contact sheets, 3-up diff strips & HTML5 reports
    ├── papz-mobile-flutter/          # Direct Dart VM Service WebSocket JSON-RPC client (widget tree, hot reload, ext.papz.*)
    ├── papz-mobile-ios/              # Pure-Rust usbmuxd/lockdownd clients, iOS 17-26+ RSD/DDI cache, macOS simctl, & PapzIosRunner HTTP/1.1 client
    ├── papz-mobile-media/            # Live H.264 WebCodecs + WebP watch/takeover server, PMV1 GOP ring buffer,
    │                                 # MP4 muxer, .papztrace bundles, .lmirec, PMA1 audio DSP/TTS-STT & GPX/KML interpolation
    ├── papz-mobile-proto/            # 3-tier LAN discovery, pinned-TLS :8466 companion client, and serve-apk server
    └── papz-mobile/                  # Single native binary: modular --caps stdio MCP server + --ai/--json QA CLI (Android + iOS + Fleet)
```

---

## 2. Wire & Security Invariants

1. **Zero subprocess spam on hot paths:** Device listing, shell execution, screenshots (`exec:screencap -p`), UI dumps, input, port forwards, and file/APK sync (`sync:SEND`/`sync:RECV`) speak the ADB smart-socket binary TCP protocol directly (`127.0.0.1:5037`), accelerated by the embedded `app_process` helper `papz-helper.dex` v0.5.0 (`localabstract:papz_mobile_helper`, `localabstract:papz_mobile_video`, and `localabstract:papz_mobile_audio`).
2. **`papz-helper.dex` v0.5.0 Virtual Displays, Hardware H.264, Full-Duplex AudioPolicy & Zero-Setup On-Device TTS/STT:** Runs as `shell` UID with a Main-Looper thread + dedicated non-daemon accept thread & bounded `LocalSocket` executor, FNV-1a auto-refreshing `PING` (with `audio_active`), focus-isolated `VirtualDisplay` lifecycle (`DISPLAY_CREATE`/`RESIZE`/`DESTROY`/`LIST` with `setDisplayImePolicy(id, 2)` and push-based `ImageReader` `<2ms` `UNCHANGED` smart-diff WebP caching), display-scoped `UI_XML [display_id]` & `InputEvent.setDisplayId` gestures/keys, hardware `MediaCodec` H.264 Annex-B streaming over `PMV1` packets (`VIDEO_START`/`VIDEO_STOP`), full-duplex Android `AudioPolicy` capture/injection (`AudioBridge` over persistent `localabstract:papz_mobile_audio` using 16-byte `PMA1` BE headers + S16LE PCM, optional `RULE_MATCH_UID` package scoping, and a mandatory 30 s/60 s watchdog + shutdown hook so mic/speaker routing always restores), built-in zero-setup Android on-device TTS (`TTS_VOICES`/`TTS_SYNTH` via `TextToSpeech` + zero-disk `Os.memfd_create` WAV synth) & STT (`STT_LANGUAGES`/`STT_TRANSCRIBE` via Main-Looper `SpeechRecognizer` + `EXTRA_AUDIO_SOURCE` pipe) as Tier-1 default across `voice speak`, `voice capture`, `voice voices`, `voice synth`, `voice transcribe`, and `a11y talkback` (with automatic host CLI fallback for bare AOSP emulators), 3-tier Unicode/emoji `TYPE`, `ShellContext` clipboard R/W, `HIDE_KEYBOARD`, and an `OnAccessibilityEventListener` ring buffer (`EVENTS_GET`) capturing Toasts and TalkBack `TYPE_ANNOUNCEMENT` events. `MobileSession` exposes `--display-id` / `--virtual-display` (with guaranteed teardown on exit), `vdisplay`, multi-viewport `qa-matrix --virtual-displays`, `watch --stream auto|h264|webp`, `replay` / `test --trace-out`, 4-tier `voice speak` (`AppBridge` -> `AndroidPolicy` -> `EmuGrpc` -> `HostAudio`), `voice capture`, `voice voices`/`synth`/`transcribe`, `camera inject` (Flutter `ext.papz.camera.inject` + emulator `v4l2loopback` hints), `simulate` (`papz-mobile-emu` console TCP + physical battery fallback), `location play-gpx`, and `a11y talkback` sweeps.
3. **Token-lean MCP & Action-Returns-Delta:** `--caps` keeps the default MCP surface at **20** `core` tools (including `mobile_request_human_takeover`), with opt-in `device` (+7, incl. `mobile_virtual_display`, `mobile_device_simulate`, `mobile_ios_control`, and `mobile_fleet`), `flutter` (+2), `webview` (+1), `media` (+9, incl. `mobile_record_start`, `mobile_record_stop`, `mobile_replay_save`, `mobile_voice_speak`, `mobile_audio_capture`, `mobile_camera_inject`), and `perf` (+6) up to **45** tools (`--caps all`; `--mode code` = 2 tools over the full catalog). Interactive actions support `return_snapshot: true`, combining bounded `gfxinfo` frame-idle settling, empty-transition re-read, UTF-8 byte-smallest diff-vs-full selection, and sanitized Toast piggybacking. Cropped screenshots emit a deterministic 1-line `CoordScaleHint`.
4. **Pure-Rust iOS (`papz-mobile-ios`) & Multi-Device Fleet Pool (`fleet`):** `devices` / `mobile_devices` merge Android ADB and graceful `discover_ios_devices()` (`platform=android|ios`) without failing Android discovery when `usbmuxd` or `xcrun` are absent. `ios/PapzIosRunner/` provides loopback `:8468` (or `usbmuxd`-forwarded) XCTest automation plus native Apple offline voice parity (`AVSpeechSynthesizer.write` TTS and iOS 26+ `SpeechAnalyzer` / on-device `SFSpeechRecognizer` STT). `fleet locks [--reap]` and `fleet run --mode shard|broadcast` acquire cross-process RAII `DeviceFleetLock` guards (atomic `create_new` JSON lockfiles with PID + TTL stale reaping) and run suites concurrently via `tokio::task::JoinSet` with one isolated `MobileSession` per device, aggregating results into `FleetRunReport`.
5. **Declarative TOML v2 Suites, Failure Traces & Human Takeover:** `papz-mobile test` preserves v1 `[[step]]` compatibility while adding relational/regex `selector` targeting, cycle-guarded `include` subflows (max depth 8), `when` guards, `retry`/`repeat`, event-driven `[[watcher]]` popup dismissal, zero-echo `$SECRET:ENV_VAR` substitution (`[REDACTED:$SECRET:VAR]`), `deadline_ms` with 3s transport headroom, visual/jank/startup/crash assertions, Sprint C media/sensor actions (`voice_speak`, `audio_capture`, `gpx_play`, `simulate`, `camera_inject`), automatic crash-log attachment and best-effort background `GopRingBuffer` `.papztrace` failure bundles (`--trace-out` / `trace_on_failure = true`), and cross-process `human_takeover` rendezvous (`takeover.json` + Watch UI `/api/takeover` & `/api/takeover/resolve`).
6. **Host → Phone pinned TLS 1.3 (`:8466`):** Companion pairing and status queries originate from the host so macOS, Linux, Windows, WSL2 NAT, and Docker work with zero PC firewall rules. The phone enforces its Allowed IP/CIDR allowlist at `ServerSocket.accept()` before the TLS handshake and pins its AndroidKeyStore ECDSA P-256 cert via SHA-256 DER fingerprint.
7. **Dual-mode safety boundary:** Controller / Approver Mode on everyday personal phones keeps `:8466` strictly closed and signs time-boxed Session Leases (`papz-lease-v1`) and replay-protected Admin commands (`papz-admin-v1`) using hardware-backed `AndroidKeyStore` ECDSA P-256 (`BiometricPrompt.CryptoObject`).
8. **LAN-only Wireless ADB:** `connect` and `pair` validate target IPs against `[network].allowed_wireless_cidrs` via `papz_mobile_core::CidrSet`, and `set_network_state` blocks Wi-Fi/airplane toggles over Wireless ADB unless `force=true`.
9. **Secret & prompt-injection defense:**
   - Android accessibility nodes with `password="true"` have their text replaced with `"[PASSWORD]"` before formatting.
   - Untrusted on-screen labels, `logcat`, crash dumps, clipboard reads, notifications, accessibility Toast events, and `.lmirec` notes pass through `scrub_untrusted_text` and `redact_secrets`.
   - Suite `$SECRET:ENV_VAR` inputs expand strictly in memory at execution time and never echo into `StepOutcome.detail`, logs, `--json`, or `--ai` outputs.
   - Companion paired-device queries (`mobile_companion` / `paired-devices`) ALWAYS redact `client_token` before returning records.
10. **Read-Only, Lease & Package Allowlist policies:** Hard gates block mutating actions globally (`read_only = true`), outside allowlisted dev packages (`enforce_package_allowlist = true`), or without a verified Approver-signed lease (`--require-lease`, `--require-biometric-lease`), including package-scoped gates on `app_clear`, `uninstall`, `permission`, `locale`, `reset_gfxinfo`, `measure_startup`, and `set_network_state`, and read-policy gates on snapshots, screenshots, telemetry reads, clipboard reads, notifications, and file pulls.
11. **MCP stdout isolation:** In MCP mode, `stdout` carries strictly line-delimited JSON-RPC 2.0 frames; all diagnostics and takeover prompts go to `stderr`.
12. **Three-mode CLI contract:** Human readable default, `--json` for scripts, and `--ai` (`@papz-mobile ...`, `#section[shown/total]\t...`, `> omitted=...`, `!err <slug>: ...`) for token-lean agent shell calls.
