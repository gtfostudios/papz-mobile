# `papz-mobile`: Architecture and Technical Blueprint

> **Status:** Alpha (`v0.1.8` + Wave 1 to 3 Cross-Platform iOS and LAN Device Farm, 100% Standalone Public Workspace)  
> **Family:** Sister project to [`papz`](https://github.com/gtfostudios/papz) (Web)  
> **Safety Posture:** `#![forbid(unsafe_code)]` across all 9 non-JNI crates (`papz-mobile-jni` isolates FFI behind a single `catch_unwind` barrier over `#[forbid(unsafe_code)] pub mod ops`)

---

## 1. Workspace Layout (10 Crates)

```text
papz-mobile/
├── android/                          # Jetpack Compose Companion App (beta & play flavors) + optional debug-only :papz-bridge QA module
│   ├── app/                          # Dual-mode Dev Target (:8466 pinned TLS) & Controller/Approver Companion App
│   └── papz-bridge/                  # Optional debug-only Compose QA bridge (PapzTestTagsRoot, Modifier.papzTag, zero-socket broadcast hooks)
├── helper/                           # ~105 KiB embedded app_process DEX helper v0.5.0 (control + PMV1 video + PMA1 audio + on-device TTS/STT)
├── ios/PapzIosRunner/                # Clean-room Swift/Obj-C XCTest loopback runner (:8468) + native Apple AVSpeechSynthesizer TTS & SpeechAnalyzer/SFSpeechRecognizer STT
│   ├── Sources/PapzIosRunner/        # Network.framework HTTP/1.1 server + offline native voice engine
│   ├── Sources/PapzIosRunnerObjC/    # Dynamic @try/@catch shim, XCAXClient_iOS depth/child caps, foreground app lookup, 2-finger pinch
│   └── UITests/                      # Failure-proof XCTest entry point + RunLoop keep-alive
├── config/papz-mobile.example.toml   # TOML v1.1 reference config
├── scripts/build-android-jni.sh      # 16 KB page-aligned NDK build + apk-audit check for arm64-v8a/x86_64 libpapz_jni.so
└── crates/
    ├── papz-mobile-core/             # Platform-agnostic types, DeviceDriver/SystemStateExt/TelemetryExt traits, 4-tier TOML config ([ios], [clearinghouse], [farm]),
    │                                 # PolicyGuard, ECDSA P-256 session leases, Clearing House 2-tier scheduler & RPC types, RAII fleet locks, CIDR/GCRA/sec
    ├── papz-mobile-adb/              # Pure-Rust async ADB smart-socket client (USB + Wireless + Emulator), HelperClient v0.5.0,
    │                                 # native JNI/Rust panic tombstone parser, & pure-Rust 16 KB ELF/ZIP/DEFLATE apk-audit
    ├── papz-mobile-emu/              # Emulator pid_*.ini discovery, pure-Rust protobuf/gRPC framing & console controller
    ├── papz-mobile-ui/               # Multi-window roxmltree + iOS AX snapshots, relational/regex + Compose test_tag UiSelector, Material 48dp / Apple HIG 44pt +
    │                                 # TalkBack/VoiceOver + WCAG 2.1 audits, Retina logical-pt SoM & EXIF orientation, CoordScaleHint shots, 3-up diff strips & HTML5 reports
    ├── papz-mobile-flutter/          # Direct Dart VM Service WebSocket JSON-RPC client (Android ADB port forward + iOS Simulator/usbmuxd TCP, widget tree, hot reload, ext.papz.*)
    ├── papz-mobile-ios/              # Pure-Rust iOS backend: usbmuxd + TCP port forwarder, lockdownd, RSD/DDI cache, macOS simctl, PapzIosRunner HTTP/1.1 client,
    │                                 # com.apple.webinspector WIR/CDP bridge, pure-Rust .ipa/.mobileprovision signing inspector, & --features idevice-host adapters
    │                                 # (tunnel, ddi, xctest_host, native_dvt, installer, coredevice_native)
    ├── papz-mobile-jni/              # Android JNI cdylib/rlib bridge (PapzRustBridge, catch_unwind barrier, #[forbid(unsafe_code)] ops)
    ├── papz-mobile-media/            # Live H.264 WebCodecs + WebP watch/takeover/clearinghouse server (DeviceDriverWatchBackend for Android, iOS & Remote),
    │                                 # PMV1 GOP ring buffer, MP4 muxer, .papztrace bundles, .lmirec, PMA1 audio DSP/TTS-STT & GPX/KML interpolation
    ├── papz-mobile-proto/            # 3-tier LAN discovery, pinned-TLS :8466 companion client, serve-apk, Clearing House Unix/LAN-TLS broker,
    │                                 # and pinned-TLS 1.3 LAN Device Farm RPC server + mDNS responder + RemoteDevice driver (farm)
    └── papz-mobile/                  # Single native binary: ActiveDriver::{Android, Ios, Remote}, LocalFarmBackend, modular --caps stdio MCP server,
                                      # --ai/--json/Human QA CLI, declarative TOML v2 test suites, qa-matrix, Fleet & Clearing House
```

---

## 2. Driver and Transport Topology

```mermaid
flowchart TD
    Client["CLI (--ai / --json) / MCP Server (--caps / --mode code) / TOML Suite Runner"] --> Session["MobileSession + PolicyGuard"]
    Session --> Driver["ActiveDriver"]

    Driver --> Android["ActiveDriver::Android (papz-mobile-adb)"]
    Driver --> Ios["ActiveDriver::Ios (papz-mobile-ios)"]
    Driver --> Remote["ActiveDriver::Remote (papz-mobile-proto::farm)"]

    Android --> Adb["ADB Smart-Socket TCP (127.0.0.1:5037)"]
    Android --> Helper["papz-helper.dex v0.5.0 (Control + PMV1 Video + PMA1 Audio + TTS/STT)"]
    Android --> Companion["Android Companion App (:8466 Pinned TLS 1.3)"]

    Ios --> Simctl["macOS xcrun simctl (Xcode Simulators)"]
    Ios --> Idevice["idevice-host (usbmuxd, CoreDevice/RSD Tunnel, DDI, DVT, Installer, CoreDevice 26/27+)"]
    Ios --> Runner["PapzIosRunner (:8468 XCTest HTTP/1.1 + Native Apple Voice)"]
    Ios --> WebKit["com.apple.webinspector WIR -> Local CDP Bridge (papz)"]

    Remote --> FarmServer["papz-mobile serve (Pinned TLS 1.3 :8469 + mDNS _papz-farm._tcp.local + FarmLeaseManager)"]
    FarmServer --> LocalFarm["LocalFarmBackend (MobileSession per local Android/iOS serial)"]
```

All high-level workflows (semantic snapshots, Set-of-Mark `annotate`, `audit --wcag`, declarative TOML v2 `test`, `qa-matrix`, `watch` via `DeviceDriverWatchBackend`, and MCP tools) execute through `ActiveDriver::{Android, Ios, Remote}`, so switching between a local USB Android phone, a local USB iPad, an Xcode Simulator, or a remote LAN Device Farm target uses the same CLI and MCP surface.

---

## 3. Crate Deep-Dive: iOS Host Stack and LAN Device Farm

### 3.1 `papz-mobile-ios` and `ios/PapzIosRunner/`

- **Always-compiled wire protocols (zero `unsafe`):** Pure-Rust `usbmuxd` client and async TCP port forwarder (`usbmux`), `lockdownd` plist client (`lockdown`), iOS 17 to 26+ RSD handshake parser and Personalized DDI cache inspector (`rsd`), macOS `xcrun simctl` pass-through (`simctl`), `PapzIosRunner` HTTP/1.1 client with iOS AX JSON to `UiSnapshot` conversion (`xctest`), pure-Rust `.ipa` ZIP/DEFLATE `embedded.mobileprovision` expiry and local signing tool inspector (`signing`), and the full `com.apple.webinspector` WIR wire codec, iOS 13+ target multiplexer, and CDP translator (`webinspector`).
- **Opt-in physical USB host stack (`--features idevice-host`):** Integrates pinned `idevice = "=0.1.69"` behind six clean adapter modules in `crates/papz-mobile-ios/src/host/`:
  - `tunnel`: Zero-admin userspace `CoreDeviceProxy` + `jktcp` RSD tunnel over USB (`usbmuxd` Unix socket or TCP `127.0.0.1:27015` via `PAPZ_USBMUXD_ADDR` / `USBMUXD_SOCKET_ADDRESS`).
  - `ddi`: Personalized DDI asset locator (`Image.dmg`, `BuildManifest.plist`, `*.trustcache`) and pure-Rust `mobile_image_mounter` + `tss` + `amfi` mounting.
  - `xctest_host`: Pure-Rust `XCUITestService` launcher + `usbmuxd` port forwarder backing `ios start --daemon`, `ios status`, `ios stop`, and on-demand auto-start (`PAPZ_MOBILE_IOS_AUTO_START`).
  - `native_dvt`: DVT `ScreenshotClient` (zero-runner-RAM PNG capture via `ios dvt-shot`), `SysmontapClient` CPU/memory snapshots, and bounded `os_trace_relay` log streaming.
  - `installer`: `afc` + `installation_proxy` app listing (`ios apps`) and `.ipa` installation plus `.mobileprovision` expiry parsing.
  - `coredevice_native`: iOS/iPadOS 26/27+ native CoreDevice dispatch (`universalhidservice`, `displayservice`, pasteboard, orientation, UI style) selected automatically when `prefer_coredevice_native = true` and the device advertises those RSD services, falling back to `PapzIosRunner` on iOS 15 to 18+.
- **`PapzIosRunner` (`ios/PapzIosRunner/`):** Clean-room Swift UI Testing target (`127.0.0.1:8468`) with a runtime-guarded Objective-C shim (`PapzIosRunnerObjC`) that isolates `XCAXClient_iOS` depth/child caps (keeping 2 GiB iPads stable), handles `com.apple.WebKit.*` quiescence, discovers foreground bundles on iOS 17+, synthesizes 2-finger pinches, reports `utsname` hardware models on `/health`, and provides offline Apple `AVSpeechSynthesizer.write` TTS and `SpeechAnalyzer`/`SFSpeechRecognizer` STT with zero microphone permission.
- **Generalized Flutter iOS (`papz-mobile-flutter`):** Discovers Dart VM Service URIs from Android `logcat`, iOS `os_trace_relay`/`syslog`, or Xcode Simulator logs (or explicit `--ws-uri` / `PAPZ_FLUTTER_URI`) and connects over ADB port forwarding, `usbmuxd` TCP forwarding, or direct WebSocket for `flutter-tree`, `flutter-reload`, and `ext.papz.*`.

### 3.2 `papz-mobile-proto::farm` and `ActiveDriver::Remote`

- **Server (`papz-mobile serve` -> `LocalFarmBackend` + `run_farm_server`):** Exposes all locally attached Android and iOS devices over a single pinned-TLS 1.3 TCP port (default `0.0.0.0:8469`, protocol v1, 32 MiB max frame cap).
- **Zero-trust LAN boundaries:** Enforces `farm.allowed_cidrs` (default RFC 1918 + loopback) before the TLS handshake, serves a self-signed ECDSA P-256 certificate (`0o600` private key under `$XDG_STATE_HOME/papz-mobile/farm` or `~/.local/state/papz-mobile/farm`), authenticates every connection with a constant-time bearer token (`farm.token`, `0o600`, never printed to stdout/logs or `--ready-file`), and optionally advertises `_papz-farm._tcp.local` over RFC 6762 mDNS.
- **Exclusive Per-Device Leasing (`FarmLeaseManager`):** Coordinates concurrent LAN workstations with TTL-bounded per-device exclusive leases (default 300 s, optional `--require-lease` strict enforcement) and routes every backend RPC through a per-serial `MobileSession` with full `PolicyGuard` enforcement.
- **Client (`RemoteFarmClient` + `RemoteDevice`):** Implements `DeviceDriver`, `SystemStateExt`, and `TelemetryExt` behind `ActiveDriver::Remote`, verifying the server's SHA-256 DER certificate pin (`--remote-pin` / `PAPZ_MOBILE_REMOTE_PIN` / `[farm].remote_tls_pin_sha256`) before sending the bearer token.

---

## 4. Wire and Security Invariants

1. **Zero subprocess spam on hot paths:** Android device listing, shell execution, screenshots (`exec:screencap -p`), UI dumps, input, port forwards, and file/APK sync (`sync:SEND`/`sync:RECV`) speak the ADB smart-socket binary TCP protocol directly (`127.0.0.1:5037`), accelerated by the embedded `app_process` helper `papz-helper.dex` v0.5.0 (`localabstract:papz_mobile_helper`, `localabstract:papz_mobile_video`, and `localabstract:papz_mobile_audio`).
2. **`papz-helper.dex` v0.5.0 Virtual Displays, Hardware H.264, Full-Duplex AudioPolicy and On-Device TTS/STT:** Runs as `shell` UID with a Main-Looper thread, bounded `LocalSocket` executor, FNV-1a auto-refreshing `PING`, focus-isolated `VirtualDisplay` lifecycle (`DISPLAY_CREATE`/`RESIZE`/`DESTROY`/`LIST` with `setDisplayImePolicy(id, 2)` and push `ImageReader` `<2ms` `UNCHANGED` smart-diff WebP caching), display-scoped `UI_XML` and `InputEvent.setDisplayId`, hardware `MediaCodec` H.264 (`PMV1`) streaming, full-duplex `AudioPolicy` (`PMA1` PCM16 streams with mandatory watchdog teardown and optional `RULE_MATCH_UID` scoping), built-in zero-setup Android on-device TTS (`TextToSpeech` + `memfd` WAV) and STT (`SpeechRecognizer` `EXTRA_AUDIO_SOURCE` pipe) with automatic host CLI fallback, 3-tier Unicode typing, clipboard R/W, and an `OnAccessibilityEventListener` ring buffer for Toasts and TalkBack announcements.
3. **Retina Logical-Point Set-of-Mark and Cross-Platform Audits (`papz-mobile-ui`):** iOS AX trees report logical points while screenshots arrive at 2x or 3x physical Retina pixels (sometimes rotated via EXIF/PNG orientation). `papz-mobile-ui` normalizes orientation, maps logical points cleanly onto physical pixels for `annotate` and cropped screenshots (`CoordScaleHint`), avoids double-dividing Retina coordinates during `audit`, checks Material 48dp (Android) and Apple HIG 44pt (iOS, critical `<32pt`) touch targets, flags unlabeled TalkBack/VoiceOver and Flutter semantic controls, and runs WCAG 2.1 pixel contrast checks (`--wcag`).
4. **Token-lean MCP (`--caps` & Code Mode):** Default `--caps core` keeps the MCP surface at **20** tools (with MCP 2025-03-26 annotations and server instructions). Opt-in groups add `device` (+8, including `mobile_ios_control`, `mobile_clearinghouse`, `mobile_virtual_display`, `mobile_device_simulate`, `mobile_fleet`), `flutter` (+2), `webview` (+1), `media` (+9), and `perf` (+7, including native JNI tombstone / Rust panic `mobile_crashes` and offline 16 KB ELF `mobile_apk_audit`) up to **47** tools (`--caps all`; `--mode code` = 2 tools indexing all 47).
5. **Cross-Platform Declarative TOML v2 Suites, `qa-matrix` and Live Watch:** `papz-mobile test` supports `platform` filters (`"android"`, `"ios"`, `"any"`), per-platform `ios_package`, relational/regex + Compose `test_tag` selectors, cycle-guarded `include` subflows (max depth 8), `when` guards, `retry`/`repeat`, `[[watcher]]` popup dismissal, zero-echo `$SECRET:ENV_VAR` substitution, `deadline_ms`, visual/jank/startup/crash assertions, media/sensor steps, `.papztrace` failure bundles, and cross-process `human_takeover`. `qa-matrix` runs on Android (light/dark, font scales, optional virtual displays), iOS (appearance sweeps with zero ADB calls), and remote farm devices. `watch` uses `DeviceDriverWatchBackend` so Android (H.264/WebP), iOS (WebP), and remote farm devices share the same live browser viewer and takeover UI.
6. **Host -> Phone pinned TLS 1.3 (`:8466`) and Dual-Mode Safety Boundary:** Companion pairing and status queries originate from the host so macOS, Linux, Windows, WSL2 NAT, and Docker need zero PC firewall rules. The phone enforces its Allowed IP/CIDR allowlist at `ServerSocket.accept()` before TLS and pins its AndroidKeyStore ECDSA P-256 cert via SHA-256 DER fingerprint. Controller / Approver Mode on personal phones keeps `:8466` strictly closed and signs time-boxed Session Leases (`papz-lease-v1`) and replay-protected Admin commands (`papz-admin-v1`) with hardware `BiometricPrompt.CryptoObject`.
7. **LAN-only Wireless ADB and Secret/Prompt-Injection Defense:** Wireless `connect` and `pair` enforce `[network].allowed_wireless_cidrs` via `CidrSet`. Password nodes are replaced with `"[PASSWORD]"` before formatting; untrusted on-screen text, `logcat`, crash dumps, clipboard reads, notifications, Toasts, and `.lmirec` notes pass through `scrub_untrusted_text` and `redact_secrets`. Suite `$SECRET:ENV_VAR` values expand strictly in memory and never echo into logs or outputs. Companion paired-device queries always redact `client_token`, and `--dump-config` redacts all secrets.
8. **Read-Only, Lease and Package Allowlist Policies:** `PolicyGuard` enforces `--read-only`, `enforce_package_allowlist`, `--require-lease`, and `--require-biometric-lease` across mutations and package-fenced reads (including `LocalFarmBackend` farm RPCs).
9. **MCP stdout isolation and Three-Mode CLI Contract:** In MCP mode, `stdout` carries strictly line-delimited JSON-RPC 2.0 frames while diagnostics go to `stderr`. All CLI commands support Human (default), `--json`, and token-lean `--ai` (`@papz-mobile ...`, `#section[shown/total]`, `> omitted=...`, `!err <slug>: ...`).
10. **Papz Clearing House (Local Unix + Opt-In LAN TLS Broker):** Classifies operations into `VirtualDisplay { package }`, `ExclusiveDevice`, or `ReadOnlyShared`. Up to `max_virtual_displays` (default `3`, `1..=16`) distinct Android packages run concurrently on focus-isolated Virtual Displays while same-package and global mutations serialize in a priority FIFO queue (`High > Normal > Low`) with 30 s anti-starvation aging, warm named tabs (`ch tab open|list|close` + `--tab`), dead-PID/TTL reaping, and Watch UI `/api/clearinghouse` visibility. Auto-virtual-display allocation is skipped automatically on iOS targets.
