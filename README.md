# `papz-mobile`

A standalone `#![forbid(unsafe_code)]` Rust mobile automation MCP server, AI test-suite QA CLI, dual-mode Android Jetpack Compose Companion App, and clean-room Swift iOS runner. It gives AI coding agents and engineers semantic UI snapshots, action-returns-delta diffs, Retina-aware Set-of-Mark annotations, cropped screenshots with `CoordScaleHint`, WCAG 2.1 and HIG/Material audits, visual regression diffs, live browser watch, WebKit/WebView CDP bridging, Flutter VM Service inspection, and a pinned-TLS LAN Device Farm across Android (USB, Wireless ADB, Emulators) and iOS/iPadOS (physical USB and Xcode Simulators).

Sister project to [`papz`](https://github.com/gtfostudios/papz) (web), `papz-desktop` (full-desktop & single-app AI automation), and `dinkydesk` (human remote desktop powered by the `DinkyWire` (`DKW1`) protocol).

[Setup Guide](SETUP.md) | [Architecture](ARCHITECTURE.md) | [Changelog](CHANGELOG.md) | [Roadmap](TODO.md)

## Highlights (`v0.1.8` Alpha + Cross-Platform iOS & LAN Device Farm)

- **100% Standalone 10-Crate Rust Workspace (`#![forbid(unsafe_code)]`):** Builds cleanly with `cargo build --release` on Linux, macOS, and Windows with zero private path dependencies. Add `--features idevice-host` to compile the pure-Rust physical USB iOS host stack directly into the single binary.
- **Cross-Platform Android and iOS/iPadOS Automation:**
  - **Android (USB, Wireless ADB, Emulators):** Pure-Rust async ADB smart-socket TCP client (`127.0.0.1:5037`) paired with an embedded ~105 KiB `app_process` helper (`papz-helper.dex` v0.5.0) providing focus-isolated Virtual Displays (`vdisplay`), hardware `MediaCodec` H.264 (`PMV1`) streaming, full-duplex `AudioPolicy` (`PMA1`) audio capture/injection, built-in zero-setup on-device TTS and STT, 3-tier Unicode/emoji typing, clipboard read/write, and an `OnAccessibilityEventListener` ring buffer for ephemeral Toasts and TalkBack announcements.
  - **iOS and iPadOS (Physical USB iOS 15 to 18+, Xcode Simulators, iOS 26/27+ CoreDevice):** Pure-Rust `papz-mobile-ios` with pinned `idevice` (`--features idevice-host`) userspace CoreDevice/RSD tunneling, Personalized DDI mounting, auto-managed `PapzIosRunner` Swift/Obj-C XCTest runner daemons (`ios start --daemon`, `ios status`, `ios stop`), zero-runner-RAM DVT screenshots (`ios dvt-shot`), installed app listing (`ios apps`), `.ipa`/`.mobileprovision` expiry checks (`ios sign-check`), macOS `xcrun simctl` controls (`ios simctl`), and automatic iOS 26/27+ native CoreDevice dispatch (`prefer_coredevice_native`).
- **Token-Lean Semantic Snapshots, Retina Set-of-Mark and Accessibility Audits:** Multi-window Android XML and iOS AX snapshots, Jetpack Compose `test_tag` targeting (`--test-tag` + optional debug-only `android/papz-bridge/`), byte-smallest action-returns-delta updates, logical-point Retina 2x/3x Set-of-Mark overlays (`annotate`) honoring PNG/EXIF orientation, Material Design 48dp and Apple HIG 44pt touch-target rules, TalkBack and VoiceOver label checks, WCAG 2.1 pixel contrast auditing (`audit --wcag`), and `8x8` SSIM visual regression heatmaps (`visual-regression`).
- **Pure-Rust iOS WebKit Web Inspector CDP Bridge & Flutter VM Service:** Inspect Mobile Safari tabs and `WKWebView` pages over USB without a Mac (`ios webviews`) and expose a local Chrome DevTools Protocol bridge (`ios webkit-bridge`) for direct `papz` handoff, alongside Android WebView CDP forwarding (`webviews`, `webview-forward`). `papz-mobile-flutter` talks directly to the Dart VM Service over Android ADB or iOS Simulators/`usbmuxd` TCP (`flutter-tree`, `flutter-reload`).
- **Live Browser Watch, Instant Replay, Voice E2E and Cross-Platform Suites:** Zero-CDN live watch (`watch --stream auto|h264|webp`) works across Android (H.264 WebCodecs with automatic WebP fallback), iOS, and remote farm devices (`DeviceDriverWatchBackend`) with Dark Zinc `human_takeover` banners. Run cross-platform declarative TOML v2 suites (`test <suite.toml>` with `platform` step/watcher filters and `ios_package`), light/dark + font-scale `qa-matrix` sweeps with standalone HTML5 reports, hardware H.264 instant replay (`replay` / `.papztrace`), on-device TTS/STT (`voice`), camera injection (`camera inject`), emulator hardware simulation (`simulate`), GPX/KML route playback (`location play-gpx`), offline Android 15/16/17 16 KB ELF auditing (`apk-audit`), and native JNI/Rust panic crash tombstones (`crashes`).
- **Pinned-TLS 1.3 LAN Device Farm (`papz-mobile serve` & `--remote`):** Turn any Linux, macOS, or Windows host with USB-attached Android and iOS devices into a shared LAN device farm. `papz-mobile serve` advertises over RFC 6762 mDNS (`_papz-farm._tcp.local`), enforces a pre-TLS CIDR allowlist, serves a self-signed ECDSA P-256 TLS 1.3 certificate with SHA-256 fingerprint pinning and constant-time bearer token auth, and serializes concurrent LAN clients with exclusive per-device leases. Remote clients connect with `--remote tls://<host>:8469` (or `PAPZ_MOBILE_REMOTE*` / `[farm]` config) and inspect health via `papz-mobile farm status`.
- **Dual-Mode Android Companion App (`android/`):** Dev Target Mode (`:8466` pinned TLS 1.3 ON, AndroidKeyStore ECDSA P-256 cert, pre-handshake CIDR firewall, 1-tap Kill Switch, `NsdManager` Wireless ADB port beacon, TLS-pinned QR pairing) and Controller / Approver Mode (`:8466` strictly OFF, hardware `BiometricPrompt.CryptoObject` time-boxed session leases and remote Kill Switch). Ships as a 2-flavor split (`beta` with SHA-256 self-updater vs `play` with zero updater code or `REQUEST_INSTALL_PACKAGES`) plus a 16 KB-aligned Rust JNI bridge (`crates/papz-mobile-jni/`).
- **Papz Clearing House (`ch`) and Multi-Device Fleet Pool (`fleet`):** Transparent multi-agent sharing of one Android phone over a local Unix socket or opt-in LAN TLS broker (up to `max_virtual_displays = 3` concurrent per-package Virtual Displays with FIFO priority queuing and anti-starvation aging), plus cross-process RAII device locks and parallel multi-device suite execution (`fleet locks`, `fleet run --mode shard|broadcast`).
- **Modular MCP Server (`--caps` & Code Mode):** Default `--caps core` exposes **20** token-lean `mobile_*` tools with MCP 2025-03-26 annotations and instructions. Opt-in capability groups add `device` (+8), `flutter` (+2), `webview` (+1), `media` (+9), and `perf` (+7) up to **47** tools (`--caps all`), or use `--mode code` for the **2-tool** (`mobile_api_search`, `mobile_run_batch`) batch profile covering all 47 tools.

### Honest Trade-Offs

- **Physical USB iOS requires a signed runner `.ipa`:** Apple requires `PapzIosRunner` to be signed before installing onto physical iPhones and iPads. A free Apple ID works without a Mac via `plumesign`, Sideloadly, or AltStore/SideStore, but expires every 7 days (`ios sign-check` warns before expiry); a paid Apple Developer account signs for 1 year.
- **No iOS Virtual Displays or H.264 `watch` stream yet:** Concurrent per-package Virtual Displays (`vdisplay`, Clearing House multi-tab) and `MediaCodec` H.264 live watch streams are Android-only. Live `watch` on iOS and remote farm targets runs cleanly over WebP frames.

## Quick Start

### Install (Linux APT / GitHub Releases)

```bash
# Debian / Ubuntu (arm64 & amd64) via GTFO Studios APT repo
curl -fsSL https://apt.gtfostudios.com/gtfo-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/gtfo-archive-keyring.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/gtfo-archive-keyring.gpg] https://apt.gtfostudios.com stable main" \
  | sudo tee /etc/apt/sources.list.d/gtfo-studios.list >/dev/null
sudo apt-get update && sudo apt-get install -y papz-mobile
```

Prebuilt `.deb` and `.rpm` packages (with `SHA256SUMS`) are also attached to [GitHub Releases](https://github.com/gtfostudios/papz-mobile/releases).

### Build from Source and Verify

```bash
# Build standard CLI / MCP server (Android + iOS Simulator + LAN Device Farm)
cargo build --release

# Build with pure-Rust physical USB iOS host stack (idevice-host: DDI, DVT, WebKit CDP, XCTest)
cargo build --release --features idevice-host

install -m 0755 target/release/papz-mobile ~/.local/bin/papz-mobile

# Verify ADB, iOS host stack, config, and attached Android + iOS devices
papz-mobile doctor --ai
papz-mobile devices --ai
```

### Android Onboarding, Inspection and QA

```bash
# Pair with the Android Companion App (Host -> Phone :8466, works across WSL2/macOS/Linux/Windows)
papz-mobile pair-app 482910 --host 192.168.1.50
papz-mobile companion-status --connect --ai

# Semantic snapshot, interaction (by ref or Compose --test-tag), cropped shots, and audits
papz-mobile snap --ai
papz-mobile tap e11 --ai
papz-mobile tap --test-tag login_submit --ai
papz-mobile type --ref e19 --clear "hello" --submit --ai
papz-mobile scroll-to --test-tag settings_row --ai
papz-mobile wait-for --test-tag dashboard_ready --ai
papz-mobile shot --ref e11 --out target.webp --ai
papz-mobile annotate --out som.webp --ai
papz-mobile audit --wcag --ai
papz-mobile qa-matrix -o ./qa-out --virtual-displays 720x1280@320,1080x2400@420 --html-out ./qa-out/report.html --ai

# Live watch, replay, telemetry, voice E2E, offline 16 KB ELF audit, and declarative suites
papz-mobile watch --stream auto
papz-mobile replay --duration-secs 5 --trace --out bug.papztrace --ai
papz-mobile test suite.toml --trace-out failure.papztrace --ai
papz-mobile perf jank --ai
papz-mobile crashes --ai
papz-mobile apk-audit app-release.apk --ai
papz-mobile voice speak --text "What is the weather?" --lang en-US --listen-reply --transcribe --ai
papz-mobile simulate posture 90 --ai
papz-mobile location play-gpx routes/drive.gpx --speed-mps 10 --max-points 50 --ai
```

### iOS and iPadOS (Physical USB and macOS Simulator)

```bash
# Discover Simulators and USB iPhones/iPads, check DDI cache, and verify .ipa signing expiry
papz-mobile ios devices --ai
papz-mobile ios ddi-status --ai
papz-mobile ios sign-check --ipa ./PapzIosRunnerUITests-Runner-signed.ipa --ai

# Start managed PapzIosRunner daemon over USB (mounts DDI + launches runner + forwards :8468)
papz-mobile ios start --daemon --ai
papz-mobile ios status --ai

# Inspect, tap, annotate (Retina logical-pt), audit (HIG 44pt + VoiceOver), watch, and test
papz-mobile -s <ios-udid> snap --ai
papz-mobile -s <ios-udid> tap e1 --ai
papz-mobile -s <ios-udid> annotate -o ios-som.webp --ai
papz-mobile -s <ios-udid> audit --wcag --ai
papz-mobile -s <ios-udid> watch --bind 127.0.0.1:8465
papz-mobile -s <ios-udid> test cross-platform-suite.toml --ai
papz-mobile -s <ios-udid> qa-matrix -o ./ios-qa --ai

# Pure-Rust USB utilities: installed apps, DVT PNG screenshot, WebKit CDP bridge, Flutter VM Service
papz-mobile ios apps --type user --ai
papz-mobile ios dvt-shot -o screen.png --ai
papz-mobile ios webviews --ai
papz-mobile ios webkit-bridge --bind 127.0.0.1:9222
papz-mobile -s <ios-udid> flutter-tree --ai
papz-mobile -s <ios-udid> flutter-reload --ai

# Stop managed iOS runner daemon when finished
papz-mobile ios stop --ai
```

### LAN Device Farm (`papz-mobile serve` and `--remote`)

```bash
# On the host machine with USB Android/iOS devices attached:
papz-mobile serve --bind 0.0.0.0:8469 --host-name lab-host --ai

# From any remote workstation on the LAN (or set PAPZ_MOBILE_REMOTE / PAPZ_MOBILE_REMOTE_PIN / PAPZ_MOBILE_REMOTE_TOKEN):
papz-mobile --remote tls://192.168.1.50:8469 --remote-pin <sha256> --remote-token <token> farm status --ai
papz-mobile --remote tls://192.168.1.50:8469 --remote-pin <sha256> --remote-token <token> devices --ai
papz-mobile --remote tls://192.168.1.50:8469 --remote-pin <sha256> --remote-token <token> -s <serial> snap --ai
```

### Clearing House (`ch`), Fleet (`fleet`), and MCP Server (`mcp`)

```bash
# Multi-agent Clearing House (local Unix auto-start or opt-in LAN TLS phone sharing)
papz-mobile ch status --ai
papz-mobile ch tab open --name app-a --package com.example.app --launch --ai
papz-mobile --tab app-a snap --ai
papz-mobile ch tab close app-a --ai
papz-mobile ch start --lan-listen 0.0.0.0:9443 --ai
papz-mobile ch stop --ai

# Multi-device fleet pool
papz-mobile fleet locks --reap --ai
papz-mobile fleet run --suites s1.toml,s2.toml --mode shard --ai

# Stdio MCP server (modular --caps profiles or 2-tool Code Mode)
papz-mobile mcp                          # default: --caps core (20 tools)
papz-mobile mcp --caps core,perf         # core + perf/JNI crashes/16KB apk-audit/health/network (27 tools)
papz-mobile mcp --caps core,device       # core + device/clearinghouse/files/install/vdisplay/simulate/ios/fleet (28 tools)
papz-mobile mcp --caps core,media        # core + visual diff/video/display/replay/voice/camera (29 tools)
papz-mobile mcp --caps all               # all capability groups (47 tools)
papz-mobile mcp --mode code              # 2-tool batch profile covering all 47 tools
```

### Configuration Sections (`papz-mobile.toml`)

See [config/papz-mobile.example.toml](config/papz-mobile.example.toml) for all `[adb]`, `[ios]`, `[network]`, `[policy]`, `[capture]`, `[mcp]`, `[clearinghouse]`, and `[farm]` keys. Run `papz-mobile dump-config` to inspect the active redacted configuration.

For step-by-step Android, iOS/iPadOS (including zero-Mac Linux/WSL2 USB setup and `usbipd-win` ZLP troubleshooting), and LAN Device Farm onboarding, read [SETUP.md](SETUP.md). For crate internals and wire security invariants, read [ARCHITECTURE.md](ARCHITECTURE.md).
