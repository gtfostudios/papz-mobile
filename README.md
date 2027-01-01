# `papz-mobile`

A fast, `#![forbid(unsafe_code)]` Rust mobile automation MCP server, AI test-suite QA CLI, and dual-mode Android Jetpack Compose Companion App — giving AI coding agents semantic UI snapshots, action-returns-delta diffs, Set-of-Mark annotations, cropped screenshots with `CoordScaleHint`, visual regression diffs, biometric session leases, APK installs, everyday device controls, and `logcat` on dedicated Android dev phones (USB, Wireless ADB, and Emulators), architected to extend to iOS (iPhone/iPad).

Sister project to [`papz`](https://github.com/gtfostudios/papz) (web).

## Highlights (`v0.1.8` Alpha)

- **100% Standalone Rust Workspace (`#![forbid(unsafe_code)]`):** Builds cleanly with `cargo build --release` on Linux, macOS, and Windows with zero private or sibling-path dependencies.
- **Dual-Mode Android Companion App (`android/`) & Debug-Only Compose Bridge (`android/papz-bridge/`):**
  - **Dev Target Mode** (`:8466` pinned TLS 1.3 ON): hardware-backed AndroidKeyStore ECDSA P-256 cert + AES-256-GCM vault, pre-handshake Allowed IP/CIDR socket firewall, 1-tap Kill Switch (`HTTP 423 Locked`), on-device `NsdManager` Wireless ADB port beacon, and TLS-pinned QR pairing (`papz-mobile://pair?...`).
  - **Controller / Approver Mode** (`:8466` strictly OFF — safe for everyday personal phones): flat Tactical M3 Security Console to monitor dev phones, hit remote Kill Switch, manage CIDRs & paired hosts, and approve time-boxed AI access leases with hardware biometrics (`BiometricPrompt.CryptoObject`).
  - **2-Flavor Build Split (`beta` vs `play`):** `beta` (`com.gtfostudios.papzmobile.beta`) ships a SHA-256-verified in-app self-updater; `play` (`com.gtfostudios.papzmobile`) compile-time strips all updater code and `REQUEST_INSTALL_PACKAGES` for Google Play compliance.
  - **Optional Debug-Only Compose Bridge (`android/papz-bridge/`):** Zero-port Android library module (`debugImplementation`) exposing `PapzTestTagsRoot` (`testTagsAsResourceId = true`), `Modifier.papzTag(...)`, and zero-socket `adb shell am broadcast` ordered-broadcast hooks (`ping`, `state_dump`, `set_flag`, `camera_inject`, `audio_inject`) with zero bytecode/permissions in release or Google Play builds.
  - **16 KB-Aligned Rust JNI Bridge (`crates/papz-mobile-jni/` & `scripts/build-android-jni.sh`):** Exposes `papz-mobile-core` CIDR/IP allowlist checks, pairing-code validation, and SHA-256 cert-pin digests to `PapzRustBridge` on `Dispatchers.IO` (`#[forbid(unsafe_code)] pub mod ops`, single `catch_unwind` FFI barrier; builds 16 KB page-aligned `arm64-v8a`/`x86_64` `libpapz_jni.so` verified via `papz-mobile apk-audit --ai`).
- **Pure-Rust ADB Smart-Socket Client + On-Device `papz-helper.dex` v0.5.0:** Talks directly to `127.0.0.1:5037` over async TCP (USB + Wireless ADB + Emulators) plus an embedded ~105 KiB `app_process` DEX helper (`localabstract:papz_mobile_helper`, `localabstract:papz_mobile_video`, and `localabstract:papz_mobile_audio`) with concurrent `LocalSocket` handling, focus-isolated Virtual Displays (`DISPLAY_CREATE`/`RESIZE`/`DESTROY`/`LIST` + push `ImageReader` `<2ms` `UNCHANGED` smart-diff frames), hardware `MediaCodec` H.264 (`PMV1`) streaming, full-duplex Android `AudioPolicy` capture/injection (`AUDIO_CAPTURE_START`/`INJECT_START`/`DUPLEX_START` over 16-byte `PMA1` PCM16 streams with mandatory watchdog teardown & optional `RULE_MATCH_UID` package scoping), zero-setup built-in Android on-device TTS & STT (`TTS_VOICES`/`TTS_SYNTH` via `TextToSpeech` + `memfd` WAV synth, `STT_LANGUAGES`/`STT_TRANSCRIBE` via `SpeechRecognizer` `EXTRA_AUDIO_SOURCE` pipe), display-aware `UI_XML [display_id]` & `InputEvent.setDisplayId`, 3-tier Unicode/emoji `TYPE` (with `--clear`), `DOUBLE_TAP`/`DRAG`/`PINCH`, `CLIPBOARD_GET`/`CLIPBOARD_SET`, `HIDE_KEYBOARD`, and an `OnAccessibilityEventListener` ring buffer for ephemeral Toasts & TalkBack `TYPE_ANNOUNCEMENT` events.
- **Zero-Setup Built-In On-Device Voice E2E, Emulator Sensors, GPX Playback & Flutter Media Bridge:** Tier-1 zero-setup Android on-device TTS (`TextToSpeech`) & STT (`SpeechRecognizer`) are the default providers (`auto` / `android-native`) with automatic fallback to local host CLI providers (`espeak-ng`, `piper`, `whisper-cli`, `tinyasr`, `papz-voice-sidecar`, `PAPZ_TTS_CMD`/`PAPZ_STT_CMD`) on bare AOSP emulators; 4-tier audio route resolver (`AppBridge` via Flutter `ext.papz.audio.*` -> `AndroidPolicy` full-duplex `PMA1` -> `EmuGrpc` 30 ms `AudioPacket` protobuf framing -> `HostAudio` USB-C UAC2 hint), pure-Rust PCM16 DSP/WAV/Goertzel/VAD verification (`papz-mobile-media`), voice CLI (`voice providers`, `voice voices`, `voice synth`, `voice transcribe`, `voice speak`, `voice capture`), Flutter `ext.papz.camera.inject` + emulator `v4l2loopback` hints (`camera inject`), pure-Rust Android Emulator controller (`papz-mobile-emu`) for biometric fingerprints, 3-axis sensors, shake gestures, foldable hinge postures, and battery state (`simulate`), GPX 1.1 / KML great-circle route playback (`location play-gpx`), and TalkBack sweeps (`a11y talkback`).
- **Token-Lean Semantic Snapshots, Jetpack Compose `test_tag` & Action-Returns-Delta:** Multi-window parsing, IME stripping, `<10%` viewport pruning, blocking permission/ANR dialog surfacing, byte-smallest `format_best_delta` post-action updates (`return_snapshot: true`) with `gfxinfo` settle probing + toast piggybacking, relational/regex + Jetpack Compose `test_tag` `UiSelector` targeting (`test_tag`/`below`/`above`/`left_of`/`right_of`/`regex`/`checked`/`enabled`), Compose semantics accessibility checks (`compose_missing_test_tags`, `compose_unmerged_touch_target`, `compose_missing_content_desc`), and `scroll-to` momentum bounds re-stabilization.
- **AI Test-Suite CLI (`--ai` / `--json` / Human):** Global `--display-id <ID>` and ephemeral `--virtual-display <WxH@DPI>` (`PAPZ_VIRTUAL_DISPLAY`, auto-cleaned on exit), `vdisplay create|resize|destroy|list`, cross-process ref cache & Compose `--test-tag` targeting (`tap e11` / `tap --test-tag login_submit`, `double-tap`, `drag`, `pinch`, `scroll-to --test-tag ...`, `type --ref e19|--test-tag ... --clear`, `wait-for --test-tag ...`, `hide-keyboard`), ref/region-cropped `shot --ref`/`--clip` with 1-line `CoordScaleHint`, everyday device controls (`clipboard`, `push`, `pull`, `app-clear`, `packages`, `uninstall`, `permission`, `orientation`, `demo-mode`, `animations`, `notifications`, `location` + `location play-gpx`, `locale`), voice/camera/sensor/a11y QA (`voice providers|voices|synth|transcribe|speak|capture`, `camera inject`, `simulate fingerprint|sensor|shake|posture|battery`, `a11y talkback`), telemetry, JNI crash tombstones & offline 16 KB ELF auditing (`perf jank`, `perf startup`, `perf meminfo`, `crashes` with `crash_type`/`signal`/`faulting_lib`/`abort_message`/redacted `frames` for `native_jni`/`rust_panic`/`java`/`anr`, offline `apk-audit <path>` for `.apk`/`.aab`/`.so`, `health`, `network`), `takeover request|resolve`, `wait-for`, `assert-text`, `assert-audit`, single-call `batch`, declarative TOML v2 `test <suite.toml> [--trace-out <PATH>]` (`selector` with `test_tag`, `include`, `[[watcher]]`, `when`, `retry`/`repeat`, `$SECRET:ENV_VAR` zero-echo substitution, `deadline_ms`, `trace_on_failure`, perf/visual assertions, `voice_speak`, `audio_capture`, `gpx_play`, `simulate`, `camera_inject`, `human_takeover`, auto-attached crash logs & `.papztrace` failure bundles), and LAN `serve-apk`.
- **Vision, WCAG 2.1, Flutter, WebView, H.264 Watch & Replay:** Pure-Rust WebP/PNG downscaling, `dHash` settle detection, Set-of-Mark `[1]..[N]` overlays, WCAG 2.1 pixel contrast auditing (`audit --wcag`), `8×8` SSIM visual-regression heatmaps + 3-up `Baseline | Current | Heatmap` diff strips, `piccy` contact sheets + standalone zero-CDN HTML5 QA reports (`qa-matrix --virtual-displays WxH@DPI,... --html-out`), Flutter Dart VM Service widget tree + hot reload + `ext.papz.*` media extensions, WebView CDP port forwarding, zero-CDN live browser watch (`papz-mobile watch --stream auto|h264|webp`) with WebCodecs `VideoDecoder` + automatic WebP fallback + Dark-Zinc `human_takeover` alert banners (`/api/takeover`, `/api/takeover/resolve`), and hardware H.264 instant replay (`papz-mobile replay --out replay.mp4` or `--trace` `.papztrace` bundles).
- **Pure-Rust iOS Backend (`papz-mobile-ios`) & Swift Companion (`ios/PapzIosRunner/`):** Cross-platform `usbmuxd` + `lockdownd` wire protocol clients, iOS 17–18 (`15A5160n`) & iOS 26+ (`27A5194q`+) RSD / Personalized DDI cache inspection (`PAPZ_IOS_DDI_DIR`), macOS `xcrun simctl` Simulator pass-through (`ios simctl boot|shutdown|demo-bar|clear-bar|appearance|privacy|location|open-url`), unified `devices` discovery (`platform=android|ios`), and `ios/PapzIosRunner/` XCTest HTTP/1.1 runner (`:8468` / `usbmuxd`) with native Apple offline voice parity (`AVSpeechSynthesizer.write` TTS & iOS 26+ `SpeechAnalyzer` / on-device `SFSpeechRecognizer` STT, zero mic permission).
- **Papz Clearing House (Multi-Agent Device Broker):** Transparent multi-agent phone sharing over a local Unix domain socket (auto-started on demand, `0o700` dir / `0o600` socket) or opt-in LAN TLS broker (`papz-mobile ch start --lan-listen 0.0.0.0:9443`, self-signed ECDSA P-256 cert with SHA-256 pin, pre-TLS CIDR firewall, constant-time bearer token auth). A 2-tier scheduler runs up to `max_virtual_displays=3` distinct `--package <app_id>` sessions concurrently on focus-isolated Virtual Displays while serializing same-package and global mutations (`qa-matrix`, `voice`, `location`, `install`, `--display 0`, `--exclusive`) FIFO by priority (`high > normal > low`) with 30 s anti-starvation aging and dead-PID / TTL lease reaping (auto-cleaning orphan virtual displays). Controlled via `papz-mobile ch start|status|queue|claim|heartbeat|release|stop`, global `--lease`/`--broker`/`--broker-token`/`--broker-pin`/`--agent`/`--priority`/`--exclusive`/`--no-broker` flags, MCP `mobile_clearinghouse`, live Watch UI `/api/clearinghouse` panel, and `[clearinghouse]` TOML config.
- **Multi-Device Fleet Pool (`fleet`):** Cross-process RAII per-device lockfiles (`fleet locks [--reap]`, PID + TTL stale reaping) and concurrent `JoinSet` multi-device suite execution (`fleet run --suites s1.toml,s2.toml --mode shard|broadcast`, one isolated `MobileSession` per device, aggregate `FleetRunReport`).
- **Modular MCP Server (`--caps` & Code Mode):** Default `--caps core` exposes **20** token-lean `mobile_*` tools (including `mobile_request_human_takeover`); opt-in capability groups add `device` (+8, incl. `mobile_clearinghouse`, `mobile_virtual_display`, `mobile_device_simulate`, `mobile_ios_control`, `mobile_fleet`), `flutter` (+2), `webview` (+1), `media` (+9, incl. `mobile_record_start`, `mobile_record_stop`, `mobile_replay_save`, `mobile_voice_speak`, `mobile_audio_capture`, `mobile_camera_inject`), and `perf` (+7: `mobile_perf_jank`, `mobile_perf_startup`, `mobile_perf_meminfo`, `mobile_crashes`, `mobile_system_health`, `mobile_network`, `mobile_apk_audit`) up to **47** tools (`--caps all`), or use `--mode code` for the ultra-lean **2-tool** (`mobile_api_search`, `mobile_run_batch`) batch profile covering all 47 tools.

## Quick Start

```bash
# Build & install the CLI / MCP server
cargo build --release
install -m 0755 target/release/papz-mobile ~/.local/bin/papz-mobile

# Check environment and connected USB/Wireless devices
papz-mobile doctor --ai
papz-mobile devices --ai

# Pair with the Android Companion App (Host -> Phone :8466, works across WSL2/macOS/Linux/Windows)
papz-mobile pair-app 482910 --host <phone-lan-ip>
papz-mobile companion-status --connect --ai

# Capture semantic snapshot, tap/type/scroll (by ref or Compose --test-tag), crop screenshots, or inspect device controls
papz-mobile snap --ai
papz-mobile tap e11 --ai
papz-mobile tap --test-tag login_submit --ai
papz-mobile type --ref e19 --clear "hello 👋" --submit --ai
papz-mobile scroll-to --test-tag settings_row --ai
papz-mobile wait-for --test-tag dashboard_ready --ai
papz-mobile shot --ref e11 --out target.webp --ai
papz-mobile annotate --out som.webp
papz-mobile clipboard get --ai
papz-mobile audit --wcag --ai
papz-mobile qa-matrix -o ./qa-out --virtual-displays 720x1280@320,1080x2400@420 --html-out ./qa-out/report.html --ai
papz-mobile vdisplay create 1080x2400@420 --ai
papz-mobile --virtual-display 1080x2400@420 test suite.toml --trace-out failure.papztrace --ai
papz-mobile watch --stream h264
papz-mobile replay --duration-secs 5 --out replay.mp4 --ai
papz-mobile replay --duration-secs 5 --trace --out bug.papztrace --ai
papz-mobile perf jank --ai
papz-mobile crashes --ai
papz-mobile apk-audit app-release.apk --ai   # offline 16 KB ELF/ZIP audit (.apk, .aab, .so)
papz-mobile health --ai
papz-mobile voice providers --ai
papz-mobile voice voices --lang en-US --ai
papz-mobile voice synth "What is the weather?" --out prompt.wav --lang en-US --ai
papz-mobile voice transcribe prompt.wav --lang en-US --ai
papz-mobile voice speak --text "What is the weather?" --lang en-US --listen-reply --transcribe --ai
papz-mobile voice capture --usage a11y --duration-ms 2500 --lang en-US --save-wav talkback.wav --ai
papz-mobile camera inject fixtures/qr.png --ai
papz-mobile simulate posture 90 --ai
papz-mobile location play-gpx routes/drive.gpx --speed-mps 10 --max-points 50 --ai
papz-mobile a11y talkback --duration-ms 2000 --capture-audio --transcribe --lang en-US --ai
papz-mobile ios devices --ai
papz-mobile ios ddi-status --ai
papz-mobile ios runner health --addr 127.0.0.1:8468 --ai
papz-mobile fleet locks --reap --ai
papz-mobile fleet run --suites s1.toml,s2.toml --mode shard --ai

# Multi-agent Clearing House (local Unix auto-start or opt-in LAN TLS phone sharing)
papz-mobile ch status --ai
papz-mobile ch queue --ai
papz-mobile snap --package com.example.app --ai
papz-mobile ch claim --package com.example.app --ai
papz-mobile shot --package com.example.app --lease <lease-id> -o screen.webp --ai
papz-mobile ch release <lease-id> --ai
papz-mobile ch start --lan-listen 0.0.0.0:9443 --ai
papz-mobile --broker tls://<broker-host>:9443 --broker-pin <sha256> --broker-token <token> snap --package com.example.app --ai
papz-mobile ch stop --ai

# Run as stdio MCP server (modular --caps profiles or 2-tool Code Mode)
papz-mobile mcp                          # default: --caps core (20 tools)
papz-mobile mcp --caps core,perf         # core + unrooted perf/JNI crashes/16KB apk-audit/health/network (27 tools)
papz-mobile mcp --caps core,device       # core + device/clearinghouse/files/install/vdisplay/simulate/ios/fleet (28 tools)
papz-mobile mcp --caps core,media        # core + visual diff/video/display/replay/voice/camera (29 tools)
papz-mobile mcp --caps all               # all capability groups (47 tools)
papz-mobile mcp --mode code              # 2-tool batch profile (full 47-tool catalog)
```

### Clearing House Config (`[clearinghouse]` in `papz-mobile.toml`)

Configure broker defaults and optional LAN TLS phone-farm sharing under `[clearinghouse]`:
`enabled` (`true`), `socket_path`, `broker_url`, `default_ttl_secs` (`120`), `wait_timeout_secs` (`90`), `max_virtual_displays` (`3`), `starvation_threshold_secs` (`30`), `lan_listen_addr`, `lan_allowed_cidrs`, `lan_token_path`, `lan_tls_cert_path`, `lan_tls_key_path`, and `lan_tls_pin_sha256`. Environment overrides use `PAPZ_MOBILE_BROKER*` (`PAPZ_MOBILE_BROKER`, `PAPZ_MOBILE_BROKER_SOCK`, `PAPZ_MOBILE_BROKER_URL`, `PAPZ_MOBILE_BROKER_PIN`, `PAPZ_MOBILE_BROKER_TOKEN`, `PAPZ_MOBILE_LEASE`, `PAPZ_MOBILE_AGENT`, `PAPZ_MOBILE_NO_BROKER`) and `PAPZ_MOBILE_CLEARINGHOUSE_*`.

See [SETUP.md](SETUP.md) for device onboarding (Companion App, Wireless ADB, USB, static IP/DNS, WSL2 tips), [ARCHITECTURE.md](ARCHITECTURE.md), [CHANGELOG.md](CHANGELOG.md), and [TODO.md](TODO.md).
