# `papz-mobile`

A fast, `#![forbid(unsafe_code)]` Rust mobile automation MCP server, AI test-suite QA CLI, and dual-mode Android Jetpack Compose Companion App — giving AI coding agents semantic UI snapshots, action-returns-delta diffs, Set-of-Mark annotations, cropped screenshots with `CoordScaleHint`, visual regression diffs, biometric session leases, APK installs, everyday device controls, and `logcat` on dedicated Android dev phones (USB, Wireless ADB, and Emulators), architected to extend to iOS (iPhone/iPad).

Sister project to [`papz`](https://github.com/gtfostudios/papz) (web).

## Highlights (`v0.1.8` Alpha)

- **100% Standalone Rust Workspace (`#![forbid(unsafe_code)]`):** Builds cleanly with `cargo build --release` on Linux, macOS, and Windows with zero private or sibling-path dependencies.
- **Dual-Mode Android Companion App (`android/`):**
  - **Dev Target Mode** (`:8466` pinned TLS 1.3 ON): hardware-backed AndroidKeyStore ECDSA P-256 cert + AES-256-GCM vault, pre-handshake Allowed IP/CIDR socket firewall, 1-tap Kill Switch (`HTTP 423 Locked`), on-device `NsdManager` Wireless ADB port beacon, and TLS-pinned QR pairing (`papz-mobile://pair?...`).
  - **Controller / Approver Mode** (`:8466` strictly OFF — safe for everyday personal phones): flat Tactical M3 Security Console to monitor dev phones, hit remote Kill Switch, manage CIDRs & paired hosts, and approve time-boxed AI access leases with hardware biometrics (`BiometricPrompt.CryptoObject`).
  - **2-Flavor Build Split (`beta` vs `play`):** `beta` (`com.gtfostudios.papzmobile.beta`) ships a SHA-256-verified in-app self-updater; `play` (`com.gtfostudios.papzmobile`) compile-time strips all updater code and `REQUEST_INSTALL_PACKAGES` for Google Play compliance.
- **Pure-Rust ADB Smart-Socket Client + On-Device `papz-helper.dex` v0.3.0:** Talks directly to `127.0.0.1:5037` over async TCP (USB + Wireless ADB + Emulators) plus an embedded ~60 KB `app_process` DEX helper (`localabstract:papz_mobile_helper` & `localabstract:papz_mobile_video`) with concurrent `LocalSocket` handling, focus-isolated Virtual Displays (`DISPLAY_CREATE`/`RESIZE`/`DESTROY`/`LIST` + push `ImageReader` `<2ms` `UNCHANGED` smart-diff frames), hardware `MediaCodec` H.264 (`PMV1`) streaming, display-aware `UI_XML [display_id]` & `InputEvent.setDisplayId`, 3-tier Unicode/emoji `TYPE` (with `--clear`), `DOUBLE_TAP`/`DRAG`/`PINCH`, `CLIPBOARD_GET`/`CLIPBOARD_SET`, `HIDE_KEYBOARD`, and an `OnAccessibilityEventListener` ring buffer for ephemeral Toasts.
- **Token-Lean Semantic Snapshots & Action-Returns-Delta:** Multi-window parsing, IME stripping, `<10%` viewport pruning, blocking permission/ANR dialog surfacing, byte-smallest `format_best_delta` post-action updates (`return_snapshot: true`) with `gfxinfo` settle probing + toast piggybacking, relational/regex `UiSelector` targeting (`below`/`above`/`left_of`/`right_of`/`regex`/`checked`/`enabled`), and `scroll-to` momentum bounds re-stabilization.
- **AI Test-Suite CLI (`--ai` / `--json` / Human):** Global `--display-id <ID>` and ephemeral `--virtual-display <WxH@DPI>` (`PAPZ_VIRTUAL_DISPLAY`, auto-cleaned on exit), `vdisplay create|resize|destroy|list`, cross-process ref cache (`tap e11`, `double-tap`, `drag`, `pinch`, `scroll-to`, `type --ref e19 --clear`, `hide-keyboard`), ref/region-cropped `shot --ref`/`--clip` with 1-line `CoordScaleHint`, everyday device controls (`clipboard`, `push`, `pull`, `app-clear`, `packages`, `uninstall`, `permission`, `orientation`, `demo-mode`, `animations`, `notifications`, `location`, `locale`), telemetry & health (`perf jank`, `perf startup`, `perf meminfo`, `crashes`, `health`, `network`), `takeover request|resolve`, `wait-for`, `assert-text`, `assert-audit`, single-call `batch`, declarative TOML v2 `test <suite.toml> [--trace-out <PATH>]` (`selector`, `include`, `[[watcher]]`, `when`, `retry`/`repeat`, `$SECRET:ENV_VAR` zero-echo substitution, `deadline_ms`, `trace_on_failure`, perf/visual assertions, `human_takeover`, auto-attached crash logs & `.papztrace` failure bundles), and LAN `serve-apk`.
- **Vision, WCAG 2.1, Flutter, WebView, H.264 Watch & Replay:** Pure-Rust WebP/PNG downscaling, `dHash` settle detection, Set-of-Mark `[1]..[N]` overlays, WCAG 2.1 pixel contrast auditing (`audit --wcag`), `8×8` SSIM visual-regression heatmaps + 3-up `Baseline | Current | Heatmap` diff strips, `piccy` contact sheets + standalone zero-CDN HTML5 QA reports (`qa-matrix --virtual-displays WxH@DPI,... --html-out`), Flutter Dart VM Service widget tree + hot reload, WebView CDP port forwarding, zero-CDN live browser watch (`papz-mobile watch --stream auto|h264|webp`) with WebCodecs `VideoDecoder` + automatic WebP fallback + Dark-Zinc `human_takeover` alert banners (`/api/takeover`, `/api/takeover/resolve`), and hardware H.264 instant replay (`papz-mobile replay --out replay.mp4` or `--trace` `.papztrace` bundles).
- **Modular MCP Server (`--caps` & Code Mode):** Default `--caps core` exposes **20** token-lean `mobile_*` tools (including `mobile_request_human_takeover`); opt-in capability groups add `device` (+4, incl. `mobile_virtual_display`), `flutter` (+2), `webview` (+1), `media` (+4, incl. `mobile_replay_save`), and `perf` (+6: `mobile_perf_jank`, `mobile_perf_startup`, `mobile_perf_meminfo`, `mobile_crashes`, `mobile_system_health`, `mobile_network`) up to **37** tools (`--caps all`), or use `--mode code` for the ultra-lean **2-tool** (`mobile_api_search`, `mobile_run_batch`) batch profile covering the entire catalog.

## Quick Start

```bash
# Build & install the CLI / MCP server
cargo build --release
install -m 0755 target/release/papz-mobile ~/.local/bin/papz-mobile

# Check environment and connected USB/Wireless devices
papz-mobile doctor --ai
papz-mobile devices --ai

# Pair with the Android Companion App (Host -> Phone :8466, works across WSL2/macOS/Linux/Windows)
papz-mobile pair-app 482910 --host 192.168.1.50
papz-mobile companion-status --connect --ai

# Capture semantic snapshot, tap/type/scroll, crop screenshots, or inspect device controls
papz-mobile snap --ai
papz-mobile tap e11 --ai
papz-mobile type --ref e19 --clear "hello 👋" --submit --ai
papz-mobile scroll-to --text "Settings" --ai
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
papz-mobile health --ai

# Run as stdio MCP server (modular --caps profiles or 2-tool Code Mode)
papz-mobile mcp                          # default: --caps core (20 tools)
papz-mobile mcp --caps core,perf         # core + unrooted perf/crash/health/network (26 tools)
papz-mobile mcp --caps core,device       # core + device controls/files/install/vdisplay (24 tools)
papz-mobile mcp --caps core,media        # core + visual diff/video/display/replay (24 tools)
papz-mobile mcp --caps all               # all capability groups (37 tools)
papz-mobile mcp --mode code              # 2-tool batch profile (full catalog)
```

See [SETUP.md](SETUP.md) for device onboarding (Companion App, Wireless ADB, USB, static IP/DNS, WSL2 tips), [ARCHITECTURE.md](ARCHITECTURE.md), [CHANGELOG.md](CHANGELOG.md), and [TODO.md](TODO.md).
