# `papz-mobile`: Roadmap and TODO

## Phase 1: Pure-Rust ADB Wire Client, Semantic UI, MCP and `--ai` CLI (`v0.1.0`) (Complete)
- [x] Standalone Rust workspace (`#![forbid(unsafe_code)]`) with `core`, `adb`, `ui`, and CLI/MCP binary
- [x] TOML v1.1 4-tier config + LAN CIDR guardrails + secret scrubbing + exclusive RAII device locks
- [x] Pure-Rust async ADB smart-socket wire client supporting USB, Wireless ADB (`pair`/`connect`/`disconnect`), and Emulators
- [x] Pure-Rust ADB `sync:SEND` APK transfer and `pm install -r -t`
- [x] Direct `exec:screencap -p` PNG capture + `piccy` downscaled WebP/PNG encoding + `dHash` settle detection
- [x] Android Accessibility XML to ref-addressed semantic snapshot (`e1..eN`) with `diff: true`, `password="true"` scrubbing, and truncation receipts
- [x] Set-of-Mark `[1]..[N]` screenshot annotator
- [x] Mobile UI and accessibility auditor (`<48dp` tap targets, unlabeled clickable controls, clipped bounds)
- [x] `8x8` SSIM visual-regression diffing + thermal heatmap PNG (`piccy::diff`)
- [x] Stdio MCP server (`mobile_*` tools + opt-in `--mode code` 2-tool batch profile)
- [x] QA CLI with Human / `--json` / `--ai` output modes + WebView DevTools socket discovery

## Phase 2: Flutter / Dart VM Service, Video and Compose QA Controls (`v0.1.0` Alpha) (Complete)
- [x] `papz-mobile-flutter`: Direct Dart VM Service WebSocket JSON-RPC client over ADB port forwarding
- [x] `mobile_flutter_tree` (Flutter Widget summary tree with source file/line) and `mobile_flutter_reload` (`reloadSources` + `ext.flutter.reassemble`)
- [x] Pure-Rust ADB `sync:RECV` file pull + hardware H.264 `.mp4` screen recording (`record-video` / `mobile_record_video`)
- [x] Automated responsive/theme QA matrix CLI (`papz-mobile qa-matrix`: light/dark x font-scale sweep with settled WebP + UI audits)
- [x] WebView CDP bridge helper (`webview-forward` / `mobile_webview_forward` for `papz` CDP handoff)
- [x] `papz-mobile-media`: Live browser watch and human takeover server (`papz-mobile watch`), `LMI1` frame encoding, and secret-redacted `.lmirec` recordings + `replay-info`

## Phase 3: LAN Auto-Discovery, Pairing Protocol and Android Companion App (`v0.1.1` to `v0.1.2`) (Complete)
- [x] `papz-mobile-proto`: 3-tier LAN/port discovery (mDNS + fixed-port `8466`/`5555` + paced `--probe-adb`)
- [x] Host-to-Phone (`Host -> Phone:8466`) pairing flow (`pair-app`, `companion-status`) plus optional Reverse/Relay mode (`pair-host` `:8465`)
- [x] Play-Store-safe Android Jetpack Compose Companion App (`android/`, `com.gtfostudios.papzmobile`):
  - Hardware-backed AndroidKeyStore (StrongBox/TEE) AES-256-GCM token vault
  - Pre-handshake Allowed IP/CIDR socket firewall with explicit public-IP warning dialog
  - Persistent Foreground Service (`connectedDevice`) + 1-tap `[Pause]`/`[Disconnect]` Kill Switch (`HTTP 423 Locked`)
  - On-device `NsdManager` `_papz-mobile._tcp` advertiser and self-filtered Wireless ADB port beacon

## Phase 4: AI Test-Suite Runner, Fast `app_process` Helper and Pinned TLS 1.3 (`v0.1.3`) (Complete)
- [x] AI Test-Suite CLI controls: cross-process `0600` ref cache (`tap e11`, `type --ref e19`), `wait-for`, `assert-text`, `assert-audit`, single-call `batch --ai`, and declarative TOML v1.1 `papz-mobile test <suite.toml> --ai`
- [x] Embedded `app_process` DEX helper (`helper/`, `localabstract:papz_mobile_helper`, zero network ports) for fast taps/swipes, UTF-8 text injection, stall-free `UiAutomation` XML, and fast screenshots
- [x] Hardware-backed AndroidKeyStore ECDSA P-256 TLS 1.3 on `:8466` + `rustls` constant-time SHA-256 certificate fingerprint pinning (`pinned_cert_sha256`, no plaintext downgrade)

## Phase 5: Biometric Session Leases and Controller/Approver Mode (`v0.1.4`) (Complete)
- [x] Dual-mode Companion App (`versionCode = 3`): Dev Target Mode (`:8466` ON) vs Controller / Approver Mode for everyday personal phones (`:8466` OFF, `BiometricPrompt.CryptoObject` + hardware ECDSA P-256 signing key)
- [x] Time-boxed and package-scoped cryptographically signed Session Leases (`papz-lease-v1`) verified bidirectionally between `AndroidKeyStore` and Rust `aws-lc-rs`
- [x] Signed replay-protected remote Admin commands (`papz-admin-v1`): remote Kill Switch, `Require Signed Lease` gate toggle, CIDR management, host revocation, and optional `ntfy`/UnifiedPush webhook alerts
- [x] `--require-lease` / `--require-biometric-lease` enforcement in `PolicyGuard` + `MobileSession` + CLI (`request-lease`, `leases`, `pair-approver`, `remote-admin`)

## Phase 6: Dual Distribution Flavors, Self-Updater and QR Controller Polish (`v0.1.5`) (Complete)
- [x] 2-flavor Android build split (`versionCode = 4`): `beta` (`com.gtfostudios.papzmobile.beta`, persistent release signing, in-app self-updater) vs `play` (`com.gtfostudios.papzmobile`, compile-time zero `REQUEST_INSTALL_PACKAGES` / zero updater bytecode)
- [x] Universal Beta self-updater: GitHub Releases default feed, editable custom LAN feed URL, HTTPS-except-RFC1918 guardrail, mandatory fail-closed SHA-256 check, `PackageInstaller.Session`
- [x] Universal LAN `papz-mobile serve-apk` CLI (`/` browser installer + `/version.json` + `/papz-mobile-beta.apk`, CIDR-locked)
- [x] TLS-pinned QR pairing (`papz-mobile://pair?...&fp=...` via pure-JVM `zxing:core`, zero `CAMERA` permission) + Controller Mode inline remote CIDR and Paired Host management

## Phase 7: Standalone Public Workspace, Virtual Displays, Voice E2E and Clearing House (`v0.1.6` to `v0.1.8`) (Complete)
- [x] Decouple all sibling path dependencies into a 100% standalone `#![forbid(unsafe_code)]` workspace + GitHub Actions CI
- [x] `papz-helper.dex` v0.5.0: focus-isolated Virtual Displays (`vdisplay`), hardware `MediaCodec` H.264 `PMV1` streaming and instant replay (`.papztrace`), full-duplex `AudioPolicy` `PMA1`, zero-setup on-device TTS and STT (`voice`), camera injection, emulator hardware simulation (`simulate`), GPX/KML playback, offline 16 KB ELF `apk-audit`, and native JNI/Rust panic crash tombstones
- [x] Papz Clearing House (`ch`) multi-agent local Unix and opt-in LAN TLS broker with 2-tier virtual display slot scheduling and warm named tabs (`ch tab`)
- [x] Multi-device fleet pool (`fleet locks`, `fleet run --mode shard|broadcast`) with RAII per-device locks
- [x] Jetpack Compose `test_tag` targeting, optional debug-only `android/papz-bridge/`, and 16 KB-aligned `papz-mobile-jni`

## Phase 8: Cross-Platform iOS/iPadOS Parity and LAN Device Farm (Waves 1 to 3) (Complete)
- [x] **Wave 1 (Physical USB iOS Host Stack, Retina Audits and Live Watch):**
  - Pinned `idevice = "=0.1.69"` host adapters behind `--features idevice-host` (zero-admin userspace CoreDevice/RSD tunnel, Personalized DDI mounter, DVT `ScreenshotClient`/`SysmontapClient`/`os_trace_relay`, `installation_proxy` app listing/install, and iOS 26/27+ native CoreDevice dispatch)
  - Hardened `PapzIosRunner` Swift/Obj-C UI test runner (`PapzIosRunnerObjC` shim, 2 GiB iPad depth/child caps, `utsname` model reporting, iOS 17+ foreground app discovery, pre-Xcode-26 `SpeechAnalyzer` guard)
  - Managed iOS runner daemon lifecycle (`ios start --daemon`, `ios status`, `ios stop`, `ios apps`, `ios dvt-shot`, auto-start on demand) and MCP 2025-03-26 annotations/instructions
  - Retina 2x/3x logical-point Set-of-Mark mapping, PNG/EXIF orientation handling, and Apple HIG 44pt + VoiceOver accessibility audit rules
  - Generalized `DeviceDriverWatchBackend` live browser `watch` on iOS and remote farm targets
- [x] **Wave 2 (WebKit CDP Bridge, Signing Inspector, Flutter iOS and Cross-Platform Suites):**
  - Pure-Rust `com.apple.webinspector` WIR client and local Chrome DevTools Protocol bridge (`ios webviews`, `ios webkit-bridge` for `papz` handoff against Mobile Safari and `WKWebView`)
  - Pure-Rust `.ipa` and `.mobileprovision` certificate/expiry inspector and host tool detector (`ios sign-check`)
  - Generalized `papz-mobile-flutter` for iOS Simulators and `usbmuxd`-forwarded physical devices (`flutter-tree`, `flutter-reload`)
  - Cross-platform declarative TOML v2 `test <suite.toml>` (`platform` filters, `ios_package`) and iOS `qa-matrix` sweeps
- [x] **Wave 3 (Pinned-TLS LAN Device Farm):**
  - `papz-mobile-proto::farm` pinned-TLS 1.3 RPC server, RFC 6762 mDNS `_papz-farm._tcp.local` advertisement, pre-TLS CIDR allowlist, constant-time bearer token auth, exclusive per-device `FarmLeaseManager`, and `RemoteDevice` driver
  - `papz-mobile serve`, `papz-mobile farm status`, global `--remote` / `--remote-pin` / `--remote-token` + `PAPZ_MOBILE_REMOTE*` env overrides, `[farm]` TOML config, and `ActiveDriver::Remote`

## Remaining Roadmap (Upcoming)
- [ ] **iOS 18 / 26 / 27 Simulator and Modern OLED iPhone Hardware Soak:** Verify native CoreDevice 26/27+ HID (`universalhidservice`) and display (`displayservice`) dispatch end-to-end on modern iOS/iPadOS hardware and macOS Simulators once hardware is available
- [x] **iOS Orientation and Accessibility Tree Polish:** Fixed 180° upside-down portrait (`PortraitUpsideDown`) SpringBoard accessibility-to-touch coordinate mapping in `papz-mobile-ios`, added visible-first child prioritization (`papz_prioritize_visible_children`) in `PapzIosRunnerObjC` + `PapzRunnerServer.swift` when `maxChildren` caps long `UITableView` lists, and wired inventory alias resolution across `ios *` subcommands
- [ ] **iOS 17+ RSD WebKit CDP Transport and Live Safari Verification:** Verified on physical iPadOS 17.7.12 that legacy Lockdown `com.apple.webinspector` connects cleanly but returns empty targets on iOS 17+.
  - *Recommended approach:* Keep legacy Lockdown `com.apple.webinspector` as the iOS 15 to 16 fallback and add an iOS 17+ transport targeting `com.apple.webinspector.shim.remote` over the existing userspace `UserspaceTunnelSession` (CoreDevice RSD / RemoteXPC). Reuse the existing WIR RPC parser and local loopback CDP bridge (`ios webviews`, `ios webkit-bridge`) unchanged, then re-verify live `papz` CDP handoff against an `https://` page in Mobile Safari.
- [x] **iOS Device Provisioning and Farm Reboot Resilience Helpers:** Added public `scripts/provision-ios-dev.sh` (DDI/signing/runner readiness audit + iOS/iPadOS QA checklist), `scripts/wsl2-usbipd-farm-rebind.ps1` (Windows WSL2 `usbipd` + `portproxy` + Firewall auto-rebind), and `SETUP.md` Section 6.4 documentation
- [x] **Local Run History and SSIM Baseline Store:** Added zero-dep `papz-mobile-core::history` (`RunHistoryStore` JSONL log + `BaselineStore` PNG/JSON store under `~/.local/share/papz-mobile/`), auto-recording from `test`, `qa-matrix`, and `baseline diff`, plus CLI `papz-mobile history list|show|clear` and `papz-mobile baseline save|list|diff|delete` reusing the 8x8 SSIM engine
- [ ] **Workstation Local Approver / Passkey Fallback (Stage 2):** Stage 1 MCP lease & signed remote-admin tools (`mobile_companion` actions `request_lease`, `leases`, `revoke_lease`, `clear_leases`, `remote_admin`) are complete; remaining optional Stage 2 adds a workstation-local Ed25519 / OS-keyring or WebAuthn approval fallback for solo-dev workflows
- [ ] **Native Cross-Platform `papz-mobile provision` Subcommand:** Port the idempotent Android dev-phone setup (`scripts/provision-android-dev.sh`) and iOS readiness audit (`scripts/provision-ios-dev.sh`) into a single built-in `papz-mobile provision [--check] [--debloat-lab]` command.
  - *Recommended approach:* Reuse `papz-mobile-adb` and `papz-mobile-ios` directly so Windows, macOS, and Linux users get identical provisioning and drift checks without needing `bash` or external `adb` shell wrappers.
- [ ] **Cut Next Release (`v0.1.9` or `v0.2.0`):** Rebuild the unsigned `PapzIosRunner` `.ipa` via macOS CI (picking up `/key wake` and `visible_first_ax`), cut the GitHub Release, and publish updated binaries.
  - *Recommended approach:* Cut `v0.1.9` for additive pre-1.0 fixes (auto-reconnect, auto-wake, inventory aliases, `tunnel`, Companion battery/thermal telemetry, `PortraitUpsideDown` + visible-first AX) or promote to `v0.2.0` once iOS 17+ RSD WebKit CDP and modern hardware soak are signed off.
- [ ] **Multi-Vendor Hardware Compatibility Lab and Open-Source Device Program:** Expand real-device hardware verification across Snapdragon, Exynos, MediaTek, Tensor, and Apple silicon:
  - Sign up for Samsung Remote Test Lab to test real Snapdragon, Exynos, and MediaTek Galaxy phones, tablets, and foldables over remote ADB for free.
  - Build a clean opt-in hardware diagnostic command (for example `papz-mobile doctor --hw-report`) and a public `COMPATIBILITY.md` hardware/encoder matrix capturing SoC, Android/iOS version, `MediaCodec` alignment, UHID support, and pass/fail telemetry.
  - Apply for BrowserStack and LambdaTest Open Source device-cloud sponsorships plus Google Android DevRel hardware seeding once `papz-mobile` builds visible public adoption and GitHub star momentum.
- [ ] **Google Play Internal Testing Release:** Build and sign the `play` flavor `.aab` (`com.gtfostudios.papzmobile`, zero updater bytecode) with the release upload key and publish to the Google Play Internal Testing track.

### Suggested Execution Order
1. **Batch A (Low risk, no new OS deps):** Local JSONL run history & SSIM baseline store + Stage 1 MCP lease tools.
2. **Batch B (Live iPad verification):** iOS 17+ `com.apple.webinspector.shim.remote` RSD transport + live Mobile Safari `papz` CDP handoff test.
3. **Batch C (Cross-platform polish & release):** Native `papz-mobile provision` subcommand, macOS CI `.ipa` refresh, Google Play `.aab` upload, and GitHub release tag.
