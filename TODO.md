# `papz-mobile` — Roadmap & TODO

## Phase 1 — Pure-Rust ADB Wire Client, Semantic UI, MCP & `--ai` CLI (`v0.1.0`) — Complete
- [x] Private Rust workspace (`#![forbid(unsafe_code)]`) with `core`, `adb`, `ui`, and CLI/MCP binary
- [x] TOML v1.1 4-tier config (`gtfo-config`) + LAN CIDR guardrails (`gtfo-net`) + secret scrubbing (`gtfo-sec`) + exclusive RAII device locks (`gtfo-os`)
- [x] Pure-Rust async ADB smart-socket wire client supporting USB, Wireless ADB (`pair`/`connect`/`disconnect`), and Emulators
- [x] Pure-Rust ADB `sync:SEND` APK transfer & `pm install -r -t`
- [x] Direct `exec:screencap -p` PNG capture + `piccy` downscaled WebP/PNG encoding + `dHash` settle detection
- [x] `yabby-xml` Android Accessibility XML → ref-addressed semantic snapshot (`e1..eN`) with `diff: true`, `password="true"` scrubbing, and truncation receipts
- [x] `gtfo-font` Set-of-Mark `[1]..[N]` screenshot annotator (with built-in bitmap fallback)
- [x] Mobile UI & accessibility auditor (`<48dp` tap targets, unlabeled clickable controls, clipped bounds)
- [x] `8×8` SSIM visual-regression diffing + thermal heatmap PNG (`piccy::diff`)
- [x] Stdio MCP server (18 `mobile_*` tools + opt-in `--mode code` 2-tool batch profile)
- [x] QA CLI with Human / `--json` / `--ai` (`AGENT_CLI_OUTPUT_STANDARD`) modes + WebView DevTools socket discovery

## Phase 2 — Flutter / Dart VM Service, Video & Compose Dev Superpowers (`v0.1.0` alpha) — Complete
- [x] `papz-mobile-flutter`: Direct Dart VM Service WebSocket JSON-RPC client over ADB port forwarding
- [x] `mobile_flutter_tree` (Flutter Widget summary tree with source file/line) and `mobile_flutter_reload` (`reloadSources` + `ext.flutter.reassemble`)
- [x] Pure-Rust ADB `sync:RECV` file pull + hardware H.264 `.mp4` screen recording (`record-video` / `mobile_record_video`)
- [x] Automated responsive/theme QA matrix CLI (`papz-mobile qa-matrix`: light/dark × font-scale sweep with settled WebP + UI audits)
- [x] WebView CDP bridge helper (`webview-forward` / `mobile_webview_forward` for `papz` CDP handoff)
- [x] `papz-mobile-media`: Live browser watch & human takeover server (`papz-mobile watch`), `lemmein-proto` `LMI1` frame encoding, and secret-redacted `lemmein-record` `.lmirec` recordings + `replay-info`

## Phase 3 — LAN Auto-Discovery, Pairing Protocol & Android Companion App (`v0.1.1` – `v0.1.2`) — Complete
- [x] `papz-mobile-proto`: 3-tier LAN/port discovery (mDNS + fixed-port `8466`/`5555` + `stickybeak` + paced `--probe-adb`)
- [x] Host-to-Phone (`Host -> Phone:8466`) public-ready pairing flow (`pair-app`, `companion-status`) plus optional Reverse/Relay mode (`pair-host` `:8465`)
- [x] Play-Store-safe Android Jetpack Compose Companion App (`android/`, `com.gtfostudios.papzmobile`):
  - Hardware-backed AndroidKeyStore (StrongBox/TEE) AES-256-GCM token vault
  - Pre-handshake Allowed IP/CIDR socket firewall with explicit public-IP warning dialog
  - Persistent Foreground Service (`connectedDevice`) + 1-tap `[Pause]`/`[Disconnect]` Kill Switch (`HTTP 423 Locked`)
  - On-device `NsdManager` `_papz-mobile._tcp` advertiser & self-filtered Wireless ADB port beacon

## Phase 4 — AI Test-Suite Runner, Fast `app_process` Helper & Pinned TLS 1.3 (`v0.1.3`) — Complete
- [x] AI Test-Suite CLI superpowers: cross-process `0600` ref cache (`tap e11`, `type --ref e19`), `wait-for`, `assert-text`, `assert-audit`, single-call `batch --ai`, and declarative TOML v1.1 `papz-mobile test <suite.toml> --ai`
- [x] Tiny (~13 KB) embedded `app_process` DEX helper (`helper/`, `localabstract:papz_mobile_helper`, zero network ports):
  - Fast `InputManager.injectInputEvent` taps & swipes + true UTF-8/Unicode text injection
  - Direct `UiAutomation.getRootInActiveWindow()` tree (immune to `uiautomator dump` animation stalls)
  - Direct `UiAutomation.takeScreenshot()` fast capture with automatic fallback
- [x] Hardware-backed AndroidKeyStore ECDSA P-256 TLS 1.3 on `:8466` + `rustls` constant-time SHA-256 certificate fingerprint pinning (`pinned_cert_sha256`, no plaintext downgrade)

## Phase 5 — Biometric Session Leases & Controller/Approver Mode (`v0.1.4`) — Complete
- [x] Dual-mode Companion App (`versionCode = 3`): **Dev Target Mode** (`:8466` ON) vs **Controller / Approver Mode** for everyday personal phones (`:8466` OFF, `BiometricPrompt.CryptoObject` + `setUserAuthenticationRequired(true)` hardware ECDSA P-256 signing key)
- [x] Time-boxed & package-scoped cryptographically signed Session Leases (`papz-lease-v1`, `read_only` < `control` < `install` < `admin`, `biometric_strong` / `device_credential` / `dev_unlocked`) verified bidirectionally between `AndroidKeyStore` and Rust `aws-lc-rs`
- [x] Signed replay-protected remote Admin commands (`papz-admin-v1`): remote Kill Switch (`pause`/`resume`), `Require Signed Lease` gate toggle, CIDR management, host revocation, and optional `ntfy`/UnifiedPush webhook alerts
- [x] `--require-lease` / `--require-biometric-lease` enforcement in `PolicyGuard` + `MobileSession` + CLI (`request-lease`, `leases`, `pair-approver`, `remote-admin`)

## Phase 6 — Dual Distribution Flavors, Polished Self-Updater & QR Controller Polish (`v0.1.5`) — Complete
- [x] 2-flavor Android build split (`versionCode = 4`): `beta` (`com.gtfostudios.papzmobile.beta`, persistent release signing, in-app self-updater) vs `play` (`com.gtfostudios.papzmobile`, compile-time zero `REQUEST_INSTALL_PACKAGES` / zero updater bytecode)
- [x] Universal Beta self-updater: GitHub Releases default feed, editable custom LAN feed URL, HTTPS-except-RFC1918 guardrail, mandatory fail-closed SHA-256 check, `PackageInstaller.Session` + auto-resume on `onResume()`
- [x] Universal LAN `papz-mobile serve-apk` CLI (`/` browser installer + `/version.json` + `/papz-mobile-beta.apk`, CIDR-locked, `--ai`/`--json`/Human)
- [x] TLS-pinned QR pairing (`papz-mobile://pair?ip=...&port=8466&code=...&fp=...` via pure-JVM `zxing:core`, zero `CAMERA` permission) + Controller Mode inline remote CIDR & Paired Host management

## Phase 7 — Standalone Public Release, Workstation Passkey & `lemmein` Uplink (`v0.1.6`+)
- [ ] Decouple small Tier-2 private Rust helpers (`CidrSet`, `GcraLimiter`, `FileLock`, `ct_eq_str`/`atomic_write_file`) into `papz-mobile-core` for 100% standalone GitHub Actions CI + automated GitHub Releases (`version.json` + signed Beta APK + CLI binaries)
- [ ] Google Play Internal Testing release (`play` `.aab` signed via `gtfo-vault`)
- [ ] Optional Workstation Passkey / WebAuthn local biometric approval fallback + MCP lease tools
- [ ] Upstream `lemmein` gateway WebSocket uplink & optional `dinkydb` run history / visual-regression baseline store

## Phase 8 — iOS (iPhone & iPad) + Multi-Device Fleet (`v0.2.0`+ after Android alpha soak)
- [ ] `papz-mobile-ios`: iOS Simulator (`xcrun simctl` / `IDB`) + physical iPhone/iPad (`usbmuxd` / `CoreDevice` / `WebDriverAgent`) behind the shared `UiSnapshot` / `DeviceInfo` contract
- [ ] Fleet device pool integration via `~/.config/gtfo/fleet.toml` (USB hubs + Wireless dev phones + Emulators)
- [ ] `lemmein-mate` mobile target adapter
