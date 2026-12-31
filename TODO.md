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

## Phase 4 — Transport Hardening, Fast `app_process` Helper & `lemmein` Uplink (`v0.1.3` – `v0.1.4`)
- [ ] Pinned mutual-TLS (`gtfo-net::mtls`) upgrade on companion transport + QR scanner/display polish
- [ ] Tiny (~100 KB) `app_process` Kotlin/Java DEX helper pushed to `/data/local/tmp` (`shell` UID, zero APK install):
  - `<40 ms` frame capture + H.264/dirty-tile stream
  - Direct `UiAutomation` tree (immune to `uiautomator dump` animation idle stalls)
  - Direct `InputManager.injectInputEvent` (multi-touch, pinch, true Unicode text)
- [ ] Upstream `lemmein` gateway WebSocket uplink (register Android phone directly as a remote agent inside `lemmein`'s `/ws/watch` dashboard)
- [ ] Optional `dinkydb` run history & visual-regression baseline store

## Phase 5 — iOS (iPhone & iPad) + Multi-Device Fleet (`v0.2.0`+ after Android alpha soak)
- [ ] `papz-mobile-ios`: iOS Simulator (`xcrun simctl` / `IDB`) + physical iPhone/iPad (`usbmuxd` / `CoreDevice` / `WebDriverAgent`) behind the shared `UiSnapshot` / `DeviceInfo` contract
- [ ] Fleet device pool integration via `~/.config/gtfo/fleet.toml` (USB hubs + Wireless dev phones + Emulators)
- [ ] `lemmein-mate` mobile target adapter
