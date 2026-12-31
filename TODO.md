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

## Phase 2 — Flutter / Dart VM Service & Compose Dev Superpowers (`v0.2.0`)
- [ ] `papz-mobile-flutter`: Direct Dart VM Service WebSocket JSON-RPC client over ADB port forwarding
- [ ] `mobile_flutter_tree` (Flutter Widget + RenderObject bounding boxes), `mobile_flutter_reload` (`hot_reload` / `hot_restart`), and RenderFlex overflow / uncaught exception stream
- [ ] Automated responsive/theme QA matrix CLI (`papz-mobile qa-matrix`: light/dark × font-scale `1.0/1.3/1.5` × portrait/landscape)
- [ ] WebView CDP bridge helper (`papz` handoff via forwarded `localabstract:webview_devtools_remote_<pid>`)
- [ ] Optional `dinkydb` run history & visual-regression baseline store

## Phase 3 — Fast On-Device `app_process` Helper & `lemmein` Live Watch (`v0.3.0`)
- [ ] Tiny (~100 KB) `app_process` Kotlin/Java DEX helper pushed to `/data/local/tmp` (`shell` UID, zero APK install):
  - `<40 ms` frame capture + H.264/dirty-tile stream
  - Direct `UiAutomation` tree (immune to `uiautomator dump` animation idle stalls)
  - Direct `InputManager.injectInputEvent` (multi-touch, pinch, true Unicode text)
- [ ] `lemmein-proto` (`LMI1`) bridge: live `/ws/watch` browser view, instant human Pause/Takeover for Sign-In/2FA, `.lmirec` audit replays, and `.mp4`/`.webm` video recording

## Phase 4 — iOS (iPhone & iPad) + Multi-Device Fleet (`v0.4.0`)
- [ ] `papz-mobile-ios`: iOS Simulator (`xcrun simctl` / `IDB`) + physical iPhone/iPad (`usbmuxd` / `CoreDevice` / `WebDriverAgent`) behind the shared `UiSnapshot` / `DeviceInfo` contract
- [ ] Fleet device pool integration via `~/.config/gtfo/fleet.toml` (AmericanPi USB + Desktop WSL2 Emulators/Waydroid)
- [ ] `lemmein-mate` mobile target adapter
