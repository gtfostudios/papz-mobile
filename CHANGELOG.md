# Changelog

All notable changes to `papz-mobile` are documented here.
Versioning follows GTFO SemVer 2.0.0 (`0.1.0` alpha start; `0.1.x` patch increments throughout alpha/beta; `1.0.0` requires explicit graduation approval).

## [0.1.0] - 2026-12-31 (Alpha)

### Added
- 6-crate `#![forbid(unsafe_code)]` Rust workspace (`papz-mobile-core`, `papz-mobile-adb`, `papz-mobile-ui`, `papz-mobile-flutter`, `papz-mobile-media`, `papz-mobile`).
- Pure-Rust async ADB smart-socket TCP client supporting USB, Wireless ADB (`pair`/`connect`), Emulators, `sync:SEND`/`sync:RECV`, hardware H.264 `.mp4` `screenrecord`, and double-`OKAY` port forwarding.
- Token-lean semantic snapshots (`yabby-xml`) with TalkBack-style row label aggregation, `diff: true`, password scrubbing, and `gtfo-sec` bidi/secret redaction.
- Vision pipeline (`piccy` + `gtfo-font`): WebP/PNG downscaling, `dHash` settle detection, Set-of-Mark `[1]..[N]` overlays, `8×8` SSIM visual-regression heatmaps, deterministic mobile UI/a11y audits, and `qa-matrix` (`light/dark × font_scale`).
- Flutter / Dart VM Service fast-path (`flutter-tree`, `flutter-reload`) and Android WebView CDP port forwarding (`webviews`, `webview-forward`).
- Live browser watch + human takeover viewer (`papz-mobile watch`) with constant-time token auth, `lemmein-proto` (`LMI1`) framing, and secret-redacted `.lmirec` audit recordings (`replay-info`).
- Stdio JSON-RPC 2.0 MCP server (`--mode standard` 22 tools, `--mode code` 2-tool batch mode) and three-mode CLI (Human / `--json` / `--ai` + `GTFO_OUTPUT=ai`).
- Device onboarding guide ([SETUP.md](SETUP.md)) and architecture/roadmap docs ([ARCHITECTURE.md](ARCHITECTURE.md), [TODO.md](TODO.md)).
