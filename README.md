# `papz-mobile`

A fast, `#![forbid(unsafe_code)]` Rust mobile automation MCP server and QA CLI for AI coding agents — giving agents eyes, ref-based semantic UI snapshots, Set-of-Mark annotations, screenshots, visual regression diffs, APK installs, and `logcat` on Android dev phones (USB, Wireless ADB, and Emulators), architected to extend to iOS (iPhone/iPad).

Sister project to [`papz`](../papz) (web) and [`lemmein`](../lemmein) / [`lemmein-mate`](../lemmein-mate) (desktop).

## Highlights (`v0.1.0` alpha)

- **Pure-Rust ADB Smart-Socket Wire Client:** Talks directly to `127.0.0.1:5037` over async TCP (USB + Wireless ADB + Emulators) — zero per-action `adb` CLI subprocess spam, pure-Rust `sync:SEND`/`sync:RECV` file transfer, hardware H.264 `.mp4` screen recording, and direct `exec:screencap -p` streaming.
- **Flutter / Dart VM Service Fast-Path (`papz-mobile-flutter`):** Auto-discovers running Flutter VM Service URIs via `logcat`, forwards the port over ADB, inspects live Flutter Widget trees, and triggers `hot_reload` / `hot_restart` directly from MCP or CLI.
- **Live Browser Watch, Human Takeover & `.lmirec` Audits (`papz-mobile-media`):** Zero-CDN dark-mode browser viewer (`papz-mobile watch`) with constant-time token auth, click/swipe human takeover, hardware nav keys, `lemmein-proto` (`LMI1`) framing, and secret-redacted `lemmein-record` `.lmirec` recordings (`replay-info`).
- **Token-Lean Semantic Snapshots (`yabby-xml`):** Parses Android `uiautomator` XML into compact ref-addressed trees (`[e1] button "Continue" (54,1420 972x148)`) with `diff: true` (60–90% fewer tokens), `password="true"` scrubbing, and Trojan-Source/bidi sanitization (`gtfo-sec`).
- **Vision-Ready Screenshots, Set-of-Mark & QA Matrix (`piccy` + `gtfo-font`):** Downscales and WebP-encodes screenshots, supports `dHash` settle detection, draws `[1]..[N]` Set-of-Mark overlays, computes `8×8` SSIM visual-regression heatmaps, and sweeps `light/dark × font_scale` (`qa-matrix`).
- **WebView CDP Handoff (`webview-forward`):** Discovers debuggable `webview_devtools_remote_*` sockets and port-forwards them straight to `papz`.
- **MCP + Three-Mode CLI:** 22 `mobile_*` MCP tools (plus opt-in `--mode code` 2-tool batch mode) and Human / `--json` / `--ai` CLI output.

## Quick Start

```bash
# Build
cargo build --release

# Check environment and connected USB/Wireless devices
papz-mobile doctor --ai
papz-mobile devices --ai

# Pair & connect a Wireless ADB dev phone (LAN CIDRs only)
papz-mobile pair 192.168.1.50:37123 482910
papz-mobile connect 192.168.1.50:41889

# Capture semantic snapshot, annotated Set-of-Mark screenshot, or run UI audit
papz-mobile snap --ai
papz-mobile annotate --out som.webp
papz-mobile audit --ai

# Run as stdio MCP server (standard or 2-tool Code Mode)
papz-mobile mcp
papz-mobile mcp --mode code
```

See [SETUP.md](SETUP.md) for step-by-step device onboarding (USB, Wireless ADB, static IP/DNS, WSL2 tips, and troubleshooting), [ARCHITECTURE.md](ARCHITECTURE.md), and [TODO.md](TODO.md) for the full design and roadmap.
