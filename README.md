# `papz-mobile`

A fast, `#![forbid(unsafe_code)]` Rust mobile automation MCP server and QA CLI for AI coding agents — giving agents eyes, ref-based semantic UI snapshots, Set-of-Mark annotations, screenshots, visual regression diffs, APK installs, and `logcat` on Android dev phones (USB, Wireless ADB, and Emulators), architected to extend to iOS (iPhone/iPad).

Sister project to [`papz`](../papz) (web) and [`lemmein`](../lemmein) / [`lemmein-mate`](../lemmein-mate) (desktop).

## Highlights (`v0.1.0`)

- **Pure-Rust ADB Smart-Socket Wire Client:** Talks directly to `127.0.0.1:5037` over async TCP (USB + Wireless ADB + Emulators) — zero per-action `adb` CLI subprocess spam, pure-Rust `sync:SEND` APK transfer, and direct `exec:screencap -p` streaming.
- **Token-Lean Semantic Snapshots (`yabby-xml`):** Parses Android `uiautomator` XML into compact ref-addressed trees (`[e1] button "Continue" (54,1420 972x148)`) with `diff: true` (60–90% fewer tokens), `password="true"` scrubbing, and Trojan-Source/bidi sanitization (`gtfo-sec`).
- **Vision-Ready Screenshots & Set-of-Mark (`piccy` + `gtfo-font`):** Downscales and WebP-encodes screenshots for cheap LLM vision tokens, supports `dHash` settle detection, draws `[1]..[N]` Set-of-Mark overlays, and computes `8×8` SSIM visual-regression heatmaps.
- **Dev-Phone Guardrails (`gtfo-net`, `gtfo-sec`, `gtfo-os`, `gtfo-config`):** LAN-only Wireless ADB CIDR enforcement, optional Read-Only mode and package allowlist, secret redaction in `logcat`, and exclusive per-device `flock` leases.
- **MCP + Three-Mode CLI:** 18 `mobile_*` MCP tools (plus opt-in `--mode code` 2-tool batch mode) and Human / `--json` / `--ai` CLI output.

## Quick Start

```bash
# Build
cargo build --release

# Check environment and connected USB/Wireless devices
papz-mobile doctor --ai
papz-mobile devices --ai

# Pair & connect a Wireless ADB dev phone (LAN CIDRs only)
papz-mobile pair 192.168.86.42:37123 482910
papz-mobile connect 192.168.86.42:41889

# Capture semantic snapshot, annotated Set-of-Mark screenshot, or run UI audit
papz-mobile snap --ai
papz-mobile annotate --out som.webp
papz-mobile audit --ai

# Run as stdio MCP server (standard or 2-tool Code Mode)
papz-mobile mcp
papz-mobile mcp --mode code
```

See [ARCHITECTURE.md](ARCHITECTURE.md) and [TODO.md](TODO.md) for the full design and roadmap.
