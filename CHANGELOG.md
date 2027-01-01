# Changelog

All notable changes to `papz-mobile` are documented here.
Versioning follows GTFO SemVer 2.0.0 (`0.1.0` alpha start; `0.1.x` patch increments throughout alpha/beta; `1.0.0` requires explicit graduation approval).

## [0.1.8] - 2026-12-31 (Alpha)

### Added
- **Controller Self-Test Mode ("Test on This Phone", `versionCode = 7`, `versionName = "0.1.8"`):**
  - Allows a Controller phone to temporarily act as a self-signed test phone without switching out of Controller Mode: prompts hardware biometric ECDSA P-256 signing (`15m` / `30m` / `60m` TTL), forces **Lease Gate ON**, auto-closes port `:8466` when the timer expires, shares the self-signed lease automatically with paired hosts via `/api/status`, and provides an instant 1-tap **Stop Test (Kill Switch)** button in both the UI and persistent notification (zero biometric friction on emergency stop).
  - **App-Package Fence (`allowed_packages`):** Optional package scope on self-signed leases enforced end-to-end across both mutations AND read-only captures (`screenshot`, `snapshot`) in `papz-mobile-core`/`session.rs`, blocking accidental captures if the phone switches away from the app under test.
  - **Risk-Tiered Biometric Policy:** Fingerprint required for starting/renewing Local Test Mode, pairing Dev Targets, and switching Controller → Dedicated Dev Target Mode; zero fingerprint friction for Kill Switch / Stop Test and read-only views.
- **Beta-Only Push-to-Install OTA Notifications (`src/beta/`):**
  - Conditional `beta`-flavor-only Firebase Messaging (`papz_beta_updates` topic, compiled in only when `src/beta/google-services.json` is present; gitignored and strictly stripped from the `play` flavor) plus a 6-hour `WorkManager` fallback for open-source self-builds.
  - Tapping an update notification opens Settings and immediately fetches the pinned `version.json`, verifies constant-time SHA-256, and starts `PackageInstaller.Session` (never trusting raw APK URLs inside push payloads), plus optional **Pre-download on Wi-Fi** and **Notify about updates** toggles in Settings.
- **Phase 1A Agent Automation & Device Controls (`papz-helper.dex` v0.2):**
  - Multi-window XML hierarchy capture, 3-tier Unicode typing, gesture primitives (`double_tap`, `drag`, `pinch`, `scroll_to`), clipboard read/write, and an on-device Toast ring buffer.
  - Token-compressed UI snapshots with action-returns-delta diffs, modular `--caps` MCP capability profiles, and 18 new CLI device controls.
- **Option D (Orbital Device) Adaptive Icons (`play` + `beta`):**
  - Replaced placeholder launcher icons with Nano Banana 3 Orbital Device Adaptive Icons across both `play` and `beta` flavors, including Android 13+ themed `<monochrome>` icon layers.

### Changed
- **App Branding (`Papz` / `Papz Beta`):** Updated all user-facing Android labels, headers, notification titles, and settings text from "Papz Mobile" to **Papz** (`play`) / **Papz Beta** (`beta`) while preserving package IDs (`com.gtfostudios.papzmobile[.beta]`) for seamless in-place upgrades.
- **Offline Typography & 14sp Dark Zinc Floor:** Bundled offline Google Sans Flex and Google Sans Code font families and lifted Mobile Dark Zinc body/label typography to a 14sp readable minimum floor.

### Security
- **MCP Token Redaction & Full Session Policy Enforcement:** Redacted sensitive tokens from MCP outputs/logs and enforced full session policy checks consistently across all MCP tool handlers.

## [0.1.7] - 2026-12-31 (Alpha)

### Added
- **Reusable Mobile Dark Zinc (`shadcn/ui`-aligned) Compose UI Kit (`android/.../ui/zinc/`, `versionCode = 6`, `versionName = "0.1.7"`):**
  - Pure OLED pitch-black canvas (`#000000`), neutral Zinc-900 `20dp` grouped inset cards (`#121214`) with `1dp` `#242428` borders and `#1F1F23` inset row dividers, electric blue (`#2563EB`/`#3B82F6`) switches & CTAs, emerald `#4ADE80` active dots, crimson Kill Switch/Revoke only, and zero brown/yellow accents.
  - 4 standardized screens built from reusable `ZincGroupedCard`, `ZincRow`, `ZincToggleRow`, `ZincValueRow`, `ZincSectionHeader`, `ZincCircleIconButton`, and `ZincQrPairCard` primitives: **Controller Home**, **Device Detail**, **Dev Target Companion (QR)**, and **Standardized Settings** (housing Beta Self-Updater, Custom Feed URL, Operating Mode, Copy Debug Info, and Open Source Licenses).
- **High-Speed Compression & On-Device WebP Fast-Path:**
  - Wired public **`piccy`** (`github.com/gtfostudios/piccy`) for SIMD Lanczos3 downscaling, lossy WebP encoding, `dHash`, and `8×8` SSIM visual-regression heatmaps with zero sibling path deps.
  - Wired public **`sqwsh`** (`github.com/gtfostudios/sqwsh`, lean `lz4` feature) for bomb-capped pure-Rust LZ4 frame compression on `.lmirec` recordings (`LMIREC02` magic, backward-compatible with `LMIREC01`).
  - Added on-device `SCREENCAP_WEBP <max_dim> <quality>` to `papz-helper.dex` (`v0.1.7`, 14 KB), compressing downscaled WebP directly on the phone before Wireless ADB transfer (verified live on Pixel 8a: **16.8 KB in 451 ms** vs 122.6 KB / 713 ms PNG — 7.3× smaller and 37% faster).

### Fixed
- Hardened standalone `FileLock::is_stale_lockfile()` to recover 0-byte lockfiles left behind by older `flock`-based binaries or killed processes.

## [0.1.6] - 2026-12-31 (Alpha)

### Added
- **100% Standalone Public-Ready Rust Workspace & CI (`.github/workflows/ci.yml`):**
  - Replaced all out-of-repo sibling path dependencies with zero-unsafe standalone modules in `papz-mobile-core` (`net`, `sec`, `os`, `config`), `roxmltree` + pure-Rust WebP/PNG/dHash/SSIM in `papz-mobile-ui`, and standalone `LMI1`/`LMIREC01` framing in `papz-mobile-media`.
  - Added GitHub Actions CI running `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, dual-flavor Android builds (`betaRelease` + `playRelease`), and an automated `aapt2` Play permission guard (`REQUEST_INSTALL_PACKAGES` strictly forbidden in `play`).

### Changed
- **Android Companion UI Redesign — Stitch Option B (Security Console) & Dev Target Companion (`versionCode = 5`, `versionName = "0.1.6"`):**
  - Replaced nested cards and single-column scroll clutter with a modular Tactical M3 Jetpack Compose architecture (`Theme.kt`, `ControllerConsole.kt`, `DevTargetConsole.kt`, `BetaUpdaterSection.kt`, `ApprovalActions.kt`) anchored in deep slate-obsidian (`#0F1418`), 1dp hairline dividers, emerald active/safe states, crimson Kill Switch, and electric cyan approvals (zero brown/yellow accents).
  - **Controller / Approver Console (Option B):** Tactical header with `Pair` pill + guarded mode-switch button (confirmation dialog before opening `:8466` on a personal phone), top device selector pill dropdown (`● Device ▾` + Refresh/Remove), balanced 2-row telemetry (`Endpoint`, `TLS Pin`, `Wireless ADB`, `Lease Gate`), non-wrapping `Kill Switch` + `Require Lease` buttons, inline `Overview | Firewall (N) | Hosts (N)` segmented pill tabs, a `ModalBottomSheet` for QR/link/code pairing, and a compact flat hairline `Beta Self-Updater` footer.
  - **Dev Target Companion:** Listening status card (`ACTIVE` pill, `TLS`/`ADB` chips, full-width `Kill Switch`), centered high-contrast white QR pairing frame + large spaced cyan 6-digit code + side-by-side `Copy CLI` / `Copy Link`, and compact `Firewall · N ›` & `Hosts · N ›` bottom-sheet drill-down pills.
  - Enabled edge-to-edge dark system bars in `MainActivity.kt` so status and navigation bars blend seamlessly with the obsidian surface.

## [0.1.5] - 2026-12-31 (Alpha)

### Added
- **2-Flavor Android Distribution Split (`beta` vs `play`, `versionCode = 4`, `versionName = "0.1.5"`):**
  - **`beta` flavor (`com.gtfostudios.papzmobile.beta`, "Papz Mobile Beta"):** Ships the polished, universal in-app self-updater (`src/beta/java/.../AppUpdater.kt` + `InstallResultReceiver.kt`) with persistent local release signing (`~/.config/papz-mobile/beta-signing.properties` / `PAPZ_BETA_KEYSTORE_PROPS`, falling back to debug signing for contributors/CI) so sideloaded Beta builds upgrade in-place without uninstalling.
  - **`play` flavor (`com.gtfostudios.papzmobile`, "Papz Mobile"):** Compile-time strips ALL self-updater bytecode, `REQUEST_INSTALL_PACKAGES`, and cleartext network config (`src/play/java/.../AppUpdater.kt` no-op stub), verified via `aapt2 dump permissions` on both `app-play-release.aab` and `app-beta-release.apk`.
- **Polished Universal Beta Self-Updater (`src/beta/`):**
  - Defaults to universal GitHub Releases (`https://github.com/gtfostudios/papz-mobile/releases/latest/download/version.json`) with an optional editable Custom Feed URL (saved in encrypted `KeystoreVault` + 1-tap Reset to GitHub Releases).
  - Enforces HTTPS for all public hosts (allowing cleartext HTTP strictly for RFC-1918 LAN / loopback `serve-apk`), mandatory fail-closed constant-time SHA-256 verification before install, live download progress, `PackageInstaller.Session` with `FLAG_MUTABLE`, automatic resume from Android "Allow from this source" settings, actionable `InstallResultReceiver` error mapping, and startup APK cache pruning.
- **TLS-Pinned QR Code Pairing (`QrCodeCard.kt`, `MainActivity.kt`, `ControllerClient.kt`):**
  - Dev Target renders a crisp pure-JVM QR code (`com.google.zxing:core`, zero `CAMERA` permission needed!) encoding `papz-mobile://pair?ip=<ip>&port=8466&code=<code>&fp=<tls_fp_16>` alongside "Copy CLI" and "Copy Pair Link".
  - Scanning with a personal phone's native Camera opens `Papz Mobile` straight into Controller Mode, pre-fills IP/port/code/TLS pin prefix, and fail-closes if the observed TLS certificate fingerprint doesn't match the QR prefix. Includes a "Paste Link" clipboard fallback.
- **Controller Mode Remote Firewall & Host Manager (`CompanionServer.kt`, `ControllerClient.kt`, `CompanionScreen.kt`):**
  - Added `paired_hosts` list to `/api/admin/overview` and exposed signed remote `add_cidr`, `remove_cidr`, and `revoke_host` controls directly inside each Managed Dev Phone card in Controller Mode.
- **Universal LAN APK & Update Server CLI (`papz-mobile serve-apk`):**
  - New `crates/papz-mobile-proto/src/serve_apk.rs` (`#![forbid(unsafe_code)]`) serving a CIDR-locked HTML browser download landing page (`/`), SHA-256-verified `/version.json` manifest, and `/papz-mobile-beta.apk` with full `--ai` / `--json` / Human output for universal developer Wi-Fi sideloading and updater testing.

### Fixed
- Upgraded explicit `androidx.fragment:fragment-ktx:1.8.5` (fixing release `lintVital` `InvalidFragmentVersionForActivityResult` from `biometric:1.1.0`'s transitive `fragment:1.2.5`).
- Hardened `CompanionService.onStartCommand` to catch `BindException` gracefully and surface an actionable banner instead of crashing if `Papz Mobile` (Play) and `Papz Mobile Beta` are run side-by-side on port `:8466`.

## [0.1.4] - 2026-12-31 (Alpha)

### Added
- **Dual-Mode Android Companion App (`android/`, `com.gtfostudios.papzmobile`, `versionCode = 3`):**
  - **Dev Target Mode** (LAN TLS `:8466` ON) vs **Controller / Approver Mode** (`:8466` server strictly OFF — safe for a user's everyday personal phone).
  - **Hardware Biometric ECDSA P-256 Approver Identity (`ApproverCrypto.kt`):** Uses `AndroidKeyStore` ECDSA P-256 with `setUserAuthenticationRequired(true)` + `BiometricPrompt.CryptoObject` when biometrics/screen-lock are enrolled (`biometric_strong` / `device_credential`), falling back cleanly to an explicitly tagged `dev_unlocked` key on unlocked dev phones without ever spoofing biometric strength.
  - **Controller Mode Remote Management (`ControllerClient.kt`):** Pair one or more Dev Target phones over pinned TLS 1.3 (`role = "approver"`), poll live status and pending AI access requests, approve time-boxed leases with Fingerprint/Face Unlock, remotely trigger the Kill Switch (`pause`/`resume`), and toggle the Dev Target `Require Signed Lease` gate.
  - **On-Device Approval & Optional Alert Webhooks:** Dev Target shows a live **Pending AI Access Requests** card + high-priority notification and supports optional self-hosted push webhooks (`ntfy` / UnifiedPush; zero central cloud).
- **Cryptographically Signed Session Leases & Remote Admin (`crates/papz-mobile-core/src/session_lease.rs`, `papz-mobile-proto`, `papz-mobile`):**
  - Deterministic cross-language `papz-lease-v1` and `papz-admin-v1` canonical ECDSA P-256 (`SHA256withECDSA` ASN.1 DER) signing & verification via `aws-lc-rs` (`#![forbid(unsafe_code)]`), verified live bidirectionally between `AndroidKeyStore` and Rust.
  - Scope-aware enforcement in `PolicyGuard` & `MobileSession` (`read_only` < `control` < `install` < `admin`), package allowlist scoping, expiry checks, `--require-lease`, and `--require-biometric-lease` (`PAPZ_MOBILE_REQUIRE_LEASE`, `PAPZ_MOBILE_REQUIRE_BIOMETRIC_LEASE`).
  - New `--ai` / `--json` / Human CLI subcommands: `request-lease`, `leases`, `pair-approver`, and `remote-admin` (`pause`, `resume`, `add_cidr`, `remove_cidr`, `revoke_host`, `set_require_lease`) with `0600` local lease & approver key storage.

## [0.1.3] - 2026-12-31 (Alpha)

### Added
- **AI Test-Suite CLI Superpowers (`crates/papz-mobile`):**
  - Cross-process `0600` last-snapshot ref cache (`~/.cache/papz-mobile/snap_<serial>.json`) enabling `papz-mobile tap e11 --ai` and `papz-mobile type "text" --ref e19 --submit --ai` directly from shell scripts and CI.
  - `papz-mobile wait-for <query> [--timeout-ms] [--poll-ms]`, `assert-text <text> [--absent]`, and `assert-audit [--max-errors 0]`.
  - Single-call CLI batch runner (`papz-mobile batch <json_or_@file> --ai`) and declarative TOML v1.1 test suite runner (`papz-mobile test <suite.toml> --ai`).
- **Fast On-Device `app_process` DEX Helper (`helper/`, embedded ~13 KB `papz-helper.dex` in `papz-mobile-adb`):**
  - Pushed on demand via pure-Rust ADB `sync:SEND` to `/data/local/tmp/papz-helper.dex` (`shell` UID, `localabstract:papz_mobile_helper`, zero network ports, zero APK install).
  - Accelerates `tap`/`swipe` (`InputManager.injectInputEvent`), true UTF-8/Unicode text input (`TYPE <base64>`), stall-free `UiAutomation` accessibility XML (`UI_XML`), and fast `UiAutomation.takeScreenshot()` (`SCREENCAP`) with automatic fallback to stock ADB commands.
- **Pinned TLS 1.3 Transport Hardening (`:8466`, Android Companion `versionCode = 2` + `papz-mobile-proto`):**
  - Hardware-backed `AndroidKeyStore` ECDSA P-256 self-signed X.509 certificate served over `SSLServerSocket` (`TLSv1.3`/`TLSv1.2`) AFTER the pre-handshake Allowed CIDRs socket gate.
  - Constant-time `rustls` SHA-256 DER certificate fingerprint pinning (`pinned_cert_sha256` in `paired_devices.toml`) forbidding silent plaintext downgrade and blocking LAN MITM impersonation.

## [0.1.2] - 2026-12-31 (Alpha)

### Added
- **Play-Store-safe Android Jetpack Compose Companion App (`android/`, `com.gtfostudios.papzmobile`, `versionCode = 1`):**
  - Zero restricted Play Store permissions (no `BIND_ACCESSIBILITY_SERVICE`, no `QUERY_ALL_PACKAGES`), 100% self-contained Jetpack Compose + Material 3 build with no private dependencies.
  - **Hardware-backed AndroidKeyStore (`StrongBox` preferred, TEE fallback) AES-256-GCM vault** storing only SHA-256 hashes of paired host tokens.
  - **Pre-handshake Allowed IPs / CIDRs socket firewall** enforced at `ServerSocket.accept()` before reading HTTP bytes, defaulting to `127.0.0.1/32` + local Wi-Fi `/24`, with a red warning confirmation dialog before permitting non-RFC1918 ranges and 1-tap allowlist for blocked peers.
  - **On-device `NsdManager` Wireless ADB beacon**: advertises `_papz-mobile._tcp` on port `8466` and discovers this phone's own live randomized Wireless ADB port (`_adb-tls-connect._tcp`) so hosts reconnect automatically across reboots and WSL2 NAT without typing random ports.
  - **Persistent Foreground Service (`connectedDevice`) & 1-tap Kill Switch**: `[Pause]`/`[Resume]` and `[Disconnect]` controls in both app and notification; paused state immediately enforces `HTTP 423 Locked` and hides ADB ports.
- **Host → Phone (`:8466`) public-ready pairing & status CLI (`crates/papz-mobile-proto/src/companion.rs`):**
  - `papz-mobile pair-app <code> [--host <ip>] [--subnet <cidr>]`: works natively across WSL2 NAT, macOS, Windows, Linux, and Docker with zero PC firewall or port-forwarding setup; auto-connects Wireless ADB using the phone's reported `NsdManager` port.
  - `papz-mobile companion-status [--device <id|name|ip>] [--connect]`: authenticated `GET /api/status` check with automatic Wireless ADB reconnect.
  - Upgraded `papz-mobile discover --connect` to probe paired devices' `last_ip` first and enrich authenticated `/api/status` ADB ports (sub-50 ms reconnect even inside WSL2 NAT), while keeping unauthenticated `/hello` zero-leak.
  - Scrubbed outbound `client_token` from `paired-devices --json` output while keeping `paired_devices.toml` `0600`.
- Updated [TODO.md](TODO.md) and [SETUP.md](SETUP.md) for the Companion App flow and strict `0.1.x` alpha discipline.

## [0.1.1] - 2026-12-31 (Alpha)

### Added
- New crate `crates/papz-mobile-proto` (`#![forbid(unsafe_code)]`):
  - 3-tier LAN mobile discovery engine (`papz-mobile discover`): Tier 1 native RFC 6762 mDNS (`_papz-mobile._tcp`, `_adb-tls-connect._tcp`, `_adb-tls-pairing._tcp`), Tier 2 fixed-port `8466`/`5555` parallel `/24` sweep + optional `stickybeak --json` integration, and Tier 3 opt-in paced single-host Wireless ADB port probe (`--probe-adb <ip>`).
  - Host-initiated pairing & companion reverse-WebSocket server (`papz-mobile pair-host`): 6-digit CSPRNG pairing code + `papz-mobile://pair?...` URI, GCRA brute-force protection, strict `CidrSet` LAN-only socket guard, and `0600` SHA-256-hashed `paired_devices.toml` ledger (`papz-mobile paired-devices [--revoke]`).
- MCP tools `mobile_discover` and `mobile_paired_devices` (available in both Standard and 2-tool Code Mode).
- Full 6/6 `AGENT_CLI_OUTPUT_STANDARD` `--ai` compliance: bounded `--top` caps and explicit `> omitted=N next="..."` truncation receipts on `audit`, `discover`, and `paired-devices`.

## [0.1.0] - 2026-12-31 (Alpha)

### Added
- 6-crate `#![forbid(unsafe_code)]` Rust workspace (`papz-mobile-core`, `papz-mobile-adb`, `papz-mobile-ui`, `papz-mobile-flutter`, `papz-mobile-media`, `papz-mobile`).
- Pure-Rust async ADB smart-socket TCP client supporting USB, Wireless ADB (`pair`/`connect`), Emulators, `sync:SEND`/`sync:RECV`, hardware H.264 `.mp4` `screenrecord`, and double-`OKAY` port forwarding.
- Token-lean semantic snapshots with TalkBack-style row label aggregation, `diff: true`, password scrubbing, and bidi/secret redaction.
- Vision pipeline (`piccy` + `gtfo-font`): WebP/PNG downscaling, `dHash` settle detection, Set-of-Mark `[1]..[N]` overlays, `8×8` SSIM visual-regression heatmaps, deterministic mobile UI/a11y audits, and `qa-matrix` (`light/dark × font_scale`).
- Flutter / Dart VM Service fast-path (`flutter-tree`, `flutter-reload`) and Android WebView CDP port forwarding (`webviews`, `webview-forward`).
- Live browser watch + human takeover viewer (`papz-mobile watch`) with constant-time token auth, `lemmein-proto` (`LMI1`) framing, and secret-redacted `.lmirec` audit recordings (`replay-info`).
- Stdio JSON-RPC 2.0 MCP server (`--mode standard` 22 tools, `--mode code` 2-tool batch mode) and three-mode CLI (Human / `--json` / `--ai` + `GTFO_OUTPUT=ai`).
- Device onboarding guide ([SETUP.md](SETUP.md)) and architecture/roadmap docs ([ARCHITECTURE.md](ARCHITECTURE.md), [TODO.md](TODO.md)).
