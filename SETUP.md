# `papz-mobile` Device Setup and Onboarding Guide

Practical setup instructions for preparing Android development phones (USB, Wireless ADB, Emulators), iOS/iPadOS devices (macOS Simulators and zero-Mac Linux/WSL2 physical USB), and a pinned-TLS LAN Device Farm (`papz-mobile serve`).

> **Safety baseline:** Only connect dedicated development devices without personal banking/2FA apps or production credentials. Enable `--read-only` or a package allowlist in `papz-mobile.toml` when you want guardrails.

---

## 1. Host Prerequisites

1. **Install modern Android SDK `platform-tools` (`adb` 35+) (for Android targets):**
   - Prefer Google's official Android SDK `platform-tools` (for example `~/Android/Sdk/platform-tools/adb`) over older Linux distro packages like `34.0.5-debian`, which often break Android 11+ Wireless ADB pairing.
   - `papz-mobile` checks `$ANDROID_HOME/platform-tools/adb`, `$ANDROID_SDK_ROOT/platform-tools/adb`, and `~/Android/Sdk/platform-tools/adb` before falling back to `PATH`.
   - Verify your active ADB daemon and iOS host stack status:
     ```bash
     adb --version
     papz-mobile doctor --ai
     ```
   - If an older distro `adb` server is already running on `127.0.0.1:5037`, restart it with the SDK binary:
     ```bash
     adb kill-server
     ~/Android/Sdk/platform-tools/adb start-server
     ```

2. **Build or install `papz-mobile`:**
   ```bash
   # Standard build (Android + iOS Simulator + LAN Device Farm)
   cargo build --release

   # Recommended when connecting physical iPhones/iPads over USB (enables idevice-host)
   cargo build --release --features idevice-host

   # Install into ~/.local/bin
   install -m 0755 target/release/papz-mobile ~/.local/bin/papz-mobile
   ```

---

## 2. Prepare an Android Dev Phone

1. **Factory reset and minimal sign-in:**
   - Sign in with a dedicated test Google account (or skip Google sign-in if you only sideload APKs via `papz-mobile install`).
   - Connect the phone to the **same private LAN Wi-Fi** as your dev machine.
2. **Disable screen lock (recommended for headless/AI dev phones):**
   - **Settings -> Security & privacy -> Device unlock -> Screen lock -> None** (prevents the agent from hitting a lock screen mid-run).
3. **Enable Developer Options:**
   - **Settings -> About phone -> tap `Build number` 7 times** until *"You are now a developer!"* appears.
4. **Configure Developer Options** (**Settings -> System -> Developer options**):
   - **Stay awake:** **ON** (screen stays on while charging on a desk dock).
   - **USB debugging:** **ON** (for wired fallback and fast APK pushes).
   - **Wireless debugging:** **ON** (confirm *"Always allow on this network"* for your lab Wi-Fi).
   - **Disable permission monitoring** *(optional, vendor-specific)* and **Verify apps over USB: OFF** (optional, avoids modal prompts during automated APK installs).

---

## 3. Recommended: Give the Phone a Static LAN IP and DNS Name

Giving your dev phone a fixed LAN IP (for example `192.168.1.50` / `dev-phone.lan`) prevents DHCP churn from breaking scripts or bookmarks.

1. **Find the phone's Wi-Fi MAC address:**
   - Check your DHCP server's active leases, or on the phone open **Settings -> Network & internet -> Internet -> tap your Wi-Fi gear icon -> Wi-Fi MAC address**.
2. **Watch out for Android's Randomized MAC:**
   - By default, Android uses a **per-network randomized MAC** (first octet has bit `0x02` set, such as `66:ac:...`).
   - That randomized MAC stays stable across normal Wi-Fi disconnects/reconnects on the same SSID, **unless** you forget the network, factory reset, or change Wi-Fi **Privacy** to **Use device MAC**.
   - **Best practice for permanent lab phones:** Set Wi-Fi **Privacy -> Use device MAC** *before* creating your DHCP reservation, or note that changing Privacy later requires updating the reserved MAC.
3. **Add a static DHCP reservation + local DNS record** on your router or local DNS server:
   - Reserve the MAC to your chosen static IP (for example `192.168.1.50`).
   - Add an A/PTR host record (for example `192.168.1.50 dev-phone.lan`).
4. **Toggle Wi-Fi off and back on** on the phone to pick up the new static IP.
5. **Confirm reachability from your host:**
   ```bash
   ping -c 1 192.168.1.50
   ```

> **Security guardrail:** By default, `papz-mobile` only allows Wireless ADB `pair` and `connect` targets inside RFC 1918 / loopback CIDRs (`127.0.0.0/8`, `::1/128`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`). Public IPs are rejected automatically.

---

## 4. Recommended: Pair Using the Android Companion App (`Host -> Phone :8466`)

The easiest way to use `papz-mobile` on Android across macOS, Linux, Windows, and WSL2 (with **zero PC firewall rules or port-forwarding**) is installing the **Papz Companion App** (`android/`):

1. **Build and install Papz (`beta` sideload flavor vs `play` Store flavor):**
   ```bash
   # Build Beta release APK (includes SHA-256 self-updater; upgrades in-place)
   cd android && ./gradlew :app:assembleBetaRelease
   papz-mobile install android/app/build/outputs/apk/beta/release/app-beta-release.apk --grant-permissions

   # Or install wirelessly onto a personal phone (Controller Mode) via browser:
   papz-mobile serve-apk android/app/build/outputs/apk/beta/release/app-beta-release.apk
   # Open the printed http://<lan-ip>:8468/ URL in your phone's browser to install,
   # or paste http://<lan-ip>:8468/version.json into Beta Self-Updater -> Feed URL.

   # Build Google Play Store bundle (zero self-updater code, zero REQUEST_INSTALL_PACKAGES):
   cd android && ./gradlew :app:bundlePlayRelease
   ```
2. **Tap "Generate 6-Digit Pairing Code"** in the app (valid for 120 seconds, one-time use). The app displays both a 6-digit code and a **TLS-pinned QR code** (`papz-mobile://pair?...&fp=...`) that your personal phone's Camera can scan to open Controller Mode directly.
3. **Run the command shown on your phone:**
   ```bash
   papz-mobile pair-app 482910 --host 192.168.1.50
   # Or auto-discover on a flat LAN (macOS/Linux/native Windows):
   papz-mobile pair-app 482910
   ```
4. **Automatic Wireless ADB reconnect after reboots or Wi-Fi toggles:**
   - The app discovers the phone's own randomized Wireless ADB port via `NsdManager` and returns it only to authenticated paired hosts.
   - Reconnect anytime in `<50 ms` without reading or typing ports:
     ```bash
     papz-mobile companion-status --connect --ai
     # Or:
     papz-mobile discover --connect --ai
     ```
5. **Security controls right on the phone:**
   - **Allowed IPs / CIDRs:** Edit in-app (defaults strictly to `127.0.0.1/32` + your Wi-Fi `/24`; enforced before TLS handshake).
   - **Kill Switch (`Pause`):** Tap **Kill Switch** in the app or persistent notification to immediately block all host status queries (`HTTP 423 Locked`).

---

## 5. One-Time Wireless ADB Pairing (Android 11+) and USB Fallback

Android Wireless Debugging uses **two different ports**:
1. A **temporary pairing port** (only used once, inside the pairing popup).
2. The **main connection port** (shown on the main Wireless Debugging screen).

### Step A: One-Time Pairing
1. On the phone, open **Developer options -> Wireless debugging -> Pair device with pairing code**.
2. **Keep that popup open on screen.** Android closes the temporary pairing port the instant the dialog is dismissed or the screen sleeps, and generates a brand-new random port every time you reopen it.
3. Run `papz-mobile pair` with the **pairing** `IP:port` and 6-digit code shown in the popup:
   ```bash
   papz-mobile pair 192.168.1.50:38651 724236
   ```

### Step B: Connect to the Main Wireless Debugging Port
1. Read the **connection port** shown on the main **Wireless debugging** screen under **IP address & Port**.
2. Run `papz-mobile connect`:
   ```bash
   papz-mobile connect 192.168.1.50:45115
   papz-mobile doctor --ai
   papz-mobile info --ai
   ```

> **WSL2 Note:** Because WSL2 NAT does not forward LAN mDNS multicast (`224.0.0.251:5353`), `adb mdns services` will be empty inside WSL2. Direct TCP `papz-mobile pair <ip>:<pair_port> <code>`, `papz-mobile connect <ip>:<port>`, and `papz-mobile pair-app <code> --host <ip>` work reliably across WSL2 NAT.

> **When does the connection port change?** Toggling Wireless Debugging off/on or rebooting assigns a new random high port. You do **not** need to re-pair; just re-run `papz-mobile connect 192.168.1.50:<new_port>` (or `papz-mobile companion-status --connect`).

### Alternative: USB Debugging (and Optional Fixed Port `5555`)
1. Plug the phone into your host via USB and tap **Allow USB debugging** (check **Always allow from this computer**).
2. Verify with `papz-mobile devices --ai`.
3. Optional fixed wireless port until the next reboot:
   ```bash
   adb tcpip 5555
   # Unplug USB, then:
   papz-mobile connect 192.168.1.50:5555
   ```

---

## 6. iOS and iPadOS Setup

`papz-mobile` supports both macOS Xcode Simulators and physical USB iPhones/iPads (iOS/iPadOS 15 to 18+ and 26/27+) without needing a local Mac on Linux or WSL2.

### 6.1 macOS Simulator and Xcode Path (Zero Extra Signing)

1. Install Xcode and Xcode Command Line Tools (`xcode-select --install`), plus `xcodegen` (`brew install xcodegen`) if building `PapzIosRunner` locally.
2. Boot a Simulator and inspect it directly via `simctl`:
   ```bash
   papz-mobile ios devices --ai
   papz-mobile ios simctl boot <sim-udid> --ai
   papz-mobile ios simctl demo-bar <sim-udid> --ai
   ```
3. Build and run `ios/PapzIosRunner/` against the Simulator (no Apple Developer signing required for Simulators):
   ```bash
   cd ios/PapzIosRunner
   xcodegen generate
   xcodebuild build-for-testing \
     -project PapzIosRunner.xcodeproj \
     -scheme PapzIosRunnerUITests \
     -destination 'platform=iOS Simulator,name=iPad (10th generation)' \
     -derivedDataPath build/papz-ios
   xcodebuild test-without-building \
     -project PapzIosRunner.xcodeproj \
     -scheme PapzIosRunnerUITests \
     -destination 'platform=iOS Simulator,name=iPad (10th generation)' \
     -derivedDataPath build/papz-ios
   ```
4. Target the Simulator with `papz-mobile`:
   ```bash
   papz-mobile -s <sim-udid> snap --ai
   papz-mobile -s <sim-udid> audit --wcag --ai
   ```

### 6.2 Zero-Mac Linux / WSL2 Physical USB iOS Path

You can drive a physical iPhone or iPad directly from Linux or WSL2 with zero Python dependencies (`pymobiledevice3` is not required when compiled with `--features idevice-host`).

1. **Build `papz-mobile` with the pure-Rust USB host stack:**
   ```bash
   cargo build --release --features idevice-host
   install -m 0755 target/release/papz-mobile ~/.local/bin/papz-mobile
   ```

2. **Connect over USB, Trust the host, and enable Developer Mode:**
   - **Native Linux:** Install and start `usbmuxd` (`/var/run/usbmuxd`). Plug in the iPhone/iPad and tap **Trust** on the device.
   - **Windows + WSL2 talking to Windows Apple Mobile Device Service (AMDS):** Install Apple Devices / iTunes on Windows (which listens on TCP `127.0.0.1:27015`), tap **Trust**, and set `PAPZ_USBMUXD_ADDR=127.0.0.1:27015` (WSL2 mirrored mode) or `PAPZ_USBMUXD_ADDR=<windows-host-ip>:27015` (or set `[ios].usbmuxd_addr` in `papz-mobile.toml`). See Section 6.3 below if you use `usbipd-win` USB passthrough instead.
   - Enable **Settings -> Privacy & Security -> Developer Mode** on the iPhone/iPad and reboot when prompted.
   - Verify USB visibility and pairing:
     ```bash
     papz-mobile doctor --ai
     papz-mobile ios devices --ai
     ```

3. **Download the unsigned `PapzIosRunner` `.ipa`:**
   - Download `PapzIosRunnerUITests-Runner-unsigned.ipa` from this repository's GitHub Actions (`ios-runner.yml`) artifacts or GitHub Releases.
   - Only `PapzIosRunnerUITests-Runner.app` needs to be installed (it consumes 1 of the 3 active app slots allowed on a free Apple ID).

4. **Sign and install `PapzIosRunner` onto the device:**
   - **Free Apple ID (7-day Personal Team profile):** Sign and install using **`plumesign`** (CLI), **Sideloadly** (Windows/macOS GUI; keep **App Extensions / PlugIns** enabled so `PlugIns/PapzIosRunnerUITests.xctest` is preserved), or **AltStore / SideStore** (supports on-device 7-day refreshes).
   - **Paid Apple Developer account (1-year profile):** Sign headlessly on Linux/WSL2/Windows with `zsign` and a development `.p12` + `.mobileprovision`:
     ```bash
     zsign -f -k dev.p12 -p "$P12_PASS" -m papz_runner_dev.mobileprovision \
       -o PapzIosRunnerUITests-Runner-signed.ipa \
       PapzIosRunnerUITests-Runner-unsigned.ipa
     ```
   - **Verify signing tools and certificate expiry anytime:**
     ```bash
     papz-mobile ios sign-check --ipa ./PapzIosRunnerUITests-Runner-signed.ipa --ai
     # Or check a raw .mobileprovision file:
     papz-mobile ios sign-check --profile ./papz_runner_dev.mobileprovision --ai
     ```

5. **Mount Personalized DDI and launch the managed runner daemon:**
   - Check your local Personalized Developer Disk Image cache (`PAPZ_IOS_DDI_DIR` or `[ios].ddi_dir`):
     ```bash
     papz-mobile ios ddi-status --ai
     ```
   - Start `PapzIosRunner` as a managed background daemon. `ios start --daemon` automatically mounts the Personalized DDI (if not already mounted), opens the userspace CoreDevice/RSD tunnel, launches the installed `*.xctrunner*` bundle (including sideloader-rewritten Personal Team bundle IDs), forwards `:8468` over `usbmuxd`, and waits for `/health`:
     ```bash
     papz-mobile ios start --daemon --ai
     papz-mobile ios status --ai
     ```
   - Once running (or automatically started on demand unless `PAPZ_MOBILE_IOS_AUTO_START=0`), run standard commands against the iOS UDID:
     ```bash
     papz-mobile -s <ios-udid> snap --ai
     papz-mobile -s <ios-udid> tap e1 --ai
     papz-mobile -s <ios-udid> annotate -o ios-som.webp --ai
     papz-mobile -s <ios-udid> audit --wcag --ai
     papz-mobile ios apps --type user --ai
     papz-mobile ios dvt-shot -o screen.png --ai
     papz-mobile ios stop --ai
     ```

6. **Enable Safari Web Inspector for `ios webviews` and `ios webkit-bridge` (`papz` CDP handoff):**
   - On the iPhone/iPad, open **Settings -> Safari -> Advanced -> Web Inspector** and switch it **ON**.
   - Keep the device unlocked with Mobile Safari or a debuggable `WKWebView` app in the foreground, then run:
     ```bash
     papz-mobile ios webviews --ai
     papz-mobile ios webkit-bridge --bind 127.0.0.1:9222
     # In another terminal, point `papz` or any CDP client at http://127.0.0.1:9222/json/list
     ```

### 6.3 WSL2 + `usbipd-win` USB ZLP Troubleshooting Note

If you attach an iPhone or iPad directly into WSL2 via `usbipd-win` and run stock Linux `usbmuxd`, large USB bulk transfers on iOS Lockdown, Personalized DDI mounting, and `.ipa` installation sockets can hang or truncate with premature EOFs.

**Why it happens:** Stock `usbmuxd` uses a 65536-byte `USB_MTU` and submits bulk transfers whose length is an exact multiple of the USB 2.0 High-Speed 512-byte max packet size. Under Windows `usbipd-win` USB/IP forwarding, those 512-byte-boundary transfers trigger a Zero-Length Packet (ZLP) truncation/stall bug in the USB/IP bridge.

**Two clean fixes:**
1. **Patch `usbmuxd` inside WSL2:** Lower `USB_MTU` to `49136` (not a multiple of 65536) and split any outgoing USB bulk transfer whose length is a multiple of `512` bytes into two transfers of `(n - 1)` bytes followed by `1` byte so no write lands on a 512-byte packet boundary.
2. **Avoid `usbipd-win` entirely (recommended for multi-machine labs):** Plug the iPhone/iPad into a native Linux or macOS host (or any SBC on your LAN), run `papz-mobile serve` there, and connect from WSL2 over pinned TLS 1.3 via `--remote tls://<host>:8469` (Section 7).

### 6.4 iOS Readiness Audit and Windows/WSL2 Reboot Resilience Helpers

Two helper scripts in `scripts/` streamline dedicated iOS/iPadOS lab setups:

- **iOS/iPadOS readiness audit (`scripts/provision-ios-dev.sh`):** Read-only check verifying `usbmuxd` device visibility, Personalized DDI cache health (`ios ddi-status`), signing tools/expiry (`ios sign-check`), managed `PapzIosRunner` status, and printing the verified on-device iOS/iPadOS QA tuning checklist:
  ```bash
  bash scripts/provision-ios-dev.sh -s <udid-or-alias> [--ipa ./PapzIosRunner-signed.ipa] [--check-webviews]
  ```
- **Windows + WSL2 `usbipd` + `portproxy` auto-rebind (`scripts/wsl2-usbipd-farm-rebind.ps1`):** Run from an elevated Windows PowerShell prompt (or register in Windows Task Scheduler on boot/logon) to re-attach Apple/Android USB devices into WSL2, update `netsh interface portproxy` to the current dynamic WSL2 IPv4 address, and scope the Windows Defender Firewall rule to `LocalSubnet`:
  ```powershell
  .\scripts\wsl2-usbipd-farm-rebind.ps1 -FarmPort 8469 -AllowedSubnet LocalSubnet
  ```

---

## 7. LAN Device Farm Setup (`papz-mobile serve` and `--remote`)

When your Android and iOS devices are plugged into a dedicated lab host (Linux, macOS, or Windows), run `papz-mobile serve` to share them securely with any workstation or CI runner on the LAN.

### 7.1 Configure `[farm]` in `papz-mobile.toml` (Optional)

```toml
[farm]
# Host daemon settings
listen_addr = "0.0.0.0:8469"
allowed_cidrs = [
  "127.0.0.1/32",
  "::1/128",
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
]
advertise_mdns = true
default_lease_ttl_secs = 300
host_name = "lab-host"

# Client settings (set on remote workstations that connect to a farm host)
# remote_url = "tls://192.168.1.50:8469"
# remote_tls_pin_sha256 = "sha256:<64-hex-chars>"
# remote_token_path = "/home/user/.config/papz-mobile/farm.token"
```

### 7.2 Start the Farm Host

```bash
papz-mobile serve --bind 0.0.0.0:8469 --host-name lab-host --ai
```

On first start, `papz-mobile serve`:
- Generates a self-signed ECDSA P-256 TLS 1.3 certificate and `0o600` private key (`farm-cert.der` and `farm-key.der`) plus a CSPRNG `0o600` bearer token (`farm.token`) under `$XDG_STATE_HOME/papz-mobile/farm` (or `~/.local/state/papz-mobile/farm`).
- Prints the listen address, SHA-256 certificate pin, and **token file path** (the raw bearer token is never printed to logs or written to `--ready-file`).
- Advertises `_papz-farm._tcp.local` over RFC 6762 mDNS unless `--no-mdns` is passed.
- Enforces `allowed_cidrs` before the TLS handshake and serializes concurrent clients per device with exclusive TTL leases (pass `--require-lease` to require explicit client lease acquisition before RPCs).

Useful `serve` flags: `--bind`, `--allow-cidr` (repeatable), `--no-mdns`, `--token-path`, `--cert-path`, `--key-path`, `--host-name`, `--lease-ttl`, `--require-lease`, and `--ready-file <path>`.

### 7.3 Connect Remote Clients (`--remote` or `PAPZ_MOBILE_REMOTE*`)

Copy the `farm.token` file (mode `0600`) and the printed SHA-256 certificate pin to your client workstation, then connect via CLI flags, environment variables, or `[farm]` in `papz-mobile.toml`:

```bash
# Option A: Environment variables
export PAPZ_MOBILE_REMOTE="tls://192.168.1.50:8469"
export PAPZ_MOBILE_REMOTE_PIN="sha256:<64-hex-cert-fingerprint>"
export PAPZ_MOBILE_REMOTE_TOKEN="$(cat ~/.config/papz-mobile/farm.token)"

papz-mobile farm status --ai
papz-mobile devices --ai
papz-mobile -s <device-serial-or-udid> snap --ai
papz-mobile -s <device-serial-or-udid> audit --wcag --ai

# Option B: Explicit CLI flags (also works with `papz-mobile mcp`)
papz-mobile \
  --remote tls://192.168.1.50:8469 \
  --remote-pin "sha256:<64-hex-cert-fingerprint>" \
  --remote-token "$(cat ~/.config/papz-mobile/farm.token)" \
  farm status --ai
```

Also supported: `PAPZ_MOBILE_FARM_URL`, `PAPZ_MOBILE_FARM_PIN`, `PAPZ_MOBILE_FARM_TOKEN`, `PAPZ_MOBILE_FARM_LISTEN`, and `PAPZ_MOBILE_FARM_MDNS`.

---

## 8. Essential `papz-mobile` Commands

All CLI commands support Human (default), `--json`, and token-lean `--ai` output modes. Pass `-s <serial>` when multiple devices are attached.

### Discovery and Diagnostics
```bash
papz-mobile doctor --ai                       # Check ADB, iOS host stack, config, and connected devices
papz-mobile devices --ai                      # List Android (USB/Wireless/Emulator) and iOS (Simulator/USB) targets
papz-mobile info --ai                         # OS version, resolution, DPI/scale, and foreground app
papz-mobile farm status --ai                  # Check remote LAN Device Farm health, leases, and attached devices
```

### Inspection, Screenshots and Audits
```bash
papz-mobile snap --ai                         # Semantic ref-addressed UI tree ([e1]..[eN])
papz-mobile shot -o screen.webp --settle      # Wait for animations to settle + capture WebP
papz-mobile annotate -o som.webp --ai         # Set-of-Mark numbered boxes (Retina logical-pt aware on iOS)
papz-mobile audit --wcag --ai                 # 48dp Material / 44pt Apple HIG targets, TalkBack/VoiceOver, WCAG 2.1 contrast
papz-mobile visual-regression \
  --baseline base.png --heatmap diff.png      # 8x8 SSIM visual diff + heatmap
papz-mobile qa-matrix -o ./qa-out \
  --font-scales 1.0,1.3 --ai                  # Light/Dark x font scale sweep + audit + HTML5 report
```

### Interaction, Suites, Leases, Video and Web/Flutter Bridges
```bash
papz-mobile tap e11 --ai                      # Tap by ref, --test-tag, or raw coordinates
papz-mobile type "hello@example.com" --ref e19 --submit --ai
papz-mobile wait-for "Checkout" --timeout-ms 8000 --ai
papz-mobile assert-text "Order confirmed" --ai
papz-mobile assert-audit --max-errors 0 --ai
papz-mobile test ./smoke.toml --ai            # Cross-platform declarative TOML v2 test suite
papz-mobile watch --bind 127.0.0.1:8465       # Live browser watch + human takeover (Android, iOS, Remote)
papz-mobile replay --duration-secs 5 --trace --out bug.papztrace --ai
papz-mobile flutter-tree --ai                 # Live Dart VM Service widget tree (Android ADB or iOS)
papz-mobile flutter-reload --ai               # Trigger Flutter Hot Reload (--restart for reassemble)
papz-mobile webviews --ai                     # List debuggable Android WebViews or iOS WebKit pages
papz-mobile webview-forward --ai              # Forward Android WebView CDP socket for papz
papz-mobile ios webkit-bridge --bind 127.0.0.1:9222  # Local CDP bridge for iOS Safari/WKWebView
papz-mobile request-lease --scope control --ttl 30m \
  --packages "com.example.*" --reason "Checkout E2E QA" --wait --ai
```

---

## 9. MCP Server Integration (for AI Agents)

Add `papz-mobile` to your MCP client config:

- **Standard mode (default `--caps core`, 20 typed `mobile_*` tools):**
  ```json
  {
    "mcpServers": {
      "papz-mobile": {
        "command": "papz-mobile",
        "args": ["mcp", "--caps", "core,device"]
      }
    }
  }
  ```
  Available capability groups: `core` (20), `device` (+8, includes `mobile_ios_control`, `mobile_clearinghouse`, `mobile_fleet`), `flutter` (+2), `webview` (+1), `media` (+9), `perf` (+7), or `all` (47 tools). Pass `--remote`, `--remote-pin`, and `--remote-token` (or set `PAPZ_MOBILE_REMOTE*`) to drive a LAN Device Farm directly from MCP.

- **Code mode (2 tools: `mobile_api_search` + `mobile_run_batch`, lowest context footprint covering all 47 tools):**
  ```json
  {
    "mcpServers": {
      "papz-mobile": {
        "command": "papz-mobile",
        "args": ["mcp", "--mode", "code"]
      }
    }
  }
  ```

---

## 10. Troubleshooting Quick Reference

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `pairing port ... refused connection` | Android pairing popup closed or screen slept; port randomized | Reopen **Pair device with pairing code**, leave it visible, and use the **new** port + code |
| `error: protocol fault (couldn't read status message)` | Closed pairing port or outdated distro `adb` (`34.0.5-debian`) | Restart daemon with SDK `platform-tools/adb` (`35+`) and ensure pairing popup is open |
| `adb mdns services` is empty on WSL2 | WSL2 NAT blocks LAN multicast | Use explicit `papz-mobile pair <ip>:<pair_port> <code>`, `connect <ip>:<port>`, or `pair-app <code> --host <ip>` |
| Android phone changed IP after switching Wi-Fi Privacy | Switched between Randomized MAC and Device MAC | Update the MAC address in your router DHCP reservation |
| `policy denied: wireless target outside allowed CIDRs` | Target IP is not in private LAN/loopback ranges | Check IP or add your lab subnet to `[network].allowed_wireless_cidrs` in `papz-mobile.toml` |
| `idevice-host` error on `ios start` / `ios apps` / `ios webviews` | Binary was built without `--features idevice-host` | Rebuild with `cargo build --release --features idevice-host` |
| iOS Lockdown / DDI / `.ipa` install hangs under WSL2 + `usbipd-win` | Windows `usbipd-win` + stock `usbmuxd` 512-byte-boundary USB ZLP truncation | Patch `usbmuxd` (`USB_MTU = 49136` and split 512-byte multiples into `(n - 1) + 1`), or host the device on native Linux/macOS with `papz-mobile serve` |
| `ios webviews` returns 0 targets | Safari Web Inspector is disabled or device is locked | Unlock the device, enable **Settings -> Safari -> Advanced -> Web Inspector**, and open Safari or a debuggable `WKWebView` app |
| `PapzIosRunner` fails to launch after 7 days | Free Apple ID provisioning profile expired | Run `papz-mobile ios sign-check --ipa <file.ipa> --ai`, re-sign via `plumesign`/Sideloadly/AltStore, and reinstall |
| `--remote` fails TLS handshake | Wrong SHA-256 cert pin or client IP blocked by `[farm].allowed_cidrs` | Copy the exact `sha256:...` pin printed by `papz-mobile serve` and verify your subnet is in `allowed_cidrs` |
