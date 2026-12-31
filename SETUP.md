# `papz-mobile` Device Setup & Onboarding Guide

Practical setup instructions for preparing a dedicated Android development phone (USB or Wireless ADB) so AI agents and humans can inspect, control, screenshot, record, and audit apps with `papz-mobile`.

> **Safety baseline:** Only connect dedicated, factory-reset development phones without personal accounts, banking/2FA apps, or production credentials. Enable `--read-only` or a package allowlist in `papz-mobile.toml` when you want guardrails.

---

## 1. Host Prerequisites

1. **Install modern Android SDK `platform-tools` (`adb` 35+):**
   - Prefer Google's official Android SDK `platform-tools` (e.g. `~/Android/Sdk/platform-tools/adb`) over older Linux distro packages like `34.0.5-debian`, which often break Android 11+ Wireless ADB pairing.
   - `papz-mobile` automatically looks for `$ANDROID_HOME/platform-tools/adb`, `$ANDROID_SDK_ROOT/platform-tools/adb`, and `~/Android/Sdk/platform-tools/adb` before falling back to `PATH`.
   - Verify your active ADB daemon version:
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
   cargo build --release
   # Optional: install into ~/.local/bin
   install -m 0755 target/release/papz-mobile ~/.local/bin/papz-mobile
   ```

---

## 2. Prepare the Android Dev Phone

1. **Factory reset & minimal sign-in:**
   - Sign in with a dedicated test Google account (or skip Google sign-in if you only sideload APKs via `papz-mobile install`).
   - Connect the phone to the **same private LAN Wi-Fi** as your dev machine.
2. **Disable screen lock (recommended for headless/AI dev phones):**
   - **Settings → Security & privacy → Device unlock → Screen lock → None** (prevents the agent from hitting a lock screen mid-run).
3. **Enable Developer Options:**
   - **Settings → About phone → tap `Build number` 7 times** until *"You are now a developer!"* appears.
4. **Configure Developer Options** (**Settings → System → Developer options**):
   - **Stay awake:** **ON** (screen stays on while charging on a desk dock).
   - **USB debugging:** **ON** (for wired fallback and fast APK pushes).
   - **Wireless debugging:** **ON** (confirm *"Always allow on this network"* for your home/lab Wi-Fi).
   - **Disable permission monitoring** *(optional, vendor-specific)* and **Verify apps over USB: OFF** (optional, avoids modal prompts during automated APK installs).

---

## 3. Recommended: Give the Phone a Static LAN IP & DNS Name

Giving your dev phone a fixed LAN IP (e.g. `192.168.1.50` / `dev-phone.lan`) prevents DHCP churn from breaking scripts or bookmarks.

1. **Find the phone's Wi-Fi MAC address:**
   - Check your DHCP server's active leases, or on the phone open **Settings → Network & internet → Internet → tap your Wi-Fi gear icon → Wi-Fi MAC address**.
2. **Watch out for Android's Randomized MAC:**
   - By default, Android uses a **per-network randomized MAC** (first octet has bit `0x02` set, e.g. `66:ac:...`).
   - That randomized MAC stays stable across normal Wi-Fi disconnects/reconnects on the same SSID, **unless** you forget the network, factory reset, or change Wi-Fi **Privacy** to **Use device MAC**.
   - **Best practice for permanent lab phones:** Set Wi-Fi **Privacy → Use device MAC** *before* creating your DHCP reservation, or note that changing Privacy later requires updating the reserved MAC.
3. **Add a static DHCP reservation + local DNS record** on your DNS/DHCP server (e.g. `bunyip-dns` / router):
   - Reserve the MAC → your chosen static IP (e.g. `192.168.1.50`).
   - Add an A/PTR host record (e.g. `192.168.1.50 dev-phone.lan`).
4. **Toggle Wi-Fi off and back on** on the phone to pick up the new static IP (the DHCP server will `DHCPNAK` the old lease and issue the static IP immediately).
5. **Confirm reachability from your host:**
   ```bash
   ping -c 1 192.168.1.50
   ```

> **Security guardrail:** By default, `papz-mobile` only allows Wireless ADB `pair` and `connect` targets inside RFC-1918 / loopback CIDRs (`127.0.0.0/8`, `::1/128`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`). Public IPs are rejected automatically.

---

## 4. Recommended: Pair Using the Android Companion App (`Host → Phone :8466`)

The easiest way to use `papz-mobile` across macOS, Linux, Windows, and WSL2 (with **zero PC firewall rules or port-forwarding**) is installing the **Papz Mobile Companion App** (`android/` or Google Play once published):

1. **Build & install Papz Mobile (`beta` sideload flavor vs `play` Store flavor):**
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
2. **Tap "Generate 6-Digit Pairing Code"** in the app (valid for 120 seconds, one-time use) — displays both a 6-digit code and a **TLS-pinned QR code** (`papz-mobile://pair?...&fp=...`) that your personal phone's Camera can scan to open Controller Mode directly.
3. **Run the command shown on your phone:**
   ```bash
   papz-mobile pair-app 482910 --host 192.168.1.50
   # Or auto-discover on flat LAN (macOS/Linux/native Windows):
   papz-mobile pair-app 482910
   ```
4. **Automatic Wireless ADB reconnect after reboots / Wi-Fi toggles:**
   - The app discovers the phone's own randomized Wireless ADB port via `NsdManager` and returns it only to authenticated paired hosts.
   - Reconnect anytime in `<50 ms` without reading or typing ports:
     ```bash
     papz-mobile companion-status --connect --ai
     # Or:
     papz-mobile discover --connect --ai
     ```
5. **Security controls right on the phone:**
   - **Allowed IPs / CIDRs:** Edit in-app (defaults strictly to `127.0.0.1/32` + your Wi-Fi `/24`; enforced before HTTP parsing).
   - **Kill Switch (`Pause`):** Tap **Kill Switch** in the app or persistent notification to immediately block all host status queries (`HTTP 423 Locked`).

---

## 5. One-Time Wireless ADB Pairing (Android 11+)

Android Wireless Debugging uses **two different ports**:
1. A **temporary pairing port** (only used once, inside the pairing popup).
2. The **main connection port** (shown on the main Wireless Debugging screen).

### Step A — One-Time Pairing
1. On the phone, open **Developer options → Wireless debugging → Pair device with pairing code**.
2. **CRITICAL:** Keep that popup open on screen! Android closes the temporary pairing port the instant the dialog is dismissed or the screen sleeps, and **generates a brand-new random port** every time you reopen the popup.
3. Run `papz-mobile pair` with the **pairing** `IP:port` and 6-digit code shown in the popup:
   ```bash
   papz-mobile pair 192.168.1.50:38651 724236
   ```
   Expected output:
   ```text
   Successfully paired to 192.168.1.50:38651 [guid=adb-...]
   ```
   The popup on the phone closes automatically and your host appears under **Paired devices**.

### Step B — Connect to the Main Wireless Debugging Port
1. Look at the main **Wireless debugging** screen under **IP address & Port** (or **Device addresses & Port** on newer Android versions) and note the **connection port** (this is *different* from the pairing port!).
2. Run `papz-mobile connect`:
   ```bash
   papz-mobile connect 192.168.1.50:45115
   ```
3. Verify the live connection:
   ```bash
   papz-mobile doctor --ai
   papz-mobile info --ai
   ```

> **WSL2 Note:** Because WSL2 NAT does not forward LAN mDNS multicast (`224.0.0.251:5353`), `adb mdns services` will be empty inside WSL2 even when the phone is right next to you. Direct TCP `papz-mobile pair <ip>:<pair_port> <code>` and `papz-mobile connect <ip>:<port>` work reliably across WSL2 NAT.

> **When does the connection port change?** Android keeps the main Wireless Debugging port steady while Wireless Debugging stays enabled, but toggling Wireless Debugging off/on or rebooting the phone assigns a new random high port. You do **not** need to re-pair — just re-run `papz-mobile connect 192.168.1.50:<new_port>`.

---

## 5. Alternative: USB Debugging (and Optional Fixed Port `5555`)

1. Plug the phone into your host via USB and tap **Allow USB debugging** (check **Always allow from this computer**).
2. Verify:
   ```bash
   papz-mobile devices --ai
   ```
3. *(Optional fixed wireless port)* If you want a static TCP port (`5555`) that doesn't randomize between reconnects (until the next phone reboot), run once while plugged in over USB:
   ```bash
   adb tcpip 5555
   # Unplug USB, then:
   papz-mobile connect 192.168.1.50:5555
   ```

---

## 6. Essential `papz-mobile` Commands

All CLI commands support Human (default), `--json`, and token-lean `--ai` output modes. Pass `-s <serial>` when multiple devices are attached.

### Discovery & Diagnostics
```bash
papz-mobile doctor --ai                       # Check ADB server, config, and connected devices
papz-mobile devices --ai                      # List USB, Wireless, and Emulator targets
papz-mobile info --ai                         # OS version, API level, resolution, DPI, foreground app
```

### Inspection, Screenshots & Visual QA
```bash
papz-mobile snap --ai                         # Semantic ref-addressed UI tree ([e1]..[eN])
papz-mobile shot -o screen.webp --settle      # Wait for animations to settle + capture WebP
papz-mobile annotate -o som.webp --ai         # Set-of-Mark numbered boxes + coordinate legend
papz-mobile audit --ai                        # 48dp touch targets, a11y labels, clipping, overlaps
papz-mobile visual-regression \
  --baseline base.png --heatmap diff.png      # 8x8 SSIM visual diff + heatmap
papz-mobile qa-matrix -o ./qa-out \
  --font-scales 1.0,1.3 --ai                  # Light/Dark x font scale sweep + audit
```

### Interaction, Test Suites & Signed Session Leases
```bash
papz-mobile tap e11 --ai                      # Tap by cached snapshot ref (or raw `tap 540 1789`)
papz-mobile type "hello@example.com" --ref e19 --submit --ai
papz-mobile wait-for "Checkout" --timeout-ms 8000 --ai
papz-mobile assert-text "Order confirmed" --ai
papz-mobile assert-audit --max-errors 0 --ai
papz-mobile test ./smoke.toml --ai            # Run a declarative TOML v1.1 AI test suite
papz-mobile swipe up --ai                     # Directional swipe (up|down|left|right)
papz-mobile key back --ai                     # Hardware/nav keys: back, home, recents, enter, wake
papz-mobile install ./app-debug.apk --grant-permissions
papz-mobile launch --package com.example.app --ai
papz-mobile logcat --package com.example.app --lines 100 --ai

# Biometric / Controller-Signed Time-Boxed Session Leases (v0.1.4+)
papz-mobile request-lease --scope control --ttl 30m \
  --packages "com.example.*" --reason "Checkout E2E QA" --wait --ai
papz-mobile leases --ai                       # Inspect active verified leases
papz-mobile --require-lease --require-biometric-lease tap e11 --ai
papz-mobile pair-approver 123456 --host 192.168.1.50 --ai
papz-mobile remote-admin pause --ai           # Signed remote Kill Switch
papz-mobile remote-admin resume --ai
```

### Video, Live Watch & Human Takeover (`lemmein` engine)
```bash
papz-mobile record-video -o demo.mp4 --duration 8
papz-mobile watch --bind 127.0.0.1:8465 --record session.lmirec
papz-mobile replay-info session.lmirec --ai
```

### Flutter & WebView Inspection
```bash
papz-mobile flutter-tree --ai                 # Live Dart VM Service widget tree (auto-discovers port)
papz-mobile flutter-reload --ai               # Trigger Flutter Hot Reload (--restart for reassemble)
papz-mobile webviews --ai                     # List debuggable WebView DevTools sockets
papz-mobile webview-forward --ai              # Forward WebView CDP socket for papz handoff
```

---

## 7. MCP Server Integration (for AI Agents)

Add `papz-mobile` to your MCP client config:

- **Standard mode** (22 typed `mobile_*` tools):
  ```json
  {
    "mcpServers": {
      "papz-mobile": {
        "command": "/home/newlander/.local/bin/papz-mobile",
        "args": ["mcp", "--mode", "standard"]
      }
    }
  }
  ```
- **Code mode** (2 tools: `mobile_api_search` + `mobile_run_batch` — lowest context footprint):
  ```json
  {
    "mcpServers": {
      "papz-mobile": {
        "command": "/home/newlander/.local/bin/papz-mobile",
        "args": ["mcp", "--mode", "code"]
      }
    }
  }
  ```

---

## 8. Troubleshooting Quick Reference

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `pairing port ... refused connection` | Pairing popup closed or screen slept; port randomized | Reopen **Pair device with pairing code**, leave it visible, and use the **new** port + code |
| `error: protocol fault (couldn't read status message)` | Closed pairing port or outdated distro `adb` (`34.0.5-debian`) | Restart daemon with SDK `platform-tools/adb` (`35+`) and ensure pairing popup is open |
| `adb mdns services` is empty on WSL2 | WSL2 NAT blocks LAN multicast | Use explicit `papz-mobile pair <ip>:<pair_port> <code>` and `connect <ip>:<port>` |
| `connected` fails after reboot | Wireless Debugging assigned a new port | Read the new port on the Wireless Debugging screen and re-run `papz-mobile connect` (no re-pair needed) |
| Phone changed IP after switching Wi-Fi Privacy | Switched between Randomized MAC and Device MAC | Update the MAC address in your router / `bunyip-dns` DHCP reservation |
| `policy denied: wireless target outside allowed CIDRs` | Target IP is not in private LAN/loopback ranges | Check IP or add your lab subnet to `[network].allowed_wireless_cidrs` in `papz-mobile.toml` |
