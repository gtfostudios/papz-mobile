# PapzIosRunner

Clean-room Swift companion runner for `papz-mobile-ios` (universal iPhone + iPad, **iOS/iPadOS 15.0 through 26+**). It hosts a loopback-only HTTP/1.1 server (`127.0.0.1:8468`, configurable via `PAPZ_RUNNER_PORT`) inside an Apple UI Testing target so `crates/papz-mobile-ios` can inspect bounded `XCUIElement` accessibility trees, launch/terminate apps, dispatch gestures and system alert actions, and run offline on-device Apple TTS/STT with zero microphone permission.

## Package Layout

- `Package.swift` — SwiftPM manifest exporting `PapzIosRunner` (with its internal `PapzIosRunnerObjC` runtime shim) for iOS 15+ / macOS 13+.
- `project.yml` — XcodeGen specification for building the universal `arm64` iPhone/iPad UI Testing runner bundle (`PapzRunnerHost` + `PapzIosRunnerUITests`). Local Xcode builds sign normally; CI overrides signing via `xcodebuild` CLI flags in `.github/workflows/ios-runner.yml`.
- `Sources/PapzIosRunnerObjC/` — Minimal runtime-guarded Objective-C shim (`PapzObjCShim.h` / `PapzObjCShim.m`) providing an `@try/@catch` boundary (`papz_try_objc`), `XCAXClient_iOS` `maxDepth` / `maxChildren` snapshot parameter capping for 2 GiB iPads, `com.apple.WebKit.*` quiescence guards, foreground bundle discovery, and `{x, y}` two-finger pinch synthesis. All private selectors are resolved dynamically so future iOS updates degrade safely.
- `Sources/PapzIosRunner/PapzRunnerServer.swift` — Loopback `Network.framework` (`NWListener`) HTTP/1.1 server exposing `/health`, `/snapshot[?bundle_id=&max_depth=&max_nodes=&max_children=]`, `/screenshot`, `/tap`, `/double_tap`, `/long_press`, `/drag`, `/pinch`, `/swipe`, `/type`, `/hide_keyboard`, `/key`, `/alert`, `/clipboard`, `/orientation`, `/app/launch`, `/app/terminate`, `/app/open_url`, `/voice/tts`, and `/voice/stt`.
- `Sources/PapzIosRunner/PapzNativeVoice.swift` — Offline Apple voice module:
  - **TTS:** Serialized `AVSpeechSynthesizer.write(_:toBufferCallback:)` -> 16-bit PCM RIFF/WAVE bytes in memory (zero audio playback, zero mic permission).
  - **STT:** `@available(iOS 26.0, *)` `SpeechAnalyzer` + `SpeechTranscriber`, with automatic iOS 13–25 fallback to `SFSpeechURLRecognitionRequest(requiresOnDeviceRecognition = true)` (zero mic permission).
- `UITests/PapzRunnerEntry.swift` — Failure-proof XCTest entry point disabling diagnostic screenshots/recordings, suppressing non-fatal `XCTIssue` termination, and running a periodic-drain `RunLoop` keep-alive loop.

## Zero-Mac Workflow (Windows Desktop / WSL2 / Linux + iPadOS 17–18 & 26+)

You do **not** need a local Mac to run `papz-mobile` against a physical iPad or iPhone (including 2 GiB A10 devices such as 6th-gen iPad `iPad7,5` on iPadOS 17.7.x as well as newer M-series iPads and iPhones):

1. **Compile unsigned runner in GitHub Actions (free `macos-15` runner):**
   - Trigger `.github/workflows/ios-runner.yml` (or push to `ios/PapzIosRunner/**`) and download `PapzIosRunnerUITests-Runner-unsigned.ipa`.
   - Note: CI also uploads `*.xctestrun` for macOS `xcodebuild` workflows, which embeds absolute `macos-15` runner paths (`/__w/...`). Zero-Mac users on Windows/Linux do **not** need `*.xctestrun` because `pymobiledevice3` builds `XCTestConfiguration` dynamically.

2. **Connect iPad/iPhone via USB & enable Developer Mode:**
   - **Windows Desktop:** Install Apple Devices / iTunes so Apple Mobile Device Service (`usbmuxd`) listens on `127.0.0.1:27015`. Tap **Trust** on the device.
   - **Linux:** Ensure `usbmuxd` is running (`/var/run/usbmuxd`).
   - **WSL2 talking to Windows Desktop USB:** Set `PAPZ_USBMUXD_ADDR=<windows-host-ip>:27015` (or configure `[ios] usbmuxd_addr` in `papz-mobile.toml`) and verify with `papz-mobile ios devices --ai`.
   - Enable Developer Mode on iPadOS/iOS 17+: `pymobiledevice3 developer mode enable-developer-mode` (if Apple hides the Settings toggle), then confirm in **Settings -> Privacy & Security -> Developer Mode**.

3. **Sign & install `PapzIosRunnerUITests-Runner-unsigned.ipa` onto the device:**
   - `PapzRunnerHost.app` does **not** need to be installed — `PapzIosRunnerUITests-Runner.app` runs standalone, consuming only **1 of the 3** active app slots allowed on a free Apple ID.
   - Do **not** use `apple-codesign` (`rcodesign`) as a drop-in `.ipa` signer here: it cannot fetch free 7-day provisioning profiles, lacks `.ipa` / `.mobileprovision` handling, and omits nested sealing rules for shallow iOS bundles without `Resources/`.

   **Option A — Free 7-Day Apple ID (Personal Team):**
   - **Windows GUI:** Use **Sideloadly** (keep **App Extensions / PlugIns** enabled so `PlugIns/PapzIosRunnerUITests.xctest` is preserved and signed).
   - **Windows / Linux (open-source):** Use **`iloader` / Impactor** (optionally paired with **SideStore** for wireless on-device 7-day refreshes; SideStore + `PapzIosRunner` uses 2 of 3 free slots).
   - Sideloaders rewrite the runner's bundle identifier to match your Personal Team (for example, appending your team suffix to `com.gtfostudios.papzmobile.runneruitests.xctrunner`). Inspect the installed bundle ID with `pymobiledevice3 apps list` and pass that **rewritten** `.xctrunner` bundle ID in Step 4.

   **Option B — Paid $99/yr Apple Developer Account (Headless CLI on Linux / WSL2 / Windows):**
   - Using an `IOS_APP_DEVELOPMENT` `.mobileprovision` (wildcard or explicit ID with `get-task-allow`) and signing `.p12`:
     ```bash
     zsign -f -k dev.p12 -p "$P12_PASS" -m papz_runner_dev.mobileprovision \
       -o PapzIosRunnerUITests-Runner-signed.ipa \
       PapzIosRunnerUITests-Runner-unsigned.ipa

     # Verify certificate chain & OCSP status before installing
     zsign -C PapzIosRunnerUITests-Runner-signed.ipa

     pymobiledevice3 apps install PapzIosRunnerUITests-Runner-signed.ipa
     ```

4. **Start CoreDevice tunnel + mount Personalized DDI + launch runner (iOS/iPadOS 17+):**
   ```bash
   # Mount Personalized DDI (auto-downloads 15A5160n for iOS 17-18 or 27A5194q+ for iOS 26+)
   pymobiledevice3 mounter auto-mount

   # Keep the iOS 17+ CoreDevice tunnel running in a separate elevated terminal (once per reboot)
   pymobiledevice3 lockdown start-tunnel

   # Launch the signed runner using the exact installed `.xctrunner` bundle ID
   # (Free Apple ID users: substitute the sideloader's rewritten `.xctrunner` bundle ID!)
   pymobiledevice3 developer dvt xcuitest <INSTALLED_XCTRUNNER_BUNDLE_ID>
   ```

5. **Automate with `papz-mobile` (CLI, TOML suites, or MCP):**
   ```bash
   papz-mobile devices --ai
   papz-mobile --serial <ipad-udid> snap --ai
   papz-mobile --serial <ipad-udid> tap e1 --ai
   papz-mobile --serial <ipad-udid> shot --out ipad.webp --ai
   # Or via an explicit forwarded runner port (e.g., Windows <-> WSL2):
   papz-mobile --ios-runner 127.0.0.1:8468 snap --ai
   ```

## Building Locally on macOS (Xcode)

```bash
cd ios/PapzIosRunner
brew install xcodegen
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
