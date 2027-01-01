# PapzIosRunner

Clean-room Swift companion runner for `papz-mobile-ios` (universal iPhone + iPad, **iOS/iPadOS 15.0 through 26+**). It hosts a loopback-only HTTP/1.1 server (`127.0.0.1:8468`, configurable via `PAPZ_RUNNER_PORT`) inside an Apple UI Testing target so `crates/papz-mobile-ios` can inspect bounded `XCUIElement` accessibility trees, launch/terminate apps, dispatch gestures and system alert actions, and run offline on-device Apple TTS/STT with zero microphone permission.

## Package Layout

- `Package.swift` — SwiftPM manifest exporting the `PapzIosRunner` library target (iOS 15+ / macOS 13+).
- `project.yml` — XcodeGen specification for building the unsigned universal iPhone/iPad UI Testing runner bundle (`PapzRunnerHost` + `PapzIosRunnerUITests`) locally on macOS or headlessly via `.github/workflows/ios-runner.yml`.
- `Sources/PapzIosRunner/PapzRunnerServer.swift` — Minimal `Network.framework` (`NWListener`) HTTP/1.1 server exposing `/health`, `/snapshot[?bundle_id=&max_depth=&max_nodes=]`, `/screenshot`, `/tap`, `/double_tap`, `/long_press`, `/drag`, `/pinch`, `/swipe`, `/type`, `/hide_keyboard`, `/key`, `/alert`, `/clipboard`, `/orientation`, `/app/launch`, `/app/terminate`, `/app/open_url`, `/voice/tts`, and `/voice/stt`.
- `Sources/PapzIosRunner/PapzNativeVoice.swift` — Offline Apple voice module:
  - **TTS:** `AVSpeechSynthesizer.write(_:toBufferCallback:)` -> 16-bit PCM RIFF/WAVE bytes in memory (zero audio playback, zero mic permission).
  - **STT:** `@available(iOS 26.0, *)` `SpeechAnalyzer` + `SpeechTranscriber`, with automatic iOS 13–25 fallback to `SFSpeechURLRecognitionRequest(requiresOnDeviceRecognition = true)` (zero mic permission).

## Zero-Mac Workflow (Windows Desktop / WSL2 / Linux + iPadOS 17–18 & 26+)

You do **not** need a local Mac to run `papz-mobile` against a physical iPad or iPhone (including older A10 devices such as 6th-gen iPad on iPadOS 17.7.x as well as newer M-series iPads):

1. **Compile unsigned runner in GitHub Actions (free `macos-15` runner):**
   - Trigger `.github/workflows/ios-runner.yml` (or push to `ios/PapzIosRunner/**`) and download `PapzIosRunnerUITests-Runner-unsigned.ipa` + `*.xctestrun`.
2. **Connect iPad via USB & enable Developer Mode:**
   - **Windows Desktop:** Install Apple Devices / iTunes so Apple Mobile Device Service (`usbmuxd`) listens on `127.0.0.1:27015`. Tap **Trust** on the iPad.
   - **Linux:** Ensure `usbmuxd` is running (`/var/run/usbmuxd`).
   - **WSL2 talking to Windows Desktop USB:** Set `PAPZ_USBMUXD_ADDR=<windows-host-ip>:27015` (or configure `[ios] usbmuxd_addr` in `papz-mobile.toml`) and verify with `papz-mobile ios devices --ai`.
   - Enable Developer Mode on iPadOS 17+: `pymobiledevice3 developer mode enable-developer-mode` (if Apple hides the Settings toggle), then confirm in **Settings -> Privacy & Security -> Developer Mode**.
3. **Sign & install the runner `.ipa` onto the iPad:**
   - Sign with your Apple ID (free 7-day personal team or paid 1-year Developer account) using **Sideloadly** (Windows), **AltServer-Linux**, or **`zsign` / `apple-codesign`** + `pymobiledevice3 apps install`.
4. **Start CoreDevice tunnel + mount Personalized DDI + launch runner (iOS/iPadOS 17+):**
   ```bash
   # Mount Personalized DDI (auto-downloads 15A5160n for iOS 17-18 or 27A5194q+ for iOS 26+)
   pymobiledevice3 mounter auto-mount
   # Start iOS 17+ CoreDevice tunnel (once per reboot)
   pymobiledevice3 lockdown start-tunnel
   # Launch the signed PapzIosRunner XCTest bundle
   pymobiledevice3 developer dvt xcuitest com.gtfostudios.papzmobile.runneruitests.xctrunner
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
