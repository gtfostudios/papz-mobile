# PapzIosRunner

Clean-room Swift companion runner for `papz-mobile-ios`. It hosts a loopback-only HTTP/1.1
server (`127.0.0.1:8468`, configurable via `PAPZ_RUNNER_PORT`) inside an Apple UI Testing
target so `crates/papz-mobile-ios` can inspect `XCUIElement` accessibility trees, dispatch
gestures and system alert actions, and run offline on-device Apple TTS/STT with zero microphone
permission.

## Package Layout

- `Package.swift` — SwiftPM manifest exporting the `PapzIosRunner` library target (iOS 15+ / macOS 13+).
- `Sources/PapzIosRunner/PapzRunnerServer.swift` — Minimal `Network.framework` (`NWListener`) HTTP/1.1 server exposing `/health`, `/snapshot`, `/screenshot`, `/tap`, `/swipe`, `/type`, `/key`, `/alert`, `/clipboard`, `/orientation`, `/voice/tts`, and `/voice/stt`.
- `Sources/PapzIosRunner/PapzNativeVoice.swift` — Offline Apple voice module:
  - **TTS:** `AVSpeechSynthesizer.write(_:toBufferCallback:)` -> 16-bit PCM RIFF/WAVE bytes in memory (zero audio playback, zero mic permission).
  - **STT:** `@available(iOS 26.0, *)` `SpeechAnalyzer` + `SpeechTranscriber`, with automatic iOS 13–25 fallback to `SFSpeechURLRecognitionRequest(requiresOnDeviceRecognition = true)` (zero mic permission).

## Building and Running on macOS (Xcode)

1. Open or create an Xcode iOS UI Testing target (e.g., `PapzIosRunnerUITests`) on macOS and add `ios/PapzIosRunner` as a local Swift Package dependency.
2. Add a minimal UI test entry point that starts `PapzRunnerServer` and keeps the run loop alive:

```swift
import XCTest
import PapzIosRunner

final class PapzRunnerEntry: XCTestCase {
    func testRunPapzServer() throws {
        let port = UInt16(ProcessInfo.processInfo.environment["PAPZ_RUNNER_PORT"] ?? "") ?? PapzRunnerServer.defaultPort
        let server = PapzRunnerServer(port: port)
        try server.start()
        RunLoop.current.run()
    }
}
```

3. Build once for your target Simulator or code-signed physical iPhone:

```bash
xcodebuild build-for-testing \
  -scheme PapzIosRunnerUITests \
  -destination 'platform=iOS Simulator,name=iPhone 16 Pro' \
  -derivedDataPath build/papz-ios
```

4. Launch the runner without rebuilding:

```bash
xcodebuild test-without-building \
  -scheme PapzIosRunnerUITests \
  -destination 'platform=iOS Simulator,name=iPhone 16 Pro' \
  -derivedDataPath build/papz-ios
```

5. Verify from the host (or Linux/Windows via `usbmuxd` port-forwarding on port `8468`):

```bash
curl -s http://127.0.0.1:8468/health
```

## Notes for Linux & Windows Hosts

- Physical iOS devices connected over USB are reachable directly from `crates/papz-mobile-ios` via `usbmuxd` (`PapzIosRunnerClient::new_usb(device_id, 8468)`) without `iproxy` or `libimobiledevice`.
- The `PapzIosRunner` Xcode test bundle itself must be signed and installed once from macOS (or CI).
