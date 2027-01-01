import Foundation
import Network

#if canImport(XCTest)
import XCTest
#endif
#if canImport(UIKit)
import UIKit
#endif

/// Clean-room Papz iOS companion HTTP/1.1 server hosted inside an Xcode UI Testing bundle.
///
/// Binds strictly to loopback (`127.0.0.1:8468`, overridable via `PAPZ_RUNNER_PORT`) so physical
/// devices are accessed over USB via `usbmuxd` port forwarding (never exposing an unauthenticated
/// LAN port). Supports iOS/iPadOS 15–26+ (including 2 GiB A10 iPads via bounded AX traversal):
/// - `GET  /health`
/// - `GET  /snapshot[?bundle_id=...&max_depth=...&max_nodes=...]`
/// - `GET  /screenshot`
/// - `POST /tap`
/// - `POST /double_tap`
/// - `POST /long_press`
/// - `POST /drag`
/// - `POST /pinch`
/// - `POST /swipe`
/// - `POST /type` (`{text, clear?}`)
/// - `POST /hide_keyboard`
/// - `POST /key`
/// - `POST /alert`
/// - `GET|POST /clipboard`
/// - `POST /orientation`
/// - `POST /app/launch`
/// - `POST /app/terminate`
/// - `POST /app/open_url`
/// - `POST /voice/tts`
/// - `POST /voice/stt`
public final class PapzRunnerServer {
    public static let defaultPort: UInt16 = 8468
    public static let defaultSpringboardBundleId = "com.apple.springboard"

    private let port: UInt16
    private let queue = DispatchQueue(label: "com.gtfostudios.papz.ios.runner")
    private let voice = PapzNativeVoice()
    private var listener: NWListener?
    private var activeBundleId: String?

    public init(port: UInt16 = PapzRunnerServer.defaultPort) {
        self.port = port
    }

    public func start() throws {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: NWEndpoint.Port(rawValue: port) ?? 8468
        )

        let nwListener = try NWListener(using: params)
        nwListener.newConnectionHandler = { [weak self] conn in
            self?.handleConnection(conn)
        }
        nwListener.start(queue: queue)
        self.listener = nwListener
    }

    public func stop() {
        listener?.cancel()
        listener = nil
    }

    private func handleConnection(_ connection: NWConnection) {
        connection.start(queue: queue)
        readRequest(connection: connection, buffer: Data())
    }

    private func readRequest(connection: NWConnection, buffer: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] data, _, isComplete, error in
            guard let self = self else { return }
            if error != nil {
                connection.cancel()
                return
            }

            var acc = buffer
            if let chunk = data {
                acc.append(chunk)
            }

            if let parsed = self.tryParseHttpRequest(acc) {
                self.dispatch(parsed) { responseData in
                    connection.send(content: responseData, completion: .contentProcessed { _ in
                        connection.cancel()
                    })
                }
                return
            }

            if isComplete {
                let bad = self.httpJsonResponse(status: 400, payload: ["error": "incomplete HTTP request"])
                connection.send(content: bad, completion: .contentProcessed { _ in
                    connection.cancel()
                })
                return
            }

            self.readRequest(connection: connection, buffer: acc)
        }
    }

    private struct HttpRequest {
        let method: String
        let path: String
        let query: [String: String]
        let body: Data
    }

    private func tryParseHttpRequest(_ data: Data) -> HttpRequest? {
        let sep = Data("\r\n\r\n".utf8)
        guard let range = data.range(of: sep) else { return nil }
        guard let headStr = String(data: data[..<range.lowerBound], encoding: .utf8) else { return nil }

        let lines = headStr.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return nil }
        let parts = requestLine.split(separator: " ")
        guard parts.count >= 2 else { return nil }

        var contentLength = 0
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                if key == "content-length" {
                    let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    contentLength = Int(val) ?? 0
                }
            }
        }

        let bodyStart = range.upperBound
        let available = data.count - bodyStart
        guard available >= contentLength else { return nil }

        let body = Data(data[bodyStart..<(bodyStart + contentLength)])
        let rawTarget = String(parts[1])
        let targetParts = rawTarget.split(separator: "?", maxSplits: 1)
        let cleanPath = targetParts.first.map(String.init) ?? rawTarget
        var query: [String: String] = [:]
        if targetParts.count == 2 {
            for pair in targetParts[1].split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1)
                if let rawKey = kv.first {
                    let k = String(rawKey).removingPercentEncoding ?? String(rawKey)
                    let v = kv.count == 2
                        ? (String(kv[1]).removingPercentEncoding ?? String(kv[1]))
                        : ""
                    query[k] = v
                }
            }
        }
        return HttpRequest(method: String(parts[0]), path: cleanPath, query: query, body: body)
    }

    private func dispatch(_ req: HttpRequest, reply: @escaping (Data) -> Void) {
        switch (req.method, req.path) {
        case ("GET", "/health"):
            reply(handleHealth())
        case ("GET", "/snapshot"):
            reply(handleSnapshot(req.query))
        case ("GET", "/screenshot"):
            reply(handleScreenshot())
        case ("POST", "/tap"):
            reply(handleTap(req.body))
        case ("POST", "/double_tap"):
            reply(handleDoubleTap(req.body))
        case ("POST", "/long_press"):
            reply(handleLongPress(req.body))
        case ("POST", "/drag"):
            reply(handleDrag(req.body))
        case ("POST", "/pinch"):
            reply(handlePinch(req.body))
        case ("POST", "/swipe"):
            reply(handleSwipe(req.body))
        case ("POST", "/type"):
            reply(handleType(req.body))
        case ("POST", "/hide_keyboard"):
            reply(handleHideKeyboard())
        case ("POST", "/key"):
            reply(handleKey(req.body))
        case ("POST", "/alert"):
            reply(handleAlert(req.body))
        case ("GET", "/clipboard"):
            reply(handleGetClipboard())
        case ("POST", "/clipboard"):
            reply(handleSetClipboard(req.body))
        case ("POST", "/orientation"):
            reply(handleOrientation(req.body))
        case ("POST", "/app/launch"):
            reply(handleAppLaunch(req.body))
        case ("POST", "/app/terminate"):
            reply(handleAppTerminate(req.body))
        case ("POST", "/app/open_url"):
            reply(handleAppOpenUrl(req.body))
        case ("POST", "/voice/tts"):
            handleVoiceTts(req.body, reply: reply)
        case ("POST", "/voice/stt"):
            handleVoiceStt(req.body, reply: reply)
        default:
            reply(httpJsonResponse(status: 404, payload: ["error": "unknown route \(req.method) \(req.path)"]))
        }
    }

    // MARK: - Target App Resolution

    #if canImport(XCTest)
    /// Resolves the XCTest application handle: explicit `bundle_id` -> last launched bundle ->
    /// SpringBoard fallback (so standalone runners work on real iPads without a fixed host app).
    private func resolveTargetApp(bundleId: String? = nil) -> XCUIApplication {
        if let explicit = bundleId?.trimmingCharacters(in: .whitespacesAndNewlines), !explicit.isEmpty {
            activeBundleId = explicit
            return XCUIApplication(bundleIdentifier: explicit)
        }
        if let active = activeBundleId, !active.isEmpty {
            let app = XCUIApplication(bundleIdentifier: active)
            if app.state == .runningForeground || app.state == .runningBackground {
                return app
            }
        }
        return XCUIApplication(bundleIdentifier: Self.defaultSpringboardBundleId)
    }
    #endif

    // MARK: - Core Control Endpoints

    private func handleHealth() -> Data {
        var payload: [String: Any] = [
            "ok": true,
            "service": "papz-ios-runner",
            "version": "0.2.0",
            "capabilities": [
                "snapshot_bounded",
                "double_tap",
                "long_press",
                "drag",
                "pinch",
                "hide_keyboard",
                "app_lifecycle",
                "voice_tts",
                "voice_stt",
            ],
        ]
        if let active = activeBundleId {
            payload["bundle_id"] = active
        }
        #if canImport(UIKit)
        DispatchQueue.main.sync {
            let bounds = UIScreen.main.bounds
            let device = UIDevice.current
            payload["screen_width"] = Int(bounds.width.rounded())
            payload["screen_height"] = Int(bounds.height.rounded())
            payload["scale_factor"] = Double(UIScreen.main.scale)
            payload["os_version"] = device.systemVersion
            payload["device_model"] = device.model
            payload["orientation"] = orientationName(device.orientation)
        }
        #endif
        return httpJsonResponse(status: 200, payload: payload)
    }

    private func handleSnapshot(_ query: [String: String]) -> Data {
        #if canImport(XCTest) && canImport(UIKit)
        let requestedBundle = query["bundle_id"]
        let maxDepth = Int(query["max_depth"] ?? "") ?? 48
        let maxNodes = Int(query["max_nodes"] ?? "") ?? 800
        var result: [String: Any] = [:]
        DispatchQueue.main.sync {
            let app = resolveTargetApp(bundleId: requestedBundle)
            let bounds = UIScreen.main.bounds
            var remainingBudget = max(32, min(maxNodes, 4000))
            let depthCap = max(4, min(maxDepth, 128))
            let snapDict = (try? app.snapshot())
                .map { serializeSnapshot($0, depth: 0, maxDepth: depthCap, remainingNodes: &remainingBudget) } ?? [:]
            result = [
                "bundle_id": requestedBundle ?? activeBundleId ?? app.bundleID,
                "screen_width": Int(bounds.width.rounded()),
                "screen_height": Int(bounds.height.rounded()),
                "scale_factor": Double(UIScreen.main.scale),
                "root": snapDict,
            ]
        }
        return httpJsonResponse(status: 200, payload: result)
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest snapshot requires an iOS UI test target"])
        #endif
    }

    private func handleScreenshot() -> Data {
        #if canImport(XCTest)
        var pngData = Data()
        DispatchQueue.main.sync {
            pngData = XCUIScreen.main.screenshot().pngRepresentation
        }
        return httpBinaryResponse(status: 200, contentType: "image/png", body: pngData)
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCUIScreen screenshot requires an iOS UI test target"])
        #endif
    }

    private func handleTap(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let x = obj["x"] as? Double,
              let y = obj["y"] as? Double else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {x, y}"])
        }
        #if canImport(XCTest)
        DispatchQueue.main.sync {
            let app = resolveTargetApp()
            let origin = app.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0))
            let target = origin.withOffset(CGVector(dx: x, dy: y))
            target.tap()
        }
        return httpJsonResponse(status: 200, payload: ["ok": true])
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest tap requires an iOS UI test target"])
        #endif
    }

    private func handleDoubleTap(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let x = obj["x"] as? Double,
              let y = obj["y"] as? Double else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {x, y}"])
        }
        #if canImport(XCTest)
        DispatchQueue.main.sync {
            let app = resolveTargetApp()
            let origin = app.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0))
            let target = origin.withOffset(CGVector(dx: x, dy: y))
            target.doubleTap()
        }
        return httpJsonResponse(status: 200, payload: ["ok": true])
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest double_tap requires an iOS UI test target"])
        #endif
    }

    private func handleLongPress(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let x = obj["x"] as? Double,
              let y = obj["y"] as? Double else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {x, y, duration_ms?}"])
        }
        let durationMs = (obj["duration_ms"] as? Double) ?? 800.0
        #if canImport(XCTest)
        DispatchQueue.main.sync {
            let app = resolveTargetApp()
            let origin = app.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0))
            let target = origin.withOffset(CGVector(dx: x, dy: y))
            target.press(forDuration: max(0.25, min(durationMs / 1000.0, 5.0)))
        }
        return httpJsonResponse(status: 200, payload: ["ok": true])
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest long_press requires an iOS UI test target"])
        #endif
    }

    private func handleDrag(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let x1 = obj["x1"] as? Double,
              let y1 = obj["y1"] as? Double,
              let x2 = obj["x2"] as? Double,
              let y2 = obj["y2"] as? Double else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {x1, y1, x2, y2}"])
        }
        let durationMs = (obj["duration_ms"] as? Double) ?? 500.0
        #if canImport(XCTest)
        DispatchQueue.main.sync {
            let app = resolveTargetApp()
            let origin = app.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0))
            let start = origin.withOffset(CGVector(dx: x1, dy: y1))
            let end = origin.withOffset(CGVector(dx: x2, dy: y2))
            let dist = hypot(x2 - x1, y2 - y1)
            let secs = max(durationMs / 1000.0, 0.1)
            let velocity = XCUIGestureVelocity(rawValue: CGFloat(max(dist / secs, 50.0)))
            start.press(forDuration: 0.35, thenDragTo: end, withVelocity: velocity, thenHoldForDuration: 0.05)
        }
        return httpJsonResponse(status: 200, payload: ["ok": true])
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest drag requires an iOS UI test target"])
        #endif
    }

    private func handlePinch(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let scale = obj["scale"] as? Double else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {x?, y?, scale, velocity?}"])
        }
        let velocity = (obj["velocity"] as? Double) ?? (scale < 1.0 ? -1.0 : 1.0)
        #if canImport(XCTest)
        DispatchQueue.main.sync {
            let app = resolveTargetApp()
            app.pinch(withScale: CGFloat(max(0.1, min(scale, 10.0))), velocity: CGFloat(velocity))
        }
        return httpJsonResponse(status: 200, payload: ["ok": true])
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest pinch requires an iOS UI test target"])
        #endif
    }

    private func handleSwipe(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let x1 = obj["x1"] as? Double,
              let y1 = obj["y1"] as? Double,
              let x2 = obj["x2"] as? Double,
              let y2 = obj["y2"] as? Double else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {x1, y1, x2, y2}"])
        }
        let durationMs = (obj["duration_ms"] as? Double) ?? 300.0
        #if canImport(XCTest)
        DispatchQueue.main.sync {
            let app = resolveTargetApp()
            let origin = app.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0))
            let start = origin.withOffset(CGVector(dx: x1, dy: y1))
            let end = origin.withOffset(CGVector(dx: x2, dy: y2))
            let dist = hypot(x2 - x1, y2 - y1)
            let secs = max(durationMs / 1000.0, 0.05)
            let velocity = XCUIGestureVelocity(rawValue: CGFloat(max(dist / secs, 50.0)))
            start.press(forDuration: 0.02, thenDragTo: end, withVelocity: velocity, thenHoldForDuration: 0.0)
        }
        return httpJsonResponse(status: 200, payload: ["ok": true])
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest swipe requires an iOS UI test target"])
        #endif
    }

    private func handleType(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let text = obj["text"] as? String else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {text}"])
        }
        let clear = (obj["clear"] as? Bool) ?? false
        #if canImport(XCTest)
        DispatchQueue.main.sync {
            let app = resolveTargetApp()
            let focused = app.descendants(matching: .any)
                .matching(NSPredicate(format: "hasKeyboardFocus == true"))
                .firstMatch
            let target: XCUIElement = focused.exists ? focused : app
            if clear {
                // Select existing text via Cmd+A or delete existing characters when value is readable.
                if let existing = target.value as? String, !existing.isEmpty {
                    let deletes = String(repeating: XCUIKeyboardKey.delete.rawValue, count: min(existing.count + 4, 256))
                    target.typeText(deletes)
                }
            }
            target.typeText(text)
        }
        return httpJsonResponse(status: 200, payload: ["ok": true])
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest typeText requires an iOS UI test target"])
        #endif
    }

    private func handleHideKeyboard() -> Data {
        #if canImport(XCTest)
        DispatchQueue.main.sync {
            let app = resolveTargetApp()
            guard app.keyboards.count > 0 else { return }
            let hideBtn = app.keyboards.buttons["Hide keyboard"]
            if hideBtn.exists {
                hideBtn.tap()
                return
            }
            let doneBtn = app.toolbars.buttons["Done"]
            if doneBtn.exists {
                doneBtn.tap()
                return
            }
            app.typeText(XCUIKeyboardKey.escape.rawValue)
        }
        return httpJsonResponse(status: 200, payload: ["ok": true])
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest hide_keyboard requires an iOS UI test target"])
        #endif
    }

    private func handleKey(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let key = obj["key"] as? String else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {key}"])
        }
        #if canImport(XCTest)
        DispatchQueue.main.sync {
            let app = resolveTargetApp()
            switch key.lowercased() {
            case "home":
                XCUIDevice.shared.press(.home)
            case "volume_up":
                XCUIDevice.shared.press(.volumeUp)
            case "volume_down":
                XCUIDevice.shared.press(.volumeDown)
            case "enter":
                app.typeText(XCUIKeyboardKey.return.rawValue)
            case "delete":
                app.typeText(XCUIKeyboardKey.delete.rawValue)
            case "tab":
                app.typeText(XCUIKeyboardKey.tab.rawValue)
            case "escape":
                app.typeText(XCUIKeyboardKey.escape.rawValue)
            case "back":
                let navBack = app.navigationBars.buttons.element(boundBy: 0)
                if navBack.exists {
                    navBack.tap()
                }
            default:
                break
            }
        }
        return httpJsonResponse(status: 200, payload: ["ok": true])
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest key press requires an iOS UI test target"])
        #endif
    }

    private func handleAlert(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let action = obj["action"] as? String else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {action}"])
        }
        let buttonLabel = obj["button_label"] as? String
        #if canImport(XCTest)
        var payload: [String: Any] = ["handled": false]
        DispatchQueue.main.sync {
            let springboard = XCUIApplication(bundleIdentifier: Self.defaultSpringboardBundleId)
            let app = resolveTargetApp()
            let alert = springboard.alerts.firstMatch.exists
                ? springboard.alerts.firstMatch
                : app.alerts.firstMatch
            guard alert.exists else { return }

            let title = alert.label
            let targetButton: XCUIElement?
            if let label = buttonLabel, !label.isEmpty {
                targetButton = alert.buttons[label]
            } else if action == "dismiss" {
                targetButton = alert.buttons.firstMatch
            } else {
                let count = alert.buttons.count
                targetButton = count > 0 ? alert.buttons.element(boundBy: count - 1) : nil
            }
            if let btn = targetButton, btn.exists {
                let tapped = btn.label
                btn.tap()
                payload = ["handled": true, "title": title, "button": tapped]
            }
        }
        return httpJsonResponse(status: 200, payload: payload)
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest alert handling requires an iOS UI test target"])
        #endif
    }

    private func handleGetClipboard() -> Data {
        #if canImport(UIKit)
        var text = ""
        DispatchQueue.main.sync {
            text = UIPasteboard.general.string ?? ""
        }
        return httpJsonResponse(status: 200, payload: ["text": text])
        #else
        return httpJsonResponse(status: 501, payload: ["error": "UIPasteboard requires UIKit"])
        #endif
    }

    private func handleSetClipboard(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let text = obj["text"] as? String else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {text}"])
        }
        #if canImport(UIKit)
        DispatchQueue.main.sync {
            UIPasteboard.general.string = text
        }
        return httpJsonResponse(status: 200, payload: ["ok": true])
        #else
        return httpJsonResponse(status: 501, payload: ["error": "UIPasteboard requires UIKit"])
        #endif
    }

    private func handleOrientation(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let orientation = obj["orientation"] as? String else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {orientation}"])
        }
        #if canImport(XCTest) && canImport(UIKit)
        DispatchQueue.main.sync {
            switch orientation.lowercased() {
            case "portrait":
                XCUIDevice.shared.orientation = .portrait
            case "landscape_left":
                XCUIDevice.shared.orientation = .landscapeLeft
            case "landscape_right":
                XCUIDevice.shared.orientation = .landscapeRight
            case "portrait_upside_down":
                XCUIDevice.shared.orientation = .portraitUpsideDown
            default:
                break
            }
        }
        return httpJsonResponse(status: 200, payload: ["ok": true])
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCUIDevice orientation requires iOS XCTest"])
        #endif
    }

    private func handleAppLaunch(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let bundleId = obj["bundle_id"] as? String,
              !bundleId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {bundle_id}"])
        }
        let trimmed = bundleId.trimmingCharacters(in: .whitespacesAndNewlines)
        #if canImport(XCTest)
        DispatchQueue.main.sync {
            let app = XCUIApplication(bundleIdentifier: trimmed)
            app.activate()
            activeBundleId = trimmed
        }
        return httpJsonResponse(status: 200, payload: ["ok": true, "bundle_id": trimmed])
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest app launch requires an iOS UI test target"])
        #endif
    }

    private func handleAppTerminate(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let bundleId = obj["bundle_id"] as? String,
              !bundleId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {bundle_id}"])
        }
        let trimmed = bundleId.trimmingCharacters(in: .whitespacesAndNewlines)
        #if canImport(XCTest)
        DispatchQueue.main.sync {
            let app = XCUIApplication(bundleIdentifier: trimmed)
            app.terminate()
            if activeBundleId == trimmed {
                activeBundleId = nil
            }
        }
        return httpJsonResponse(status: 200, payload: ["ok": true, "bundle_id": trimmed])
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest app terminate requires an iOS UI test target"])
        #endif
    }

    private func handleAppOpenUrl(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let rawUrl = obj["url"] as? String,
              let url = URL(string: rawUrl) else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {url}"])
        }
        #if canImport(XCTest)
        if #available(iOS 16.4, *) {
            DispatchQueue.main.sync {
                XCUIDevice.shared.system.open(url)
            }
            return httpJsonResponse(status: 200, payload: ["ok": true, "url": rawUrl])
        } else {
            return httpJsonResponse(status: 501, payload: ["error": "XCUIDevice.system.open requires iOS 16.4+"])
        }
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest open_url requires an iOS UI test target"])
        #endif
    }

    // MARK: - On-Device Native Voice Endpoints (Zero Microphone Permission)

    private func handleVoiceTts(_ body: Data, reply: @escaping (Data) -> Void) {
        guard let obj = decodeJsonObject(body),
              let text = obj["text"] as? String else {
            reply(httpJsonResponse(status: 400, payload: ["error": "expected JSON {text}"]))
            return
        }
        let language = obj["language"] as? String
        let rate = (obj["rate"] as? Double).map(Float.init)
        voice.synthesizeWav(text: text, language: language, rate: rate) { result in
            switch result {
            case .success(let tts):
                reply(self.httpJsonResponse(status: 200, payload: [
                    "wav_base64": tts.wavData.base64EncodedString(),
                    "sample_rate": tts.sampleRate,
                    "duration_ms": tts.durationMs,
                    "engine": tts.engine,
                ]))
            case .failure(let err):
                reply(self.httpJsonResponse(status: 500, payload: ["error": err.localizedDescription]))
            }
        }
    }

    private func handleVoiceStt(_ body: Data, reply: @escaping (Data) -> Void) {
        guard let obj = decodeJsonObject(body),
              let wavB64 = obj["wav_base64"] as? String,
              let wavData = Data(base64Encoded: wavB64) else {
            reply(httpJsonResponse(status: 400, payload: ["error": "expected JSON {wav_base64}"]))
            return
        }
        let locale = obj["locale"] as? String
        voice.transcribeWav(wavData: wavData, localeIdentifier: locale) { result in
            switch result {
            case .success(let stt):
                var payload: [String: Any] = [
                    "transcript": stt.transcript,
                    "engine": stt.engine,
                ]
                if let conf = stt.confidence {
                    payload["confidence"] = Double(conf)
                }
                reply(self.httpJsonResponse(status: 200, payload: payload))
            case .failure(let err):
                reply(self.httpJsonResponse(status: 500, payload: ["error": err.localizedDescription]))
            }
        }
    }

    // MARK: - Snapshot & HTTP Helpers

    #if canImport(UIKit)
    private func orientationName(_ orientation: UIDeviceOrientation) -> String {
        switch orientation {
        case .portrait: return "portrait"
        case .portraitUpsideDown: return "portrait_upside_down"
        case .landscapeLeft: return "landscape_left"
        case .landscapeRight: return "landscape_right"
        default: return "unknown"
        }
    }
    #endif

    #if canImport(XCTest)
    private func serializeSnapshot(
        _ snap: XCUIElementSnapshot,
        depth: Int,
        maxDepth: Int,
        remainingNodes: inout Int
    ) -> [String: Any] {
        remainingNodes = max(0, remainingNodes - 1)
        var serializedChildren: [[String: Any]] = []
        if depth < maxDepth && remainingNodes > 0 {
            serializedChildren.reserveCapacity(min(snap.children.count, remainingNodes))
            for child in snap.children {
                if remainingNodes <= 0 { break }
                serializedChildren.append(
                    serializeSnapshot(child, depth: depth + 1, maxDepth: maxDepth, remainingNodes: &remainingNodes)
                )
            }
        }
        var node: [String: Any] = [
            "element_type": elementTypeName(snap.elementType),
            "identifier": snap.identifier,
            "label": snap.label,
            "title": snap.title,
            "placeholder": snap.placeholderValue ?? "",
            "enabled": snap.isEnabled,
            "selected": snap.isSelected,
            "focused": snap.hasFocus,
            "hittable": snap.isEnabled,
            "frame": [
                "x": Double(snap.frame.origin.x),
                "y": Double(snap.frame.origin.y),
                "width": Double(snap.frame.size.width),
                "height": Double(snap.frame.size.height),
            ],
            "children": serializedChildren,
        ]
        if let val = snap.value as? String {
            node["value"] = val
        } else if let num = snap.value as? NSNumber {
            node["value"] = num
        }
        return node
    }

    private func elementTypeName(_ type: XCUIElement.ElementType) -> String {
        switch type {
        case .application: return "XCUIElementTypeApplication"
        case .window: return "XCUIElementTypeWindow"
        case .button: return "XCUIElementTypeButton"
        case .staticText: return "XCUIElementTypeStaticText"
        case .textField: return "XCUIElementTypeTextField"
        case .secureTextField: return "XCUIElementTypeSecureTextField"
        case .searchField: return "XCUIElementTypeSearchField"
        case .textView: return "XCUIElementTypeTextView"
        case .switch: return "XCUIElementTypeSwitch"
        case .checkBox: return "XCUIElementTypeCheckBox"
        case .image: return "XCUIElementTypeImage"
        case .table: return "XCUIElementTypeTable"
        case .collectionView: return "XCUIElementTypeCollectionView"
        case .scrollView: return "XCUIElementTypeScrollView"
        case .cell: return "XCUIElementTypeCell"
        case .link: return "XCUIElementTypeLink"
        case .tab: return "XCUIElementTypeTab"
        case .slider: return "XCUIElementTypeSlider"
        case .alert: return "XCUIElementTypeAlert"
        case .sheet: return "XCUIElementTypeSheet"
        case .keyboard: return "XCUIElementTypeKeyboard"
        case .navigationBar: return "XCUIElementTypeNavigationBar"
        case .toolbar: return "XCUIElementTypeToolbar"
        default: return "XCUIElementTypeOther"
        }
    }
    #endif

    private func decodeJsonObject(_ data: Data) -> [String: Any]? {
        (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    private func httpJsonResponse(status: Int, payload: [String: Any]) -> Data {
        let body = (try? JSONSerialization.data(withJSONObject: payload)) ?? Data("{}".utf8)
        return httpBinaryResponse(status: status, contentType: "application/json", body: body)
    }

    private func httpBinaryResponse(status: Int, contentType: String, body: Data) -> Data {
        let reason: String
        switch status {
        case 200: reason = "OK"
        case 400: reason = "Bad Request"
        case 404: reason = "Not Found"
        case 501: reason = "Not Implemented"
        default: reason = "Internal Server Error"
        }
        let header = "HTTP/1.1 \(status) \(reason)\r\n" +
            "Content-Type: \(contentType)\r\n" +
            "Content-Length: \(body.count)\r\n" +
            "Connection: close\r\n\r\n"
        var out = Data(header.utf8)
        out.append(body)
        return out
    }
}
