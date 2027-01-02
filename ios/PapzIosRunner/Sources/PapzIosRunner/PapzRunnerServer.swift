import Foundation
import Network
import PapzIosRunnerObjC
#if canImport(Darwin)
import Darwin
#endif
#if canImport(Accelerate)
import Accelerate
#endif
#if canImport(ImageIO)
import ImageIO
#endif
#if canImport(CoreGraphics)
import CoreGraphics
#endif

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
/// LAN port). Hardened for memory-constrained 2 GiB A10 iPads (iPadOS 17+) through iOS 26+:
/// - Objective-C `@try/@catch` boundary (`papz_try_objc`) around XCTest calls
/// - Runtime-capped `XCAXClient_iOS` `maxDepth` / `maxChildren` + per-node `autoreleasepool`
/// - Non-deadlocking iOS 16–26+ `UIPasteboard` reader with main `RunLoop` pump
/// - Interface-orientation-aware bounds, window-anchored gestures, and `{x, y}` pinch support
/// - Contract: mirrors `crates/papz-mobile-ios/src/xctest.rs`
public final class PapzRunnerServer {
    public static let defaultPort: UInt16 = 8468
    public static let defaultSpringboardBundleId = "com.apple.springboard"

    private static let limitedAccessPromptBundleId = "com.apple.ContactsUI.LimitedAccessPromptView"
    private static let webkitBundlePrefix = "com.apple.WebKit."
    private static let maxRequestHeaderBytes = 64 * 1024
    private static let maxRequestBodyBytes = 4 * 1024 * 1024 // 4 MiB cap prevents OOM on 2 GiB iPads
    private static let connectionReadTimeoutSeconds: TimeInterval = 30.0
    private static let minSwipeDistancePt: Double = 20.0
    private static let maxSwipeVelocityPtPerSec: Double = 2500.0
    private static let maxDragVelocityPtPerSec: Double = 2000.0

    private let port: UInt16
    private let queue = DispatchQueue(label: "com.gtfostudios.papz.ios.runner")
    private let voice = PapzNativeVoice()
    private let defaultSnapshotMaxDepth: Int
    private let defaultSnapshotMaxNodes: Int
    private let defaultSnapshotMaxChildren: Int
    private var listener: NWListener?
    private var activeBundleId: String?

    public init(port: UInt16 = PapzRunnerServer.defaultPort) {
        self.port = port
        // Tighten default AX bounds on <= 2.5 GiB RAM hardware (e.g. 2 GiB 6th-gen iPad A10).
        let isLowRam = ProcessInfo.processInfo.physicalMemory <= (2_500 * 1024 * 1024)
        self.defaultSnapshotMaxDepth = isLowRam ? 32 : 48
        self.defaultSnapshotMaxNodes = isLowRam ? 400 : 800
        self.defaultSnapshotMaxChildren = isLowRam ? 64 : 128
    }

    /// Configures XCTest `UserDefaults` flags to suppress automatic diagnostic screenshots,
    /// screen recordings, and remote query evaluation that bloat RAM on 2 GiB iPads.
    public static func configureRunnerDefaults() {
        let defaults = UserDefaults.standard
        defaults.set(true, forKey: "DisableScreenshots")
        defaults.set(true, forKey: "DisableDiagnosticScreenRecordings")
        defaults.set(true, forKey: "XCTDisableRemoteQueryEvaluation")
    }

    /// Disables `shouldHaltWhenReceivesControl` on the test case and active `XCTestConfiguration`.
    public static func disableHaltOnControl(for testCase: AnyObject) {
        papz_disable_halt_on_control(testCase)
    }

    public func start() throws {
        // 1. Install runtime-guarded XCTest memory and WebKit quiescence guards before accepting traffic.
        _ = papz_install_ax_snapshot_limits(defaultSnapshotMaxDepth, defaultSnapshotMaxChildren)
        _ = papz_install_webkit_quiescence_guard()

        // 2. Bind strictly to 127.0.0.1 loopback.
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

    // MARK: - HTTP/1.1 Connection Handling

    private func handleConnection(_ connection: NWConnection) {
        connection.start(queue: queue)
        let deadline = Date(timeIntervalSinceNow: Self.connectionReadTimeoutSeconds)
        readRequest(connection: connection, buffer: Data(), deadline: deadline)
    }

    private func readRequest(connection: NWConnection, buffer: Data, deadline: Date) {
        if Date() > deadline {
            let timeoutResp = httpJsonResponse(status: 408, payload: ["error": "HTTP request read timed out"])
            connection.send(content: timeoutResp, completion: .contentProcessed { _ in
                connection.cancel()
            })
            return
        }

        connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] data, _, isComplete, error in
            guard let self = self else { return }
            if error != nil {
                connection.cancel()
                return
            }

            var acc = buffer
            if let chunk = data {
                // Guard buffer growth before header/body parsing finishes.
                if acc.count + chunk.count > Self.maxRequestHeaderBytes + Self.maxRequestBodyBytes {
                    let tooLarge = self.httpJsonResponse(
                        status: 413,
                        payload: ["error": "request exceeds \(Self.maxRequestBodyBytes) byte limit"]
                    )
                    connection.send(content: tooLarge, completion: .contentProcessed { _ in
                        connection.cancel()
                    })
                    return
                }
                acc.append(chunk)
            }

            switch self.tryParseHttpRequest(acc) {
            case .complete(let parsed):
                self.dispatch(parsed) { responseData in
                    connection.send(content: responseData, completion: .contentProcessed { _ in
                        connection.cancel()
                    })
                }
                return
            case .payloadTooLarge:
                let tooLarge = self.httpJsonResponse(
                    status: 413,
                    payload: ["error": "Content-Length exceeds \(Self.maxRequestBodyBytes) byte limit"]
                )
                connection.send(content: tooLarge, completion: .contentProcessed { _ in
                    connection.cancel()
                })
                return
            case .badRequest(let reason):
                let bad = self.httpJsonResponse(status: 400, payload: ["error": reason])
                connection.send(content: bad, completion: .contentProcessed { _ in
                    connection.cancel()
                })
                return
            case .incomplete:
                if isComplete {
                    let bad = self.httpJsonResponse(status: 400, payload: ["error": "incomplete HTTP request"])
                    connection.send(content: bad, completion: .contentProcessed { _ in
                        connection.cancel()
                    })
                    return
                }
                self.readRequest(connection: connection, buffer: acc, deadline: deadline)
            }
        }
    }

    private struct HttpRequest {
        let method: String
        let path: String
        let query: [String: String]
        let body: Data
    }

    private enum ParseResult {
        case incomplete
        case complete(HttpRequest)
        case payloadTooLarge
        case badRequest(String)
    }

    private func tryParseHttpRequest(_ data: Data) -> ParseResult {
        let sep = Data("\r\n\r\n".utf8)
        guard let range = data.range(of: sep) else {
            if data.count > Self.maxRequestHeaderBytes {
                return .badRequest("HTTP headers exceed maximum size")
            }
            return .incomplete
        }
        guard range.lowerBound <= Self.maxRequestHeaderBytes else {
            return .badRequest("HTTP headers exceed maximum size")
        }
        guard let headStr = String(data: data[..<range.lowerBound], encoding: .utf8) else {
            return .badRequest("malformed UTF-8 HTTP headers")
        }

        let lines = headStr.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return .badRequest("empty HTTP request line") }
        let parts = requestLine.split(separator: " ")
        guard parts.count >= 2 else { return .badRequest("malformed HTTP request line") }

        var contentLength = 0
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                if key == "content-length" {
                    let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    guard let parsedLen = Int(val), parsedLen >= 0 else {
                        return .badRequest("invalid Content-Length header")
                    }
                    if parsedLen > Self.maxRequestBodyBytes {
                        return .payloadTooLarge
                    }
                    contentLength = parsedLen
                }
            }
        }

        let bodyStart = range.upperBound
        let available = data.count - bodyStart
        guard available >= contentLength else { return .incomplete }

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
        return .complete(HttpRequest(method: String(parts[0]), path: cleanPath, query: query, body: body))
    }

    private func dispatch(_ req: HttpRequest, reply: @escaping (Data) -> Void) {
        switch (req.method, req.path) {
        case ("GET", "/health"):
            reply(handleHealth())
        case ("GET", "/snapshot"):
            reply(handleSnapshot(req.query))
        case ("GET", "/screenshot"):
            reply(handleScreenshot(req.query))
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

    // MARK: - Objective-C Exception-Safe Main Thread Bridge

    /// Runs `work` on the main queue inside an `autoreleasepool` and Objective-C `@try/@catch`
    /// boundary so XCTest `NSException`s return structured HTTP 500 JSON instead of crashing.
    private func runOnMainCatching(_ work: () -> Data) -> Data {
        var response = httpJsonResponse(status: 500, payload: ["error": "internal runner error"])
        DispatchQueue.main.sync {
            autoreleasepool {
                if let exceptionMessage = papz_try_objc({
                    response = work()
                }) {
                    response = self.httpJsonResponse(status: 500, payload: [
                        "error": "XCTest exception: \(exceptionMessage)",
                    ])
                }
            }
        }
        return response
    }

    // MARK: - Target App & Orientation Resolution

    #if canImport(XCTest) && canImport(UIKit)
    private func runnerOwnBundleIds() -> Set<String> {
        var ids = Set<String>()
        if let mainId = Bundle.main.bundleIdentifier, !mainId.isEmpty {
            ids.insert(mainId)
        }
        if let classId = Bundle(for: PapzRunnerServer.self).bundleIdentifier, !classId.isEmpty {
            ids.insert(classId)
        }
        return ids
    }

    private func isIgnoredForegroundCandidate(_ bundleId: String, runnerBundleIds: Set<String>) -> Bool {
        if bundleId.isEmpty || bundleId == Self.defaultSpringboardBundleId {
            return true
        }
        if runnerBundleIds.contains(bundleId) {
            return true
        }
        // Re-signed UI test runners often carry a team-ID suffix (e.g. `*.xctrunner.TEAMID`).
        if bundleId.hasSuffix(".xctrunner") || bundleId.contains(".xctrunner.") {
            return true
        }
        return false
    }

    /// Resolves the true active foreground application without falsely pinning to `.runningBackground`.
    ///
    /// Priority:
    /// 1. Explicit `bundle_id` query/body override
    /// 2. Active iOS 18+ limited-access prompt (`com.apple.ContactsUI.LimitedAccessPromptView`)
    ///    or SpringBoard blocking alert / transient overlay (`SBTransientOverlayWindow` / `NotificationShortLookView`)
    /// 3. Last launched `activeBundleId` ONLY if `.runningForeground` (never SpringBoard)
    /// 4. Runtime foreground discovery via `XCUIDevice.sharedDevice.accessibilityInterface`
    ///    (`activeApplications` / `activeForegroundApplications` -> PID -> bundle ID) with
    ///    on-screen point disambiguation for iPad Split View / Slide Over
    /// 5. SpringBoard fallback
    private func resolveTargetApp(bundleId: String? = nil, respectSystemOverlays: Bool = true) -> XCUIApplication {
        // 1. Explicit caller-selected bundle ID always wins.
        if let explicit = bundleId?.trimmingCharacters(in: .whitespacesAndNewlines), !explicit.isEmpty {
            if explicit != Self.defaultSpringboardBundleId {
                activeBundleId = explicit
            }
            return XCUIApplication(bundleIdentifier: explicit)
        }

        // 2. Check active iOS 18+ limited-access prompt or SpringBoard system alert / transient overlay.
        if respectSystemOverlays {
            let limitedPrompt = XCUIApplication(bundleIdentifier: Self.limitedAccessPromptBundleId)
            if limitedPrompt.state == .runningForeground {
                return limitedPrompt
            }
            let springboard = XCUIApplication(bundleIdentifier: Self.defaultSpringboardBundleId)
            if hasActiveSpringBoardOverlay(springboard) {
                return springboard
            }
        }

        // 3. Reuse tracked activeBundleId ONLY while it is actually foreground (never `.runningBackground`).
        if let active = activeBundleId, !active.isEmpty, active != Self.defaultSpringboardBundleId {
            let app = XCUIApplication(bundleIdentifier: active)
            if app.state == .runningForeground {
                return app
            }
            activeBundleId = nil
        }

        // 4. Discover the real foreground app dynamically (ignoring SpringBoard and the runner itself).
        let ignoredRunners = runnerOwnBundleIds()
        var candidates = papz_active_foreground_bundle_ids().filter {
            !isIgnoredForegroundCandidate($0, runnerBundleIds: ignoredRunners)
        }

        // Disambiguate multi-app iPad layouts (Split View / Slide Over) or recover if activeApplications
        // omitted an active app by probing the foreground element at a safe interior screen point.
        if candidates.isEmpty || candidates.count > 1 {
            let bounds = UIScreen.main.bounds
            let w = bounds.size.width.isFinite ? Double(bounds.size.width) : 0.0
            let h = bounds.size.height.isFinite ? Double(bounds.size.height) : 0.0
            if w > 0.0 && h > 0.0 {
                let probeX = candidates.isEmpty ? (w * 0.5) : (min(w, h) * 0.2)
                let probeY = candidates.isEmpty ? (h * 0.5) : (min(w, h) * 0.2)
                if let probed = papz_foreground_bundle_id_at_point(probeX, probeY),
                   !isIgnoredForegroundCandidate(probed, runnerBundleIds: ignoredRunners) {
                    candidates.removeAll { $0 == probed }
                    candidates.insert(probed, at: 0)
                }
            }
        }

        var unknownStateFallback: (String, XCUIApplication)?
        for candidate in candidates {
            let app = XCUIApplication(bundleIdentifier: candidate)
            let state = app.state
            if state == .runningForeground {
                activeBundleId = candidate
                return app
            }
            if state == .unknown && unknownStateFallback == nil {
                unknownStateFallback = (candidate, app)
            }
        }
        if let (candidate, app) = unknownStateFallback {
            activeBundleId = candidate
            return app
        }

        // 5. Fallback to SpringBoard.
        return XCUIApplication(bundleIdentifier: Self.defaultSpringboardBundleId)
    }

    private func hasActiveSpringBoardOverlay(_ springboard: XCUIApplication) -> Bool {
        if springboard.alerts.firstMatch.exists {
            return true
        }
        if springboard.windows.matching(identifier: "SBTransientOverlayWindow").firstMatch.exists {
            return true
        }
        if springboard.otherElements["SBTransientOverlayWindow"].exists {
            return true
        }
        if springboard.otherElements["NotificationShortLookView"].exists {
            return true
        }
        return false
    }

    private func resolvedBundleId(for app: XCUIApplication, explicit: String? = nil) -> String {
        if let req = explicit?.trimmingCharacters(in: .whitespacesAndNewlines), !req.isEmpty {
            return req
        }
        if let runtimeId = papz_application_bundle_id(app), !runtimeId.isEmpty {
            return runtimeId
        }
        if let tracked = activeBundleId, !tracked.isEmpty {
            return tracked
        }
        return Self.defaultSpringboardBundleId
    }

    private func isWebKitTarget(_ bundleId: String) -> Bool {
        bundleId.hasPrefix(Self.webkitBundlePrefix)
    }

    private struct LogicalScreenMetrics {
        let width: Double
        let height: Double
        let scale: Double
        let orientationName: String
        let interfaceOrientationRaw: Int
    }

    /// Computes logical screen dimensions normalized against `interfaceOrientation` rather than
    /// `UIDevice.current.orientation` (which reports `.faceUp`/`.unknown` when an iPad lies flat)
    /// and swaps transposed native panel bounds on landscape-native iPad displays.
    private func logicalScreenMetrics(for app: XCUIApplication) -> LogicalScreenMetrics {
        let rawBounds = UIScreen.main.bounds
        let rawScale = Double(UIScreen.main.scale)
        let safeScale = (rawScale.isFinite && rawScale > 0.0) ? rawScale : 1.0

        var w = Double(rawBounds.size.width)
        var h = Double(rawBounds.size.height)
        if !w.isFinite || w < 0 { w = 0 }
        if !h.isFinite || h < 0 { h = 0 }

        var ifaceRaw = papz_application_interface_orientation(app)
        var iface = UIInterfaceOrientation(rawValue: ifaceRaw) ?? .unknown

        if iface == .unknown {
            // Fall back to active UIWindowScene orientation if available, then UIDevice orientation.
            for scene in UIApplication.shared.connectedScenes {
                if let windowScene = scene as? UIWindowScene, windowScene.interfaceOrientation != .unknown {
                    iface = windowScene.interfaceOrientation
                    ifaceRaw = iface.rawValue
                    break
                }
            }
        }

        let orientLabel: String
        if iface != .unknown {
            orientLabel = interfaceOrientationName(iface)
            if iface.isPortrait && w > h {
                swap(&w, &h)
            } else if iface.isLandscape && h > w {
                swap(&w, &h)
            }
        } else {
            let devOrient = UIDevice.current.orientation
            orientLabel = deviceOrientationName(devOrient)
            if devOrient.isPortrait && w > h {
                swap(&w, &h)
            } else if devOrient.isLandscape && h > w {
                swap(&w, &h)
            }
        }

        return LogicalScreenMetrics(
            width: w,
            height: h,
            scale: safeScale,
            orientationName: orientLabel,
            interfaceOrientationRaw: ifaceRaw
        )
    }

    /// Anchors logical screen coordinates `(x, y)` to a resolved non-empty window frame rather
    /// than raw `XCUIApplication` root (avoids iPad compatibility-mode scaling and rotation traps).
    private func anchoredCoordinate(in app: XCUIApplication, x: Double, y: Double) -> XCUICoordinate {
        let windows = app.windows.allElementsBoundByIndex
        for win in windows {
            let frame = win.frame
            if frame.origin.x.isFinite && frame.origin.y.isFinite &&
                frame.size.width.isFinite && frame.size.height.isFinite &&
                frame.size.width > 0 && frame.size.height > 0 {
                let localDx = x - Double(frame.origin.x)
                let localDy = y - Double(frame.origin.y)
                return win
                    .coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0))
                    .withOffset(CGVector(dx: localDx, dy: localDy))
            }
        }
        return app
            .coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0))
            .withOffset(CGVector(dx: x, dy: y))
    }
    #endif

    /// Resolves the raw hardware product identifier (e.g. `"iPad7,6"`, `"iPhone16,1"`) via
    /// `uname(2)`, falling back to `SIMULATOR_MODEL_IDENTIFIER` on iOS Simulator hosts and
    /// finally to `fallback` (typically `UIDevice.current.model`) if unavailable.
    private func hardwareModelIdentifier(fallback: String? = nil) -> String? {
        var rawMachine: String?
        #if canImport(Darwin)
        var systemInfo = utsname()
        if uname(&systemInfo) == 0 {
            let decoded = withUnsafeBytes(of: &systemInfo.machine) { rawBuf -> String in
                let bytes = rawBuf.prefix { $0 != 0 }
                return String(decoding: bytes, as: UTF8.self)
            }
            let trimmed = decoded.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                rawMachine = trimmed
            }
        }
        #endif

        let simModel = ProcessInfo.processInfo.environment["SIMULATOR_MODEL_IDENTIFIER"]?
            .trimmingCharacters(in: .whitespacesAndNewlines)

        if let machine = rawMachine {
            if machine == "x86_64" || machine == "arm64" || machine == "i386" {
                if let simModel = simModel, !simModel.isEmpty {
                    return simModel
                }
                return fallback ?? machine
            }
            return machine
        }

        if let simModel = simModel, !simModel.isEmpty {
            return simModel
        }
        return fallback
    }

    // MARK: - Core Control Endpoints

    private func handleHealth() -> Data {
        var capabilities = [
            "snapshot_bounded",
            "screenshot_optimized",
            "screenshot_if_hash_304",
            "vimage_downscale",
            "double_tap",
            "long_press",
            "drag",
            "pinch",
            "hide_keyboard",
            "app_lifecycle",
            "voice_tts",
            "voice_stt",
            "objc_exception_guard",
            "clipboard_nonblocking",
            "visible_first_ax",
        ]
        if papz_ax_snapshot_limits_active() {
            capabilities.append("ax_depth_cap")
        }
        let heicSupported = supportsHardwareHeicEncoding()
        if heicSupported {
            capabilities.append("hardware_heic_encode")
        }
        let availMemMb = availableMemoryMegabytes()
        let totalRamMb = ProcessInfo.processInfo.physicalMemory / (1024 * 1024)
        let deviceTier = totalRamMb <= 2500 ? "low_ram_2gb" : (totalRamMb <= 4500 ? "mid_ram_4gb" : "high_ram_6gb_plus")

        var payload: [String: Any] = [
            "ok": true,
            "service": "papz-ios-runner",
            "version": "0.2.2",
            "hardware_hevc_encode": heicSupported,
            "device_tier": deviceTier,
            "capabilities": capabilities,
        ]
        if let avail = availMemMb {
            payload["available_memory_mb"] = avail
        }
        if let active = activeBundleId {
            payload["bundle_id"] = active
        }

        #if canImport(XCTest) && canImport(UIKit)
        return runOnMainCatching {
            let app = self.resolveTargetApp(respectSystemOverlays: false)
            let metrics = self.logicalScreenMetrics(for: app)
            let device = UIDevice.current
            let marketingModel = device.model
            let hwModel = self.hardwareModelIdentifier(fallback: marketingModel) ?? marketingModel
            payload["bundle_id"] = self.resolvedBundleId(for: app)
            payload["screen_width"] = Int(metrics.width.rounded())
            payload["screen_height"] = Int(metrics.height.rounded())
            payload["scale_factor"] = metrics.scale
            payload["os_version"] = device.systemVersion
            payload["device_model"] = hwModel
            payload["product_type"] = hwModel
            payload["marketing_model"] = marketingModel
            payload["orientation"] = metrics.orientationName
            return self.httpJsonResponse(status: 200, payload: payload)
        }
        #elseif canImport(UIKit)
        return runOnMainCatching {
            let bounds = UIScreen.main.bounds
            let device = UIDevice.current
            let marketingModel = device.model
            let hwModel = self.hardwareModelIdentifier(fallback: marketingModel) ?? marketingModel
            let w = bounds.width.isFinite ? Double(bounds.width) : 0.0
            let h = bounds.height.isFinite ? Double(bounds.height) : 0.0
            let scale = UIScreen.main.scale.isFinite ? Double(UIScreen.main.scale) : 1.0
            payload["screen_width"] = Int(w.rounded())
            payload["screen_height"] = Int(h.rounded())
            payload["scale_factor"] = scale
            payload["os_version"] = device.systemVersion
            payload["device_model"] = hwModel
            payload["product_type"] = hwModel
            payload["marketing_model"] = marketingModel
            payload["orientation"] = self.deviceOrientationName(device.orientation)
            return self.httpJsonResponse(status: 200, payload: payload)
        }
        #else
        if let hwModel = hardwareModelIdentifier() {
            payload["device_model"] = hwModel
            payload["product_type"] = hwModel
        }
        return httpJsonResponse(status: 200, payload: payload)
        #endif
    }

    private func handleSnapshot(_ query: [String: String]) -> Data {
        #if canImport(XCTest) && canImport(UIKit)
        let requestedBundle = query["bundle_id"]
        let maxDepth = Int(query["max_depth"] ?? "") ?? defaultSnapshotMaxDepth
        let maxNodes = Int(query["max_nodes"] ?? "") ?? defaultSnapshotMaxNodes
        let maxChildren = Int(query["max_children"] ?? "") ?? defaultSnapshotMaxChildren
        let depthCap = max(4, min(maxDepth, 128))
        let nodeCap = max(32, min(maxNodes, 4000))
        let childCap = max(8, min(maxChildren, 512))

        return runOnMainCatching {
            // 1. Apply per-request depth/children caps in XCAXClient_iOS before testmanagerd walks the tree.
            papz_set_ax_snapshot_limits(depthCap, childCap)
            defer {
                papz_set_ax_snapshot_limits(self.defaultSnapshotMaxDepth, self.defaultSnapshotMaxChildren)
            }

            let app = self.resolveTargetApp(bundleId: requestedBundle)
            let metrics = self.logicalScreenMetrics(for: app)
            let viewport = CGRect(x: 0, y: 0, width: metrics.width, height: metrics.height)
            let effectiveBundle = self.resolvedBundleId(for: app, explicit: requestedBundle)

            // 2. Capture snapshot and fail cleanly with HTTP 500 instead of silently returning empty root.
            let rootSnap: XCUIElementSnapshot
            do {
                rootSnap = try app.snapshot()
            } catch {
                return self.httpJsonResponse(status: 500, payload: [
                    "error": "snapshot failed for \(effectiveBundle): \(error.localizedDescription)",
                ])
            }

            // 3. Serialize bounded tree with visible-first child prioritization, per-node
            //    autorelease pools, and finite-rect validation.
            var remainingBudget = nodeCap
            let snapDict = self.serializeSnapshot(
                rootSnap,
                depth: 0,
                maxDepth: depthCap,
                maxChildren: childCap,
                viewport: viewport,
                remainingNodes: &remainingBudget
            )
            let result: [String: Any] = [
                "bundle_id": effectiveBundle,
                "screen_width": Int(metrics.width.rounded()),
                "screen_height": Int(metrics.height.rounded()),
                "scale_factor": metrics.scale,
                "interface_orientation": metrics.orientationName,
                "root": snapDict,
            ]
            return self.httpJsonResponse(status: 200, payload: result)
        }
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest snapshot requires an iOS UI test target"])
        #endif
    }

    private func availableMemoryMegabytes() -> Int? {
        #if canImport(Darwin)
        if #available(iOS 13.0, *) {
            return Int(os_proc_available_memory() / (1024 * 1024))
        }
        #endif
        return nil
    }

    private func supportsHardwareHeicEncoding() -> Bool {
        #if canImport(ImageIO)
        if let types = CGImageDestinationCopyTypeIdentifiers() as? [String] {
            return types.contains("public.heic")
        }
        #endif
        return false
    }

    /// Captures the screen with optional on-device `vImageScale_ARGB8888` downscaling, hardware
    /// `CGImageDestination` JPEG/HEIC/PNG encoding, 64-bit FNV-1a `if_hash` `304 Not Modified`
    /// short-circuiting, and live `os_proc_available_memory()` Jetsam headroom protection for
    /// 2 GiB A10 iPads. Bare `GET /screenshot` preserves exact legacy full-resolution PNG output.
    private func handleScreenshot(_ query: [String: String]) -> Data {
        #if canImport(XCTest) && canImport(UIKit)
        let requestedFmt = (query["format"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let requestedMaxDim = Int(query["max_dim"] ?? "") ?? 0
        let requestedQuality = Int(query["quality"] ?? "") ?? 82
        let ifHash = query["if_hash"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        // Preserve exact legacy bare `GET /screenshot` behavior when no optimization params are passed.
        if requestedFmt.isEmpty && requestedMaxDim <= 0 && (ifHash == nil || ifHash!.isEmpty) {
            return runOnMainCatching {
                let pngData: Data = autoreleasepool {
                    XCUIScreen.main.screenshot().pngRepresentation
                }
                guard !pngData.isEmpty else {
                    return self.httpJsonResponse(status: 500, payload: ["error": "screenshot capture returned empty PNG"])
                }
                return self.httpBinaryResponse(status: 200, contentType: "image/png", body: pngData)
            }
        }

        return runOnMainCatching {
            // 1. Live Jetsam guard: on 2 GiB A10 iPads with <180 MiB remaining, cap max_dim <= 768
            //    and prefer low-RAM JPEG encoding to avoid Jetsam OOM kills.
            let availMb = self.availableMemoryMegabytes()
            let tightMemory = (availMb ?? 512) < 180
            var effectiveMaxDim = requestedMaxDim > 0 ? max(64, min(requestedMaxDim, 4096)) : 0
            var effectiveFmt = requestedFmt.isEmpty ? "png" : requestedFmt
            if tightMemory {
                if effectiveMaxDim == 0 || effectiveMaxDim > 768 {
                    effectiveMaxDim = 768
                }
                if effectiveFmt == "heic" {
                    effectiveFmt = "jpeg"
                }
            }
            let qualityFloat = Double(max(40, min(100, requestedQuality))) / 100.0

            // 2. Capture CGImage inside autoreleasepool (avoids retaining multi-MB UIImage backing stores).
            guard let cgImage: CGImage = autoreleasepool(invoking: {
                XCUIScreen.main.screenshot().image.cgImage
            }) else {
                return self.httpJsonResponse(status: 500, payload: ["error": "screenshot capture returned nil CGImage"])
            }

            // 3. Fast sampled 64-bit FNV-1a hash directly from CGImage pixel provider (~0.4 ms)
            //    so unchanged frames short-circuit with HTTP 304 Not Modified before scaling/encoding.
            let frameHash = self.computeCgImageHash64Hex(cgImage)
            if let expected = ifHash, !expected.isEmpty, expected == frameHash {
                return self.httpEmptyResponse(status: 304, extraHeaders: [
                    ("X-Papz-Frame-Hash", frameHash),
                    ("X-Papz-Width", "\(cgImage.width)"),
                    ("X-Papz-Height", "\(cgImage.height)"),
                ])
            }

            // 4. Scale on-device via Accelerate vImageScale_ARGB8888 (exact 1:1 pixels, avoiding
            //    UIGraphicsImageRenderer's Retina scale-factor trap and minimizing peak RAM).
            let targetImage: CGImage = autoreleasepool {
                self.downscaleCgImageIfNeeded(cgImage, maxDim: effectiveMaxDim) ?? cgImage
            }
            let outW = targetImage.width
            let outH = targetImage.height

            // 5. Hardware-accelerated ImageIO encode (JPEG / HEIC / PNG).
            let encoded: (Data, String)? = autoreleasepool {
                self.encodeCgImage(targetImage, format: effectiveFmt, quality: qualityFloat)
            }
            guard let (body, contentType) = encoded, !body.isEmpty else {
                return self.httpJsonResponse(status: 500, payload: ["error": "screenshot encoding failed"])
            }

            var headers: [(String, String)] = [
                ("X-Papz-Frame-Hash", frameHash),
                ("X-Papz-Width", "\(outW)"),
                ("X-Papz-Height", "\(outH)"),
            ]
            if let avail = availMb {
                headers.append(("X-Papz-Available-Memory-Mb", "\(avail)"))
            }
            return self.httpBinaryResponse(status: 200, contentType: contentType, body: body, extraHeaders: headers)
        }
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCUIScreen screenshot requires an iOS UI test target"])
        #endif
    }

    #if canImport(CoreGraphics)
    private func computeCgImageHash64Hex(_ cgImage: CGImage) -> String {
        let w = cgImage.width
        let h = cgImage.height
        var hash: UInt64 = 0xcbf29ce484222325
        let prime: UInt64 = 0x100000001b3
        hash = (hash ^ UInt64(w)) &* prime
        hash = (hash ^ UInt64(h)) &* prime

        if let provider = cgImage.dataProvider, let cfData = provider.data {
            let len = CFDataGetLength(cfData)
            if let ptr = CFDataGetBytePtr(cfData), len > 0 {
                let bytesPerRow = max(1, cgImage.bytesPerRow)
                let bpp = max(1, cgImage.bitsPerPixel / 8)
                let rowStep = max(1, h / 48)
                let colStep = max(1, w / 32)
                var y = 0
                while y < h {
                    let rowOff = y * bytesPerRow
                    var x = 0
                    while x < w {
                        let off = rowOff + x * bpp
                        if off + 3 < len {
                            let sample = UInt64(ptr[off])
                                | (UInt64(ptr[off + 1]) << 8)
                                | (UInt64(ptr[off + 2]) << 16)
                                | (UInt64(ptr[off + 3]) << 24)
                            hash = (hash ^ sample) &* prime
                        }
                        x += colStep
                    }
                    y += rowStep
                }
            }
        }
        return String(format: "%016llx", hash)
    }

    private func downscaleCgImageIfNeeded(_ cgImage: CGImage, maxDim: Int) -> CGImage? {
        let srcW = cgImage.width
        let srcH = cgImage.height
        let longest = max(srcW, srcH)
        guard maxDim > 0 && longest > maxDim else { return cgImage }

        let scale = Double(maxDim) / Double(longest)
        let dstW = max(1, Int((Double(srcW) * scale).rounded()))
        let dstH = max(1, Int((Double(srcH) * scale).rounded()))

        #if canImport(Accelerate)
        // Use Accelerate vImageScale_ARGB8888 with an explicit 8-bit sRGB format to avoid
        // UIKit Retina multiplier bloat and minimize peak working memory on 2 GiB iPads.
        var format = vImage_CGImageFormat(
            bitsPerComponent: 8,
            bitsPerPixel: 32,
            colorSpace: Unmanaged.passUnretained(CGColorSpaceCreateDeviceRGB()),
            bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue),
            version: 0,
            decode: nil,
            renderingIntent: .defaultIntent
        )
        var srcBuf = vImage_Buffer()
        let initErr = vImageBuffer_InitWithCGImage(&srcBuf, &format, nil, cgImage, vImage_Flags(kvImageNoFlags))
        if initErr == kvImageNoError {
            defer { free(srcBuf.data) }
            var dstBuf = vImage_Buffer()
            let dstInitErr = vImageBuffer_Init(&dstBuf, vImagePixelCount(dstH), vImagePixelCount(dstW), 32, vImage_Flags(kvImageNoFlags))
            if dstInitErr == kvImageNoError {
                defer { free(dstBuf.data) }
                let scaleErr = vImageScale_ARGB8888(&srcBuf, &dstBuf, nil, vImage_Flags(kvImageHighQualityResampling))
                if scaleErr == kvImageNoError {
                    var createErr: vImage_Error = kvImageNoError
                    if let out = vImageCreateCGImageFromBuffer(
                        &dstBuf,
                        &format,
                        nil,
                        nil,
                        vImage_Flags(kvImageNoFlags),
                        &createErr
                    )?.takeRetainedValue(), createErr == kvImageNoError {
                        return out
                    }
                }
            }
        }
        #endif

        // Fallback CoreGraphics bitmap context at exact 1:1 pixel dimensions.
        guard let ctx = CGContext(
            data: nil,
            width: dstW,
            height: dstH,
            bitsPerComponent: 8,
            bytesPerRow: dstW * 4,
            space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue
        ) else { return nil }
        ctx.interpolationQuality = .high
        ctx.draw(cgImage, in: CGRect(x: 0, y: 0, width: dstW, height: dstH))
        return ctx.makeImage()
    }

    private func encodeCgImage(_ cgImage: CGImage, format: String, quality: Double) -> (Data, String)? {
        #if canImport(ImageIO)
        let (uti, mime): (CFString, String)
        switch format {
        case "jpg", "jpeg":
            uti = "public.jpeg" as CFString
            mime = "image/jpeg"
        case "heic", "heif":
            if supportsHardwareHeicEncoding() {
                uti = "public.heic" as CFString
                mime = "image/heic"
            } else {
                uti = "public.jpeg" as CFString
                mime = "image/jpeg"
            }
        default:
            uti = "public.png" as CFString
            mime = "image/png"
        }

        let mutableData = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(mutableData, uti, 1, nil) else {
            return nil
        }
        var options: [CFString: Any] = [:]
        if mime != "image/png" {
            options[kCGImageDestinationLossyCompressionQuality] = quality
        }
        CGImageDestinationAddImage(dest, cgImage, options as CFDictionary)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return (mutableData as Data, mime)
        #else
        return nil
        #endif
    }
    #endif

    private func handleTap(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let x = finiteDouble(obj["x"]),
              let y = finiteDouble(obj["y"]) else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON with finite {x, y}"])
        }
        #if canImport(XCTest) && canImport(UIKit)
        return runOnMainCatching {
            let app = self.resolveTargetApp()
            let target = self.anchoredCoordinate(in: app, x: x, y: y)
            target.tap()
            return self.httpJsonResponse(status: 200, payload: ["ok": true])
        }
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest tap requires an iOS UI test target"])
        #endif
    }

    private func handleDoubleTap(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let x = finiteDouble(obj["x"]),
              let y = finiteDouble(obj["y"]) else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON with finite {x, y}"])
        }
        #if canImport(XCTest) && canImport(UIKit)
        return runOnMainCatching {
            let app = self.resolveTargetApp()
            let target = self.anchoredCoordinate(in: app, x: x, y: y)
            target.doubleTap()
            return self.httpJsonResponse(status: 200, payload: ["ok": true])
        }
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest double_tap requires an iOS UI test target"])
        #endif
    }

    private func handleLongPress(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let x = finiteDouble(obj["x"]),
              let y = finiteDouble(obj["y"]) else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON with finite {x, y, duration_ms?}"])
        }
        let durationMs = finiteDouble(obj["duration_ms"]) ?? 800.0
        #if canImport(XCTest) && canImport(UIKit)
        return runOnMainCatching {
            let app = self.resolveTargetApp()
            let target = self.anchoredCoordinate(in: app, x: x, y: y)
            target.press(forDuration: max(0.25, min(durationMs / 1000.0, 5.0)))
            return self.httpJsonResponse(status: 200, payload: ["ok": true])
        }
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest long_press requires an iOS UI test target"])
        #endif
    }

    private func handleDrag(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let x1 = finiteDouble(obj["x1"]),
              let y1 = finiteDouble(obj["y1"]),
              let x2 = finiteDouble(obj["x2"]),
              let y2 = finiteDouble(obj["y2"]) else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON with finite {x1, y1, x2, y2}"])
        }
        let rawDurationMs = finiteDouble(obj["duration_ms"]) ?? 500.0
        let durationMs = max(100.0, min(rawDurationMs, 10_000.0))
        #if canImport(XCTest) && canImport(UIKit)
        return runOnMainCatching {
            let app = self.resolveTargetApp()
            let start = self.anchoredCoordinate(in: app, x: x1, y: y1)
            let end = self.anchoredCoordinate(in: app, x: x2, y: y2)
            let dist = hypot(x2 - x1, y2 - y1)
            let secs = max(durationMs / 1000.0, 0.1)
            let rawVel = dist / secs
            let clampedVel = max(50.0, min(rawVel, Self.maxDragVelocityPtPerSec))
            let velocity = XCUIGestureVelocity(rawValue: CGFloat(clampedVel))
            start.press(forDuration: 0.35, thenDragTo: end, withVelocity: velocity, thenHoldForDuration: 0.05)
            return self.httpJsonResponse(status: 200, payload: ["ok": true])
        }
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest drag requires an iOS UI test target"])
        #endif
    }

    private func handlePinch(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let rawScale = finiteDouble(obj["scale"]),
              rawScale > 0.0 else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {x?, y?, scale (>0), velocity?}"])
        }
        let scale = max(0.1, min(rawScale, 10.0))
        let defaultVelocity = scale < 1.0 ? -1.0 : 1.0
        let rawVelocity = finiteDouble(obj["velocity"]) ?? defaultVelocity
        let velocity = max(-10.0, min(rawVelocity == 0.0 ? defaultVelocity : rawVelocity, 10.0))
        let hasX = obj["x"] != nil
        let hasY = obj["y"] != nil
        let xOpt = finiteDouble(obj["x"])
        let yOpt = finiteDouble(obj["y"])
        if (hasX && xOpt == nil) || (hasY && yOpt == nil) {
            return httpJsonResponse(status: 400, payload: ["error": "pinch {x, y} must be finite numbers"])
        }

        #if canImport(XCTest) && canImport(UIKit)
        return runOnMainCatching {
            let app = self.resolveTargetApp()
            let metrics = self.logicalScreenMetrics(for: app)

            // 1. Honor explicit {x, y} coordinates via 2-finger XCPointerEventPath synthesis first.
            if let cx = xOpt, let cy = yOpt {
                if papz_perform_two_finger_pinch(cx, cy, scale, velocity, metrics.interfaceOrientationRaw) {
                    return self.httpJsonResponse(status: 200, payload: ["ok": true])
                }
                // 2. Public XCTest fallback: anchor pinch to the scrollView or window containing (cx, cy).
                let point = CGPoint(x: cx, y: cy)
                if let scrollTarget = self.findContainingElement(in: app.scrollViews, point: point) {
                    scrollTarget.pinch(withScale: CGFloat(scale), velocity: CGFloat(velocity))
                    return self.httpJsonResponse(status: 200, payload: ["ok": true])
                }
                if let winTarget = self.findContainingElement(in: app.windows, point: point) {
                    winTarget.pinch(withScale: CGFloat(scale), velocity: CGFloat(velocity))
                    return self.httpJsonResponse(status: 200, payload: ["ok": true])
                }
            }

            // 3. Default center pinch anchored to active window when available.
            if let win = app.windows.allElementsBoundByIndex.first(where: {
                $0.frame.size.width.isFinite && $0.frame.size.height.isFinite &&
                $0.frame.size.width > 0 && $0.frame.size.height > 0
            }) {
                win.pinch(withScale: CGFloat(scale), velocity: CGFloat(velocity))
            } else {
                app.pinch(withScale: CGFloat(scale), velocity: CGFloat(velocity))
            }
            return self.httpJsonResponse(status: 200, payload: ["ok": true])
        }
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest pinch requires an iOS UI test target"])
        #endif
    }

    private func handleSwipe(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let x1 = finiteDouble(obj["x1"]),
              let y1 = finiteDouble(obj["y1"]),
              let x2 = finiteDouble(obj["x2"]),
              let y2 = finiteDouble(obj["y2"]) else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON with finite {x1, y1, x2, y2}"])
        }
        let rawDurationMs = finiteDouble(obj["duration_ms"]) ?? 300.0
        let durationMs = max(50.0, min(rawDurationMs, 5_000.0))

        #if canImport(XCTest) && canImport(UIKit)
        return runOnMainCatching {
            let app = self.resolveTargetApp()
            let dx = x2 - x1
            let dy = y2 - y1
            let rawDist = hypot(dx, dy)

            // Enforce UIKit minimum pan gesture threshold (20pt) when a directional swipe is too short.
            var targetX2 = x2
            var targetY2 = y2
            var effectiveDist = rawDist
            if rawDist > 0.0 && rawDist < Self.minSwipeDistancePt {
                let scale = Self.minSwipeDistancePt / rawDist
                targetX2 = x1 + dx * scale
                targetY2 = y1 + dy * scale
                effectiveDist = Self.minSwipeDistancePt
            }

            let start = self.anchoredCoordinate(in: app, x: x1, y: y1)
            let end = self.anchoredCoordinate(in: app, x: targetX2, y: targetY2)
            let secs = max(durationMs / 1000.0, 0.05)
            let clampedVel = max(50.0, min(effectiveDist / secs, Self.maxSwipeVelocityPtPerSec))
            let velocity = XCUIGestureVelocity(rawValue: CGFloat(clampedVel))
            start.press(forDuration: 0.02, thenDragTo: end, withVelocity: velocity, thenHoldForDuration: 0.0)
            return self.httpJsonResponse(status: 200, payload: ["ok": true])
        }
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
        #if canImport(XCTest) && canImport(UIKit)
        return runOnMainCatching {
            let app = self.resolveTargetApp()
            let focused = app.descendants(matching: .any)
                .matching(NSPredicate(format: "hasKeyboardFocus == true"))
                .firstMatch
            let target: XCUIElement = focused.exists ? focused : app

            if clear {
                self.clearTextElement(target)
            }
            if !text.isEmpty {
                target.typeText(text)
            }
            return self.httpJsonResponse(status: 200, payload: ["ok": true])
        }
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest typeText requires an iOS UI test target"])
        #endif
    }

    private func handleHideKeyboard() -> Data {
        #if canImport(XCTest) && canImport(UIKit)
        return runOnMainCatching {
            let app = self.resolveTargetApp()

            // 1. Check whether any keyboard key/button is actually visible & hittable (minimized
            // iPad floating keyboards can still report `app.keyboards.count > 0`).
            guard self.isKeyboardHittable(in: app) else {
                return self.httpJsonResponse(status: 200, payload: ["ok": true])
            }

            // 2. Try standard keyboard and accessory toolbar dismiss controls first.
            let candidateKeyboardButtons = ["Hide keyboard", "Dismiss", "Done"]
            for label in candidateKeyboardButtons {
                let btn = app.keyboards.buttons[label]
                if btn.exists && btn.isHittable {
                    btn.tap()
                    return self.httpJsonResponse(status: 200, payload: ["ok": true])
                }
            }
            let candidateToolbarButtons = ["Done", "Dismiss", "Hide", "OK"]
            for label in candidateToolbarButtons {
                let btn = app.toolbars.buttons[label]
                if btn.exists && btn.isHittable {
                    btn.tap()
                    return self.httpJsonResponse(status: 200, payload: ["ok": true])
                }
            }

            // 3. iPad fallback: tap the bottom-right dismiss key/button on the software keyboard.
            if UIDevice.current.userInterfaceIdiom == .pad {
                let keyboard = app.keyboards.firstMatch
                let buttons = keyboard.buttons.allElementsBoundByIndex
                if let dismissBtn = buttons.last(where: { $0.exists && $0.isHittable }) {
                    dismissBtn.tap()
                    if !self.isKeyboardHittable(in: app) {
                        return self.httpJsonResponse(status: 200, payload: ["ok": true])
                    }
                }
                let keys = keyboard.keys.allElementsBoundByIndex
                if let dismissKey = keys.last(where: { $0.exists && $0.isHittable }) {
                    dismissKey.tap()
                    if !self.isKeyboardHittable(in: app) {
                        return self.httpJsonResponse(status: 200, payload: ["ok": true])
                    }
                }
            }

            // 4. Final Escape fallback for hardware/software keyboards.
            app.typeText(XCUIKeyboardKey.escape.rawValue)
            return self.httpJsonResponse(status: 200, payload: ["ok": true])
        }
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest hide_keyboard requires an iOS UI test target"])
        #endif
    }

    private func handleKey(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let key = obj["key"] as? String else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {key}"])
        }
        #if canImport(XCTest) && canImport(UIKit)
        return runOnMainCatching {
            let app = self.resolveTargetApp()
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
                self.performBackNavigation(in: app)
            case "lock":
                let lockSel = NSSelectorFromString("pressLockButton")
                if XCUIDevice.shared.responds(to: lockSel) {
                    _ = XCUIDevice.shared.perform(lockSel)
                }
            case "wake":
                // Activating the foreground target (or SpringBoard) wakes the display AND
                // dismisses passcode-free Lock Screens on both Home-button iPads and modern
                // Face ID devices, whereas `XCUIDevice.press(.home)` alone stalls on
                // "Press home to open" on iPadOS 17+.
                let wakeBundle = self.activeBundleId ?? Self.defaultSpringboardBundleId
                XCUIApplication(bundleIdentifier: wakeBundle).activate()
            default:
                break
            }
            return self.httpJsonResponse(status: 200, payload: ["ok": true])
        }
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest key press requires an iOS UI test target"])
        #endif
    }

    private func handleAlert(_ body: Data) -> Data {
        guard let obj = decodeJsonObject(body),
              let action = obj["action"] as? String else {
            return httpJsonResponse(status: 400, payload: ["error": "expected JSON {action}"])
        }
        let buttonLabel = (obj["button_label"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)

        #if canImport(XCTest) && canImport(UIKit)
        return runOnMainCatching {
            // 1. Inspect SpringBoard alerts/sheets, iOS 18+ limited-access prompt, then foreground app.
            let springboard = XCUIApplication(bundleIdentifier: Self.defaultSpringboardBundleId)
            let limitedPrompt = XCUIApplication(bundleIdentifier: Self.limitedAccessPromptBundleId)
            let app = self.resolveTargetApp(respectSystemOverlays: false)

            var activeAlert: XCUIElement? = self.findActiveAlertOrSheet(in: springboard)
            if activeAlert == nil && limitedPrompt.state == .runningForeground {
                activeAlert = self.findActiveAlertOrSheet(in: limitedPrompt) ?? limitedPrompt
            }
            if activeAlert == nil {
                activeAlert = self.findActiveAlertOrSheet(in: app)
            }

            guard let alert = activeAlert, alert.exists else {
                return self.httpJsonResponse(status: 200, payload: ["handled": false])
            }

            let title = alert.label
            // Use live allElementsBoundByIndex to avoid snapshot-order bugs (e.g. iOS 17.5 location prompt).
            let allButtons = alert.buttons.allElementsBoundByIndex.filter { $0.exists }
            let targetButton: XCUIElement?

            if let label = buttonLabel, !label.isEmpty {
                targetButton = allButtons.first(where: { $0.label == label })
                    ?? allButtons.first(where: { $0.label.caseInsensitiveCompare(label) == .orderedSame })
                    ?? alert.buttons[label]
            } else {
                // Skip non-dismissing iOS 17.5+ "Precise: On/Off" location toggles when auto-selecting.
                let actionButtons = allButtons.filter {
                    !$0.label.localizedCaseInsensitiveContains("Precise:")
                }
                let pool = actionButtons.isEmpty ? allButtons : actionButtons
                if action.lowercased() == "dismiss" {
                    targetButton = pool.first
                } else {
                    targetButton = pool.last
                }
            }

            if let btn = targetButton, btn.exists {
                let tapped = btn.label
                btn.tap()
                return self.httpJsonResponse(status: 200, payload: [
                    "handled": true,
                    "title": title,
                    "button": tapped,
                ])
            }
            return self.httpJsonResponse(status: 200, payload: ["handled": false])
        }
        #else
        return httpJsonResponse(status: 501, payload: ["error": "XCTest alert handling requires an iOS UI test target"])
        #endif
    }

    private func handleGetClipboard() -> Data {
        #if canImport(UIKit)
        // 1. Check `hasStrings` first (does not trigger the iOS 16+ "Allow Paste" prompt).
        var hasStrings = false
        let probeError = DispatchQueue.main.sync { () -> String? in
            var err: String?
            autoreleasepool {
                err = papz_try_objc {
                    hasStrings = UIPasteboard.general.hasStrings
                }
            }
            return err
        }
        if let err = probeError {
            return httpJsonResponse(status: 500, payload: ["error": "clipboard probe exception: \(err)"])
        }
        if !hasStrings {
            return httpJsonResponse(status: 200, payload: ["text": ""])
        }

        // 2. Read `UIPasteboard.general.string` on a background queue while pumping the main RunLoop
        // so the iOS 16–26+ "Allow Paste" system alert can present and be accepted without deadlocking.
        let lock = NSLock()
        var done = false
        var clipText = ""
        var readException: String?

        DispatchQueue.global(qos: .userInitiated).async {
            autoreleasepool {
                var value = ""
                let exc = papz_try_objc {
                    value = UIPasteboard.general.string ?? ""
                }
                lock.lock()
                clipText = value
                readException = exc
                done = true
                lock.unlock()
            }
        }

        let deadline = Date(timeIntervalSinceNow: 15.0)
        #if canImport(XCTest)
        var lastAlertCheck = Date.distantPast
        #endif
        var completed = false

        DispatchQueue.main.sync {
            while Date() < deadline {
                lock.lock()
                let isDone = done
                lock.unlock()
                if isDone {
                    completed = true
                    break
                }

                // Pump main RunLoop briefly so UIKit can render/present the system paste alert.
                autoreleasepool {
                    _ = RunLoop.current.run(mode: .default, before: Date(timeIntervalSinceNow: 0.08))
                }

                #if canImport(XCTest)
                if Date().timeIntervalSince(lastAlertCheck) >= 0.8 {
                    lastAlertCheck = Date()
                    autoreleasepool {
                        _ = papz_try_objc {
                            let springboard = XCUIApplication(bundleIdentifier: Self.defaultSpringboardBundleId)
                            let alert = springboard.alerts.firstMatch
                            if alert.exists {
                                let allowBtn = alert.buttons["Allow Paste"]
                                if allowBtn.exists && allowBtn.isHittable {
                                    allowBtn.tap()
                                }
                            }
                        }
                    }
                }
                #endif
            }
        }

        lock.lock()
        let finalDone = completed || done
        let finalText = clipText
        let finalExc = readException
        lock.unlock()

        if let exc = finalExc {
            return httpJsonResponse(status: 500, payload: ["error": "clipboard read exception: \(exc)"])
        }
        guard finalDone else {
            return httpJsonResponse(status: 504, payload: [
                "error": "clipboard read timed out waiting for iOS paste confirmation",
            ])
        }
        return httpJsonResponse(status: 200, payload: ["text": finalText])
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
        return runOnMainCatching {
            UIPasteboard.general.string = text
            return self.httpJsonResponse(status: 200, payload: ["ok": true])
        }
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
        let targetDevice: UIDeviceOrientation
        let expectedInterface: UIInterfaceOrientation
        switch orientation.lowercased() {
        case "portrait":
            targetDevice = .portrait
            expectedInterface = .portrait
        case "portrait_upside_down":
            targetDevice = .portraitUpsideDown
            expectedInterface = .portraitUpsideDown
        case "landscape_left":
            // UIDeviceOrientation.landscapeLeft corresponds to UIInterfaceOrientation.landscapeRight.
            targetDevice = .landscapeLeft
            expectedInterface = .landscapeRight
        case "landscape_right":
            targetDevice = .landscapeRight
            expectedInterface = .landscapeLeft
        default:
            return httpJsonResponse(status: 400, payload: [
                "error": "unsupported orientation '\(orientation)'; expected portrait, portrait_upside_down, landscape_left, or landscape_right",
            ])
        }

        return runOnMainCatching {
            let app = self.resolveTargetApp(respectSystemOverlays: false)
            let bundleId = self.resolvedBundleId(for: app)
            XCUIDevice.shared.orientation = targetDevice

            // Wait briefly for interfaceOrientation and rotated element frames to settle
            // (skip quiescence settle wait for WebKit targets).
            if !self.isWebKitTarget(bundleId) {
                let deadline = Date(timeIntervalSinceNow: 2.0)
                while Date() < deadline {
                    let currentRaw = papz_application_interface_orientation(app)
                    if currentRaw == expectedInterface.rawValue {
                        break
                    }
                    _ = RunLoop.current.run(mode: .default, before: Date(timeIntervalSinceNow: 0.1))
                }
                // Post-rotation animation settle cool-off so touches are not dropped on iPad.
                _ = RunLoop.current.run(mode: .default, before: Date(timeIntervalSinceNow: 0.35))
            }

            return self.httpJsonResponse(status: 200, payload: ["ok": true])
        }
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
        #if canImport(XCTest) && canImport(UIKit)
        return runOnMainCatching {
            let app = XCUIApplication(bundleIdentifier: trimmed)
            app.activate()
            self.activeBundleId = trimmed
            return self.httpJsonResponse(status: 200, payload: ["ok": true, "bundle_id": trimmed])
        }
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
        #if canImport(XCTest) && canImport(UIKit)
        return runOnMainCatching {
            let app = XCUIApplication(bundleIdentifier: trimmed)
            app.terminate()
            if self.activeBundleId == trimmed {
                self.activeBundleId = nil
            }
            return self.httpJsonResponse(status: 200, payload: ["ok": true, "bundle_id": trimmed])
        }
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
        #if canImport(XCTest) && canImport(UIKit)
        if #available(iOS 16.4, *) {
            return runOnMainCatching {
                XCUIDevice.shared.system.open(url)
                return self.httpJsonResponse(status: 200, payload: ["ok": true, "url": rawUrl])
            }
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
        let rate = finiteDouble(obj["rate"]).map(Float.init)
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
                if let conf = stt.confidence, conf.isFinite {
                    payload["confidence"] = Double(conf)
                }
                reply(self.httpJsonResponse(status: 200, payload: payload))
            case .failure(let err):
                reply(self.httpJsonResponse(status: 500, payload: ["error": err.localizedDescription]))
            }
        }
    }

    // MARK: - Element Interaction & Alert Helpers

    #if canImport(XCTest) && canImport(UIKit)
    private func findContainingElement(in query: XCUIElementQuery, point: CGPoint) -> XCUIElement? {
        var best: XCUIElement?
        var bestArea = Double.greatestFiniteMagnitude
        for elem in query.allElementsBoundByIndex {
            let f = elem.frame
            guard f.origin.x.isFinite && f.origin.y.isFinite &&
                  f.size.width.isFinite && f.size.height.isFinite &&
                  f.size.width > 0 && f.size.height > 0 else {
                continue
            }
            if f.contains(point) {
                let area = Double(f.size.width * f.size.height)
                if area < bestArea {
                    bestArea = area
                    best = elem
                }
            }
        }
        return best
    }

    private func findActiveAlertOrSheet(in app: XCUIApplication) -> XCUIElement? {
        let alert = app.alerts.firstMatch
        if alert.exists {
            return alert
        }
        let sheets = app.sheets.allElementsBoundByIndex
        if sheets.isEmpty {
            return nil
        }
        // On iPad, skip popover sheets backed by `PopoverDismissRegion` so popovers are not
        // misidentified as modal alerts.
        let isPad = UIDevice.current.userInterfaceIdiom == .pad
        let hasPopoverDismiss = isPad && app.otherElements["PopoverDismissRegion"].exists
        for sheet in sheets {
            guard sheet.exists else { continue }
            if isPad && (hasPopoverDismiss || sheet.otherElements["PopoverDismissRegion"].exists) {
                continue
            }
            return sheet
        }
        return nil
    }

    private func clearTextElement(_ target: XCUIElement) {
        let placeholder = target.placeholderValue ?? ""
        for attempt in 0..<3 {
            guard let existing = target.value as? String, !existing.isEmpty else {
                return
            }
            // Empty iOS text fields often expose `placeholderValue` as their `value`.
            if !placeholder.isEmpty && existing == placeholder {
                return
            }

            if attempt == 0 {
                // Pass 1: chunked backspace + forward-delete based on UTF-16 length (no 256-char cap).
                let totalChars = min(existing.utf16.count + 4, 4096)
                var remaining = totalChars
                while remaining > 0 {
                    let chunk = min(remaining, 128)
                    let deletes = String(repeating: "\u{0008}\u{007F}", count: chunk)
                    target.typeText(deletes)
                    remaining -= chunk
                }
            } else {
                // Fallback passes: triple-tap to select all text in the field, then delete.
                if target.exists && target.isHittable {
                    target.tap(withNumberOfTaps: 3, numberOfTouches: 1)
                }
                target.typeText(XCUIKeyboardKey.delete.rawValue)
            }
        }
    }

    private func isKeyboardHittable(in app: XCUIApplication) -> Bool {
        let keyboard = app.keyboards.firstMatch
        guard keyboard.exists else { return false }
        if keyboard.keys.allElementsBoundByIndex.contains(where: { $0.exists && $0.isHittable }) {
            return true
        }
        if keyboard.buttons.allElementsBoundByIndex.contains(where: { $0.exists && $0.isHittable }) {
            return true
        }
        return false
    }

    private func performBackNavigation(in app: XCUIApplication) {
        let navButtons = app.navigationBars.buttons.allElementsBoundByIndex
        if let backBtn = navButtons.first(where: {
            $0.exists && $0.isHittable &&
            ($0.identifier == "Back" || $0.label.localizedCaseInsensitiveContains("Back"))
        }) {
            backBtn.tap()
            return
        }
        if let firstHittable = navButtons.first(where: { $0.exists && $0.isHittable }) {
            firstHittable.tap()
        }
    }
    #endif

    // MARK: - Snapshot & HTTP Helpers

    #if canImport(UIKit)
    private func interfaceOrientationName(_ orientation: UIInterfaceOrientation) -> String {
        switch orientation {
        case .portrait: return "portrait"
        case .portraitUpsideDown: return "portrait_upside_down"
        case .landscapeLeft: return "landscape_left"
        case .landscapeRight: return "landscape_right"
        default: return "unknown"
        }
    }

    private func deviceOrientationName(_ orientation: UIDeviceOrientation) -> String {
        switch orientation {
        case .portrait: return "portrait"
        case .portraitUpsideDown: return "portrait_upside_down"
        case .landscapeLeft: return "landscape_left"
        case .landscapeRight: return "landscape_right"
        default: return "unknown"
        }
    }
    #endif

    #if canImport(XCTest) && canImport(UIKit)
    private struct SanitizedFrame {
        let x: Double
        let y: Double
        let width: Double
        let height: Double
        let isNonEmpty: Bool
    }

    private func sanitizeFrame(_ rect: CGRect) -> SanitizedFrame {
        let x = Double(rect.origin.x)
        let y = Double(rect.origin.y)
        let w = Double(rect.size.width)
        let h = Double(rect.size.height)
        guard x.isFinite, y.isFinite, w.isFinite, h.isFinite, w >= 0.0, h >= 0.0 else {
            return SanitizedFrame(x: -1.0, y: -1.0, width: 0.0, height: 0.0, isNonEmpty: false)
        }
        return SanitizedFrame(x: x, y: y, width: w, height: h, isNonEmpty: w > 0.0 && h > 0.0)
    }

    private func isTappableElementType(_ type: XCUIElement.ElementType, hasSemanticText: Bool) -> Bool {
        switch type {
        case .button, .textField, .secureTextField, .searchField, .textView,
             .switch, .checkBox, .radioButton, .cell, .link, .tab, .slider,
             .stepper, .key, .menuItem, .popUpButton, .menuButton, .toggle:
            return true
        case .image, .icon:
            return hasSemanticText
        default:
            return false
        }
    }

    private func serializeSnapshot(
        _ snap: XCUIElementSnapshot,
        depth: Int,
        maxDepth: Int,
        maxChildren: Int,
        viewport: CGRect,
        remainingNodes: inout Int
    ) -> [String: Any] {
        remainingNodes = max(0, remainingNodes - 1)
        let rawChildren = snap.children
        // Prioritize on-screen visible cells ahead of off-screen rows in long UITableView /
        // UICollectionView / ScrollView containers before capping to maxChildren or node budget.
        let orderedChildren: [XCUIElementSnapshot]
        if rawChildren.count > 1 && (
            rawChildren.count > maxChildren ||
            rawChildren.count > remainingNodes ||
            snap.elementType == .table ||
            snap.elementType == .collectionView ||
            snap.elementType == .scrollView
        ) {
            let prioritized = papz_prioritize_visible_children(rawChildren as NSArray, viewport, maxChildren)
            orderedChildren = prioritized as? [XCUIElementSnapshot] ?? rawChildren
        } else {
            orderedChildren = rawChildren
        }
        var serializedChildren: [[String: Any]] = []
        if depth < maxDepth && remainingNodes > 0 {
            serializedChildren.reserveCapacity(min(orderedChildren.count, remainingNodes))
            for child in orderedChildren {
                if remainingNodes <= 0 { break }
                // Drain transient Obj-C snapshots/strings per child to prevent Jetsam OOM on 2 GiB iPads.
                let childDict: [String: Any] = autoreleasepool {
                    self.serializeSnapshot(
                        child,
                        depth: depth + 1,
                        maxDepth: maxDepth,
                        maxChildren: maxChildren,
                        viewport: viewport,
                        remainingNodes: &remainingNodes
                    )
                }
                serializedChildren.append(childDict)
            }
        }

        let safeFrame = sanitizeFrame(snap.frame)
        let elementRect = CGRect(x: safeFrame.x, y: safeFrame.y, width: safeFrame.width, height: safeFrame.height)
        let intersectsViewport = safeFrame.isNonEmpty && (viewport.isEmpty || viewport.intersects(elementRect))

        let snapObj = snap as AnyObject
        var cachedVisible = papz_snapshot_cached_bool_attribute(snapObj, "XC_kAXXCAttributeIsVisible")
        if cachedVisible < 0 {
            cachedVisible = papz_snapshot_cached_bool_attribute(snapObj, "isVisible")
        }
        var cachedHittable = papz_snapshot_cached_bool_attribute(snapObj, "XC_kAXXCAttributeIsHittable")
        if cachedHittable < 0 {
            cachedHittable = papz_snapshot_cached_bool_attribute(snapObj, "isHittable")
        }

        // Only mark leaf elements invisible on empty/off-screen frames so containers with visible
        // descendants are never pruned prematurely by `crates/papz-mobile-ios/src/xctest.rs`.
        let isVisible: Bool
        if cachedVisible == 0 {
            isVisible = false
        } else if rawChildren.isEmpty && !intersectsViewport {
            isVisible = false
        } else {
            isVisible = true
        }

        // Never alias `hittable` directly to `snap.isEnabled`; combine visibility, viewport bounds,
        // cached AX signal, and element interactivity safely without per-node remote hit-test IPC.
        let hasSemanticText = !snap.label.isEmpty || !snap.identifier.isEmpty || !snap.title.isEmpty
        let isHittable: Bool
        if cachedHittable >= 0 {
            isHittable = (cachedHittable == 1) && isVisible && intersectsViewport && snap.isEnabled
        } else {
            isHittable = isVisible && intersectsViewport && snap.isEnabled &&
                isTappableElementType(snap.elementType, hasSemanticText: hasSemanticText)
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
            "hittable": isHittable,
            "visible": isVisible,
            "frame": [
                "x": safeFrame.x,
                "y": safeFrame.y,
                "width": safeFrame.width,
                "height": safeFrame.height,
            ],
            "children": serializedChildren,
        ]
        if let val = snap.value as? String {
            node["value"] = val
        } else if let num = snap.value as? NSNumber {
            let d = num.doubleValue
            if d.isFinite {
                node["value"] = num
            }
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
        case .toggle: return "XCUIElementTypeToggle"
        case .checkBox: return "XCUIElementTypeCheckBox"
        case .radioButton: return "XCUIElementTypeRadioButton"
        case .image: return "XCUIElementTypeImage"
        case .icon: return "XCUIElementTypeIcon"
        case .table: return "XCUIElementTypeTable"
        case .collectionView: return "XCUIElementTypeCollectionView"
        case .scrollView: return "XCUIElementTypeScrollView"
        case .cell: return "XCUIElementTypeCell"
        case .link: return "XCUIElementTypeLink"
        case .tab: return "XCUIElementTypeTab"
        case .slider: return "XCUIElementTypeSlider"
        case .stepper: return "XCUIElementTypeStepper"
        case .alert: return "XCUIElementTypeAlert"
        case .sheet: return "XCUIElementTypeSheet"
        case .keyboard: return "XCUIElementTypeKeyboard"
        case .key: return "XCUIElementTypeKey"
        case .navigationBar: return "XCUIElementTypeNavigationBar"
        case .toolbar: return "XCUIElementTypeToolbar"
        default: return "XCUIElementTypeOther"
        }
    }
    #endif

    private func finiteDouble(_ value: Any?) -> Double? {
        guard let raw = value else { return nil }
        if raw is Bool { return nil }
        if let d = raw as? Double {
            return d.isFinite ? d : nil
        }
        if let n = raw as? NSNumber {
            let d = n.doubleValue
            return d.isFinite ? d : nil
        }
        return nil
    }

    private func decodeJsonObject(_ data: Data) -> [String: Any]? {
        (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    private func httpJsonResponse(status: Int, payload: [String: Any]) -> Data {
        var body = Data("{}".utf8)
        let exc = papz_try_objc {
            if JSONSerialization.isValidJSONObject(payload),
               let encoded = try? JSONSerialization.data(withJSONObject: payload) {
                body = encoded
            }
        }
        if let exc = exc {
            let safeExc = exc.replacingOccurrences(of: "\"", with: "'")
            let fallback = "{\"error\":\"JSON encoding exception: \(safeExc)\"}"
            body = Data(fallback.utf8)
            return httpBinaryResponse(status: 500, contentType: "application/json", body: body)
        }
        return httpBinaryResponse(status: status, contentType: "application/json", body: body)
    }

    private func httpEmptyResponse(status: Int, extraHeaders: [(String, String)] = []) -> Data {
        let reason: String
        switch status {
        case 204: reason = "No Content"
        case 304: reason = "Not Modified"
        default: reason = "OK"
        }
        var header = "HTTP/1.1 \(status) \(reason)\r\n"
        for (k, v) in extraHeaders {
            header += "\(k): \(v)\r\n"
        }
        header += "Content-Length: 0\r\nConnection: close\r\n\r\n"
        return Data(header.utf8)
    }

    private func httpBinaryResponse(
        status: Int,
        contentType: String,
        body: Data,
        extraHeaders: [(String, String)] = []
    ) -> Data {
        let reason: String
        switch status {
        case 200: reason = "OK"
        case 304: reason = "Not Modified"
        case 400: reason = "Bad Request"
        case 404: reason = "Not Found"
        case 408: reason = "Request Timeout"
        case 413: reason = "Payload Too Large"
        case 501: reason = "Not Implemented"
        case 504: reason = "Gateway Timeout"
        default: reason = "Internal Server Error"
        }
        var header = "HTTP/1.1 \(status) \(reason)\r\n" +
            "Content-Type: \(contentType)\r\n" +
            "Content-Length: \(body.count)\r\n"
        for (k, v) in extraHeaders {
            header += "\(k): \(v)\r\n"
        }
        header += "Connection: close\r\n\r\n"
        var out = Data(header.utf8)
        out.append(body)
        return out
    }
}
