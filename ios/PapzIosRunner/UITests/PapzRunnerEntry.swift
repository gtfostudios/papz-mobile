import Foundation
import XCTest
import PapzIosRunner

/// XCTest UI Testing entry point launched via `xcodebuild test-without-building` or
/// Linux/Windows `pymobiledevice3` / CoreDevice `testmanagerd` sessions.
final class PapzRunnerEntry: XCTestCase {
    private var server: PapzRunnerServer?
    private var keepRunning = true

    private func extendExecutionTimeAllowance() {
        #if canImport(XCTest) && os(iOS)
        if #available(iOS 14.0, *) {
            // Override XCTest's default 10-minute timeout so unattended runner sessions stay alive.
            executionTimeAllowance = 60 * 60 * 24
        }
        #endif
    }

    override func setUpWithError() throws {
        continueAfterFailure = true
        extendExecutionTimeAllowance()

        // 1. Disable automatic Xcode diagnostic screenshots/recordings and remote query evaluation
        // to conserve RAM on 2 GiB A10 iPads.
        PapzRunnerServer.configureRunnerDefaults()

        // 2. Prevent XCTest from halting execution when non-fatal assertions or external
        // control interrupts occur.
        PapzRunnerServer.disableHaltOnControl(for: self)
    }

    override func tearDownWithError() throws {
        keepRunning = false
        server?.stop()
        server = nil
    }

    override func record(_ issue: XCTIssue) {
        // Log non-fatal XCTest issues instead of terminating the long-running HTTP companion.
        NSLog("[PapzIosRunner] Suppressed XCTIssue: %@", issue.compactDescription)
    }

    func testRunPapzServer() throws {
        extendExecutionTimeAllowance()

        let envPort = ProcessInfo.processInfo.environment["PAPZ_RUNNER_PORT"]
        let port = envPort.flatMap(UInt16.init) ?? PapzRunnerServer.defaultPort
        let runnerServer = PapzRunnerServer(port: port)
        try runnerServer.start()
        self.server = runnerServer

        // Keep-alive loop draining autorelease pools periodically so idle memory stays flat.
        while keepRunning {
            autoreleasepool {
                _ = RunLoop.current.run(mode: .default, before: Date(timeIntervalSinceNow: 1.0))
            }
        }
    }
}
