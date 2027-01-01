import XCTest
import PapzIosRunner

/// XCTest UI Testing entry point launched via `xcodebuild test-without-building` or
/// Linux/Windows `pymobiledevice3` / CoreDevice `testmanagerd` sessions.
final class PapzRunnerEntry: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = true
    }

    func testRunPapzServer() throws {
        let envPort = ProcessInfo.processInfo.environment["PAPZ_RUNNER_PORT"]
        let port = envPort.flatMap(UInt16.init) ?? PapzRunnerServer.defaultPort
        let server = PapzRunnerServer(port: port)
        try server.start()
        RunLoop.current.run()
    }
}
