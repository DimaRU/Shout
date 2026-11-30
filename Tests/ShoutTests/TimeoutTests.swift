//
//  TimeoutTests.swift
//  Shout
//

import Foundation
import Socket
import XCTest
@testable import Shout

/// These tests need no SSH server: a local listener accepts the TCP connection (the kernel does it, nobody calls accept)
/// and never sends a banner, like a guest whose sshd is still starting.
class TimeoutTests: XCTestCase {

    func testSessionTimeoutBoundsTheHandshake() throws {
        let listener = try Socket.create()
        defer { listener.close() }

        try listener.listen(on: 0, maxBacklogSize: 4)

        let start = Date()

        XCTAssertThrowsError(try SSH(host: "127.0.0.1", port: listener.listeningPort, timeout: 2000, sessionTimeout: 500)) { error in
            XCTAssertEqual((error as? SSHError)?.kind, .errorTimeout, "\(error)")
        }

        let elapsed = Date().timeIntervalSince(start)

        XCTAssertGreaterThanOrEqual(elapsed, 0.4)
        XCTAssertLessThan(elapsed, 5)
    }

    func testSessionTimeoutIsSettable() throws {
        let session = try Session()

        XCTAssertEqual(session.timeout, 0)

        session.timeout = 1500
        XCTAssertEqual(session.timeout, 1500)

        session.timeout = 0
        XCTAssertEqual(session.timeout, 0)
    }
}
