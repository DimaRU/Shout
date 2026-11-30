//
//  CancellationTests.swift
//  Shout
//

import Foundation
import Socket
import XCTest
@testable import Shout

/// Like `TimeoutTests`, these need no SSH server: a local listener accepts the TCP connection and never sends a banner, so
/// the handshake blocks until it is cancelled. The 5 s session timeout only keeps a broken cancellation from hanging the
/// run: each test checks it ended well before that.
class CancellationTests: XCTestCase {

    private func makeSilentListener() throws -> Socket {
        let listener = try Socket.create()

        try listener.listen(on: 0, maxBacklogSize: 4)

        return listener
    }

    func testCancelInterruptsABlockingCallFromAnotherThread() throws {
        let listener = try makeSilentListener()
        defer { listener.close() }

        let ssh = try SSH(sessionTimeout: 5000)
        let done = DispatchSemaphore(value: 0)
        var failure: Error?

        Thread.detachNewThread {
            do {
                try ssh.open(host: "127.0.0.1", port: listener.listeningPort, timeout: 2000)
            } catch {
                failure = error
            }

            done.signal()
        }

        // The handshake is waiting for the banner: nothing would wake it up
        XCTAssertEqual(done.wait(timeout: .now() + .milliseconds(300)), .timedOut)

        ssh.cancel()

        XCTAssertEqual(done.wait(timeout: .now() + .seconds(2)), .success, "cancel() didn't interrupt the handshake")
        XCTAssertNotNil(failure)
        XCTAssertTrue(ssh.isCancelled)

        // Calling it again does nothing
        ssh.cancel()
    }

    @available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
    func testCancellingTheTaskInterruptsTheHandshake() async throws {
        let listener = try makeSilentListener()
        defer { listener.close() }

        let port = listener.listeningPort
        let task = Task {
            try await SSH.connect(host: "127.0.0.1", port: port, timeout: 2000, sessionTimeout: 5000)
        }

        try await Task.sleep(nanoseconds: 300_000_000)

        let start = Date()

        task.cancel()

        do {
            _ = try await task.value
            XCTFail("the handshake succeeded against a server that never answers")
        } catch is CancellationError {
            XCTAssertLessThan(Date().timeIntervalSince(start), 2)
        } catch {
            XCTFail("expected CancellationError, got \(error)")
        }
    }

    @available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
    func testPerformDoesNotStartWorkOnACancelledSession() async throws {
        let ssh = try SSH(sessionTimeout: 0)
        var ran = false

        ssh.cancel()

        do {
            try await ssh.perform { _ in ran = true }
            XCTFail("perform ran on a cancelled session")
        } catch is CancellationError {
            XCTAssertFalse(ran)
        }
    }

    @available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
    func testPerformPassesResultsAndErrorsThrough() async throws {
        let ssh = try SSH(sessionTimeout: 0)

        let value = try await ssh.perform { _ in 42 }
        XCTAssertEqual(value, 42)

        struct Failure: Error {}

        do {
            try await ssh.perform { _ in throw Failure() }
            XCTFail("the error was lost")
        } catch is Failure {
        }

        XCTAssertFalse(ssh.isCancelled)
    }
}
