//
//  SSH.swift
//  Shout
//
//  Created by Jake Heiser on 3/4/18.
//

import Foundation
import Socket
#if os(Linux)
import Glibc
#endif

/// Manages an SSH session
public class SSH {
    
    public enum PtyType: String {
        case vanilla
        case vt100
        case vt102
        case vt220
        case ansi
        case xterm
    }
    
    /// Connects to a remote server and opens an SSH session
    ///
    /// - Parameters:
    ///   - host: the host to connect to
    ///   - port: the port to connect to; default 22
    ///   - username: the username to login with
    ///   - authMethod: the authentication method to use while logging in
    ///   - execution: the block executed with the open, authenticated SSH session
    /// - Throws: SSHError if the session fails at any point
    public static func connect(host: String, port: Int32 = 22, username: String, authMethod: SSHAuthMethod, execution: (_ ssh: SSH) throws -> ()) throws {
        let ssh = try SSH(host: host, port: port)
        try ssh.authenticate(username: username, authMethod: authMethod)
        try execution(ssh)
    }
    
    let session: Session
    private let sock: Socket
    private let canceller: Canceller
    
    public var ptyType: PtyType? = nil

    /// Longest time, in milliseconds, a blocking call (handshake, authentication, command, transfer) waits for the server
    /// before failing with `SSHError.Kind.errorTimeout`; 0 waits forever.
    ///
    /// It is libssh2's session timeout: it bounds each wait for the server, not a whole call, so a command that keeps
    /// writing output is never cut short, but one that stays silent longer than this fails. Set it around the calls to
    /// bound (an authentication) and back to 0 for long silent commands. After a timeout the session may be out of step
    /// with the server: discard it.
    public var sessionTimeout: UInt {
        get {
            return UInt(max(0, session.timeout))
        }
        set(newValue) {
            session.timeout = Int(newValue)
        }
    }
    
    /// Creates a new SSH session
    ///
    /// - Parameters:
    ///   - host: the host to connect to
    ///   - port: the port to connect to; default 22
    ///   - timeout: timeout to use (in msec); default 0
    ///   - sessionTimeout: longest time (in msec) a blocking call, the handshake included, waits for the server; default 0,
    ///     wait forever. See `sessionTimeout`.
    /// - Throws: SSHError if the SSH session couldn't be created
    public convenience init(host: String, port: Int32 = 22, timeout: UInt = 0, sessionTimeout: UInt = 0) throws {
        try self.init(sessionTimeout: sessionTimeout)
        try open(host: host, port: port, timeout: timeout)
    }

    /// Creates the socket and the session, not connected yet
    init(sessionTimeout: UInt) throws {
        self.sock = try Socket.create()
        self.session = try Session()
        self.canceller = Canceller(socket: sock)
        
        session.blocking = 1
        session.timeout = Int(sessionTimeout)
    }

    /// Connects the socket and runs the SSH handshake
    func open(host: String, port: Int32, timeout: UInt) throws {
        try sock.connect(to: host, port: port, timeout: timeout)
        try session.handshake(over: sock)
    }

    /// Connects to a remote server and opens an SSH session, like `init(host:port:timeout:sessionTimeout:)`, in a way the
    /// calling task can cancel: cancelling it interrupts the handshake (see `perform(_:)`).
    ///
    /// The TCP connect itself is only bounded by `timeout`: a connection that isn't established yet can't be interrupted.
    ///
    /// - Throws: `CancellationError` if the task was cancelled, SSHError if the session couldn't be created
    @available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
    public static func connect(host: String, port: Int32 = 22, timeout: UInt = 0, sessionTimeout: UInt = 0) async throws -> SSH {
        let ssh = try SSH(sessionTimeout: sessionTimeout)

        try await ssh.perform { try $0.open(host: host, port: port, timeout: timeout) }

        return ssh
    }

    /// Whether `cancel()` was called. A cancelled session can't be used any more.
    public var isCancelled: Bool {
        return canceller.isCancelled
    }

    /// Interrupts the blocking call running on this session, from any thread, and makes every later call fail.
    ///
    /// libssh2 can't be interrupted, so this shuts the socket down (it isn't closed, so its descriptor can't be reused under
    /// the running call): the call waiting for the server wakes up and fails as if the server had gone away. The session is
    /// unusable afterwards; discard it. Calling it again does nothing.
    public func cancel() {
        canceller.cancel()
    }

    /// Runs blocking work on this session (authentication, commands, transfers) so that the calling task can cancel it.
    ///
    /// The work runs on its own thread, not on the Swift concurrency pool, which it would otherwise block. When the task is
    /// cancelled, `cancel()` interrupts the call in progress and this throws `CancellationError`, whatever error the call
    /// itself ended with. A task already cancelled doesn't start the work.
    ///
    /// - Parameter body: the blocking work, given this session
    /// - Returns: what `body` returns
    /// - Throws: `CancellationError` if the task was cancelled, otherwise what `body` throws
    @available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
    public func perform<T>(_ body: @escaping (SSH) throws -> T) async throws -> T {
        if Task.isCancelled {
            cancel()
        }

        if isCancelled {
            throw CancellationError()
        }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<T, Error>) in
                let thread = Thread {
                    let result = Result { try body(self) }

                    if self.isCancelled {
                        continuation.resume(throwing: CancellationError())
                    } else {
                        continuation.resume(with: result)
                    }
                }

                thread.name = "Shout.SSH.perform"
                thread.start()
            }
        } onCancel: { [canceller] in
            canceller.cancel()
        }
    }
    
    /// Authenticate the session using a public/private key pair
    ///
    /// - Parameters:
    ///   - username: the username to login with
    ///   - privateKey: the path to the private key
    ///   - publicKey: the path to the public key; defaults to private key path + ".pub"
    ///   - passphrase: the passphrase encrypting the key; defaults to nil
    /// - Throws: SSHError if authentication fails
    public func authenticate(username: String, privateKey: String, publicKey: String? = nil, passphrase: String? = nil) throws {
        let key = SSHKey(privateKey: privateKey, publicKey: publicKey, passphrase: passphrase)
        try authenticate(username: username, authMethod: key)
    }
    
    /// Authenticate the session using a password
    ///
    /// - Parameters:
    ///   - username: the username to login with
    ///   - password: the user's password
    /// - Throws: SSHError if authentication fails
    public func authenticate(username: String, password: String) throws {
        try authenticate(username: username, authMethod: SSHPassword(password))
    }
    
    /// Authenticate the session using the SSH agent
    ///
    /// - Parameter username: the username to login with
    /// - Throws: SSHError if authentication fails
    public func authenticateByAgent(username: String) throws {
        try authenticate(username: username, authMethod: SSHAgent())
    }
    
    /// Authenticate the session using the given authentication method
    ///
    /// - Parameters:
    ///   - username: the username to login with
    ///   - authMethod: the authentication method to use
    /// - Throws: SSHError if authentication fails
    public func authenticate(username: String, authMethod: SSHAuthMethod) throws {
        try authMethod.authenticate(ssh: self, username: username)
    }
    
    
    /// Execute a command on the remote server
    ///
    /// - Parameters:
    ///   - command: the command to execute
    ///   - silent: whether or not to execute the command silently; defaults to false
    /// - Returns: exit code of the command
    /// - Throws: SSHError if the command couldn't be executed
    @discardableResult
    public func execute(_ command: String, silent: Bool = false) throws -> Int32 {
        return try execute(command, output: { (output) in
            if silent == false {
                print(output, terminator: "")
                fflush(stdout)
            }
        })
    }
    
    /// Execute a command on the remote server and capture the output
    ///
    /// - Parameter command: the command to execute
    /// - Returns: a tuple with the exit code of the command and the output of the command
    /// - Throws: SSHError if the command couldn't be executed
    public func capture(_ command: String) throws -> (status: Int32, output: String) {
        var ongoing = ""
        let status = try execute(command) { (output) in
            ongoing += output
        }
        return (status, ongoing)
    }
    
    /// Execute a command on the remote server
    ///
    /// - Parameters:
    ///   - command: the command to execute
    ///   - output: block handler called every time a chunk of command output is received
    /// - Returns: exit code of the command
    /// - Throws: SSHError if the command couldn't be executed
    public func execute(_ command: String, output: ((_ output: String) -> ())) throws -> Int32 {
        let channel = try session.openCommandChannel()
        
        if let ptyType = ptyType {
            try channel.requestPty(type: ptyType.rawValue)
        }
        
        try channel.exec(command: command)
        
        var dataLeft = true
        while dataLeft {
            switch channel.readData() {
            case .data(let data):
                guard let str = String(data: data, encoding: .utf8) else {
                    throw SSHError.genericError("SSH failed to create string using UTF8 encoding")
                }
                output(str)
            case .done:
                dataLeft = false
            case .eagain:
                break
            case .error(let error):
                throw error
            }
        }
        
        try channel.close()
        
        return channel.exitStatus()
    }

    /// Upload a file from the local device to the remote server
    ///
    /// - Parameters:
    ///   - localURL: the path to the existing file on the local device
    ///   - remotePath: the location on the remote server whether the file should be uploaded to
    ///   - permissions: the file permissions to create the new file with; defaults to FilePermissions.default
    /// - Throws: SSHError if local file can't be read or upload fails
    @discardableResult
    public func sendFile(localURL: URL, remotePath: String, permissions: FilePermissions = .default) throws -> Int32 {
        guard let resources = try? localURL.resourceValues(forKeys: [.fileSizeKey]),
            let fileSize = resources.fileSize,
            let inputStream = InputStream(url: localURL) else {
                throw SSHError.genericError("couldn't open file at \(localURL)")
        }
        
        let channel = try session.openSCPChannel(fileSize: Int64(fileSize), remotePath: remotePath, permissions: permissions)
        
        inputStream.open()
        defer { inputStream.close() }
        
        let bufferSize = Int(Channel.packetDefaultSize)
        var buffer = Data(capacity: bufferSize)
        
        while inputStream.hasBytesAvailable {
            let bytesRead: Int  = try buffer.withUnsafeMutableBytes {
                guard let pointer = $0.bindMemory(to: UInt8.self).baseAddress else {
                   throw SSHError.genericError("SSH write failed to bind buffer memory")
                }
                return inputStream.read(pointer, maxLength: bufferSize)
            }
            
            if bytesRead == 0 { break }
            
            var bytesSent = 0
            while bytesSent < bytesRead {
                let chunk = bytesSent == 0 ? buffer : buffer.advanced(by: bytesSent)
                switch channel.write(data: chunk, length: bytesRead - bytesSent) {
                case .written(let count):
                    bytesSent += count
                case .eagain:
                    break
                case .error(let error):
                    throw error
                }
            }
        }
        
        try channel.sendEOF()
        try channel.waitEOF()
        try channel.close()
        try channel.waitClosed()
        
        return channel.exitStatus()
    }
    
    /// Open an SFTP session with the remote server
    ///
    /// - Returns: the opened SFTP session
    /// - Throws: SSHError if an SFTP session could not be opened
    public func openSftp() throws -> SFTP {
        return try session.openSftp()
    }
    
}

/// The part of a session another thread may touch: the cancelled flag and the socket to shut down.
///
/// The descriptor is read when cancelling, not kept: connecting can replace the socket's descriptor, and shutting down a
/// stale one would hit whatever reused that number.
private final class Canceller: @unchecked Sendable {
    private let lock = NSLock()
    private let socket: Socket
    private var cancelled = false

    init(socket: Socket) {
        self.socket = socket
    }

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }

        return cancelled
    }

    func cancel() {
        lock.lock()
        let alreadyCancelled = cancelled
        cancelled = true
        lock.unlock()

        if alreadyCancelled == false {
            _ = shutdown(socket.socketfd, Int32(SHUT_RDWR))
        }
    }
}
