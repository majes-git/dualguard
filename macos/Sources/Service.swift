import Foundation

// The protocol of the privileged service, see internal/ipc.

struct Request: Encodable {
    var command: String
    var name: String?
    var code: String?
    var profile: String?
    var file: String?
    var allow: Bool?
    var network: String?
    var mode: String?
    var key: Data?
    var keyKind: String?
    var device: String?
    var signature: Data?
    var credential: Data?
    var authData: Data?
    var after: Int64?
    var password: String?
    var archive: Data?
    var lang = language

    enum CodingKeys: String, CodingKey {
        case command, name, code, profile, file, allow, network, mode, key, device, signature, credential, after, password, archive, lang
        case authData = "auth_data"
        case keyKind = "key_kind"
    }
}

struct ServiceError: Decodable, Error, Equatable {
    var code: String
    var message: String
    var retryAfter: Int?
    /// The administrator does not allow this second factor.
    var forbidden: Bool?

    enum CodingKeys: String, CodingKey {
        case code, message, forbidden
        case retryAfter = "retry_after"
    }

    static let notRunning = ServiceError(code: "not_running", message: "", retryAfter: nil)
}

struct LogEntry: Decodable, Equatable {
    var id: Int64
    var time: Int64
    var profile: String
    var level: String?
    var text: String
}

struct Details: Decodable, Equatable {
    var name: String
    var endpoint: String?
    var publicKey: String
    var serverKeys: [String]
    var connected: Int64?
    var disconnected: Int64?

    enum CodingKeys: String, CodingKey {
        case name, endpoint, connected, disconnected
        case publicKey = "public_key"
        case serverKeys = "server_keys"
    }
}

struct Network: Decodable, Equatable {
    var id: String
    var name: String
}

enum OnDemandChoice: Hashable { case off, foreign, selected }

/// The profile that connects by itself, see ipc.OnDemand.
struct OnDemand: Decodable, Equatable {
    var profile: String?
    var network: Network?
    var known: Bool?
    var mode: String?
    var selected: Bool?
    var trusted: Bool?
    var due: Int64?
}

struct Status: Decodable, Equatable {
    var onDemand: OnDemand?
    var state: String
    var active: String?
    var profiles: [String]
    var wireguard: [String]?
    var details: [Details]?
    var lastLog: Int64?
    var notice: ServiceError?
    var loginURL: String?
    var server: String?
    var addresses: [String]?
    var routes: [String]?
    var dns: [String]?
    var dnsDomains: [String]?
    var keyExchange: String?
    var expires: Int64?
    var register: Bool?
    var biometrics: [String]?
    var keys: [String]?
    var lastHandshake: Int64?
    var rx: UInt64
    var tx: UInt64

    enum CodingKeys: String, CodingKey {
        case state, active, profiles, wireguard, details, notice, server, addresses, routes, dns, expires, register, biometrics, keys, rx, tx
        case dnsDomains = "dns_domains"
        case keyExchange = "key_exchange"
        case onDemand = "on_demand"
        case loginURL = "login_url"
        case lastLog = "last_log"
        case lastHandshake = "last_handshake"
    }
}

struct Response: Decodable {
    var error: ServiceError?
    var status: Status?
    var profile: String?
    var url: String?
    var ignored: [String]?
    var message: Data?
    var credentials: [Data]?
    var log: [LogEntry]?
    var names: [String]?
    var skipped: Int?
    var archive: Data?
}

enum Service {
    static let socketPath = "/var/run/dualguard.sock"

    /// Sends one request and waits for the response. Blocks the thread.
    static func call(_ request: Request) throws -> Response {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ServiceError.notRunning }
        defer { close(fd) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: 120, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: socketPath.utf8) }
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connected == 0 else { throw ServiceError.notRunning }

        var data = try JSONEncoder().encode(request)
        data.append(10)
        var sent = 0
        while sent < data.count {
            let n = data.withUnsafeBytes { write(fd, $0.baseAddress! + sent, data.count - sent) }
            guard n > 0 else { throw ServiceError.notRunning }
            sent += n
        }
        var answer = Data()
        var buffer = [UInt8](repeating: 0, count: 65536)
        while true {
            let n = read(fd, &buffer, buffer.count)
            guard n >= 0 else { throw ServiceError.notRunning }
            if n == 0 { break }
            answer.append(contentsOf: buffer[0..<n])
        }
        guard !answer.isEmpty else { throw ServiceError.notRunning }
        return try JSONDecoder().decode(Response.self, from: answer)
    }
}
