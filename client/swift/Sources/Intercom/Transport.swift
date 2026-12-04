import Foundation

public protocol Transport: Sendable {
    func post(origin: URL, path: String, body: JSON) async throws -> JSON
    func cancel()
}
public final class HTTPTransport: NSObject, Transport, URLSessionTaskDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var session: URLSession?
    public override init() { super.init() }
    private func current() -> URLSession {
        lock.lock(); defer { lock.unlock() }
        if let session { return session }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 35; config.timeoutIntervalForResource = 40
        config.urlCache = nil; config.httpCookieStorage = nil
        let created = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        session = created; return created
    }
    public func post(origin: URL, path: String, body: JSON) async throws -> JSON {
        guard let url = URL(string: path, relativeTo: origin)?.absoluteURL else { throw IntercomError.invalidProtocol("Invalid URL") }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"; request.httpBody = try body.canonicalData()
        request.setValue("application/json", forHTTPHeaderField: "Content-Type"); request.setValue("4", forHTTPHeaderField: "X-Intercom-Request")
        do {
            // Enforce admission while streaming, not after allocating an unbounded response.
            let (bytes, response) = try await current().bytes(for: request)
            guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else { throw IntercomError.unavailable(acceptanceUnconfirmed: true) }
            var result = Data()
            for try await byte in bytes {
                guard result.count < 12 * 1024 * 1024 else { throw IntercomError.invalidProtocol("Response size limit") }; result.append(byte)
            }
            return try JSON.parse(result)
        } catch is CancellationError { throw CancellationError() }
        catch { throw IntercomError.unavailable(acceptanceUnconfirmed: true) }
    }
    public func cancel() {
        lock.lock(); let previous = session; session = nil; lock.unlock()
        previous?.invalidateAndCancel()
    }
    public func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) { completionHandler(nil) }
    deinit { session?.invalidateAndCancel() }
}

actor LANSession {
    let transport: any Transport
    private let gate = SerialGate()
    private var id: String?
    private var expires: Int64 = 0, sequence: Int64 = 0, responseSequence: Int64 = 0
    init(_ transport: any Transport) { self.transport = transport }
    func connect(_ profile: JSON, key: WireCrypto.SigningKey) async throws {
        try await gate.acquire(); defer { Task { await gate.release() } }
        try await handshake(profile, key: key)
    }
    func reset() async {
        transport.cancel()
        do { try await gate.acquire(); id = nil; await gate.release() } catch {}
    }
    private func handshake(_ p: JSON, key: WireCrypto.SigningKey) async throws {
        let origin = try httpOrigin(p.requireString("origin"), allowHTTP: true), gateway = try p.requireString("gatewayKey"), device = try p.requireString("deviceId")
        let challenge = WireCrypto.base64(try WireCrypto.random(32))
        let hello = try WireCrypto.verified(key: gateway, context: "intercom-v4/handshake-answer", signed: await transport.post(origin: origin,
            path: "/api/v4/session/challenge", body: .obj(["deviceId":.string(device),"challenge":.string(challenge)])))
        try hello.fields(["protocol","suite","transport","sessionId","deviceId","gatewayId","deviceKeyFingerprint","gatewayKeyFingerprint","clientChallenge","serverChallenge","expiresAt"])
        guard try hello.requireInteger("protocol") == 4, try hello.requireString("suite") == "Ed25519", try hello.requireString("transport") == "lan",
            try hello.requireString("deviceId") == device, try hello.requireString("gatewayId") == p.requireString("gatewayId"),
            try hello.requireString("clientChallenge") == challenge, try hello.requireString("deviceKeyFingerprint") == WireCrypto.fingerprint(key.publicKey),
            try hello.requireString("gatewayKeyFingerprint") == WireCrypto.fingerprint(gateway),
            try WireCrypto.decode(hello.requireString("serverChallenge")).count == 32, try hello.requireInteger("expiresAt") > now(),
            try hello.requireInteger("expiresAt") <= now() + 30000 else { throw IntercomError.untrustedGateway }
        let session = try uuid(hello.requireString("sessionId"))
        let ready = try WireCrypto.verified(key: gateway, context: "intercom-v4/session-ready", signed: await transport.post(origin: origin,
            path: "/api/v4/session/confirm", body: .obj(["sessionId":.string(session),"signature":.string(try key.sign(context:"intercom-v4/handshake-confirm", body:hello))])))
        try ready.fields(["protocol","sessionId","expiresAt"])
        guard try ready.requireInteger("protocol") == 4, try ready.requireString("sessionId") == session, try ready.requireInteger("expiresAt") > now(),
            try ready.requireInteger("expiresAt") <= now() + 900000 else { throw IntercomError.untrustedGateway }
        id = session; expires = try ready.requireInteger("expiresAt"); sequence = 0; responseSequence = 0
    }
    func rpc(_ p: JSON, key: WireCrypto.SigningKey, operation: String, body: JSON) async throws -> JSON {
        try await gate.acquire(); defer { Task { await gate.release() } }
        if id == nil || expires - now() < 1000 { try await handshake(p, key: key) }
        let requestID = UUID().uuidString.lowercased(); sequence += 1
        let unsigned: JSON = .obj(["protocol":.integer(4),"sessionId":.string(id!),"sequence":.integer(sequence),
            "requestId":.string(requestID),"operation":.string(operation),"body":body])
        let response: JSON
        do {
            response = try WireCrypto.verified(key: p.requireString("gatewayKey"), context:"intercom-v4/response",
                signed: await transport.post(origin:httpOrigin(p.requireString("origin"), allowHTTP:true), path:"/api/v4/rpc",
                    body:unsigned.setting("signature",.string(try key.sign(context:"intercom-v4/request", body:unsigned)))))
        } catch { id = nil; throw error }
        try response.fields(["protocol","sessionId","sequence","requestId","ok","result","error"])
        guard try response.requireInteger("protocol") == 4, try response.requireString("sessionId") == id, try response.requireString("requestId") == requestID,
            try response.requireInteger("sequence") > responseSequence else { throw IntercomError.untrustedGateway }
        responseSequence = try response.requireInteger("sequence")
        guard response["ok"]?.bool == true, let result = response["result"] else { throw try operationError(response["error"]) }
        return result
    }
}
func operationError(_ value: JSON?) throws -> IntercomError {
    guard let value else { return .invalidProtocol("Missing signed error") }
    try value.fields(["code","message","acceptance","retry"])
    guard ["rejected","unconfirmed"].contains(try value.requireString("acceptance")), try value.requireString("retry") == "explicit" else { return .invalidProtocol("Invalid signed error") }
    return .rejected(code: try value.requireString("code"), message: try value.requireString("message"), acceptance: try value.requireString("acceptance"))
}
