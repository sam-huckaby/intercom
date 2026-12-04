import Foundation
import CryptoKit

/// Initiating phone endpoint. Only its pinned sponsoring household is accepted.
actor RelayLink {
    private let config: JSON, home: JSON, identity: WireCrypto.RelayIdentity, origin: URL
    private let connection = SerialGate()
    private var socket: URLSessionWebSocketTask?
    private var network: URLSession?
    private var reader: Task<Void, Never>?
    private var preferred: String?
    private var sessions: [String: Session] = [:]
    private var pending: [String: Pending] = [:]
    private var closed = false
    private final class Session {
        let id = UUID().uuidString.lowercased()
        let expires = now() + 300000
        let keys: XWingMLKEM768X25519.PrivateKey
        let sendGate = SerialGate()
        var hello: JSON = .null
        var sender: HPKE.Sender?
        var receiver: HPKE.Recipient?
        var ready = false
        var readyWaiters: [CheckedContinuation<Void, any Error>] = []
        var credits: [String: CheckedContinuation<Void, any Error>] = [:]
        var earlyCredits: Set<String> = []
        var expectedCredits: Set<String> = []
        var streams: [String: Stream] = [:]
        init() throws { keys = try XWingMLKEM768X25519.PrivateKey() }
    }
    private struct Stream {
        let total: Int, deadline: Int64
        var index = 0
        var data = Data()
    }
    private struct Pending {
        let sessionID: String, continuation: CheckedContinuation<JSON, any Error>
        var sent = false
    }
    static func phone(_ profile: JSON) throws -> WireCrypto.RelayIdentity {
        guard let p = profile["phone"] else { throw IntercomError.storage("Missing phone identity") }
        return try .init(name:p.requireString("name"), id:p.requireString("id"),
            ed:.init(seed:WireCrypto.decode(p.requireString("edSeed"))), seed:WireCrypto.decode(p.requireString("pqSeed")))
    }
    private static func relayOrigin(_ text: String, test: Bool) throws -> URL {
        let url = try httpOrigin(text, allowHTTP:test)
        guard url.scheme == "https" || test && ["localhost","127.0.0.1","[::1]","::1"].contains(url.host ?? "") else { throw IntercomError.invalidProtocol("HTTPS relay required") }
        return url
    }
    static func bootstrap(_ invitation: JSON, test: Bool) async throws -> JSON {
        guard var config = invitation["relay"] else { throw IntercomError.invalidProtocol("Missing relay configuration") }
        let origin = try relayOrigin(config.requireString("url"), test:test)
        if config["gatewayCard"] == nil || config["grant"] == nil {
            let http = HTTPTransport(); defer { http.cancel() }
            let response = try await http.post(origin:origin, path:"/v4/phone/invitation",
                body:.obj(["invitationId":invitation["invitationId"]!,"secret":invitation["secret"]!]))
            guard let card = response["gatewayCard"], let grant = response["grant"] else { throw IntercomError.invalidProtocol("Missing relay invitation") }
            config = config.setting("gatewayCard",card).setting("grant",grant)
        }
        guard let card = config["gatewayCard"], let grant = config["grant"], let signature = grant["signature"] else { throw IntercomError.invalidProtocol("Missing relay proof") }
        let unsigned = grant.without("signature")
        guard try config.requireString("gatewayFingerprint") == WireCrypto.relayFingerprint(card),
            try unsigned.requireString("sponsor") == card.requireString("id"),
            try unsigned.requireString("invitationId") == invitation.requireString("invitationId"),
            try unsigned.requireInteger("expiresAt") > now(),
            WireCrypto.verifyDual(card:card, body:.array([.string("intercom-v4/phone-invitation"),.string(origin.absoluteString),unsigned]), signature:signature)
            else { throw IntercomError.untrustedGateway }
        return config.setting("allowLoopbackTest",.bool(test))
    }
    init(profile: JSON) throws {
        guard let config = profile["relay"], let home = config["gatewayCard"] else { throw IntercomError.storage("Missing relay pin") }
        self.config = config; self.home = home; identity = try Self.phone(profile)
        _ = try home.requireString("id")
        origin = try Self.relayOrigin(config.requireString("url"), test:config["allowLoopbackTest"]?.bool == true)
    }
    func enrollProvisional() async throws {
        guard let grant = config["grant"] else { throw IntercomError.invalidProtocol("Missing sponsor grant") }
        let time = now(), nonce = UUID().uuidString.lowercased(), card = identity.card
        let proof = try identity.sign(.array([.string("intercom-v4/phone-enroll"),.string(origin.absoluteString),card,grant.without("signature"),.integer(time),.string(nonce)]))
        let http = HTTPTransport(); defer { http.cancel() }
        _ = try await http.post(origin:origin, path:"/v4/phone/enroll", body:.obj(["card":card,"grant":grant,"time":.integer(time),"nonce":.string(nonce),"signature":proof]))
    }
    func connect() async throws {
        let id = try await ensureSession()
        try await waitReady(id)
    }
    private func ensureSession() async throws -> String {
        try await connection.acquire(); defer { Task { await connection.release() } }
        guard !closed else { throw IntercomError.unavailable(acceptanceUnconfirmed:false) }
        if socket == nil {
            let time = now(), nonce = UUID().uuidString.lowercased()
            let http = HTTPTransport(); defer { http.cancel() }
            let ticket = try await http.post(origin:origin, path:"/v4/gateway/ticket", body:.obj([
                "id":.string(identity.id),"time":.integer(time),"nonce":.string(nonce),
                "signature":try identity.sign(.array([.string("intercom-connect-v4"),.string(origin.absoluteString),.string(identity.id),.integer(time),.string(nonce)]))]))
            var url = URLComponents(url:origin, resolvingAgainstBaseURL:false)!
            url.scheme = origin.scheme == "https" ? "wss" : "ws"; url.path = "/v4/socket"
            let network = URLSession(configuration:.ephemeral)
            let ws = network.webSocketTask(with:url.url!, protocols:["intercom-v4","ticket." + (try ticket.requireString("ticket"))])
            ws.maximumMessageSize = 96000; self.network = network; socket = ws; ws.resume()
            reader = Task { await self.read(ws) }
        }
        if let preferred, let s = sessions[preferred], s.expires > now() + 31000 { return preferred }
        sessions = sessions.filter { $0.value.expires > now() }
        guard sessions.count < 2 else { throw IntercomError.invalidProtocol("Relay session limit") }
        let s = try Session()
        let unsigned: JSON = .obj(["kind":.string("hello"),"suite":.string(WireCrypto.suite),"id":.string(s.id),"from":.string(identity.id),
            "to":home["id"]!,"expires":.integer(now() + 30000),"key":.string(WireCrypto.base64(s.keys.publicKey.rawRepresentation))])
        s.hello = unsigned.setting("signature",try identity.sign(unsigned)); sessions[s.id] = s; preferred = s.id
        try await emit(s.hello); return s.id
    }
    private func emit(_ frame: JSON) async throws {
        guard let socket else { throw IntercomError.unavailable(acceptanceUnconfirmed:true) }
        let data = try JSON.obj(["type":.string("route"),"target":home["id"]!,"frame":frame]).canonicalData()
        try await socket.send(.string(String(decoding:data, as:UTF8.self)))
    }
    private func read(_ ws: URLSessionWebSocketTask) async {
        do {
            while !closed && socket === ws {
                let message = try await ws.receive()
                guard socket === ws else { return }
                let data: Data
                switch message { case .string(let text): data = Data(text.utf8); case .data: throw IntercomError.invalidProtocol("Text frames required"); @unknown default: throw IntercomError.invalidProtocol("Unknown frame") }
                guard data.count <= 96000 else { throw IntercomError.invalidProtocol("Frame admission limit") }
                let route = try JSON.parse(data)
                if route["type"]?.string == "unavailable" { throw IntercomError.unavailable(acceptanceUnconfirmed:true) }
                try route.fields(["type","from","frame"])
                guard route["type"]?.string == "route", route["from"]?.string == home["id"]?.string, let frame = route["frame"] else { throw IntercomError.untrustedGateway }
                try await receive(frame)
            }
        } catch { if socket === ws { fail(error) } }
    }
    private func waitReady(_ id: String) async throws {
        guard let s = sessions[id] else { throw IntercomError.unavailable(acceptanceUnconfirmed:false) }
        if s.ready { return }
        try await withCheckedThrowingContinuation { s.readyWaiters.append($0) }
    }
    private func receive(_ f: JSON) async throws {
        let id = try f.requireString("id"), kind = try f.requireString("kind")
        guard let s = sessions[id], s.expires > now() else { throw IntercomError.invalidProtocol("Unknown/expired session") }
        if kind == "answer" {
            try f.fields(["kind","id","key","enc","signature"])
            guard s.sender == nil, try s.hello.requireInteger("expires") > now(), let signature = f["signature"] else { throw IntercomError.untrustedGateway }
            let answer = f.without("signature")
            guard WireCrypto.verifyDual(card:home, body:.array([.string(WireCrypto.suite),s.hello,answer,.null]), signature:signature) else { throw IntercomError.untrustedGateway }
            s.receiver = try HPKE.Recipient(privateKey:s.keys, ciphersuite:.XWingMLKEM768X25519_SHA256_AES_GCM_256,
                info:JSON.array([.string(WireCrypto.suite),s.hello,.null,.null]).canonicalData(), encapsulatedKey:WireCrypto.decode(f.requireString("enc")))
            s.sender = try HPKE.Sender(recipientKey:XWingMLKEM768X25519.PublicKey(rawRepresentation:WireCrypto.decode(f.requireString("key"))),
                ciphersuite:.XWingMLKEM768X25519_SHA256_AES_GCM_256, info:JSON.array([.string(WireCrypto.suite),s.hello,answer,.null]).canonicalData())
            let enc = WireCrypto.base64(s.sender!.encapsulatedKey)
            try await emit(.obj(["kind":.string("finish"),"id":.string(id),"enc":.string(enc),
                "signature":try identity.sign(.array([.string(WireCrypto.suite),s.hello,answer,.string(enc)]))]))
            s.ready = true; let waiters = s.readyWaiters; s.readyWaiters = []; waiters.forEach { $0.resume() }; return
        }
        guard s.receiver != nil, s.sender != nil else { throw IntercomError.invalidProtocol("Handshake incomplete") }
        let stream = try uuid(f.requireString("stream")), index = try f.requireInteger("index")
        guard (0...299).contains(index) else { throw IntercomError.invalidProtocol("Frame index") }
        if kind == "credit" {
            try f.fields(["kind","id","stream","index","data"])
            let aad: JSON = .array([.string(WireCrypto.suite),.string(id),home["id"]!,.string(identity.id),.string("credit"),.string(stream),.integer(index)])
            let plain = try s.receiver!.open(WireCrypto.decode(f.requireString("data")), authenticating:aad.canonicalData())
            let key = "\(stream)/\(index)"
            guard plain.isEmpty, s.expectedCredits.remove(key) != nil else { throw IntercomError.invalidProtocol("Unexpected credit") }
            if let continuation = s.credits.removeValue(forKey:key) { continuation.resume() } else { s.earlyCredits.insert(key) }; return
        }
        try f.fields(["kind","id","stream","index","total","deadline","data"])
        let total = try f.requireInteger("total"), deadline = try f.requireInteger("deadline")
        guard kind == "chunk", (1...300).contains(total), deadline > now(), deadline <= now() + 30000 else { throw IntercomError.invalidProtocol("Chunk framing") }
        let aad: JSON = .array([.string(WireCrypto.suite),.string(id),home["id"]!,.string(identity.id),.string(stream),.integer(index),.integer(total),.integer(deadline)])
        let part = try s.receiver!.open(WireCrypto.decode(f.requireString("data")), authenticating:aad.canonicalData())
        guard deadline > now(), part.count <= 49152 else { throw IntercomError.invalidProtocol("Expired/oversized chunk") }
        var incoming = s.streams[stream] ?? Stream(total:Int(total), deadline:deadline)
        guard s.streams[stream] != nil || s.streams.count < 16, incoming.index == index, incoming.total == total, incoming.deadline == deadline,
            incoming.data.count + part.count <= 12 * 1024 * 1024, s.streams.values.reduce(0, { $0 + $1.data.count }) + part.count <= 16 * 1024 * 1024 else { throw IntercomError.invalidProtocol("Stream limit/order") }
        incoming.data.append(part); incoming.index += 1; s.streams[stream] = incoming
        if (index + 1) % 8 == 0 || index + 1 == total {
            try await seal(id, plaintext:Data(), aad:.array([.string(WireCrypto.suite),.string(id),.string(identity.id),home["id"]!,.string("credit"),.string(stream),.integer(index)]),
                frame:.obj(["kind":.string("credit"),"id":.string(id),"stream":.string(stream),"index":.integer(index)]), deadline:deadline)
        }
        guard incoming.index == total else { return }; s.streams.removeValue(forKey:stream)
        let rpc = try JSON.parse(incoming.data); try rpc.fields(["type","id","body","ok"])
        guard rpc["type"]?.string == "response", let p = pending.removeValue(forKey:try rpc.requireString("id")), p.sessionID == id, let body = rpc["body"] else { throw IntercomError.invalidProtocol("Unexpected response") }
        if rpc["ok"]?.bool == true { p.continuation.resume(returning:body) }
        else { p.continuation.resume(throwing:IntercomError.rejected(code:"RELAY_REJECTED", message:body["error"]?.string ?? "Household rejected request",
            acceptance:body["outcome"]?.string == "unconfirmed" ? "unconfirmed" : "rejected")) }
    }
    private func seal(_ id: String, plaintext: Data, aad: JSON, frame: JSON, deadline: Int64) async throws {
        guard let s = sessions[id], s.sender != nil, deadline > now(), !closed else { throw IntercomError.unavailable(acceptanceUnconfirmed:true) }
        // CryptoKit seal is synchronous; commit the nonce before yielding to I/O.
        let encrypted = try s.sender!.seal(plaintext, authenticating:aad.canonicalData())
        try await emit(frame.setting("data",.string(WireCrypto.base64(encrypted))))
    }
    func raw(_ body: JSON) async throws -> JSON {
        let session = try await ensureSession(), id = UUID().uuidString.lowercased(), deadline = now() + 30000
        guard pending.count < 32 else { throw IntercomError.invalidProtocol("RPC limit") }
        let timeout = Task {
            do { try await Task.sleep(for:.seconds(30)); self.fail(IntercomError.unavailable(acceptanceUnconfirmed:true)) } catch {}
        }
        defer { timeout.cancel() }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                pending[id] = Pending(sessionID:session, continuation:continuation)
                Task {
                    do { try await self.sendRequest(session, id:id, body:body, deadline:deadline) }
                    catch { if self.sessions[session] != nil { self.fail(error) } }
                }
            }
        } onCancel: { Task { await self.fail(CancellationError()) } }
    }
    private func sendRequest(_ session: String, id: String, body: JSON, deadline: Int64) async throws {
        guard let s = sessions[session] else { throw IntercomError.unavailable(acceptanceUnconfirmed:false) }
        let sendGate = s.sendGate
        try await sendGate.acquire(); defer { Task { await sendGate.release() } }
        try await waitReady(session)
        let data = try JSON.obj(["type":.string("request"),"id":.string(id),"body":body]).canonicalData()
        guard data.count <= 12 * 1024 * 1024 else { throw IntercomError.invalidProtocol("RPC size limit") }
        let stream = UUID().uuidString.lowercased(), total = (data.count + 49151) / 49152
        for start in stride(from:0, to:total, by:8) {
            let end = min(start + 8, total), key = "\(stream)/\(end - 1)"
            s.expectedCredits.insert(key)
            for index in start..<end {
                try await seal(session, plaintext:data.subdata(in:index * 49152..<min(data.count,(index + 1) * 49152)),
                    aad:.array([.string(WireCrypto.suite),.string(session),.string(identity.id),home["id"]!,.string(stream),.integer(Int64(index)),.integer(Int64(total)),.integer(deadline)]),
                    frame:.obj(["kind":.string("chunk"),"id":.string(session),"stream":.string(stream),"index":.integer(Int64(index)),"total":.integer(Int64(total)),"deadline":.integer(deadline)]), deadline:deadline)
                pending[id]?.sent = true
            }
            if s.earlyCredits.remove(key) == nil { try await withCheckedThrowingContinuation { s.credits[key] = $0 } }
        }
    }
    func rpc(_ operation: String, body: JSON) async throws -> JSON {
        let id = UUID().uuidString.lowercased()
        let response = try await raw(.obj(["protocol":.integer(4),"requestId":.string(id),"operation":.string(operation),"body":body]))
        try response.fields(["protocol","requestId","ok","result","error"])
        guard try response.requireInteger("protocol") == 4, try response.requireString("requestId") == id else { throw IntercomError.untrustedGateway }
        guard response["ok"]?.bool == true, let result = response["result"] else { throw try operationError(response["error"]) }; return result
    }
    private func fail(_ error: any Error) {
        for p in pending.values { p.continuation.resume(throwing:IntercomError.unavailable(acceptanceUnconfirmed:p.sent)) }; pending = [:]
        for s in sessions.values {
            s.readyWaiters.forEach { $0.resume(throwing:error) }; s.readyWaiters = []
            s.credits.values.forEach { $0.resume(throwing:error) }; s.credits = [:]
        }
        sessions = [:]; preferred = nil; socket?.cancel(with:.goingAway, reason:nil); socket = nil
        network?.invalidateAndCancel(); network = nil; reader?.cancel(); reader = nil
    }
    func close() { closed = true; fail(CancellationError()) }
}
