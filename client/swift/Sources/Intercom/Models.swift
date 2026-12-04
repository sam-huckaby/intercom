import Foundation

public struct Destination: Sendable {
    public let deviceID: String
    public let peerID: String?
    public init(deviceID: String, peerID: String? = nil) throws {
        self.deviceID = try uuid(deviceID); self.peerID = try peerID.map(uuid)
    }
    var json: JSON {
        var result: JSON = .obj(["deviceId": .string(deviceID)])
        if let peerID { result = result.setting("peerId", .string(peerID)) }; return result
    }
}
public struct MessageReference: Sendable {
    public let id: String, sourceID: String
    public let peerID: String?
    public init(id: String, sourceID: String, peerID: String? = nil) throws {
        self.id = try uuid(id); self.sourceID = try uuid(sourceID); self.peerID = try peerID.map(uuid)
    }
    init(_ value: JSON) throws { try self.init(id: value.requireString("id"), sourceID: value.requireString("sourceId"), peerID: value["peerId"]?.string) }
    var json: JSON {
        var result: JSON = .obj(["id": .string(id), "sourceId": .string(sourceID)])
        if let peerID { result = result.setting("peerId", .string(peerID)) }; return result
    }
    var storageKey: String { get throws { WireCrypto.hex(WireCrypto.hash(try json.canonicalData())) } }
}
public struct Attachment: Sendable {
    public let mime: String, data: Data
    public init(mime: String, data: Data) throws {
        guard ["image/jpeg","image/png","image/webp","audio/mpeg","audio/mp4","audio/ogg","audio/wav","video/mp4","video/webm"].contains(mime),
            (1...8 * 1024 * 1024).contains(data.count) else { throw IntercomError.invalidProtocol("Invalid attachment") }
        self.mime = mime; self.data = data
    }
    var json: JSON { .obj(["mime": .string(mime), "size": .integer(Int64(data.count)), "sha256": .string(WireCrypto.hex(WireCrypto.hash(data))), "base64": .string(WireCrypto.base64(data))]) }
}
public struct PreparedMessage: Sendable {
    public let id: String
    public let content: JSON
    init(_ content: JSON) throws { id = try uuid(content.requireString("id")); self.content = content }
}
public struct ReceivedMessage: Sendable {
    public let reference: MessageReference, text: String, metadata: JSON, attachment: Data?
    init(metadata: JSON, attachment: Data?) throws {
        reference = try MessageReference(metadata); text = try metadata.requireString("text"); self.metadata = metadata; self.attachment = attachment
    }
}
public enum Acceptance: String, Sendable { case accepted, rejected, unconfirmed }
public struct DeliveryResult: Sendable {
    public let id: String, acceptance: Acceptance, delivery: String, details: JSON
    init(_ value: JSON) throws {
        id = try uuid(value.requireString("id")); delivery = try value.requireString("delivery"); details = value
        guard let acceptance = Acceptance(rawValue: try value.requireString("acceptance")),
            ["pending","delivered","opened","expired","canceled"].contains(delivery) else { throw IntercomError.invalidProtocol("Invalid delivery state") }
        self.acceptance = acceptance
    }
    /// Pure presentation, evaluated by the foreground UI; never emits notifications.
    public func label(nowMillis: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) -> String {
        if delivery == "opened" { return "Opened" }; if delivery == "delivered" { return "Delivered" }; if delivery == "canceled" { return "Canceled" }
        if acceptance == .rejected { return "Failed" }
        if acceptance != .accepted || delivery == "expired" || nowMillis - (details["archivedAt"]?.integer ?? nowMillis) >= 60000 { return "Delivery unconfirmed" }
        return "Delivering…"
    }
}
public struct Device: Sendable {
    public let id: String, name: String, canSend: Bool, destination: Destination, details: JSON
    init(_ value: JSON) throws {
        id = try uuid(value.requireString("id")); name = try value.requireString("name"); details = value
        guard let canSend = value["canSend"]?.bool else { throw IntercomError.invalidProtocol("Invalid device permissions") }
        self.canSend = canSend; destination = try Destination(deviceID: id, peerID: value["peerId"]?.string)
    }
}
public struct Directory: Sendable {
    public let devices: [Device], attachmentBytes: Int64
    init(_ value: JSON) throws {
        try value.fields(["deviceId","gatewayId","household","attachmentBytes","devices","remoteDevices"])
        guard let local = value["devices"]?.array, let remote = value["remoteDevices"]?.array else { throw IntercomError.invalidProtocol("Invalid directory") }
        devices = try (local + remote).map(Device.init); attachmentBytes = try value.requireInteger("attachmentBytes")
    }
}
public struct Invitation: Sendable {
    let value: JSON, testRelay: Bool
    public let origin: URL, gatewayID: String, gatewayKey: String, scope: String
    public init(data: Data, allowPlaintextLAN: Bool = false, allowLoopbackRelayTest: Bool = false) throws {
        value = try JSON.parse(data); testRelay = allowLoopbackRelayTest
        try value.fields(["protocol","invitationId","secret","expiresAt","gatewayId","gatewayPublicKey","gatewayKeyFingerprint","lanUrl","scope","relay"])
        guard try value.requireInteger("protocol") == 4, try value.requireInteger("expiresAt") > now() else { throw IntercomError.invalidProtocol("Expired/unsupported invitation") }
        _ = try uuid(value.requireString("invitationId"))
        gatewayID = try uuid(value.requireString("gatewayId")); gatewayKey = try value.requireString("gatewayPublicKey"); scope = try value.requireString("scope")
        guard ["device","phone","lan-test"].contains(scope), try WireCrypto.fingerprint(gatewayKey) == value.requireString("gatewayKeyFingerprint") else { throw IntercomError.untrustedGateway }
        origin = try httpOrigin(value.requireString("lanUrl"), allowHTTP: allowPlaintextLAN)
    }
}
func uuid(_ value: String) throws -> String {
    guard let parsed = UUID(uuidString: value), parsed.uuidString.lowercased() == value.lowercased() else { throw IntercomError.invalidProtocol("UUID required") }; return value
}
func now() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }
func httpOrigin(_ text: String, allowHTTP: Bool) throws -> URL {
    guard let u = URLComponents(string: text), u.host != nil, u.user == nil, u.password == nil, u.query == nil, u.fragment == nil,
        ["","/"].contains(u.path), u.scheme == "https" || allowHTTP && u.scheme == "http" else { throw IntercomError.invalidProtocol("Explicit HTTP(S) origin required") }
    var result = u; result.path = ""; return result.url!
}

/// FIFO serialization across suspension points; actors alone are reentrant.
actor SerialGate {
    private var held = false
    private var waiting: [(UUID, CheckedContinuation<Void, any Error>)] = []
    func acquire() async throws {
        try Task.checkCancellation()
        if !held { held = true; return }
        let id = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in waiting.append((id, continuation)) }
        } onCancel: { Task { await self.cancel(id) } }
    }
    private func cancel(_ id: UUID) {
        if let index = waiting.firstIndex(where: { $0.0 == id }) { waiting.remove(at: index).1.resume(throwing: CancellationError()) }
    }
    func release() {
        if waiting.isEmpty { held = false } else { waiting.removeFirst().1.resume() }
    }
}
