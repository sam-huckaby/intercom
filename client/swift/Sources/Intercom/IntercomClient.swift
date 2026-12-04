import Foundation

public actor IntercomClient {
    private let identityStore: any BlobStore, journal: Journal
    private let commands: LANSession, watch: LANSession
    private let gate = SerialGate()
    private var profile: JSON
    private var relay: RelayLink?
    private var useRelay = false
    private var suspended = false
    private var observer: Task<Void, Never>?
    public init(identityStore: any BlobStore, journal: Journal, commandTransport: any Transport = HTTPTransport(), watchTransport: any Transport = HTTPTransport()) async throws {
        self.identityStore = identityStore; self.journal = journal
        commands = LANSession(commandTransport); watch = LANSession(watchTransport)
        profile = try await identityStore.load().map { try JSON.parse($0) } ?? .obj([:])
    }
    private func save(_ next: JSON) async throws { try await identityStore.save(next.canonicalData()); profile = next }
    private func key() throws -> WireCrypto.SigningKey { try .init(seed:WireCrypto.decode(profile.requireString("seed"))) }
    private func relayLink() throws -> RelayLink {
        if let relay { return relay }
        let link = try RelayLink(profile:profile); relay = link; return link
    }
    /// Display the returned code. Only check approval/connect after the human
    /// enters it in their trusted gateway UI. Lost-response retries keep keys.
    public func requestPairing(gatewayAddress: String, name: String, allowPlaintextLan: Bool = false) async throws -> String {
        try await gate.acquire(); defer { Task { await gate.release() } }
        let origin = try AddressPairing.origin(gatewayAddress,allowHTTP:allowPlaintextLan)
        try await save(AddressPairing.prepare(profile,origin:origin,name:name))
        let offer = try await commands.transport.post(origin:origin,path:"/api/v4/pairing/request",body:AddressPairing.packet(profile))
        try await save(AddressPairing.offer(profile,signed:offer))
        let answer = try await commands.transport.post(origin:origin,path:"/api/v4/pairing/confirm",body:AddressPairing.confirmation(profile))
        try await save(AddressPairing.answer(profile,signed:answer))
        return try profile.requireString("code")
    }
    public func beginEnrollment(_ invitation: Invitation, name: String) async throws -> String {
        try await gate.acquire(); defer { Task { await gate.release() } }
        guard profile["seed"] == nil else { throw IntercomError.storage("Identity already exists; never silently replace it") }
        guard !name.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty, name.utf16.count <= 80 else { throw IntercomError.invalidProtocol("Invalid device name") }
        let key = WireCrypto.SigningKey()
        var next: JSON = .obj(["origin":.string(invitation.origin.absoluteString),"gatewayId":.string(invitation.gatewayID),"gatewayKey":.string(invitation.gatewayKey),
            "scope":.string(invitation.scope),"seed":.string(WireCrypto.base64(key.seed))])
        if invitation.scope == "phone" {
            let phone = try WireCrypto.RelayIdentity(name:name)
            next = next.setting("relay",try await RelayLink.bootstrap(invitation.value, test:invitation.testRelay))
                .setting("phone",.obj(["id":.string(phone.id),"name":.string(phone.name),"edSeed":.string(WireCrypto.base64(phone.ed.seed)),"pqSeed":.string(WireCrypto.base64(phone.seed))]))
        }
        try await save(next)
        let capabilities: JSON = .obj(["composeText":.bool(true),"captureAudio":.bool(false),"captureImage":.bool(false),"captureVideo":.bool(false),
            "displayText":.bool(true),"displayImages":.bool(true),"playAudio":.bool(true),"playVideo":.bool(true)])
        var unsigned: JSON = .obj(["invitationId":invitation.value["invitationId"]!,"secret":invitation.value["secret"]!,"name":.string(name.trimmingCharacters(in:.whitespacesAndNewlines)),
            "publicKey":.string(key.publicKey),"capabilities":capabilities,"clientNonce":.string(WireCrypto.base64(try WireCrypto.random(32)))])
        if profile["phone"] != nil {
            let phone = try RelayLink.phone(profile); unsigned = unsigned.setting("relayCard",phone.card)
            unsigned = unsigned.setting("relayProof",try phone.sign(.array([.string("intercom-v4/enrollment-relay"),unsigned])))
        }
        let packet = unsigned.setting("signature",.string(try key.sign(context:"intercom-v4/enrollment", body:unsigned)))
        let signed: JSON
        do { signed = try await commands.transport.post(origin:invitation.origin, path:"/api/v4/enroll", body:packet) }
        catch IntercomError.unavailable {
            guard profile["phone"] != nil else { throw IntercomError.unavailable(acceptanceUnconfirmed:true) }
            let link = try relayLink(); try await link.enrollProvisional()
            signed = try await link.raw(.obj(["op":.string("device.enroll"),"body":packet])); useRelay = true
        }
        let answer = try WireCrypto.verified(key:invitation.gatewayKey, context:"intercom-v4/enrollment-answer", signed:signed)
        try answer.fields(["protocol","enrollmentId","gatewayId","gatewayPublicKey","request","serverNonce","expiresAt","code"])
        guard try answer.requireInteger("protocol") == 4, try answer.requireString("gatewayId") == invitation.gatewayID, try answer.requireString("gatewayPublicKey") == invitation.gatewayKey,
            let request = answer["request"], try request.canonicalData() == unsigned.canonicalData(), try answer.requireInteger("expiresAt") > now(),
            try WireCrypto.decode(answer.requireString("serverNonce")).count == 32 else { throw IntercomError.untrustedGateway }
        let digest = WireCrypto.hex(WireCrypto.hash(try answer.without("code").canonicalData()))
        let code = String(format:"%06lld",Int64(digest.prefix(12),radix:16)! % 1000000)
        guard try answer.requireString("code") == code else { throw IntercomError.untrustedGateway }
        try await save(profile.setting("enrollmentId",.string(try uuid(answer.requireString("enrollmentId")))).setting("code",.string(code))); return code
    }
    public func checkEnrollment() async throws -> Bool {
        try await gate.acquire(); defer { Task { await gate.release() } }; return try await checkEnrollmentNow()
    }
    private func checkEnrollmentNow() async throws -> Bool {
        if profile["deviceId"] != nil { return true }
        let unsigned: JSON = .obj(["enrollmentId":.string(try profile.requireString("enrollmentId")),"challenge":.string(WireCrypto.base64(try WireCrypto.random(32)))])
        let packet = unsigned.setting("signature",.string(try key().sign(context:"intercom-v4/enrollment-status", body:unsigned)))
        do {
            let response = try WireCrypto.verified(key:profile.requireString("gatewayKey"), context:"intercom-v4/enrollment-status-answer",
                signed:await commands.transport.post(origin:httpOrigin(profile.requireString("origin"),allowHTTP:true), path:"/api/v4/enrollment-status", body:packet))
            try response.fields(["enrollmentId","challenge","approved","deviceId"])
            guard try response.requireString("enrollmentId") == unsigned.requireString("enrollmentId"),
                try response.requireString("challenge") == unsigned.requireString("challenge") else { throw IntercomError.untrustedGateway }
            guard response["approved"]?.bool == true else { return false }
            try await save(profile.setting("deviceId",.string(try uuid(response.requireString("deviceId"))))); return true
        } catch IntercomError.unavailable {
            guard profile["phone"] != nil else { throw IntercomError.unavailable(acceptanceUnconfirmed:true) }
            do {
                let directory = try await relayLink().rpc("directory.list",body:.obj([:]))
                try await save(profile.setting("deviceId",.string(try uuid(directory.requireString("deviceId"))))); useRelay = true; return true
            } catch IntercomError.rejected(let code, _, _) { if code == "RELAY_REJECTED" { return false }; throw IntercomError.awaitingApproval }
        }
    }
    public func connect() async throws {
        try await gate.acquire(); defer { Task { await gate.release() } }
        suspended = false
        guard try await checkEnrollmentNow() else { throw IntercomError.awaitingApproval }
        do { try await commands.connect(profile,key:key()); useRelay = false }
        catch IntercomError.unavailable {
            guard profile["phone"] != nil else { throw IntercomError.unavailable(acceptanceUnconfirmed:true) }
            // Directory request also gives the connection a bounded handshake deadline.
            _ = try await relayLink().rpc("directory.list",body:.obj([:])); useRelay = true
        }
    }
    private func rpc(_ operation: String, body: JSON, watching: Bool = false) async throws -> JSON {
        guard !suspended else { throw CancellationError() }
        guard profile["deviceId"] != nil, profile["revoked"] == nil else { throw IntercomError.storage("Active enrollment required") }
        if useRelay { return try await relayLink().rpc(operation,body:body) }
        return try await (watching ? watch : commands).rpc(profile,key:key(),operation:operation,body:body)
    }
    public func listDevices() async throws -> Directory {
        try await gate.acquire(); defer { Task { await gate.release() } }; return try Directory(await rpc("directory.list",body:.obj([:])))
    }
    public func prepareMessage(destination: Destination, text: String, attachment: Attachment? = nil) async throws -> PreparedMessage {
        try await gate.acquire(); defer { Task { await gate.release() } }
        guard text.utf16.count <= 16000, !text.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty || attachment != nil else { throw IntercomError.invalidProtocol("Empty/oversized message") }
        var content: JSON = .obj(["id":.string(UUID().uuidString.lowercased()),"destination":destination.json,"text":.string(text)])
        if let attachment { content = content.setting("attachment",attachment.json) }
        let message = try PreparedMessage(content); try await journal.prepare(message); return message
    }
    public func send(_ message: PreparedMessage) async throws -> DeliveryResult {
        try await gate.acquire(); defer { Task { await gate.release() } }; return try await sendNow(message)
    }
    public func retry(_ id: String) async throws -> DeliveryResult {
        try await gate.acquire(); defer { Task { await gate.release() } }; return try await sendNow(journal.outgoing(uuid(id)))
    }
    private func sendNow(_ message: PreparedMessage) async throws -> DeliveryResult {
        try await journal.prepare(message)
        do {
            let result = try await rpc("message.send",body:message.content)
            try await journal.status(id:message.id,value:result); return try DeliveryResult(result)
        } catch {
            var acceptance = "unconfirmed"
            if case IntercomError.rejected(_, _, let result) = error, result == "rejected" { acceptance = "rejected" }
            try await journal.status(id:message.id,value:.obj(["id":.string(message.id),"acceptance":.string(acceptance),"delivery":.string("pending")]))
            throw error
        }
    }
    public func getStatus(_ ref: MessageReference) async throws -> DeliveryResult {
        try await gate.acquire(); defer { Task { await gate.release() } }; return try DeliveryResult(await rpc("message.status",body:ref.json))
    }
    public func cancel(_ ref: MessageReference) async throws -> JSON {
        try await gate.acquire(); defer { Task { await gate.release() } }
        guard try ref.sourceID == profile.requireString("deviceId") else { throw IntercomError.invalidProtocol("Only own messages can be canceled") }
        try await journal.cancellation(id:ref.id,value:.obj(["state":.string("requested")]))
        do { let result = try await rpc("message.cancel",body:ref.json); try await journal.cancellation(id:ref.id,value:result); return result }
        catch { try await journal.cancellation(id:ref.id,value:.obj(["state":.string("unconfirmed")])); throw error }
    }
    public func markOpened(_ ref: MessageReference) async throws {
        try await gate.acquire(); defer { Task { await gate.release() } }; _ = try await rpc("message.acknowledge",body:ref.json.setting("status",.string("opened")))
    }
    public func setOpenedReceiptsEnabled(_ enabled: Bool) async throws {
        try await gate.acquire(); defer { Task { await gate.release() } }; _ = try await rpc("device.preferences",body:.obj(["openedReceipts":.bool(enabled)]))
    }
    private func acknowledge() async throws {
        for ref in try await journal.acknowledgments() {
            _ = try await rpc("message.acknowledge",body:ref.json.setting("status",.string("delivered"))); try await journal.acknowledged(ref)
        }
    }
    public func receivePendingMessages() async throws -> [ReceivedMessage] {
        try await gate.acquire(); defer { Task { await gate.release() } }; return try await receive()
    }
    private func receive() async throws -> [ReceivedMessage] {
        try await acknowledge(); var result: [ReceivedMessage] = []; var cursor: String?
        repeat {
            let page = try await rpc("inbox.list",body:cursor.map { .obj(["cursor":.string($0)]) } ?? .obj([:]))
            guard let items = page["items"]?.array else { throw IntercomError.invalidProtocol("Invalid inbox") }
            for metadata in items {
                let ref = try MessageReference(metadata); var media: Data?
                if let attachment = metadata["attachment"], case .object = attachment {
                    let total = try attachment.requireInteger("size"), digest = try attachment.requireString("sha256")
                    guard (1...8 * 1024 * 1024).contains(total) else { throw IntercomError.invalidProtocol("Attachment size") }
                    var data = Data()
                    while data.count < total {
                        let chunk = try await rpc("attachment.get",body:ref.json.setting("offset",.integer(Int64(data.count))))
                        let part = try WireCrypto.decode(chunk.requireString("data"))
                        guard try chunk.requireInteger("offset") == data.count, try chunk.requireInteger("total") == total,
                            try chunk.requireString("sha256") == digest, (1...49152).contains(part.count), data.count + part.count <= total else { throw IntercomError.invalidProtocol("Attachment framing") }
                        data.append(part)
                    }
                    guard WireCrypto.hex(WireCrypto.hash(data)) == digest else { throw IntercomError.untrustedGateway }; media = data
                }
                let message = try ReceivedMessage(metadata:metadata,attachment:media)
                if try await journal.received(message) { result.append(message) }; try await acknowledge()
            }
            cursor = page["hasMore"]?.bool == true ? try page.requireString("cursor") : nil
        } while cursor != nil
        return result
    }
    public func synchronize() async throws {
        try await gate.acquire(); defer { Task { await gate.release() } }; try await synchronizeNow()
    }
    private func synchronizeNow() async throws {
        let reset = try await rpc("changes.list",body:.obj(["reset":.bool(true)])); _ = try await receive()
        for message in try await journal.outgoing() {
            let ref = try MessageReference(id:message.id,sourceID:profile.requireString("deviceId"),peerID:message.content["destination"]?["peerId"]?.string)
            do { try await journal.status(id:message.id,value:rpc("message.status",body:ref.json)) }
            catch IntercomError.rejected(_, _, let acceptance) { if acceptance == "unconfirmed" { throw IntercomError.unavailable(acceptanceUnconfirmed:true) } }
        }
        try await journal.cursor(reset.requireString("cursor"))
    }
    /// One foreground subscription; terminating it cancels the separate watch lane.
    public func observeChanges() -> AsyncThrowingStream<JSON, any Error> {
        observer?.cancel()
        return AsyncThrowingStream { continuation in
            let task = Task {
                do {
                    if await journal.cursor() == nil { try await synchronize() }
                    while !Task.isCancelled {
                        do {
                            let changes = try await rpc("changes.list",body:.obj(["cursor":.string(await journal.cursor()!),"waitMs":.integer(25000)]),watching:true)
                            _ = try await receivePendingMessages()
                            for change in changes["items"]?.array ?? [] { continuation.yield(change) }
                            try await journal.cursor(changes.requireString("cursor"))
                        } catch IntercomError.rejected(let code, _, _) { if code == "RESYNC_REQUIRED" { try await synchronize() } else { throw IntercomError.invalidProtocol(code) } }
                    }
                    continuation.finish()
                } catch { continuation.finish(throwing:error) }
            }
            observer = task
            continuation.onTermination = { _ in task.cancel(); self.watch.transport.cancel() }
        }
    }
    public func disconnectHousehold() async throws -> JSON {
        try await gate.acquire(); defer { Task { await gate.release() } }
        let result = try await rpc("device.disconnect",body:.obj([:]))
        try await save(profile.setting("revoked",.bool(true))); await suspendConnection(); return result
    }
    public func suspendConnection() async {
        suspended = true
        observer?.cancel(); observer = nil
        await commands.reset(); await watch.reset(); await relay?.close(); relay = nil
    }
}
