import Foundation
import Intercom

private actor Store: BlobStore {
    var value: Data?
    var fail = false
    func load() -> Data? { value }
    func save(_ data: Data) throws { if fail { throw IntercomError.storage("Simulated full storage") }; value = data }
    func failWrites(_ value: Bool) { fail = value }
}
private final class LosePairingAnswer: Transport, @unchecked Sendable {
    let http = HTTPTransport()
    private let lock = NSLock()
    private var lost = false
    private func loseOnce() -> Bool { lock.lock(); defer { lock.unlock() }; if lost { return false }; lost = true; return true }
    func post(origin: URL, path: String, body: JSON) async throws -> JSON {
        let response = try await http.post(origin:origin,path:path,body:body)
        if path == "/api/v4/pairing/confirm", loseOnce() { throw IntercomError.unavailable(acceptanceUnconfirmed:true) }
        return response
    }
    func cancel() { http.cancel() }
}
@main struct IntegrationProbe {
    static func main() async throws {
        let config = try JSON.parse(Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[1])))
        let origin = URL(string:try config.requireString("origin"))!, path = try config.requireString("capability")
        let http = HTTPTransport()
        if config["relay"]?.bool == true { try await relay(origin:origin,path:path,http:http); http.cancel(); return }
        let aid = Store(), bid = Store(), acache = Store(), bcache = Store()
        let aj = try await Journal(store:acache), bj = try await Journal(store:bcache)
        var a = try await IntercomClient(identityStore:aid,journal:aj,commandTransport:LosePairingAnswer())
        let b = try await IntercomClient(identityStore:bid,journal:bj)
        do { _ = try await a.requestPairing(gatewayAddress:origin.absoluteString,name:"Swift sender",allowPlaintextLan:true); fatalError("Lost response not simulated") } catch {}
        let seed = try JSON.parse(await aid.load()!).requireString("seed")
        await a.suspendConnection(); a = try await IntercomClient(identityStore:aid,journal:aj)
        do {
            for (c,name) in [(a,"Swift sender"),(b,"Swift receiver")] {
                let code = try await c.requestPairing(gatewayAddress:origin.absoluteString,name:name,allowPlaintextLan:true)
                if name == "Swift sender", try JSON.parse(await aid.load()!).requireString("seed") != seed { fatalError("Retry replaced identity") }
                guard try await !c.checkEnrollment() else { fatalError("Authority before approval") }
                _ = try await http.post(origin:origin,path:path + "/approve",body:.obj(["code":.string(code),"name":.string(name)]))
                guard try await c.checkEnrollment() else { fatalError("Not approved") }; try await c.connect()
            }
            let directory = try await a.listDevices(), target = directory.devices.first { $0.name == "Swift receiver" }!
            let media = Data((0..<130000).map { UInt8($0 % 251) })
            let message = try await a.prepareMessage(destination:target.destination,text:"Dinner 🍽️",attachment:Attachment(mime:"image/png",data:media))
            guard try await a.send(message).acceptance == .accepted, try await a.retry(message.id).acceptance == .accepted else { fatalError("Acceptance/retry") }
            await bcache.failWrites(true)
            do { _ = try await b.receivePendingMessages(); fatalError("Acknowledged without persistence") } catch {}
            await bcache.failWrites(false)
            let identity = try JSON.parse(await aid.load()!)
            let ref = try MessageReference(id:message.id,sourceID:identity.requireString("deviceId"))
            guard try await a.getStatus(ref).delivery == "pending" else { fatalError("Premature delivery") }
            let inbox = try await b.receivePendingMessages()
            guard inbox.count == 1, inbox[0].attachment == media, try await a.getStatus(ref).delivery == "delivered" else { fatalError("Persisted attachment/receipt") }
            try await b.setOpenedReceiptsEnabled(true); try await b.markOpened(ref)
            guard try await a.getStatus(ref).delivery == "opened" else { fatalError("Opened receipt") }
            try await bj.evictPayload(ref)
            let restored = try await Journal(store:bcache)
            guard try await restored.cachedMessages().isEmpty, try await b.receivePendingMessages().isEmpty else { fatalError("Eviction/dedup") }
            let canceled = try await a.prepareMessage(destination:target.destination,text:"Canceled")
            _ = try await a.send(canceled); let cancelRef = try MessageReference(id:canceled.id,sourceID:ref.sourceID)
            _ = try await a.cancel(cancelRef)
            guard try await b.receivePendingMessages().isEmpty, try await a.retry(canceled.id).delivery == "canceled" else { fatalError("Cancellation") }
            try await a.synchronize(); try await b.synchronize(); _ = try await b.disconnectHousehold()
            do { _ = try await b.listDevices(); fatalError("Revoked identity works") } catch {}
            guard await bid.load() != nil else { fatalError("Identity discarded") }
            await a.suspendConnection(); await b.suspendConnection(); http.cancel()
            print("Swift gateway integration passed: approval, signatures, attachment, storage failure, same-ID retry, receipts, eviction, cancellation, sync, revocation.")
        } catch {
            await a.suspendConnection(); await b.suspendConnection(); http.cancel(); throw error
        }
    }
    static func relay(origin: URL, path: String, http: HTTPTransport) async throws {
        let identity = Store(), cache = Store()
        let journal = try await Journal(store:cache), client = try await IntercomClient(identityStore:identity,journal:journal)
        do {
            let invitation = try Invitation(data:await http.post(origin:origin,path:path + "/invitation",body:.obj([:])).canonicalData(),
                allowPlaintextLAN:true,allowLoopbackRelayTest:true)
            let code = try await client.beginEnrollment(invitation,name:"Swift phone")
            guard try await !client.checkEnrollment() else { fatalError("Phone authorized before approval") }
            _ = try await http.post(origin:origin,path:path + "/approve",body:.obj(["code":.string(code)]))
            guard try await client.checkEnrollment() else { fatalError("Phone approval") }
            await client.suspendConnection(); _ = try await http.post(origin:origin,path:path + "/seed",body:.obj([:]))
            guard try await http.post(origin:origin,path:path + "/receipt",body:.obj([:]))["delivery"]?.string == "pending" else { fatalError("Sleeping phone receipt") }
            try await client.connect(); let inbox = try await client.receivePendingMessages()
            guard inbox.count == 1, inbox[0].attachment?.count == 5 * 1024 * 1024, inbox[0].attachment?[100] == 7 else { fatalError("Relay attachment") }
            guard try await http.post(origin:origin,path:path + "/receipt",body:.obj([:]))["delivery"]?.string == "delivered" else { fatalError("Relay receipt") }
            let directory = try await client.listDevices(), target = directory.devices.first { $0.name == "Shared sender" }!
            let outgoing = try await client.prepareMessage(destination:target.destination,text:"From Swift phone",attachment:Attachment(mime:"image/png",data:Data(count:400000)))
            guard try await client.send(outgoing).acceptance == .accepted, try await client.retry(outgoing.id).acceptance == .accepted else { fatalError("Relay send/retry") }
            try await client.synchronize()
            let observation = Task {
                let changes = await client.observeChanges()
                for try await _ in changes { return }
                throw IntercomError.invalidProtocol("Watch ended unexpectedly")
            }
            _ = try await http.post(origin:origin,path:path + "/seed",body:.obj([:]))
            try await observation.value
            await client.suspendConnection()
            print("Swift local relay integration passed: remote enrollment, approval, sleeping phone, 5 MiB attachment/credits, receipts, send/retry, foreground watch.")
        } catch { await client.suspendConnection(); throw error }
    }
}
