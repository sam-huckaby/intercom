import Foundation
import CryptoKit
import Darwin

public protocol BlobStore: Sendable {
    func load() async throws -> Data?
    func save(_ data: Data) async throws
}
/// Test-only. A production client must persist before acknowledging.
public actor MemoryBlobStore: BlobStore {
    private var data: Data?
    public init() {}
    public func load() -> Data? { data }
    public func save(_ data: Data) { self.data = data }
}
/// The application supplies a key from its own protected key store. Use a
/// different identity store and journal for every household/application.
public actor EncryptedFileStore: BlobStore {
    private let file: URL, key: SymmetricKey
    public init(file: URL, key: SymmetricKey) { self.file = file; self.key = key }
    public func load() throws -> Data? {
        guard FileManager.default.fileExists(atPath: file.path) else { return nil }
        let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
        guard (attributes[.size] as? NSNumber)?.intValue ?? Int.max <= 64 * 1024 * 1024 + 64 else { throw IntercomError.storage("Snapshot size limit") }
        let all = try Data(contentsOf: file)
        guard all.first == 4 else { throw IntercomError.storage("Unsupported snapshot") }
        return try AES.GCM.open(AES.GCM.SealedBox(combined: all.dropFirst()), using:key, authenticating:Data("intercom-sdk-v4".utf8))
    }
    public func save(_ data: Data) throws {
        guard data.count <= 64 * 1024 * 1024 else { throw IntercomError.storage("Snapshot full; evict acknowledged payloads") }
        let sealed = try AES.GCM.seal(data, using:key, authenticating:Data("intercom-sdk-v4".utf8))
        guard let combined = sealed.combined else { throw IntercomError.storage("Encryption failed") }
        try FileManager.default.createDirectory(at:file.deletingLastPathComponent(), withIntermediateDirectories:true)
        // Foundation performs a sibling atomic replacement. Protected files must
        // live in the host app's private, non-backed-up Application Support folder.
        try (Data([4]) + combined).write(to:file, options:[.atomic, .completeFileProtection])
        let handle = try FileHandle(forWritingTo:file); defer { try? handle.close() }; try handle.synchronize()
        var protectedFile = file, values = URLResourceValues(); values.isExcludedFromBackup = true
        try protectedFile.setResourceValues(values)
        let directory = Darwin.open(file.deletingLastPathComponent().path, O_RDONLY)
        guard directory >= 0 else { throw IntercomError.storage("Cannot synchronize snapshot directory") }
        defer { Darwin.close(directory) }
        guard Darwin.fsync(directory) == 0 else { throw IntercomError.storage("Snapshot directory synchronization failed") }
    }
}
public actor Journal {
    private let store: any BlobStore
    private let gate = SerialGate()
    private var state: JSON
    public init(store: any BlobStore) async throws {
        self.store = store
        if let data = try await store.load() { state = try JSON.parse(data, maxBytes:64 * 1024 * 1024) }
        else { state = .obj(["incoming":.obj([:]),"outgoing":.obj([:])]) }
        try state.fields(["incoming","outgoing","cursor"])
        guard case .object(let incoming) = state["incoming"], case .object(let outgoing) = state["outgoing"] else { throw IntercomError.storage("Invalid journal") }
        for (_, row) in incoming {
            guard row["digest"]?.string != nil, row["acknowledged"]?.bool != nil, let reference = row["reference"] else { throw IntercomError.storage("Invalid delivery ledger") }
            _ = try MessageReference(reference)
        }
        for (id, row) in outgoing {
            guard let message = row["message"], try PreparedMessage(message).id == id else { throw IntercomError.storage("Invalid outbox") }
        }
    }
    private func commit(_ next: JSON) async throws { try await store.save(next.canonicalData()); state = next }
    func prepare(_ message: PreparedMessage) async throws {
        try await gate.acquire(); defer { Task { await gate.release() } }
        let outgoing = state["outgoing"]!
        if let old = outgoing[message.id] {
            guard try old["message"]!.canonicalData() == message.content.canonicalData() else { throw IntercomError.storage("Message ID conflict") }; return
        }
        try await commit(state.setting("outgoing",outgoing.setting(message.id,.obj(["message":message.content]))))
    }
    func outgoing(_ id: String) throws -> PreparedMessage {
        guard let content = state["outgoing"]?[id]?["message"] else { throw IntercomError.storage("Unknown outgoing message") }; return try PreparedMessage(content)
    }
    /// Host-visible durable evidence; never replay these rows automatically.
    public func outbox() -> JSON { state["outgoing"]! }
    func cancellation(id: String, value: JSON) async throws {
        try await gate.acquire(); defer { Task { await gate.release() } }
        guard let row = state["outgoing"]?[id] else { return }
        try await commit(state.setting("outgoing",state["outgoing"]!.setting(id,row.setting("cancellation",value))))
    }
    func outgoing() throws -> [PreparedMessage] {
        guard case .object(let rows) = state["outgoing"]! else { throw IntercomError.storage("Invalid journal") }
        return try rows.map { try PreparedMessage($0.1["message"]!) }
    }
    func status(id: String, value: JSON) async throws {
        try await gate.acquire(); defer { Task { await gate.release() } }
        guard let row = state["outgoing"]?[id] else { return }
        var merged = value
        if row["status"]?["acceptance"]?.string == "accepted" { merged = merged.setting("acceptance",.string("accepted")) }
        else if row["status"]?["acceptance"]?.string == "unconfirmed", merged["acceptance"]?.string == "rejected" { merged = merged.setting("acceptance",.string("unconfirmed")) }
        if let delivery = row["status"]?["delivery"]?.string, ["delivered","opened"].contains(delivery), merged["delivery"]?.string != "opened" { merged = merged.setting("delivery",.string(delivery)) }
        try await commit(state.setting("outgoing",state["outgoing"]!.setting(id,row.setting("status",merged))))
    }
    func received(_ message: ReceivedMessage) async throws -> Bool {
        try await gate.acquire(); defer { Task { await gate.release() } }
        let id = try message.reference.storageKey
        let digest = WireCrypto.hex(WireCrypto.hash(try JSON.obj(["text":.string(message.text),"attachment":message.metadata["attachment"] ?? .null]).canonicalData()))
        if let old = state["incoming"]?[id] {
            guard old["digest"]?.string == digest else { throw IntercomError.untrustedGateway }; return false
        }
        let row: JSON = .obj(["reference":message.reference.json,"digest":.string(digest),"metadata":message.metadata,
            "attachment":message.attachment.map { .string(WireCrypto.base64($0)) } ?? .null,"acknowledged":.bool(false)])
        try await commit(state.setting("incoming",state["incoming"]!.setting(id,row))); return true
    }
    func acknowledgments() throws -> [MessageReference] {
        guard case .object(let rows) = state["incoming"]! else { throw IntercomError.storage("Invalid journal") }
        return try rows.filter { $0.1["acknowledged"]?.bool == false }.map { try MessageReference($0.1["reference"]!) }
    }
    func acknowledged(_ ref: MessageReference) async throws {
        try await gate.acquire(); defer { Task { await gate.release() } }
        let id = try ref.storageKey
        guard let row = state["incoming"]?[id] else { throw IntercomError.storage("Unknown delivery") }
        try await commit(state.setting("incoming",state["incoming"]!.setting(id,row.setting("acknowledged",.bool(true)))))
    }
    public func cachedMessages() throws -> [ReceivedMessage] {
        guard case .object(let rows) = state["incoming"]! else { throw IntercomError.storage("Invalid journal") }
        return try rows.compactMap { _, row in
            guard let metadata = row["metadata"] else { return nil }
            return try ReceivedMessage(metadata:metadata, attachment:row["attachment"]?.string.map(WireCrypto.decode))
        }
    }
    public func evictPayload(_ ref: MessageReference) async throws {
        try await gate.acquire(); defer { Task { await gate.release() } }
        let id = try ref.storageKey
        guard let row = state["incoming"]?[id] else { return }
        guard row["acknowledged"]?.bool == true else { throw IntercomError.storage("Cannot evict unacknowledged payload") }
        try await commit(state.setting("incoming",state["incoming"]!.setting(id,row.without("metadata").without("attachment"))))
    }
    func cursor() -> String? { state["cursor"]?.string }
    func cursor(_ value: String) async throws {
        try await gate.acquire(); defer { Task { await gate.release() } }
        try await commit(state.setting("cursor",.string(value)))
    }
}
