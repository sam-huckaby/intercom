import Foundation
import CryptoKit
import Security

public enum WireCrypto {
    public static let suite = "intercom-v4/MLKEM768-X25519/HKDF-SHA256/AES256GCM/Ed25519+MLDSA65"
    public static func base64(_ data: Data) -> String { data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
    public static func decode(_ text: String) throws -> Data {
        guard text.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95 }) else { throw IntercomError.invalidProtocol("Invalid base64url") }
        let padded = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + String(repeating: "=", count: (4 - text.count % 4) % 4)
        guard let data = Data(base64Encoded: padded), base64(data) == text else { throw IntercomError.invalidProtocol("Noncanonical base64url") }
        return data
    }
    public static func random(_ size: Int) throws -> Data {
        var data = Data(count: size)
        let status = data.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, size, $0.baseAddress!) }
        guard status == errSecSuccess else { throw IntercomError.storage("Secure random unavailable") }; return data
    }
    public static func hash(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }
    public static func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }
    public static func fingerprint(_ key: String) throws -> String { hex(hash(try decode(key))) }
    private static let edPrefix = Data([0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00])
    private static let pqPrefix = Data([0x30,0x82,0x07,0xb2,0x30,0x0b,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x03,0x12,0x03,0x82,0x07,0xa1,0x00])
    public struct SigningKey: Sendable {
        private let key: Curve25519.Signing.PrivateKey
        public init() { key = .init() }
        public init(seed: Data) throws { key = try .init(rawRepresentation: seed) }
        public var seed: Data { key.rawRepresentation }
        public var publicKey: String { base64(edPrefix + key.publicKey.rawRepresentation) }
        public func sign(_ data: Data) throws -> String { base64(try key.signature(for: data)) }
        public func sign(context: String, body: JSON) throws -> String { try sign(JSON.array([.string(context),body]).canonicalData()) }
    }
    public static func verify(key: String, data: Data, signature: String) -> Bool {
        do {
            let encoded = try decode(key), sig = try decode(signature)
            guard encoded.count == 44, encoded.starts(with: edPrefix), sig.count == 64 else { return false }
            return try Curve25519.Signing.PublicKey(rawRepresentation: encoded.dropFirst(edPrefix.count)).isValidSignature(sig, for: data)
        } catch { return false }
    }
    public static func verified(key: String, context: String, signed: JSON) throws -> JSON {
        let body = signed.without("signature")
        guard verify(key: key, data: try JSON.array([.string(context),body]).canonicalData(), signature: try signed.requireString("signature")) else { throw IntercomError.untrustedGateway }
        return body
    }
    public struct RelayIdentity: Sendable {
        public let id: String, name: String, ed: SigningKey
        private let pq: MLDSA65.PrivateKey
        public init(name: String, id: String = UUID().uuidString.lowercased(), ed: SigningKey = SigningKey(), seed: Data? = nil) throws {
            self.id = id; self.name = name; self.ed = ed
            pq = try seed.map { try MLDSA65.PrivateKey(seedRepresentation: $0, publicKey: nil) } ?? MLDSA65.PrivateKey()
        }
        public var seed: Data { pq.seedRepresentation }
        public var card: JSON { .obj(["v":.integer(4),"suite":.string(suite),"id":.string(id),"name":.string(name),
            "ed":.string(ed.publicKey),"pq":.string(base64(pqPrefix + pq.publicKey.rawRepresentation))]) }
        public func sign(_ value: JSON) throws -> JSON {
            let data = try value.canonicalData()
            return .obj(["ed":.string(try ed.sign(data)),"pq":.string(base64(try pq.signature(for: data)))])
        }
    }
    public static func verifyDual(card: JSON, body: JSON, signature: JSON) -> Bool {
        do {
            try card.fields(["v","suite","id","name","ed","pq"])
            try signature.fields(["ed","pq"])
            guard try card.requireInteger("v") == 4, try card.requireString("suite") == suite else { return false }
            let data = try body.canonicalData(), pub = try decode(card.requireString("pq"))
            guard pub.count == pqPrefix.count + 1952, pub.starts(with: pqPrefix),
                verify(key: try card.requireString("ed"), data: data, signature: try signature.requireString("ed")) else { return false }
            return try MLDSA65.PublicKey(rawRepresentation: pub.dropFirst(pqPrefix.count)).isValidSignature(decode(signature.requireString("pq")), for: data)
        } catch { return false }
    }
    public static func relayFingerprint(_ card: JSON) throws -> String {
        let h = hex(Data(SHA384.hash(data: try card.canonicalData())))
        return stride(from: 0, to: h.count, by: 4).map { offset in
            let start = h.index(h.startIndex, offsetBy: offset); return String(h[start..<h.index(start, offsetBy: 4)])
        }.joined(separator: " ")
    }
}
