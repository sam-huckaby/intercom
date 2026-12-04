import Foundation
import CryptoKit
import Intercom

@main struct Probe {
    static func main() async throws {
        let args = CommandLine.arguments
        let f = try JSON.parse(Data(contentsOf: URL(fileURLWithPath: args[1])))
        for v in f["canonical"]!.array! {
            let actual = try JSON.parse(Data(v.requireString("input").utf8)).canonicalData()
            guard actual == Data(try v.requireString("output").utf8) else { fatalError("JCS mismatch") }
        }
        for bad in f["invalid"]!.array! {
            do { _ = try JSON.parse(Data(bad.string!.utf8)); fatalError("Accepted invalid JSON") } catch {}
        }
        let body = f["body"]!, lan = f["lan"]!, relay = f["relay"]!, h = f["hpke"]!
        guard WireCrypto.verify(key: try lan.requireString("publicKey"), data: try JSON.array([.string("intercom-v4/fixture"),body]).canonicalData(),
            signature: try lan.requireString("signature")), WireCrypto.verifyDual(card: relay["card"]!, body: body, signature: relay["signature"]!) else { fatalError("Node signature mismatch") }
        guard !WireCrypto.verify(key:try lan.requireString("publicKey"), data:try JSON.array([.string("wrong-context"),body]).canonicalData(), signature:try lan.requireString("signature")),
            !WireCrypto.verifyDual(card:relay["card"]!, body:body, signature:relay["signature"]!.setting("pq",.string(WireCrypto.base64(Data(count:3309))))),
            !WireCrypto.verifyDual(card:relay["card"]!, body:body, signature:relay["signature"]!.setting("ed",.string(WireCrypto.base64(Data(count:64))))) else { fatalError("Accepted signature tampering/downgrade") }
        for invalid in [Data([0xc0,0xaf]),Data(("[".repeating(34) + "0" + "]".repeating(34)).utf8),Data(#"{"fraction":0.1}"#.utf8)] {
            do { _ = try JSON.parse(invalid); fatalError("Accepted invalid protocol JSON") } catch {}
        }
        let key = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: WireCrypto.decode(h.requireString("privateKey")), publicKey: nil)
        var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
            info: WireCrypto.decode(h.requireString("info")), encapsulatedKey: WireCrypto.decode(h.requireString("enc")))
        guard try recipient.open(WireCrypto.decode(h.requireString("ciphertext")), authenticating: WireCrypto.decode(h.requireString("aad"))) == WireCrypto.decode(h.requireString("plaintext")) else { fatalError("Node HPKE mismatch") }
        var tamperedRecipient = try HPKE.Recipient(privateKey:key,ciphersuite:.XWingMLKEM768X25519_SHA256_AES_GCM_256,
            info:WireCrypto.decode(h.requireString("info")),encapsulatedKey:WireCrypto.decode(h.requireString("enc")))
        do { _ = try tamperedRecipient.open(WireCrypto.decode(h.requireString("ciphertext")),authenticating:Data("foreign-aad".utf8)); fatalError("Accepted tampered AAD") } catch {}
        let publicKey = try XWingMLKEM768X25519.PublicKey(rawRepresentation: WireCrypto.decode(h.requireString("publicKey")))
        var sender = try HPKE.Sender(recipientKey: publicKey, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: WireCrypto.decode(h.requireString("info")))
        let ed = WireCrypto.SigningKey(), identity = try WireCrypto.RelayIdentity(name: "Swift probe")
        let output: JSON = .obj(["lanPublicKey":.string(ed.publicKey),"lanSignature":.string(try ed.sign(context: "intercom-v4/fixture", body: body)),
            "card":identity.card,"dualSignature":try identity.sign(body),"enc":.string(WireCrypto.base64(sender.encapsulatedKey)),
            "ciphertext":.string(WireCrypto.base64(try sender.seal(WireCrypto.decode(h.requireString("plaintext")), authenticating: WireCrypto.decode(h.requireString("aad")))))])
        try output.canonicalData().write(to: URL(fileURLWithPath: args[2]), options: .atomic)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("intercom-store-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:directory) }
        let file = directory.appendingPathComponent("snapshot")
        let store = EncryptedFileStore(file:file,key:SymmetricKey(size:.bits256))
        let payload = Data("Private test snapshot".utf8)
        try await store.save(payload)
        guard try await store.load() == payload else { fatalError("Encrypted snapshot mismatch") }
        var encrypted = try Data(contentsOf:file)
        guard encrypted.range(of:payload) == nil else { fatalError("Plaintext on disk") }
        encrypted[encrypted.count - 1] ^= 1; try encrypted.write(to:file)
        do { _ = try await store.load(); fatalError("Accepted tampered snapshot") } catch {}
        print("Swift verified Node JCS, Ed25519, ML-DSA-65 and hybrid HPKE.")
    }
}
private extension String { func repeating(_ count: Int) -> String { String(repeating:self,count:count) } }
