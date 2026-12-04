import Foundation

/// All gateway keys in this exchange are provisional until the human verifies
/// the code in their trusted administrator UI and explicitly continues.
enum AddressPairing {
    static func origin(_ address: String, allowHTTP: Bool) throws -> URL {
        let text = address.trimmingCharacters(in:.whitespacesAndNewlines)
        let url = try httpOrigin(text.contains("://") ? text : (allowHTTP ? "http://" : "https://") + text, allowHTTP:allowHTTP)
        var parts = URLComponents(url:url,resolvingAgainstBaseURL:false)!
        if parts.scheme == "http", parts.port == nil { parts.port = 3210 }
        return parts.url!
    }
    static func hash(_ value: JSON) throws -> String { WireCrypto.hex(WireCrypto.hash(try value.canonicalData())) }
    static func prepare(_ current: JSON, origin: URL, name: String) throws -> JSON {
        let trimmed = name.trimmingCharacters(in:.whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf16.count <= 80 else { throw IntercomError.invalidProtocol("Invalid device name") }
        if current["seed"] != nil {
            guard current["pairing"] != nil, current["origin"]?.string == origin.absoluteString,
                current["pairing"]?["request"]?["name"]?.string == trimmed else { throw IntercomError.storage("Identity already exists; never silently replace it") }
            return current
        }
        let key = WireCrypto.SigningKey(), nonce = WireCrypto.base64(try WireCrypto.random(32))
        let capabilities: JSON = .obj(["composeText":.bool(true),"captureAudio":.bool(false),"captureImage":.bool(false),"captureVideo":.bool(false),
            "displayText":.bool(true),"displayImages":.bool(true),"playAudio":.bool(true),"playVideo":.bool(true)])
        let request: JSON = .obj(["protocol":.integer(4),"requestId":.string(UUID().uuidString.lowercased()),"name":.string(trimmed),"publicKey":.string(key.publicKey),
            "scope":.string("device"),"capabilities":capabilities,"commitment":.string(try hash(.array([.string("intercom-v4/pairing-commitment"),.string(nonce)])))])
        return .obj(["origin":.string(origin.absoluteString),"scope":.string("device"),"seed":.string(WireCrypto.base64(key.seed)),
            "pairing":.obj(["request":request,"clientNonce":.string(nonce)])])
    }
    private static func key(_ profile: JSON) throws -> WireCrypto.SigningKey { try .init(seed:WireCrypto.decode(profile.requireString("seed"))) }
    static func packet(_ profile: JSON) throws -> JSON {
        guard let request = profile["pairing"]?["request"] else { throw IntercomError.storage("Missing pairing request") }
        return request.setting("signature",.string(try key(profile).sign(context:"intercom-v4/pairing-request",body:request)))
    }
    static func offer(_ profile: JSON, signed: JSON) throws -> JSON {
        guard let pairing = profile["pairing"], let request = pairing["request"] else { throw IntercomError.storage("Missing pairing request") }
        if let previous = pairing["offer"], try previous.canonicalData() != signed.canonicalData() { throw IntercomError.untrustedGateway }
        let gateway = try signed.requireString("gatewayPublicKey")
        let offer = try WireCrypto.verified(key:gateway,context:"intercom-v4/pairing-offer",signed:signed)
        try offer.fields(["protocol","pairingId","gatewayId","gatewayPublicKey","request","serverNonce","expiresAt"])
        _ = try uuid(offer.requireString("pairingId")); _ = try uuid(offer.requireString("gatewayId"))
        guard try offer.requireInteger("protocol") == 4, let echoed = offer["request"], try echoed.canonicalData() == request.canonicalData(),
            try offer.requireInteger("expiresAt") > now(), try offer.requireInteger("expiresAt") <= now() + 600000,
            try WireCrypto.decode(offer.requireString("serverNonce")).count == 32 else { throw IntercomError.untrustedGateway }
        return profile.setting("gatewayKey",.string(gateway)).setting("gatewayId",offer["gatewayId"]!)
            .setting("pairing",pairing.setting("offer",signed))
    }
    static func confirmation(_ profile: JSON) throws -> JSON {
        guard let pairing = profile["pairing"], let offer = pairing["offer"] else { throw IntercomError.storage("Missing pairing offer") }
        let body: JSON = .obj(["pairingId":.string(try offer.requireString("pairingId")),"offerHash":.string(try hash(offer)),"clientNonce":.string(try pairing.requireString("clientNonce"))])
        return body.setting("signature",.string(try key(profile).sign(context:"intercom-v4/pairing-confirm",body:body)))
    }
    static func answer(_ profile: JSON, signed: JSON) throws -> JSON {
        guard let pairing = profile["pairing"], let offer = pairing["offer"] else { throw IntercomError.storage("Missing pairing offer") }
        let body = try WireCrypto.verified(key:profile.requireString("gatewayKey"),context:"intercom-v4/pairing-answer",signed:signed)
        try body.fields(["protocol","enrollmentId","gatewayId","gatewayPublicKey","offer","clientNonce","expiresAt","code"])
        let code = String(format:"%06lld",Int64(try hash(body.without("code")).prefix(12),radix:16)! % 1000000)
        guard try body.requireInteger("protocol") == 4, try body.requireString("gatewayId") == profile.requireString("gatewayId"),
            try body.requireString("enrollmentId") == offer.requireString("pairingId"),
            try body.requireString("gatewayPublicKey") == profile.requireString("gatewayKey"),
            let echoed = body["offer"], try echoed.canonicalData() == offer.canonicalData(),
            try body.requireString("clientNonce") == pairing.requireString("clientNonce"), try body.requireInteger("expiresAt") == offer.requireInteger("expiresAt"),
            try body.requireInteger("expiresAt") > now(), try body.requireString("code") == code else { throw IntercomError.untrustedGateway }
        return profile.without("pairing").setting("enrollmentId",.string(try uuid(body.requireString("enrollmentId"))))
            .setting("code",.string(code)).setting("pairingMethod",.string("address"))
    }
}
