package family.intercom.kotlin
import kotlinx.serialization.json.*
import java.net.URI
import java.util.UUID

internal object AddressPairing {
    fun origin(address: String,allowHTTP: Boolean): URI {
        val text=address.trim()
        val url=family.intercom.kotlin.origin(if("://" in text)text else (if(allowHTTP)"http://" else "https://")+text,allowHTTP)
        return if(url.scheme=="http" && url.port<0)URI("$url:3210") else url
    }
    fun hash(value: JsonElement)=Crypto.hex(Crypto.hash(Wire.bytes(value)))
    fun prepare(current: JsonObject,origin: URI,name: String,capabilities: DeviceCapabilities = DeviceCapabilities()): JsonObject {
        val trimmed=name.trim();require(trimmed.isNotEmpty() && trimmed.length<=80)
        if("seed" in current) {
            check("pairing" in current && current.string("origin")==origin.toString() &&
                current.getValue("pairing").jsonObject.getValue("request").jsonObject.string("name")==trimmed) { "Identity already exists; never silently replace it" }
            return current
        }
        val key=Crypto.SigningKey();val nonce=Wire.b64(Crypto.random(32))
        val caps=capabilities.json()
        val request=Wire.obj("protocol" to j(4),"requestId" to j(UUID.randomUUID().toString()),"name" to j(trimmed),"publicKey" to j(key.publicKey),
            "scope" to j("device"),"capabilities" to caps,"commitment" to j(hash(Wire.array(j("intercom-v4/pairing-commitment"),j(nonce)))))
        return Wire.obj("origin" to j(origin.toString()),"scope" to j("device"),"seed" to j(Wire.b64(key.seed)),
            "pairing" to Wire.obj("request" to request,"clientNonce" to j(nonce)))
    }
    private fun key(profile: JsonObject)=Crypto.SigningKey(Wire.decode(profile.string("seed")))
    fun packet(profile: JsonObject): JsonObject {
        val request=profile.getValue("pairing").jsonObject.getValue("request").jsonObject
        return JsonObject(request+("signature" to j(key(profile).sign("intercom-v4/pairing-request",request))))
    }
    fun offer(profile: JsonObject,signed: JsonObject): JsonObject {
        val pairing=profile.getValue("pairing").jsonObject
        pairing["offer"]?.let { check(Wire.canonical(it)==Wire.canonical(signed)) { "Pairing offer changed" } }
        val gateway=signed.string("gatewayPublicKey")
        val offer=Crypto.verified(gateway,"intercom-v4/pairing-offer",signed)
        Wire.fields(offer,"protocol","pairingId","gatewayId","gatewayPublicKey","request","serverNonce","expiresAt")
        uuid(offer.string("pairingId"));uuid(offer.string("gatewayId"))
        check(offer.integer("protocol")==4L && Wire.canonical(offer.getValue("request"))==Wire.canonical(pairing.getValue("request")) &&
            offer.integer("expiresAt")>System.currentTimeMillis() && offer.integer("expiresAt")<=System.currentTimeMillis()+600000 &&
            Wire.decode(offer.string("serverNonce")).size==32) { "Pairing offer mismatch" }
        return JsonObject(profile+mapOf("gatewayKey" to j(gateway),"gatewayId" to offer.getValue("gatewayId"),"pairing" to JsonObject(pairing+("offer" to signed))))
    }
    fun confirmation(profile: JsonObject): JsonObject {
        val pairing=profile.getValue("pairing").jsonObject;val offer=pairing.getValue("offer").jsonObject
        val body=Wire.obj("pairingId" to offer.getValue("pairingId"),"offerHash" to j(hash(offer)),"clientNonce" to pairing.getValue("clientNonce"))
        return JsonObject(body+("signature" to j(key(profile).sign("intercom-v4/pairing-confirm",body))))
    }
    fun answer(profile: JsonObject,signed: JsonObject): JsonObject {
        val pairing=profile.getValue("pairing").jsonObject;val offer=pairing.getValue("offer").jsonObject
        val body=Crypto.verified(profile.string("gatewayKey"),"intercom-v4/pairing-answer",signed)
        Wire.fields(body,"protocol","enrollmentId","gatewayId","gatewayPublicKey","offer","clientNonce","expiresAt","code")
        val code=(hash(body.without("code")).take(12).toLong(16)%1000000).toString().padStart(6,'0')
        check(body.integer("protocol")==4L && body.string("enrollmentId")==offer.string("pairingId") && body.string("gatewayId")==profile.string("gatewayId") && body.string("gatewayPublicKey")==profile.string("gatewayKey") &&
            Wire.canonical(body.getValue("offer"))==Wire.canonical(offer) && body.string("clientNonce")==pairing.string("clientNonce") &&
            body.integer("expiresAt")==offer.integer("expiresAt") && body.integer("expiresAt")>System.currentTimeMillis() && body.string("code")==code) { "Pairing transcript mismatch" }
        return JsonObject(profile.filterKeys { it!="pairing" }+mapOf("enrollmentId" to j(uuid(body.string("enrollmentId"))),"code" to j(code),"pairingMethod" to j("address")))
    }
}
