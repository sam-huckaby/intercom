package family.intercom.kotlin

import kotlinx.serialization.json.*
import java.net.URI
import java.util.UUID

enum class Acceptance { ACCEPTED, REJECTED, UNCONFIRMED }
/** Advertise only operations the host UI actually implements. */
data class DeviceCapabilities(
    val composeText: Boolean = true, val displayText: Boolean = true,
    val displayImages: Boolean = true, val playAudio: Boolean = true, val playVideo: Boolean = true,
    val captureAudio: Boolean = false, val captureImage: Boolean = false, val captureVideo: Boolean = false,
) {
    internal fun json() = Wire.obj("composeText" to j(composeText), "displayText" to j(displayText),
        "displayImages" to j(displayImages), "playAudio" to j(playAudio), "playVideo" to j(playVideo),
        "captureAudio" to j(captureAudio), "captureImage" to j(captureImage), "captureVideo" to j(captureVideo))
}
class SdkException(val code: String, val acceptance: Acceptance, cause: Throwable? = null) : RuntimeException(code, cause)
data class Destination(val deviceId: String, val peerId: String? = null) {
    init { uuid(deviceId); peerId?.let(::uuid) }
    internal fun json() = JsonObject(buildMap { put("deviceId", j(deviceId)); peerId?.let { put("peerId", j(it)) } })
}
data class MessageRef(val id: String, val sourceId: String, val peerId: String? = null) {
    init { uuid(id); uuid(sourceId); peerId?.let(::uuid) }
    internal fun json() = JsonObject(buildMap { put("id", j(id)); put("sourceId", j(sourceId)); peerId?.let { put("peerId", j(it)) } })
    internal val key get() = Crypto.hex(Crypto.hash(Wire.bytes(json())))
    internal companion object { fun parse(o: JsonObject) = MessageRef(o.string("id"), o.string("sourceId"), o["peerId"]?.jsonPrimitive?.content) }
}
class Attachment(val mime: String, bytes: ByteArray) {
    private val content = bytes.copyOf()
    init { require(mime in setOf("image/jpeg","image/png","image/webp","audio/mpeg","audio/mp4","audio/ogg","audio/wav","video/mp4","video/webm")); require(content.size in 1..8*1024*1024) }
    fun bytes() = content.copyOf()
    internal fun json() = Wire.obj("mime" to j(mime), "size" to j(content.size.toLong()), "sha256" to j(Crypto.hex(Crypto.hash(content))), "base64" to j(Wire.b64(content)))
}
class PreparedMessage internal constructor(internal val body: JsonObject) { val id = uuid(body.string("id")) }
class ReceivedMessage internal constructor(val metadata: JsonObject, bytes: ByteArray?) {
    val reference = MessageRef.parse(metadata)
    val text = metadata.string("text")
    private val content = bytes?.copyOf()
    fun attachment() = content?.copyOf()
}
data class DeliveryResult(val id: String, val acceptance: Acceptance, val delivery: String, val details: JsonObject) {
    fun label(nowMillis: Long = System.currentTimeMillis()): String = when {
        delivery=="opened" -> "Opened"
        delivery=="delivered" -> "Delivered"
        delivery=="canceled" -> "Canceled"
        acceptance==Acceptance.REJECTED -> "Failed"
        acceptance!=Acceptance.ACCEPTED || delivery=="expired" || "archivedAt" in details && nowMillis-details.integer("archivedAt")>=60000 -> "Delivery unconfirmed"
        else -> "Delivering…"
    }
    internal companion object {
        fun parse(o: JsonObject) = DeliveryResult(uuid(o.string("id")), Acceptance.valueOf(o.string("acceptance").uppercase()), o.string("delivery"), o)
    }
}
data class Device(val id: String, val name: String, val canSend: Boolean, val destination: Destination, val details: JsonObject)
data class Directory(val devices: List<Device>, val attachmentBytes: Long) {
    internal companion object {
        fun parse(o: JsonObject): Directory {
            Wire.fields(o,"deviceId","gatewayId","household","attachmentBytes","devices","remoteDevices")
            return Directory(listOf("devices","remoteDevices").flatMap { key -> o.getValue(key).jsonArray.map {
                val d=it.jsonObject; val peer=d["peerId"]?.jsonPrimitive?.content
                Device(uuid(d.string("id")),d.string("name"),d.getValue("canSend").jsonPrimitive.boolean,Destination(d.string("id"),peer),d)
            } },o.integer("attachmentBytes"))
        }
    }
}
class Invitation private constructor(internal val value: JsonObject, val origin: URI, internal val testRelay: Boolean) {
    val gatewayId = uuid(value.string("gatewayId"))
    val gatewayKey = value.string("gatewayPublicKey")
    val scope = value.string("scope")
    companion object {
        fun parse(bytes: ByteArray, allowPlaintextLAN: Boolean = false, allowLoopbackRelayTest: Boolean = false): Invitation {
            val o=Wire.parse(bytes).jsonObject
            Wire.fields(o,"protocol","invitationId","secret","expiresAt","gatewayId","gatewayPublicKey","gatewayKeyFingerprint","lanUrl","scope","relay")
            require(o.integer("protocol")==4L && o.integer("expiresAt")>System.currentTimeMillis())
            uuid(o.string("invitationId")); require(o.string("scope") in setOf("device","phone","lan-test"))
            check(Crypto.fingerprint(o.string("gatewayPublicKey"))==o.string("gatewayKeyFingerprint")) { "Gateway fingerprint mismatch" }
            return Invitation(o,origin(o.string("lanUrl"),allowPlaintextLAN),allowLoopbackRelayTest)
        }
    }
    override fun toString() = "Intercom invitation (redacted)"
}
internal fun uuid(s: String): String { require(UUID.fromString(s).toString().equals(s,ignoreCase=true));return s }
internal fun origin(url: String, allowHttp: Boolean): URI {
    val u=URI(url)
    require(u.host!=null && u.userInfo==null && u.query==null && u.fragment==null && u.path in setOf("","/") && (u.scheme=="https" || allowHttp && u.scheme=="http"))
    return URI("${u.scheme}://${u.rawAuthority}")
}
