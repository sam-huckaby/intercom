package family.intercom.kotlin

import kotlinx.coroutines.*
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.*
import java.net.URI
import java.util.UUID
import java.io.ByteArrayOutputStream

/** Independent Kotlin protocol implementation; no dependency on the Java SDK. */
class IntercomClient private constructor(
    private val identityStore: BlobStore,
    private val journal: Journal,
    private var profile: JsonObject,
    commandTransport: Transport,
    watchTransport: Transport,
) : AutoCloseable {
    companion object {
        suspend fun open(identityStore: BlobStore,journal: Journal,commandTransport: Transport = HttpTransport(),watchTransport: Transport = HttpTransport()): IntercomClient {
            val bytes=identityStore.load()
            return IntercomClient(identityStore,journal,bytes?.let { Wire.parse(it).jsonObject } ?: JsonObject(emptyMap()),commandTransport,watchTransport)
        }
    }
    private val commands=LanSession(commandTransport)
    private val watch=LanSession(watchTransport)
    private val operations=Mutex()
    private var relay: RelayLink?=null
    private var useRelay=false
    @Volatile private var suspended=false
    private suspend fun save(next: JsonObject) { identityStore.save(Wire.bytes(next));profile=next }
    private fun key()=Crypto.SigningKey(Wire.decode(profile.string("seed")))
    private fun relay()=relay ?: RelayLink(profile).also { relay=it }
    /** Show the code; only check approval/connect after the administrator has
     * entered it in the trusted gateway UI. Lost-response retries keep the keys. */
    suspend fun requestPairing(gatewayAddress: String,name: String,allowPlaintextLan: Boolean = false,
        capabilities: DeviceCapabilities = DeviceCapabilities()): String = operations.withLock {
        val origin=AddressPairing.origin(gatewayAddress,allowPlaintextLan)
        save(AddressPairing.prepare(profile,origin,name,capabilities))
        val offer=commands.transport.post(origin,"/api/v4/pairing/request",AddressPairing.packet(profile))
        save(AddressPairing.offer(profile,offer))
        val answer=commands.transport.post(origin,"/api/v4/pairing/confirm",AddressPairing.confirmation(profile))
        save(AddressPairing.answer(profile,answer));profile.string("code")
    }
    suspend fun beginEnrollment(invitation: Invitation,name: String): String = operations.withLock {
        check("seed" !in profile) { "Identity already exists; never silently replace it" }
        require(name.isNotBlank() && name.length<=80)
        val key=Crypto.SigningKey()
        val next=mutableMapOf<String,JsonElement>("origin" to j(invitation.origin.toString()),"gatewayId" to j(invitation.gatewayId),
            "gatewayKey" to j(invitation.gatewayKey),"scope" to j(invitation.scope),"seed" to j(Wire.b64(key.seed)))
        if(invitation.scope=="phone") {
            val phone=Crypto.RelayIdentity(name)
            next["relay"]=RelayLink.bootstrap(invitation.value,invitation.testRelay)
            next["phone"]=Wire.obj("id" to j(phone.id),"name" to j(phone.name),"edSeed" to j(Wire.b64(phone.ed.seed)),"pqSeed" to j(Wire.b64(phone.seed)))
        }
        save(JsonObject(next))
        val capabilities=JsonObject(listOf("composeText","displayText","displayImages","playAudio","playVideo").associateWith { j(true) }+
            listOf("captureAudio","captureImage","captureVideo").associateWith { j(false) })
        var unsigned=Wire.obj("invitationId" to invitation.value.getValue("invitationId"),"secret" to invitation.value.getValue("secret"),
            "name" to j(name.trim()),"publicKey" to j(key.publicKey),"capabilities" to capabilities,"clientNonce" to j(Wire.b64(Crypto.random(32))))
        if("phone" in profile) {
            unsigned=JsonObject(unsigned+("relayCard" to RelayLink.phone(profile).card))
            unsigned=JsonObject(unsigned+("relayProof" to RelayLink.phone(profile).sign(Wire.array(j("intercom-v4/enrollment-relay"),unsigned))))
        }
        val packet=JsonObject(unsigned+("signature" to j(key.sign("intercom-v4/enrollment",unsigned))))
        val signed=try { commands.transport.post(invitation.origin,"/api/v4/enroll",packet) }
        catch(error: SdkException) {
            if("phone" !in profile)throw error
            relay().enrollProvisional();useRelay=true
            relay().raw(Wire.obj("op" to j("device.enroll"),"body" to packet)).jsonObject
        }
        val answer=Crypto.verified(invitation.gatewayKey,"intercom-v4/enrollment-answer",signed)
        Wire.fields(answer,"protocol","enrollmentId","gatewayId","gatewayPublicKey","request","serverNonce","expiresAt","code")
        check(answer.integer("protocol")==4L && answer.string("gatewayId")==invitation.gatewayId && answer.string("gatewayPublicKey")==invitation.gatewayKey &&
            Wire.canonical(answer.getValue("request"))==Wire.canonical(unsigned) && answer.integer("expiresAt")>System.currentTimeMillis() &&
            Wire.decode(answer.string("serverNonce")).size==32) { "Enrollment transcript mismatch" }
        val code=(Crypto.hex(Crypto.hash(Wire.bytes(answer.without("code")))).take(12).toLong(16)%1000000).toString().padStart(6,'0')
        check(code==answer.string("code")) { "Comparison code mismatch" }
        save(JsonObject(profile+mapOf("enrollmentId" to answer.getValue("enrollmentId"),"code" to j(code))))
        code
    }
    suspend fun checkEnrollment(): Boolean = operations.withLock { checkEnrollmentNow() }
    private suspend fun checkEnrollmentNow(): Boolean {
        if("deviceId" in profile)return true
        val unsigned=Wire.obj("enrollmentId" to profile.getValue("enrollmentId"),"challenge" to j(Wire.b64(Crypto.random(32))))
        val packet=JsonObject(unsigned+("signature" to j(key().sign("intercom-v4/enrollment-status",unsigned))))
        try {
            val response=Crypto.verified(profile.string("gatewayKey"),"intercom-v4/enrollment-status-answer",
                commands.transport.post(URI(profile.string("origin")),"/api/v4/enrollment-status",packet))
            Wire.fields(response,"enrollmentId","challenge","approved","deviceId")
            check(response.string("enrollmentId")==unsigned.string("enrollmentId") && response.string("challenge")==unsigned.string("challenge"))
            if(!response.getValue("approved").jsonPrimitive.boolean)return false
            save(JsonObject(profile+("deviceId" to j(uuid(response.string("deviceId"))))));return true
        } catch(error: SdkException) {
            if("phone" !in profile)throw error
            try {
                val directory=relay().rpc("directory.list",JsonObject(emptyMap())).jsonObject
                save(JsonObject(profile+("deviceId" to j(uuid(directory.string("deviceId"))))));useRelay=true;return true
            } catch(remote: SdkException) { if(remote.code=="RELAY_REJECTED")return false;throw remote }
        }
    }
    suspend fun connect() = operations.withLock {
        suspended=false
        if(!checkEnrollmentNow())throw SdkException("AWAITING_APPROVAL",Acceptance.REJECTED)
        try { commands.connect(profile,key());useRelay=false }
        catch(error: SdkException) { if("phone" !in profile)throw error;relay().connect();useRelay=true }
    }
    private suspend fun rpc(operation: String,body: JsonObject,watching: Boolean = false): JsonElement {
        check(!suspended) { "Connection suspended; explicitly connect again" }
        check("deviceId" in profile && "revoked" !in profile) { "Active enrollment required" }
        return if(useRelay)relay().rpc(operation,body) else (if(watching)watch else commands).rpc(profile,key(),operation,body)
    }
    suspend fun listDevices(): Directory = operations.withLock { Directory.parse(rpc("directory.list",JsonObject(emptyMap())).jsonObject) }
    suspend fun prepareMessage(destination: Destination,text: String,attachment: Attachment? = null): PreparedMessage = operations.withLock {
        require(text.length<=16000 && (text.isNotBlank() || attachment!=null))
        val body=mutableMapOf<String,JsonElement>("id" to j(UUID.randomUUID().toString()),"destination" to destination.json(),"text" to j(text))
        attachment?.let { body["attachment"]=it.json() }
        PreparedMessage(JsonObject(body)).also { journal.prepare(it) }
    }
    suspend fun send(message: PreparedMessage): DeliveryResult = operations.withLock { sendNow(message) }
    suspend fun retry(id: String): DeliveryResult = operations.withLock { sendNow(journal.outgoing(uuid(id))) }
    private suspend fun sendNow(message: PreparedMessage): DeliveryResult {
        journal.prepare(message)
        try { val result=rpc("message.send",message.body).jsonObject;journal.status(message.id,result);return DeliveryResult.parse(result) }
        catch(error: Exception) {
            // Preserve the ambiguity even when a caller cancels its wait.
            withContext(NonCancellable) { journal.status(message.id,Wire.obj("id" to j(message.id),"acceptance" to j(if(error is SdkException && error.acceptance==Acceptance.REJECTED)"rejected" else "unconfirmed"),"delivery" to j("pending"))) }
            throw error
        }
    }
    suspend fun getStatus(ref: MessageRef): DeliveryResult = operations.withLock { DeliveryResult.parse(rpc("message.status",ref.json()).jsonObject) }
    suspend fun cancel(ref: MessageRef): JsonObject = operations.withLock {
        require(ref.sourceId==profile.string("deviceId"))
        journal.cancellation(ref.id,Wire.obj("state" to j("requested")))
        try { rpc("message.cancel",ref.json()).jsonObject.also { journal.cancellation(ref.id,it) } }
        catch(error: Exception) { withContext(NonCancellable) { journal.cancellation(ref.id,Wire.obj("state" to j("unconfirmed"))) };throw error }
    }
    suspend fun markOpened(ref: MessageRef) = operations.withLock { rpc("message.acknowledge",JsonObject(ref.json()+("status" to j("opened"))));Unit }
    suspend fun setOpenedReceiptsEnabled(enabled: Boolean) = operations.withLock { rpc("device.preferences",Wire.obj("openedReceipts" to j(enabled)));Unit }
    private suspend fun acknowledge() {
        for(ref in journal.acknowledgments()) { rpc("message.acknowledge",JsonObject(ref.json()+("status" to j("delivered"))));journal.acknowledged(ref) }
    }
    suspend fun receivePendingMessages(): List<ReceivedMessage> = operations.withLock { receive() }
    private suspend fun receive(): List<ReceivedMessage> {
        acknowledge();val received=mutableListOf<ReceivedMessage>();var cursor: String?=null
        do {
            val page=rpc("inbox.list",cursor?.let { Wire.obj("cursor" to j(it)) } ?: JsonObject(emptyMap())).jsonObject
            for(item in page.getValue("items").jsonArray) {
                val metadata=item.jsonObject;val ref=MessageRef.parse(metadata);var media: ByteArray?=null
                metadata["attachment"]?.takeUnless { it is JsonNull }?.jsonObject?.let { attachment ->
                    val total=attachment.integer("size");check(total in 1..8*1024*1024)
                    val bytes=ByteArrayOutputStream();val digest=attachment.string("sha256")
                    while(bytes.size()<total) {
                        val chunk=rpc("attachment.get",JsonObject(ref.json()+("offset" to j(bytes.size().toLong())))).jsonObject
                        val part=Wire.decode(chunk.string("data"))
                        check(chunk.integer("offset")==bytes.size().toLong() && chunk.integer("total")==total && chunk.string("sha256")==digest &&
                            part.size in 1..49152 && bytes.size()+part.size<=total) { "Attachment framing" }
                        bytes.write(part)
                    }
                    media=bytes.toByteArray();check(Crypto.hex(Crypto.hash(media!!))==digest) { "Attachment digest mismatch" }
                }
                val message=ReceivedMessage(metadata,media)
                if(journal.received(message))received.add(message)
                acknowledge()
            }
            cursor=if(page.getValue("hasMore").jsonPrimitive.boolean)page.string("cursor") else null
        }while(cursor!=null)
        return received
    }
    suspend fun synchronize() = operations.withLock { synchronizeNow() }
    private suspend fun synchronizeNow() {
        val reset=rpc("changes.list",Wire.obj("reset" to j(true))).jsonObject
        receive()
        for(message in journal.outgoing()) {
            val destination=message.body.getValue("destination").jsonObject
            val ref=MessageRef(message.id,profile.string("deviceId"),destination["peerId"]?.jsonPrimitive?.content)
            try { journal.status(message.id,rpc("message.status",ref.json()).jsonObject) }
            catch(error: SdkException) { if(error.acceptance==Acceptance.UNCONFIRMED)throw error }
        }
        journal.cursor(reset.string("cursor"))
    }
    /** Foreground only. Cancel collection when backgrounded; no send/cancel replay. */
    fun observeChanges(): Flow<JsonObject> = flow {
        if(journal.cursor()==null)synchronize()
        try {
            while(currentCoroutineContext().isActive) {
                try {
                    val changes=rpc("changes.list",Wire.obj("cursor" to j(journal.cursor()!!),"waitMs" to j(25000)),true).jsonObject
                    receivePendingMessages()
                    for(change in changes.getValue("items").jsonArray)emit(change.jsonObject)
                    journal.cursor(changes.string("cursor"))
                } catch(error: SdkException) { if(error.code=="RESYNC_REQUIRED")synchronize() else throw error }
            }
        } finally { watch.transport.cancel() }
    }
    suspend fun disconnectHousehold(): JsonObject = operations.withLock {
        val result=rpc("device.disconnect",JsonObject(emptyMap())).jsonObject
        save(JsonObject(profile+("revoked" to j(true))));suspendConnection();result
    }
    fun suspendConnection() { suspended=true;commands.transport.cancel();watch.transport.cancel();relay?.close();relay=null }
    override fun close() { suspendConnection();commands.transport.close();watch.transport.close() }
}
