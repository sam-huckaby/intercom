package family.intercom.kotlin
import org.junit.Test
import kotlin.test.*
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.*
import java.util.UUID
import java.nio.file.Files
import javax.crypto.spec.SecretKeySpec

class ProtocolTest {
    @Test fun textOnlyHostAdvertisesOnlyImplementedCapabilities() {
        val staged=AddressPairing.prepare(JsonObject(emptyMap()),AddressPairing.origin("gateway.local",true),"Kitchen",
            DeviceCapabilities(displayImages=false,playAudio=false,playVideo=false))
        val caps=staged.getValue("pairing").jsonObject.getValue("request").jsonObject.getValue("capabilities").jsonObject
        assertEquals(setOf("composeText","displayText"),caps.filterValues { it.jsonPrimitive.boolean }.keys)
        val resumed=AddressPairing.prepare(staged,AddressPairing.origin("gateway.local",true),"Kitchen")
        assertEquals(staged,resumed) // Resumption never changes an already committed request.
    }
    @Test fun addressPairingPinsOfferAndChecksCode() {
        val staged=AddressPairing.prepare(JsonObject(emptyMap()),AddressPairing.origin("gateway.local",true),"Kitchen")
        assertEquals("http://gateway.local:3210",staged.string("origin"))
        val pairing=staged.getValue("pairing").jsonObject;val gateway=Crypto.SigningKey()
        val unsigned=Wire.obj("protocol" to j(4),"pairingId" to j(UUID.randomUUID().toString()),"gatewayId" to j(UUID.randomUUID().toString()),
            "gatewayPublicKey" to j(gateway.publicKey),"request" to pairing.getValue("request"),"serverNonce" to j(Wire.b64(Crypto.random(32))),
            "expiresAt" to j(System.currentTimeMillis()+600800))
        fun signed(context: String,body: JsonObject)=JsonObject(body+("signature" to j(gateway.sign(context,body))))
        val offer=signed("intercom-v4/pairing-offer",unsigned);val pinned=AddressPairing.offer(staged,offer)
        val altered=JsonObject(unsigned+("serverNonce" to j(Wire.b64(Crypto.random(32)))))
        assertFails { AddressPairing.offer(pinned,signed("intercom-v4/pairing-offer",altered)) }
        val transcript=Wire.obj("protocol" to j(4),"enrollmentId" to unsigned.getValue("pairingId"),"gatewayId" to unsigned.getValue("gatewayId"),
            "gatewayPublicKey" to j(gateway.publicKey),"offer" to offer,"clientNonce" to pairing.getValue("clientNonce"),"expiresAt" to unsigned.getValue("expiresAt"))
        val code=(AddressPairing.hash(transcript).take(12).toLong(16)%1000000).toString().padStart(6,'0')
        val answer=signed("intercom-v4/pairing-answer",JsonObject(transcript+("code" to j(code))))
        assertEquals(code,AddressPairing.answer(pinned,answer).string("code"))
        assertFails { AddressPairing.answer(pinned,signed("intercom-v4/pairing-answer",JsonObject(transcript+("code" to j(if(code=="000000")"111111" else "000000"))))) }
        val changedId=JsonObject(transcript+("enrollmentId" to j(UUID.randomUUID().toString())))
        val changedCode=(AddressPairing.hash(changedId).take(12).toLong(16)%1000000).toString().padStart(6,'0')
        assertFails { AddressPairing.answer(pinned,signed("intercom-v4/pairing-answer",JsonObject(changedId+("code" to j(changedCode))))) }
        assertFails { AddressPairing.prepare(pinned,AddressPairing.origin("different.local",true),"Kitchen") }
    }
    private class Gateway : Transport {
        val gateway=Crypto.SigningKey();val client=Crypto.SigningKey()
        val device=UUID.randomUUID().toString();val home=UUID.randomUUID().toString();val session=UUID.randomUUID().toString()
        val profile=Wire.obj("origin" to j("http://127.0.0.1"),"deviceId" to j(device),"gatewayId" to j(home),"gatewayKey" to j(gateway.publicKey))
        var last: JsonObject?=null
        var replay=false;var wrongRequest=false;var wrongContext=false;var sequence=0L
        var clockOffset=0L
        private fun signed(context: String,body: JsonObject)=JsonObject(body+("signature" to j(gateway.sign(context,body))))
        override suspend fun post(origin: java.net.URI,path: String,body: JsonObject): JsonObject {
            if(path.endsWith("/challenge"))return signed(if(wrongContext)"wrong-context" else "intercom-v4/handshake-answer",Wire.obj(
                "protocol" to j(4),"suite" to j("Ed25519"),"transport" to j("lan"),"sessionId" to j(session),"deviceId" to j(device),"gatewayId" to j(home),
                "deviceKeyFingerprint" to j(Crypto.fingerprint(client.publicKey)),"gatewayKeyFingerprint" to j(Crypto.fingerprint(gateway.publicKey)),
                "clientChallenge" to body.getValue("challenge"),"serverChallenge" to j(Wire.b64(Crypto.random(32))),"expiresAt" to j(System.currentTimeMillis()+30000+clockOffset)))
            if(path.endsWith("/confirm"))return signed("intercom-v4/session-ready",Wire.obj("protocol" to j(4),"sessionId" to j(session),"expiresAt" to j(System.currentTimeMillis()+900000+clockOffset)))
            assertTrue(Crypto.verify(client.publicKey,Wire.bytes(Wire.array(j("intercom-v4/request"),body.without("signature"))),body.string("signature")))
            if(replay)last?.let { return it }
            return signed("intercom-v4/response",Wire.obj("protocol" to j(4),"sessionId" to j(session),"sequence" to j(++sequence),
                "requestId" to j(if(wrongRequest)UUID.randomUUID().toString() else body.string("requestId")),"ok" to j(true),"result" to Wire.obj("ok" to j(true)))).also { last=it }
        }
        override fun cancel(){}
    }
    @Test fun signedResponseBinding(): Unit = runBlocking {
        var gateway=Gateway();var lane=LanSession(gateway)
        lane.rpc(gateway.profile,gateway.client,"directory.list",JsonObject(emptyMap()));gateway.replay=true
        assertFails { lane.rpc(gateway.profile,gateway.client,"directory.list",JsonObject(emptyMap())) }
        gateway=Gateway();gateway.wrongRequest=true;lane=LanSession(gateway)
        assertFails { lane.rpc(gateway.profile,gateway.client,"directory.list",JsonObject(emptyMap())) }
        gateway=Gateway();gateway.wrongContext=true;lane=LanSession(gateway)
        assertFails { lane.rpc(gateway.profile,gateway.client,"directory.list",JsonObject(emptyMap())) }
    }
    @Test fun boundedClockSkewDoesNotExtendExpiredResponses() {
        val now=1000000L
        for (lifetime in listOf(30000L,600000L,900000L)) {
            for (offset in listOf(-800L,0L,800L,5000L))
                ProtocolExpiry.requireValid(now+lifetime+offset,lifetime,now)
            assertFails { ProtocolExpiry.requireValid(now+lifetime+5001,lifetime,now) }
            assertFails { ProtocolExpiry.requireValid(now,lifetime,now) }
            assertFails { ProtocolExpiry.requireValid(now-1,lifetime,now) }
        }
    }
    @Test fun sessionAcceptsSmallClockSkewButStillRejectsInvalidBindings(): Unit = runBlocking {
        for (offset in listOf(-800L,800L)) {
            val gateway=Gateway().also { it.clockOffset=offset }
            LanSession(gateway).rpc(gateway.profile,gateway.client,"directory.list",JsonObject(emptyMap()))
            gateway.wrongContext=true
            assertFails { LanSession(gateway).connect(gateway.profile,gateway.client) }
        }
        val gateway=Gateway().also { it.clockOffset=60000 }
        assertFails { LanSession(gateway).connect(gateway.profile,gateway.client) }
    }
    @Test fun invalidJSON() {
        for(raw in listOf("""{"a":1,"\u0061":2}""","""" \ud800"""".trim(),""""\udc00"""","[1,]","{}{}","{\"a\":NaN}"))
            assertFails { Wire.parse(raw.toByteArray()) }
        assertFails { Wire.parse(byteArrayOf(0xc0.toByte(),0xaf.toByte())) }
        assertFails { Wire.parse(("[".repeat(34)+"0"+"]".repeat(34)).toByteArray()) }
    }
    @Test fun base64IsCanonical() {
        for(raw in listOf("AA=","AA+","AB","a"))assertFails { Wire.decode(raw) }
        assertContentEquals(byteArrayOf(0),Wire.decode("AA"))
    }
    @Test fun contextsAndPins() {
        val key=Crypto.SigningKey();val other=Crypto.SigningKey();val body=Wire.obj("a" to j(1))
        val signature=key.sign("request",body)
        assertTrue(Crypto.verify(key.publicKey,Wire.bytes(Wire.array(j("request"),body)),signature))
        assertFalse(Crypto.verify(key.publicKey,Wire.bytes(Wire.array(j("response"),body)),signature))
        assertFalse(Crypto.verify(other.publicKey,Wire.bytes(Wire.array(j("request"),body)),signature))
    }
    @Test fun bothSignaturesMandatory() {
        val identity=Crypto.RelayIdentity("Test");val body=Wire.obj("v" to j(4));val signature=identity.sign(body)
        assertTrue(Crypto.verifyDual(identity.card,body,signature))
        assertFalse(Crypto.verifyDual(identity.card,body,JsonObject(signature+("pq" to j(Wire.b64(ByteArray(3309)))))))
        assertFalse(Crypto.verifyDual(identity.card,body,JsonObject(signature+("ed" to j(Wire.b64(ByteArray(64)))))))
    }
    @Test fun journalEvidenceAndDedup(): Unit = runBlocking {
        val store=MemoryBlobStore();val journal=Journal.open(store);val id=UUID.randomUUID().toString();val source=UUID.randomUUID().toString()
        val message=PreparedMessage(Wire.obj("id" to j(id),"destination" to Destination(source).json(),"text" to j("hello")))
        journal.prepare(message)
        journal.status(id,Wire.obj("acceptance" to j("unconfirmed"),"delivery" to j("pending")))
        journal.status(id,Wire.obj("acceptance" to j("rejected"),"delivery" to j("pending")))
        fun status()=Wire.parse(runBlocking { store.load()!! }).jsonObject.getValue("outgoing").jsonObject.getValue(id).jsonObject.getValue("status").jsonObject
        assertEquals("unconfirmed",status().string("acceptance"))
        journal.status(id,Wire.obj("acceptance" to j("accepted"),"delivery" to j("opened")))
        journal.status(id,Wire.obj("acceptance" to j("unconfirmed"),"delivery" to j("pending")))
        assertEquals("accepted",status().string("acceptance"));assertEquals("opened",status().string("delivery"))
        val incoming=ReceivedMessage(Wire.obj("id" to j(id),"sourceId" to j(source),"text" to j("hello"),"attachment" to JsonNull),null)
        assertTrue(journal.received(incoming));assertFails { journal.evictPayload(incoming.reference) }
        journal.acknowledged(incoming.reference);journal.evictPayload(incoming.reference)
        val restored=Journal.open(store)
        assertFalse(restored.received(incoming));assertTrue(restored.cachedMessages().isEmpty())
        assertFails { restored.received(ReceivedMessage(JsonObject(incoming.metadata+("text" to j("changed"))),null)) }
    }
    @Test fun encryptedSnapshots(): Unit = runBlocking {
        val dir=Files.createTempDirectory("intercom-kotlin-storage-");val file=dir.resolve("journal.bin").toFile()
        try {
            val store=EncryptedFileStore(file,SecretKeySpec(Crypto.random(32),"AES"))
            val payload=Wire.bytes(Wire.obj("secret" to j("private")))
            store.save(payload);assertContentEquals(payload,store.load())
            val encrypted=file.readBytes();assertFalse(encrypted.toString(Charsets.UTF_8).contains("private"))
            encrypted[encrypted.lastIndex]=(encrypted.last().toInt() xor 1).toByte();file.writeBytes(encrypted)
            assertFails { store.load() }
        }finally{file.delete();Files.deleteIfExists(dir)}
    }
}
