package family.intercom.kotlin

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.*
import java.net.URI
import java.util.UUID

internal class LanSession(val transport: Transport) {
    private val lock=Mutex()
    private var sessionId: String?=null
    private var expires=0L
    private var sequence=0L
    private var responseSequence=0L
    suspend fun reset() = lock.withLock { sessionId=null }
    suspend fun connect(profile: JsonObject,key: Crypto.SigningKey) = lock.withLock { handshake(profile,key) }
    private suspend fun handshake(profile: JsonObject,key: Crypto.SigningKey) {
        val origin=URI(profile.string("origin"));val device=profile.string("deviceId");val gateway=profile.string("gatewayKey")
        val challenge=Wire.b64(Crypto.random(32))
        val hello=Crypto.verified(gateway,"intercom-v4/handshake-answer",transport.post(origin,"/api/v4/session/challenge",
            Wire.obj("deviceId" to j(device),"challenge" to j(challenge))))
        Wire.fields(hello,"protocol","suite","transport","sessionId","deviceId","gatewayId","deviceKeyFingerprint","gatewayKeyFingerprint","clientChallenge","serverChallenge","expiresAt")
        check(hello.integer("protocol")==4L && hello.string("suite")=="Ed25519" && hello.string("transport")=="lan" &&
            hello.string("deviceId")==device && hello.string("gatewayId")==profile.string("gatewayId") && hello.string("clientChallenge")==challenge &&
            hello.string("deviceKeyFingerprint")==Crypto.fingerprint(key.publicKey) && hello.string("gatewayKeyFingerprint")==Crypto.fingerprint(gateway) &&
            Wire.decode(hello.string("serverChallenge")).size==32 && hello.integer("expiresAt")>System.currentTimeMillis() &&
            hello.integer("expiresAt")<=System.currentTimeMillis()+30000) { "Handshake binding rejected" }
        val id=uuid(hello.string("sessionId"))
        val ready=Crypto.verified(gateway,"intercom-v4/session-ready",transport.post(origin,"/api/v4/session/confirm",
            Wire.obj("sessionId" to j(id),"signature" to j(key.sign("intercom-v4/handshake-confirm",hello)))))
        Wire.fields(ready,"protocol","sessionId","expiresAt")
        check(ready.integer("protocol")==4L && ready.string("sessionId")==id && ready.integer("expiresAt")>System.currentTimeMillis() &&
            ready.integer("expiresAt")<=System.currentTimeMillis()+900000) { "Session binding rejected" }
        sessionId=id;expires=ready.integer("expiresAt");sequence=0;responseSequence=0
    }
    suspend fun rpc(profile: JsonObject,key: Crypto.SigningKey,operation: String,body: JsonObject): JsonElement = lock.withLock {
        if(sessionId==null || expires-System.currentTimeMillis()<1000)handshake(profile,key)
        val id=UUID.randomUUID().toString()
        val unsigned=Wire.obj("protocol" to j(4),"sessionId" to j(sessionId!!),"sequence" to j(++sequence),
            "requestId" to j(id),"operation" to j(operation),"body" to body)
        val response=try { Crypto.verified(profile.string("gatewayKey"),"intercom-v4/response",transport.post(URI(profile.string("origin")),
            "/api/v4/rpc",JsonObject(unsigned+("signature" to j(key.sign("intercom-v4/request",unsigned)))))) }
        catch(error: Exception){sessionId=null;throw error}
        Wire.fields(response,"protocol","sessionId","sequence","requestId","ok","result","error")
        check(response.integer("protocol")==4L && response.string("sessionId")==sessionId && response.string("requestId")==id &&
            response.integer("sequence")>responseSequence) { "Response binding/replay rejected" }
        responseSequence=response.integer("sequence")
        if(!response.getValue("ok").jsonPrimitive.boolean) {
            val error=response.getValue("error").jsonObject
            throw SdkException(error.string("code"),Acceptance.valueOf(error.string("acceptance").uppercase()))
        }
        response.getValue("result")
    }
}
