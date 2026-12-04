package family.intercom.kotlin

import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.*
import org.bouncycastle.crypto.hpke.HPKEContext
import org.bouncycastle.crypto.hpke.HPKEContextWithEncapsulation
import org.java_websocket.client.WebSocketClient
import org.java_websocket.drafts.Draft_6455
import org.java_websocket.protocols.Protocol
import org.java_websocket.handshake.ServerHandshake
import java.net.URI
import java.io.ByteArrayOutputStream
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLParameters

internal class RelayLink(private val profile: JsonObject) : AutoCloseable {
    companion object {
        private fun relayOrigin(url: String, test: Boolean): URI = origin(url,test).also {
            require(it.scheme=="https" || test && it.host in setOf("127.0.0.1","localhost","[::1]","::1")) { "HTTPS relay required" }
        }
        fun phone(profile: JsonObject): Crypto.RelayIdentity {
            val p=profile.getValue("phone").jsonObject
            return Crypto.RelayIdentity(p.string("name"),p.string("id"),Crypto.SigningKey(Wire.decode(p.string("edSeed"))),Wire.decode(p.string("pqSeed")))
        }
        suspend fun bootstrap(invitation: JsonObject,test: Boolean): JsonObject {
            val config=invitation.getValue("relay").jsonObject.toMutableMap()
            val origin=relayOrigin(config.getValue("url").jsonPrimitive.content,test)
            if("gatewayCard" !in config || "grant" !in config) {
                val http=HttpTransport()
                try {
                    val result=http.post(origin,"/v4/phone/invitation",Wire.obj("invitationId" to invitation.getValue("invitationId"),"secret" to invitation.getValue("secret")))
                    config["gatewayCard"]=result.getValue("gatewayCard");config["grant"]=result.getValue("grant")
                } finally { http.close() }
            }
            val card=config.getValue("gatewayCard").jsonObject;val grant=config.getValue("grant").jsonObject;val unsigned=grant.without("signature")
            check(config["gatewayFingerprint"]?.jsonPrimitive?.content==Crypto.relayFingerprint(card))
            check(unsigned.string("sponsor")==card.string("id") && unsigned.string("invitationId")==invitation.string("invitationId") && unsigned.integer("expiresAt")>System.currentTimeMillis())
            check(Crypto.verifyDual(card,Wire.array(j("intercom-v4/phone-invitation"),j(origin.toString()),unsigned),grant.getValue("signature").jsonObject))
            return JsonObject(config+("allowLoopbackTest" to j(test)))
        }
    }
    private val config=profile.getValue("relay").jsonObject
    private val home=config.getValue("gatewayCard").jsonObject
    private val identity=phone(profile)
    private val origin=relayOrigin(config.string("url"),config["allowLoopbackTest"]?.jsonPrimitive?.boolean==true)
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.IO)
    private val connection=Mutex()
    private var socket: Socket?=null
    private var preferred: Session?=null
    private val sessions=ConcurrentHashMap<String,Session>()
    private val pending=ConcurrentHashMap<String,Pending>()
    private class Session {
        val id=UUID.randomUUID().toString()
        val expires=System.currentTimeMillis()+300000
        val hpke=Crypto.hpke()
        val keys=hpke.generatePrivateKey()
        val ready=CompletableDeferred<Unit>()
        val send=Mutex();val seal=Mutex()
        val credits=ConcurrentHashMap<String,CompletableDeferred<Unit>>()
        val streams=mutableMapOf<String,Stream>()
        lateinit var hello: JsonObject
        var sender: HPKEContextWithEncapsulation?=null
        var receiver: HPKEContext?=null
    }
    private class Stream(val total: Int,val deadline: Long) { var index=0;val bytes=ByteArrayOutputStream() }
    private class Pending(val session: Session) { val result=CompletableDeferred<JsonElement>();@Volatile var sent=false }
    suspend fun enrollProvisional() {
        val grant=config.getValue("grant").jsonObject;val time=System.currentTimeMillis();val nonce=UUID.randomUUID().toString()
        val http=HttpTransport()
        try { http.post(origin,"/v4/phone/enroll",Wire.obj("card" to identity.card,"grant" to grant,"time" to j(time),"nonce" to j(nonce),
            "signature" to identity.sign(Wire.array(j("intercom-v4/phone-enroll"),j(origin.toString()),identity.card,grant.without("signature"),j(time),j(nonce))))) }
        finally { http.close() }
    }
    suspend fun connect() {
        try { withTimeout(30000) { session().ready.await() } }
        catch(error: TimeoutCancellationException) { fail(error);throw SdkException("RELAY_UNAVAILABLE",Acceptance.REJECTED,error) }
    }
    private suspend fun session(): Session = connection.withLock {
        check(scope.isActive) { "Relay closed" }
        if(socket?.isOpen!=true) {
            val time=System.currentTimeMillis();val nonce=UUID.randomUUID().toString();val http=HttpTransport()
            val ticket=try { http.post(origin,"/v4/gateway/ticket",Wire.obj("id" to j(identity.id),"time" to j(time),"nonce" to j(nonce),
                "signature" to identity.sign(Wire.array(j("intercom-connect-v4"),j(origin.toString()),j(identity.id),j(time),j(nonce))))) } finally { http.close() }
            val ws=Socket(URI(origin.toString().replaceFirst("https:","wss:").replaceFirst("http:","ws:")+"/v4/socket"),ticket.string("ticket"))
            check(ws.connectBlocking(10,TimeUnit.SECONDS)) { "Relay connection unavailable" };socket=ws
            scope.launch {
                try { for(packet in ws.incoming) {
                    if(socket!==ws)break
                    ws.queued.addAndGet(-packet.toByteArray().size)
                    val route=Wire.parse(packet.toByteArray()).jsonObject
                    check(route.string("type")!="unavailable") { "Household unavailable" }
                    Wire.fields(route,"type","from","frame");check(route.string("type")=="route" && route.string("from")==home.string("id"))
                    receive(route.getValue("frame").jsonObject)
                } } catch(error: Exception) { if(socket===ws)fail(error) }
            }
        }
        preferred?.takeIf { it.expires>System.currentTimeMillis()+31000 }?.let { return@withLock it }
        sessions.entries.removeIf { it.value.expires<=System.currentTimeMillis() }
        check(sessions.size<2)
        val state=Session()
        val unsigned=Wire.obj("kind" to j("hello"),"suite" to j(Crypto.suite),"id" to j(state.id),"from" to j(identity.id),"to" to home.getValue("id"),
            "expires" to j(System.currentTimeMillis()+30000),"key" to j(Wire.b64(state.hpke.serializePublicKey(state.keys.public))))
        state.hello=JsonObject(unsigned+("signature" to identity.sign(unsigned)));sessions[state.id]=state;preferred=state
        emit(state.hello);state
    }
    private fun emit(frame: JsonObject) {
        val ws=socket;check(ws?.isOpen==true) { "Relay disconnected" }
        ws!!.send(Wire.canonical(Wire.obj("type" to j("route"),"target" to home.getValue("id"),"frame" to frame)))
    }
    private suspend fun seal(s: Session,bytes: ByteArray,aad: JsonArray,frame: JsonObject,deadline: Long) = s.seal.withLock {
        val data=s.sender!!.seal(Wire.bytes(aad),bytes);check(deadline>System.currentTimeMillis())
        emit(JsonObject(frame+("data" to j(Wire.b64(data)))))
    }
    private suspend fun receive(frame: JsonObject) {
        val id=frame.string("id");val s=sessions[id] ?: error("Unknown relay session");check(s.expires>System.currentTimeMillis())
        val kind=frame.string("kind")
        if(kind=="answer") {
            Wire.fields(frame,"kind","id","key","enc","signature");check(s.sender==null && s.hello.integer("expires")>System.currentTimeMillis())
            val answer=frame.without("signature")
            check(Crypto.verifyDual(home,Wire.array(j(Crypto.suite),s.hello,answer,JsonNull),frame.getValue("signature").jsonObject))
            s.receiver=s.hpke.setupBaseR(Wire.decode(frame.string("enc")),s.keys,Wire.bytes(Wire.array(j(Crypto.suite),s.hello,JsonNull,JsonNull)))
            s.sender=s.hpke.setupBaseS(s.hpke.deserializePublicKey(Wire.decode(frame.string("key"))),Wire.bytes(Wire.array(j(Crypto.suite),s.hello,answer,JsonNull)))
            val enc=Wire.b64(s.sender!!.encapsulation)
            emit(Wire.obj("kind" to j("finish"),"id" to j(id),"enc" to j(enc),"signature" to identity.sign(Wire.array(j(Crypto.suite),s.hello,answer,j(enc)))))
            s.ready.complete(Unit);return
        }
        val receiver=s.receiver ?: error("Handshake incomplete")
        val stream=uuid(frame.string("stream"));val index=frame.integer("index").toInt();check(index in 0..299)
        if(kind=="credit") {
            Wire.fields(frame,"kind","id","stream","index","data")
            check(receiver.open(Wire.bytes(Wire.array(j(Crypto.suite),j(id),home.getValue("id"),j(identity.id),j("credit"),j(stream),j(index.toLong()))),Wire.decode(frame.string("data"))).isEmpty())
            (s.credits.remove("$stream/$index") ?: error("Unexpected credit")).complete(Unit);return
        }
        Wire.fields(frame,"kind","id","stream","index","total","deadline","data");check(kind=="chunk")
        val total=frame.integer("total").toInt();val deadline=frame.integer("deadline")
        check(total in 1..300 && deadline>System.currentTimeMillis() && deadline<=System.currentTimeMillis()+30000)
        val part=receiver.open(Wire.bytes(Wire.array(j(Crypto.suite),j(id),home.getValue("id"),j(identity.id),j(stream),j(index.toLong()),j(total.toLong()),j(deadline))),Wire.decode(frame.string("data")))
        check(part.size<=49152 && deadline>System.currentTimeMillis())
        val incoming=s.streams[stream] ?: Stream(total,deadline).also { check(s.streams.size<16);s.streams[stream]=it }
        check(incoming.index==index && incoming.total==total && incoming.deadline==deadline && incoming.bytes.size()+part.size<=12*1024*1024 && s.streams.values.sumOf { it.bytes.size() }+part.size<=16*1024*1024)
        incoming.bytes.write(part);incoming.index++
        if((index+1)%8==0 || index+1==total)seal(s,ByteArray(0),Wire.array(j(Crypto.suite),j(id),j(identity.id),home.getValue("id"),j("credit"),j(stream),j(index.toLong())),
            Wire.obj("kind" to j("credit"),"id" to j(id),"stream" to j(stream),"index" to j(index.toLong())),deadline)
        if(incoming.index!=total)return
        s.streams.remove(stream)
        val rpc=Wire.parse(incoming.bytes.toByteArray()).jsonObject
        Wire.fields(rpc,"type","id","body","ok");check(rpc.string("type")=="response")
        val p=pending.remove(rpc.string("id")) ?: error("Unexpected response");check(p.session===s)
        if(rpc.getValue("ok").jsonPrimitive.boolean)p.result.complete(rpc.getValue("body"))
        else p.result.completeExceptionally(SdkException("RELAY_REJECTED",if(rpc.getValue("body").jsonObject["outcome"]?.jsonPrimitive?.content=="unconfirmed")Acceptance.UNCONFIRMED else Acceptance.REJECTED))
    }
    suspend fun raw(body: JsonObject): JsonElement {
        val s=session();val p=Pending(s);val id=UUID.randomUUID().toString();val deadline=System.currentTimeMillis()+30000
        check(pending.size<32);pending[id]=p
        scope.launch {
            try { s.send.withLock {
                s.ready.await()
                val data=Wire.bytes(Wire.obj("type" to j("request"),"id" to j(id),"body" to body));check(data.size<=12*1024*1024)
                val stream=UUID.randomUUID().toString();val total=(data.size+49151)/49152
                for(start in 0 until total step 8) {
                    val end=minOf(start+8,total);val credit=CompletableDeferred<Unit>();s.credits["$stream/${end-1}"]=credit
                    for(index in start until end) {
                        seal(s,data.copyOfRange(index*49152,minOf(data.size,(index+1)*49152)),
                            Wire.array(j(Crypto.suite),j(s.id),j(identity.id),home.getValue("id"),j(stream),j(index.toLong()),j(total.toLong()),j(deadline)),
                            Wire.obj("kind" to j("chunk"),"id" to j(s.id),"stream" to j(stream),"index" to j(index.toLong()),"total" to j(total.toLong()),"deadline" to j(deadline)),deadline)
                        p.sent=true
                    }
                    credit.await()
                }
            } } catch(error: Exception){if(sessions[s.id]===s)fail(error)}
        }
        try { return withTimeout(30000) { p.result.await() } }
        catch(error: TimeoutCancellationException) { fail(error);throw SdkException("RELAY_UNCONFIRMED",if(p.sent)Acceptance.UNCONFIRMED else Acceptance.REJECTED,error) }
        catch(error: CancellationException) { if(sessions[s.id]===s)fail(error);throw error }
        finally { pending.remove(id) }
    }
    suspend fun rpc(operation: String,body: JsonObject): JsonElement {
        val id=UUID.randomUUID().toString()
        val response=raw(Wire.obj("protocol" to j(4),"requestId" to j(id),"operation" to j(operation),"body" to body)).jsonObject
        Wire.fields(response,"protocol","requestId","ok","result","error");check(response.integer("protocol")==4L && response.string("requestId")==id)
        if(!response.getValue("ok").jsonPrimitive.boolean) {
            val error=response.getValue("error").jsonObject;throw SdkException(error.string("code"),Acceptance.valueOf(error.string("acceptance").uppercase()))
        }
        return response.getValue("result")
    }
    private fun fail(error: Throwable) {
        pending.values.forEach { it.result.completeExceptionally(SdkException("RELAY_UNCONFIRMED",if(it.sent)Acceptance.UNCONFIRMED else Acceptance.REJECTED,error)) };pending.clear()
        sessions.values.forEach { s->s.ready.completeExceptionally(error);s.credits.values.forEach { it.completeExceptionally(error) } }
        sessions.clear();preferred=null;val ws=socket;socket=null;ws?.close()
    }
    override fun close(){fail(CancellationException("Suspended"));scope.cancel()}
    private class Socket(uri: URI,ticket: String) : WebSocketClient(uri,Draft_6455(emptyList(),listOf(Protocol("intercom-v4"),Protocol("ticket.$ticket")))) {
        val incoming=Channel<String>(64);val queued=AtomicInteger()
        init { connectionLostTimeout=60 }
        override fun onSetSSLParameters(p: SSLParameters){p.endpointIdentificationAlgorithm="HTTPS"}
        override fun onOpen(handshake: ServerHandshake){if(handshake.getFieldValue("Sec-WebSocket-Protocol")!="intercom-v4")close(1008,"Wrong protocol")}
        override fun onMessage(message: String){val size=message.toByteArray().size;if(size>96000 || queued.addAndGet(size)>2*1024*1024 || incoming.trySend(message).isFailure)close(1008,"Frame admission limit")}
        override fun onClose(code: Int,reason: String,remote: Boolean){incoming.close(java.io.IOException("Relay closed"))}
        override fun onError(error: Exception){incoming.close(error)}
    }
}
