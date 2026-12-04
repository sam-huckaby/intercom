package family.intercom.kotlin

import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import kotlinx.serialization.json.*
import java.io.File
import java.net.URI
import kotlin.random.Random

private class Store : BlobStore {
    var value: ByteArray?=null
    var fail=false
    override suspend fun load()=value
    override suspend fun save(bytes: ByteArray){check(!fail) { "Simulated full storage" };value=bytes.copyOf()}
}
private class LosePairingAnswer : Transport {
    private val http=HttpTransport();private var lost=false
    override suspend fun post(origin: URI,path: String,body: JsonObject): JsonObject {
        val response=http.post(origin,path,body)
        if(path=="/api/v4/pairing/confirm" && !lost){lost=true;throw SdkException("SIMULATED_LOST_RESPONSE",Acceptance.UNCONFIRMED)}
        return response
    }
    override fun cancel()=http.cancel()
    override fun close()=http.close()
}
fun main(args: Array<String>) = runBlocking {
    val config=Wire.parse(File(args[0]).readBytes()).jsonObject
    val origin=URI(config.string("origin"));val path=config.string("capability");val http=HttpTransport()
    if(config["relay"]?.jsonPrimitive?.boolean==true){relayIntegration(origin,path,http);http.close();return@runBlocking}
    val aid=Store();val bid=Store();val acache=Store();val bcache=Store()
    val aj=Journal.open(acache);val bj=Journal.open(bcache)
    var a=IntercomClient.open(aid,aj,commandTransport=LosePairingAnswer());val b=IntercomClient.open(bid,bj)
    check(runCatching { a.requestPairing(origin.toString(),"Kotlin sender",true) }.isFailure)
    val seed=Wire.parse(aid.load()!!).jsonObject.string("seed")
    a.close();a=IntercomClient.open(aid,aj)
    try {
        for(c in listOf(a,b)) {
            val name=if(c===a)"Kotlin sender" else "Kotlin receiver"
            val code=c.requestPairing(origin.toString(),name,true)
            if(c===a)check(seed==Wire.parse(aid.load()!!).jsonObject.string("seed"))
            check(!c.checkEnrollment())
            http.post(origin,"$path/approve",Wire.obj("code" to j(code),"name" to j(name)))
            check(c.checkEnrollment());c.connect()
        }
        val target=a.listDevices().devices.single { it.name=="Kotlin receiver" }
        val bytes=Random(4).nextBytes(130000)
        val message=a.prepareMessage(target.destination,"Dinner 🍽️",Attachment("image/png",bytes))
        check(a.send(message).acceptance==Acceptance.ACCEPTED);check(a.retry(message.id).acceptance==Acceptance.ACCEPTED)
        bcache.fail=true
        check(runCatching { b.receivePendingMessages() }.isFailure);bcache.fail=false
        val ref=MessageRef(message.id,Wire.parse(aid.load()!!).jsonObject.string("deviceId"))
        check(a.getStatus(ref).delivery=="pending")
        val inbox=b.receivePendingMessages()
        check(inbox.size==1 && inbox[0].attachment()!!.contentEquals(bytes));check(a.getStatus(ref).delivery=="delivered")
        b.setOpenedReceiptsEnabled(true);b.markOpened(ref);check(a.getStatus(ref).delivery=="opened")
        bj.evictPayload(ref);check(Journal.open(bcache).cachedMessages().isEmpty());check(b.receivePendingMessages().isEmpty())
        val canceled=a.prepareMessage(target.destination,"Canceled");a.send(canceled)
        val cancelRef=MessageRef(canceled.id,ref.sourceId);a.cancel(cancelRef)
        check(b.receivePendingMessages().isEmpty());check(a.retry(canceled.id).delivery=="canceled")
        a.synchronize();b.synchronize();b.disconnectHousehold()
        check(runCatching { b.listDevices() }.isFailure);check(bid.load()!=null)
        println("Kotlin gateway integration passed: approval, signatures, attachment, storage failure, same-ID retry, receipts, eviction, cancellation, sync, revocation.")
    } finally { a.close();b.close();http.close() }
}
private suspend fun relayIntegration(origin: URI,path: String,http: HttpTransport) {
    val identity=Store();val cache=Store();val journal=Journal.open(cache);val client=IntercomClient.open(identity,journal)
    try {
        val invitation=Invitation.parse(Wire.bytes(http.post(origin,"$path/invitation",JsonObject(emptyMap()))),true,true)
        val code=client.beginEnrollment(invitation,"Kotlin phone");check(!client.checkEnrollment())
        http.post(origin,"$path/approve",Wire.obj("code" to j(code)));check(client.checkEnrollment())
        client.suspendConnection();http.post(origin,"$path/seed",JsonObject(emptyMap()))
        check(http.post(origin,"$path/receipt",JsonObject(emptyMap())).string("delivery")=="pending")
        client.connect();val inbox=client.receivePendingMessages()
        check(inbox.size==1 && inbox[0].attachment()!!.size==5*1024*1024 && inbox[0].attachment()!![100]==7.toByte())
        check(http.post(origin,"$path/receipt",JsonObject(emptyMap())).string("delivery")=="delivered")
        val target=client.listDevices().devices.single { it.name=="Shared sender" }
        val outgoing=client.prepareMessage(target.destination,"From Kotlin phone",Attachment("image/png",ByteArray(400000)))
        check(client.send(outgoing).acceptance==Acceptance.ACCEPTED);check(client.retry(outgoing.id).acceptance==Acceptance.ACCEPTED)
        client.synchronize()
        coroutineScope {
            val changed=async(start=CoroutineStart.UNDISPATCHED) { withTimeout(35000) { client.observeChanges().first() } }
            http.post(origin,"$path/seed",JsonObject(emptyMap()));changed.await()
        }
        client.suspendConnection()
        println("Kotlin local relay integration passed: remote enrollment, approval, sleeping phone, 5 MiB attachment/credits, receipts, send/retry, foreground watch.")
    }finally{client.close()}
}
