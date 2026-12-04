package family.intercom.kotlin

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.Key
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec

interface BlobStore {
    suspend fun load(): ByteArray?
    suspend fun save(bytes: ByteArray)
}
/** Test-only. Use durable storage before acknowledging real messages. */
class MemoryBlobStore : BlobStore {
    private var bytes: ByteArray? = null
    override suspend fun load() = bytes?.copyOf()
    override suspend fun save(bytes: ByteArray) { this.bytes=bytes.copyOf() }
}
class EncryptedFileStore(private val file: File, private val key: Key) : BlobStore {
    override suspend fun load(): ByteArray? = withContext(Dispatchers.IO) {
        if(!file.exists())return@withContext null
        require(file.length()<=64*1024*1024+64)
        val bytes=file.readBytes();require(bytes.size>=29 && bytes[0]==4.toByte())
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE,key,GCMParameterSpec(128,bytes.copyOfRange(1,13)));updateAAD("intercom-sdk-v4".toByteArray());doFinal(bytes,13,bytes.size-13)
        }
    }
    override suspend fun save(bytes: ByteArray) = withContext(Dispatchers.IO) {
        require(bytes.size<=64*1024*1024)
        val parent=file.absoluteFile.parentFile!!;parent.mkdirs()
        val temporary=File.createTempFile(".intercom-",".tmp",parent)
        try {
            temporary.setReadable(false,false);temporary.setWritable(false,false);check(temporary.setReadable(true,true) && temporary.setWritable(true,true))
            val cipher=Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE,key)
            val nonce=cipher.iv;check(nonce!=null && nonce.size==12) { "GCM provider must generate a 96-bit nonce" }
            cipher.updateAAD("intercom-sdk-v4".toByteArray())
            FileOutputStream(temporary).use { it.write(4);it.write(nonce);it.write(cipher.doFinal(bytes));it.fd.sync() }
            Files.move(temporary.toPath(),file.toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING)
            java.nio.channels.FileChannel.open(parent.toPath(),java.nio.file.StandardOpenOption.READ).use { it.force(true) }
            Unit
        } finally { temporary.delete() }
    }
}
class Journal private constructor(private val store: BlobStore, private var state: JsonObject) {
    private val lock=Mutex()
    companion object {
        suspend fun open(store: BlobStore): Journal {
            val bytes=store.load()
            return Journal(store,if(bytes==null)Wire.obj("incoming" to JsonObject(emptyMap()),"outgoing" to JsonObject(emptyMap())) else Wire.parse(bytes,64*1024*1024).jsonObject)
        }
    }
    private suspend fun commit(next: JsonObject) { store.save(Wire.bytes(next));state=next }
    internal suspend fun prepare(message: PreparedMessage) = lock.withLock {
        val outgoing=state.getValue("outgoing").jsonObject
        val old=outgoing[message.id]?.jsonObject
        if(old!=null){require(Wire.canonical(old.getValue("message"))==Wire.canonical(message.body));return@withLock}
        commit(JsonObject(state+("outgoing" to JsonObject(outgoing+(message.id to Wire.obj("message" to message.body))))))
    }
    internal suspend fun outgoing(id: String) = lock.withLock { PreparedMessage(state.getValue("outgoing").jsonObject.getValue(id).jsonObject.getValue("message").jsonObject) }
    /** Host-visible durable evidence; these rows are never replayed automatically. */
    suspend fun outbox(): JsonObject = lock.withLock { state.getValue("outgoing").jsonObject }
    internal suspend fun cancellation(id: String,value: JsonObject) = lock.withLock {
        val outgoing=state.getValue("outgoing").jsonObject;val row=outgoing[id]?.jsonObject ?: return@withLock
        val updated=JsonObject(row+("cancellation" to value))
        commit(JsonObject(state+("outgoing" to JsonObject(outgoing+(id to updated)))))
    }
    internal suspend fun outgoing() = lock.withLock { state.getValue("outgoing").jsonObject.values.map { PreparedMessage(it.jsonObject.getValue("message").jsonObject) } }
    internal suspend fun status(id: String, value: JsonObject) = lock.withLock {
        val outgoing=state.getValue("outgoing").jsonObject;val row=outgoing[id]?.jsonObject ?: return@withLock
        val old=row["status"]?.jsonObject;val merged=value.toMutableMap()
        if(old?.get("acceptance")?.jsonPrimitive?.content=="accepted")merged["acceptance"]=j("accepted")
        else if(old?.get("acceptance")?.jsonPrimitive?.content=="unconfirmed" && merged["acceptance"]?.jsonPrimitive?.content=="rejected")merged["acceptance"]=j("unconfirmed")
        if(old?.get("delivery")?.jsonPrimitive?.content in setOf("delivered","opened") && merged["delivery"]?.jsonPrimitive?.content!="opened")merged["delivery"]=old!!.getValue("delivery")
        commit(JsonObject(state+("outgoing" to JsonObject(outgoing+(id to JsonObject(row+("status" to JsonObject(merged))))))))
    }
    internal suspend fun received(message: ReceivedMessage): Boolean = lock.withLock {
        val incoming=state.getValue("incoming").jsonObject;val id=message.reference.key
        val digest=Crypto.hex(Crypto.hash(Wire.bytes(Wire.obj("text" to j(message.text),"attachment" to (message.metadata["attachment"] ?: JsonNull)))))
        val old=incoming[id]?.jsonObject
        if(old!=null){check(old.string("digest")==digest) { "Received message ID conflict" };return@withLock false}
        val record=Wire.obj("reference" to message.reference.json(),"digest" to j(digest),"metadata" to message.metadata,
            "attachment" to (message.attachment()?.let { j(Wire.b64(it)) } ?: JsonNull),"acknowledged" to j(false))
        commit(JsonObject(state+("incoming" to JsonObject(incoming+(id to record)))));true
    }
    internal suspend fun acknowledgments() = lock.withLock { state.getValue("incoming").jsonObject.values.map { it.jsonObject }
        .filter { !it.getValue("acknowledged").jsonPrimitive.boolean }.map { MessageRef.parse(it.getValue("reference").jsonObject) } }
    internal suspend fun acknowledged(ref: MessageRef) = lock.withLock {
        val incoming=state.getValue("incoming").jsonObject;val row=incoming.getValue(ref.key).jsonObject
        commit(JsonObject(state+("incoming" to JsonObject(incoming+(ref.key to JsonObject(row+("acknowledged" to j(true))))))))
    }
    suspend fun cachedMessages() = lock.withLock { state.getValue("incoming").jsonObject.values.map { it.jsonObject }.filter { "metadata" in it }.map {
        ReceivedMessage(it.getValue("metadata").jsonObject,it["attachment"]?.takeUnless { a->a is JsonNull }?.jsonPrimitive?.content?.let(Wire::decode))
    } }
    suspend fun evictPayload(ref: MessageRef) = lock.withLock {
        val incoming=state.getValue("incoming").jsonObject;val row=incoming[ref.key]?.jsonObject ?: return@withLock
        check(row.getValue("acknowledged").jsonPrimitive.boolean) { "Cannot evict unacknowledged content" }
        val retained=JsonObject(row.filterKeys { it !in setOf("metadata","attachment") })
        commit(JsonObject(state+("incoming" to JsonObject(incoming+(ref.key to retained)))))
    }
    internal suspend fun cursor() = lock.withLock { state["cursor"]?.jsonPrimitive?.content }
    internal suspend fun cursor(value: String) = lock.withLock { commit(JsonObject(state+("cursor" to j(value)))) }
}
