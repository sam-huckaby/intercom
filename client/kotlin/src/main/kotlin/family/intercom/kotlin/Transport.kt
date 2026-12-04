package family.intercom.kotlin

import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.serialization.json.*
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

interface Transport : AutoCloseable {
    suspend fun post(origin: URI, path: String, body: JsonObject): JsonObject
    fun cancel()
    override fun close() = cancel()
}
class HttpTransport : Transport {
    private val active=AtomicReference<HttpURLConnection?>()
    private val executor=Executors.newSingleThreadExecutor { Thread(it,"intercom-kotlin-http").apply { isDaemon=true } }
    override suspend fun post(origin: URI,path: String,body: JsonObject): JsonObject = suspendCancellableCoroutine { continuation ->
        continuation.invokeOnCancellation { cancel() }
        executor.execute {
            var connection: HttpURLConnection?=null
            try {
                connection=origin.resolve(path).toURL().openConnection() as HttpURLConnection
                active.set(connection)
                if(!continuation.isActive)return@execute
                connection.instanceFollowRedirects=false;connection.connectTimeout=10000;connection.readTimeout=35000
                connection.useCaches=false;connection.requestMethod="POST";connection.doOutput=true
                connection.setRequestProperty("Content-Type","application/json");connection.setRequestProperty("X-Intercom-Request","4")
                val bytes=Wire.bytes(body);connection.setFixedLengthStreamingMode(bytes.size)
                connection.outputStream.use { it.write(bytes) }
                check(connection.responseCode in 200..299) { "Unsigned HTTP response" }
                val data=ByteArrayOutputStream()
                connection.inputStream.use { input ->
                    val buffer=ByteArray(8192)
                    while(true){val n=input.read(buffer);if(n<0)break;check(data.size()+n<=12*1024*1024);data.write(buffer,0,n)}
                }
                val result=Wire.parse(data.toByteArray()).jsonObject
                if(continuation.isActive)continuation.resume(result)
            }catch(error: Exception){if(continuation.isActive)continuation.resumeWithException(SdkException("TRANSPORT_UNCONFIRMED",Acceptance.UNCONFIRMED,error))}
            finally{active.compareAndSet(connection,null);connection?.disconnect()}
        }
    }
    override fun cancel(){active.getAndSet(null)?.disconnect()}
    override fun close(){cancel();executor.shutdownNow()}
}
