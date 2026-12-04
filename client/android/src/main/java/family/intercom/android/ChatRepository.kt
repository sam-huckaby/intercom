package family.intercom.android

import android.content.Context
import family.intercom.kotlin.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.*

enum class Enrollment { NEW, REQUESTING, CODE, READY, REVOKED }
data class ChatState(
    val enrollment: Enrollment = Enrollment.NEW,
    val address: String = "",
    val name: String = "",
    val code: String = "",
    val conversations: List<Conversation> = emptyList(),
    val online: Boolean = false,
)

/** The SDK owns protocol/journal state. This layer only projects it into a UI. */
class ChatRepository(private val context: Context) {
    private val initialized = Mutex()
    private val rendering = Mutex()
    private val foregroundSession = Mutex()
    private lateinit var stores: HouseholdStore
    private lateinit var journal: Journal
    private lateinit var client: IntercomClient
    @Volatile private var loaded = false
    private var directory: Directory? = null
    private val mutableState = MutableStateFlow(ChatState())
    val state = mutableState.asStateFlow()
    private val diskScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val draftJobs = mutableMapOf<String, Job>()

    suspend fun initialize() = initialized.withLock {
        if (loaded) return@withLock
        stores = HouseholdStore(context)
        stores.load()
        journal = Journal.open(stores.journal)
        client = IntercomClient.open(stores.identity, journal)
        loaded = true
        refresh()
    }

    suspend fun requestAccess(address: String, name: String, http: Boolean) {
        require(name.isNotBlank()) { "Give this device a name first." }
        require(address.isNotBlank()) { "Enter your gateway address." }
        // Remember the form before any request, including for staged-key recovery.
        stores.update { JsonObject(it + mapOf("address" to JsonPrimitive(address.trim()), "name" to JsonPrimitive(name.trim()), "http" to JsonPrimitive(http))) }
        try { client.requestPairing(address.trim(), name.trim(), http,
            DeviceCapabilities(displayImages = false, playAudio = false, playVideo = false)) }
        finally { refresh() }
    }

    suspend fun continueAfterApproval(): Boolean {
        val approved = client.checkEnrollment()
        refresh()
        return approved
    }

    suspend fun restartPendingPairing() {
        check(stores.profile()["deviceId"] == null) { "An enrolled identity cannot be replaced here." }
        client.close()
        stores.identity.save("{}".toByteArray(Charsets.UTF_8))
        client = IntercomClient.open(stores.identity, journal)
        refresh()
    }

    suspend fun connect() {
        client.connect()
        directory = client.listDevices()
        cacheDirectory()
        client.synchronize()
        mutableState.value = mutableState.value.copy(online = true)
        refresh()
    }

    suspend fun runForegroundSession() = foregroundSession.withLock {
        try {
            connect()
            watch()
        } finally {
            // A replacement Activity cannot start a watcher until this old
            // watcher's cancellation/finally has completely finished.
            suspendConnection()
        }
    }

    suspend fun refreshDirectory() {
        directory = client.listDevices()
        cacheDirectory()
        refresh()
    }

    suspend fun watch() {
        client.observeChanges().collect { change ->
            // The SDK has already durably received/acknowledged incoming content.
            // Keep presentation-only outgoing receipt updates without altering its journal.
            change.text("id")?.takeIf { change.text("sourceId") == stores.profile().text("deviceId") }?.let { id ->
                stores.update { meta ->
                    val statuses = meta["statuses"]?.jsonObject ?: JsonObject(emptyMap())
                    JsonObject(meta + ("statuses" to JsonObject(statuses + (id to change))))
                }
            }
            refresh()
        }
    }

    fun suspendConnection() {
        if (loaded) client.suspendConnection()
        mutableState.value = mutableState.value.copy(online = false)
    }

    suspend fun draft(id: ConversationId): String = stores.metadata()["drafts"]?.jsonObject?.text(id.key).orEmpty()

    /** UI drafts persist independently of Activity/network cancellation. No networking here. */
    fun saveDraft(id: ConversationId, text: String, immediate: Boolean = false) {
        draftJobs.remove(id.key)?.cancel()
        draftJobs[id.key] = diskScope.launch {
            if (!immediate) delay(350)
            try {
                stores.update { meta ->
                    val drafts = meta["drafts"]?.jsonObject ?: JsonObject(emptyMap())
                    JsonObject(meta + ("drafts" to JsonObject(drafts + (id.key to JsonPrimitive(text)))))
                }
            } catch (_: Exception) {
                // Composer remains intact; send performs and reports a durable commit.
            }
        }
    }

    suspend fun send(id: ConversationId, text: String, preparedForSending: suspend () -> Unit) {
        check(state.value.online) { "Reconnect before sending. Your draft is still here." }
        val target = state.value.conversations.find { it.id == id }
        check(target?.canSend == true) { "This device is not available for sending." }
        require(text.isNotBlank()) { "Write a message first." }
        require(text.length <= 16000) { "Messages can contain up to 16,000 characters." }
        val prepared = client.prepareMessage(id.destination(), text)
        draftJobs.remove(id.key)?.cancelAndJoin()
        stores.update { meta ->
            val times = meta["times"]?.jsonObject ?: JsonObject(emptyMap())
            val drafts = meta["drafts"]?.jsonObject ?: JsonObject(emptyMap())
            JsonObject(meta + mapOf(
                "times" to JsonObject(times + (prepared.id to JsonPrimitive(System.currentTimeMillis()))),
                "drafts" to JsonObject(drafts + (id.key to JsonPrimitive(""))),
            ))
        }
        // A lifecycle cancellation after committing must not leave a second,
        // sendable copy in the composer. Clear only after the durable commit.
        withContext(NonCancellable + Dispatchers.Main.immediate) { preparedForSending() }
        refresh() // "Not sent" row is visible before the network operation.
        try { client.send(prepared) } finally { withContext(NonCancellable) { refresh() } }
    }

    suspend fun retry(id: String) {
        check(state.value.online) { "Reconnect before retrying." }
        val message = state.value.conversations.flatMap { it.messages }.find { it.id == id && it.outgoing }
        check(message?.canRetry == true) { "This message cannot be retried." }
        try { client.retry(id) } finally { withContext(NonCancellable) { refresh() } }
    }

    private suspend fun cacheDirectory() {
        val devices = directory?.devices ?: return
        val self = stores.profile().text("deviceId")
        stores.update { meta ->
            JsonObject(meta + ("devices" to JsonArray(devices.filter { it.id != self }.map {
                buildJsonObject {
                    put("id", it.id); put("name", it.name); put("canSend", it.canSend)
                    it.destination.peerId?.let { peer -> put("peerId", peer) }
                }
            })))
        }
    }

    suspend fun refresh() = rendering.withLock {
        val profile = stores.profile()
        val meta = stores.metadata()
        val enrollment = when {
            profile["revoked"] != null -> Enrollment.REVOKED
            profile["deviceId"] != null -> Enrollment.READY
            profile["code"] != null -> Enrollment.CODE
            profile["seed"] != null -> Enrollment.REQUESTING
            else -> Enrollment.NEW
        }
        val messages = mutableListOf<ChatMessage>()
        val now = System.currentTimeMillis()
        for ((id, element) in journal.outbox()) {
            val row = element.jsonObject
            val body = row.getValue("message").jsonObject
            val destination = body.getValue("destination").jsonObject
            val journalStatus = row["status"]?.jsonObject
            val observed = meta["statuses"]?.jsonObject?.get(id)?.jsonObject
            // Delivered/opened evidence must never regress after an uncertain retry.
            val status = ConversationProjection.mergeStatus(journalStatus, observed)
            messages += ChatMessage(id, ConversationId(destination.text("deviceId")!!, destination.text("peerId")),
                body.text("text").orEmpty(), true,
                status?.number("archivedAt") ?: meta["times"]?.jsonObject?.number(id) ?: 0L,
                ConversationProjection.status(status, now),
                ConversationProjection.canRetry(status, row["cancellation"]?.jsonObject),
                body["attachment"] != null)
        }
        for (message in journal.cachedMessages()) {
            val m = message.metadata
            messages += ChatMessage(message.reference.id,
                ConversationId(message.reference.sourceId, message.reference.peerId), message.text, false,
                m.number("archivedAt") ?: m.number("acceptedAt") ?: 0L, media = m["attachment"]?.let { it !is JsonNull } == true)
        }
        val devices = meta["devices"]?.jsonArray.orEmpty().map { it.jsonObject }
        val grouped = messages.groupBy { it.conversation }
        val rows = devices.map { device ->
            val id = ConversationId(device.text("id")!!, device.text("peerId"))
            Conversation(id, device.text("name").orEmpty(), device["canSend"]?.jsonPrimitive?.booleanOrNull == true,
                ConversationProjection.ordered(grouped[id].orEmpty()))
        }.toMutableList()
        for ((id, history) in grouped) if (rows.none { it.id == id }) {
            rows += Conversation(id, "Unavailable device", false, ConversationProjection.ordered(history))
        }
        mutableState.value = state.value.copy(enrollment = enrollment, address = meta.text("address").orEmpty(),
            name = meta.text("name").orEmpty(), code = profile.text("code").orEmpty(),
            conversations = ConversationProjection.filter(rows, ""))
    }

    suspend fun allowsHttp(): Boolean = stores.metadata()["http"]?.jsonPrimitive?.booleanOrNull == true
}
