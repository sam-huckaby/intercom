package family.intercom.android

import family.intercom.kotlin.Destination
import kotlinx.serialization.json.*

/** Peer and device IDs together identify a conversation; names are only labels. */
data class ConversationId(val deviceId: String, val peerId: String? = null) {
    val key: String get() = "${peerId ?: "local"}/$deviceId"
    fun destination() = Destination(deviceId, peerId)
}

data class ChatMessage(
    val id: String,
    val conversation: ConversationId,
    val text: String,
    val outgoing: Boolean,
    val time: Long,
    val status: String = "",
    val canRetry: Boolean = false,
    val media: Boolean = false,
)

data class Conversation(
    val id: ConversationId,
    val name: String,
    val canSend: Boolean,
    val messages: List<ChatMessage>,
) {
    val latest get() = messages.lastOrNull()
}

internal fun JsonObject.text(key: String): String? = this[key]?.jsonPrimitive?.contentOrNull
internal fun JsonObject.number(key: String): Long? = this[key]?.jsonPrimitive?.longOrNull

internal object ConversationProjection {
    fun mergeStatus(journal: JsonObject?, observed: JsonObject?): JsonObject? {
        if (journal?.text("delivery") == "opened") return journal
        if (observed?.text("delivery") == "opened") return observed
        if (journal?.text("delivery") == "delivered") return journal
        if (observed?.text("delivery") == "delivered") return observed
        // Ignore older observed nonterminal evidence after startup reconciliation.
        if (observed?.text("delivery") in setOf("canceled", "expired")) return observed
        return journal ?: observed
    }
    fun filter(rows: List<Conversation>, query: String): List<Conversation> {
        val term = query.trim()
        return rows.filter { term.isEmpty() || it.name.contains(term, ignoreCase = true) }
            .sortedWith(compareByDescending<Conversation> { it.latest?.time ?: 0L }.thenBy { it.name.lowercase() }.thenBy { it.id.key })
    }

    fun ordered(messages: List<ChatMessage>): List<ChatMessage> =
        messages.distinctBy { "${it.outgoing}/${it.id}" }.sortedWith(compareBy<ChatMessage> { it.time }.thenBy { it.id })

    fun status(row: JsonObject?, now: Long): String {
        if (row == null) return "Not sent"
        return when (row.text("delivery")) {
            "opened" -> "Opened"
            "delivered" -> "Delivered"
            "canceled" -> "Canceled"
            "expired" -> "Delivery unconfirmed"
            else -> when {
                row.text("acceptance") == "rejected" -> "Failed"
                row.text("acceptance") != "accepted" -> "Delivery unconfirmed"
                row.number("archivedAt")?.let { now - it >= 60_000 } == true -> "Delivery unconfirmed"
                else -> "Delivering…"
            }
        }
    }

    fun canRetry(row: JsonObject?, cancellation: JsonObject?): Boolean =
        cancellation == null && (row == null || row.text("acceptance") != "accepted") &&
            row?.text("delivery") !in setOf("delivered", "opened", "canceled", "expired")
}
