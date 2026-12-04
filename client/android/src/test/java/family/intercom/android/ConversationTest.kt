package family.intercom.android

import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class ConversationTest {
    private val local = ConversationId("device")
    private fun message(id: String, time: Long, outgoing: Boolean = false) =
        ChatMessage(id, local, id, outgoing, time)
    private fun status(acceptance: String = "accepted", delivery: String = "pending", time: Long = 1000) =
        buildJsonObject { put("acceptance", acceptance); put("delivery", delivery); put("archivedAt", time) }

    @Test fun searchesNamesIgnoringCaseAndSurroundingWhitespace() {
        val rows = listOf(Conversation(local, "Kitchen Display", true, emptyList()), Conversation(ConversationId("other"), "Office", true, emptyList()))
        assertEquals(listOf(rows[0]), ConversationProjection.filter(rows, " KITchen "))
        assertTrue(ConversationProjection.filter(rows, "garage").isEmpty())
    }
    @Test fun mostRecentConversationIsFirstAndEmptyConversationsRemainAvailable() {
        val first = Conversation(local, "Kitchen", true, listOf(message("one", 20)))
        val second = Conversation(ConversationId("other"), "Office", true, listOf(message("two", 30)))
        val empty = Conversation(ConversationId("empty"), "Bedroom", true, emptyList())
        assertEquals(listOf(second, first, empty), ConversationProjection.filter(listOf(empty, first, second), ""))
    }
    @Test fun stableChronologyAndDirectionalDeduplication() {
        val a = message("a", 100); val b = message("b", 200)
        val ownA = message("a", 100, true)
        assertEquals(listOf(a, ownA, b), ConversationProjection.ordered(listOf(b, a, a, ownA)))
    }
    @Test fun remoteAndLocalDevicesCannotCollide() {
        assertNotEquals(ConversationId("same").key, ConversationId("same", "household").key)
    }
    @Test fun uncertaintyChangesLabelAfterOneMinuteWithoutInventingFailure() {
        assertEquals("Delivering…", ConversationProjection.status(status(), 60_999))
        assertEquals("Delivery unconfirmed", ConversationProjection.status(status(), 61_000))
        assertEquals("Delivery unconfirmed", ConversationProjection.status(status("unconfirmed"), 1_000))
        assertEquals("Failed", ConversationProjection.status(status("rejected"), 1_000))
        assertEquals("Not sent", ConversationProjection.status(null, 1_000))
    }
    @Test fun explicitRetryNeverResurrectsAcceptedOrStoppedMessages() {
        assertTrue(ConversationProjection.canRetry(null, null))
        assertTrue(ConversationProjection.canRetry(status("unconfirmed"), null))
        assertFalse(ConversationProjection.canRetry(status(), null))
        for (delivery in listOf("opened", "delivered", "canceled", "expired")) {
            assertFalse(ConversationProjection.canRetry(status("unconfirmed", delivery), null))
        }
        assertFalse(ConversationProjection.canRetry(null, buildJsonObject { put("state", "requested") }))
    }
    @Test fun receivedDeliveryEvidenceNeverRegresses() {
        val delivered = status(delivery = "delivered")
        val opened = status(delivery = "opened")
        assertEquals(delivered, ConversationProjection.mergeStatus(delivered, status("unconfirmed")))
        assertEquals(delivered, ConversationProjection.mergeStatus(status(), delivered))
        assertEquals(opened, ConversationProjection.mergeStatus(delivered, opened))
        assertEquals(opened, ConversationProjection.mergeStatus(opened, delivered))
        val canceled = status(delivery = "canceled")
        assertEquals(canceled, ConversationProjection.mergeStatus(status(), canceled))
    }
}
