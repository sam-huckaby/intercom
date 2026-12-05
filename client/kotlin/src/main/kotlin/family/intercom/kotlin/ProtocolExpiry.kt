package family.intercom.kotlin

/** Independent LAN clocks need not agree to the millisecond. The gateway
 * remains authoritative for expiration; never extend its signed deadline. */
internal object ProtocolExpiry {
    const val CLOCK_SKEW_MS = 5000L
    fun requireValid(expiresAt: Long, maximumLifetime: Long, now: Long = System.currentTimeMillis()) {
        check(expiresAt > now) { "Gateway response expired. Check automatic date and time, then try again." }
        check(expiresAt - now <= maximumLifetime + CLOCK_SKEW_MS) {
            "Gateway and device clocks disagree. Check automatic date and time on both devices."
        }
    }
}
