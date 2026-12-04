package family.intercom.kotlin

import kotlinx.serialization.json.*
import org.erdtman.jcs.JsonCanonicalizer
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Base64

internal object Wire {
    val json = Json { isLenient = false; ignoreUnknownKeys = false; allowSpecialFloatingPointValues = false }
    fun canonical(value: JsonElement): String { unicode(value); return JsonCanonicalizer(value.toString()).encodedString }
    fun bytes(value: JsonElement): ByteArray = canonical(value).toByteArray(Charsets.UTF_8)
    fun parse(bytes: ByteArray,maxBytes: Int = 12 * 1024 * 1024): JsonElement {
        require(bytes.size <= maxBytes) { "JSON size limit" }
        val text = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
        var depth = 0; var quoted = false; var escaped = false
        for (c in text) {
            if (quoted) { if (escaped) escaped = false else if (c == '\\') escaped = true else if (c == '"') quoted = false }
            else when (c) { '"' -> quoted = true; '{', '[' -> require(++depth <= 32) { "JSON depth limit" }; '}', ']' -> depth-- }
        }
        unicode(json.parseToJsonElement(text))
        return json.parseToJsonElement(JsonCanonicalizer(text).encodedString)
    }
    fun obj(vararg values: Pair<String, JsonElement>): JsonObject = JsonObject(mapOf(*values))
    fun array(vararg values: JsonElement) = JsonArray(values.toList())
    fun b64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    fun decode(value: String): ByteArray {
        require(value.matches(Regex("[A-Za-z0-9_-]*"))) { "Invalid base64url" }
        return Base64.getUrlDecoder().decode(value).also { require(b64(it) == value) { "Noncanonical base64url" } }
    }
    fun fields(value: JsonObject, vararg allowed: String) { require(value.keys.all { it in allowed }) { "Unknown JSON field" } }
    private fun unicode(value: JsonElement) {
        when(value) {
            is JsonObject -> value.forEach { (key,v) -> unicodeString(key); unicode(v) }
            is JsonArray -> value.forEach(::unicode)
            is JsonPrimitive -> if(value.isString) unicodeString(value.content)
        }
    }
    private fun unicodeString(text: String) {
        var i=0
        while(i<text.length) {
            val c=text[i++]
            if(Character.isHighSurrogate(c)) require(i<text.length && Character.isLowSurrogate(text[i++])) { "Invalid Unicode" }
            else require(!Character.isLowSurrogate(c)) { "Invalid Unicode" }
        }
    }
}
internal fun JsonObject.string(key: String): String {
    val value=getValue(key).jsonPrimitive
    require(value.isString) { "Expected string: $key" };return value.content
}
internal fun JsonObject.integer(key: String): Long {
    require(!getValue(key).jsonPrimitive.isString && getValue(key)!=JsonNull)
    val n = getValue(key).jsonPrimitive.double
    require(n.isFinite() && n == kotlin.math.floor(n) && kotlin.math.abs(n) <= 9007199254740991.0)
    return n.toLong()
}
internal fun JsonObject.without(key: String) = JsonObject(filterKeys { it != key })
internal fun j(value: String) = JsonPrimitive(value)
internal fun j(value: Long) = JsonPrimitive(value)
internal fun j(value: Boolean) = JsonPrimitive(value)
