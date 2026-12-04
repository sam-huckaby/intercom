package family.intercom.kotlin

import kotlinx.serialization.json.*
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.params.*
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.MLDSASigner
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID

internal object Crypto {
    const val suite = "intercom-v4/MLKEM768-X25519/HKDF-SHA256/AES256GCM/Ed25519+MLDSA65"
    private val random = SecureRandom()
    private val edOID = ASN1ObjectIdentifier("1.3.101.112")
    fun random(size: Int) = ByteArray(size).also(random::nextBytes)
    fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
    fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it.toInt() and 255) }
    fun fingerprint(key: String) = hex(hash(Wire.decode(key)))
    private fun spki(oid: ASN1ObjectIdentifier, raw: ByteArray) = SubjectPublicKeyInfo(AlgorithmIdentifier(oid), raw).encoded
    private fun raw(encoded: String, oid: ASN1ObjectIdentifier, size: Int): ByteArray {
        val bytes = Wire.decode(encoded)
        val key = SubjectPublicKeyInfo.getInstance(ASN1Primitive.fromByteArray(bytes))
        require(key.algorithm.algorithm == oid && key.algorithm.parameters == null && key.encoded.contentEquals(bytes))
        return key.publicKeyData.bytes.also { require(it.size == size) }
    }
    class SigningKey(seed: ByteArray = random(32)) {
        init { require(seed.size==32) }
        private val key = Ed25519PrivateKeyParameters(seed, 0)
        val seed: ByteArray get() = key.encoded
        val publicKey: String get() = Wire.b64(spki(edOID, key.generatePublicKey().encoded))
        fun sign(data: ByteArray): String = Ed25519Signer().run {
            init(true, key); update(data, 0, data.size); Wire.b64(generateSignature())
        }
        fun sign(context: String, body: JsonElement) = sign(Wire.bytes(Wire.array(j(context), body)))
    }
    fun verify(publicKey: String, data: ByteArray, signature: String): Boolean = try {
        val sig = Wire.decode(signature)
        sig.size == 64 && Ed25519Signer().run {
            init(false, Ed25519PublicKeyParameters(raw(publicKey, edOID, 32), 0))
            update(data, 0, data.size); verifySignature(sig)
        }
    } catch (_: Exception) { false }
    fun verified(publicKey: String, context: String, signed: JsonObject): JsonObject {
        val body = signed.without("signature")
        check(verify(publicKey, Wire.bytes(Wire.array(j(context), body)), signed.string("signature"))) { "Gateway signature rejected" }
        return body
    }
    class RelayIdentity(
        val name: String,
        val id: String = UUID.randomUUID().toString(),
        val ed: SigningKey = SigningKey(),
        seed: ByteArray = random(32),
    ) {
        init { require(seed.size==32) }
        private val pq = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed)
        val seed: ByteArray get() = pq.seed
        val card: JsonObject get() = Wire.obj(
            "v" to j(4), "suite" to j(suite), "id" to j(id), "name" to j(name),
            "ed" to j(ed.publicKey), "pq" to j(Wire.b64(spki(NISTObjectIdentifiers.id_ml_dsa_65, pq.publicKey))),
        )
        fun sign(body: JsonElement): JsonObject {
            val bytes = Wire.bytes(body)
            val pqSignature = MLDSASigner().run { init(true, pq); update(bytes, 0, bytes.size); generateSignature() }
            return Wire.obj("ed" to j(ed.sign(bytes)), "pq" to j(Wire.b64(pqSignature)))
        }
    }
    fun verifyDual(card: JsonObject, body: JsonElement, signatures: JsonObject): Boolean = try {
        Wire.fields(card, "v", "suite", "id", "name", "ed", "pq")
        Wire.fields(signatures,"ed","pq")
        require(card.integer("v") == 4L && card.string("suite") == suite)
        val bytes = Wire.bytes(body); val sig = Wire.decode(signatures.string("pq"))
        verify(card.string("ed"), bytes, signatures.string("ed")) && sig.size == 3309 && MLDSASigner().run {
            init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, raw(card.string("pq"), NISTObjectIdentifiers.id_ml_dsa_65, 1952)))
            update(bytes, 0, bytes.size); verifySignature(sig)
        }
    } catch (_: Exception) { false }
    fun relayFingerprint(card: JsonObject) = hex(MessageDigest.getInstance("SHA-384").digest(Wire.bytes(card))).chunked(4).joinToString(" ")
    fun hpke() = HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
}
