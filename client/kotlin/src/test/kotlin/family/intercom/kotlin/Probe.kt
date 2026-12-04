package family.intercom.kotlin

import kotlinx.serialization.json.*
import java.io.File

fun main(args: Array<String>) {
    val f = Wire.parse(File(args[0]).readBytes()).jsonObject
    for (v in f.getValue("canonical").jsonArray) {
        val vector = v.jsonObject
        check(Wire.canonical(Wire.parse(vector.string("input").toByteArray())) == vector.string("output"))
    }
    for (raw in f.getValue("invalid").jsonArray) check(runCatching { Wire.parse(raw.jsonPrimitive.content.toByteArray()) }.isFailure)
    val body = f.getValue("body"); val lan = f.getValue("lan").jsonObject; val relay = f.getValue("relay").jsonObject
    check(Crypto.verify(lan.string("publicKey"), Wire.bytes(Wire.array(j("intercom-v4/fixture"), body)), lan.string("signature")))
    check(Crypto.verifyDual(relay.getValue("card").jsonObject, body, relay.getValue("signature").jsonObject))
    val h = f.getValue("hpke").jsonObject; val hpke = Crypto.hpke()
    val keys = hpke.deserializePrivateKey(Wire.decode(h.string("privateKey")), Wire.decode(h.string("publicKey")))
    val receiver = hpke.setupBaseR(Wire.decode(h.string("enc")), keys, Wire.decode(h.string("info")))
    check(receiver.open(Wire.decode(h.string("aad")), Wire.decode(h.string("ciphertext"))).contentEquals(Wire.decode(h.string("plaintext"))))
    val sender = hpke.setupBaseS(hpke.deserializePublicKey(Wire.decode(h.string("publicKey"))), Wire.decode(h.string("info")))
    val key = Crypto.SigningKey(); val identity = Crypto.RelayIdentity("Kotlin probe")
    val output = Wire.obj(
        "lanPublicKey" to j(key.publicKey), "lanSignature" to j(key.sign("intercom-v4/fixture", body)),
        "card" to identity.card, "dualSignature" to identity.sign(body), "enc" to j(Wire.b64(sender.encapsulation)),
        "ciphertext" to j(Wire.b64(sender.seal(Wire.decode(h.string("aad")), Wire.decode(h.string("plaintext"))))),
    )
    File(args[1]).apply { parentFile.mkdirs(); writeBytes(Wire.bytes(output)) }
    println("Kotlin verified Node JCS, Ed25519, ML-DSA-65 and hybrid HPKE.")
}
