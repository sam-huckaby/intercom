package family.intercom.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import family.intercom.kotlin.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.*
import java.io.File
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** All SDK state and host metadata live in noBackupFilesDir, never external storage. */
class HouseholdStore(context: Context) {
    private val directory = File(context.noBackupFilesDir, "household").apply { mkdirs() }
    private val key: SecretKey
    val identity: BlobStore
    val journal: BlobStore
    private val presentation: BlobStore
    private val lock = Mutex()
    private var metadata = JsonObject(emptyMap())
    private val json = Json

    init {
        val alias = "intercom.household.v1"
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = keys.getKey(alias, null) as? SecretKey
        // Never replace a missing encryption key if encrypted data still exists.
        check(existing != null || directory.listFiles().orEmpty().none { it.extension == "bin" }) {
            "The device encryption key is missing. Existing identity was not replaced."
        }
        key = existing ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).setRandomizedEncryptionRequired(true).build())
            generateKey()
        }
        identity = EncryptedFileStore(File(directory, "identity.bin"), key)
        journal = EncryptedFileStore(File(directory, "journal.bin"), key)
        presentation = EncryptedFileStore(File(directory, "presentation.bin"), key)
    }

    suspend fun load() = lock.withLock {
        metadata = presentation.load()?.let { json.parseToJsonElement(it.decodeToString()).jsonObject } ?: JsonObject(emptyMap())
    }
    suspend fun metadata(): JsonObject = lock.withLock { metadata }
    suspend fun update(transform: (JsonObject) -> JsonObject) = lock.withLock {
        val next = transform(metadata)
        presentation.save(next.toString().toByteArray(Charsets.UTF_8))
        metadata = next
    }
    suspend fun profile(): JsonObject =
        identity.load()?.let { json.parseToJsonElement(it.decodeToString()).jsonObject } ?: JsonObject(emptyMap())
}
