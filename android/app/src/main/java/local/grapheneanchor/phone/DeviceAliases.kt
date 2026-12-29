package local.grapheneanchor.phone

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.KeyStore
import java.util.HexFormat
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

internal class DeviceAliases(directory: Path, clientKey: ByteArray) {
    class HardwareUnavailable : IllegalStateException()

    val path: Path = directory.resolve("ga03.alias." + HexFormat.of().formatHex(clientKey.sha256()))
    private val binding = "GA03/phone/device-alias/v1".toByteArray() + clientKey

    companion object {
        private const val STORE = "AndroidKeyStore"
        private const val KEY_NAME = "ga03.phone.device-alias.v1"
        private const val PURPOSES = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        private const val OVERHEAD = 12 + 16
        private const val MAX_BYTES = ClientRegistry.ALIAS_LIMIT * 3 + OVERHEAD

        @Synchronized
        private fun storageKey(create: Boolean): SecretKey {
            val keys = KeyStore.getInstance(STORE).apply { load(null) }
            val key = if (keys.containsAlias(KEY_NAME)) {
                keys.getKey(KEY_NAME, null) as SecretKey
            } else {
                check(create)
                val spec = KeyGenParameterSpec.Builder(KEY_NAME, PURPOSES)
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setUnlockedDeviceRequired(true)
                    .build()
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE).run {
                    init(spec)
                    generateKey()
                }
            }
            val factory = SecretKeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE)
            val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            if (info.securityLevel != KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT &&
                info.securityLevel != KeyProperties.SECURITY_LEVEL_STRONGBOX) throw HardwareUnavailable()
            check(info.origin == KeyProperties.ORIGIN_GENERATED && info.keySize == 256 && info.purposes == PURPOSES)
            return key
        }

        private fun normalize(alias: String): String {
            require(alias.length <= ClientRegistry.ALIAS_LIMIT)
            require(alias.codePoints().noneMatch { point ->
                Character.isISOControl(point) || Character.getType(point) == Character.FORMAT.toInt() ||
                    point in 0xD800..0xDFFF || point == 0x2028 || point == 0x2029
            })
            return alias.trim()
        }
    }

    fun read(checkActive: () -> Unit): String? {
        if (Files.notExists(path, NOFOLLOW_LINKS)) return null
        check(Files.isRegularFile(path, NOFOLLOW_LINKS))
        val record = Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readNBytes(MAX_BYTES + 1) }
        check(record.size in (OVERHEAD + 1)..MAX_BYTES)
        val key = storageKey(create = false)
        checkActive()
        val plain = unseal(key, binding, record)
        try {
            checkActive()
            val alias = plain.decodeToString(throwOnInvalidSequence = true)
            check(alias.isNotEmpty() && normalize(alias) == alias)
            return alias
        } finally {
            plain.fill(0)
        }
    }

    fun encrypt(alias: String, checkActive: () -> Unit): ByteArray? {
        val value = normalize(alias)
        if (value.isEmpty()) return null
        val key = storageKey(create = Files.notExists(path, NOFOLLOW_LINKS))
        checkActive()
        val plain = value.toByteArray()
        try {
            return seal(key, binding, plain)
        } finally {
            plain.fill(0)
        }
    }
}
