package local.grapheneanchor.phone

import java.nio.ByteBuffer
import java.security.PrivateKey
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.HexFormat
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private const val CONTEXT_SIZE = 176
private const val GA05_LOGICAL_SIZE = 138_110_042_112L
private const val LAST_SECOND = 253_402_300_799L // 9999-12-31T23:59:59Z
private const val OVERHEAD = NONCE_SIZE + TAG_SIZE

// The signed control binds the exact path and direction. Only the stable backup
// context and the committed phone record follow a backup to a new location.
internal class BackupManifest private constructor(
    private val protocol: PhoneProtocol,
    private val context: ByteArray,
    private val offset: Int,
    val path: String,
    val created: Long,
    volume: ByteArray
) {
    private val resource = protocol.workspaceId.copyOf()
    private val headerHash = protocol.headerHash.copyOf()
    val alias = VolumeFormat.GA05.alias(volume)
    val volumeId = HexFormat.of().withUpperCase().formatHex(volume)

    companion object {
        fun parse(protocol: PhoneProtocol, rawPin: ByteArray): BackupManifest {
            val permission = protocol.permission
            require(permission.isBackup && rawPin.size == 97)
            val input = ByteBuffer.wrap(protocol.manifest)
            require(input.int == 0x47415631 && input.get() == permission.prefix.last()) // GAV1
            val context = ByteArray(CONTEXT_SIZE).also { input.get(it) }
            val fields = ByteBuffer.wrap(context)
            val volume = fields.nonzero32()
            require(fields.nonzero32().contentEquals(protocol.clientKey.sha256()))
            require(fields.nonzero32().contentEquals(rawPin.sha256()))
            fields.nonzero32() // backup ID
            val created = fields.long
            require(created in 1..LAST_SECOND && fields.long == GA05_LOGICAL_SIZE)
            fields.nonzero32() // canonical sparse payload digest
            val path = input.manifestText()
            require(manifestFilename(path).endsWith(".gabackup"))
            val length = input.short.toInt()
            val extra = if (permission == Permission.EXPORT_VOLUME) 0 else OVERHEAD
            require(length - extra in 1..4096 && length == input.remaining())
            return BackupManifest(protocol, context, input.position(), path, created, volume)
        }
    }

    fun description(zone: ZoneId = ZoneId.systemDefault()): String {
        val direction = if (protocol.permission == Permission.EXPORT_VOLUME) "导出到" else "恢复自"
        val time = DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss xxx", Locale.ROOT)
            .withZone(zone).format(Instant.ofEpochSecond(created))
        return "$direction  \u2066$path\u2069\n备份创建时间  $time"
    }

    // Checked under the server lock at admission and throughout authorization.
    fun checkExclusive(
        verifiedPresence: PhoneProtocol?, link: BleConnection?, presenceLink: BleConnection?,
        controls: Int, busy: Boolean
    ) {
        check(!busy && controls == 2 && link === presenceLink && link?.live != false)
        check(verifiedPresence?.permission == Permission.PRESENCE && protocol.samePeers(verifiedPresence))
    }

    private fun confirm(checkActive: () -> Unit) {
        checkActive()
        check(protocol.headerHash.contentEquals(headerHash) && protocol.manifest.sha256().contentEquals(resource))
    }

    fun withReceipt(
        wrapped: ByteArray, key: () -> SecretKey, signer: PrivateKey,
        checkActive: () -> Unit, deliver: (ByteArray) -> Unit
    ) {
        confirm(checkActive)
        check(wrapped.size == WRAPPED_SIZE && wrapped.any { it != 0.toByte() })
        val manifest = protocol.manifest
        val exporting = protocol.permission == Permission.EXPORT_VOLUME
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val root = key()
        confirm(checkActive)
        val iv = if (exporting) {
            cipher.init(Cipher.ENCRYPT_MODE, root)
            cipher.iv.also { check(it.size == NONCE_SIZE) }
        } else {
            cipher.init(Cipher.DECRYPT_MODE, root, GCMParameterSpec(TAG_SIZE * 8, manifest, offset, NONCE_SIZE))
            byteArrayOf()
        }
        cipher.updateAAD("GA05/backup/GAV1".toByteArray() + context + wrapped.sha256())
        confirm(checkActive)
        val start = if (exporting) offset else offset + NONCE_SIZE
        val result = cipher.doFinal(manifest, start, manifest.size - start)
        try {
            val size = iv.size + result.size
            check(size == manifest.size - offset + if (exporting) OVERHEAD else -OVERHEAD)
            val length = ByteBuffer.allocate(2).putShort(size.toShort()).array()
            confirm(checkActive)
            val signature = signed(signer, "GVC1".toByteArray(), headerHash, length, iv, result)
            val receipt = ByteBuffer.allocate(3 + size + signature.size)
                .put(PhoneProtocol.ALLOW).put(length).put(iv).put(result).put(signature).array()
            try {
                confirm(checkActive)
                deliver(receipt)
            } finally {
                receipt.fill(0)
            }
        } finally {
            result.fill(0)
        }
    }
}
