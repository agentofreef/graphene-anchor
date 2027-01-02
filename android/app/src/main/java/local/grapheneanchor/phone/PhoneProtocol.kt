package local.grapheneanchor.phone

import android.os.SystemClock.elapsedRealtime
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.text.Normalizer
import java.util.HexFormat
import java.util.UUID

private const val MAX_MANIFEST_BYTES = 16_384

internal fun ByteArray.sha256(): ByteArray = MessageDigest.getInstance("SHA-256").digest(this)

internal enum class VolumeFormat(private val version: String) {
    GA02("GA02"), GA04("GA04"), GA05("GA05");

    fun alias(volume: ByteArray) = version.lowercase() + ".volume." + HexFormat.of().formatHex(volume)
    fun binding(volume: ByteArray) = "$version/key".toByteArray() + volume
}

internal enum class Permission(operation: Int, val volumeFormat: VolumeFormat? = null) {
    DIAGNOSTIC(1), CREATE(2, VolumeFormat.GA02), OPEN(3, VolumeFormat.GA02),
    PAIR(4), PROTECT(5), PREVIEW(6), EXPORT(7), PRESENCE(8),
    CREATE_LOCAL(9, VolumeFormat.GA04), OPEN_LOCAL(10, VolumeFormat.GA04),
    CREATE_SESSION(11, VolumeFormat.GA05), OPEN_SESSION(12, VolumeFormat.GA05),
    IMPORT_TO_GUEST(13), EXPORT_FROM_GUEST(14), ATTACH_USB(15), SHARE_FOLDER(16),
    EXPORT_VOLUME(17), RESTORE_VOLUME(18);

    val prefix = "GA03".toByteArray() + operation.toByte()
    val needsData get() = volumeFormat != null || isFile
    val createsVolume get() = this == CREATE || this == CREATE_LOCAL || this == CREATE_SESSION
    val opensVolume get() = this == OPEN || this == OPEN_LOCAL || this == OPEN_SESSION
    val isFile get() = this == PROTECT || this == PREVIEW || this == EXPORT
    val isGuestOperation get() = this == IMPORT_TO_GUEST || this == EXPORT_FROM_GUEST ||
        this == ATTACH_USB || this == SHARE_FOLDER
    val isBackup get() = this == EXPORT_VOLUME || this == RESTORE_VOLUME
    val hasManifest get() = isFile || isGuestOperation || isBackup
    val locksOnDenial get() = isGuestOperation || isBackup || this == PROTECT || this == EXPORT
    val permitsContinuation get() = this == PRESENCE || volumeFormat != null
}

internal fun ByteBuffer.nonzero32() = ByteArray(32).also { bytes ->
    get(bytes)
    require(bytes.any { it != 0.toByte() })
}

internal fun ByteBuffer.manifestText(): String {
    val length = short.toInt()
    require(length in 1..1023 && length <= remaining())
    val text = ByteArray(length).also { get(it) }.decodeToString(throwOnInvalidSequence = true)
    require(text.codePoints().noneMatch { point ->
        point == '\\'.code || point == ':'.code || Character.isISOControl(point) ||
            Character.getType(point) == Character.FORMAT.toInt() || point == 0x2028 || point == 0x2029
    })
    return text
}

internal fun manifestFilename(path: String): String {
    require(path.startsWith('/'))
    val components = path.drop(1).split('/')
    require(components.none { it.isEmpty() || it == "." || it == ".." })
    return components.last()
}

// Parsed only after the GA03 signature and the exact manifest digest have been verified.
internal class GuestManifest private constructor(
    private val volume: ByteArray,
    private val diskHeader: ByteArray,
    val nonce: ByteBuffer,
    val items: List<Item>,
    val totalSize: Long
) {
    class Item(val size: Long, val digest: ByteArray?, val source: String, val destination: String)

    fun matches(opening: PhoneProtocol) = opening.permission.opensVolume &&
        volume.contentEquals(opening.workspaceId) && diskHeader.contentEquals(opening.headerHash)

    companion object {
        // WorkspaceUSBChoice.approvalLabel. Only the Mac can inspect the USB
        // configuration and exclude storage interfaces. The phone checks the
        // signed description, including the per-attachment instance.
        private val usbIds = Regex("VID ([0-9A-Fa-f]{4}) PID ([0-9A-Fa-f]{4})")
        private fun checkUsb(source: String) {
            require(source.startsWith("USB ") && '/' !in source)
            val parts = source.split(" · ")
            require(parts.size == 3 && '·' !in parts[0] && parts[0].drop(4).codePoints().anyMatch(Character::isLetterOrDigit))
            val ids = requireNotNull(usbIds.matchEntire(parts[1])).groupValues
            require(ids[1].toInt(16) in 1..0xfffe && ids[2].toInt(16) in 1..0xfffe)
            require(parts[2].startsWith("实例 "))
            val id = parts[2].removePrefix("实例 ")
            val uuid = UUID.fromString(id)
            require(uuid != UUID(0L, 0L) && uuid.toString().equals(id, ignoreCase = true))
        }

        fun parse(permission: Permission, bytes: ByteArray): GuestManifest {
            require(permission.isGuestOperation && bytes.size in 103..MAX_MANIFEST_BYTES)
            val input = ByteBuffer.wrap(bytes)
            require(ByteArray(4).also { input.get(it) }.contentEquals("GAX1".toByteArray()))
            require(input.get() == permission.prefix.last())
            val volume = input.nonzero32()
            val diskHeader = input.nonzero32()
            val nonce = input.nonzero32()
            val count = input.short.toInt()
            val usb = permission == Permission.ATTACH_USB
            val share = permission == Permission.SHARE_FOLDER
            require(if (usb || share) count == 1 else count in 1..64)
            val targets = mutableSetOf<String>()
            var total = 0L
            val items = List(count) {
                val size = input.long
                require(size in 0..(Long.MAX_VALUE - total))
                total += size
                // Shares bind the Mac's local directory identity. Batch transfers bind file contents.
                val digest = if (usb) null else input.nonzero32()
                val source = input.manifestText()
                val destination = input.manifestText()
                if (usb) {
                    require(size == 0L && destination == "虚拟机")
                    checkUsb(source)
                } else if (share) {
                    val name = manifestFilename(source)
                    require(size == 0L && !name.equals("工作区文件传输.app", ignoreCase = true))
                    require(destination == "/My Shared Files/$name")
                } else {
                    require(manifestFilename(source) == manifestFilename(destination))
                    require(targets.add(Normalizer.normalize(destination.lowercase(), Normalizer.Form.NFC)))
                }
                Item(size, digest, source, destination)
            }
            require(!input.hasRemaining())
            return GuestManifest(volume, diskHeader, ByteBuffer.wrap(nonce).asReadOnlyBuffer(), items, total)
        }

        fun selfCheck() {
            val hex = HexFormat.of()
            val scope = "01".repeat(32) + "02".repeat(32) + "03".repeat(32) + "0001"
            val paths = hex.parseHex("00052f696e2f6100062f6f75742f61") // /in/a → /out/a
            val digest = "abc".toByteArray().sha256()
            for ((permission, op) in listOf(Permission.IMPORT_TO_GUEST to "0d", Permission.EXPORT_FROM_GUEST to "0e")) {
                val prefix = hex.parseHex("47415831" + op + scope + "0000000000000003")
                val item = parse(permission, prefix + digest + paths).items.single()
                check(item.size == 3L && item.digest.contentEquals(digest))
                check(item.source == "/in/a" && item.destination == "/out/a")
                check(runCatching { parse(permission, prefix + ByteArray(32) + paths) }.isFailure)
                check(runCatching { parse(permission, prefix + paths) }.isFailure)
            }
            val usb = hex.parseHex("474158310f" + scope + "0000000000000000")
            val label = "USB Test · VID 1234 PID ABCD · 实例 AABBCCDD-2206-4DB7-8647-648E79A33440".toByteArray()
            val fields = byteArrayOf(0, label.size.toByte()) + label + byteArrayOf(0, 9) + "虚拟机".toByteArray()
            check(parse(Permission.ATTACH_USB, usb + fields).items.single().digest == null)
            check(runCatching { parse(Permission.ATTACH_USB, usb + digest + fields) }.isFailure)
            val share = hex.parseHex("4741583110" + scope + "0000000000000000") + digest
            val folder = hex.parseHex("00052f696e2f610012") + "/My Shared Files/a".toByteArray()
            check(parse(Permission.SHARE_FOLDER, share + folder).items.single().source == "/in/a")
            check(runCatching { parse(Permission.SHARE_FOLDER, share + paths) }.isFailure)
        }
    }
}

// Owned by the control reader. A short refill can leave earlier plaintext
// beyond count, so wipe the whole buffer once the frame has been consumed.
internal open class ControlBuffer(source: InputStream) : BufferedInputStream(source) {
    fun clearConsumed() {
        check(pos == count)
        buf.fill(0)
    }

    override fun close() {
        buf?.fill(0)
        super.close()
    }
}

internal class PhoneProtocol(
    private val input: DataInputStream,
    proofKey: ByteArray,
    private val binding: ByteArray,
    private val registry: ClientRegistry
) {
    companion object {
        const val ALLOW: Byte = 1
        private val hex = HexFormat.of().withUpperCase()
    }

    private val header: ByteArray
    private val proofHash = proofKey.sha256()
    val headerHash: ByteArray
    val clientKey: ByteArray
    val manifest: ByteArray
    val guest: GuestManifest?
    val permission: Permission
    val workspaceId: ByteArray
    val code: String
    val workspace: String
    private val nonces = mutableSetOf<ByteBuffer>()
    private var nextRound = 1L
    @Volatile private var firstRoundAt: Long? = null
    private var readyRound: Long? = null
    @Volatile var readyForBackground = false
        private set

    init {
        val prefix = ByteArray(5).also(input::readFully)
        permission = Permission.entries.single { it.prefix.contentEquals(prefix) }
        expect(proofHash)
        workspaceId = field()
        val sessionId = field()
        require(MessageDigest.isEqual(ByteArray(32).also(input::readFully), binding))
        val clientHash = field()
        clientKey = ByteArray(65).also(input::readFully)
        require(MessageDigest.isEqual(clientKey.sha256(), clientHash))
        header = prefix + proofHash + workspaceId + sessionId + binding + clientHash
        registry.verify(clientKey, header, input.signatureBytes())
        require(if (permission == Permission.PAIR) registry.canEnroll(clientKey) else registry.contains(clientKey))
        val length = input.readUnsignedShort()
        require(if (permission.hasManifest) length in 1..MAX_MANIFEST_BYTES else length == 0)
        manifest = ByteArray(length)
        try {
            input.readFully(manifest)
            require(!permission.hasManifest || MessageDigest.isEqual(manifest.sha256(), workspaceId))
            require(input.available() == 0)
            guest = if (permission.isGuestOperation) GuestManifest.parse(permission, manifest) else null
            headerHash = header.sha256()
            code = hex.formatHex(headerHash, 0, 4)
            workspace = hex.formatHex(workspaceId, 0, if (permission == Permission.DIAGNOSTIC) 4 else 8)
        } catch (failure: Throwable) {
            // The session cannot clear a partially constructed protocol.
            manifest.fill(0)
            throw failure
        }
    }

    fun samePeers(other: PhoneProtocol): Boolean =
        clientKey.contentEquals(other.clientKey) && proofHash.contentEquals(other.proofHash)

    fun verifyDataLink(data: DataInputStream, binding: ByteArray, registry: ClientRegistry) {
        require(permission.needsData && binding.size == 32)
        if (permission.volumeFormat == VolumeFormat.GA05) require(!MessageDigest.isEqual(binding, this.binding))
        require(MessageDigest.isEqual(binding, ByteArray(32).also(data::readFully)))
        registry.verify(clientKey, "GAD3".toByteArray() + headerHash + binding, data.signatureBytes())
        require(registry.contains(clientKey) && data.available() == 0)
    }

    private fun expect(bytes: ByteArray, start: Int = 0) {
        for (offset in start until bytes.size) require(input.readByte() == bytes[offset])
    }

    private fun field() = ByteArray(32).also { value ->
        input.readFully(value)
        require(value.any { it != 0.toByte() })
    }

    fun continuation(revision: Long, until: Long, signer: PrivateKey): ContinuationProof {
        check(permission.permitsContinuation)
        return ContinuationProof.issue(header, revision, checkNotNull(firstRoundAt), until, signer)
    }

    fun readChallenge(first: Byte, arrived: Long): Challenge {
        val start = if (first == 'R'.code.toByte()) {
            require(permission.permitsContinuation && nextRound > 1 && readyRound == null)
            val ready = "RDY1".toByteArray() + headerHash
            expect(ready, 1)
            registry.verify(clientKey, ready, input.signatureBytes())
            readyRound = nextRound
            input.readByte()
        } else first
        require(start == header.first())
        val round = nextRound
        val prefix = header + ByteBuffer.allocate(Long.SIZE_BYTES).putLong(round).array()
        expect(prefix, 1)
        val nonce = field()
        require(nonces.add(ByteBuffer.wrap(nonce)) && input.available() == 0)
        if (round == 1L) firstRoundAt = arrived
        nextRound = Math.incrementExact(round)
        return Challenge(round, prefix + nonce + ALLOW)
    }

    // A readiness receipt cannot independently grant access. The ordinary
    // challenge in that same round must finish while the session is live.
    fun didSendNormalProof(challenge: Challenge) {
        if (readyRound == challenge.round && nextRound == challenge.round + 1) readyForBackground = true
    }
}

private fun DataInputStream.signatureBytes(): ByteArray {
    val size = readUnsignedByte()
    require(size in 8..72)
    return ByteArray(size).also(::readFully)
}

internal fun signed(key: PrivateKey, vararg parts: ByteArray): ByteArray {
    val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(key)
        for (part in parts) update(part)
        sign()
    }
    require(signature.size in 8..72)
    return byteArrayOf(signature.size.toByte()) + signature
}

internal class Challenge(val round: Long, private val payload: ByteArray) {
    fun response(key: PrivateKey) = payload + signed(key, payload)

    fun response(grant: ContinuationProof): ByteArray {
        check(round > 1)
        return grant.answer(payload)
    }
}

internal class ContinuationProof private constructor(
    private val header: ByteArray,
    private val until: Long,
    private val body: ByteArray,
    private val certificate: ByteArray,
    private val signer: PrivateKey
) {
    companion object {
        fun acceptsWindow(now: Long, until: Long, seconds: Int): Boolean =
            seconds in BackgroundDuration.PRESETS_SECONDS && until > now && until - now in 1..seconds * 1_000L

        fun issue(header: ByteArray, revision: Long, firstRoundAt: Long, until: Long, signer: PrivateKey): ContinuationProof {
            val now = elapsedRealtime()
            check(firstRoundAt in 0..now && revision > 0 && acceptsWindow(now, until, BackgroundDuration.MAX_SECONDS))
            val temporary = KeyPairGenerator.getInstance("EC").run {
                initialize(ECGenParameterSpec("secp256r1"))
                generateKeyPair()
            }
            val body = ByteBuffer.allocate(85).put("GAB1".toByteArray())
                .putLong(revision).putLong(until - firstRoundAt)
                .put(PhoneIdentity.point(temporary.public as ECPublicKey)).array()
            val certificate = signed(signer, body + header)
            return ContinuationProof(header, until, body, certificate, temporary.private)
        }
    }

    fun answer(payload: ByteArray): ByteArray {
        check(elapsedRealtime() < until && payload.size == 206 && payload.copyOf(header.size).contentEquals(header))
        return payload + 0.toByte() + body + certificate + signed(signer, body + payload)
    }
}
