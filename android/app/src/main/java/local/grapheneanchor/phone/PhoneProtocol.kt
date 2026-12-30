package local.grapheneanchor.phone

import android.os.SystemClock.elapsedRealtime
import java.io.DataInputStream
import java.nio.ByteBuffer
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.HexFormat

internal fun ByteArray.sha256(): ByteArray = MessageDigest.getInstance("SHA-256").digest(this)

internal enum class Permission(operation: Int) {
    DIAGNOSTIC(1), CREATE(2), OPEN(3), PAIR(4), PROTECT(5), PREVIEW(6), EXPORT(7), PRESENCE(8);

    val prefix = "GA03".toByteArray() + operation.toByte()
    val needsData get() = this != DIAGNOSTIC && this != PAIR && this != PRESENCE
    val isFile get() = this == PROTECT || this == PREVIEW || this == EXPORT
    val permitsContinuation get() = this == PRESENCE || this == CREATE || this == OPEN
}

internal class PhoneProtocol(
    private val input: DataInputStream,
    proofKey: ByteArray,
    binding: ByteArray,
    registry: ClientRegistry
) {
    companion object {
        const val ALLOW: Byte = 1
        private val hex = HexFormat.of().withUpperCase()
    }

    private val header: ByteArray
    val headerHash: ByteArray
    val clientKey: ByteArray
    val manifest: ByteArray
    val permission: Permission
    val workspaceId: ByteArray
    val code: String
    val workspace: String
    private val nonces = mutableSetOf<ByteBuffer>()
    private var nextRound = 1L
    @Volatile private var firstRoundAt: Long? = null

    init {
        val prefix = ByteArray(5).also(input::readFully)
        permission = Permission.entries.single { it.prefix.contentEquals(prefix) }
        val proofHash = proofKey.sha256()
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
        require(if (permission.isFile) length in 1..16_384 else length == 0)
        manifest = ByteArray(length).also(input::readFully)
        require(!permission.isFile || MessageDigest.isEqual(manifest.sha256(), workspaceId))
        require(input.available() == 0)
        headerHash = header.sha256()
        code = hex.formatHex(headerHash, 0, 4)
        workspace = hex.formatHex(workspaceId, 0, if (permission == Permission.DIAGNOSTIC) 4 else 8)
    }

    fun verifyDataLink(data: DataInputStream, binding: ByteArray, registry: ClientRegistry) {
        require(permission.needsData && binding.size == 32)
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
        require(first == header.first())
        val round = nextRound
        val prefix = header + ByteBuffer.allocate(Long.SIZE_BYTES).putLong(round).array()
        expect(prefix, 1)
        val nonce = field()
        require(nonces.add(ByteBuffer.wrap(nonce)) && input.available() == 0)
        if (round == 1L) firstRoundAt = arrived
        nextRound = Math.incrementExact(round)
        return Challenge(round, prefix + nonce + ALLOW)
    }
}

private fun DataInputStream.signatureBytes(): ByteArray {
    val size = readUnsignedByte()
    require(size in 8..72)
    return ByteArray(size).also(::readFully)
}

private fun signed(key: PrivateKey, message: ByteArray): ByteArray {
    val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(key)
        update(message)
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
            seconds in 1..BackgroundDuration.MAX_SECONDS && until > now && until - now in 1..seconds * 1_000L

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
