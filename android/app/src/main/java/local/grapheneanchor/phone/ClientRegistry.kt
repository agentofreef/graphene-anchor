package local.grapheneanchor.phone

import java.io.File
import java.io.FileOutputStream
import java.math.BigInteger
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.WRITE
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.HexFormat
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread

internal class ClientRegistry(directory: File) {
    private val file = directory.toPath().resolve("clients.bin")
    enum class Revocation { PENDING, FAILED }

    companion object {
        const val ALIAS_LIMIT = 32
        private const val KEY_SIZE = 65
        private const val MAX_CLIENTS = 256
        private const val DIGEST_SIZE = 32
        private val magic = "GAC1".toByteArray()
        private val lock = Any()
        private val revocations = ConcurrentHashMap<String, Revocation>()
        private val aliasVersions = ConcurrentHashMap<Path, Any>()
        private val pendingPurges = mutableMapOf<Pair<Path, String>, Path>()
        private val hex = HexFormat.of().withUpperCase()
        private val parameters = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
    }

    private fun publicKey(key: ByteArray): PublicKey {
        require(key.size == KEY_SIZE && key[0] == 4.toByte())
        val affineX = BigInteger(1, key, 1, 32)
        val affineY = BigInteger(1, key, 33, 32)
        val curve = parameters.curve
        val prime = (curve.field as ECFieldFp).p
        require(affineX < prime && affineY < prime)
        require(affineY.pow(2).mod(prime) == (affineX.pow(3) + curve.a * affineX + curve.b).mod(prime))
        val point = ECPoint(affineX, affineY)
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, parameters))
    }

    private fun checkDer(signature: ByteArray) {
        require(signature.size in 8..72 && signature[0] == 0x30.toByte() && signature[1].toInt() == signature.size - 2)
        var offset = 2
        repeat(2) {
            require(offset + 2 <= signature.size && signature[offset++] == 2.toByte())
            val length = signature[offset++].toInt()
            require(length in 1..33 && offset + length <= signature.size)
            require(signature[offset] != 0.toByte() || (length > 1 && signature[offset + 1] < 0))
            val scalar = BigInteger(signature, offset, length)
            require(scalar.signum() > 0 && scalar < parameters.order)
            offset += length
        }
        require(offset == signature.size)
    }

    fun verify(key: ByteArray, message: ByteArray, signature: ByteArray) {
        checkDer(signature)
        Signature.getInstance("SHA256withECDSA").run {
            initVerify(publicKey(key))
            update(message)
            require(verify(signature))
        }
    }

    fun label(key: ByteArray): String = hex.formatHex(key.sha256(), 0, 8)

    fun blocked(label: String): Boolean = revocations.containsKey(label)

    fun revocationFailed() = revocations.containsValue(Revocation.FAILED)

    private fun permits(clients: Map<String, ByteArray>, key: ByteArray, enrolling: Boolean): Boolean =
        revocations.isEmpty() && ((enrolling && clients.isEmpty()) ||
            clients.values.singleOrNull()?.contentEquals(key) == true)

    fun contains(key: ByteArray): Boolean = try {
        permits(read(), key, enrolling = false)
    } catch (_: Exception) {
        false
    }

    fun canEnroll(key: ByteArray): Boolean = try {
        publicKey(key)
        permits(read(), key, enrolling = true)
    } catch (_: Exception) {
        false
    }

    fun devices(): Map<String, Revocation?> {
        val states = HashMap(revocations)
        return (read().keys + states.keys).sorted().associateWith { states[it] }
    }

    private fun <Result> withAlias(
        label: String, editing: Boolean, checkActive: () -> Unit,
        operation: (DeviceAliases, () -> Unit) -> Result
    ): Result {
        val (client, aliases, version) = synchronized(lock) {
            check(!blocked(label))
            val client = checkNotNull(read()[label])
            val aliases = DeviceAliases(file.parent, client)
            if (editing) aliasVersions[aliases.path] = Any()
            Triple(client, aliases, aliasVersions.computeIfAbsent(aliases.path) { Any() })
        }
        fun checkVersion() {
            checkActive()
            check(!blocked(label) && aliasVersions[aliases.path] === version)
        }
        checkVersion()
        return operation(aliases) {
            check(read()[label]?.contentEquals(client) == true)
            checkVersion()
        }
    }

    fun readAlias(label: String, checkActive: () -> Unit): String? =
        withAlias(label, false, checkActive) { aliases, verifyActive ->
            aliases.read(verifyActive).also { verifyActive() }
        }

    fun saveAlias(label: String, alias: String, checkActive: () -> Unit) {
        withAlias(label, true, checkActive) { aliases, verifyActive ->
            val record = aliases.encrypt(alias, verifyActive)
            val committed = Any()
            withRegistryLock {
                if (record == null) {
                    verifyActive()
                    deleteAlias(aliases.path)
                } else {
                    writeAtomically(aliases.path, record, verifyActive)
                }
                aliasVersions[aliases.path] = committed
            }
            checkActive()
            check(!blocked(label) && aliasVersions[aliases.path] === committed)
        }
    }

    fun enroll(key: ByteArray, checkLive: () -> Unit) {
        check(revocations.isEmpty())
        val candidate = key.copyOf()
        publicKey(candidate)
        withRegistryLock {
            val clients = read()
            check(permits(clients, candidate, enrolling = true))
            if (clients.isEmpty()) deleteAlias(DeviceAliases(file.parent, candidate).path)
            writeClients(mapOf(label(candidate) to candidate)) {
                checkLive()
                check(revocations.isEmpty())
            }
        }
    }

    fun revoke(label: String, invalidate: () -> Unit, finished: (Boolean) -> Unit) {
        val retry = synchronized(revocations) {
            val previous = revocations[label]
            if (revocations.isNotEmpty() && previous != Revocation.FAILED) return@synchronized null
            revocations[label] = Revocation.PENDING
            previous == Revocation.FAILED
        } ?: return finished(false)
        invalidate()
        thread(name = "phone-revoke") {
            val removed = runCatching {
                withRegistryLock {
                    val clients = read()
                    val client = clients.remove(label)
                    require(client != null || retry)
                    val pending = file to label
                    if (client != null) {
                        val path = DeviceAliases(file.parent, client).path
                        check(pendingPurges.getOrPut(pending) { path } == path)
                        aliasVersions.remove(path)
                    }
                    writeClients(clients) {}
                    pendingPurges[pending]?.let(::deleteAlias)
                    pendingPurges.remove(pending)
                }
            }.isSuccess
            synchronized(revocations) {
                if (removed) revocations.remove(label) else revocations[label] = Revocation.FAILED
            }
            finished(removed)
        }
    }

    private fun read(): MutableMap<String, ByteArray> {
        val clients = linkedMapOf<String, ByteArray>()
        if (Files.notExists(file, NOFOLLOW_LINKS)) return clients
        check(Files.isRegularFile(file, NOFOLLOW_LINKS))
        val minimum = magic.size + DIGEST_SIZE
        val maximum = minimum + MAX_CLIENTS * KEY_SIZE
        val data = Files.newInputStream(file, NOFOLLOW_LINKS).use { it.readNBytes(maximum + 1) }
        check(data.size in minimum..maximum && (data.size - minimum) % KEY_SIZE == 0)
        val end = data.size - DIGEST_SIZE
        check(data.copyOfRange(0, magic.size).contentEquals(magic))
        check(data.copyOfRange(0, end).sha256().contentEquals(data.copyOfRange(end, data.size)))
        for (offset in magic.size until end step KEY_SIZE) {
            val key = data.copyOfRange(offset, offset + KEY_SIZE)
            publicKey(key)
            check(clients.put(label(key), key) == null)
        }
        return clients
    }

    private fun withRegistryLock(action: () -> Unit) = synchronized(lock) {
        FileChannel.open(file.resolveSibling("clients.lock"), CREATE, WRITE, NOFOLLOW_LINKS).use { channel ->
            channel.lock().use { action() }
        }
    }

    private fun writeClients(clients: Map<String, ByteArray>, beforeCommit: () -> Unit) {
        val payload = magic.copyOf(magic.size + KEY_SIZE * clients.size)
        clients.values.forEachIndexed { index, key -> key.copyInto(payload, magic.size + index * KEY_SIZE) }
        writeAtomically(file, payload + payload.sha256(), beforeCommit)
    }

    private fun writeAtomically(target: Path, bytes: ByteArray, beforeCommit: () -> Unit) {
        val staging = Files.createTempFile(file.parent, ".clients-", ".tmp")
        try {
            FileOutputStream(staging.toFile()).use { output ->
                output.write(bytes)
                output.fd.sync()
            }
            beforeCommit()
            Files.move(staging, target, ATOMIC_MOVE, REPLACE_EXISTING)
            FileChannel.open(file.parent).use { it.force(true) }
        } finally {
            Files.deleteIfExists(staging)
        }
    }

    private fun deleteAlias(path: Path) {
        if (Files.deleteIfExists(path)) FileChannel.open(file.parent).use { it.force(true) }
    }
}
