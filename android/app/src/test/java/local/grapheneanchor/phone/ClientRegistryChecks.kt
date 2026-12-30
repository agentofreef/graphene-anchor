package local.grapheneanchor.phone

import java.io.DataInputStream
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.TimeUnit

private fun KeyPair.point() = PhoneIdentity.point(public as ECPublicKey)

private fun ClientRegistry.accepts(client: KeyPair, permission: Permission, scope: ByteArray): Boolean {
    val proof = ByteArray(65) { 4 }
    val binding = ByteArray(32) { 5 }
    val key = client.point()
    val header = permission.prefix + proof.sha256() + scope + ByteArray(32) { 6 } + binding + key.sha256()
    val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(client.private)
        update(header)
        sign()
    }
    val frame = header + key + signature.size.toByte() + signature + byteArrayOf(0, 0)
    return runCatching { PhoneProtocol(DataInputStream(frame.inputStream()), proof, binding, this) }.isSuccess
}

private fun ClientRegistry.revokeAndWait(key: ByteArray, pending: () -> Unit = {}): Boolean {
    val done = CompletableFuture<Boolean>()
    revoke(label(key), pending) { done.complete(it) }
    return done.get(10, TimeUnit.SECONDS)
}

private fun ClientRegistry.checkRevocationRejected(key: ByteArray) {
    val done = CompletableFuture<Boolean>()
    revoke(label(key), { error("Rejected revocation invalidated a device") }) { done.complete(it) }
    check(done.isDone && !done.get())
}

fun main() {
    val generator = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
    val originalMac = generator.generateKeyPair()
    val replacementMac = generator.generateKeyPair()
    val originalKey = originalMac.point()
    val replacementKey = replacementMac.point()
    val manual = "GrapheneAnchor/enroll".toByteArray().sha256()
    val ticket = ByteArray(32) { 7 }
    val directory = Files.createTempDirectory("ga-registry-").toFile()
    try {
        val registry = ClientRegistry(directory)
        val file = directory.resolve("clients.bin")
        fun denied(key: ByteArray) {
            var committing = false
            check(runCatching { registry.enroll(key) { committing = true } }.isFailure && !committing)
        }
        check(registry.accepts(replacementMac, Permission.PAIR, ticket))
        check(!registry.accepts(replacementMac, Permission.PRESENCE, ticket))
        registry.enroll(originalKey) {}
        val alias = DeviceAliases(directory.toPath(), originalKey).path.toFile()
        alias.writeBytes(ticket)
        registry.enroll(originalKey.copyOf()) {}
        check(alias.readBytes().contentEquals(ticket))
        check(registry.contains(originalKey))
        val result = runCatching { registry.enroll(replacementKey) {} }
        check(result.isFailure) { "Second enrollment succeeded, registered count = ${registry.devices().size}" }
        check(registry.contains(originalKey) && !registry.contains(replacementKey))
        check(registry.devices().keys == setOf(registry.label(originalKey)))
        denied(replacementKey)
        for (scope in listOf(manual, ticket)) {
            check(registry.accepts(originalMac, Permission.PAIR, scope))
            check(!registry.accepts(replacementMac, Permission.PAIR, scope))
        }
        check(registry.accepts(originalMac, Permission.PRESENCE, ticket))
        check(!registry.accepts(replacementMac, Permission.PRESENCE, ticket))

        val payload = "GAC1".toByteArray() + originalKey + replacementKey
        val legacy = payload + payload.sha256()
        file.writeBytes(legacy)
        check(registry.devices().keys == setOf(registry.label(originalKey), registry.label(replacementKey)))
        for (client in listOf(originalMac, replacementMac)) {
            check(!registry.contains(client.point()))
            check(!registry.accepts(client, Permission.PRESENCE, ticket))
            check(!registry.accepts(client, Permission.PAIR, manual))
            denied(client.point())
        }
        check(file.readBytes().contentEquals(legacy))
        val lockFile = directory.resolve("clients.lock")
        check(lockFile.delete() && lockFile.mkdir())
        check(!registry.revokeAndWait(replacementKey))
        check(registry.devices()[registry.label(replacementKey)] == ClientRegistry.Revocation.FAILED)
        check(file.readBytes().contentEquals(legacy) && lockFile.delete())
        val otherRegistry = ClientRegistry(directory)
        otherRegistry.checkRevocationRejected(originalKey)
        check(registry.revocationFailed() && !registry.blocked(registry.label(originalKey)))
        check(file.readBytes().contentEquals(legacy) && !registry.contains(replacementKey))
        check(registry.revokeAndWait(replacementKey) {
            check(!registry.contains(originalKey))
            check(!registry.accepts(originalMac, Permission.PAIR, ticket))
            CompletableFuture.runAsync {
                otherRegistry.checkRevocationRejected(originalKey)
                otherRegistry.checkRevocationRejected(replacementKey)
            }.get(10, TimeUnit.SECONDS)
            check(file.readBytes().contentEquals(legacy))
        })
        check(!registry.revocationFailed() && alias.readBytes().contentEquals(ticket))
        check(ClientRegistry(directory).contains(originalKey) && !registry.contains(replacementKey))
        denied(replacementKey)

        check(alias.delete() && alias.mkdir())
        val obstacle = alias.resolve("nonempty").apply { writeBytes(ticket) }
        check(!registry.revokeAndWait(originalKey) {
            check(registry.devices()[registry.label(originalKey)] == ClientRegistry.Revocation.PENDING)
            check(!registry.contains(originalKey))
            denied(replacementKey)
        })
        check(registry.devices()[registry.label(originalKey)] == ClientRegistry.Revocation.FAILED)
        check(!registry.accepts(replacementMac, Permission.PAIR, ticket))
        denied(replacementKey)
        check(obstacle.delete())
        check(registry.revokeAndWait(originalKey) {
            check(!registry.accepts(replacementMac, Permission.PAIR, manual))
            denied(replacementKey)
        })
        check(registry.devices().isEmpty())
        registry.enroll(replacementKey) {}
        check(registry.contains(replacementKey) && !registry.contains(originalKey))

        file.writeBytes(payload)
        check(!registry.contains(replacementKey) && !registry.accepts(originalMac, Permission.PAIR, manual))
        denied(originalKey)
        check(file.readBytes().contentEquals(payload))
        check(file.delete())
        check(runCatching { registry.enroll(originalKey) { error("cancel") } }.isFailure && !file.exists())
        val keys = listOf(originalKey, replacementKey)
        fun race(action: (ClientRegistry, ByteArray) -> Boolean): List<Boolean> {
            val start = CyclicBarrier(keys.size)
            return keys.map { key ->
                CompletableFuture.supplyAsync {
                    val other = ClientRegistry(directory)
                    start.await(10, TimeUnit.SECONDS)
                    action(other, key)
                }
            }.map { it.get(10, TimeUnit.SECONDS) }
        }
        val enrolled = race { other, key -> runCatching { other.enroll(key) {} }.isSuccess }
        check(enrolled.count { it } == 1 && registry.devices().size == 1)
        check(enrolled == keys.map(registry::contains))

        file.writeBytes(legacy)
        val bothAttempted = CyclicBarrier(keys.size)
        val revoked = race { other, key ->
            val removed = other.revokeAndWait(key) { bothAttempted.await(10, TimeUnit.SECONDS) }
            if (!removed) bothAttempted.await(10, TimeUnit.SECONDS)
            removed
        }
        check(revoked.count { it } == 1 && registry.devices().size == 1)
        check(revoked == keys.map { !registry.contains(it) })

        val remaining = keys.single(registry::contains)
        val pending = CompletableFuture<Unit>()
        val finished = CompletableFuture<Boolean>()
        val interrupted = runCatching {
            registry.enroll(remaining) {
                CompletableFuture.runAsync {
                    ClientRegistry(directory).revoke(registry.label(remaining),
                        { pending.complete(Unit) }, { finished.complete(it) })
                }
                pending.get(10, TimeUnit.SECONDS)
            }
        }
        check(interrupted.isFailure && pending.isDone)
        check(finished.get(10, TimeUnit.SECONDS))
        check(ClientRegistry(directory).devices().isEmpty())
        check(!registry.contains(remaining))
        check(listOf(originalMac, replacementMac).none { registry.accepts(it, Permission.PRESENCE, ticket) })
        println("ClientRegistry checks passed")
    } finally {
        check(directory.deleteRecursively())
    }
}
