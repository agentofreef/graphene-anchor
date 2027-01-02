package local.grapheneanchor.phone

import java.io.DataInputStream
import java.nio.ByteBuffer
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

internal object VolumeBackupChecks {
    private fun rejected(block: () -> Unit) {
        val failure = runCatching(block).exceptionOrNull()
        if (failure is Error) throw failure
        check(failure is Exception) { "Expected backup refusal" }
    }

    fun run() {
        val directory = Files.createTempDirectory("ga-backup-").toFile()
        try {
            val registry = ClientRegistry(directory)
            val mac = GuestApprovalChecks.Mac()
            registry.enroll(mac.key) {}
            val signer = KeyPairGenerator.getInstance("EC").apply {
                initialize(ECGenParameterSpec("secp256r1"))
            }.generateKeyPair()
            val proof = PhoneIdentity.point(signer.public as ECPublicKey)
            val pin = ByteArray(32) { 9 } + proof
            val volume = ByteArray(32) { 1 }
            val context = ByteBuffer.allocate(176).put(volume).put(mac.key.sha256()).put(pin.sha256())
                .put(ByteArray(32) { 2 }).putLong(1_800_000_000L).putLong(138_110_042_112L)
                .put(ByteArray(32) { 3 }).array()
            val path = "/Mac/冷备份.gabackup"
            val config = "{}".toByteArray()
            fun body(op: Int = 17, bytes: ByteArray = config, name: ByteArray = path.toByteArray(),
                     fields: ByteArray = context) = ByteBuffer.allocate(185 + name.size + bytes.size)
                .put("GAV1".toByteArray()).put(op.toByte()).put(fields)
                .putShort(name.size.toShort()).put(name).putShort(bytes.size.toShort()).put(bytes).array()

            fun header(op: Int, bytes: ByteArray) = mac.header(op, bytes.sha256(), phone = proof)
            var stream = byteArrayOf().inputStream()
            val input = DataInputStream(object : java.io.InputStream() {
                override fun read() = stream.read()
                override fun available() = stream.available()
            })
            fun parse(bytes: ByteArray = body(), op: Int = 17, signed: ByteArray = header(op, bytes)): BackupManifest {
                stream = mac.frame(signed, bytes).inputStream()
                val protocol = PhoneProtocol(input, proof, mac.binding, registry)
                return BackupManifest.parse(protocol, pin)
            }
            val raw = body()
            val localTime = parse().description(java.time.ZoneId.of("Asia/Shanghai"))
            check(localTime.contains("2027-01-15 16:00:00 +08:00") && localTime.contains(path))
            // Retain only the host JVM fixture's read target, so both a torn
            // receipt and a rejected digest must clear the temporary array.
            val validFrame = mac.frame(header(17, raw), raw)
            for (bad in listOf(validFrame.copyOf(validFrame.size - 1),
                validFrame.copyOf().apply { this[lastIndex] = (last().toInt() xor 1).toByte() },
                validFrame + 1.toByte())) {
                var temporary: ByteArray? = null
                val source = object : java.io.ByteArrayInputStream(bad) {
                    override fun read(bytes: ByteArray, offset: Int, count: Int): Int {
                        if (bytes.size == raw.size) temporary = bytes
                        return super.read(bytes, offset, count)
                    }
                }
                rejected { PhoneProtocol(DataInputStream(source), proof, mac.binding, registry) }
                check(checkNotNull(temporary).all { it == 0.toByte() }) { "abandoned manifest" }
            }
            val request = parse()
            // No committed record after an interrupted creation. No repair, key lookup or receipt.
            val folder = directory.resolve(request.alias)
            val db = folder.resolve("metadata.db")
            fun missingRecord() = check(runCatching {
                VolumeStore.backupReceipt(directory, request, signer.private, {}) {
                    throw AssertionError("Released configuration without a committed record")
                }
            }.exceptionOrNull() is IllegalStateException)
            missingRecord()
            check(!folder.exists())
            check(folder.mkdir() && db.createNewFile())
            missingRecord()
            check(db.length() == 0L && folder.listFiles()?.size == 1)
            db.writeBytes(byteArrayOf(1))
            val journal = folder.resolve("metadata.db-journal")
            check(journal.createNewFile())
            missingRecord()
            check(journal.exists() && db.length() == 1L)
            val backup = parse()
            fun control(op: Int, phone: ByteArray = proof): PhoneProtocol {
                stream = mac.frame(mac.header(op, volume, phone = phone)).inputStream()
                return PhoneProtocol(input, phone, mac.binding, registry)
            }
            val online = control(8)
            val link = BleConnection()
            backup.checkExclusive(online, link, link, 2, busy = false)
            rejected { backup.checkExclusive(null, link, link, 2, false) }
            rejected { backup.checkExclusive(control(12), link, link, 2, false) }
            rejected { backup.checkExclusive(control(8, mac.proof), link, link, 2, false) }
            rejected { backup.checkExclusive(online, link, BleConnection(), 2, false) }
            rejected { backup.checkExclusive(online, link, link, 3, false) }
            rejected { backup.checkExclusive(online, link, link, 2, true) }
            link.invalidate()
            rejected { backup.checkExclusive(online, link, link, 2, false) }

            for (size in listOf(0, 4, 5, 180, 182, raw.size - 1)) rejected { parse(raw.copyOf(size)) }
            rejected { parse(raw + 0.toByte()) }
            rejected { parse(raw.copyOf().also { it[0] = 0 }) }
            rejected { parse(body(18)) }
            rejected { parse(body(17, ByteArray(29)), 18) }
            rejected { parse(body(17, ByteArray(1)), signed = header(17, raw)) }
            rejected { parse(raw, signed = mac.header(17, raw.sha256())) }
            rejected { parse(raw, signed = header(13, raw)) }
            for (offset in listOf(0, 32, 64, 96, 144)) {
                rejected { parse(body(fields = context.copyOf().apply { fill(0, offset, offset + 32) })) }
            }
            for (offset in listOf(32, 64, 136)) {
                rejected { parse(body(fields = context.copyOf().apply { this[offset]++ })) }
            }
            for (time in listOf(-1L, 0L, 253_402_300_800L)) {
                rejected { parse(body(fields = context.copyOf().apply { ByteBuffer.wrap(this).putLong(128, time) })) }
            }
            for (name in listOf("", "a.gabackup", "/a", "/../a.gabackup", "/a//b.gabackup",
                "/a\nb.gabackup", "/a\u202eb.gabackup", "/a:b.gabackup", "/a\\b.gabackup",
                "/" + "a".repeat(1014) + ".gabackup")) {
                rejected { parse(body(name = name.toByteArray())) }
            }
            rejected { parse(body(name = byteArrayOf(47, -1) + ".gabackup".toByteArray())) }
            parse(body(name = ("/" + "a".repeat(1013) + ".gabackup").toByteArray()))
            for (size in listOf(0, 4097)) rejected { parse(body(bytes = ByteArray(size))) }
            for (size in listOf(28, 4125)) rejected { parse(body(18, ByteArray(size)), 18) }

            val wrapped = ByteArray(60) { 5 }
            val aes = SecretKeySpec(ByteArray(32) { 7 }, "AES")
            var deliveries = 0
            fun transform(op: Int, bytes: ByteArray, fields: ByteArray = context, record: ByteArray = wrapped,
                          key: () -> SecretKey = { aes }, active: () -> Unit = {}): ByteArray {
                val manifest = body(op, bytes, fields = fields)
                val h = header(op, manifest)
                val backup = parse(manifest, op)
                check(backup.path == path && backup.created == ByteBuffer.wrap(fields).getLong(128))
                check(backup.alias == VolumeFormat.GA05.alias(fields.copyOf(32)))
                var result: ByteArray? = null
                var wire: ByteArray? = null
                backup.withReceipt(record, key, signer.private, active) { frame ->
                    deliveries++
                    wire = frame
                    val receipt = ByteBuffer.wrap(frame)
                    check(receipt.get() == 1.toByte())
                    val length = receipt.short.toInt()
                    check(length == bytes.size + if (op == 17) 28 else -28)
                    result = ByteArray(length).also { receipt.get(it) }
                    val count = receipt.get().toInt()
                    check(count in 8..72 && receipt.remaining() == count)
                    val der = ByteArray(count).also { receipt.get(it) }
                    fun verifies(hash: ByteArray) = Signature.getInstance("SHA256withECDSA").run {
                        initVerify(signer.public)
                        update("GVC1".toByteArray() + hash)
                        update(frame, 1, 2 + length)
                        verify(der)
                    }
                    check(verifies(h.sha256()) && !verifies(ByteArray(32)))
                }
                check(checkNotNull(wire).all { it == 0.toByte() })
                return checkNotNull(result)
            }
            for (size in listOf(1, 4096)) {
                val bytes = ByteArray(size) { it.toByte() }
                check(transform(18, transform(17, bytes)).contentEquals(bytes))
            }
            val sealed = transform(17, config)
            check(!sealed.contentEquals(transform(17, config)))
            var checkpoints = 0
            check(transform(18, sealed, active = { checkpoints++ }).contentEquals(config))
            val before = deliveries
            for (record in listOf(ByteArray(0), ByteArray(60), wrapped.copyOf(59), wrapped.copyOf(61))) {
                rejected { transform(17, config, record = record, key = { throw AssertionError("Loaded key") }) }
            }
            rejected { transform(17, config, active = { error("Locked") }, key = { throw AssertionError("Loaded key") }) }
            check(checkpoints >= 3)
            for (cutoff in 1..checkpoints) {
                var current = 0
                rejected { transform(18, sealed, active = { check(++current < cutoff) }) }
                check(current == cutoff)
            }
            val invalidSigner = KeyPairGenerator.getInstance("RSA").generateKeyPair().private
            rejected { parse().withReceipt(wrapped, { aes }, invalidSigner, {}) { deliveries++ } }
            stream = mac.frame(header(17, raw), raw).inputStream()
            val stale = PhoneProtocol(input, proof, mac.binding, registry)
            val pending = BackupManifest.parse(stale, pin)
            rejected {
                pending.withReceipt(wrapped, {
                    stale.manifest[stale.manifest.lastIndex]++
                    aes
                }, signer.private, {}) { deliveries++ }
            }
            for (index in listOf(0, 12, sealed.lastIndex)) {
                rejected { transform(18, sealed.copyOf().apply { this[index]++ }) }
            }
            for (offset in listOf(0, 96, 135, 144)) {
                rejected { transform(18, sealed, context.copyOf().apply { this[offset]++ }) }
            }
            for (record in listOf(ByteArray(0), ByteArray(60), ByteArray(60) { 1 }, wrapped.copyOf(61))) {
                rejected { transform(18, sealed, record = record) }
            }
            rejected { transform(17, config, key = { throw java.security.UnrecoverableKeyException() }) }
            rejected { transform(18, sealed, key = { SecretKeySpec(ByteArray(32), "AES") }) }
            rejected { transform(17, config, key = { SecretKeySpec(ByteArray(3), "AES") }) }
            var active = true
            rejected { transform(18, sealed, key = { active = false; aes }, active = { check(active) }) }
            check(deliveries == before)

            for ((op, bytes) in listOf(17 to config, 18 to sealed)) {
                val manifest = body(op, bytes)
                val h = header(op, manifest)
                stream = mac.frame(h, manifest).inputStream()
                val protocol = PhoneProtocol(input, proof, mac.binding, registry)
                rejected { protocol.verifyDataLink(input, mac.binding, registry) }
                fun challenge(n: Long, nonce: Int, head: ByteArray = h) {
                    stream = (head + ByteBuffer.allocate(8).putLong(n).array() + ByteArray(32) { nonce.toByte() }).inputStream()
                    val round = protocol.readChallenge(input.readByte(), n * 2_000)
                    check(round.round == n && round.response(signer.private)[205] == 1.toByte())
                    protocol.didSendNormalProof(round)
                }
                challenge(1, 1)
                rejected { challenge(1, 2) }
                rejected { challenge(2, 1) }
                rejected { challenge(2, 2, header(12, manifest)) }
                rejected { protocol.readChallenge('R'.code.toByte(), 4_000) }
                challenge(2, 2)
                check(!protocol.readyForBackground)
            }
        } finally {
            directory.deleteRecursively()
        }
    }
}
