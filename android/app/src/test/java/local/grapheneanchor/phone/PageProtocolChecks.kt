package local.grapheneanchor.phone

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.HexFormat
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private const val PAGE = 16384
private val volume = ByteArray(32) { (it + 1).toByte() }
private val master = ByteArray(32) { it.toByte() }
private val tag = ByteArray(16) { 7 }

private fun header(op: Int, seq: Long, offset: Long = 0, length: Int = 0) =
    ByteBuffer.allocate(21).put(op.toByte()).putLong(seq).putLong(offset).putInt(length).array()

private fun denied(action: () -> Unit) = check(runCatching(action).isFailure)

private class Pages(creation: Boolean) : PageStore {
    val committed = mutableMapOf<Int, PageRecord>()
    val pending = mutableMapOf<Int, PageRecord>()
    var finalized = false
    override val finalizeCreation: (() -> Unit)? = if (creation) ({ finalized = true }) else null
    override fun load(first: Int, count: Int) = Array(count) { pending[first + it] ?: committed[first + it] }
    override fun stage(page: Int, record: PageRecord) { pending[page] = record }
    override fun flush() {
        committed.putAll(pending)
        pending.clear()
    }
}

private class Session(permission: Permission = Permission.OPEN_LOCAL) {
    val pages = Pages(permission.createsVolume)
    val key = master.copyOf()
    var allowed = true
    var release = { check(allowed) }
    val stateLock = Any()
    val keyRelease = PageKeyRelease(stateLock) {
        check(Thread.holdsLock(stateLock) && allowed)
    }
    private val protocol = checkNotNull(permission.volumeFormat).protocol(volume, key, pages,
        { check(allowed) }, { release() }, keyRelease)
    var sent = 0
    var firstFrame: ByteArray? = null
    var segmentSize = Int.MAX_VALUE
    var extra = byteArrayOf()

    fun send(request: ByteArray, reply: ByteArray = byteArrayOf(), after: () -> Unit = {}): ByteArray {
        var data = request.inputStream(1, request.size - 1)
        val input = DataInputStream(object : InputStream() {
            override fun read() = data.read()
            override fun read(buffer: ByteArray, offset: Int, length: Int) =
                data.read(buffer, offset, minOf(segmentSize, length))
            override fun available() = data.available() + extra.size
        })
        val output = object : ByteArrayOutputStream() {
            override fun write(buffer: ByteArray, offset: Int, length: Int) {
                check(!Thread.holdsLock(stateLock))
                val first = size() == 0
                super.write(buffer, offset, length)
                sent += length
                if (first) {
                    firstFrame = buffer
                    data = reply.inputStream()
                    after()
                }
            }
        }
        protocol.exchange(request[0].toInt(), input, output)
        return output.toByteArray()
    }

    fun fail(request: ByteArray, reply: ByteArray = byteArrayOf(), after: () -> Unit = {}) {
        denied { send(request, reply, after) }
        check(key.all { it == 0.toByte() })
        allowed = true
        release = { check(allowed) }
        denied { send(header(1, 2, 0, 1)) }
    }
}

private fun checkPages() {
    val session = Session(Permission.CREATE_LOCAL)
    val index = 0x12345
    val offset = index.toLong() * PAGE
    val nonce = ByteArray(12) { it.toByte() }
    session.pages.committed[index] = PageRecord(2, nonce, tag)
    val source = HexFormat.of().parseHex("cd10a200413dc7fec53d93f64516a844ec872171c024c0681cc6e6450f7d4d79")
    val read = header(1, 1, offset + PAGE - 1, 2)
    check(session.send(read).contentEquals(read + byteArrayOf(1, 2) + nonce + tag + source + ByteArray(44 + 105)))
    val write = header(2, 2, offset + PAGE - 1, PAGE + 2)
    val tags = ByteArray(48) { it.toByte() }
    val result = session.send(write, write + tags)
    check(checkNotNull(session.firstFrame).all { it == 0.toByte() })
    check(result.size == 22 + 3 * 105 + 22 && result.copyOf(22).contentEquals(write + 1.toByte()))
    check(result.takeLast(22).toByteArray().contentEquals(write + 1.toByte()))
    check(session.pages.pending.size == 3)
    for (relative in 0..2) {
        val start = 22 + 105 * relative
        val record = session.pages.pending.getValue(index + relative)
        val src = if (relative == 0) byteArrayOf(6) + nonce + tag + source else byteArrayOf(4) + ByteArray(60)
        val info = "GA04/page".toByteArray() + volume + ByteBuffer.allocate(8).putLong(index + relative.toLong()).array() +
            1.toByte() + record.nonce
        val dest = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(master, algorithm))
            doFinal(info + 1.toByte())
        }
        check(record.slot == 1 && record.nonce.any { it != 0.toByte() } && dest.any { it != 0.toByte() })
        check(record.tag.contentEquals(tags.copyOfRange(relative * 16, relative * 16 + 16)))
        check(result.copyOfRange(start, start + 105).contentEquals(src + record.nonce + dest))
    }
    val again = header(2, 3, offset, 1)
    val changed = session.send(again, again + tag)
    check(changed[22].toInt() == 5)
    check(changed.copyOfRange(23, 83).contentEquals(result.copyOfRange(83, 95) + tags.copyOf(16) + result.copyOfRange(95, 127)))
    check(!changed.copyOfRange(83, 95).contentEquals(result.copyOfRange(83, 95)))
    check(!changed.copyOfRange(95, 127).contentEquals(result.copyOfRange(95, 127)))
    val flush = header(3, 4)
    check(session.send(flush).contentEquals(flush + 1.toByte()))
    val full = header(2, 5, offset, PAGE)
    val replaced = session.send(full, full + tag)
    check(replaced.copyOfRange(22, 83).contentEquals(byteArrayOf(8) + ByteArray(60)))
    val commit = header(3, 6)
    check(session.send(commit).contentEquals(commit + 1.toByte()))
    val finish = header(4, 7)
    check(session.send(finish).contentEquals(finish + 1.toByte()) && session.pages.finalized)
    check(session.key.all { it == 0.toByte() })
    denied { session.send(header(1, 8, 0, 1)) }
}

private fun checkReleaseAndFraming() {
    val write = header(2, 1, PAGE - 1L, 2)
    val reply = write + tag + tag
    for (size in listOf(1, 2, 7, 15, 20)) {
        Session().apply {
            segmentSize = size
            check(send(write, reply).size == 22 + 210 + 22)
            check(pages.pending.size == 2)
        }
    }
    Session().apply {
        segmentSize = 1
        fail(write + reply)
        check(sent == 0)
    }
    Session().apply {
        segmentSize = 1
        fail(write, reply + 0.toByte())
        check(sent == 22 + 210 && pages.pending.isEmpty())
    }
    Session().apply {
        release = { extra = byteArrayOf(1) }
        fail(write, reply)
        check(sent == 0)
    }
    Session(Permission.CREATE_LOCAL).apply {
        send(header(3, 1))
        send(header(3, 2))
        fail(header(4, 3))
        check(!pages.finalized && sent == 44)
    }
    Session(Permission.CREATE_LOCAL).apply {
        send(write, reply)
        release = { extra = byteArrayOf(1) }
        fail(header(3, 2))
        check(pages.committed.isEmpty())
    }
    Session(Permission.CREATE_LOCAL).apply {
        send(write, reply)
        send(header(3, 2))
        send(header(3, 3))
        send(header(4, 4))
        check(pages.committed.size == 2 && pages.finalized)
    }
}

private fun checkRevocation() {
    val write = header(2, 1, 0, 1)
    val confirming = CountDownLatch(1)
    val resume = CountDownLatch(1)
    val session = Session()
    session.release = {
        check(session.allowed && !Thread.holdsLock(session.stateLock))
        confirming.countDown()
        check(resume.await(5, TimeUnit.SECONDS))
    }
    val exchange = CompletableFuture.runAsync { session.fail(write, write + tag) }
    try {
        check(confirming.await(5, TimeUnit.SECONDS))
        session.keyRelease.revoke()
    } finally {
        resume.countDown()
    }
    exchange.get(5, TimeUnit.SECONDS)
    check(session.sent == 0 && session.pages.pending.isEmpty())
    Session().apply {
        release = { allowed = false }
        fail(write, write + tag)
        check(sent == 0)
    }
    Session().apply {
        release = { keyRelease.revoke() }
        pages.committed[0] = PageRecord(1, ByteArray(12) { 5 }, tag)
        fail(header(1, 1, 0, 1))
        check(sent == 0)
    }
    Session().apply {
        val read = header(1, 1, 0, 1)
        pages.committed[0] = PageRecord(1, ByteArray(12) { 5 }, tag)
        val result = send(read) {
            keyRelease.revoke()
            check(checkNotNull(firstFrame)[21].toInt() == 1)
        }
        check(result.size == 127 && checkNotNull(firstFrame).all { it == 0.toByte() })
        fail(header(1, 2, 0, 1))
        check(sent == 127)
    }
}

private fun checkAllocation() {
    val record = PageRecord(2, ByteArray(12) { 3 }, tag)
    val records = arrayOfNulls<PageRecord>(65)
    records[0] = record
    records[1] = record
    records[64] = record
    val masks = longArrayOf(Long.MIN_VALUE, 1L or Long.MIN_VALUE)
    check(PageAllocation.bit(63) == Long.MIN_VALUE && PageAllocation.bit(64) == 1L)
    check(PageAllocation.group(63) == 0 && PageAllocation.group(64) == 1)
    PageAllocation.verify(63, records, masks)
    PageAllocation.verify(64, arrayOf(record), longArrayOf(-1L))
    PageAllocation.verify(65, arrayOf(null), longArrayOf(1L))
    denied { PageAllocation.verify(63, records, masks.copyOf(1)) }
    denied { PageAllocation.verify(63, records, longArrayOf(0L, masks[1])) }
    denied { PageAllocation.verify(63, records, longArrayOf(masks[0], -1L)) }
    records[64] = null
    denied { PageAllocation.verify(63, records, masks) }
}

private fun checkFailures() {
    for (op in 1..4) {
        check(VolumeFormat.GA04.requestWindowMs(op) == (if (op <= 2) 2000L else 5000L))
        check(VolumeFormat.GA02.requestWindowMs(op) == 5000L)
    }
    val capacity = (64 * 1024 + 64) * 1024 * 1024L
    val read = header(1, 1, 0, 1)
    val write = header(2, 1, 1, PAGE)
    check(Session().send(header(1, 1, capacity - 1, 1)).size == 127)
    check(Session().send(header(1, 1, 1, 1048576)).size == 22 + 105 * 65)
    for (bad in listOf(header(0, 1), header(5, 1), header(1, 0, 0, 1), header(1, 2, 0, 1),
        header(1, 1), header(1, 1, -1, 1), header(2, 1, Long.MAX_VALUE, 1), header(2, 1, capacity - 1, 2),
        header(2, 1, 0, 1048577), header(3, 1, 1), header(3, 1) + read, header(4, 1), read.copyOf(20), read + read)) {
        Session().apply { fail(bad); check(sent == 0) }
    }
    Session().apply { send(read); fail(read); check(sent == 127) }
    Session(Permission.CREATE_LOCAL).fail(header(4, 1))
    Session(Permission.CREATE_LOCAL).apply {
        send(header(3, 1))
        val next = header(2, 2, 0, 1)
        send(next, next + tag)
        fail(header(4, 3))
        check(!pages.finalized && pages.committed.isEmpty())
    }
    for (reply in listOf(byteArrayOf(), write + tag, header(2, 1, 2, PAGE) + tag + tag, write + tag + tag + read)) {
        Session().apply {
            fail(write, reply)
            check(sent == 22 + 210 && pages.pending.isEmpty())
        }
    }
    Session().apply {
        fail(write, write + tag + tag) { allowed = false }
        check(sent == 22 + 210 && pages.pending.isEmpty())
    }
    Session().apply {
        fail(write) { throw java.io.IOException("disconnect during release") }
        check(checkNotNull(firstFrame).all { it == 0.toByte() } && pages.pending.isEmpty())
    }
    Session().apply {
        fail(write, write + tag + tag) { release = { error("expired before ack") } }
        check(sent == 22 + 210 && pages.committed.isEmpty())
    }
    Session().apply {
        pages.committed[0] = PageRecord(1, ByteArray(12), tag)
        fail(read)
        check(sent == 0)
    }
    Session().apply { release = { error("expired") }; fail(write); check(sent == 0) }
    Session().apply {
        pages.committed[0] = PageRecord(2, ByteArray(12) { 3 }, tag)
        release = { error("presence lost") }
        fail(read)
        check(sent == 0)
    }
    Session().apply {
        send(write, write + tag + tag)
        release = { error("revoked") }
        fail(header(3, 2))
        check(pages.committed.isEmpty())
    }
}

private fun checkPermissions() {
    val client = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val point = PhoneIdentity.point(client.public as ECPublicKey)
    val proof = ByteArray(65) { 5 }
    val binding = ByteArray(32) { 9 }
    fun signature(bytes: ByteArray) = Signature.getInstance("SHA256withECDSA").run {
        initSign(client.private)
        update(bytes)
        val bytesSigned = sign()
        byteArrayOf(bytesSigned.size.toByte()) + bytesSigned
    }
    val directory = Files.createTempDirectory("ga-pages-").toFile()
    try {
        val registry = ClientRegistry(directory)
        fun parse(bytes: ByteArray) = PhoneProtocol(DataInputStream(bytes.inputStream()), proof, binding, registry)
        fun signed(header: ByteArray) = header + point + signature(header) + byteArrayOf(0, 0)
        fun control(op: Int, id: ByteArray = volume) =
            "GA03".toByteArray() + op.toByte() + proof.sha256() + id + master + binding + point.sha256()
        val disks = mapOf(2 to Permission.CREATE, 3 to Permission.OPEN, 9 to Permission.CREATE_LOCAL, 10 to Permission.OPEN_LOCAL,
            11 to Permission.CREATE_SESSION, 12 to Permission.OPEN_SESSION)
        for (op in disks.keys) denied { parse(signed(control(op))) }
        registry.enroll(point) {}
        for (unknown in listOf(0, 17, 255)) denied { parse(signed(control(unknown))) }
        check(Permission.entries.filter { it.volumeFormat != null }.toSet() == disks.values.toSet())
        check(Permission.entries.filter { it.permitsContinuation }.toSet() == disks.values.toSet() + Permission.PRESENCE)
        for ((op, permission) in disks) {
            val header = control(op)
            val frame = signed(header)
            denied { parse(signed(control(op, ByteArray(32)))) }
            denied { parse(frame + 1.toByte()) }
            var controlData = frame.inputStream()
            val stream = DataInputStream(object : InputStream() {
                override fun read() = controlData.read()
                override fun available() = controlData.available()
            })
            val protocol = PhoneProtocol(stream, proof, binding, registry)
            check(protocol.permission == permission && permission.needsData && !permission.isFile)
            check(permission.createsVolume == (op in listOf(2, 9, 11)))
            check(permission.opensVolume == (op in listOf(3, 10, 12)))
            val format = checkNotNull(permission.volumeFormat)
            val version = when (op) {
                2, 3 -> "GA02"
                9, 10 -> "GA04"
                11, 12 -> "GA05"
                else -> error("Unknown volume format")
            }
            check(format.alias(volume) == version.lowercase() + ".volume." + HexFormat.of().formatHex(volume))
            check(format.binding(volume).contentEquals("$version/key".toByteArray() + volume))
            val other = frame.copyOf().apply { this[4] = (if (op < 9) op + 7 else op - 7).toByte() }
            denied { parse(other) }
            val exporter = ByteArray(32) { 7 }
            fun link(hash: ByteArray, tls: ByteArray = exporter, claimed: ByteArray = exporter) {
                val data = claimed + signature("GAD3".toByteArray() + hash + claimed)
                protocol.verifyDataLink(DataInputStream(data.inputStream()), tls, registry)
            }
            denied { link(header.sha256(), master) }
            denied { link(other.copyOf(header.size).sha256()) }
            if (op >= 11) {
                denied { link(header.sha256(), binding, binding) }
                denied { Session(permission) }
            }
            link(header.sha256())
            fun challenge(round: Long, nonce: ByteArray, signedHeader: ByteArray = header): Challenge {
                controlData = (signedHeader + ByteBuffer.allocate(8).putLong(round).array() + nonce).inputStream()
                return protocol.readChallenge(stream.readByte(), 1000L + round * 2000L)
            }
            check(challenge(1, volume).round == 1L)
            denied { challenge(1, master) }
            denied { challenge(2, master, other.copyOf(header.size)) }
            denied { challenge(2, volume) }
            check(challenge(2, master).round == 2L)
        }
    } finally {
        directory.deleteRecursively()
    }
    val legacy = Session(Permission.OPEN)
    val read = header(1, 1, 0, 1)
    check(legacy.send(read).contentEquals(read + byteArrayOf(0, 1, 0)))
    val write = header(2, 2, 0, 1)
    val sealed = legacy.send(write, byteArrayOf(42))
    check(sealed.size == 23 + PAGE && sealed.copyOf(23).contentEquals(write + byteArrayOf(4, 1)))
    val reread = header(1, 3, 0, 1)
    check(legacy.send(reread, sealed.copyOfRange(23, sealed.size)).contentEquals(reread + byteArrayOf(1, 1, 42)))
    val flush = header(3, 4)
    check(legacy.send(flush).contentEquals(flush + 1.toByte()))
    val corrupted = sealed.copyOfRange(23, sealed.size).apply { this[0] = (this[0].toInt() xor 1).toByte() }
    legacy.fail(header(1, 5, 0, 1), corrupted)
    val create = Session(Permission.CREATE)
    create.send(header(3, 1))
    val finish = header(4, 2)
    check(create.send(finish).contentEquals(finish + 1.toByte()) && create.pages.finalized)
}

private fun checkSessionVolume() {
    val expected = HexFormat.of().parseHex("0153afdf86570d9e52a9801ff3ebad3ab8e56e02bd4bac94454edae0942e838cbb")
    class Link(val permission: Permission = Permission.CREATE_SESSION, id: ByteArray = volume,
               val key: ByteArray = master.copyOf()) {
        var pending = byteArrayOf().inputStream()
        var afterAck = byteArrayOf()
        var frame: ByteArray? = null
        var ready = false
        var commits = 0
        var confirms = 0
        var failWrite = false
        var checkBoundary: () -> Unit = {}
        var writeReceipt: () -> Unit = {}
        var confirm: () -> Unit = {}
        val lock = Any()
        var live = true
        val release = PageKeyRelease(lock) { check(Thread.holdsLock(lock) && live) }
        val protocol = SessionVolumeProtocol(permission, id, release, lock, {
            check(Thread.holdsLock(lock) && live && ready && permission == Permission.CREATE_SESSION)
        }) {
            check(!Thread.holdsLock(lock))
            confirms++
            confirm()
        }
        val sent = ByteArrayOutputStream()
        var commit: (() -> Unit)? = if (permission.createsVolume) ({
            check(!Thread.holdsLock(lock))
            commits++
        }) else null

        fun revokeAtBoundary(completedCommits: Int): Pair<Int, Int> {
            val reached = CountDownLatch(1)
            val resume = CountDownLatch(1)
            checkBoundary = {
                if (ready && commits == completedCommits) {
                    check(!Thread.holdsLock(lock))
                    reached.countDown()
                    check(resume.await(5, TimeUnit.SECONDS))
                }
            }
            val exchange = CompletableFuture.supplyAsync { run(4) }
            try {
                check(reached.await(5, TimeUnit.SECONDS))
                synchronized(lock) {
                    live = false
                    release.revoke()
                }
            } finally {
                resume.countDown()
            }
            check(exchange.get(5, TimeUnit.SECONDS) is IllegalStateException)
            return commits to sent.size()
        }

        fun run(vararg request: Byte): Throwable {
            val input = DataInputStream(object : InputStream() {
                override fun read(): Int = pending.read()
                override fun available(): Int {
                    checkBoundary()
                    return pending.available()
                }
            })
            val output = object : java.io.OutputStream() {
                override fun write(value: Int) {
                    check(!Thread.holdsLock(lock) && commits == 1)
                    writeReceipt()
                    sent.write(value)
                    pending = afterAck.inputStream()
                }
                override fun write(bytes: ByteArray, offset: Int, size: Int) {
                    check(!Thread.holdsLock(lock) && key.all { it == 0.toByte() })
                    frame = bytes
                    if (failWrite) throw java.io.IOException()
                    sent.write(bytes, offset, size)
                    pending = request.inputStream()
                }
            }
            val result = runCatching {
                protocol.serve(key, commit, input, output, {
                    check(!ready && key.all { it == 0.toByte() } && checkNotNull(frame).all { it == 0.toByte() })
                    ready = true
                }, {})
            }
            check(key.all { it == 0.toByte() } && frame?.any { it != 0.toByte() } != true)
            return checkNotNull(result.exceptionOrNull())
        }
    }
    Link().apply {
        check(run(4) is java.io.EOFException)
        check(ready && commits == 1 && confirms == 3 && sent.toByteArray().contentEquals(expected + 1.toByte()))
        master.copyInto(key)
        run(4)
        check(commits == 1 && sent.size() == 34)
    }
    Link(Permission.OPEN_SESSION).apply {
        check(run() is java.io.EOFException)
        check(ready && commits == 0 && confirms == 1 && sent.toByteArray().contentEquals(expected))
    }
    Link().apply {
        afterAck = byteArrayOf(4)
        check(run(4) is IllegalStateException)
        check(ready && commits == 1 && sent.size() == 34)
    }
    Link(Permission.OPEN_SESSION, master).apply {
        run()
        check(ready && sent.size() == 33 && !sent.toByteArray().contentEquals(expected))
    }
    for (bad in listOf(byteArrayOf(), byteArrayOf(0), byteArrayOf(1), byteArrayOf(2), byteArrayOf(3),
        byteArrayOf(5), byteArrayOf(-1), byteArrayOf(4, 4), header(4, 1))) {
        Link().apply { run(*bad); check(ready && commits == 0 && sent.size() == 33) }
    }
    for (op in 0..255) Link(Permission.OPEN_SESSION).apply {
        check(run(op.toByte()) !is java.io.EOFException)
        check(ready && commits == 0 && sent.size() == 33)
    }
    Link().apply { commit = null; run(4); check(sent.size() == 0) }
    Link(Permission.CREATE_LOCAL).apply { run(4); check(sent.size() == 0) }
    Link(id = volume.copyOf(31)).apply { run(4); check(sent.size() == 0) }
    Link(key = master.copyOf(31)).apply { run(4); check(sent.size() == 0) }
    Link(key = ByteArray(32)).apply { run(4); check(sent.size() == 0) }
    Link(Permission.OPEN_SESSION).apply { commit = {}; run(); check(sent.size() == 0) }
    Link().apply { failWrite = true; run(4); check(!ready && commits == 0 && sent.size() == 0) }
    Link().apply { confirm = { live = false }; run(4); check(!ready && sent.size() == 0) }
    Link().apply { confirm = { release.revoke() }; run(4); check(!ready && sent.size() == 0) }
    Link().apply {
        val checking = CountDownLatch(1)
        val resume = CountDownLatch(1)
        confirm = { checking.countDown(); check(resume.await(5, TimeUnit.SECONDS)) }
        val exchange = CompletableFuture.runAsync { run(4) }
        try {
            check(checking.await(5, TimeUnit.SECONDS))
            release.revoke()
        } finally {
            resume.countDown()
        }
        exchange.get(5, TimeUnit.SECONDS)
        check(!ready && sent.size() == 0)
    }
    Link().apply { confirm = { pending = byteArrayOf(4).inputStream() }; run(); check(sent.size() == 0) }
    Link().apply {
        confirm = { if (ready) error("authorization expired") }
        run(4)
        check(ready && commits == 0 && sent.size() == 33)
    }
    Link().apply {
        commit = { error("disk full") }
        run(4)
        check(ready && sent.size() == 33)
    }
    Link().apply {
        commit = { commits++ }
        confirm = { check(commits == 0) }
        run(4)
        check(ready && commits == 1 && sent.size() == 33)
    }
    Link().apply {
        var receiptAttempts = 0
        writeReceipt = {
            receiptAttempts++
            throw java.io.IOException("Receipt lost")
        }
        check(run(4) is java.io.IOException)
        check(commits == 1 && sent.toByteArray().contentEquals(expected))
        master.copyInto(key)
        run(4)
        check(commits == 1 && receiptAttempts == 1 && sent.size() == 33)
    }
    val beforeCommit = Link().revokeAtBoundary(0)
    val beforeReceipt = Link().revokeAtBoundary(1)
    check(beforeCommit == (0 to 33) && beforeReceipt == (1 to 33)) {
        "Unexpected commits and bytes sent: before commit $beforeCommit, before receipt $beforeReceipt"
    }
}

fun main() {
    PairingChecks.checkPermissions()
    VaultRequest.selfCheck()
    checkPermissions()
    GuestApprovalChecks.run()
    checkPages()
    checkRevocation()
    checkReleaseAndFraming()
    checkAllocation()
    checkFailures()
    checkSessionVolume()
    println("GA02/GA04/GA05 page and key checks, GA03/GAX1 digests, binding, approval and timeout checks passed")
}
