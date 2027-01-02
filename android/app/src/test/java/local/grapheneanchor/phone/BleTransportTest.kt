package local.grapheneanchor.phone

import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.FilterInputStream
import java.io.OutputStream
import java.net.Socket
import java.net.SocketException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class BleTransportTest {
    @Volatile private var now = 100L

    private fun frame(psm: Int, nonce: ByteArray, size: Int = 54) =
        ("GBL1".toByteArray() + byteArrayOf(0, psm.toByte()) + nonce + ByteArray(size) { it.toByte() })
            .copyOf(size)

    @Test fun longReadsUseOneFreshSnapshotPerReaderAndOffsetZero() {
        val nonces = mutableListOf<ByteArray>()
        val reads = BleReads<String>(255, { now }) { psm, nonce ->
            assertEquals(255, psm)
            assertEquals(16, nonce.size)
            if (nonces.none { it.contentEquals(nonce) }) nonces += nonce
            frame(psm, nonce, if (nonce.contentEquals(nonces.first())) 215 else 54)
        }
        assertNull(reads.read("a", 1))
        val first = checkNotNull(reads.read("a", 0))
        val other = checkNotNull(reads.read("b", 0))
        assertEquals(215, first.size)
        assertEquals(54, other.size)
        first[22] = 99
        val expected = frame(255, nonces.first(), 215)
        for (offset in listOf(22, 44, 44, 214, 215)) {
            assertArrayEquals(expected.copyOfRange(offset, 215), reads.read("a", offset))
        }
        assertNull(reads.read("a", -1))
        assertNull(reads.read("a", 216))
        assertArrayEquals(other.copyOfRange(22, 54), reads.read("b", 22))
        reads.forget("b")
        assertNull(reads.read("b", 22))
        assertEquals(2, nonces.size)
        assertEquals(54, checkNotNull(reads.read("a", 0)).size)
        assertFalse(nonces.first().contentEquals(nonces.last()))
        assertNull(reads.read("a", 55))
    }

    @Test fun failedNewReadTimeoutAndShutdownCannotRestoreOldReceipt() {
        var available = true
        val reads = BleReads<Int>(128, { now }) { psm, nonce ->
            if (available) frame(psm, nonce, 215) else null
        }
        assertEquals(215, checkNotNull(reads.read(1, 0)).size)
        available = false
        assertNull(reads.read(1, 54))
        assertNull(reads.read(1, 0))
        assertNull(reads.read(1, 54))
        available = true
        reads.read(1, 0)
        now += 4_999
        assertEquals(161, checkNotNull(reads.read(1, 54)).size)
        now++
        assertNull(reads.read(1, 55))
        reads.read(1, 0)
        reads.close()
        assertNull(reads.read(1, 54))
        assertNull(reads.read(1, 0))
    }

    @Test fun rejectInvalidPsmLengthMagicAndMismatchedPublicFields() {
        for (psm in listOf(-1, 0, 1, 127, 256, 65535)) {
            assertThrows(IllegalArgumentException::class.java) {
                BleReads<Int>(psm, { now }) { _, _ -> null }
            }
        }
        for (size in listOf(0, 53, 55, 214, 216)) {
            assertNull(BleReads<Int>(128, { now }) { psm, nonce -> frame(psm, nonce, size) }.read(1, 0))
        }
        for (index in listOf(0, 4, 5, 6, 21)) {
            val reads = BleReads<Int>(128, { now }) { psm, nonce ->
                frame(psm, nonce).also { it[index]++ }
            }
            assertNull(reads.read(1, 0))
        }
    }

    @Test fun deniedRequestsDontOccupyReaderSlotsOrEvictExistingReaders() {
        var enabled = false
        val reads = BleReads<Int>(128, { now }) { psm, nonce -> if (enabled) frame(psm, nonce) else null }
        repeat(10) { assertNull(reads.read(it, 0)) }
        enabled = true
        repeat(8) { assertEquals(54, checkNotNull(reads.read(it + 10, 0)).size) }
        assertNull(reads.read(18, 0))
        assertEquals(32, checkNotNull(reads.read(10, 22)).size)
        reads.forget(11)
        assertEquals(54, checkNotNull(reads.read(18, 0)).size)
    }

    @Test fun disconnectDuringMetadataGenerationCannotRepublishTheResult() {
        lateinit var reads: BleReads<Int>
        reads = BleReads(128, { now }) { psm, nonce ->
            reads.forget(1)
            frame(psm, nonce, 215)
        }
        assertNull(reads.read(1, 0))
        assertNull(reads.read(1, 54))
    }

    @Test fun bothPeersUseTheIpv4LoopbackRequiredByApprovalServer() {
        val (a, b) = bleSocketPair()
        a.use { b.use {
            val (c, d) = bleSocketPair()
            c.use { d.use {
                assertEquals("127.0.0.1", a.localAddress.hostAddress)
                assertEquals("127.0.0.1", b.localAddress.hostAddress)
                assertTrue(blePeersMatch(a, b))
                assertFalse(blePeersMatch(a, d))
                assertFalse(blePeersMatch(c, b))
            } }
        } }
    }

    private val delivered = LinkedBlockingQueue<Pair<Boolean, Socket>>()
    private fun pool() = BleBridges({ now }) { _, data, socket -> delivered.add(data to socket) }

    private fun BleBridges.connect(prefix: ByteArray, packetSize: Int = 64,
                                   headerStarted: (() -> Unit)? = null): Socket {
        val (peer, native) = bleSocketPair()
        peer.soTimeout = 3_000
        val input = object : FilterInputStream(native.getInputStream()) {
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (off == 1 && len == 4) headerStarted?.invoke()
                return super.read(b, off, minOf(len, 3))
            }
        }
        val output = object : OutputStream() {
            override fun write(b: ByteArray, off: Int, len: Int) {
                check(len in 1..packetSize)
                native.getOutputStream().write(b, off, len)
            }
            override fun write(b: Int) = error("Unexpected single byte write")
        }
        peer.getOutputStream().write(prefix)
        attach(native, input, output, packetSize)
        return peer
    }

    private fun receive(data: Boolean): Socket {
        val (kind, socket) = checkNotNull(delivered.poll(3, TimeUnit.SECONDS))
        assertEquals(data, kind)
        socket.soTimeout = 3_000
        return socket
    }

    private fun Socket.expect(bytes: ByteArray) {
        assertArrayEquals(bytes, ByteArray(bytes.size).also(DataInputStream(getInputStream())::readFully))
    }

    private fun Socket.expectEnd() {
        try {
            assertEquals(-1, getInputStream().read())
        } catch (_: SocketException) {
            // A reset also terminates the stream.
        }
    }

    private val preface = "GBL1\u0003".toByteArray()
    private fun frame(id: Int, kind: Int, payload: ByteArray = byteArrayOf()) =
        byteArrayOf((id ushr 8).toByte(), id.toByte(), kind.toByte(),
            (payload.size ushr 8).toByte(), payload.size.toByte()) + payload

    @Test fun oneRadioCarriesPresenceApprovalAndDataWithIndependentClosure() {
        val a = ByteArray(513) { it.toByte() }
        val b = byteArrayOf(70, 79, 79)
        val c = ByteArray(1024) { (it + 1).toByte() }
        pool().use { bridges ->
            val opens = frame(1, 1) + frame(2, 1) + frame(3, 2)
            bridges.connect(preface + opens + frame(3, 3, c) + frame(2, 3, b) + frame(1, 3, a)).use { wire ->
                receive(false).use { presence ->
                    receive(false).use { approval ->
                        receive(true).use { data ->
                            presence.expect(a)
                            approval.expect(b)
                            data.expect(c)
                            data.getOutputStream().write(a)
                            wire.expect(frame(3, 3, a))
                            approval.close()
                            wire.expect(frame(2, 4))
                            wire.getOutputStream().write(frame(2, 3, b) + frame(2, 4) + frame(4, 1) + frame(4, 3, a))
                            receive(false).use { retry ->
                                retry.expect(a)
                                wire.getOutputStream().write(frame(4, 3, b) + frame(4, 4))
                                retry.expect(b)
                                retry.expectEnd()
                            }
                            presence.getOutputStream().write(b)
                            wire.expect(frame(1, 3, b))
                            wire.close()
                            presence.expectEnd()
                            data.expectEnd()
                        }
                    }
                }
            }
        }
    }

    @Test fun eitherDiskCanCloseWhileItsSiblingAndLoginStayConnected() {
        for (retiring in listOf(2, 4)) {
            val links = LinkedBlockingQueue<BleConnection>()
            BleBridges({ now }) { link, data, socket ->
                links.add(link)
                delivered.add(data to socket)
            }.use { bridges ->
                val opens = frame(1, 1) + frame(2, 1) + frame(3, 2) + frame(4, 1) + frame(5, 2)
                bridges.connect(preface + opens).use { wire ->
                    val sockets = (1..5).associateWith { receive(it == 3 || it == 5) }
                    try {
                        val link = links.remove()
                        repeat(4) { assertTrue(link === links.remove()) }
                        val remaining = if (retiring == 2) 4 else 2
                        val value = byteArrayOf(9)
                        wire.getOutputStream().write(frame(retiring, 4) + frame(retiring + 1, 4) +
                            frame(1, 3, value) + frame(remaining, 3, value) + frame(remaining + 1, 3, value))
                        for (id in listOf(1, remaining, remaining + 1)) {
                            sockets.getValue(id).expect(value)
                            assertTrue(link.permits(sockets.getValue(id)))
                        }
                        for (id in retiring..retiring + 1) {
                            sockets.getValue(id).expectEnd()
                            assertFalse(link.permits(sockets.getValue(id)))
                        }
                        link.invalidate()
                        assertTrue(sockets.values.none(link::permits))
                    } finally {
                        sockets.values.forEach { it.close() }
                    }
                }
            }
        }
    }

    @Test fun phoneCanLockTheWholeChannelWithoutClosingAReplacement() {
        val links = LinkedBlockingQueue<BleConnection>()
        val disconnected = LinkedBlockingQueue<BleConnection>()
        BleBridges({ now }, { disconnected.add(it) }) { link, data, socket ->
            links.add(link)
            delivered.add(data to socket)
        }.use { bridges ->
            val opens = frame(1, 1) + frame(2, 1) + frame(3, 2) + frame(4, 1) + frame(5, 1)
            bridges.connect(preface + opens).use { wire ->
                val sessions = listOf(receive(false), receive(false), receive(true), receive(false), receive(false))
                try {
                    val original = links.remove()
                    repeat(4) { assertTrue(original === links.remove()) }
                    original.invalidate()
                    assertTrue(sessions.none(original::permits))
                    original.disconnect()
                    assertTrue(original === disconnected.remove())
                    sessions.forEach { it.expectEnd() }
                    wire.expectEnd()
                    bridges.connect(preface + frame(1, 1)).use { next ->
                        receive(false).use { fresh ->
                            val replacement = links.remove()
                            original.disconnect()
                            assertTrue(disconnected.isEmpty())
                            assertTrue(replacement !== original && replacement.permits(fresh))
                            next.getOutputStream().write(frame(1, 3, byteArrayOf(9)))
                            fresh.expect(byteArrayOf(9))
                        }
                    }
                } finally {
                    sessions.forEach { it.close() }
                }
            }
        }
    }

    @Test fun malformedTruncatedAndStalledHeadersNeverReachTheServer() {
        pool().use { bridges ->
            for (bad in listOf("GBL0\u0003", "GBL1\u0000", "GBL1\u0001", "GBL1\u0002", "GB")) {
                bridges.connect(bad.toByteArray()).use {
                    it.shutdownOutput()
                    it.expectEnd()
                }
            }
            bridges.connect("GBL1".toByteArray()).use {
                now += 3_000
                bridges.expire()
                it.expectEnd()
            }
            assertTrue(delivered.isEmpty())
        }
    }

    @Test fun invalidFramesDropEveryLogicalConnection() {
        for (bad in listOf(frame(1, 1), frame(0, 4), frame(3, 2), frame(2, 3, byteArrayOf(4)),
            frame(2, 1, byteArrayOf(5)), frame(1, 5), frame(1, 4, byteArrayOf(6)), frame(1, 3),
            frame(1, 3, ByteArray(1025)).copyOf(5))) {
            pool().use { bridges ->
                bridges.connect(preface + frame(1, 1)).use { wire ->
                    receive(false).use { control ->
                        wire.getOutputStream().write(bad)
                        wire.expectEnd()
                        control.expectEnd()
                        assertTrue(delivered.isEmpty())
                    }
                }
            }
        }
    }

    @Test fun onePhysicalConnectionAndEightLogicalConnectionsOnly() {
        val sockets = mutableListOf<Socket>()
        pool().use { bridges ->
            bridges.connect(preface + frame(1, 1)).use { wire ->
                try {
                    sockets += receive(false)
                    bridges.connect(preface + frame(1, 1)).use { it.expectEnd() }
                    for (id in 2..8) {
                        wire.getOutputStream().write(frame(id, if (id > 6) 2 else 1))
                        sockets += receive(id > 6)
                    }
                    wire.getOutputStream().write(frame(9, 2))
                    wire.expectEnd()
                    sockets.forEach { it.expectEnd() }
                    assertTrue(delivered.isEmpty())
                } finally {
                    sockets.forEach { it.close() }
                }
            }
        }
    }

    @Test fun failedHandoffClosesBothEndpoints() {
        BleBridges({ now }) { _, data, socket ->
            delivered.add(data to socket)
            error("Rejected")
        }.use { bridges ->
            bridges.connect(preface + frame(1, 1)).use { it.expectEnd() }
            assertTrue(checkNotNull(delivered.poll(3, TimeUnit.SECONDS)).second.isClosed)
        }
    }

    @Test fun disconnectFencesOldApprovalsBeforeReadmission() {
        val links = LinkedBlockingQueue<BleConnection>()
        val invalidating = CountDownLatch(1)
        val finish = CountDownLatch(1)
        val notices = LinkedBlockingQueue<BleConnection>()
        BleBridges({ now }, { link ->
            notices.add(link)
            invalidating.countDown()
            finish.await(3, TimeUnit.SECONDS)
        }) { link, data, socket ->
            links.add(link)
            delivered.add(data to socket)
        }.use { bridges ->
            bridges.connect(preface + frame(1, 1) + frame(2, 2)).use { old ->
                receive(false).use { presence ->
                    receive(true).use { key ->
                        val first = checkNotNull(links.poll())
                        assertTrue(first === links.poll())
                        first.markValidRequest()
                        assertTrue(first.live)
                        old.shutdownOutput()
                        assertTrue(invalidating.await(3, TimeUnit.SECONDS))
                        assertTrue(first === notices.poll())
                        assertFalse(first.live)
                        bridges.connect(preface + frame(1, 1)).use { it.expectEnd() }
                        assertTrue(delivered.isEmpty())
                        finish.countDown()
                        old.expectEnd()
                        presence.expectEnd()
                        key.expectEnd()
                        bridges.connect(preface + frame(1, 1)).use {
                            receive(false).use {
                                val next = checkNotNull(links.poll())
                                assertTrue(next !== first && next.live && !next.receivedValidRequest)
                                assertFalse(first.live)
                            }
                        }
                    }
                }
            }
        }
    }

    @Test fun validCloseAtCapacityImmediatelyFreesAdmission() {
        pool().use { bridges ->
            val peers = mutableListOf<Socket>()
            bridges.connect(preface).use { wire ->
                try {
                    for (id in 1..8) {
                        wire.getOutputStream().write(frame(id, if (id <= 6) 1 else 2))
                        peers.add(receive(id > 6))
                    }
                    val tail = byteArrayOf(42)
                    wire.getOutputStream().write(frame(2, 3, tail) + frame(2, 4) + frame(9, 1) +
                        frame(9, 3, byteArrayOf(9)) + frame(1, 3, byteArrayOf(1)))
                    receive(false).use { it.expect(byteArrayOf(9)) }
                    peers[1].expect(tail)
                    peers[1].expectEnd()
                    peers[0].expect(byteArrayOf(1))
                } finally {
                    peers.forEach { it.close() }
                }
            }
        }
    }

    @Test fun closeOfAnyRequiredStreamFencesPendingReleaseBeforeLocalEndIsConsumed() {
        for (closedId in 1..3) {
            val connections = LinkedBlockingQueue<BleConnection>()
            BleBridges({ now }) { connection, data, socket ->
                connections.add(connection)
                delivered.add(data to socket)
            }.use { bridges ->
                val opens = frame(1, 1) + frame(2, 1) + frame(3, 2)
                bridges.connect(preface + opens).use { wire ->
                    val peers = listOf(receive(false), receive(false), receive(true))
                    try {
                        val link = checkNotNull(connections.poll())
                        assertTrue(peers.all(link::permits))
                        val release = PageKeyRelease(Any()) { check(peers.all(link::permits)) }
                        val output = ByteArrayOutputStream()
                        val survivor = if (closedId == 1) 2 else 1
                        assertThrows(IllegalStateException::class.java) {
                            release.publish(byteArrayOf(10), output) {
                                // A byte arriving on the next stream proves CLOSE
                                // was parsed, without reading EOF on the retired one.
                                val data = byteArrayOf(42)
                                wire.getOutputStream().write(frame(closedId, 4) + frame(survivor, 3, data))
                                peers[survivor - 1].expect(data)
                            }
                        }
                        assertEquals(0, output.size())
                        assertTrue(link.live && link.permits(peers[survivor - 1]))
                        assertFalse(link.permits(peers[closedId - 1]))
                    } finally {
                        peers.forEach { it.close() }
                    }
                }
            }
        }
    }

    @Test fun unsignedRequestAndPartialFrameCannotOccupyRadioForever() {
        val links = LinkedBlockingQueue<BleConnection>()
        BleBridges({ now }) { link, data, socket ->
            links.add(link)
            delivered.add(data to socket)
        }.use { bridges ->
            bridges.connect(preface + frame(1, 1)).use { wire ->
                receive(false).use { service ->
                    now += 8_000
                    bridges.expire()
                    service.expectEnd()
                    wire.expectEnd()
                    assertFalse(checkNotNull(links.poll()).live)
                }
            }
            val headers = CountDownLatch(2)
            bridges.connect(preface + frame(1, 1), headerStarted = headers::countDown).use { wire ->
                receive(false).use { service ->
                    val link = checkNotNull(links.poll())
                    link.markValidRequest()
                    now += 8_000
                    bridges.expire()
                    assertTrue(link.live)
                    wire.getOutputStream().write(byteArrayOf(0, 1))
                    assertTrue(headers.await(3, TimeUnit.SECONDS))
                    now += 3_000
                    bridges.expire()
                    assertFalse(link.live)
                    service.expectEnd()
                    wire.expectEnd()
                }
            }
        }
    }

    @Test fun aTransientFinalWriteSurvivesServiceCloseButStalledRadioExpires() {
        val writing = CountDownLatch(1)
        val closed = CountDownLatch(1)
        val blocked = object : OutputStream() {
            override fun write(b: Int) {
                writing.countDown()
                closed.await(3, TimeUnit.SECONDS)
            }
        }
        pool().use { bridges ->
            val (peer, native) = bleSocketPair()
            peer.use { native.use {
                peer.getOutputStream().write(preface + frame(1, 2))
                val channel = Closeable {
                    native.close()
                    closed.countDown()
                }
                bridges.attach(channel, native.getInputStream(), blocked, 64)
                receive(true).use { service ->
                    service.getOutputStream().write(42)
                    assertTrue(writing.await(3, TimeUnit.SECONDS))
                }
                bridges.expire()
                assertEquals(1L, closed.count)
                now += 3_000
                bridges.expire()
                assertEquals(0L, closed.count)
            } }
        }
    }

    @Test fun shutdownTerminatesActiveStreamsAndRejectsLateOnes() {
        pool().use { bridges ->
            bridges.connect(preface + frame(1, 2)).use { data ->
                receive(true).use { service ->
                    bridges.close()
                    service.expectEnd()
                    data.expectEnd()
                }
            }
            bridges.connect(preface + frame(1, 1)).use { it.expectEnd() }
            assertTrue(delivered.isEmpty())
        }
    }
}
