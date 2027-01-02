package local.grapheneanchor.phone

import java.io.DataInputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private const val KEY_BYTES = 32
private const val SOURCE_BYTES = NONCE_SIZE + TAG_SIZE + KEY_BYTES
private const val ENTRY_BYTES = 1 + SOURCE_BYTES + NONCE_SIZE + KEY_BYTES

internal class PageKeyRelease(private val stateLock: Any, private val checkLive: () -> Unit) {
    private var pending: ByteArray? = null
    private var revoked = false

    fun revoke() = synchronized(stateLock) {
        revoked = true
        pending?.fill(0)
        pending = null
    }

    fun publish(frame: ByteArray, output: OutputStream, confirm: () -> Unit) {
        synchronized(stateLock) {
            check(!revoked && pending == null)
            pending = frame
        }
        try {
            confirm()
            output.write(takeForTransport())
        } catch (failure: Throwable) {
            revoke()
            throw failure
        }
    }

    private fun takeForTransport(): ByteArray = synchronized(stateLock) {
        checkLive()
        checkNotNull(pending).also { pending = null }
    }
}

internal class LocalPageProtocol(
    volumeId: ByteArray, dataKey: ByteArray, pages: PageStore, checkActive: () -> Unit, checkRelease: () -> Unit,
    private val keyRelease: PageKeyRelease
) : PageProtocol(dataKey, pages, checkActive, checkRelease, requireCommittedPage = true) {
    private val random = SecureRandom()
    private val domain = "GA04/page".toByteArray() + volumeId

    init {
        require(volumeId.size == 32 && dataKey.size == KEY_BYTES)
    }

    override fun checkRequestBoundary(input: DataInputStream) {
        require(input.available() == 0)
    }

    override fun transfer(
        records: Array<PageRecord?>, first: Int, within: Int, length: Int, writing: Boolean,
        input: DataInputStream, output: OutputStream
    ) {
        checkActive()
        val destinations = if (writing) Array(records.size) { ByteArray(NONCE_SIZE) } else null
        val frame = ByteBuffer.allocate(HEADER_SIZE + 1 + ENTRY_BYTES * records.size)
        try {
            frame.put(plan, 0, HEADER_SIZE).put(PhoneProtocol.ALLOW)
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(dataKey, "HmacSHA256"))
            for (index in records.indices) {
                val slots = plan[HEADER_SIZE + index].toInt()
                frame.put(slots.toByte())
                if (slots and 3 != 0) {
                    val source = checkNotNull(records[index])
                    frame.put(source.nonce).put(source.tag)
                    frame.putKey(mac, first + index, source.slot, source.nonce)
                } else {
                    frame.position(frame.position() + SOURCE_BYTES)
                }
                if (destinations != null) {
                    val nonce = destinations[index]
                    random.nextBytes(nonce)
                    check(!nonce.contentEquals(records[index]?.nonce))
                    frame.put(nonce)
                    frame.putKey(mac, first + index, slots / 4, nonce)
                } else {
                    frame.position(frame.position() + NONCE_SIZE + KEY_BYTES)
                }
            }
            check(!frame.hasRemaining())
            checkRequestBoundary(input)
            keyRelease.publish(frame.array(), output) {
                checkRelease()
                checkRequestBoundary(input)
            }
        } finally {
            frame.array().fill(0)
        }
        if (destinations == null) return

        val echo = ByteArray(HEADER_SIZE).also(input::readFully)
        require(echo.contentEquals(plan.copyOf(HEADER_SIZE)))
        val tags = Array(records.size) { ByteArray(TAG_SIZE).also(input::readFully) }
        checkRequestBoundary(input)
        checkActive()
        for (index in destinations.indices) {
            val slot = plan[HEADER_SIZE + index].toInt() / 4
            stage(first + index, PageRecord(slot, destinations[index], tags[index]))
        }
        acknowledge(input, output)
    }

    private fun ByteBuffer.putKey(mac: Mac, page: Int, slot: Int, nonce: ByteArray) {
        check(slot in 1..2 && nonce.any { it != 0.toByte() })
        mac.update(domain)
        mac.update(ByteBuffer.allocate(Long.SIZE_BYTES).putLong(page.toLong()).array())
        mac.update(slot.toByte())
        mac.update(nonce)
        mac.update(1.toByte())
        val start = position()
        mac.doFinal(array(), start)
        check((start until start + KEY_BYTES).any { array()[it] != 0.toByte() })
        position(start + KEY_BYTES)
    }
}
