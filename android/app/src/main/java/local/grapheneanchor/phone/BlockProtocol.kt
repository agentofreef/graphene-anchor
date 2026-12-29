package local.grapheneanchor.phone

import java.io.DataInputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.BitSet
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

private const val READ = 1
private const val WRITE = 2
private const val FLUSH = 3
private const val FINALIZE = 4
private const val HEADER_SIZE = 21
private const val CAPACITY = (64 * 1024 + 64) * 1024 * 1024L
private const val PAGE_SIZE = 16_384
private const val MAX_LENGTH = 1_048_576
private const val MAX_PAGES = MAX_LENGTH / PAGE_SIZE + 1
private const val TAG_SIZE = 16
private const val NONCE_SIZE = 12

internal class PageRecord(val slot: Int, val nonce: ByteArray, val tag: ByteArray) {
    init {
        require(slot in 1..2 && nonce.size == NONCE_SIZE && tag.size == TAG_SIZE)
    }
}

internal interface PageStore {
    val finalizeCreation: (() -> Unit)? get() = null
    fun load(first: Int, count: Int): Array<PageRecord?>
    fun stage(page: Int, record: PageRecord)
    fun flush()
}

internal class BlockProtocol(
    volumeId: ByteArray,
    private val dataKey: ByteArray,
    private val pages: PageStore,
    private val checkActive: () -> Unit,
    private val checkRelease: () -> Unit
) {
    private val random = SecureRandom()
    private val aad = ByteBuffer.wrap("GA02/page".toByteArray() + volumeId + ByteArray(Long.SIZE_BYTES))
    private val dirty = BitSet()
    private val plan = ByteArray(HEADER_SIZE + MAX_PAGES)
    private val payload = ByteArray(1 + MAX_PAGES * PAGE_SIZE)
    private val sealedPage = ByteArray(PAGE_SIZE + TAG_SIZE)
    private var nextSequence = 1L
    private var flushed = false
    private var finalized = false

    fun exchange(operation: Int, input: DataInputStream, output: OutputStream) {
        check(!finalized)
        try {
            process(operation, input, output)
        } catch (failure: Throwable) {
            finalized = true
            dataKey.fill(0)
            throw failure
        } finally {
            plan.fill(0)
        }
    }

    private fun process(operation: Int, input: DataInputStream, output: OutputStream) {
        require(operation in READ..FINALIZE)
        plan[0] = operation.toByte()
        input.readFully(plan, 1, HEADER_SIZE - 1)
        val fields = ByteBuffer.wrap(plan, 1, HEADER_SIZE - 1)
        require(fields.long == nextSequence)
        nextSequence = Math.incrementExact(nextSequence)
        val offset = fields.long
        val length = fields.int
        if (operation == FLUSH || operation == FINALIZE) {
            require(offset == 0L && length == 0)
            if (operation == FLUSH) {
                checkRelease()
                pages.flush()
                dirty.clear()
                flushed = true
            } else {
                val commit = requireNotNull(pages.finalizeCreation)
                require(flushed && dirty.isEmpty)
                checkRelease()
                commit()
                finalized = true
                dataKey.fill(0)
            }
            plan[HEADER_SIZE] = PhoneProtocol.ALLOW
            checkRelease()
            output.write(plan, 0, HEADER_SIZE + 1)
            return
        }

        require(length in 1..MAX_LENGTH && offset >= 0 && offset <= CAPACITY - length)
        val writing = operation == WRITE
        val first = (offset / PAGE_SIZE).toInt()
        val within = (offset % PAGE_SIZE).toInt()
        val count = (within + length + PAGE_SIZE - 1) / PAGE_SIZE
        checkActive()
        val records = pages.load(first, count)
        for (index in records.indices) {
            val record = records[index]
            val full = within <= index * PAGE_SIZE && within + length >= (index + 1) * PAGE_SIZE
            val source = if (writing && full) 0 else record?.slot ?: 0
            val destination = when {
                !writing -> 0
                dirty[first + index] -> checkNotNull(record).slot
                record?.slot == 1 -> 2
                else -> 1
            }
            plan[HEADER_SIZE + index] = (source + 4 * destination).toByte()
        }
        checkActive()
        output.write(plan, 0, HEADER_SIZE + count)

        try {
            transform(records, first, within, length, writing, input)
            val start = if (writing) 0 else within
            val size = if (writing) count * PAGE_SIZE else length
            if (!writing) {
                payload.fill(0, 0, start)
                payload.fill(0, start + size + 1, 1 + count * PAGE_SIZE)
            }
            payload[start] = PhoneProtocol.ALLOW
            checkRelease()
            var sent = 0
            while (sent < size + 1) {
                val chunk = minOf(PAGE_SIZE, size + 1 - sent)
                if (sent != 0) checkActive()
                output.write(payload, start + sent, chunk)
                payload.fill(0, start + sent, start + sent + chunk)
                sent += chunk
            }
        } finally {
            payload.fill(0, 0, 1 + count * PAGE_SIZE)
            sealedPage.fill(0)
        }
    }

    private fun transform(
        records: Array<PageRecord?>, first: Int, within: Int, length: Int, writing: Boolean, input: DataInputStream
    ) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val key by lazy(LazyThreadSafetyMode.NONE) { SecretKeySpec(dataKey, "AES") }
        for (index in records.indices) {
            if ((plan[HEADER_SIZE + index].toInt() and 3) == 0) continue
            val record = checkNotNull(records[index])
            input.readFully(sealedPage, 0, PAGE_SIZE)
            record.tag.copyInto(sealedPage, PAGE_SIZE)
            checkActive()
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_SIZE * 8, record.nonce))
            cipher.updateAAD(pageBinding(first + index))
            check(cipher.doFinal(sealedPage, 0, sealedPage.size, payload, 1 + index * PAGE_SIZE) == PAGE_SIZE)
        }
        if (!writing) return
        input.readFully(payload, 1 + within, length)
        for (index in records.indices) {
            val page = first + index
            val start = 1 + index * PAGE_SIZE
            val nonce = ByteArray(NONCE_SIZE).also(random::nextBytes)
            checkActive()
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_SIZE * 8, nonce))
            cipher.updateAAD(pageBinding(page))
            check(cipher.doFinal(payload, start, PAGE_SIZE, sealedPage, 0) == sealedPage.size)
            sealedPage.copyInto(payload, start, 0, PAGE_SIZE)
            val slot = plan[HEADER_SIZE + index].toInt() / 4
            val tag = sealedPage.copyOfRange(PAGE_SIZE, sealedPage.size)
            pages.stage(page, PageRecord(slot, nonce, tag))
            dirty.set(page)
        }
    }

    private fun pageBinding(page: Int): ByteArray {
        aad.putLong(aad.capacity() - Long.SIZE_BYTES, page.toLong())
        return aad.array()
    }
}
