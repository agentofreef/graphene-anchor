package local.grapheneanchor.phone

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertisingSet
import android.bluetooth.le.AdvertisingSetCallback
import android.bluetooth.le.AdvertisingSetParameters
import android.bluetooth.le.BluetoothLeAdvertiser
import android.content.Context
import android.content.pm.PackageManager
import android.os.ParcelUuid
import android.os.SystemClock.elapsedRealtime
import java.io.Closeable
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.thread
import kotlin.concurrent.withLock

private val SERVICE = UUID.fromString("C767B678-10C3-4F95-85EF-1A806159B581")
private val CHARACTERISTIC = UUID.fromString("C767B678-10C3-4F95-85EF-1A806159B582")
private val MAGIC = "GBL1".toByteArray(Charsets.US_ASCII)
private const val READ_WINDOW_MS = 5_000L
private const val HEADER_WINDOW_MS = 3_000L
private const val MAX_READERS = 8
private const val MAX_PER_KIND = 6 // ApprovalServer admits six control and six data sockets.
private const val MAX_STREAMS = 8
private const val MAX_DRAINING = 4
private const val MAX_PAYLOAD = 1024
private const val OPEN_CONTROL = 1
private const val OPEN_DATA = 2
private const val BYTES = 3
private const val CLOSE = 4

private fun Closeable.closeQuietly() {
    runCatching { close() }
}

/** Single use. Only ApprovalServer authenticates the Mac and decides what a stream may do. */
@SuppressLint("MissingPermission") // Checked on startup, in callbacks and while accept() blocks.
internal class BleTransport(
    context: Context,
    private val metadata: (psm: Int, nonce: ByteArray) -> ByteArray?,
    private val accept: (BleConnection, Boolean, Socket) -> Unit,
    disconnected: (BleConnection) -> Unit,
    private val failed: (String) -> Unit,
    private val readyChanged: () -> Unit = {}
) : Closeable {
    private enum class State { NEW, STARTING, ADVERTISING, READY, CLOSED }

    private val app = context.applicationContext
    private val manager by lazy { checkNotNull(app.getSystemService(BluetoothManager::class.java)) }
    private val watchdog = ScheduledThreadPoolExecutor(1)
    private val bridges = BleBridges(::elapsedRealtime, disconnected) { link, data, socket ->
        if (link.live && ready && available()) accept(link, data, socket) else socket.closeQuietly()
    }
    @Volatile private var state = State.NEW
    private var listener: BluetoothServerSocket? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    @Volatile private var gatt: BluetoothGattServer? = null
    @Volatile private var reads: BleReads<BluetoothDevice>? = null

    val ready: Boolean get() = state == State.READY

    private fun available(): Boolean =
        app.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED &&
            app.checkSelfPermission(Manifest.permission.BLUETOOTH_ADVERTISE) == PackageManager.PERMISSION_GRANTED &&
            manager.adapter?.isEnabled == true

    private inline fun guarded(action: () -> Unit) {
        if (state == State.CLOSED) return
        try {
            check(available())
            action()
        } catch (_: Exception) {
            stop("蓝牙服务不可用，已停止验证。")
        }
    }

    fun start() {
        synchronized(this) {
            if (state != State.NEW) return
            state = State.STARTING
        }
        val started = elapsedRealtime()
        guarded {
            watchdog.scheduleWithFixedDelay({
                guarded {
                    check(ready || elapsedRealtime() - started < 10_000)
                    reads?.expire()
                    bridges.expire()
                }
            }, 250, 250, TimeUnit.MILLISECONDS)
            thread(name = "ble-listener", isDaemon = true) { guarded { listen() } }
        }
    }

    private fun listen() {
        val server = checkNotNull(manager.adapter).listenUsingL2capChannel()
        synchronized(this) {
            if (state == State.CLOSED) return server.closeQuietly()
            listener = server
            reads = BleReads(server.psm, ::elapsedRealtime, metadata)
        }
        val attributes = checkNotNull(manager.openGattServer(app, gattCallback))
        synchronized(this) {
            if (state == State.CLOSED) return attributes.close()
            gatt = attributes
        }
        val service = BluetoothGattService(SERVICE, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        check(service.addCharacteristic(BluetoothGattCharacteristic(
            CHARACTERISTIC, BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ_ENCRYPTED_MITM
        )))
        check(attributes.addService(service))

        while (state != State.CLOSED) {
            val socket = server.accept()
            try {
                check(available())
                if (!ready) socket.closeQuietly()
                else bridges.attach(socket, socket.inputStream, socket.outputStream, socket.maxTransmitPacketSize)
            } catch (_: IOException) {
                socket.closeQuietly()
            } catch (failure: Exception) {
                socket.closeQuietly()
                throw failure
            }
        }
    }

    private val advertisingCallback = object : AdvertisingSetCallback() {
        override fun onAdvertisingSetStarted(set: AdvertisingSet?, txPower: Int, status: Int) = guarded {
            check(status == ADVERTISE_SUCCESS && set != null)
            synchronized(this@BleTransport) {
                if (state != State.ADVERTISING) return@guarded
                state = State.READY
            }
            readyChanged()
        }

        override fun onAdvertisingSetStopped(set: AdvertisingSet?) = stop("蓝牙广播已停止。")

        override fun onAdvertisingEnabled(set: AdvertisingSet?, enable: Boolean, status: Int) {
            if (!enable || status != ADVERTISE_SUCCESS) stop("蓝牙广播已停止。")
        }
    }

    private val gattCallback = object : BluetoothGattServerCallback() {
        override fun onServiceAdded(status: Int, service: BluetoothGattService) = guarded {
            check(status == BluetoothGatt.GATT_SUCCESS && service.uuid == SERVICE)
            val radio = checkNotNull(manager.adapter?.bluetoothLeAdvertiser)
            val params = AdvertisingSetParameters.Builder()
                .setLegacyMode(true).setConnectable(true).setScannable(true)
                .setInterval(AdvertisingSetParameters.INTERVAL_MEDIUM).build()
            val data = AdvertiseData.Builder().addServiceUuid(ParcelUuid(SERVICE))
                .setIncludeDeviceName(false).setIncludeTxPowerLevel(false).build()
            synchronized(this@BleTransport) {
                if (state != State.STARTING) return@guarded
                state = State.ADVERTISING
                advertiser = radio
                radio.startAdvertisingSet(params, data, null, null, null, advertisingCallback)
            }
        }

        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            // Android shares GATT connections with other apps. They never own our CoCs.
            if (newState == BluetoothProfile.STATE_DISCONNECTED || status != BluetoothGatt.GATT_SUCCESS) {
                reads?.forget(device)
            }
        }

        override fun onCharacteristicReadRequest(
            device: BluetoothDevice, requestId: Int, offset: Int, characteristic: BluetoothGattCharacteristic
        ) = guarded {
            val ours = characteristic.uuid == CHARACTERISTIC && characteristic.service?.uuid == SERVICE
            val value = if (ready && ours) reads?.read(device, offset) else null
            val status = when {
                value != null -> BluetoothGatt.GATT_SUCCESS
                ours && offset != 0 -> BluetoothGatt.GATT_INVALID_OFFSET
                else -> BluetoothGatt.GATT_READ_NOT_PERMITTED
            }
            // Android bounds this suffix to the ATT bearer's negotiated MTU.
            respond(device, requestId, status, offset, value)
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice, requestId: Int, characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray
        ) {
            if (responseNeeded) respond(device, requestId, BluetoothGatt.GATT_WRITE_NOT_PERMITTED, offset, null)
        }

        override fun onExecuteWrite(device: BluetoothDevice, requestId: Int, execute: Boolean) =
            respond(device, requestId, BluetoothGatt.GATT_WRITE_NOT_PERMITTED, 0, null)

        private fun respond(device: BluetoothDevice, id: Int, status: Int, offset: Int, bytes: ByteArray?) =
            guarded { check(gatt?.sendResponse(device, id, status, offset, bytes) == true) }
    }

    override fun close() = stop(null)

    private fun stop(reason: String?) {
        synchronized(this) {
            if (state == State.CLOSED) return
            state = State.CLOSED
        }
        watchdog.shutdown()
        reads?.close()
        bridges.close()
        listener?.closeQuietly()
        runCatching { advertiser?.stopAdvertisingSet(advertisingCallback) }
        runCatching { gatt?.close() }
        if (reason != null) failed(reason)
    }
}

/** A Read Blob continues only the latest offset-zero read from this peer. */
internal class BleReads<K>(
    private val psm: Int,
    private val now: () -> Long,
    private val metadata: (Int, ByteArray) -> ByteArray?
) : Closeable {
    init { require(psm in 128..255) }

    private class Read(val deadline: Long, var bytes: ByteArray? = null)
    private val reads = mutableMapOf<K, Read>()
    private val random = SecureRandom()
    private var closed = false

    fun read(peer: K, offset: Int): ByteArray? {
        val read = synchronized(this) {
            if (closed || offset < 0) return null
            expire()
            if (offset != 0) return@synchronized reads[peer]?.takeIf {
                offset <= (it.bytes?.size ?: 0)
            } ?: return null
            reads.remove(peer)
            if (reads.size >= MAX_READERS) return null
            Read(now() + READ_WINDOW_MS).also { reads[peer] = it }
        }

        // Never call back into the authorization service while holding a transport lock.
        val previous = read.bytes
        val nonce = previous?.copyOfRange(6, 22) ?: ByteArray(16).also(random::nextBytes)
        val prefix = MAGIC + byteArrayOf(0, psm.toByte()) + nonce
        val frame = metadata(psm, nonce)?.takeIf { it.size == 54 || it.size == 215 }?.copyOf()
        synchronized(this) {
            if (reads[peer] !== read) return null
            // Recheck the same nonce for a Read Blob: the QR window may have been
            // cancelled or the device locked since the first part was returned.
            if (frame == null || now() >= read.deadline || !frame.copyOfRange(0, prefix.size).contentEquals(prefix) ||
                (previous != null && !frame.contentEquals(previous))) {
                reads.remove(peer)
                return null
            }
            read.bytes = frame
            return frame.copyOfRange(offset, frame.size)
        }
    }

    @Synchronized fun forget(peer: K) { reads.remove(peer) }

    @Synchronized fun expire() {
        val time = now()
        reads.values.removeAll { time >= it.deadline }
    }

    @Synchronized override fun close() {
        closed = true
        reads.clear()
    }
}

// Android's getLoopbackAddress() selects ::1. ApprovalServer admits only IPv4 loopback.
private val BLE_LOOPBACK = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))

internal fun blePeersMatch(a: Socket, b: Socket): Boolean =
    a.localAddress == BLE_LOOPBACK && b.localAddress == BLE_LOOPBACK &&
        a.localSocketAddress == b.remoteSocketAddress && b.localSocketAddress == a.remoteSocketAddress

/** Reserve the client port before opening the one-shot listener. A racing local client loses both ends. */
internal fun bleSocketPair(): Pair<Socket, Socket> {
    val client = Socket(Proxy.NO_PROXY)
    var accepted: Socket? = null
    try {
        client.reuseAddress = false
        client.bind(InetSocketAddress(BLE_LOOPBACK, 0))
        ServerSocket().use { listener ->
            listener.reuseAddress = false
            listener.soTimeout = 1_000
            listener.bind(InetSocketAddress(BLE_LOOPBACK, 0), 1)
            client.connect(InetSocketAddress(BLE_LOOPBACK, listener.localPort), 1_000)
            accepted = listener.accept()
        }
        val peer = checkNotNull(accepted)
        check(blePeersMatch(client, peer))
        client.tcpNoDelay = true
        peer.tcpNoDelay = true
        return client to peer
    } catch (failure: Throwable) {
        accepted?.closeQuietly()
        client.closeQuietly()
        throw failure
    }
}

/** Identity by reference, unique per physical channel. Never sufficient to grant access. */
internal class BleConnection(private val closeChannel: () -> Unit = {}) {
    private val streams = ConcurrentHashMap.newKeySet<Socket>()
    @Volatile var live = true
        private set
    @Volatile var receivedValidRequest = false
        private set

    fun markValidRequest() { receivedValidRequest = true }
    fun open(socket: Socket) { check(live && streams.add(socket)) }
    fun retire(socket: Socket) { streams.remove(socket) }
    fun permits(socket: Socket) = live && !socket.isClosed && streams.contains(socket)
    fun invalidate() {
        live = false
        streams.clear()
    }

    // A denied transfer must retire the physical channel, not just one TLS stream.
    fun disconnect() {
        invalidate()
        closeChannel()
    }
}

/** One encrypted CoC carries independent, opaque TLS streams. Only the Mac opens streams. */
internal class BleBridges(
    private val now: () -> Long,
    private val disconnected: (BleConnection) -> Unit = {},
    private val accept: (BleConnection, Boolean, Socket) -> Unit
) : Closeable {
    private val lock = Any()
    private var active: Bridge? = null
    private var closed = false
    // One reader for the radio and two directions per logical socket. Allow
    // brief overlap while tasks from a retired socket finish unwinding.
    private val workers = ThreadPoolExecutor(
        0, 2 * (MAX_STREAMS + MAX_DRAINING) + 3, 30, TimeUnit.SECONDS, SynchronousQueue(),
        { task -> Thread(task, "ble-stream").apply { isDaemon = true } }
    )

    fun attach(channel: Closeable, input: InputStream, output: OutputStream, maxPacket: Int) {
        val link = Bridge(channel, output, maxPacket)
        val admitted = synchronized(lock) {
            if (closed || maxPacket <= 0 || active != null) false
            else { active = link; true }
        }
        if (!admitted) return channel.closeQuietly()
        try {
            workers.execute {
                try {
                    link.read(DataInputStream(input))
                } catch (_: Exception) {
                    // A malformed or truncated frame invalidates the physical connection.
                } finally {
                    link.close()
                }
            }
        } catch (_: RejectedExecutionException) {
            link.close()
        }
    }

    fun expire() {
        val current = synchronized(lock) { active }
        current?.expire(now())
    }

    override fun close() {
        val link = synchronized(lock) {
            closed = true
            active
        }
        link?.close()
        workers.shutdownNow()
    }

    private inner class Bridge(
        private val channel: Closeable, private val output: OutputStream, private val maxPacket: Int
    ) : Closeable {
        private val streams = mutableMapOf<Int, Stream>()
        private val connection = BleConnection { close() }
        private val requestDeadline = now() + HEADER_WINDOW_MS + 5_000L
        @Volatile private var frameDeadline = Long.MAX_VALUE
        private var lastId = 0
        private var idleDeadline = now() + HEADER_WINDOW_MS
        private val writer = ReentrantLock(true)
        private var writeDeadline = Long.MAX_VALUE
        @Volatile private var done = false

        // A TLS socket may close while its last bytes are in flight. Only an
        // actual radio stall should end unrelated streams. Proof deadlines
        // remain enforced independently by ApprovalServer and the Mac.
        fun expire(time: Long) {
            val stalled = synchronized(lock) {
                if (done) return
                if (time >= idleDeadline || time >= writeDeadline || time >= frameDeadline ||
                    (!connection.receivedValidRequest && time >= requestDeadline)) null
                else streams.values.filter { time >= it.drainDeadline }
            }
            if (stalled == null) close() else stalled.forEach { it.retire() }
        }

        fun read(input: DataInputStream) {
            val header = ByteArray(5)
            input.readFully(header)
            require(header.contentEquals(MAGIC + byteArrayOf(3)))
            while (!done) {
                // Waiting for a user's approval is allowed. A partial frame
                // cannot monopolize the only radio connection indefinitely.
                input.readFully(header, 0, 1)
                frameDeadline = now() + HEADER_WINDOW_MS
                input.readFully(header, 1, 4)
                val id = header.u16(0)
                val kind = header[2].toInt()
                val size = header.u16(3)
                require(id != 0)
                when (kind) {
                    OPEN_CONTROL, OPEN_DATA -> {
                        require(size == 0 && id == lastId + 1)
                        open(id, kind == OPEN_DATA)
                        lastId = id
                    }
                    BYTES, CLOSE -> {
                        require(id <= lastId)
                        require(if (kind == BYTES) size in 1..MAX_PAYLOAD else size == 0)
                        val payload = ByteArray(size).also(input::readFully)
                        // A late frame for a retired ID is consumed but never rerouted.
                        val congested = synchronized(lock) { streams[id]?.takeUnless { it.enqueue(payload) } }
                        congested?.retire()
                    }
                    else -> error("Invalid Bluetooth frame")
                }
                frameDeadline = Long.MAX_VALUE
            }
        }

        private fun ByteArray.u16(index: Int) =
            ((this[index].toInt() and 255) shl 8) or (this[index + 1].toInt() and 255)

        private fun open(id: Int, data: Boolean) {
            val (local, service) = bleSocketPair()
            val stream = Stream(id, data, local, service)
            try {
                val admitted = synchronized(lock) {
                    check(!closed && !done && now() < idleDeadline)
                    // CLOSE releases admission immediately. Its previous TLS bytes
                    // may still be draining on the independent local writer.
                    val open = streams.values.filterNot { it.remoteEnded }
                    check(open.size < MAX_STREAMS && open.count { it.data == data } < MAX_PER_KIND)
                    if (streams.size >= MAX_STREAMS + MAX_DRAINING) return@synchronized false
                    connection.open(service)
                    streams[id] = stream
                    idleDeadline = Long.MAX_VALUE
                    true
                }
                if (!admitted) {
                    local.closeQuietly()
                    service.closeQuietly()
                    return write(stream, ByteArray(5), 0)
                }
                try {
                    workers.execute { stream.toLocal() }
                    workers.execute { stream.toRadio() }
                } catch (_: RejectedExecutionException) {
                    // A burst of legitimate CLOSE/OPEN pairs can briefly use
                    // every worker. Reject this OPEN without dropping presence.
                    stream.retire()
                    service.closeQuietly()
                    return write(stream, ByteArray(5), 0)
                }
                check(!done)
                accept(connection, data, service)
            } catch (failure: Throwable) {
                service.closeQuietly()
                local.closeQuietly()
                throw failure
            }
        }

        // Serialize complete frames, never unrelated socket reads. Fair acquisition
        // gives pending proof traffic a turn after at most one frame per sender.
        private fun write(stream: Stream, frame: ByteArray, size: Int) {
            writer.withLock {
                synchronized(lock) {
                    if (done || !connection.live || stream.remoteEnded || (size > 0 && streams[stream.id] !== stream)) return
                    writeDeadline = now() + HEADER_WINDOW_MS
                }
                try {
                    frame[0] = (stream.id ushr 8).toByte()
                    frame[1] = stream.id.toByte()
                    frame[2] = (if (size > 0) BYTES else CLOSE).toByte()
                    frame[3] = (size ushr 8).toByte()
                    frame[4] = size.toByte()
                    var offset = 0
                    while (offset < 5 + size) {
                        if (!connection.live) return
                        val count = minOf(maxPacket, 5 + size - offset)
                        output.write(frame, offset, count)
                        offset += count
                    }
                } catch (failure: Exception) {
                    close()
                    throw failure
                } finally {
                    synchronized(lock) {
                        writeDeadline = Long.MAX_VALUE
                    }
                }
            }
        }

        private inner class Stream(
            val id: Int, val data: Boolean, val local: Socket, private val service: Socket
        ) {
            private val incoming = ArrayBlockingQueue<ByteArray>(33) // reserve one slot for CLOSE
            var drainDeadline = Long.MAX_VALUE
                private set
            val remoteEnded get() = drainDeadline != Long.MAX_VALUE

            fun enqueue(payload: ByteArray): Boolean {
                if (remoteEnded) return true
                if (payload.isEmpty()) {
                    // The local writer may finish draining already received TLS
                    // bytes. This socket immediately loses its authority.
                    connection.retire(service)
                    drainDeadline = now() + 1_000
                } else if (incoming.remainingCapacity() <= 1) {
                    connection.retire(service)
                    return false
                }
                return incoming.offer(payload)
            }

            fun toLocal() {
                try {
                    val sink = local.getOutputStream()
                    while (!done) {
                        val bytes = incoming.take()
                        if (bytes.isEmpty()) break
                        sink.write(bytes)
                    }
                } catch (_: Exception) {
                    // Local TLS closure is scoped to this stream.
                } finally {
                    retire()
                }
            }

            fun toRadio() {
                val frame = ByteArray(5 + MAX_PAYLOAD)
                try {
                    val source = local.getInputStream()
                    while (!done) {
                        val size = source.read(frame, 5, MAX_PAYLOAD)
                        if (size <= 0) break
                        write(this, frame, size)
                    }
                } catch (_: Exception) {
                    // A physical write failure already closed the whole bridge.
                } finally {
                    retire()
                    runCatching { write(this, frame, 0) }
                }
            }

            fun retire() {
                synchronized(lock) {
                    connection.retire(service)
                    if (streams.remove(id) == null) return
                    if (streams.isEmpty()) idleDeadline = now() + HEADER_WINDOW_MS
                }
                stop()
            }

            fun stop() {
                local.closeQuietly()
                incoming.clear()
                incoming.offer(ByteArray(0))
            }
        }

        override fun close() {
            val pending = synchronized(lock) {
                if (done) return
                done = true
                connection.invalidate()
                streams.values.toList().also { streams.clear() }
            }
            // Retire the exact connection's authorizations before a replacement
            // can be admitted. Never call service code with the bridge lock held.
            try {
                disconnected(connection)
            } finally {
                pending.forEach { it.stop() }
                synchronized(lock) { if (active === this) active = null }
                channel.closeQuietly()
            }
        }
    }
}
