package local.grapheneanchor.phone

import android.os.Build
import android.os.SystemClock.elapsedRealtime
import java.io.DataInputStream
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread

private const val ROUND_WINDOW_MS = 1_000L
private const val EARLY_MARGIN_MS = 200L
private const val MAX_SESSIONS = 6
private val openVolumes = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
private val checksPassed by lazy {
    runCatching {
        VaultRequest.selfCheck()
        GuestManifest.selfCheck()
        MacInfo.selfCheck()
        PairingChecks.run()
    }.isSuccess
}
private val socketCloser = Executors.newCachedThreadPool()

internal fun Socket.closeAsync() = socketCloser.execute {
    runCatching { shutdownInput() }
    runCatching { shutdownOutput() }
    runCatching { close() }
}

internal data class Request(
    val code: String,
    val workspace: String,
    val permission: Permission,
    val device: String,
    val details: String?,
    val allow: () -> Unit,
    val cancel: () -> Unit,
    val source: String? = null,
    val qrName: String? = null,
    val macInfo: MacInfo? = null,
    val guest: GuestManifest? = null,
    val approvalUntil: Long? = null
)

internal data class Screen(val status: String, val request: Request? = null, val startedAt: Long? = null)
internal class SessionGroup
internal data class ApprovalSnapshot(
    val screens: List<Screen>, val eligible: SessionGroup?, val until: Long?, val nameDevice: String?,
    val loginTarget: String?
)

internal class TimedWindow(
    val group: SessionGroup,
    val revision: Long,
    val until: Long,
    val seconds: Int,
    val grants: Map<PhoneProtocol, ContinuationProof>
)

// Accessed only under ApprovalServer's session lock, including admission and Back.
internal class LoginSelection(private val handoff: EnrollmentHandoff) {
    var target: String? = null

    fun admitBluetooth(link: BleConnection, device: String): Boolean {
        if (!handoff.admit(link, device, target)) return false
        target = null
        return true
    }

    fun cancelWaiting(device: String): Boolean {
        val waiting = target == device
        handoff.cancel(device)
        target = null
        return waiting
    }
}

internal class ApprovalServer(
    private val directory: File,
    private var scanToken: String?,
    private val registry: ClientRegistry,
    private val available: () -> Boolean,
    private val confirmAvailable: () -> Future<Boolean>,
    private val changed: () -> Unit
) {
    companion object {
        // Only the debug emulator lab uses fixed ports. Ignore all saved transport choices.
        val mode = ConnectionMode.initial(null, Build.HARDWARE, Build.PRODUCT)
        private val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    }

    val bluetooth = mode == ConnectionMode.BLUETOOTH
    private val listener = if (mode == ConnectionMode.LOOPBACK) ServerSocket() else null
    private val dataListener = if (mode == ConnectionMode.LOOPBACK) ServerSocket() else null
    private val timer = ScheduledThreadPoolExecutor(2).apply { removeOnCancelPolicy = true }
    private val sessions = linkedSetOf<Session>()
    @Volatile private var group = SessionGroup()
    @Volatile private var window: TimedWindow? = null
    private var revision = 0L
    private var pendingName: String? = null
    private val enrollmentHandoff = EnrollmentHandoff()
    private val login = LoginSelection(enrollmentHandoff)

    @Synchronized fun selectLogin(device: String?) {
        login.target = device?.takeIf { !stopped && !registry.blocked(it) }
    }

    @Synchronized fun cancelWaiting(device: String) = login.cancelWaiting(device)

    private val dataSockets = mutableSetOf<Socket>()
    @Volatile private var stopped = false
    @Volatile private var idle = Screen("正在准备密钥")
    @Volatile var pin: PublicPin? = null
        private set
    private var invitation: PairingWindow? = null
    private var expiry: ScheduledFuture<*>? = null
    private var identity: PhoneIdentity? = null
    val backgroundUntil get() = window?.until
    val pairing: PairingWindow? @Synchronized get() = invitation?.takeIf { !stopped && it.live() }

    @Synchronized fun screens(): List<Screen> = sessions.mapNotNull { it.screen }.ifEmpty { listOf(idle) }

    @Synchronized fun canRequestSettings() = !stopped && pin != null && invitation == null &&
        window == null && sessions.isEmpty() && dataSockets.isEmpty()

    @Synchronized fun snapshot(): ApprovalSnapshot {
        val name = pendingName?.takeIf { label ->
            !stopped && !registry.blocked(label) && invitation == null && window == null &&
                sessions.all { it.device == label && it.isVerifiedPresence() }
        }
        return ApprovalSnapshot(screens(), group.takeIf { canTimeVerification() }, backgroundUntil, name, login.target)
    }

    @Synchronized fun dismissName(device: String) {
        if (pendingName == device) pendingName = null
    }

    @Synchronized fun canTimeVerification(): Boolean {
        val presence = sessions.singleOrNull { it.isVerifiedPresence() } ?: return false
        return !stopped && invitation == null && dataSockets.size == sessions.size - 1 &&
            sessions.all { it.canContinue(presence) && it.protocol.readyForBackground }
    }

    fun prepareWindow(expected: SessionGroup, until: Long, seconds: Int, checkUnlocked: () -> Unit): TimedWindow {
        val (next, candidates) = synchronized(this) {
            check(expected === group && canTimeVerification())
            check(ContinuationProof.acceptsWindow(elapsedRealtime(), until, seconds))
            Math.incrementExact(revision) to sessions.toList()
        }
        val grants = candidates.associate { session ->
            checkUnlocked()
            val protocol = session.protocol
            protocol to protocol.continuation(next, until, session.identity.proof.privateKey)
        }
        checkUnlocked()
        return TimedWindow(expected, next, until, seconds, grants)
    }

    @Synchronized fun proofInProgress() = sessions.any { it.proofInProgress() }

    @Synchronized fun timeVerification(prepared: TimedWindow): Boolean {
        if (prepared.group !== group || !canTimeVerification() || proofInProgress() || prepared.revision <= revision ||
            prepared.grants.size != sessions.size || sessions.any { it.protocol !in prepared.grants }) return false
        val now = elapsedRealtime()
        if (now >= (backgroundUntil ?: Long.MAX_VALUE) ||
            !ContinuationProof.acceptsWindow(now, prepared.until, prepared.seconds)) return false
        pendingName = null
        revision = prepared.revision
        window = prepared
        return true
    }

    @Synchronized fun stopCountdown(expected: SessionGroup): Boolean {
        val until = backgroundUntil ?: return false
        if (group !== expected || window?.group !== expected || !canTimeVerification() || proofInProgress() ||
            elapsedRealtime() >= until) return false
        window = null
        return true
    }

    fun enablePairing(window: PairingWindow) {
        check(window.supportsTransport(bluetooth) && available())
        synchronized(this) {
            check(canRequestSettings() && window.live())
            if (window.mode == PairingWindow.Mode.QR) window.prepareBle(checkNotNull(identity).rawPin)
            pendingName = null
            invitation = window
            expiry = timer.schedule({
                failPairing(window, "配对已过期，请重新发起。")
            }, window.deadline - elapsedRealtime(), TimeUnit.MILLISECONDS)
        }
        changed()
    }

    private fun clearPairingLocked() {
        expiry?.cancel(false)
        expiry = null
        invitation?.clear()
        invitation = null
    }

    private fun failPairing(window: PairingWindow, message: String) {
        val affected = synchronized(this) {
            if (invitation !== window) return
            clearPairingLocked()
            idle = Screen(message)
            invalidateLocked(message) { true }
        }
        affected.forEach { it.closeConnections() }
        changed()
    }

    fun start() = thread(name = "phone-listener") {
        if (!checksPassed) {
            stop()
            idle = Screen("授权服务自检失败，已锁定")
            changed()
            return@thread
        }
        try {
            if (stopped) return@thread
            val identity = PhoneIdentity.load(directory)
            if (mode == ConnectionMode.LOOPBACK) {
                checkNotNull(listener).reuseAddress = true
                listener.bind(InetSocketAddress(loopback, 39443))
                checkNotNull(dataListener).reuseAddress = true
                dataListener.bind(InetSocketAddress(loopback, 39444))
            }
            synchronized(this) {
                if (stopped) return@thread
                this.identity = identity
                pin = identity.pin
                idle = Screen("等待 Mac 请求")
                scanToken?.let { token ->
                    scanToken = null
                    val scanned = ScanHandoff.take(token)
                    if (scanned == null || runCatching { enablePairing(scanned) }.isFailure) {
                        scanned?.clear()
                        idle = Screen("扫码已失效，请刷新二维码并重扫。")
                    }
                }
            }
            changed()
            if (bluetooth) return@thread
            val control = checkNotNull(listener)
            val data = checkNotNull(dataListener)
            thread(name = "phone-data") { listenForData(data) }
            while (!stopped) acceptConnection(data = false, socket = control.accept())
        } catch (failure: Exception) {
            if (!stopped) {
                stop()
                idle = Screen("授权服务不可用，请重试。")
                changed()
            }
        }
    }

    private fun listenForData(listener: ServerSocket) {
        try {
            while (!stopped) acceptConnection(data = true, socket = listener.accept())
        } catch (_: Exception) {
            if (!stopped) {
                stop()
                idle = Screen("数据服务不可用")
                changed()
            }
        }
    }

    // Wait for the service's foreground check outside the session lock.
    private fun foregroundReady(): Boolean {
        if (stopped || pin == null || window != null) return false
        return runCatching {
            if (!available()) return false
            val confirmation = confirmAvailable()
            try {
                confirmation.get(500, TimeUnit.MILLISECONDS) && !stopped && window == null
            } finally {
                confirmation.cancel(false)
            }
        }.getOrDefault(false)
    }

    fun bleMetadata(psm: Int, nonce: ByteArray): ByteArray? {
        if (!bluetooth || !foregroundReady()) return null
        return synchronized(this) {
            if (stopped || window != null || sessions.any { it.isVerifiedPresence() }) return null
            val phone = identity ?: return null
            PairingWindow.bleMetadata(psm, nonce, phone.rawPin, invitation)
        }
    }

    // Only the in-process relay hands off sockets here, after consuming the CoC preface.
    fun acceptBle(link: BleConnection, data: Boolean, socket: Socket) {
        val valid = bluetooth && link.permits(socket) && socket.isConnected && !socket.isClosed &&
            !socket.isInputShutdown && !socket.isOutputShutdown
        if (valid) acceptConnection(data, socket, link) else runCatching { socket.close() }
    }

    fun bleDisconnected(link: BleConnection) {
        val affected = synchronized(this) {
            if (!bluetooth || stopped) return
            enrollmentHandoff.drop(link)
            invalidateLocked("蓝牙连接已断开") { it.link === link }
        }
        affected.forEach { it.closeConnections() }
        if (affected.isNotEmpty()) changed()
    }

    private fun acceptConnection(data: Boolean, socket: Socket, link: BleConnection? = null) {
        var accepted = false
        try {
            if (socket.localAddress != loopback || socket.inetAddress != loopback) return
            if (stopped || window != null || pin == null || !available()) return
            synchronized(this) {
                val phone = identity ?: return
                if (stopped || window != null || bluetooth != (link != null) || link?.permits(socket) == false) return
                // Include handshakes in the exclusive reservation. Admission and
                // removal of both socket kinds are serialized by this same lock.
                if (sessions.any { it.reservesBackup() }) return
                if (data) {
                    if (invitation != null) return
                    if (dataSockets.size >= MAX_SESSIONS || !dataSockets.add(socket)) return
                    startData(socket, phone, link)
                } else {
                    if (sessions.size >= MAX_SESSIONS) return
                    val source = if (bluetooth) PairingWindow.BLUETOOTH_PEER else checkNotNull(socket.inetAddress.hostAddress)
                    invitation?.let {
                        if (!it.live() || sessions.isNotEmpty() || !it.acceptsSource(source)) return
                    }
                    val session = Session(socket, phone, source, link)
                    sessions.add(session)
                    group = SessionGroup()
                    session.start()
                }
                accepted = true
            }
        } finally {
            if (!accepted) runCatching { socket.close() }
        }
    }

    private fun startData(socket: Socket, identity: PhoneIdentity, link: BleConnection?) = thread(name = "phone-data-session") {
        try {
            socket.use { routeData(it, identity, link) }
        } catch (_: Exception) {
            runCatching { socket.close() }
        } finally {
            synchronized(this) { dataSockets.remove(socket) }
        }
    }

    private fun routeData(socket: Socket, identity: PhoneIdentity, link: BleConnection?) {
        val handshakeExpired = AtomicBoolean()
        val timeout = timer.schedule({
            handshakeExpired.set(true)
            runCatching { socket.close() }
        }, DATA_WINDOW_MS, TimeUnit.MILLISECONDS)
        try {
            check(foregroundReady())
            socket.tcpNoDelay = true
            identity.wrap(socket).use { secure ->
                val binding = identity.binding(secure, bluetooth)
                val input = DataInputStream(secure.inputStream)
                require(ByteArray(4).also(input::readFully).contentEquals("GAD3".toByteArray()))
                val hash = ByteArray(32).also(input::readFully)
                val target = synchronized(this) {
                    check(!stopped && window == null && socket in dataSockets && link?.permits(socket) != false)
                    sessions.singleOrNull { it.link === link && it.matches(hash, socket) }?.also { it.attachDataLocked(socket) }
                } ?: return
                try {
                    target.serveData(input, secure.outputStream, binding, timeout)
                } catch (failure: Exception) {
                    target.end("数据连接已结束或校验失败", failure = failure, handshakeExpired = handshakeExpired.get())
                }
            }
        } finally {
            timeout.cancel(false)
        }
    }

    private fun invalidateLocked(reason: String, select: (Session) -> Boolean): List<Session> {
        val affected = sessions.filter(select)
        affected.forEach { it.invalidateLocked() }
        if (affected.isNotEmpty()) idle = Screen(reason)
        return affected
    }

    // One registered Mac and one physical channel per server. Fence even
    // handshakes without a device label before scheduling any socket teardown.
    private fun lockWorkspaceLocked(reason: String, link: BleConnection?): List<Session> {
        login.target = null
        pendingName = null
        if (link != null) {
            enrollmentHandoff.drop(link)
            link.invalidate()
        }
        val affected = invalidateLocked("$reason，已锁定工作区") { true }
        dataSockets.forEach { it.closeAsync() }
        dataSockets.clear()
        if (link != null) socketCloser.execute { link.disconnect() }
        return affected
    }

    fun invalidateDevice(label: String) {
        dismissName(label)
        val affected = synchronized(this) {
            if (login.target == label) login.target = null
            val closed = invalidateLocked("该设备的会话已中止") { it.device == label }
            if (!stopped && sessions.isEmpty()) idle = Screen("等待 Mac 请求")
            closed
        }
        affected.forEach { it.closeConnections() }
        changed()
    }

    fun stop() {
        val (active, unbound) = synchronized(this) {
            if (stopped) return
            stopped = true
            login.target = null
            pendingName = null
            window = null
            ScanHandoff.discard(scanToken)
            scanToken = null
            clearPairingLocked()
            identity = null
            pin = null
            invalidateLocked("授权已结束") { true } to dataSockets.toList()
        }
        active.forEach { it.closeConnections() }
        unbound.forEach { it.closeAsync() }
        runCatching { listener?.close() }
        runCatching { dataListener?.close() }
        timer.shutdownNow()
    }

    private enum class Phase { HANDSHAKE, PENDING, APPROVING, ALLOW_COMMITTED, WAITING, SIGNING, PROOF_COMMITTED }

    private inner class Session(val transport: Socket, val identity: PhoneIdentity, val source: String,
                                val link: BleConnection?) {
        private var phase = Phase.HANDSHAKE
        private var alarm: ScheduledFuture<*>? = null
        @Volatile private var deadline = 0L
        private val writer = Executors.newSingleThreadExecutor()
        @Volatile private var ended = false
        @Volatile var device: String? = null
            private set
        private var dataProtocol: PhoneProtocol? = null
        private var verifiedPresence = false
        @Volatile private var enrollmentSaved = false
        private var linkedPresence: Session? = null
        private var guestVolume: GuestVolume? = null // Owned by an opened disk.
        private var linkedVolume: GuestVolume? = null // Borrowed by a single control approval.
        private var transfer: TransferApproval? = null
        private var backup: BackupManifest? = null
        private var backupGroup: SessionGroup? = null
        private var vault: VaultRequest? = null
        lateinit var protocol: PhoneProtocol
            private set
        var screen: Screen? = null
            private set
        @Volatile private var dataTransport: Socket? = null
        private var pageVolumeKey: ByteArray? = null
        private var workKeySent = false
        private val keyRelease = PageKeyRelease(this@ApprovalServer) {
            when (protocol.permission.volumeFormat) {
                VolumeFormat.GA04 -> check(pageVolumeKey != null)
                VolumeFormat.GA05 -> checkInitialGrantLocked()
                else -> error("No key release for this operation")
            }
            check(dataTransport in dataSockets && linkedPresence?.isVerifiedPresence() == true)
            checkLive()
        }
        private var dataAlarm: ScheduledFuture<*>? = null
        @Volatile private var dataDeadline = Long.MAX_VALUE
        private lateinit var request: Request
        private lateinit var output: OutputStream

        private fun channelsLive() = link == null || (link.permits(transport) &&
            dataTransport?.let(link::permits) != false)

        fun isVerifiedPresence() = channelsLive() && verifiedPresence && !ended && (screen?.startedAt ?: 0) > 0L

        fun reservesBackup() = backup != null

        fun proofInProgress() = phase == Phase.SIGNING || phase == Phase.PROOF_COMMITTED

        fun canContinue(presence: Session): Boolean {
            if ((screen?.startedAt ?: 0) <= 0 || runCatching { checkLive() }.isFailure) return false
            if (protocol.permission == Permission.PRESENCE) return this === presence && verifiedPresence
            val ready = when (protocol.permission.volumeFormat) {
                VolumeFormat.GA02, VolumeFormat.GA04 -> pageVolumeKey != null
                VolumeFormat.GA05 -> workKeySent
                null -> false
            }
            return ready && linkedPresence === presence && dataTransport in dataSockets &&
                protocol.clientKey.contentEquals(presence.protocol.clientKey)
        }

        fun start() {
            // Snapshot before TLS. A slow handshake cannot borrow a later login.
            if (sessions.any { it.link === link && it.isVerifiedPresence() }) backupGroup = group
            expireAt(elapsedRealtime() + 5_000)
            thread(name = "phone-reader") {
                var socket: SSLSocket? = null
                var buffer: ControlBuffer? = null
                try {
                    check(foregroundReady())
                    transport.tcpNoDelay = true
                    socket = identity.wrap(transport)
                    val binding = identity.binding(socket, bluetooth)
                    buffer = ControlBuffer(socket.inputStream)
                    output = socket.outputStream
                    receive(buffer, binding)
                } catch (failure: Exception) {
                    end(if (failure is IOException) "连接已断开" else "验证未通过", failure = failure)
                } finally {
                    if (::protocol.isInitialized && protocol.permission.isBackup) protocol.manifest.fill(0)
                    runCatching { buffer?.close() }
                    runCatching { socket?.close() }
                }
            }
        }

        fun end(reason: String, expectedDeadline: Long? = null, expectedDataDeadline: Long? = null,
                byUser: Boolean = false, failure: Throwable? = null, handshakeExpired: Boolean = false) {
            val affected = synchronized(this@ApprovalServer) {
                if (ended || (expectedDeadline != null && deadline != expectedDeadline)) return
                if (expectedDataDeadline != null && dataDeadline != expectedDataDeadline) return
                val established = phase != Phase.HANDSHAKE && phase != Phase.PENDING
                val closeFiles = established && protocol.permission.opensVolume
                val closeDevice = established && protocol.permission == Permission.PRESENCE
                val timedOut = authorizationTimedOut(
                    elapsedRealtime(), minOf(deadline, linkedPresence?.deadline ?: Long.MAX_VALUE), dataDeadline,
                    expectedDeadline != null || expectedDataDeadline != null || handshakeExpired, failure
                )
                val expiredSession = timedOut && established && (closeDevice || protocol.permission.needsData)
                if (transfer?.locksOnEnd(byUser, timedOut) == true || expiredSession || (byUser && closeFiles)) {
                    val message = when {
                        byUser && phase == Phase.PENDING -> "已拒绝请求"
                        byUser -> "已撤销授权"
                        timedOut && (phase == Phase.PENDING || phase == Phase.APPROVING) -> "审批已超时"
                        timedOut -> "授权已超时"
                        else -> "审批已中断"
                    }
                    return@synchronized lockWorkspaceLocked(message, link)
                }
                val status = when {
                    enrollmentSaved -> "已登记，等待 Mac 验证"
                    invitation != null -> "$reason。请核对两端身份后重新发起。"
                    else -> reason
                }
                val keepVault = closeFiles && (workKeySent || pageVolumeKey != null) &&
                    linkedPresence?.isVerifiedPresence() == true &&
                    guestVolume?.keepsVaultOnClose(
                        sessions.mapNotNull { it.guestVolume },
                        foreground = window == null && runCatching { available() }.getOrDefault(false),
                        failure = failure
                    ) == true
                invalidateLocked(status) { candidate ->
                    candidate === this || (guestVolume != null && candidate.linkedVolume === guestVolume) ||
                        (closeFiles && candidate.isFileFor(protocol.clientKey) &&
                            (!keepVault || candidate.linkedPresence !== linkedPresence)) ||
                        (closeDevice && (candidate.linkedPresence === this ||
                            (candidate.phase != Phase.HANDSHAKE && candidate.device == device)))
                }
            }
            affected.forEach { it.closeConnections() }
            changed()
        }

        private fun isFileFor(key: ByteArray) = device != null && protocol.permission.isFile && protocol.clientKey.contentEquals(key)

        fun invalidateLocked() {
            ended = true
            keyRelease.revoke()
            if (invitation != null) clearPairingLocked()
            sessions.remove(this)
            group = SessionGroup()
            pageVolumeKey?.fill(0)
            pageVolumeKey = null
            workKeySent = false
            dataProtocol = null
            dataTransport?.let { dataSockets.remove(it) }
            alarm?.cancel(false)
            dataAlarm?.cancel(false)
        }

        fun closeConnections() {
            transport.closeAsync()
            dataTransport?.closeAsync()
            writer.shutdownNow()
        }

        private fun expireAt(until: Long) {
            alarm?.cancel(false)
            deadline = until
            alarm = timer.schedule({
                end("请求已超时", until)
            }, until - elapsedRealtime(), TimeUnit.MILLISECONDS)
        }

        private fun setDataDeadline(until: Long) = synchronized(this@ApprovalServer) {
            checkLive()
            dataAlarm?.cancel(false)
            dataDeadline = until
            dataAlarm = if (until == Long.MAX_VALUE) null else timer.schedule({
                end("数据请求已超时", expectedDataDeadline = until)
            }, until - elapsedRealtime(), TimeUnit.MILLISECONDS)
        }

        private fun checkLive() {
            val now = elapsedRealtime()
            val timed = window
            if (timed != null) check(timed.group === group && protocol in timed.grants)
            check(!stopped && !ended && channelsLive() &&
                now < minOf(deadline, dataDeadline, timed?.until ?: Long.MAX_VALUE))
            linkedPresence?.let { check(!it.ended && it.channelsLive() && now < it.deadline) }
            backup?.let { manifest ->
                synchronized(this@ApprovalServer) {
                    check(!ended && backupGroup === group && this in sessions)
                    val presence = checkNotNull(linkedPresence)
                    check(elapsedRealtime() < minOf(deadline, presence.deadline))
                    manifest.checkExclusive(
                        presence.protocol.takeIf { presence.isVerifiedPresence() }, link, presence.link, sessions.size,
                        busy = window != null || dataSockets.isNotEmpty() || openVolumes.isNotEmpty()
                    )
                }
            }
            linkedVolume?.let { volume ->
                synchronized(this@ApprovalServer) {
                    check(!ended && window == null)
                    volume.checkLive()
                }
            }
            device?.let { check(!registry.blocked(it)) }
        }

        private fun checkActive() {
            check(available())
            checkLive()
        }

        private fun whileLive(action: () -> Unit) {
            check(available())
            synchronized(this@ApprovalServer) {
                checkLive()
                action()
            }
        }

        private fun confirmAccess() {
            val confirmation = confirmAvailable()
            try {
                val remaining = minOf(deadline, dataDeadline) - elapsedRealtime()
                check(remaining > 0 && confirmation.get(minOf(300L, remaining), TimeUnit.MILLISECONDS))
            } finally {
                confirmation.cancel(false)
            }
        }

        private fun checkRelease() {
            confirmAccess()
            checkActive()
        }

        private fun commitWrite(expected: Phase, committed: Phase, signingWindow: TimedWindow? = null) {
            confirmAccess()
            whileLive {
                check(phase == expected && window === signingWindow)
                if (expected == Phase.APPROVING) {
                    val now = elapsedRealtime()
                    transfer?.commit(now)
                    val firstProof = now + ROUND_WINDOW_MS
                    expireAt(if (protocol.permission == Permission.PAIR) minOf(firstProof, deadline) else firstProof)
                }
                phase = committed
            }
        }

        private fun receive(buffer: ControlBuffer, binding: ByteArray) {
            val input = DataInputStream(buffer)
            protocol = PhoneProtocol(input, identity.proofKey, binding, registry)
            val cold = if (protocol.permission.isBackup) {
                buffer.clearConsumed()
                BackupManifest.parse(protocol, identity.rawPin)
            } else null
            val label = registry.label(protocol.clientKey)
            synchronized(this@ApprovalServer) {
                device = label
                if (protocol.permission.needsData || protocol.permission.isGuestOperation || cold != null) {
                    val presence = sessions.single {
                        it.identity === identity && it.link === link && it.isVerifiedPresence() && it.protocol.samePeers(protocol)
                    }
                    if (protocol.permission.volumeFormat != null) {
                        // Setting linkedPresence reserves the slot under this same lock,
                        // even before PENDING. Removing this session releases only its slot.
                        protocol.checkDiskAdmission(sessions.mapNotNull { other ->
                            if (other.linkedPresence !== presence) null
                            else other.protocol.takeIf { it.permission.volumeFormat != null }
                        })
                    }
                    linkedPresence = presence
                    backup = cold
                    if (protocol.permission.opensVolume) {
                        guestVolume = GuestVolume(protocol, presence.protocol, link) { canContinue(presence) }
                    }
                    protocol.guest?.let { manifest ->
                        val volume = sessions.mapNotNull { it.guestVolume }.single { manifest.matches(it.opening) }
                        volume.bind(protocol, presence.protocol, link)
                        linkedVolume = volume
                    }
                }
                checkLive()
            }
            val enrolling = protocol.permission == Permission.PAIR
            val presence = protocol.permission == Permission.PRESENCE
            val known = registry.contains(protocol.clientKey)
            val peer = source.takeUnless { bluetooth }
            if (protocol.permission.isFile) vault = VaultRequest(directory, protocol.permission, protocol.manifest)
            if (protocol.permission.locksOnDenial) check(foregroundReady())
            whileLive {
                if (!presence || pendingName != label) pendingName = null
                val window = invitation
                if (window != null) {
                    check(sessions.size == 1 && window.permits(protocol.permission, known, bluetooth))
                    check(window.accepts(protocol.clientKey, protocol.workspaceId, source))
                    if (presence) clearPairingLocked()
                } else {
                    check(!enrolling && known)
                    if (presence) {
                        if (bluetooth) check(login.admitBluetooth(checkNotNull(link), label))
                        else login.target = null
                    }
                    if (presence) check(sessions.none {
                        it.phase != Phase.HANDSHAKE && it.device == label && it.protocol.permission == Permission.PRESENCE
                    })
                    val registrations = sessions.filter {
                        it.phase != Phase.HANDSHAKE && it.protocol.permission == Permission.PAIR
                    }
                    if (registrations.isNotEmpty()) {
                        val registration = registrations.single()
                        check(PairingWindow.canFinishForPresence(
                            registration.enrollmentSaved, registration.protocol.clientKey,
                            registration.source,
                            protocol.permission, protocol.clientKey, source
                        ))
                        registration.end("登记完成，正在验证 Mac")
                    }
                }
                link?.markValidRequest()
                phase = Phase.PENDING
                val now = elapsedRealtime()
                transfer = TransferApproval.begin(protocol.permission, now)
                expireAt(if (enrolling) checkNotNull(pairing).deadline else now + TransferApproval.WINDOW_MS)
                val resource = linkedVolume?.opening?.let { "${it.permission.volumeFormat} · 卷 ID  ${it.workspace}" }
                    ?: cold?.volumeId ?: protocol.workspace
                request = Request(protocol.code, resource, protocol.permission, label,
                    cold?.description() ?: vault?.description, ::allow, { end("本次授权已取消", byUser = true) }, peer, window?.name,
                    guest = protocol.guest, approvalUntil = transfer?.until)
                val title = when (protocol.permission) {
                    Permission.PRESENCE -> "验证已绑定的 Mac"
                    Permission.PAIR -> if (known) "重新登记 Mac" else "登记新 Mac"
                    Permission.DIAGNOSTIC -> "连接诊断"
                    Permission.CREATE, Permission.CREATE_LOCAL, Permission.CREATE_SESSION -> "创建系统盘"
                    Permission.OPEN, Permission.OPEN_LOCAL, Permission.OPEN_SESSION -> "打开系统盘"
                    Permission.PROTECT -> "加密新文件"
                    Permission.PREVIEW -> "仅预览本次文件"
                    Permission.EXPORT -> "确认导出明文"
                    Permission.IMPORT_TO_GUEST -> "导入文件到虚拟机"
                    Permission.EXPORT_FROM_GUEST -> "从虚拟机导出文件"
                    Permission.ATTACH_USB -> "接入 USB 外设"
                    Permission.SHARE_FOLDER -> "只读共享 Mac 文件夹"
                    Permission.EXPORT_VOLUME -> "导出加密卷备份"
                    Permission.RESTORE_VOLUME -> "从加密备份恢复卷"
                }
                // Publish the admitted presence atomically with target consumption.
                // Only the first completed proof replaces zero with an online time.
                screen = Screen(title, request, if (presence) 0L else null)
            }
            if (presence) allow() else changed()
            while (true) {
                var first = input.readByte()
                val arrived = elapsedRealtime()
                val info = if (first == 'I'.code.toByte()) {
                    whileLive { check(presence && verifiedPresence && request.macInfo == null) }
                    MacInfo.read(input, peer).also { first = input.readByte() }
                } else null
                whileLive {
                    if (first == 'R'.code.toByte()) {
                        val online = sessions.single { it.isVerifiedPresence() }
                        check(window == null && phase == Phase.WAITING && canContinue(online))
                    }
                    val scheduled = deadline - ROUND_WINDOW_MS
                    check(when (phase) {
                        Phase.ALLOW_COMMITTED -> arrived >= scheduled
                        Phase.WAITING -> arrived >= scheduled - EARLY_MARGIN_MS
                        else -> false
                    })
                    phase = Phase.SIGNING
                }
                val challenge = protocol.readChallenge(first, arrived)
                send {
                    val registering = enrolling && challenge.round == 1L
                    if (!registering) check(registry.contains(protocol.clientKey))
                    val timed = window
                    val response = if (timed == null) challenge.response(identity.proof.privateKey)
                        else challenge.response(timed.grants.getValue(protocol))
                    val startData = challenge.round == 1L && protocol.permission.needsData
                    commitWrite(Phase.SIGNING, Phase.PROOF_COMMITTED, timed)
                    if (registering) {
                        var completeHandoff: (() -> Unit)? = null
                        registry.enroll(protocol.clientKey) {
                            confirmAccess()
                            whileLive {
                                check(phase == Phase.PROOF_COMMITTED && acceptsPairing())
                                // Reserve before the registry publishes this Mac. Back can then
                                // cancel the attempt even while the registry commit finishes.
                                if (link != null) {
                                    completeHandoff = enrollmentHandoff.prepare(link, label, firstRegistration = !known)
                                }
                                clearPairingLocked()
                            }
                        }
                        enrollmentSaved = true
                        completeHandoff?.let { whileLive(it) }
                        changed()
                        check(registry.contains(protocol.clientKey))
                        checkActive()
                    }
                    if (startData) whileLive {
                        setDataDeadline(elapsedRealtime() + DATA_WINDOW_MS)
                        dataProtocol = protocol
                    }
                    whileLive { check(phase == Phase.PROOF_COMMITTED && window === timed) }
                    output.write(response)
                    whileLive {
                        check(phase == Phase.PROOF_COMMITTED)
                        if (registering && !known) pendingName = label
                        expireAt(deadline + 2_000)
                        phase = Phase.WAITING
                        if (presence) verifiedPresence = true
                        if (timed == null) protocol.didSendNormalProof(challenge)
                        if (challenge.round == 1L && protocol.permission.isBackup) {
                            checkNotNull(transfer).firstProofDelivered()
                        }
                        if (info != null) request = request.copy(macInfo = info)
                        val startedAt = screen?.startedAt?.takeIf { it > 0L } ?: elapsedRealtime()
                        screen = Screen(if (enrolling) "手机已登记" else "已授权", request, startedAt)
                    }
                    changed()
                }
            }
        }

        fun matches(hash: ByteArray, socket: Socket): Boolean =
            dataProtocol?.let { MessageDigest.isEqual(hash, it.headerHash) } == true &&
                socket.inetAddress == transport.inetAddress && dataTransport == null

        fun attachDataLocked(socket: Socket) {
            dataTransport = socket
            dataProtocol = null
        }

        private fun checkInitialGrantLocked() {
            check(window == null && !workKeySent && (screen?.startedAt ?: 0) > 0)
        }

        private fun workKeyDelivered() {
            whileLive {
                checkInitialGrantLocked()
                setDataDeadline(Long.MAX_VALUE)
                workKeySent = true
            }
            changed()
        }

        private fun checkFinalizeLocked() {
            check(protocol.permission == Permission.CREATE_SESSION && workKeySent)
            check(dataTransport in dataSockets && linkedPresence?.isVerifiedPresence() == true)
            checkLive()
        }

        // End before releasing the volume store. Preserve a transport or proof
        // timeout even if the independent session alarm has not fired yet.
        private inline fun serveDiskUntilClose(serve: () -> Unit) {
            try {
                serve()
            } catch (failure: Throwable) {
                end("磁盘连接已结束", failure = failure)
                throw failure
            }
            end("磁盘连接已结束")
        }

        private fun serveSessionVolume(input: DataInputStream, replies: OutputStream) {
            whileLive { checkInitialGrantLocked() }
            val session = SessionVolumeProtocol(
                protocol.permission, protocol.workspaceId, keyRelease, this@ApprovalServer, ::checkFinalizeLocked
            ) {
                check(registry.contains(protocol.clientKey))
                checkRelease()
            }
            VolumeStore.serveSession(directory, protocol, ::checkActive) { dataKey, commit ->
                serveDiskUntilClose {
                    session.serve(dataKey, commit, input, replies, ::workKeyDelivered) { busy ->
                        setDataDeadline(if (busy) elapsedRealtime() + DATA_WINDOW_MS else Long.MAX_VALUE)
                    }
                }
            }
        }

        fun serveData(input: DataInputStream, replies: OutputStream,
                      binding: ByteArray, timeout: ScheduledFuture<*>) {
            protocol.verifyDataLink(input, binding, registry)
            checkRelease()
            timeout.cancel(false)
            val files = vault
            if (files != null) {
                setDataDeadline(elapsedRealtime() + 30_000)
                checkRelease()
                replies.write(PhoneProtocol.ALLOW.toInt())
                files.serve(input, replies, ::checkActive, ::checkRelease)
                setDataDeadline(Long.MAX_VALUE)
                input.readByte()
                error("File request already consumed")
            }
            val format = checkNotNull(protocol.permission.volumeFormat)
            val id = format.alias(protocol.workspaceId)
            whileLive { check(openVolumes.add(id)) }
            try {
                if (format == VolumeFormat.GA05) return serveSessionVolume(input, replies)
                VolumeStore.serve(directory, protocol, ::checkActive) { pages, dataKey ->
                    serveDiskUntilClose {
                        val blocks = format.protocol(protocol.workspaceId, dataKey, pages, ::checkActive, ::checkRelease, keyRelease)
                        checkRelease()
                        if (format == VolumeFormat.GA04) require(input.available() == 0)
                        replies.write(PhoneProtocol.ALLOW.toInt())
                        whileLive { pageVolumeKey = dataKey }
                        while (true) {
                            setDataDeadline(Long.MAX_VALUE)
                            val operation = input.readUnsignedByte()
                            val arrived = elapsedRealtime()
                            setDataDeadline(arrived + format.requestWindowMs(operation))
                            blocks.exchange(operation, input, replies)
                        }
                    }
                }
            } finally {
                openVolumes.remove(id)
            }
        }

        private fun acceptsPairing() = pairing?.accepts(protocol.clientKey, protocol.workspaceId, source) == true

        private fun allow() {
            synchronized(this@ApprovalServer) {
                if (stopped || ended || phase != Phase.PENDING || registry.blocked(request.device)) return
                phase = Phase.APPROVING
                screen = Screen("等待首次验证", request, 0)
                send {
                    if (protocol.permission == Permission.PAIR) {
                        check(registry.canEnroll(protocol.clientKey))
                        whileLive {
                            check(acceptsPairing())
                        }
                    } else {
                        check(registry.contains(protocol.clientKey))
                    }
                    if (protocol.permission.isBackup) return@send approveBackup()
                    commitWrite(Phase.APPROVING, Phase.ALLOW_COMMITTED)
                    checkLive()
                    output.write(PhoneProtocol.ALLOW.toInt())
                }
            }
            changed()
        }

        private fun approveBackup() {
            val manifest = checkNotNull(backup)
            try {
                VolumeStore.backupReceipt(directory, manifest, identity.proof.privateKey, ::checkRelease) { receipt ->
                    check(registry.contains(protocol.clientKey))
                    commitWrite(Phase.APPROVING, Phase.ALLOW_COMMITTED)
                    checkActive()
                    output.write(receipt)
                }
            } finally {
                protocol.manifest.fill(0)
            }
        }

        private fun send(action: () -> Unit) = writer.execute {
            try {
                checkActive()
                action()
            } catch (failure: Exception) {
                end(if (failure is IOException) "连接已断开" else "授权已中止", failure = failure)
            }
        }
    }
}
