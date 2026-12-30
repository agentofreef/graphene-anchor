package local.grapheneanchor.phone

import android.os.SystemClock.elapsedRealtime
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread

private const val ROUND_WINDOW_MS = 1_000L
private const val EARLY_MARGIN_MS = 200L
private const val DATA_WINDOW_MS = 5_000L
private const val MAX_SESSIONS = 6
private val openVolumes = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
private val checksPassed by lazy {
    runCatching {
        VaultRequest.selfCheck()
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
    val macInfo: MacInfo? = null
)

internal data class Screen(val status: String, val request: Request? = null, val startedAt: Long? = null)
internal class SessionGroup
internal data class ApprovalSnapshot(
    val screens: List<Screen>, val eligible: SessionGroup?, val until: Long?, val nameDevice: String?
)

internal class TimedWindow(
    val group: SessionGroup,
    val revision: Long,
    val until: Long,
    val seconds: Int,
    val grants: Map<PhoneProtocol, ContinuationProof>
)

internal class ApprovalServer(
    private val directory: File,
    private val address: String,
    private val lan: PairingLan?,
    private var scanToken: String?,
    private val registry: ClientRegistry,
    private val available: () -> Boolean,
    private val confirmAvailable: () -> Future<Boolean>,
    private val changed: () -> Unit
) {
    private val listener = ServerSocket()
    private val dataListener = ServerSocket()
    private val timer = ScheduledThreadPoolExecutor(2).apply { removeOnCancelPolicy = true }
    private val sessions = linkedSetOf<Session>()
    @Volatile private var group = SessionGroup()
    @Volatile private var window: TimedWindow? = null
    private var revision = 0L
    private var pendingName: String? = null
    private val dataSockets = mutableSetOf<Socket>()
    @Volatile private var stopped = false
    @Volatile private var idle = Screen("正在准备密钥")
    @Volatile var pin: PublicPin? = null
        private set
    private var invitation: PairingWindow? = null
    private var bootstrap: PairingBootstrap? = null
    private var expiry: ScheduledFuture<*>? = null
    private var identity: PhoneIdentity? = null
    val backgroundUntil get() = window?.until
    val pairing: PairingWindow? @Synchronized get() = invitation?.takeIf { !stopped && it.live() }

    @Synchronized fun screens(): List<Screen> = sessions.mapNotNull { it.screen }.ifEmpty { listOf(idle) }

    @Synchronized fun snapshot(): ApprovalSnapshot {
        val name = pendingName?.takeIf { label ->
            !stopped && !registry.blocked(label) && invitation == null && window == null &&
                sessions.all { it.device == label && it.isVerifiedPresence() }
        }
        return ApprovalSnapshot(screens(), group.takeIf { canTimeVerification() }, backgroundUntil, name)
    }

    @Synchronized fun dismissName(device: String) {
        if (pendingName == device) pendingName = null
    }

    @Synchronized fun canTimeVerification(): Boolean {
        val presence = sessions.singleOrNull { it.isVerifiedPresence() } ?: return false
        return !stopped && invitation == null && dataSockets.size == sessions.size - 1 &&
            sessions.all { it.canContinue(presence) }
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
        check(available())
        synchronized(this) {
            check(!stopped && backgroundUntil == null && pin != null && sessions.isEmpty() && invitation == null)
            val remaining = window.deadline - elapsedRealtime()
            check(remaining > 0 && window.live())
            val exchange = if (window.mode == PairingWindow.Mode.MANUAL) null else {
                PairingBootstrap(checkNotNull(lan), window, checkNotNull(identity), timer) {
                    available() && !stopped && confirmAvailable().get(500, TimeUnit.MILLISECONDS)
                }
            }
            pendingName = null
            invitation = window
            bootstrap = exchange
            expiry = timer.schedule({
                failPairing(window, "配对已过期，请重新发起。")
            }, remaining, TimeUnit.MILLISECONDS)
            if (exchange != null) thread(name = "phone-pair") {
                try {
                    exchange.run()
                    changed()
                } catch (_: Exception) {
                    val message = if (window.mode == PairingWindow.Mode.QR)
                        "无法连接 Mac。请检查同一 Wi-Fi 和防火墙，刷新二维码后重扫。"
                    else "连接失败。请确认两端允许本地网络访问，再重新选择「校验码登录」。"
                    failPairing(window, message)
                }
            }
        }
        changed()
    }

    private fun clearPairingLocked() {
        expiry?.cancel(false)
        expiry = null
        invitation?.clear()
        invitation = null
        bootstrap?.close()
        bootstrap = null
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
            listener.reuseAddress = true
            listener.bind(InetSocketAddress(address, 39443))
            dataListener.reuseAddress = true
            dataListener.bind(InetSocketAddress(address, 39444))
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
            thread(name = "phone-data") { listenForData(identity) }
            while (!stopped) {
                val transport = listener.accept()
                val accepting = available()
                val accepted = synchronized(this) {
                    val window = invitation
                    val rejected = window != null && (!window.live() || sessions.isNotEmpty() ||
                        (window.mode != PairingWindow.Mode.MANUAL && window.peer != transport.inetAddress.hostAddress))
                    if (stopped || backgroundUntil != null || sessions.size >= MAX_SESSIONS || !accepting || rejected) {
                        false
                    } else {
                        val session = Session(transport, identity)
                        sessions.add(session)
                        group = SessionGroup()
                        session.start()
                        true
                    }
                }
                if (!accepted) runCatching { transport.close() }
            }
        } catch (failure: Exception) {
            if (!stopped) {
                stop()
                idle = Screen("授权服务不可用，请检查网络并重新开启直连。")
                changed()
            }
        }
    }

    private fun listenForData(identity: PhoneIdentity) {
        try {
            while (!stopped) {
                val socket = dataListener.accept()
                if (!synchronized(this) { !stopped && backgroundUntil == null && dataSockets.size < MAX_SESSIONS && dataSockets.add(socket) }) {
                    socket.close()
                    continue
                }
                thread(name = "phone-data-session") {
                    try {
                        socket.use { routeData(it, identity) }
                    } catch (_: Exception) {
                        runCatching { socket.close() }
                    } finally {
                        synchronized(this) { dataSockets.remove(socket) }
                    }
                }
            }
        } catch (_: Exception) {
            if (!stopped) {
                stop()
                idle = Screen("数据服务不可用")
                changed()
            }
        }
    }

    private fun routeData(socket: Socket, identity: PhoneIdentity) {
        val timeout = timer.schedule({ runCatching { socket.close() } }, DATA_WINDOW_MS, TimeUnit.MILLISECONDS)
        try {
            socket.tcpNoDelay = true
            identity.wrap(socket).use { secure ->
                val binding = identity.binding(secure)
                val input = DataInputStream(secure.inputStream)
                require(ByteArray(4).also(input::readFully).contentEquals("GAD3".toByteArray()))
                val hash = ByteArray(32).also(input::readFully)
                val target = synchronized(this) {
                    check(!stopped && window == null)
                    sessions.singleOrNull { it.matches(hash, socket) }?.also { it.attachDataLocked(socket) }
                } ?: return
                try {
                    target.serveData(input, secure.outputStream, binding, timeout)
                } catch (_: Exception) {
                    target.end("数据连接已结束或校验失败")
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

    fun invalidateDevice(label: String) {
        dismissName(label)
        val affected = synchronized(this) {
            invalidateLocked("该设备的会话已中止") { it.device == label }
        }
        affected.forEach { it.closeConnections() }
        changed()
    }

    fun stop() {
        val (active, unbound) = synchronized(this) {
            if (stopped) return
            stopped = true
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
        runCatching { listener.close() }
        runCatching { dataListener.close() }
        timer.shutdownNow()
    }

    private enum class Phase { HANDSHAKE, PENDING, APPROVING, ALLOW_COMMITTED, WAITING, SIGNING, PROOF_COMMITTED }

    private inner class Session(val transport: Socket, val identity: PhoneIdentity) {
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
        private var vault: VaultRequest? = null
        lateinit var protocol: PhoneProtocol
            private set
        var screen: Screen? = null
            private set
        private var dataTransport: Socket? = null
        private var sessionKey: ByteArray? = null
        private var dataAlarm: ScheduledFuture<*>? = null
        @Volatile private var dataDeadline = Long.MAX_VALUE
        private lateinit var request: Request
        private lateinit var output: OutputStream

        fun isVerifiedPresence() = verifiedPresence && !ended && (screen?.startedAt ?: 0) > 0L

        fun proofInProgress() = phase == Phase.SIGNING || phase == Phase.PROOF_COMMITTED

        fun canContinue(presence: Session): Boolean {
            if ((screen?.startedAt ?: 0) <= 0 || runCatching { checkLive() }.isFailure) return false
            return when (protocol.permission) {
                Permission.PRESENCE -> this === presence && verifiedPresence
                Permission.CREATE, Permission.OPEN -> linkedPresence === presence && sessionKey != null &&
                    dataTransport in dataSockets && protocol.clientKey.contentEquals(presence.protocol.clientKey)
                else -> false
            }
        }

        fun start() {
            expireAt(elapsedRealtime() + 5_000)
            thread(name = "phone-reader") {
                var socket: SSLSocket? = null
                try {
                    transport.tcpNoDelay = true
                    socket = identity.wrap(transport)
                    receive(socket)
                } catch (failure: Exception) {
                    end(if (failure is IOException) "连接已断开" else "验证未通过")
                } finally {
                    runCatching { socket?.close() }
                }
            }
        }

        fun end(reason: String, expectedDeadline: Long? = null, expectedDataDeadline: Long? = null) {
            val affected = synchronized(this@ApprovalServer) {
                if (ended || (expectedDeadline != null && deadline != expectedDeadline)) return
                if (expectedDataDeadline != null && dataDeadline != expectedDataDeadline) return
                val established = phase != Phase.HANDSHAKE && phase != Phase.PENDING
                val closeFiles = established && protocol.permission == Permission.OPEN
                val closeDevice = established && protocol.permission == Permission.PRESENCE
                val status = when {
                    enrollmentSaved -> "手机已登记。请在 Mac 单独完成在线验证。如需撤销，打开「查看 Mac 详情」。"
                    invitation != null -> "$reason。请核对两端身份和网络后重新发起。"
                    else -> reason
                }
                invalidateLocked(status) { candidate ->
                    candidate === this || (closeFiles && candidate.isFileFor(protocol.clientKey)) ||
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
            if (invitation != null) clearPairingLocked()
            sessions.remove(this)
            group = SessionGroup()
            sessionKey?.fill(0)
            sessionKey = null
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
                end("磁盘请求已超时", expectedDataDeadline = until)
            }, until - elapsedRealtime(), TimeUnit.MILLISECONDS)
        }

        private fun checkLive() {
            val now = elapsedRealtime()
            val timed = window
            if (timed != null) check(timed.group === group && protocol in timed.grants)
            check(!stopped && !ended && now < minOf(deadline, dataDeadline, timed?.until ?: Long.MAX_VALUE))
            linkedPresence?.let { check(!it.ended && now < it.deadline) }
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
                    val firstProof = elapsedRealtime() + ROUND_WINDOW_MS
                    expireAt(if (protocol.permission == Permission.PAIR) minOf(firstProof, deadline) else firstProof)
                }
                phase = committed
            }
        }

        private fun receive(socket: SSLSocket) {
            val binding = identity.binding(socket)
            val input = DataInputStream(BufferedInputStream(socket.inputStream))
            output = socket.outputStream
            protocol = PhoneProtocol(input, identity.proofKey, binding, registry)
            val label = registry.label(protocol.clientKey)
            synchronized(this@ApprovalServer) {
                device = label
                if (protocol.permission.needsData) linkedPresence = sessions.single {
                    it.verifiedPresence && it.protocol.clientKey.contentEquals(protocol.clientKey)
                }
                checkLive()
            }
            val enrolling = protocol.permission == Permission.PAIR
            val presence = protocol.permission == Permission.PRESENCE
            val known = registry.contains(protocol.clientKey)
            val source = checkNotNull(transport.inetAddress.hostAddress)
            if (protocol.permission.isFile) vault = VaultRequest(directory, protocol.permission, protocol.manifest)
            whileLive {
                if (!presence || pendingName != label) pendingName = null
                val window = invitation
                if (window != null) {
                    check(sessions.size == 1 && window.permits(protocol.permission, known))
                    check(window.accepts(protocol.clientKey, protocol.workspaceId, source))
                    window.hideCode()
                    if (presence) clearPairingLocked()
                } else {
                    check(!enrolling && known)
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
                            checkNotNull(registration.transport.inetAddress.hostAddress),
                            protocol.permission, protocol.clientKey, source
                        ))
                        registration.end("登记完成，正在验证 Mac")
                    }
                }
                phase = Phase.PENDING
                expireAt(if (enrolling) checkNotNull(pairing).deadline else elapsedRealtime() + 60_000)
                request = Request(protocol.code, protocol.workspace, protocol.permission, label,
                    vault?.description, ::allow, { end("本次授权已取消") }, source, window?.name)
                val title = when (protocol.permission) {
                    Permission.PRESENCE -> "验证已绑定的 Mac"
                    Permission.PAIR -> if (known) "重新确认已登记的 Mac" else "登记新 Mac"
                    Permission.DIAGNOSTIC -> "确认连接诊断"
                    Permission.CREATE -> "确认创建系统盘"
                    Permission.OPEN -> "确认打开系统盘"
                    Permission.PROTECT -> "加密新文件"
                    Permission.PREVIEW -> "仅预览本次文件"
                    Permission.EXPORT -> "确认导出明文"
                }
                if (!presence) screen = Screen(title, request)
            }
            if (presence) allow() else changed()
            while (true) {
                var first = input.readByte()
                val arrived = elapsedRealtime()
                val info = if (first == 'I'.code.toByte()) {
                    whileLive { check(presence && verifiedPresence && request.macInfo == null) }
                    MacInfo.read(input, transport.inetAddress.hostAddress).also { first = input.readByte() }
                } else null
                whileLive {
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
                        registry.enroll(protocol.clientKey) {
                            confirmAccess()
                            whileLive {
                                check(phase == Phase.PROOF_COMMITTED && acceptsPairing())
                                clearPairingLocked()
                            }
                        }
                        enrollmentSaved = true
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
                        if (info != null) request = request.copy(macInfo = info)
                        val startedAt = screen?.startedAt?.takeIf { it > 0L } ?: elapsedRealtime()
                        screen = Screen(if (enrolling) "手机已登记" else "持续授权中", request, startedAt)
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
            check(protocol.permission == Permission.CREATE || protocol.permission == Permission.OPEN)
            val id = java.util.HexFormat.of().formatHex(protocol.workspaceId)
            check(openVolumes.add(id))
            try {
                VolumeStore.serve(directory, protocol, ::checkActive) { pages, dataKey ->
                    try {
                        whileLive { sessionKey = dataKey }
                        val blocks = BlockProtocol(protocol.workspaceId, dataKey, pages, ::checkActive, ::checkRelease)
                        checkRelease()
                        replies.write(PhoneProtocol.ALLOW.toInt())
                        while (true) {
                            setDataDeadline(Long.MAX_VALUE)
                            val operation = input.readUnsignedByte()
                            setDataDeadline(elapsedRealtime() + DATA_WINDOW_MS)
                            blocks.exchange(operation, input, replies)
                        }
                    } finally {
                        end("磁盘连接已结束")
                    }
                }
            } finally {
                openVolumes.remove(id)
            }
        }

        private fun acceptsPairing() = pairing?.accepts(protocol.clientKey, protocol.workspaceId,
            checkNotNull(transport.inetAddress.hostAddress)) == true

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
                    commitWrite(Phase.APPROVING, Phase.ALLOW_COMMITTED)
                    checkLive()
                    output.write(PhoneProtocol.ALLOW.toInt())
                }
            }
            changed()
        }

        private fun send(action: () -> Unit) = writer.execute {
            try {
                checkActive()
                action()
            } catch (failure: Exception) {
                end(if (failure is IOException) "连接已断开" else "授权已中止")
            }
        }
    }
}
