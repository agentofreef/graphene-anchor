package local.grapheneanchor.phone

import android.Manifest
import android.app.KeyguardManager
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Binder
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock.elapsedRealtime
import android.os.UserManager
import java.net.Socket
import java.util.concurrent.FutureTask
import kotlin.concurrent.thread

internal class VerificationService : Service() {
    companion object {
        private const val SERVICE_TYPE = ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
        private const val START_LIMIT_MS = 1_000L
        private const val START_FAILURE = "后台验证未开启。请检查通知权限和系统后台限制后重试。"
        private const val LEGACY_CHANNEL = "timed_verification"
        private const val CHANNEL = "timed_verification_lock"
        private const val NOTIFICATION = 1
        private const val UNTIL = "until"
        private const val REQUIRE_CONTINUE = "require_continue"
        private const val LOCK_FAILED = "phone_lock_failed"

        val bluetoothPermissions get() = arrayOf(
            Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_ADVERTISE
        )

        fun bluetoothGranted(context: Context) = bluetoothPermissions.all {
            context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED
        }

        fun countdownChannel(manager: NotificationManager): NotificationChannel? =
            manager.getNotificationChannel(CHANNEL) ?: manager.getNotificationChannel(LEGACY_CHANNEL)

        fun ensureCountdownChannel(context: Context): NotificationChannel {
            val manager = checkNotNull(context.getSystemService(NotificationManager::class.java))
            val existing = countdownChannel(manager)
            // Android can hide LOW notifications on the lock screen. Channel importance
            // cannot be raised in place. Preserve explicit choices, including blocked channels.
            if (existing != null && (existing.id == CHANNEL || !BackgroundNotice.canUpgrade(existing.importance,
                    existing.hasUserSetImportance(), existing.hasUserSetSound(), existing.lockscreenVisibility))) {
                return existing
            }
            val channel = NotificationChannel(CHANNEL, "后台验证与紧急锁屏", NotificationManager.IMPORTANCE_DEFAULT)
            channel.setSound(null, null)
            channel.enableVibration(false)
            manager.createNotificationChannel(channel)
            return channel
        }

        fun notificationsEnabled(context: Context) = StartupChecks.notificationsAllowed(context) == true
    }

    inner class LocalBinder : Binder() {
        val service get() = this@VerificationService
    }

    interface Observer {
        fun focused(): Boolean
        fun changed()
        fun disconnected()
        fun registrationRevoked()
        fun unavailable(reason: String)
    }

    private val power by lazy { checkNotNull(getSystemService(PowerManager::class.java)) }
    private val user by lazy { checkNotNull(getSystemService(UserManager::class.java)) }
    private val keyguard by lazy { checkNotNull(getSystemService(KeyguardManager::class.java)) }
    private val restrictions by lazy { getSharedPreferences("verification", MODE_PRIVATE) }
    private val handler = Handler(Looper.getMainLooper())
    private val expire = Runnable { invalidate() }
    private var notice: BackgroundNotice? = null
    private val duration by lazy { BackgroundDuration(this) }
    private class Pending(val group: SessionGroup, started: Long, val seconds: Int) {
        val until = started + seconds * 1_000L
        val deadline = started + START_LIMIT_MS
        var prepared: TimedWindow? = null
    }
    @Volatile private var requested: Pending? = null
    @Volatile private var cpu: PowerManager.WakeLock? = null
    val backgroundStarting get() = requested != null
    var backgroundProblem: String? = null
        private set
    @Volatile private var ble: BluetoothLink? = null
    @Volatile private var visible = false
    @Volatile var server: ApprovalServer? = null
        private set
    val registry by lazy { ClientRegistry(filesDir) }
    var observer: Observer? = null
    val mode = ApprovalServer.mode
    private var waitingForScan = false
    private var waiting = ConnectionState(mode, ConnectionStatus.STARTING)
    val connection: ConnectionState
        get() {
            if (server == null) return waiting
            val status = when {
                server?.pin == null -> ConnectionStatus.STARTING
                mode == ConnectionMode.BLUETOOTH && !waitingForScan && ble?.ready != true -> ConnectionStatus.STARTING
                else -> ConnectionStatus.READY
            }
            return ConnectionState(mode, status)
        }
    var requiresContinue = false
        private set
    var lockFailed = false
        private set

    private val invalidations = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                BackgroundNotice.STOP, BackgroundNotice.DISMISS -> {
                    val exit = BackgroundNotice.resolve(intent.action, intent.identifier, notice?.id,
                        server?.backgroundUntil, requested?.until, elapsedRealtime()) ?: return
                    invalidate(lockPhone = exit == BackgroundNotice.Exit.LOCK)
                }
                Intent.ACTION_SCREEN_OFF, Intent.ACTION_SCREEN_ON, Intent.ACTION_USER_PRESENT -> {
                    val active = server
                    if (active?.backgroundUntil == null || requested != null || !available() ||
                        !active.canTimeVerification()) invalidate()
                }
                else -> invalidate()
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        requiresContinue = restrictions.getBoolean(REQUIRE_CONTINUE, false)
        lockFailed = restrictions.getBoolean(LOCK_FAILED, false)
        registerReceiver(invalidations, IntentFilter().apply {
            addAction(BackgroundNotice.STOP)
            addAction(BackgroundNotice.DISMISS)
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
            addAction(Intent.ACTION_USER_BACKGROUND)
        }, RECEIVER_NOT_EXPORTED)
    }

    override fun onBind(intent: Intent) = LocalBinder()

    private fun currentUser() = runCatching { user.isUserForeground && user.isUserUnlocked }.getOrDefault(false)

    fun unlocked() = runCatching {
        power.isInteractive && !keyguard.isKeyguardLocked && !keyguard.isDeviceLocked &&
            currentUser()
    }.getOrDefault(false)

    private fun focused() = observer?.focused() == true && unlocked()

    private fun promoted() = runCatching {
        foregroundServiceType == SERVICE_TYPE && notificationsEnabled(this) && PhoneLock.ready(this)
    }.getOrDefault(false)

    private fun validMode(active: ApprovalServer): Boolean {
        while (server === active) {
            val until = active.backgroundUntil
            val valid = if (until == null) visible && unlocked()
                else currentUser() && cpu?.isHeld == true && promoted() && elapsedRealtime() < until
            if (active.backgroundUntil == until) return valid
        }
        return false
    }

    private fun available(active: ApprovalServer? = server): Boolean {
        if (active == null || server !== active) return false
        // start() consumes ScanHandoff while preparing the identity, before advertising.
        // Only an actually ready link can hand over sockets or confirm a proof.
        val transportValid = when (mode) {
            ConnectionMode.BLUETOOTH -> bluetoothGranted(this) && ble?.failed != true
            ConnectionMode.LOOPBACK -> true
        }
        val valid = transportValid && validMode(active)
        if (!valid) mainExecutor.execute {
            if (server !== active) return@execute
            if (!transportValid) connectionFailed(getString(R.string.ble_failed))
            else invalidate()
        }
        return valid && server === active
    }

    private fun confirmAvailable(active: ApprovalServer) = FutureTask {
        available(active) && (!active.bluetooth || ble?.ready == true) &&
            (active.backgroundUntil != null || focused())
    }.also { mainExecutor.execute(it) }

    private fun bluetoothBlock(): ConnectionStatus? = runCatching {
        when {
            !packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE) -> ConnectionStatus.UNSUPPORTED
            !bluetoothGranted(this) -> ConnectionStatus.NEEDS_PERMISSION
            getSystemService(BluetoothManager::class.java)?.adapter?.isEnabled != true -> ConnectionStatus.BLUETOOTH_OFF
            else -> null
        }
    }.getOrDefault(ConnectionStatus.UNSUPPORTED)

    fun show(scanToken: String? = null) {
        if (!focused() || requiresContinue || waiting.status == ConnectionStatus.FAILED) {
            ScanHandoff.discard(scanToken)
            return
        }
        if (scanToken != null && (server != null || mode != ConnectionMode.BLUETOOTH)) {
            ScanHandoff.discard(scanToken)
            return invalidate()
        }
        visible = true
        val active = server
        if (active != null) {
            available(active)
            return
        }
        if (mode == ConnectionMode.BLUETOOTH) {
            bluetoothBlock()?.let {
                waiting = ConnectionState(mode, it)
                ScanHandoff.discard(scanToken)
                return
            }
        }
        waiting = ConnectionState(mode, ConnectionStatus.STARTING)
        try {
            startServer(scanToken)
        } catch (_: Exception) {
            ScanHandoff.discard(scanToken)
            connectionFailed(getString(R.string.connection_failed))
        }
    }

    private fun startServer(scanToken: String?) {
        lateinit var next: ApprovalServer
        next = ApprovalServer(
            directory = filesDir, scanToken = scanToken, registry = registry,
            available = { available(next) }, confirmAvailable = { confirmAvailable(next) },
            changed = { mainExecutor.execute { if (server === next) serverChanged(next) } }
        )
        server = next
        next.start()
    }

    private fun serverChanged(active: ApprovalServer) {
        if (active.pin == null) return connectionFailed(active.screens().firstOrNull()?.status
            ?: getString(R.string.connection_failed))
        val window = active.pairing
        if (window != null && !window.supportsTransport(active.bluetooth)) {
            return connectionFailed(getString(R.string.scan_changed))
        }
        // Scanning switches to a camera activity and ends the old foreground
        // service. Advertise an unbound phone only after its QR receipt exists,
        // so the Mac cannot cache a stale GATT instance before the scan.
        waitingForScan = active.bluetooth && window == null && active.canRequestSettings() &&
            runCatching { registry.devices().isEmpty() }.getOrElse { return invalidate() }
        if (waitingForScan) {
            val previous = ble
            ble = null
            previous?.transport?.close()
            return update()
        }
        if (active.bluetooth && ble == null) {
            if (active.backgroundUntil != null || !visible || !focused()) return invalidate()
            try {
                val link = BluetoothLink(active)
                ble = link
                link.transport.start()
            } catch (_: Exception) {
                return connectionFailed(getString(R.string.ble_failed))
            }
        }
        update()
    }

    private inner class BluetoothLink(private val active: ApprovalServer) {
        val transport = BleTransport(this@VerificationService, ::metadata, ::accept, active::bleDisconnected,
            ::fail, ::readyChanged)
        @Volatile private var wasReady = false
        @Volatile private var stopped = false
        val failed get() = stopped || (wasReady && !transport.ready)
        val ready get() = !stopped && transport.ready

        // A timed window keeps its established streams only, even when the UI returns.
        private fun accepting() = ble === this && server === active && visible && active.backgroundUntil == null &&
            ready && available(active)

        private fun metadata(psm: Int, nonce: ByteArray): ByteArray? =
            if (accepting()) active.bleMetadata(psm, nonce) else null

        private fun accept(link: BleConnection, data: Boolean, socket: Socket) {
            if (accepting()) active.acceptBle(link, data, socket) else runCatching { socket.close() }
        }

        private fun fail(reason: String) {
            stopped = true
            mainExecutor.execute {
                if (ble === this && server === active) connectionFailed(reason.ifBlank { getString(R.string.ble_failed) })
            }
        }

        private fun readyChanged() {
            if (transport.ready) wasReady = true
            if (failed) return fail(getString(R.string.ble_failed))
            mainExecutor.execute { if (ble === this && server === active) update() }
        }
    }

    fun hide() {
        visible = false
        if (!available()) disconnect()
    }

    private fun update() {
        val active = server ?: return
        if (cpu != null && active.backgroundUntil == null) return invalidate()
        if (active.backgroundUntil != null && (!available() || !active.canTimeVerification())) return invalidate()
        if (visible) observer?.changed()
    }

    private fun connectionFailed(reason: String) {
        disconnect()
        waiting = mode.afterFailure(reason, ::bluetoothBlock)
        observer?.disconnected()
    }

    // Retrying the fixed transport must never change it, even when idle.
    fun selectMode(selected: ConnectionMode): Boolean {
        if (selected != mode || !focused() || requiresContinue || backgroundStarting) return false
        val active = server
        if (active != null) {
            // Serialize the final idle check with ApprovalServer's session admission.
            synchronized(active) {
                if (active.backgroundUntil != null || (active.pin != null && !active.canRequestSettings())) return false
                disconnect()
            }
        } else disconnect()
        waiting = ConnectionState(mode, ConnectionStatus.STARTING)
        return true
    }

    fun revoke(label: String) {
        registry.revoke(label, { server?.invalidateDevice(label) }) { removed ->
            mainExecutor.execute {
                // The first invalidation sees PENDING. Retire the old GATT
                // service once the asynchronous last registration is gone.
                if (removed && server?.bluetooth == true &&
                    runCatching { registry.devices().isEmpty() }.getOrDefault(true)) {
                    disconnect()
                }
                if (!focused()) return@execute
                observer?.changed()
                if (removed) observer?.registrationRevoked()
            }
        }
    }

    fun requestBackground(group: SessionGroup) {
        if (requested != null) {
            observer?.unavailable("正在开启后台验证，请稍候。")
            return
        }
        if (!focused() || !available() || server?.snapshot()?.eligible !== group) {
            backgroundProblem = "会话已变化，请在前台重新确认。"
            observer?.unavailable(checkNotNull(backgroundProblem))
            update()
            return
        }
        if (!PhoneLock.ready(this)) {
            observer?.unavailable(getString(R.string.phone_lock_required))
            return
        }
        val pending = Pending(group, elapsedRealtime(), duration.seconds)
        val active = server ?: return
        requested = pending
        backgroundProblem = null
        handler.postDelayed({
            if (requested === pending) failedStart("未能及时确认后台通知。请保持应用在前台再试。")
        }, START_LIMIT_MS)
        try {
            check(notificationsEnabled(this))
            checkNotNull(startService(Intent(this, VerificationService::class.java).putExtra(UNTIL, pending.until)))
            thread(name = "phone-continuation") {
                val prepared = runCatching {
                    active.prepareWindow(group, pending.until, pending.seconds) {
                        check(requested === pending && server === active && visible && unlocked() &&
                            elapsedRealtime() < pending.deadline)
                    }
                }.getOrNull()
                mainExecutor.execute {
                    if (requested === pending) {
                        if (prepared == null || !focused()) failedStart("未能确认当前会话，请保持解锁后重试。")
                        else pending.prepared = prepared
                    }
                }
            }
            update()
        } catch (_: RuntimeException) {
            failedStart()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val until = intent?.getLongExtra(UNTIL, 0L) ?: 0L
        val pending = requested
        if (pending == null || pending.until != until) {
            if (pending == null && server?.backgroundUntil == null) stopSelf(startId)
            return START_NOT_STICKY
        }
        try {
            check(elapsedRealtime() < pending.deadline && focused() && available())
            val channel = ensureCountdownChannel(this)
            check(notificationsEnabled(this) && PhoneLock.ready(this))
            val controls = notice ?: BackgroundNotice(this, channel.id).also { notice = it }
            val notification = controls.build(this, startId, System.currentTimeMillis() + (until - elapsedRealtime()))
            // An explicit stop can arrive as soon as the first notification is visible.
            if (server?.backgroundUntil == null) check(restrictions.edit().putBoolean(REQUIRE_CONTINUE, true).commit())
            startForeground(NOTIFICATION, notification, SERVICE_TYPE)
            confirmNotification(pending, startId, notification.`when`)
        } catch (_: RuntimeException) {
            failedStart()
        }
        return START_NOT_STICKY
    }

    private fun confirmNotification(pending: Pending, startId: Int, displayUntil: Long) {
        if (requested !== pending) return
        val active = server ?: return failedStart()
        if (elapsedRealtime() >= pending.deadline || !focused() || !available()) return failedStart()
        val posted = runCatching {
            checkNotNull(getSystemService(NotificationManager::class.java)).activeNotifications.any { item ->
                item.id == NOTIFICATION && notice?.matches(item.notification, startId, displayUntil) == true
            }
        }.getOrDefault(false)
        val prepared = pending.prepared
        if (!posted || !promoted() || prepared == null || active.proofInProgress()) {
            handler.postDelayed({ confirmNotification(pending, startId, displayUntil) }, 50L)
            return
        }
        if (!focused() || !available() || !promoted() || !holdCpu(pending.until) ||
            !focused() || elapsedRealtime() >= pending.deadline || !active.timeVerification(prepared)) {
            return failedStart()
        }
        requested = null
        handler.removeCallbacks(expire)
        handler.postDelayed(expire, pending.until - elapsedRealtime())
        update()
    }

    private fun failedStart(reason: String = START_FAILURE) {
        if (server?.backgroundUntil != null) invalidate() else stopTimer()
        backgroundProblem = reason
        observer?.unavailable(reason)
        update()
    }

    fun stopCountdown(group: SessionGroup) {
        val active = server ?: return
        val until = active.backgroundUntil ?: return
        val limit = elapsedRealtime() + START_LIMIT_MS
        fun finish() {
            if (server !== active || requested != null || active.backgroundUntil != until) return
            if (!focused() || !available() || elapsedRealtime() >= limit) return invalidate()
            if (active.proofInProgress()) {
                handler.postDelayed(::finish, 20L)
                return
            }
            if (!active.stopCountdown(group)) return invalidate()
            stopTimer()
            update()
        }
        finish()
    }

    fun continueVerification() {
        if (!requiresContinue || !focused() || server != null) return
        restrictions.edit().remove(REQUIRE_CONTINUE).remove(LOCK_FAILED).apply()
        lockFailed = false
        requiresContinue = false
        waiting = ConnectionState(mode, ConnectionStatus.STARTING)
    }

    private fun holdCpu(until: Long): Boolean = runCatching {
        val remaining = until - elapsedRealtime()
        check(remaining in 1..BackgroundDuration.MAX_SECONDS * 1_000L)
        val next = power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "GrapheneAnchor:TimedVerification")
        next.setReferenceCounted(false)
        next.acquire(remaining)
        val previous = cpu
        cpu = next
        if (previous?.isHeld == true) previous.release()
        next.isHeld
    }.getOrDefault(false)

    private fun stopTimer() {
        if (!requiresContinue) restrictions.edit().remove(REQUIRE_CONTINUE).apply()
        requested = null
        val held = cpu
        cpu = null
        if (held?.isHeld == true) held.release()
        handler.removeCallbacks(expire)
        notice?.cancel()
        notice = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    fun terminateBackground(until: Long) {
        if (server?.backgroundUntil == until && elapsedRealtime() < until) invalidate(lockPhone = true)
    }

    fun disconnect() = disconnect(lockPhone = false)

    private fun disconnect(lockPhone: Boolean) {
        visible = false
        waitingForScan = false
        backgroundProblem = null
        val previous = server
        server = null
        val link = ble
        ble = null
        if (lockPhone || previous?.backgroundUntil != null || cpu != null) requiresContinue = true
        // Revoke locally before asking Android for strong authentication. Never wait
        // for a Bluetooth teardown or the Mac to acknowledge the disconnection.
        try {
            previous?.stop()
        } finally {
            if (lockPhone) {
                lockFailed = !PhoneLock.lockNow(this)
                if (lockFailed) restrictions.edit().putBoolean(LOCK_FAILED, true).apply()
            }
            if (link != null) runCatching { link.transport.close() }
            if (requiresContinue || requested != null) stopTimer()
        }
    }

    private fun invalidate(lockPhone: Boolean = false) {
        disconnect(lockPhone)
        observer?.disconnected()
    }

    override fun onTimeout(startId: Int, fgsType: Int) = invalidate()
    override fun onTaskRemoved(rootIntent: Intent?) = invalidate()

    override fun onDestroy() {
        observer = null
        disconnect()
        unregisterReceiver(invalidations)
        super.onDestroy()
    }
}
