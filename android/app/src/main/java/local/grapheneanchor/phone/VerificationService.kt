package local.grapheneanchor.phone

import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.RouteInfo
import android.net.nsd.NsdManager
import android.os.Binder
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock.elapsedRealtime
import android.os.UserManager
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.FutureTask
import kotlin.concurrent.thread

internal class VerificationService : Service() {
    companion object {
        private const val SERVICE_TYPE = ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
        private const val START_LIMIT_MS = 1_000L
        private const val START_FAILURE = "后台验证未开启。请检查通知权限和系统后台限制后重试。"
        private const val CHANNEL = "timed_verification"
        private const val STOP = "local.grapheneanchor.phone.STOP_VERIFICATION"
        private const val NOTIFICATION = 1
        private const val REVISION = "local.grapheneanchor.phone.NOTIFICATION_REVISION"
        private const val UNTIL = "until"
        private const val REQUIRE_CONTINUE = "require_continue"

        fun notificationsEnabled(context: Context) = runCatching {
            val manager = checkNotNull(context.getSystemService(NotificationManager::class.java))
            manager.areNotificationsEnabled() && !manager.areNotificationsPaused() &&
                manager.getNotificationChannel(CHANNEL)?.importance != NotificationManager.IMPORTANCE_NONE
        }.getOrDefault(false)
    }

    inner class LocalBinder : Binder() {
        val service get() = this@VerificationService
    }

    interface Observer {
        fun focused(): Boolean
        fun changed()
        fun disconnected()
        fun unavailable(reason: String)
    }

    private val power by lazy { checkNotNull(getSystemService(PowerManager::class.java)) }
    private val user by lazy { checkNotNull(getSystemService(UserManager::class.java)) }
    private val keyguard by lazy { checkNotNull(getSystemService(KeyguardManager::class.java)) }
    private val connectivity by lazy { checkNotNull(getSystemService(ConnectivityManager::class.java)) }
    private val restrictions by lazy { getSharedPreferences("verification", MODE_PRIVATE) }
    private val handler = Handler(Looper.getMainLooper())
    private val expire = Runnable { invalidate() }
    private var terminate: PendingIntent? = null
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
    private var watchingNetwork = false
    @Volatile private var visible = false
    @Volatile var server: ApprovalServer? = null
        private set
    val registry by lazy { ClientRegistry(filesDir) }
    var observer: Observer? = null
    @Volatile var lan: Pair<Network, String>? = null
        private set
    var requiresContinue = false
        private set

    private val invalidations = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                STOP -> if (server?.backgroundUntil != null || requested != null) invalidate()
                Intent.ACTION_SCREEN_OFF, Intent.ACTION_SCREEN_ON, Intent.ACTION_USER_PRESENT -> {
                    val active = server
                    if (active?.backgroundUntil == null || requested != null || !available() ||
                        !active.canTimeVerification()) invalidate()
                }
                else -> invalidate()
            }
        }
    }

    private val networkEvents = object : ConnectivityManager.NetworkCallback() {
        override fun onLost(network: Network) = checkNetwork(network)
        override fun onAvailable(network: Network) = checkNetwork()
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = checkNetwork()
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) = checkNetwork()
    }

    override fun onCreate() {
        super.onCreate()
        requiresContinue = restrictions.getBoolean(REQUIRE_CONTINUE, false)
        registerReceiver(invalidations, IntentFilter().apply {
            addAction(STOP)
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
            addAction(Intent.ACTION_USER_BACKGROUND)
        }, RECEIVER_NOT_EXPORTED)
        watchingNetwork = runCatching { connectivity.registerDefaultNetworkCallback(networkEvents) }.isSuccess
    }

    override fun onBind(intent: Intent) = LocalBinder()

    private fun currentUser() = runCatching { user.isUserForeground && user.isUserUnlocked }.getOrDefault(false)

    fun unlocked() = runCatching {
        power.isInteractive && !keyguard.isKeyguardLocked && !keyguard.isDeviceLocked &&
            currentUser()
    }.getOrDefault(false)

    private fun focused() = observer?.focused() == true && unlocked()

    private fun promoted() = runCatching {
        foregroundServiceType == SERVICE_TYPE && notificationsEnabled(this)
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

    private fun available(): Boolean {
        val active = server ?: return false
        val network = lan
        val valid = (network == null || network == currentLan()) && validMode(active)
        if (!valid) mainExecutor.execute { if (server === active) invalidate() }
        return valid
    }

    private fun confirmAvailable() = FutureTask {
        available() && (server?.backgroundUntil != null || focused())
    }.also { mainExecutor.execute(it) }

    fun show(scanToken: String? = null) {
        if (!focused() || requiresContinue) {
            ScanHandoff.discard(scanToken)
            return
        }
        if (scanToken != null && (server != null || lan == null)) {
            ScanHandoff.discard(scanToken)
            return invalidate()
        }
        visible = true
        if (server != null) {
            if (!available()) invalidate()
            return
        }
        if (lan != null && lan != currentLan()) {
            ScanHandoff.discard(scanToken)
            lan = null
            return invalidate()
        }
        val selected = lan
        val pairingLan = selected?.let { (network, address) ->
            PairingLan(network, privateAddress(address), { checkNotNull(getSystemService(NsdManager::class.java)) }) { peer ->
                selected == currentLan() && directlyConnected(network, peer)
            }
        }
        val next = ApprovalServer(filesDir, selected?.second ?: "127.0.0.1", pairingLan, scanToken,
            registry, ::available, ::confirmAvailable) {
            mainExecutor.execute { update() }
        }
        server = next
        next.start()
    }

    private fun directlyConnected(network: Network, peer: InetAddress): Boolean {
        if (peer !is Inet4Address || !peer.isSiteLocalAddress) return false
        val link = connectivity.getLinkProperties(network) ?: return false
        if (link.linkAddresses.any { it.address == peer }) return false
        val routes = link.routes.filter { it.matches(peer) }
        val longest = routes.maxOfOrNull { it.destination.prefixLength } ?: return false
        return longest > 0 && routes.filter { it.destination.prefixLength == longest }.all {
            it.type == RouteInfo.RTN_UNICAST && !it.hasGateway() && it.`interface` == link.interfaceName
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

    fun currentLan(): Pair<Network, String>? = runCatching {
        if (!watchingNetwork) return null
        val network = connectivity.activeNetwork ?: return null
        val caps = connectivity.getNetworkCapabilities(network) ?: return null
        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return null
        val address = connectivity.getLinkProperties(network)?.linkAddresses?.map { it.address }
            ?.singleOrNull { it is Inet4Address && it.isSiteLocalAddress }?.hostAddress ?: return null
        network to address
    }.getOrNull()

    private fun checkNetwork(lost: Network? = null) = mainExecutor.execute {
        val previous = lan ?: return@execute
        if (lost == previous.first || previous != currentLan()) {
            lan = null
            invalidate()
        }
    }

    fun selectNetwork(network: Pair<Network, String>?) {
        disconnect()
        lan = network
    }

    fun revoke(label: String) {
        registry.revoke(label, { server?.invalidateDevice(label) }) {
            mainExecutor.execute { if (focused()) observer?.changed() }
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
            val manager = checkNotNull(getSystemService(NotificationManager::class.java))
            manager.createNotificationChannel(NotificationChannel(CHANNEL, "后台验证倒计时", NotificationManager.IMPORTANCE_LOW))
            check(notificationsEnabled(this))
            val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
            val stop = terminate ?: PendingIntent.getBroadcast(this, 0, Intent(STOP).setPackage(packageName),
                PendingIntent.FLAG_IMMUTABLE)
            terminate = stop
            val icon = Icon.createWithResource(this, android.R.drawable.ic_menu_close_clear_cancel)
            val notification = Notification.Builder(this, CHANNEL)
                .setContentTitle("后台验证倒计时")
                .setContentText(getString(R.string.background_notification))
                .setDeleteIntent(stop)
                .addAction(Notification.Action.Builder(icon, getString(R.string.terminate_verification), stop).build())
                .setSmallIcon(R.drawable.anchor)
                .setVisibility(Notification.VISIBILITY_SECRET)
                .setOngoing(true).setOnlyAlertOnce(true).setLocalOnly(true)
                .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
                .addExtras(Bundle().apply { putInt(REVISION, startId) })
                .setWhen(System.currentTimeMillis() + (until - elapsedRealtime()))
                .setUsesChronometer(true).setChronometerCountDown(true)
                .setContentIntent(open).build()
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
                val notice = item.notification
                item.id == NOTIFICATION && notice.channelId == CHANNEL &&
                    notice.extras?.getInt(REVISION, -1) == startId && notice.`when` == displayUntil &&
                    notice.flags and Notification.FLAG_FOREGROUND_SERVICE != 0 &&
                    notice.actions?.singleOrNull()?.actionIntent == terminate && terminate != null
            }
        }.getOrDefault(false)
        val prepared = pending.prepared
        if (!posted || !promoted() || prepared == null || active.proofInProgress()) {
            handler.postDelayed({ confirmNotification(pending, startId, displayUntil) }, 50L)
            return
        }
        val initial = active.backgroundUntil == null
        if (initial && !restrictions.edit().putBoolean(REQUIRE_CONTINUE, true).commit()) return failedStart()
        if (!focused() || !available() || !promoted() || !holdCpu(pending.until) ||
            !focused() || elapsedRealtime() >= pending.deadline || !active.timeVerification(prepared)) {
            if (initial) restrictions.edit().remove(REQUIRE_CONTINUE).apply()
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
            restrictions.edit().remove(REQUIRE_CONTINUE).apply()
            update()
        }
        finish()
    }

    fun continueVerification() {
        if (!requiresContinue || !focused() || server != null) return
        restrictions.edit().remove(REQUIRE_CONTINUE).apply()
        requiresContinue = false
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
        requested = null
        val held = cpu
        cpu = null
        if (held?.isHeld == true) held.release()
        handler.removeCallbacks(expire)
        terminate?.cancel()
        terminate = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    fun disconnect() {
        visible = false
        backgroundProblem = null
        val previous = server
        server = null
        if (previous?.backgroundUntil != null || cpu != null) requiresContinue = true
        previous?.stop()
        if (requiresContinue || requested != null) stopTimer()
    }

    private fun invalidate() {
        disconnect()
        observer?.disconnected()
    }

    override fun onTimeout(startId: Int, fgsType: Int) = invalidate()
    override fun onTaskRemoved(rootIntent: Intent?) = invalidate()

    override fun onDestroy() {
        observer = null
        disconnect()
        if (watchingNetwork) connectivity.unregisterNetworkCallback(networkEvents)
        unregisterReceiver(invalidations)
        super.onDestroy()
    }
}
