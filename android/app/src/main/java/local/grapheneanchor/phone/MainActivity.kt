package local.grapheneanchor.phone

import android.Manifest
import android.app.Activity
import android.content.ComponentName
import android.content.Intent
import android.content.ServiceConnection
import android.net.Network
import android.os.Bundle
import android.os.IBinder
import android.os.SystemClock.elapsedRealtime
import android.provider.Settings
import android.view.WindowInsetsController
import android.view.WindowManager
import android.widget.Toast
import android.window.OnBackInvokedDispatcher
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private companion object {
        const val SCAN_MAC = 41
        const val NOTIFICATIONS = 42
        const val WIFI_CHANGED = "Wi-Fi 直连已断开或地址已变，请重新开启直连并核对地址"
    }

    private lateinit var panel: ApprovalView
    private lateinit var navigation: PhoneNavigation
    private var service: VerificationService? = null
    private val server get() = service?.server
    private var bound = false
    private var scanningOn: Pair<Network, String>? = null
    private var scanToken: String? = null
    private var resumed = false
    private val aliasWorker = Executors.newSingleThreadExecutor()
    @Volatile private var aliasEpoch = Any()

    private val observer: VerificationService.Observer = object : VerificationService.Observer {
        override fun focused() = resumed && hasWindowFocus() && scanningOn == null
        override fun changed() = refresh()
        override fun disconnected() {
            cancelScan()
            if (panel.showingLan && service?.lan == null && inForeground()) notice(WIFI_CHANGED)
            clearPanel()
            refresh()
        }
        override fun unavailable(reason: String) = notice(reason)
    }

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            val runtime = (binder as VerificationService.LocalBinder).service
            service = runtime
            runtime.observer = observer
            refresh()
        }

        override fun onServiceDisconnected(name: ComponentName) {
            cancelScan()
            service = null
            clearPanel()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setRecentsScreenshotEnabled(false)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE or WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        window.setHideOverlayWindows(true)
        navigation = PhoneNavigation(this) { destination -> if (inForeground()) panel.navigate(destination) }
        panel = ApprovalView(this, ::toggleLan, ::pair, ::scanMac,
            ::forget, ::lockAll, ::startBackground, { service?.stopCountdown(it) }, ::continueVerification,
            navigation::show, ::allowNotifications, ::accessAlias, ::dismissName)
        setContentView(navigation.attach(panel.root))
        onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT) {
            if (!navigation.close() && !panel.back()) {
                if (server?.pairing != null) lockAll() else moveTaskToBack(true)
            }
        }
        val light = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
            WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        window.insetsController?.setSystemBarsAppearance(light, light)
        panel.locked("正在连接授权服务")
        bound = bindService(Intent(this, VerificationService::class.java), connection, BIND_AUTO_CREATE)
        if (!bound) panel.locked("授权服务不可用，已锁定")
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        refresh()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) refresh() else leaveForeground()
    }

    override fun onPause() {
        resumed = false
        leaveForeground()
        super.onPause()
    }

    override fun onDestroy() {
        aliasEpoch = Any()
        aliasWorker.shutdownNow()
        cancelScan()
        service?.let {
            if (it.observer === observer) {
                it.observer = null
                it.hide()
            }
        }
        service = null
        if (bound) unbindService(connection)
        super.onDestroy()
    }

    private fun inForeground(): Boolean = observer.focused() && service?.unlocked() == true

    private fun accessAlias(device: String, edit: String?, done: (Result<String?>) -> Unit) {
        val runtime = service ?: return
        val active = runtime.server ?: return
        if (!inForeground()) return
        val epoch = aliasEpoch
        fun checkActive() {
            check(aliasEpoch === epoch && runtime.server === active && runtime.unlocked())
        }
        aliasWorker.execute {
            val result = runCatching {
                if (edit == null) runtime.registry.readAlias(device, ::checkActive)
                else {
                    runtime.registry.saveAlias(device, edit, ::checkActive)
                    edit.trim().ifEmpty { null }
                }
            }
            mainExecutor.execute {
                if (epoch === aliasEpoch && service === runtime && server === active && inForeground()) done(result)
            }
        }
    }

    private fun leaveForeground() {
        if (scanningOn == null) cancelScan()
        service?.hide()
        clearPanel()
    }

    private fun dismissName(device: String) {
        if (!inForeground()) return
        server?.dismissName(device)
        render()
    }

    private fun allowNotifications(settings: Boolean) {
        if (!inForeground() || server?.screens()?.all { it.request == null } != true) return
        if (!settings) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), NOTIFICATIONS)
            return
        }
        val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
        runCatching { startActivity(intent) }.onFailure { notice("请在系统设置中开启本应用的后台验证倒计时通知。") }
    }

    private fun startBackground(group: SessionGroup) {
        if (!inForeground()) return notice("请返回应用前台，再开启后台验证。")
        if (!VerificationService.notificationsEnabled(this)) {
            return notice("请先结束连接，在「后台验证」开启倒计时通知，再重新验证。")
        }
        service?.requestBackground(group) ?: notice("验证服务已断开，请重新连接。")
    }

    private fun continueVerification() {
        service?.continueVerification()
        refresh()
    }

    private fun refresh() {
        val runtime = service ?: return
        if (!inForeground()) {
            if (server != null || !runtime.unlocked()) leaveForeground()
            return
        }
        if (runtime.requiresContinue) {
            panel.render(emptyList(), null, null, null, emptyMap(), backgroundExpired = true,
                revocationFailed = runtime.registry.revocationFailed())
            return
        }
        val token = scanToken
        scanToken = null
        runtime.show(token)
        render()
    }

    private fun render() {
        val runtime = service ?: return
        val active = runtime.server ?: return
        if (!inForeground()) return leaveForeground()
        val devices = runCatching { runtime.registry.devices() }.getOrElse {
            runtime.disconnect()
            panel.locked("设备登记记录不可用，已锁定")
            return
        }
        val snapshot = active.snapshot()
        navigation.availability(devices.isNotEmpty(), snapshot.screens.any { it.request != null })
        panel.render(snapshot.screens, active.pin, active.pairing, runtime.lan?.second, devices,
            snapshot.eligible, snapshot.until, backgroundStarting = runtime.backgroundStarting,
            backgroundProblem = runtime.backgroundProblem, nameDevice = snapshot.nameDevice)
    }

    private fun toggleLan() {
        val runtime = service ?: return
        if (!inForeground() || server?.pairing != null || server?.screens()?.any { it.request != null } != false) return
        val network = if (runtime.lan == null) runtime.currentLan() ?: return notice("需连接有私网 IPv4 地址的 Wi-Fi") else null
        runtime.selectNetwork(network)
        clearPanel()
        refresh()
    }

    private fun notice(text: String) = Toast.makeText(this, text, Toast.LENGTH_SHORT).show()

    private fun pair(window: PairingWindow) {
        val runtime = service ?: return
        if (!inForeground()) return
        if (window.mode != PairingWindow.Mode.MANUAL && (runtime.lan == null || runtime.lan != runtime.currentLan())) {
            window.clear()
            return notice(WIFI_CHANGED)
        }
        runCatching { checkNotNull(runtime.server).enablePairing(window) }.onFailure {
            window.clear()
            if (elapsedRealtime() >= window.deadline) notice("登记已过期，请重新发起绑定")
            else notice("请先结束其他会话，再登记 Mac")
        }
    }

    private fun cancelScan() {
        ScanHandoff.discard(scanToken)
        scanToken = null
        if (scanningOn == null) return
        scanningOn = null
        finishActivity(SCAN_MAC)
    }

    private fun scanMac() {
        val runtime = service ?: return
        val active = runtime.server ?: return
        if (!inForeground() || scanToken != null || active.pin == null || active.pairing != null ||
            active.backgroundUntil != null || active.screens().any { it.request != null }) return
        val selected = runtime.lan ?: return notice("请先开启 Wi-Fi 直连")
        if (selected != runtime.currentLan()) {
            runtime.selectNetwork(null)
            clearPanel()
            refresh()
            return notice(WIFI_CHANGED)
        }
        scanningOn = selected
        runtime.disconnect()
        clearPanel()
        try {
            val token = ScanHandoff.begin()
            scanToken = token
            startActivityForResult(Intent(this, PairingCamera::class.java).putExtra(PairingCamera.TOKEN, token), SCAN_MAC)
        } catch (_: RuntimeException) {
            scanningOn = null
            cancelScan()
            refresh()
            notice("无法启动相机，请重试或选择「校验码登录」")
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != SCAN_MAC) return
        val selected = scanningOn
        scanningOn = null
        val runtime = service ?: return cancelScan()
        if (resultCode != RESULT_OK || !runtime.unlocked() || scanToken == null ||
            data?.getStringExtra(PairingCamera.TOKEN) != scanToken) return cancelScan()
        if (selected == null || selected !== runtime.lan || selected != runtime.currentLan()) {
            cancelScan()
            return notice("本次扫码已失效，请检查 Wi-Fi 直连和地址后重新扫码")
        }
    }

    private fun forget(label: String) {
        if (!inForeground()) return
        service?.revoke(label)
    }

    private fun lockAll() {
        service?.disconnect()
        clearPanel()
        refresh()
    }

    private fun clearPanel() {
        aliasEpoch = Any()
        panel.locked(if (server?.backgroundUntil == null) "当前未授权" else "正在后台验证")
    }
}
