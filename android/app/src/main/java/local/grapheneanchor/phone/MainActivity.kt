package local.grapheneanchor.phone

import android.Manifest
import android.app.Activity
import android.content.ComponentName
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.net.Uri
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
        const val NEARBY = 43
        const val SCAN_CAMERA = 44
    }

    private lateinit var panel: ApprovalView
    private lateinit var navigation: PhoneNavigation
    private var service: VerificationService? = null
    private val server get() = service?.server
    private var bound = false
    private var scanning = false
    private var requestingCamera = false
    private var scanToken: String? = null
    private var resumed = false
    private val aliasWorker = Executors.newSingleThreadExecutor()
    @Volatile private var aliasEpoch = Any()

    private val observer: VerificationService.Observer = object : VerificationService.Observer {
        override fun focused() = resumed && hasWindowFocus() && !scanning
        override fun changed() = refresh()
        override fun disconnected() {
            cancelScan()
            clearPanel()
            refresh()
        }
        override fun registrationRevoked() = notice(getString(R.string.registration_revoked))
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
        runCatching { VerificationService.ensureCountdownChannel(this) }
        navigation = PhoneNavigation(this) { destination -> if (inForeground()) panel.navigate(destination) }
        panel = ApprovalView(this, { server?.selectLogin(it) }, { server?.cancelWaiting(it) == true },
            ::retryConnection, ::manualEnrollment, ::scanMac,
            ::forget, ::lockAll, ::startBackground, { service?.stopCountdown(it) },
            { service?.terminateBackground(it) }, ::continueVerification,
            navigation, ::openSetup, ::accessAlias, ::dismissName)
        setContentView(panel.root)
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
        if (!scanning) cancelScan()
        service?.hide()
        clearPanel()
    }

    private fun dismissName(device: String) {
        if (!inForeground()) return
        server?.dismissName(device)
        render()
    }

    private fun canRequestSettings(): Boolean {
        val runtime = service ?: return false
        return inForeground() && scanToken == null && !runtime.requiresContinue && !runtime.backgroundStarting &&
            runtime.server?.canRequestSettings() != false
    }

    private fun openSetup(action: SetupAction) {
        if (!canRequestSettings()) return
        if (action == SetupAction.NEARBY || action == SetupAction.NEARBY_SETTINGS ||
            action == SetupAction.BLUETOOTH_SETTINGS) {
            if (service?.mode != ConnectionMode.BLUETOOTH) return
            if (action == SetupAction.NEARBY && !VerificationService.bluetoothGranted(this)) {
                if (runCatching { requestPermissions(VerificationService.bluetoothPermissions, NEARBY) }.isSuccess) return
            }
        }
        val permission = Manifest.permission.POST_NOTIFICATIONS
        if (action == SetupAction.NOTIFICATIONS &&
            runCatching { checkSelfPermission(permission) }.getOrNull() == PackageManager.PERMISSION_DENIED) {
            if (!canRequestSettings()) return
            if (runCatching { requestPermissions(arrayOf(permission), NOTIFICATIONS) }.isSuccess) return
        }
        val app = Uri.fromParts("package", packageName, null)
        val details = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, app)
        val intents = when (action) {
            SetupAction.NOTIFICATIONS, SetupAction.NOTIFICATION_SETTINGS,
            SetupAction.LOCK_SCREEN_SETTINGS, SetupAction.COUNTDOWN_SETTINGS, SetupAction.LIVE_UPDATE_SETTINGS -> buildList {
                if (action == SetupAction.LIVE_UPDATE_SETTINGS) {
                    add(Intent(Settings.ACTION_APP_NOTIFICATION_PROMOTION_SETTINGS)
                        .putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
                }
                if (action == SetupAction.LOCK_SCREEN_SETTINGS) {
                    // Some system settings apps have no dedicated lock screen page.
                    add(Intent("android.settings.LOCK_SCREEN_NOTIFICATIONS_SETTINGS").setPackage("com.android.settings"))
                }
                if (action == SetupAction.COUNTDOWN_SETTINGS) {
                    runCatching { VerificationService.ensureCountdownChannel(this@MainActivity) }.getOrNull()?.let {
                        add(Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
                            .putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                            .putExtra(Settings.EXTRA_CHANNEL_ID, it.id))
                    }
                }
                add(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
                add(details)
            }
            SetupAction.BACKGROUND, SetupAction.NEARBY, SetupAction.NEARBY_SETTINGS -> listOf(details)
            SetupAction.PHONE_LOCK -> listOf(PhoneLock.request(this), Intent(Settings.ACTION_SECURITY_SETTINGS))
            SetupAction.BLUETOOTH_SETTINGS -> listOf(Intent(Settings.ACTION_BLUETOOTH_SETTINGS))
            SetupAction.BATTERY -> buildList {
                if (batteryExempt(this@MainActivity) == false) {
                    add(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, app))
                }
                add(details)
                add(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            }
        }
        for (intent in intents) {
            if (!canRequestSettings()) return
            if (runCatching { startActivity(intent) }.isSuccess) return
        }
        notice("无法打开系统设置")
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == NEARBY && service?.mode == ConnectionMode.BLUETOOTH) {
            clearPanel()
            refresh()
        }
        if (requestCode == SCAN_CAMERA && requestingCamera) {
            requestingCamera = false
            if (permissions.singleOrNull() != Manifest.permission.CAMERA ||
                grantResults.singleOrNull() != PackageManager.PERMISSION_GRANTED || !cameraGranted()) {
                cancelScan()
                notice(getString(R.string.scan_camera_permission))
            }
            refresh()
        }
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
        if (scanning && !requestingCamera && scanToken == null && resumed && hasWindowFocus()) {
            if (canContinueScan(runtime)) return launchScanner()
            cancelScan()
        }
        if (!inForeground()) {
            if (server != null || !runtime.unlocked()) leaveForeground()
            return
        }
        if (runtime.requiresContinue) {
            panel.render(emptyList(), null, null, emptyMap(), backgroundExpired = true,
                backgroundProblem = if (runtime.lockFailed) getString(R.string.phone_lock_failed) else null,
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
        val active = runtime.server
        if (!inForeground()) return leaveForeground()
        val devices = runCatching { runtime.registry.devices() }.getOrElse {
            runtime.disconnect()
            panel.locked("设备登记记录不可用，已锁定")
            return
        }
        val snapshot = active?.snapshot()
        val screens = snapshot?.screens.orEmpty()
        navigation.availability(devices.isNotEmpty(), screens.any { it.request != null })
        panel.render(screens, active?.pin, active?.pairing, devices,
            snapshot?.eligible, snapshot?.until, backgroundStarting = runtime.backgroundStarting,
            backgroundProblem = runtime.backgroundProblem, nameDevice = snapshot?.nameDevice,
            connection = runtime.connection, serverTarget = snapshot?.loginTarget)
    }

    private fun retryConnection() {
        val runtime = service ?: return
        if (!inForeground() || scanToken != null) return
        if (runtime.connection.status != ConnectionStatus.FAILED) return refresh()
        if (!runtime.selectMode(runtime.mode)) return notice(getString(R.string.connection_busy))
        clearPanel()
        refresh()
    }

    private fun notice(text: String) = Toast.makeText(this, text, Toast.LENGTH_SHORT).show()

    private fun manualEnrollment(device: String?) {
        val runtime = service ?: return
        val allowed = canRequestSettings() && runCatching {
            runtime.connection.canEnrollManually(device, runtime.registry.devices())
        }.getOrDefault(false)
        if (!allowed) {
            refresh()
            return notice(getString(R.string.enrollment_unavailable))
        }
        val window = PairingWindow.manual()
        runCatching { checkNotNull(runtime.server).enablePairing(window) }.onFailure {
            window.clear()
            if (elapsedRealtime() >= window.deadline) notice("登记已过期，请重新发起绑定")
            else notice("请先结束其他会话，再登记 Mac")
        }
    }

    private fun cancelScan() {
        val cameraOpen = scanToken != null && scanning
        ScanHandoff.discard(scanToken)
        scanToken = null
        requestingCamera = false
        scanning = false
        if (cameraOpen) finishActivity(SCAN_MAC)
    }

    private fun cameraGranted() = checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

    private fun canContinueScan(runtime: VerificationService) =
        runtime.unlocked() && !runtime.requiresContinue && runtime.mode == ConnectionMode.BLUETOOTH &&
            cameraGranted() && VerificationService.bluetoothGranted(this) &&
            runCatching { runtime.registry.devices().isEmpty() }.getOrDefault(false)

    private fun scanMac() {
        val runtime = service ?: return
        val allowed = canRequestSettings() && runCatching {
            runtime.connection.canScan(runtime.registry.devices())
        }.getOrDefault(false)
        if (!allowed) {
            refresh()
            return notice(getString(R.string.enrollment_unavailable))
        }
        scanning = true
        runtime.disconnect()
        clearPanel()
        if (!cameraGranted()) {
            requestingCamera = true
            if (runCatching { requestPermissions(arrayOf(Manifest.permission.CAMERA), SCAN_CAMERA) }.isFailure) {
                cancelScan()
                refresh()
                notice(getString(R.string.scan_camera_permission))
            }
            return
        }
        launchScanner()
    }

    private fun launchScanner() {
        try {
            val token = ScanHandoff.begin()
            scanToken = token
            startActivityForResult(Intent(this, PairingCamera::class.java).putExtra(PairingCamera.TOKEN, token), SCAN_MAC)
        } catch (_: RuntimeException) {
            scanning = false
            cancelScan()
            refresh()
            notice("无法启动相机，请检查相机权限后重试")
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != SCAN_MAC) return
        val wasScanning = scanning
        scanning = false
        val runtime = service ?: return cancelScan()
        if (resultCode != RESULT_OK || !wasScanning || scanToken == null ||
            data?.getStringExtra(PairingCamera.TOKEN) != scanToken) return cancelScan()
        if (!canContinueScan(runtime)) {
            cancelScan()
            return notice(getString(R.string.scan_changed))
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
