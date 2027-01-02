package local.grapheneanchor.phone

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.SystemClock.elapsedRealtime
import android.text.InputFilter
import android.text.InputType
import android.text.SpannableString
import android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
import android.text.format.DateUtils
import android.text.style.TtsSpan
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
import android.view.ViewGroup
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.Chronometer
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Space
import android.widget.TextView
import kotlin.math.roundToInt

internal fun LoginWait.title(stacked: Boolean = false): String = when {
    verifying -> "正在核验 Mac 身份"
    !connection.ready -> if (loopback) "正在准备模拟器回环测试" else "正在准备蓝牙"
    loopback -> "模拟器回环测试已就绪，正在等待这台 Mac"
    stacked -> "蓝牙已就绪\n正在等待这台 Mac"
    else -> "蓝牙已就绪，正在等待这台 Mac"
}

/** Active approvals only. Revoking an open volume also locks the Mac, cancelling creation does not. */
internal enum class SessionLock { NONE, HEADER, FOOTER }

internal fun sessionLock(single: Permission?, sessionCount: Int, timed: Boolean) = when {
    timed || sessionCount < 2 -> SessionLock.NONE
    single?.opensVolume == true -> SessionLock.NONE
    single?.createsVolume == true -> SessionLock.FOOTER
    else -> SessionLock.HEADER
}

internal class ApprovalView(
    private val context: Context,
    private val loginTarget: (String?) -> Unit,
    private val cancelWaiting: (String) -> Boolean,
    private val retryConnection: () -> Unit,
    private val manualEnrollment: (String?) -> Unit,
    private val scanMac: () -> Unit,
    private val forget: (String) -> Unit,
    private val lockAll: () -> Unit,
    private val startBackground: (SessionGroup) -> Unit,
    private val stopCountdown: (SessionGroup) -> Unit,
    private val terminateBackground: (Long) -> Unit,
    private val continueVerification: () -> Unit,
    private val navigation: PhoneNavigation,
    private val openSetup: (SetupAction) -> Unit,
    private val accessAlias: (String, String?, (Result<String?>) -> Unit) -> Unit,
    private val dismissName: (String) -> Unit
) {
    private data class State(
        val screens: List<Screen>,
        val pin: PublicPin?,
        val window: PairingWindow?,
        val devices: Map<String, ClientRegistry.Revocation?>,
        val eligible: SessionGroup?,
        val backgroundUntil: Long?,
        val backgroundExpired: Boolean,
        val revocationFailed: Boolean,
        val backgroundStarting: Boolean,
        val backgroundProblem: String?,
        val notificationsEnabled: Boolean,
        val phoneLockReady: Boolean,
        val nameDevice: String?,
        val connection: ConnectionState?
    ) {
        val sessions = screens.filter { it.request != null }
        val approvals = sessions.filter { it.request?.permission != Permission.PRESENCE }
            .sortedWith(compareBy<Screen> { it.startedAt != null }.thenBy { it.request?.guest == null })
        val lockPlacement = sessionLock(approvals.singleOrNull()?.request?.permission, sessions.size, backgroundUntil != null)
        val home = if (connection != null && devices.isEmpty()) PhonePage.BIND else PhonePage.DEVICES
        val pairingBlock = when {
            devices.values.any { it != null } -> R.string.revocation_incomplete
            devices.size > 1 -> R.string.multiple_macs
            else -> null
        }
        val modal = backgroundExpired || connection == null || approvals.isNotEmpty() || window != null || nameDevice != null
        fun destination(requested: PhonePage) = if (modal) home else requested.resolve(
            devices.size, idle = sessions.isEmpty() && pairingBlock == null && !backgroundStarting && backgroundUntil == null
        )
        val canLogin get() = destination(PhonePage.LOGIN) == PhonePage.LOGIN
        val idleStatus = screens.singleOrNull()?.takeIf {
            connection?.ready == true && it.request == null && it.status != "等待 Mac 请求"
        }?.status

        fun presence(device: String): Screen? {
            if (device !in devices || devices[device] != null) return null
            return sessions.singleOrNull {
                it.request?.permission == Permission.PRESENCE && it.request.device == device
            }
        }

        fun macInfo(device: String) = presence(device)?.takeIf { (it.startedAt ?: 0L) > 0L }?.request?.macInfo

        fun changedPresence(previous: State?, device: String): Boolean {
            val prior = previous?.presence(device) ?: return false
            val live = presence(device) ?: return true
            return prior.request?.code != live.request?.code ||
                ((prior.startedAt ?: 0L) > 0L && prior.startedAt != live.startedAt)
        }

        fun canName(device: String, previous: State?): Boolean {
            if (pin == null || window != null || backgroundExpired || backgroundStarting || backgroundUntil != null ||
                device !in devices || devices[device] != null || approvals.isNotEmpty()) return false
            if (sessions.isNotEmpty() && (sessions.size != 1 || presence(device) == null)) return false
            if (previous?.nameDevice != device) return true
            return previous.pin === pin && previous.connection?.mode == connection?.mode && !changedPresence(previous, device)
        }
    }

    private enum class Style { PRIMARY, SECONDARY, PLAIN, DESTRUCTIVE, APPROVE, DECLINE }

    private val Int.dp get() = (this * context.resources.displayMetrics.density).roundToInt()
    private val muted = Color.rgb(82, 82, 82)
    private val border = Color.rgb(228, 228, 228)
    private val danger = Color.rgb(180, 35, 39)
    private val green = context.getColor(R.color.approval_green)
    private var hasToolbar = false
    private val column = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(20.dp, 12.dp, 20.dp, 20.dp)
    }
    private val pageScroll = ScrollView(context).apply {
        isFillViewport = true
        setBackgroundColor(Color.rgb(252, 252, 252))
        addView(column, MATCH_PARENT, WRAP_CONTENT)
        setOnApplyWindowInsetsListener { _, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
            val margin = maxOf(0, (resources.displayMetrics.widthPixels - bars.left - bars.right - 504.dp) / 2)
            val keyboard = insets.getInsets(WindowInsets.Type.ime()).bottom
            setPadding(bars.left + margin, if (hasToolbar) 0 else bars.top, bars.right + margin, maxOf(bars.bottom, keyboard))
            insets
        }
    }

    // Both modal views must stay in the secure Activity window.
    private val content = navigation.attach(pageScroll)
    val root: FrameLayout = object : FrameLayout(context) {
        override fun addFocusables(views: ArrayList<View>, direction: Int, focusableMode: Int) {
            val modal = dialog ?: durationWheel ?: return super.addFocusables(views, direction, focusableMode)
            modal.addFocusables(views, direction, focusableMode)
        }

        // Cancel an in-flight gesture if a request arrives between DOWN and UP.
        private var touchGeneration = 0
        override fun onInterceptTouchEvent(event: MotionEvent): Boolean {
            if (event.actionMasked == MotionEvent.ACTION_DOWN) touchGeneration = dialogGeneration
            return touchGeneration != dialogGeneration || dialog?.isLaidOut == false ||
                super.onInterceptTouchEvent(event)
        }
    }.apply {
        isMotionEventSplittingEnabled = false
        addView(content, MATCH_PARENT, MATCH_PARENT)
    }

    private var current: State? = null
    private val tapDelay = ViewConfiguration.getDoubleTapTimeout().coerceAtLeast(500).toLong()
    private val prompts = ApprovalPrompts(tapDelay)
    private var dialogGeneration = 0
    private var dialog: ApprovalDialog? = null
        set(value) {
            dialogGeneration++
            field = value
        }
    private enum class PromptPage { REQUEST, DETAILS, REVOKE }
    private var promptPage = PromptPage.REQUEST
    private var startupPending = true
    private var notificationsAsked = false
    private var nearbyAsked = false
    private var page = PhonePage.DEVICES
    private var login: LoginWait? = null
        set(value) {
            if (field?.loginTarget != value?.loginTarget) loginTarget(value?.loginTarget)
            field = value
        }
    private var loginContent: LoginContent? = null
    private var detail: String? = null
    private var revocationTarget: String? = null
    private var nameLock: Button? = null
    private var countdown: Chronometer? = null
    private val duration = BackgroundDuration(context)
    private var backgroundActionsReadyAt = 0L
    private var durationWheel: DurationWheel? = null

    fun locked(reason: String) {
        login = null
        if (page == PhonePage.LOGIN) page = PhonePage.DEVICES
        render(listOf(Screen(reason)), null, null, emptyMap())
    }

    fun render(screens: List<Screen>, pin: PublicPin?, window: PairingWindow?,
               devices: Map<String, ClientRegistry.Revocation?>,
               eligible: SessionGroup? = null, backgroundUntil: Long? = null, backgroundExpired: Boolean = false,
               revocationFailed: Boolean = false, backgroundStarting: Boolean = false,
               backgroundProblem: String? = null, nameDevice: String? = null, connection: ConnectionState? = null,
               serverTarget: String? = null) {
        val previousPrompt = prompts.current
        val previousCount = prompts.pendingCount
        val foreground = connection != null && !backgroundExpired
        val pageScreens = prompts.update(if (foreground) screens else emptyList(), elapsedRealtime())
        val prompt = prompts.current
        val snapshot = State(if (foreground) pageScreens else screens, pin, window, devices,
            eligible, backgroundUntil, backgroundExpired, revocationFailed, backgroundStarting, backgroundProblem,
            eligible != null && VerificationService.notificationsEnabled(context),
            foreground && PhoneLock.ready(context), nameDevice, connection)
        val before = current
        // The server suspends eligibility for background mode while a decision
        // is outstanding. Leave that part of the obscured page untouched.
        if (prompt == null || before == null || before.copy(eligible = eligible,
                notificationsEnabled = snapshot.notificationsEnabled) != snapshot) {
            renderPage(snapshot, serverTarget)
        }
        if (prompt == null) {
            closeDialog()
        } else if (dialog == null || previousPrompt !== prompt || before !== current ||
            previousCount != prompts.pendingCount) {
            if (previousPrompt?.request !== prompt.request || previousPrompt?.startedAt != prompt.startedAt ||
                before?.devices != snapshot.devices) promptPage = PromptPage.REQUEST
            showDialog(checkNotNull(current), prompt)
        }
    }

    private fun renderPage(snapshot: State, serverTarget: String?) {
        val pin = snapshot.pin
        val window = snapshot.window
        val devices = snapshot.devices
        val nameDevice = snapshot.nameDevice
        val connection = snapshot.connection
        val previous = current
        val state = if (nameDevice != null && !snapshot.canName(nameDevice, previous)) {
            snapshot.copy(nameDevice = null)
        } else snapshot
        // A live request, expiry or recovery screen always takes priority over setup.
        if (state.devices.isNotEmpty() || state.sessions.isNotEmpty() || state.backgroundExpired || window != null ||
            state.nameDevice != null || state.pairingBlock != null) startupPending = false
        val previousLogin = login
        val nextLogin = previousLogin?.let { prior ->
            page.loginWait(prior.device, devices, root.hasWindowFocus() && !state.modal &&
                !state.backgroundStarting && state.backgroundUntil == null, connection, state.screens)
                ?.takeIf { it.canFollow(prior, serverTarget) }
        }
        if (previous == state && previousLogin == nextLogin) return
        login = nextLogin
        if (page == PhonePage.LOGIN && nextLogin == null) page = state.home
        if (nextLogin?.showSignal == true && loginContent != null && previous?.pin === pin) {
            current = state
            loginContent?.update(nextLogin)
            return
        }
        if (state.nameDevice != null && state.nameDevice == previous?.nameDevice) {
            current = state
            nameLock?.visibility = if (state.sessions.isEmpty()) View.INVISIBLE else View.VISIBLE
            return
        }
        if (previous?.nameDevice != null) {
            context.getSystemService(InputMethodManager::class.java)?.hideSoftInputFromWindow(root.windowToken, 0)
        }
        // Leaving the foreground cancels the selected Mac. Setup can resume after a permission prompt.
        if (nextLogin == null && (connection != null || state.backgroundExpired)) page = state.destination(page)
        detail?.let { device ->
            if (state.nameDevice != null || window != null || pin == null || device !in devices ||
                state.changedPresence(previous, device) || state.approvals != previous?.approvals || state.backgroundExpired) {
                detail = null
            }
        }
        revocationTarget = null
        current = state
        val sameSession = previous != null && previous.nameDevice == null && state.nameDevice == null &&
            previous.pin === pin && previous.approvals == state.approvals &&
            previous.sessions.isNotEmpty() && state.sessions.isNotEmpty()
        draw(state, sameSession)
        if (nameDevice != null && state.nameDevice == null) dismissName(nameDevice)
    }

    fun navigate(page: PhonePage) {
        val state = current ?: return
        if (dialog != null || state.modal || revocationTarget != null || durationWheel != null) return
        startupPending = false
        if (page == PhonePage.LOGIN && login == null) return
        this.page = state.destination(page)
        detail = null
        draw(state)
    }

    fun back(): Boolean {
        val state = current ?: return false
        if (dialog != null) {
            if (promptPage != PromptPage.REQUEST) {
                promptPage = if (promptPage == PromptPage.REVOKE) PromptPage.DETAILS else PromptPage.REQUEST
                prompts.current?.let { showDialog(state, it) }
            }
            return true
        }
        durationWheel?.let {
            it.cancel()
            return true
        }
        when {
            state.nameDevice != null -> {
                dismissName(state.nameDevice)
                return true
            }
            startupPending && state.connection != null -> startupPending = false
            revocationTarget != null -> revocationTarget = null
            detail != null -> detail = null
            page == PhonePage.LOGIN -> {
                val wait = login
                if (wait?.mustLockOnBack(cancelWaiting) == true) {
                    lockAll()
                    return true
                }
                page = state.home
            }
            !state.modal && page != state.home -> page = state.home
            else -> return false
        }
        draw(state)
        return true
    }

    private fun draw(state: State, keepPosition: Boolean = false): Unit = with(column) {
        closeDurationWheel()
        val scroll = if (keepPosition) pageScroll.scrollY else 0
        countdown?.stop()
        countdown = null
        nameLock = null
        removeAllViews()
        val device = detail
        val target = revocationTarget
        loginContent = null
        if (page != PhonePage.LOGIN) login = null
        hasToolbar = !startupPending && !state.modal && page != PhonePage.LOGIN && device == null && target == null
        navigation.show(if (hasToolbar) page else null)
        root.requestApplyInsets()
        when {
            state.backgroundExpired -> {
                heading(context.getString(R.string.background_expired))
                state.backgroundProblem?.let { line(it, 15, danger, 16) }
                if (state.revocationFailed) line(context.getString(R.string.revocation_failed), 15, danger, 16)
                button(context.getString(R.string.continue_verification), Style.PRIMARY, 24, continueVerification)
            }
            state.connection == null -> heading(state.screens.firstOrNull()?.status ?: "当前未授权")
            startupPending -> showStartup(state)
            target != null -> showRevocation(state, target)
            device != null -> showDetail(state, device)
            state.approvals.isNotEmpty() -> showApprovals(state)
            state.window != null && state.pin != null -> showPairing(state.window, state.connection, state.pin)
            state.nameDevice != null -> showNaming(state, state.nameDevice)
            else -> when (page) {
                PhonePage.DEVICES -> showDevices(state)
                PhonePage.LOGIN -> showLogin(state, checkNotNull(login))
                PhonePage.BACKGROUND -> showBackgroundSettings(state)
                PhonePage.BIND -> showBinding(state)
            }
        }
        if (!startupPending && state.pin != null && !state.backgroundExpired && state.window == null && state.nameDevice == null && target == null) {
            if (device == null && (state.modal || page == PhonePage.BACKGROUND || page == PhonePage.DEVICES) &&
                state.eligible != null) showBackground(state, state.eligible)
            if (state.lockPlacement == SessionLock.FOOTER) {
                button("断开 Mac 连接", Style.PLAIN, 12) { sessionAction(state, lockAll) }
            }
        }
        if (scroll == 0) pageScroll.scrollTo(0, 0)
        else pageScroll.post { if (current === state) pageScroll.scrollTo(0, scroll) }
    }

    private fun showLogin(state: State, wait: LoginWait) = with(column) {
        button(context.getString(R.string.back_to_devices), Style.PLAIN, 0) { back() }.layoutParams.width = WRAP_CONTENT
        if (wait.showSignal) {
            loginContent = LoginContent(wait)
        } else {
            heading(if (wait.loopback) "模拟器回环测试不可用" else "蓝牙尚未就绪")
            connectionStatus(state)
            macCard(wait.device)
        }
        line(navigation.appVersion, 14, muted, 16).apply {
            gravity = Gravity.CENTER
            textDirection = View.TEXT_DIRECTION_LTR
        }
    }

    // Keep the identity, accessibility focus and scroll position stable across handshake updates.
    private inner class LoginContent(wait: LoginWait) {
        private val signal = if (wait.loopback) null else BluetoothRipples(context).also {
            column.addView(it, LinearLayout.LayoutParams(MATCH_PARENT, 144.dp).apply { topMargin = 12.dp })
        }
        private val status = column.line("", 22, Color.BLACK, 16).apply {
            gravity = Gravity.CENTER
            setTypeface(null, Typeface.BOLD)
            isAccessibilityHeading = true
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        private val guidance = column.line("", 16, muted, 10).apply { gravity = Gravity.CENTER }

        init {
            update(wait)
            column.macCard(wait.device)
        }

        fun update(wait: LoginWait) {
            signal?.waiting = wait.ripples
            val title = wait.title(stacked = stackRows || context.resources.configuration.screenWidthDp <= 320)
            val hint = when {
                wait.verifying && wait.loopback -> "模拟器回环测试中，请保持此页面打开。"
                wait.verifying -> "请保持手机解锁并留在此页面。"
                wait.connection.ready -> context.getString(R.string.unlock_on_mac)
                else -> "请保持此页面打开，连接就绪后再操作 Mac。"
            }
            if (status.text != title) {
                status.contentDescription = wait.title().takeIf { it != title }
                status.text = title
            }
            if (guidance.text != hint) guidance.text = hint
        }
    }

    private fun LinearLayout.macCard(device: String): LinearLayout = row(20, stacked = true).apply {
        setPadding(18.dp, 18.dp, 18.dp, 16.dp)
        background = GradientDrawable().apply {
            setColor(Color.WHITE)
            setStroke(1.dp, border)
            cornerRadius = 18.dp.toFloat()
        }
        val title = row()
        title.macIcon()
        title.leading().aliasLine(device, "已绑定的 Mac")
        line("Mac ID", 13, muted, 16)
        line(device.chunked(4).joinToString(" "), 17, Color.BLACK, 2).apply {
            typeface = Typeface.MONOSPACE
            textDirection = View.TEXT_DIRECTION_LTR
            privateText()
        }
    }

    private fun showBinding(state: State) = with(column) {
        heading(PhonePage.BIND.title)
        if (state.sessions.isNotEmpty()) {
            button(context.getString(R.string.lock_all), Style.SECONDARY, 20, lockAll)
            return@with
        }
        state.idleStatus?.let { line(it, 15, danger, 14) }
        val connection = checkNotNull(state.connection)
        if (!connection.canScan(state.devices)) connectionStatus(state)
        if (connection.canScan(state.devices)) {
            line(context.getString(R.string.pair_bluetooth), 15)
            button(context.getString(R.string.scan_mac), Style.PRIMARY, 20) {
                if (current === state && page == PhonePage.BIND) scanMac()
            }
        }
        if (connection.canEnrollManually(null, state.devices)) {
            button(context.getString(R.string.manual_enroll), Style.PRIMARY, 20) {
                if (current === state && page == PhonePage.BIND) manualEnrollment(null)
            }
        }
        backgroundSettingsLink()
    }

    private fun pairingCountdown(window: PairingWindow) = with(column) {
        countdown = Chronometer(context).apply {
            isCountDown = true
            base = window.deadline
            format = "本次配对剩余 %s"
            textSize = 14f
            setTextColor(muted)
            addView(this, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = 8.dp })
            start()
        }
    }

    private fun showPairing(window: PairingWindow, connection: ConnectionState, pin: PublicPin) = with(column) {
        heading("等待 Mac 请求登记")
        pairingCountdown(window)
        val transport = if (connection.mode == ConnectionMode.LOOPBACK) R.string.loopback else R.string.bluetooth
        identifier("连接", context.getString(transport))
        if (!connection.ready) line(context.getString(R.string.connection_starting))
        when (window.mode) {
            PairingWindow.Mode.QR -> {
                window.name?.let { identifier("二维码名称", it) }
                window.target?.let { identifier("二维码签名 ID", it) }
            }
            PairingWindow.Mode.MANUAL -> {
                identifier("手机资料 ID", pin.id)
                line(context.getString(R.string.manual_wait))
            }
        }
        button("取消登记", Style.SECONDARY, 18, lockAll)
    }

    private fun showDevices(state: State) = with(column) {
        val online = state.sessions.singleOrNull()?.let {
            it.request?.permission == Permission.PRESENCE && (it.startedAt ?: 0) > 0
        } == true
        if (online) verificationMode(state.backgroundUntil, presenceOnly = true)
        else heading(PhonePage.DEVICES.title)
        state.pairingBlock?.let { line(context.getString(it), 15, danger, 14) }
        state.devices.keys.forEachIndexed { index, device ->
            if (index > 0) divider(16)
            val live = state.presence(device)
            if (online && live?.request != null) {
                showDevice(state, live.request)
                macChecks(state, device)
                row(8, stacked = stackRows).apply {
                    leading().timeLine(R.string.presence_time, checkNotNull(live.startedAt))
                    revocationButton(state, device, space = 0)
                }
                return@forEachIndexed
            }
            if (state.canLogin) {
                macCard(device).apply {
                    if (state.connection?.needsSetup == true) {
                        if (state.connection.mode == ConnectionMode.LOOPBACK) line("模拟器回环测试不可用")
                        connectionStatus(state)
                        detailsButton(state, device, Style.PLAIN, 4)
                        return@apply
                    }
                    line(state.idleStatus ?: context.getString(R.string.disconnected), 14, muted, 6)
                    button(context.getString(R.string.login_this_mac), Style.PRIMARY, 20) {
                        if (current === state && page == PhonePage.DEVICES && detail == null && revocationTarget == null) {
                            login = PhonePage.LOGIN.loginWait(device, state.devices, root.hasWindowFocus(),
                                state.connection, state.screens) ?: return@button
                            navigate(PhonePage.LOGIN)
                        }
                    }.contentDescription = context.getString(R.string.login_device_label, device)
                    detailsButton(state, device, Style.PLAIN, 4)
                }
                return@forEachIndexed
            }
            deviceSummary(state, device)
            actionRow {
                detailsButton(state, device, Style.SECONDARY, 12)
                revocationButton(state, device)
            }
        }
        if (state.sessions.isNotEmpty() && state.eligible == null && state.backgroundUntil == null) {
            if (online) waitingForMac()
            button(if (state.sessions.size == 1) "锁定连接" else "锁定全部会话", Style.SECONDARY, 16, lockAll)
        }
        if (state.canLogin && state.pin != null && !state.phoneLockReady) {
            button("设置紧急锁屏", Style.PLAIN, 12) {
                if (current === state) openSetup(SetupAction.PHONE_LOCK)
            }
        }
    }

    private fun LinearLayout.detailsButton(state: State, device: String, style: Style, space: Int) {
        button(context.getString(R.string.view_mac_details), style, space) {
            if (current === state) {
                detail = device
                draw(state)
            }
        }.contentDescription = context.getString(R.string.view_device_details, device)
    }

    private fun LinearLayout.deviceSummary(state: State, device: String) {
        if (detail == null && state.presence(device)?.startedAt?.let { it > 0 } == true) aliasLine(device)
        identifier("Mac ID", device)
        state.macInfo(device)?.let { info ->
            line(context.getString(R.string.mac_model, info.model), 16, Color.BLACK, 6)
        }
        val startedAt = state.presence(device)?.startedAt
        when (state.devices[device]) {
            ClientRegistry.Revocation.PENDING -> line("正在撤销…", 15)
            ClientRegistry.Revocation.FAILED -> line(context.getString(R.string.revocation_failed), 15, danger)
            null -> when {
                startedAt == null -> line(context.getString(R.string.disconnected), 15)
                startedAt > 0L -> timeLine(R.string.presence_time, startedAt)
                else -> line(context.getString(R.string.waiting), 15)
            }
        }
    }

    private fun LinearLayout.revocationButton(state: State, device: String, space: Int = 12,
                                               onRevoke: (() -> Unit)? = null) {
        if (device !in state.devices || state.devices.any { (id, status) -> id != device && status != null }) return
        val status = state.devices[device]
        if (status == ClientRegistry.Revocation.PENDING) return
        val retry = status == ClientRegistry.Revocation.FAILED
        val label = context.getString(if (retry) R.string.retry_revoke else R.string.revoke_registration)
        button(label, Style.DESTRUCTIVE, space) {
            if (current !== state) return@button
            if (onRevoke != null) onRevoke()
            else if (revocationTarget == null) {
                revocationTarget = device
                draw(state)
            }
        }.contentDescription = context.getString(R.string.revoke_device_label, label, device)
    }

    private fun LinearLayout.showRevocation(state: State, device: String, modal: ApprovalDialog? = null) {
        fun confirming() = current === state && if (modal == null) {
            dialog == null && revocationTarget == device
        } else dialog === modal && promptPage == PromptPage.REVOKE
        heading(context.getString(R.string.revoke_title))
        identifier("Mac ID", device)
        line(context.getString(R.string.revoke_effect), 16, Color.BLACK, 18)
        if (modal != null || state.sessions.any { it.request?.device == device }) {
            line(context.getString(R.string.revoke_live_warning), 15, danger, 12)
        }
        actionRow {
            button(context.getString(R.string.cancel), Style.SECONDARY, 20) { back() }
            button(context.getString(R.string.confirm_revoke), Style.DESTRUCTIVE, 20) {
                if (confirming()) {
                    if (modal == null) revocationTarget = null else promptPage = PromptPage.DETAILS
                    forget(device)
                }
            }.enableAfter(tapDelay) { confirming() }
        }
    }

    private fun showDetail(state: State, device: String) = with(column) {
        val approving = state.approvals.isNotEmpty()
        val otherRevocation = state.devices.any { (id, status) -> id != device && status != null }
        val backLabel = if (approving) R.string.back_to_approval else R.string.back_to_devices
        button(context.getString(backLabel), Style.PLAIN, 0) { back() }.layoutParams.width = WRAP_CONTENT
        heading(context.getString(R.string.mac_details))
        deviceSummary(state, device)
        if (state.presence(device)?.startedAt?.let { it > 0 } == true) macChecks(state, device, compact = false)
        if (otherRevocation) {
            line(context.getString(R.string.revocation_incomplete), 15, danger, 14)
        } else {
            revocationButton(state, device)
            if (state.pin != null && state.devices[device] == null && state.approvals.none { it.startedAt == null }) {
                aliasEditor(device)
            }
            if (state.canLogin) {
                divider(20)
                if (state.connection?.canEnrollManually(device, state.devices) == true) {
                    button(context.getString(R.string.reenroll), Style.PLAIN) {
                        if (current === state && detail == device && revocationTarget == null) manualEnrollment(device)
                    }
                } else {
                    connectionStatus(state)
                }
            }
        }
        macInfoSections(state, device)
    }

    private fun LinearLayout.macInfoSections(state: State, device: String) {
        state.macInfo(device)?.let { info ->
            line(context.getString(R.string.mac_disclaimer), 14, muted, 16)
            info.sections.forEach { (title, entries) ->
                divider(22)
                line(title, 18, Color.BLACK, 16).apply {
                    setTypeface(null, Typeface.BOLD)
                    isAccessibilityHeading = true
                }
                entries.forEach { (label, value) ->
                    line(label, 14, muted, 14)
                    line(value, 16, Color.BLACK, 4)
                }
            }
        }
    }

    private fun TextView.privateText() {
        isSaveEnabled = false
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO
    }

    private fun LinearLayout.aliasLine(device: String, fallback: String? = null) {
        val display = line(fallback.orEmpty(), 17, Color.BLACK, if (fallback == null) 12 else 0).apply {
            privateText()
            setTypeface(null, Typeface.BOLD)
            if (fallback == null) visibility = View.GONE
        }
        accessAlias(device, null) { result ->
            if (display.parent !== this || !display.isAttachedToWindow) return@accessAlias
            result.getOrNull()?.let { alias ->
                display.text = alias
                display.visibility = View.VISIBLE
            }
        }
    }

    private fun showNaming(state: State, device: String) = with(column) {
        val header = row(16, stacked = stackRows)
        header.leading().line("已绑定", 26, Color.BLACK, 0).apply {
            setTypeface(null, Typeface.BOLD)
            isAccessibilityHeading = true
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        nameLock = header.link("锁定连接", lockAll).apply {
            if (state.sessions.isEmpty()) visibility = View.INVISIBLE
        }
        line("Mac ID  $device", 15, muted, 8).apply {
            typeface = Typeface.MONOSPACE
            textDirection = View.TEXT_DIRECTION_LTR
            privateText()
        }
        aliasEditor(device, quick = true)
    }

    private fun LinearLayout.aliasEditor(device: String, quick: Boolean = false) {
        divider(20)
        val label = line(context.getString(R.string.alias_label), 15, Color.BLACK, 16)
        val field = EditText(context).apply {
            id = View.generateViewId()
            label.labelFor = id
            privateText()
            isSingleLine = true
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = EditorInfo.IME_ACTION_DONE or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            filters = arrayOf(InputFilter.LengthFilter(ClientRegistry.ALIAS_LIMIT))
            setHint(R.string.alias_hint)
            setTextColor(Color.BLACK)
            setHintTextColor(muted)
            textSize = 16f
            minHeight = 48.dp
            isLongClickable = false
            isEnabled = false
            filterTouchesWhenObscured = true
        }
        addView(field, MATCH_PARENT, WRAP_CONTENT)
        val help = if (quick) "仅在这部手机上加密保存，不会发送到 Mac。" else context.getString(R.string.alias_help)
        val feedback = line(help, 14, muted, 4).apply {
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        fun active() = field.parent === this && field.isAttachedToWindow && (!quick || current?.nameDevice == device)
        var loaded = false
        val saveLabel = if (quick) "保存" else "保存简称"
        val actions = if (quick) row(8, stacked = stackRows) else this
        if (quick) actions.button("跳过", Style.SECONDARY, 12) {
            if (active()) dismissName(device)
        }
        val save = actions.button(saveLabel, if (quick) Style.PRIMARY else Style.SECONDARY, 12) {}
        fun loadOrSave(edit: String?) {
            field.isEnabled = false
            save.isEnabled = false
            save.alpha = 0.5f
            save.text = if (edit == null) "正在读取…" else "正在保存…"
            fun complete(result: Result<String?>) {
                if (!active()) return
                result.onSuccess { alias ->
                    if (quick && alias != null) {
                        dismissName(device)
                        return
                    }
                    loaded = true
                    if (quick && edit != null) {
                        feedback.setTextColor(danger)
                        feedback.setText(R.string.alias_save_failed)
                    } else {
                        field.setText(alias.orEmpty())
                        feedback.setTextColor(muted)
                        if (edit == null) feedback.text = help
                        else feedback.setText(if (alias == null) R.string.alias_removed else R.string.alias_saved)
                    }
                }.onFailure { failure ->
                    feedback.setTextColor(danger)
                    feedback.setText(when {
                        failure is DeviceAliases.HardwareUnavailable -> R.string.alias_hardware_required
                        edit == null -> R.string.alias_error
                        else -> R.string.alias_save_failed
                    })
                }
                field.isEnabled = loaded
                save.isEnabled = true
                save.alpha = 1f
                save.text = if (loaded) saveLabel else "重新读取"
            }
            if (quick && edit != null) {
                accessAlias(device, null) { existing ->
                    if (!active()) return@accessAlias
                    if (existing.isSuccess && existing.getOrNull() == null) accessAlias(device, edit, ::complete)
                    else complete(existing)
                }
            } else {
                accessAlias(device, edit, ::complete)
            }
        }
        save.setOnClickListener {
            if (dialog != null || !active() || !save.isEnabled) return@setOnClickListener
            val edit = if (loaded) field.text.toString() else null
            if (quick && edit != null && edit.isBlank()) {
                feedback.setTextColor(danger)
                feedback.text = "请输入电脑简称，或点「跳过」。"
                field.requestFocus()
                return@setOnClickListener
            }
            context.getSystemService(InputMethodManager::class.java)?.hideSoftInputFromWindow(field.windowToken, 0)
            loadOrSave(edit)
        }
        field.setOnEditorActionListener { _, action, _ ->
            if (action == EditorInfo.IME_ACTION_DONE && save.isEnabled) save.performClick() else false
        }
        field.addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(view: View) = Unit
            override fun onViewDetachedFromWindow(view: View) { field.text.clear() }
        })
        loadOrSave(null)
    }

    private fun LinearLayout.backgroundSettingsLink() {
        button(context.getString(R.string.background_settings), Style.PLAIN) { navigate(PhonePage.BACKGROUND) }
    }

    private fun LinearLayout.connectionStatus(state: State) {
        val connection = checkNotNull(state.connection)
        val message = when (connection.status) {
            ConnectionStatus.STARTING -> context.getString(R.string.connection_starting)
            ConnectionStatus.UNSUPPORTED -> context.getString(R.string.bluetooth_unsupported)
            ConnectionStatus.BLUETOOTH_OFF -> context.getString(R.string.bluetooth_off)
            ConnectionStatus.NEEDS_PERMISSION -> context.getString(R.string.nearby_help)
            ConnectionStatus.FAILED -> connection.problem ?: context.getString(R.string.connection_failed)
            ConnectionStatus.READY -> context.getString(
                if (connection.mode == ConnectionMode.LOOPBACK) R.string.loopback_ready else R.string.bluetooth_ready
            )
        }
        val color = when {
            connection.ready -> green
            connection.status == ConnectionStatus.FAILED -> danger
            else -> muted
        }
        line(message, 16, color, 16).apply {
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        when (connection.status) {
            ConnectionStatus.NEEDS_PERMISSION -> {
                val request = !nearbyAsked
                button(context.getString(if (request) R.string.nearby_allow else R.string.nearby_settings), Style.PRIMARY) {
                    if (current === state) {
                        nearbyAsked = true
                        openSetup(if (request) SetupAction.NEARBY else SetupAction.NEARBY_SETTINGS)
                    }
                }
            }
            ConnectionStatus.BLUETOOTH_OFF -> button(context.getString(R.string.bluetooth_settings), Style.PRIMARY) {
                if (current === state) openSetup(SetupAction.BLUETOOTH_SETTINGS)
            }
            ConnectionStatus.FAILED -> button(context.getString(R.string.connection_retry), Style.PRIMARY) {
                if (current === state) retryConnection()
            }
            else -> Unit
        }
    }

    private fun LinearLayout.startupChecks(state: State, checks: StartupChecks) {
        val list = DeviceChecksView(context).apply {
            startup(checks, notificationsAsked, showDisplaySettings = !startupPending) { action ->
                if (current === state && isAttachedToWindow && durationWheel == null && dialog == null) {
                    if (action == SetupAction.NOTIFICATIONS) notificationsAsked = true
                    openSetup(action)
                }
            }
        }
        addView(list, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = 20.dp })
    }

    private fun showStartup(state: State) = with(column) {
        val checks = StartupChecks.read(context)
        val complete = checks.readyCount == checks.itemCount
        navigation.addBrand(row(4))
        heading("启动自检")
        line("已就绪  ${checks.readyCount} / ${checks.itemCount}", 16, if (complete) green else muted, 6)
        startupChecks(state, checks)
        actionSpace()
        button(if (complete) "完成" else "继续", Style.PRIMARY, 20) {
            if (current === state && startupPending) {
                startupPending = false
                draw(state)
            }
        }
    }

    private fun showBackgroundSettings(state: State) = with(column) {
        heading(PhonePage.BACKGROUND.title)
        if (state.eligible != null) return@with
        if (state.sessions.isEmpty()) {
            startupChecks(state, StartupChecks.read(context))
        } else {
            waitingForMac()
            button("锁定全部会话", Style.SECONDARY, 16, lockAll)
        }
        durationPicker(state)
    }

    private fun durationLabel(seconds: Int): String =
        if (seconds >= 3_600) context.getString(R.string.duration_hours, seconds / 3_600)
        else context.getString(R.string.duration_minutes, seconds / 60)

    private fun LinearLayout.durationPicker(state: State) {
        val title = context.getString(if (state.backgroundUntil == null) R.string.duration_label else R.string.duration_next)
        val trigger = row(8).apply {
            minimumHeight = 56.dp
            filterTouchesWhenObscured = true
            isFocusable = true
            isEnabled = !state.backgroundStarting
            setBackgroundResource(android.R.drawable.list_selector_background)
        }
        trigger.leading().line(title, 16, Color.BLACK, 0)
        val value = trigger.line(durationLabel(duration.seconds), 16, muted, 0).apply {
            layoutParams = LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT)
        }
        trigger.line(context.getString(R.string.duration_change), 15, green, 0).apply {
            layoutParams = LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply { marginStart = 12.dp }
            setTypeface(null, Typeface.BOLD)
        }
        trigger.contentDescription = context.getString(R.string.duration_accessibility, title, value.text)
        trigger.setOnClickListener {
            if (current !== state || state.backgroundStarting || durationWheel != null || dialog != null) return@setOnClickListener
            val presets = BackgroundDuration.PRESETS_SECONDS
            lateinit var sheet: DurationWheel
            sheet = DurationWheel(context, title, presets.map(::durationLabel), presets.indexOf(duration.seconds)) { index ->
                if (durationWheel !== sheet || current !== state) return@DurationWheel
                closeDurationWheel()
                if (index != null && trigger.isAttachedToWindow && root.hasWindowFocus() && duration.save(presets[index])) {
                    value.text = durationLabel(presets[index])
                    trigger.contentDescription = context.getString(R.string.duration_accessibility, title, value.text)
                }
                if (!trigger.isInTouchMode) trigger.requestFocus()
            }
            durationWheel = sheet
            content.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
            content.descendantFocusability = ViewGroup.FOCUS_BLOCK_DESCENDANTS
            root.addView(sheet, MATCH_PARENT, MATCH_PARENT)
            sheet.focusPicker()
        }
    }

    private fun closeDurationWheel() {
        val sheet = durationWheel ?: return
        durationWheel = null
        backgroundActionsReadyAt = elapsedRealtime() + tapDelay
        root.removeView(sheet)
        content.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
        content.descendantFocusability = ViewGroup.FOCUS_AFTER_DESCENDANTS
    }

    private fun sessionAction(state: State, action: () -> Unit) {
        if (current !== state || dialog != null || durationWheel != null || elapsedRealtime() < backgroundActionsReadyAt) return
        backgroundActionsReadyAt = elapsedRealtime() + tapDelay
        action()
    }

    private fun LinearLayout.waitingForMac() {
        line(context.getString(R.string.waiting_for_mac), 15, muted, 20)
            .accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
    }

    private fun showBackground(state: State, group: SessionGroup) = with(column) {
        fun LinearLayout.sessionButton(label: String, style: Style, click: () -> Unit) {
            button(label, style, 12) { sessionAction(state, click) }
                .enableAfter(backgroundActionsReadyAt - elapsedRealtime()) { current === state }
        }
        divider(20)
        val until = state.backgroundUntil
        if (state.approvals.isEmpty() && page == PhonePage.BACKGROUND) {
            verificationMode(until, presenceOnly = state.sessions.size == 1)
        }
        durationPicker(state)
        val ready = state.notificationsEnabled && state.phoneLockReady && !state.backgroundStarting
        if (until != null && LockScreenNotice.read(context).hidden) {
            line("锁屏通知已隐藏。结束连接后，可在「后台验证」检查锁屏倒计时设置。", 14, muted, 4)
        }
        if (until == null && ready && state.approvals.any { it.request?.permission?.volumeFormat != null }) {
            line(context.getString(R.string.background_disk_warning), 14, muted, 4)
        }
        when {
            state.backgroundStarting -> line(context.getString(R.string.background_starting), 16, Color.BLACK, 8).apply {
                minHeight = 48.dp
                gravity = Gravity.CENTER_VERTICAL
                accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            }
            !state.phoneLockReady -> line(context.getString(R.string.phone_lock_required), 14, muted, 8)
            !state.notificationsEnabled -> line(context.getString(R.string.end_before_settings), 14, muted, 8)
            until == null && BackgroundPower.read(context) == BackgroundPower.RESTRICTED ->
                line(context.getString(R.string.power_warning), 14, danger, 4)
        }
        state.backgroundProblem?.let { problem ->
            line(problem, 14, danger, 8).accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        actionSpace()
        if (until != null) {
            decisionRow {
                sessionButton(context.getString(R.string.terminate_verification), Style.DESTRUCTIVE) {
                    terminateBackground(until)
                }
                if (ready) sessionButton(context.getString(R.string.extend_background), Style.APPROVE) { startBackground(group) }
            }
            if (ready && state.approvals.isEmpty()) {
                sessionButton(context.getString(R.string.stop_countdown), Style.PLAIN) { stopCountdown(group) }
            }
        } else {
            val single = state.approvals.singleOrNull()?.request
            decisionRow {
                if (single != null) sessionButton(revokeLabel(single), Style.DESTRUCTIVE, single.cancel)
                if (ready) sessionButton(context.getString(R.string.allow_background), Style.APPROVE) { startBackground(group) }
            }
            if (state.approvals.isEmpty() || state.sessions.size == 1) {
                val label = if (state.sessions.size > 1) context.getString(R.string.lock_all) else "锁定连接"
                sessionButton(label, Style.PLAIN, lockAll)
            }
        }
    }

    private fun Button.enableAfter(delay: Long, stillCurrent: () -> Boolean) {
        if (delay <= 0) return
        isEnabled = false
        alpha = 0.5f
        postDelayed({
            if (isAttachedToWindow && stillCurrent()) {
                isEnabled = true
                alpha = 1f
            }
        }, delay)
    }

    private fun LinearLayout.actionRow(content: LinearLayout.() -> Unit) {
        row(stacked = stackRows).apply {
            gravity = Gravity.TOP
            content()
        }
    }

    // Short requests put the actions at thumb height. Long manifests scroll in full first.
    private fun LinearLayout.actionSpace() {
        addView(Space(context), LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))
    }

    private fun LinearLayout.decisionRow(content: LinearLayout.() -> Unit) {
        row().apply {
            gravity = Gravity.TOP
            isBaselineAligned = false
            content()
            for (i in 0 until childCount) getChildAt(i).layoutParams.height = MATCH_PARENT
        }
    }

    private val stackRows: Boolean
        get() = context.resources.configuration.run { screenWidthDp < 320 || fontScale > 1.25f }

    private fun LinearLayout.row(space: Int = 0, stacked: Boolean = false): LinearLayout {
        val row = LinearLayout(context).apply {
            orientation = if (stacked) LinearLayout.VERTICAL else LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        addView(row, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = space.dp })
        return row
    }

    private fun LinearLayout.leading(): LinearLayout {
        val body = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }
        val horizontal = orientation == LinearLayout.HORIZONTAL
        addView(body, LinearLayout.LayoutParams(if (horizontal) 0 else MATCH_PARENT, WRAP_CONTENT,
            if (horizontal) 1f else 0f))
        return body
    }

    private fun LinearLayout.link(label: String, click: () -> Unit): Button =
        button(label, Style.PLAIN, 0, click).apply {
            layoutParams = LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply { gravity = Gravity.END }
            minimumWidth = 48.dp
            setPadding(8.dp, 8.dp, 8.dp, 8.dp)
        }

    private fun LinearLayout.macIcon() {
        addView(ImageView(context).apply {
            setImageResource(R.drawable.mac_laptop)
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.rgb(241, 241, 241))
            }
            setPadding(10.dp, 10.dp, 10.dp, 10.dp)
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }, LinearLayout.LayoutParams(46.dp, 46.dp).apply { marginEnd = 12.dp })
    }

    private fun LinearLayout.showDevice(state: State, request: Request, onDetails: (() -> Unit)? = null) {
        val device = request.device
        val registered = device in state.devices && state.devices[device] == null
        val top = row(12).apply { minimumHeight = 68.dp }
        top.macIcon()
        val name = top.leading()
        if (registered && (state.presence(device)?.startedAt ?: 0L) > 0L) {
            name.aliasLine(device, "已绑定的 Mac")
        } else {
            name.line("Mac", 17, Color.BLACK, 0).setTypeface(null, Typeface.BOLD)
        }
        name.line("Mac ID  $device", 13, muted, 3).apply {
            typeface = Typeface.MONOSPACE
            textDirection = View.TEXT_DIRECTION_LTR
        }
        if (registered) {
            top.addView(ImageView(context).apply {
                setImageResource(R.drawable.details_chevron)
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }, 24.dp, 24.dp)
            top.setBackgroundResource(android.R.drawable.list_selector_background)
            top.contentDescription = context.getString(R.string.view_device_details, device)
            top.filterTouchesWhenObscured = true
            top.isFocusable = true
            top.setOnClickListener {
                if (current !== state || durationWheel != null) return@setOnClickListener
                if (onDetails != null) onDetails()
                else if (dialog == null) {
                    detail = device
                    draw(state)
                }
            }
        }
    }

    private fun LinearLayout.dataRow(label: String, value: CharSequence, code: Boolean = false) {
        val group = row(12, stacked = stackRows)
        group.leading().line(label, 14, muted, 0)
        group.line(value, if (code) 20 else 15, Color.BLACK, if (stackRows) 4 else 0).apply {
            if (!stackRows) layoutParams = LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT)
            typeface = Typeface.create(Typeface.MONOSPACE, if (code) Typeface.BOLD else Typeface.NORMAL)
            textDirection = View.TEXT_DIRECTION_LTR
            if (code) privateText()
        }
    }

    private fun LinearLayout.macChecks(state: State, device: String, compact: Boolean = true) {
        val report = state.macInfo(device)?.security ?: MacSecurity.from(emptyMap())
        addView(DeviceChecksView(context).apply { security(report, compact) },
            LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = 10.dp })
    }

    private fun LinearLayout.verificationMode(until: Long?, presenceOnly: Boolean = false) {
        val timed = until != null
        val icon = if (timed) R.drawable.verification_timed else R.drawable.verification_online
        val mode = if (timed) "限时后台验证" else if (presenceOnly) "持续在线验证" else "持续在线授权"
        val tint = if (timed) context.getColor(R.color.timer_blue) else green
        addView(ImageView(context).apply {
            setImageResource(icon)
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }, LinearLayout.LayoutParams(76.dp, 76.dp).apply { gravity = Gravity.CENTER_HORIZONTAL })
        line(mode, if (timed) 16 else 22, tint, 6).apply {
            gravity = Gravity.CENTER
            setTypeface(null, Typeface.BOLD)
            isAccessibilityHeading = true
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        if (until != null) timeLine(R.string.background_remaining, until, countDown = true)
    }

    private fun showApprovals(state: State) = with(column) {
        val single = state.approvals.singleOrNull()
        val active = single?.takeIf { (it.startedAt ?: 0) > 0 && it.request?.permission?.volumeFormat != null }
        val title = single?.status ?: "授权"
        val bar = row(stacked = stackRows && state.sessions.size > 1)
        if (active != null) {
            navigation.addBrand(bar, heading = true)
        } else {
            bar.leading().line(title, 24, Color.BLACK, 0).apply {
                setTypeface(null, Typeface.BOLD)
                isAccessibilityHeading = true
                accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            }
        }
        if (state.lockPlacement == SessionLock.HEADER) {
            bar.link(context.getString(R.string.lock_all)) { sessionAction(state, lockAll) }
        } else if (state.backgroundUntil != null && state.eligible != null && !state.backgroundStarting && state.notificationsEnabled) {
            bar.link(context.getString(R.string.stop_countdown)) {
                sessionAction(state) { stopCountdown(state.eligible) }
            }
        }
        if (active != null || state.eligible != null) verificationMode(state.backgroundUntil)
        state.approvals.forEachIndexed { index, screen ->
            val request = checkNotNull(screen.request)
            if (index > 0) divider(24)
            showActive(state, request, checkNotNull(screen.startedAt))
        }
    }

    private fun LinearLayout.showActive(state: State, request: Request, started: Long) {
        val kind = when (request.permission) {
            Permission.CREATE, Permission.CREATE_LOCAL, Permission.CREATE_SESSION -> "创建系统盘"
            Permission.OPEN, Permission.OPEN_LOCAL, Permission.OPEN_SESSION -> "读写系统盘"
            Permission.DIAGNOSTIC -> "连接诊断"
            Permission.PROTECT -> "加密保存文件"
            Permission.PREVIEW -> "预览文件"
            Permission.EXPORT -> "导出明文"
            Permission.IMPORT_TO_GUEST -> "导入文件到虚拟机"
            Permission.EXPORT_FROM_GUEST -> "从虚拟机导出文件"
            Permission.ATTACH_USB -> "已授权 USB 外设"
            Permission.SHARE_FOLDER -> "正在只读共享文件夹"
            Permission.EXPORT_VOLUME -> "导出加密卷备份"
            Permission.RESTORE_VOLUME -> "从加密备份恢复卷"
            Permission.PAIR, Permission.PRESENCE -> return
        }
        showDevice(state, request)
        if (state.approvals.firstOrNull { (it.startedAt ?: 0) > 0 && it.request?.device == request.device }?.request === request) {
            macChecks(state, request.device)
        }
        val scope = row(16, stacked = stackRows)
        scope.leading().line(kind, 18, Color.BLACK, 0).setTypeface(null, Typeface.BOLD)
        scope.timeLine(R.string.active_time, started)
        when {
            request.permission.isBackup -> backupDetails(request)
            request.guest != null -> guestDetails(request, request.guest)
            request.permission.volumeFormat != null -> {
                dataRow("${request.permission.volumeFormat} · 卷 ID", request.workspace)
            }
            request.permission == Permission.DIAGNOSTIC -> dataRow("诊断 ID", request.workspace)
            else -> line(checkNotNull(request.details), 15, muted, 8).privateText()
        }
        verification(request.code, compact = true)
        if (request.permission.volumeFormat != null && state.approvals.size == 1 &&
            state.eligible == null && state.backgroundUntil == null) {
            waitingForMac()
        }
        if (state.backgroundUntil == null && (state.eligible == null || state.approvals.size > 1)) {
            button(revokeLabel(request), Style.DESTRUCTIVE, 16, request.cancel)
        }
    }

    private fun revokeLabel(request: Request) =
        if (request.permission.locksOnDenial || request.permission.opensVolume) "撤销并锁定工作区"
        else context.getString(R.string.revoke)

    private fun LinearLayout.backupDetails(request: Request) {
        line("GA05 · 卷 ID", 14, muted, 12)
        line(request.workspace, 14, Color.BLACK, 4).apply {
            privateText()
            typeface = Typeface.MONOSPACE
            textDirection = View.TEXT_DIRECTION_LTR
        }
        line(checkNotNull(request.details), 15, Color.BLACK, 12).apply {
            privateText()
            textDirection = View.TEXT_DIRECTION_LTR
        }
        line("本次批准不会打开系统盘或发送工作密钥。启动仍需单独批准。", 15, muted, 8)
    }

    private fun LinearLayout.guestDetails(request: Request, manifest: GuestManifest) {
        line(request.workspace, 14, muted, 12).apply {
            privateText()
            typeface = Typeface.MONOSPACE
            textDirection = View.TEXT_DIRECTION_LTR
        }
        if (request.permission == Permission.ATTACH_USB) {
            val device = manifest.items.single()
            line("USB 外设 → ${device.destination}", 17, Color.BLACK, 10).setTypeface(null, Typeface.BOLD)
            line("\u2068${device.source}\u2069", 16, Color.BLACK, 6).privateText()
            line("仅限这台非存储外设。U 盘和移动硬盘须逐批审批文件。", 14, muted, 6)
            return
        }
        if (request.permission == Permission.SHARE_FOLDER) {
            line("仅本次会话 · 虚拟机只读", 17, Color.BLACK, 10).setTypeface(null, Typeface.BOLD)
            guestPaths("Mac", "虚拟机", manifest.items.single())
            line("连接期间，虚拟机可见该文件夹内的所有文件（含隐藏文件）。Mac 上新增或修改的文件自动可见。", 15, Color.BLACK, 10)
            line("断开连接、锁屏或切到后台即停止共享。已复制的文件无法撤回。", 14, muted, 6)
            return
        }
        val importing = request.permission == Permission.IMPORT_TO_GUEST
        val from = if (importing) "Mac" else "虚拟机"
        val to = if (importing) "虚拟机" else "Mac"
        line("$from → $to  ·  ${manifest.items.size} 个文件", 17, Color.BLACK, 10).setTypeface(null, Typeface.BOLD)
        if (manifest.items.size > 1) line("合计 ${manifest.totalSize} 字节", 14, muted, 3).privateText()
        manifest.items.forEachIndexed { index, item ->
            val name = item.source.substringAfterLast('/')
            line("${index + 1}. \u2068$name\u2069  ·  ${item.size} 字节", 16, Color.BLACK, 12).apply {
                privateText()
                setTypeface(null, Typeface.BOLD)
            }
            guestPaths(from, to, item)
        }
        line("仅限本批文件。已交付的副本无法撤回。", 14, muted, 10)
    }

    private fun LinearLayout.guestPaths(from: String, to: String, item: GuestManifest.Item) {
        line("$from  \u2066${item.source}\u2069\n$to  \u2066${item.destination}\u2069", 15, muted, 4).apply {
            privateText()
            textDirection = View.TEXT_DIRECTION_LTR
        }
    }

    private fun LinearLayout.verification(raw: String, compact: Boolean = false): Boolean {
        if (raw.length != 8 || !raw.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            line("核对码无效，请拒绝请求。", 16, danger, 12)
            return false
        }
        val upper = raw.uppercase()
        val value = SpannableString(upper.take(4) + " " + upper.takeLast(4)).apply {
            setSpan(TtsSpan.VerbatimBuilder(upper).build(), 0, length, SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        val label = context.getString(R.string.verification_code)
        if (compact) {
            dataRow(label, value, code = true)
            return true
        }
        val group = row(24, stacked = true).apply {
            setPadding(16.dp, 20.dp, 16.dp, 20.dp)
            background = GradientDrawable().apply {
                cornerRadius = 18.dp.toFloat()
                setColor(Color.rgb(244, 244, 244))
            }
        }
        group.line(label, 14, muted, 0).gravity = Gravity.CENTER
        group.line(value, 34, Color.BLACK, 4).apply {
            privateText()
            gravity = Gravity.CENTER
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            textDirection = View.TEXT_DIRECTION_LTR
            maxLines = 1
            setAutoSizeTextTypeUniformWithConfiguration(16, 34, 1, TypedValue.COMPLEX_UNIT_SP)
        }
        return true
    }

    private fun closeDialog() {
        val previous = dialog ?: return
        dialog = null
        promptPage = PromptPage.REQUEST
        backgroundActionsReadyAt = elapsedRealtime() + tapDelay
        root.removeView(previous)
        content.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
        content.descendantFocusability = ViewGroup.FOCUS_AFTER_DESCENDANTS
    }

    private fun showDialog(state: State, screen: Screen) {
        closeDurationWheel()
        content.cancelPendingInputEvents()
        navigation.close()
        context.getSystemService(InputMethodManager::class.java)?.hideSoftInputFromWindow(root.windowToken, 0)
        dialog?.let { root.removeView(it) }
        val title = when (promptPage) {
            PromptPage.REQUEST -> screen.status
            PromptPage.DETAILS -> context.getString(R.string.mac_details)
            PromptPage.REVOKE -> context.getString(R.string.revoke_title)
        }
        val modal = ApprovalDialog(context, title)
        dialog = modal
        content.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        content.descendantFocusability = ViewGroup.FOCUS_BLOCK_DESCENDANTS
        val request = checkNotNull(screen.request)
        with(modal.body) {
            if (promptPage == PromptPage.REVOKE) {
                showRevocation(state, request.device, modal)
            } else if (promptPage == PromptPage.DETAILS) {
                button(context.getString(R.string.back_to_approval), Style.PLAIN, 0) {
                    if (dialog === modal) back()
                }.layoutParams.width = WRAP_CONTENT
                heading(title)
                deviceSummary(state, request.device)
                if ((state.presence(request.device)?.startedAt ?: 0L) > 0L) {
                    macChecks(state, request.device, compact = false)
                }
                revocationButton(state, request.device) {
                    if (dialog === modal) {
                        promptPage = PromptPage.REVOKE
                        showDialog(state, screen)
                    }
                }
                macInfoSections(state, request.device)
            } else {
                val bar = row(stacked = stackRows)
                bar.leading().line(title, 21, Color.BLACK, 0).apply {
                    setTypeface(null, Typeface.BOLD)
                    isAccessibilityHeading = true
                }
                if (request.permission != Permission.PAIR) {
                    bar.link(context.getString(R.string.lock_all)) {
                        if (dialog === modal) lockAll()
                    }
                }
                if (prompts.pendingCount > 1) line("另有 ${prompts.pendingCount - 1} 项待确认", 14, muted, 4)
                showRequest(state, screen, request, modal)
            }
        }
        root.addView(modal, MATCH_PARENT, MATCH_PARENT)
        modal.focusContent()
    }

    private fun LinearLayout.showRequest(state: State, screen: Screen, request: Request, modal: ApprovalDialog) {
        val startedAt = screen.startedAt
        val action = when (request.permission) {
            Permission.PRESENCE -> return
            Permission.PAIR -> "登记设备"
            Permission.DIAGNOSTIC -> "允许诊断"
            Permission.CREATE, Permission.CREATE_LOCAL, Permission.CREATE_SESSION,
            Permission.OPEN, Permission.OPEN_LOCAL, Permission.OPEN_SESSION -> context.getString(R.string.approve)
            Permission.PROTECT -> "加密保存"
            Permission.PREVIEW -> "允许预览"
            Permission.EXPORT -> "本次导出"
            Permission.IMPORT_TO_GUEST -> "允许导入"
            Permission.EXPORT_FROM_GUEST -> "允许导出"
            Permission.ATTACH_USB -> "允许接入"
            Permission.SHARE_FOLDER -> "本次只读共享"
            Permission.EXPORT_VOLUME -> "允许本次备份"
            Permission.RESTORE_VOLUME -> "允许本次恢复"
        }
        if (startedAt == null && request.approvalUntil != null) {
            row(8, stacked = stackRows).apply {
                leading().line("拒绝或超时将锁定工作区", 14, danger, 0)
                timeLine(R.string.background_remaining, request.approvalUntil, countDown = true, compact = true)
            }
        }
        if (request.permission == Permission.PAIR) {
            state.window?.let { timeLine(R.string.background_remaining, it.deadline, countDown = true, compact = true) }
            request.qrName?.let { identifier("二维码名称", it) }
            if (state.connection?.mode == ConnectionMode.BLUETOOTH) identifier("连接", context.getString(R.string.bluetooth))
            else request.source?.let { identifier("连接来源 IP", it) }
            identifier("Mac 签名 ID", request.device)
        } else {
            showDevice(state, request) {
                if (dialog === modal) {
                    promptPage = PromptPage.DETAILS
                    showDialog(state, screen)
                }
            }
        }
        divider(16)
        val format = request.permission.volumeFormat
        when {
            request.permission.isBackup -> backupDetails(request)
            request.guest != null -> guestDetails(request, request.guest)
            request.permission.isFile -> line(checkNotNull(request.details), 16, Color.BLACK, 12).privateText()
            request.permission == Permission.DIAGNOSTIC -> dataRow("诊断 ID", request.workspace)
            format != null -> {
                dataRow("卷 ID", request.workspace)
                val scope = when (format) {
                    VolumeFormat.GA02 -> R.string.volume_phone
                    VolumeFormat.GA04 -> R.string.volume_pages
                    VolumeFormat.GA05 -> R.string.volume_session
                }
                line(context.getString(scope), 15, muted, 8)
            }
        }
        fun decide(allow: Boolean) {
            if (dialog !== modal || !modal.isAttachedToWindow || !root.hasWindowFocus()) return
            if (allow && request.permission == Permission.PAIR && state.window?.live() != true) return
            if (!prompts.decide(screen, allow, elapsedRealtime())) return
            backgroundActionsReadyAt = elapsedRealtime() + tapDelay
            if (allow) request.allow() else request.cancel()
        }
        // Keep the decision row in view on short screens without shrinking the text.
        val valid = verification(request.code, compact = context.resources.configuration.screenHeightDp < 700)
        if (startedAt == null) {
            val denyLabel = if (request.permission.locksOnDenial) "拒绝并锁定" else context.getString(R.string.deny)
            decisionRow {
                button(denyLabel, Style.DECLINE, 16) { decide(false) }
                if (valid) button(action, Style.APPROVE, 16) { decide(true) }.apply {
                    if (format != null) contentDescription = "$action，${screen.status}"
                    enableAfter(prompts.readyAt - elapsedRealtime()) { dialog === modal }
                }
            }
        } else {
            line(context.getString(R.string.waiting), 15, muted, 16)
            if (request.permission == Permission.PAIR) {
                button("结束连接", Style.SECONDARY, 20) { decide(false) }
            } else {
                button(revokeLabel(request), Style.DESTRUCTIVE, 20) { decide(false) }
            }
        }
    }

    private fun LinearLayout.timeLine(formatId: Int, reference: Long, countDown: Boolean = false, compact: Boolean = false) {
        val timer = object : TextView(context), Runnable {
            override fun onVisibilityAggregated(isVisible: Boolean) {
                super.onVisibilityAggregated(isVisible)
                removeCallbacks(this)
                if (isVisible) run()
            }

            override fun onDetachedFromWindow() {
                removeCallbacks(this)
                super.onDetachedFromWindow()
            }

            override fun run() {
                val delta = elapsedRealtime() - reference
                val whole = Math.floorDiv(delta, 1_000L)
                val seconds = (if (countDown) -whole else whole).coerceAtLeast(0L)
                text = context.getString(formatId, DateUtils.formatElapsedTime(seconds))
                if (!countDown || seconds > 0L) postDelayed(this, 1_000L - Math.floorMod(delta, 1_000L))
            }
        }
        timer.textSize = if (countDown && !compact) 27f else 15f
        timer.setTextColor(if (countDown) Color.BLACK else muted)
        if (countDown) {
            timer.gravity = Gravity.CENTER
            timer.typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            timer.fontFeatureSettings = "tnum"
        }
        val inline = orientation == LinearLayout.HORIZONTAL
        addView(timer, LinearLayout.LayoutParams(if (inline) WRAP_CONTENT else MATCH_PARENT, WRAP_CONTENT).apply {
            topMargin = if (inline || countDown) 0 else 8.dp
        })
    }

    private fun LinearLayout.heading(label: String) {
        line(label, 26, Color.BLACK, 32).apply {
            setTypeface(null, Typeface.BOLD)
            isAccessibilityHeading = true
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
    }

    private fun LinearLayout.identifier(label: String, value: String) {
        line("$label  $value", 15, Color.BLACK, 12).typeface = Typeface.MONOSPACE
    }

    private fun LinearLayout.divider(space: Int) {
        addView(View(context).apply { setBackgroundColor(border) }, LinearLayout.LayoutParams(MATCH_PARENT, 1.dp).apply {
            topMargin = space.dp
        })
    }

    private fun LinearLayout.line(label: CharSequence, size: Int = 16, color: Int = muted, space: Int = 10) = TextView(context).apply {
        textSize = size.toFloat()
        text = label
        setTextColor(color)
        setLineSpacing(3.dp.toFloat(), 1f)
        this@line.addView(this, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = space.dp })
    }

    private fun View.isInsideDialog(): Boolean {
        var node = parent
        while (node != null) {
            if (node === dialog) return true
            node = node.parent
        }
        return false
    }

    private fun LinearLayout.button(label: String, style: Style, space: Int = 10, click: () -> Unit): Button {
        val primary = style == Style.PRIMARY || style == Style.APPROVE
        val decision = style == Style.APPROVE || style == Style.DECLINE
        val plain = style == Style.PLAIN
        val button = Button(context).apply {
            isAllCaps = false
            text = label
            textSize = if (plain) 14f else if (decision) 19f else 16f
            setTextColor(when (style) {
                Style.PRIMARY, Style.APPROVE -> Color.WHITE
                Style.DESTRUCTIVE -> danger
                Style.PLAIN -> muted
                Style.SECONDARY, Style.DECLINE -> Color.BLACK
            })
            minHeight = if (decision) 56.dp else 48.dp
            if (decision) setTypeface(null, Typeface.BOLD)
            setPadding(8.dp, 10.dp, 8.dp, 10.dp)
            stateListAnimator = null
            val shape = GradientDrawable().apply {
                setColor(when (style) {
                    Style.APPROVE -> context.getColor(R.color.approval_fill)
                    Style.DECLINE -> Color.rgb(237, 237, 237)
                    Style.PRIMARY -> Color.BLACK
                    Style.PLAIN -> Color.TRANSPARENT
                    else -> Color.WHITE
                })
                if (style == Style.SECONDARY || style == Style.DESTRUCTIVE) setStroke(1.dp, border)
                cornerRadius = if (decision || style == Style.DESTRUCTIVE) 28.dp.toFloat() else 12.dp.toFloat()
            }
            background = RippleDrawable(ColorStateList.valueOf(if (primary) 0x40FFFFFF else 0x22000000), shape, null)
            filterTouchesWhenObscured = true
            setOnClickListener {
                // A posted click can outlive the view or its modal.
                if (isAttachedToWindow && (dialog == null || isInsideDialog())) click()
            }
        }
        val row = orientation == LinearLayout.HORIZONTAL
        addView(button, LinearLayout.LayoutParams(if (row) 0 else MATCH_PARENT, WRAP_CONTENT, if (row) 1f else 0f).apply {
            if (row && childCount > 0) marginStart = 10.dp
            topMargin = space.dp
        })
        return button
    }
}
