package local.grapheneanchor.phone

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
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
import android.text.style.TtsSpan
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewConfiguration
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.Chronometer
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import kotlin.math.roundToInt

internal class ApprovalView(
    private val context: Context,
    private val toggleLan: () -> Unit,
    private val pair: (PairingWindow) -> Unit,
    private val scanMac: () -> Unit,
    private val forget: (String) -> Unit,
    private val lockAll: () -> Unit,
    private val startBackground: (SessionGroup) -> Unit,
    private val stopCountdown: (SessionGroup) -> Unit,
    private val continueVerification: () -> Unit,
    private val navigation: (PhonePage?) -> Unit,
    private val allowNotifications: (Boolean) -> Unit,
    private val accessAlias: (String, String?, (Result<String?>) -> Unit) -> Unit,
    private val dismissName: (String) -> Unit
) {
    private data class State(
        val screens: List<Screen>,
        val pin: PublicPin?,
        val window: PairingWindow?,
        val address: String?,
        val devices: Map<String, ClientRegistry.Revocation?>,
        val eligible: SessionGroup?,
        val backgroundUntil: Long?,
        val backgroundExpired: Boolean,
        val revocationFailed: Boolean,
        val backgroundStarting: Boolean,
        val backgroundProblem: String?,
        val notificationsEnabled: Boolean,
        val nameDevice: String?,
        val codeReady: Boolean = window?.loginCode != null
    ) {
        val sessions = screens.filter { it.request != null }
        val approvals = sessions.filter { it.request?.permission != Permission.PRESENCE }
            .sortedBy { it.startedAt != null }
        val home = if (pin != null && devices.isEmpty()) PhonePage.BIND else PhonePage.DEVICES
        val pairingBlock = when {
            devices.values.any { it != null } -> R.string.revocation_incomplete
            devices.size > 1 -> R.string.multiple_macs
            else -> null
        }
        val modal = backgroundExpired || pin == null || approvals.isNotEmpty() || window != null || nameDevice != null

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
            return previous.pin === pin && previous.address == address && !changedPresence(previous, device)
        }
    }

    private enum class Style { PRIMARY, SECONDARY, PLAIN, DESTRUCTIVE }

    private val Int.dp get() = (this * context.resources.displayMetrics.density).roundToInt()
    private val muted = Color.rgb(82, 82, 82)
    private val border = Color.rgb(228, 228, 228)
    private val danger = Color.rgb(180, 35, 39)
    private var hasToolbar = false
    private val column = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(24.dp, 16.dp, 24.dp, 28.dp)
    }
    val root = ScrollView(context).apply {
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

    private var current: State? = null
    private var reviewReadyAt = 0L
    private var reviewing: Request? = null
        set(value) {
            if (value != null && field !== value) {
                reviewReadyAt = elapsedRealtime() + ViewConfiguration.getDoubleTapTimeout().coerceAtLeast(500)
            }
            field = value
        }
    private var page = PhonePage.DEVICES
    private var detail: String? = null
    private var confirming = false
    private var nameLock: Button? = null
    private var countdown: Chronometer? = null
    private val duration = BackgroundDuration(context)
    private var editingDuration = false
    val showingLan get() = current?.address != null

    fun locked(reason: String) = render(listOf(Screen(reason)), null, null, null, emptyMap())

    fun render(screens: List<Screen>, pin: PublicPin?, window: PairingWindow?, address: String?,
               devices: Map<String, ClientRegistry.Revocation?>,
               eligible: SessionGroup? = null, backgroundUntil: Long? = null, backgroundExpired: Boolean = false,
               revocationFailed: Boolean = false, backgroundStarting: Boolean = false,
               backgroundProblem: String? = null, nameDevice: String? = null) {
        val snapshot = State(screens, pin, window, address, devices,
            eligible, backgroundUntil, backgroundExpired, revocationFailed, backgroundStarting, backgroundProblem,
            eligible != null && VerificationService.notificationsEnabled(context), nameDevice)
        val previous = current
        val state = if (nameDevice != null && !snapshot.canName(nameDevice, previous)) {
            snapshot.copy(nameDevice = null)
        } else snapshot
        if (previous == state) return
        if (state.nameDevice != null && state.nameDevice == previous?.nameDevice) {
            current = state
            nameLock?.visibility = if (state.sessions.isEmpty()) View.INVISIBLE else View.VISIBLE
            return
        }
        if (previous?.nameDevice != null) {
            context.getSystemService(InputMethodManager::class.java)?.hideSoftInputFromWindow(root.windowToken, 0)
        }
        val waiting = state.approvals.filter { it.startedAt == null }
        reviewing = when {
            waiting.any { it.request === reviewing } -> reviewing
            previous?.approvals.orEmpty().none { it.startedAt == null || it.startedAt == 0L } ->
                waiting.singleOrNull()?.request
            else -> null
        }
        val keepBinding = page == PhonePage.BIND && state.sessions.isEmpty() && !state.backgroundExpired &&
            (pin == null || previous?.pin == null)
        if (!keepBinding && (state.modal || previous?.home != state.home)) page = state.home
        detail?.let { device ->
            if (state.nameDevice != null || window != null || pin == null || device !in devices ||
                state.changedPresence(previous, device) || state.approvals != previous?.approvals || state.backgroundExpired) {
                detail = null
            }
        }
        confirming = false
        current = state
        val sameSession = previous != null && previous.nameDevice == null && state.nameDevice == null &&
            previous.pin === pin && previous.approvals == state.approvals &&
            previous.sessions.isNotEmpty() && state.sessions.isNotEmpty()
        draw(state, sameSession)
        if (nameDevice != null && state.nameDevice == null) dismissName(nameDevice)
    }

    fun navigate(page: PhonePage) {
        val state = current ?: return
        if (state.modal) return
        this.page = if (state.devices.isEmpty() && page == PhonePage.DEVICES) PhonePage.BIND else page
        detail = null
        confirming = false
        draw(state)
    }

    fun back(): Boolean {
        val state = current ?: return false
        when {
            state.nameDevice != null -> {
                dismissName(state.nameDevice)
                return true
            }
            editingDuration -> editingDuration = false
            confirming -> confirming = false
            detail != null -> detail = null
            !state.modal && page != state.home -> page = state.home
            else -> return false
        }
        draw(state)
        return true
    }

    private fun draw(state: State, keepPosition: Boolean = false): Unit = with(column) {
        if (!keepPosition || state.backgroundStarting) editingDuration = false
        val scroll = if (keepPosition) root.scrollY else 0
        countdown?.stop()
        countdown = null
        nameLock = null
        removeAllViews()
        val device = detail
        hasToolbar = !state.modal && device == null
        navigation(if (hasToolbar) page else null)
        root.requestApplyInsets()
        when {
            state.backgroundExpired -> {
                heading(context.getString(R.string.background_expired))
                if (state.revocationFailed) line(context.getString(R.string.revocation_failed), 15, danger, 16)
                line(context.getString(R.string.background_expired_help))
                button(context.getString(R.string.continue_verification), Style.PRIMARY, 24, continueVerification)
            }
            state.pin == null -> {
                heading(state.screens.firstOrNull()?.status ?: "当前未授权")
                if (state.address != null) button("关闭 Wi-Fi 直连", Style.SECONDARY, 18, toggleLan)
            }
            device != null -> showDetail(state, device)
            state.approvals.isNotEmpty() -> showApprovals(state)
            state.window != null -> showPairing(state.window, state.address, state.pin)
            state.nameDevice != null -> showNaming(state, state.nameDevice)
            else -> when (page) {
                PhonePage.DEVICES -> showDevices(state)
                PhonePage.CONNECTION -> showConnection(state)
                PhonePage.BACKGROUND -> showBackgroundSettings(state)
                PhonePage.BIND -> if (state.sessions.isEmpty()) showBinding(state) else {
                    heading(PhonePage.BIND.title)
                    line(context.getString(R.string.bind_after_lock))
                    button("锁定全部会话", Style.SECONDARY, 20, lockAll)
                }
            }
        }
        if (state.pin != null && !state.backgroundExpired && state.window == null && state.nameDevice == null && !confirming) {
            if (device == null && (state.modal || page == PhonePage.BACKGROUND || page == PhonePage.DEVICES) &&
                state.eligible != null) showBackground(state, state.eligible)
            if (state.sessions.isNotEmpty() && state.eligible == null && device == null && state.approvals.isEmpty()) {
                line(context.getString(R.string.expiry), 14, muted, 16)
            }
        }
        if (scroll == 0) root.scrollTo(0, 0)
        else root.post { if (current === state) root.scrollTo(0, scroll) }
    }

    private fun showBinding(state: State) = with(column) {
        heading(if (state.devices.isEmpty()) PhonePage.BIND.title else context.getString(R.string.reenroll))
        state.pairingBlock?.let { return@with showPairingBlock(it) }
        line(context.getString(R.string.single_mac), 15, muted, 14)
        if (state.devices.isNotEmpty()) {
            line("原 Mac 已保存手机资料时，请在「连接设置」中选择手动登记。", 15)
            button(PhonePage.CONNECTION.title, Style.PLAIN) { navigate(PhonePage.CONNECTION) }
        }
        state.screens.firstOrNull()?.status?.takeUnless { it == "等待 Mac 请求" }?.let {
            line(it, 15, danger, 14)
        }
        line(context.getString(R.string.pair_wifi))
        val connected = state.address != null
        addView(Switch(context).apply {
            setText(R.string.wifi_direct)
            textSize = 17f
            setTextColor(Color.BLACK)
            minHeight = 56.dp
            isChecked = connected
            filterTouchesWhenObscured = true
            setOnClickListener {
                isChecked = connected
                toggleLan()
            }
        }, MATCH_PARENT, WRAP_CONTENT)
        button(context.getString(R.string.scan_mac), Style.PRIMARY, 20, scanMac).apply {
            isEnabled = connected
            if (!connected) alpha = 0.5f
        }
        button(context.getString(R.string.enable_code), Style.SECONDARY) {
            pair(PairingWindow.code())
        }.apply {
            isEnabled = connected
            if (!connected) alpha = 0.5f
        }
        line(context.getString(R.string.pair_help), 15, muted, 14)
    }

    private fun showPairingBlock(message: Int): Unit = with(column) {
        line(context.getString(message), 15, danger, 14)
        button(context.getString(R.string.back_to_devices), Style.PLAIN) { navigate(PhonePage.DEVICES) }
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

    private fun showPairing(window: PairingWindow, address: String?, pin: PublicPin) = with(column) {
        val code = window.loginCode
        heading(when {
            window.mode != PairingWindow.Mode.CODE -> "等待 Mac 请求登记"
            code == null -> context.getString(R.string.enable_code)
            else -> "一次性校验码"
        })
        pairingCountdown(window)
        when (window.mode) {
            PairingWindow.Mode.QR -> {
                window.name?.let { identifier("二维码名称", it) }
                window.target?.let { identifier("二维码签名 ID", it) }
                window.peer?.let { identifier("Mac 地址", it) }
                line(context.getString(R.string.qr_wait))
            }
            PairingWindow.Mode.CODE -> {
                if (code == null) line(context.getString(R.string.code_wait))
                else {
                    line(code, 32, Color.BLACK, 20).apply {
                        typeface = Typeface.MONOSPACE
                        textDirection = View.TEXT_DIRECTION_LTR
                        isSaveEnabled = false
                        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
                        importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO
                    }
                    window.peer?.let { identifier("连接来源 IP", it) }
                    line(context.getString(R.string.code_enter))
                }
            }
            PairingWindow.Mode.MANUAL -> {
                identifier("手机资料 ID", pin.id)
                identifier("连接", address ?: "仅限模拟器")
                line(context.getString(R.string.manual_wait))
            }
        }
        line(context.getString(R.string.pair_verify), 15, muted, 16)
        button(if (window.mode == PairingWindow.Mode.CODE) "取消校验码登录" else "取消绑定",
            Style.SECONDARY, 18, lockAll)
        line("登记设备不会授予文件或磁盘访问权限。", 14, muted, 14)
    }

    private fun showDevices(state: State) = with(column) {
        heading(PhonePage.DEVICES.title)
        state.pairingBlock?.let { line(context.getString(it), 15, danger, 14) }
        state.devices.keys.forEachIndexed { index, device ->
            if (index > 0) divider(16)
            deviceSummary(state, device)
            detailsButton(state, device)
        }
        divider(20)
        if (state.sessions.isEmpty()) {
            if (state.pairingBlock != null) return@with
            line(context.getString(R.string.idle))
            line(context.getString(R.string.single_mac), 15, muted, 14)
            state.screens.firstOrNull()?.status?.takeUnless { it == "等待 Mac 请求" }?.let { line(it, 14) }
            button(PhonePage.CONNECTION.title, Style.PLAIN) { navigate(PhonePage.CONNECTION) }
            button(context.getString(R.string.reenroll), Style.SECONDARY) { navigate(PhonePage.BIND) }
        } else {
            line(context.getString(R.string.presence_scope), 14)
            if (state.eligible == null && state.backgroundUntil == null) {
                button(if (state.sessions.size == 1) "锁定连接" else "锁定全部会话", Style.SECONDARY, 16, lockAll)
            }
        }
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
                startedAt > 0L -> secondsLine(R.string.presence_seconds, startedAt)
                else -> line(context.getString(R.string.waiting), 15)
            }
        }
    }

    private fun LinearLayout.detailsButton(state: State, device: String) {
        button(context.getString(R.string.view_mac_details), Style.PLAIN, 8) {
            detail = device
            draw(state)
        }.contentDescription = context.getString(R.string.view_device_details, device)
    }

    private fun showDetail(state: State, device: String) = with(column) {
        val approving = state.approvals.isNotEmpty()
        val otherRevocation = state.devices.any { (id, status) -> id != device && status != null }
        val backLabel = when {
            confirming -> R.string.cancel
            approving -> R.string.back_to_approval
            else -> R.string.back_to_devices
        }
        button(context.getString(backLabel), Style.PLAIN, 0) { back() }.layoutParams.width = WRAP_CONTENT
        if (confirming && !otherRevocation) {
            heading(context.getString(R.string.confirm_revoke))
            identifier("Mac ID", device)
            line(context.getString(R.string.revoke_effect))
            button(context.getString(R.string.confirm_revoke), Style.DESTRUCTIVE, 20) { forget(device) }
            return@with
        }
        heading(context.getString(R.string.mac_details))
        deviceSummary(state, device)
        if (state.devices[device] == null && state.approvals.none { it.startedAt == null }) aliasEditor(device)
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
        if (otherRevocation) {
            line(context.getString(R.string.revocation_incomplete), 15, danger, 14)
        } else if (!approving) {
            when (state.devices[device]) {
                ClientRegistry.Revocation.PENDING -> Unit
                ClientRegistry.Revocation.FAILED -> button("重试撤销", Style.DESTRUCTIVE, 24) { forget(device) }
                null -> button("撤销设备", Style.DESTRUCTIVE, 24) {
                    confirming = true
                    draw(state)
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
            if (!active() || !save.isEnabled) return@setOnClickListener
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

    private fun showConnection(state: State) = with(column) {
        heading(PhonePage.CONNECTION.title)
        identifier("连接", state.address ?: "本机调试")
        if (state.sessions.isEmpty()) {
            button(if (state.address == null) "开启 Wi-Fi 直连" else "关闭 Wi-Fi 直连", Style.SECONDARY, 18, toggleLan)
            button(PhonePage.BACKGROUND.title, Style.PLAIN) { navigate(PhonePage.BACKGROUND) }
            divider(24)
            state.pairingBlock?.let { return@with showPairingBlock(it) }
            line(context.getString(R.string.manual_help), 14, muted, 16)
            button("手动登记（含模拟器）", Style.PLAIN) { pair(PairingWindow.manual()) }
        } else button("锁定全部会话", Style.DESTRUCTIVE, 18, lockAll)
    }

    private fun showBackgroundSettings(state: State) = with(column) {
        heading(PhonePage.BACKGROUND.title)
        line(context.getString(R.string.background_help))
        if (state.eligible == null) durationPicker(state)
        if (VerificationService.notificationsEnabled(context)) {
            line(context.getString(R.string.background_available), 15, Color.BLACK, 20)
        } else if (state.sessions.isEmpty()) {
            line(context.getString(R.string.notification_help), 15, Color.BLACK, 20)
            if (context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                button(context.getString(R.string.allow_notifications), Style.PRIMARY, 16) { allowNotifications(false) }
            }
            button(context.getString(R.string.notification_settings), Style.SECONDARY, 12) { allowNotifications(true) }
        } else {
            line(context.getString(R.string.end_before_settings), 15, Color.BLACK, 20)
            button("锁定全部会话", Style.SECONDARY, 16, lockAll)
        }
    }

    private fun LinearLayout.durationPicker(state: State) {
        val seconds = duration.seconds
        val label = if (seconds % 60 == 0) context.getString(R.string.duration_minutes, seconds / 60)
            else context.getString(R.string.duration_seconds, seconds)
        val header = row(12, stacked = stackRows)
        header.leading().line(context.getString(R.string.duration_label), 16, Color.BLACK, 0)
            .setTypeface(null, Typeface.BOLD)
        if (!editingDuration) {
            val action = header.link("$label  ·  调整") {
                if (current === state && !state.backgroundStarting) {
                    editingDuration = true
                    draw(state, keepPosition = true)
                }
            }
            action.contentDescription = context.getString(R.string.duration_change) + "，" + label
            action.isEnabled = !state.backgroundStarting
            return
        }
        val range = context.getString(R.string.duration_range, BackgroundDuration.MAX_SECONDS)
        val field = EditText(context).apply {
            privateText()
            inputType = InputType.TYPE_CLASS_NUMBER
            imeOptions = EditorInfo.IME_ACTION_DONE
            setSingleLine()
            setText(context.getString(R.string.duration_input, seconds))
            textSize = 17f
            minHeight = 48.dp
            setTextColor(Color.BLACK)
            hint = range
            contentDescription = "后台验证时长，单位秒"
            filterTouchesWhenObscured = true
        }
        val editor = row(4)
        editor.addView(field, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
        editor.link(context.getString(R.string.cancel)) {
            context.getSystemService(InputMethodManager::class.java)?.hideSoftInputFromWindow(field.windowToken, 0)
            editingDuration = false
            draw(state, keepPosition = true)
        }
        val save = editor.link("保存") {
            if (current !== state || !editingDuration) return@link
            if (!duration.save(field.text.toString())) {
                field.error = range
                field.requestFocus()
                return@link
            }
            context.getSystemService(InputMethodManager::class.java)?.hideSoftInputFromWindow(field.windowToken, 0)
            editingDuration = false
            draw(state, keepPosition = true)
        }
        field.setOnEditorActionListener { _, action, _ ->
            action == EditorInfo.IME_ACTION_DONE && save.performClick()
        }
        line(range, 14, muted, 4)
        if (state.backgroundUntil != null && state.eligible != null) {
            line(context.getString(R.string.duration_next), 14, muted, 4)
            button(context.getString(R.string.stop_countdown), Style.SECONDARY, 12) {
                if (current === state && editingDuration) {
                    context.getSystemService(InputMethodManager::class.java)?.hideSoftInputFromWindow(field.windowToken, 0)
                    editingDuration = false
                    stopCountdown(state.eligible)
                }
            }
        }
        field.post {
            if (field.isAttachedToWindow && editingDuration) {
                field.requestFocus()
                field.selectAll()
                context.getSystemService(InputMethodManager::class.java)?.showSoftInput(field, 0)
            }
        }
    }

    private fun showBackground(state: State, group: SessionGroup) = with(column) {
        divider(24)
        val until = state.backgroundUntil
        if (until != null) secondsLine(R.string.background_seconds, until, countDown = true)
        durationPicker(state)
        when {
            state.backgroundStarting -> {
                line(context.getString(R.string.background_starting), 16, Color.BLACK, 8).apply {
                    minHeight = 48.dp
                    gravity = Gravity.CENTER_VERTICAL
                    accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
                }
            }
            !state.notificationsEnabled -> line(context.getString(R.string.end_before_settings), 14, muted, 8)
            !editingDuration -> {
                val instruction = if (until == null) R.string.foreground_scope else R.string.background_warning
                line(context.getString(instruction), 14, muted, 4)
                if (until == null) {
                    button(context.getString(R.string.allow_background), Style.PRIMARY, 16) { startBackground(group) }
                } else {
                    actionRow {
                        button(context.getString(R.string.terminate_verification), Style.DESTRUCTIVE, 12, lockAll)
                        button(context.getString(R.string.extend_background), Style.PRIMARY, 12) { startBackground(group) }
                    }
                }
            }
        }
        state.backgroundProblem?.let { problem ->
            line(problem, 14, danger, 8).accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        if (until != null && (editingDuration || state.backgroundStarting || !state.notificationsEnabled)) {
            line(context.getString(R.string.terminate_scope), 14, muted, 12)
            button(context.getString(R.string.terminate_verification), Style.DESTRUCTIVE, 12, lockAll)
        } else if (until == null && (state.approvals.isEmpty() || state.sessions.size == 1)) {
            val label = if (state.sessions.size > 1) context.getString(R.string.lock_all) else "锁定连接"
            button(label, Style.PLAIN, 8, lockAll)
        }
    }

    private fun LinearLayout.actionRow(content: LinearLayout.() -> Unit) {
        val config = resources.configuration
        val row = LinearLayout(context).apply {
            orientation = if (config.screenWidthDp < 360 || config.fontScale > 1.2f)
                LinearLayout.VERTICAL else LinearLayout.HORIZONTAL
        }
        addView(row, MATCH_PARENT, WRAP_CONTENT)
        row.content()
    }

    private val stackRows: Boolean
        get() = context.resources.configuration.run { screenWidthDp < 360 || fontScale > 1.2f }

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

    private fun LinearLayout.showDevice(state: State, request: Request) {
        val device = request.device
        val registered = device in state.devices && state.devices[device] == null
        val top = row(16)
        top.addView(ImageView(context).apply {
            setImageResource(R.drawable.mac_laptop)
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }, LinearLayout.LayoutParams(28.dp, 28.dp).apply { marginEnd = 12.dp })
        val name = top.leading()
        if (registered && (state.presence(device)?.startedAt ?: 0L) > 0L) {
            name.aliasLine(device, "已绑定的 Mac")
        } else {
            name.line("Mac", 17, Color.BLACK, 0).setTypeface(null, Typeface.BOLD)
        }
        if (registered) {
            top.link("查看详情") {
                detail = device
                draw(state)
            }.contentDescription = context.getString(R.string.view_device_details, device)
        }
        line("Mac ID  $device", 14, muted, 4).apply {
            typeface = Typeface.MONOSPACE
            textDirection = View.TEXT_DIRECTION_LTR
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

    private fun showApprovals(state: State) = with(column) {
        val multiple = state.approvals.size > 1
        val single = state.approvals.singleOrNull()
        val title = single?.status ?: "授权请求与会话"
        val bar = row(8, stacked = stackRows && state.sessions.size > 1)
        bar.leading().line(title, 23, Color.BLACK, 0).apply {
            setTypeface(null, Typeface.BOLD)
            isAccessibilityHeading = true
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        if (state.sessions.size > 1 && state.backgroundUntil == null) {
            bar.link(context.getString(R.string.lock_all), lockAll)
        }
        state.approvals.forEachIndexed { index, screen ->
            val request = checkNotNull(screen.request)
            if (index > 0) divider(24)
            if (request.permission == Permission.PAIR) state.window?.let { pairingCountdown(it) }
            val started = screen.startedAt
            if (started != null && started > 0L && request.permission != Permission.PAIR) {
                showActive(state, request, started)
            } else {
                showRequest(state, screen, request, multiple)
            }
        }
    }

    private fun LinearLayout.showActive(state: State, request: Request, started: Long) {
        val kind = when (request.permission) {
            Permission.CREATE -> "创建系统盘"
            Permission.OPEN -> "读写系统盘"
            Permission.DIAGNOSTIC -> "连接诊断"
            Permission.PROTECT -> "加密保存文件"
            Permission.PREVIEW -> "预览文件"
            Permission.EXPORT -> "导出明文"
            else -> return
        }
        showDevice(state, request)
        divider(20)
        val scope = row(20, stacked = stackRows)
        scope.leading().line(kind, 18, Color.BLACK, 0).setTypeface(null, Typeface.BOLD)
        scope.secondsLine(R.string.active_seconds, started)
        when (request.permission) {
            Permission.CREATE, Permission.OPEN -> {
                line("可读写整个系统盘，不含独立保护库。", 15, muted, 8)
                if (request.permission == Permission.CREATE) line("安装期间请保持连接，断线将取消安装。", 14, muted, 4)
                dataRow("卷 ID", request.workspace)
            }
            Permission.DIAGNOSTIC -> line(context.getString(R.string.diagnostic, request.workspace), 15, muted, 8)
            else -> line(checkNotNull(request.details), 15, muted, 8)
        }
        verification(request.code, compact = true)
        if (state.backgroundUntil == null) {
            button(context.getString(R.string.revoke), Style.DESTRUCTIVE, 16, request.cancel)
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
        val group = row(20, stacked = true).apply {
            setPadding(16.dp, 16.dp, 16.dp, 16.dp)
            background = GradientDrawable().apply {
                cornerRadius = 12.dp.toFloat()
                setColor(Color.rgb(242, 242, 242))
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

    private fun showRequest(state: State, screen: Screen, request: Request, multiple: Boolean) = with(column) {
        val startedAt = screen.startedAt
        val (description, action) = when (request.permission) {
            Permission.PRESENCE -> return@with
            Permission.PAIR -> "只登记签名身份，不允许读取、导出或运行。" to "登记设备"
            Permission.DIAGNOSTIC -> context.getString(R.string.diagnostic, request.workspace) to "允许诊断"
            Permission.CREATE -> context.getString(R.string.create_volume) to "允许创建"
            Permission.OPEN -> context.getString(R.string.open_volume) to "允许打开"
            Permission.PROTECT -> checkNotNull(request.details) to "加密保存"
            Permission.PREVIEW -> checkNotNull(request.details) to "允许预览"
            Permission.EXPORT -> checkNotNull(request.details) to "本次导出"
        }
        if (multiple) line(screen.status, 20, Color.BLACK, 16).apply {
            setTypeface(null, Typeface.BOLD)
            isAccessibilityHeading = true
        }
        if (request.permission == Permission.PAIR) {
            request.qrName?.let { identifier("二维码名称", it) }
            request.source?.let { identifier("连接来源 IP", it) }
            identifier("Mac 签名 ID", request.device)
        } else {
            showDevice(state, request)
        }
        divider(16)
        if (request.permission == Permission.CREATE || request.permission == Permission.OPEN) {
            dataRow(if (request.permission == Permission.CREATE) "新建卷 ID" else "已有卷 ID", request.workspace)
        }
        line(description, 16, Color.BLACK, 12)
        if (request.permission == Permission.CREATE) line(context.getString(R.string.install_warning), 14, muted, 8)
        if (!verification(request.code)) {
            button(context.getString(R.string.deny), Style.SECONDARY, 16, request.cancel)
            return@with
        }
        if (startedAt == null) {
            line(context.getString(R.string.verify), 14, muted, 12).gravity = Gravity.CENTER
            if (reviewing !== request) {
                actionRow {
                    button(context.getString(R.string.deny), Style.SECONDARY, 16, request.cancel)
                    button("核对此请求", Style.SECONDARY, 16) {
                        if (current === state && state.approvals.any { it.request === request && it.startedAt == null }) {
                            reviewing = request
                            draw(state, keepPosition = true)
                        }
                    }
                }
                return@with
            }
            actionRow {
                button(context.getString(R.string.deny), Style.SECONDARY, 16, request.cancel)
                button(action, Style.PRIMARY, 16) {
                    if (reviewing === request && elapsedRealtime() >= reviewReadyAt) {
                        reviewing = null
                        request.allow()
                    }
                }.apply {
                    val wait = reviewReadyAt - elapsedRealtime()
                    if (wait > 0L) {
                        isEnabled = false
                        alpha = 0.5f
                        postDelayed({
                            if (isAttachedToWindow && reviewing === request) {
                                isEnabled = true
                                alpha = 1f
                            }
                        }, wait)
                    }
                }
            }
        } else if (request.permission == Permission.PAIR) {
            if (startedAt == 0L) line(context.getString(R.string.waiting), 15, muted, 16)
            else line("请在 Mac 单独完成在线验证。结束连接不会撤销登记，可在「已绑定设备」中撤销。", 15, muted, 16)
            button("结束连接", Style.SECONDARY, 20, request.cancel)
        } else {
            if (startedAt > 0L) secondsLine(R.string.active_seconds, startedAt)
            else line(context.getString(R.string.waiting), 14, muted, 16)
            button(context.getString(R.string.revoke), Style.DESTRUCTIVE, 20, request.cancel)
        }
    }

    private fun LinearLayout.secondsLine(formatId: Int, reference: Long, countDown: Boolean = false) {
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
                text = context.getString(formatId, seconds)
                if (!countDown || seconds > 0L) postDelayed(this, 1_000L - Math.floorMod(delta, 1_000L))
            }
        }
        timer.textSize = if (countDown) 18f else 15f
        timer.setTextColor(if (countDown) Color.BLACK else muted)
        if (countDown) timer.setTypeface(null, Typeface.BOLD)
        val inline = orientation == LinearLayout.HORIZONTAL
        addView(timer, LinearLayout.LayoutParams(if (inline) WRAP_CONTENT else MATCH_PARENT, WRAP_CONTENT).apply {
            topMargin = if (inline) 0 else 8.dp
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

    private fun LinearLayout.button(label: String, style: Style, space: Int = 10, click: () -> Unit): Button {
        val primary = style == Style.PRIMARY
        val plain = style == Style.PLAIN
        val button = Button(context).apply {
            isAllCaps = false
            text = label
            textSize = if (plain) 14f else 16f
            setTextColor(when (style) {
                Style.PRIMARY -> Color.WHITE
                Style.DESTRUCTIVE -> danger
                Style.PLAIN -> muted
                Style.SECONDARY -> Color.BLACK
            })
            minHeight = 48.dp
            setPadding(10.dp, 10.dp, 10.dp, 10.dp)
            stateListAnimator = null
            val shape = GradientDrawable().apply {
                setColor(if (primary) Color.BLACK else if (plain) Color.TRANSPARENT else Color.WHITE)
                if (!primary && !plain) setStroke(1.dp, border)
                cornerRadius = 8.dp.toFloat()
            }
            background = RippleDrawable(ColorStateList.valueOf(if (primary) 0x40FFFFFF else 0x22000000), shape, null)
            filterTouchesWhenObscured = true
            setOnClickListener { click() }
        }
        val row = orientation == LinearLayout.HORIZONTAL
        addView(button, LinearLayout.LayoutParams(if (row) 0 else MATCH_PARENT, WRAP_CONTENT, if (row) 1f else 0f).apply {
            if (row && childCount > 0) marginStart = 10.dp
            topMargin = space.dp
        })
        return button
    }
}
