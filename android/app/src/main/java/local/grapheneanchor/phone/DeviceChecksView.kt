package local.grapheneanchor.phone

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.roundToInt

/** A checklist reports settings only. No row can approve a session. */
internal class DeviceChecksView(context: Context) : LinearLayout(context) {
    private val Int.dp get() = (this * resources.displayMetrics.density).roundToInt()
    private val muted = Color.rgb(90, 90, 90)
    private val border = Color.rgb(228, 228, 228)
    private val green = context.getColor(R.color.approval_green)
    private val amber = context.getColor(R.color.check_warning)

    init {
        orientation = VERTICAL
        background = GradientDrawable().apply {
            setColor(Color.WHITE)
            setStroke(1.dp, border)
            cornerRadius = 16.dp.toFloat()
        }
        setPadding(14.dp, 4.dp, 14.dp, 4.dp)
    }

    fun startup(checks: StartupChecks, notificationsAsked: Boolean, showDisplaySettings: Boolean, open: (SetupAction) -> Unit) {
        fun setting(name: String, ok: Boolean?, status: String, action: SetupAction?) {
            if (childCount > 0) divider()
            row(68).apply {
                icon(ok)
                label(name, 16, Color.BLACK, stretch = true).setPaddingRelative(10.dp, 0, 4.dp, 0)
                label(status, 14, if (ok == true) muted else amber)
                if (action == null) return@apply
                addView(ImageView(context).apply {
                    setImageResource(R.drawable.details_chevron)
                    importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
                }, LayoutParams(17.dp, 17.dp).apply { marginStart = 6.dp })
                contentDescription = "$name，$status，打开设置"
                setBackgroundResource(android.R.drawable.list_selector_background)
                isFocusable = true
                filterTouchesWhenObscured = true
                setOnClickListener { open(action) }
            }
        }

        fun item(name: String, ok: Boolean?, pass: String, fix: String, action: SetupAction?) {
            setting(name, ok, when (ok) { true -> pass; false -> fix; null -> "手动检查" }, action)
        }

        val request = checks.notifications == false && !notificationsAsked
        item("通知栏通知", checks.notifications, "已开启", if (request) "去开启" else "通知设置",
            if (request) SetupAction.NOTIFICATIONS else SetupAction.NOTIFICATION_SETTINGS)
        if (showDisplaySettings && checks.notifications == true) {
            val screen = LockScreenNotice.read(context)
            val action = if (screen == LockScreenNotice.SYSTEM_HIDDEN) SetupAction.LOCK_SCREEN_SETTINGS
                else SetupAction.COUNTDOWN_SETTINGS
            setting("锁屏倒计时", null, screen.label, action)
            if (BackgroundNotice.liveUpdatesAllowed(context) == false) {
                setting("实时更新", null, "使用普通通知", SetupAction.LIVE_UPDATE_SETTINGS)
            }
        }
        item("后台运行", checks.background, "未受限", "解除限制", SetupAction.BACKGROUND)
        item("电池优化", checks.battery, "已豁免", "申请豁免", SetupAction.BATTERY)
        val lockFix = when (checks.lockStatus) {
            PhoneLock.Status.UNAVAILABLE -> "不可用"
            PhoneLock.Status.CREDENTIAL -> "设置锁屏密码"
            else -> "去授权"
        }
        item(context.getString(R.string.phone_lock_title), checks.phoneLock, "已授权", lockFix,
            SetupAction.PHONE_LOCK.takeUnless { checks.lockStatus == PhoneLock.Status.UNAVAILABLE })
    }

    fun security(report: MacSecurity, compact: Boolean) {
        val score = if (report.checks.all { it.status == MacSecurity.Status.UNKNOWN }) "—" else report.score.toString()
        row(36).apply {
            label("系统安全", 15, Color.BLACK).setTypeface(null, Typeface.BOLD)
            label("Mac 自报", 12, muted, stretch = true).setPaddingRelative(8.dp, 0, 0, 0)
            label("$score / 3", 16, if (report.score == 3) green else if (score == "—") muted else amber)
                .setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
        }
        val inline = compact && resources.configuration.fontScale <= 1.25f &&
            resources.configuration.screenWidthDp >= 320
        val group = if (inline) row(62) else this
        report.checks.forEachIndexed { index, check ->
            val passed = when (check.status) {
                MacSecurity.Status.PASSED -> true
                MacSecurity.Status.UNKNOWN -> null
                else -> false
            }
            val tint = when (passed) { true -> green; false -> amber; null -> muted }
            if (inline) {
                if (index > 0) group.addView(View(context).apply { setBackgroundColor(border) }, 1.dp, 30.dp)
                val cell = LinearLayout(context).apply {
                    orientation = VERTICAL
                    gravity = Gravity.CENTER
                    importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_YES
                    contentDescription = "${check.label}，${check.value}"
                }
                group.addView(cell, LayoutParams(0, WRAP_CONTENT, 1f))
                cell.label(when (index) { 1 -> "SIP"; 2 -> "SSV"; else -> check.label }, 13, muted)
                cell.row(26).apply {
                    gravity = Gravity.CENTER
                    icon(passed, 15)
                    label(check.value, 13, tint).setPaddingRelative(4.dp, 0, 0, 0)
                }
            } else {
                divider()
                row(42).apply {
                    icon(passed, 18)
                    label(check.label, 15, Color.BLACK, stretch = true).setPaddingRelative(8.dp, 0, 4.dp, 0)
                    label(check.value, 14, tint)
                }
            }
        }
    }

    private fun LinearLayout.row(height: Int) = LinearLayout(context).apply {
        minimumHeight = height.dp
        gravity = Gravity.CENTER_VERTICAL
        this@row.addView(this, MATCH_PARENT, WRAP_CONTENT)
    }

    private fun LinearLayout.icon(ok: Boolean?, size: Int = 20) {
        addView(ImageView(context).apply {
            setImageResource(when (ok) {
                true -> R.drawable.check_passed
                false -> R.drawable.check_attention
                null -> R.drawable.check_unknown
            })
            importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
        }, size.dp, size.dp)
    }

    private fun LinearLayout.label(value: String, size: Int, color: Int, stretch: Boolean = false) =
        TextView(context).apply {
            text = value
            textSize = size.toFloat()
            setTextColor(color)
            this@label.addView(this, if (stretch) LayoutParams(0, WRAP_CONTENT, 1f) else LayoutParams(WRAP_CONTENT, WRAP_CONTENT))
        }

    private fun divider() {
        addView(View(context).apply { setBackgroundColor(border) }, MATCH_PARENT, 1.dp)
    }
}
