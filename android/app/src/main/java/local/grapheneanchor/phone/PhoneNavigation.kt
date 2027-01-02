package local.grapheneanchor.phone

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.widget.Button
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.core.view.GravityCompat
import androidx.drawerlayout.widget.DrawerLayout
import kotlin.math.roundToInt

internal enum class PhonePage(val title: String) {
    DEVICES("已绑定设备"), BIND("绑定 Mac"), LOGIN("解锁应用"), BACKGROUND("后台验证");

    fun loginDevice(selected: String?, registered: Set<String>, canLogin: Boolean): String? =
        selected?.takeIf { this == LOGIN && canLogin && registered.singleOrNull() == it }

    fun loginWait(selected: String?, devices: Map<String, ClientRegistry.Revocation?>, focused: Boolean,
                  connection: ConnectionState?, screens: List<Screen>): LoginWait? {
        val device = loginDevice(selected, devices.keys, focused) ?: return null
        if (devices[device] != null) return null
        return connection?.loginWait(device, screens)
    }

    fun resolve(deviceCount: Int, idle: Boolean): PhonePage = when {
        this == BACKGROUND -> BACKGROUND
        deviceCount == 0 -> BIND
        this == LOGIN && deviceCount == 1 && idle -> LOGIN
        else -> DEVICES
    }
}

internal class PhoneNavigation(private val context: Context, private val navigate: (PhonePage) -> Unit) {
    private val Int.dp get() = (this * context.resources.displayMetrics.density).roundToInt()
    private val bar = LinearLayout(context).apply { gravity = Gravity.CENTER_VERTICAL }
    private val drawer = ScrollView(context).apply { setBackgroundColor(Color.WHITE) }
    private val menu = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(16.dp, 12.dp, 16.dp, 24.dp)
    }
    private val toggle = ImageButton(context).apply {
        contentDescription = "打开导航菜单"
        setImageResource(R.drawable.menu)
        setBackgroundResource(android.R.drawable.list_selector_background)
        filterTouchesWhenObscured = true
    }
    private val buttons = mutableMapOf<PhonePage, Button>()
    private val root = DrawerLayout(context)

    fun attach(panel: View): DrawerLayout {
        bar.addView(toggle, 48.dp, 48.dp)
        addBrand(bar)
        val content = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.rgb(252, 252, 252))
            addView(bar, MATCH_PARENT, WRAP_CONTENT)
            addView(panel, MATCH_PARENT, MATCH_PARENT)
        }
        val heading = LinearLayout(context).apply {
            gravity = Gravity.CENTER_VERTICAL
            setPadding(10.dp, 0, 0, 0)
            addBrand(this)
            addView(Button(context, null, android.R.attr.borderlessButtonStyle).apply {
                text = "×"
                textSize = 24f
                contentDescription = "关闭导航菜单"
                setTextColor(Color.BLACK)
                setOnClickListener { close() }
            }, 48.dp, 48.dp)
        }
        menu.addView(heading, MATCH_PARENT, WRAP_CONTENT)
        menu.addView(View(context).apply { setBackgroundColor(Color.rgb(228, 228, 228)) },
            LinearLayout.LayoutParams(MATCH_PARENT, 1.dp).apply { setMargins(0, 16.dp, 0, 16.dp) })
        for (page in listOf(PhonePage.DEVICES, PhonePage.BIND, PhonePage.BACKGROUND)) {
            val item = Button(context, null, android.R.attr.borderlessButtonStyle).apply {
                text = page.title
                isAllCaps = false
                textSize = 16f
                gravity = Gravity.START or Gravity.CENTER_VERTICAL
                setPaddingRelative(16.dp, 14.dp, 16.dp, 14.dp)
                filterTouchesWhenObscured = true
                setOnClickListener {
                    close()
                    navigate(page)
                }
            }
            menu.addView(item, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = 4.dp })
            buttons[page] = item
        }
        drawer.addView(menu, MATCH_PARENT, WRAP_CONTENT)
        root.addView(content, DrawerLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
        root.addView(drawer, DrawerLayout.LayoutParams(304.dp, MATCH_PARENT, Gravity.START))
        root.setDrawerTitle(GravityCompat.START, "导航菜单")
        root.setOnApplyWindowInsetsListener { _, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
            bar.setPadding(bars.left + 8.dp, bars.top + 4.dp, bars.right + 16.dp, 4.dp)
            drawer.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
        toggle.setOnClickListener { root.openDrawer(drawer) }
        show(null)
        return root
    }

    val appVersion: String
        get() = context.getString(R.string.app_version, BuildConfig.VERSION_NAME, BuildConfig.VERSION_CODE)

    fun addBrand(container: LinearLayout, heading: Boolean = false) {
        val row = if (container.orientation == LinearLayout.HORIZONTAL) container else LinearLayout(context).apply {
            gravity = Gravity.CENTER_VERTICAL
            container.addView(this, MATCH_PARENT, WRAP_CONTENT)
        }
        row.addView(ImageView(context).apply { setImageResource(R.drawable.anchor) }, 28.dp, 28.dp)
        row.addView(LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            addView(TextView(context).apply {
                setText(R.string.app_name)
                textSize = 16f
                includeFontPadding = false
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.BLACK)
                if (heading) {
                    isAccessibilityHeading = true
                    accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
                }
            })
            addView(TextView(context).apply {
                text = appVersion
                textSize = 12f
                includeFontPadding = false
                setTextColor(Color.rgb(82, 82, 82))
                textDirection = View.TEXT_DIRECTION_LTR
            })
        }, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginStart = 10.dp })
    }

    fun availability(bound: Boolean, busy: Boolean) {
        buttons.getValue(PhonePage.DEVICES).visibility = if (bound) View.VISIBLE else View.GONE
        buttons.getValue(PhonePage.BIND).visibility = if (bound || busy) View.GONE else View.VISIBLE
    }

    fun show(page: PhonePage?) {
        bar.visibility = if (page == null) View.GONE else View.VISIBLE
        if (page == null) root.closeDrawer(drawer, false)
        root.setDrawerLockMode(if (page == null) DrawerLayout.LOCK_MODE_LOCKED_CLOSED else DrawerLayout.LOCK_MODE_UNLOCKED)
        buttons.forEach { (destination, button) ->
            button.isSelected = page == destination
            button.setTextColor(if (button.isSelected) Color.WHITE else Color.BLACK)
            button.background = GradientDrawable().apply {
                cornerRadius = 10.dp.toFloat()
                setColor(if (button.isSelected) Color.BLACK else Color.WHITE)
            }
        }
    }

    fun close(): Boolean {
        if (!root.isDrawerVisible(drawer)) return false
        root.closeDrawer(drawer)
        return true
    }
}
