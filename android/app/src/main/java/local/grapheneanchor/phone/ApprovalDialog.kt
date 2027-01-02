package local.grapheneanchor.phone

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import kotlin.math.roundToInt

// A second Window would cause MainActivity to lose focus and stop verification.
// Keep the dialog, including all private content, inside its secure window.
@SuppressLint("ViewConstructor")
internal class ApprovalDialog(context: Context, title: String) : FrameLayout(context) {
    private val Int.dp get() = (this * resources.displayMetrics.density).roundToInt()
    val body = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(20.dp, 18.dp, 20.dp, 20.dp)
    }
    private val scroll = ScrollView(context).apply {
        accessibilityPaneTitle = title
        isFocusableInTouchMode = true
        descendantFocusability = FOCUS_BEFORE_DESCENDANTS
        clipToOutline = true
        background = GradientDrawable().apply {
            cornerRadius = 24.dp.toFloat()
            setColor(Color.WHITE)
        }
        addView(body, MATCH_PARENT, WRAP_CONTENT)
    }

    init {
        isClickable = true // Tapping outside never dismisses or decides a request.
        isSaveFromParentEnabled = false
        importantForAutofill = IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        importantForContentCapture = IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
        setBackgroundColor(0x73000000)
        addView(scroll, LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.CENTER))
        setOnApplyWindowInsetsListener { _, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or
                WindowInsets.Type.ime())
            setPadding(bars.left + 16.dp, bars.top + 24.dp, bars.right + 16.dp, bars.bottom + 24.dp)
            insets
        }
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val available = MeasureSpec.getSize(widthMeasureSpec) - paddingLeft - paddingRight
        scroll.layoutParams.width = available.coerceIn(0, 440.dp)
        super.onMeasure(widthMeasureSpec, heightMeasureSpec)
    }

    fun focusContent() {
        requestApplyInsets()
        scroll.requestFocus()
    }
}
