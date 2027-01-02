package local.grapheneanchor.phone

import android.animation.ValueAnimator
import android.annotation.SuppressLint
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.view.accessibility.AccessibilityNodeInfo
import android.view.animation.DecelerateInterpolator
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.NumberPicker
import android.widget.TextView
import kotlin.math.roundToInt

@SuppressLint("ViewConstructor") // Programmatic only. A live selection and callback are required.
internal class DurationWheel(
    context: Context,
    title: String,
    labels: List<String>,
    selectedIndex: Int,
    private val onClose: (Int?) -> Unit
) : FrameLayout(context) {
    private val Int.dp get() = (this * resources.displayMetrics.density).roundToInt()
    private val picker: Picker

    init {
        require(selectedIndex in labels.indices)
        isSaveFromParentEnabled = false
        filterTouchesWhenObscured = true
        importantForAutofill = IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
        setBackgroundColor(0x66000000)
        setOnClickListener { cancel() }

        val cancel = action(R.string.cancel).apply {
            setTextColor(Color.DKGRAY)
            setOnClickListener { cancel() }
        }
        val done = action(R.string.duration_done).apply {
            setTypeface(null, Typeface.BOLD)
            setTextColor(ColorStateList(
                arrayOf(intArrayOf(-android.R.attr.state_enabled), intArrayOf()),
                intArrayOf(Color.LTGRAY, context.getColor(R.color.approval_green))
            ))
        }
        val header = LinearLayout(context).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(cancel)
            addView(TextView(context).apply {
                text = title
                textSize = 17f
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.BLACK)
                gravity = Gravity.CENTER
                isAccessibilityHeading = true
            }, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
            addView(done)
        }
        picker = Picker(context, done).apply {
            minValue = 0
            maxValue = labels.lastIndex
            wrapSelectorWheel = false
            displayedValues = labels.toTypedArray()
            value = selectedIndex
            selectionDividerHeight = 0
            textSize = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 21f, resources.displayMetrics)
            setTextColor(Color.BLACK)
            descendantFocusability = FOCUS_BLOCK_DESCENDANTS
            isFocusableInTouchMode = true
            filterTouchesWhenObscured = true
            // Keep the displayed label read-only, including accessibility text edits.
            for (i in 0 until childCount) {
                (getChildAt(i) as? EditText)?.apply {
                    keyListener = null
                    showSoftInputOnFocus = false
                    accessibilityDelegate = ReadOnlyLabel
                }
            }
            setOnClickListener { }
            setOnLongClickListener { true }
            setOnValueChangedListener { view, _, _ -> view.performHapticFeedback(HapticFeedbackConstants.SEGMENT_TICK) }
        }
        done.setOnClickListener { if (done.isEnabled) onClose(picker.value) }
        val wheel = FrameLayout(context).apply {
            addView(View(context).apply {
                background = GradientDrawable().apply {
                    cornerRadius = 12.dp.toFloat()
                    setColor(context.getColor(R.color.approval_soft))
                }
            }, LayoutParams(MATCH_PARENT, 52.dp, Gravity.CENTER))
            addView(picker, MATCH_PARENT, MATCH_PARENT)
        }
        val sheet = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            isClickable = true
            importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
            accessibilityPaneTitle = title
            background = GradientDrawable().apply {
                val radius = 24.dp.toFloat()
                cornerRadii = floatArrayOf(radius, radius, radius, radius, 0f, 0f, 0f, 0f)
                setColor(Color.WHITE)
            }
            addView(header, MATCH_PARENT, WRAP_CONTENT)
            addView(wheel, LinearLayout.LayoutParams(MATCH_PARENT, 192.dp, 1f))
        }
        addView(sheet, LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.BOTTOM))
        if (ValueAnimator.areAnimatorsEnabled()) {
            sheet.translationY = 260.dp.toFloat()
            sheet.animate().translationY(0f).setDuration(220).setInterpolator(DecelerateInterpolator())
        }
        setOnApplyWindowInsetsListener { _, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
            setPadding(0, bars.top, 0, 0)
            sheet.setPadding(bars.left + 16.dp, 8.dp, bars.right + 16.dp, bars.bottom + 16.dp)
            insets
        }
    }

    fun focusPicker() { picker.requestFocus() }
    fun cancel() { onClose(null) }

    private object ReadOnlyLabel : AccessibilityDelegate() {
        override fun onInitializeAccessibilityNodeInfo(host: View, info: AccessibilityNodeInfo) {
            super.onInitializeAccessibilityNodeInfo(host, info)
            info.isEditable = false
            info.removeAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SET_TEXT)
        }

        override fun performAccessibilityAction(host: View, action: Int, args: Bundle?): Boolean {
            if (action == AccessibilityNodeInfo.ACTION_SET_TEXT) return false
            return super.performAccessibilityAction(host, action, args)
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        requestApplyInsets()
    }

    private fun action(label: Int) = Button(context, null, android.R.attr.borderlessButtonStyle).apply {
        setText(label)
        textSize = 16f
        minWidth = 64.dp
        minHeight = 48.dp
        setPadding(8.dp, 0, 8.dp, 0)
        filterTouchesWhenObscured = true
    }

    // NumberPicker reports IDLE before finishing a tap or snapping to the nearest row.
    // Wait for a frame without a scroll step before allowing confirmation.
    private class Picker(context: Context, private val done: Button) : NumberPicker(context) {
        private var touching = false
        private var stepping = false

        override fun dispatchTouchEvent(event: MotionEvent): Boolean {
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    touching = true
                    done.isEnabled = false
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    touching = false
                    postInvalidateOnAnimation()
                }
            }
            return super.dispatchTouchEvent(event)
        }

        override fun scrollBy(x: Int, y: Int) {
            stepping = true
            super.scrollBy(x, y)
        }

        override fun computeScroll() {
            stepping = false
            super.computeScroll()
            done.isEnabled = !touching && !stepping
            if (stepping) postInvalidateOnAnimation()
        }
    }
}
