package local.grapheneanchor.phone

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Rect
import android.view.View
import android.view.ViewTreeObserver
import android.view.animation.LinearInterpolator

internal fun animateRipples(waiting: Boolean, visible: Boolean, focused: Boolean, motionEnabled: Boolean) =
    waiting && visible && focused && motionEnabled

/** Decorative only. The neighboring live heading carries the full connection state. */
internal class BluetoothRipples(context: Context) : View(context) {
    private val blue = context.getColor(R.color.timer_blue)
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val symbol = Path().apply {
        moveTo(-9f, -9f)
        lineTo(9f, 8f)
        lineTo(0f, 16f)
        lineTo(0f, -16f)
        lineTo(9f, -8f)
        lineTo(-9f, 9f)
    }
    private val bounds = Rect()
    private val scroll = ViewTreeObserver.OnScrollChangedListener { updateMotion() }
    private val scale = ValueAnimator.DurationScaleChangeListener { updateMotion() }
    private val wave = ValueAnimator.ofFloat(0f, 1f).apply {
        duration = 3200
        repeatCount = ValueAnimator.INFINITE
        interpolator = LinearInterpolator()
        addUpdateListener { invalidate() }
    }
    private var visible = false
    var waiting = false
        set(value) {
            if (field == value) return
            field = value
            updateMotion()
            invalidate()
        }

    init {
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        ValueAnimator.registerDurationScaleChangeListener(scale)
        viewTreeObserver.addOnScrollChangedListener(scroll)
    }

    override fun onVisibilityAggregated(isVisible: Boolean) {
        super.onVisibilityAggregated(isVisible)
        visible = isVisible
        updateMotion()
    }

    override fun onWindowFocusChanged(hasWindowFocus: Boolean) {
        super.onWindowFocusChanged(hasWindowFocus)
        updateMotion()
    }

    override fun onLayout(changed: Boolean, left: Int, top: Int, right: Int, bottom: Int) {
        super.onLayout(changed, left, top, right, bottom)
        updateMotion()
    }

    override fun onDetachedFromWindow() {
        visible = false
        wave.cancel()
        ValueAnimator.unregisterDurationScaleChangeListener(scale)
        viewTreeObserver.removeOnScrollChangedListener(scroll)
        super.onDetachedFromWindow()
    }

    private fun updateMotion() {
        val shown = visible && isAttachedToWindow && getLocalVisibleRect(bounds)
        val animate = animateRipples(waiting, shown, hasWindowFocus(), ValueAnimator.areAnimatorsEnabled())
        if (animate == wave.isStarted) return
        if (animate) wave.start() else wave.cancel()
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val unit = minOf(width, height) / 144f
        canvas.save()
        canvas.translate(width / 2f, height / 2f)
        canvas.scale(unit, unit)
        if (waiting) {
            val phase = if (wave.isStarted) wave.animatedFraction else 0.12f
            paint.style = Paint.Style.STROKE
            paint.strokeWidth = 1.2f
            paint.color = blue
            repeat(3) { index ->
                val t = (phase + index / 3f) % 1f
                val radius = 28f + 43f * t
                paint.alpha = (85f * minOf(t * 8f, 1f) * (1f - t)).toInt()
                canvas.drawCircle(0f, 0f, radius, paint)
            }
        }
        paint.style = Paint.Style.FILL
        paint.color = blue
        canvas.drawCircle(0f, 0f, 28f, paint)
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 2.8f
        paint.color = Color.WHITE
        canvas.drawPath(symbol, paint)
        canvas.restore()
    }
}
