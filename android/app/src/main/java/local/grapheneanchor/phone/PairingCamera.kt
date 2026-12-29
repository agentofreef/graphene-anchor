package local.grapheneanchor.phone

import android.Manifest.permission.CAMERA
import android.app.Activity
import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager.PERMISSION_GRANTED
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ImageFormat
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.ImageReader
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.util.Size
import android.view.Gravity
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import com.google.zxing.DecodeHintType
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.multi.qrcode.detector.MultiDetector
import com.google.zxing.qrcode.decoder.Decoder
import java.util.UUID
import kotlin.math.abs
import kotlin.math.roundToInt

internal object ScanHandoff {
    private val handler = Handler(Looper.getMainLooper())
    private var token: String? = null
    private var pending: PairingWindow? = null
    private val expire = Runnable { reset() }

    @Synchronized private fun reset() {
        handler.removeCallbacks(expire)
        pending?.clear()
        pending = null
        token = null
    }

    @Synchronized fun begin(): String {
        reset()
        return UUID.randomUUID().toString().also { token = it }
    }

    @Synchronized fun publish(expected: String, text: String): Boolean {
        if (token != expected || pending != null) return false
        val scanned = runCatching { PairingWindow.fromMac(text) }.getOrNull() ?: return false
        pending = scanned
        handler.postDelayed(expire, scanned.deadline - SystemClock.elapsedRealtime())
        return true
    }

    @Synchronized fun take(expected: String): PairingWindow? {
        if (token != expected) return null
        val result = pending
        if (result == null || !result.live()) {
            reset()
            return null
        }
        pending = null
        reset()
        return result
    }

    @Synchronized fun discard(expected: String?) {
        if (token == expected) reset()
    }
}

class PairingCamera : Activity() {
    companion object {
        const val TOKEN = "local.grapheneanchor.phone.SCAN_TOKEN"
        private const val CAMERA_REQUEST = 1
        private const val NO_PERMISSION = "未获得相机权限，请允许相机访问或选择「校验码登录」"
    }

    private val power by lazy { checkNotNull(getSystemService(PowerManager::class.java)) }
    private val keyguard by lazy { checkNotNull(getSystemService(KeyguardManager::class.java)) }
    private val manager by lazy { checkNotNull(getSystemService(CameraManager::class.java)) }
    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = end()
    }
    private lateinit var viewport: FrameLayout
    private var resumed = false
    private var top = false
    private var requesting = false
    private var active = false
    private var device: CameraDevice? = null
    private var session: CameraCaptureSession? = null
    private var frames: QrFrames? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setResult(RESULT_CANCELED)
        setRecentsScreenshotEnabled(false)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE or WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        window.setHideOverlayWindows(true)
        registerReceiver(screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF), RECEIVER_NOT_EXPORTED)
        if (savedInstanceState != null) return end("扫码已中断，请重新扫码")
        setContentView(scannerView())
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        updateCamera()
    }

    override fun onTopResumedActivityChanged(isTopResumedActivity: Boolean) {
        super.onTopResumedActivityChanged(isTopResumedActivity)
        top = isTopResumedActivity
        updateCamera()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) updateCamera() else if (active) end()
    }

    override fun onPause() {
        resumed = false
        if (!requesting) end()
        super.onPause()
    }

    override fun onStop() {
        end()
        super.onStop()
    }

    override fun onDestroy() {
        releaseCamera()
        unregisterReceiver(screenOff)
        super.onDestroy()
    }

    private fun foreground() = resumed && top && hasWindowFocus() && !isFinishing && !isDestroyed &&
        power.isInteractive && !keyguard.isKeyguardLocked && !keyguard.isDeviceLocked

    private fun updateCamera() {
        if (!foreground()) {
            if (active) end()
            return
        }
        if (active || requesting) return
        if (checkSelfPermission(CAMERA) != PERMISSION_GRANTED) {
            requesting = true
            try {
                requestPermissions(arrayOf(CAMERA), CAMERA_REQUEST)
            } catch (_: RuntimeException) {
                end(NO_PERMISSION)
            }
            return
        }
        active = true
        cameraStep {
            val lens = selectLens() ?: return@cameraStep end("没有可用的相机")
            viewport.addView(preview(lens), FrameLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT, Gravity.CENTER))
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (!requesting || isFinishing || isDestroyed) return
        requesting = false
        if (requestCode != CAMERA_REQUEST || permissions.singleOrNull() != CAMERA ||
            grantResults.singleOrNull() != PERMISSION_GRANTED || checkSelfPermission(CAMERA) != PERMISSION_GRANTED
        ) return end(NO_PERMISSION)
        updateCamera()
    }

    private fun cameraStep(action: () -> Unit) {
        if (!active || !foreground()) return end()
        try {
            if (checkSelfPermission(CAMERA) != PERMISSION_GRANTED) return end(NO_PERMISSION)
            action()
        } catch (_: SecurityException) {
            end(NO_PERMISSION)
        } catch (_: Exception) {
            end("相机不可用，已取消扫码")
        }
    }

    private fun end(message: String? = null) {
        releaseCamera()
        if (isFinishing || isDestroyed) return
        if (message != null) Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
        finish()
    }

    private fun releaseCamera() {
        active = false
        session?.close()
        session = null
        device?.close()
        device = null
        frames?.close()
        frames = null
    }

    private data class Lens(val id: String, val info: CameraCharacteristics, val size: Size)

    private fun selectLens(): Lens? = manager.cameraIdList.mapNotNull { id ->
        val info = manager.getCameraCharacteristics(id)
        val outputs = info[CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP] ?: return@mapNotNull null
        val previewSizes = outputs.getOutputSizes(SurfaceHolder::class.java).orEmpty()
        val size = outputs.getOutputSizes(ImageFormat.YUV_420_888).orEmpty()
            .filter { it in previewSizes && it.width <= 1920 && it.height <= 1080 }
            .minByOrNull { abs(it.width - 1280) + abs(it.height - 960) } ?: return@mapNotNull null
        Lens(id, info, size)
    }.minByOrNull { if (it.info[CameraCharacteristics.LENS_FACING] == CameraCharacteristics.LENS_FACING_BACK) 0 else 1 }

    private fun preview(lens: Lens) = object : SurfaceView(this), SurfaceHolder.Callback {
        private var opening = false

        init {
            setSecure(true)
            holder.setFixedSize(lens.size.width, lens.size.height)
            holder.addCallback(this)
        }

        override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
            val orientation = lens.info[CameraCharacteristics.SENSOR_ORIENTATION] ?: 0
            val swap = (orientation - (display?.rotation ?: 0) * 90) % 180 != 0
            val width = if (swap) lens.size.height else lens.size.width
            val height = if (swap) lens.size.width else lens.size.height
            val scale = minOf(
                MeasureSpec.getSize(widthMeasureSpec).toFloat() / width,
                MeasureSpec.getSize(heightMeasureSpec).toFloat() / height
            )
            setMeasuredDimension((width * scale).roundToInt(), (height * scale).roundToInt())
        }

        override fun surfaceCreated(holder: SurfaceHolder) = Unit

        override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
            if (opening) return
            opening = true
            cameraStep {
                if (checkSelfPermission(CAMERA) != PERMISSION_GRANTED) return@cameraStep end(NO_PERMISSION)
                manager.openCamera(lens.id, mainExecutor, object : CameraDevice.StateCallback() {
                    override fun onOpened(camera: CameraDevice) {
                        device = camera
                        cameraStep { configure(camera, lens, holder) }
                    }

                    override fun onDisconnected(camera: CameraDevice) {
                        if (device !== camera) camera.close()
                        end("相机已断开")
                    }

                    override fun onError(camera: CameraDevice, error: Int) = onDisconnected(camera)
                })
            }
        }

        override fun surfaceDestroyed(holder: SurfaceHolder) = end()
    }

    private fun configure(camera: CameraDevice, lens: Lens, holder: SurfaceHolder) {
        val analyzer = QrFrames(lens.size) { text ->
            mainExecutor.execute {
                cameraStep {
                    if (text == null) return@cameraStep end("请只扫描 Mac 上的一个绑定码")
                    val token = intent.getStringExtra(TOKEN)
                    if (token == null || !ScanHandoff.publish(token, text)) {
                        return@cameraStep end("绑定码无效或已过期，请检查两端时间并刷新二维码")
                    }
                    setResult(RESULT_OK, Intent().putExtra(TOKEN, token))
                    end()
                }
            }
        }
        frames = analyzer
        val surfaces = listOf(holder.surface, analyzer.surface)
        val request = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
            surfaces.forEach(::addTarget)
            val focus = CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE
            if (lens.info[CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES]?.contains(focus) == true) {
                set(CaptureRequest.CONTROL_AF_MODE, focus)
            }
        }.build()
        val callback = object : CameraCaptureSession.StateCallback() {
            override fun onConfigured(configured: CameraCaptureSession) {
                session = configured
                cameraStep { configured.setRepeatingRequest(request, null, null) }
            }

            override fun onConfigureFailed(failed: CameraCaptureSession) = end("无法启动相机预览")
        }
        val outputs = surfaces.map { OutputConfiguration(it) }
        camera.createCaptureSession(SessionConfiguration(SessionConfiguration.SESSION_REGULAR, outputs, mainExecutor, callback))
    }

    private val Int.dp get() = (this * resources.displayMetrics.density).roundToInt()

    private fun scannerView() = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER_HORIZONTAL
        setBackgroundColor(Color.BLACK)
        setOnApplyWindowInsetsListener { _, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
            val available = windowManager.currentWindowMetrics.bounds.width() - bars.left - bars.right
            val margin = maxOf(20.dp, (available - 480.dp) / 2)
            setPadding(bars.left + margin, bars.top + 16.dp, bars.right + margin, bars.bottom + 16.dp)
            insets
        }
        addView(TextView(context).apply {
            setText(R.string.scan_mac)
            textSize = 22f
            setTextColor(Color.WHITE)
            setTypeface(null, Typeface.BOLD)
            setPadding(0, 0, 0, 16.dp)
        })
        viewport = object : FrameLayout(context) {
            private val mark = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = Color.WHITE
                strokeWidth = 3.dp.toFloat()
            }

            override fun dispatchDraw(canvas: Canvas) {
                super.dispatchDraw(canvas)
                val preview = getChildAt(0) ?: return
                val edge = minOf(preview.width, preview.height) * 0.43f
                val length = minOf(24.dp.toFloat(), edge / 4)
                canvas.save()
                canvas.translate(width / 2f, height / 2f)
                repeat(4) {
                    canvas.drawLine(-edge, -edge, -edge + length, -edge, mark)
                    canvas.drawLine(-edge, -edge, -edge, -edge + length, mark)
                    canvas.rotate(90f)
                }
                canvas.restore()
            }
        }
        addView(viewport, LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))
        addView(TextView(context).apply {
            text = "仅在本机识别，不保存画面"
            textSize = 14f
            gravity = Gravity.CENTER
            setTextColor(Color.LTGRAY)
            setPadding(0, 16.dp, 0, 16.dp)
        })
        addView(Button(context).apply {
            text = "取消扫码"
            textSize = 16f
            minHeight = 52.dp
            filterTouchesWhenObscured = true
            setTextColor(Color.BLACK)
            background = RippleDrawable(ColorStateList.valueOf(Color.LTGRAY), GradientDrawable().apply {
                cornerRadius = 10.dp.toFloat()
                setColor(Color.WHITE)
            }, null)
            setOnClickListener { end() }
        }, MATCH_PARENT, WRAP_CONTENT)
    }
}

private class QrFrames(private val size: Size, private val deliver: (String?) -> Unit) {
    private val pixels = ByteArray(size.width * size.height)
    private val reader = ImageReader.newInstance(size.width, size.height, ImageFormat.YUV_420_888, 2)
    private val worker = Handler(HandlerThread("Pairing QR").apply { start() }.looper)
    private var nextFrame = 0L
    val surface get() = reader.surface

    init {
        reader.setOnImageAvailableListener(::analyze, worker)
    }

    private fun analyze(source: ImageReader) {
        try {
            source.acquireLatestImage()?.use { image ->
                val now = SystemClock.elapsedRealtime()
                if (now < nextFrame) return
                nextFrame = now + 100
                val plane = image.planes[0]
                val buffer = plane.buffer
                val offset = buffer.position()
                val stride = plane.rowStride
                if (stride == size.width) buffer.get(pixels) else repeat(size.height) { row ->
                    buffer.position(offset + row * stride)
                    buffer.get(pixels, row * size.width, size.width)
                }
            } ?: return
            deliver(decodeQr(pixels, size.width, size.height))
        } catch (_: ReaderException) {
            return
        } catch (_: Exception) {
            deliver(null)
        }
    }

    fun close() {
        reader.setOnImageAvailableListener(null, null)
        worker.removeCallbacksAndMessages(null)
        worker.post {
            reader.close()
            pixels.fill(0)
        }
        worker.looper.quitSafely()
    }
}

private fun decodeQr(pixels: ByteArray, width: Int, height: Int): String? {
    val source = PlanarYUVLuminanceSource(pixels, width, height, 0, 0, width, height, false)
    val codes = MultiDetector(HybridBinarizer(source).blackMatrix).detectMulti(mapOf(DecodeHintType.TRY_HARDER to true))
    if (codes.isEmpty()) throw NotFoundException.getNotFoundInstance()
    val decoded = Decoder().decode(codes.singleOrNull()?.bits ?: return null)
    return decoded.text.takeUnless { decoded.hasStructuredAppend() }
}
