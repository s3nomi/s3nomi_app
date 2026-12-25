package com.s3nomi.app

import android.annotation.SuppressLint
import android.app.Activity
import android.app.Dialog
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ImageFormat
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.SurfaceTexture
import android.graphics.drawable.GradientDrawable
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.ImageReader
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.util.Size
import android.util.TypedValue
import android.view.Gravity
import android.view.Surface
import android.view.TextureView
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

internal class QrScannerDialog(
    private val activity: Activity,
    private val maxDimension: Int,
    private val callbacks: QrScanSessionCallbacks,
    private val uiStrings: QrScannerUiStrings = QrScannerUiStrings(),
) : QrScanSessionHandle {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val closed = AtomicBoolean(false)
    private val suppressCancelEvent = AtomicBoolean(false)
    private val presentedNotified = AtomicBoolean(false)
    private val torchEnabled = AtomicBoolean(false)
    private val frameBusy = AtomicBoolean(false)

    private var dialog: Dialog? = null
    @Volatile
    private var textureView: TextureView? = null
    private var torchButton: Button? = null

    private val cameraLock = Any()
    private var cameraThread: HandlerThread? = null
    private var cameraHandler: Handler? = null
    private var cameraDevice: CameraDevice? = null
    private var captureSession: CameraCaptureSession? = null
    private var imageReader: ImageReader? = null
    private var previewSurface: Surface? = null
    private var previewRequestBuilder: CaptureRequest.Builder? = null
    private var surfaceAvailable: Boolean = false
    private var pendingCloseCount: Int = 0
    private var deferredSurfaceTexture: SurfaceTexture? = null
    private var cameraOpenInFlight: Boolean = false
    private var pendingOpenThread: HandlerThread? = null
    private var previewSize: Size? = null
    private var sensorOrientation: Int = 90
    private var selectedCameraId: String? = null
    private var flashAvailable: Boolean = false
    private var torchSupported: Boolean = false

    fun start(): Boolean {
        val manager = activity.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
        if (manager == null) {
            callbacks.onStartFailed("camera_unavailable", "Camera service is unavailable on this device")
            return false
        }
        val chosen = resolveCameraConfig(manager)
        if (chosen == null) {
            callbacks.onStartFailed("camera_unavailable", "No camera hardware is available on this device")
            return false
        }
        selectedCameraId = chosen.cameraId
        sensorOrientation = chosen.sensorOrientation
        flashAvailable = chosen.flashAvailable
        previewSize = chosen.previewSize

        val analysisSize = chosen.analysisSize
        val thread = HandlerThread("s3nomi-qr-camera2").apply {
            isDaemon = true
            start()
        }
        val handler = Handler(thread.looper)
        val reader = ImageReader.newInstance(
            analysisSize.width,
            analysisSize.height,
            ImageFormat.YUV_420_888,
            2,
        )
        reader.setOnImageAvailableListener(::handleImageAvailable, handler)
        synchronized(cameraLock) {
            cameraThread = thread
            cameraHandler = handler
            imageReader = reader
        }

        try {
            val scannerDialog = buildDialog(activity)
            dialog = scannerDialog
            scannerDialog.show()
        } catch (t: Throwable) {
            suppressCancelEvent.set(true)
            teardown()
            callbacks.onStartFailed(
                "camera_unavailable",
                "Failed displaying QR scanner: ${t.message ?: t.javaClass.simpleName}",
            )
            return false
        }
        return true
    }

    override fun stopSilently() {
        suppressCancelEvent.set(true)
        teardown()
    }

    private fun teardown() {
        if (!closed.compareAndSet(false, true)) return
        val runTeardown = Runnable {
            closeCameraResources()
            val d = dialog
            dialog = null
            textureView?.surfaceTextureListener = null
            textureView = null
            torchButton = null
            if (d != null && d.isShowing) {
                try {
                    d.dismiss()
                } catch (_: RuntimeException) {
                }
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            runTeardown.run()
        } else {
            mainHandler.post(runTeardown)
        }
    }

    private fun closeCameraResources(surfaceTextureToRelease: SurfaceTexture? = null): Boolean {
        val session: CameraCaptureSession?
        val device: CameraDevice?
        val reader: ImageReader?
        val surface: Surface?
        val thread: HandlerThread?
        val handler: Handler?
        var staleDeferred: SurfaceTexture? = null
        val shouldStartCloseBlock: Boolean
        val textureDeferred: Boolean
        val openInFlight: Boolean
        synchronized(cameraLock) {
            session = captureSession
            captureSession = null
            device = cameraDevice
            cameraDevice = null
            reader = imageReader
            imageReader = null
            surface = previewSurface
            previewSurface = null
            thread = cameraThread
            cameraThread = null
            handler = cameraHandler
            cameraHandler = null
            previewRequestBuilder = null
            openInFlight = cameraOpenInFlight

            val hasResourcesToClose = session != null || device != null || surface != null || reader != null
            if (hasResourcesToClose) {
                pendingCloseCount += 1
                if (surfaceTextureToRelease != null) {
                    if (deferredSurfaceTexture != null && deferredSurfaceTexture !== surfaceTextureToRelease) {
                        staleDeferred = deferredSurfaceTexture
                    }
                    deferredSurfaceTexture = surfaceTextureToRelease
                }
                shouldStartCloseBlock = true
                textureDeferred = surfaceTextureToRelease != null
            } else if (surfaceTextureToRelease != null && pendingCloseCount > 0) {
                if (deferredSurfaceTexture != null && deferredSurfaceTexture !== surfaceTextureToRelease) {
                    staleDeferred = deferredSurfaceTexture
                }
                deferredSurfaceTexture = surfaceTextureToRelease
                shouldStartCloseBlock = false
                textureDeferred = true
            } else {
                shouldStartCloseBlock = false
                textureDeferred = false
            }
        }
        torchEnabled.set(false)
        try {
            staleDeferred?.release()
        } catch (_: RuntimeException) {
        }
        if (!shouldStartCloseBlock) {
            quitOrDeferThread(thread, handler, openInFlight)
            return !textureDeferred
        }

        if (reader != null) {
            try {
                reader.setOnImageAvailableListener(null, null)
            } catch (_: RuntimeException) {
            }
        }
        val closeBlock = Runnable {
            try {
                try {
                    session?.stopRepeating()
                } catch (_: RuntimeException) {
                } catch (_: CameraAccessException) {
                }
                try {
                    session?.close()
                } catch (_: RuntimeException) {
                }
                try {
                    device?.close()
                } catch (_: RuntimeException) {
                }
                try {
                    reader?.close()
                } catch (_: RuntimeException) {
                }
                try {
                    surface?.release()
                } catch (_: RuntimeException) {
                }
            } finally {
                val texToRelease: SurfaceTexture?
                synchronized(cameraLock) {
                    pendingCloseCount = (pendingCloseCount - 1).coerceAtLeast(0)
                    if (pendingCloseCount == 0) {
                        texToRelease = deferredSurfaceTexture
                        deferredSurfaceTexture = null
                    } else {
                        texToRelease = null
                    }
                }
                try {
                    texToRelease?.release()
                } catch (_: RuntimeException) {
                }
            }
        }
        if (handler != null && thread != null && Thread.currentThread() !== thread) {
            val posted = try {
                handler.post(closeBlock)
            } catch (_: RuntimeException) {
                false
            }
            if (posted) {
                quitOrDeferThread(thread, handler, openInFlight)
                return !textureDeferred
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            Thread(closeBlock, "s3nomi-qr-camera2-close").apply {
                isDaemon = true
                start()
            }
        } else {
            closeBlock.run()
        }
        quitOrDeferThread(thread, handler, openInFlight)
        return !textureDeferred
    }

    private fun quitOrDeferThread(thread: HandlerThread?, handler: Handler?, openInFlight: Boolean) {
        if (thread == null) return
        if (openInFlight && handler != null) {
            val shouldDefer = synchronized(cameraLock) {
                if (cameraOpenInFlight) {
                    pendingOpenThread = thread
                    true
                } else {
                    false
                }
            }
            if (shouldDefer) {
                val postedFallback = try {
                    handler.postDelayed(
                        {
                            val timedOutThread: HandlerThread?
                            synchronized(cameraLock) {
                                if (pendingOpenThread === thread) {
                                    pendingOpenThread = null
                                    cameraOpenInFlight = false
                                    timedOutThread = thread
                                } else {
                                    timedOutThread = null
                                }
                            }
                            timedOutThread?.quitSafely()
                        },
                        3_000L,
                    )
                } catch (_: RuntimeException) {
                    false
                }
                if (!postedFallback) {
                    synchronized(cameraLock) {
                        if (pendingOpenThread === thread) {
                            pendingOpenThread = null
                            cameraOpenInFlight = false
                        }
                    }
                    thread.quitSafely()
                }
                return
            }
        }
        thread.quitSafely()
    }

    private data class CameraConfig(
        val cameraId: String,
        val sensorOrientation: Int,
        val flashAvailable: Boolean,
        val previewSize: Size,
        val analysisSize: Size,
    )

    private fun resolveCameraConfig(manager: CameraManager): CameraConfig? {
        return try {
            val ids = manager.cameraIdList
            if (ids.isEmpty()) return null
            var fallbackId: String? = null
            var backId: String? = null
            for (id in ids) {
                val chars = manager.getCameraCharacteristics(id)
                val facing = chars.get(CameraCharacteristics.LENS_FACING)
                if (fallbackId == null) fallbackId = id
                if (facing == CameraCharacteristics.LENS_FACING_BACK && backId == null) {
                    backId = id
                    break
                }
            }
            val chosenId = backId ?: fallbackId ?: return null
            val chars = manager.getCameraCharacteristics(chosenId)
            val orientation = chars.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
            val hasFlash = chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
            val map = chars.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
            val previewChoices = map?.getOutputSizes(SurfaceTexture::class.java)
            val analysisChoices = map?.getOutputSizes(ImageFormat.YUV_420_888)
            val targetPreview = selectPreferredSize(previewChoices, 1920, 1080)
            val targetAnalysis = selectPreferredSize(analysisChoices, 1920, 1080)
            CameraConfig(
                cameraId = chosenId,
                sensorOrientation = orientation,
                flashAvailable = hasFlash,
                previewSize = targetPreview,
                analysisSize = targetAnalysis,
            )
        } catch (_: CameraAccessException) {
            null
        } catch (_: SecurityException) {
            null
        } catch (_: RuntimeException) {
            null
        }
    }

    private fun selectPreferredSize(choices: Array<Size>?, targetW: Int, targetH: Int): Size {
        if (choices.isNullOrEmpty()) return Size(1280, 720)
        val exact1080 = choices.firstOrNull {
            (it.width == targetW && it.height == targetH) ||
                (it.width == targetH && it.height == targetW)
        }
        if (exact1080 != null) return exact1080
        val exact720 = choices.firstOrNull {
            (it.width == 1280 && it.height == 720) ||
                (it.width == 720 && it.height == 1280)
        }
        if (exact720 != null) return exact720
        val withinCap = choices.filter {
            maxOf(it.width, it.height) <= 1920 && minOf(it.width, it.height) >= 480
        }
        if (withinCap.isNotEmpty()) {
            return withinCap.maxByOrNull { it.width.toLong() * it.height.toLong() } ?: withinCap.first()
        }
        return choices.minByOrNull {
            val area = it.width.toLong() * it.height.toLong()
            kotlin.math.abs(area - (1280L * 720L))
        } ?: Size(1280, 720)
    }

    private fun buildDialog(activity: Activity): Dialog {
        val scannerDialog = Dialog(activity, android.R.style.Theme_Black_NoTitleBar_Fullscreen)
        scannerDialog.window?.let { win ->
            win.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
            win.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        scannerDialog.setCancelable(true)
        scannerDialog.setCanceledOnTouchOutside(false)
        scannerDialog.setOnCancelListener {
            handleUserCancelled()
        }
        scannerDialog.setOnDismissListener {
            if (!closed.get() && !suppressCancelEvent.get()) {
                handleUserCancelled()
            } else {
                closeCameraResources()
            }
        }

        val root = FrameLayout(activity).apply {
            setBackgroundColor(Color.BLACK)
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
        }

        val preview = TextureView(activity).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                override fun onSurfaceTextureAvailable(surface: SurfaceTexture, width: Int, height: Int) {
                    synchronized(cameraLock) {
                        surfaceAvailable = true
                    }
                    configurePreviewTransform(this@apply, width, height)
                    openCamera(surface)
                }

                override fun onSurfaceTextureSizeChanged(surface: SurfaceTexture, width: Int, height: Int) {
                    configurePreviewTransform(this@apply, width, height)
                }

                override fun onSurfaceTextureDestroyed(surface: SurfaceTexture): Boolean {
                    synchronized(cameraLock) {
                        surfaceAvailable = false
                    }
                    return closeCameraResources(surfaceTextureToRelease = surface)
                }

                override fun onSurfaceTextureUpdated(surface: SurfaceTexture) {}
            }
        }
        textureView = preview
        root.addView(preview)

        val reticule = QrReticuleOverlayView(activity).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        root.addView(reticule)

        val caption = TextView(activity).apply {
            text = uiStrings.promptText
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            gravity = Gravity.CENTER
            background = pillBackground(Color.argb(200, 0, 0, 0), Color.argb(140, 255, 255, 255), dp(1f), dp(20f))
            setPadding(dp(18f).toInt(), dp(10f).toInt(), dp(18f).toInt(), dp(10f).toInt())
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
        }
        val topBar = FrameLayout(activity).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.TOP,
            )
            setPadding(dp(16f).toInt(), dp(28f).toInt(), dp(16f).toInt(), dp(12f).toInt())
        }
        topBar.addView(
            caption,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER_HORIZONTAL,
            ),
        )
        root.addView(topBar)

        val bottomBar = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM,
            )
            setPadding(dp(16f).toInt(), dp(12f).toInt(), dp(16f).toInt(), dp(32f).toInt())
        }

        val cancelBtn = createControlButton(
            label = uiStrings.cancelLabel,
            contentDesc = uiStrings.cancelSemanticLabel,
            active = false,
        ).apply {
            setOnClickListener { handleUserCancelled() }
        }
        val cancelLp = if (flashAvailable) {
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        } else {
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            )
        }
        if (!flashAvailable) {
            cancelBtn.maxWidth = dp(280f).toInt()
        }
        bottomBar.addView(cancelBtn, cancelLp)

        if (flashAvailable) {
            torchSupported = true
            val torchBtn = createControlButton(
                label = uiStrings.flashOffLabel,
                contentDesc = uiStrings.turnFlashOnSemanticLabel,
                active = false,
            ).apply {
                setOnClickListener { toggleTorch() }
            }
            val lp = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(12f).toInt()
            }
            bottomBar.addView(torchBtn, lp)
            torchButton = torchBtn
        }

        root.addView(bottomBar)
        applySystemBarInsets(root, topBar, bottomBar)
        scannerDialog.setContentView(root)
        return scannerDialog
    }

    private fun applySystemBarInsets(root: View, topBar: View, bottomBar: View) {
        val baseTopPad = dp(28f).toInt()
        val baseBottomPad = dp(32f).toInt()
        val horizPad = dp(16f).toInt()
        val bottomHorizPad = dp(16f).toInt()
        root.setOnApplyWindowInsetsListener { _, insets ->
            val topInset: Int
            val bottomInset: Int
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val bars = insets.getInsets(
                    WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout(),
                )
                topInset = bars.top
                bottomInset = bars.bottom
            } else {
                topInset = getLegacyInsetTop(insets)
                bottomInset = getLegacyInsetBottom(insets)
            }
            topBar.setPadding(horizPad, baseTopPad + topInset, horizPad, dp(12f).toInt())
            bottomBar.setPadding(bottomHorizPad, dp(12f).toInt(), bottomHorizPad, baseBottomPad + bottomInset)
            insets
        }
    }

    @Suppress("DEPRECATION")
    private fun getLegacyInsetTop(insets: WindowInsets): Int = insets.systemWindowInsetTop

    @Suppress("DEPRECATION")
    private fun getLegacyInsetBottom(insets: WindowInsets): Int = insets.systemWindowInsetBottom

    private fun createControlButton(label: String, contentDesc: String, active: Boolean): Button {
        val minTouchPx = dp(48f).toInt()
        return Button(activity).apply {
            text = label
            contentDescription = contentDesc
            isAllCaps = false
            gravity = Gravity.CENTER
            maxLines = 2
            minimumWidth = minTouchPx
            minimumHeight = minTouchPx
            minHeight = minTouchPx
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            setPadding(dp(14f).toInt(), dp(10f).toInt(), dp(14f).toInt(), dp(10f).toInt())
            applyButtonStyle(this, active)
        }
    }

    private fun applyButtonStyle(button: Button, active: Boolean) {
        if (active) {
            button.setTextColor(Color.BLACK)
            button.background = pillBackground(Color.WHITE, Color.WHITE, dp(1.5f), dp(26f))
        } else {
            button.setTextColor(Color.WHITE)
            button.background = pillBackground(Color.argb(215, 16, 16, 16), Color.WHITE, dp(1.5f), dp(26f))
        }
    }

    private fun pillBackground(fillColor: Int, strokeColor: Int, strokeWidthPx: Float, radiusPx: Float): GradientDrawable {
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = radiusPx
            setColor(fillColor)
            setStroke(maxOf(1, strokeWidthPx.toInt()), strokeColor)
        }
    }

    private fun toggleTorch() {
        if (!torchSupported || closed.get()) return
        val session: CameraCaptureSession
        val builder: CaptureRequest.Builder
        val handler: Handler?
        synchronized(cameraLock) {
            session = captureSession ?: return
            builder = previewRequestBuilder ?: return
            handler = cameraHandler
        }
        val next = !torchEnabled.get()
        try {
            builder.set(
                CaptureRequest.FLASH_MODE,
                if (next) CaptureRequest.FLASH_MODE_TORCH else CaptureRequest.FLASH_MODE_OFF,
            )
            session.setRepeatingRequest(builder.build(), null, handler)
            torchEnabled.set(next)
            torchButton?.let { btn ->
                btn.text = if (next) uiStrings.flashOnLabel else uiStrings.flashOffLabel
                btn.contentDescription =
                    if (next) uiStrings.turnFlashOffSemanticLabel else uiStrings.turnFlashOnSemanticLabel
                applyButtonStyle(btn, next)
            }
        } catch (_: CameraAccessException) {
        } catch (_: IllegalStateException) {
        } catch (_: RuntimeException) {
        }
    }

    private fun handleUserCancelled() {
        if (suppressCancelEvent.get()) {
            teardown()
            return
        }
        val shouldNotify = !closed.get()
        suppressCancelEvent.set(true)
        teardown()
        if (shouldNotify) {
            callbacks.onClosed("cancelled", null)
        }
    }

    @SuppressLint("MissingPermission")
    private fun openCamera(surfaceTexture: SurfaceTexture) {
        if (closed.get()) return
        val cameraId = selectedCameraId
        val manager = activity.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
        if (cameraId == null || manager == null) {
            failCameraOpen("camera_unavailable", "Camera device could not be initialized")
            return
        }
        val handler: Handler?
        synchronized(cameraLock) {
            if (closed.get() || cameraHandler == null) {
                handler = null
            } else {
                handler = cameraHandler
                cameraOpenInFlight = true
            }
        }
        if (handler == null) {
            failCameraOpen("camera_unavailable", "Camera device could not be initialized")
            return
        }
        try {
            manager.openCamera(
                cameraId,
                object : CameraDevice.StateCallback() {
                    override fun onOpened(camera: CameraDevice) {
                        val tvAvailable = textureView?.isAvailable == true
                        val shouldClose: Boolean
                        val threadToQuit: HandlerThread?
                        synchronized(cameraLock) {
                            cameraOpenInFlight = false
                            if (closed.get() || !surfaceAvailable || !tvAvailable || cameraThread == null || imageReader == null) {
                                shouldClose = true
                                threadToQuit = pendingOpenThread
                                pendingOpenThread = null
                            } else {
                                cameraDevice = camera
                                shouldClose = false
                                threadToQuit = null
                            }
                        }
                        if (shouldClose) {
                            try {
                                camera.close()
                            } catch (_: RuntimeException) {
                            }
                            threadToQuit?.quitSafely()
                            return
                        }
                        createCaptureSession(camera, surfaceTexture)
                    }

                    override fun onDisconnected(camera: CameraDevice) {
                        val threadToQuit: HandlerThread?
                        synchronized(cameraLock) {
                            cameraOpenInFlight = false
                            if (cameraDevice === camera) cameraDevice = null
                            threadToQuit = pendingOpenThread
                            pendingOpenThread = null
                        }
                        try {
                            camera.close()
                        } catch (_: RuntimeException) {
                        }
                        threadToQuit?.quitSafely()
                        failCameraOpen("camera_unavailable", "Camera was disconnected")
                    }

                    override fun onError(camera: CameraDevice, error: Int) {
                        val threadToQuit: HandlerThread?
                        synchronized(cameraLock) {
                            cameraOpenInFlight = false
                            if (cameraDevice === camera) cameraDevice = null
                            threadToQuit = pendingOpenThread
                            pendingOpenThread = null
                        }
                        try {
                            camera.close()
                        } catch (_: RuntimeException) {
                        }
                        threadToQuit?.quitSafely()
                        failCameraOpen("camera_unavailable", "Camera error (code $error)")
                    }
                },
                handler,
            )
        } catch (e: SecurityException) {
            releaseInFlightOpenState()
            failCameraOpen("camera_permission_denied", "Camera permission denied: ${e.message}")
        } catch (e: CameraAccessException) {
            releaseInFlightOpenState()
            failCameraOpen("camera_unavailable", "Camera access failed: ${e.message}")
        } catch (e: RuntimeException) {
            releaseInFlightOpenState()
            failCameraOpen("camera_unavailable", "Failed opening camera: ${e.message}")
        }
    }

    private fun releaseInFlightOpenState() {
        val threadToQuit: HandlerThread?
        synchronized(cameraLock) {
            cameraOpenInFlight = false
            threadToQuit = pendingOpenThread
            pendingOpenThread = null
        }
        threadToQuit?.quitSafely()
    }

    private fun createCaptureSession(camera: CameraDevice, surfaceTexture: SurfaceTexture) {
        val reader: ImageReader?
        val handler: Handler?
        synchronized(cameraLock) {
            reader = imageReader
            handler = cameraHandler
        }
        if (reader == null) {
            failCameraOpen("camera_unavailable", "QR frame reader is unavailable")
            return
        }
        if (handler == null) {
            failCameraOpen("camera_unavailable", "Camera worker thread is unavailable")
            return
        }
        val pSize = previewSize ?: Size(1280, 720)
        surfaceTexture.setDefaultBufferSize(pSize.width, pSize.height)
        val tvAvailable = textureView?.isAvailable == true
        val surface = Surface(surfaceTexture)
        val previousSurface: Surface?
        val abortedBeforeAttach = synchronized(cameraLock) {
            if (closed.get() || !surfaceAvailable || !tvAvailable || cameraDevice !== camera) {
                previousSurface = null
                true
            } else {
                previousSurface = previewSurface
                previewSurface = surface
                false
            }
        }
        if (abortedBeforeAttach) {
            try {
                surface.release()
            } catch (_: RuntimeException) {
            }
            return
        }
        try {
            previousSurface?.release()
        } catch (_: RuntimeException) {
        }
        val targets = listOf(surface, reader.surface)

        val stateCallback = object : CameraCaptureSession.StateCallback() {
            override fun onConfigured(session: CameraCaptureSession) {
                val shouldClose = synchronized(cameraLock) {
                    if (closed.get() || cameraDevice == null) {
                        true
                    } else {
                        captureSession = session
                        false
                    }
                }
                if (shouldClose) {
                    try {
                        session.close()
                    } catch (_: RuntimeException) {
                    }
                    return
                }
                try {
                    val builder = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                        addTarget(surface)
                        addTarget(reader.surface)
                        set(CaptureRequest.CONTROL_MODE, CaptureRequest.CONTROL_MODE_AUTO)
                        set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON)
                        set(
                            CaptureRequest.CONTROL_AF_MODE,
                            resolveAutoFocusMode(camera.id),
                        )
                    }
                    val stillOpen = synchronized(cameraLock) {
                        if (closed.get() || captureSession !== session) {
                            false
                        } else {
                            previewRequestBuilder = builder
                            true
                        }
                    }
                    if (!stillOpen) {
                        return
                    }
                    session.setRepeatingRequest(builder.build(), null, handler)
                    if (presentedNotified.compareAndSet(false, true)) {
                        callbacks.onStarted()
                    }
                } catch (e: CameraAccessException) {
                    failCameraOpen("camera_unavailable", "Failed starting camera preview: ${e.message}")
                } catch (e: IllegalStateException) {
                    failCameraOpen("camera_unavailable", "Camera session closed unexpectedly")
                }
            }

            override fun onConfigureFailed(session: CameraCaptureSession) {
                failCameraOpen("camera_unavailable", "Failed configuring camera capture session")
            }
        }

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val outputConfigs = targets.map { OutputConfiguration(it) }
                val executor = Executor { cmd -> handler.post(cmd) }
                camera.createCaptureSession(
                    SessionConfiguration(
                        SessionConfiguration.SESSION_REGULAR,
                        outputConfigs,
                        executor,
                        stateCallback,
                    ),
                )
            } else {
                createLegacyCaptureSession(camera, targets, stateCallback, handler)
            }
        } catch (e: CameraAccessException) {
            failCameraOpen("camera_unavailable", "Failed creating camera session: ${e.message}")
        } catch (e: RuntimeException) {
            failCameraOpen("camera_unavailable", "Camera session error: ${e.message}")
        }
    }

    @Suppress("DEPRECATION")
    private fun createLegacyCaptureSession(
        camera: CameraDevice,
        targets: List<Surface>,
        callback: CameraCaptureSession.StateCallback,
        handler: Handler,
    ) {
        camera.createCaptureSession(targets, callback, handler)
    }

    private fun resolveAutoFocusMode(cameraId: String): Int {
        return try {
            val manager = activity.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
            val modes = manager?.getCameraCharacteristics(cameraId)
                ?.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES)
            when {
                modes != null && modes.contains(CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE) ->
                    CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE
                modes != null && modes.contains(CaptureRequest.CONTROL_AF_MODE_AUTO) ->
                    CaptureRequest.CONTROL_AF_MODE_AUTO
                else -> CaptureRequest.CONTROL_AF_MODE_OFF
            }
        } catch (_: CameraAccessException) {
            CaptureRequest.CONTROL_AF_MODE_AUTO
        } catch (_: RuntimeException) {
            CaptureRequest.CONTROL_AF_MODE_AUTO
        }
    }

    private fun handleImageAvailable(reader: ImageReader) {
        val image = try {
            reader.acquireLatestImage()
        } catch (_: IllegalStateException) {
            null
        } catch (_: RuntimeException) {
            null
        } ?: return
        var extracted: ExtractedQrLumaFrame? = null
        var busyClaimed = false
        var handedOff = false
        try {
            if (closed.get() || !presentedNotified.get() || frameBusy.get()) {
                return
            }
            val plane = image.planes.firstOrNull() ?: return
            val localExtracted = QrCameraHandler.extractCenterSquareLumaFromBuffer(
                buffer = plane.buffer,
                srcWidth = image.width,
                srcHeight = image.height,
                rowStride = plane.rowStride,
                pixelStride = plane.pixelStride,
                maxDimension = maxDimension,
            ) ?: return
            extracted = localExtracted
            if (!frameBusy.compareAndSet(false, true)) {
                return
            }
            busyClaimed = true
            handedOff = true
            val accepted = try {
                callbacks.onLumaFrame(localExtracted.frame, localExtracted.hasNonZero) {
                    frameBusy.set(false)
                }
            } catch (_: Throwable) {
                localExtracted.frame.luma.fill(0)
                frameBusy.set(false)
                return
            }
            if (!accepted) {
                localExtracted.frame.luma.fill(0)
                frameBusy.set(false)
            }
        } catch (_: IllegalStateException) {
            // ImageReader closed concurrently while inspecting the acquired image.
        } catch (_: RuntimeException) {
            // Defensive guard so unexpected HAL/Image errors never crash cameraThread.
        } finally {
            if (!handedOff) {
                extracted?.frame?.luma?.fill(0)
                if (busyClaimed) {
                    frameBusy.set(false)
                }
            }
            try {
                image.close()
            } catch (_: RuntimeException) {
            }
        }
    }

    private fun failCameraOpen(code: String, message: String) {
        if (suppressCancelEvent.get()) {
            teardown()
            return
        }
        val wasPresented = presentedNotified.get()
        suppressCancelEvent.set(true)
        teardown()
        if (!wasPresented) {
            callbacks.onStartFailed(code, message)
        } else {
            callbacks.onClosed("error", message)
        }
    }

    private fun configurePreviewTransform(view: TextureView, viewWidth: Int, viewHeight: Int) {
        val pSize = previewSize ?: return
        if (viewWidth <= 0 || viewHeight <= 0 || pSize.width <= 0 || pSize.height <= 0) return

        val rotation = currentDisplayRotation()
        val matrix = Matrix()
        val cx = viewWidth / 2f
        val cy = viewHeight / 2f
        val bufW = pSize.width.toFloat()
        val bufH = pSize.height.toFloat()

        if (rotation == Surface.ROTATION_90 || rotation == Surface.ROTATION_270) {
            val viewRect = RectF(0f, 0f, viewWidth.toFloat(), viewHeight.toFloat())
            val bufferRect = RectF(0f, 0f, bufH, bufW)
            bufferRect.offset(cx - bufferRect.centerX(), cy - bufferRect.centerY())
            matrix.setRectToRect(viewRect, bufferRect, Matrix.ScaleToFit.FILL)
            val scale = maxOf(viewHeight / bufH, viewWidth / bufW)
            matrix.postScale(scale, scale, cx, cy)
            matrix.postRotate(90f * (rotation - 2), cx, cy)
        } else {
            val swapForDisplay = sensorOrientation == 90 || sensorOrientation == 270
            val effW = if (swapForDisplay) bufH else bufW
            val effH = if (swapForDisplay) bufW else bufH
            val effRatio = effW / effH
            val viewRatio = viewWidth.toFloat() / viewHeight.toFloat()
            val sx = if (effRatio > viewRatio) effRatio / viewRatio else 1f
            val sy = if (effRatio < viewRatio) viewRatio / effRatio else 1f
            matrix.setScale(sx, sy, cx, cy)
            if (rotation == Surface.ROTATION_180) {
                matrix.postRotate(180f, cx, cy)
            }
        }
        view.setTransform(matrix)
    }

    private fun currentDisplayRotation(): Int {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            activity.display?.rotation ?: Surface.ROTATION_0
        } else {
            getLegacyDisplayRotation()
        }
    }

    @Suppress("DEPRECATION")
    private fun getLegacyDisplayRotation(): Int = activity.windowManager.defaultDisplay.rotation

    private fun dp(value: Float): Float =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value, activity.resources.displayMetrics)
}

private class QrReticuleOverlayView(context: Context) : View(context) {
    private val scrimPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(158, 0, 0, 0)
        style = Paint.Style.FILL
    }
    private val bracketOutlinePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(200, 0, 0, 0)
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val bracketPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val guideOutlinePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(140, 0, 0, 0)
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val guidePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(175, 255, 255, 255)
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val scrimPath = Path().apply { fillType = Path.FillType.EVEN_ODD }
    private val cutoutRect = RectF()
    private val bracketPath = Path()

    private fun dp(value: Float): Float =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value, resources.displayMetrics)

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        val side = minOf(w, h) * 0.74f
        val left = (w - side) / 2f
        val top = (h - side) / 2f
        val right = left + side
        val bottom = top + side
        val cornerRadius = dp(16f)

        cutoutRect.set(left, top, right, bottom)
        scrimPath.reset()
        scrimPath.addRect(0f, 0f, w, h, Path.Direction.CW)
        scrimPath.addRoundRect(cutoutRect, cornerRadius, cornerRadius, Path.Direction.CW)
        canvas.drawPath(scrimPath, scrimPaint)

        // Horizontal center alignment guide line.
        val guideInset = side * 0.12f
        val midY = (top + bottom) / 2f
        guideOutlinePaint.strokeWidth = dp(3f)
        guidePaint.strokeWidth = dp(1.25f)
        canvas.drawLine(left + guideInset, midY, right - guideInset, midY, guideOutlinePaint)
        canvas.drawLine(left + guideInset, midY, right - guideInset, midY, guidePaint)

        // High-contrast rounded corner brackets (dark outer backing + white inner stroke).
        val arm = minOf(dp(34f), side * 0.22f)
        bracketPath.reset()
        // Top-left
        bracketPath.moveTo(left, top + arm)
        bracketPath.lineTo(left, top + cornerRadius)
        bracketPath.quadTo(left, top, left + cornerRadius, top)
        bracketPath.lineTo(left + arm, top)
        // Top-right
        bracketPath.moveTo(right - arm, top)
        bracketPath.lineTo(right - cornerRadius, top)
        bracketPath.quadTo(right, top, right, top + cornerRadius)
        bracketPath.lineTo(right, top + arm)
        // Bottom-right
        bracketPath.moveTo(right, bottom - arm)
        bracketPath.lineTo(right, bottom - cornerRadius)
        bracketPath.quadTo(right, bottom, right - cornerRadius, bottom)
        bracketPath.lineTo(right - arm, bottom)
        // Bottom-left
        bracketPath.moveTo(left + arm, bottom)
        bracketPath.lineTo(left + cornerRadius, bottom)
        bracketPath.quadTo(left, bottom, left, bottom - cornerRadius)
        bracketPath.lineTo(left, bottom - arm)

        bracketOutlinePaint.strokeWidth = dp(6.5f)
        bracketPaint.strokeWidth = dp(3.5f)
        canvas.drawPath(bracketPath, bracketOutlinePaint)
        canvas.drawPath(bracketPath, bracketPaint)
    }
}
