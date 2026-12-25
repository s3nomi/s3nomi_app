package com.s3nomi.app

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraManager
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.nio.ByteBuffer
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

internal interface QrCapturedBitmap {
    val width: Int
    val height: Int
    val isRecycled: Boolean
    fun createScaled(outWidth: Int, outHeight: Int): QrCapturedBitmap
    fun getPixels(dest: IntArray, width: Int, height: Int)
    fun recycle()
}

private class AndroidQrCapturedBitmap(private val bitmap: Bitmap) : QrCapturedBitmap {
    override val width: Int get() = bitmap.width
    override val height: Int get() = bitmap.height
    override val isRecycled: Boolean get() = bitmap.isRecycled

    override fun createScaled(outWidth: Int, outHeight: Int): QrCapturedBitmap {
        val scaled = Bitmap.createScaledBitmap(bitmap, outWidth, outHeight, true)
        return if (scaled === bitmap) this else AndroidQrCapturedBitmap(scaled)
    }

    override fun getPixels(dest: IntArray, width: Int, height: Int) {
        bitmap.getPixels(dest, 0, width, 0, 0, width, height)
    }

    override fun recycle() {
        if (!bitmap.isRecycled) {
            bitmap.recycle()
        }
    }
}

internal data class QrLumaFrame(
    val luma: ByteArray,
    val width: Int,
    val height: Int,
) {
    fun toMethodResultMap(): Map<String, Any> = mapOf(
        "luma" to luma,
        "width" to width,
        "height" to height,
    )

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is QrLumaFrame) return false
        return width == other.width && height == other.height && luma.contentEquals(other.luma)
    }

    override fun hashCode(): Int {
        var result = luma.contentHashCode()
        result = 31 * result + width
        result = 31 * result + height
        return result
    }
}

internal data class ExtractedQrLumaFrame(
    val frame: QrLumaFrame,
    val hasNonZero: Boolean,
)

internal interface QrScanSessionHandle {
    fun stopSilently()
}

internal interface QrScanSessionCallbacks {
    fun onStarted()
    fun onStartFailed(code: String, message: String)
    fun onLumaFrame(frame: QrLumaFrame, hasNonZero: Boolean, onReleased: () -> Unit): Boolean
    fun onClosed(reason: String, message: String?)
}

internal fun interface QrScanEventSink {
    fun invoke(method: String, arguments: Any?, callback: MethodChannel.Result?)
}

internal data class QrScannerUiStrings(
    val promptText: String = DEFAULT_PROMPT_TEXT,
    val cancelLabel: String = DEFAULT_CANCEL_LABEL,
    val cancelSemanticLabel: String = DEFAULT_CANCEL_SEMANTIC_LABEL,
    val flashOffLabel: String = DEFAULT_FLASH_OFF_LABEL,
    val flashOnLabel: String = DEFAULT_FLASH_ON_LABEL,
    val turnFlashOnSemanticLabel: String = DEFAULT_TURN_FLASH_ON_SEMANTIC_LABEL,
    val turnFlashOffSemanticLabel: String = DEFAULT_TURN_FLASH_OFF_SEMANTIC_LABEL,
) {
    companion object {
        const val MAX_UI_STRING_LENGTH = 160
        const val DEFAULT_PROMPT_TEXT = "Align QR code inside frame"
        const val DEFAULT_CANCEL_LABEL = "Cancel"
        const val DEFAULT_CANCEL_SEMANTIC_LABEL = "Cancel QR scan"
        const val DEFAULT_FLASH_OFF_LABEL = "Flash Off"
        const val DEFAULT_FLASH_ON_LABEL = "Flash On"
        const val DEFAULT_TURN_FLASH_ON_SEMANTIC_LABEL = "Turn flash on"
        const val DEFAULT_TURN_FLASH_OFF_SEMANTIC_LABEL = "Turn flash off"

        fun fromCall(call: MethodCall): QrScannerUiStrings = QrScannerUiStrings(
            promptText = sanitize(call.argument<Any?>("promptText"), DEFAULT_PROMPT_TEXT),
            cancelLabel = sanitize(call.argument<Any?>("cancelLabel"), DEFAULT_CANCEL_LABEL),
            cancelSemanticLabel = sanitize(
                call.argument<Any?>("cancelSemanticLabel"),
                DEFAULT_CANCEL_SEMANTIC_LABEL,
            ),
            flashOffLabel = sanitize(call.argument<Any?>("flashOffLabel"), DEFAULT_FLASH_OFF_LABEL),
            flashOnLabel = sanitize(call.argument<Any?>("flashOnLabel"), DEFAULT_FLASH_ON_LABEL),
            turnFlashOnSemanticLabel = sanitize(
                call.argument<Any?>("turnFlashOnSemanticLabel"),
                DEFAULT_TURN_FLASH_ON_SEMANTIC_LABEL,
            ),
            turnFlashOffSemanticLabel = sanitize(
                call.argument<Any?>("turnFlashOffSemanticLabel"),
                DEFAULT_TURN_FLASH_OFF_SEMANTIC_LABEL,
            ),
        )

        private fun sanitize(raw: Any?, fallback: String): String {
            if (raw !is String) return fallback
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return fallback
            val cut = if (trimmed.length <= MAX_UI_STRING_LENGTH) {
                trimmed
            } else {
                val slice = trimmed.take(MAX_UI_STRING_LENGTH)
                if (slice.isNotEmpty() && slice.last().isHighSurrogate()) slice.dropLast(1) else slice
            }
            return cut.ifEmpty { fallback }
        }
    }
}

internal class QrCameraHandler(
    private val hasCameraPermission: () -> Boolean,
    private val requestCameraPermission: () -> Unit,
    private val launchTakePicturePreview: () -> Unit = {},
    private val hasCameraHardware: () -> Boolean = { true },
    private val scannerLauncher: (Int, QrScannerUiStrings, QrScanSessionCallbacks) -> QrScanSessionHandle? =
        { _, _, _ -> null },
    private val frameExtractor: (QrCapturedBitmap) -> QrLumaFrame = ::extractLumaFromCapturedBitmap,
    private val backgroundRunner: (Runnable) -> Unit = { task -> defaultIoExecutor.execute(task) },
    private val mainPoster: (Runnable) -> Unit = { task -> mainHandler.post(task) },
    private val nowNanos: () -> Long = System::nanoTime,
) {
    companion object {
        const val CHANNEL = "com.s3nomi.app/qr_camera"
        const val METHOD_START_QR_SCAN_SESSION = "startQrScanSession"
        const val METHOD_STOP_QR_SCAN_SESSION = "stopQrScanSession"
        const val METHOD_CAPTURE_QR_LUMA_FRAME = "captureQrLumaFrame"
        const val EVENT_ON_QR_LUMA_FRAME = "onQrLumaFrame"
        const val EVENT_ON_QR_SCAN_CLOSED = "onQrScanClosed"
        const val MAX_LUMA_DIMENSION = 1024
        const val DEFAULT_SCAN_MAX_DIMENSION = 1440
        const val MIN_SCAN_MAX_DIMENSION = 480
        const val MAX_SCAN_MAX_DIMENSION = 2048
        const val SCAN_CROP_PERCENT = 75
        const val WARMUP_NANOS = 150_000_000L

        private val mainHandler by lazy { Handler(Looper.getMainLooper()) }
        private val defaultIoExecutor: ExecutorService by lazy {
            Executors.newSingleThreadExecutor { runnable ->
                Thread(runnable, "s3nomi-qr-camera-io").apply { isDaemon = true }
            }
        }

        fun forActivity(
            activity: Activity,
            requestPermission: () -> Unit,
            launchPreview: () -> Unit = {},
        ): QrCameraHandler = QrCameraHandler(
            hasCameraPermission = {
                activity.checkSelfPermission(Manifest.permission.CAMERA) ==
                    PackageManager.PERMISSION_GRANTED
            },
            requestCameraPermission = requestPermission,
            launchTakePicturePreview = launchPreview,
            hasCameraHardware = {
                val manager = activity.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
                try {
                    manager != null && manager.cameraIdList.isNotEmpty()
                } catch (_: CameraAccessException) {
                    false
                } catch (_: RuntimeException) {
                    false
                }
            },
            scannerLauncher = { maxDim, uiStrings, callbacks ->
                val dialog = QrScannerDialog(activity, maxDim, callbacks, uiStrings)
                if (dialog.start()) dialog else null
            },
        )

        internal fun clampScanMaxDimension(raw: Int?): Int =
            (raw ?: DEFAULT_SCAN_MAX_DIMENSION).coerceIn(MIN_SCAN_MAX_DIMENSION, MAX_SCAN_MAX_DIMENSION)

        internal fun computeScaledDimensions(
            srcWidth: Int,
            srcHeight: Int,
            maxDimension: Int = MAX_LUMA_DIMENSION,
        ): Pair<Int, Int> {
            require(srcWidth > 0 && srcHeight > 0 && maxDimension > 0) {
                "Image dimensions must be positive (${srcWidth}x${srcHeight}, max=$maxDimension)"
            }
            if (srcWidth <= maxDimension && srcHeight <= maxDimension) {
                return srcWidth to srcHeight
            }
            return if (srcWidth >= srcHeight) {
                val outH = maxOf(1, ((srcHeight.toLong() * maxDimension) / srcWidth).toInt())
                maxDimension to outH
            } else {
                val outW = maxOf(1, ((srcWidth.toLong() * maxDimension) / srcHeight).toInt())
                outW to maxDimension
            }
        }

        internal fun argbPixelsToLumaAndScrub(
            pixels: IntArray,
            width: Int,
            height: Int,
        ): QrLumaFrame {
            require(width > 0 && height > 0) { "Invalid frame dimensions (${width}x${height})" }
            val countLong = width.toLong() * height.toLong()
            require(countLong in 1L..Int.MAX_VALUE.toLong() && pixels.size >= countLong.toInt()) {
                "Pixel buffer length (${pixels.size}) does not match ${width}x${height}"
            }
            val count = countLong.toInt()
            val luma = ByteArray(count)
            try {
                for (i in 0 until count) {
                    val argb = pixels[i]
                    val r = (argb ushr 16) and 0xFF
                    val g = (argb ushr 8) and 0xFF
                    val b = argb and 0xFF
                    val y = ((77 * r + 150 * g + 29 * b + 128) ushr 8).coerceIn(0, 255)
                    luma[i] = y.toByte()
                }
            } finally {
                pixels.fill(0)
            }
            return QrLumaFrame(luma = luma, width = width, height = height)
        }

        internal fun extractLumaFromCapturedBitmap(source: QrCapturedBitmap): QrLumaFrame {
            var scaled: QrCapturedBitmap? = null
            try {
                val srcW = source.width
                val srcH = source.height
                require(srcW > 0 && srcH > 0) {
                    "Captured camera frame has empty dimensions (${srcW}x${srcH})"
                }
                val (outW, outH) = computeScaledDimensions(srcW, srcH, MAX_LUMA_DIMENSION)
                val target = if (outW != srcW || outH != srcH) {
                    source.createScaled(outW, outH).also { scaled = it }
                } else {
                    source
                }
                val pixels = IntArray(outW * outH)
                try {
                    target.getPixels(pixels, outW, outH)
                    return argbPixelsToLumaAndScrub(pixels, outW, outH)
                } finally {
                    pixels.fill(0)
                }
            } finally {
                val s = scaled
                if (s != null && s !== source && !s.isRecycled) {
                    s.recycle()
                }
                if (!source.isRecycled) {
                    source.recycle()
                }
            }
        }

        internal fun extractCenterSquareLumaFromYPlane(
            yBytes: ByteArray,
            srcWidth: Int,
            srcHeight: Int,
            rowStride: Int,
            pixelStride: Int,
            maxDimension: Int = DEFAULT_SCAN_MAX_DIMENSION,
            cropPercent: Int = SCAN_CROP_PERCENT,
            scrubSource: Boolean = false,
        ): ExtractedQrLumaFrame? {
            return try {
                if (srcWidth <= 0 || srcHeight <= 0 || rowStride <= 0 || pixelStride <= 0 || maxDimension <= 0) {
                    return null
                }
                val clampedPct = cropPercent.coerceIn(1, 100)
                val cropSide = maxOf(1, (minOf(srcWidth, srcHeight) * clampedPct) / 100)
                val cropX = (srcWidth - cropSide) / 2
                val cropY = (srcHeight - cropSide) / 2
                val lastNeededIdx =
                    (cropY + cropSide - 1).toLong() * rowStride.toLong() +
                        (cropX + cropSide - 1).toLong() * pixelStride.toLong()
                if (lastNeededIdx < 0L || lastNeededIdx >= yBytes.size.toLong()) {
                    return null
                }
                val outSide = minOf(cropSide, maxDimension)
                val luma = ByteArray(outSide * outSide)
                var hasNonZero = false
                if (outSide == cropSide) {
                    for (dy in 0 until cropSide) {
                        val rowBase = (cropY + dy) * rowStride + cropX * pixelStride
                        val dstBase = dy * outSide
                        if (pixelStride == 1) {
                            System.arraycopy(yBytes, rowBase, luma, dstBase, cropSide)
                            if (!hasNonZero) {
                                for (dx in 0 until cropSide) {
                                    if (luma[dstBase + dx].toInt() != 0) {
                                        hasNonZero = true
                                        break
                                    }
                                }
                            }
                        } else {
                            for (dx in 0 until cropSide) {
                                val b = yBytes[rowBase + dx * pixelStride]
                                if (b.toInt() != 0) hasNonZero = true
                                luma[dstBase + dx] = b
                            }
                        }
                    }
                } else {
                    for (oy in 0 until outSide) {
                        val sy0 = (oy * cropSide) / outSide
                        val sy1 = maxOf(sy0 + 1, ((oy + 1) * cropSide) / outSide)
                        val dstBase = oy * outSide
                        for (ox in 0 until outSide) {
                            val sx0 = (ox * cropSide) / outSide
                            val sx1 = maxOf(sx0 + 1, ((ox + 1) * cropSide) / outSide)
                            var sum = 0
                            var count = 0
                            for (sy in sy0 until sy1) {
                                val rowBase = (cropY + sy) * rowStride + cropX * pixelStride
                                for (sx in sx0 until sx1) {
                                    sum += yBytes[rowBase + sx * pixelStride].toInt() and 0xFF
                                    count += 1
                                }
                            }
                            val avg = if (count > 0) sum / count else 0
                            if (avg != 0) hasNonZero = true
                            luma[dstBase + ox] = avg.toByte()
                        }
                    }
                }
                ExtractedQrLumaFrame(QrLumaFrame(luma, outSide, outSide), hasNonZero)
            } finally {
                if (scrubSource) {
                    yBytes.fill(0)
                }
            }
        }

        internal fun extractCenterSquareLumaFromBuffer(
            buffer: ByteBuffer,
            srcWidth: Int,
            srcHeight: Int,
            rowStride: Int,
            pixelStride: Int,
            maxDimension: Int = DEFAULT_SCAN_MAX_DIMENSION,
            cropPercent: Int = SCAN_CROP_PERCENT,
        ): ExtractedQrLumaFrame? {
            if (srcWidth <= 0 || srcHeight <= 0 || rowStride <= 0 || pixelStride <= 0 || maxDimension <= 0) {
                return null
            }
            val clampedPct = cropPercent.coerceIn(1, 100)
            val cropSide = maxOf(1, (minOf(srcWidth, srcHeight) * clampedPct) / 100)
            val cropX = (srcWidth - cropSide) / 2
            val cropY = (srcHeight - cropSide) / 2
            val dup = buffer.duplicate()
            val lastNeededIdx =
                (cropY + cropSide - 1).toLong() * rowStride.toLong() +
                    (cropX + cropSide - 1).toLong() * pixelStride.toLong()
            if (lastNeededIdx < 0L || lastNeededIdx >= dup.limit().toLong()) {
                return null
            }
            val outSide = minOf(cropSide, maxDimension)
            val luma = ByteArray(outSide * outSide)
            val rowScratch = if (pixelStride == 1 && outSide == cropSide) ByteArray(cropSide) else null
            var hasNonZero = false
            try {
                if (outSide == cropSide) {
                    for (dy in 0 until cropSide) {
                        val rowBase = (cropY + dy) * rowStride + cropX * pixelStride
                        val dstBase = dy * outSide
                        if (pixelStride == 1 && rowScratch != null) {
                            dup.position(rowBase)
                            dup.get(rowScratch, 0, cropSide)
                            System.arraycopy(rowScratch, 0, luma, dstBase, cropSide)
                            if (!hasNonZero) {
                                for (dx in 0 until cropSide) {
                                    if (rowScratch[dx].toInt() != 0) {
                                        hasNonZero = true
                                        break
                                    }
                                }
                            }
                        } else {
                            for (dx in 0 until cropSide) {
                                val b = dup.get(rowBase + dx * pixelStride)
                                if (b.toInt() != 0) hasNonZero = true
                                luma[dstBase + dx] = b
                            }
                        }
                    }
                } else {
                    for (oy in 0 until outSide) {
                        val sy0 = (oy * cropSide) / outSide
                        val sy1 = maxOf(sy0 + 1, ((oy + 1) * cropSide) / outSide)
                        val dstBase = oy * outSide
                        for (ox in 0 until outSide) {
                            val sx0 = (ox * cropSide) / outSide
                            val sx1 = maxOf(sx0 + 1, ((ox + 1) * cropSide) / outSide)
                            var sum = 0
                            var count = 0
                            for (sy in sy0 until sy1) {
                                val rowBase = (cropY + sy) * rowStride + cropX * pixelStride
                                for (sx in sx0 until sx1) {
                                    sum += dup.get(rowBase + sx * pixelStride).toInt() and 0xFF
                                    count += 1
                                }
                            }
                            val avg = if (count > 0) sum / count else 0
                            if (avg != 0) hasNonZero = true
                            luma[dstBase + ox] = avg.toByte()
                        }
                    }
                }
            } catch (_: RuntimeException) {
                luma.fill(0)
                return null
            } finally {
                rowScratch?.fill(0)
            }
            return ExtractedQrLumaFrame(QrLumaFrame(luma, outSide, outSide), hasNonZero)
        }
    }

    private enum class Stage {
        AWAITING_PERMISSION,
        AWAITING_PREVIEW,
    }

    private data class PendingCapture(
        val result: MethodChannel.Result,
        @Volatile var stage: Stage,
    )

    private class ActiveScanSession(
        val id: Long,
        val maxDimension: Int,
        val uiStrings: QrScannerUiStrings,
        initialStartResult: MethodChannel.Result,
        @Volatile var awaitingPermission: Boolean,
        @Volatile var started: Boolean = false,
        @Volatile var startedAtNanos: Long = 0L,
        val lock: Any = Any(),
        var tornDown: Boolean = false,
        var handle: QrScanSessionHandle? = null,
        val startResultRef: AtomicReference<MethodChannel.Result?> = AtomicReference(initialStartResult),
        val frameInFlight: AtomicBoolean = AtomicBoolean(false),
        val closedEmitted: AtomicBoolean = AtomicBoolean(false),
    )

    private val sessionSeq = AtomicLong(0L)
    private val pendingCapture = AtomicReference<PendingCapture?>(null)
    private val activeSession = AtomicReference<ActiveScanSession?>(null)
    @Volatile
    private var eventSink: QrScanEventSink? = null

    fun attachChannel(channel: MethodChannel?) {
        eventSink = channel?.let { ch ->
            QrScanEventSink { method, args, cb ->
                ch.invokeMethod(method, args, cb)
            }
        }
    }

    internal fun attachEventSinkForTesting(sink: QrScanEventSink?) {
        eventSink = sink
    }

    fun handleMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            METHOD_START_QR_SCAN_SESSION -> startScanSession(call, result)
            METHOD_STOP_QR_SCAN_SESSION -> {
                stopActiveSession(emitClosed = false, reason = null, message = null)
                result.success(true)
            }
            METHOD_CAPTURE_QR_LUMA_FRAME -> handleLegacyCapture(result)
            else -> result.notImplemented()
        }
    }

    private fun startScanSession(call: MethodCall, result: MethodChannel.Result) {
        if (pendingCapture.get() != null) {
            result.error("camera_busy", "Another QR camera capture is already active", null)
            return
        }
        val rawMaxDim = (call.argument<Any?>("maxDimension") as? Number)
            ?.toLong()
            ?.coerceIn(Int.MIN_VALUE.toLong(), Int.MAX_VALUE.toLong())
            ?.toInt()
        val maxDim = clampScanMaxDimension(rawMaxDim)
        val uiStrings = QrScannerUiStrings.fromCall(call)
        val session = ActiveScanSession(
            id = sessionSeq.incrementAndGet(),
            maxDimension = maxDim,
            uiStrings = uiStrings,
            initialStartResult = result,
            awaitingPermission = false,
        )
        if (!activeSession.compareAndSet(null, session)) {
            result.error("camera_busy", "A live QR scan session is already active", null)
            return
        }
        if (hasCameraPermission()) {
            beginScannerPresentation(session)
        } else {
            session.awaitingPermission = true
            requestPermissionSafelyForSession(session)
        }
    }

    private fun beginScannerPresentation(session: ActiveScanSession) {
        if (activeSession.get() !== session) return
        if (!hasCameraHardware()) {
            failSessionStart(session, "camera_unavailable", "No camera hardware is available on this device")
            return
        }
        val callbacks = object : QrScanSessionCallbacks {
            override fun onStarted() {
                val res = synchronized(session.lock) {
                    if (session.tornDown || activeSession.get() !== session) {
                        return
                    }
                    session.started = true
                    session.startedAtNanos = nowNanos()
                    session.startResultRef.getAndSet(null)
                }
                if (res != null) {
                    mainPoster(
                        Runnable {
                            try {
                                res.success(true)
                            } catch (_: RuntimeException) {
                            }
                        },
                    )
                }
            }

            override fun onStartFailed(code: String, message: String) {
                failSessionStart(session, code, message)
            }

            override fun onLumaFrame(
                frame: QrLumaFrame,
                hasNonZero: Boolean,
                onReleased: () -> Unit,
            ): Boolean = dispatchStreamingFrame(session, frame, hasNonZero, onReleased)

            override fun onClosed(reason: String, message: String?) {
                if (activeSession.get() !== session) return
                val hasPendingStart = synchronized(session.lock) {
                    !session.started && session.startResultRef.get() != null
                }
                if (hasPendingStart) {
                    failSessionStart(session, "camera_cancelled", message ?: "QR scan session was cancelled")
                } else {
                    stopSessionIfMatch(session, emitClosed = true, reason = reason, message = message)
                }
            }
        }
        try {
            val handle = scannerLauncher(session.maxDimension, session.uiStrings, callbacks)
            if (handle == null) {
                failSessionStart(session, "camera_unavailable", "Unable to start QR camera scanner")
                return
            }
            val shouldStopImmediately = synchronized(session.lock) {
                if (session.tornDown || activeSession.get() !== session) {
                    true
                } else {
                    session.handle = handle
                    false
                }
            }
            if (shouldStopImmediately) {
                handle.stopSilently()
                val strayStart = session.startResultRef.getAndSet(null)
                if (strayStart != null) {
                    mainPoster(
                        Runnable {
                            try {
                                strayStart.error("camera_cancelled", "QR scan session stopped", null)
                            } catch (_: RuntimeException) {
                            }
                        },
                    )
                }
            }
        } catch (e: SecurityException) {
            failSessionStart(session, "camera_permission_denied", "Camera access was denied")
        } catch (e: RuntimeException) {
            failSessionStart(session, "camera_unavailable", "Failed starting QR scanner: ${e.message}")
        }
    }

    private fun dispatchStreamingFrame(
        session: ActiveScanSession,
        frame: QrLumaFrame,
        hasNonZero: Boolean,
        onReleased: () -> Unit,
    ): Boolean {
        if (activeSession.get() !== session || !session.started) {
            frame.luma.fill(0)
            onReleased()
            return false
        }
        if (!hasNonZero && (nowNanos() - session.startedAtNanos) < WARMUP_NANOS) {
            frame.luma.fill(0)
            onReleased()
            return false
        }
        val sink = eventSink
        if (sink == null) {
            frame.luma.fill(0)
            onReleased()
            return false
        }
        if (!session.frameInFlight.compareAndSet(false, true)) {
            frame.luma.fill(0)
            onReleased()
            return false
        }
        val payload = frame.toMethodResultMap()
        mainPoster(
            Runnable {
                if (activeSession.get() !== session || !session.started) {
                    frame.luma.fill(0)
                    session.frameInFlight.set(false)
                    onReleased()
                    return@Runnable
                }
                val ackCallback = object : MethodChannel.Result {
                    override fun success(value: Any?) {
                        frame.luma.fill(0)
                        session.frameInFlight.set(false)
                        onReleased()
                        if (value == true && activeSession.get() === session) {
                            stopSessionIfMatch(session, emitClosed = false, reason = null, message = null)
                        }
                    }

                    override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) {
                        frame.luma.fill(0)
                        session.frameInFlight.set(false)
                        onReleased()
                    }

                    override fun notImplemented() {
                        frame.luma.fill(0)
                        session.frameInFlight.set(false)
                        onReleased()
                    }
                }
                try {
                    sink.invoke(EVENT_ON_QR_LUMA_FRAME, payload, ackCallback)
                } catch (_: RuntimeException) {
                    frame.luma.fill(0)
                    session.frameInFlight.set(false)
                    onReleased()
                }
            },
        )
        return true
    }

    private fun failSessionStart(session: ActiveScanSession, code: String, message: String) {
        activeSession.compareAndSet(session, null)
        val handle = synchronized(session.lock) {
            session.tornDown = true
            val h = session.handle
            session.handle = null
            h
        }
        handle?.stopSilently()
        val res = session.startResultRef.getAndSet(null)
        if (res != null) {
            mainPoster(
                Runnable {
                    try {
                        res.error(code, message, null)
                    } catch (_: RuntimeException) {
                    }
                },
            )
        }
    }

    private fun stopActiveSession(emitClosed: Boolean, reason: String?, message: String?) {
        val session = activeSession.getAndSet(null) ?: return
        teardownSession(session, emitClosed, reason, message)
    }

    private fun stopSessionIfMatch(
        session: ActiveScanSession,
        emitClosed: Boolean,
        reason: String?,
        message: String?,
    ) {
        if (!activeSession.compareAndSet(session, null)) return
        teardownSession(session, emitClosed, reason, message)
    }

    private fun teardownSession(
        session: ActiveScanSession,
        emitClosed: Boolean,
        reason: String?,
        message: String?,
    ) {
        val handle = synchronized(session.lock) {
            session.tornDown = true
            val h = session.handle
            session.handle = null
            h
        }
        handle?.stopSilently()
        val pendingStart = session.startResultRef.getAndSet(null)
        if (pendingStart != null) {
            mainPoster(
                Runnable {
                    try {
                        pendingStart.error("camera_cancelled", "QR scan session stopped", null)
                    } catch (_: RuntimeException) {
                    }
                },
            )
            return
        }
        if (emitClosed && reason != null && session.closedEmitted.compareAndSet(false, true)) {
            val sink = eventSink ?: return
            val payload = mapOf<String, Any?>("reason" to reason, "message" to message)
            mainPoster(
                Runnable {
                    try {
                        sink.invoke(EVENT_ON_QR_SCAN_CLOSED, payload, null)
                    } catch (_: RuntimeException) {
                    }
                },
            )
        }
    }

    private fun handleLegacyCapture(result: MethodChannel.Result) {
        if (activeSession.get() != null) {
            result.error("camera_busy", "A live QR scan session is already active", null)
            return
        }
        val next = PendingCapture(result = result, stage = Stage.AWAITING_PERMISSION)
        if (!pendingCapture.compareAndSet(null, next)) {
            result.error("camera_busy", "Another QR camera capture is already active", null)
            return
        }
        if (hasCameraPermission()) {
            next.stage = Stage.AWAITING_PREVIEW
            launchPreviewSafely()
        } else {
            requestPermissionSafely()
        }
    }

    fun onPermissionResult(granted: Boolean) {
        val session = activeSession.get()
        if (session != null && session.awaitingPermission) {
            session.awaitingPermission = false
            if (!granted) {
                failSessionStart(session, "camera_permission_denied", "Camera access was denied")
            } else {
                beginScannerPresentation(session)
            }
            return
        }
        val current = pendingCapture.get() ?: return
        if (current.stage != Stage.AWAITING_PERMISSION) {
            return
        }
        if (!granted) {
            finishError(
                "camera_permission_denied",
                "Camera permission is required to scan QR codes",
            )
            return
        }
        current.stage = Stage.AWAITING_PREVIEW
        launchPreviewSafely()
    }

    fun onBitmapResult(bitmap: Bitmap?) {
        onCapturedBitmap(bitmap?.let(::AndroidQrCapturedBitmap))
    }

    internal fun onCapturedBitmap(source: QrCapturedBitmap?) {
        val current = pendingCapture.getAndSet(null)
        if (current == null) {
            if (source != null && !source.isRecycled) {
                source.recycle()
            }
            return
        }
        if (source == null) {
            mainPoster(Runnable { current.result.success(null) })
            return
        }
        try {
            backgroundRunner(
                Runnable {
                    try {
                        val frame = frameExtractor(source)
                        mainPoster(Runnable { current.result.success(frame.toMethodResultMap()) })
                    } catch (e: IllegalArgumentException) {
                        mainPoster(
                            Runnable {
                                current.result.error(
                                    "camera_invalid_frame",
                                    e.message ?: "Invalid camera frame",
                                    null,
                                )
                            },
                        )
                    } catch (e: RuntimeException) {
                        mainPoster(
                            Runnable {
                                current.result.error(
                                    "camera_error",
                                    "Failed extracting QR luma frame: ${e.message}",
                                    null,
                                )
                            },
                        )
                    }
                },
            )
        } catch (e: RuntimeException) {
            if (!source.isRecycled) {
                source.recycle()
            }
            mainPoster(
                Runnable {
                    current.result.error(
                        "camera_error",
                        "Failed scheduling QR frame processing: ${e.message}",
                        null,
                    )
                },
            )
        }
    }

    fun cleanupOnEngineDetach() {
        stopActiveSession(emitClosed = false, reason = null, message = null)
        eventSink = null
        cancelPending("camera_cancelled", "QR camera capture cancelled during engine detach")
    }

    fun close() {
        stopActiveSession(emitClosed = false, reason = null, message = null)
        eventSink = null
        cancelPending("camera_cancelled", "QR camera capture cancelled during activity teardown")
    }

    private fun cancelPending(code: String, message: String) {
        val pending = pendingCapture.getAndSet(null) ?: return
        try {
            pending.result.error(code, message, null)
        } catch (_: RuntimeException) {
        }
    }

    private fun requestPermissionSafelyForSession(session: ActiveScanSession) {
        try {
            requestCameraPermission()
        } catch (e: ActivityNotFoundException) {
            failSessionStart(session, "camera_unavailable", "Unable to request camera permission: ${e.message}")
        } catch (e: RuntimeException) {
            failSessionStart(session, "camera_error", "Camera permission request failed: ${e.message}")
        }
    }

    private fun requestPermissionSafely() {
        try {
            requestCameraPermission()
        } catch (e: ActivityNotFoundException) {
            finishError("camera_unavailable", "Unable to request camera permission: ${e.message}")
        } catch (e: RuntimeException) {
            finishError("camera_error", "Camera permission request failed: ${e.message}")
        }
    }

    private fun launchPreviewSafely() {
        try {
            launchTakePicturePreview()
        } catch (e: ActivityNotFoundException) {
            finishError(
                "camera_unavailable",
                "No camera capture activity available on this device: ${e.message}",
            )
        } catch (e: SecurityException) {
            finishError("camera_permission_denied", "Camera permission denied: ${e.message}")
        } catch (e: RuntimeException) {
            finishError("camera_error", "Failed launching QR camera capture: ${e.message}")
        }
    }

    private fun finishError(code: String, message: String) {
        val pending = pendingCapture.getAndSet(null) ?: return
        mainPoster(Runnable { pending.result.error(code, message, null) })
    }
}
