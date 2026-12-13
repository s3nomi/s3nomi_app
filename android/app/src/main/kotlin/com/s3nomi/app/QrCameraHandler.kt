package com.s3nomi.app

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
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

internal class QrCameraHandler(
    private val hasCameraPermission: () -> Boolean,
    private val requestCameraPermission: () -> Unit,
    private val launchTakePicturePreview: () -> Unit,
    private val frameExtractor: (QrCapturedBitmap) -> QrLumaFrame = ::extractLumaFromCapturedBitmap,
    private val backgroundRunner: (Runnable) -> Unit = { task -> defaultIoExecutor.execute(task) },
    private val mainPoster: (Runnable) -> Unit = { task -> mainHandler.post(task) },
) {
    companion object {
        const val CHANNEL = "com.s3nomi.app/qr_camera"
        const val METHOD_CAPTURE_QR_LUMA_FRAME = "captureQrLumaFrame"
        const val MAX_LUMA_DIMENSION = 1024

        private val mainHandler by lazy { Handler(Looper.getMainLooper()) }
        private val defaultIoExecutor: ExecutorService by lazy {
            Executors.newSingleThreadExecutor { runnable ->
                Thread(runnable, "s3nomi-qr-camera-io").apply { isDaemon = true }
            }
        }

        fun forActivity(
            activity: Activity,
            requestPermission: () -> Unit,
            launchPreview: () -> Unit,
        ): QrCameraHandler = QrCameraHandler(
            hasCameraPermission = {
                activity.checkSelfPermission(Manifest.permission.CAMERA) ==
                    PackageManager.PERMISSION_GRANTED
            },
            requestCameraPermission = requestPermission,
            launchTakePicturePreview = launchPreview,
        )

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
    }

    private enum class Stage {
        AWAITING_PERMISSION,
        AWAITING_PREVIEW,
    }

    private data class PendingCapture(
        val result: MethodChannel.Result,
        @Volatile var stage: Stage,
    )

    private val pendingCapture = AtomicReference<PendingCapture?>(null)

    fun handleMethodCall(call: MethodCall, result: MethodChannel.Result) {
        if (call.method != METHOD_CAPTURE_QR_LUMA_FRAME) {
            result.notImplemented()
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
        cancelPending("camera_cancelled", "QR camera capture cancelled during engine detach")
    }

    fun close() {
        cancelPending("camera_cancelled", "QR camera capture cancelled during activity teardown")
    }

    private fun cancelPending(code: String, message: String) {
        val pending = pendingCapture.getAndSet(null) ?: return
        try {
            pending.result.error(code, message, null)
        } catch (_: RuntimeException) {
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
