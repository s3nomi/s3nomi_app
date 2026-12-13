package com.s3nomi.app

import android.content.ActivityNotFoundException
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class QrCameraHandlerTest {
    private var permissionGranted = false
    private var permissionRequestCount = 0
    private var previewLaunchCount = 0
    private var throwOnPermissionRequest: RuntimeException? = null
    private var throwOnPreviewLaunch: RuntimeException? = null
    private lateinit var handler: QrCameraHandler

    private class FakeQrBitmap(
        override val width: Int,
        override val height: Int,
        private val pixels: IntArray,
    ) : QrCapturedBitmap {
        override var isRecycled: Boolean = false
            private set
        var scaledChild: FakeQrBitmap? = null

        override fun createScaled(outWidth: Int, outHeight: Int): QrCapturedBitmap {
            val out = IntArray(outWidth * outHeight)
            for (y in 0 until outHeight) {
                val sy = (y * height) / outHeight
                for (x in 0 until outWidth) {
                    val sx = (x * width) / outWidth
                    out[y * outWidth + x] = pixels[sy * width + sx]
                }
            }
            return FakeQrBitmap(outWidth, outHeight, out).also { scaledChild = it }
        }

        override fun getPixels(dest: IntArray, width: Int, height: Int) {
            pixels.copyInto(dest, 0, 0, width * height)
        }

        override fun recycle() {
            isRecycled = true
        }
    }

    private class RecordingResult : MethodChannel.Result {
        var successCalled = false
        var successValue: Any? = null
        var errorCode: String? = null
        var errorMessage: String? = null
        var notImplementedCalled = false

        override fun success(result: Any?) {
            successCalled = true
            successValue = result
        }

        override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) {
            this.errorCode = errorCode
            this.errorMessage = errorMessage
        }

        override fun notImplemented() {
            notImplementedCalled = true
        }
    }

    @Before
    fun setUp() {
        permissionGranted = false
        permissionRequestCount = 0
        previewLaunchCount = 0
        throwOnPermissionRequest = null
        throwOnPreviewLaunch = null

        handler = QrCameraHandler(
            hasCameraPermission = { permissionGranted },
            requestCameraPermission = {
                permissionRequestCount += 1
                throwOnPermissionRequest?.let { throw it }
            },
            launchTakePicturePreview = {
                previewLaunchCount += 1
                throwOnPreviewLaunch?.let { throw it }
            },
            backgroundRunner = { it.run() },
            mainPoster = { it.run() },
        )
    }

    @Test
    fun permissionIsRequestedStrictlyOnDemandAndDeniedFailsClosed() {
        assertEquals(0, permissionRequestCount)
        assertEquals(0, previewLaunchCount)

        val result = RecordingResult()
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_CAPTURE_QR_LUMA_FRAME, null), result)
        assertEquals(1, permissionRequestCount)
        assertEquals(0, previewLaunchCount)

        handler.onPermissionResult(false)
        assertEquals("camera_permission_denied", result.errorCode)
        assertEquals(0, previewLaunchCount)
    }

    @Test
    fun permissionGrantLaunchesPreviewDownsamplesExtractsLumaAndRecyclesBitmaps() {
        val result = RecordingResult()

        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_CAPTURE_QR_LUMA_FRAME, null), result)
        assertEquals(1, permissionRequestCount)
        assertEquals(0, previewLaunchCount)

        permissionGranted = true
        handler.onPermissionResult(true)
        assertEquals(1, previewLaunchCount)

        // Oversized 2048x1024 frame must downsample to 1024x512, convert to luma, and recycle both bitmaps.
        val srcPixels = IntArray(2048 * 1024) { idx ->
            if (idx % 2 == 0) 0xFF_FF_FF_FF.toInt() else 0xFF_00_00_00.toInt()
        }
        val fakeBitmap = FakeQrBitmap(2048, 1024, srcPixels)
        handler.onCapturedBitmap(fakeBitmap)

        assertTrue(result.successCalled)
        assertTrue("Original bitmap must be recycled", fakeBitmap.isRecycled)
        assertTrue("Scaled bitmap must be recycled", fakeBitmap.scaledChild?.isRecycled == true)

        @Suppress("UNCHECKED_CAST")
        val payload = result.successValue as Map<String, Any>
        val luma = payload["luma"] as ByteArray
        assertEquals(1024, payload["width"])
        assertEquals(512, payload["height"])
        assertEquals(1024 * 512, luma.size)
    }

    @Test
    fun smallFrameExtractsExactLumaAndRecyclesWithoutScaling() {
        permissionGranted = true
        val result = RecordingResult()
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_CAPTURE_QR_LUMA_FRAME, null), result)

        val pixels = intArrayOf(
            0xFF_00_00_00.toInt(),
            0xFF_FF_FF_FF.toInt(),
            0xFF_80_80_80.toInt(),
            0xFF_FF_00_00.toInt(),
        )
        val fakeBitmap = FakeQrBitmap(2, 2, pixels)
        handler.onCapturedBitmap(fakeBitmap)

        assertTrue(result.successCalled)
        assertTrue(fakeBitmap.isRecycled)
        assertNull(fakeBitmap.scaledChild)

        @Suppress("UNCHECKED_CAST")
        val payload = result.successValue as Map<String, Any>
        assertArrayEquals(byteArrayOf(0, 255.toByte(), 128.toByte(), 77), payload["luma"] as ByteArray)
        assertEquals(2, payload["width"])
        assertEquals(2, payload["height"])
    }

    @Test
    fun alreadyGrantedSkipsPermissionRequestAndCancelReturnsNull() {
        permissionGranted = true
        val result = RecordingResult()
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_CAPTURE_QR_LUMA_FRAME, null), result)

        assertEquals(0, permissionRequestCount)
        assertEquals(1, previewLaunchCount)

        handler.onBitmapResult(null)
        assertTrue(result.successCalled)
        assertNull(result.successValue)
    }

    @Test
    fun concurrentCaptureIsRejectedWithCameraBusyAndUnknownMethodNotImplemented() {
        val first = RecordingResult()
        val second = RecordingResult()
        val unknown = RecordingResult()

        handler.handleMethodCall(MethodCall("unknownMethod", null), unknown)
        assertTrue(unknown.notImplementedCalled)

        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_CAPTURE_QR_LUMA_FRAME, null), first)
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_CAPTURE_QR_LUMA_FRAME, null), second)
        assertEquals("camera_busy", second.errorCode)

        handler.onPermissionResult(false)
        assertEquals("camera_permission_denied", first.errorCode)
    }

    @Test
    fun missingCameraActivityAndSecurityExceptionFailCleanlyAndClearPendingState() {
        permissionGranted = true
        throwOnPreviewLaunch = ActivityNotFoundException("no camera")
        val res1 = RecordingResult()
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_CAPTURE_QR_LUMA_FRAME, null), res1)
        assertEquals("camera_unavailable", res1.errorCode)

        throwOnPreviewLaunch = SecurityException("revoked")
        val res2 = RecordingResult()
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_CAPTURE_QR_LUMA_FRAME, null), res2)
        assertEquals("camera_permission_denied", res2.errorCode)
    }

    @Test
    fun computeScaledDimensionsCapsMaxDimensionAt1024PreservingAspectRatio() {
        assertEquals(800 to 600, QrCameraHandler.computeScaledDimensions(800, 600))
        assertEquals(1024 to 768, QrCameraHandler.computeScaledDimensions(4096, 3072))
        assertEquals(576 to 1024, QrCameraHandler.computeScaledDimensions(1080, 1920))
        assertEquals(1024 to 1, QrCameraHandler.computeScaledDimensions(5000, 1))
    }

    @Test
    fun argbPixelsToLumaAndScrubComputesBt601LuminanceAndZeroesSourceArray() {
        val pixels = intArrayOf(
            0xFF_00_00_00.toInt(), // Black -> 0
            0xFF_FF_FF_FF.toInt(), // White -> 255
            0xFF_FF_00_00.toInt(), // Pure Red -> (77 * 255 + 128) >> 8 = 77
            0xFF_00_FF_00.toInt(), // Pure Green -> (150 * 255 + 128) >> 8 = 149
            0xFF_00_00_FF.toInt(), // Pure Blue -> (29 * 255 + 128) >> 8 = 29
            0xFF_80_80_80.toInt(), // Mid Gray -> 128
        )
        val frame = QrCameraHandler.argbPixelsToLumaAndScrub(pixels, 3, 2)

        assertEquals(3, frame.width)
        assertEquals(2, frame.height)
        assertEquals(6, frame.luma.size)
        assertEquals(0, frame.luma[0].toInt() and 0xFF)
        assertEquals(255, frame.luma[1].toInt() and 0xFF)
        assertEquals(77, frame.luma[2].toInt() and 0xFF)
        assertEquals(149, frame.luma[3].toInt() and 0xFF)
        assertEquals(29, frame.luma[4].toInt() and 0xFF)
        assertEquals(128, frame.luma[5].toInt() and 0xFF)
        assertTrue(
            "ARGB pixel buffer must be zeroed after luma extraction",
            pixels.all { it == 0 },
        )
    }

    @Test
    fun cleanupOnEngineDetachCancelsPendingCapture() {
        val pending = RecordingResult()
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_CAPTURE_QR_LUMA_FRAME, null), pending)
        handler.cleanupOnEngineDetach()
        assertEquals("camera_cancelled", pending.errorCode)

        val next = RecordingResult()
        permissionGranted = true
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_CAPTURE_QR_LUMA_FRAME, null), next)
        handler.onBitmapResult(null)
        assertTrue(next.successCalled)
    }
}
