package com.s3nomi.app

import android.content.ActivityNotFoundException
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.nio.ByteBuffer

class QrCameraHandlerTest {
    private var permissionGranted = false
    private var permissionRequestCount = 0
    private var previewLaunchCount = 0
    private var cameraHardwareAvailable = true
    private var currentTimeNanos = 1_000_000_000L
    private var lastMaxDimension = -1
    private var lastUiStrings: QrScannerUiStrings? = null
    private var lastCallbacks: QrScanSessionCallbacks? = null
    private var sessionStopCount = 0
    private var throwOnPermissionRequest: RuntimeException? = null
    private var throwOnPreviewLaunch: RuntimeException? = null
    private lateinit var handler: QrCameraHandler
    private lateinit var emittedEvents: MutableList<RecordedEvent>

    private data class RecordedEvent(
        val method: String,
        val arguments: Any?,
        val callback: MethodChannel.Result?,
    )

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
        cameraHardwareAvailable = true
        currentTimeNanos = 1_000_000_000L
        lastMaxDimension = -1
        lastCallbacks = null
        sessionStopCount = 0
        throwOnPermissionRequest = null
        throwOnPreviewLaunch = null
        emittedEvents = mutableListOf()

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
            hasCameraHardware = { cameraHardwareAvailable },
            scannerLauncher = { maxDim, uiStrings, callbacks ->
                lastMaxDimension = maxDim
                lastUiStrings = uiStrings
                lastCallbacks = callbacks
                object : QrScanSessionHandle {
                    override fun stopSilently() {
                        sessionStopCount += 1
                    }
                }
            },
            backgroundRunner = { it.run() },
            mainPoster = { it.run() },
            nowNanos = { currentTimeNanos },
        )
        handler.attachEventSinkForTesting { method, args, cb ->
            emittedEvents.add(RecordedEvent(method, args, cb))
        }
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

    @Test
    fun liveScanSessionRequestsPermissionDeniesCleanlyAndClampsMaxDimension() {
        val deniedResult = RecordingResult()
        handler.handleMethodCall(
            MethodCall(QrCameraHandler.METHOD_START_QR_SCAN_SESSION, mapOf("maxDimension" to 9999)),
            deniedResult,
        )
        assertEquals(1, permissionRequestCount)
        handler.onPermissionResult(false)
        assertEquals("camera_permission_denied", deniedResult.errorCode)

        permissionGranted = true
        val startResult = RecordingResult()
        handler.handleMethodCall(
            MethodCall(QrCameraHandler.METHOD_START_QR_SCAN_SESSION, mapOf("maxDimension" to 9999)),
            startResult,
        )
        assertEquals(QrCameraHandler.MAX_SCAN_MAX_DIMENSION, lastMaxDimension)
        lastCallbacks?.onStarted()
        assertEquals(true, startResult.successValue)

        val stopResult = RecordingResult()
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_STOP_QR_SCAN_SESSION, null), stopResult)
        assertEquals(true, stopResult.successValue)
        assertEquals(1, sessionStopCount)
        assertTrue("Dart-initiated stop must not emit cancelled event", emittedEvents.isEmpty())

        // Idempotent second stop succeeds cleanly.
        val stopAgain = RecordingResult()
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_STOP_QR_SCAN_SESSION, null), stopAgain)
        assertEquals(true, stopAgain.successValue)
        assertEquals(1, sessionStopCount)

        // Lower bound clamp verification.
        val lowRes = RecordingResult()
        handler.handleMethodCall(
            MethodCall(QrCameraHandler.METHOD_START_QR_SCAN_SESSION, mapOf("maxDimension" to 120)),
            lowRes,
        )
        assertEquals(QrCameraHandler.MIN_SCAN_MAX_DIMENSION, lastMaxDimension)
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_STOP_QR_SCAN_SESSION, null), RecordingResult())

        // 64-bit Long values from StandardMethodCodec clamp cleanly without ClassCastException or wraparound.
        val longMaxRes = RecordingResult()
        handler.handleMethodCall(
            MethodCall(QrCameraHandler.METHOD_START_QR_SCAN_SESSION, mapOf("maxDimension" to 5_000_000_000L)),
            longMaxRes,
        )
        assertEquals(QrCameraHandler.MAX_SCAN_MAX_DIMENSION, lastMaxDimension)
    }

    @Test
    fun liveScanSessionRejectsMissingHardwareAndConcurrentStarts() {
        permissionGranted = true
        cameraHardwareAvailable = false
        val unavailable = RecordingResult()
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_START_QR_SCAN_SESSION, null), unavailable)
        assertEquals("camera_unavailable", unavailable.errorCode)

        cameraHardwareAvailable = true
        val first = RecordingResult()
        val second = RecordingResult()
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_START_QR_SCAN_SESSION, null), first)
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_START_QR_SCAN_SESSION, null), second)
        assertEquals("camera_busy", second.errorCode)

        lastCallbacks?.onStartFailed("camera_unavailable", "device busy")
        assertEquals("camera_unavailable", first.errorCode)
    }

    @Test
    fun liveScanSessionEnforcesSingleFrameBackpressureScrubsBuffersAndAutoStopsOnTrueAck() {
        permissionGranted = true
        val startResult = RecordingResult()
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_START_QR_SCAN_SESSION, null), startResult)
        val callbacks = lastCallbacks
        assertNotNull(callbacks)
        callbacks!!.onStarted()

        // All-zero frame during initial 150ms warmup is dropped and zeroed without blocking subsequent frames.
        val warmupBuf = ByteArray(4) { 0 }
        var warmupReleased = false
        assertFalse(
            callbacks.onLumaFrame(QrLumaFrame(warmupBuf, 2, 2), hasNonZero = false) {
                warmupReleased = true
            },
        )
        assertTrue(warmupReleased)
        assertEquals(0, emittedEvents.size)

        // First real frame is dispatched.
        currentTimeNanos += 200_000_000L
        val frame1Bytes = byteArrayOf(10, 20, 30, 40)
        var frame1Released = false
        assertTrue(
            callbacks.onLumaFrame(QrLumaFrame(frame1Bytes, 2, 2), hasNonZero = true) {
                frame1Released = true
            },
        )
        assertEquals(1, emittedEvents.size)
        assertEquals(QrCameraHandler.EVENT_ON_QR_LUMA_FRAME, emittedEvents[0].method)
        assertFalse(frame1Released)

        // Second frame arriving before ack must be dropped immediately and zeroed.
        val frame2Bytes = byteArrayOf(50, 60, 70, 80)
        var frame2Released = false
        assertFalse(
            callbacks.onLumaFrame(QrLumaFrame(frame2Bytes, 2, 2), hasNonZero = true) {
                frame2Released = true
            },
        )
        assertTrue(frame2Released)
        assertTrue("Dropped frame buffer must be zeroed", frame2Bytes.all { it == 0.toByte() })
        assertEquals(1, emittedEvents.size)

        // Dart acks false -> buffer zeroed, next frame allowed.
        emittedEvents[0].callback?.success(false)
        assertTrue(frame1Released)
        assertTrue("Acked frame buffer must be zeroed", frame1Bytes.all { it == 0.toByte() })
        assertEquals(0, sessionStopCount)

        // Third frame dispatched; Dart acks true -> buffer zeroed and session stops silently.
        val frame3Bytes = byteArrayOf(90, 100, 110, 120)
        var frame3Released = false
        assertTrue(
            callbacks.onLumaFrame(QrLumaFrame(frame3Bytes, 2, 2), hasNonZero = true) {
                frame3Released = true
            },
        )
        assertEquals(2, emittedEvents.size)
        emittedEvents[1].callback?.success(true)
        assertTrue(frame3Released)
        assertTrue("Accepted frame buffer must be zeroed", frame3Bytes.all { it == 0.toByte() })
        assertEquals(1, sessionStopCount)
        assertFalse(emittedEvents.any { it.method == QrCameraHandler.EVENT_ON_QR_SCAN_CLOSED })
    }

    @Test
    fun userCancelAndPostStartErrorEmitOnQrScanClosedExactlyOnce() {
        permissionGranted = true
        val start1 = RecordingResult()
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_START_QR_SCAN_SESSION, null), start1)
        val cb1 = lastCallbacks!!
        cb1.onStarted()
        cb1.onClosed("cancelled", null)
        cb1.onClosed("cancelled", null)

        val closedEvents1 = emittedEvents.filter { it.method == QrCameraHandler.EVENT_ON_QR_SCAN_CLOSED }
        assertEquals(1, closedEvents1.size)
        @Suppress("UNCHECKED_CAST")
        val payload1 = closedEvents1[0].arguments as Map<String, Any?>
        assertEquals("cancelled", payload1["reason"])
        assertNull(payload1["message"])

        emittedEvents.clear()
        val start2 = RecordingResult()
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_START_QR_SCAN_SESSION, null), start2)
        val cb2 = lastCallbacks!!
        cb2.onStarted()
        cb2.onClosed("error", "Camera disconnected")

        val closedEvents2 = emittedEvents.filter { it.method == QrCameraHandler.EVENT_ON_QR_SCAN_CLOSED }
        assertEquals(1, closedEvents2.size)
        @Suppress("UNCHECKED_CAST")
        val payload2 = closedEvents2[0].arguments as Map<String, Any?>
        assertEquals("error", payload2["reason"])
        assertEquals("Camera disconnected", payload2["message"])
    }

    @Test
    fun yPlaneCenterCropHonorsRowStridePixelStrideAndZeroesSource() {
        // 8x8 logical image, rowStride = 20 bytes, pixelStride = 2 (interleaved chroma/padding bytes).
        val srcW = 8
        val srcH = 8
        val pixelStride = 2
        val rowStride = 20
        val plane = ByteArray(srcH * rowStride) { 0x7F.toByte() }
        for (y in 0 until srcH) {
            for (x in 0 until srcW) {
                plane[y * rowStride + x * pixelStride] = (y * 10 + x + 1).toByte()
            }
        }
        val directBuf = ByteBuffer.allocateDirect(plane.size)
        directBuf.put(plane)
        directBuf.flip()

        // 75% of 8 = 6 -> cropX = 1, cropY = 1, 6x6 region covering x=1..6, y=1..6.
        val expected = ByteArray(36)
        for (dy in 0 until 6) {
            for (dx in 0 until 6) {
                expected[dy * 6 + dx] = ((1 + dy) * 10 + (1 + dx) + 1).toByte()
            }
        }

        val fromBuffer = QrCameraHandler.extractCenterSquareLumaFromBuffer(
            buffer = directBuf,
            srcWidth = srcW,
            srcHeight = srcH,
            rowStride = rowStride,
            pixelStride = pixelStride,
            maxDimension = 1440,
            cropPercent = 75,
        )
        assertNotNull(fromBuffer)
        assertTrue(fromBuffer!!.hasNonZero)
        assertEquals(6, fromBuffer.frame.width)
        assertEquals(6, fromBuffer.frame.height)
        assertArrayEquals(expected, fromBuffer.frame.luma)

        val fromArray = QrCameraHandler.extractCenterSquareLumaFromYPlane(
            yBytes = plane,
            srcWidth = srcW,
            srcHeight = srcH,
            rowStride = rowStride,
            pixelStride = pixelStride,
            maxDimension = 1440,
            cropPercent = 75,
            scrubSource = true,
        )
        assertNotNull(fromArray)
        assertTrue(fromArray!!.hasNonZero)
        assertArrayEquals(expected, fromArray.frame.luma)
        assertTrue("Source Y-plane array must be zeroed when scrubSource=true", plane.all { it == 0.toByte() })
    }

    @Test
    fun yPlaneCenterCropDownsamplesOversizedRegionWithBoxAveraging() {
        // 4x4 uniform-quadrant image with cropPercent=100, maxDimension=2 -> each 2x2 block averages to one pixel.
        val plane = byteArrayOf(
            10, 20, 100, 120,
            30, 40, 140.toByte(), 160.toByte(),
            50, 50, 200.toByte(), 200.toByte(),
            70, 70, 220.toByte(), 240.toByte(),
        )
        val extracted = QrCameraHandler.extractCenterSquareLumaFromYPlane(
            yBytes = plane,
            srcWidth = 4,
            srcHeight = 4,
            rowStride = 4,
            pixelStride = 1,
            maxDimension = 2,
            cropPercent = 100,
            scrubSource = false,
        )
        assertNotNull(extracted)
        assertEquals(2, extracted!!.frame.width)
        assertEquals(2, extracted.frame.height)
        assertArrayEquals(byteArrayOf(25, 130.toByte(), 60, 215.toByte()), extracted.frame.luma)
    }

    @Test
    fun racedOnStartedAndStopSessionCompleteStartResultExactlyOnce() {
        permissionGranted = true
        val replyCount = java.util.concurrent.atomic.AtomicInteger(0)
        val strictResult = object : MethodChannel.Result {
            override fun success(result: Any?) {
                if (replyCount.incrementAndGet() > 1) {
                    throw IllegalStateException("Reply already submitted")
                }
            }

            override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) {
                if (replyCount.incrementAndGet() > 1) {
                    throw IllegalStateException("Reply already submitted")
                }
            }

            override fun notImplemented() {
                if (replyCount.incrementAndGet() > 1) {
                    throw IllegalStateException("Reply already submitted")
                }
            }
        }
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_START_QR_SCAN_SESSION, null), strictResult)
        val callbacks = lastCallbacks!!
        val startGate = java.util.concurrent.CountDownLatch(1)
        val t1 = Thread {
            startGate.await()
            callbacks.onStarted()
        }
        val t2 = Thread {
            startGate.await()
            handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_STOP_QR_SCAN_SESSION, null), RecordingResult())
        }
        t1.start()
        t2.start()
        startGate.countDown()
        t1.join(5_000)
        t2.join(5_000)
        assertEquals(1, replyCount.get())
        assertEquals(1, sessionStopCount)
    }

    @Test
    fun stopDuringScannerPresentationStopsReturnedHandleImmediatelyAndCancelsStartResult() {
        var handleToStop: QrScanSessionHandle? = null
        var stoppedCount = 0
        val holder = arrayOfNulls<QrCameraHandler>(1)
        val localHandler = QrCameraHandler(
            hasCameraPermission = { true },
            requestCameraPermission = {},
            hasCameraHardware = { true },
            scannerLauncher = { _, _, _ ->
                holder[0]!!.handleMethodCall(
                    MethodCall(QrCameraHandler.METHOD_STOP_QR_SCAN_SESSION, null),
                    RecordingResult(),
                )
                object : QrScanSessionHandle {
                    override fun stopSilently() {
                        stoppedCount += 1
                    }
                }.also { handleToStop = it }
            },
            backgroundRunner = { it.run() },
            mainPoster = { it.run() },
        )
        holder[0] = localHandler
        val startRes = RecordingResult()
        localHandler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_START_QR_SCAN_SESSION, null), startRes)
        assertNotNull(handleToStop)
        assertEquals("camera_cancelled", startRes.errorCode)
        assertEquals(1, stoppedCount)
    }

    @Test
    fun startScanSessionForwardsLocalizedStringsAndFallsBackWhenBlankOrMissing() {
        permissionGranted = true
        val overlongPrompt = "x".repeat(220)
        val customStart = RecordingResult()
        handler.handleMethodCall(
            MethodCall(
                QrCameraHandler.METHOD_START_QR_SCAN_SESSION,
                mapOf(
                    "promptText" to "  $overlongPrompt  ",
                    "cancelLabel" to "  Cancelar  ",
                    "cancelSemanticLabel" to "  Cancelar escaneo QR  ",
                    "flashOffLabel" to "  Flash apagado  ",
                    "flashOnLabel" to "  Flash encendido  ",
                    "turnFlashOnSemanticLabel" to "   ",
                    "turnFlashOffSemanticLabel" to 42,
                ),
            ),
            customStart,
        )
        val received = lastUiStrings
        assertNotNull(received)
        assertEquals(QrScannerUiStrings.MAX_UI_STRING_LENGTH, received!!.promptText.length)
        assertEquals("x".repeat(QrScannerUiStrings.MAX_UI_STRING_LENGTH), received.promptText)
        assertEquals("Cancelar", received.cancelLabel)
        assertEquals("Cancelar escaneo QR", received.cancelSemanticLabel)
        assertEquals("Flash apagado", received.flashOffLabel)
        assertEquals("Flash encendido", received.flashOnLabel)
        assertEquals(QrScannerUiStrings.DEFAULT_TURN_FLASH_ON_SEMANTIC_LABEL, received.turnFlashOnSemanticLabel)
        assertEquals(QrScannerUiStrings.DEFAULT_TURN_FLASH_OFF_SEMANTIC_LABEL, received.turnFlashOffSemanticLabel)

        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_STOP_QR_SCAN_SESSION, null), RecordingResult())
        lastUiStrings = null
        handler.handleMethodCall(MethodCall(QrCameraHandler.METHOD_START_QR_SCAN_SESSION, null), RecordingResult())
        assertEquals(QrScannerUiStrings(), lastUiStrings)
    }
}
