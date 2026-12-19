package com.s3nomi.app

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

class TransferForegroundServiceTest {
    private val starts = AtomicInteger(0)
    private val stops = AtomicInteger(0)
    private lateinit var bridge: TransferKeepaliveBridge

    @Before
    fun setUp() {
        TransferForegroundService.clearDataSyncQuotaCooldown()
        TransferForegroundService.clearAllTokens()
        TransferForegroundService.markStopped()
        starts.set(0)
        stops.set(0)
        bridge = TransferKeepaliveBridge(
            context = null,
            startServiceOverride = {
                starts.incrementAndGet()
                true
            },
            stopServiceOverride = {
                stops.incrementAndGet()
            },
        )
    }

    @After
    fun tearDown() {
        TransferForegroundService.clearDataSyncQuotaCooldown()
        TransferForegroundService.clearAllTokens()
        TransferForegroundService.markStopped()
    }

    @Test
    fun releaseBeforeForegroundPromotionDoesNotStopServiceAndOnStartSelfStops() {
        val token = bridge.acquire("tiny-upload")
        assertNotNull(token)
        assertEquals(1, starts.get())
        assertFalse(TransferForegroundService.foregroundPromoted)

        assertTrue(bridge.release(token))
        assertEquals(0, stops.get())
        assertFalse(TransferForegroundService.hasActiveTokens())

        // Pending onStartCommand promotes first, sees zero tokens, and self-stops cleanly.
        assertTrue(TransferForegroundService.markPromotedAndShouldStop(isStopAction = false))
        assertFalse(TransferForegroundService.foregroundPromoted)
    }

    @Test
    fun releaseAllBeforeForegroundPromotionDoesNotStopService() {
        val t1 = bridge.acquire("a")
        val t2 = bridge.acquire("b")
        assertNotNull(t1)
        assertNotNull(t2)
        assertEquals(1, starts.get())

        bridge.releaseAll()
        assertEquals(0, stops.get())
        assertFalse(TransferForegroundService.hasActiveTokens())
        assertTrue(TransferForegroundService.markPromotedAndShouldStop(isStopAction = false))
    }

    @Test
    fun releaseAfterForegroundPromotionCallsStopServiceOnceAndResetsFlag() {
        val token = bridge.acquire("large-upload")
        assertNotNull(token)
        assertFalse(TransferForegroundService.markPromotedAndShouldStop(isStopAction = false))
        assertTrue(TransferForegroundService.foregroundPromoted)

        assertTrue(bridge.release(token))
        assertEquals(1, stops.get())
        assertFalse(TransferForegroundService.foregroundPromoted)

        // Calling releaseAll afterward cannot double-stop.
        bridge.releaseAll()
        assertEquals(1, stops.get())
    }
}
