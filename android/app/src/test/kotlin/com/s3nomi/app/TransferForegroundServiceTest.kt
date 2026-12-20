package com.s3nomi.app

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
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
        TransferForegroundService.resetForTesting()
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
        TransferForegroundService.resetForTesting()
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

    @Test
    fun releaseAfterFirstPromotionWaitsForSecondPendingStartIntentBeforeStopping() {
        val t1 = bridge.acquire("first-tiny")
        assertNotNull(t1)
        assertEquals(1, starts.get())
        assertEquals(1, TransferForegroundService.pendingStartCount)

        // Released before Intent1 promotes -> no stopService() call.
        assertTrue(bridge.release(t1))
        assertEquals(0, stops.get())

        // Second acquire while Intent1 is still pending coalesces onto the in-flight start.
        val t2 = bridge.acquire("second-tiny")
        assertNotNull(t2)
        assertEquals(1, starts.get())
        assertEquals(1, TransferForegroundService.pendingStartCount)

        // Simulate a second start intent queued concurrently before Intent1 executes.
        TransferForegroundService.markStartDispatched()
        assertEquals(2, TransferForegroundService.pendingStartCount)

        // Intent1 runs and promotes; T2 is active so it stays running.
        assertFalse(TransferForegroundService.markPromotedAndShouldStop(isStopAction = false))
        assertTrue(TransferForegroundService.foregroundPromoted)
        assertEquals(1, TransferForegroundService.pendingStartCount)

        // T2 finishes before Intent2 executes -> must NOT call stopService() while Intent2 is pending.
        assertTrue(bridge.release(t2))
        assertEquals(0, stops.get())

        // Intent2 finally delivers, sees zero tokens & zero pending starts, and self-stops.
        assertTrue(TransferForegroundService.markPromotedAndShouldStop(isStopAction = false))
        assertFalse(TransferForegroundService.foregroundPromoted)
        assertEquals(0, TransferForegroundService.pendingStartCount)
    }

    @Test
    fun acquireCoalescesRedundantStartDispatchAfterStopServiceWhilePendingStartInFlight() {
        val t0 = bridge.acquire("initial")
        assertNotNull(t0)
        assertEquals(1, starts.get())
        assertEquals(1, TransferForegroundService.pendingStartCount)
        assertFalse(TransferForegroundService.markPromotedAndShouldStop(isStopAction = false))
        assertTrue(TransferForegroundService.foregroundPromoted)

        // Release schedules async onDestroy() via stopService().
        assertTrue(bridge.release(t0))
        assertEquals(1, stops.get())
        assertFalse(TransferForegroundService.foregroundPromoted)

        // Before old onDestroy() runs, rapid acquire -> release -> acquire cycle executes.
        val t1 = bridge.acquire("rapid-1")
        assertNotNull(t1)
        assertEquals(2, starts.get())
        assertEquals(1, TransferForegroundService.pendingStartCount)

        assertTrue(bridge.release(t1))
        assertEquals(1, stops.get())

        val t2 = bridge.acquire("rapid-2")
        assertNotNull(t2)
        // Reuses the already-queued post-stopService start intent instead of stacking a second one.
        assertEquals(2, starts.get())
        assertEquals(1, TransferForegroundService.pendingStartCount)

        // Old instance's onDestroy() arrives late and must NOT clear pendingStartCount.
        TransferForegroundService.markStopped()
        assertFalse(TransferForegroundService.foregroundPromoted)
        assertEquals(1, TransferForegroundService.pendingStartCount)

        // Queued intent promotes and stays running because t2 is active.
        assertFalse(TransferForegroundService.markPromotedAndShouldStop(isStopAction = false))
        assertTrue(TransferForegroundService.foregroundPromoted)
        assertEquals(0, TransferForegroundService.pendingStartCount)

        // Releasing t2 now stops the service cleanly once.
        assertTrue(bridge.release(t2))
        assertEquals(2, stops.get())
        assertFalse(TransferForegroundService.foregroundPromoted)
    }

    @Test
    fun delayedOnDestroyPreservesMultiplePendingStartsAndBlocksPrematureStopService() {
        val t0 = bridge.acquire("initial")
        assertNotNull(t0)
        assertFalse(TransferForegroundService.markPromotedAndShouldStop(isStopAction = false))
        assertTrue(bridge.release(t0))
        assertEquals(1, stops.get())

        val t1 = bridge.acquire("burst-1")
        assertNotNull(t1)
        assertTrue(bridge.release(t1))
        val t2 = bridge.acquire("burst-2")
        assertNotNull(t2)
        // Simulate a second in-flight start intent queued alongside burst-1.
        TransferForegroundService.markStartDispatched()
        assertEquals(2, TransferForegroundService.pendingStartCount)

        // Delayed onDestroy() from t0 must leave pendingStartCount intact at 2.
        TransferForegroundService.markStopped()
        assertEquals(2, TransferForegroundService.pendingStartCount)

        // First queued onStartCommand promotes; one intent remains in flight.
        assertFalse(TransferForegroundService.markPromotedAndShouldStop(isStopAction = false))
        assertTrue(TransferForegroundService.foregroundPromoted)
        assertEquals(1, TransferForegroundService.pendingStartCount)

        // Releasing t2 must NOT invoke stopService() while the second intent still awaits startForeground().
        assertTrue(bridge.release(t2))
        assertEquals(1, stops.get())

        // Second queued onStartCommand promotes, observes empty tokens and zero pending starts, and self-stops.
        assertTrue(TransferForegroundService.markPromotedAndShouldStop(isStopAction = false))
        assertFalse(TransferForegroundService.foregroundPromoted)
        assertEquals(0, TransferForegroundService.pendingStartCount)
    }

    @Test
    fun promotionFailureDecrementsOnlyFailedIntentPendingCountBeforeCooldown() {
        val t1 = bridge.acquire("blocked")
        assertNotNull(t1)
        TransferForegroundService.markStartDispatched()
        assertEquals(2, TransferForegroundService.pendingStartCount)

        // Mirrors onStartCommand's !promoteToForeground branch: cancelPendingStart + handleDataSyncTimeout.
        TransferForegroundService.cancelPendingStart()
        TransferForegroundService.enterDataSyncQuotaCooldown()
        TransferForegroundService.markStopped()

        assertTrue(TransferForegroundService.dataSyncQuotaCooldownActive)
        assertFalse(TransferForegroundService.hasActiveTokens())
        assertFalse(TransferForegroundService.foregroundPromoted)
        assertEquals(1, TransferForegroundService.pendingStartCount)

        // Remaining in-flight intent drains to 0 when its own promotion fails.
        TransferForegroundService.cancelPendingStart()
        assertEquals(0, TransferForegroundService.pendingStartCount)
    }

    @Test
    fun synchronousStartFailureAndExceptionRollBackPendingStartCountAndActiveTokens() {
        val failingBridge = TransferKeepaliveBridge(
            context = null,
            startServiceOverride = { false },
            stopServiceOverride = { stops.incrementAndGet() },
        )
        assertNull(failingBridge.acquire("denied"))
        assertEquals(0, TransferForegroundService.pendingStartCount)
        assertFalse(TransferForegroundService.hasActiveTokens())

        val throwingBridge = TransferKeepaliveBridge(
            context = null,
            startServiceOverride = { throw IllegalStateException("background restricted") },
            stopServiceOverride = { stops.incrementAndGet() },
        )
        var threw = false
        try {
            throwingBridge.acquire("restricted")
        } catch (_: IllegalStateException) {
            threw = true
        }
        assertTrue(threw)
        assertEquals(0, TransferForegroundService.pendingStartCount)
        assertFalse(TransferForegroundService.hasActiveTokens())
    }
}
