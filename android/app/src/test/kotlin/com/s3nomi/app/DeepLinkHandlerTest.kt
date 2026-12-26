package com.s3nomi.app

import android.content.Intent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class DeepLinkHandlerTest {
    private class FakeIntentFacade(
        override var action: String?,
        var mutableDataUri: String?,
        override val scheme: String?,
        var clipData: String? = null,
        val extras: MutableMap<String, String> = mutableMapOf(),
        private val wrapped: Intent? = null,
    ) : DeepLinkHandler.IntentFacade {
        override val dataUri: String?
            get() = mutableDataUri

        var scrubbed: Boolean = false
            private set
        var throwOnScrub: RuntimeException? = null

        override fun scrub() {
            scrubbed = true
            throwOnScrub?.let { throw it }
            mutableDataUri = null
            clipData = null
            action = Intent.ACTION_MAIN
            extras.clear()
        }

        override fun unwrap(): Intent? = wrapped
    }

    private class FakeChannelDispatcher : DeepLinkHandler.ChannelDispatcher {
        val dispatched = mutableListOf<Pair<String, DeepLinkHandler.DispatchResult>>()
        var cleared: Boolean = false
        var throwOnInvoke: RuntimeException? = null

        override fun invokeOnDeepLink(rawUri: String, callback: DeepLinkHandler.DispatchResult) {
            throwOnInvoke?.let { throw it }
            dispatched.add(rawUri to callback)
        }

        override fun clear() {
            cleared = true
        }
    }

    @Test
    fun coldStartDeepLinkBuffersScrubsAndReplacesIntentWithCleanMain() {
        val cleanIntent = Intent()
        val replaced = mutableListOf<Intent>()
        val handler = DeepLinkHandler(cleanIntentFactory = { cleanIntent })
        val dispatcher = FakeChannelDispatcher()
        val secretUri = "s3nomi://share/sh_cold#capsule_secret_fragment"
        val coldIntent = FakeIntentFacade(
            action = Intent.ACTION_VIEW,
            mutableDataUri = secretUri,
            scheme = "s3nomi",
            clipData = secretUri,
            extras = mutableMapOf("android.intent.extra.REFERRER" to "https://browser.example"),
        )

        handler.attachDispatcher(dispatcher, coldIntent) { replaced.add(it) }

        assertTrue(dispatcher.dispatched.isEmpty())
        assertTrue(coldIntent.scrubbed)
        assertNull(coldIntent.dataUri)
        assertNull(coldIntent.clipData)
        assertEquals(Intent.ACTION_MAIN, coldIntent.action)
        assertTrue(coldIntent.extras.isEmpty())
        assertEquals(1, replaced.size)
        assertSame(cleanIntent, replaced.single())

        assertEquals(secretUri, handler.consumeInitialDeepLink())
        assertNull(handler.consumeInitialDeepLink())
    }

    @Test
    fun newIntentBeforeDartReadyBuffersScrubsAndDeliversOnConsume() {
        val cleanIntent = Intent()
        val replaced = mutableListOf<Intent>()
        val handler = DeepLinkHandler(cleanIntentFactory = { cleanIntent })
        val dispatcher = FakeChannelDispatcher()
        val earlyUri = "s3nomi://claim/cl_early#claim_secret"
        val earlyIntent = FakeIntentFacade(
            action = Intent.ACTION_VIEW,
            mutableDataUri = earlyUri,
            scheme = "S3NOMI",
            clipData = earlyUri,
            extras = mutableMapOf("extra_uri" to earlyUri),
        )

        handler.attachDispatcher(dispatcher, null)
        assertTrue(handler.handleNewIntentFacade(earlyIntent) { replaced.add(it) })

        assertTrue(dispatcher.dispatched.isEmpty())
        assertTrue(earlyIntent.scrubbed)
        assertNull(earlyIntent.dataUri)
        assertNull(earlyIntent.clipData)
        assertEquals(Intent.ACTION_MAIN, earlyIntent.action)
        assertTrue(earlyIntent.extras.isEmpty())
        assertEquals(1, replaced.size)
        assertSame(cleanIntent, replaced.single())

        assertEquals(earlyUri, handler.consumeInitialDeepLink())
        assertNull(handler.consumeInitialDeepLink())
    }

    @Test
    fun liveIntentAfterDartReadyInvokesChannelAndScrubsIntent() {
        val cleanIntent = Intent()
        val replaced = mutableListOf<Intent>()
        val handler = DeepLinkHandler(cleanIntentFactory = { cleanIntent })
        val dispatcher = FakeChannelDispatcher()
        val liveUri = "s3nomi://share/sh_live#live_key"
        val liveIntent = FakeIntentFacade(
            action = Intent.ACTION_VIEW,
            mutableDataUri = liveUri,
            scheme = "s3nomi",
            clipData = liveUri,
        )

        handler.attachDispatcher(dispatcher, null)
        assertNull(handler.consumeInitialDeepLink())

        assertTrue(handler.handleNewIntentFacade(liveIntent) { replaced.add(it) })
        assertEquals(1, dispatcher.dispatched.size)
        assertEquals(liveUri, dispatcher.dispatched[0].first)
        assertTrue(liveIntent.scrubbed)
        assertNull(liveIntent.clipData)
        assertEquals(Intent.ACTION_MAIN, liveIntent.action)
        assertEquals(1, replaced.size)
        assertSame(cleanIntent, replaced.single())

        dispatcher.dispatched[0].second.success(null)
        assertNull(handler.consumeInitialDeepLink())
    }

    @Test
    fun notImplementedResultRebuffersDeepLinkAndResetsReadyFlag() {
        val handler = DeepLinkHandler()
        val dispatcher = FakeChannelDispatcher()
        val firstUri = "s3nomi://share/sh_retry#first_key"
        val secondUri = "s3nomi://share/sh_next#second_key"

        handler.attachDispatcher(dispatcher, null)
        assertNull(handler.consumeInitialDeepLink())

        assertTrue(
            handler.handleNewIntentFacade(
                FakeIntentFacade(Intent.ACTION_VIEW, firstUri, "s3nomi"),
            ) {},
        )
        assertEquals(1, dispatcher.dispatched.size)
        dispatcher.dispatched[0].second.notImplemented()

        // Subsequent intent arrives before Dart re-consumes; it must buffer instead of firing live.
        assertTrue(
            handler.handleNewIntentFacade(
                FakeIntentFacade(Intent.ACTION_VIEW, secondUri, "s3nomi"),
            ) {},
        )
        assertEquals(1, dispatcher.dispatched.size)
        assertEquals(secondUri, handler.consumeInitialDeepLink())
    }

    @Test
    fun notImplementedAlonePreservesOriginalUriForNextConsume() {
        val handler = DeepLinkHandler()
        val dispatcher = FakeChannelDispatcher()
        val retryUri = "s3nomi://guardian/g_1#guardian_key"

        handler.attachDispatcher(dispatcher, null)
        handler.consumeInitialDeepLink()

        handler.handleNewIntentFacade(
            FakeIntentFacade(Intent.ACTION_VIEW, retryUri, "s3nomi"),
        ) {}
        dispatcher.dispatched.single().second.notImplemented()

        assertEquals(retryUri, handler.consumeInitialDeepLink())
    }

    @Test
    fun errorResultAndRuntimeExceptionRebufferDeepLinkWithoutOverwritingNewerPendingUri() {
        val handler = DeepLinkHandler()
        val dispatcher = FakeChannelDispatcher()
        val errorUri = "s3nomi://share/sh_err#err_key"
        val newerUri = "s3nomi://share/sh_new#new_key"
        val throwUri = "s3nomi://share/sh_throw#throw_key"

        handler.attachDispatcher(dispatcher, null)
        handler.consumeInitialDeepLink()

        handler.handleNewIntentFacade(
            FakeIntentFacade(Intent.ACTION_VIEW, errorUri, "s3nomi"),
        ) {}
        dispatcher.dispatched.single().second.error("channel_error", "unavailable", null)
        assertEquals(errorUri, handler.consumeInitialDeepLink())

        // Delayed error callback from an older invocation must not clobber a newer pending URI.
        handler.handleNewIntentFacade(
            FakeIntentFacade(Intent.ACTION_VIEW, errorUri, "s3nomi"),
        ) {}
        val staleCallback = dispatcher.dispatched.last().second
        dispatcher.throwOnInvoke = RuntimeException("engine detached")
        handler.handleNewIntentFacade(
            FakeIntentFacade(Intent.ACTION_VIEW, throwUri, "s3nomi"),
        ) {}
        staleCallback.error("late_error", "late", null)
        assertEquals(throwUri, handler.consumeInitialDeepLink())

        // Subsequent non-throwing error callback still re-buffers when pending is empty.
        dispatcher.throwOnInvoke = null
        handler.handleNewIntentFacade(
            FakeIntentFacade(Intent.ACTION_VIEW, newerUri, "s3nomi"),
        ) {}
        dispatcher.dispatched.last().second.error("err", "failed", null)
        assertEquals(newerUri, handler.consumeInitialDeepLink())
    }

    @Test
    fun nonDeepLinkIntentPassesThroughUnscrubbedAndPreservesOriginal() {
        val originalWrapped = Intent()
        val replaced = mutableListOf<Intent>()
        val handler = DeepLinkHandler(cleanIntentFactory = { Intent() })
        val dispatcher = FakeChannelDispatcher()
        val httpIntent = FakeIntentFacade(
            action = Intent.ACTION_VIEW,
            mutableDataUri = "https://example.com/item",
            scheme = "https",
            clipData = "https://example.com/item",
            extras = mutableMapOf("keep" to "value"),
            wrapped = originalWrapped,
        )

        handler.attachDispatcher(dispatcher, null)
        assertFalse(handler.handleNewIntentFacade(httpIntent) { replaced.add(it) })

        assertFalse(httpIntent.scrubbed)
        assertEquals("https://example.com/item", httpIntent.dataUri)
        assertEquals("https://example.com/item", httpIntent.clipData)
        assertEquals("value", httpIntent.extras["keep"])
        assertEquals(1, replaced.size)
        assertSame(originalWrapped, replaced.single())
        assertTrue(dispatcher.dispatched.isEmpty())
    }

    @Test
    fun detachClearsDispatcherPendingUriAndReadinessState() {
        val handler = DeepLinkHandler()
        val dispatcher = FakeChannelDispatcher()
        val uri = "s3nomi://share/sh_detach#detach_key"

        handler.attachDispatcher(
            dispatcher,
            FakeIntentFacade(Intent.ACTION_VIEW, uri, "s3nomi"),
        )
        handler.detach()

        assertTrue(dispatcher.cleared)
        assertNull(handler.consumeInitialDeepLink())

        val secondDispatcher = FakeChannelDispatcher()
        val nextUri = "s3nomi://share/sh_reattach#reattach_key"
        handler.attachDispatcher(secondDispatcher, null)
        handler.handleNewIntentFacade(
            FakeIntentFacade(Intent.ACTION_VIEW, nextUri, "s3nomi"),
        ) {}
        assertTrue(secondDispatcher.dispatched.isEmpty())
        assertNotNull(handler.consumeInitialDeepLink())
    }

    @Test
    fun runtimeExceptionDuringScrubStillReplacesRetainedIntentAndBuffersDeepLink() {
        val cleanReplacement = Intent()
        val replaced = mutableListOf<Intent>()
        val handler = DeepLinkHandler(cleanIntentFactory = { cleanReplacement })
        val dispatcher = FakeChannelDispatcher()
        val uri = "s3nomi://share/sh_bad_parcel#capsule_secret"
        val malformedExtrasIntent = FakeIntentFacade(
            action = Intent.ACTION_VIEW,
            mutableDataUri = uri,
            scheme = "s3nomi",
        ).apply {
            throwOnScrub = RuntimeException("simulated BadParcelableException")
        }

        handler.attachDispatcher(dispatcher, malformedExtrasIntent) { replaced.add(it) }

        assertTrue(malformedExtrasIntent.scrubbed)
        assertEquals(1, replaced.size)
        assertSame(cleanReplacement, replaced.single())
        assertEquals(uri, handler.consumeInitialDeepLink())
    }

    @Test
    fun lateAsyncErrorOrNotImplementedAfterDetachDoesNotRebufferScrubbedUri() {
        val handler = DeepLinkHandler()
        val dispatcher = FakeChannelDispatcher()
        val secretUri = "s3nomi://share/sh_late_detach#capsule_secret_after_destroy"

        handler.attachDispatcher(dispatcher, null)
        handler.consumeInitialDeepLink()

        handler.handleNewIntentFacade(
            FakeIntentFacade(Intent.ACTION_VIEW, secretUri, "s3nomi"),
        ) {}
        val inFlightCallback = dispatcher.dispatched.single().second

        handler.detach()
        inFlightCallback.notImplemented()
        assertNull(handler.consumeInitialDeepLink())

        inFlightCallback.error("late_err", "after detach", null)
        assertNull(handler.consumeInitialDeepLink())
    }
}
