package com.s3nomi.app

import android.content.Intent
import android.os.Bundle
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel

/** Receives `s3nomi://` custom URI intents preserving `#fragment` without logging URIs. */
class DeepLinkHandler(
    private val cleanIntentFactory: () -> Intent = { Intent(Intent.ACTION_MAIN) },
) {
    companion object {
        const val CHANNEL = "com.s3nomi.app/deep_link"
    }

    internal interface DispatchResult {
        fun success(value: Any?)
        fun error(code: String, message: String?, details: Any?)
        fun notImplemented()
    }

    internal interface ChannelDispatcher {
        fun invokeOnDeepLink(rawUri: String, callback: DispatchResult)
        fun clear()
    }

    internal interface IntentFacade {
        val action: String?
        val dataUri: String?
        val scheme: String?
        fun scrub()
        fun unwrap(): Intent?
    }

    private class AndroidIntentFacade(private val intent: Intent) : IntentFacade {
        override val action: String?
            get() = intent.action
        override val dataUri: String?
            get() = intent.data?.toString()
        override val scheme: String?
            get() = intent.data?.scheme

        override fun scrub() {
            intent.data = null
            intent.clipData = null
            intent.action = Intent.ACTION_MAIN
            // Clear the extras bundle pointer directly without calling
            // `intent.extras?.keySet()`, which would unparcel untrusted external
            // Parcelables and risk throwing BadParcelableException.
            intent.replaceExtras(null as Bundle?)
        }

        override fun unwrap(): Intent = intent
    }

    private var dispatcher: ChannelDispatcher? = null
    private var pendingInitialUri: String? = null
    private var dartReady: Boolean = false

    fun attach(
        messenger: BinaryMessenger,
        initialIntent: Intent?,
        replaceIntent: ((Intent) -> Unit)? = null,
    ) {
        val channel = MethodChannel(messenger, CHANNEL)
        channel.setMethodCallHandler { call, result ->
            if (call.method == "consumeInitialDeepLink") {
                result.success(consumeInitialDeepLink())
            } else {
                result.notImplemented()
            }
        }
        attachDispatcher(
            object : ChannelDispatcher {
                override fun invokeOnDeepLink(rawUri: String, callback: DispatchResult) {
                    channel.invokeMethod(
                        "onDeepLink",
                        rawUri,
                        object : MethodChannel.Result {
                            override fun success(result: Any?) = callback.success(result)
                            override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) {
                                callback.error(errorCode, errorMessage, errorDetails)
                            }
                            override fun notImplemented() = callback.notImplemented()
                        },
                    )
                }

                override fun clear() {
                    channel.setMethodCallHandler(null)
                }
            },
            initialIntent?.let(::AndroidIntentFacade),
            replaceIntent,
        )
    }

    internal fun attachDispatcher(
        channelDispatcher: ChannelDispatcher,
        initialIntent: IntentFacade?,
        replaceIntent: ((Intent) -> Unit)? = null,
    ) {
        dispatcher = channelDispatcher
        dartReady = false
        captureFacade(initialIntent, dispatchLive = false, replaceIntent = replaceIntent)
    }

    internal fun consumeInitialDeepLink(): String? {
        dartReady = true
        val uri = pendingInitialUri
        pendingInitialUri = null
        return uri
    }

    fun handleNewIntent(source: Intent, replaceIntent: (Intent) -> Unit) {
        handleNewIntentFacade(AndroidIntentFacade(source), replaceIntent)
    }

    internal fun handleNewIntentFacade(
        source: IntentFacade,
        replaceIntent: (Intent) -> Unit,
    ): Boolean {
        if (!captureFacade(source, dispatchLive = true, replaceIntent = replaceIntent)) {
            source.unwrap()?.let(replaceIntent)
            return false
        }
        return true
    }

    fun capture(
        source: Intent?,
        dispatchLive: Boolean,
        replaceIntent: ((Intent) -> Unit)? = null,
    ): Boolean {
        return captureFacade(source?.let(::AndroidIntentFacade), dispatchLive, replaceIntent)
    }

    internal fun captureFacade(
        source: IntentFacade?,
        dispatchLive: Boolean,
        replaceIntent: ((Intent) -> Unit)? = null,
    ): Boolean {
        if (source == null || source.action != Intent.ACTION_VIEW) return false
        val rawUri = source.dataUri ?: return false
        if (!"s3nomi".equals(source.scheme, ignoreCase = true)) return false
        try {
            source.scrub()
        } catch (_: RuntimeException) {
            // Fail-safe: always proceed to replace the retained Activity Intent
            // with a clean ACTION_MAIN Intent even if scrubbing throws.
        }
        replaceIntent?.invoke(cleanIntentFactory())
        val activeDispatcher = dispatcher
        if (dispatchLive && dartReady && activeDispatcher != null) {
            try {
                activeDispatcher.invokeOnDeepLink(
                    rawUri,
                    object : DispatchResult {
                        override fun success(value: Any?) = Unit

                        override fun error(code: String, message: String?, details: Any?) {
                            if (dispatcher !== activeDispatcher) return
                            rebufferIfEmpty(rawUri)
                        }

                        override fun notImplemented() {
                            if (dispatcher !== activeDispatcher) return
                            dartReady = false
                            rebufferIfEmpty(rawUri)
                        }
                    },
                )
            } catch (_: RuntimeException) {
                rebufferIfEmpty(rawUri)
            }
        } else {
            pendingInitialUri = rawUri
        }
        return true
    }

    private fun rebufferIfEmpty(rawUri: String) {
        if (pendingInitialUri == null) {
            pendingInitialUri = rawUri
        }
    }

    fun detach() {
        dispatcher?.clear()
        dispatcher = null
        pendingInitialUri = null
        dartReady = false
    }
}
