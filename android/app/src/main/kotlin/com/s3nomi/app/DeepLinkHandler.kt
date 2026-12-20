package com.s3nomi.app

import android.content.Intent
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel

/** Receives `s3nomi://` custom URI intents preserving `#fragment` without logging URIs. */
class DeepLinkHandler {
    companion object {
        const val CHANNEL = "com.s3nomi.app/deep_link"
    }

    private var channel: MethodChannel? = null
    private var pendingInitialUri: String? = null

    fun attach(messenger: BinaryMessenger, initialIntent: Intent?) {
        channel = MethodChannel(messenger, CHANNEL).also { ch ->
            ch.setMethodCallHandler { call, result ->
                if (call.method == "consumeInitialDeepLink") {
                    val uri = pendingInitialUri
                    pendingInitialUri = null
                    result.success(uri)
                } else {
                    result.notImplemented()
                }
            }
        }
        capture(initialIntent, dispatchLive = false)
    }

    fun capture(source: Intent?, dispatchLive: Boolean) {
        if (source == null || source.action != Intent.ACTION_VIEW) return
        val data = source.data ?: return
        if (!"s3nomi".equals(data.scheme, ignoreCase = true)) return
        val rawUri = data.toString()
        source.data = null
        if (dispatchLive && channel != null) {
            try {
                channel?.invokeMethod("onDeepLink", rawUri)
            } catch (_: RuntimeException) {
                pendingInitialUri = rawUri
            }
        } else {
            pendingInitialUri = rawUri
        }
    }

    fun detach() {
        channel?.setMethodCallHandler(null)
        channel = null
        pendingInitialUri = null
    }
}
