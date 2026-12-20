package com.s3nomi.app

import android.annotation.TargetApi
import android.app.ForegroundServiceStartNotAllowedException
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.Log
import java.util.concurrent.atomic.AtomicInteger

/**
 * Foreground `dataSync` service keeping active encrypted S3nomi transfers alive across
 * screen locks and app switches. Always promotes via `startForeground` before checking
 * whether active leases remain so Android 8+ never throws `ForegroundServiceDidNotStartInTimeException`.
 */
class TransferForegroundService : Service() {
    companion object {
        private const val TAG = "TransferFgService"
        const val CHANNEL_ID = "s3nomi_transfers"
        const val NOTIFICATION_ID = 3108
        const val ACTION_START = "com.s3nomi.app.action.START_TRANSFER_KEEPALIVE"
        const val ACTION_STOP = "com.s3nomi.app.action.STOP_TRANSFER_KEEPALIVE"
        const val EXTRA_REASON = "reason"

        internal val lock = Any()
        internal val activeTokens = mutableSetOf<Int>()
        internal val nextToken = AtomicInteger(1)

        /**
         * Tracks whether [TransferForegroundService.promoteToForeground] has successfully
         * executed `startForeground(...)` for the current service lifecycle. Calling
         * `Context.stopService()` before promotion crashes Android 8–15 processes with
         * `ForegroundServiceDidNotStartInTimeException` (`44.2`).
         */
        @Volatile
        internal var foregroundPromoted: Boolean = false

        @Volatile
        internal var pendingStartCount: Int = 0

        internal fun markStartDispatched() {
            synchronized(lock) {
                pendingStartCount += 1
            }
        }

        internal fun cancelPendingStart() {
            synchronized(lock) {
                pendingStartCount = (pendingStartCount - 1).coerceAtLeast(0)
            }
        }

        internal fun markPromotedAndShouldStop(isStopAction: Boolean): Boolean =
            synchronized(lock) {
                pendingStartCount = (pendingStartCount - 1).coerceAtLeast(0)
                foregroundPromoted = true
                val shouldStop = (isStopAction || activeTokens.isEmpty()) && pendingStartCount == 0
                if (shouldStop) {
                    foregroundPromoted = false
                }
                shouldStop
            }

        internal fun markStopped() {
            synchronized(lock) {
                foregroundPromoted = false
                // Do not zero pendingStartCount here: an asynchronous onDestroy() from an
                // earlier stopService() can arrive while newer startForegroundService intents
                // are still queued in ActivityManagerService. Each intent decrements the count
                // exactly once when onStartCommand executes (or on synchronous start failure).
            }
        }

        internal fun resetForTesting() {
            synchronized(lock) {
                dataSyncQuotaCooldownActive = false
                activeTokens.clear()
                foregroundPromoted = false
                pendingStartCount = 0
            }
        }

        internal fun consumeStopServicePermission(): Boolean =
            synchronized(lock) {
                if (activeTokens.isEmpty() && foregroundPromoted && pendingStartCount == 0) {
                    foregroundPromoted = false
                    true
                } else {
                    false
                }
            }

        /**
         * Sentinel passed to [handleDataSyncTimeout] when the single-argument
         * `Service.onTimeout(startId)` (API 34) fires and no foreground-service
         * type is reported. The platform's `TYPE_NONE` constant is prohibited
         * for API 34+ foreground services and must never be used as a placeholder.
         */
        internal const val FGS_TYPE_UNSPECIFIED = -1

        /**
         * Android 15+ (API 35+) enforces a 6-hour cumulative `dataSync` foreground-service
         * quota per rolling 24-hour window and invokes `Service.onTimeout`. While the OS is
         * in cooldown, [TransferKeepaliveBridge.acquire] refuses to re-promote the service
         * (which would immediately re-trigger `RemoteServiceException`); the cooldown is
         * cleared once the host Activity returns to the foreground.
         */
        @Volatile
        internal var dataSyncQuotaCooldownActive: Boolean = false
            private set

        /**
         * Invoked on the main looper when the OS signals `dataSync` quota timeout so
         * `MainActivity` can dispatch `onBackgroundTransferExpiring` to Dart.
         */
        @Volatile
        internal var expirationNotifier: (() -> Unit)? = null

        internal fun hasActiveTokens(): Boolean = synchronized(lock) { activeTokens.isNotEmpty() }

        internal fun clearAllTokens() {
            synchronized(lock) {
                activeTokens.clear()
            }
        }

        internal fun enterDataSyncQuotaCooldown() {
            dataSyncQuotaCooldownActive = true
            clearAllTokens()
        }

        internal fun clearDataSyncQuotaCooldown() {
            dataSyncQuotaCooldownActive = false
        }
    }

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ensureNotificationChannel()
        val reason = intent?.getStringExtra(EXTRA_REASON)
        val notification = buildNotification(reason)
        // Android 12+ (API 31+) throws ForegroundServiceStartNotAllowedException here
        // when the app state changes between the start intent and service execution,
        // and Android 15 additionally throws it with "Time limit already exhausted for
        // foreground service type dataSync" when the 6h/24h quota is already spent
        // (e.g. a start intent still in flight when onTimeout fired). Route it through
        // the same quota-expiration path as onTimeout instead of crashing the process.
        // ForegroundServiceStartNotAllowedException only exists on API 31+, so it is
        // caught exclusively inside the @TargetApi(S)-gated helper below — catching it
        // directly in onStartCommand (which runs on minSdk 24) is a class-verification
        // hazard on older ART and a lint NewApi error.
        if (!promoteToForeground(notification)) {
            Log.w(TAG, "startForeground promotion failed (startId=$startId); entering quota cooldown")
            cancelPendingStart()
            handleDataSyncTimeout(startId, FGS_TYPE_UNSPECIFIED)
            return START_NOT_STICKY
        }

        if (markPromotedAndShouldStop(intent?.action == ACTION_STOP)) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        markStopped()
        super.onDestroy()
    }

    /**
     * Promotes this service to the foreground with the `dataSync` type (API 29+)
     * and returns `false` when the OS refused the promotion (quota exhausted or
     * background-start restriction), so [onStartCommand] can route the failure
     * through the quota-expiration cooldown instead of crashing.
     */
    private fun promoteToForeground(notification: Notification): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return promoteWithFgsTypeApi31(notification)
        }
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
            true
        } catch (e: IllegalStateException) {
            Log.w(TAG, "startForeground failed: ${e.message}")
            false
        }
    }

    /**
     * API 31+ (`S`) promotion path. `ForegroundServiceStartNotAllowedException`
     * only exists on API 31+, so its `catch` clause lives exclusively in this
     * `@TargetApi`-gated helper — never in code that runs unconditionally on
     * minSdk 24 (class-verification hazard on older ART / lint `NewApi`).
     */
    @TargetApi(Build.VERSION_CODES.S)
    private fun promoteWithFgsTypeApi31(notification: Notification): Boolean {
        return try {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
            )
            true
        } catch (e: ForegroundServiceStartNotAllowedException) {
            Log.w(TAG, "startForeground not allowed by OS: ${e.message}")
            false
        } catch (e: IllegalStateException) {
            Log.w(TAG, "startForeground failed: ${e.message}")
            false
        }
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        clearAllTokens()
        markStopped()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        super.onTaskRemoved(rootIntent)
    }

    /**
     * Android 15+ (API 35+) `dataSync` foreground-service 6-hour / rolling 24-hour quota
     * timeout. The OS expects `stopSelf()` within seconds or it kills the process with a
     * fatal `RemoteServiceException`. Atomically clear all leases, enter cooldown (so
     * `TransferKeepaliveBridge.acquire` cannot immediately re-promote the service while
     * backgrounded), notify Dart on the main looper, and stop the service.
     *
     * `onTimeout(startId)` was introduced in API 34 (`shortService` path) and is
     * superseded by the two-argument overload in API 35 (`VANILLA_ICE_CREAM`),
     * hence the `OVERRIDE_DEPRECATION` suppression.
     */
    @Suppress("OVERRIDE_DEPRECATION")
    @Deprecated("Superseded by onTimeout(startId, fgsType) on API 35+")
    override fun onTimeout(startId: Int) {
        handleDataSyncTimeout(startId, FGS_TYPE_UNSPECIFIED)
    }

    @TargetApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
    override fun onTimeout(startId: Int, fgsType: Int) {
        handleDataSyncTimeout(startId, fgsType)
    }

    private fun handleDataSyncTimeout(startId: Int, fgsType: Int) {
        Log.w(
            TAG,
            "dataSync foreground service quota timeout (startId=$startId, fgsType=$fgsType); " +
                "entering cooldown until the app returns to foreground",
        )
        enterDataSyncQuotaCooldown()
        val notifier = expirationNotifier
        if (notifier != null) {
            Handler(Looper.getMainLooper()).post {
                try {
                    notifier()
                } catch (e: RuntimeException) {
                    Log.w(TAG, "Background transfer expiration notifier failed: ${e.message}")
                }
            }
        }
        markStopped()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf(startId)
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Encrypted Transfers",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Keeps active encrypted S3nomi transfers running in the background"
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(reason: String?): Notification {
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)?.apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        } ?: Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentIntent = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val text = if (!reason.isNullOrBlank()) {
            "Keeping encrypted transfer active ($reason)"
        } else {
            "Keeping encrypted transfer active"
        }
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            legacyNotificationBuilder()
        }
        return builder
            .setContentTitle("S3nomi transfer in progress")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(contentIntent)
            .build()
    }

    @Suppress("DEPRECATION")
    private fun legacyNotificationBuilder(): Notification.Builder = Notification.Builder(this)
}

internal class TransferKeepaliveBridge(
    private val context: Context?,
    private val startServiceOverride: ((String?) -> Boolean)? = null,
    private val stopServiceOverride: (() -> Unit)? = null,
) {
    companion object {
        private const val TAG = "TransferKeepaliveBridge"
    }

    private val ownedTokens = mutableSetOf<Int>()

    fun acquire(reason: String?): Int? = synchronized(TransferForegroundService.lock) {
        if (TransferForegroundService.dataSyncQuotaCooldownActive) {
            Log.w(TAG, "dataSync quota cooldown active; refusing foreground service re-promotion")
            return@synchronized null
        }
        val tokenId = TransferForegroundService.nextToken.getAndIncrement()
        val wasEmpty = TransferForegroundService.activeTokens.isEmpty()
        TransferForegroundService.activeTokens.add(tokenId)
        ownedTokens.add(tokenId)

        if (wasEmpty && TransferForegroundService.pendingStartCount == 0) {
            val ctx = if (startServiceOverride == null) {
                context ?: run {
                    TransferForegroundService.activeTokens.remove(tokenId)
                    ownedTokens.remove(tokenId)
                    return@synchronized null
                }
            } else {
                null
            }
            var started = false
            TransferForegroundService.markStartDispatched()
            try {
                started = if (startServiceOverride != null) {
                    startServiceOverride.invoke(reason?.trim())
                } else {
                    val safeCtx = ctx!!
                    val intent = Intent(safeCtx, TransferForegroundService::class.java).apply {
                        action = TransferForegroundService.ACTION_START
                        if (!reason.isNullOrBlank()) {
                            putExtra(TransferForegroundService.EXTRA_REASON, reason.trim())
                        }
                    }
                    startServiceCompat(safeCtx, intent)
                }
            } finally {
                if (!started) {
                    TransferForegroundService.cancelPendingStart()
                    TransferForegroundService.activeTokens.remove(tokenId)
                    ownedTokens.remove(tokenId)
                }
            }
            if (!started) {
                return@synchronized null
            }
        }
        tokenId
    }

    fun release(tokenId: Int?): Boolean = synchronized(TransferForegroundService.lock) {
        if (tokenId == null) return@synchronized false
        ownedTokens.remove(tokenId)
        val removed = TransferForegroundService.activeTokens.remove(tokenId)
        if (removed && TransferForegroundService.consumeStopServicePermission()) {
            stopServiceQuietly()
        }
        removed
    }

    fun releaseAll() {
        synchronized(TransferForegroundService.lock) {
            if (ownedTokens.isEmpty()) return
            TransferForegroundService.activeTokens.removeAll(ownedTokens)
            ownedTokens.clear()
            if (TransferForegroundService.consumeStopServicePermission()) {
                stopServiceQuietly()
            }
        }
    }

    private fun startServiceCompat(ctx: Context, intent: Intent): Boolean {
        return when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> startForegroundServiceApi31(ctx, intent)
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.O -> {
                try {
                    ctx.startForegroundService(intent)
                    true
                } catch (e: SecurityException) {
                    Log.w(TAG, "Foreground service start denied: ${e.message}")
                    false
                } catch (e: IllegalStateException) {
                    Log.w(TAG, "Foreground service start failed: ${e.message}")
                    false
                }
            }
            else -> {
                try {
                    ctx.startService(intent)
                    true
                } catch (e: SecurityException) {
                    Log.w(TAG, "Background service start denied: ${e.message}")
                    false
                } catch (e: IllegalStateException) {
                    Log.w(TAG, "Background service start failed: ${e.message}")
                    false
                }
            }
        }
    }

    @TargetApi(Build.VERSION_CODES.S)
    private fun startForegroundServiceApi31(ctx: Context, intent: Intent): Boolean {
        return try {
            ctx.startForegroundService(intent)
            true
        } catch (e: ForegroundServiceStartNotAllowedException) {
            Log.w(TAG, "Foreground service start not allowed by OS: ${e.message}")
            false
        } catch (e: SecurityException) {
            Log.w(TAG, "Foreground service start denied: ${e.message}")
            false
        } catch (e: IllegalStateException) {
            Log.w(TAG, "Foreground service start failed: ${e.message}")
            false
        }
    }

    private fun stopServiceQuietly() {
        if (stopServiceOverride != null) {
            stopServiceOverride.invoke()
            return
        }
        val ctx = context ?: return
        try {
            ctx.stopService(Intent(ctx, TransferForegroundService::class.java))
        } catch (_: SecurityException) {
        } catch (_: IllegalStateException) {
        }
    }
}
