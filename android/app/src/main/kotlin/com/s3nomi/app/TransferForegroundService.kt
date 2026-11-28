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
import android.os.IBinder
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

        internal fun hasActiveTokens(): Boolean = synchronized(lock) { activeTokens.isNotEmpty() }

        internal fun clearAllTokens() {
            synchronized(lock) {
                activeTokens.clear()
            }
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        if (intent?.action == ACTION_STOP || !hasActiveTokens()) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        clearAllTokens()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        super.onTaskRemoved(rootIntent)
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

internal class TransferKeepaliveBridge(private val context: Context) {
    companion object {
        private const val TAG = "TransferKeepaliveBridge"
    }

    private val ownedTokens = mutableSetOf<Int>()

    fun acquire(reason: String?): Int? = synchronized(TransferForegroundService.lock) {
        val tokenId = TransferForegroundService.nextToken.getAndIncrement()
        val wasEmpty = TransferForegroundService.activeTokens.isEmpty()
        TransferForegroundService.activeTokens.add(tokenId)
        ownedTokens.add(tokenId)

        if (wasEmpty) {
            val intent = Intent(context, TransferForegroundService::class.java).apply {
                action = TransferForegroundService.ACTION_START
                if (!reason.isNullOrBlank()) {
                    putExtra(TransferForegroundService.EXTRA_REASON, reason.trim())
                }
            }
            val started = startServiceCompat(intent)
            if (!started) {
                TransferForegroundService.activeTokens.remove(tokenId)
                ownedTokens.remove(tokenId)
                return@synchronized null
            }
        }
        tokenId
    }

    fun release(tokenId: Int?): Boolean = synchronized(TransferForegroundService.lock) {
        if (tokenId == null) return@synchronized false
        ownedTokens.remove(tokenId)
        val removed = TransferForegroundService.activeTokens.remove(tokenId)
        if (removed && TransferForegroundService.activeTokens.isEmpty()) {
            stopServiceQuietly()
        }
        removed
    }

    fun releaseAll() {
        synchronized(TransferForegroundService.lock) {
            if (ownedTokens.isEmpty()) return
            TransferForegroundService.activeTokens.removeAll(ownedTokens)
            ownedTokens.clear()
            if (TransferForegroundService.activeTokens.isEmpty()) {
                stopServiceQuietly()
            }
        }
    }

    private fun startServiceCompat(intent: Intent): Boolean {
        return when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> startForegroundServiceApi31(intent)
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.O -> {
                try {
                    context.startForegroundService(intent)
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
                    context.startService(intent)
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
    private fun startForegroundServiceApi31(intent: Intent): Boolean {
        return try {
            context.startForegroundService(intent)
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
        try {
            context.stopService(Intent(context, TransferForegroundService::class.java))
        } catch (_: SecurityException) {
        } catch (_: IllegalStateException) {
        }
    }
}
