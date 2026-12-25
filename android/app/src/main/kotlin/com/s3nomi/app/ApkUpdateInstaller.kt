package com.s3nomi.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.PendingIntent
import android.content.ActivityNotFoundException
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.system.Os
import android.system.OsConstants
import android.util.Log
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

internal data class ApkArchiveMetadata(
    val packageName: String,
    val versionCode: Long,
)

internal data class ApkSessionSpec(
    val mode: Int,
    val appPackageName: String,
    val sizeBytes: Long,
    val requireUserActionRequired: Boolean,
    val receiverClassName: String,
    val receiverPackageName: String,
    val pendingIntentFlags: Int,
)

internal interface ApkInstallSessionHandle {
    val sessionId: Int
    fun openWrite(name: String, offsetBytes: Long, lengthBytes: Long): OutputStream
    fun fsync(out: OutputStream)
    fun commit()
    fun abandon()
    fun close()
}

internal interface ApkInstallerPlatformEnv {
    fun sdkInt(): Int
    fun packageName(): String
    fun elapsedRealtimeMs(): Long
    fun noBackupFilesDir(): File
    fun postToMain(runnable: Runnable)
    fun postDelayedToMain(runnable: Runnable, delayMs: Long)
    fun removeMainCallbacks(runnable: Runnable)
    fun requestedPermissions(): Set<String>
    fun osCanRequestPackageInstalls(): Boolean
    fun installedVersionCode(): Long?
    fun inspectApkArchive(apkFile: File): ApkArchiveMetadata?
    fun createInstallSession(spec: ApkSessionSpec): ApkInstallSessionHandle
    fun abandonSessionById(sessionId: Int)
    fun launchConfirmationPrompt(confirmationPrompt: Any, fallbackContext: Context? = null)
    fun detachActivity() {}
}

private class AndroidApkInstallerPlatformEnv(
    context: Context,
    activity: Activity? = context as? Activity,
) : ApkInstallerPlatformEnv {
    @Volatile
    private var initialContext: Context? = context
    @Volatile
    private var cachedAppContext: Context? = null
    @Volatile
    private var hostActivity: Activity? = activity
    private val mainHandler: Handler by lazy { Handler(Looper.getMainLooper()) }

    private val appContext: Context
        get() {
            cachedAppContext?.let { return it }
            val seed = initialContext
                ?: throw IllegalStateException("ApkInstallerPlatformEnv accessed without context")
            val resolved = seed.applicationContext ?: seed
            if (resolved !== seed) {
                cachedAppContext = resolved
                initialContext = null
            }
            return resolved
        }

    override fun detachActivity() {
        hostActivity = null
        val seed = initialContext
        if (seed is Activity) {
            val appCtx = try {
                seed.applicationContext
            } catch (_: RuntimeException) {
                null
            }
            if (appCtx != null && appCtx !== seed) {
                cachedAppContext = appCtx
            }
            initialContext = null
        }
    }

    override fun sdkInt(): Int = Build.VERSION.SDK_INT

    override fun packageName(): String = appContext.packageName

    override fun elapsedRealtimeMs(): Long = SystemClock.elapsedRealtime()

    override fun noBackupFilesDir(): File = appContext.noBackupFilesDir

    override fun postToMain(runnable: Runnable) {
        mainHandler.post(runnable)
    }

    override fun postDelayedToMain(runnable: Runnable, delayMs: Long) {
        mainHandler.postDelayed(runnable, delayMs)
    }

    override fun removeMainCallbacks(runnable: Runnable) {
        mainHandler.removeCallbacks(runnable)
    }

    override fun requestedPermissions(): Set<String> {
        return try {
            val pm = appContext.packageManager
            val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    appContext.packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()),
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(appContext.packageName, PackageManager.GET_PERMISSIONS)
            }
            pkgInfo.requestedPermissions?.toSet().orEmpty()
        } catch (_: Exception) {
            emptySet()
        }
    }

    override fun osCanRequestPackageInstalls(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try {
                appContext.packageManager.canRequestPackageInstalls()
            } catch (_: Exception) {
                false
            }
        } else {
            true
        }
    }

    override fun installedVersionCode(): Long? {
        return try {
            val pm = appContext.packageManager
            val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    appContext.packageName,
                    PackageManager.PackageInfoFlags.of(0L),
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(appContext.packageName, 0)
            }
            extractVersionCode(pkgInfo)
        } catch (_: Exception) {
            null
        }
    }

    override fun inspectApkArchive(apkFile: File): ApkArchiveMetadata? {
        return try {
            val pm = appContext.packageManager
            val archiveInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(
                    apkFile.path,
                    PackageManager.PackageInfoFlags.of(0L),
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(apkFile.path, 0)
            } ?: return null
            val pkgName = archiveInfo.packageName?.takeIf { it.isNotBlank() } ?: return null
            ApkArchiveMetadata(
                packageName = pkgName,
                versionCode = extractVersionCode(archiveInfo),
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun extractVersionCode(info: PackageInfo): Long {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            info.versionCode.toLong() and 0xFFFFFFFFL
        }
    }

    override fun createInstallSession(spec: ApkSessionSpec): ApkInstallSessionHandle {
        val installer = appContext.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(spec.mode).apply {
            setAppPackageName(spec.appPackageName)
            setSize(spec.sizeBytes)
            if (spec.requireUserActionRequired && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
            }
        }
        val createdSessionId = installer.createSession(params)
        val session = try {
            installer.openSession(createdSessionId)
        } catch (t: Throwable) {
            try {
                installer.abandonSession(createdSessionId)
            } catch (_: Exception) {
            }
            throw t
        }
        return object : ApkInstallSessionHandle {
            override val sessionId: Int = createdSessionId

            override fun openWrite(name: String, offsetBytes: Long, lengthBytes: Long): OutputStream =
                session.openWrite(name, offsetBytes, lengthBytes)

            override fun fsync(out: OutputStream) {
                session.fsync(out)
            }

            override fun commit() {
                val statusIntent = Intent(appContext, ApkInstallStatusReceiver::class.java).apply {
                    setPackage(spec.receiverPackageName)
                }
                val pendingIntent = PendingIntent.getBroadcast(
                    appContext,
                    createdSessionId,
                    statusIntent,
                    spec.pendingIntentFlags,
                )
                session.commit(pendingIntent.intentSender)
            }

            override fun abandon() {
                session.abandon()
            }

            override fun close() {
                session.close()
            }
        }
    }

    override fun abandonSessionById(sessionId: Int) {
        try {
            appContext.packageManager.packageInstaller.abandonSession(sessionId)
        } catch (_: Exception) {
        }
    }

    override fun launchConfirmationPrompt(confirmationPrompt: Any, fallbackContext: Context?) {
        val confirmIntent = confirmationPrompt as? Intent
            ?: throw IllegalArgumentException("Missing or invalid confirmation Intent")
        confirmIntent.removeFlags(
            Intent.FLAG_GRANT_READ_URI_PERMISSION or
                Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION or
                Intent.FLAG_GRANT_PREFIX_URI_PERMISSION,
        )
        val currentActivity = hostActivity?.takeIf { !it.isFinishing && !it.isDestroyed }
        if (currentActivity != null) {
            currentActivity.startActivity(confirmIntent)
        } else {
            val ctx = fallbackContext ?: appContext
            confirmIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            ctx.startActivity(confirmIntent)
        }
    }
}

private object ApkFileSecurityOps {
    private fun useJavaNio(): Boolean =
        Build.VERSION.SDK_INT == 0 || Build.VERSION.SDK_INT >= Build.VERSION_CODES.O

    @SuppressLint("NewApi")
    fun isSymbolicLink(file: File): Boolean {
        return if (useJavaNio()) {
            Files.isSymbolicLink(file.toPath())
        } else {
            try {
                OsConstants.S_ISLNK(Os.lstat(file.path).st_mode)
            } catch (_: Exception) {
                false
            }
        }
    }

    @SuppressLint("NewApi")
    fun isRegularFileNoFollow(file: File): Boolean {
        return if (useJavaNio()) {
            Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS)
        } else {
            try {
                OsConstants.S_ISREG(Os.lstat(file.path).st_mode)
            } catch (_: Exception) {
                false
            }
        }
    }

    @SuppressLint("NewApi")
    fun isDirectoryNoFollow(file: File): Boolean {
        return if (useJavaNio()) {
            Files.isDirectory(file.toPath(), LinkOption.NOFOLLOW_LINKS)
        } else {
            try {
                OsConstants.S_ISDIR(Os.lstat(file.path).st_mode)
            } catch (_: Exception) {
                false
            }
        }
    }

    @SuppressLint("NewApi")
    fun existsNoFollow(file: File): Boolean {
        return if (useJavaNio()) {
            Files.exists(file.toPath(), LinkOption.NOFOLLOW_LINKS)
        } else {
            try {
                Os.lstat(file.path)
                true
            } catch (_: Exception) {
                false
            }
        }
    }

    @SuppressLint("NewApi")
    fun listChildrenNoFollow(dir: File): List<File> {
        if (isSymbolicLink(dir) || !isDirectoryNoFollow(dir)) {
            return emptyList()
        }
        return if (useJavaNio()) {
            try {
                Files.newDirectoryStream(dir.toPath()).use { stream ->
                    stream.map { it.toFile() }
                }
            } catch (_: Exception) {
                emptyList()
            }
        } else {
            dir.listFiles()?.toList().orEmpty()
        }
    }

    @SuppressLint("NewApi")
    fun deleteEntryNoFollow(file: File): Boolean {
        return if (useJavaNio()) {
            try {
                Files.deleteIfExists(file.toPath())
            } catch (_: Exception) {
                false
            }
        } else {
            file.delete()
        }
    }

    @SuppressLint("NewApi")
    fun enforceOwnerOnlyDir0700(dir: File) {
        dir.setReadable(false, false)
        dir.setWritable(false, false)
        dir.setExecutable(false, false)
        dir.setReadable(true, true)
        dir.setWritable(true, true)
        dir.setExecutable(true, true)
        if (useJavaNio()) {
            try {
                Files.setPosixFilePermissions(
                    dir.toPath(),
                    PosixFilePermissions.fromString("rwx------"),
                )
            } catch (_: Exception) {
            }
        } else {
            try {
                Os.chmod(dir.path, 448) // 0700 octal
            } catch (_: Exception) {
            }
        }
    }
}

private class OneShotMethodResult(
    private val delegate: MethodChannel.Result,
) {
    private val completed = AtomicBoolean(false)

    fun success(value: Any?): Boolean {
        if (!completed.compareAndSet(false, true)) return false
        try {
            delegate.success(value)
        } catch (_: RuntimeException) {
        }
        return true
    }

    fun error(code: String, message: String?, details: Any? = null): Boolean {
        if (!completed.compareAndSet(false, true)) return false
        try {
            delegate.error(code, message, details)
        } catch (_: RuntimeException) {
        }
        return true
    }
}

class ApkInstallStatusReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context?, intent: Intent?) {
        if (intent == null) return
        if (!intent.hasExtra(PackageInstaller.EXTRA_SESSION_ID) ||
            !intent.hasExtra(PackageInstaller.EXTRA_STATUS)
        ) {
            return
        }
        val sessionId = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
        if (sessionId < 0) return
        val status = intent.getIntExtra(
            PackageInstaller.EXTRA_STATUS,
            PackageInstaller.STATUS_FAILURE,
        )
        val statusMessage = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
        val confirmationIntent: Intent? = if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(Intent.EXTRA_INTENT)
            }
        } else {
            null
        }
        ApkUpdateInstaller.dispatchInstallStatusBroadcast(
            sessionId = sessionId,
            status = status,
            statusMessage = statusMessage,
            confirmationPrompt = confirmationIntent,
            fallbackContext = context,
        )
    }
}

internal class ApkUpdateInstaller internal constructor(
    private val env: ApkInstallerPlatformEnv,
    private val ioExecutor: ExecutorService = defaultSingleThreadExecutor(),
) {
    constructor(activity: Activity) : this(AndroidApkInstallerPlatformEnv(activity, activity))
    constructor(context: Context) : this(AndroidApkInstallerPlatformEnv(context, context as? Activity))

    companion object {
        internal const val STAGING_DIR_NAME = "s3nomi_apk_updates"
        internal const val INSTALL_COMMIT_TIMEOUT_MS = 30_000L
        internal const val POST_PROMPT_SESSION_TTL_MS = 10L * 60_000L
        private const val STREAM_BUFFER_BYTES = 64 * 1024
        internal const val MAX_DIAGNOSTIC_MESSAGE_CHARS = 240
        private const val MAX_DIAGNOSTIC_SCAN_CHARS = 2048
        private const val STORAGE_CHANNEL_TAG = "com.s3nomi.app/storage"
        private val PRIVATE_ANDROID_PATH_REGEX =
            Regex("/(?:data/(?:user(?:/\\d+)?|user_de(?:/\\d+)?|data)|storage/emulated/\\d+)/[^\\s\"')\\]]+")

        private val registeredSessions = ConcurrentHashMap<Int, ApkUpdateInstaller>()

        private fun defaultSingleThreadExecutor(): ExecutorService =
            Executors.newSingleThreadExecutor { runnable ->
                Thread(runnable, "s3nomi-apk-installer-io").apply { isDaemon = true }
            }

        internal fun dispatchInstallStatusBroadcast(
            sessionId: Int,
            status: Int,
            statusMessage: String?,
            confirmationPrompt: Any?,
            fallbackContext: Context? = null,
        ) {
            val owner = registeredSessions[sessionId] ?: return
            owner.handleInstallStatus(
                sessionId = sessionId,
                status = status,
                statusMessage = statusMessage,
                confirmationPrompt = confirmationPrompt,
                fallbackContext = fallbackContext,
            )
        }

        internal fun parseSha256Hex(raw: String?): ByteArray? {
            if (raw == null || raw.length != 64) return null
            val out = ByteArray(32)
            for (i in 0 until 32) {
                val hi = asciiHexNibble(raw[i * 2])
                val lo = asciiHexNibble(raw[i * 2 + 1])
                if (hi < 0 || lo < 0) return null
                out[i] = ((hi shl 4) or lo).toByte()
            }
            return out
        }

        private fun asciiHexNibble(ch: Char): Int = when (ch) {
            in '0'..'9' -> ch - '0'
            in 'a'..'f' -> ch - 'a' + 10
            in 'A'..'F' -> ch - 'A' + 10
            else -> -1
        }

        internal fun sanitizeStatusMessage(status: Int, rawMessage: String?): String {
            val cleaned = sanitizeDiagnosticMessage(rawMessage)
            if (!cleaned.isNullOrEmpty()) {
                return cleaned
            }
            return when (status) {
                PackageInstaller.STATUS_FAILURE_ABORTED ->
                    "Installation cancelled by user."
                PackageInstaller.STATUS_FAILURE_BLOCKED ->
                    "Installation was blocked by device policy."
                PackageInstaller.STATUS_FAILURE_CONFLICT ->
                    "Update conflicts with the existing installation signing certificate."
                PackageInstaller.STATUS_FAILURE_INCOMPATIBLE ->
                    "APK package is incompatible with this device."
                PackageInstaller.STATUS_FAILURE_INVALID ->
                    "APK archive is invalid or corrupt."
                PackageInstaller.STATUS_FAILURE_STORAGE ->
                    "Insufficient device storage to complete APK installation."
                else ->
                    "Package installation failed (status $status)."
            }
        }

        internal fun sanitizeDiagnosticMessage(rawMessage: String?): String? {
            if (rawMessage.isNullOrBlank()) return null
            val scanLimit = minOf(rawMessage.length, MAX_DIAGNOSTIC_SCAN_CHARS)
            val sb = StringBuilder(scanLimit)
            var prevWasSpace = false
            for (i in 0 until scanLimit) {
                val ch = rawMessage[i]
                if (ch == '\n' || ch == '\r' || ch == '\t' || ch == ' ') {
                    if (!prevWasSpace && sb.isNotEmpty()) {
                        sb.append(' ')
                        prevWasSpace = true
                    }
                    continue
                }
                if (ch.code < 0x20 || ch.code in 0x7F..0x9F) {
                    continue
                }
                prevWasSpace = false
                sb.append(ch)
            }
            val redacted = sb.toString()
                .replace(PRIVATE_ANDROID_PATH_REGEX, "<app-private-path>")
                .trim()
            if (redacted.isEmpty()) return null
            if (redacted.length <= MAX_DIAGNOSTIC_MESSAGE_CHARS) {
                return redacted
            }
            var end = MAX_DIAGNOSTIC_MESSAGE_CHARS
            if (redacted[end - 1].isHighSurrogate()) {
                end -= 1
            }
            return redacted.substring(0, end).trim().ifEmpty { null }
        }
    }

    private class ActiveInstallToken(
        var pendingResult: OneShotMethodResult?,
        var stagedApkFile: File? = null,
        var committedSessionId: Int? = null,
        var promptLaunched: Boolean = false,
        var promptLaunchedAtMs: Long = 0L,
        var timeoutRunnable: Runnable? = null,
        var cancelled: Boolean = false,
    )

    private val stateLock = Any()
    private val sweepLock = Any()
    private var activeInstall: ActiveInstallToken? = null
    private val pendingUnknownSourcesResult = AtomicReference<OneShotMethodResult?>(null)
    private val statusSinkRef = AtomicReference<((Map<String, Any?>) -> Unit)?>(null)

    fun setStatusSink(sink: ((Map<String, Any?>) -> Unit)?) {
        statusSinkRef.set(sink)
    }

    fun attachChannel(channel: MethodChannel?) {
        if (channel == null) {
            setStatusSink(null)
            return
        }
        setStatusSink { payload ->
            try {
                channel.invokeMethod("onApkUpdateInstallStatus", payload)
            } catch (e: RuntimeException) {
                Log.w(STORAGE_CHANNEL_TAG, "Failed to dispatch onApkUpdateInstallStatus: ${e.message}")
            }
        }
        sweepStaleStagedApksAsync()
    }

    fun handleMethodCall(
        call: MethodCall,
        result: MethodChannel.Result,
        launchIntent: (Intent) -> Unit,
    ): Boolean {
        when (call.method) {
            "getApkUpdateStagingDir" -> getApkUpdateStagingDir(result)
            "canRequestPackageInstalls" -> result.success(canRequestPackageInstalls())
            "openManageUnknownAppSources" -> {
                openManageUnknownAppSources(result) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        val intent = Intent(
                            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:${env.packageName()}"),
                        )
                        launchIntent(intent)
                    }
                }
            }
            "installVerifiedStagedApk" -> installVerifiedStagedApk(call, result)
            else -> return false
        }
        return true
    }

    internal fun hasDeclaredInstallPackagesPermission(): Boolean =
        env.requestedPermissions().contains(Manifest.permission.REQUEST_INSTALL_PACKAGES)

    fun canRequestPackageInstalls(): Boolean {
        if (!hasDeclaredInstallPackagesPermission()) {
            return false
        }
        return if (env.sdkInt() >= Build.VERSION_CODES.O) {
            env.osCanRequestPackageInstalls()
        } else {
            true
        }
    }

    fun openManageUnknownAppSources(
        result: MethodChannel.Result,
        launchSettingsIntent: () -> Unit,
    ) {
        if (!hasDeclaredInstallPackagesPermission()) {
            result.success(false)
            return
        }
        if (env.sdkInt() < Build.VERSION_CODES.O) {
            result.success(canRequestPackageInstalls())
            return
        }
        val wrapped = OneShotMethodResult(result)
        if (!pendingUnknownSourcesResult.compareAndSet(null, wrapped)) {
            result.error(
                "already_active",
                "Unknown app sources settings screen is already open.",
                null,
            )
            return
        }
        try {
            launchSettingsIntent()
        } catch (e: ActivityNotFoundException) {
            pendingUnknownSourcesResult.compareAndSet(wrapped, null)
            wrapped.error(
                "settings_unavailable",
                sanitizeDiagnosticMessage(e.message) ?: "Unknown app sources settings screen unavailable.",
            )
        } catch (e: RuntimeException) {
            pendingUnknownSourcesResult.compareAndSet(wrapped, null)
            wrapped.error(
                "settings_error",
                sanitizeDiagnosticMessage(e.message) ?: "Unable to launch unknown app sources settings.",
            )
        }
    }

    fun completeManageUnknownAppSources() {
        val pending = pendingUnknownSourcesResult.getAndSet(null) ?: return
        val allowed = canRequestPackageInstalls()
        env.postToMain {
            pending.success(allowed)
        }
    }

    fun getApkUpdateStagingDir(result: MethodChannel.Result) {
        val wrapped = OneShotMethodResult(result)
        try {
            ioExecutor.execute {
                try {
                    val dir = ensureStagingDirInternal()
                    val path = dir.path
                    env.postToMain { wrapped.success(path) }
                } catch (e: Exception) {
                    val msg = sanitizeDiagnosticMessage(e.message)
                        ?: "Failed preparing app-private APK update staging directory."
                    env.postToMain { wrapped.error("staging_dir_unavailable", msg) }
                }
            }
        } catch (e: RuntimeException) {
            wrapped.error(
                "staging_dir_unavailable",
                "APK update installer background executor is shut down.",
            )
        }
    }

    internal fun ensureStagingDirInternal(): File {
        val baseDir = env.noBackupFilesDir()
        if (ApkFileSecurityOps.isSymbolicLink(baseDir)) {
            throw IOException("App noBackupFilesDir must not be a symbolic link")
        }
        if (!baseDir.exists() && !baseDir.mkdirs() && !baseDir.exists()) {
            throw IOException("Unable to create app noBackupFilesDir")
        }
        val staging = File(baseDir, STAGING_DIR_NAME)
        if (ApkFileSecurityOps.isSymbolicLink(staging)) {
            ApkFileSecurityOps.deleteEntryNoFollow(staging)
        } else if (ApkFileSecurityOps.existsNoFollow(staging) &&
            !ApkFileSecurityOps.isDirectoryNoFollow(staging)
        ) {
            ApkFileSecurityOps.deleteEntryNoFollow(staging)
        }
        if (!ApkFileSecurityOps.existsNoFollow(staging) && !staging.mkdirs() &&
            !ApkFileSecurityOps.isDirectoryNoFollow(staging)
        ) {
            throw IOException("Unable to create APK update staging directory")
        }
        if (ApkFileSecurityOps.isSymbolicLink(staging) ||
            !ApkFileSecurityOps.isDirectoryNoFollow(staging)
        ) {
            throw IOException("APK update staging path is not a regular directory")
        }
        ApkFileSecurityOps.enforceOwnerOnlyDir0700(staging)
        val canonical = staging.canonicalFile
        if (ApkFileSecurityOps.isSymbolicLink(canonical) ||
            !ApkFileSecurityOps.isDirectoryNoFollow(canonical)
        ) {
            throw IOException("Canonical APK update staging path is invalid")
        }
        return canonical
    }

    fun sweepStaleStagedApksAsync() {
        if (ioExecutor.isShutdown) return
        try {
            ioExecutor.execute {
                try {
                    sweepStaleStagedApksSync()
                } catch (_: Exception) {
                }
            }
        } catch (_: RuntimeException) {
        }
    }

    internal fun sweepStaleStagedApksSync(): Int {
        synchronized(sweepLock) {
            if (isInstallInFlight()) {
                return 0
            }
            val baseDir = env.noBackupFilesDir()
            if (ApkFileSecurityOps.isSymbolicLink(baseDir) ||
                !ApkFileSecurityOps.existsNoFollow(baseDir)
            ) {
                return 0
            }
            val rawStaging = File(baseDir, STAGING_DIR_NAME)
            if (ApkFileSecurityOps.isSymbolicLink(rawStaging)) {
                return if (ApkFileSecurityOps.deleteEntryNoFollow(rawStaging)) 1 else 0
            }
            if (!ApkFileSecurityOps.existsNoFollow(rawStaging)) {
                return 0
            }
            if (!ApkFileSecurityOps.isDirectoryNoFollow(rawStaging)) {
                return if (ApkFileSecurityOps.deleteEntryNoFollow(rawStaging)) 1 else 0
            }

            var deletedCount = 0
            for (child in ApkFileSecurityOps.listChildrenNoFollow(rawStaging)) {
                if (isInstallInFlight()) break
                deletedCount += deleteSubtreeNoFollow(child)
            }
            ApkFileSecurityOps.enforceOwnerOnlyDir0700(rawStaging)
            return deletedCount
        }
    }

    private fun deleteSubtreeNoFollow(entry: File): Int {
        if (ApkFileSecurityOps.isSymbolicLink(entry)) {
            return if (ApkFileSecurityOps.deleteEntryNoFollow(entry)) 1 else 0
        }
        if (ApkFileSecurityOps.isDirectoryNoFollow(entry)) {
            var count = 0
            for (child in ApkFileSecurityOps.listChildrenNoFollow(entry)) {
                count += deleteSubtreeNoFollow(child)
            }
            if (ApkFileSecurityOps.deleteEntryNoFollow(entry)) {
                count += 1
            }
            return count
        }
        return if (ApkFileSecurityOps.deleteEntryNoFollow(entry)) 1 else 0
    }

    private fun isInstallInFlight(): Boolean {
        synchronized(stateLock) {
            retireExpiredPostPromptSessionLocked()
            return activeInstall != null
        }
    }

    private fun retireExpiredPostPromptSessionLocked() {
        val current = activeInstall ?: return
        if (!current.promptLaunched) return
        val ageMs = env.elapsedRealtimeMs() - current.promptLaunchedAtMs
        if (ageMs < POST_PROMPT_SESSION_TTL_MS) return
        current.committedSessionId?.let { sid ->
            registeredSessions.remove(sid, this)
        }
        current.timeoutRunnable?.let { env.removeMainCallbacks(it) }
        current.stagedApkFile?.let { deleteVerifiedStagedFile(it) }
        activeInstall = null
    }

    internal fun buildSessionSpec(expectedSize: Long): ApkSessionSpec {
        val sdk = env.sdkInt()
        val pkg = env.packageName()
        val requireUserAction = sdk >= Build.VERSION_CODES.S
        val pendingFlags = if (sdk >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        return ApkSessionSpec(
            mode = PackageInstaller.SessionParams.MODE_FULL_INSTALL,
            appPackageName = pkg,
            sizeBytes = expectedSize,
            requireUserActionRequired = requireUserAction,
            receiverClassName = ApkInstallStatusReceiver::class.java.name,
            receiverPackageName = pkg,
            pendingIntentFlags = pendingFlags,
        )
    }

    fun installVerifiedStagedApk(call: MethodCall, result: MethodChannel.Result) {
        val apkPath = call.argument<String>("apkPath")
        val expectedSize = call.argument<Number>("expectedSize")?.toLong()
        val expectedSha256Hex = call.argument<String>("expectedSha256Hex")
        installVerifiedStagedApk(
            apkPath = apkPath,
            expectedSize = expectedSize,
            expectedSha256Hex = expectedSha256Hex,
            result = result,
        )
    }

    internal fun installVerifiedStagedApk(
        apkPath: String?,
        expectedSize: Long?,
        expectedSha256Hex: String?,
        result: MethodChannel.Result,
    ) {
        val safeResult = OneShotMethodResult(result)
        val token = ActiveInstallToken(pendingResult = safeResult)
        synchronized(stateLock) {
            retireExpiredPostPromptSessionLocked()
            if (activeInstall != null) {
                safeResult.error(
                    "install_in_progress",
                    "An APK update installation session is already in progress.",
                )
                return
            }
            activeInstall = token
        }

        if (!canRequestPackageInstalls()) {
            releaseActiveToken(token)
            safeResult.error(
                "install_permission_required",
                "Package installation permission is required to install sideloaded APK updates.",
            )
            return
        }

        if (expectedSize == null || expectedSize <= 0L) {
            releaseActiveToken(token)
            safeResult.error(
                "invalid_args",
                "expectedSize must be a positive byte length.",
            )
            return
        }

        val expectedDigestBytes = parseSha256Hex(expectedSha256Hex)
        if (expectedDigestBytes == null) {
            releaseActiveToken(token)
            safeResult.error(
                "invalid_args",
                "expectedSha256Hex must be a 64-character hexadecimal SHA-256 digest.",
            )
            return
        }

        try {
            ioExecutor.execute {
                executeInstallOnIoThread(
                    token = token,
                    apkPath = apkPath,
                    expectedSize = expectedSize,
                    expectedDigestBytes = expectedDigestBytes,
                    safeResult = safeResult,
                )
            }
        } catch (e: RuntimeException) {
            releaseActiveToken(token)
            safeResult.error(
                "install_failed",
                "APK update installer background executor is unavailable.",
            )
        }
    }

    private fun executeInstallOnIoThread(
        token: ActiveInstallToken,
        apkPath: String?,
        expectedSize: Long,
        expectedDigestBytes: ByteArray,
        safeResult: OneShotMethodResult,
    ) {
        val validatedApk = try {
            synchronized(sweepLock) {
                resolveAndValidateStagedApk(apkPath)
            }
        } catch (_: Exception) {
            null
        }
        if (validatedApk == null) {
            releaseActiveToken(token)
            env.postToMain {
                safeResult.error(
                    "invalid_apk_path",
                    "APK path must be a regular non-symlink .apk file strictly inside the app-private update staging directory.",
                )
            }
            return
        }

        synchronized(stateLock) {
            if (activeInstall !== token || token.cancelled) {
                return
            }
            token.stagedApkFile = validatedApk
        }

        val archiveMeta = env.inspectApkArchive(validatedApk)
        if (archiveMeta == null) {
            deleteVerifiedStagedFile(validatedApk)
            releaseActiveToken(token)
            env.postToMain {
                safeResult.error(
                    "invalid_apk_archive",
                    "Staged file is not a valid Android APK archive.",
                )
            }
            return
        }

        val hostPkg = env.packageName()
        if (archiveMeta.packageName != hostPkg) {
            deleteVerifiedStagedFile(validatedApk)
            releaseActiveToken(token)
            env.postToMain {
                safeResult.error(
                    "package_mismatch",
                    "Staged APK package name '${archiveMeta.packageName}' does not match installed package '$hostPkg'.",
                )
            }
            return
        }

        val installedVersion = env.installedVersionCode()
        if (installedVersion == null || archiveMeta.versionCode < installedVersion) {
            deleteVerifiedStagedFile(validatedApk)
            releaseActiveToken(token)
            val detail = if (installedVersion == null) {
                "Unable to verify installed package versionCode for downgrade check."
            } else {
                "Staged APK versionCode (${archiveMeta.versionCode}) is lower than installed versionCode ($installedVersion)."
            }
            env.postToMain {
                safeResult.error("version_downgrade_rejected", detail)
            }
            return
        }

        var session: ApkInstallSessionHandle? = null
        var committed = false
        try {
            val spec = buildSessionSpec(expectedSize)
            val openedSession = env.createInstallSession(spec)
            session = openedSession

            val digest = MessageDigest.getInstance("SHA-256")
            var totalWritten = 0L
            var sizeExceeded = false
            val buffer = ByteArray(STREAM_BUFFER_BYTES)

            // Re-verify non-symlink regular file right before opening stream.
            if (ApkFileSecurityOps.isSymbolicLink(validatedApk) ||
                !ApkFileSecurityOps.isRegularFileNoFollow(validatedApk)
            ) {
                try {
                    openedSession.abandon()
                } catch (_: Exception) {
                }
                releaseActiveToken(token)
                env.postToMain {
                    safeResult.error("invalid_apk_path", "Staged APK failed pre-open regular-file check.")
                }
                return
            }

            FileInputStream(validatedApk).use { fis ->
                val out = openedSession.openWrite("base.apk", 0L, expectedSize)
                var outClosed = false
                try {
                    while (true) {
                        val read = fis.read(buffer)
                        if (read < 0) break
                        if (read == 0) continue
                        val remaining = expectedSize - totalWritten
                        if (read.toLong() > remaining) {
                            if (remaining > 0L) {
                                val allowed = remaining.toInt()
                                digest.update(buffer, 0, allowed)
                                out.write(buffer, 0, allowed)
                            }
                            totalWritten = expectedSize + 1L
                            sizeExceeded = true
                            break
                        }
                        digest.update(buffer, 0, read)
                        out.write(buffer, 0, read)
                        totalWritten += read.toLong()
                    }

                    val actualDigest = digest.digest()
                    val digestVerified = !sizeExceeded &&
                        totalWritten == expectedSize &&
                        MessageDigest.isEqual(actualDigest, expectedDigestBytes)
                    if (!digestVerified) {
                        outClosed = true
                        try {
                            out.close()
                        } catch (_: Exception) {
                        }
                        try {
                            openedSession.abandon()
                        } catch (_: Exception) {
                        }
                        deleteVerifiedStagedFile(validatedApk)
                        releaseActiveToken(token)
                        env.postToMain {
                            safeResult.error(
                                "apk_digest_mismatch",
                                "Staged APK byte length or SHA-256 digest did not match expected release metadata.",
                            )
                        }
                        return
                    }

                    openedSession.fsync(out)
                    outClosed = true
                    out.close()
                } finally {
                    buffer.fill(0)
                    if (!outClosed) {
                        try {
                            out.close()
                        } catch (_: Exception) {
                        }
                    }
                }
            }

            if (!bindCommittedSessionAndArmTimeout(token, openedSession.sessionId, validatedApk)) {
                try {
                    openedSession.abandon()
                } catch (_: Exception) {
                }
                deleteVerifiedStagedFile(validatedApk)
                return
            }

            try {
                openedSession.commit()
                committed = true
            } catch (t: Throwable) {
                handleCommitException(token, openedSession, validatedApk, t)
                return
            } finally {
                try {
                    openedSession.close()
                } catch (_: Exception) {
                }
            }
        } catch (t: Throwable) {
            if (!committed && session != null) {
                try {
                    session.abandon()
                } catch (_: Exception) {
                }
                try {
                    session.close()
                } catch (_: Exception) {
                }
            }
            deleteVerifiedStagedFile(validatedApk)
            releaseActiveToken(token)
            val msg = sanitizeDiagnosticMessage(t.message)
                ?: "Failed streaming verified APK into Android PackageInstaller session."
            env.postToMain {
                safeResult.error("install_failed", msg)
            }
        }
    }

    private fun resolveAndValidateStagedApk(apkPath: String?): File? {
        if (apkPath.isNullOrBlank()) return null
        if (apkPath.indexOf('\u0000') >= 0) return null
        val segments = apkPath.split('/', '\\')
        if (segments.any { it == "." || it == ".." }) {
            return null
        }

        val rawFile = File(apkPath)
        if (!rawFile.isAbsolute) return null
        val name = rawFile.name
        if (name.length <= 4 || !name.lowercase(Locale.ROOT).endsWith(".apk")) {
            return null
        }

        val stagingCanonical = ensureStagingDirInternal()
        val rawStaging = File(env.noBackupFilesDir(), STAGING_DIR_NAME).absoluteFile
        if (ApkFileSecurityOps.isSymbolicLink(rawStaging)) {
            return null
        }
        if (ApkFileSecurityOps.isSymbolicLink(rawFile) ||
            !ApkFileSecurityOps.isRegularFileNoFollow(rawFile)
        ) {
            return null
        }

        val rawAbs = rawFile.absoluteFile
        val canonicalPrefix = if (stagingCanonical.path.endsWith(File.separator)) {
            stagingCanonical.path
        } else {
            "${stagingCanonical.path}${File.separator}"
        }
        val rawPrefix = if (rawStaging.path.endsWith(File.separator)) {
            rawStaging.path
        } else {
            "${rawStaging.path}${File.separator}"
        }

        val matchedRoot = when {
            rawAbs.path.startsWith(canonicalPrefix) -> stagingCanonical
            rawAbs.path.startsWith(rawPrefix) -> rawStaging
            else -> return null
        }

        var parentCursor: File? = rawAbs.parentFile
        while (parentCursor != null && parentCursor != matchedRoot) {
            if (ApkFileSecurityOps.isSymbolicLink(parentCursor) ||
                !ApkFileSecurityOps.isDirectoryNoFollow(parentCursor)
            ) {
                return null
            }
            parentCursor = parentCursor.parentFile
        }
        if (parentCursor != matchedRoot) {
            return null
        }

        val canonicalApk = rawFile.canonicalFile
        if (!canonicalApk.path.startsWith(canonicalPrefix)) {
            return null
        }
        if (ApkFileSecurityOps.isSymbolicLink(canonicalApk) ||
            !ApkFileSecurityOps.isRegularFileNoFollow(canonicalApk)
        ) {
            return null
        }

        var canonicalCursor: File? = canonicalApk.parentFile
        while (canonicalCursor != null && canonicalCursor != stagingCanonical) {
            if (ApkFileSecurityOps.isSymbolicLink(canonicalCursor) ||
                !ApkFileSecurityOps.isDirectoryNoFollow(canonicalCursor)
            ) {
                return null
            }
            canonicalCursor = canonicalCursor.parentFile
        }
        if (canonicalCursor != stagingCanonical) {
            return null
        }

        return canonicalApk
    }

    private fun bindCommittedSessionAndArmTimeout(
        token: ActiveInstallToken,
        sessionId: Int,
        stagedApk: File,
    ): Boolean {
        val timeoutTask = Runnable {
            onCommitTimeout(token, sessionId)
        }
        synchronized(stateLock) {
            if (activeInstall !== token || token.cancelled) {
                return false
            }
            token.committedSessionId = sessionId
            token.stagedApkFile = stagedApk
            token.timeoutRunnable = timeoutTask
            registeredSessions[sessionId] = this
        }
        env.postDelayedToMain(timeoutTask, INSTALL_COMMIT_TIMEOUT_MS)
        return true
    }

    private fun handleCommitException(
        token: ActiveInstallToken,
        session: ApkInstallSessionHandle,
        stagedApk: File,
        error: Throwable,
    ) {
        var pending: OneShotMethodResult? = null
        var timeoutTask: Runnable? = null
        synchronized(stateLock) {
            registeredSessions.remove(session.sessionId, this)
            if (activeInstall === token) {
                pending = token.pendingResult
                token.pendingResult = null
                timeoutTask = token.timeoutRunnable
                token.timeoutRunnable = null
                activeInstall = null
            }
        }
        timeoutTask?.let { env.removeMainCallbacks(it) }
        try {
            session.abandon()
        } catch (_: Exception) {
        }
        deleteVerifiedStagedFile(stagedApk)
        val msg = sanitizeDiagnosticMessage(error.message)
            ?: "Failed committing Android PackageInstaller session."
        val target = pending
        if (target != null) {
            env.postToMain {
                target.error("install_failed", msg)
            }
        }
    }

    private fun onCommitTimeout(token: ActiveInstallToken, sessionId: Int) {
        var pending: OneShotMethodResult? = null
        var stagedFile: File? = null
        synchronized(stateLock) {
            if (activeInstall !== token || token.promptLaunched) {
                return
            }
            pending = token.pendingResult
            token.pendingResult = null
            token.timeoutRunnable = null
            stagedFile = token.stagedApkFile
            activeInstall = null
            registeredSessions.remove(sessionId, this)
        }
        env.abandonSessionById(sessionId)
        stagedFile?.let { deleteVerifiedStagedFile(it) }
        pending?.error(
            "install_timeout",
            "Timed out waiting for Android PackageInstaller confirmation or status callback.",
        )
    }

    internal fun handleInstallStatus(
        sessionId: Int,
        status: Int,
        statusMessage: String?,
        confirmationPrompt: Any?,
        fallbackContext: Context? = null,
    ) {
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                handlePendingUserAction(sessionId, confirmationPrompt, fallbackContext)
            }
            PackageInstaller.STATUS_SUCCESS -> {
                handleTerminalStatus(
                    sessionId = sessionId,
                    status = status,
                    statusMessage = statusMessage,
                    succeeded = true,
                )
            }
            else -> {
                handleTerminalStatus(
                    sessionId = sessionId,
                    status = status,
                    statusMessage = statusMessage,
                    succeeded = false,
                )
            }
        }
    }

    private fun handlePendingUserAction(
        sessionId: Int,
        confirmationPrompt: Any?,
        fallbackContext: Context?,
    ) {
        var tokenRef: ActiveInstallToken? = null
        var timeoutTask: Runnable? = null
        synchronized(stateLock) {
            val current = activeInstall
            if (current == null || current.committedSessionId != sessionId) {
                return
            }
            tokenRef = current
            timeoutTask = current.timeoutRunnable
            current.timeoutRunnable = null
        }
        timeoutTask?.let { env.removeMainCallbacks(it) }

        if (confirmationPrompt == null) {
            failSessionAfterPromptLaunchError(
                sessionId = sessionId,
                message = "Android PackageInstaller requested user confirmation without an Intent.",
            )
            return
        }

        try {
            env.launchConfirmationPrompt(confirmationPrompt, fallbackContext)
        } catch (t: Throwable) {
            val detail = sanitizeDiagnosticMessage(t.message)
                ?: "Failed launching Android system package installer confirmation dialog."
            failSessionAfterPromptLaunchError(sessionId = sessionId, message = detail)
            return
        }

        var pendingToResolve: OneShotMethodResult? = null
        synchronized(stateLock) {
            val current = activeInstall
            if (current != null && current === tokenRef && current.committedSessionId == sessionId) {
                pendingToResolve = current.pendingResult
                current.pendingResult = null
                current.promptLaunched = true
                current.promptLaunchedAtMs = env.elapsedRealtimeMs()
            }
        }

        val target = pendingToResolve
        if (target != null) {
            val payload = mapOf<String, Any>(
                "status" to "prompt_launched",
                "sessionId" to sessionId,
            )
            env.postToMain {
                target.success(payload)
            }
        }
    }

    private fun failSessionAfterPromptLaunchError(sessionId: Int, message: String) {
        var pending: OneShotMethodResult? = null
        var stagedFile: File? = null
        synchronized(stateLock) {
            val current = activeInstall
            if (current == null || current.committedSessionId != sessionId) {
                return
            }
            pending = current.pendingResult
            current.pendingResult = null
            stagedFile = current.stagedApkFile
            activeInstall = null
            registeredSessions.remove(sessionId, this)
        }
        env.abandonSessionById(sessionId)
        stagedFile?.let { deleteVerifiedStagedFile(it) }
        val target = pending
        if (target != null) {
            env.postToMain {
                target.error("install_failed", message)
            }
        }
    }

    private fun handleTerminalStatus(
        sessionId: Int,
        status: Int,
        statusMessage: String?,
        succeeded: Boolean,
    ) {
        var pending: OneShotMethodResult? = null
        var wasPostPrompt = false
        var stagedFile: File? = null
        var timeoutTask: Runnable? = null

        synchronized(stateLock) {
            val current = activeInstall
            if (current == null || current.committedSessionId != sessionId) {
                return
            }
            pending = current.pendingResult
            current.pendingResult = null
            wasPostPrompt = current.promptLaunched
            stagedFile = current.stagedApkFile
            timeoutTask = current.timeoutRunnable
            current.timeoutRunnable = null
            activeInstall = null
            registeredSessions.remove(sessionId, this)
        }

        timeoutTask?.let { env.removeMainCallbacks(it) }
        stagedFile?.let { deleteVerifiedStagedFile(it) }

        if (succeeded) {
            val payload = mapOf<String, Any>(
                "status" to "installed",
                "sessionId" to sessionId,
            )
            val prePromptTarget = pending
            if (prePromptTarget != null && !wasPostPrompt) {
                env.postToMain { prePromptTarget.success(payload) }
            } else {
                emitStatusEvent(payload)
            }
            return
        }

        val isAborted = status == PackageInstaller.STATUS_FAILURE_ABORTED
        val sanitizedMsg = sanitizeStatusMessage(status, statusMessage)
        val prePromptTarget = pending
        if (prePromptTarget != null && !wasPostPrompt) {
            val errorCode = if (isAborted) "install_aborted" else "install_failed"
            env.postToMain {
                prePromptTarget.error(errorCode, sanitizedMsg)
            }
        } else {
            val postPromptStatus = if (isAborted) "cancelled" else "failed"
            emitStatusEvent(
                mapOf(
                    "status" to postPromptStatus,
                    "sessionId" to sessionId,
                    "message" to sanitizedMsg,
                ),
            )
        }
    }

    private fun emitStatusEvent(payload: Map<String, Any?>) {
        env.postToMain {
            statusSinkRef.get()?.invoke(payload)
        }
    }

    private fun releaseActiveToken(token: ActiveInstallToken) {
        var timeoutTask: Runnable? = null
        synchronized(stateLock) {
            if (activeInstall === token) {
                token.committedSessionId?.let { sid ->
                    registeredSessions.remove(sid, this)
                }
                timeoutTask = token.timeoutRunnable
                token.timeoutRunnable = null
                activeInstall = null
            }
        }
        timeoutTask?.let { env.removeMainCallbacks(it) }
    }

    private fun deleteVerifiedStagedFile(stagedFile: File) {
        if (ApkFileSecurityOps.isSymbolicLink(stagedFile)) {
            ApkFileSecurityOps.deleteEntryNoFollow(stagedFile)
            return
        }
        if (ApkFileSecurityOps.isRegularFileNoFollow(stagedFile)) {
            ApkFileSecurityOps.deleteEntryNoFollow(stagedFile)
        }
    }

    fun cleanupOnEngineDetach() {
        statusSinkRef.set(null)
        pendingUnknownSourcesResult.getAndSet(null)?.error(
            "cancelled",
            "Unknown app sources settings flow cancelled during Flutter engine detach.",
        )
        cancelPendingInstallOnTeardown("APK update installation cancelled during Flutter engine detach.")
    }

    fun close() {
        statusSinkRef.set(null)
        env.detachActivity()
        pendingUnknownSourcesResult.getAndSet(null)?.error(
            "cancelled",
            "Unknown app sources settings flow cancelled during activity teardown.",
        )
        cancelPendingInstallOnTeardown(
            message = "APK update installation cancelled during activity teardown.",
            clearPostPromptListener = true,
        )
        ioExecutor.shutdownNow()
    }

    private fun cancelPendingInstallOnTeardown(
        message: String,
        clearPostPromptListener: Boolean = false,
    ) {
        var pending: OneShotMethodResult? = null
        var timeoutTask: Runnable? = null
        var sessionIdToAbandon: Int? = null
        var stagedToDelete: File? = null

        synchronized(stateLock) {
            val current = activeInstall ?: return
            if (current.promptLaunched && !clearPostPromptListener) {
                return
            }
            current.cancelled = true
            pending = current.pendingResult
            current.pendingResult = null
            timeoutTask = current.timeoutRunnable
            current.timeoutRunnable = null
            current.committedSessionId?.let { sid ->
                registeredSessions.remove(sid, this)
                if (!current.promptLaunched) {
                    sessionIdToAbandon = sid
                }
            }
            if (!current.promptLaunched) {
                stagedToDelete = current.stagedApkFile
            }
            activeInstall = null
        }

        timeoutTask?.let { env.removeMainCallbacks(it) }
        sessionIdToAbandon?.let { env.abandonSessionById(it) }
        stagedToDelete?.let { deleteVerifiedStagedFile(it) }
        pending?.error("cancelled", message)
    }
}
