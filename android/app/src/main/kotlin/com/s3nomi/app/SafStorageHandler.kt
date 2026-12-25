package com.s3nomi.app

import android.app.Activity
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.database.Cursor
import android.net.Uri
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.webkit.MimeTypeMap
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

internal class SafUri(
    val raw: String,
    val platformUri: Uri? = null,
) {
    override fun equals(other: Any?): Boolean = other is SafUri && raw == other.raw

    override fun hashCode(): Int = raw.hashCode()

    override fun toString(): String = raw
}

internal interface SafPlatformEnv {
    fun elapsedRealtimeMs(): Long
    fun postToMain(runnable: Runnable)
    fun postDelayedToMain(runnable: Runnable, delayMs: Long)
    fun removeMainCallbacks(runnable: Runnable)
    fun fromPlatformUri(uri: Uri): SafUri
    fun parseUri(uriStr: String): SafUri
    fun uriToString(uri: SafUri): String
    fun uriLastPathSegment(uri: SafUri): String?
    fun getTreeDocumentId(treeUri: SafUri): String
    fun buildDocumentUriUsingTree(treeUri: SafUri, documentId: String): SafUri
    fun buildChildDocumentsUriUsingTree(treeUri: SafUri, parentDocId: String): SafUri
    fun getDocumentId(documentUri: SafUri): String
    fun createDocument(parentUri: SafUri, mimeType: String, displayName: String): SafUri?
    fun deleteDocument(uri: SafUri): Boolean
    fun openInputStream(uri: SafUri): InputStream?
    fun openOutputStream(uri: SafUri, mode: String?): OutputStream?
    fun query(uri: SafUri, projection: Array<String>): Cursor?
    fun takePersistableUriPermission(uri: SafUri, modeFlags: Int)
    fun getMimeTypeFromExtension(ext: String): String?
    fun getExtensionFromMimeType(mimeType: String): String?
    fun getAppDownloadsDirPath(): String
}

private class AndroidSafPlatformEnv(private val context: Context) : SafPlatformEnv {
    private val mainHandler: Handler by lazy { Handler(Looper.getMainLooper()) }
    private val contentResolver: ContentResolver
        get() = context.contentResolver

    private fun platform(uri: SafUri): Uri =
        checkNotNull(uri.platformUri) { "Platform Uri missing for ${uri.raw}" }

    override fun elapsedRealtimeMs(): Long = SystemClock.elapsedRealtime()

    override fun postToMain(runnable: Runnable) {
        mainHandler.post(runnable)
    }

    override fun postDelayedToMain(runnable: Runnable, delayMs: Long) {
        mainHandler.postDelayed(runnable, delayMs)
    }

    override fun removeMainCallbacks(runnable: Runnable) {
        mainHandler.removeCallbacks(runnable)
    }

    override fun fromPlatformUri(uri: Uri): SafUri = SafUri(uri.toString(), uri)

    override fun parseUri(uriStr: String): SafUri = SafUri(uriStr, Uri.parse(uriStr))

    override fun uriToString(uri: SafUri): String = uri.platformUri?.toString() ?: uri.raw

    override fun uriLastPathSegment(uri: SafUri): String? = uri.platformUri?.lastPathSegment

    override fun getTreeDocumentId(treeUri: SafUri): String =
        DocumentsContract.getTreeDocumentId(platform(treeUri))

    override fun buildDocumentUriUsingTree(treeUri: SafUri, documentId: String): SafUri {
        val built = DocumentsContract.buildDocumentUriUsingTree(platform(treeUri), documentId)
        return SafUri(built.toString(), built)
    }

    override fun buildChildDocumentsUriUsingTree(treeUri: SafUri, parentDocId: String): SafUri {
        val built = DocumentsContract.buildChildDocumentsUriUsingTree(platform(treeUri), parentDocId)
        return SafUri(built.toString(), built)
    }

    override fun getDocumentId(documentUri: SafUri): String =
        DocumentsContract.getDocumentId(platform(documentUri))

    override fun createDocument(parentUri: SafUri, mimeType: String, displayName: String): SafUri? {
        val created = DocumentsContract.createDocument(
            contentResolver,
            platform(parentUri),
            mimeType,
            displayName,
        ) ?: return null
        return SafUri(created.toString(), created)
    }

    override fun deleteDocument(uri: SafUri): Boolean =
        DocumentsContract.deleteDocument(contentResolver, platform(uri))

    override fun openInputStream(uri: SafUri): InputStream? =
        contentResolver.openInputStream(platform(uri))

    override fun openOutputStream(uri: SafUri, mode: String?): OutputStream? =
        if (mode != null) {
            contentResolver.openOutputStream(platform(uri), mode)
        } else {
            contentResolver.openOutputStream(platform(uri))
        }

    override fun query(uri: SafUri, projection: Array<String>): Cursor? =
        contentResolver.query(platform(uri), projection, null, null, null)

    override fun takePersistableUriPermission(uri: SafUri, modeFlags: Int) {
        contentResolver.takePersistableUriPermission(platform(uri), modeFlags)
    }

    override fun getMimeTypeFromExtension(ext: String): String? =
        MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext)

    override fun getExtensionFromMimeType(mimeType: String): String? =
        MimeTypeMap.getSingleton().getExtensionFromMimeType(mimeType)

    override fun getAppDownloadsDirPath(): String {
        val dir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
            ?: File(context.filesDir, "Downloads")
        return if (!dir.exists() && !dir.mkdirs() && !dir.exists()) {
            val fallback = File(context.filesDir, "Downloads")
            fallback.mkdirs()
            fallback.absolutePath
        } else {
            dir.absolutePath
        }
    }
}

internal class SafStorageHandler internal constructor(
    private val context: Context?,
    internal val env: SafPlatformEnv,
    private val ioExecutor: ExecutorService = Executors.newCachedThreadPool(),
) {
    constructor(context: Context) : this(context, AndroidSafPlatformEnv(context))

    companion object {
        private const val MAX_STREAM_READ_CHUNK_BYTES = 16 * 1024 * 1024
        private const val MAX_TREE_DEPTH = 64
        internal const val STALE_STREAM_IDLE_TIMEOUT_MS = 15L * 60L * 1000L
        private const val REAP_CHECK_INTERVAL_MS = 60L * 1000L
    }

    private data class WriteStreamEntry(
        val safUri: SafUri,
        val stream: OutputStream,
        val createdNew: Boolean = true,
        @Volatile var lastActivityMs: Long,
        @Volatile var closed: Boolean = false,
    ) {
        val uri: Uri
            get() = checkNotNull(safUri.platformUri) { "Platform Uri missing for ${safUri.raw}" }
    }

    private data class ReadStreamEntry(
        val stream: InputStream,
        @Volatile var lastActivityMs: Long,
        @Volatile var closed: Boolean = false,
    )

    private data class PendingPicker(
        val result: MethodChannel.Result,
        val writeGrant: Boolean = true,
    )

    internal data class ChildEntry(
        val documentId: String,
        val uri: SafUri,
        val displayName: String,
        val mimeType: String,
        val isDirectory: Boolean = mimeType == DocumentsContract.Document.MIME_TYPE_DIR,
    )

    private data class SizedChildEntry(
        val docId: String,
        val name: String,
        val isDir: Boolean,
        val sizeBytes: Long,
    )

    private val contentResolver: ContentResolver
        get() = checkNotNull(context) { "Android Context unavailable" }.contentResolver

    private val treeLock = Any()
    private val reapLock = Any()
    private var reapScheduled = false
    private val lastReapElapsedMs = AtomicLong(0L)
    private val nextHandleId = AtomicInteger(1)
    private val openWriteStreams = ConcurrentHashMap<Int, WriteStreamEntry>()
    private val openReadStreams = ConcurrentHashMap<Int, ReadStreamEntry>()
    private val pendingPicker = AtomicReference<PendingPicker?>(null)

    internal fun openWriteStreamCount(): Int = openWriteStreams.size

    internal fun openReadStreamCount(): Int = openReadStreams.size

    private val periodicReapRunnable = Runnable {
        synchronized(reapLock) {
            reapScheduled = false
        }
        if (!ioExecutor.isShutdown) {
            try {
                ioExecutor.execute {
                    reapStaleStreams()
                    if (openWriteStreams.isNotEmpty() || openReadStreams.isNotEmpty()) {
                        scheduleIdleReapCheck()
                    }
                }
            } catch (_: Exception) {
            }
        }
    }

    private fun scheduleIdleReapCheck() {
        if (ioExecutor.isShutdown) return
        synchronized(reapLock) {
            if (reapScheduled) return
            reapScheduled = true
        }
        env.postDelayedToMain(periodicReapRunnable, REAP_CHECK_INTERVAL_MS)
    }

    fun reapStaleStreams(nowMs: Long = env.elapsedRealtimeMs()): Int {
        lastReapElapsedMs.set(nowMs)
        var reaped = 0

        for ((handleId, entry) in openWriteStreams) {
            if (nowMs - entry.lastActivityMs < STALE_STREAM_IDLE_TIMEOUT_MS) {
                continue
            }
            var shouldDeleteAndRemove = false
            synchronized(entry) {
                if (!entry.closed && (nowMs - entry.lastActivityMs) >= STALE_STREAM_IDLE_TIMEOUT_MS) {
                    entry.closed = true
                    try {
                        entry.stream.close()
                    } catch (_: Exception) {
                    }
                    shouldDeleteAndRemove = true
                }
            }
            if (shouldDeleteAndRemove) {
                if (entry.createdNew) {
                    try {
                        if (context == null) {
                            env.deleteDocument(entry.safUri)
                        } else {
                            DocumentsContract.deleteDocument(contentResolver, entry.uri)
                        }
                    } catch (_: Exception) {
                    }
                }
                openWriteStreams.remove(handleId, entry)
                reaped++
            }
        }

        for ((handleId, entry) in openReadStreams) {
            if (nowMs - entry.lastActivityMs < STALE_STREAM_IDLE_TIMEOUT_MS) {
                continue
            }
            var shouldRemove = false
            synchronized(entry) {
                if (!entry.closed && (nowMs - entry.lastActivityMs) >= STALE_STREAM_IDLE_TIMEOUT_MS) {
                    entry.closed = true
                    try {
                        entry.stream.close()
                    } catch (_: Exception) {
                    }
                    shouldRemove = true
                }
            }
            if (shouldRemove) {
                openReadStreams.remove(handleId, entry)
                reaped++
            }
        }

        return reaped
    }

    private fun reapStaleStreamsIfDue(nowMs: Long = env.elapsedRealtimeMs()) {
        val last = lastReapElapsedMs.get()
        if (nowMs - last >= REAP_CHECK_INTERVAL_MS &&
            lastReapElapsedMs.compareAndSet(last, nowMs)
        ) {
            reapStaleStreams(nowMs)
        }
    }

    fun closeAllStreams(deleteIncompleteCreatedDocs: Boolean = true) {
        env.removeMainCallbacks(periodicReapRunnable)
        synchronized(reapLock) {
            reapScheduled = false
        }

        for ((handleId, entry) in openWriteStreams) {
            var didClose = false
            synchronized(entry) {
                if (!entry.closed) {
                    entry.closed = true
                    try {
                        entry.stream.close()
                    } catch (_: Exception) {
                    }
                    didClose = true
                }
            }
            if (didClose && deleteIncompleteCreatedDocs && entry.createdNew) {
                try {
                    env.deleteDocument(entry.safUri)
                } catch (_: Exception) {
                }
            }
            openWriteStreams.remove(handleId, entry)
        }

        for ((handleId, entry) in openReadStreams) {
            synchronized(entry) {
                if (!entry.closed) {
                    entry.closed = true
                    try {
                        entry.stream.close()
                    } catch (_: Exception) {
                    }
                }
            }
            openReadStreams.remove(handleId, entry)
        }
    }

    fun cleanupOnEngineDetach() {
        pendingPicker.getAndSet(null)
        closeAllStreams(deleteIncompleteCreatedDocs = true)
    }

    fun close() {
        pendingPicker.getAndSet(null)?.result?.success(null)
        closeAllStreams(deleteIncompleteCreatedDocs = true)
        ioExecutor.shutdownNow()
    }

    fun <T> runIo(result: MethodChannel.Result, block: () -> T) {
        ioExecutor.execute {
            try {
                val value = block()
                env.postToMain { result.success(value) }
            } catch (t: SecurityException) {
                env.postToMain { result.error("security_error", t.message ?: "Access denied", null) }
            } catch (t: Exception) {
                env.postToMain { result.error("io_error", t.message ?: t.toString(), null) }
            }
        }
    }

    fun beginPicker(result: MethodChannel.Result, writeGrant: Boolean = true): Boolean {
        val next = PendingPicker(result = result, writeGrant = writeGrant)
        if (!pendingPicker.compareAndSet(null, next)) {
            result.error("already_active", "Another storage picker dialog is already open", null)
            return false
        }
        return true
    }

    fun cancelPendingPickerWithError(code: String, message: String) {
        val pending = pendingPicker.getAndSet(null)
        pending?.result?.error(code, message, null)
    }

    fun completeCreateDocumentPicker(resultCode: Int, uri: Uri?) {
        val pending = pendingPicker.getAndSet(null) ?: return
        if (resultCode != Activity.RESULT_OK || uri == null) {
            pending.result.success(null)
            return
        }
        runIo(pending.result) {
            val safUri = env.fromPlatformUri(uri)
            val displayName = queryDocumentDisplayName(safUri)
                ?: env.uriLastPathSegment(safUri)?.substringAfterLast('/')
                ?: "download.bin"
            mapOf(
                "uri" to env.uriToString(safUri),
                "displayName" to displayName,
            )
        }
    }

    fun completeOpenDocumentTreePicker(resultCode: Int, uri: Uri?) {
        val pending = pendingPicker.getAndSet(null) ?: return
        if (resultCode != Activity.RESULT_OK || uri == null) {
            pending.result.success(null)
            return
        }
        val writeGrant = pending.writeGrant
        runIo(pending.result) {
            val safUri = env.fromPlatformUri(uri)
            val permFlags = Intent.FLAG_GRANT_READ_URI_PERMISSION or
                (if (writeGrant) Intent.FLAG_GRANT_WRITE_URI_PERMISSION else 0)
            try {
                env.takePersistableUriPermission(safUri, permFlags)
            } catch (_: SecurityException) {
            }
            val rootDocId = env.getTreeDocumentId(safUri)
            val displayName = queryTreeDisplayName(safUri, rootDocId)
            mapOf(
                "treeUri" to env.uriToString(safUri),
                "displayName" to displayName,
            )
        }
    }

    fun getAppDownloadsDir(result: MethodChannel.Result) {
        runIo(result) {
            env.getAppDownloadsDirPath()
        }
    }

    fun openDocumentWriteStream(call: MethodCall, result: MethodChannel.Result) {
        val uriStr = call.argument<String>("uri")
        if (uriStr.isNullOrBlank()) {
            result.error("invalid_args", "Document URI cannot be empty", null)
            return
        }
        runIo(result) {
            reapStaleStreams()
            val uri = env.parseUri(uriStr)
            val out = openTruncatingOutputStream(uri)
            val id = nextHandleId.getAndIncrement()
            openWriteStreams[id] = WriteStreamEntry(
                safUri = uri,
                stream = out,
                createdNew = true,
                lastActivityMs = env.elapsedRealtimeMs(),
            )
            scheduleIdleReapCheck()
            id
        }
    }

    fun writeDocumentStreamChunk(call: MethodCall, result: MethodChannel.Result) {
        val handleId = call.argument<Int>("handleId")
        val bytes = call.argument<ByteArray>("bytes")
        if (handleId == null || bytes == null) {
            result.error("invalid_args", "Missing handleId or bytes", null)
            return
        }
        val entry = openWriteStreams[handleId]
        if (entry == null) {
            bytes.fill(0)
            result.error("invalid_handle", "Write stream handle $handleId is not open", null)
            return
        }
        ioExecutor.execute {
            try {
                var alreadyClosed = false
                synchronized(entry) {
                    if (entry.closed) {
                        alreadyClosed = true
                    } else {
                        entry.lastActivityMs = env.elapsedRealtimeMs()
                        if (bytes.isNotEmpty()) {
                            entry.stream.write(bytes)
                        }
                        entry.lastActivityMs = env.elapsedRealtimeMs()
                    }
                }
                if (alreadyClosed) {
                    env.postToMain {
                        result.error("invalid_handle", "Write stream handle $handleId is closed", null)
                    }
                    return@execute
                }
                reapStaleStreamsIfDue()
                val written = bytes.size
                env.postToMain { result.success(written) }
            } catch (e: Exception) {
                env.postToMain {
                    result.error("io_error", e.message ?: "Failed writing to document stream", null)
                }
            } finally {
                bytes.fill(0)
            }
        }
    }

    fun closeDocumentWriteStream(call: MethodCall, result: MethodChannel.Result) {
        val handleId = call.argument<Int>("handleId")
        if (handleId == null) {
            result.error("invalid_args", "Missing handleId", null)
            return
        }
        runIo(result) {
            reapStaleStreamsIfDue()
            val entry = openWriteStreams.remove(handleId)
                ?: throw IOException("Write stream handle $handleId is not open")
            synchronized(entry) {
                if (entry.closed) {
                    throw IOException("Write stream handle $handleId is already closed")
                }
                entry.closed = true
                entry.lastActivityMs = env.elapsedRealtimeMs()
                entry.stream.use { out ->
                    out.flush()
                    if (out is FileOutputStream) {
                        try {
                            out.fd.sync()
                        } catch (_: Exception) {
                        }
                    }
                }
            }
            true
        }
    }

    fun abortDocumentWriteStream(call: MethodCall, result: MethodChannel.Result) {
        val handleId = call.argument<Int>("handleId")
        val uriStr = call.argument<String>("uri")
        val deleteDoc = call.argument<Boolean>("deleteDocument") ?: true
        runIo(result) {
            reapStaleStreamsIfDue()
            val entry = if (handleId != null) openWriteStreams.remove(handleId) else null
            if (entry != null) {
                synchronized(entry) {
                    entry.closed = true
                    entry.lastActivityMs = env.elapsedRealtimeMs()
                    try {
                        entry.stream.close()
                    } catch (_: Exception) {
                    }
                }
            }
            val targetUri = when {
                !uriStr.isNullOrBlank() -> env.parseUri(uriStr)
                entry != null -> entry.safUri
                else -> null
            }
            if (deleteDoc && targetUri != null) {
                try {
                    env.deleteDocument(targetUri)
                } catch (_: Exception) {
                }
            }
            true
        }
    }

    fun checkTreeConflicts(call: MethodCall, result: MethodChannel.Result) {
        val treeUriStr = call.argument<String>("treeUri")
        val folderDirName = call.argument<String>("folderDirName") ?: ""
        val relPaths = call.argument<List<String>>("relPaths") ?: emptyList()
        if (treeUriStr.isNullOrBlank()) {
            result.error("invalid_args", "Missing treeUri", null)
            return
        }
        runIo(result) {
            val treeUri = env.parseUri(treeUriStr)
            synchronized(treeLock) {
                // Per-operation directory listing cache: queries each unique parentDocId
                // at most once over Binder IPC instead of O(files * depth) repeated scans.
                val directoryCache = HashMap<String, Map<String, ChildEntry>>()
                fun findCachedChild(parentDocId: String, targetName: String): ChildEntry? {
                    val children = directoryCache.getOrPut(parentDocId) {
                        queryDirectoryChildrenByName(treeUri, parentDocId)
                    }
                    return children[targetName]
                }

                val rootDocId = env.getTreeDocumentId(treeUri)
                val folderSeg = sanitizeSingleSegment(folderDirName)
                val baseDocId = if (folderSeg.isEmpty()) {
                    rootDocId
                } else {
                    val existingFolder = findCachedChild(rootDocId, folderSeg)
                    if (existingFolder == null) {
                        return@synchronized mapOf(
                            "folderExists" to false,
                            "conflicts" to emptyList<String>(),
                        )
                    }
                    if (!existingFolder.isDirectory) {
                        return@synchronized mapOf(
                            "folderExists" to true,
                            "conflicts" to relPaths,
                        )
                    }
                    existingFolder.documentId
                }

                val conflicts = ArrayList<String>()
                for (rawRel in relPaths) {
                    val segments = parseSafeRelativeSegments(rawRel) ?: continue
                    var curDocId = baseDocId
                    var exists = true
                    for (i in segments.indices) {
                        val child = findCachedChild(curDocId, segments[i])
                        if (child == null) {
                            exists = false
                            break
                        }
                        if (i < segments.lastIndex) {
                            if (!child.isDirectory) {
                                // Parent path collides with an existing regular file.
                                exists = true
                                break
                            }
                            curDocId = child.documentId
                        }
                    }
                    if (exists) {
                        conflicts.add(rawRel)
                    }
                }
                mapOf(
                    "folderExists" to true,
                    "conflicts" to conflicts,
                )
            }
        }
    }

    fun ensureTreeSubdirectories(call: MethodCall, result: MethodChannel.Result) {
        val treeUriStr = call.argument<String>("treeUri")
        val folderDirName = call.argument<String>("folderDirName") ?: ""
        val subdirs = call.argument<List<String>>("subdirs") ?: emptyList()
        if (treeUriStr.isNullOrBlank()) {
            result.error("invalid_args", "Missing treeUri", null)
            return
        }
        runIo(result) {
            val treeUri = env.parseUri(treeUriStr)
            synchronized(treeLock) {
                val rootDocId = env.getTreeDocumentId(treeUri)
                val treeDisplayName = queryTreeDisplayName(treeUri, rootDocId)
                val folderSeg = sanitizeSingleSegment(folderDirName)
                val baseDocId = if (folderSeg.isEmpty()) {
                    rootDocId
                } else {
                    ensureChildDirectory(treeUri, rootDocId, folderSeg)
                }
                for (rawSub in subdirs) {
                    val trimmed = rawSub.trim().trimEnd('/', '\\')
                    if (trimmed.isEmpty()) continue
                    val segments = parseSafeRelativeSegments(trimmed)
                        ?: throw SecurityException("Invalid subdirectory path: $rawSub")
                    var cur = baseDocId
                    for (seg in segments) {
                        cur = ensureChildDirectory(treeUri, cur, seg)
                    }
                }
                val baseUri = env.buildDocumentUriUsingTree(treeUri, baseDocId)
                val displayPath = if (folderSeg.isEmpty()) {
                    treeDisplayName
                } else {
                    "$treeDisplayName/$folderSeg"
                }
                mapOf(
                    "folderUri" to env.uriToString(baseUri),
                    "displayPath" to displayPath,
                )
            }
        }
    }

    fun openTreeFileWriteStream(call: MethodCall, result: MethodChannel.Result) {
        val treeUriStr = call.argument<String>("treeUri")
        val folderDirName = call.argument<String>("folderDirName") ?: ""
        val relPath = call.argument<String>("relPath") ?: ""
        val overwrite = call.argument<Boolean>("overwrite") ?: false
        if (treeUriStr.isNullOrBlank() || relPath.isBlank()) {
            result.error("invalid_args", "Missing treeUri or relPath", null)
            return
        }
        runIo(result) {
            reapStaleStreams()
            val segments = parseSafeRelativeSegments(relPath)
                ?: throw SecurityException("Path traversal or invalid segment in '$relPath'")
            val treeUri = env.parseUri(treeUriStr)
            val (targetUri, createdNew) = synchronized(treeLock) {
                val rootDocId = env.getTreeDocumentId(treeUri)
                val folderSeg = sanitizeSingleSegment(folderDirName)
                var parentDocId = if (folderSeg.isEmpty()) {
                    rootDocId
                } else {
                    ensureChildDirectory(treeUri, rootDocId, folderSeg)
                }
                for (i in 0 until segments.lastIndex) {
                    parentDocId = ensureChildDirectory(treeUri, parentDocId, segments[i])
                }
                val leafName = segments.last()
                val existing = findChildByName(treeUri, parentDocId, leafName)
                if (existing != null) {
                    if (existing.isDirectory) {
                        throw IOException("Target '$relPath' is a directory")
                    }
                    if (!overwrite) {
                        throw IOException("Refusing to overwrite existing file: $relPath")
                    }
                    Pair(existing.uri, false)
                } else {
                    val parentUri = env.buildDocumentUriUsingTree(treeUri, parentDocId)
                    val mimeType = resolveSafeCreateMimeType(leafName, null)
                    val created = env.createDocument(
                        parentUri,
                        mimeType,
                        leafName,
                    ) ?: throw IOException("Document provider refused to create '$relPath'")
                    Pair(created, true)
                }
            }

            val out = try {
                if (createdNew) {
                    env.openOutputStream(targetUri, "w")
                        ?: env.openOutputStream(targetUri, null)
                        ?: throw IOException("Provider returned null OutputStream for '$relPath'")
                } else {
                    openTruncatingOutputStream(targetUri)
                }
            } catch (e: Exception) {
                if (createdNew) {
                    try {
                        env.deleteDocument(targetUri)
                    } catch (_: Exception) {
                    }
                }
                throw e
            }

            val handleId = nextHandleId.getAndIncrement()
            openWriteStreams[handleId] = WriteStreamEntry(
                safUri = targetUri,
                stream = out,
                createdNew = createdNew,
                lastActivityMs = env.elapsedRealtimeMs(),
            )
            scheduleIdleReapCheck()
            mapOf(
                "handleId" to handleId,
                "uri" to env.uriToString(targetUri),
                "createdNew" to createdNew,
            )
        }
    }

    fun listTreeDocuments(call: MethodCall, result: MethodChannel.Result) {
        val treeUriStr = call.argument<String>("treeUri")
        if (treeUriStr.isNullOrBlank()) {
            result.error("invalid_args", "Missing treeUri", null)
            return
        }
        runIo(result) {
            val treeUri = env.parseUri(treeUriStr)
            val rootDocId = env.getTreeDocumentId(treeUri)
            val treeName = queryTreeDisplayName(treeUri, rootDocId)
            val files = ArrayList<Map<String, Any>>()
            val emptyDirs = ArrayList<String>()
            val visited = HashSet<String>()
            visited.add(rootDocId)

            fun walk(parentDocId: String, prefix: String, depth: Int) {
                if (depth > MAX_TREE_DEPTH) {
                    throw IOException("Folder nesting exceeds maximum supported depth ($MAX_TREE_DEPTH)")
                }
                val children = listChildrenWithSize(treeUri, parentDocId)
                if (children.isEmpty() && prefix.isNotEmpty()) {
                    emptyDirs.add(prefix)
                    return
                }
                for (child in children) {
                    val cleanName = child.name.trim()
                    if (cleanName.isEmpty() || cleanName == "." || cleanName == ".." ||
                        cleanName.contains('/') || cleanName.contains('\\') ||
                        cleanName.contains('\u0000')
                    ) {
                        continue
                    }
                    if (child.isDir) {
                        if (visited.add(child.docId)) {
                            walk(child.docId, "$prefix$cleanName/", depth + 1)
                        }
                    } else {
                        val childUri = env.buildDocumentUriUsingTree(treeUri, child.docId)
                        files.add(
                            mapOf(
                                "uri" to env.uriToString(childUri),
                                "relPath" to "$prefix$cleanName",
                                "size" to child.sizeBytes,
                            ),
                        )
                    }
                }
            }

            walk(rootDocId, "", 0)
            files.sortBy { it["relPath"] as String }
            emptyDirs.sort()
            mapOf(
                "treeName" to treeName,
                "files" to files,
                "emptyDirs" to emptyDirs,
            )
        }
    }

    fun openDocumentReadStream(call: MethodCall, result: MethodChannel.Result) {
        val uriStr = call.argument<String>("uri")
        if (uriStr.isNullOrBlank()) {
            result.error("invalid_args", "Missing document URI", null)
            return
        }
        runIo(result) {
            reapStaleStreams()
            val uri = env.parseUri(uriStr)
            val input = env.openInputStream(uri)
                ?: throw IOException("Unable to open selected document for reading")
            val id = nextHandleId.getAndIncrement()
            openReadStreams[id] = ReadStreamEntry(
                stream = input,
                lastActivityMs = env.elapsedRealtimeMs(),
            )
            scheduleIdleReapCheck()
            id
        }
    }

    fun readDocumentStreamChunk(call: MethodCall, result: MethodChannel.Result) {
        val handleId = call.argument<Int>("handleId")
        val requestedMax = call.argument<Int>("maxBytes") ?: (8 * 1024 * 1024)
        if (handleId == null || requestedMax <= 0) {
            result.error("invalid_args", "Invalid handleId or maxBytes", null)
            return
        }
        val entry = openReadStreams[handleId]
        if (entry == null) {
            result.error("invalid_handle", "Read stream handle $handleId is not open", null)
            return
        }
        val targetLen = requestedMax.coerceAtMost(MAX_STREAM_READ_CHUNK_BYTES)
        ioExecutor.execute {
            try {
                var alreadyClosed = false
                var readResult: ByteArray? = null
                synchronized(entry) {
                    if (entry.closed) {
                        alreadyClosed = true
                    } else {
                        entry.lastActivityMs = env.elapsedRealtimeMs()
                        val buffer = ByteArray(targetLen)
                        try {
                            var totalRead = 0
                            while (totalRead < targetLen) {
                                val n = entry.stream.read(buffer, totalRead, targetLen - totalRead)
                                if (n < 0) {
                                    break
                                }
                                if (n == 0) {
                                    continue
                                }
                                totalRead += n
                            }
                            entry.lastActivityMs = env.elapsedRealtimeMs()
                            readResult = if (totalRead == 0) {
                                buffer.fill(0)
                                null
                            } else if (totalRead == targetLen) {
                                buffer
                            } else {
                                val exact = buffer.copyOf(totalRead)
                                buffer.fill(0)
                                exact
                            }
                        } catch (e: Exception) {
                            buffer.fill(0)
                            throw e
                        }
                    }
                }
                if (alreadyClosed) {
                    env.postToMain {
                        result.error("invalid_handle", "Read stream handle $handleId is closed", null)
                    }
                    return@execute
                }
                reapStaleStreamsIfDue()
                env.postToMain { result.success(readResult) }
            } catch (t: SecurityException) {
                env.postToMain { result.error("security_error", t.message ?: "Access denied", null) }
            } catch (t: Exception) {
                env.postToMain { result.error("io_error", t.message ?: t.toString(), null) }
            }
        }
    }

    fun closeDocumentReadStream(call: MethodCall, result: MethodChannel.Result) {
        val handleId = call.argument<Int>("handleId")
        if (handleId == null) {
            result.error("invalid_args", "Missing handleId", null)
            return
        }
        runIo(result) {
            reapStaleStreamsIfDue()
            val entry = openReadStreams.remove(handleId)
            if (entry != null) {
                synchronized(entry) {
                    entry.closed = true
                    entry.lastActivityMs = env.elapsedRealtimeMs()
                    try {
                        entry.stream.close()
                    } catch (_: Exception) {
                    }
                }
            }
            true
        }
    }

    fun sanitizeFileName(raw: String): String =
        sanitizeSingleSegment(raw).ifEmpty { "download.bin" }

    fun resolveSafeCreateMimeType(fileName: String, mimeHint: String?): String {
        if (!mimeHint.isNullOrBlank() && mimeHint != "application/octet-stream" && mimeHint != "*/*") {
            return mimeHint
        }
        val dotIdx = fileName.lastIndexOf('.')
        if (dotIdx <= 0 || dotIdx == fileName.lastIndex) {
            return "application/octet-stream"
        }
        val ext = fileName.substring(dotIdx + 1).lowercase(Locale.ROOT)
        val mime = env.getMimeTypeFromExtension(ext)
            ?: return "application/octet-stream"
        val canonicalExt = env.getExtensionFromMimeType(mime)
        // Avoid generic text/plain or mismatched MIME extensions that cause Android's
        // ExternalStorageProvider to append an extra ".txt" / ".xml" suffix to user filenames.
        return if (canonicalExt != null && canonicalExt.equals(ext, ignoreCase = true)) {
            mime
        } else {
            "application/octet-stream"
        }
    }

    private fun openTruncatingOutputStream(uri: SafUri): OutputStream {
        return try {
            env.openOutputStream(uri, "wt")
                ?: env.openOutputStream(uri, "w")
                ?: throw IOException("Provider returned null OutputStream for ${env.uriToString(uri)}")
        } catch (_: IllegalArgumentException) {
            env.openOutputStream(uri, "w")
                ?: env.openOutputStream(uri, null)
                ?: throw IOException("Provider returned null OutputStream for ${env.uriToString(uri)}")
        }
    }

    private fun isUnsafeBidiOrInvisibleRune(cp: Int): Boolean {
        return cp == 0x061C ||
            cp == 0x200E ||
            cp == 0x200F ||
            (cp in 0x202A..0x202E) ||
            (cp in 0x2066..0x2069) ||
            cp == 0x00AD ||
            cp == 0x034F ||
            cp == 0x180E ||
            (cp in 0x200B..0x200D) ||
            (cp in 0x2060..0x2064) ||
            (cp in 0x206A..0x206F) ||
            cp == 0xFEFF ||
            (cp in 0xFFF9..0xFFFB) ||
            (cp in 0xE0000..0xE007F)
    }

    private fun skipAnsiOrC1StringSequence(raw: String, startIdx: Int): Int {
        var i = startIdx
        while (i < raw.length) {
            val ch = raw[i]
            val code = ch.code
            if (code == 0x07 || code == 0x18 || code == 0x1A || code == 0x009C) {
                return i + 1
            }
            if (code == 0x0A || code == 0x0D) {
                return i
            }
            if (code == 0x1B) {
                if (i + 1 < raw.length && raw[i + 1] == '\\') {
                    return i + 2
                }
                return i
            }
            i++
        }
        return i
    }

    private fun skipAnsiCsiSequence(raw: String, startIdx: Int): Int {
        var i = startIdx
        while (i < raw.length && raw[i].code in 0x20..0x3F) {
            i++
        }
        if (i < raw.length && raw[i].code in 0x40..0x7E) {
            i++
        }
        return i
    }

    private fun stripUnsafeControlsAndBidi(raw: String): String {
        if (raw.isEmpty()) return ""
        val sb = StringBuilder(raw.length)
        var i = 0
        while (i < raw.length) {
            val cp = Character.codePointAt(raw, i)
            val charLen = Character.charCount(cp)
            if (cp == 0x1B) {
                val nextIdx = i + 1
                if (nextIdx >= raw.length) {
                    i = nextIdx
                    continue
                }
                val next = raw[nextIdx].code
                i = when {
                    next == 0x5B -> skipAnsiCsiSequence(raw, nextIdx + 1)
                    next == 0x5D || next == 0x50 || next == 0x58 || next == 0x5E || next == 0x5F ->
                        skipAnsiOrC1StringSequence(raw, nextIdx + 1)
                    next in 0x20..0x2F -> {
                        var j = nextIdx
                        while (j < raw.length && raw[j].code in 0x20..0x2F) j++
                        if (j < raw.length && raw[j].code in 0x30..0x7E) j++
                        j
                    }
                    next in 0x30..0x7E -> nextIdx + 1
                    else -> nextIdx
                }
                continue
            }
            if (cp == 0x009B) {
                i = skipAnsiCsiSequence(raw, i + charLen)
                continue
            }
            if (cp == 0x009D || cp == 0x0090 || cp == 0x0098 || cp == 0x009E || cp == 0x009F) {
                i = skipAnsiOrC1StringSequence(raw, i + charLen)
                continue
            }
            if (cp <= 0x1F || (cp in 0x7F..0x9F) || isUnsafeBidiOrInvisibleRune(cp)) {
                i += charLen
                continue
            }
            sb.appendCodePoint(cp)
            i += charLen
        }
        return sb.toString()
    }

    internal fun sanitizeSingleSegment(raw: String): String {
        val stripped = stripUnsafeControlsAndBidi(raw.replace('\u0000', '_'))
        val cleaned = stripped.trim()
            .replace('\\', '_')
            .replace('/', '_')
        if (cleaned.isEmpty() || cleaned == "." || cleaned == "..") {
            return ""
        }
        return cleaned
    }

    internal fun parseSafeRelativeSegments(rawRelPath: String): List<String>? {
        if (rawRelPath.contains('\u0000')) {
            return null
        }
        val stripped = stripUnsafeControlsAndBidi(rawRelPath)
        val normalized = stripped.replace('\\', '/').trim()
        if (normalized.isEmpty()) {
            return null
        }
        val parts = normalized.split('/').filter { it.isNotEmpty() }
        if (parts.isEmpty()) {
            return null
        }
        for (seg in parts) {
            val trimmedSeg = seg.trim()
            if (trimmedSeg.isEmpty() || trimmedSeg == "." || trimmedSeg == "..") {
                return null
            }
        }
        return parts
    }

    private fun queryDocumentDisplayName(uri: SafUri): String? {
        return try {
            env.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0 && !cursor.isNull(idx)) cursor.getString(idx) else null
                } else {
                    null
                }
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun queryTreeDisplayName(treeUri: SafUri, rootDocId: String): String {
        val docUri = env.buildDocumentUriUsingTree(treeUri, rootDocId)
        val queried = try {
            env.query(
                docUri,
                arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME),
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                    if (idx >= 0 && !cursor.isNull(idx)) cursor.getString(idx) else null
                } else {
                    null
                }
            }
        } catch (_: Exception) {
            null
        }
        if (!queried.isNullOrBlank()) {
            return sanitizeSingleSegment(queried).ifEmpty { "folder" }
        }
        val tail = rootDocId.substringAfterLast('/').substringAfterLast(':').trim()
        return sanitizeSingleSegment(tail).ifEmpty { "folder" }
    }

    internal fun queryDirectoryChildrenByName(
        treeUri: SafUri,
        parentDocId: String,
    ): Map<String, ChildEntry> {
        val byName = LinkedHashMap<String, ChildEntry>()
        val childrenUri = env.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
        env.query(
            childrenUri,
            arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
            ),
        )?.use { cursor ->
            val idIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
            val nameIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
            val mimeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE)
            while (cursor.moveToNext()) {
                val docId = if (idIdx >= 0 && !cursor.isNull(idIdx)) cursor.getString(idIdx) else continue
                val name = if (nameIdx >= 0 && !cursor.isNull(nameIdx)) cursor.getString(nameIdx) else continue
                val mime = if (mimeIdx >= 0 && !cursor.isNull(mimeIdx)) cursor.getString(mimeIdx) else ""
                byName.putIfAbsent(
                    name,
                    ChildEntry(
                        documentId = docId,
                        uri = env.buildDocumentUriUsingTree(treeUri, docId),
                        displayName = name,
                        mimeType = mime,
                        isDirectory = mime == DocumentsContract.Document.MIME_TYPE_DIR,
                    ),
                )
            }
        }
        return byName
    }

    private fun findChildByName(
        treeUri: SafUri,
        parentDocId: String,
        targetName: String,
    ): ChildEntry? {
        val childrenUri = env.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
        env.query(
            childrenUri,
            arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
            ),
        )?.use { cursor ->
            val idIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
            val nameIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
            val mimeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE)
            while (cursor.moveToNext()) {
                val docId = if (idIdx >= 0 && !cursor.isNull(idIdx)) cursor.getString(idIdx) else continue
                val name = if (nameIdx >= 0 && !cursor.isNull(nameIdx)) cursor.getString(nameIdx) else continue
                if (name == targetName) {
                    val mime = if (mimeIdx >= 0 && !cursor.isNull(mimeIdx)) cursor.getString(mimeIdx) else ""
                    return ChildEntry(
                        documentId = docId,
                        uri = env.buildDocumentUriUsingTree(treeUri, docId),
                        displayName = name,
                        mimeType = mime,
                        isDirectory = mime == DocumentsContract.Document.MIME_TYPE_DIR,
                    )
                }
            }
        }
        return null
    }

    private fun ensureChildDirectory(
        treeUri: SafUri,
        parentDocId: String,
        dirName: String,
    ): String {
        val existing = findChildByName(treeUri, parentDocId, dirName)
        if (existing != null) {
            if (!existing.isDirectory) {
                throw IOException("Path component '$dirName' already exists as a file")
            }
            return existing.documentId
        }
        val parentUri = env.buildDocumentUriUsingTree(treeUri, parentDocId)
        val createdUri = env.createDocument(
            parentUri,
            DocumentsContract.Document.MIME_TYPE_DIR,
            dirName,
        ) ?: throw IOException("Failed to create directory '$dirName' in selected folder")
        return env.getDocumentId(createdUri)
    }

    private fun listChildrenWithSize(treeUri: SafUri, parentDocId: String): List<SizedChildEntry> {
        val out = ArrayList<SizedChildEntry>()
        val childrenUri = env.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
        env.query(
            childrenUri,
            arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
                DocumentsContract.Document.COLUMN_SIZE,
            ),
        )?.use { cursor ->
            val idIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
            val nameIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
            val mimeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE)
            val sizeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE)
            while (cursor.moveToNext()) {
                val docId = if (idIdx >= 0 && !cursor.isNull(idIdx)) cursor.getString(idIdx) else continue
                val name = if (nameIdx >= 0 && !cursor.isNull(nameIdx)) cursor.getString(nameIdx) else continue
                val mime = if (mimeIdx >= 0 && !cursor.isNull(mimeIdx)) cursor.getString(mimeIdx) else ""
                val size = if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                    cursor.getLong(sizeIdx).coerceAtLeast(0L)
                } else {
                    0L
                }
                out.add(
                    SizedChildEntry(
                        docId = docId,
                        name = name,
                        isDir = mime == DocumentsContract.Document.MIME_TYPE_DIR,
                        sizeBytes = size,
                    ),
                )
            }
        }
        return out
    }
}
