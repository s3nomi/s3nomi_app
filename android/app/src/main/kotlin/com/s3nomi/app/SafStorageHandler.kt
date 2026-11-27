package com.s3nomi.app

import android.app.Activity
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Environment
import android.os.Handler
import android.os.Looper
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
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

internal class SafStorageHandler(private val context: Context) {
    companion object {
        private const val MAX_STREAM_READ_CHUNK_BYTES = 16 * 1024 * 1024
        private const val MAX_TREE_DEPTH = 64
    }

    private data class WriteStreamEntry(
        val uri: Uri,
        val stream: OutputStream,
    )

    private data class PendingPicker(
        val result: MethodChannel.Result,
        val writeGrant: Boolean = true,
    )

    private data class ChildEntry(
        val documentId: String,
        val uri: Uri,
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
        get() = context.contentResolver

    private val ioExecutor = Executors.newCachedThreadPool()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val treeLock = Any()
    private val nextHandleId = AtomicInteger(1)
    private val openWriteStreams = ConcurrentHashMap<Int, WriteStreamEntry>()
    private val openReadStreams = ConcurrentHashMap<Int, InputStream>()
    private val pendingPicker = AtomicReference<PendingPicker?>(null)

    fun close() {
        pendingPicker.getAndSet(null)?.result?.success(null)

        for ((_, entry) in openWriteStreams) {
            try {
                entry.stream.close()
            } catch (_: Exception) {
            }
        }
        openWriteStreams.clear()

        for ((_, stream) in openReadStreams) {
            try {
                stream.close()
            } catch (_: Exception) {
            }
        }
        openReadStreams.clear()
        ioExecutor.shutdownNow()
    }

    fun <T> runIo(result: MethodChannel.Result, block: () -> T) {
        ioExecutor.execute {
            try {
                val value = block()
                mainHandler.post { result.success(value) }
            } catch (t: SecurityException) {
                mainHandler.post { result.error("security_error", t.message ?: "Access denied", null) }
            } catch (t: Exception) {
                mainHandler.post { result.error("io_error", t.message ?: t.toString(), null) }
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
            val displayName = queryDocumentDisplayName(uri)
                ?: uri.lastPathSegment?.substringAfterLast('/')
                ?: "download.bin"
            mapOf(
                "uri" to uri.toString(),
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
            val permFlags = Intent.FLAG_GRANT_READ_URI_PERMISSION or
                (if (writeGrant) Intent.FLAG_GRANT_WRITE_URI_PERMISSION else 0)
            try {
                contentResolver.takePersistableUriPermission(uri, permFlags)
            } catch (_: SecurityException) {
            }
            val rootDocId = DocumentsContract.getTreeDocumentId(uri)
            val displayName = queryTreeDisplayName(uri, rootDocId)
            mapOf(
                "treeUri" to uri.toString(),
                "displayName" to displayName,
            )
        }
    }

    fun getAppDownloadsDir(result: MethodChannel.Result) {
        runIo(result) {
            val dir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
                ?: File(context.filesDir, "Downloads")
            if (!dir.exists() && !dir.mkdirs() && !dir.exists()) {
                val fallback = File(context.filesDir, "Downloads")
                fallback.mkdirs()
                fallback.absolutePath
            } else {
                dir.absolutePath
            }
        }
    }

    fun openDocumentWriteStream(call: MethodCall, result: MethodChannel.Result) {
        val uriStr = call.argument<String>("uri")
        if (uriStr.isNullOrBlank()) {
            result.error("invalid_args", "Document URI cannot be empty", null)
            return
        }
        runIo(result) {
            val uri = Uri.parse(uriStr)
            val out = openTruncatingOutputStream(uri)
            val id = nextHandleId.getAndIncrement()
            openWriteStreams[id] = WriteStreamEntry(uri, out)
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
                synchronized(entry) {
                    if (bytes.isNotEmpty()) {
                        entry.stream.write(bytes)
                    }
                }
                val written = bytes.size
                mainHandler.post { result.success(written) }
            } catch (e: Exception) {
                mainHandler.post {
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
            val entry = openWriteStreams.remove(handleId)
                ?: throw IOException("Write stream handle $handleId is not open")
            synchronized(entry) {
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
            val entry = if (handleId != null) openWriteStreams.remove(handleId) else null
            if (entry != null) {
                synchronized(entry) {
                    try {
                        entry.stream.close()
                    } catch (_: Exception) {
                    }
                }
            }
            val targetUri = when {
                !uriStr.isNullOrBlank() -> Uri.parse(uriStr)
                entry != null -> entry.uri
                else -> null
            }
            if (deleteDoc && targetUri != null) {
                try {
                    DocumentsContract.deleteDocument(contentResolver, targetUri)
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
            val treeUri = Uri.parse(treeUriStr)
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

                val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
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
            val treeUri = Uri.parse(treeUriStr)
            synchronized(treeLock) {
                val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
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
                val baseUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, baseDocId)
                val displayPath = if (folderSeg.isEmpty()) {
                    treeDisplayName
                } else {
                    "$treeDisplayName/$folderSeg"
                }
                mapOf(
                    "folderUri" to baseUri.toString(),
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
            val segments = parseSafeRelativeSegments(relPath)
                ?: throw SecurityException("Path traversal or invalid segment in '$relPath'")
            val treeUri = Uri.parse(treeUriStr)
            val (targetUri, createdNew) = synchronized(treeLock) {
                val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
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
                    val parentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, parentDocId)
                    val mimeType = resolveSafeCreateMimeType(leafName, null)
                    val created = DocumentsContract.createDocument(
                        contentResolver,
                        parentUri,
                        mimeType,
                        leafName,
                    ) ?: throw IOException("Document provider refused to create '$relPath'")
                    Pair(created, true)
                }
            }

            val out = try {
                if (createdNew) {
                    contentResolver.openOutputStream(targetUri, "w")
                        ?: contentResolver.openOutputStream(targetUri)
                        ?: throw IOException("Provider returned null OutputStream for '$relPath'")
                } else {
                    openTruncatingOutputStream(targetUri)
                }
            } catch (e: Exception) {
                if (createdNew) {
                    try {
                        DocumentsContract.deleteDocument(contentResolver, targetUri)
                    } catch (_: Exception) {
                    }
                }
                throw e
            }

            val handleId = nextHandleId.getAndIncrement()
            openWriteStreams[handleId] = WriteStreamEntry(targetUri, out)
            mapOf(
                "handleId" to handleId,
                "uri" to targetUri.toString(),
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
            val treeUri = Uri.parse(treeUriStr)
            val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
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
                        val childUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, child.docId)
                        files.add(
                            mapOf(
                                "uri" to childUri.toString(),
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
            val uri = Uri.parse(uriStr)
            val input = contentResolver.openInputStream(uri)
                ?: throw IOException("Unable to open selected document for reading")
            val id = nextHandleId.getAndIncrement()
            openReadStreams[id] = input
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
        val stream = openReadStreams[handleId]
        if (stream == null) {
            result.error("invalid_handle", "Read stream handle $handleId is not open", null)
            return
        }
        val targetLen = requestedMax.coerceAtMost(MAX_STREAM_READ_CHUNK_BYTES)
        runIo(result) {
            synchronized(stream) {
                val buffer = ByteArray(targetLen)
                try {
                    var totalRead = 0
                    while (totalRead < targetLen) {
                        val n = stream.read(buffer, totalRead, targetLen - totalRead)
                        if (n < 0) {
                            break
                        }
                        if (n == 0) {
                            continue
                        }
                        totalRead += n
                    }
                    if (totalRead == 0) {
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
    }

    fun closeDocumentReadStream(call: MethodCall, result: MethodChannel.Result) {
        val handleId = call.argument<Int>("handleId")
        if (handleId == null) {
            result.error("invalid_args", "Missing handleId", null)
            return
        }
        runIo(result) {
            val stream = openReadStreams.remove(handleId)
            if (stream != null) {
                synchronized(stream) {
                    try {
                        stream.close()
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
        val mime = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext)
            ?: return "application/octet-stream"
        val canonicalExt = MimeTypeMap.getSingleton().getExtensionFromMimeType(mime)
        // Avoid generic text/plain or mismatched MIME extensions that cause Android's
        // ExternalStorageProvider to append an extra ".txt" / ".xml" suffix to user filenames.
        return if (canonicalExt != null && canonicalExt.equals(ext, ignoreCase = true)) {
            mime
        } else {
            "application/octet-stream"
        }
    }

    private fun openTruncatingOutputStream(uri: Uri): OutputStream {
        return try {
            contentResolver.openOutputStream(uri, "wt")
                ?: contentResolver.openOutputStream(uri, "w")
                ?: throw IOException("Provider returned null OutputStream for $uri")
        } catch (_: IllegalArgumentException) {
            contentResolver.openOutputStream(uri, "w")
                ?: contentResolver.openOutputStream(uri)
                ?: throw IOException("Provider returned null OutputStream for $uri")
        }
    }

    private fun sanitizeSingleSegment(raw: String): String {
        val cleaned = raw.trim()
            .replace('\\', '_')
            .replace('/', '_')
            .replace('\u0000', '_')
        if (cleaned.isEmpty() || cleaned == "." || cleaned == "..") {
            return ""
        }
        return cleaned
    }

    private fun parseSafeRelativeSegments(rawRelPath: String): List<String>? {
        val normalized = rawRelPath.replace('\\', '/').trim()
        if (normalized.isEmpty() || normalized.contains('\u0000')) {
            return null
        }
        val parts = normalized.split('/').filter { it.isNotEmpty() }
        if (parts.isEmpty()) {
            return null
        }
        for (seg in parts) {
            if (seg == "." || seg == "..") {
                return null
            }
        }
        return parts
    }

    private fun queryDocumentDisplayName(uri: Uri): String? {
        return try {
            contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null,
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

    private fun queryTreeDisplayName(treeUri: Uri, rootDocId: String): String {
        val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, rootDocId)
        val queried = try {
            contentResolver.query(
                docUri,
                arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME),
                null,
                null,
                null,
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

    private fun queryDirectoryChildrenByName(
        treeUri: Uri,
        parentDocId: String,
    ): Map<String, ChildEntry> {
        val byName = LinkedHashMap<String, ChildEntry>()
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
        contentResolver.query(
            childrenUri,
            arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
            ),
            null,
            null,
            null,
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
                        uri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId),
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
        treeUri: Uri,
        parentDocId: String,
        targetName: String,
    ): ChildEntry? {
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
        contentResolver.query(
            childrenUri,
            arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
            ),
            null,
            null,
            null,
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
                        uri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId),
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
        treeUri: Uri,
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
        val parentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, parentDocId)
        val createdUri = DocumentsContract.createDocument(
            contentResolver,
            parentUri,
            DocumentsContract.Document.MIME_TYPE_DIR,
            dirName,
        ) ?: throw IOException("Failed to create directory '$dirName' in selected folder")
        return DocumentsContract.getDocumentId(createdUri)
    }

    private fun listChildrenWithSize(treeUri: Uri, parentDocId: String): List<SizedChildEntry> {
        val out = ArrayList<SizedChildEntry>()
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
        contentResolver.query(
            childrenUri,
            arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
                DocumentsContract.Document.COLUMN_SIZE,
            ),
            null,
            null,
            null,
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
