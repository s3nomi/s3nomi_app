package com.autonomi.s3nomi

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.webkit.MimeTypeMap
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.KeyStore
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class MainActivity : FlutterActivity() {
    companion object {
        private const val CHANNEL = "com.autonomi.s3nomi/storage"
        private const val REQ_CREATE_DOCUMENT = 0x5331
        private const val REQ_OPEN_DOCUMENT_TREE = 0x5332
        private const val MAX_STREAM_READ_CHUNK_BYTES = 16 * 1024 * 1024
        private const val MAX_TREE_DEPTH = 64
    }

    private data class WriteStreamEntry(
        val uri: Uri,
        val stream: OutputStream,
    )

    private data class ChildEntry(
        val documentId: String,
        val displayName: String,
        val mimeType: String,
    ) {
        val isDirectory: Boolean
            get() = mimeType == DocumentsContract.Document.MIME_TYPE_DIR
    }

    private val ioExecutor = Executors.newCachedThreadPool()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val treeLock = Any()
    private val nextHandleId = AtomicInteger(1)
    private val openWriteStreams = ConcurrentHashMap<Int, WriteStreamEntry>()
    private val openReadStreams = ConcurrentHashMap<Int, InputStream>()

    @Volatile
    private var pendingPickerResult: MethodChannel.Result? = null

    @Volatile
    private var pendingPickerRequestCode: Int = 0

    @Volatile
    private var pendingTreeWriteGrant: Boolean = true

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL)
            .setMethodCallHandler { call, result ->
                handleMethodCall(call, result)
            }
    }

    override fun onDestroy() {
        val pending = pendingPickerResult
        pendingPickerResult = null
        pendingPickerRequestCode = 0
        pending?.success(null)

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
        super.onDestroy()
    }

    private fun handleMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "getAppDownloadsDir" -> {
                runIo(result) {
                    val dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
                        ?: File(filesDir, "Downloads")
                    if (!dir.exists() && !dir.mkdirs() && !dir.exists()) {
                        val fallback = File(filesDir, "Downloads")
                        fallback.mkdirs()
                        fallback.absolutePath
                    } else {
                        dir.absolutePath
                    }
                }
            }

            "createDocument" -> {
                val rawName = call.argument<String>("fileName") ?: "download.bin"
                val mimeHint = call.argument<String>("mimeType")
                startCreateDocumentPicker(rawName, mimeHint, result)
            }

            "openDocumentWriteStream" -> {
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

            "writeDocumentStreamChunk" -> {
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

            "closeDocumentWriteStream" -> {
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

            "abortDocumentWriteStream" -> {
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

            "pickDocumentTree" -> {
                val write = call.argument<Boolean>("write") ?: true
                startDocumentTreePicker(write, result)
            }

            "checkTreeConflicts" -> {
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
                        val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
                        val folderSeg = sanitizeSingleSegment(folderDirName)
                        val baseDocId = if (folderSeg.isEmpty()) {
                            rootDocId
                        } else {
                            val existingFolder = findChildByName(treeUri, rootDocId, folderSeg)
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
                                val child = findChildByName(treeUri, curDocId, segments[i])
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

            "ensureTreeSubdirectories" -> {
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

            "openTreeFileWriteStream" -> {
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
                            val existingUri = DocumentsContract.buildDocumentUriUsingTree(
                                treeUri,
                                existing.documentId
                            )
                            Pair(existingUri, false)
                        } else {
                            val parentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, parentDocId)
                            val mimeType = resolveSafeCreateMimeType(leafName, null)
                            val created = DocumentsContract.createDocument(
                                contentResolver,
                                parentUri,
                                mimeType,
                                leafName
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

            "listTreeDocuments" -> {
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
                                    )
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

            "openDocumentReadStream" -> {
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

            "readDocumentStreamChunk" -> {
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
                    }
                }
            }

            "closeDocumentReadStream" -> {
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

            "keystoreWrite" -> {
                val account = call.argument<String>("account")?.trim()
                val value = call.argument<String>("value")
                if (account.isNullOrEmpty() || value == null) {
                    result.error("invalid_args", "Missing account or value", null)
                    return
                }
                runIo(result) {
                    keystoreWriteSecret(account, value)
                    true
                }
            }

            "keystoreRead" -> {
                val account = call.argument<String>("account")?.trim()
                if (account.isNullOrEmpty()) {
                    result.error("invalid_args", "Missing account", null)
                    return
                }
                runIo(result) {
                    keystoreReadSecret(account)
                }
            }

            "keystoreDelete" -> {
                val account = call.argument<String>("account")?.trim()
                if (account.isNullOrEmpty()) {
                    result.error("invalid_args", "Missing account", null)
                    return
                }
                runIo(result) {
                    keystoreDeleteSecret(account)
                }
            }

            else -> result.notImplemented()
        }
    }

    private fun startCreateDocumentPicker(
        rawFileName: String,
        mimeHint: String?,
        result: MethodChannel.Result,
    ) {
        if (pendingPickerResult != null) {
            result.error("already_active", "Another storage picker dialog is already open", null)
            return
        }
        val cleanName = sanitizeSingleSegment(rawFileName).ifEmpty { "download.bin" }
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = resolveSafeCreateMimeType(cleanName, mimeHint)
            putExtra(Intent.EXTRA_TITLE, cleanName)
        }
        pendingPickerResult = result
        pendingPickerRequestCode = REQ_CREATE_DOCUMENT
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, REQ_CREATE_DOCUMENT)
        } catch (e: ActivityNotFoundException) {
            pendingPickerResult = null
            pendingPickerRequestCode = 0
            result.error("picker_unavailable", "No document provider available on this device: ${e.message}", null)
        }
    }

    private fun startDocumentTreePicker(write: Boolean, result: MethodChannel.Result) {
        if (pendingPickerResult != null) {
            result.error("already_active", "Another storage picker dialog is already open", null)
            return
        }
        val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or
            Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION or
            Intent.FLAG_GRANT_PREFIX_URI_PERMISSION or
            (if (write) Intent.FLAG_GRANT_WRITE_URI_PERMISSION else 0)
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
            addFlags(flags)
        }
        pendingPickerResult = result
        pendingPickerRequestCode = REQ_OPEN_DOCUMENT_TREE
        pendingTreeWriteGrant = write
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, REQ_OPEN_DOCUMENT_TREE)
        } catch (e: ActivityNotFoundException) {
            pendingPickerResult = null
            pendingPickerRequestCode = 0
            result.error("picker_unavailable", "No folder picker available on this device: ${e.message}", null)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode != REQ_CREATE_DOCUMENT && requestCode != REQ_OPEN_DOCUMENT_TREE) {
            @Suppress("DEPRECATION")
            super.onActivityResult(requestCode, resultCode, data)
            return
        }
        val callback = pendingPickerResult
        pendingPickerResult = null
        pendingPickerRequestCode = 0
        if (callback == null) {
            return
        }
        val uri = data?.data
        if (resultCode != Activity.RESULT_OK || uri == null) {
            callback.success(null)
            return
        }

        if (requestCode == REQ_CREATE_DOCUMENT) {
            runIo(callback) {
                val displayName = queryDocumentDisplayName(uri)
                    ?: uri.lastPathSegment?.substringAfterLast('/')
                    ?: "download.bin"
                mapOf(
                    "uri" to uri.toString(),
                    "displayName" to displayName,
                )
            }
        } else {
            val writeGrant = pendingTreeWriteGrant
            runIo(callback) {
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
    }

    private fun <T> runIo(result: MethodChannel.Result, block: () -> T) {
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

    private fun resolveSafeCreateMimeType(fileName: String, mimeHint: String?): String {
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
                null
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
                null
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
            null
        )?.use { cursor ->
            val idIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
            val nameIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
            val mimeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE)
            while (cursor.moveToNext()) {
                val docId = if (idIdx >= 0 && !cursor.isNull(idIdx)) cursor.getString(idIdx) else continue
                val name = if (nameIdx >= 0 && !cursor.isNull(nameIdx)) cursor.getString(nameIdx) else continue
                if (name == targetName) {
                    val mime = if (mimeIdx >= 0 && !cursor.isNull(mimeIdx)) cursor.getString(mimeIdx) else ""
                    return ChildEntry(docId, name, mime)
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
            dirName
        ) ?: throw IOException("Failed to create directory '$dirName' in selected folder")
        return DocumentsContract.getDocumentId(createdUri)
    }

    private data class SizedChildEntry(
        val docId: String,
        val name: String,
        val isDir: Boolean,
        val sizeBytes: Long,
    )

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
            null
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
                    )
                )
            }
        }
        return out
    }

    private val keystoreLock = Any()

    private fun getOrCreateKeystoreSecretKey(): SecretKey {
        val alias = "com.autonomi.s3nomi.keystore_master_v1"
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getEntry(alias, null) as? KeyStore.SecretKeyEntry
        if (existing != null) {
            return existing.secretKey
        }
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    private fun keystoreWriteSecret(account: String, value: String) {
        synchronized(keystoreLock) {
            val plain = value.toByteArray(Charsets.UTF_8)
            try {
                val key = getOrCreateKeystoreSecretKey()
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, key)
                cipher.updateAAD(account.toByteArray(Charsets.UTF_8))
                val iv = cipher.iv
                if (iv == null || iv.size != 12) {
                    throw IOException("Unexpected AES-GCM IV size from AndroidKeyStore")
                }
                val ciphertext = cipher.doFinal(plain)
                val combined = ByteArray(12 + ciphertext.size)
                System.arraycopy(iv, 0, combined, 0, 12)
                System.arraycopy(ciphertext, 0, combined, 12, ciphertext.size)
                val encoded = Base64.encodeToString(combined, Base64.NO_WRAP)
                val prefs = getSharedPreferences("com.autonomi.s3nomi.keystore_blobs_v1", MODE_PRIVATE)
                if (!prefs.edit().putString(account, encoded).commit()) {
                    throw IOException("Failed committing encrypted secret to private keystore store")
                }
            } finally {
                plain.fill(0)
            }
        }
    }

    private fun keystoreReadSecret(account: String): String? {
        synchronized(keystoreLock) {
            val prefs = getSharedPreferences("com.autonomi.s3nomi.keystore_blobs_v1", MODE_PRIVATE)
            val encoded = prefs.getString(account, null) ?: return null
            return try {
                val combined = Base64.decode(encoded, Base64.NO_WRAP)
                if (combined.size < 28) {
                    prefs.edit().remove(account).commit()
                    return null
                }
                val iv = combined.copyOfRange(0, 12)
                val ciphertext = combined.copyOfRange(12, combined.size)
                val key = getOrCreateKeystoreSecretKey()
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                cipher.updateAAD(account.toByteArray(Charsets.UTF_8))
                val plain = cipher.doFinal(ciphertext)
                try {
                    String(plain, Charsets.UTF_8)
                } finally {
                    plain.fill(0)
                }
            } catch (_: Exception) {
                prefs.edit().remove(account).commit()
                null
            }
        }
    }

    private fun keystoreDeleteSecret(account: String): Boolean {
        synchronized(keystoreLock) {
            val prefs = getSharedPreferences("com.autonomi.s3nomi.keystore_blobs_v1", MODE_PRIVATE)
            val existed = prefs.contains(account)
            prefs.edit().remove(account).commit()
            return existed
        }
    }
}
