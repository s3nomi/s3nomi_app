package com.s3nomi.app

import android.database.Cursor
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.lang.reflect.Proxy
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class SafStorageHandlerTest {
    private lateinit var env: FakeSafPlatformEnv
    private lateinit var handler: SafStorageHandler

    @Before
    fun setUp() {
        env = FakeSafPlatformEnv()
        handler = SafStorageHandler(context = null, env = env)
    }

    @After
    fun tearDown() {
        handler.close()
    }

    @Test
    fun parseSafeRelativeSegmentsRejectsTraversalNullEmptyAndPreservesLeadingSlashNormalization() {
        assertNull(handler.parseSafeRelativeSegments(""))
        assertNull(handler.parseSafeRelativeSegments("   "))
        assertNull(handler.parseSafeRelativeSegments("///"))
        assertNull(handler.parseSafeRelativeSegments("\\\\\\"))
        assertNull(handler.parseSafeRelativeSegments("."))
        assertNull(handler.parseSafeRelativeSegments(".."))
        assertNull(handler.parseSafeRelativeSegments("./secret.txt"))
        assertNull(handler.parseSafeRelativeSegments("../escape.txt"))
        assertNull(handler.parseSafeRelativeSegments("docs/../escape.txt"))
        assertNull(handler.parseSafeRelativeSegments("docs\\..\\escape.txt"))
        assertNull(handler.parseSafeRelativeSegments("docs/ .. /escape.txt"))
        assertNull(handler.parseSafeRelativeSegments("docs/ . /file.txt"))
        assertNull(handler.parseSafeRelativeSegments("docs/   /file.txt"))
        assertNull(handler.parseSafeRelativeSegments("docs/bad\u0000name.txt"))

        assertEquals(
            listOf("docs", "report.pdf"),
            handler.parseSafeRelativeSegments("/docs//report.pdf"),
        )
        assertEquals(
            listOf("team", "2026", "notes.txt"),
            handler.parseSafeRelativeSegments("team\\2026\\notes.txt"),
        )
        assertEquals(
            listOf("folder", "spaced file.bin"),
            handler.parseSafeRelativeSegments("  /folder/spaced file.bin/ "),
        )

        assertEquals("download.bin", handler.sanitizeFileName(".."))
        assertEquals("download.bin", handler.sanitizeFileName("."))
        assertEquals("download.bin", handler.sanitizeFileName("   "))
        assertEquals("a_b_c_d.bin", handler.sanitizeFileName("a/b\\c\u0000d.bin"))

        // Defense-in-depth stripping of C0/C1, ANSI CSI/OSC, bidi, zero-width, and Unicode Tags
        assertEquals(
            "invoice_fdp.exe",
            handler.sanitizeFileName("invoice_\u202efdp.exe"),
        )
        assertEquals(
            "a",
            handler.sanitizeFileName("a\u001b]0;hdr/evil.exe\u0007"),
        )
        assertEquals(
            "report.pdf",
            handler.sanitizeFileName("\u009b31m\u200breport\uDB40\uDC41\u00AD.pdf"),
        )
        assertEquals("download.bin", handler.sanitizeFileName("\u202e\u200b\u001b[31m"))

        assertNull(handler.parseSafeRelativeSegments("docs/\u202e../escape.txt"))
        assertNull(handler.parseSafeRelativeSegments("docs/.\u200b./escape.txt"))
        assertEquals(
            listOf("docs", "invoice_fdp.exe"),
            handler.parseSafeRelativeSegments("docs/invoice_\u202efdp.exe"),
        )
        assertEquals(
            listOf("docs", "safe.txt"),
            handler.parseSafeRelativeSegments("docs/\u001b[31m\uDB40\uDC41safe\u2066.txt"),
        )
    }

    @Test
    fun checkTreeConflictsMemoizesDirectoryQueriesAndPutIfAbsentKeepsFirstDuplicateEntry() {
        val treeStr = "content://saf.test/tree/root"
        env.registerTree(treeStr, rootDocId = "root-doc", displayName = "Root")
        env.addChild("root-doc", docId = "folder-doc", name = "exports", isDir = true)
        env.addChild("folder-doc", docId = "sub-doc", name = "sub", isDir = true)
        env.addChild("sub-doc", docId = "file-a-doc", name = "a.bin", isDir = false)
        // Duplicate displayName inside same directory: putIfAbsent must keep first entry!
        env.addChild("sub-doc", docId = "file-a-dup-doc", name = "a.bin", isDir = true)
        env.addChild("folder-doc", docId = "regular-doc", name = "leaf.txt", isDir = false)

        val treeUri = env.parseUri(treeStr)
        val childrenMap = handler.queryDirectoryChildrenByName(treeUri, "sub-doc")
        assertEquals(1, childrenMap.size)
        assertEquals("file-a-doc", childrenMap["a.bin"]?.documentId)
        assertFalse(childrenMap["a.bin"]!!.isDirectory)

        env.queryCountByParentDocId.clear()

        val result = CapturingResult()
        handler.checkTreeConflicts(
            MethodCall(
                "checkTreeConflicts",
                mapOf(
                    "treeUri" to treeStr,
                    "folderDirName" to "exports",
                    "relPaths" to listOf(
                        "sub/a.bin",
                        "sub/b.bin",
                        "sub/c.bin",
                        "leaf.txt/nested.bin",
                        "fresh/new.bin",
                        "../ignored.bin",
                    ),
                ),
            ),
            result,
        )

        @Suppress("UNCHECKED_CAST")
        val payload = result.awaitSuccess() as Map<String, Any>
        assertEquals(true, payload["folderExists"])
        assertEquals(
            listOf("sub/a.bin", "leaf.txt/nested.bin"),
            payload["conflicts"],
        )

        // directoryCache must query each unique parentDocId at most once per call.
        assertEquals(1, env.queryCountByParentDocId["root-doc"]?.get())
        assertEquals(1, env.queryCountByParentDocId["folder-doc"]?.get())
        assertEquals(1, env.queryCountByParentDocId["sub-doc"]?.get())
    }

    @Test
    fun concurrentTreeConflictChecksSerializeSafelyUnderTreeLock() {
        val treeStr = "content://saf.test/tree/concurrent"
        env.registerTree(treeStr, rootDocId = "c-root", displayName = "Vault")
        env.addChild("c-root", docId = "c-dir", name = "bundle", isDir = true)
        env.addChild("c-dir", docId = "c-file", name = "existing.dat", isDir = false)

        val workers = 8
        val pool = Executors.newFixedThreadPool(workers)
        val startGate = CountDownLatch(1)
        val results = (0 until workers).map { CapturingResult() }
        try {
            for (i in 0 until workers) {
                val res = results[i]
                pool.execute {
                    startGate.await()
                    handler.checkTreeConflicts(
                        MethodCall(
                            "checkTreeConflicts",
                            mapOf(
                                "treeUri" to treeStr,
                                "folderDirName" to "bundle",
                                "relPaths" to listOf("existing.dat", "missing_$i.dat"),
                            ),
                        ),
                        res,
                    )
                }
            }
            startGate.countDown()
            for (res in results) {
                @Suppress("UNCHECKED_CAST")
                val map = res.awaitSuccess() as Map<String, Any>
                assertEquals(true, map["folderExists"])
                assertEquals(listOf("existing.dat"), map["conflicts"])
            }
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun writeStreamLifecycleOpenWriteScrubCloseAndRejectsClosedOrUnknownHandles() {
        val docUriStr = "content://saf.test/doc/new-export.bin"
        env.registerDocument(docUriStr, displayName = "new-export.bin")

        val openRes = CapturingResult()
        handler.openDocumentWriteStream(
            MethodCall("openDocumentWriteStream", mapOf("uri" to docUriStr)),
            openRes,
        )
        val handleId = openRes.awaitSuccess() as Int
        assertEquals(1, handler.openWriteStreamCount())

        val chunk = "encrypted-or-staged-chunk".toByteArray(Charsets.UTF_8)
        val writeRes = CapturingResult()
        handler.writeDocumentStreamChunk(
            MethodCall("writeDocumentStreamChunk", mapOf("handleId" to handleId, "bytes" to chunk)),
            writeRes,
        )
        assertEquals(chunk.size, writeRes.awaitSuccess())
        // Plaintext chunk buffer must be zero-scrubbed after writeDocumentStreamChunk.
        assertTrue(chunk.all { it == 0.toByte() })

        val closeRes = CapturingResult()
        handler.closeDocumentWriteStream(
            MethodCall("closeDocumentWriteStream", mapOf("handleId" to handleId)),
            closeRes,
        )
        assertEquals(true, closeRes.awaitSuccess())
        assertEquals(0, handler.openWriteStreamCount())
        assertArrayEquals(
            "encrypted-or-staged-chunk".toByteArray(Charsets.UTF_8),
            env.readStoredBytes(docUriStr),
        )

        // Writing to or closing a closed/unknown handle must fail cleanly.
        val writeClosedRes = CapturingResult()
        val secondChunk = byteArrayOf(1, 2, 3)
        handler.writeDocumentStreamChunk(
            MethodCall("writeDocumentStreamChunk", mapOf("handleId" to handleId, "bytes" to secondChunk)),
            writeClosedRes,
        )
        assertEquals("invalid_handle", writeClosedRes.awaitError())
        assertTrue(secondChunk.all { it == 0.toByte() })

        val closeAgainRes = CapturingResult()
        handler.closeDocumentWriteStream(
            MethodCall("closeDocumentWriteStream", mapOf("handleId" to handleId)),
            closeAgainRes,
        )
        assertEquals("io_error", closeAgainRes.awaitError())

        val unknownWriteRes = CapturingResult()
        handler.writeDocumentStreamChunk(
            MethodCall("writeDocumentStreamChunk", mapOf("handleId" to 99999, "bytes" to byteArrayOf(9))),
            unknownWriteRes,
        )
        assertEquals("invalid_handle", unknownWriteRes.awaitError())
    }

    @Test
    fun abortDeletesPartialDocumentAndFlushErrorsStillFreeHandle() {
        val partialUriStr = "content://saf.test/doc/partial.bin"
        env.registerDocument(partialUriStr, displayName = "partial.bin")

        val openRes = CapturingResult()
        handler.openDocumentWriteStream(
            MethodCall("openDocumentWriteStream", mapOf("uri" to partialUriStr)),
            openRes,
        )
        val handleId = openRes.awaitSuccess() as Int

        val writeRes = CapturingResult()
        handler.writeDocumentStreamChunk(
            MethodCall("writeDocumentStreamChunk", mapOf("handleId" to handleId, "bytes" to byteArrayOf(4, 5, 6))),
            writeRes,
        )
        assertEquals(3, writeRes.awaitSuccess())

        val abortRes = CapturingResult()
        handler.abortDocumentWriteStream(
            MethodCall("abortDocumentWriteStream", mapOf("handleId" to handleId)),
            abortRes,
        )
        assertEquals(true, abortRes.awaitSuccess())
        assertEquals(0, handler.openWriteStreamCount())
        assertTrue(env.deletedUris.contains(partialUriStr))

        // Open stream whose flush/close throws IOException: handle must still be freed.
        val failFlushUriStr = "content://saf.test/doc/fail-flush.bin"
        env.registerDocument(failFlushUriStr, displayName = "fail-flush.bin")
        env.failFlushUris.add(failFlushUriStr)

        val openFailRes = CapturingResult()
        handler.openDocumentWriteStream(
            MethodCall("openDocumentWriteStream", mapOf("uri" to failFlushUriStr)),
            openFailRes,
        )
        val failHandle = openFailRes.awaitSuccess() as Int
        assertEquals(1, handler.openWriteStreamCount())

        val closeFailRes = CapturingResult()
        handler.closeDocumentWriteStream(
            MethodCall("closeDocumentWriteStream", mapOf("handleId" to failHandle)),
            closeFailRes,
        )
        assertEquals("io_error", closeFailRes.awaitError())
        assertEquals(0, handler.openWriteStreamCount())

        val postErrorWrite = CapturingResult()
        handler.writeDocumentStreamChunk(
            MethodCall("writeDocumentStreamChunk", mapOf("handleId" to failHandle, "bytes" to byteArrayOf(7))),
            postErrorWrite,
        )
        assertEquals("invalid_handle", postErrorWrite.awaitError())
    }

    @Test
    fun treeWriteRollbackDeletesCreatedNewDocOnOpenFailureAndReaperRespectsCreatedNewFlag() {
        val treeStr = "content://saf.test/tree/export"
        env.registerTree(treeStr, rootDocId = "t-root", displayName = "Export")
        env.addChild("t-root", docId = "preexisting-doc", name = "existing.txt", isDir = false)
        env.registerDocument(
            "content://saf.test/tree/export/document/preexisting-doc",
            displayName = "existing.txt",
            initialBytes = "old".toByteArray(),
        )

        // Overwrite == false rejects existing file without opening handle.
        val noOverwriteRes = CapturingResult()
        handler.openTreeFileWriteStream(
            MethodCall(
                "openTreeFileWriteStream",
                mapOf(
                    "treeUri" to treeStr,
                    "folderDirName" to "",
                    "relPath" to "existing.txt",
                    "overwrite" to false,
                ),
            ),
            noOverwriteRes,
        )
        assertEquals("io_error", noOverwriteRes.awaitError())
        assertEquals(0, handler.openWriteStreamCount())

        // Opening OutputStream failing after createDocument deletes newly created document.
        env.failNextOpenOutputStream = true
        val failOpenTreeRes = CapturingResult()
        handler.openTreeFileWriteStream(
            MethodCall(
                "openTreeFileWriteStream",
                mapOf(
                    "treeUri" to treeStr,
                    "folderDirName" to "",
                    "relPath" to "broken.txt",
                    "overwrite" to false,
                ),
            ),
            failOpenTreeRes,
        )
        assertEquals("io_error", failOpenTreeRes.awaitError())
        assertEquals(0, handler.openWriteStreamCount())
        assertTrue(env.deletedUris.any { it.contains("broken.txt") })

        // Reaping idle streams deletes createdNew=true doc, preserves createdNew=false overwrite doc.
        val openOverwriteRes = CapturingResult()
        handler.openTreeFileWriteStream(
            MethodCall(
                "openTreeFileWriteStream",
                mapOf(
                    "treeUri" to treeStr,
                    "folderDirName" to "",
                    "relPath" to "existing.txt",
                    "overwrite" to true,
                ),
            ),
            openOverwriteRes,
        )
        openOverwriteRes.awaitSuccess()

        val newDocUri = "content://saf.test/doc/orphan-new.bin"
        env.registerDocument(newDocUri, displayName = "orphan-new.bin")
        val openNewRes = CapturingResult()
        handler.openDocumentWriteStream(
            MethodCall("openDocumentWriteStream", mapOf("uri" to newDocUri)),
            openNewRes,
        )
        openNewRes.awaitSuccess()
        assertEquals(2, handler.openWriteStreamCount())

        env.clockMs.addAndGet(SafStorageHandler.STALE_STREAM_IDLE_TIMEOUT_MS + 1L)
        val reaped = handler.reapStaleStreams()
        assertEquals(2, reaped)
        assertEquals(0, handler.openWriteStreamCount())
        assertTrue(env.deletedUris.contains(newDocUri))
        assertFalse(
            env.deletedUris.contains("content://saf.test/tree/export/document/preexisting-doc"),
        )
    }

    @Test
    fun readStreamReadsChunksToEofAndRejectsClosedOrInvalidHandles() {
        val readUriStr = "content://saf.test/doc/source.bin"
        val payload = byteArrayOf(10, 20, 30, 40, 50)
        env.registerDocument(readUriStr, displayName = "source.bin", initialBytes = payload)

        val openRes = CapturingResult()
        handler.openDocumentReadStream(
            MethodCall("openDocumentReadStream", mapOf("uri" to readUriStr)),
            openRes,
        )
        val handleId = openRes.awaitSuccess() as Int
        assertEquals(1, handler.openReadStreamCount())

        val chunk1Res = CapturingResult()
        handler.readDocumentStreamChunk(
            MethodCall("readDocumentStreamChunk", mapOf("handleId" to handleId, "maxBytes" to 3)),
            chunk1Res,
        )
        assertArrayEquals(byteArrayOf(10, 20, 30), chunk1Res.awaitSuccess() as ByteArray)

        val chunk2Res = CapturingResult()
        handler.readDocumentStreamChunk(
            MethodCall("readDocumentStreamChunk", mapOf("handleId" to handleId, "maxBytes" to 3)),
            chunk2Res,
        )
        assertArrayEquals(byteArrayOf(40, 50), chunk2Res.awaitSuccess() as ByteArray)

        val eofRes = CapturingResult()
        handler.readDocumentStreamChunk(
            MethodCall("readDocumentStreamChunk", mapOf("handleId" to handleId, "maxBytes" to 3)),
            eofRes,
        )
        assertNull(eofRes.awaitSuccess())

        val closeRes = CapturingResult()
        handler.closeDocumentReadStream(
            MethodCall("closeDocumentReadStream", mapOf("handleId" to handleId)),
            closeRes,
        )
        assertEquals(true, closeRes.awaitSuccess())
        assertEquals(0, handler.openReadStreamCount())

        val readAfterClose = CapturingResult()
        handler.readDocumentStreamChunk(
            MethodCall("readDocumentStreamChunk", mapOf("handleId" to handleId, "maxBytes" to 3)),
            readAfterClose,
        )
        assertEquals("invalid_handle", readAfterClose.awaitError())
    }

    private class CapturingResult : MethodChannel.Result {
        private val latch = CountDownLatch(1)
        private var successValue: Any? = null
        private var hasSuccess = false
        private var errorCode: String? = null
        private var errorMessage: String? = null
        private var notImplemented = false

        override fun success(result: Any?) {
            successValue = result
            hasSuccess = true
            latch.countDown()
        }

        override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) {
            this.errorCode = errorCode
            this.errorMessage = errorMessage
            latch.countDown()
        }

        override fun notImplemented() {
            notImplemented = true
            latch.countDown()
        }

        fun awaitSuccess(): Any? {
            assertTrue("Timed out awaiting success", latch.await(5, TimeUnit.SECONDS))
            assertNull("Unexpected error $errorCode: $errorMessage", errorCode)
            assertFalse("Unexpected notImplemented", notImplemented)
            assertTrue("Expected success callback", hasSuccess)
            return successValue
        }

        fun awaitError(): String {
            assertTrue("Timed out awaiting error", latch.await(5, TimeUnit.SECONDS))
            assertFalse("Expected error but got success: $successValue", hasSuccess)
            return checkNotNull(errorCode)
        }
    }

    private class FakeSafPlatformEnv : SafPlatformEnv {
        val clockMs = AtomicLong(1_000L)
        val deletedUris = mutableSetOf<String>()
        val failFlushUris = mutableSetOf<String>()
        val queryCountByParentDocId = mutableMapOf<String, AtomicInteger>()
        var failNextOpenOutputStream = false

        private val treeRoots = mutableMapOf<String, Pair<String, String>>()
        private val childrenByParent = mutableMapOf<String, MutableList<FakeChild>>()
        private val docBytes = mutableMapOf<String, ByteArray>()
        private val docDisplayNames = mutableMapOf<String, String>()
        private var nextCreatedId = 1

        data class FakeChild(val docId: String, val name: String, val isDir: Boolean)

        fun registerTree(treeStr: String, rootDocId: String, displayName: String) {
            treeRoots[treeStr] = Pair(rootDocId, displayName)
            childrenByParent.getOrPut(rootDocId) { mutableListOf() }
        }

        fun addChild(parentDocId: String, docId: String, name: String, isDir: Boolean) {
            childrenByParent.getOrPut(parentDocId) { mutableListOf() }
                .add(FakeChild(docId, name, isDir))
        }

        fun registerDocument(uriStr: String, displayName: String, initialBytes: ByteArray = ByteArray(0)) {
            docBytes[uriStr] = initialBytes
            docDisplayNames[uriStr] = displayName
        }

        fun readStoredBytes(uriStr: String): ByteArray = docBytes[uriStr] ?: ByteArray(0)

        override fun elapsedRealtimeMs(): Long = clockMs.get()

        override fun postToMain(runnable: Runnable) {
            runnable.run()
        }

        override fun postDelayedToMain(runnable: Runnable, delayMs: Long) {}

        override fun removeMainCallbacks(runnable: Runnable) {}

        override fun fromPlatformUri(uri: android.net.Uri): SafUri = SafUri(uri.toString(), uri)

        override fun parseUri(uriStr: String): SafUri = SafUri(uriStr)

        override fun uriToString(uri: SafUri): String = uri.raw

        override fun uriLastPathSegment(uri: SafUri): String? =
            uri.raw.trimEnd('/').substringAfterLast('/', "").ifEmpty { null }

        override fun getTreeDocumentId(treeUri: SafUri): String {
            return treeRoots[treeUri.raw]?.first ?: "root"
        }

        override fun buildDocumentUriUsingTree(treeUri: SafUri, documentId: String): SafUri {
            return parseUri("${treeUri.raw}/document/$documentId")
        }

        override fun buildChildDocumentsUriUsingTree(treeUri: SafUri, parentDocId: String): SafUri {
            return parseUri("${treeUri.raw}/children/$parentDocId")
        }

        override fun getDocumentId(documentUri: SafUri): String {
            return documentUri.raw.substringAfterLast('/')
        }

        override fun createDocument(parentUri: SafUri, mimeType: String, displayName: String): SafUri {
            val parentRaw = parentUri.raw
            val parentDocId = parentRaw.substringAfterLast('/')
            val docId = "created-${nextCreatedId++}-$displayName"
            val createdStr = "$parentRaw/created/$docId"
            val isDir = mimeType == DocumentsContract.Document.MIME_TYPE_DIR
            addChild(parentDocId, docId, displayName, isDir)
            docBytes[createdStr] = ByteArray(0)
            docDisplayNames[createdStr] = displayName
            return parseUri(createdStr)
        }

        override fun deleteDocument(uri: SafUri): Boolean {
            val s = uri.raw
            deletedUris.add(s)
            docBytes.remove(s)
            return true
        }

        override fun openInputStream(uri: SafUri): InputStream? {
            val bytes = docBytes[uri.raw] ?: return null
            return ByteArrayInputStream(bytes)
        }

        override fun openOutputStream(uri: SafUri, mode: String?): OutputStream? {
            if (failNextOpenOutputStream) {
                failNextOpenOutputStream = false
                throw IOException("Simulated provider output stream failure")
            }
            val uriStr = uri.raw
            val buffer = ByteArrayOutputStream()
            return object : OutputStream() {
                override fun write(b: Int) {
                    buffer.write(b)
                }

                override fun write(b: ByteArray, off: Int, len: Int) {
                    buffer.write(b, off, len)
                }

                override fun flush() {
                    if (failFlushUris.contains(uriStr)) {
                        throw IOException("Simulated flush failure")
                    }
                    docBytes[uriStr] = buffer.toByteArray()
                }

                override fun close() {
                    docBytes[uriStr] = buffer.toByteArray()
                }
            }
        }

        override fun query(uri: SafUri, projection: Array<String>): Cursor? {
            val uriStr = uri.raw
            if (uriStr.contains("/children/")) {
                val parentDocId = uriStr.substringAfterLast("/children/")
                queryCountByParentDocId.getOrPut(parentDocId) { AtomicInteger(0) }.incrementAndGet()
                val children = childrenByParent[parentDocId].orEmpty()
                val rows = children.map { child ->
                    arrayOf<Any?>(
                        child.docId,
                        child.name,
                        if (child.isDir) DocumentsContract.Document.MIME_TYPE_DIR else "application/octet-stream",
                        0L,
                    )
                }
                return createCursor(
                    arrayOf(
                        DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                        DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                        DocumentsContract.Document.COLUMN_MIME_TYPE,
                        DocumentsContract.Document.COLUMN_SIZE,
                    ),
                    rows,
                )
            }
            val name = docDisplayNames[uriStr] ?: return null
            return createCursor(
                arrayOf(OpenableColumns.DISPLAY_NAME, DocumentsContract.Document.COLUMN_DISPLAY_NAME),
                listOf(arrayOf<Any?>(name, name)),
            )
        }

        override fun takePersistableUriPermission(uri: SafUri, modeFlags: Int) {}

        override fun getMimeTypeFromExtension(ext: String): String? = null

        override fun getExtensionFromMimeType(mimeType: String): String? = null

        override fun getAppDownloadsDirPath(): String = "/tmp/s3nomi-test-downloads"

        private fun createCursor(columns: Array<String>, rows: List<Array<Any?>>): Cursor {
            var pos = -1
            var closed = false
            return Proxy.newProxyInstance(
                Cursor::class.java.classLoader,
                arrayOf(Cursor::class.java),
            ) { proxy, method, args ->
                when (method.name) {
                    "getCount" -> rows.size
                    "getPosition" -> pos
                    "moveToFirst" -> {
                        if (rows.isEmpty()) false else { pos = 0; true }
                    }
                    "moveToNext" -> {
                        if (pos + 1 < rows.size) { pos++; true } else { pos = rows.size; false }
                    }
                    "getColumnIndex" -> columns.indexOf(args[0] as String)
                    "isNull" -> rows[pos][args[0] as Int] == null
                    "getString" -> rows[pos][args[0] as Int]?.toString()
                    "getLong" -> (rows[pos][args[0] as Int] as Number?)?.toLong() ?: 0L
                    "getInt" -> (rows[pos][args[0] as Int] as Number?)?.toInt() ?: 0
                    "isClosed" -> closed
                    "close" -> {
                        closed = true
                        null
                    }
                    "toString" -> "FakeSafCursor(count=${rows.size})"
                    "hashCode" -> System.identityHashCode(proxy)
                    "equals" -> proxy === args?.getOrNull(0)
                    else -> throw UnsupportedOperationException("Unexpected Cursor.${method.name}")
                }
            } as Cursor
        }
    }
}
