package com.s3nomi.app

import android.Manifest
import android.app.Activity
import android.app.PendingIntent
import android.content.ContentResolver
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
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
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

class ApkUpdateInstallerTest {
    private lateinit var tempRoot: Path
    private lateinit var noBackupDir: File
    private lateinit var outsideDir: File
    private lateinit var env: FakeApkInstallerPlatformEnv
    private lateinit var installer: ApkUpdateInstaller
    private val statusEvents = mutableListOf<Map<String, Any?>>()

    @Before
    fun setUp() {
        tempRoot = Files.createTempDirectory("s3nomi-apk-installer-test-")
        noBackupDir = tempRoot.resolve("no_backup").toFile().apply { mkdirs() }
        outsideDir = tempRoot.resolve("outside").toFile().apply { mkdirs() }
        env = FakeApkInstallerPlatformEnv(noBackupDir = noBackupDir)
        installer = ApkUpdateInstaller(env = env)
        statusEvents.clear()
        installer.setStatusSink { payload -> statusEvents.add(payload) }
    }

    @After
    fun tearDown() {
        installer.close()
        deleteRecursivelyNoFollow(tempRoot)
    }

    @Test
    fun getApkUpdateStagingDirCreatesOwnerOnlyPrivateNoBackupSubdirectory() {
        val outsideTarget = File(outsideDir, "trap_dir").apply { mkdirs() }
        val outsideSentinel = File(outsideTarget, "keep.txt").apply { writeText("do-not-touch") }
        val preExistingLink = File(noBackupDir, ApkUpdateInstaller.STAGING_DIR_NAME)
        Files.createSymbolicLink(preExistingLink.toPath(), outsideTarget.toPath())

        val result = RecordingResult()
        installer.getApkUpdateStagingDir(result)
        val stagingPath = result.awaitSuccess() as String

        val stagingFile = File(stagingPath)
        assertEquals(
            File(noBackupDir, ApkUpdateInstaller.STAGING_DIR_NAME).canonicalPath,
            stagingPath,
        )
        assertTrue(stagingFile.isDirectory)
        assertFalse(Files.isSymbolicLink(stagingFile.toPath()))
        assertTrue("Outside symlink target file must remain untouched", outsideSentinel.isFile)

        val perms = Files.getPosixFilePermissions(stagingFile.toPath())
        assertEquals(
            setOf(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.OWNER_EXECUTE,
            ),
            perms,
        )
    }

    @Test
    fun constructsActivityHandlersBeforeBaseContextIsAttachedAndResolvesAfterAttach() {
        val tempFilesDir = tempRoot.resolve("files").toFile().apply { mkdirs() }
        val tempExternalDownloadsDir = tempRoot.resolve("ext_downloads").toFile().apply { mkdirs() }
        val fakeAppContext = object : ContextWrapper(null) {
            override fun getApplicationContext(): Context = this

            override fun getPackageName(): String = "com.s3nomi.app"

            override fun getNoBackupFilesDir(): File = noBackupDir

            override fun getPackageManager(): PackageManager? = null
        }
        val unattachedActivity = object : Activity() {
            var attached = false

            private fun requireAttached() {
                if (!attached) {
                    throw NullPointerException("Activity base context not attached yet")
                }
            }

            override fun getApplicationContext(): Context {
                requireAttached()
                return fakeAppContext
            }

            override fun getPackageName(): String {
                requireAttached()
                return "com.s3nomi.app"
            }

            override fun getContentResolver(): ContentResolver? {
                requireAttached()
                return null
            }

            override fun getFilesDir(): File {
                requireAttached()
                return tempFilesDir
            }

            override fun getNoBackupFilesDir(): File {
                requireAttached()
                return noBackupDir
            }

            override fun getExternalFilesDir(type: String?): File {
                requireAttached()
                return tempExternalDownloadsDir
            }

            override fun getPackageManager(): PackageManager? {
                requireAttached()
                return null
            }

            override fun getSystemService(name: String): Any? {
                requireAttached()
                return null
            }

            override fun checkSelfPermission(permission: String): Int {
                requireAttached()
                return PackageManager.PERMISSION_DENIED
            }
        }

        var permissionRequested = false
        val activityApkInstaller = ApkUpdateInstaller(unattachedActivity)
        val activitySafHandler = SafStorageHandler(unattachedActivity)
        val activityKeepalive = TransferKeepaliveBridge(unattachedActivity)
        val activityQrHandler = QrCameraHandler.forActivity(
            unattachedActivity,
            { permissionRequested = true },
        )
        val earlyTeardownInstaller = ApkUpdateInstaller(unattachedActivity)
        try {
            // Closing before attachBaseContext drops initialContext without retaining the Activity.
            earlyTeardownInstaller.close()
            var detachedThrew = false
            try {
                earlyTeardownInstaller.ensureStagingDirInternal()
            } catch (_: IllegalStateException) {
                detachedThrew = true
            }
            assertTrue(
                "Expected IllegalStateException after pre-attach close dropped Activity context",
                detachedThrew,
            )

            unattachedActivity.attached = true
            val stagingDir = activityApkInstaller.ensureStagingDirInternal()
            assertEquals(
                File(noBackupDir, ApkUpdateInstaller.STAGING_DIR_NAME).canonicalPath,
                stagingDir.canonicalPath,
            )
            assertTrue(stagingDir.isDirectory)

            val safDownloadsPath = activitySafHandler.env.getAppDownloadsDirPath()
            assertEquals(tempExternalDownloadsDir.absolutePath, safDownloadsPath)
            assertTrue(safDownloadsPath.isNotEmpty())

            val qrResult = RecordingResult()
            activityQrHandler.handleMethodCall(
                MethodCall(QrCameraHandler.METHOD_START_QR_SCAN_SESSION, null),
                qrResult,
            )
            assertTrue("Expected camera permission request after attach", permissionRequested)
            assertFalse(activityKeepalive.release(null))

            // Detaching the Activity leaves the cached non-Activity applicationContext usable.
            activityApkInstaller.close()
            unattachedActivity.attached = false
            val stagingAfterDetach = activityApkInstaller.ensureStagingDirInternal()
            assertEquals(stagingDir.canonicalPath, stagingAfterDetach.canonicalPath)
        } finally {
            earlyTeardownInstaller.close()
            activityKeepalive.releaseAll()
            activityQrHandler.close()
            activitySafHandler.close()
            activityApkInstaller.close()
        }
    }

    @Test
    fun rejectsApkPathsOutsideStagingDirectoryTraversalSymlinksAndNonApkExtensions() {
        val stagingDir = installer.ensureStagingDirInternal()
        val payload = ByteArray(1024) { (it and 0xFF).toByte() }
        val sha256 = sha256Hex(payload)

        val insideValidApk = File(stagingDir, "valid-release.apk").apply { writeBytes(payload) }
        val subDir = File(stagingDir, "nested").apply { mkdirs() }
        val outsideApk = File(outsideDir, "external.apk").apply { writeBytes(payload) }
        val nonApkExt = File(stagingDir, "release.apk.part").apply { writeBytes(payload) }
        val bareDotApk = File(stagingDir, ".apk").apply { writeBytes(payload) }
        val dirNamedApk = File(stagingDir, "folder.apk").apply { mkdirs() }

        val symlinkToOutside = File(stagingDir, "outside-link.apk")
        Files.createSymbolicLink(symlinkToOutside.toPath(), outsideApk.toPath())

        val symlinkToInside = File(stagingDir, "inside-link.apk")
        Files.createSymbolicLink(symlinkToInside.toPath(), insideValidApk.toPath())

        val symlinkSubdir = File(stagingDir, "symlink-subdir")
        Files.createSymbolicLink(symlinkSubdir.toPath(), subDir.toPath())
        val realInSubdir = File(subDir, "nested-real.apk").apply { writeBytes(payload) }

        val outsideLinkToStaging = File(outsideDir, "staging-alias")
        Files.createSymbolicLink(outsideLinkToStaging.toPath(), stagingDir.toPath())

        val invalidPaths = listOf(
            "",
            "   ",
            "relative/update.apk",
            "${stagingDir.path}/bad\u0000name.apk",
            outsideApk.absolutePath,
            "${stagingDir.path}/../outside/external.apk",
            "${stagingDir.path}/nested/../valid-release.apk",
            "${stagingDir.path}/./valid-release.apk",
            nonApkExt.absolutePath,
            bareDotApk.absolutePath,
            dirNamedApk.absolutePath,
            symlinkToOutside.absolutePath,
            symlinkToInside.absolutePath,
            File(symlinkSubdir, realInSubdir.name).absolutePath,
            File(outsideLinkToStaging, insideValidApk.name).absolutePath,
        )

        for (candidate in invalidPaths) {
            val res = RecordingResult()
            installer.installVerifiedStagedApk(
                apkPath = candidate,
                expectedSize = payload.size.toLong(),
                expectedSha256Hex = sha256,
                result = res,
            )
            assertEquals(
                "Expected invalid_apk_path for candidate: $candidate",
                "invalid_apk_path",
                res.awaitError(),
            )
        }

        assertEquals(0, env.createdSessions.size)
        assertTrue("External file outside staging root must never be deleted", outsideApk.isFile)
        assertTrue("Valid staged file must remain untouched when only symlink/traversal rejected", insideValidApk.isFile)
    }

    @Test
    fun failsClosedWhenInstallPackagesPermissionOmittedFromManifestOrDeniedBySystem() {
        val stagingDir = installer.ensureStagingDirInternal()
        val payload = ByteArray(512) { 0x42 }
        val stagedApk = File(stagingDir, "s3nomi-update.apk").apply { writeBytes(payload) }
        val sha256 = sha256Hex(payload)

        // Store build (REQUEST_INSTALL_PACKAGES omitted from manifest): fails closed even on API 25
        // and even if osCanRequestPackageInstalls were true.
        env.sdkIntValue = Build.VERSION_CODES.N_MR1
        env.declaredPermissions = setOf(Manifest.permission.INTERNET)
        env.osCanInstall = true
        assertFalse(installer.canRequestPackageInstalls())

        var settingsLaunched = false
        val storeSettingsRes = RecordingResult()
        installer.openManageUnknownAppSources(storeSettingsRes) { settingsLaunched = true }
        assertEquals(false, storeSettingsRes.awaitSuccess())
        assertFalse(settingsLaunched)

        val storeInstallRes = RecordingResult()
        installer.installVerifiedStagedApk(
            apkPath = stagedApk.canonicalPath,
            expectedSize = payload.size.toLong(),
            expectedSha256Hex = sha256,
            result = storeInstallRes,
        )
        assertEquals("install_permission_required", storeInstallRes.awaitError())
        assertEquals(0, env.createdSessions.size)

        // Sideload build on API 25 with REQUEST_INSTALL_PACKAGES declared: allowed without API 26 gate.
        env.declaredPermissions = setOf(
            Manifest.permission.INTERNET,
            Manifest.permission.REQUEST_INSTALL_PACKAGES,
        )
        assertTrue(installer.canRequestPackageInstalls())

        // Sideload build on API 34 when user has not yet enabled Unknown App Sources: fails closed.
        env.sdkIntValue = 34
        env.osCanInstall = false
        assertFalse(installer.canRequestPackageInstalls())

        val deniedInstallRes = RecordingResult()
        installer.installVerifiedStagedApk(
            apkPath = stagedApk.canonicalPath,
            expectedSize = payload.size.toLong(),
            expectedSha256Hex = sha256,
            result = deniedInstallRes,
        )
        assertEquals("install_permission_required", deniedInstallRes.awaitError())
        assertEquals(0, env.createdSessions.size)
    }

    @Test
    fun openManageUnknownAppSourcesEnforcesSingleFlightReturnsUpdatedPermissionAndCancelsOnTeardown() {
        env.sdkIntValue = 34
        env.osCanInstall = false

        var launchCount = 0
        val first = RecordingResult()
        installer.openManageUnknownAppSources(first) { launchCount++ }
        assertEquals(1, launchCount)

        val duplicate = RecordingResult()
        installer.openManageUnknownAppSources(duplicate) { launchCount++ }
        assertEquals("already_active", duplicate.awaitError())
        assertEquals(1, launchCount)

        env.osCanInstall = true
        installer.completeManageUnknownAppSources()
        assertEquals(true, first.awaitSuccess())

        // Second round cancelled by engine detach.
        val detachedResult = RecordingResult()
        installer.openManageUnknownAppSources(detachedResult) { launchCount++ }
        assertEquals(2, launchCount)
        installer.cleanupOnEngineDetach()
        assertEquals("cancelled", detachedResult.awaitError())
    }

    @Test
    fun rejectsInvalidArchiveMismatchedPackageNameAndVersionCodeDowngradeBeforeOpeningSession() {
        val stagingDir = installer.ensureStagingDirInternal()
        val payload = ByteArray(2048) { (it * 7).toByte() }
        val sha256 = sha256Hex(payload)
        env.installedVersion = 105L

        // 1. Corrupt / non-APK archive (getPackageArchiveInfo == null)
        val corruptApk = File(stagingDir, "corrupt.apk").apply { writeBytes(payload) }
        env.archiveInspector = { null }
        val corruptRes = RecordingResult()
        installer.installVerifiedStagedApk(
            apkPath = corruptApk.canonicalPath,
            expectedSize = payload.size.toLong(),
            expectedSha256Hex = sha256,
            result = corruptRes,
        )
        assertEquals("invalid_apk_archive", corruptRes.awaitError())
        assertFalse("Rejected corrupt archive should be cleaned up", corruptApk.exists())
        assertEquals(0, env.createdSessions.size)

        // 2. Package name mismatch
        val wrongPkgApk = File(stagingDir, "wrong-pkg.apk").apply { writeBytes(payload) }
        env.archiveInspector = { ApkArchiveMetadata(packageName = "com.evil.other", versionCode = 200L) }
        val wrongPkgRes = RecordingResult()
        installer.installVerifiedStagedApk(
            apkPath = wrongPkgApk.canonicalPath,
            expectedSize = payload.size.toLong(),
            expectedSha256Hex = sha256,
            result = wrongPkgRes,
        )
        assertEquals("package_mismatch", wrongPkgRes.awaitError())
        assertFalse("Mismatched package archive should be cleaned up", wrongPkgApk.exists())
        assertEquals(0, env.createdSessions.size)

        // 3. Version downgrade (archive versionCode 104 < installed 105)
        val downgradeApk = File(stagingDir, "downgrade.apk").apply { writeBytes(payload) }
        env.archiveInspector = { ApkArchiveMetadata(packageName = "com.s3nomi.app", versionCode = 104L) }
        val downgradeRes = RecordingResult()
        installer.installVerifiedStagedApk(
            apkPath = downgradeApk.canonicalPath,
            expectedSize = payload.size.toLong(),
            expectedSha256Hex = sha256,
            result = downgradeRes,
        )
        assertEquals("version_downgrade_rejected", downgradeRes.awaitError())
        assertFalse("Downgraded APK should be cleaned up", downgradeApk.exists())
        assertEquals(0, env.createdSessions.size)

        // 4. Missing installed package version info fails closed
        val unknownInstalledApk = File(stagingDir, "unknown-installed.apk").apply { writeBytes(payload) }
        env.installedVersion = null
        env.archiveInspector = { ApkArchiveMetadata(packageName = "com.s3nomi.app", versionCode = 200L) }
        val unknownInstalledRes = RecordingResult()
        installer.installVerifiedStagedApk(
            apkPath = unknownInstalledApk.canonicalPath,
            expectedSize = payload.size.toLong(),
            expectedSha256Hex = sha256,
            result = unknownInstalledRes,
        )
        assertEquals("version_downgrade_rejected", unknownInstalledRes.awaitError())
        assertFalse(unknownInstalledApk.exists())
        assertEquals(0, env.createdSessions.size)
    }

    @Test
    fun abandonsSessionDeletesStagedApkAndNeverCommitsOnStreamedSha256Mismatch() {
        val stagingDir = installer.ensureStagingDirInternal()
        // 150 KiB spans 3 x 64 KiB streaming chunks.
        val expectedBytes = ByteArray(150 * 1024) { (it * 31 + 3).toByte() }
        val expectedSha = sha256Hex(expectedBytes)
        val tamperedBytes = expectedBytes.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 0x01).toByte() }
        val stagedApk = File(stagingDir, "tampered.apk").apply { writeBytes(tamperedBytes) }

        val res = RecordingResult()
        installer.installVerifiedStagedApk(
            apkPath = stagedApk.canonicalPath,
            expectedSize = expectedBytes.size.toLong(),
            expectedSha256Hex = expectedSha,
            result = res,
        )

        assertEquals("apk_digest_mismatch", res.awaitError())
        assertFalse("Tampered staged APK must be deleted immediately", stagedApk.exists())
        assertEquals(1, env.createdSessions.size)
        val session = env.createdSessions.single()
        assertTrue("Session must be abandoned on SHA-256 mismatch", session.abandoned)
        assertFalse("Session must never fsync on SHA-256 mismatch", session.fsyncCalled)
        assertFalse("Session must never commit on SHA-256 mismatch", session.committed)
    }

    @Test
    fun abandonsSessionDeletesStagedApkAndNeverCommitsOnShorterOrLongerByteLengthMismatch() {
        val stagingDir = installer.ensureStagingDirInternal()
        val expectedBytes = ByteArray(90 * 1024) { (it + 11).toByte() }
        val expectedSha = sha256Hex(expectedBytes)

        // Case 1: Truncated file on disk (shorter than expectedSize)
        val shorterBytes = expectedBytes.copyOf(expectedBytes.size - 17)
        val shorterApk = File(stagingDir, "truncated.apk").apply { writeBytes(shorterBytes) }
        val shortRes = RecordingResult()
        installer.installVerifiedStagedApk(
            apkPath = shorterApk.canonicalPath,
            expectedSize = expectedBytes.size.toLong(),
            expectedSha256Hex = expectedSha,
            result = shortRes,
        )
        assertEquals("apk_digest_mismatch", shortRes.awaitError())
        assertFalse(shorterApk.exists())
        val shortSession = env.createdSessions[0]
        assertTrue(shortSession.abandoned)
        assertFalse(shortSession.committed)

        // Case 2: Trailing bytes appended on disk (longer than expectedSize)
        val longerBytes = expectedBytes + ByteArray(4096) { 0x7F }
        val longerApk = File(stagingDir, "oversized.apk").apply { writeBytes(longerBytes) }
        val longRes = RecordingResult()
        installer.installVerifiedStagedApk(
            apkPath = longerApk.canonicalPath,
            expectedSize = expectedBytes.size.toLong(),
            expectedSha256Hex = expectedSha,
            result = longRes,
        )
        assertEquals("apk_digest_mismatch", longRes.awaitError())
        assertFalse(longerApk.exists())
        val longSession = env.createdSessions[1]
        assertTrue(longSession.abandoned)
        assertFalse(longSession.fsyncCalled)
        assertFalse(longSession.committed)
        assertTrue(
            "Must never write past pre-allocated expectedSize into session stream",
            longSession.writtenBytes.size <= expectedBytes.size,
        )
    }

    @Test
    fun streamsVerifiedMultiChunkApkFsyncsCommitsLaunchesPromptAndCleansUpOnPostPromptUserCancel() {
        env.sdkIntValue = 34
        env.installedVersion = 100L
        env.archiveInspector = { ApkArchiveMetadata(packageName = "com.s3nomi.app", versionCode = 101L) }

        val stagingDir = installer.ensureStagingDirInternal()
        val apkBytes = ByteArray(150 * 1024) { ((it * 17) and 0xFF).toByte() }
        val apkSha256 = sha256Hex(apkBytes).uppercase()
        val stagedApk = File(stagingDir, "s3nomi-1.2.0.APK").apply { writeBytes(apkBytes) }

        // Pass expectedSize as a 32-bit Int inside MethodCall to exercise Flutter StandardMessageCodec Number widening.
        val call = MethodCall(
            "installVerifiedStagedApk",
            mapOf(
                "apkPath" to stagedApk.canonicalPath,
                "expectedSize" to apkBytes.size,
                "expectedSha256Hex" to apkSha256,
            ),
        )
        val res = RecordingResult()
        installer.installVerifiedStagedApk(call, res)

        val session = env.awaitSessionCommitted()
        val spec = checkNotNull(env.lastSessionSpec)
        assertEquals(PackageInstaller.SessionParams.MODE_FULL_INSTALL, spec.mode)
        assertEquals("com.s3nomi.app", spec.appPackageName)
        assertEquals(apkBytes.size.toLong(), spec.sizeBytes)
        assertTrue(spec.requireUserActionRequired)
        assertEquals(ApkInstallStatusReceiver::class.java.name, spec.receiverClassName)
        assertEquals("com.s3nomi.app", spec.receiverPackageName)
        assertEquals(
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
            spec.pendingIntentFlags,
        )

        assertEquals("base.apk", session.openedWriteName)
        assertEquals(apkBytes.size.toLong(), session.openedWriteLength)
        assertArrayEquals(apkBytes, session.writtenBytes)
        assertTrue("fsync must occur before OutputStream.close()", session.fsyncBeforeStreamClose)
        assertTrue("OutputStream.close() must occur before session.commit()", session.streamClosedBeforeCommit)
        assertTrue(session.committed)
        assertTrue(session.closed)
        assertFalse(session.abandoned)
        assertFalse("MethodChannel.Result must wait for PackageInstaller callback", res.isCompleted())

        // Unrelated sessionId broadcast must be ignored completely.
        ApkUpdateInstaller.dispatchInstallStatusBroadcast(
            sessionId = session.sessionId + 999,
            status = PackageInstaller.STATUS_FAILURE_ABORTED,
            statusMessage = "Wrong session",
            confirmationPrompt = null,
        )
        assertFalse(res.isCompleted())
        assertTrue(stagedApk.isFile)

        // System requests explicit user confirmation (STATUS_PENDING_USER_ACTION).
        val confirmToken = "confirm-intent-session-${session.sessionId}"
        ApkUpdateInstaller.dispatchInstallStatusBroadcast(
            sessionId = session.sessionId,
            status = PackageInstaller.STATUS_PENDING_USER_ACTION,
            statusMessage = null,
            confirmationPrompt = confirmToken,
        )

        @Suppress("UNCHECKED_CAST")
        val promptReply = res.awaitSuccess() as Map<String, Any>
        assertEquals("prompt_launched", promptReply["status"])
        assertEquals(session.sessionId, promptReply["sessionId"])
        assertEquals(listOf<Any>(confirmToken), env.launchedPrompts)
        assertEquals("Commit timeout must be disarmed once prompt launches", 0, env.scheduledDelayedTasks.size)

        // User taps Cancel on the Android system installer dialog -> post-prompt STATUS_FAILURE_ABORTED.
        ApkUpdateInstaller.dispatchInstallStatusBroadcast(
            sessionId = session.sessionId,
            status = PackageInstaller.STATUS_FAILURE_ABORTED,
            statusMessage = "User aborted install of /data/user/0/com.s3nomi.app/no_backup/s3nomi_apk_updates/s3nomi-1.2.0.APK",
            confirmationPrompt = null,
        )

        assertFalse("Staged APK must be deleted when user cancels prompt", stagedApk.exists())
        assertEquals(1, statusEvents.size)
        val cancelEvent = statusEvents.single()
        assertEquals("cancelled", cancelEvent["status"])
        assertEquals(session.sessionId, cancelEvent["sessionId"])
        val cancelMsg = cancelEvent["message"] as String
        assertFalse("Internal /data/user/0 path must be redacted", cancelMsg.contains("/data/user/0"))
        assertTrue(cancelMsg.contains("<app-private-path>"))
    }

    @Test
    fun resolvesInstalledOnSuccessRejectsConcurrentInstallsAndFailsClosedOnCommitTimeout() {
        env.sdkIntValue = 29
        val stagingDir = installer.ensureStagingDirInternal()
        val apkBytes = ByteArray(4096) { (it and 0x7F).toByte() }
        val sha256 = sha256Hex(apkBytes)

        // First install commits and awaits broadcast; also verify API < 31 PendingIntent flags omit FLAG_MUTABLE.
        val firstApk = File(stagingDir, "update-one.apk").apply { writeBytes(apkBytes) }
        val firstRes = RecordingResult()
        installer.installVerifiedStagedApk(
            apkPath = firstApk.canonicalPath,
            expectedSize = apkBytes.size.toLong(),
            expectedSha256Hex = sha256,
            result = firstRes,
        )
        val firstSession = env.awaitSessionCommitted(expectedCount = 1)
        val api29Spec = checkNotNull(env.lastSessionSpec)
        assertFalse(api29Spec.requireUserActionRequired)
        assertEquals(PendingIntent.FLAG_UPDATE_CURRENT, api29Spec.pendingIntentFlags)

        // Concurrent install attempt must be rejected with install_in_progress without touching first session.
        val secondApk = File(stagingDir, "update-two.apk").apply { writeBytes(apkBytes) }
        val concurrentRes = RecordingResult()
        installer.installVerifiedStagedApk(
            apkPath = secondApk.canonicalPath,
            expectedSize = apkBytes.size.toLong(),
            expectedSha256Hex = sha256,
            result = concurrentRes,
        )
        assertEquals("install_in_progress", concurrentRes.awaitError())
        assertTrue("Second staged file must not be touched when rejected as concurrent", secondApk.isFile)

        // Fire the 30_000 ms post-commit timeout on first session.
        assertEquals(1, env.scheduledDelayedTasks.size)
        val (timeoutTask, delayMs) = env.scheduledDelayedTasks.removeAt(0)
        assertEquals(ApkUpdateInstaller.INSTALL_COMMIT_TIMEOUT_MS, delayMs)
        timeoutTask.run()

        assertEquals("install_timeout", firstRes.awaitError())
        assertFalse("Timed-out staged APK must be cleaned up", firstApk.exists())
        assertTrue(env.abandonedSessionIds.contains(firstSession.sessionId))

        // After timeout cleanup, a subsequent install succeeds cleanly on STATUS_SUCCESS.
        val retryRes = RecordingResult()
        installer.installVerifiedStagedApk(
            apkPath = secondApk.canonicalPath,
            expectedSize = apkBytes.size.toLong(),
            expectedSha256Hex = sha256,
            result = retryRes,
        )
        val secondSession = env.awaitSessionCommitted(expectedCount = 2)
        ApkUpdateInstaller.dispatchInstallStatusBroadcast(
            sessionId = secondSession.sessionId,
            status = PackageInstaller.STATUS_SUCCESS,
            statusMessage = "Success",
            confirmationPrompt = null,
        )

        @Suppress("UNCHECKED_CAST")
        val installedReply = retryRes.awaitSuccess() as Map<String, Any>
        assertEquals("installed", installedReply["status"])
        assertEquals(secondSession.sessionId, installedReply["sessionId"])
        assertFalse("Installed staged APK must be deleted", secondApk.exists())
    }

    @Test
    fun sweepStaleStagedApksRemovesStaleFilesAndDirectoriesWithoutFollowingSymlinksOrDisturbingActiveInstall() {
        val stagingDir = installer.ensureStagingDirInternal()
        val staleApk = File(stagingDir, "leftover-v1.apk").apply { writeBytes(ByteArray(128) { 1 }) }
        val staleNestedDir = File(stagingDir, "partial/subdir").apply { mkdirs() }
        val staleNestedFile = File(staleNestedDir, "temp.bin").apply { writeText("stale") }

        val outsideSecretDir = File(outsideDir, "vault_keep").apply { mkdirs() }
        val outsideSecretFile = File(outsideSecretDir, "canary.bin").apply { writeText("keep-alive") }
        val outsideSingleFile = File(outsideDir, "single_keep.txt").apply { writeText("keep-single") }

        val dirSymlink = File(stagingDir, "linked_vault_dir")
        Files.createSymbolicLink(dirSymlink.toPath(), outsideSecretDir.toPath())

        val fileSymlink = File(stagingDir, "linked_single.apk")
        Files.createSymbolicLink(fileSymlink.toPath(), outsideSingleFile.toPath())

        val danglingSymlink = File(stagingDir, "dangling.apk")
        Files.createSymbolicLink(danglingSymlink.toPath(), File(outsideDir, "nonexistent.apk").toPath())

        val removed = installer.sweepStaleStagedApksSync()
        assertTrue("Expected stale entries and links to be swept", removed >= 5)

        assertFalse(staleApk.exists())
        assertFalse(staleNestedFile.exists())
        assertFalse(File(stagingDir, "partial").exists())
        assertFalse(Files.exists(dirSymlink.toPath(), LinkOption.NOFOLLOW_LINKS))
        assertFalse(Files.exists(fileSymlink.toPath(), LinkOption.NOFOLLOW_LINKS))
        assertFalse(Files.exists(danglingSymlink.toPath(), LinkOption.NOFOLLOW_LINKS))

        // Outside symlink targets must remain 100% intact.
        assertTrue(outsideSecretDir.isDirectory)
        assertEquals("keep-alive", outsideSecretFile.readText())
        assertEquals("keep-single", outsideSingleFile.readText())

        // While an install session is actively in flight, sweepStaleStagedApksSync must skip sweeping.
        val activeBytes = ByteArray(1024) { 0x5A }
        val activeApk = File(stagingDir, "in-flight.apk").apply { writeBytes(activeBytes) }
        val activeRes = RecordingResult()
        installer.installVerifiedStagedApk(
            apkPath = activeApk.canonicalPath,
            expectedSize = activeBytes.size.toLong(),
            expectedSha256Hex = sha256Hex(activeBytes),
            result = activeRes,
        )
        val activeSession = env.awaitSessionCommitted()
        assertEquals(0, installer.sweepStaleStagedApksSync())
        assertTrue("Staged APK for in-flight session must not be swept", activeApk.isFile)

        // Clean finish of in-flight session
        ApkUpdateInstaller.dispatchInstallStatusBroadcast(
            sessionId = activeSession.sessionId,
            status = PackageInstaller.STATUS_FAILURE_INVALID,
            statusMessage = "Corrupt signature",
            confirmationPrompt = null,
        )
        assertEquals("install_failed", activeRes.awaitError())
        assertFalse(activeApk.exists())
    }

    @Test
    fun sanitizeDiagnosticMessageRedactsDeviceEncryptedAndEmulatedStoragePathsBeforeTruncatingToMaxLength() {
        val longMessage = buildString {
            append("Failed verifying staged package at ")
            append("/data/user_de/0/com.s3nomi.app/no_backup/s3nomi_apk_updates/s3nomi-secret-build.apk")
            append(" copied from ")
            append("/storage/emulated/0/Download/s3nomi-sideload-candidate.apk")
            append(" detail=")
            append("x".repeat(120))
            append(" boundaryPath=/data/user_de/10/com.s3nomi.app/files/secret-tail.apk ")
            append("y".repeat(80))
        }
        assertTrue(longMessage.length > ApkUpdateInstaller.MAX_DIAGNOSTIC_MESSAGE_CHARS)

        val sanitized = checkNotNull(ApkUpdateInstaller.sanitizeDiagnosticMessage(longMessage))
        assertTrue(
            "Sanitized message must be capped at ${ApkUpdateInstaller.MAX_DIAGNOSTIC_MESSAGE_CHARS} chars (got ${sanitized.length})",
            sanitized.length <= ApkUpdateInstaller.MAX_DIAGNOSTIC_MESSAGE_CHARS,
        )
        assertFalse(sanitized.contains("/data/user_de"))
        assertFalse(sanitized.contains("/data/user"))
        assertFalse(sanitized.contains("/data/data"))
        assertFalse(sanitized.contains("/storage/emulated"))
        assertFalse(sanitized.contains("s3nomi-secret-build.apk"))
        assertFalse(sanitized.contains("s3nomi-sideload-candidate.apk"))
        assertFalse(sanitized.contains("secret-tail.apk"))
        assertTrue(sanitized.contains("<app-private-path>"))

        // Also test boundary case where a path begins just before index 240 in raw unredacted text.
        val boundaryRaw = "E".repeat(228) + " /storage/emulated/0/Android/data/com.s3nomi.app/secret.apk trailing"
        val sanitizedBoundary = checkNotNull(ApkUpdateInstaller.sanitizeDiagnosticMessage(boundaryRaw))
        assertTrue(sanitizedBoundary.length <= ApkUpdateInstaller.MAX_DIAGNOSTIC_MESSAGE_CHARS)
        assertFalse(
            "Path crossing the 240-char raw boundary must be redacted prior to truncation",
            sanitizedBoundary.contains("/storage"),
        )
        assertFalse(sanitizedBoundary.contains("com.s3nomi.app"))

        // Verify handleMethodCall dispatches known APK methods and returns false for unrelated methods.
        val canInstallRes = RecordingResult()
        assertTrue(
            installer.handleMethodCall(MethodCall("canRequestPackageInstalls", null), canInstallRes) {},
        )
        assertEquals(true, canInstallRes.awaitSuccess())

        val unknownRes = RecordingResult()
        assertFalse(
            installer.handleMethodCall(MethodCall("unrelatedMethod", null), unknownRes) {},
        )
        assertFalse(unknownRes.isCompleted())
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }

    private fun deleteRecursivelyNoFollow(path: Path) {
        if (Files.isSymbolicLink(path)) {
            Files.deleteIfExists(path)
            return
        }
        if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
            Files.newDirectoryStream(path).use { stream ->
                for (child in stream) {
                    deleteRecursivelyNoFollow(child)
                }
            }
        }
        Files.deleteIfExists(path)
    }

    private class RecordingResult : MethodChannel.Result {
        private val latch = CountDownLatch(1)
        @Volatile var hasSuccess = false
        @Volatile var successValue: Any? = null
        @Volatile var errorCode: String? = null
        @Volatile var errorMessage: String? = null
        @Volatile var notImplemented = false

        override fun success(result: Any?) {
            hasSuccess = true
            successValue = result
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

        fun isCompleted(): Boolean = latch.count == 0L

        fun awaitSuccess(): Any? {
            assertTrue("Timed out awaiting MethodChannel success", latch.await(5, TimeUnit.SECONDS))
            assertNull("Unexpected error $errorCode: $errorMessage", errorCode)
            assertFalse("Unexpected notImplemented", notImplemented)
            assertTrue("Expected success callback", hasSuccess)
            return successValue
        }

        fun awaitError(): String {
            assertTrue("Timed out awaiting MethodChannel error", latch.await(5, TimeUnit.SECONDS))
            assertFalse("Expected error but received success: $successValue", hasSuccess)
            return checkNotNull(errorCode)
        }
    }

    private class FakeInstallSession(
        override val sessionId: Int,
        private val onCommitted: () -> Unit,
    ) : ApkInstallSessionHandle {
        private val buffer = ByteArrayOutputStream()
        @Volatile var openedWriteName: String? = null
        @Volatile var openedWriteLength: Long = -1L
        @Volatile var streamClosed = false
        @Volatile var fsyncCalled = false
        @Volatile var fsyncBeforeStreamClose = false
        @Volatile var streamClosedBeforeCommit = false
        @Volatile var committed = false
        @Volatile var abandoned = false
        @Volatile var closed = false

        val writtenBytes: ByteArray
            get() = buffer.toByteArray()

        override fun openWrite(name: String, offsetBytes: Long, lengthBytes: Long): OutputStream {
            openedWriteName = name
            openedWriteLength = lengthBytes
            return object : OutputStream() {
                override fun write(b: Int) {
                    if (streamClosed) throw IOException("Session OutputStream already closed")
                    buffer.write(b)
                }

                override fun write(b: ByteArray, off: Int, len: Int) {
                    if (streamClosed) throw IOException("Session OutputStream already closed")
                    buffer.write(b, off, len)
                }

                override fun close() {
                    streamClosed = true
                }
            }
        }

        override fun fsync(out: OutputStream) {
            fsyncCalled = true
            fsyncBeforeStreamClose = !streamClosed
        }

        override fun commit() {
            streamClosedBeforeCommit = streamClosed
            committed = true
            onCommitted()
        }

        override fun abandon() {
            abandoned = true
        }

        override fun close() {
            closed = true
        }
    }

    private class FakeApkInstallerPlatformEnv(
        private val noBackupDir: File,
    ) : ApkInstallerPlatformEnv {
        @Volatile var sdkIntValue: Int = 34
        @Volatile var pkgName: String = "com.s3nomi.app"
        val clockMs = AtomicLong(10_000L)
        @Volatile var declaredPermissions: Set<String> = setOf(
            Manifest.permission.INTERNET,
            Manifest.permission.REQUEST_INSTALL_PACKAGES,
        )
        @Volatile var osCanInstall: Boolean = true
        @Volatile var installedVersion: Long? = 100L
        @Volatile var archiveInspector: (File) -> ApkArchiveMetadata? = {
            ApkArchiveMetadata(packageName = pkgName, versionCode = 101L)
        }

        private val nextSessionId = AtomicInteger(500)
        private val commitLock = ReentrantLock()
        private val commitCondition = commitLock.newCondition()
        val createdSessions = mutableListOf<FakeInstallSession>()
        @Volatile var lastSessionSpec: ApkSessionSpec? = null
        val abandonedSessionIds = mutableListOf<Int>()
        val launchedPrompts = mutableListOf<Any>()
        val scheduledDelayedTasks = mutableListOf<Pair<Runnable, Long>>()

        override fun sdkInt(): Int = sdkIntValue

        override fun packageName(): String = pkgName

        override fun elapsedRealtimeMs(): Long = clockMs.get()

        override fun noBackupFilesDir(): File = noBackupDir

        override fun postToMain(runnable: Runnable) {
            runnable.run()
        }

        override fun postDelayedToMain(runnable: Runnable, delayMs: Long) {
            synchronized(scheduledDelayedTasks) {
                scheduledDelayedTasks.add(runnable to delayMs)
            }
        }

        override fun removeMainCallbacks(runnable: Runnable) {
            synchronized(scheduledDelayedTasks) {
                scheduledDelayedTasks.removeAll { it.first === runnable }
            }
        }

        override fun requestedPermissions(): Set<String> = declaredPermissions

        override fun osCanRequestPackageInstalls(): Boolean = osCanInstall

        override fun installedVersionCode(): Long? = installedVersion

        override fun inspectApkArchive(apkFile: File): ApkArchiveMetadata? =
            archiveInspector(apkFile)

        override fun createInstallSession(spec: ApkSessionSpec): ApkInstallSessionHandle {
            lastSessionSpec = spec
            val id = nextSessionId.getAndIncrement()
            val session = FakeInstallSession(id) {
                commitLock.withLock {
                    commitCondition.signalAll()
                }
            }
            commitLock.withLock {
                createdSessions.add(session)
            }
            return session
        }

        override fun abandonSessionById(sessionId: Int) {
            synchronized(abandonedSessionIds) {
                abandonedSessionIds.add(sessionId)
            }
        }

        override fun launchConfirmationPrompt(confirmationPrompt: Any, fallbackContext: Context?) {
            synchronized(launchedPrompts) {
                launchedPrompts.add(confirmationPrompt)
            }
        }

        fun awaitSessionCommitted(expectedCount: Int = 1): FakeInstallSession {
            val deadline = System.currentTimeMillis() + 5_000L
            commitLock.withLock {
                while (createdSessions.size < expectedCount || !createdSessions[expectedCount - 1].committed) {
                    val remaining = deadline - System.currentTimeMillis()
                    assertTrue("Timed out awaiting session commit #$expectedCount", remaining > 0L)
                    commitCondition.await(remaining.coerceAtMost(50L), TimeUnit.MILLISECONDS)
                }
                return createdSessions[expectedCount - 1]
            }
        }
    }
}
