package com.s3nomi.app

import android.content.ActivityNotFoundException
import android.content.Intent
import android.util.Log
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterFragmentActivity() {
    companion object { private const val CHANNEL = "com.s3nomi.app/storage" }
    private val safHandler = SafStorageHandler(this)
    private val keystoreHandler = AndroidKeystoreHandler(this)
    private val transferKeepalive = TransferKeepaliveBridge(this)
    private var storageChannel: MethodChannel? = null
    /// This Activity's exact installed notifier; teardown clears the slot only
    /// while it still holds this reference (32.11).
    private var installedExpirationNotifier: (() -> Unit)? = null

    private val createDocumentLauncher: ActivityResultLauncher<Intent> =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { activityResult ->
            safHandler.completeCreateDocumentPicker(activityResult.resultCode, activityResult.data?.data)
        }

    private val openDocumentTreeLauncher: ActivityResultLauncher<Intent> =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { activityResult ->
            safHandler.completeOpenDocumentTreePicker(activityResult.resultCode, activityResult.data?.data)
        }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        storageChannel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL).also {
            it.setMethodCallHandler(::handleMethodCall)
        }
        TransferForegroundService.expirationNotifier = {
            dispatchBackgroundTransferExpiring()
        }.also { installedExpirationNotifier = it }
    }

    override fun onResume() {
        super.onResume()
        // Android 15+ dataSync quota cooldown only blocks re-promotion while backgrounded;
        // returning to the foreground re-enables foreground transfer leases.
        TransferForegroundService.clearDataSyncQuotaCooldown()
    }

    private fun dispatchBackgroundTransferExpiring() {
        val channel = storageChannel ?: return
        try {
            channel.invokeMethod("onBackgroundTransferExpiring", null)
        } catch (e: RuntimeException) {
            Log.w(CHANNEL, "Failed to dispatch onBackgroundTransferExpiring: ${e.message}")
        }
    }

    /// Owner-checked clear so Activity recreation never drops the new Activity's dispatch (32.11).
    private fun clearExpirationNotifierIfOwned() {
        val mine = installedExpirationNotifier ?: return
        if (TransferForegroundService.expirationNotifier === mine) {
            TransferForegroundService.expirationNotifier = null
        }
        installedExpirationNotifier = null
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        storageChannel?.setMethodCallHandler(null)
        storageChannel = null
        clearExpirationNotifierIfOwned()
        transferKeepalive.releaseAll()
        safHandler.cleanupOnEngineDetach()
        super.cleanUpFlutterEngine(flutterEngine)
    }

    override fun onDestroy() {
        storageChannel?.setMethodCallHandler(null)
        storageChannel = null
        clearExpirationNotifierIfOwned()
        transferKeepalive.releaseAll()
        safHandler.close()
        super.onDestroy()
    }

    private fun handleMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "getAppDownloadsDir" -> safHandler.getAppDownloadsDir(result)
            "beginBackgroundTransfer" -> result.success(transferKeepalive.acquire(call.argument<String>("reason")))
            "endBackgroundTransfer" -> result.success(transferKeepalive.release(call.argument<Int>("tokenId")))
            "createDocument" -> launchCreateDocumentPicker(call, result)
            "openDocumentWriteStream" -> safHandler.openDocumentWriteStream(call, result)
            "writeDocumentStreamChunk" -> safHandler.writeDocumentStreamChunk(call, result)
            "closeDocumentWriteStream" -> safHandler.closeDocumentWriteStream(call, result)
            "abortDocumentWriteStream" -> safHandler.abortDocumentWriteStream(call, result)
            "pickDocumentTree" -> launchOpenDocumentTreePicker(call, result)
            "checkTreeConflicts" -> safHandler.checkTreeConflicts(call, result)
            "ensureTreeSubdirectories" -> safHandler.ensureTreeSubdirectories(call, result)
            "openTreeFileWriteStream" -> safHandler.openTreeFileWriteStream(call, result)
            "listTreeDocuments" -> safHandler.listTreeDocuments(call, result)
            "openDocumentReadStream" -> safHandler.openDocumentReadStream(call, result)
            "readDocumentStreamChunk" -> safHandler.readDocumentStreamChunk(call, result)
            "closeDocumentReadStream" -> safHandler.closeDocumentReadStream(call, result)
            "keystoreWrite" -> handleKeystore(call, result, op = "write")
            "keystoreRead" -> handleKeystore(call, result, op = "read")
            "keystoreDelete" -> handleKeystore(call, result, op = "delete")
            else -> result.notImplemented()
        }
    }

    private fun handleKeystore(call: MethodCall, result: MethodChannel.Result, op: String) {
        val account = call.argument<String>("account")?.trim()
        val value = call.argument<String>("value")
        if (account.isNullOrEmpty() || (op == "write" && value == null)) return result.error("invalid_args", "Missing account or value", null)
        safHandler.runIo(result) {
            when (op) {
                "write" -> run { keystoreHandler.writeSecret(account, value!!); true }
                "delete" -> keystoreHandler.deleteSecret(account)
                else -> keystoreHandler.readSecret(account)
            }
        }
    }

    private fun launchCreateDocumentPicker(call: MethodCall, result: MethodChannel.Result) {
        if (!safHandler.beginPicker(result)) return
        val cleanName = safHandler.sanitizeFileName(call.argument<String>("fileName") ?: "download.bin")
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = safHandler.resolveSafeCreateMimeType(cleanName, call.argument<String>("mimeType"))
            putExtra(Intent.EXTRA_TITLE, cleanName)
        }
        try {
            createDocumentLauncher.launch(intent)
        } catch (e: ActivityNotFoundException) {
            safHandler.cancelPendingPickerWithError(
                "picker_unavailable",
                "No document provider available on this device: ${e.message}",
            )
        }
    }

    private fun launchOpenDocumentTreePicker(call: MethodCall, result: MethodChannel.Result) {
        val write = call.argument<Boolean>("write") ?: true
        if (!safHandler.beginPicker(result, writeGrant = write)) return
        val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or
            Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION or
            Intent.FLAG_GRANT_PREFIX_URI_PERMISSION or
            (if (write) Intent.FLAG_GRANT_WRITE_URI_PERMISSION else 0)
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply { addFlags(flags) }
        try {
            openDocumentTreeLauncher.launch(intent)
        } catch (e: ActivityNotFoundException) {
            safHandler.cancelPendingPickerWithError(
                "picker_unavailable",
                "No folder picker available on this device: ${e.message}",
            )
        }
    }
}
