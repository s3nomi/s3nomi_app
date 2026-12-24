package com.s3nomi.app

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.Intent
import android.util.Log
import android.view.WindowManager
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterFragmentActivity() {
    companion object { private const val CHANNEL = "com.s3nomi.app/storage" }
    private val safHandler = SafStorageHandler(this)
    private val apkInstaller = ApkUpdateInstaller(this)
    private val transferKeepalive = TransferKeepaliveBridge(this)
    private val deepLinkHandler = DeepLinkHandler()
    private var storageChannel: MethodChannel? = null
    private var qrCameraChannel: MethodChannel? = null
    private var installedExpirationNotifier: (() -> Unit)? = null
    private val qrCameraHandler: QrCameraHandler

    private val createDocumentLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        safHandler.completeCreateDocumentPicker(res.resultCode, res.data?.data)
    }
    private val openDocumentTreeLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        safHandler.completeOpenDocumentTreePicker(res.resultCode, res.data?.data)
    }
    private val manageUnknownSourcesLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { apkInstaller.completeManageUnknownAppSources() }
    private val cameraPermLauncher: ActivityResultLauncher<String> =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { qrCameraHandler.onPermissionResult(it) }
    private val qrPreviewLauncher = registerForActivityResult(ActivityResultContracts.TakePicturePreview()) { qrCameraHandler.onBitmapResult(it) }

    init {
        qrCameraHandler = QrCameraHandler.forActivity(this, { cameraPermLauncher.launch(Manifest.permission.CAMERA) }, { qrPreviewLauncher.launch(null) })
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val messenger = flutterEngine.dartExecutor.binaryMessenger
        storageChannel = MethodChannel(messenger, CHANNEL).also { it.setMethodCallHandler(::handleMethodCall) }
        qrCameraChannel = MethodChannel(messenger, QrCameraHandler.CHANNEL).also { it.setMethodCallHandler(qrCameraHandler::handleMethodCall) }
        deepLinkHandler.attach(messenger, intent)
        TransferForegroundService.expirationNotifier = { dispatchBackgroundTransferExpiring() }.also { installedExpirationNotifier = it }
        apkInstaller.attachChannel(storageChannel)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        deepLinkHandler.capture(intent, dispatchLive = true)
    }

    override fun onResume() {
        super.onResume()
        TransferForegroundService.clearDataSyncQuotaCooldown()
    }

    private fun dispatchBackgroundTransferExpiring() {
        val channel = storageChannel ?: return
        try { channel.invokeMethod("onBackgroundTransferExpiring", null) } catch (e: RuntimeException) {
            Log.w(CHANNEL, "Failed to dispatch onBackgroundTransferExpiring: ${e.message}")
        }
    }

    private fun clearExpirationNotifierIfOwned() {
        val mine = installedExpirationNotifier ?: return
        if (TransferForegroundService.expirationNotifier === mine) TransferForegroundService.expirationNotifier = null
        installedExpirationNotifier = null
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        apkInstaller.cleanupOnEngineDetach()
        storageChannel?.setMethodCallHandler(null); storageChannel = null
        qrCameraChannel?.setMethodCallHandler(null); qrCameraChannel = null
        deepLinkHandler.detach()
        clearExpirationNotifierIfOwned()
        transferKeepalive.releaseAll()
        window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        safHandler.cleanupOnEngineDetach()
        qrCameraHandler.cleanupOnEngineDetach()
        super.cleanUpFlutterEngine(flutterEngine)
    }

    override fun onDestroy() {
        apkInstaller.close()
        storageChannel?.setMethodCallHandler(null); storageChannel = null
        qrCameraChannel?.setMethodCallHandler(null); qrCameraChannel = null
        deepLinkHandler.detach()
        clearExpirationNotifierIfOwned()
        transferKeepalive.releaseAll()
        safHandler.close()
        qrCameraHandler.close()
        super.onDestroy()
    }

    private fun handleMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "getAppDownloadsDir" -> safHandler.getAppDownloadsDir(result)
            "setSecretScreenProtection" -> {
                if (call.argument<Boolean>("enabled") == true) window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE) else window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                result.success(true)
            }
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
            else -> if (!apkInstaller.handleMethodCall(call, result, manageUnknownSourcesLauncher::launch)) result.notImplemented()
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
        try { createDocumentLauncher.launch(intent) } catch (e: ActivityNotFoundException) {
            safHandler.cancelPendingPickerWithError("picker_unavailable", "No document provider available: ${e.message}")
        }
    }

    private fun launchOpenDocumentTreePicker(call: MethodCall, result: MethodChannel.Result) {
        val write = call.argument<Boolean>("write") ?: true
        if (!safHandler.beginPicker(result, writeGrant = write)) return
        val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION or
            Intent.FLAG_GRANT_PREFIX_URI_PERMISSION or (if (write) Intent.FLAG_GRANT_WRITE_URI_PERMISSION else 0)
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply { addFlags(flags) }
        try { openDocumentTreeLauncher.launch(intent) } catch (e: ActivityNotFoundException) {
            safHandler.cancelPendingPickerWithError("picker_unavailable", "No folder picker available: ${e.message}")
        }
    }
}
