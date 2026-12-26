import 'dart:async';
import 'dart:convert';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';

import '../../rust/api/client.dart';
import '../../rust/api/payload.dart';
import '../../rust/frb_generated.dart';
import '../../transfers/worker_batch_runner.dart';
import '../../utils/android_saf_bridge.dart';
import '../../utils/app_persistence.dart';
import '../../utils/apple_storage_bridge.dart';
import '../../utils/background_transfer_keepalive.dart';
import '../../utils/diagnostic_logger.dart';
import '../../utils/platform_io.dart';
import '../../utils/s3nomi_ffi_validators.dart';
import '../explorer/explorer_catalog_controller.dart';

/// Outcome of loading or picking a file/text payload into [PayloadStudioController].
sealed class PayloadStudioLoadResult {
  const PayloadStudioLoadResult();
}

final class PayloadStudioLoadCancelled extends PayloadStudioLoadResult {
  const PayloadStudioLoadCancelled();
}

final class PayloadStudioFileLoaded extends PayloadStudioLoadResult {
  final String fileName;
  final String displayPathOrName;
  final String objectKey;
  final int byteLength;
  final String blake3Hash;

  const PayloadStudioFileLoaded({
    required this.fileName,
    required this.displayPathOrName,
    required this.objectKey,
    required this.byteLength,
    required this.blake3Hash,
  });
}

final class PayloadStudioTooLarge extends PayloadStudioLoadResult {
  final String fileName;
  final int effectiveMb;
  final int maxMb;

  const PayloadStudioTooLarge({
    required this.fileName,
    required this.effectiveMb,
    required this.maxMb,
  });
}

final class PayloadStudioFileNotFound extends PayloadStudioLoadResult {
  final String filePath;

  const PayloadStudioFileNotFound({required this.filePath});
}

final class PayloadStudioLoadFailed extends PayloadStudioLoadResult {
  final Object error;

  const PayloadStudioLoadFailed({required this.error});
}

/// Outcome of in-place v3 AEAD encryption or random CSPRNG payload generation.
sealed class PayloadStudioCryptoResult {
  const PayloadStudioCryptoResult();
}

final class PayloadStudioCryptoAborted extends PayloadStudioCryptoResult {
  const PayloadStudioCryptoAborted();
}

final class PayloadStudioAlreadyEncrypted extends PayloadStudioCryptoResult {
  const PayloadStudioAlreadyEncrypted();
}

final class PayloadStudioEncrypted extends PayloadStudioCryptoResult {
  final double entropy;
  final String blake3Hash;

  const PayloadStudioEncrypted({
    required this.entropy,
    required this.blake3Hash,
  });
}

final class PayloadStudioCryptoFailed extends PayloadStudioCryptoResult {
  final Object error;

  const PayloadStudioCryptoFailed({required this.error});
}

/// Outcome of slicing an opaque 256-byte preview chunk in Rust.
sealed class PayloadStudioSliceResult {
  const PayloadStudioSliceResult();
}

final class PayloadStudioSliceAborted extends PayloadStudioSliceResult {
  const PayloadStudioSliceAborted();
}

final class PayloadStudioSliced extends PayloadStudioSliceResult {
  final String infoText;
  final String hashPrefix;

  const PayloadStudioSliced({required this.infoText, required this.hashPrefix});
}

final class PayloadStudioSliceFailed extends PayloadStudioSliceResult {
  final Object error;

  const PayloadStudioSliceFailed({required this.error});
}

/// Outcome of validating, encrypting, and uploading the studio payload.
sealed class PayloadStudioSubmitResult {
  const PayloadStudioSubmitResult();
}

final class PayloadStudioSubmitAborted extends PayloadStudioSubmitResult {
  const PayloadStudioSubmitAborted();
}

final class PayloadStudioSubmitLowEntropy extends PayloadStudioSubmitResult {
  const PayloadStudioSubmitLowEntropy();
}

final class PayloadStudioSubmitInvalidKey extends PayloadStudioSubmitResult {
  final Object error;

  const PayloadStudioSubmitInvalidKey({required this.error});
}

final class PayloadStudioSubmitMissingVaultKey
    extends PayloadStudioSubmitResult {
  const PayloadStudioSubmitMissingVaultKey();
}

final class PayloadStudioSubmitEncryptFailed extends PayloadStudioSubmitResult {
  final Object error;

  const PayloadStudioSubmitEncryptFailed({required this.error});
}

final class PayloadStudioSubmitUploadFailed extends PayloadStudioSubmitResult {
  final Object error;

  const PayloadStudioSubmitUploadFailed({required this.error});
}

final class PayloadStudioSubmitUploaded extends PayloadStudioSubmitResult {
  final ObjectMetadata item;

  const PayloadStudioSubmitUploaded({required this.item});
}

/// Widget-free `ChangeNotifier` owning [S3NomiPayload] `RustAutoOpaque` handle
/// lifecycle, deferred disposal across async `warmVaultKey()` / picker / upload
/// boundaries, 64 MiB bounded file & stream ingestion, and Android/iOS picker
/// temp-copy scrubbing (`30.18`).
class PayloadStudioController extends ChangeNotifier {
  S3NomiSession _activeSession;
  String _activeBucket;
  String _activePrefix;

  final bool Function()? _isWebCheck;
  final Future<List<WebUploadFileSliceSource>?> Function()? _webFilePicker;
  final Future<PlatformFile?> Function(String dialogTitle)? _nativeFilePicker;
  final Future<void> Function(String path)? _pickedTempScrubber;
  final Future<void> Function()? _warmKeyHook;
  final int? _customMaxBytes;
  final BackgroundTransferKeepalive _keepalive;

  S3NomiPayload? _payload;
  int _sessionEpoch = 0;
  int _lastKnownContextEpoch;
  int? _encryptedAtSessionEpoch;
  int? _encryptedAtContextEpoch;
  bool _invalidatePayloadWhenIdle = false;
  String? _pendingFallbackPlaintext;
  double _entropy = 0.0;
  bool _isEntropyValid = false;
  bool _isEncrypted = false;
  bool _isExternalPayloadLoaded = false;
  bool _isPickingFile = false;
  bool _isPreparingCrypto = false;
  bool _isUploading = false;
  bool _allowLinkSharing = false;
  S3NomiSession? _uploadingSession;
  String? _uploadingBucket;
  String? _uploadingGroupId;
  Object? _activeKeepaliveLease;
  VoidCallback? _expirationUnsubscribe;
  bool _uploadCancelIssued = false;
  bool _isDisposed = false;
  String? _blake3Hash;
  String? _sliceInfo;

  PayloadStudioController({
    required S3NomiSession session,
    required String bucket,
    String prefix = '',
    String? initialPlaintext,
    bool Function()? isWebOverride,
    Future<List<WebUploadFileSliceSource>?> Function()? pickWebFilesOverride,
    Future<PlatformFile?> Function(String dialogTitle)? pickNativeFileOverride,
    Future<void> Function(String path)? scrubPickedTempPathOverride,
    Future<void> Function()? warmVaultKeyOverride,
    int? maxPayloadBytesOverride,
    BackgroundTransferKeepalive? keepalive,
  }) : _activeSession = session,
       _activeBucket = bucket,
       _activePrefix = prefix,
       _lastKnownContextEpoch =
           ExplorerCatalogController.currentSessionContextEpoch(session),
       _isWebCheck = isWebOverride,
       _webFilePicker = pickWebFilesOverride,
       _nativeFilePicker = pickNativeFileOverride,
       _pickedTempScrubber = scrubPickedTempPathOverride,
       _warmKeyHook = warmVaultKeyOverride,
       _customMaxBytes = maxPayloadBytesOverride,
       _keepalive = keepalive ?? BackgroundTransferKeepalive.instance {
    if (initialPlaintext != null) {
      recomputeFromText(initialPlaintext);
    }
  }

  S3NomiSession get session => _activeSession;
  String get bucket => _activeBucket;
  String get prefix => _activePrefix;

  /// Synchronizes the target [session], [bucket], and [prefix].
  ///
  /// When [session] changes, any active upload on the previous session is
  /// cancelled and any in-place ciphertext sealed under the previous session's
  /// vault key/tenant is invalidated so it can never be uploaded to the new
  /// session (`30.18`). Returns `true` if an external ciphertext buffer was
  /// invalidated so the host widget can clear any stale placeholder text.
  bool syncTarget({
    required S3NomiSession session,
    required String bucket,
    required String prefix,
    String? fallbackPlaintext,
  }) {
    if (_isDisposed) return false;
    final nextContextEpoch =
        ExplorerCatalogController.currentSessionContextEpoch(session);
    final sessionChanged =
        !identical(_activeSession, session) ||
        nextContextEpoch != _lastKnownContextEpoch;
    if (!sessionChanged) {
      _activeBucket = bucket;
      _activePrefix = prefix;
      return false;
    }

    _sessionEpoch++;
    _lastKnownContextEpoch = nextContextEpoch;
    cancelActiveUploadIfRunning();
    _activeSession = session;
    _activeBucket = bucket;
    _activePrefix = prefix;

    final hasSessionBoundCiphertext =
        _isEncrypted ||
        _encryptedAtSessionEpoch != null ||
        _encryptedAtContextEpoch != null ||
        _isPreparingCrypto ||
        _isUploading;
    if (!hasSessionBoundCiphertext) {
      return false;
    }

    final clearedExternal = _isExternalPayloadLoaded;
    final reloadText = clearedExternal ? '' : (fallbackPlaintext ?? '');
    _isEncrypted = false;
    _encryptedAtSessionEpoch = null;
    _encryptedAtContextEpoch = null;
    _isEntropyValid = false;
    _isExternalPayloadLoaded = false;
    _entropy = 0.0;
    _blake3Hash = null;
    _sliceInfo = null;

    if (isBusy) {
      _invalidatePayloadWhenIdle = true;
      _pendingFallbackPlaintext = reloadText;
      notifyListeners();
    } else {
      final prev = _payload;
      _payload = null;
      if (prev != null && !prev.isDisposed) {
        prev.dispose();
      }
      recomputeFromText(reloadText);
    }
    return clearedExternal;
  }

  bool get _isWeb => _isWebCheck?.call() ?? kIsWeb;

  int get maxPayloadStudioBytes =>
      _customMaxBytes ?? S3NomiPayload.maxBufferBytes().toInt();

  double get entropy => _entropy;
  bool get isEntropyValid => _isEntropyValid;
  bool get isEncrypted => _isEncrypted;
  bool get isExternalPayloadLoaded => _isExternalPayloadLoaded;
  bool get isPickingFile => _isPickingFile;
  bool get isPreparingCrypto => _isPreparingCrypto;
  bool get isUploading => _isUploading;
  bool get isDisposed => _isDisposed;
  bool get isBusy => _isUploading || _isPreparingCrypto || _isPickingFile;
  String? get blake3Hash => _blake3Hash;
  String? get sliceInfo => _sliceInfo;
  bool get allowLinkSharing => _allowLinkSharing;
  bool get hasPayload => _payload != null && !_payload!.isDisposed;

  void setAllowLinkSharing(bool enabled) {
    final effective = enabled && session.isSharesEligible();
    if (_isDisposed || _allowLinkSharing == effective) return;
    _allowLinkSharing = effective;
    notifyListeners();
  }

  @visibleForTesting
  S3NomiPayload? get debugPayload => _payload;

  String defaultObjectKey({String leafName = 'confidential_document.txt'}) {
    final cleanPrefix = s3NormalizeFolderPrefix(prefix);
    return cleanPrefix.isNotEmpty ? '$cleanPrefix$leafName' : leafName;
  }

  PayloadStudioTooLarge _buildTooLarge(String fileName, int sizeBytes) {
    final maxBytes = maxPayloadStudioBytes;
    final maxMb = maxBytes ~/ (1024 * 1024);
    final actualMb = (sizeBytes / (1024 * 1024)).ceil();
    final effectiveMb = actualMb <= maxMb ? maxMb + 1 : actualMb;
    return PayloadStudioTooLarge(
      fileName: fileName,
      effectiveMb: effectiveMb,
      maxMb: maxMb,
    );
  }

  void _replacePayload(S3NomiPayload nextPayload) {
    final prev = _payload;
    _payload = nextPayload;
    if (prev != null && !identical(prev, nextPayload) && !prev.isDisposed) {
      prev.dispose();
    }
  }

  void _disposePayloadIfDisposedAndIdle() {
    if (_isDisposed && !isBusy) {
      final prev = _payload;
      _payload = null;
      if (prev != null && !prev.isDisposed) {
        prev.dispose();
      }
    }
  }

  void _finalizeAfterAsyncFlagCleared({required bool notifyWhenNormal}) {
    if (_isDisposed) {
      _disposePayloadIfDisposedAndIdle();
      return;
    }
    if (!isBusy && _invalidatePayloadWhenIdle) {
      _invalidatePayloadWhenIdle = false;
      final fallback = _pendingFallbackPlaintext ?? '';
      _pendingFallbackPlaintext = null;
      final prev = _payload;
      _payload = null;
      if (prev != null && !prev.isDisposed) {
        prev.dispose();
      }
      recomputeFromText(fallback);
      return;
    }
    if (notifyWhenNormal) {
      notifyListeners();
    }
  }

  void cancelActiveUploadIfRunning() {
    final target = _uploadingSession;
    final targetBucket = _uploadingBucket;
    final groupId = _uploadingGroupId;
    if (_isUploading && !_uploadCancelIssued) {
      _uploadCancelIssued = true;
      if (groupId != null && RustLib.instance.initialized) {
        try {
          S3NomiSession.cancelTransferGroup(transferGroupId: groupId);
        } catch (_) {}
      } else if (target != null && !target.isDisposed) {
        if (targetBucket != null &&
            targetBucket.trim().isNotEmpty &&
            RustLib.instance.initialized) {
          target.cancelBucketTransfers(bucket: targetBucket);
        } else {
          target.cancelActiveTransfers();
        }
      }
    }
  }

  @override
  void dispose() {
    if (_isDisposed) return;
    _isDisposed = true;
    final lease = _activeKeepaliveLease;
    _activeKeepaliveLease = null;
    _expirationUnsubscribe?.call();
    _expirationUnsubscribe = null;
    if (lease != null) {
      unawaited(_keepalive.release(lease));
    }
    cancelActiveUploadIfRunning();
    _disposePayloadIfDisposedAndIdle();
    super.dispose();
  }

  /// Recomputes the opaque Rust buffer and Shannon entropy from [text].
  /// Returns [PayloadStudioTooLarge] if UTF-8 bytes exceed [maxPayloadStudioBytes].
  PayloadStudioTooLarge? recomputeFromText(String text) {
    if (isBusy || _isExternalPayloadLoaded || _isDisposed) return null;
    final bytes = Uint8List.fromList(utf8.encode(text));
    if (bytes.length > maxPayloadStudioBytes) {
      final overLen = bytes.length;
      bytes.fillRange(0, bytes.length, 0);
      return _buildTooLarge('text', overLen);
    }

    final S3NomiPayload payload;
    try {
      payload = S3NomiPayload.fromBytesChecked(data: bytes);
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
    final nextEntropy = payload.computeEntropy();
    final valid = payload.isEntropyValid();
    final hash = payload.blake3Digest();

    _replacePayload(payload);
    _invalidatePayloadWhenIdle = false;
    _pendingFallbackPlaintext = null;
    _entropy = nextEntropy;
    _isEncrypted = false;
    _encryptedAtSessionEpoch = null;
    _isEntropyValid = valid;
    _blake3Hash = hash;
    _sliceInfo = null;
    notifyListeners();
    return null;
  }

  /// Clears an externally loaded or randomly generated payload back to empty text.
  bool clearExternalPayload() {
    if (isBusy || _isDisposed) return false;
    _isExternalPayloadLoaded = false;
    _sliceInfo = null;
    recomputeFromText('');
    return true;
  }

  /// Reads [stream] up to [maxBytes] (defaulting to [maxPayloadStudioBytes]),
  /// halting immediately on overflow and scrubbing all intermediate chunk buffers.
  Future<(Uint8List?, PayloadStudioTooLarge?)> readBoundedStreamBytes(
    Stream<List<int>> stream, {
    required String fileName,
    int? maxBytes,
  }) async {
    final effectiveMax = maxBytes ?? maxPayloadStudioBytes;
    final chunks = <Uint8List>[];
    var total = 0;
    var exceeded = false;
    try {
      await for (final seg in stream) {
        if (seg.isEmpty) continue;
        total += seg.length;
        if (total > effectiveMax) {
          exceeded = true;
          break;
        }
        chunks.add(Uint8List.fromList(seg));
      }
      if (exceeded) {
        return (null, _buildTooLarge(fileName, total));
      }
      final merged = Uint8List(total);
      var offset = 0;
      for (final c in chunks) {
        merged.setRange(offset, offset + c.length, c);
        offset += c.length;
      }
      return (merged, null);
    } finally {
      for (final c in chunks) {
        c.fillRange(0, c.length, 0);
      }
    }
  }

  PayloadStudioFileLoaded _commitLoadedFilePayload({
    required S3NomiPayload payload,
    required String fileName,
    required String displayPathOrName,
    bool notifyNow = true,
  }) {
    final fullKey = defaultObjectKey(leafName: fileName);
    final len = payload.len().toInt();
    final nextEntropy = payload.computeEntropy();
    final valid = payload.isEntropyValid();
    final hash = payload.blake3Digest();

    _replacePayload(payload);
    _invalidatePayloadWhenIdle = false;
    _pendingFallbackPlaintext = null;
    _isExternalPayloadLoaded = true;
    _entropy = nextEntropy;
    _isEntropyValid = valid;
    _isEncrypted = false;
    _encryptedAtSessionEpoch = null;
    _blake3Hash = hash;
    _sliceInfo = null;
    if (notifyNow) {
      notifyListeners();
    }

    return PayloadStudioFileLoaded(
      fileName: fileName,
      displayPathOrName: displayPathOrName,
      objectKey: fullKey,
      byteLength: len,
      blake3Hash: hash,
    );
  }

  Future<void> _scrubPickedTempPath(String path) async {
    final customScrub = _pickedTempScrubber;
    if (customScrub != null) {
      await customScrub(path);
      return;
    }
    await AndroidSafBridge.wipeAndClearAndroidPickedFiles(<String?>[path]);
    await AppleStorageBridge.wipeAndClearIOSPickedFiles(<String?>[path]);
  }

  /// Opens the platform file picker, enforces the 64 MiB studio cap prior to
  /// buffering, loads into an opaque [S3NomiPayload], and always scrubs any
  /// Android/iOS picker temp copy even if cancelled or unmounted mid-pick.
  Future<PayloadStudioLoadResult> browseLocalFile({
    required String dialogTitle,
  }) async {
    if (isBusy || _isDisposed) return const PayloadStudioLoadCancelled();
    final maxBytes = maxPayloadStudioBytes;
    _isPickingFile = true;
    notifyListeners();

    S3NomiPayload? payload;
    String? pickedPathForScrub;
    var didScrubPickedPath = false;

    Future<void> scrubPickedOnce() async {
      if (didScrubPickedPath) return;
      final path = pickedPathForScrub;
      if (path == null || path.isEmpty) return;
      didScrubPickedPath = true;
      await _scrubPickedTempPath(path);
    }

    try {
      if (_isWeb) {
        final webPicked = await (_webFilePicker != null
            ? _webFilePicker()
            : pickFilesForUploadOnWeb(allowMultiple: false));
        if (_isDisposed || webPicked == null || webPicked.isEmpty) {
          return const PayloadStudioLoadCancelled();
        }
        final webFile = webPicked.first;
        final fileName = webFile.relPath;
        if (webFile.sizeBytes > maxBytes) {
          return _buildTooLarge(fileName, webFile.sizeBytes);
        }
        final (bytes, tooLarge) = await readBoundedStreamBytes(
          webFile.openRead(0, webFile.sizeBytes),
          fileName: fileName,
          maxBytes: maxBytes,
        );
        if (tooLarge != null) return tooLarge;
        if (bytes == null) return const PayloadStudioLoadCancelled();
        try {
          if (_isDisposed) return const PayloadStudioLoadCancelled();
          payload = S3NomiPayload.fromBytesChecked(data: bytes);
        } finally {
          bytes.fillRange(0, bytes.length, 0);
        }
        final committed = payload;
        payload = null;
        return _commitLoadedFilePayload(
          payload: committed,
          fileName: fileName,
          displayPathOrName: fileName,
          notifyNow: false,
        );
      }

      final picked = await (_nativeFilePicker != null
          ? _nativeFilePicker(dialogTitle)
          : FilePicker.pickFile(dialogTitle: dialogTitle));
      if (picked == null) {
        return const PayloadStudioLoadCancelled();
      }
      pickedPathForScrub = picked.path;
      if (_isDisposed) {
        return const PayloadStudioLoadCancelled();
      }

      final rawPath = picked.path;
      final fallbackParts = (rawPath ?? '')
          .split(RegExp(r'[/\\]'))
          .where((p) => p.isNotEmpty)
          .toList();
      final fileName = picked.name.isNotEmpty
          ? picked.name
          : (fallbackParts.isNotEmpty ? fallbackParts.last : 'payload.bin');

      final syncLen = picked.lengthSync();
      if (syncLen != null && syncLen > maxBytes) {
        return _buildTooLarge(fileName, syncLen);
      }

      var displayPathOrName = fileName;
      if (rawPath != null && rawPath.isNotEmpty) {
        final diskLen = localFileLengthSync(rawPath);
        if (diskLen > maxBytes) {
          return _buildTooLarge(fileName, diskLen);
        }
        payload = S3NomiPayload.fromFile(filePath: rawPath);
        final normPath = rawPath.replaceAll('\\', '/');
        final isMobilePickerTemp =
            (AndroidSafBridge.isAndroidPlatform &&
                normPath.contains('/file_picker/')) ||
            (AppleStorageBridge.isIOSPlatform &&
                normPath.contains('/flutter_file_picker/'));
        displayPathOrName = isMobilePickerTemp ? fileName : rawPath;
      } else {
        final asyncLen = await picked.length();
        if (_isDisposed) return const PayloadStudioLoadCancelled();
        if (asyncLen != null && asyncLen > maxBytes) {
          return _buildTooLarge(fileName, asyncLen);
        }
        final (bytes, tooLarge) = await readBoundedStreamBytes(
          picked.readAsByteStream(),
          fileName: fileName,
          maxBytes: maxBytes,
        );
        if (tooLarge != null) return tooLarge;
        if (bytes == null) return const PayloadStudioLoadCancelled();
        try {
          if (_isDisposed) return const PayloadStudioLoadCancelled();
          payload = S3NomiPayload.fromBytesChecked(data: bytes);
        } finally {
          bytes.fillRange(0, bytes.length, 0);
        }
      }

      // Scrub any picker temp copy while _isPickingFile (isBusy) is still true
      // and BEFORE committing payload state so UploadDialog never unlocks early
      // or returns PayloadStudioFileLoaded after mid-scrub dispose() (30.18).
      await scrubPickedOnce();
      if (_isDisposed) {
        return const PayloadStudioLoadCancelled();
      }
      final committed = payload;
      payload = null;
      return _commitLoadedFilePayload(
        payload: committed,
        fileName: fileName,
        displayPathOrName: displayPathOrName,
        notifyNow: false,
      );
    } catch (e, st) {
      if (payload != null && !payload.isDisposed) {
        payload.dispose();
        payload = null;
      }
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'payload_studio',
        stackTrace: st,
      );
      return PayloadStudioLoadFailed(error: e);
    } finally {
      if (payload != null && !payload.isDisposed) {
        payload.dispose();
      }
      try {
        await scrubPickedOnce();
      } finally {
        final wasPicking = _isPickingFile;
        _isPickingFile = false;
        _finalizeAfterAsyncFlagCleared(notifyWhenNormal: wasPicking);
      }
    }
  }

  /// Loads a file synchronously from [filePath] (preserving valid leading/trailing
  /// spaces in local filenames per `25.2`).
  PayloadStudioLoadResult loadLocalFileFromPath(String filePath) {
    if (isBusy || _isDisposed || filePath.trim().isEmpty) {
      return const PayloadStudioLoadCancelled();
    }
    final maxBytes = maxPayloadStudioBytes;
    S3NomiPayload? payload;
    try {
      if (!localFileExistsSync(filePath)) {
        AppDiagnosticLogger.instance.recordOperationalError(
          const S3nomiError(
            code: S3nomiErrorCode.notFound,
            message: 'Selected local file could not be found',
          ),
          source: 'payload_studio',
        );
        return PayloadStudioFileNotFound(filePath: filePath);
      }
      final parts = filePath
          .split(RegExp(r'[/\\]'))
          .where((p) => p.isNotEmpty)
          .toList();
      final fileName = parts.isNotEmpty ? parts.last : filePath;

      final diskLen = localFileLengthSync(filePath);
      if (diskLen > maxBytes) {
        return _buildTooLarge(fileName, diskLen);
      }

      if (_isWeb) {
        final bytes = readLocalFileBytesSync(filePath);
        try {
          if (bytes.length > maxBytes) {
            return _buildTooLarge(fileName, bytes.length);
          }
          payload = S3NomiPayload.fromBytesChecked(data: bytes);
        } finally {
          bytes.fillRange(0, bytes.length, 0);
        }
      } else {
        payload = S3NomiPayload.fromFile(filePath: filePath);
      }
      final committed = payload;
      payload = null;
      return _commitLoadedFilePayload(
        payload: committed,
        fileName: fileName,
        displayPathOrName: filePath,
      );
    } catch (e, st) {
      if (payload != null && !payload.isDisposed) {
        payload.dispose();
      }
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'payload_studio',
        stackTrace: st,
      );
      return PayloadStudioLoadFailed(error: e);
    }
  }

  bool _isStillSameSessionContext(
    S3NomiSession targetSession,
    int opEpoch,
    int preContextEpoch,
  ) {
    return !_isDisposed &&
        _sessionEpoch == opEpoch &&
        identical(targetSession, _activeSession) &&
        !targetSession.isDisposed &&
        ExplorerCatalogController.currentSessionContextEpoch(targetSession) ==
            preContextEpoch;
  }

  Future<bool> _encryptPayloadEnvelope(
    S3NomiPayload payload, {
    required S3NomiSession targetSession,
    required int opEpoch,
    required int preContextEpoch,
  }) async {
    if (!_isStillSameSessionContext(targetSession, opEpoch, preContextEpoch)) {
      return false;
    }
    if (_warmKeyHook != null) {
      await _warmKeyHook();
    } else if (!targetSession.hasCachedVaultKey() &&
        !isFlutterTestEnvironment()) {
      await targetSession.warmVaultKey();
    }
    if (!_isStillSameSessionContext(targetSession, opEpoch, preContextEpoch) ||
        payload.isDisposed) {
      return false;
    }
    targetSession.encryptPayloadEnvelope(payload: payload);
    return true;
  }

  Future<PayloadStudioCryptoResult> _performEncryptInPlace({
    required S3NomiSession targetSession,
    required int opEpoch,
    required int preContextEpoch,
  }) async {
    final targetPayload = _payload;
    if (!_isStillSameSessionContext(targetSession, opEpoch, preContextEpoch) ||
        targetPayload == null ||
        targetPayload.isDisposed) {
      return const PayloadStudioCryptoAborted();
    }
    if (_isEncrypted &&
        _encryptedAtSessionEpoch == opEpoch &&
        _encryptedAtContextEpoch == preContextEpoch) {
      return const PayloadStudioAlreadyEncrypted();
    }

    try {
      final encryptedOk = await _encryptPayloadEnvelope(
        targetPayload,
        targetSession: targetSession,
        opEpoch: opEpoch,
        preContextEpoch: preContextEpoch,
      );
      if (!encryptedOk ||
          !_isStillSameSessionContext(
            targetSession,
            opEpoch,
            preContextEpoch,
          ) ||
          !identical(_payload, targetPayload) ||
          targetPayload.isDisposed) {
        return const PayloadStudioCryptoAborted();
      }
      final nextEntropy = targetPayload.computeEntropy();
      final valid = targetPayload.isEntropyValid();
      final hash = targetPayload.blake3Digest();

      _isEncrypted = true;
      _encryptedAtSessionEpoch = opEpoch;
      _encryptedAtContextEpoch = preContextEpoch;
      _entropy = nextEntropy;
      _isEntropyValid = valid;
      _blake3Hash = hash;
      _sliceInfo = null;
      notifyListeners();
      return PayloadStudioEncrypted(entropy: nextEntropy, blake3Hash: hash);
    } catch (e, st) {
      if (!_isStillSameSessionContext(
        targetSession,
        opEpoch,
        preContextEpoch,
      )) {
        return const PayloadStudioCryptoAborted();
      }
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'payload_studio',
        stackTrace: st,
      );
      return PayloadStudioCryptoFailed(error: e);
    }
  }

  /// Encrypts the active [S3NomiPayload] in place with a v3 AEAD envelope.
  Future<PayloadStudioCryptoResult> encryptInPlace() async {
    if (isBusy || _isDisposed || !hasPayload) {
      return const PayloadStudioCryptoAborted();
    }
    final targetSession = _activeSession;
    final opEpoch = _sessionEpoch;
    final preContextEpoch =
        ExplorerCatalogController.currentSessionContextEpoch(targetSession);
    if (_isEncrypted &&
        _encryptedAtSessionEpoch == opEpoch &&
        _encryptedAtContextEpoch == preContextEpoch) {
      return const PayloadStudioAlreadyEncrypted();
    }
    _isPreparingCrypto = true;
    notifyListeners();
    try {
      return await _performEncryptInPlace(
        targetSession: targetSession,
        opEpoch: opEpoch,
        preContextEpoch: preContextEpoch,
      );
    } finally {
      _isPreparingCrypto = false;
      _finalizeAfterAsyncFlagCleared(notifyWhenNormal: true);
    }
  }

  /// Generates 4 KiB of CSPRNG bytes in Rust and seals them in a v3 envelope.
  Future<PayloadStudioCryptoResult> generateRandomPayload() async {
    if (isBusy || _isDisposed) return const PayloadStudioCryptoAborted();
    final targetSession = _activeSession;
    final opEpoch = _sessionEpoch;
    final preContextEpoch =
        ExplorerCatalogController.currentSessionContextEpoch(targetSession);
    S3NomiPayload? candidate;
    _isPreparingCrypto = true;
    notifyListeners();
    try {
      candidate = S3NomiPayload.randomBytes(len: BigInt.from(4096));
      final encryptedOk = await _encryptPayloadEnvelope(
        candidate,
        targetSession: targetSession,
        opEpoch: opEpoch,
        preContextEpoch: preContextEpoch,
      );
      if (!encryptedOk ||
          !_isStillSameSessionContext(
            targetSession,
            opEpoch,
            preContextEpoch,
          )) {
        if (!candidate.isDisposed) {
          candidate.dispose();
        }
        candidate = null;
        return const PayloadStudioCryptoAborted();
      }
      final nextEntropy = candidate.computeEntropy();
      final valid = candidate.isEntropyValid();
      final hash = candidate.blake3Digest();
      final committed = candidate;
      candidate = null;

      _replacePayload(committed);
      _invalidatePayloadWhenIdle = false;
      _pendingFallbackPlaintext = null;
      _isExternalPayloadLoaded = true;
      _entropy = nextEntropy;
      _isEntropyValid = valid;
      _isEncrypted = true;
      _encryptedAtSessionEpoch = opEpoch;
      _encryptedAtContextEpoch = preContextEpoch;
      _blake3Hash = hash;
      _sliceInfo = null;
      _isPreparingCrypto = false;
      notifyListeners();
      return PayloadStudioEncrypted(entropy: nextEntropy, blake3Hash: hash);
    } catch (e, st) {
      if (candidate != null && !candidate.isDisposed) {
        candidate.dispose();
      }
      if (!_isStillSameSessionContext(
        targetSession,
        opEpoch,
        preContextEpoch,
      )) {
        return const PayloadStudioCryptoAborted();
      }
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'payload_studio',
        stackTrace: st,
      );
      return PayloadStudioCryptoFailed(error: e);
    } finally {
      final wasPreparing = _isPreparingCrypto;
      _isPreparingCrypto = false;
      _finalizeAfterAsyncFlagCleared(notifyWhenNormal: wasPreparing);
    }
  }

  /// Slices a 256-byte opaque chunk in Rust, hashes it with BLAKE3, and disposes
  /// the temporary slice handle deterministically.
  PayloadStudioSliceResult slicePreviewChunk({
    required String Function(String hashPrefix) formatSliceInfo,
  }) {
    if (isBusy || _isDisposed || !hasPayload) {
      return const PayloadStudioSliceAborted();
    }
    S3NomiPayload? chunk;
    try {
      chunk = _payload!.sliceChunk(
        offset: BigInt.from(0),
        length: BigInt.from(256),
      );
      final chunkHash = chunk.blake3Digest();
      chunk.dispose();
      chunk = null;
      final hashPrefix = chunkHash.length > 12
          ? chunkHash.substring(0, 12)
          : chunkHash;
      final info = formatSliceInfo(hashPrefix);
      _sliceInfo = info;
      notifyListeners();
      return PayloadStudioSliced(infoText: info, hashPrefix: hashPrefix);
    } catch (e, st) {
      if (chunk != null && !chunk.isDisposed) {
        chunk.dispose();
      }
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'payload_studio',
        stackTrace: st,
      );
      return PayloadStudioSliceFailed(error: e);
    }
  }

  /// Validates [rawKey], auto-seals unencrypted high-entropy payloads in a v3
  /// envelope (`29.7`), and uploads the opaque payload to [bucket].
  Future<PayloadStudioSubmitResult> submitUpload(
    String rawKey, {
    void Function(double entropy)? onAutoEncrypted,
  }) async {
    if (isBusy || _isDisposed) return const PayloadStudioSubmitAborted();
    if (!_isEntropyValid || !hasPayload) {
      return const PayloadStudioSubmitLowEntropy();
    }

    final String key;
    try {
      key = s3ValidateUploadFileKey(rawKey);
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'payload_studio',
        stackTrace: st,
      );
      return PayloadStudioSubmitInvalidKey(error: e);
    }

    final targetSession = _activeSession;
    final targetBucket = _activeBucket;
    final opEpoch = _sessionEpoch;
    final preContextEpoch =
        ExplorerCatalogController.currentSessionContextEpoch(targetSession);
    if (targetSession.isDisposed || !targetSession.hasVaultKey()) {
      return const PayloadStudioSubmitMissingVaultKey();
    }
    if (_isEncrypted &&
        (_encryptedAtSessionEpoch != opEpoch ||
            _encryptedAtContextEpoch != preContextEpoch)) {
      return const PayloadStudioSubmitAborted();
    }

    _isUploading = true;
    _uploadingSession = targetSession;
    _uploadingBucket = targetBucket;
    _uploadingGroupId = null;
    _uploadCancelIssued = false;
    final keepaliveLease = _keepalive.acquire(reason: 'payload_studio_upload');
    _activeKeepaliveLease = keepaliveLease;
    _expirationUnsubscribe ??= _keepalive.addExpirationListener(
      cancelActiveUploadIfRunning,
    );
    notifyListeners();

    String? uploadGroupId;
    ({S3NomiSession session, bool ownsSession})? scopedUpload;
    try {
      if (!_isEncrypted) {
        final encResult = await _performEncryptInPlace(
          targetSession: targetSession,
          opEpoch: opEpoch,
          preContextEpoch: preContextEpoch,
        );
        switch (encResult) {
          case PayloadStudioCryptoFailed(:final error):
            if (!_isStillSameSessionContext(
              targetSession,
              opEpoch,
              preContextEpoch,
            )) {
              return const PayloadStudioSubmitAborted();
            }
            return PayloadStudioSubmitEncryptFailed(error: error);
          case PayloadStudioCryptoAborted():
            return const PayloadStudioSubmitAborted();
          case PayloadStudioEncrypted(:final entropy):
            if (!_isStillSameSessionContext(
                  targetSession,
                  opEpoch,
                  preContextEpoch,
                ) ||
                !_isEncrypted ||
                _encryptedAtSessionEpoch != opEpoch ||
                _encryptedAtContextEpoch != preContextEpoch ||
                !_isEntropyValid ||
                !hasPayload) {
              return const PayloadStudioSubmitAborted();
            }
            onAutoEncrypted?.call(entropy);
          case PayloadStudioAlreadyEncrypted():
            if (!_isStillSameSessionContext(
                  targetSession,
                  opEpoch,
                  preContextEpoch,
                ) ||
                !_isEncrypted ||
                _encryptedAtSessionEpoch != opEpoch ||
                _encryptedAtContextEpoch != preContextEpoch ||
                !_isEntropyValid ||
                !hasPayload) {
              return const PayloadStudioSubmitAborted();
            }
        }
      }

      if (_uploadCancelIssued ||
          !_isStillSameSessionContext(
            targetSession,
            opEpoch,
            preContextEpoch,
          )) {
        return const PayloadStudioSubmitAborted();
      }

      if (targetSession.isVaultCanaryEnforcementActive() &&
          targetBucket.trim().isNotEmpty) {
        await targetSession.verifyBucketVault(
          bucket: targetBucket,
          createCanaryIfEmpty: true,
        );
        if (_uploadCancelIssued ||
            !_isStillSameSessionContext(
              targetSession,
              opEpoch,
              preContextEpoch,
            )) {
          return const PayloadStudioSubmitAborted();
        }
      }

      uploadGroupId = nextTransferGroupId('studio_upload');
      final derived = deriveScopedSessionOrBorrow(
        targetSession,
        transferGroupId: uploadGroupId,
        bucket: targetBucket,
      );
      scopedUpload = derived;
      final uploadSession = derived.session;
      _uploadingGroupId = derived.ownsSession ? uploadGroupId : null;
      _uploadingSession = uploadSession;
      if (_uploadCancelIssued ||
          !_isStillSameSessionContext(
            targetSession,
            opEpoch,
            preContextEpoch,
          )) {
        return const PayloadStudioSubmitAborted();
      }

      final item = (_allowLinkSharing && targetSession.isSharesEligible())
          ? await uploadSession.uploadPayloadWithOptions(
              key: key,
              payload: _payload!,
              isSync: true,
              standalone: true,
              bucket: targetBucket,
            )
          : await uploadSession.uploadPayload(
              key: key,
              payload: _payload!,
              bucket: targetBucket,
            );
      if (_uploadCancelIssued ||
          !_isStillSameSessionContext(
            targetSession,
            opEpoch,
            preContextEpoch,
          )) {
        return const PayloadStudioSubmitAborted();
      }
      if (derived.ownsSession && !targetSession.isDisposed) {
        targetSession.addObject(item: item, bucket: targetBucket);
        if (!uploadSession.isDisposed) {
          final disp = uploadSession.latestCommitVerificationDisposition();
          if (disp != null) {
            targetSession.recordWebCommitVerificationDisposition(
              disposition: disp,
            );
          }
        }
      }
      if (_isWeb && s3IsCommittedDatamap(item.dataMap)) {
        await verifyCommittedDatamapSpotCheckOnWeb(
          session: targetSession,
          datamapJson: item.dataMap,
          batchOffset: item.batchOffset.toInt(),
          fileLength: item.fileLength.toInt(),
        );
        if (_uploadCancelIssued ||
            !_isStillSameSessionContext(
              targetSession,
              opEpoch,
              preContextEpoch,
            )) {
          return const PayloadStudioSubmitAborted();
        }
      }
      if (targetSession.isGatewaySessionActive() &&
          !targetSession.isOobRecoveryOnly() &&
          targetBucket.trim().isNotEmpty) {
        await targetSession.advanceActiveBucketVaultEpoch(bucket: targetBucket);
        if (_isStillSameSessionContext(
          targetSession,
          opEpoch,
          preContextEpoch,
        )) {
          unawaited(AppPersistenceService.instance.persistVaultEpochState());
        }
      }
      if (_uploadCancelIssued ||
          !_isStillSameSessionContext(
            targetSession,
            opEpoch,
            preContextEpoch,
          )) {
        return const PayloadStudioSubmitAborted();
      }
      return PayloadStudioSubmitUploaded(item: item);
    } catch (e, st) {
      if (_uploadCancelIssued ||
          !_isStillSameSessionContext(
            targetSession,
            opEpoch,
            preContextEpoch,
          )) {
        return const PayloadStudioSubmitAborted();
      }
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'payload_studio',
        stackTrace: st,
      );
      return PayloadStudioSubmitUploadFailed(error: e);
    } finally {
      if (scopedUpload != null &&
          scopedUpload.ownsSession &&
          !scopedUpload.session.isDisposed) {
        scopedUpload.session.dispose();
      }
      if (scopedUpload != null &&
          scopedUpload.ownsSession &&
          uploadGroupId != null &&
          RustLib.instance.initialized) {
        try {
          S3NomiSession.releaseTransferGroup(transferGroupId: uploadGroupId);
        } catch (_) {}
      }
      _isUploading = false;
      _uploadingSession = null;
      _uploadingBucket = null;
      _uploadingGroupId = null;
      if (identical(_activeKeepaliveLease, keepaliveLease)) {
        _activeKeepaliveLease = null;
      }
      _expirationUnsubscribe?.call();
      _expirationUnsubscribe = null;
      unawaited(_keepalive.release(keepaliveLease));
      _finalizeAfterAsyncFlagCleared(notifyWhenNormal: true);
    }
  }
}

extension PayloadStudioUploadedItemExt on PayloadStudioSubmitUploaded {
  ObjectMetadata get metadata => item;
}
