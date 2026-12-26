import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:file_picker/file_picker.dart';
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../transfers/single_file_transfer_service.dart';
import '../../utils/accessibility.dart';
import '../../utils/android_saf_bridge.dart';
import '../../utils/apple_storage_bridge.dart';
import '../../utils/diagnostic_logger.dart';
import '../../utils/platform_io.dart';
import '../../utils/qr_camera_bridge.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/s3nomi_ffi_validators.dart' show isRustFfiReady;
import '../../utils/secret_screen_protection.dart';
import '../../utils/web_runtime_config.dart';
import '../../widgets/adaptive/adaptive_context.dart';
import 'connection_auth_controller.dart';
import 'vault_posture_panels.dart';

/// Active workflow inside [GuardianRecoverySheet] (`40.2`).
enum GuardianRecoveryWorkflow { phoneCall, offlineScan, helperSend }

String _formatGuardianSetBadge(String raw) {
  final trimmed = raw.trim();
  if (trimmed.isEmpty) return '#0000';
  return trimmed.startsWith('#') ? trimmed : '#$trimmed';
}

Widget _buildRichLtrTokenText({
  required String templateWithMarker,
  required String tokenMarker,
  required String ltrToken,
  required TextStyle baseStyle,
  required TextStyle tokenStyle,
}) {
  final markerIdx = templateWithMarker.indexOf(tokenMarker);
  final prefix = markerIdx >= 0
      ? templateWithMarker.substring(0, markerIdx)
      : templateWithMarker;
  final suffix = markerIdx >= 0
      ? templateWithMarker.substring(markerIdx + tokenMarker.length)
      : '';
  return Text.rich(
    TextSpan(
      style: baseStyle,
      children: [
        if (prefix.isNotEmpty) TextSpan(text: prefix),
        if (markerIdx >= 0)
          WidgetSpan(
            alignment: PlaceholderAlignment.baseline,
            baseline: TextBaseline.alphabetic,
            child: Directionality(
              textDirection: TextDirection.ltr,
              child: Text(ltrToken, softWrap: true, style: tokenStyle),
            ),
          ),
        if (suffix.isNotEmpty) TextSpan(text: suffix),
      ],
    ),
    softWrap: true,
  );
}

/// Modal Family Guardian Shamir Recovery & Helper Forwarding Sheet (`40.2`).
///
/// Supports:
/// - Workflow A (`phoneCall`): Remote `"Phone Call with Family"` `SLOT4-SAS4-PIN4` `X-Wing` rescue
/// - Workflow B (`offlineScan`): 100% offline 2-scan optical/file rescue + optional `K_rec` P2P manifest mount
/// - Helper Sender (`helperSend`): `"Help a Family Member Recover"` opaque share forwarding
class GuardianRecoverySheet extends StatefulWidget {
  @visibleForTesting
  static Future<Uint8List?> Function()? debugGuardianFilePickerOverride;

  @visibleForTesting
  static String? debugHeldSharesCustomDirOverride;

  final S3NomiSession session;
  final ConnectionAuthController controller;
  final GuardianRecoveryWorkflow initialWorkflow;
  final VoidCallback onConnected;
  final VoidCallback? onOfflineRecoveryMounted;
  final VoidCallback? onCloseSheet;
  final Future<Uint8List?> Function()? guardianFilePickerOverride;
  final String? heldSharesCustomDirOverride;

  const GuardianRecoverySheet({
    super.key,
    required this.session,
    required this.controller,
    this.initialWorkflow = GuardianRecoveryWorkflow.phoneCall,
    required this.onConnected,
    this.onOfflineRecoveryMounted,
    this.onCloseSheet,
    this.guardianFilePickerOverride,
    this.heldSharesCustomDirOverride,
  });

  @override
  State<GuardianRecoverySheet> createState() => _GuardianRecoverySheetState();
}

class _GuardianRecoverySheetState extends State<GuardianRecoverySheet> {
  static int get _maxLocalGuardianCardFileBytes =>
      kIsWeb ? 96 * 1024 * 1024 : 192 * 1024 * 1024;
  static const int _maxRelayHelperShareFileBytes = 4 * 1024 * 1024;
  static String get _localGuardianCardTooLargeMessage => kIsWeb
      ? 'Guardian safety card file exceeds 96 MiB limit'
      : 'Guardian safety card file exceeds 192 MiB limit';
  static const String _relayHelperShareTooLargeMessage =
      'Guardian safety card file exceeds 4 MiB limit';
  static String get _defaultPairingSiteOrigin =>
      resolveDefaultPairingRelayOrigin(isWeb: kIsWeb);

  late GuardianRecoveryWorkflow _selectedWorkflow;
  late final TextEditingController _manualShareUriCtrl;
  late final TextEditingController _rescueRelayOriginCtrl;
  late final TextEditingController _helperPairingCodeCtrl;
  late final TextEditingController _helperRelayOriginCtrl;
  bool _hadVaultKeyOnOpen = false;
  bool _wasAwaitingReviewOnOpen = false;
  bool _didAutoCloseOnUnlock = false;

  bool _offlineManifestMode = false;
  List<HeldGuardianShareInfo> _heldShares = const <HeldGuardianShareInfo>[];
  bool _isLoadingHeldShares = false;
  String? _selectedHeldShareId;
  Uint8List? _helperPickedShareBytes;
  String? _helperPickedFileName;
  bool _isHelperSending = false;
  String? _helperSuccessMessage;
  String? _helperErrorMessage;
  String? _localRecoveryError;

  @override
  void initState() {
    super.initState();
    _selectedWorkflow = widget.initialWorkflow;
    final initialOrigin =
        widget.controller.lastPairingSiteOrigin?.trim().isNotEmpty == true
        ? widget.controller.lastPairingSiteOrigin!.trim()
        : _defaultPairingSiteOrigin;
    _manualShareUriCtrl = TextEditingController();
    _rescueRelayOriginCtrl = TextEditingController(text: initialOrigin);
    _helperPairingCodeCtrl = TextEditingController();
    _helperRelayOriginCtrl = TextEditingController(text: initialOrigin);
    _hadVaultKeyOnOpen =
        !widget.session.isDisposed && widget.session.hasVaultKey();
    _wasAwaitingReviewOnOpen =
        widget.controller.awaitingPostGuardianRestoreReview;
    widget.controller.addListener(_handleControllerChanged);
    unawaited(_loadHeldShares());
  }

  bool _isSessionUnlockedOnlineForReview() {
    if (widget.session.isDisposed || !widget.session.hasVaultKey()) {
      return false;
    }
    try {
      if (widget.session.isOobRecoveryOnly()) {
        return false;
      }
    } on NoSuchMethodError {
      // Minimal test session mocks may not implement isOobRecoveryOnly.
    }
    return true;
  }

  void _handleControllerChanged() {
    if (!mounted ||
        _didAutoCloseOnUnlock ||
        widget.controller.isConnecting ||
        !_isSessionUnlockedOnlineForReview()) {
      return;
    }
    final unlockedForReview =
        !_wasAwaitingReviewOnOpen &&
        widget.controller.awaitingPostGuardianRestoreReview;
    final unlockedFromLocked =
        !_hadVaultKeyOnOpen && widget.controller.restoredViaGuardianRescue;
    if (unlockedForReview || unlockedFromLocked) {
      _closeSheet();
    }
  }

  void _scrubHelperPickedShare() {
    final buf = _helperPickedShareBytes;
    if (buf != null && buf.isNotEmpty) {
      buf.fillRange(0, buf.length, 0);
    }
    _helperPickedShareBytes = null;
    _helperPickedFileName = null;
  }

  @override
  void dispose() {
    widget.controller.removeListener(_handleControllerChanged);
    _scrubHelperPickedShare();
    _manualShareUriCtrl.dispose();
    _rescueRelayOriginCtrl.dispose();
    _helperPairingCodeCtrl.dispose();
    _helperRelayOriginCtrl.dispose();
    super.dispose();
  }

  void _announce(String message) {
    if (mounted) {
      AppAccessibility.announce(context, message);
    }
  }

  void _closeSheet() {
    _didAutoCloseOnUnlock = true;
    if (widget.onCloseSheet != null) {
      widget.onCloseSheet!();
      return;
    }
    if (mounted && (Navigator.maybeOf(context)?.canPop() ?? false)) {
      Navigator.of(context).pop();
    }
  }

  void _handleRecoveryConnected() {
    _closeSheet();
    widget.onConnected();
  }

  void _handleRecoveryOfflineMounted() {
    _closeSheet();
    (widget.onOfflineRecoveryMounted ?? widget.onConnected)();
  }

  static void _scrubMobileTempPath(String path) {
    SingleFileTransferService.scrubPickedMobileTempFileIfApplicable(path);
    if (AndroidSafBridge.isAndroidPlatform) {
      unawaited(
        AndroidSafBridge.wipeAndClearAndroidPickedFiles(<String?>[path]),
      );
    } else if (AppleStorageBridge.isIOSPlatform) {
      unawaited(AppleStorageBridge.wipeAndClearIOSPickedFiles(<String?>[path]));
    }
  }

  static Future<Uint8List> _readBoundedByteStream(
    Stream<List<int>> stream, {
    required int maxBytes,
    required String tooLargeMessage,
  }) async {
    final builder = BytesBuilder(copy: false);
    await for (final chunk in stream) {
      if (builder.length + chunk.length > maxBytes) {
        final partial = builder.takeBytes();
        partial.fillRange(0, partial.length, 0);
        throw S3nomiError(
          code: S3nomiErrorCode.objectTooLargeForBuffer,
          message: tooLargeMessage,
        );
      }
      builder.add(chunk);
    }
    return builder.takeBytes();
  }

  static Future<Uint8List> _readPickedGuardianFile({
    required String? rawPath,
    required Stream<List<int>> Function() readStream,
    required int maxBytes,
    required String tooLargeMessage,
  }) async {
    final path = rawPath?.trim();
    if (path != null && path.isNotEmpty) {
      try {
        return await readVerifiedLocalSecretFile(
          path: path,
          maxBytes: BigInt.from(maxBytes),
        );
      } finally {
        _scrubMobileTempPath(path);
      }
    }
    return _readBoundedByteStream(
      readStream(),
      maxBytes: maxBytes,
      tooLargeMessage: tooLargeMessage,
    );
  }

  Future<({Uint8List bytes, String fileName})?> _pickSingleGuardianFile({
    required int maxBytes,
    required String tooLargeMessage,
  }) async {
    final override =
        widget.guardianFilePickerOverride ??
        GuardianRecoverySheet.debugGuardianFilePickerOverride;
    if (override != null) {
      final bytes = await override();
      if (bytes == null || bytes.isEmpty) {
        return null;
      }
      if (!mounted) {
        bytes.fillRange(0, bytes.length, 0);
        return null;
      }
      return (bytes: bytes, fileName: 'guardian-card.s3nomi-guardian');
    }

    if (kIsWeb) {
      final picked = await pickFilesForUploadOnWeb(allowMultiple: false);
      if (picked == null || picked.isEmpty) return null;
      final first = picked.first;
      final len = await first.getLength();
      if (len > maxBytes) {
        throw S3nomiError(
          code: S3nomiErrorCode.objectTooLargeForBuffer,
          message: tooLargeMessage,
        );
      }
      final bytes = await _readBoundedByteStream(
        first.openRead(),
        maxBytes: maxBytes,
        tooLargeMessage: tooLargeMessage,
      );
      final leaf = first.relPath.contains('/')
          ? first.relPath.substring(first.relPath.lastIndexOf('/') + 1)
          : first.relPath;
      return (
        bytes: bytes,
        fileName: leaf.isNotEmpty ? leaf : 'guardian-card.s3nomi-guardian',
      );
    }

    final picked = await FilePicker.pickFile();
    if (picked == null) return null;
    final name = picked.name.isNotEmpty
        ? picked.name
        : 'guardian-card.s3nomi-guardian';
    final bytes = await _readPickedGuardianFile(
      rawPath: picked.path,
      readStream: picked.readAsByteStream,
      maxBytes: maxBytes,
      tooLargeMessage: tooLargeMessage,
    );
    return (bytes: bytes, fileName: name);
  }

  Future<List<Uint8List>?> _pickMultipleGuardianFileBytes() async {
    final override =
        widget.guardianFilePickerOverride ??
        GuardianRecoverySheet.debugGuardianFilePickerOverride;
    if (override != null) {
      final single = await override();
      if (single == null || single.isEmpty) {
        return null;
      }
      if (!mounted) {
        single.fillRange(0, single.length, 0);
        return null;
      }
      return <Uint8List>[single];
    }

    final maxBytes = _maxLocalGuardianCardFileBytes;
    final tooLargeMessage = _localGuardianCardTooLargeMessage;
    if (kIsWeb) {
      final picked = await pickFilesForUploadOnWeb(allowMultiple: true);
      if (picked == null || picked.isEmpty) return null;
      final out = <Uint8List>[];
      try {
        for (final slice in picked) {
          final len = await slice.getLength();
          if (len > maxBytes) {
            throw S3nomiError(
              code: S3nomiErrorCode.objectTooLargeForBuffer,
              message: tooLargeMessage,
            );
          }
          out.add(
            await _readBoundedByteStream(
              slice.openRead(),
              maxBytes: maxBytes,
              tooLargeMessage: tooLargeMessage,
            ),
          );
        }
        return out;
      } catch (_) {
        for (final buf in out) {
          if (buf.isNotEmpty) buf.fillRange(0, buf.length, 0);
        }
        rethrow;
      }
    }

    final picked = await FilePicker.pickFiles();
    if (picked.isEmpty) return null;
    final out = <Uint8List>[];
    try {
      for (final f in picked) {
        out.add(
          await _readPickedGuardianFile(
            rawPath: f.path,
            readStream: f.readAsByteStream,
            maxBytes: maxBytes,
            tooLargeMessage: tooLargeMessage,
          ),
        );
      }
      return out;
    } catch (_) {
      for (final buf in out) {
        if (buf.isNotEmpty) buf.fillRange(0, buf.length, 0);
      }
      rethrow;
    }
  }

  Future<void> _loadHeldShares() async {
    if (_isLoadingHeldShares || !mounted) return;
    setState(() => _isLoadingHeldShares = true);
    try {
      if (!isRustFfiReady) {
        if (mounted) {
          setState(() {
            _heldShares = const <HeldGuardianShareInfo>[];
            _selectedHeldShareId = null;
            _isLoadingHeldShares = false;
          });
        }
        return;
      }
      final effectiveDir =
          widget.heldSharesCustomDirOverride ??
          GuardianRecoverySheet.debugHeldSharesCustomDirOverride;
      final loaded = await listHeldGuardianShares(customDir: effectiveDir);
      if (!mounted) return;
      setState(() {
        _heldShares = loaded;
        final stillValid =
            _selectedHeldShareId != null &&
            loaded.any((s) => s.shareId == _selectedHeldShareId);
        if (!stillValid) {
          _selectedHeldShareId = loaded.isNotEmpty
              ? loaded.first.shareId
              : null;
        }
        _isLoadingHeldShares = false;
      });
    } catch (_) {
      if (!mounted) return;
      setState(() {
        _heldShares = const <HeldGuardianShareInfo>[];
        _selectedHeldShareId = null;
        _isLoadingHeldShares = false;
      });
    }
  }

  void _selectWorkflow(GuardianRecoveryWorkflow workflow) {
    if (!mounted) return;
    setState(() {
      _selectedWorkflow = workflow;
      _localRecoveryError = null;
      _helperErrorMessage = null;
      _helperSuccessMessage = null;
    });
    if (workflow == GuardianRecoveryWorkflow.helperSend) {
      unawaited(_loadHeldShares());
    }
  }

  Future<void> _handleScanCamera({required bool offlineManifestOnly}) async {
    if (widget.controller.isBusy || widget.session.isDisposed) return;
    final viewfinderLabels = QrScannerViewfinderLabels.fromL10n(context.l10n);
    final cancelToken = QrScanCancellationToken();
    var errorHandledInsideFrame = false;
    setState(() => _localRecoveryError = null);
    PairingConsumeOutcome? acceptedOutcome;
    try {
      final scanned = await QrCameraBridge.scanQrWithLiveViewfinder(
        labels: viewfinderLabels,
        cancelToken: cancelToken,
        onFrame: (frame) async {
          try {
            return await widget.controller.tryStageGuardianQrLumaFrame(
              frame: frame,
              offlineManifestOnly: offlineManifestOnly,
              resolveL10n: () => context.l10n,
              isMounted: () => mounted,
              announce: _announce,
              onConnected: _handleRecoveryConnected,
              onOfflineRecoveryMounted: _handleRecoveryOfflineMounted,
              onOutcome: (outcome) => acceptedOutcome = outcome,
              isCancelled: () => cancelToken.isCancelled,
            );
          } catch (_) {
            errorHandledInsideFrame = true;
            rethrow;
          }
        },
      );
      if (scanned &&
          mounted &&
          !cancelToken.isCancelled &&
          acceptedOutcome?.unlockedProfile != null &&
          _isSessionUnlockedOnlineForReview()) {
        _closeSheet();
      }
    } on QrCameraException catch (e, st) {
      if (e.kind == QrCameraFailureKind.cancelled) {
        return;
      }
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'guardian_qr_camera',
        stackTrace: st,
      );
      if (!mounted) return;
      final l10n = context.l10n;
      final msg = switch (e.kind) {
        QrCameraFailureKind.permissionDenied =>
          l10n.errorCameraPermissionDenied,
        QrCameraFailureKind.unavailable => l10n.errorCameraUnavailable,
        QrCameraFailureKind.cancelled => null,
      };
      if (msg != null) {
        setState(() => _localRecoveryError = msg);
        widget.controller.reportPostureError(msg, _announce);
      }
    } catch (e, st) {
      if (S3nomiErrorFormatter.isCancelled(e)) return;
      if (!errorHandledInsideFrame) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'guardian_qr_camera',
          stackTrace: st,
        );
      }
      if (!mounted) return;
      final msg = S3nomiErrorFormatter.format(e, context.l10n);
      setState(() => _localRecoveryError = msg);
      if (!errorHandledInsideFrame) {
        widget.controller.reportPostureError(msg, _announce);
      }
    }
  }

  Future<void> _handlePickShareFiles({
    required bool allowMultiple,
    required bool offlineManifestOnly,
  }) async {
    if (widget.controller.isBusy || widget.session.isDisposed) return;
    setState(() => _localRecoveryError = null);
    final List<Uint8List> buffers = <Uint8List>[];
    try {
      if (allowMultiple) {
        final picked = await _pickMultipleGuardianFileBytes();
        if (picked == null || picked.isEmpty) return;
        buffers.addAll(picked);
      } else {
        final single = await _pickSingleGuardianFile(
          maxBytes: _maxLocalGuardianCardFileBytes,
          tooLargeMessage: _localGuardianCardTooLargeMessage,
        );
        if (single == null) return;
        buffers.add(single.bytes);
      }
      if (!mounted) return;
      for (final buf in buffers) {
        if (!mounted || widget.session.isDisposed) break;
        final outcome = await widget.controller.stageGuardianShareBytes(
          shareBytes: buf,
          offlineManifestOnly: offlineManifestOnly,
          resolveL10n: () => context.l10n,
          isMounted: () => mounted,
          announce: _announce,
          onConnected: _handleRecoveryConnected,
          onOfflineRecoveryMounted: _handleRecoveryOfflineMounted,
        );
        if (outcome == null || outcome.unlockedProfile != null) {
          if (mounted &&
              outcome?.unlockedProfile != null &&
              _isSessionUnlockedOnlineForReview()) {
            _closeSheet();
          }
          break;
        }
      }
    } catch (e, st) {
      if (S3nomiErrorFormatter.isCancelled(e)) return;
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'guardian_share_file',
        stackTrace: st,
      );
      if (!mounted) return;
      final msg = S3nomiErrorFormatter.format(e, context.l10n);
      setState(() => _localRecoveryError = msg);
      widget.controller.reportPostureError(msg, _announce);
    } finally {
      for (final buf in buffers) {
        if (buf.isNotEmpty) {
          buf.fillRange(0, buf.length, 0);
        }
      }
    }
  }

  Future<void> _handleStageManualUri({
    required bool offlineManifestOnly,
  }) async {
    if (widget.controller.isBusy || widget.session.isDisposed) return;
    setState(() => _localRecoveryError = null);
    final raw = _manualShareUriCtrl.text.trim();
    if (raw.isEmpty) {
      AppDiagnosticLogger.instance.recordOperationalError(
        const S3nomiError(
          code: S3nomiErrorCode.guardianShareCorrupt,
          message: 'Guardian share input is empty',
        ),
        source: 'guardian_stage',
      );
      final msg = S3nomiErrorFormatter.localizedSummary(
        S3nomiErrorCode.guardianShareCorrupt,
        context.l10n,
      );
      setState(() => _localRecoveryError = msg);
      widget.controller.reportPostureError(msg, _announce);
      return;
    }
    final bytes = Uint8List.fromList(utf8.encode(raw));
    try {
      final outcome = await widget.controller.stageGuardianShareBytes(
        shareBytes: bytes,
        offlineManifestOnly: offlineManifestOnly,
        resolveL10n: () => context.l10n,
        isMounted: () => mounted,
        announce: _announce,
        onConnected: _handleRecoveryConnected,
        onOfflineRecoveryMounted: _handleRecoveryOfflineMounted,
      );
      if (mounted && outcome != null) {
        _manualShareUriCtrl.clear();
        if (outcome.unlockedProfile != null &&
            _isSessionUnlockedOnlineForReview()) {
          _closeSheet();
        }
      }
    } finally {
      if (bytes.isNotEmpty) {
        bytes.fillRange(0, bytes.length, 0);
      }
    }
  }

  Future<void> _handleHelperPickOneOffShareFile() async {
    if (widget.controller.isBusy ||
        _isHelperSending ||
        widget.session.isDisposed) {
      return;
    }
    setState(() {
      _helperErrorMessage = null;
      _helperSuccessMessage = null;
    });
    try {
      final picked = await _pickSingleGuardianFile(
        maxBytes: _maxRelayHelperShareFileBytes,
        tooLargeMessage: _relayHelperShareTooLargeMessage,
      );
      if (picked == null) return;
      if (!mounted) {
        if (picked.bytes.isNotEmpty) {
          picked.bytes.fillRange(0, picked.bytes.length, 0);
        }
        return;
      }
      setState(() {
        _scrubHelperPickedShare();
        _helperPickedShareBytes = picked.bytes;
        _helperPickedFileName = picked.fileName;
      });
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'guardian_helper_pick',
        stackTrace: st,
      );
      if (!mounted) return;
      final msg = S3nomiErrorFormatter.format(e, context.l10n);
      setState(() => _helperErrorMessage = msg);
      _announce(msg);
    }
  }

  Future<void> _handleHelperSendShare() async {
    if (widget.controller.isBusy ||
        _isHelperSending ||
        widget.session.isDisposed) {
      return;
    }
    final l10n = context.l10n;
    final pairingCode = _helperPairingCodeCtrl.text.trim();
    if (pairingCode.isEmpty) {
      setState(() {
        _helperSuccessMessage = null;
        _helperErrorMessage = l10n.errorPairingCodeInvalid;
      });
      _announce(l10n.errorPairingCodeInvalid);
      return;
    }
    final hasPickedFile =
        _helperPickedShareBytes != null && _helperPickedShareBytes!.isNotEmpty;
    final heldShareId = _selectedHeldShareId;
    if (!hasPickedFile && heldShareId == null) {
      setState(() {
        _helperSuccessMessage = null;
        _helperErrorMessage = l10n.guardianHelperNoHeldSharesHint;
      });
      _announce(l10n.guardianHelperNoHeldSharesHint);
      return;
    }

    setState(() {
      _isHelperSending = true;
      _helperErrorMessage = null;
      _helperSuccessMessage = null;
    });

    final origin = _helperRelayOriginCtrl.text.trim();
    final effectiveOrigin = origin.isEmpty ? null : origin;
    try {
      if (hasPickedFile) {
        final rawBytes = _helperPickedShareBytes!;
        try {
          await widget.session.forwardGuardianShareBytesToPairingCode(
            rawShareOrKitBytes: rawBytes,
            pairingCode: pairingCode,
            siteOrigin: effectiveOrigin,
          );
        } finally {
          _scrubHelperPickedShare();
        }
      } else {
        final effectiveDir =
            widget.heldSharesCustomDirOverride ??
            GuardianRecoverySheet.debugHeldSharesCustomDirOverride;
        await widget.session.forwardHeldGuardianShareToPairingCode(
          shareId: heldShareId!,
          pairingCode: pairingCode,
          siteOrigin: effectiveOrigin,
          customDir: effectiveDir,
        );
      }
      if (!mounted) return;
      final successMsg = context.l10n.guardianHelperShareSentSuccess;
      _helperPairingCodeCtrl.clear();
      setState(() {
        _helperSuccessMessage = successMsg;
        _helperErrorMessage = null;
      });
      _announce(successMsg);
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'guardian_helper_send',
        stackTrace: st,
      );
      if (!mounted) return;
      final errMsg = S3nomiErrorFormatter.format(e, context.l10n);
      setState(() {
        _helperSuccessMessage = null;
        _helperErrorMessage = errMsg;
      });
      _announce(errMsg);
    } finally {
      if (hasPickedFile) {
        _scrubHelperPickedShare();
      }
      if (mounted) {
        setState(() => _isHelperSending = false);
      }
    }
  }

  Widget _buildCloseButton({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
  }) {
    final fg = style.isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0F172A);
    final Widget control;
    if (style.isCupertino) {
      control = cupertino.CupertinoButton(
        key: AppKeys.btnCloseGuardianRecoverySheet,
        minimumSize: const Size(48, 48),
        padding: EdgeInsets.zero,
        onPressed: _closeSheet,
        child: Icon(
          cupertino.CupertinoIcons.clear_circled,
          size: 24,
          color: fg,
        ),
      );
    } else if (useFluent) {
      control = ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: fluent.IconButton(
          key: AppKeys.btnCloseGuardianRecoverySheet,
          icon: Icon(fluent.FluentIcons.chrome_close, size: 16, color: fg),
          onPressed: _closeSheet,
        ),
      );
    } else {
      control = IconButton(
        key: AppKeys.btnCloseGuardianRecoverySheet,
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        tooltip: l10n.closeDialogTooltip,
        icon: Icon(Icons.close, color: fg),
        onPressed: _closeSheet,
      );
    }

    return Semantics(
      button: true,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.closeDialogTooltip,
      ),
      child: control,
    );
  }

  Widget _buildWorkflowTab({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required Key tabKey,
    required GuardianRecoveryWorkflow workflow,
    required String label,
    required IconData materialIcon,
    required IconData cupertinoIcon,
    required IconData fluentIcon,
  }) {
    final isDark = style.isDark;
    final selected = _selectedWorkflow == workflow;
    final bg = selected
        ? (isDark ? const Color(0xFF0B192C) : const Color(0xFFE0F2FE))
        : (isDark ? const Color(0xFF0F172A) : const Color(0xFFFFFFFF));
    final fg = selected
        ? (isDark ? const Color(0xFFBAE6FD) : const Color(0xFF0C4A6E))
        : (isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0F172A));
    final border = selected
        ? (isDark ? const Color(0xFF38BDF8) : const Color(0xFF0369A1))
        : (isDark ? const Color(0xFF475569) : const Color(0xFFCBD5E1));
    final iconData = style.isCupertino
        ? cupertinoIcon
        : (useFluent ? fluentIcon : materialIcon);

    final rowContent = Padding(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          Icon(iconData, size: 18, color: fg),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              label,
              softWrap: true,
              style: TextStyle(
                fontFamily: style.fontFamily,
                color: fg,
                fontWeight: selected ? FontWeight.bold : FontWeight.w600,
                fontSize: 13.5,
              ),
            ),
          ),
          if (selected) ...[
            const SizedBox(width: 8),
            Icon(
              style.isCupertino
                  ? cupertino.CupertinoIcons.check_mark_circled_solid
                  : (useFluent
                        ? fluent.FluentIcons.check_mark
                        : Icons.check_circle),
              size: 18,
              color: fg,
            ),
          ],
        ],
      ),
    );

    void onTap() => _selectWorkflow(workflow);

    final Widget control;
    if (style.isCupertino) {
      control = Container(
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: border, width: selected ? 1.5 : 1.0),
        ),
        child: cupertino.CupertinoButton(
          key: tabKey,
          minimumSize: const Size(48, 48),
          padding: EdgeInsets.zero,
          color: Colors.transparent,
          borderRadius: BorderRadius.circular(10),
          onPressed: onTap,
          child: rowContent,
        ),
      );
    } else if (useFluent) {
      control = ConstrainedBox(
        constraints: const BoxConstraints(
          minWidth: double.infinity,
          minHeight: 48,
        ),
        child: fluent.Button(
          key: tabKey,
          style: fluent.ButtonStyle(
            backgroundColor: fluent.WidgetStateProperty.all(bg),
            foregroundColor: fluent.WidgetStateProperty.all(fg),
            padding: fluent.WidgetStateProperty.all(EdgeInsets.zero),
            shape: fluent.WidgetStateProperty.all(
              RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(6),
                side: BorderSide(color: border, width: selected ? 1.5 : 1.0),
              ),
            ),
          ),
          onPressed: onTap,
          child: rowContent,
        ),
      );
    } else {
      control = Material(
        color: bg,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(10),
          side: BorderSide(color: border, width: selected ? 1.5 : 1.0),
        ),
        child: InkWell(
          key: tabKey,
          borderRadius: BorderRadius.circular(10),
          onTap: onTap,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 48),
            child: rowContent,
          ),
        ),
      );
    }

    return Semantics(
      button: true,
      selected: selected,
      inMutuallyExclusiveGroup: true,
      attributedLabel: AppAccessibility.attributed(context, label),
      child: control,
    );
  }

  Widget _buildQuorumProgressBadge({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required GuardianQuorumProgress progress,
    required StartedPairingCodeInfo? activePairingInfo,
    required bool isBusy,
  }) {
    final isDark = style.isDark;
    final fg = style.successForeground;
    final bg = isDark ? const Color(0xFF0A2917) : const Color(0xFFECFDF5);
    final border = isDark ? const Color(0xFF34D399) : const Color(0xFF059669);
    final setBadge = _formatGuardianSetBadge(progress.setCode);
    final useSecondCodePrompt =
        activePairingInfo != null && progress.collectedShares >= 1;
    const tokenMarker = '__S3NOMI_GUARDIAN_SET__';
    final fullText = useSecondCodePrompt
        ? l10n.guardianSecondRescueCodePrompt(
            progress.collectedShares,
            progress.requiredThreshold,
            setBadge,
          )
        : l10n.guardianQuorumProgressReadyBadge(
            progress.collectedShares,
            progress.requiredThreshold,
            setBadge,
          );
    final template = useSecondCodePrompt
        ? l10n.guardianSecondRescueCodePrompt(
            progress.collectedShares,
            progress.requiredThreshold,
            tokenMarker,
          )
        : l10n.guardianQuorumProgressReadyBadge(
            progress.collectedShares,
            progress.requiredThreshold,
            tokenMarker,
          );
    final baseTextStyle = TextStyle(
      fontFamily: style.fontFamily,
      color: fg,
      fontWeight: FontWeight.bold,
      fontSize: 13,
    );
    final badgeTokenStyle = TextStyle(
      fontFamily: style.monoFontFamily,
      color: fg,
      fontWeight: FontWeight.bold,
      fontSize: 13,
    );
    final checkIcon = style.isCupertino
        ? cupertino.CupertinoIcons.checkmark_shield
        : (useFluent
              ? fluent.FluentIcons.shield
              : Icons.verified_user_outlined);

    return Semantics(
      container: true,
      liveRegion: true,
      attributedLabel: AppAccessibility.attributed(context, fullText),
      child: Container(
        key: AppKeys.badgeGuardianQuorumProgress,
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: border, width: 1.5),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(checkIcon, size: 20, color: fg),
                const SizedBox(width: 8),
                Expanded(
                  child: _buildRichLtrTokenText(
                    templateWithMarker: template,
                    tokenMarker: tokenMarker,
                    ltrToken: setBadge,
                    baseStyle: baseTextStyle,
                    tokenStyle: badgeTokenStyle,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10),
            buildAdaptivePostureButton(
              context: context,
              style: style,
              useFluent: useFluent,
              buttonKey: AppKeys.btnGuardianClearStagedShares,
              label: l10n.guardianClearStagedSharesButton,
              materialIcon: Icons.refresh_outlined,
              cupertinoIcon: cupertino.CupertinoIcons.refresh,
              fluentIcon: fluent.FluentIcons.cancel,
              onPressed: isBusy
                  ? null
                  : () => widget.controller.clearStagedGuardianRescueShares(
                      resolveL10n: () => context.l10n,
                      announce: _announce,
                    ),
              destructive: true,
              fullWidth: true,
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildStatusCallout({
    required AdaptiveShellStyle style,
    required String message,
    required bool isSuccess,
  }) {
    final fg = isSuccess ? style.successForeground : style.errorForeground;
    final bg = isSuccess
        ? (style.isDark ? const Color(0xFF0A2917) : const Color(0xFFECFDF5))
        : (style.isDark ? const Color(0xFF3B1219) : const Color(0xFFFEF2F2));
    final border = isSuccess
        ? (style.isDark ? const Color(0xFF34D399) : const Color(0xFF059669))
        : fg;
    return Semantics(
      liveRegion: true,
      child: Container(
        padding: const EdgeInsets.all(10),
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: border, width: 1.2),
        ),
        child: Text(
          message,
          softWrap: true,
          style: TextStyle(
            fontFamily: style.fontFamily,
            color: fg,
            fontSize: 12.5,
            fontWeight: FontWeight.w600,
          ),
        ),
      ),
    );
  }

  Widget _buildLocalCardStagingControls({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required bool isBusy,
    required bool allowMultipleFiles,
    required bool offlineManifestOnly,
  }) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (QrCameraBridge.isSupported) ...[
          buildAdaptivePostureButton(
            context: context,
            style: style,
            useFluent: useFluent,
            buttonKey: AppKeys.btnGuardianScanLocalCardCamera,
            label: l10n.guardianScanSafetyCardCameraButton,
            materialIcon: Icons.photo_camera_outlined,
            cupertinoIcon: cupertino.CupertinoIcons.camera_viewfinder,
            fluentIcon: fluent.FluentIcons.camera,
            onPressed: isBusy
                ? null
                : () => unawaited(
                    _handleScanCamera(offlineManifestOnly: offlineManifestOnly),
                  ),
            primary: allowMultipleFiles,
            fullWidth: true,
          ),
          const SizedBox(height: 8),
        ],
        buildAdaptivePostureButton(
          context: context,
          style: style,
          useFluent: useFluent,
          buttonKey: AppKeys.btnGuardianPickLocalCardFile,
          label: l10n.guardianLoadSafetyCardFileButton,
          materialIcon: Icons.file_open_outlined,
          cupertinoIcon: cupertino.CupertinoIcons.doc_text,
          fluentIcon: fluent.FluentIcons.open_file,
          onPressed: isBusy
              ? null
              : () => unawaited(
                  _handlePickShareFiles(
                    allowMultiple: allowMultipleFiles,
                    offlineManifestOnly: offlineManifestOnly,
                  ),
                ),
          primary: allowMultipleFiles && !QrCameraBridge.isSupported,
          fullWidth: true,
        ),
        const SizedBox(height: 10),
        Directionality(
          textDirection: TextDirection.ltr,
          child: buildAdaptivePostureTextField(
            context: context,
            style: style,
            useFluent: useFluent,
            fieldKey: AppKeys.inputGuardianManualShareUri,
            controller: _manualShareUriCtrl,
            enabled: !isBusy,
            minLines: 1,
            maxLines: 3,
            labelText: l10n.guardianManualShareUriLabel,
            hintText: l10n.guardianManualShareUriHint,
            materialIcon: Icons.qr_code_2_outlined,
          ),
        ),
        const SizedBox(height: 8),
        buildAdaptivePostureButton(
          context: context,
          style: style,
          useFluent: useFluent,
          buttonKey: AppKeys.btnGuardianStageManualShare,
          label: l10n.guardianStageShareButton,
          materialIcon: Icons.add_circle_outline,
          cupertinoIcon: cupertino.CupertinoIcons.add_circled,
          fluentIcon: fluent.FluentIcons.add,
          onPressed: isBusy
              ? null
              : () => unawaited(
                  _handleStageManualUri(
                    offlineManifestOnly: offlineManifestOnly,
                  ),
                ),
          fullWidth: true,
        ),
      ],
    );
  }

  Widget _buildPhoneCallWorkflow({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required bool isBusy,
  }) {
    final activeInfo = widget.controller.activePairingInfo;
    final remainingSeconds = widget.controller.pairingRemainingSeconds;
    final isDark = style.isDark;
    final codeBg = isDark ? const Color(0xFF050B14) : const Color(0xFFFFFFFF);
    final codeFg = isDark ? const Color(0xFFFFFFFF) : const Color(0xFF000000);
    final codeBorder = isDark
        ? const Color(0xFF38BDF8)
        : const Color(0xFF0369A1);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          l10n.guardianPhoneCallStep1Helper,
          softWrap: true,
          style: TextStyle(
            fontFamily: style.fontFamily,
            fontSize: 12.5,
            color: style.mutedTextColor,
          ),
        ),
        const SizedBox(height: 10),
        _buildLocalCardStagingControls(
          context: context,
          l10n: l10n,
          style: style,
          useFluent: useFluent,
          isBusy: isBusy,
          allowMultipleFiles: false,
          offlineManifestOnly: false,
        ),
        const SizedBox(height: 14),
        Directionality(
          textDirection: TextDirection.ltr,
          child: buildAdaptivePostureTextField(
            context: context,
            style: style,
            useFluent: useFluent,
            fieldKey: AppKeys.inputGuardianRescueRelayOrigin,
            controller: _rescueRelayOriginCtrl,
            enabled: !isBusy && !widget.controller.isStartingPairing,
            labelText: l10n.pairingRelayOriginLabel,
            hintText: l10n.pairingRelayOriginHint,
            materialIcon: Icons.dns_outlined,
          ),
        ),
        const SizedBox(height: 12),
        if (activeInfo == null)
          buildAdaptivePostureButton(
            context: context,
            style: style,
            useFluent: useFluent,
            buttonKey: AppKeys.btnGuardianStartRescueCode,
            label: l10n.guardianGetRescueCodeButton,
            materialIcon: Icons.phonelink_lock_outlined,
            cupertinoIcon: cupertino.CupertinoIcons.device_phone_portrait,
            fluentIcon: fluent.FluentIcons.devices3,
            onPressed: (isBusy || widget.controller.isStartingPairing)
                ? null
                : () => unawaited(
                    widget.controller.startPairingCodeSession(
                      siteOrigin: _rescueRelayOriginCtrl.text,
                      resolveL10n: () => context.l10n,
                      isMounted: () => mounted,
                      announce: _announce,
                      onConnected: _handleRecoveryConnected,
                      onOfflineRecoveryMounted: _handleRecoveryOfflineMounted,
                    ),
                  ),
            primary: true,
            fullWidth: true,
          )
        else ...[
          Container(
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: codeBg,
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: codeBorder, width: 1.5),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Center(
                    child: FittedBox(
                      fit: BoxFit.scaleDown,
                      child: Semantics(
                        readOnly: true,
                        attributedLabel: AppAccessibility.attributed(
                          context,
                          activeInfo.formattedCode,
                        ),
                        child: Text(
                          activeInfo.formattedCode,
                          key: AppKeys.textGuardianActiveRescueCode,
                          softWrap: false,
                          textAlign: TextAlign.center,
                          style: TextStyle(
                            fontFamily: style.monoFontFamily,
                            fontSize: 28,
                            fontWeight: FontWeight.w800,
                            letterSpacing: 2.0,
                            color: codeFg,
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 10),
                Text(
                  l10n.guardianPhoneCallCodeInstructions(remainingSeconds),
                  softWrap: true,
                  style: TextStyle(
                    fontFamily: style.fontFamily,
                    color: codeFg,
                    fontSize: 12.5,
                  ),
                ),
                const SizedBox(height: 8),
                Semantics(
                  liveRegion: true,
                  child: Text(
                    l10n.pairingCodeCountdownLabel(remainingSeconds),
                    key: AppKeys.textGuardianRescueCountdown,
                    softWrap: true,
                    style: TextStyle(
                      fontFamily: style.fontFamily,
                      color: isDark
                          ? const Color(0xFF7DD3FC)
                          : const Color(0xFF0C4A6E),
                      fontWeight: FontWeight.bold,
                      fontSize: 13,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 10),
          buildAdaptivePostureButton(
            context: context,
            style: style,
            useFluent: useFluent,
            buttonKey: AppKeys.btnGuardianPollRescueCodeNow,
            label: l10n.checkPairingCodeNowButton,
            materialIcon: Icons.refresh_outlined,
            cupertinoIcon: cupertino.CupertinoIcons.refresh,
            fluentIcon: fluent.FluentIcons.refresh,
            onPressed: (isBusy || widget.controller.isPollingPairing)
                ? null
                : () => unawaited(() async {
                    await widget.controller.pollPairingSlotNow(
                      resolveL10n: () => context.l10n,
                      isMounted: () => mounted,
                      announce: _announce,
                      onConnected: _handleRecoveryConnected,
                      onOfflineRecoveryMounted: _handleRecoveryOfflineMounted,
                    );
                    if (mounted &&
                        !_hadVaultKeyOnOpen &&
                        _isSessionUnlockedOnlineForReview()) {
                      _closeSheet();
                    }
                  }()),
            primary: true,
            fullWidth: true,
          ),
          const SizedBox(height: 8),
          buildAdaptivePostureButton(
            context: context,
            style: style,
            useFluent: useFluent,
            buttonKey: AppKeys.btnGuardianCancelRescueCode,
            label: l10n.cancelPairingCodeButton,
            materialIcon: Icons.cancel_outlined,
            cupertinoIcon: cupertino.CupertinoIcons.clear_circled,
            fluentIcon: fluent.FluentIcons.cancel,
            onPressed: isBusy
                ? null
                : () => widget.controller.cancelPairingCodeSession(
                    resolveL10n: () => context.l10n,
                    announce: _announce,
                  ),
            destructive: true,
            fullWidth: true,
          ),
        ],
      ],
    );
  }

  Widget _buildOfflineScanWorkflow({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required bool isBusy,
    required GuardianQuorumProgress? stagedProgress,
  }) {
    final threshold = stagedProgress?.requiredThreshold ?? 2;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          l10n.guardianOfflineScanInstructions(threshold),
          softWrap: true,
          style: TextStyle(
            fontFamily: style.fontFamily,
            fontSize: 12.5,
            color: style.mutedTextColor,
          ),
        ),
        const SizedBox(height: 10),
        buildAdaptivePostureSwitchRow(
          context: context,
          style: style,
          useFluent: useFluent,
          switchKey: AppKeys.switchGuardianOfflineManifestMode,
          title: l10n.guardianOfflineManifestToggleTitle,
          subtitle: l10n.guardianOfflineManifestToggleSubtitle,
          value: _offlineManifestMode,
          onChanged: isBusy
              ? null
              : (enabled) => setState(() => _offlineManifestMode = enabled),
        ),
        const SizedBox(height: 10),
        _buildLocalCardStagingControls(
          context: context,
          l10n: l10n,
          style: style,
          useFluent: useFluent,
          isBusy: isBusy,
          allowMultipleFiles: true,
          offlineManifestOnly: _offlineManifestMode,
        ),
      ],
    );
  }

  String _heldShareSummaryText(
    AppLocalizations l10n,
    HeldGuardianShareInfo item,
  ) {
    final details = l10n.heldGuardianShareCardSubtitle(
      item.setBadge,
      item.shareIndex,
      item.total,
      item.threshold,
    );
    return '${item.nickname} — $details';
  }

  Widget _buildHeldShareItemLabel({
    required AppLocalizations l10n,
    required HeldGuardianShareInfo item,
    required AdaptiveShellStyle style,
    required Color textColor,
  }) {
    const marker = '__S3NOMI_HELD_BADGE__';
    final template =
        '${item.nickname} — ${l10n.heldGuardianShareCardSubtitle(marker, item.shareIndex, item.total, item.threshold)}';
    final baseStyle = TextStyle(
      fontFamily: style.fontFamily,
      fontSize: 13,
      fontWeight: FontWeight.w600,
      color: textColor,
    );
    final badgeStyle = TextStyle(
      fontFamily: style.monoFontFamily,
      fontSize: 13,
      fontWeight: FontWeight.bold,
      color: textColor,
    );
    return _buildRichLtrTokenText(
      templateWithMarker: template,
      tokenMarker: marker,
      ltrToken: _formatGuardianSetBadge(item.setBadge),
      baseStyle: baseStyle,
      tokenStyle: badgeStyle,
    );
  }

  Widget _buildHeldShareSelector({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required bool enabled,
  }) {
    final labelColor = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final effectiveId =
        (_selectedHeldShareId != null &&
            _heldShares.any((s) => s.shareId == _selectedHeldShareId))
        ? _selectedHeldShareId!
        : _heldShares.first.shareId;
    final selectedItem = _heldShares.firstWhere(
      (s) => s.shareId == effectiveId,
      orElse: () => _heldShares.first,
    );

    void onSelected(String? nextId) {
      if (nextId == null || !mounted) return;
      setState(() {
        _selectedHeldShareId = nextId;
        _scrubHelperPickedShare();
        _helperErrorMessage = null;
        _helperSuccessMessage = null;
      });
    }

    final Widget selector;
    if (style.isCupertino) {
      final bg = style.isDark ? const Color(0xFF1E293B) : Colors.white;
      final border = style.isDark
          ? const Color(0xFF475569)
          : const Color(0xFF94A3B8);
      selector = Container(
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: border),
        ),
        child: cupertino.CupertinoButton(
          key: AppKeys.selectGuardianHeldShareDropdown,
          minimumSize: const Size(48, 48),
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
          onPressed: !enabled
              ? null
              : () {
                  var didPopSheet = false;
                  void closePicker(BuildContext sheetCtx, [String? value]) {
                    if (didPopSheet) return;
                    didPopSheet = true;
                    if (sheetCtx.mounted &&
                        (ModalRoute.of(sheetCtx)?.isCurrent ?? false)) {
                      Navigator.of(sheetCtx).pop(value);
                    }
                  }

                  unawaited(
                    cupertino
                        .showCupertinoModalPopup<String>(
                          context: context,
                          builder: (sheetCtx) => PopScope(
                            onPopInvokedWithResult: (didPop, _) {
                              if (didPop) didPopSheet = true;
                            },
                            child: cupertino.CupertinoActionSheet(
                              title: Text(
                                l10n.guardianHelperSelectHeldShareLabel,
                              ),
                              actions: [
                                for (final item in _heldShares)
                                  cupertino.CupertinoActionSheetAction(
                                    onPressed: () =>
                                        closePicker(sheetCtx, item.shareId),
                                    child: Text(
                                      _heldShareSummaryText(l10n, item),
                                      softWrap: true,
                                    ),
                                  ),
                              ],
                              cancelButton:
                                  cupertino.CupertinoActionSheetAction(
                                    isDefaultAction: true,
                                    onPressed: () => closePicker(sheetCtx),
                                    child: Text(l10n.cancelButton),
                                  ),
                            ),
                          ),
                        )
                        .then(onSelected),
                  );
                },
          child: Row(
            children: [
              Expanded(
                child: _buildHeldShareItemLabel(
                  l10n: l10n,
                  item: selectedItem,
                  style: style,
                  textColor: labelColor,
                ),
              ),
              const SizedBox(width: 8),
              Icon(
                cupertino.CupertinoIcons.chevron_up_chevron_down,
                size: 16,
                color: labelColor,
              ),
            ],
          ),
        ),
      );
    } else if (useFluent) {
      selector = ConstrainedBox(
        constraints: const BoxConstraints(
          minWidth: double.infinity,
          minHeight: 48,
        ),
        child: fluent.ComboBox<String>(
          key: AppKeys.selectGuardianHeldShareDropdown,
          isExpanded: true,
          value: effectiveId,
          items: [
            for (final item in _heldShares)
              fluent.ComboBoxItem<String>(
                value: item.shareId,
                child: _buildHeldShareItemLabel(
                  l10n: l10n,
                  item: item,
                  style: style,
                  textColor: labelColor,
                ),
              ),
          ],
          onChanged: enabled ? onSelected : null,
        ),
      );
    } else {
      final theme = Theme.of(context);
      selector = Container(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: theme.colorScheme.outline),
        ),
        child: DropdownButtonHideUnderline(
          child: DropdownButton<String>(
            key: AppKeys.selectGuardianHeldShareDropdown,
            isExpanded: true,
            itemHeight: null,
            value: effectiveId,
            items: [
              for (final item in _heldShares)
                DropdownMenuItem<String>(
                  value: item.shareId,
                  child: Padding(
                    padding: const EdgeInsets.symmetric(vertical: 8),
                    child: _buildHeldShareItemLabel(
                      l10n: l10n,
                      item: item,
                      style: style,
                      textColor: labelColor,
                    ),
                  ),
                ),
            ],
            onChanged: enabled ? onSelected : null,
          ),
        ),
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          l10n.guardianHelperSelectHeldShareLabel,
          softWrap: true,
          style: TextStyle(
            fontFamily: style.fontFamily,
            fontSize: 12.5,
            fontWeight: FontWeight.w600,
            color: labelColor,
          ),
        ),
        const SizedBox(height: 6),
        Semantics(
          button: true,
          enabled: enabled,
          attributedLabel: AppAccessibility.attributed(
            context,
            '${l10n.guardianHelperSelectHeldShareLabel}: ${_heldShareSummaryText(l10n, selectedItem)}',
          ),
          child: selector,
        ),
      ],
    );
  }

  Widget _buildHelperSendWorkflow({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required bool isBusy,
  }) {
    final disabled = isBusy || _isHelperSending;
    final isDark = style.isDark;
    final hintBg = isDark ? const Color(0xFF0F172A) : const Color(0xFFF8FAFC);
    final hintBorder = isDark
        ? const Color(0xFF475569)
        : const Color(0xFFCBD5E1);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (_isLoadingHeldShares)
          Text(
            l10n.guardianHelperSelectHeldShareLabel,
            softWrap: true,
            style: TextStyle(
              fontFamily: style.fontFamily,
              fontSize: 12.5,
              color: style.mutedTextColor,
            ),
          )
        else if (_heldShares.isEmpty)
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: hintBg,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: hintBorder),
            ),
            child: Text(
              l10n.guardianHelperNoHeldSharesHint,
              softWrap: true,
              style: TextStyle(
                fontFamily: style.fontFamily,
                fontSize: 12.5,
                color: style.mutedTextColor,
              ),
            ),
          )
        else
          _buildHeldShareSelector(
            context: context,
            l10n: l10n,
            style: style,
            useFluent: useFluent,
            enabled: !disabled,
          ),
        const SizedBox(height: 10),
        buildAdaptivePostureButton(
          context: context,
          style: style,
          useFluent: useFluent,
          buttonKey: AppKeys.btnGuardianHelperPickShareFile,
          label: l10n.guardianHelperPickOneOffShareButton,
          materialIcon: Icons.file_open_outlined,
          cupertinoIcon: cupertino.CupertinoIcons.doc_text,
          fluentIcon: fluent.FluentIcons.open_file,
          onPressed: disabled
              ? null
              : () => unawaited(_handleHelperPickOneOffShareFile()),
          fullWidth: true,
        ),
        if (_helperPickedFileName != null) ...[
          const SizedBox(height: 8),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
            decoration: BoxDecoration(
              color: isDark ? const Color(0xFF0B192C) : const Color(0xFFF0F9FF),
              borderRadius: BorderRadius.circular(8),
              border: Border.all(
                color: isDark
                    ? const Color(0xFF38BDF8)
                    : const Color(0xFF0369A1),
              ),
            ),
            child: Directionality(
              textDirection: TextDirection.ltr,
              child: Text(
                _helperPickedFileName!,
                softWrap: true,
                style: TextStyle(
                  fontFamily: style.monoFontFamily,
                  fontSize: 12.5,
                  fontWeight: FontWeight.w600,
                  color: isDark
                      ? const Color(0xFFBAE6FD)
                      : const Color(0xFF0C4A6E),
                ),
              ),
            ),
          ),
        ],
        const SizedBox(height: 12),
        Directionality(
          textDirection: TextDirection.ltr,
          child: buildAdaptivePostureTextField(
            context: context,
            style: style,
            useFluent: useFluent,
            fieldKey: AppKeys.inputGuardianHelperPairingCode,
            controller: _helperPairingCodeCtrl,
            enabled: !disabled,
            labelText: l10n.guardianHelperPairingCodeLabel,
            hintText: l10n.guardianHelperPairingCodeHint,
            materialIcon: Icons.password_outlined,
          ),
        ),
        const SizedBox(height: 10),
        Directionality(
          textDirection: TextDirection.ltr,
          child: buildAdaptivePostureTextField(
            context: context,
            style: style,
            useFluent: useFluent,
            fieldKey: AppKeys.inputGuardianHelperRelayOrigin,
            controller: _helperRelayOriginCtrl,
            enabled: !disabled,
            labelText: l10n.pairingRelayOriginLabel,
            hintText: l10n.pairingRelayOriginHint,
            materialIcon: Icons.dns_outlined,
          ),
        ),
        const SizedBox(height: 12),
        buildAdaptivePostureButton(
          context: context,
          style: style,
          useFluent: useFluent,
          buttonKey: AppKeys.btnGuardianHelperSendShare,
          label: l10n.guardianHelperSendShareButton,
          materialIcon: Icons.verified_user_outlined,
          cupertinoIcon: cupertino.CupertinoIcons.paperplane,
          fluentIcon: fluent.FluentIcons.send,
          onPressed: disabled
              ? null
              : () => unawaited(_handleHelperSendShare()),
          primary: true,
          fullWidth: true,
        ),
        if (_helperSuccessMessage != null) ...[
          const SizedBox(height: 12),
          _buildStatusCallout(
            style: style,
            message: _helperSuccessMessage!,
            isSuccess: true,
          ),
        ],
        if (_helperErrorMessage != null) ...[
          const SizedBox(height: 12),
          _buildStatusCallout(
            style: style,
            message: _helperErrorMessage!,
            isSuccess: false,
          ),
        ],
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(session: widget.session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final headerFg = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final heroIconColor = style.isDark
        ? const Color(0xFF7DD3FC)
        : const Color(0xFF0369A1);
    final shieldIcon = style.isCupertino
        ? cupertino.CupertinoIcons.person_2_fill
        : (useFluent ? fluent.FluentIcons.people : Icons.group_outlined);

    return SecretScreenProtectionScope(
      enabled: true,
      child: Semantics(
        container: true,
        explicitChildNodes: true,
        child: Container(
          key: AppKeys.sheetGuardianRecovery,
          padding: const EdgeInsets.all(16),
          child: SingleChildScrollView(
            child: ListenableBuilder(
              listenable: widget.controller,
              builder: (context, _) {
                final isBusy = widget.controller.isBusy;
                final stagedProgress =
                    widget.controller.stagedGuardianQuorumProgress;
                final activePairingInfo = widget.controller.activePairingInfo;
                final controllerError =
                    (_selectedWorkflow != GuardianRecoveryWorkflow.helperSend &&
                        !widget.controller.isSuccess &&
                        widget.controller.statusMessage != null)
                    ? widget.controller.statusMessage
                    : null;
                final recoveryError = _localRecoveryError ?? controllerError;

                return Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Padding(
                          padding: const EdgeInsets.only(top: 2),
                          child: Icon(
                            shieldIcon,
                            size: 24,
                            color: heroIconColor,
                          ),
                        ),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Semantics(
                                header: true,
                                child: Text(
                                  l10n.guardianRecoverySheetTitle,
                                  softWrap: true,
                                  style: TextStyle(
                                    fontFamily: style.fontFamily,
                                    fontSize: 18,
                                    fontWeight: FontWeight.bold,
                                    color: headerFg,
                                  ),
                                ),
                              ),
                              const SizedBox(height: 4),
                              Text(
                                l10n.guardianRecoverySheetSubtitle,
                                softWrap: true,
                                style: TextStyle(
                                  fontFamily: style.fontFamily,
                                  fontSize: 12.5,
                                  color: style.mutedTextColor,
                                ),
                              ),
                            ],
                          ),
                        ),
                        const SizedBox(width: 6),
                        _buildCloseButton(
                          context: context,
                          l10n: l10n,
                          style: style,
                          useFluent: useFluent,
                        ),
                      ],
                    ),
                    const SizedBox(height: 14),
                    _buildWorkflowTab(
                      context: context,
                      style: style,
                      useFluent: useFluent,
                      tabKey: AppKeys.btnGuardianWorkflowPhoneCall,
                      workflow: GuardianRecoveryWorkflow.phoneCall,
                      label: l10n.guardianWorkflowPhoneCallTab,
                      materialIcon: Icons.phonelink_lock_outlined,
                      cupertinoIcon:
                          cupertino.CupertinoIcons.device_phone_portrait,
                      fluentIcon: fluent.FluentIcons.devices3,
                    ),
                    const SizedBox(height: 8),
                    _buildWorkflowTab(
                      context: context,
                      style: style,
                      useFluent: useFluent,
                      tabKey: AppKeys.btnGuardianWorkflowOfflineScan,
                      workflow: GuardianRecoveryWorkflow.offlineScan,
                      label: l10n.guardianWorkflowOfflineScanTab,
                      materialIcon: Icons.qr_code_scanner_outlined,
                      cupertinoIcon: cupertino.CupertinoIcons.qrcode_viewfinder,
                      fluentIcon: fluent.FluentIcons.q_r_code,
                    ),
                    const SizedBox(height: 8),
                    _buildWorkflowTab(
                      context: context,
                      style: style,
                      useFluent: useFluent,
                      tabKey: AppKeys.btnGuardianWorkflowHelperSend,
                      workflow: GuardianRecoveryWorkflow.helperSend,
                      label: l10n.guardianWorkflowHelperSendTab,
                      materialIcon: Icons.send_outlined,
                      cupertinoIcon: cupertino.CupertinoIcons.paperplane,
                      fluentIcon: fluent.FluentIcons.send,
                    ),
                    if (_selectedWorkflow !=
                            GuardianRecoveryWorkflow.helperSend &&
                        stagedProgress != null) ...[
                      const SizedBox(height: 14),
                      _buildQuorumProgressBadge(
                        context: context,
                        l10n: l10n,
                        style: style,
                        useFluent: useFluent,
                        progress: stagedProgress,
                        activePairingInfo: activePairingInfo,
                        isBusy: isBusy,
                      ),
                    ],
                    const SizedBox(height: 14),
                    switch (_selectedWorkflow) {
                      GuardianRecoveryWorkflow.phoneCall =>
                        _buildPhoneCallWorkflow(
                          context: context,
                          l10n: l10n,
                          style: style,
                          useFluent: useFluent,
                          isBusy: isBusy,
                        ),
                      GuardianRecoveryWorkflow.offlineScan =>
                        _buildOfflineScanWorkflow(
                          context: context,
                          l10n: l10n,
                          style: style,
                          useFluent: useFluent,
                          isBusy: isBusy,
                          stagedProgress: stagedProgress,
                        ),
                      GuardianRecoveryWorkflow.helperSend =>
                        _buildHelperSendWorkflow(
                          context: context,
                          l10n: l10n,
                          style: style,
                          useFluent: useFluent,
                          isBusy: isBusy,
                        ),
                    },
                    if (_selectedWorkflow !=
                            GuardianRecoveryWorkflow.helperSend &&
                        recoveryError != null) ...[
                      const SizedBox(height: 12),
                      _buildStatusCallout(
                        style: style,
                        message: recoveryError,
                        isSuccess: false,
                      ),
                    ],
                  ],
                );
              },
            ),
          ),
        ),
      ),
    );
  }
}

/// Post-Guardian-recovery banner offering 1-click stolen-device S3 credential
/// deactivation (`POST /account/rotate-key`) and prompting to mint a
/// superseding `2-of-3` Family Safety Net (`40.2`).
class PostGuardianRestoreStolenDeviceBanner extends StatelessWidget {
  final S3NomiSession session;
  final bool isBusy;
  final bool isDeactivated;
  final Future<void> Function() onDeactivateOldDevice;
  final VoidCallback? onOpenSupersedeWizard;
  final VoidCallback onDismiss;

  const PostGuardianRestoreStolenDeviceBanner({
    super.key,
    required this.session,
    required this.isBusy,
    required this.isDeactivated,
    required this.onDeactivateOldDevice,
    this.onOpenSupersedeWizard,
    required this.onDismiss,
  });

  Widget _buildDismissButton({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required Color fg,
  }) {
    final Widget control;
    if (style.isCupertino) {
      control = cupertino.CupertinoButton(
        key: AppKeys.btnDismissStolenDeviceBanner,
        minimumSize: const Size(48, 48),
        padding: EdgeInsets.zero,
        onPressed: isBusy ? null : onDismiss,
        child: Icon(cupertino.CupertinoIcons.xmark, size: 22, color: fg),
      );
    } else if (useFluent) {
      control = ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: fluent.IconButton(
          key: AppKeys.btnDismissStolenDeviceBanner,
          icon: Icon(fluent.FluentIcons.chrome_close, size: 16, color: fg),
          onPressed: isBusy ? null : onDismiss,
        ),
      );
    } else {
      control = IconButton(
        key: AppKeys.btnDismissStolenDeviceBanner,
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        tooltip: l10n.dismissErrorTooltip,
        icon: Icon(Icons.close, color: fg),
        onPressed: isBusy ? null : onDismiss,
      );
    }

    return Semantics(
      button: true,
      enabled: !isBusy,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.dismissErrorTooltip,
      ),
      child: control,
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(session: session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final isDark = style.isDark;
    final fg = isDeactivated
        ? style.successForeground
        : style.warningForeground;
    final bg = isDeactivated
        ? (isDark ? const Color(0xFF0A2917) : const Color(0xFFECFDF5))
        : (isDark ? const Color(0xFF2B210B) : const Color(0xFFFFFBEB));
    final border = isDeactivated
        ? (isDark ? const Color(0xFF34D399) : const Color(0xFF059669))
        : (isDark ? const Color(0xFFFBBF24) : const Color(0xFFB45309));
    final leadingIcon = isDeactivated
        ? (style.isCupertino
              ? cupertino.CupertinoIcons.checkmark_shield
              : (useFluent
                    ? fluent.FluentIcons.shield
                    : Icons.verified_user_outlined))
        : (style.isCupertino
              ? cupertino.CupertinoIcons.exclamationmark_shield
              : (useFluent
                    ? fluent.FluentIcons.warning
                    : Icons.gpp_maybe_outlined));

    return Semantics(
      container: true,
      liveRegion: true,
      child: buildAdaptivePostureCard(
        context: context,
        style: style,
        useFluent: useFluent,
        cardKey: AppKeys.bannerPostGuardianRestoreStolenDevice,
        padding: const EdgeInsets.all(16),
        backgroundColor: bg,
        borderColor: border,
        borderWidth: 1.5,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Padding(
                  padding: const EdgeInsets.only(top: 2),
                  child: Icon(leadingIcon, size: 22, color: fg),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Semantics(
                    header: true,
                    child: Text(
                      l10n.stolenDeviceRotationBannerTitle,
                      softWrap: true,
                      style: TextStyle(
                        fontFamily: style.fontFamily,
                        fontSize: 14.5,
                        fontWeight: FontWeight.bold,
                        color: fg,
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 6),
                _buildDismissButton(
                  context: context,
                  l10n: l10n,
                  style: style,
                  useFluent: useFluent,
                  fg: fg,
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              isDeactivated
                  ? l10n.stolenDeviceRotatedSupersedePrompt
                  : l10n.stolenDeviceRotationBannerBody,
              softWrap: true,
              style: TextStyle(
                fontFamily: style.fontFamily,
                fontSize: 13,
                color: fg,
              ),
            ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 10,
              runSpacing: 10,
              children: [
                if (!isDeactivated)
                  buildAdaptivePostureButton(
                    context: context,
                    style: style,
                    useFluent: useFluent,
                    buttonKey: AppKeys.btnDeactivateStolenDeviceAccess,
                    label: l10n.deactivateStolenDeviceButton,
                    materialIcon: Icons.gpp_bad_outlined,
                    cupertinoIcon: cupertino.CupertinoIcons.lock_shield,
                    fluentIcon: fluent.FluentIcons.shield_alert,
                    onPressed: isBusy
                        ? null
                        : () => unawaited(onDeactivateOldDevice()),
                    destructive: true,
                  ),
                buildAdaptivePostureButton(
                  context: context,
                  style: style,
                  useFluent: useFluent,
                  buttonKey: AppKeys.btnSupersedeStolenGuardianSet,
                  label: l10n.mintSupersedingGuardianSetButton,
                  materialIcon: Icons.group_outlined,
                  cupertinoIcon: cupertino.CupertinoIcons.person_2_fill,
                  fluentIcon: fluent.FluentIcons.people,
                  onPressed: isBusy ? null : onOpenSupersedeWizard,
                  primary: isDeactivated,
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
