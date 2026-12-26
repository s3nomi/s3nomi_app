import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:file_picker/file_picker.dart';
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart' show kIsWeb, visibleForTesting;
import 'package:flutter/services.dart' show MissingPluginException;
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
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/s3nomi_ffi_validators.dart'
    show isRustFfiReady, s3SanitizeBridgeFilename;
import '../../utils/secret_screen_protection.dart';
import '../../utils/web_runtime_config.dart';
import '../../widgets/adaptive/adaptive_context.dart';
import '../connection/vault_posture_panels.dart';

/// Presents the Tri-Shell adaptive `2-of-3 Grandparent Preset` Family Safety Net
/// minting wizard (`40.2`) from `SettingsVaultSecuritySection` or `ConnectionView`.
Future<void> showGuardianSetupWizardDialog({
  required BuildContext context,
  required S3NomiSession session,
  bool? isCupertino,
  bool? isFluent,
  FocusNode? returnFocusNode,
  FocusNode? fallbackFocusNode,
}) async {
  if (session.isDisposed) return;
  final style = AdaptiveShellStyle.of(
    context,
    session: session,
    isCupertino: isCupertino,
    isFluent: isFluent,
  );
  final previousFocus = returnFocusNode ?? FocusManager.instance.primaryFocus;
  try {
    await _showAdaptiveGuardianModal<void>(
      context: context,
      style: style,
      builder: (ctx) => GuardianSetupWizardDialog(
        session: session,
        isCupertino: style.isCupertino,
        isFluent: style.isFluent,
      ),
    );
  } finally {
    if (context.mounted) {
      AppAccessibility.restoreFocus(previousFocus, fallbackFocusNode);
    }
  }
}

Future<T?> _showAdaptiveGuardianModal<T>({
  required BuildContext context,
  required AdaptiveShellStyle style,
  required WidgetBuilder builder,
}) {
  if (style.isCupertino) {
    return cupertino.showCupertinoDialog<T>(context: context, builder: builder);
  }
  if (style.isFluent && AdaptiveShellStyle.canPresentFluentModal(context)) {
    return fluent.showDialog<T>(context: context, builder: builder);
  }
  return showDialog<T>(context: context, builder: builder);
}

Widget _buildAdaptiveDialogFrame({
  required BuildContext context,
  required AdaptiveShellStyle style,
  required bool useFluent,
  Key? dialogKey,
  required double maxWidth,
  required Widget header,
  required Widget body,
  required VoidCallback onClose,
  required ValueChanged<bool> onDidPop,
  bool canPop = true,
  String? fluentBottomButtonLabel,
}) {
  final l10n = context.l10n;
  if (style.isCupertino) {
    return PopScope(
      canPop: canPop,
      onPopInvokedWithResult: (didPop, _) {
        if (didPop) onDidPop(true);
      },
      child: Center(
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 20),
          child: ConstrainedBox(
            constraints: BoxConstraints(
              maxWidth: maxWidth,
              maxHeight: MediaQuery.sizeOf(context).height * 0.88,
            ),
            child: cupertino.CupertinoPopupSurface(
              key: dialogKey,
              child: Container(
                color: cupertino.CupertinoColors.systemBackground.resolveFrom(
                  context,
                ),
                child: Material(
                  type: MaterialType.transparency,
                  child: Padding(
                    padding: const EdgeInsets.all(18),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        header,
                        const SizedBox(height: 12),
                        Flexible(child: SingleChildScrollView(child: body)),
                      ],
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  if (useFluent) {
    final maxHeight = (MediaQuery.sizeOf(context).height * 0.62).clamp(
      200.0,
      540.0,
    );
    return PopScope(
      canPop: canPop,
      onPopInvokedWithResult: (didPop, _) {
        if (didPop) onDidPop(true);
      },
      child: fluent.ContentDialog(
        key: dialogKey,
        constraints: BoxConstraints(maxWidth: maxWidth),
        title: Material(type: MaterialType.transparency, child: header),
        content: ConstrainedBox(
          constraints: BoxConstraints(maxHeight: maxHeight),
          child: Material(
            type: MaterialType.transparency,
            child: SingleChildScrollView(child: body),
          ),
        ),
        actions: [
          ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            child: fluent.Button(
              onPressed: canPop ? onClose : null,
              child: Text(
                fluentBottomButtonLabel ?? l10n.closeDialogTooltip,
                textAlign: TextAlign.center,
              ),
            ),
          ),
        ],
      ),
    );
  }

  return PopScope(
    canPop: canPop,
    onPopInvokedWithResult: (didPop, _) {
      if (didPop) onDidPop(true);
    },
    child: Dialog(
      key: dialogKey,
      insetPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 20),
      child: ConstrainedBox(
        constraints: BoxConstraints(
          maxWidth: maxWidth,
          maxHeight: MediaQuery.sizeOf(context).height * 0.88,
        ),
        child: Padding(
          padding: const EdgeInsets.all(18),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              header,
              const SizedBox(height: 12),
              Flexible(child: SingleChildScrollView(child: body)),
            ],
          ),
        ),
      ),
    ),
  );
}

Widget _buildDialogHeaderRow({
  required BuildContext context,
  required AdaptiveShellStyle style,
  required bool useFluent,
  required String title,
  Key? closeButtonKey,
  required VoidCallback? onClose,
}) {
  final l10n = context.l10n;
  final closeIcon = style.isCupertino
      ? cupertino.CupertinoIcons.xmark
      : (useFluent ? fluent.FluentIcons.chrome_close : Icons.close);

  return Row(
    crossAxisAlignment: CrossAxisAlignment.center,
    children: [
      Expanded(
        child: Semantics(
          header: true,
          child: Text(
            title,
            softWrap: true,
            style: TextStyle(
              fontSize: 17,
              fontWeight: FontWeight.w700,
              fontFamily: style.fontFamily,
            ),
          ),
        ),
      ),
      const SizedBox(width: 8),
      Semantics(
        button: true,
        attributedLabel: AppAccessibility.attributed(
          context,
          l10n.closeDialogTooltip,
        ),
        child: IconButton(
          key: closeButtonKey,
          tooltip: l10n.closeDialogTooltip,
          constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
          onPressed: onClose,
          icon: Icon(closeIcon),
        ),
      ),
    ],
  );
}

Widget _buildAdaptiveStatusBanner({
  required BuildContext context,
  required AdaptiveShellStyle style,
  required bool useFluent,
  required String message,
  required bool isError,
}) {
  final bg = isError
      ? (style.isDark ? const Color(0xFF2A0A0A) : const Color(0xFFFEF2F2))
      : (style.isDark ? const Color(0xFF052E16) : const Color(0xFFECFDF5));
  final fg = isError ? style.errorForeground : style.successForeground;
  final border = isError
      ? (style.isDark ? const Color(0xFFF87171) : const Color(0xFFB91C1C))
      : (style.isDark ? const Color(0xFF34D399) : const Color(0xFF047857));
  final iconData = isError
      ? (style.isCupertino
            ? cupertino.CupertinoIcons.exclamationmark_circle
            : (useFluent ? fluent.FluentIcons.error : Icons.error_outline))
      : (style.isCupertino
            ? cupertino.CupertinoIcons.check_mark_circled
            : (useFluent
                  ? fluent.FluentIcons.completed
                  : Icons.check_circle_outline));

  return Semantics(
    container: true,
    liveRegion: true,
    attributedLabel: AppAccessibility.attributed(context, message),
    child: Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: border, width: 1.5),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(iconData, size: 18, color: fg),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              message,
              softWrap: true,
              style: TextStyle(
                fontFamily: style.fontFamily,
                color: fg,
                fontWeight: FontWeight.w600,
                fontSize: 12.5,
              ),
            ),
          ),
        ],
      ),
    ),
  );
}

/// Renders a localized string containing a `#XXXX` [setBadge] token while
/// isolating [setBadge] in an explicit [TextDirection.ltr] span for RTL safety.
Widget _buildSetBadgeIsolatedText({
  required BuildContext context,
  required String fullSemanticText,
  required String templateWithMarker,
  required String marker,
  required String setBadge,
  required TextStyle baseStyle,
  required TextStyle badgeStyle,
}) {
  final idx = templateWithMarker.indexOf(marker);
  final prefix = idx >= 0 ? templateWithMarker.substring(0, idx) : '';
  final suffix = idx >= 0
      ? templateWithMarker.substring(idx + marker.length)
      : '';

  return Semantics(
    attributedLabel: AppAccessibility.attributed(context, fullSemanticText),
    child: Text.rich(
      TextSpan(
        style: baseStyle,
        children: idx >= 0
            ? <InlineSpan>[
                if (prefix.isNotEmpty) TextSpan(text: prefix),
                WidgetSpan(
                  alignment: PlaceholderAlignment.baseline,
                  baseline: TextBaseline.alphabetic,
                  child: Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(setBadge, softWrap: true, style: badgeStyle),
                  ),
                ),
                if (suffix.isNotEmpty) TextSpan(text: suffix),
              ]
            : <InlineSpan>[TextSpan(text: fullSemanticText)],
      ),
      softWrap: true,
    ),
  );
}

String _cleanSetBadgeForFilename(String setBadge) {
  final stripped = setBadge.replaceAll('#', '').trim();
  final safe = stripped.replaceAll(RegExp(r'[^A-Za-z0-9_-]'), '');
  return safe.isEmpty ? 'set' : safe;
}

/// Interactive `2-of-3 Grandparent Preset` (up to `5` shares) Family Safety Net
/// Shamir minting wizard and `21:1` SVG / `.s3nomi-guardian` export dialog (`40.2`).
class GuardianSetupWizardDialog extends StatefulWidget {
  @visibleForTesting
  static Future<void> Function(String suggestedFilename, Uint8List bytes)?
  debugSaveExportedBytesOverride;

  @visibleForTesting
  static Future<Uint8List?> Function()? debugPickHeldShareBytesOverride;

  @visibleForTesting
  static String? debugHeldSharesCustomDirOverride;

  static bool get isHeldSharesDrawerEnabled =>
      !kIsWeb || debugHeldSharesCustomDirOverride != null;

  final S3NomiSession session;
  final bool isCupertino;
  final bool isFluent;

  @visibleForTesting
  static bool? debugNonPersistentAclVolumeOverride;

  const GuardianSetupWizardDialog({
    super.key,
    required this.session,
    this.isCupertino = false,
    this.isFluent = false,
  });

  @override
  State<GuardianSetupWizardDialog> createState() =>
      _GuardianSetupWizardDialogState();
}

class _GuardianSetupWizardDialogState extends State<GuardianSetupWizardDialog> {
  static const List<(int, int)> _quorumPresets = <(int, int)>[
    (2, 3),
    (2, 2),
    (2, 4),
    (3, 4),
    (2, 5),
    (3, 5),
    (4, 5),
  ];

  (int, int) _selectedQuorum = (2, 3);
  bool _includeManifestSnapshot = false;
  bool _exportPlainMatrixSheet = false;
  bool _isMinting = false;
  bool _isExporting = false;
  bool _didClose = false;
  MintedGuardianSetHandle? _mintedHandle;
  MintedGuardianSetSummary? _mintedSummary;
  String? _errorText;
  String? _feedbackText;
  bool _nonPersistentAclWarning = false;

  @override
  void dispose() {
    _disposeMintedHandle();
    super.dispose();
  }

  static void _closeAndDisposeHandle(MintedGuardianSetHandle? handle) {
    if (handle != null && !handle.isDisposed) {
      try {
        handle.close();
      } finally {
        if (!handle.isDisposed) {
          handle.dispose();
        }
      }
    }
  }

  void _disposeMintedHandle() {
    final prev = _mintedHandle;
    _mintedHandle = null;
    _closeAndDisposeHandle(prev);
  }

  void _closeOnce() {
    if (_didClose || !mounted) return;
    _didClose = true;
    if (ModalRoute.of(context)?.isCurrent ?? false) {
      Navigator.of(context).pop();
    }
  }

  String _quorumLabel(AppLocalizations l10n, (int, int) preset) {
    final (t, n) = preset;
    if (t == 2 && n == 3) {
      return l10n.guardianQuorumPresetGrandparent2of3;
    }
    return l10n.guardianQuorumPresetOption(t, n);
  }

  Future<void> _handleMint() async {
    if (_isMinting || _isExporting || widget.session.isDisposed) return;
    final l10n = context.l10n;
    setState(() {
      _isMinting = true;
      _errorText = null;
      _feedbackText = null;
      _nonPersistentAclWarning = false;
      _mintedSummary = null;
    });
    _disposeMintedHandle();

    final (threshold, total) = _selectedQuorum;
    try {
      final (handle, summary) = await widget.session.mintFamilyGuardianSet(
        threshold: threshold,
        total: total,
        includeManifestSnapshot: _includeManifestSnapshot,
      );
      if (!mounted || _didClose || widget.session.isDisposed) {
        _closeAndDisposeHandle(handle);
        return;
      }
      setState(() {
        _mintedHandle = handle;
        _mintedSummary = summary;
        _isMinting = false;
      });
      AppAccessibility.announce(
        context,
        l10n.guardianMintedSetHeader(
          summary.setBadge,
          summary.threshold,
          summary.total,
        ),
      );
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'guardian_setup_wizard',
        stackTrace: st,
      );
      if (!mounted || _didClose) return;
      final formatted = S3nomiErrorFormatter.format(e, l10n);
      setState(() {
        _isMinting = false;
        _errorText = formatted;
      });
      AppAccessibility.announce(context, formatted);
    }
  }

  Future<String?> _saveViaDesktopDirectoryPicker({
    required String suggestedFilename,
    required String dialogTitle,
    required Future<String> Function(String targetPath) atomicNativeSaveToPath,
  }) async {
    final selectedDir = await FilePicker.getDirectoryPath(
      dialogTitle: dialogTitle,
    );
    if (!mounted || _didClose) return null;
    if (selectedDir == null || selectedDir.trim().isEmpty) {
      return null;
    }
    final cleanDir = selectedDir.trim().replaceFirst(RegExp(r'[/\\]+$'), '');
    final sep = cleanDir.isEmpty ? '' : '/';
    return await atomicNativeSaveToPath('$cleanDir$sep$suggestedFilename');
  }

  Future<String?> _exportBytesCrossPlatform({
    required String suggestedFilename,
    required String dialogTitle,
    required Uint8List bytes,
    Future<String> Function(String targetPath)? atomicNativeSaveToPath,
  }) async {
    final safeName = s3SanitizeBridgeFilename(suggestedFilename);
    final override = GuardianSetupWizardDialog.debugSaveExportedBytesOverride;
    if (override != null) {
      await override(safeName, Uint8List.fromList(bytes));
      return safeName;
    }

    if (kIsWeb) {
      return await saveBytesInteractiveOnWeb(
        suggestedFileName: safeName,
        bytes: bytes,
      );
    }

    if (AndroidSafBridge.isAndroidPlatform) {
      try {
        return await AndroidSafBridge.saveBytesViaSafDocument(
          suggestedFileName: safeName,
          bytes: bytes,
        );
      } on MissingPluginException {
        return await _fallbackAtomicNativeSave(
          safeName: safeName,
          atomicNativeSaveToPath: atomicNativeSaveToPath,
        );
      }
    }

    if (AppleStorageBridge.isIOSPlatform) {
      try {
        return await AppleStorageBridge.exportBytesOnIOS(
          suggestedFileName: safeName,
          bytes: bytes,
        );
      } on MissingPluginException {
        return await _fallbackAtomicNativeSave(
          safeName: safeName,
          atomicNativeSaveToPath: atomicNativeSaveToPath,
        );
      }
    }

    if (atomicNativeSaveToPath != null) {
      return await _saveViaDesktopDirectoryPicker(
        suggestedFilename: safeName,
        dialogTitle: dialogTitle,
        atomicNativeSaveToPath: atomicNativeSaveToPath,
      );
    }
    return null;
  }

  Future<String?> _fallbackAtomicNativeSave({
    required String safeName,
    Future<String> Function(String targetPath)? atomicNativeSaveToPath,
  }) async {
    if (!widget.session.isDisposed && atomicNativeSaveToPath != null) {
      final dlDir = widget.session.getDownloadsDir().trim().replaceFirst(
        RegExp(r'[/\\]+$'),
        '',
      );
      if (dlDir.isNotEmpty) {
        final targetPath = '$dlDir/$safeName';
        return await atomicNativeSaveToPath(targetPath);
      }
    }
    return null;
  }

  Future<void> _runWizardExport({
    required String suggestedFilename,
    required Future<String?> Function(
      MintedGuardianSetHandle handle,
      MintedGuardianSetSummary summary,
    )
    performExport,
  }) async {
    final handle = _mintedHandle;
    final summary = _mintedSummary;
    if (_isMinting ||
        _isExporting ||
        widget.session.isDisposed ||
        handle == null ||
        handle.isDisposed ||
        summary == null) {
      return;
    }
    final l10n = context.l10n;
    setState(() {
      _isExporting = true;
      _errorText = null;
      _feedbackText = null;
      _nonPersistentAclWarning = false;
    });

    try {
      final savedTarget = await performExport(handle, summary);
      if (!mounted || _didClose) return;
      final hasSaved = savedTarget != null && savedTarget.trim().isNotEmpty;
      final warnNonAcl =
          hasSaved &&
          (GuardianSetupWizardDialog.debugNonPersistentAclVolumeOverride ??
              (!handle.isDisposed && handle.lastSaveNonPersistentAclVolume()));
      setState(() {
        _isExporting = false;
        if (hasSaved) {
          _feedbackText = savedTarget == suggestedFilename
              ? suggestedFilename
              : '$suggestedFilename • $savedTarget';
          _nonPersistentAclWarning = warnNonAcl;
        }
      });
      if (hasSaved) {
        AppAccessibility.announce(context, '$suggestedFilename $savedTarget');
      }
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'guardian_setup_wizard',
        stackTrace: st,
      );
      if (!mounted || _didClose) return;
      final formatted = S3nomiErrorFormatter.format(e, l10n);
      setState(() {
        _isExporting = false;
        _errorText = formatted;
      });
      AppAccessibility.announce(context, formatted);
    }
  }

  Future<void> _handleExportFridgeSvg() async {
    final summary = _mintedSummary;
    if (summary == null) return;
    final l10n = context.l10n;
    final cleanBadge = _cleanSetBadgeForFilename(summary.setBadge);
    final plainMatrix = _exportPlainMatrixSheet;
    final suggestedFilename = plainMatrix
        ? 'qr-sheet-$cleanBadge-1.svg'
        : 'family-safety-card-$cleanBadge-share1.svg';
    final dialogTitle = plainMatrix
        ? l10n.guardianExportPlainMatrixSvgButton
        : l10n.guardianExportPrintableFridgeSvgButton;

    await _runWizardExport(
      suggestedFilename: suggestedFilename,
      performExport: (handle, _) async {
        Future<String> saveSvgToPath(String targetPath) => plainMatrix
            ? handle.saveSharePlainMatrixSheetSvgToPath(
                shareIndex: 1,
                targetPath: targetPath,
                overwrite: true,
              )
            : handle.saveShareFridgeSafetySheetSvgToPath(
                shareIndex: 1,
                targetPath: targetPath,
                overwrite: true,
              );
        final useBytesPath =
            GuardianSetupWizardDialog.debugSaveExportedBytesOverride != null ||
            kIsWeb ||
            AndroidSafBridge.isAndroidPlatform ||
            AppleStorageBridge.isIOSPlatform;
        if (useBytesPath) {
          final svg = plainMatrix
              ? handle.renderSharePlainMatrixSheetSvg(shareIndex: 1)
              : handle.renderShareFridgeSafetySheetSvg(shareIndex: 1);
          final bytes = Uint8List.fromList(utf8.encode(svg));
          try {
            return await _exportBytesCrossPlatform(
              suggestedFilename: suggestedFilename,
              dialogTitle: dialogTitle,
              bytes: bytes,
              atomicNativeSaveToPath: saveSvgToPath,
            );
          } finally {
            if (bytes.isNotEmpty) {
              bytes.fillRange(0, bytes.length, 0);
            }
          }
        }
        return await _saveViaDesktopDirectoryPicker(
          suggestedFilename: suggestedFilename,
          dialogTitle: dialogTitle,
          atomicNativeSaveToPath: saveSvgToPath,
        );
      },
    );
  }

  Future<void> _handleExportShareFile(int index) async {
    final summary = _mintedSummary;
    if (summary == null) return;
    final l10n = context.l10n;
    final cleanBadge = _cleanSetBadgeForFilename(summary.setBadge);
    final ext = summary.includesManifestSnapshot
        ? '.s3nomi-guardian-kit'
        : '.s3nomi-guardian';
    final suggestedFilename = 'family-safety-card-$cleanBadge-share$index$ext';
    final dialogTitle = l10n.guardianExportHelperShareFileButton(index);

    await _runWizardExport(
      suggestedFilename: suggestedFilename,
      performExport: (handle, curSummary) async {
        Future<String> saveShareToPath(String targetPath) =>
            handle.saveShareFileToPath(
              shareIndex: index,
              targetPath: targetPath,
              includeManifestIfAvailable: curSummary.includesManifestSnapshot,
              overwrite: true,
            );
        final useBytesPath =
            GuardianSetupWizardDialog.debugSaveExportedBytesOverride != null ||
            kIsWeb ||
            AndroidSafBridge.isAndroidPlatform ||
            AppleStorageBridge.isIOSPlatform;
        if (useBytesPath) {
          final bytes = await handle.exportShareFileBytes(
            shareIndex: index,
            includeManifestIfAvailable: curSummary.includesManifestSnapshot,
          );
          try {
            return await _exportBytesCrossPlatform(
              suggestedFilename: suggestedFilename,
              dialogTitle: dialogTitle,
              bytes: bytes,
              atomicNativeSaveToPath: saveShareToPath,
            );
          } finally {
            if (bytes.isNotEmpty) {
              bytes.fillRange(0, bytes.length, 0);
            }
          }
        }
        return await _saveViaDesktopDirectoryPicker(
          suggestedFilename: suggestedFilename,
          dialogTitle: dialogTitle,
          atomicNativeSaveToPath: saveShareToPath,
        );
      },
    );
  }

  Future<void> _handlePreviewShareQr(int index) async {
    final handle = _mintedHandle;
    final summary = _mintedSummary;
    if (_isMinting ||
        widget.session.isDisposed ||
        handle == null ||
        handle.isDisposed ||
        summary == null) {
      return;
    }
    final l10n = context.l10n;
    try {
      final svg = handle.renderShareQrSvg(shareIndex: index);
      final parsed = _parseGuardianQrSvg(svg);
      if (parsed == null) {
        throw const S3nomiError(
          code: S3nomiErrorCode.internal,
          message: 'Unable to parse Guardian share QR matrix SVG',
        );
      }
      if (!mounted || _didClose) return;
      final style = context.adaptiveStyleFor(
        session: widget.session,
        isCupertino: widget.isCupertino,
        isFluent: widget.isFluent,
      );
      await _showAdaptiveGuardianModal<void>(
        context: context,
        style: style,
        builder: (ctx) => _GuardianShareQrPreviewDialog(
          title: l10n.guardianPreviewShareQrButton(index),
          setBadge: summary.setBadge,
          parsedQr: parsed,
          isCupertino: style.isCupertino,
          isFluent: style.isFluent,
        ),
      );
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'guardian_setup_wizard',
        stackTrace: st,
      );
      if (!mounted || _didClose) return;
      final formatted = S3nomiErrorFormatter.format(e, l10n);
      setState(() => _errorText = formatted);
      AppAccessibility.announce(context, formatted);
    }
  }

  Future<void> _openCupertinoPresetSheet(AppLocalizations l10n) async {
    if (_isMinting) return;
    final picked = await cupertino.showCupertinoModalPopup<(int, int)>(
      context: context,
      builder: (popupCtx) => cupertino.CupertinoActionSheet(
        title: Text(l10n.guardianQuorumPresetLabel),
        actions: [
          for (final preset in _quorumPresets)
            cupertino.CupertinoActionSheetAction(
              onPressed: () => Navigator.of(popupCtx).pop(preset),
              child: Text(
                _quorumLabel(l10n, preset),
                textAlign: TextAlign.center,
                softWrap: true,
                style: TextStyle(
                  fontWeight: preset == _selectedQuorum
                      ? FontWeight.bold
                      : FontWeight.normal,
                ),
              ),
            ),
        ],
        cancelButton: cupertino.CupertinoActionSheetAction(
          isDefaultAction: true,
          onPressed: () => Navigator.of(popupCtx).pop(),
          child: Text(l10n.cancelButton),
        ),
      ),
    );
    if (picked != null && mounted && !_didClose) {
      setState(() => _selectedQuorum = picked);
    }
  }

  Future<void> _openFluentPresetDialog(
    AppLocalizations l10n,
    AdaptiveShellStyle style,
  ) async {
    if (_isMinting) return;
    final picked = await fluent.showDialog<(int, int)>(
      context: context,
      builder: (dialogCtx) => fluent.ContentDialog(
        title: Text(l10n.guardianQuorumPresetLabel, softWrap: true),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              for (final preset in _quorumPresets) ...[
                ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: double.infinity,
                    minHeight: 48,
                  ),
                  child: fluent.Button(
                    onPressed: () => Navigator.of(dialogCtx).pop(preset),
                    child: Align(
                      alignment: AlignmentDirectional.centerStart,
                      child: Text(
                        _quorumLabel(l10n, preset),
                        softWrap: true,
                        style: TextStyle(
                          fontFamily: style.fontFamily,
                          fontWeight: preset == _selectedQuorum
                              ? FontWeight.bold
                              : FontWeight.normal,
                        ),
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 6),
              ],
            ],
          ),
        ),
        actions: [
          ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            child: fluent.Button(
              onPressed: () => Navigator.of(dialogCtx).pop(),
              child: Text(l10n.cancelButton),
            ),
          ),
        ],
      ),
    );
    if (picked != null && mounted && !_didClose) {
      setState(() => _selectedQuorum = picked);
    }
  }

  Widget _buildQuorumPresetSelector({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
  }) {
    final theme = Theme.of(context);
    final labelFg = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final borderColor = style.isDark
        ? const Color(0xFF475569)
        : const Color(0xFF94A3B8);
    final currentLabel = _quorumLabel(l10n, _selectedQuorum);

    if (style.isCupertino) {
      return Semantics(
        button: true,
        enabled: !_isMinting,
        attributedLabel: AppAccessibility.attributed(
          context,
          '${l10n.guardianQuorumPresetLabel}: $currentLabel',
        ),
        child: Container(
          decoration: BoxDecoration(
            color: style.isDark ? const Color(0xFF1E293B) : Colors.white,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: borderColor),
          ),
          child: cupertino.CupertinoButton(
            key: AppKeys.selectGuardianQuorumPreset,
            minimumSize: const Size(48, 48),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            onPressed: _isMinting
                ? null
                : () => unawaited(_openCupertinoPresetSheet(l10n)),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    currentLabel,
                    softWrap: true,
                    style: TextStyle(
                      fontFamily: style.fontFamily,
                      color: labelFg,
                      fontSize: 13.5,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Icon(
                  cupertino.CupertinoIcons.chevron_up_chevron_down,
                  size: 16,
                  color: labelFg,
                ),
              ],
            ),
          ),
        ),
      );
    }

    if (useFluent) {
      return Semantics(
        button: true,
        enabled: !_isMinting,
        attributedLabel: AppAccessibility.attributed(
          context,
          '${l10n.guardianQuorumPresetLabel}: $currentLabel',
        ),
        child: ConstrainedBox(
          constraints: const BoxConstraints(
            minWidth: double.infinity,
            minHeight: 48,
          ),
          child: fluent.Button(
            key: AppKeys.selectGuardianQuorumPreset,
            onPressed: _isMinting
                ? null
                : () => unawaited(_openFluentPresetDialog(l10n, style)),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    currentLabel,
                    softWrap: true,
                    style: TextStyle(
                      fontFamily: style.fontFamily,
                      fontSize: 13.5,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                const Icon(fluent.FluentIcons.chevron_down, size: 14),
              ],
            ),
          ),
        ),
      );
    }

    return Semantics(
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.guardianQuorumPresetLabel,
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(minHeight: 48),
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 2),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: theme.colorScheme.outline),
          ),
          child: DropdownButtonHideUnderline(
            child: DropdownButton<(int, int)>(
              key: AppKeys.selectGuardianQuorumPreset,
              isExpanded: true,
              itemHeight: null,
              value: _selectedQuorum,
              items: [
                for (final preset in _quorumPresets)
                  DropdownMenuItem<(int, int)>(
                    value: preset,
                    child: Padding(
                      padding: const EdgeInsets.symmetric(vertical: 8),
                      child: Text(
                        _quorumLabel(l10n, preset),
                        softWrap: true,
                        style: theme.textTheme.bodyMedium?.copyWith(
                          fontWeight: preset == (2, 3)
                              ? FontWeight.w600
                              : FontWeight.normal,
                        ),
                      ),
                    ),
                  ),
              ],
              onChanged: _isMinting
                  ? null
                  : (val) {
                      if (val != null) {
                        setState(() => _selectedQuorum = val);
                      }
                    },
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildMintedCardContainer({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required Widget child,
  }) {
    final bg = style.isDark ? const Color(0xFF0F172A) : const Color(0xFFF8FAFC);
    final border = style.isDark
        ? const Color(0xFF334155)
        : const Color(0xFFCBD5E1);
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: border),
      ),
      child: child,
    );
  }

  Widget _buildShareFileAndQrActions({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required int index,
  }) {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: [
        buildAdaptivePostureButton(
          context: context,
          style: style,
          useFluent: useFluent,
          buttonKey: AppKeys.btnExportGuardianShareFile(index),
          label: l10n.guardianExportHelperShareFileButton(index),
          materialIcon: Icons.save_alt_outlined,
          cupertinoIcon: cupertino.CupertinoIcons.arrow_down_doc,
          fluentIcon: fluent.FluentIcons.save,
          onPressed: _isExporting
              ? null
              : () => unawaited(_handleExportShareFile(index)),
        ),
        buildAdaptivePostureButton(
          context: context,
          style: style,
          useFluent: useFluent,
          buttonKey: AppKeys.btnPreviewGuardianShareQr(index),
          label: l10n.guardianPreviewShareQrButton(index),
          materialIcon: Icons.qr_code_2_outlined,
          cupertinoIcon: cupertino.CupertinoIcons.qrcode,
          fluentIcon: fluent.FluentIcons.q_r_code,
          onPressed: () => unawaited(_handlePreviewShareQr(index)),
        ),
      ],
    );
  }

  Widget _buildMintedSetSection({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required MintedGuardianSetSummary summary,
  }) {
    final titleFg = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final headerText = l10n.guardianMintedSetHeader(
      summary.setBadge,
      summary.threshold,
      summary.total,
    );
    const marker = '__S3NOMI_SET_BADGE__';
    final template = l10n.guardianMintedSetHeader(
      marker,
      summary.threshold,
      summary.total,
    );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const SizedBox(height: 16),
        Semantics(
          header: true,
          liveRegion: true,
          child: _buildSetBadgeIsolatedText(
            context: context,
            fullSemanticText: headerText,
            templateWithMarker: template,
            marker: marker,
            setBadge: summary.setBadge,
            baseStyle: TextStyle(
              fontFamily: style.fontFamily,
              fontSize: 15,
              fontWeight: FontWeight.bold,
              color: titleFg,
            ),
            badgeStyle: TextStyle(
              fontFamily: style.monoFontFamily,
              fontSize: 15,
              fontWeight: FontWeight.bold,
              color: titleFg,
            ),
          ),
        ),
        const SizedBox(height: 10),
        // Share #1: Printable 21:1 SVG Fridge Safety Sheet + file + QR preview
        _buildMintedCardContainer(
          context: context,
          style: style,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                l10n.guardianShare1FridgeRoleTitle,
                softWrap: true,
                style: TextStyle(
                  fontFamily: style.fontFamily,
                  fontSize: 13.5,
                  fontWeight: FontWeight.bold,
                  color: titleFg,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                l10n.guardianShare1FridgeRoleSubtitle,
                softWrap: true,
                style: TextStyle(
                  fontFamily: style.fontFamily,
                  fontSize: 12,
                  color: style.mutedTextColor,
                ),
              ),
              const SizedBox(height: 10),
              Material(
                color: Colors.transparent,
                child: buildAdaptivePostureSwitchRow(
                  context: context,
                  style: style,
                  useFluent: useFluent,
                  switchKey: AppKeys.switchGuardianPlainMatrixSheet,
                  title: l10n.guardianPlainMatrixToggleTitle,
                  subtitle: l10n.guardianPlainMatrixToggleSubtitle,
                  value: _exportPlainMatrixSheet,
                  onChanged: _isExporting
                      ? null
                      : (v) => setState(() => _exportPlainMatrixSheet = v),
                ),
              ),
              const SizedBox(height: 10),
              buildAdaptivePostureButton(
                context: context,
                style: style,
                useFluent: useFluent,
                buttonKey: AppKeys.btnExportGuardianShare1FridgeSvg,
                label: _exportPlainMatrixSheet
                    ? l10n.guardianExportPlainMatrixSvgButton
                    : l10n.guardianExportPrintableFridgeSvgButton,
                materialIcon: Icons.print_outlined,
                cupertinoIcon: cupertino.CupertinoIcons.printer,
                fluentIcon: fluent.FluentIcons.print,
                onPressed: _isExporting
                    ? null
                    : () => unawaited(_handleExportFridgeSvg()),
                primary: true,
                fullWidth: true,
              ),
              const SizedBox(height: 8),
              _buildShareFileAndQrActions(
                context: context,
                l10n: l10n,
                style: style,
                useFluent: useFluent,
                index: 1,
              ),
            ],
          ),
        ),
        // Shares #2..#N: Primary, Backup & Extra Helper Cards
        for (var index = 2; index <= summary.total; index++) ...[
          const SizedBox(height: 10),
          _buildMintedCardContainer(
            context: context,
            style: style,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(
                  index == 2
                      ? l10n.guardianShare2PrimaryHelperTitle
                      : (index == 3
                            ? l10n.guardianShare3BackupHelperTitle
                            : l10n.guardianShareExtraHelperTitle(index)),
                  softWrap: true,
                  style: TextStyle(
                    fontFamily: style.fontFamily,
                    fontSize: 13.5,
                    fontWeight: FontWeight.bold,
                    color: titleFg,
                  ),
                ),
                const SizedBox(height: 10),
                _buildShareFileAndQrActions(
                  context: context,
                  l10n: l10n,
                  style: style,
                  useFluent: useFluent,
                  index: index,
                ),
              ],
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildBody({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
  }) {
    final labelFg = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final switchBg = style.isDark
        ? const Color(0xFF0F172A)
        : const Color(0xFFF8FAFC);
    final switchBorder = style.isDark
        ? const Color(0xFF334155)
        : const Color(0xFFCBD5E1);

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          l10n.guardianQuorumPresetLabel,
          softWrap: true,
          style: TextStyle(
            fontFamily: style.fontFamily,
            fontSize: 13,
            fontWeight: FontWeight.w600,
            color: labelFg,
          ),
        ),
        const SizedBox(height: 6),
        _buildQuorumPresetSelector(
          context: context,
          l10n: l10n,
          style: style,
          useFluent: useFluent,
        ),
        const SizedBox(height: 12),
        Material(
          color: switchBg,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(10),
            side: BorderSide(color: switchBorder),
          ),
          clipBehavior: Clip.antiAlias,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
            child: buildAdaptivePostureSwitchRow(
              context: context,
              style: style,
              useFluent: useFluent,
              switchKey: AppKeys.switchGuardianIncludeManifestSnapshot,
              title: l10n.guardianIncludeManifestToggleTitle,
              subtitle: l10n.guardianIncludeManifestToggleSubtitle,
              value: _includeManifestSnapshot,
              onChanged: _isMinting
                  ? null
                  : (v) => setState(() => _includeManifestSnapshot = v),
            ),
          ),
        ),
        const SizedBox(height: 12),
        buildAdaptivePostureButton(
          context: context,
          style: style,
          useFluent: useFluent,
          buttonKey: AppKeys.btnMintFamilyGuardianSet,
          label: l10n.guardianMintCardsButton,
          materialIcon: Icons.shield_outlined,
          cupertinoIcon: cupertino.CupertinoIcons.shield_lefthalf_fill,
          fluentIcon: fluent.FluentIcons.shield,
          onPressed: (_isMinting || _isExporting)
              ? null
              : () => unawaited(_handleMint()),
          primary: true,
          fullWidth: true,
        ),
        if (_errorText != null) ...[
          const SizedBox(height: 12),
          _buildAdaptiveStatusBanner(
            context: context,
            style: style,
            useFluent: useFluent,
            message: _errorText!,
            isError: true,
          ),
        ],
        if (_feedbackText != null) ...[
          const SizedBox(height: 12),
          _buildAdaptiveStatusBanner(
            context: context,
            style: style,
            useFluent: useFluent,
            message: _feedbackText!,
            isError: false,
          ),
        ],
        if (_nonPersistentAclWarning) ...[
          const SizedBox(height: 10),
          Semantics(
            liveRegion: true,
            child: Container(
              key: AppKeys.bannerNonPersistentAclWarning,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: style.isDark
                    ? const Color(0xFF2B210B)
                    : const Color(0xFFFFFBEB),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(
                  color: style.isDark
                      ? const Color(0xFFFBBF24)
                      : const Color(0xFFB45309),
                ),
              ),
              child: Text(
                l10n.nonPersistentAclVolumeWarning,
                softWrap: true,
                style: TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w600,
                  fontFamily: style.fontFamily,
                  color: style.warningForeground,
                ),
              ),
            ),
          ),
        ],
        if (_mintedSummary != null && _mintedHandle != null)
          _buildMintedSetSection(
            context: context,
            l10n: l10n,
            style: style,
            useFluent: useFluent,
            summary: _mintedSummary!,
          ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(
      session: widget.session,
      isCupertino: widget.isCupertino,
      isFluent: widget.isFluent,
    );
    final useFluent =
        style.isFluent && AdaptiveShellStyle.canPresentFluentModal(context);

    return SecretScreenProtectionScope(
      enabled: _mintedSummary != null && _mintedHandle != null,
      child: _buildAdaptiveDialogFrame(
        context: context,
        style: style,
        useFluent: useFluent,
        dialogKey: AppKeys.dialogGuardianSetupWizard,
        maxWidth: 560,
        header: _buildDialogHeaderRow(
          context: context,
          style: style,
          useFluent: useFluent,
          title: l10n.guardianWizardTitle,
          closeButtonKey: AppKeys.btnCloseGuardianSetupWizard,
          onClose: _closeOnce,
        ),
        body: _buildBody(
          context: context,
          l10n: l10n,
          style: style,
          useFluent: useFluent,
        ),
        onClose: _closeOnce,
        onDidPop: (popped) {
          if (popped) _didClose = true;
        },
      ),
    );
  }
}

class _ParsedQrSvg {
  final int gridSize;
  final List<({int x, int y, int w, int h})> rects;

  const _ParsedQrSvg({required this.gridSize, required this.rects});

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is _ParsedQrSvg &&
          runtimeType == other.runtimeType &&
          gridSize == other.gridSize &&
          rects.length == other.rects.length;

  @override
  int get hashCode => Object.hash(gridSize, rects.length);
}

_ParsedQrSvg? _parseGuardianQrSvg(String svg) {
  const maxSvgBytes = 512 * 1024;
  if (svg.length > maxSvgBytes) return null;

  final vbMatch = RegExp(
    r'''viewBox\s*=\s*["']\s*0\s+0\s+(\d+)\s+(\d+)\s*["']''',
  ).firstMatch(svg);
  if (vbMatch == null) return null;
  final w = int.tryParse(vbMatch.group(1)!);
  final h = int.tryParse(vbMatch.group(2)!);
  if (w == null || h == null || w != h || w < 1 || w > 512) {
    return null;
  }

  final pathMatch = RegExp(r'''<path\b[^>]*\bd\s*=\s*["']([^"']*)["']''')
      .firstMatch(svg);
  if (pathMatch == null) return null;
  final pathData = pathMatch.group(1)!;
  final rects = <({int x, int y, int w, int h})>[];
  final runPattern = RegExp(r'M(\d+)\s+(\d+)h(\d+)v(\d+)(?:h-\d+)?z');
  for (final m in runPattern.allMatches(pathData)) {
    final rx = int.tryParse(m.group(1)!);
    final ry = int.tryParse(m.group(2)!);
    final rw = int.tryParse(m.group(3)!);
    final rh = int.tryParse(m.group(4)!);
    if (rx == null ||
        ry == null ||
        rw == null ||
        rh == null ||
        rx < 0 ||
        ry < 0 ||
        rw <= 0 ||
        rh <= 0 ||
        rx + rw > w ||
        ry + rh > w) {
      return null;
    }
    rects.add((x: rx, y: ry, w: rw, h: rh));
  }
  if (rects.isEmpty) return null;
  return _ParsedQrSvg(gridSize: w, rects: rects);
}

class _GuardianQrSvgPainter extends CustomPainter {
  final _ParsedQrSvg parsed;

  const _GuardianQrSvgPainter(this.parsed);

  @override
  void paint(Canvas canvas, Size size) {
    canvas.drawRect(
      Offset.zero & size,
      Paint()..color = const Color(0xFFFFFFFF),
    );
    final cell = math.min(size.width, size.height) / parsed.gridSize;
    final dx = (size.width - cell * parsed.gridSize) / 2.0;
    final dy = (size.height - cell * parsed.gridSize) / 2.0;
    final darkPaint = Paint()
      ..color = const Color(0xFF000000)
      ..style = PaintingStyle.fill
      ..isAntiAlias = false;

    for (final r in parsed.rects) {
      canvas.drawRect(
        Rect.fromLTWH(dx + r.x * cell, dy + r.y * cell, r.w * cell, r.h * cell),
        darkPaint,
      );
    }
  }

  @override
  bool shouldRepaint(covariant _GuardianQrSvgPainter oldDelegate) =>
      oldDelegate.parsed != parsed;
}

class _GuardianShareQrPreviewDialog extends StatefulWidget {
  final String title;
  final String setBadge;
  final _ParsedQrSvg parsedQr;
  final bool isCupertino;
  final bool isFluent;

  const _GuardianShareQrPreviewDialog({
    required this.title,
    required this.setBadge,
    required this.parsedQr,
    required this.isCupertino,
    required this.isFluent,
  });

  @override
  State<_GuardianShareQrPreviewDialog> createState() =>
      _GuardianShareQrPreviewDialogState();
}

class _GuardianShareQrPreviewDialogState
    extends State<_GuardianShareQrPreviewDialog> {
  bool _didClose = false;

  void _closeOnce() {
    if (_didClose || !mounted) return;
    _didClose = true;
    if (ModalRoute.of(context)?.isCurrent ?? false) {
      Navigator.of(context).pop();
    }
  }

  @override
  Widget build(BuildContext context) {
    final style = context.adaptiveStyleFor(
      isCupertino: widget.isCupertino,
      isFluent: widget.isFluent,
    );
    final useFluent =
        style.isFluent && AdaptiveShellStyle.canPresentFluentModal(context);
    final fg = style.isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0F172A);

    return SecretScreenProtectionScope(
      enabled: true,
      child: _buildAdaptiveDialogFrame(
        context: context,
        style: style,
        useFluent: useFluent,
        maxWidth: 380,
        header: _buildDialogHeaderRow(
          context: context,
          style: style,
          useFluent: useFluent,
          title: widget.title,
          onClose: _closeOnce,
        ),
        body: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Directionality(
              textDirection: TextDirection.ltr,
              child: Text(
                widget.setBadge,
                style: TextStyle(
                  fontFamily: style.monoFontFamily,
                  fontWeight: FontWeight.bold,
                  fontSize: 15,
                  color: fg,
                ),
              ),
            ),
            const SizedBox(height: 12),
            Center(
              child: ConstrainedBox(
                constraints: const BoxConstraints(
                  maxWidth: 240,
                  maxHeight: 240,
                ),
                child: Semantics(
                  image: true,
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    '${widget.title} ${widget.setBadge}',
                  ),
                  child: Container(
                    padding: const EdgeInsets.all(8),
                    decoration: BoxDecoration(
                      color: const Color(0xFFFFFFFF),
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(
                        color: const Color(0xFF000000),
                        width: 1.5,
                      ),
                    ),
                    child: AspectRatio(
                      aspectRatio: 1.0,
                      child: CustomPaint(
                        painter: _GuardianQrSvgPainter(widget.parsedQr),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
        onClose: _closeOnce,
        onDidPop: (popped) {
          if (popped) _didClose = true;
        },
      ),
    );
  }
}

/// Settings card exposing the 1-click `"Set Up Family Safety Net"` (`2-of-3`)
/// wizard button (`40.2`).
class FamilySafetyNetSettingsCard extends StatelessWidget {
  final S3NomiSession? session;

  const FamilySafetyNetSettingsCard({super.key, this.session});

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final style = context.adaptiveStyleFor(session: session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final activeSession = session;
    final canOpenWizard =
        activeSession != null &&
        !activeSession.isDisposed &&
        activeSession.hasVaultKey() &&
        !activeSession.isOobRecoveryOnly();
    final titleFg = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final iconColor = style.isDark
        ? const Color(0xFF7DD3FC)
        : const Color(0xFF0369A1);
    final headerIcon = style.isCupertino
        ? cupertino.CupertinoIcons.shield_lefthalf_fill
        : (useFluent ? fluent.FluentIcons.shield : Icons.family_restroom);

    return buildAdaptivePostureCard(
      context: context,
      style: style,
      useFluent: useFluent,
      cardKey: AppKeys.cardSettingsFamilySafetyNet,
      padding: const EdgeInsets.all(14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(headerIcon, size: 22, color: iconColor),
              const SizedBox(width: 10),
              Expanded(
                child: Semantics(
                  header: true,
                  child: Text(
                    l10n.familySafetyNetSectionTitle,
                    softWrap: true,
                    style: theme.textTheme.titleMedium?.copyWith(
                      fontWeight: FontWeight.bold,
                      fontFamily: style.fontFamily,
                      color: titleFg,
                    ),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            l10n.familySafetyNetSectionSubtitle,
            softWrap: true,
            style: TextStyle(
              fontFamily: style.fontFamily,
              fontSize: 12.5,
              color: style.mutedTextColor,
            ),
          ),
          const SizedBox(height: 12),
          buildAdaptivePostureButton(
            context: context,
            style: style,
            useFluent: useFluent,
            buttonKey: AppKeys.btnOpenGuardianSetupWizard,
            label: l10n.setUpFamilySafetyNetButton,
            materialIcon: Icons.shield_outlined,
            cupertinoIcon: cupertino.CupertinoIcons.shield,
            fluentIcon: fluent.FluentIcons.shield,
            onPressed: canOpenWizard
                ? () => unawaited(
                    showGuardianSetupWizardDialog(
                      context: context,
                      session: activeSession,
                    ),
                  )
                : null,
            primary: true,
            fullWidth: true,
          ),
        ],
      ),
    );
  }
}

/// Settings drawer listing and managing opaque `S3G\x01` Family Guardian shares
/// held on behalf of relatives in `0600` `O_NOFOLLOW` local storage (`40.2`).
class FamilySharesHeldSettingsCard extends StatefulWidget {
  @visibleForTesting
  static Future<Uint8List?> Function()? get debugPickHeldShareBytesOverride =>
      GuardianSetupWizardDialog.debugPickHeldShareBytesOverride;

  @visibleForTesting
  static set debugPickHeldShareBytesOverride(
    Future<Uint8List?> Function()? fn,
  ) {
    GuardianSetupWizardDialog.debugPickHeldShareBytesOverride = fn;
  }

  @visibleForTesting
  static String? get debugHeldSharesCustomDirOverride =>
      GuardianSetupWizardDialog.debugHeldSharesCustomDirOverride;

  @visibleForTesting
  static set debugHeldSharesCustomDirOverride(String? dir) {
    GuardianSetupWizardDialog.debugHeldSharesCustomDirOverride = dir;
  }

  final S3NomiSession? session;

  const FamilySharesHeldSettingsCard({super.key, this.session});

  @override
  State<FamilySharesHeldSettingsCard> createState() =>
      _FamilySharesHeldSettingsCardState();
}

class _FamilySharesHeldSettingsCardState
    extends State<FamilySharesHeldSettingsCard> {
  static int get _maxGuardianShareFileBytes =>
      kIsWeb ? 96 * 1024 * 1024 : 192 * 1024 * 1024;

  final TextEditingController _nicknameCtrl = TextEditingController();
  List<HeldGuardianShareInfo> _shares = const <HeldGuardianShareInfo>[];
  bool _isBusy = false;
  String? _errorText;
  String? _feedbackText;
  String? _lastLoadedCustomDir;

  @override
  void initState() {
    super.initState();
    _lastLoadedCustomDir = _effectiveCustomDir;
    unawaited(_refreshHeldShares(reportPassiveErrors: false));
  }

  @override
  void didUpdateWidget(covariant FamilySharesHeldSettingsCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    final currentDir = _effectiveCustomDir;
    if (!identical(widget.session, oldWidget.session) ||
        currentDir != _lastLoadedCustomDir) {
      _lastLoadedCustomDir = currentDir;
      unawaited(_refreshHeldShares(reportPassiveErrors: false));
    }
  }

  @override
  void dispose() {
    _nicknameCtrl.dispose();
    super.dispose();
  }

  String? get _effectiveCustomDir =>
      GuardianSetupWizardDialog.debugHeldSharesCustomDirOverride;

  Future<void> _refreshHeldShares({bool reportPassiveErrors = true}) async {
    if (!isRustFfiReady) {
      if (mounted) {
        setState(() => _shares = const <HeldGuardianShareInfo>[]);
      }
      return;
    }
    try {
      final items = await listHeldGuardianShares(
        customDir: _effectiveCustomDir,
      );
      if (!mounted) return;
      setState(() {
        _shares = items;
      });
    } on StateError {
      if (mounted) {
        setState(() => _shares = const <HeldGuardianShareInfo>[]);
      }
    } on UnimplementedError {
      if (mounted) {
        setState(() => _shares = const <HeldGuardianShareInfo>[]);
      }
    } catch (e, st) {
      if (!reportPassiveErrors) return;
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'guardian_setup_wizard',
        stackTrace: st,
      );
      if (!mounted) return;
      setState(() {
        _errorText = S3nomiErrorFormatter.format(e, context.l10n);
      });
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
        if (partial.isNotEmpty) {
          partial.fillRange(0, partial.length, 0);
        }
        throw S3nomiError(
          code: S3nomiErrorCode.objectTooLargeForBuffer,
          message: tooLargeMessage,
        );
      }
      builder.add(chunk);
    }
    return builder.takeBytes();
  }

  static void _scrubPickedMobileTempPath(String path) {
    SingleFileTransferService.scrubPickedMobileTempFileIfApplicable(path);
    if (AndroidSafBridge.isAndroidPlatform) {
      unawaited(
        AndroidSafBridge.wipeAndClearAndroidPickedFiles(<String?>[path]),
      );
    } else if (AppleStorageBridge.isIOSPlatform) {
      unawaited(AppleStorageBridge.wipeAndClearIOSPickedFiles(<String?>[path]));
    }
  }

  Future<HeldGuardianShareInfo?> _pickAndSaveHeldShare({
    required String nickname,
    required String? customDir,
  }) async {
    final pickOverride =
        GuardianSetupWizardDialog.debugPickHeldShareBytesOverride;
    if (pickOverride != null) {
      final pickedBytes = await pickOverride();
      if (pickedBytes == null || pickedBytes.isEmpty) {
        return null;
      }
      try {
        return await saveHeldGuardianShareBytes(
          nickname: nickname,
          rawShareOrKitBytes: pickedBytes,
          customDir: customDir,
        );
      } finally {
        pickedBytes.fillRange(0, pickedBytes.length, 0);
      }
    }

    if (kIsWeb) {
      final picked = await pickFilesForUploadOnWeb(allowMultiple: false);
      if (picked == null || picked.isEmpty) return null;
      final first = picked.first;
      final len = await first.getLength();
      if (len > _maxGuardianShareFileBytes) {
        throw const S3nomiError(
          code: S3nomiErrorCode.objectTooLargeForBuffer,
          message: 'Guardian share file exceeds maximum size limit',
        );
      }
      final bytes = await _readBoundedByteStream(
        first.openRead(),
        maxBytes: _maxGuardianShareFileBytes,
        tooLargeMessage: 'Guardian share file exceeds maximum size limit',
      );
      try {
        return await saveHeldGuardianShareBytes(
          nickname: nickname,
          rawShareOrKitBytes: bytes,
          customDir: customDir,
        );
      } finally {
        if (bytes.isNotEmpty) {
          bytes.fillRange(0, bytes.length, 0);
        }
      }
    }

    final picked = await FilePicker.pickFile();
    if (picked == null) return null;
    final path = picked.path?.trim();
    if (path != null && path.isNotEmpty) {
      try {
        return await saveHeldGuardianShareFromPath(
          nickname: nickname,
          sourcePath: path,
          customDir: customDir,
        );
      } finally {
        _scrubPickedMobileTempPath(path);
      }
    }

    final bytes = await _readBoundedByteStream(
      picked.readAsByteStream(),
      maxBytes: _maxGuardianShareFileBytes,
      tooLargeMessage: 'Guardian share file exceeds maximum size limit',
    );
    try {
      return await saveHeldGuardianShareBytes(
        nickname: nickname,
        rawShareOrKitBytes: bytes,
        customDir: customDir,
      );
    } finally {
      if (bytes.isNotEmpty) {
        bytes.fillRange(0, bytes.length, 0);
      }
    }
  }

  Future<void> _handleImportHeldShare() async {
    if (_isBusy) return;
    final l10n = context.l10n;
    final nickname = _nicknameCtrl.text;
    final customDir = _effectiveCustomDir;

    setState(() {
      _isBusy = true;
      _errorText = null;
      _feedbackText = null;
    });

    try {
      final saved = await _pickAndSaveHeldShare(
        nickname: nickname,
        customDir: customDir,
      );
      if (!mounted) return;
      if (saved != null) {
        _nicknameCtrl.clear();
        await _refreshHeldShares();
        if (!mounted) return;
        final msg = l10n.heldGuardianShareCardSubtitle(
          saved.setBadge,
          saved.shareIndex,
          saved.total,
          saved.threshold,
        );
        setState(() {
          _isBusy = false;
          _feedbackText = '${saved.nickname} • $msg';
        });
        AppAccessibility.announce(context, '${saved.nickname} $msg');
      } else {
        setState(() => _isBusy = false);
      }
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'guardian_setup_wizard',
        stackTrace: st,
      );
      if (!mounted) return;
      final formatted = S3nomiErrorFormatter.format(e, l10n);
      setState(() {
        _isBusy = false;
        _errorText = formatted;
      });
      AppAccessibility.announce(context, formatted);
    }
  }

  Future<void> _handleDeleteHeldShare(HeldGuardianShareInfo info) async {
    if (_isBusy) return;
    final l10n = context.l10n;
    setState(() {
      _isBusy = true;
      _errorText = null;
      _feedbackText = null;
    });
    try {
      await deleteHeldGuardianShare(
        shareId: info.shareId,
        customDir: _effectiveCustomDir,
      );
      await _refreshHeldShares();
      if (!mounted) return;
      setState(() => _isBusy = false);
      AppAccessibility.announce(context, '${info.nickname} ${info.setBadge}');
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'guardian_setup_wizard',
        stackTrace: st,
      );
      if (!mounted) return;
      final formatted = S3nomiErrorFormatter.format(e, l10n);
      setState(() {
        _isBusy = false;
        _errorText = formatted;
      });
      AppAccessibility.announce(context, formatted);
    }
  }

  Future<void> _handleForwardHeldShare(HeldGuardianShareInfo info) async {
    final activeSession = widget.session;
    if (_isBusy || activeSession == null || activeSession.isDisposed) return;
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(session: activeSession);
    final sent = await _showAdaptiveGuardianModal<bool>(
      context: context,
      style: style,
      builder: (ctx) => _ForwardHeldShareDialog(
        session: activeSession,
        info: info,
        customDir: _effectiveCustomDir,
        isCupertino: style.isCupertino,
        isFluent: style.isFluent,
      ),
    );
    if (!mounted || sent != true) return;
    final msg = l10n.guardianHelperShareSentSuccess;
    setState(() {
      _errorText = null;
      _feedbackText = msg;
    });
    AppAccessibility.announce(context, msg);
    ScaffoldMessenger.maybeOf(context)
      ?..removeCurrentSnackBar()
      ..showSnackBar(SnackBar(content: Text(msg)));
  }

  Widget _buildHeldShareTile({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required HeldGuardianShareInfo info,
    required bool canForward,
  }) {
    final tileBg = style.isDark
        ? const Color(0xFF0F172A)
        : const Color(0xFFF8FAFC);
    final tileBorder = style.isDark
        ? const Color(0xFF334155)
        : const Color(0xFFCBD5E1);
    final titleFg = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final subtitleFull = l10n.heldGuardianShareCardSubtitle(
      info.setBadge,
      info.shareIndex,
      info.total,
      info.threshold,
    );
    const marker = '__S3NOMI_HELD_SET_BADGE__';
    final subtitleTemplate = l10n.heldGuardianShareCardSubtitle(
      marker,
      info.shareIndex,
      info.total,
      info.threshold,
    );

    return Container(
      key: AppKeys.tileHeldGuardianShare(info.shareId),
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: tileBg,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: tileBorder),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            info.nickname,
            softWrap: true,
            style: TextStyle(
              fontFamily: style.fontFamily,
              fontSize: 14,
              fontWeight: FontWeight.bold,
              color: titleFg,
            ),
          ),
          const SizedBox(height: 4),
          _buildSetBadgeIsolatedText(
            context: context,
            fullSemanticText: subtitleFull,
            templateWithMarker: subtitleTemplate,
            marker: marker,
            setBadge: info.setBadge,
            baseStyle: TextStyle(
              fontFamily: style.fontFamily,
              fontSize: 12.5,
              color: style.mutedTextColor,
            ),
            badgeStyle: TextStyle(
              fontFamily: style.monoFontFamily,
              fontSize: 12.5,
              fontWeight: FontWeight.w700,
              color: titleFg,
            ),
          ),
          const SizedBox(height: 10),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              buildAdaptivePostureButton(
                context: context,
                style: style,
                useFluent: useFluent,
                buttonKey: AppKeys.btnForwardHeldGuardianShare(info.shareId),
                label: l10n.guardianHelperSendShareButton,
                materialIcon: Icons.send_outlined,
                cupertinoIcon: cupertino.CupertinoIcons.paperplane,
                fluentIcon: fluent.FluentIcons.send,
                onPressed: (!_isBusy && canForward)
                    ? () => unawaited(_handleForwardHeldShare(info))
                    : null,
                primary: true,
              ),
              buildAdaptivePostureButton(
                context: context,
                style: style,
                useFluent: useFluent,
                buttonKey: AppKeys.btnDeleteHeldGuardianShare(info.shareId),
                label: l10n.deleteButton,
                materialIcon: Icons.delete_outline,
                cupertinoIcon: cupertino.CupertinoIcons.trash,
                fluentIcon: fluent.FluentIcons.delete,
                onPressed: _isBusy
                    ? null
                    : () => unawaited(_handleDeleteHeldShare(info)),
                destructive: true,
              ),
            ],
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final style = context.adaptiveStyleFor(session: widget.session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final titleFg = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final iconColor = style.isDark
        ? const Color(0xFF7DD3FC)
        : const Color(0xFF0369A1);
    final headerIcon = style.isCupertino
        ? cupertino.CupertinoIcons.folder_badge_person_crop
        : (useFluent
              ? fluent.FluentIcons.people
              : Icons.folder_shared_outlined);
    final canForward = widget.session != null && !widget.session!.isDisposed;

    return buildAdaptivePostureCard(
      context: context,
      style: style,
      useFluent: useFluent,
      cardKey: AppKeys.cardSettingsFamilySharesHeld,
      padding: const EdgeInsets.all(14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(headerIcon, size: 22, color: iconColor),
              const SizedBox(width: 10),
              Expanded(
                child: Semantics(
                  header: true,
                  child: Text(
                    l10n.familySharesHeldSectionTitle,
                    softWrap: true,
                    style: theme.textTheme.titleMedium?.copyWith(
                      fontWeight: FontWeight.bold,
                      fontFamily: style.fontFamily,
                      color: titleFg,
                    ),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            l10n.familySharesHeldSectionSubtitle,
            softWrap: true,
            style: TextStyle(
              fontFamily: style.fontFamily,
              fontSize: 12.5,
              color: style.mutedTextColor,
            ),
          ),
          const SizedBox(height: 12),
          buildAdaptivePostureTextField(
            context: context,
            style: style,
            useFluent: useFluent,
            fieldKey: AppKeys.inputHeldGuardianShareNickname,
            controller: _nicknameCtrl,
            enabled: !_isBusy,
            labelText: l10n.heldGuardianNicknameLabel,
            hintText: l10n.heldGuardianNicknameLabel,
            materialIcon: Icons.badge_outlined,
          ),
          const SizedBox(height: 10),
          buildAdaptivePostureButton(
            context: context,
            style: style,
            useFluent: useFluent,
            buttonKey: AppKeys.btnImportHeldGuardianShareFile,
            label: l10n.importHeldGuardianShareButton,
            materialIcon: Icons.file_open_outlined,
            cupertinoIcon: cupertino.CupertinoIcons.doc_text,
            fluentIcon: fluent.FluentIcons.open_file,
            onPressed: _isBusy
                ? null
                : () => unawaited(_handleImportHeldShare()),
            fullWidth: true,
          ),
          if (_errorText != null) ...[
            const SizedBox(height: 10),
            _buildAdaptiveStatusBanner(
              context: context,
              style: style,
              useFluent: useFluent,
              message: _errorText!,
              isError: true,
            ),
          ],
          if (_feedbackText != null) ...[
            const SizedBox(height: 10),
            _buildAdaptiveStatusBanner(
              context: context,
              style: style,
              useFluent: useFluent,
              message: _feedbackText!,
              isError: false,
            ),
          ],
          for (final info in _shares) ...[
            const SizedBox(height: 10),
            _buildHeldShareTile(
              context: context,
              l10n: l10n,
              style: style,
              useFluent: useFluent,
              info: info,
              canForward: canForward,
            ),
          ],
        ],
      ),
    );
  }
}

class _ForwardHeldShareDialog extends StatefulWidget {
  final S3NomiSession session;
  final HeldGuardianShareInfo info;
  final String? customDir;
  final bool isCupertino;
  final bool isFluent;

  const _ForwardHeldShareDialog({
    required this.session,
    required this.info,
    required this.customDir,
    required this.isCupertino,
    required this.isFluent,
  });

  @override
  State<_ForwardHeldShareDialog> createState() =>
      _ForwardHeldShareDialogState();
}

class _ForwardHeldShareDialogState extends State<_ForwardHeldShareDialog> {
  static String get _defaultRelayOrigin =>
      resolveDefaultPairingRelayOrigin(isWeb: kIsWeb);

  final TextEditingController _codeCtrl = TextEditingController();
  final TextEditingController _originCtrl = TextEditingController(
    text: _defaultRelayOrigin,
  );
  bool _isSending = false;
  bool _didClose = false;
  String? _errorText;

  @override
  void dispose() {
    _codeCtrl.dispose();
    _originCtrl.dispose();
    super.dispose();
  }

  void _closeWithResult(bool sent) {
    if (_didClose || !mounted) return;
    _didClose = true;
    if (ModalRoute.of(context)?.isCurrent ?? false) {
      Navigator.of(context).pop(sent);
    }
  }

  Future<void> _submit() async {
    if (_isSending || widget.session.isDisposed) return;
    final l10n = context.l10n;
    setState(() {
      _isSending = true;
      _errorText = null;
    });
    try {
      final rawOrigin = _originCtrl.text.trim();
      await widget.session.forwardHeldGuardianShareToPairingCode(
        shareId: widget.info.shareId,
        pairingCode: _codeCtrl.text.trim(),
        siteOrigin: rawOrigin.isEmpty ? null : rawOrigin,
        customDir: widget.customDir,
      );
      if (!mounted || _didClose) return;
      _closeWithResult(true);
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'guardian_setup_wizard',
        stackTrace: st,
      );
      if (!mounted || _didClose) return;
      final formatted = S3nomiErrorFormatter.format(e, l10n);
      setState(() {
        _isSending = false;
        _errorText = formatted;
      });
      AppAccessibility.announce(context, formatted);
    }
  }

  Widget _buildInputField({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required TextEditingController controller,
    required String labelText,
    required String hintText,
    required IconData materialIcon,
  }) {
    final labelFg = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);

    if (style.isCupertino) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(
            labelText,
            softWrap: true,
            style: TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w600,
              color: labelFg,
              fontFamily: style.fontFamily,
            ),
          ),
          const SizedBox(height: 6),
          Semantics(
            textField: true,
            enabled: !_isSending,
            attributedLabel: AppAccessibility.attributed(context, labelText),
            child: cupertino.CupertinoTextField(
              controller: controller,
              enabled: !_isSending,
              enableSuggestions: false,
              autocorrect: false,
              placeholder: hintText,
              style: TextStyle(
                color: labelFg,
                fontFamily: style.monoFontFamily,
              ),
              placeholderStyle: TextStyle(
                color: style.mutedTextColor,
                fontFamily: style.monoFontFamily,
              ),
              decoration: BoxDecoration(
                color: style.isDark ? const Color(0xFF1E293B) : Colors.white,
                border: Border.all(
                  color: style.isDark
                      ? const Color(0xFF475569)
                      : const Color(0xFF94A3B8),
                ),
                borderRadius: BorderRadius.circular(8),
              ),
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            ),
          ),
        ],
      );
    }

    if (useFluent) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(
            labelText,
            softWrap: true,
            style: TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w600,
              color: labelFg,
              fontFamily: style.fontFamily,
            ),
          ),
          const SizedBox(height: 6),
          Semantics(
            textField: true,
            enabled: !_isSending,
            attributedLabel: AppAccessibility.attributed(context, labelText),
            child: fluent.TextBox(
              controller: controller,
              enabled: !_isSending,
              enableSuggestions: false,
              autocorrect: false,
              placeholder: hintText,
              style: TextStyle(fontFamily: style.monoFontFamily),
            ),
          ),
        ],
      );
    }

    return Semantics(
      textField: true,
      enabled: !_isSending,
      attributedLabel: AppAccessibility.attributed(context, labelText),
      child: TextField(
        controller: controller,
        enabled: !_isSending,
        enableSuggestions: false,
        autocorrect: false,
        style: TextStyle(fontFamily: style.monoFontFamily),
        decoration: InputDecoration(
          labelText: labelText,
          hintText: hintText,
          border: const OutlineInputBorder(),
          prefixIcon: Icon(materialIcon),
        ),
      ),
    );
  }

  Widget _buildActionButton({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required String label,
    required VoidCallback? onPressed,
    required bool primary,
  }) {
    if (style.isCupertino) {
      final bg = primary
          ? (style.isDark ? const Color(0xFF7DD3FC) : const Color(0xFF0C4A6E))
          : (style.isDark ? const Color(0xFF1E293B) : const Color(0xFFE2E8F0));
      final fg = primary
          ? (style.isDark ? const Color(0xFF082F49) : Colors.white)
          : (style.isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0F172A));
      return cupertino.CupertinoButton(
        minimumSize: const Size(48, 48),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
        color: bg,
        borderRadius: BorderRadius.circular(8),
        onPressed: onPressed,
        child: Text(
          label,
          textAlign: TextAlign.center,
          style: TextStyle(
            fontWeight: FontWeight.w600,
            color: fg,
            fontFamily: style.fontFamily,
          ),
        ),
      );
    }

    if (useFluent) {
      return ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: primary
            ? fluent.FilledButton(
                onPressed: onPressed,
                child: Text(label, textAlign: TextAlign.center),
              )
            : fluent.Button(
                onPressed: onPressed,
                child: Text(label, textAlign: TextAlign.center),
              ),
      );
    }

    return primary
        ? FilledButton(
            style: FilledButton.styleFrom(minimumSize: const Size(48, 48)),
            onPressed: onPressed,
            child: Text(label, textAlign: TextAlign.center),
          )
        : OutlinedButton(
            style: OutlinedButton.styleFrom(minimumSize: const Size(48, 48)),
            onPressed: onPressed,
            child: Text(label, textAlign: TextAlign.center),
          );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(
      session: widget.session,
      isCupertino: widget.isCupertino,
      isFluent: widget.isFluent,
    );
    final useFluent =
        style.isFluent && AdaptiveShellStyle.canPresentFluentModal(context);
    final subtitleFull = l10n.heldGuardianShareCardSubtitle(
      widget.info.setBadge,
      widget.info.shareIndex,
      widget.info.total,
      widget.info.threshold,
    );
    const marker = '__S3NOMI_FWD_BADGE__';
    final subtitleTemplate = l10n.heldGuardianShareCardSubtitle(
      marker,
      widget.info.shareIndex,
      widget.info.total,
      widget.info.threshold,
    );
    final titleFg = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);

    return _buildAdaptiveDialogFrame(
      context: context,
      style: style,
      useFluent: useFluent,
      maxWidth: 480,
      canPop: !_isSending,
      fluentBottomButtonLabel: l10n.cancelButton,
      header: _buildDialogHeaderRow(
        context: context,
        style: style,
        useFluent: useFluent,
        title: l10n.guardianHelperSendShareButton,
        onClose: _isSending ? null : () => _closeWithResult(false),
      ),
      body: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            widget.info.nickname,
            softWrap: true,
            style: TextStyle(
              fontFamily: style.fontFamily,
              fontSize: 14,
              fontWeight: FontWeight.bold,
              color: titleFg,
            ),
          ),
          const SizedBox(height: 4),
          _buildSetBadgeIsolatedText(
            context: context,
            fullSemanticText: subtitleFull,
            templateWithMarker: subtitleTemplate,
            marker: marker,
            setBadge: widget.info.setBadge,
            baseStyle: TextStyle(
              fontFamily: style.fontFamily,
              fontSize: 12.5,
              color: style.mutedTextColor,
            ),
            badgeStyle: TextStyle(
              fontFamily: style.monoFontFamily,
              fontSize: 12.5,
              fontWeight: FontWeight.w700,
              color: titleFg,
            ),
          ),
          const SizedBox(height: 12),
          Directionality(
            textDirection: TextDirection.ltr,
            child: _buildInputField(
              context: context,
              style: style,
              useFluent: useFluent,
              controller: _codeCtrl,
              labelText: l10n.guardianHelperPairingCodeLabel,
              hintText: l10n.guardianHelperPairingCodeHint,
              materialIcon: Icons.pin_outlined,
            ),
          ),
          const SizedBox(height: 10),
          Directionality(
            textDirection: TextDirection.ltr,
            child: _buildInputField(
              context: context,
              style: style,
              useFluent: useFluent,
              controller: _originCtrl,
              labelText: l10n.pairingRelayOriginLabel,
              hintText: l10n.pairingRelayOriginHint,
              materialIcon: Icons.dns_outlined,
            ),
          ),
          if (_errorText != null) ...[
            const SizedBox(height: 10),
            _buildAdaptiveStatusBanner(
              context: context,
              style: style,
              useFluent: useFluent,
              message: _errorText!,
              isError: true,
            ),
          ],
          const SizedBox(height: 14),
          Wrap(
            alignment: WrapAlignment.end,
            spacing: 8,
            runSpacing: 8,
            children: [
              if (!useFluent)
                _buildActionButton(
                  context: context,
                  style: style,
                  useFluent: useFluent,
                  label: l10n.cancelButton,
                  onPressed: _isSending ? null : () => _closeWithResult(false),
                  primary: false,
                ),
              _buildActionButton(
                context: context,
                style: style,
                useFluent: useFluent,
                label: l10n.guardianHelperSendShareButton,
                onPressed: _isSending ? null : () => unawaited(_submit()),
                primary: true,
              ),
            ],
          ),
        ],
      ),
      onClose: () => _closeWithResult(false),
      onDidPop: (popped) {
        if (popped) _didClose = true;
      },
    );
  }
}
