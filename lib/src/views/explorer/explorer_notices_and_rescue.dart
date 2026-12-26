import 'dart:async' show unawaited;

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:file_picker/file_picker.dart';
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart'
    show defaultTargetPlatform, kIsWeb, visibleForTesting;
import 'package:flutter/services.dart' show MissingPluginException;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/android_saf_bridge.dart';
import '../../utils/apple_storage_bridge.dart';
import '../../utils/diagnostic_logger.dart';
import '../../utils/platform_io.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/s3nomi_ffi_validators.dart';
import '../../widgets/adaptive/adaptive_context.dart';
import 'explorer_dialogs.dart' show confirmOverwriteFilesDialog;

class _NoticeBannerColors {
  final Color background;
  final Color border;
  final Color foreground;
  final Color buttonBackground;
  final Color buttonForeground;

  const _NoticeBannerColors({
    required this.background,
    required this.border,
    required this.foreground,
    required this.buttonBackground,
    required this.buttonForeground,
  });

  static _NoticeBannerColors pendingNotices({required bool isDark}) {
    if (isDark) {
      return const _NoticeBannerColors(
        background: Color(0xFF271B04),
        border: Color(0xFFFCD34D),
        foreground: Color(0xFFFEF3C7),
        buttonBackground: Color(0xFFFDE68A),
        buttonForeground: Color(0xFF1F1602),
      );
    }
    return const _NoticeBannerColors(
      background: Color(0xFFFFF8E1),
      border: Color(0xFF92400E),
      foreground: Color(0xFF451A03),
      buttonBackground: Color(0xFF78350F),
      buttonForeground: Colors.white,
    );
  }

  static _NoticeBannerColors lapsedRescue({required bool isDark}) {
    if (isDark) {
      return const _NoticeBannerColors(
        background: Color(0xFF052E16),
        border: Color(0xFF6EE7B7),
        foreground: Color(0xFFD1FAE5),
        buttonBackground: Color(0xFFA7F3D0),
        buttonForeground: Color(0xFF022C22),
      );
    }
    return const _NoticeBannerColors(
      background: Color(0xFFECFDF5),
      border: Color(0xFF065F46),
      foreground: Color(0xFF064E3B),
      buttonBackground: Color(0xFF064E3B),
      buttonForeground: Colors.white,
    );
  }
}

/// High-contrast WCAG 2.1 AAA (`>= 7.0:1`) banner notifying the user when
/// zero-email in-band statutory/account notices (`x-s3nomi-pending-notices`)
/// await acknowledgment.
class ExplorerPendingNoticesBanner extends StatelessWidget {
  final int pendingCount;
  final AdaptiveShellStyle adaptiveStyle;
  final VoidCallback onOpenNotices;
  final VoidCallback? onDismiss;

  const ExplorerPendingNoticesBanner({
    super.key,
    required this.pendingCount,
    required this.adaptiveStyle,
    required this.onOpenNotices,
    this.onDismiss,
  });

  Widget _buildDismissButton(
    BuildContext context,
    AppLocalizations l10n,
    Color foreground,
  ) {
    final Widget button;
    if (adaptiveStyle.isCupertino) {
      button = Tooltip(
        message: l10n.dismissErrorTooltip,
        excludeFromSemantics: true,
        child: cupertino.CupertinoButton(
          key: AppKeys.btnDismissPendingNoticesBanner,
          minimumSize: const Size(48, 48),
          padding: EdgeInsets.zero,
          onPressed: onDismiss,
          child: Icon(
            cupertino.CupertinoIcons.xmark,
            size: 18,
            color: foreground,
          ),
        ),
      );
    } else if (adaptiveStyle.isFluent) {
      button = ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: Tooltip(
          message: l10n.dismissErrorTooltip,
          excludeFromSemantics: true,
          child: fluent.IconButton(
            key: AppKeys.btnDismissPendingNoticesBanner,
            onPressed: onDismiss,
            icon: Icon(
              fluent.FluentIcons.chrome_close,
              size: 14,
              color: foreground,
            ),
          ),
        ),
      );
    } else {
      button = IconButton(
        key: AppKeys.btnDismissPendingNoticesBanner,
        tooltip: l10n.dismissErrorTooltip,
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        onPressed: onDismiss,
        icon: Icon(Icons.close, size: 20, color: foreground),
      );
    }
    return Semantics(
      button: true,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.dismissErrorTooltip,
      ),
      child: button,
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;
    final palette = _NoticeBannerColors.pendingNotices(
      isDark: adaptiveStyle.isDark,
    );
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: Semantics(
        container: true,
        liveRegion: true,
        child: Container(
          key: AppKeys.bannerPendingAccountNotices,
          width: double.infinity,
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: palette.background,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: palette.border, width: 1.5),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Padding(
                    padding: const EdgeInsets.only(top: 2),
                    child: Icon(
                      adaptiveStyle.isCupertino
                          ? cupertino.CupertinoIcons.bell_fill
                          : adaptiveStyle.isFluent
                          ? fluent.FluentIcons.warning
                          : Icons.gavel_outlined,
                      size: 20,
                      color: palette.foreground,
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      l10n.pendingAccountNoticesBannerText(pendingCount),
                      softWrap: true,
                      style: TextStyle(
                        fontFamily: adaptiveStyle.fontFamily,
                        fontSize: 13.5,
                        height: 1.35,
                        fontWeight: FontWeight.w600,
                        color: palette.foreground,
                      ),
                    ),
                  ),
                  if (onDismiss != null)
                    _buildDismissButton(context, l10n, palette.foreground),
                ],
              ),
              const SizedBox(height: 10),
              Align(
                alignment: AlignmentDirectional.centerStart,
                child: _AdaptiveHighContrastButton(
                  buttonKey: AppKeys.btnOpenAccountNoticesDialog,
                  label: l10n.viewAccountNoticesButton,
                  background: palette.buttonBackground,
                  foreground: palette.buttonForeground,
                  adaptiveStyle: adaptiveStyle,
                  onPressed: onOpenNotices,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// High-contrast WCAG 2.1 AAA (`>= 7.0:1`) banner displayed on HTTP `403` with
/// `x-s3nomi-deactivation-reason: lapsed_natural_expiry`, guiding the user to
/// export their `.s3nomi-manifest.v3` within the gateway's 64 MiB rescue grace
/// allowance and mount free Read-Only Autonomi P2P recovery.
class ExplorerLapsedSubscriptionRescueBanner extends StatelessWidget {
  final AdaptiveShellStyle adaptiveStyle;
  final bool isRescuing;
  final VoidCallback onRescue;

  @visibleForTesting
  static Future<String?> Function({
    required String dialogTitle,
    required String fileName,
  })?
  debugSaveLapsedRescuePathPicker;

  const ExplorerLapsedSubscriptionRescueBanner({
    super.key,
    required this.adaptiveStyle,
    required this.isRescuing,
    required this.onRescue,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;
    final palette = _NoticeBannerColors.lapsedRescue(
      isDark: adaptiveStyle.isDark,
    );
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: Semantics(
        container: true,
        liveRegion: true,
        child: Container(
          key: AppKeys.bannerSubscriptionLapsedRescue,
          width: double.infinity,
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: palette.background,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: palette.border, width: 1.5),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(
                    adaptiveStyle.isCupertino
                        ? cupertino.CupertinoIcons.shield_lefthalf_fill
                        : adaptiveStyle.isFluent
                        ? fluent.FluentIcons.cloud_download
                        : Icons.shield_outlined,
                    size: 20,
                    color: palette.foreground,
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      l10n.subscriptionLapsedRescueBannerText,
                      softWrap: true,
                      style: TextStyle(
                        fontFamily: adaptiveStyle.fontFamily,
                        fontSize: 13.5,
                        height: 1.35,
                        fontWeight: FontWeight.w600,
                        color: palette.foreground,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Align(
                alignment: AlignmentDirectional.centerStart,
                child: _AdaptiveHighContrastButton(
                  buttonKey: AppKeys.btnExportAndMountLapsedP2pRescue,
                  label: l10n.subscriptionLapsedRescueActionButton,
                  background: palette.buttonBackground,
                  foreground: palette.buttonForeground,
                  adaptiveStyle: adaptiveStyle,
                  isBusy: isRescuing,
                  onPressed: isRescuing ? null : onRescue,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// Computes a unique non-clobbering `.s3nomi-manifest.v3` path inside
/// [directoryPath] so existing manifests are never overwritten (`38.2`).
String pickUniqueNonClobberingLapsedRescuePath({
  required String directoryPath,
  required String safeBucket,
}) {
  final cleanDir = directoryPath.trim().replaceFirst(RegExp(r'[/\\]+$'), '');
  final stem = 's3nomi-$safeBucket-rescue';
  const ext = '.s3nomi-manifest.v3';
  var candidate = cleanDir.isEmpty ? '$stem$ext' : '$cleanDir/$stem$ext';
  for (var n = 1; localFileExistsSync(candidate); n++) {
    candidate = cleanDir.isEmpty
        ? '$stem ($n)$ext'
        : '$cleanDir/$stem ($n)$ext';
  }
  return candidate;
}

String _normalizeRescueManifestTargetPath(String rawPath) {
  final trimmed = rawPath.trim();
  final lastSep = trimmed.lastIndexOf(RegExp(r'[/\\]'));
  final leaf = lastSep >= 0 ? trimmed.substring(lastSep + 1) : trimmed;
  if (leaf.isNotEmpty && !leaf.contains('.')) {
    return '$trimmed.s3nomi-manifest.v3';
  }
  return trimmed;
}

/// Executes the shared 1-click sovereign `.s3nomi-manifest.v3` rescue export
/// and Read-Only Autonomi P2P recovery mount across both `BucketExplorerView`
/// and pre-lapsed `ConnectionView` (`38.2`).
///
/// Desktop prompts `FilePicker.getDirectoryPath` so the user can choose an
/// external USB/removable drive while keeping 100% of writes strictly inside
/// Rust `fs_security.rs` (`AtomicPartFile` `O_NOFOLLOW` + `0600` / NTFS DACL /
/// `NonPersistentAclVolume` with non-clobbering `(N)` names); iOS/Android/Web
/// prompt native/browser Save-As pickers *before* exporting and unconditionally
/// zeroize in-memory manifest bytes in `finally`. Errors are always formatted
/// & announced.
Future<bool> executeLapsedManifestRescue({
  required BuildContext context,
  required S3NomiSession session,
  bool Function()? shouldCommitUi,
}) async {
  if (session.isDisposed) return false;
  final l10n = context.l10n;
  final activeBucket = session.currentBucket().trim();
  final safeBucket = activeBucket.isEmpty
      ? 'bucket'
      : activeBucket.replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '_');
  final suggestedName = 's3nomi-$safeBucket-rescue.s3nomi-manifest.v3';
  final dialogTitle = l10n.subscriptionLapsedRescueActionButton;

  try {
    final debugPicker =
        ExplorerLapsedSubscriptionRescueBanner.debugSaveLapsedRescuePathPicker;
    String? savedTarget;

    if (debugPicker != null) {
      final chosenPath = await debugPicker(
        dialogTitle: dialogTitle,
        fileName: suggestedName,
      );
      if (chosenPath == null ||
          chosenPath.trim().isEmpty ||
          session.isDisposed ||
          (shouldCommitUi != null && !shouldCommitUi())) {
        return false;
      }
      final targetPath = _normalizeRescueManifestTargetPath(chosenPath);
      var allowOverwrite = false;
      if (localFileExistsSync(targetPath)) {
        if (!context.mounted ||
            session.isDisposed ||
            (shouldCommitUi != null && !shouldCommitUi())) {
          return false;
        }
        final active = session.activeDesignSystem(
          osName: defaultTargetPlatform.name,
        );
        final confirmed = await confirmOverwriteFilesDialog(
          context: context,
          isCupertino: active == AppDesignSystem.cupertino,
          isFluent: active == AppDesignSystem.fluent,
          conflictCount: 1,
          targetBaseDirPath: targetPath,
        );
        if (!confirmed ||
            !context.mounted ||
            session.isDisposed ||
            (shouldCommitUi != null && !shouldCommitUi())) {
          return false;
        }
        allowOverwrite = true;
      }
      final exported = await session
          .exportLapsedManifestToPathAndMountOobRecovery(
            targetPath: targetPath,
            overwrite: allowOverwrite,
          );
      savedTarget = exported.savedPath;
    } else if (AppleStorageBridge.isIOSPlatform) {
      savedTarget = await AppleStorageBridge.exportLapsedManifestOnIOS(
        session: session,
        suggestedFileName: suggestedName,
      );
    } else if (kIsWeb) {
      final saved = await saveProducedBytesInteractiveOnWeb<int>(
        suggestedFileName: suggestedName,
        produceBytes: () async {
          final manifestBytes = await session
              .exportLapsedManifestAndMountOobRecovery();
          return (bytes: manifestBytes, meta: 0);
        },
      );
      if (saved == null) {
        return false;
      }
      savedTarget = saved.savedTarget;
    } else if (AndroidSafBridge.isAndroidPlatform) {
      try {
        final saved =
            await AndroidSafBridge.saveProducedBytesViaSafDocument<int>(
              suggestedFileName: suggestedName,
              produceBytes: () async {
                final manifestBytes = await session
                    .exportLapsedManifestAndMountOobRecovery();
                return (bytes: manifestBytes, meta: 0);
              },
            );
        if (saved == null) {
          return false;
        }
        savedTarget = saved.savedTarget;
      } on MissingPluginException {
        final dlDir = session.getDownloadsDir().trim();
        if (dlDir.isNotEmpty && !session.isDisposed) {
          final targetPath = pickUniqueNonClobberingLapsedRescuePath(
            directoryPath: dlDir,
            safeBucket: safeBucket,
          );
          final exported = session.isOobRecoveryOnly()
              ? await session.exportBucketRecoveryManifestToPath(
                  targetPath: targetPath,
                  format: RecoveryManifestExportFormat.sealedV3,
                  overwrite: false,
                )
              : await session.exportLapsedManifestToPathAndMountOobRecovery(
                  targetPath: targetPath,
                  overwrite: false,
                );
          savedTarget = exported.savedPath;
        }
      }
    } else {
      String targetDir;
      try {
        final selectedDir = await FilePicker.getDirectoryPath(
          dialogTitle: dialogTitle,
        );
        if (selectedDir == null || selectedDir.trim().isEmpty) {
          return false;
        }
        targetDir = selectedDir.trim();
      } on MissingPluginException {
        final dlDir = session.getDownloadsDir().trim();
        if (dlDir.isEmpty) {
          return false;
        }
        targetDir = dlDir;
      } on UnimplementedError {
        final dlDir = session.getDownloadsDir().trim();
        if (dlDir.isEmpty) {
          return false;
        }
        targetDir = dlDir;
      }
      if (session.isDisposed || (shouldCommitUi != null && !shouldCommitUi())) {
        return false;
      }
      final targetPath = pickUniqueNonClobberingLapsedRescuePath(
        directoryPath: targetDir,
        safeBucket: safeBucket,
      );
      final exported = await session
          .exportLapsedManifestToPathAndMountOobRecovery(
            targetPath: targetPath,
            overwrite: false,
          );
      savedTarget = exported.savedPath;
    }

    if (!context.mounted ||
        session.isDisposed ||
        (shouldCommitUi != null && !shouldCommitUi())) {
      return false;
    }
    if (savedTarget == null || savedTarget.trim().isEmpty) {
      return session.isOobRecoveryOnly();
    }
    final objCount = session.listObjects().length;
    AppAccessibility.announce(
      context,
      context.l10n.offlineRecoveryMountedAnnouncement(safeBucket, objCount),
    );
    return true;
  } catch (e, st) {
    AppDiagnosticLogger.instance.recordOperationalError(
      e,
      source: 'lapsed_manifest_rescue',
      stackTrace: st,
    );
    if (!context.mounted) return false;
    final formatted = S3nomiErrorFormatter.format(e, context.l10n);
    AppAccessibility.announce(context, formatted);
    ScaffoldMessenger.maybeOf(context)
      ?..removeCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          content: Text(formatted),
          behavior: SnackBarBehavior.floating,
          backgroundColor: Colors.red.shade800,
        ),
      );
    return false;
  }
}

class _AdaptiveHighContrastButton extends StatelessWidget {
  final Key? buttonKey;
  final String label;
  final Color background;
  final Color foreground;
  final AdaptiveShellStyle adaptiveStyle;
  final bool isBusy;
  final VoidCallback? onPressed;

  const _AdaptiveHighContrastButton({
    this.buttonKey,
    required this.label,
    required this.background,
    required this.foreground,
    required this.adaptiveStyle,
    this.isBusy = false,
    required this.onPressed,
  });

  @override
  Widget build(BuildContext context) {
    final child = Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        if (isBusy) ...[
          SizedBox(
            width: 16,
            height: 16,
            child: adaptiveStyle.isCupertino
                ? cupertino.CupertinoActivityIndicator(color: foreground)
                : CircularProgressIndicator(strokeWidth: 2, color: foreground),
          ),
          const SizedBox(width: 8),
        ],
        Flexible(
          child: Text(
            label,
            softWrap: true,
            style: TextStyle(
              fontFamily: adaptiveStyle.fontFamily,
              fontSize: 13,
              fontWeight: FontWeight.w700,
              color: foreground,
            ),
          ),
        ),
      ],
    );

    if (adaptiveStyle.isCupertino) {
      return ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: cupertino.CupertinoButton(
          key: buttonKey,
          minimumSize: const Size(48, 48),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          color: background,
          borderRadius: BorderRadius.circular(8),
          onPressed: onPressed,
          child: child,
        ),
      );
    }

    if (adaptiveStyle.isFluent) {
      return ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: fluent.Button(
          key: buttonKey,
          style: fluent.ButtonStyle(
            backgroundColor: fluent.WidgetStateProperty.all(background),
            foregroundColor: fluent.WidgetStateProperty.all(foreground),
            padding: fluent.WidgetStateProperty.all(
              const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
            ),
          ),
          onPressed: onPressed,
          child: child,
        ),
      );
    }

    return ConstrainedBox(
      constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
      child: FilledButton(
        key: buttonKey,
        style: FilledButton.styleFrom(
          minimumSize: const Size(48, 48),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          backgroundColor: background,
          foregroundColor: foreground,
        ),
        onPressed: onPressed,
        child: child,
      ),
    );
  }
}

/// Presents the zero-email in-band account/statutory notices inbox across
/// Material, Cupertino, and Fluent shells, displaying the `17 U.S.C. § 512(g)(3)`
/// counter-notice self-doxing OpSec warning and allowing per-notice acknowledgment.
Future<void> showAccountNoticesDialog({
  required BuildContext context,
  required S3NomiSession session,
  required VoidCallback onNoticesChanged,
  FocusNode? returnFocusNode,
  FocusNode? fallbackFocusNode,
}) async {
  final style = AdaptiveShellStyle.of(context, session: session);
  final previousFocus = returnFocusNode ?? FocusManager.instance.primaryFocus;
  try {
    if (style.isCupertino) {
      await cupertino.showCupertinoDialog<void>(
        context: context,
        builder: (ctx) => _AccountNoticesDialog(
          session: session,
          adaptiveStyle: style,
          onNoticesChanged: onNoticesChanged,
        ),
      );
    } else if (style.isFluent &&
        AdaptiveShellStyle.canPresentFluentModal(context)) {
      await fluent.showDialog<void>(
        context: context,
        builder: (ctx) => _AccountNoticesDialog(
          session: session,
          adaptiveStyle: style,
          onNoticesChanged: onNoticesChanged,
        ),
      );
    } else {
      await showDialog<void>(
        context: context,
        builder: (ctx) => _AccountNoticesDialog(
          session: session,
          adaptiveStyle: style,
          onNoticesChanged: onNoticesChanged,
        ),
      );
    }
  } finally {
    if (context.mounted) {
      AppAccessibility.restoreFocus(previousFocus, fallbackFocusNode);
    }
  }
}

class _AccountNoticesDialog extends StatefulWidget {
  final S3NomiSession session;
  final AdaptiveShellStyle adaptiveStyle;
  final VoidCallback onNoticesChanged;

  const _AccountNoticesDialog({
    required this.session,
    required this.adaptiveStyle,
    required this.onNoticesChanged,
  });

  @override
  State<_AccountNoticesDialog> createState() => _AccountNoticesDialogState();
}

class _AccountNoticesDialogState extends State<_AccountNoticesDialog> {
  List<AccountNoticeItem> _notices = const <AccountNoticeItem>[];
  bool _isLoading = true;
  String? _loadError;
  String? _acknowledgingNoticeId;
  bool _didClose = false;

  @override
  void initState() {
    super.initState();
    unawaited(_fetchNotices());
  }

  Future<void> _fetchNotices() async {
    if (!mounted || widget.session.isDisposed) return;
    setState(() {
      _isLoading = true;
      _loadError = null;
    });
    try {
      final fetched = await widget.session.fetchAccountNotices();
      if (!mounted || widget.session.isDisposed) return;
      setState(() {
        _notices = fetched;
        _isLoading = false;
      });
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'account_notices_fetch',
        stackTrace: st,
      );
      if (!mounted) return;
      final formatted = S3nomiErrorFormatter.format(
        e,
        AppLocalizations.of(context)!,
      );
      AppAccessibility.announce(context, formatted);
      setState(() {
        _loadError = formatted;
        _isLoading = false;
      });
    }
  }

  Future<void> _acknowledgeNotice(AccountNoticeItem notice) async {
    if (!mounted ||
        widget.session.isDisposed ||
        _acknowledgingNoticeId != null ||
        notice.acknowledged) {
      return;
    }
    setState(() {
      _acknowledgingNoticeId = notice.noticeId;
      _loadError = null;
    });
    try {
      await widget.session.acknowledgeAccountNotice(noticeId: notice.noticeId);
      if (!mounted || widget.session.isDisposed) return;
      setState(() {
        _notices = _notices
            .map(
              (item) => item.noticeId == notice.noticeId
                  ? AccountNoticeItem(
                      noticeId: item.noticeId,
                      createdAtMs: item.createdAtMs,
                      kind: item.kind,
                      shareId: item.shareId,
                      bucket: item.bucket,
                      reasonCode: item.reasonCode,
                      restoreEligibleAfterMs: item.restoreEligibleAfterMs,
                      acknowledged: true,
                    )
                  : item,
            )
            .toList(growable: false);
        _acknowledgingNoticeId = null;
      });
      widget.onNoticesChanged();
      final l10n = AppLocalizations.of(context)!;
      AppAccessibility.announce(
        context,
        l10n.noticeAcknowledgedAnnouncement(notice.noticeId),
      );
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'account_notice_ack',
        stackTrace: st,
      );
      if (!mounted) return;
      final formatted = S3nomiErrorFormatter.format(
        e,
        AppLocalizations.of(context)!,
      );
      AppAccessibility.announce(context, formatted);
      setState(() {
        _loadError = formatted;
        _acknowledgingNoticeId = null;
      });
    }
  }

  void _closeOnce() {
    if (_didClose || !mounted) return;
    _didClose = true;
    Navigator.of(context).pop();
  }

  String _formatUtcTimestamp(BigInt millis) {
    if (millis <= BigInt.zero || millis >= BigInt.from(8640000000000000)) {
      return '-';
    }
    final msInt = millis.toInt();
    final dt = DateTime.fromMillisecondsSinceEpoch(msInt, isUtc: true);
    String two(int n) => n.toString().padLeft(2, '0');
    return '${dt.year}-${two(dt.month)}-${two(dt.day)} '
        '${two(dt.hour)}:${two(dt.minute)} UTC';
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;
    final style = widget.adaptiveStyle;
    final isDark = style.isDark;
    final surfaceBg = isDark ? const Color(0xFF18181B) : Colors.white;
    final cardBg = isDark ? const Color(0xFF27272A) : const Color(0xFFF9FAFB);
    final cardBorder = isDark
        ? const Color(0xFF52525B)
        : const Color(0xFFD1D5DB);
    final primaryFg = isDark
        ? const Color(0xFFF9FAFB)
        : const Color(0xFF111827);
    final secondaryFg = isDark
        ? const Color(0xFFE5E7EB)
        : const Color(0xFF374151);
    final opsecBg = isDark ? const Color(0xFF2B0E0E) : const Color(0xFFFEF2F2);
    final opsecBorder = isDark
        ? const Color(0xFFFCA5A5)
        : const Color(0xFF991B1B);
    final opsecFg = isDark ? const Color(0xFFFEE2E2) : const Color(0xFF7F1D1D);
    final ackBg = isDark ? const Color(0xFF93C5FD) : const Color(0xFF1E3A8A);
    final ackFg = isDark ? const Color(0xFF0F172A) : Colors.white;

    final firstUnackedIndex = _notices.indexWhere((n) => !n.acknowledged);

    final header = Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Expanded(
          child: Semantics(
            header: true,
            child: Text(
              l10n.accountNoticesDialogTitle,
              softWrap: true,
              style: TextStyle(
                fontFamily: style.fontFamily,
                fontSize: 18,
                fontWeight: FontWeight.w700,
                color: primaryFg,
              ),
            ),
          ),
        ),
        Semantics(
          button: true,
          attributedLabel: AppAccessibility.attributed(
            context,
            l10n.closeDialogTooltip,
          ),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            child: style.isCupertino
                ? cupertino.CupertinoButton(
                    key: AppKeys.btnCloseAccountNoticesDialog,
                    minimumSize: const Size(48, 48),
                    padding: const EdgeInsets.all(8),
                    onPressed: _closeOnce,
                    child: Icon(
                      cupertino.CupertinoIcons.xmark,
                      size: 20,
                      color: primaryFg,
                    ),
                  )
                : style.isFluent
                ? fluent.IconButton(
                    key: AppKeys.btnCloseAccountNoticesDialog,
                    onPressed: _closeOnce,
                    icon: Padding(
                      padding: const EdgeInsets.all(8),
                      child: Icon(
                        fluent.FluentIcons.chrome_close,
                        size: 16,
                        color: primaryFg,
                      ),
                    ),
                  )
                : IconButton(
                    key: AppKeys.btnCloseAccountNoticesDialog,
                    tooltip: l10n.closeDialogTooltip,
                    constraints: const BoxConstraints(
                      minWidth: 48,
                      minHeight: 48,
                    ),
                    onPressed: _closeOnce,
                    icon: Icon(Icons.close, size: 22, color: primaryFg),
                  ),
          ),
        ),
      ],
    );

    final body = Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Container(
          key: AppKeys.bannerNoticeCounterDoxWarning,
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: opsecBg,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: opsecBorder, width: 1.5),
          ),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(
                style.isCupertino
                    ? cupertino.CupertinoIcons.exclamationmark_shield_fill
                    : style.isFluent
                    ? fluent.FluentIcons.shield_alert
                    : Icons.privacy_tip_outlined,
                size: 20,
                color: opsecFg,
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  l10n.dmcaCounterNoticeOpsecWarning,
                  softWrap: true,
                  style: TextStyle(
                    fontFamily: style.fontFamily,
                    fontSize: 13,
                    height: 1.35,
                    fontWeight: FontWeight.w600,
                    color: opsecFg,
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        if (_loadError != null) ...[
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: opsecBg,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: opsecBorder),
            ),
            child: Text(
              _loadError!,
              softWrap: true,
              style: TextStyle(
                fontFamily: style.fontFamily,
                fontSize: 13,
                color: opsecFg,
              ),
            ),
          ),
          const SizedBox(height: 10),
        ],
        if (_isLoading)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 24),
            child: Center(
              child: style.isCupertino
                  ? cupertino.CupertinoActivityIndicator(color: primaryFg)
                  : CircularProgressIndicator(color: primaryFg),
            ),
          )
        else if (_notices.isEmpty)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 12),
            child: Text(
              l10n.pendingAccountNoticesBannerText(0),
              softWrap: true,
              style: TextStyle(
                fontFamily: style.fontFamily,
                fontSize: 13.5,
                color: secondaryFg,
              ),
            ),
          )
        else
          for (var i = 0; i < _notices.length; i++) ...[
            _buildNoticeCard(
              notice: _notices[i],
              isFirstUnacked: i == firstUnackedIndex,
              style: style,
              l10n: l10n,
              cardBg: cardBg,
              cardBorder: cardBorder,
              primaryFg: primaryFg,
              secondaryFg: secondaryFg,
              ackBg: ackBg,
              ackFg: ackFg,
            ),
            if (i + 1 < _notices.length) const SizedBox(height: 10),
          ],
      ],
    );

    if (style.isCupertino) {
      return PopScope(
        onPopInvokedWithResult: (didPop, _) {
          if (didPop) _didClose = true;
        },
        child: Center(
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 20),
            child: ConstrainedBox(
              constraints: BoxConstraints(
                maxWidth: 560,
                maxHeight: MediaQuery.sizeOf(context).height * 0.88,
              ),
              child: cupertino.CupertinoPopupSurface(
                key: AppKeys.dialogAccountNotices,
                child: Container(
                  color: surfaceBg,
                  child: Material(
                    type: MaterialType.transparency,
                    child: Padding(
                      padding: const EdgeInsets.all(18),
                      child: SingleChildScrollView(
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [header, const SizedBox(height: 12), body],
                        ),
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

    if (style.isFluent && AdaptiveShellStyle.canPresentFluentModal(context)) {
      final maxHeight = (MediaQuery.sizeOf(context).height * 0.72).clamp(
        200.0,
        540.0,
      );
      return PopScope(
        onPopInvokedWithResult: (didPop, _) {
          if (didPop) _didClose = true;
        },
        child: fluent.ContentDialog(
          key: AppKeys.dialogAccountNotices,
          constraints: const BoxConstraints(maxWidth: 560),
          style: fluent.ContentDialogThemeData(
            decoration: BoxDecoration(
              color: surfaceBg,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: cardBorder),
            ),
          ),
          title: Material(type: MaterialType.transparency, child: header),
          content: ConstrainedBox(
            constraints: BoxConstraints(maxHeight: maxHeight),
            child: Material(
              type: MaterialType.transparency,
              child: SingleChildScrollView(child: body),
            ),
          ),
        ),
      );
    }

    return PopScope(
      onPopInvokedWithResult: (didPop, _) {
        if (didPop) _didClose = true;
      },
      child: Dialog(
        key: AppKeys.dialogAccountNotices,
        backgroundColor: surfaceBg,
        insetPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 20),
        child: ConstrainedBox(
          constraints: BoxConstraints(
            maxWidth: 560,
            maxHeight: MediaQuery.sizeOf(context).height * 0.88,
          ),
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [header, const SizedBox(height: 12), body],
              ),
            ),
          ),
        ),
      ),
    );
  }

  String _sanitizeNoticeField(String raw) {
    return s3SanitizeUntrustedControlText(
      raw,
      mode: DartControlSanitizeMode.singleLineSpace,
    );
  }

  Widget _buildNoticeCard({
    required AccountNoticeItem notice,
    required bool isFirstUnacked,
    required AdaptiveShellStyle style,
    required AppLocalizations l10n,
    required Color cardBg,
    required Color cardBorder,
    required Color primaryFg,
    required Color secondaryFg,
    required Color ackBg,
    required Color ackFg,
  }) {
    final cleanKind = _sanitizeNoticeField(notice.kind);
    final cleanNoticeId = _sanitizeNoticeField(notice.noticeId);
    final cleanBucket = _sanitizeNoticeField(notice.bucket ?? '');
    final cleanShareId = _sanitizeNoticeField(notice.shareId ?? '');
    final cleanReasonCode = _sanitizeNoticeField(notice.reasonCode ?? '');
    final details = <String>[
      _formatUtcTimestamp(notice.createdAtMs),
      if (cleanBucket.isNotEmpty) cleanBucket,
      if (cleanShareId.isNotEmpty)
        cleanShareId.startsWith('/s/') ? cleanShareId : '/s/$cleanShareId',
      if (cleanReasonCode.isNotEmpty) cleanReasonCode,
      if (notice.restoreEligibleAfterMs != null)
        _formatUtcTimestamp(notice.restoreEligibleAfterMs!),
    ].join(' · ');

    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: cardBg,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: cardBorder),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            '$cleanKind ($cleanNoticeId)',
            softWrap: true,
            style: TextStyle(
              fontFamily: style.fontFamily,
              fontSize: 14,
              fontWeight: FontWeight.w700,
              color: primaryFg,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            details,
            softWrap: true,
            style: TextStyle(
              fontFamily: style.monoFontFamily,
              fontSize: 12,
              color: secondaryFg,
            ),
          ),
          if (!notice.acknowledged) ...[
            const SizedBox(height: 10),
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: _AdaptiveHighContrastButton(
                buttonKey: isFirstUnacked
                    ? AppKeys.btnAcknowledgeAccountNotice
                    : null,
                label: l10n.acknowledgeNoticeButton,
                background: ackBg,
                foreground: ackFg,
                adaptiveStyle: style,
                isBusy: _acknowledgingNoticeId == notice.noticeId,
                onPressed: _acknowledgingNoticeId == null
                    ? () => unawaited(_acknowledgeNotice(notice))
                    : null,
              ),
            ),
          ],
        ],
      ),
    );
  }
}
