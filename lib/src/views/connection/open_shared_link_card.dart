import 'dart:async';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:file_picker/file_picker.dart';
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart' show Clipboard;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/android_saf_bridge.dart';
import '../../utils/apple_storage_bridge.dart';
import '../../utils/background_transfer_keepalive.dart';
import '../../utils/diagnostic_logger.dart';
import '../../utils/platform_io.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/s3nomi_ffi_validators.dart' show s3SanitizeBridgeFilename;
import '../../widgets/adaptive/adaptive_context.dart';
import '../explorer/explorer_dialogs.dart'
    show confirmOverwriteFilesDialog, formatShareExpiryUtc;

/// Self-contained `ConnectionView` card, platform deep-link receiver, and
/// adaptive tri-shell modal dialog for **`Open Shared Link (Zero-Browser P2P)`** (`35.3`).
class OpenSharedLinkCard extends StatefulWidget {
  final S3NomiSession session;
  final bool isBusy;
  final String? initialShareLink;

  @visibleForTesting
  static String? debugInitialShareLinkOverride;

  @visibleForTesting
  static Future<String?> Function(String suggestedName)?
  debugSaveFilePathOverride;

  /// Returns `true` when [raw] looks like an encrypted `S3S\x01` share URL
  /// (`https://.../s/<share_id>#<capsule_key>` or `s3nomi://share/<share_id>#<capsule_key>`).
  static bool isShareLinkCandidate(String? raw) {
    if (raw == null) return false;
    final trimmed = raw.trim();
    if (trimmed.isEmpty || trimmed == '/') return false;
    final lower = trimmed.toLowerCase();
    if (lower.startsWith('s3nomi://share/') && trimmed.contains('#')) {
      return true;
    }
    return (lower.startsWith('https://') || lower.startsWith('http://')) &&
        trimmed.contains('/s/') &&
        trimmed.contains('#');
  }

  /// Resolves any startup share deep link from test overrides or the platform's
  /// initial route (`null` on Web or normal launches).
  static String? resolveStartupShareDeepLink() {
    if (kIsWeb) return null;
    final override = debugInitialShareLinkOverride;
    if (isShareLinkCandidate(override)) {
      return override!.trim();
    }
    final platformDefault =
        WidgetsBinding.instance.platformDispatcher.defaultRouteName;
    if (isShareLinkCandidate(platformDefault)) {
      return platformDefault.trim();
    }
    return null;
  }

  const OpenSharedLinkCard({
    super.key,
    required this.session,
    required this.isBusy,
    this.initialShareLink,
  });

  @override
  State<OpenSharedLinkCard> createState() => _OpenSharedLinkCardState();
}

class _OpenSharedLinkCardState extends State<OpenSharedLinkCard>
    with WidgetsBindingObserver {
  final FocusNode _openButtonFocusNode = FocusNode(
    debugLabel: 'btn_open_shared_link_dialog',
  );
  final ValueNotifier<String?> _incomingUrlNotifier = ValueNotifier<String?>(
    null,
  );
  bool _isDialogOpen = false;
  String? _lastDispatchedInitialLink;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      final override = OpenSharedLinkCard.debugInitialShareLinkOverride;
      final propLink = widget.initialShareLink;
      final platformDefault =
          WidgetsBinding.instance.platformDispatcher.defaultRouteName;
      final initial = OpenSharedLinkCard.isShareLinkCandidate(propLink)
          ? propLink!.trim()
          : OpenSharedLinkCard.isShareLinkCandidate(override)
          ? override!.trim()
          : (OpenSharedLinkCard.isShareLinkCandidate(platformDefault)
                ? platformDefault.trim()
                : null);
      if (initial != null && initial != _lastDispatchedInitialLink) {
        _lastDispatchedInitialLink = initial;
        unawaited(_handleIncomingDeepLink(initial));
      }
    });
  }

  void _schedulePendingDeepLinkOverrideIfAny() {
    final override = OpenSharedLinkCard.debugInitialShareLinkOverride;
    final raw = OpenSharedLinkCard.isShareLinkCandidate(widget.initialShareLink)
        ? widget.initialShareLink!.trim()
        : (OpenSharedLinkCard.isShareLinkCandidate(override)
              ? override!.trim()
              : null);
    if (raw != null && raw != _lastDispatchedInitialLink) {
      _lastDispatchedInitialLink = raw;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          unawaited(_handleIncomingDeepLink(raw));
        }
      });
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _schedulePendingDeepLinkOverrideIfAny();
  }

  @override
  void didUpdateWidget(covariant OpenSharedLinkCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.initialShareLink != oldWidget.initialShareLink) {
      _lastDispatchedInitialLink = null;
    }
    _schedulePendingDeepLinkOverrideIfAny();
  }

  @override
  Future<bool> didPushRouteInformation(RouteInformation routeInformation) {
    final raw = routeInformation.uri.toString();
    if (OpenSharedLinkCard.isShareLinkCandidate(raw)) {
      unawaited(_handleIncomingDeepLink(raw.trim()));
      return Future<bool>.value(true);
    }
    return super.didPushRouteInformation(routeInformation);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _incomingUrlNotifier.dispose();
    _openButtonFocusNode.dispose();
    super.dispose();
  }

  Future<void> _handleIncomingDeepLink(String url) async {
    if (!mounted || widget.isBusy) return;
    // Prefill the receiver dialog rather than auto-connecting so the user reads
    // the P2P IP OpSec callout before any capsule GET or UDP P2P packet fires.
    if (_isDialogOpen) {
      _incomingUrlNotifier.value = url;
      return;
    }
    await _openDialog(initialUrl: url);
  }

  Future<void> _openDialog({String? initialUrl}) async {
    if (!mounted || widget.isBusy || _isDialogOpen) return;
    _isDialogOpen = true;
    final style = context.adaptiveStyleFor(session: widget.session);
    try {
      Widget buildDialog(BuildContext ctx) => _OpenSharedLinkDialog(
        session: widget.session,
        initialUrl: initialUrl,
        incomingUrlListenable: _incomingUrlNotifier,
        isCupertino: style.isCupertino,
        isFluent: style.isFluent,
      );

      if (style.isCupertino) {
        await cupertino.showCupertinoDialog<void>(
          context: context,
          builder: buildDialog,
        );
      } else if (style.isFluent &&
          AdaptiveShellStyle.canPresentFluentModal(context)) {
        await fluent.showDialog<void>(context: context, builder: buildDialog);
      } else {
        await showDialog<void>(context: context, builder: buildDialog);
      }
    } finally {
      _isDialogOpen = false;
      if (mounted) {
        AppAccessibility.restoreFocus(_openButtonFocusNode);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final style = context.adaptiveStyleFor(session: widget.session);
    final accentColor = style.isDark
        ? const Color(0xFF99F6E4)
        : const Color(0xFF0F4C46);
    final borderColor = style.isDark
        ? const Color(0xFF2DD4BF)
        : const Color(0xFF0F766E);

    final Widget openButton;
    if (style.isCupertino) {
      openButton = cupertino.CupertinoButton(
        key: AppKeys.btnOpenSharedLinkDialog,
        focusNode: _openButtonFocusNode,
        minimumSize: const Size(48, 48),
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        color: style.isDark ? const Color(0xFF0B2E2B) : const Color(0xFFF0FDFA),
        borderRadius: BorderRadius.circular(10),
        onPressed: widget.isBusy ? null : _openDialog,
        child: Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(cupertino.CupertinoIcons.link, size: 18, color: accentColor),
            const SizedBox(width: 8),
            Flexible(
              child: Text(
                l10n.openSharedLinkButton,
                textAlign: TextAlign.center,
                style: TextStyle(
                  fontWeight: FontWeight.w600,
                  color: accentColor,
                  fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                ),
              ),
            ),
          ],
        ),
      );
    } else if (style.isFluent) {
      openButton = ConstrainedBox(
        constraints: const BoxConstraints(
          minWidth: double.infinity,
          minHeight: 48,
        ),
        child: fluent.Button(
          key: AppKeys.btnOpenSharedLinkDialog,
          focusNode: _openButtonFocusNode,
          onPressed: widget.isBusy ? null : _openDialog,
          child: Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Icon(fluent.FluentIcons.link, size: 16, color: accentColor),
              const SizedBox(width: 8),
              Flexible(
                child: Text(
                  l10n.openSharedLinkButton,
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    fontWeight: FontWeight.w600,
                    fontFamily: AdaptiveShellStyle.fluentFontFamily,
                  ),
                ),
              ),
            ],
          ),
        ),
      );
    } else {
      openButton = OutlinedButton.icon(
        key: AppKeys.btnOpenSharedLinkDialog,
        focusNode: _openButtonFocusNode,
        style: OutlinedButton.styleFrom(
          minimumSize: const Size(double.infinity, 48),
          side: BorderSide(color: borderColor),
          foregroundColor: accentColor,
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        ),
        onPressed: widget.isBusy ? null : _openDialog,
        icon: const Icon(Icons.link, size: 18),
        label: Text(l10n.openSharedLinkButton, textAlign: TextAlign.center),
      );
    }

    return Card(
      key: AppKeys.cardOpenSharedLink,
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: theme.colorScheme.outlineVariant),
      ),
      child: Padding(
        padding: const EdgeInsets.all(16.0),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(Icons.download_for_offline_outlined, color: accentColor),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Semantics(
                        header: true,
                        child: Text(
                          l10n.openSharedLinkCardTitle,
                          style: theme.textTheme.titleSmall?.copyWith(
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        l10n.openSharedLinkCardSubtitle,
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 14),
            Semantics(
              button: true,
              attributedLabel: AppAccessibility.attributed(
                context,
                l10n.openSharedLinkButton,
              ),
              child: openButton,
            ),
          ],
        ),
      ),
    );
  }
}

@immutable
class _OpenedShareDisplaySummary {
  final String displayName;
  final String suggestedFilename;
  final BigInt outputSizeBytes;
  final BigInt? expiresAtMs;
  final bool isRawCiphertext;
  final bool hasVerifiedBlake3Etag;

  const _OpenedShareDisplaySummary({
    required this.displayName,
    required this.suggestedFilename,
    required this.outputSizeBytes,
    required this.expiresAtMs,
    required this.isRawCiphertext,
    required this.hasVerifiedBlake3Etag,
  });

  factory _OpenedShareDisplaySummary.fromOpened(OpenedShareLink opened) {
    final display = opened.displayFilename()?.trim();
    final suggested = opened.suggestedFilename();
    return _OpenedShareDisplaySummary(
      displayName: (display != null && display.isNotEmpty)
          ? display
          : suggested,
      suggestedFilename: suggested,
      outputSizeBytes: opened.outputSizeBytes(),
      expiresAtMs: opened.expiresAtMs(),
      isRawCiphertext: opened.isRawCiphertext(),
      hasVerifiedBlake3Etag: opened.hasVerifiedBlake3Etag(),
    );
  }
}

class _OpenSharedLinkDialog extends StatefulWidget {
  final S3NomiSession session;
  final String? initialUrl;
  final ValueListenable<String?> incomingUrlListenable;
  final bool isCupertino;
  final bool isFluent;

  const _OpenSharedLinkDialog({
    required this.session,
    this.initialUrl,
    required this.incomingUrlListenable,
    required this.isCupertino,
    required this.isFluent,
  });

  @override
  State<_OpenSharedLinkDialog> createState() => _OpenSharedLinkDialogState();
}

class _OpenSharedLinkDialogState extends State<_OpenSharedLinkDialog> {
  late final TextEditingController _urlCtrl;
  late final TextEditingController _originCtrl;
  OpenedShareLink? _openedShare;
  _OpenedShareDisplaySummary? _openedSummary;
  bool _isFetching = false;
  bool _isDownloading = false;
  bool _didClose = false;
  String? _errorText;
  String? _successText;

  @override
  void initState() {
    super.initState();
    _urlCtrl = TextEditingController(text: widget.initialUrl ?? '');
    _originCtrl = TextEditingController();
    widget.incomingUrlListenable.addListener(_onIncomingUrlUpdated);
  }

  void _onIncomingUrlUpdated() {
    final next = widget.incomingUrlListenable.value;
    if (next == null || next.isEmpty || !mounted) return;
    _closeOpenedHandle();
    setState(() {
      _urlCtrl.text = next;
      _openedSummary = null;
      _errorText = null;
      _successText = null;
    });
  }

  void _disposeOpenedShareLink(OpenedShareLink link) {
    if (link.isDisposed) return;
    try {
      link.close();
    } finally {
      if (!link.isDisposed) {
        link.dispose();
      }
    }
  }

  void _closeOpenedHandle() {
    final prev = _openedShare;
    _openedShare = null;
    if (prev != null) {
      _disposeOpenedShareLink(prev);
    }
  }

  @override
  void dispose() {
    widget.incomingUrlListenable.removeListener(_onIncomingUrlUpdated);
    _closeOpenedHandle();
    _urlCtrl.dispose();
    _originCtrl.dispose();
    super.dispose();
  }

  void _closeOnce() {
    if (_didClose || !mounted) return;
    _didClose = true;
    if (ModalRoute.of(context)?.isCurrent ?? false) {
      Navigator.of(context).pop();
    }
  }

  String _formatByteSize(BigInt bytes) {
    final val = bytes.toInt();
    if (val < 1024) return '$val B';
    if (val < 1024 * 1024) return '${(val / 1024).toStringAsFixed(1)} KiB';
    if (val < 1024 * 1024 * 1024) {
      return '${(val / (1024 * 1024)).toStringAsFixed(2)} MiB';
    }
    return '${(val / (1024 * 1024 * 1024)).toStringAsFixed(2)} GiB';
  }

  String _formatShareOpenError(Object error, AppLocalizations l10n) {
    final raw = error.toString().toLowerCase();
    final isHttp451 =
        S3nomiErrorFormatter.isShareLinkExpiredOrRevoked(error) &&
        (raw.contains('451') ||
            raw.contains('sharelinkdisabledlegal') ||
            raw.contains('share_disabled_legal') ||
            raw.contains('unavailable for legal reasons'));
    final base = S3nomiErrorFormatter.format(error, l10n);
    if (isHttp451) {
      return '${l10n.openShareHttp451Notice}\n$base';
    }
    return base;
  }

  Future<void> _handlePasteUrl() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    if (!mounted) return;
    final pasted = data?.text?.trim();
    if (pasted != null && pasted.isNotEmpty) {
      setState(() {
        _urlCtrl.text = pasted;
        _errorText = null;
      });
    }
  }

  Future<void> _handleFetchCapsule() async {
    if (_isFetching || _isDownloading || widget.session.isDisposed) return;
    final shareUrl = _urlCtrl.text.trim();
    final originRaw = _originCtrl.text.trim();
    final originOverride = originRaw.isNotEmpty ? originRaw : null;

    setState(() {
      _isFetching = true;
      _errorText = null;
      _successText = null;
    });
    _closeOpenedHandle();
    _openedSummary = null;

    try {
      final opened = await widget.session.openSharedLinkCapsule(
        shareUrl: shareUrl,
        originOverride: originOverride,
      );
      if (!mounted || widget.session.isDisposed) {
        _disposeOpenedShareLink(opened);
        return;
      }
      final summary = _OpenedShareDisplaySummary.fromOpened(opened);
      setState(() {
        _openedShare = opened;
        _openedSummary = summary;
        _isFetching = false;
      });
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'open_shared_link',
        stackTrace: st,
      );
      if (!mounted) return;
      setState(() {
        _isFetching = false;
        _errorText = _formatShareOpenError(e, context.l10n);
      });
    }
  }

  Future<void> _handleDownload({required bool saveAs}) async {
    final opened = _openedShare;
    final summary = _openedSummary;
    if (opened == null ||
        summary == null ||
        opened.isDisposed ||
        _isDownloading ||
        widget.session.isDisposed) {
      return;
    }

    final isIOS = !kIsWeb && defaultTargetPlatform == TargetPlatform.iOS;
    final isAndroid =
        !kIsWeb && defaultTargetPlatform == TargetPlatform.android;
    String? targetPath;
    bool overwriteTarget = false;
    if (saveAs && !isIOS && !isAndroid) {
      final overridePicker = OpenSharedLinkCard.debugSaveFilePathOverride;
      if (overridePicker != null) {
        targetPath = await overridePicker(summary.suggestedFilename);
      } else {
        final dir = await FilePicker.getDirectoryPath();
        if (dir != null && dir.trim().isNotEmpty) {
          final leaf = summary.suggestedFilename
              .split(RegExp(r'[/\\]'))
              .last
              .trim();
          final cleanDir = dir.trim();
          final sep = (cleanDir.endsWith('/') || cleanDir.endsWith(r'\'))
              ? ''
              : '/';
          targetPath = '$cleanDir$sep${leaf.isNotEmpty ? leaf : 'shared_file'}';
        }
      }
      if (!mounted || targetPath == null || targetPath.trim().isEmpty) {
        return;
      }
      if (localFileExistsSync(targetPath)) {
        final style = context.adaptiveStyleFor(
          session: widget.session,
          isCupertino: widget.isCupertino,
          isFluent: widget.isFluent,
        );
        final confirmed = await confirmOverwriteFilesDialog(
          context: context,
          isCupertino: style.isCupertino,
          isFluent: style.isFluent,
          conflictCount: 1,
          targetBaseDirPath: targetPath,
        );
        if (!mounted ||
            !confirmed ||
            widget.session.isDisposed ||
            opened.isDisposed) {
          return;
        }
        overwriteTarget = true;
      }
    }

    AndroidSafPickedDocument? prePickedAndroidDoc;
    String? prePickedSafeLeaf;
    if (isAndroid) {
      prePickedSafeLeaf = s3SanitizeBridgeFilename(
        summary.suggestedFilename,
        fallback: 'shared_file',
      );
      setState(() {
        _isDownloading = true;
        _errorText = null;
        _successText = null;
      });
      try {
        prePickedAndroidDoc = await AndroidSafBridge.createDocument(
          fileName: prePickedSafeLeaf,
        );
      } catch (e, st) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'open_shared_link',
          stackTrace: st,
        );
        if (!mounted) return;
        setState(() {
          _isDownloading = false;
          _errorText = _formatShareOpenError(e, context.l10n);
        });
        return;
      }
      if (!mounted ||
          prePickedAndroidDoc == null ||
          widget.session.isDisposed ||
          opened.isDisposed) {
        if (prePickedAndroidDoc != null) {
          try {
            await AndroidSafBridge.channel.invokeMethod<bool>(
              'abortDocumentWriteStream',
              <String, Object?>{
                'handleId': null,
                'uri': prePickedAndroidDoc.uri,
                'deleteDocument': true,
              },
            );
          } catch (_) {}
        }
        if (mounted) {
          setState(() {
            _isDownloading = false;
          });
        }
        return;
      }
    } else {
      setState(() {
        _isDownloading = true;
        _errorText = null;
        _successText = null;
      });
    }

    try {
      final String? savedLocation = await BackgroundTransferKeepalive.instance
          .runWithLease<String?>(() async {
            if (isAndroid) {
              final pickedDoc = prePickedAndroidDoc!;
              final safeLeaf = prePickedSafeLeaf!;
              final tempDir = createLocalTempDirectorySync('s3nomi_share_dl_');
              final stagedPath = '$tempDir/$safeLeaf';
              try {
                return await AndroidSafBridge.streamProducedLocalFileToSafDocument(
                  picked: pickedDoc,
                  produceLocalPath: () async {
                    final result = await widget.session
                        .downloadOpenedShareToPath(
                          opened: opened,
                          targetPath: stagedPath,
                          overwrite: true,
                        );
                    return result.savedPath;
                  },
                );
              } finally {
                scrubAndDeleteLocalTempFileSync(stagedPath);
                deleteLocalDirectorySync(tempDir);
              }
            }
            if (isIOS) {
              final tempDir = createLocalTempDirectorySync('s3nomi_share_dl_');
              final safeLeaf = s3SanitizeBridgeFilename(
                summary.suggestedFilename,
                fallback: 'shared_file',
              );
              final stagedPath = '$tempDir/$safeLeaf';
              try {
                final result = await widget.session.downloadOpenedShareToPath(
                  opened: opened,
                  targetPath: stagedPath,
                  overwrite: true,
                );
                return await AppleStorageBridge.exportLocalFileOnIOS(
                  localPath: result.savedPath,
                  suggestedFileName: safeLeaf,
                );
              } finally {
                scrubAndDeleteLocalTempFileSync(stagedPath);
                deleteLocalDirectorySync(tempDir);
              }
            }
            final ReceivedShareDownloadResult result;
            if (targetPath != null) {
              result = await widget.session.downloadOpenedShareToPath(
                opened: opened,
                targetPath: targetPath,
                overwrite: overwriteTarget,
              );
            } else {
              result = await widget.session.downloadOpenedShareToDownloadsDir(
                opened: opened,
              );
            }
            return result.savedPath;
          }, reason: 'share-download');
      if (!mounted) return;
      if (savedLocation == null) {
        setState(() {
          _isDownloading = false;
        });
        return;
      }
      _closeOpenedHandle();
      final msg = context.l10n.openShareDownloadedAnnouncement(savedLocation);
      setState(() {
        _isDownloading = false;
        _successText = msg;
      });
      AppAccessibility.announce(context, msg);
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'open_shared_link',
        stackTrace: st,
      );
      if (!mounted) return;
      setState(() {
        _isDownloading = false;
        _errorText = _formatShareOpenError(e, context.l10n);
      });
    }
  }

  Widget _buildBody(
    BuildContext context,
    AppLocalizations l10n,
    AdaptiveShellStyle style,
  ) {
    final opsecBg = style.isDark
        ? const Color(0xFF2B1B0E)
        : const Color(0xFFFEF3C7);
    final opsecBorder = style.isDark
        ? const Color(0xFFFBBF24)
        : const Color(0xFF92400E);
    final opsecFg = style.isDark
        ? const Color(0xFFFEF3C7)
        : const Color(0xFF451A03);
    final errBg = style.isDark
        ? const Color(0xFF3F1212)
        : const Color(0xFFFEF2F2);
    final errBorder = style.isDark
        ? const Color(0xFFF87171)
        : const Color(0xFF991B1B);
    final cardBg = style.isDark
        ? const Color(0xFF0F172A)
        : const Color(0xFFF8FAFC);
    final cardBorder = style.isDark
        ? Colors.grey.shade700
        : Colors.grey.shade300;
    final summary = _openedSummary;
    final showSaveAs =
        !kIsWeb || OpenSharedLinkCard.debugSaveFilePathOverride != null;
    final canTriggerDownload =
        _openedShare != null && !_openedShare!.isDisposed && !_isDownloading;

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Semantics(
          container: true,
          child: Container(
            key: AppKeys.bannerShareOpsecNotice,
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: opsecBg,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: opsecBorder, width: 1.25),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(Icons.privacy_tip_outlined, size: 18, color: opsecFg),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        l10n.shareOpsecCalloutTitle,
                        style: TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w700,
                          color: opsecFg,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                Text(
                  l10n.shareOpsecCalloutBody,
                  style: TextStyle(fontSize: 12, color: opsecFg),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        if (widget.isCupertino) ...[
          Text(
            l10n.openShareUrlLabel,
            style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 4),
          cupertino.CupertinoTextField(
            key: AppKeys.inputOpenShareUrl,
            controller: _urlCtrl,
            placeholder: l10n.openShareUrlHint,
            maxLines: 2,
          ),
        ] else if (widget.isFluent) ...[
          Text(
            l10n.openShareUrlLabel,
            style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 4),
          fluent.TextBox(
            key: AppKeys.inputOpenShareUrl,
            controller: _urlCtrl,
            placeholder: l10n.openShareUrlHint,
            maxLines: 2,
          ),
        ] else
          TextField(
            key: AppKeys.inputOpenShareUrl,
            controller: _urlCtrl,
            maxLines: 2,
            minLines: 1,
            decoration: InputDecoration(
              labelText: l10n.openShareUrlLabel,
              hintText: l10n.openShareUrlHint,
              border: const OutlineInputBorder(),
            ),
          ),
        const SizedBox(height: 8),
        Align(
          alignment: AlignmentDirectional.centerEnd,
          child: OutlinedButton.icon(
            key: AppKeys.btnPasteOpenShareUrl,
            style: OutlinedButton.styleFrom(minimumSize: const Size(48, 48)),
            onPressed: _isFetching || _isDownloading ? null : _handlePasteUrl,
            icon: const Icon(Icons.paste, size: 18),
            label: Text(l10n.pasteShareUrlButton),
          ),
        ),
        const SizedBox(height: 10),
        if (widget.isCupertino) ...[
          Text(
            l10n.openShareOriginLabel,
            style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 4),
          cupertino.CupertinoTextField(
            key: AppKeys.inputOpenShareOrigin,
            controller: _originCtrl,
            placeholder: l10n.openShareOriginHint,
          ),
        ] else if (widget.isFluent) ...[
          Text(
            l10n.openShareOriginLabel,
            style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 4),
          fluent.TextBox(
            key: AppKeys.inputOpenShareOrigin,
            controller: _originCtrl,
            placeholder: l10n.openShareOriginHint,
          ),
        ] else
          TextField(
            key: AppKeys.inputOpenShareOrigin,
            controller: _originCtrl,
            decoration: InputDecoration(
              labelText: l10n.openShareOriginLabel,
              hintText: l10n.openShareOriginHint,
              border: const OutlineInputBorder(),
              isDense: true,
            ),
          ),
        const SizedBox(height: 12),
        if (_errorText != null) ...[
          Container(
            key: AppKeys.bannerOpenShareError,
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: errBg,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: errBorder),
            ),
            child: Text(
              _errorText!,
              style: TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w600,
                color: style.errorForeground,
              ),
            ),
          ),
          const SizedBox(height: 10),
        ],
        FilledButton.icon(
          key: AppKeys.btnFetchSharedLinkCapsule,
          style: FilledButton.styleFrom(minimumSize: const Size(48, 48)),
          onPressed: (_isFetching || _isDownloading)
              ? null
              : _handleFetchCapsule,
          icon: _isFetching
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Icon(Icons.lock_open_outlined),
          label: Text(
            l10n.fetchShareCapsuleButton,
            textAlign: TextAlign.center,
          ),
        ),
        if (summary != null) ...[
          const SizedBox(height: 14),
          Container(
            key: AppKeys.cardOpenedShareDetails,
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: cardBg,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: cardBorder),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(
                  summary.displayName,
                  key: AppKeys.textOpenedShareFilename,
                  style: const TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  l10n.openShareSizeLabel(
                    _formatByteSize(summary.outputSizeBytes),
                  ),
                  key: AppKeys.textOpenedShareSize,
                  style: TextStyle(fontSize: 12.5, color: style.mutedTextColor),
                ),
                if (summary.expiresAtMs != null) ...[
                  const SizedBox(height: 2),
                  Text(
                    l10n.openShareExpiresLabel(
                      formatShareExpiryUtc(summary.expiresAtMs!),
                    ),
                    style: TextStyle(
                      fontSize: 12.5,
                      color: style.mutedTextColor,
                    ),
                  ),
                ],
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    if (summary.isRawCiphertext)
                      Container(
                        key: AppKeys.badgeOpenedShareRawMode,
                        padding: const EdgeInsets.symmetric(
                          horizontal: 8,
                          vertical: 5,
                        ),
                        decoration: BoxDecoration(
                          color: opsecBg,
                          borderRadius: BorderRadius.circular(6),
                          border: Border.all(color: opsecBorder),
                        ),
                        child: Text(
                          l10n.openShareRawModeWarningBadge,
                          style: TextStyle(
                            fontSize: 11.5,
                            fontWeight: FontWeight.w700,
                            color: opsecFg,
                          ),
                        ),
                      )
                    else
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 8,
                          vertical: 5,
                        ),
                        decoration: BoxDecoration(
                          color: style.isDark
                              ? const Color(0xFF0A2E2B)
                              : const Color(0xFFECFDF5),
                          borderRadius: BorderRadius.circular(6),
                          border: Border.all(color: style.successForeground),
                        ),
                        child: Text(
                          l10n.openShareVerifiedV3ModeBadge,
                          style: TextStyle(
                            fontSize: 11.5,
                            fontWeight: FontWeight.w700,
                            color: style.successForeground,
                          ),
                        ),
                      ),
                    if (summary.hasVerifiedBlake3Etag)
                      Container(
                        key: AppKeys.badgeOpenedShareBlake3Verified,
                        padding: const EdgeInsets.symmetric(
                          horizontal: 8,
                          vertical: 5,
                        ),
                        decoration: BoxDecoration(
                          color: style.isDark
                              ? const Color(0xFF0A2E2B)
                              : const Color(0xFFECFDF5),
                          borderRadius: BorderRadius.circular(6),
                          border: Border.all(color: style.successForeground),
                        ),
                        child: Text(
                          l10n.openShareBlake3VerifiedBadge,
                          style: TextStyle(
                            fontSize: 11.5,
                            fontWeight: FontWeight.w700,
                            color: style.successForeground,
                          ),
                        ),
                      ),
                  ],
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    FilledButton.icon(
                      key: AppKeys.btnDownloadOpenedShare,
                      style: FilledButton.styleFrom(
                        minimumSize: const Size(48, 48),
                      ),
                      onPressed: canTriggerDownload
                          ? () => _handleDownload(saveAs: false)
                          : null,
                      icon: _isDownloading
                          ? const SizedBox(
                              width: 16,
                              height: 16,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Icon(Icons.cloud_download_outlined),
                      label: Text(
                        l10n.openShareDownloadP2pButton,
                        textAlign: TextAlign.center,
                      ),
                    ),
                    if (showSaveAs)
                      OutlinedButton.icon(
                        key: AppKeys.btnSaveAsOpenedShare,
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(48, 48),
                        ),
                        onPressed: canTriggerDownload
                            ? () => _handleDownload(saveAs: true)
                            : null,
                        icon: const Icon(Icons.save_alt),
                        label: Text(
                          l10n.openShareSaveAsButton,
                          textAlign: TextAlign.center,
                        ),
                      ),
                  ],
                ),
              ],
            ),
          ),
        ],
        if (_successText != null) ...[
          const SizedBox(height: 12),
          Container(
            key: AppKeys.bannerOpenedShareSuccess,
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: style.isDark
                  ? const Color(0xFF0A2E2B)
                  : const Color(0xFFECFDF5),
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: style.successForeground),
            ),
            child: Text(
              _successText!,
              style: TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w700,
                color: style.successForeground,
              ),
            ),
          ),
        ],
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
    final header = Row(
      children: [
        Expanded(
          child: Semantics(
            header: true,
            child: Text(
              l10n.openSharedLinkDialogTitle,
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
            key: AppKeys.btnCloseOpenSharedLinkDialog,
            tooltip: l10n.closeDialogTooltip,
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            onPressed: _closeOnce,
            icon: const Icon(Icons.close),
          ),
        ),
      ],
    );
    final body = _buildBody(context, l10n, style);

    if (widget.isCupertino) {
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
                key: AppKeys.dialogOpenSharedLink,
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

    if (widget.isFluent && AdaptiveShellStyle.canPresentFluentModal(context)) {
      final maxHeight = (MediaQuery.sizeOf(context).height * 0.62).clamp(
        200.0,
        540.0,
      );
      return PopScope(
        onPopInvokedWithResult: (didPop, _) {
          if (didPop) _didClose = true;
        },
        child: fluent.ContentDialog(
          key: AppKeys.dialogOpenSharedLink,
          constraints: const BoxConstraints(maxWidth: 560),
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
                onPressed: _closeOnce,
                child: Text(
                  l10n.closeDialogTooltip,
                  textAlign: TextAlign.center,
                ),
              ),
            ),
          ],
        ),
      );
    }

    return PopScope(
      onPopInvokedWithResult: (didPop, _) {
        if (didPop) _didClose = true;
      },
      child: Dialog(
        key: AppKeys.dialogOpenSharedLink,
        insetPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 20),
        child: ConstrainedBox(
          constraints: BoxConstraints(
            maxWidth: 560,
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
}
