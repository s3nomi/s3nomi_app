import 'dart:async';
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
import '../../utils/app_persistence.dart';
import '../../utils/apple_storage_bridge.dart';
import '../../utils/platform_io.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../widgets/adaptive/adaptive_context.dart';

/// Picked offline coordinate manifest archive (`.s3nomi-manifest.v3`,
/// `.ndjson`, or `.json`) selected for Read-Only Out-of-Band Autonomi
/// Recovery (`34.4`).
class PickedOfflineRecoveryArchive {
  final String fileName;
  final String? filePath;
  final Uint8List? bytes;

  const PickedOfflineRecoveryArchive({
    required this.fileName,
    this.filePath,
    this.bytes,
  });

  void scrubSensitiveMemoryAndTempFile() {
    final buf = bytes;
    if (buf != null && buf.isNotEmpty) {
      buf.fillRange(0, buf.length, 0);
    }
    final path = filePath;
    if (path != null && path.isNotEmpty) {
      SingleFileTransferService.scrubPickedMobileTempFileIfApplicable(path);
      if (AndroidSafBridge.isAndroidPlatform) {
        unawaited(
          AndroidSafBridge.wipeAndClearAndroidPickedFiles(<String?>[path]),
        );
      } else if (AppleStorageBridge.isIOSPlatform) {
        unawaited(
          AppleStorageBridge.wipeAndClearIOSPickedFiles(<String?>[path]),
        );
      }
    }
  }
}

/// Self-contained `ConnectionView` card and adaptive modal setup dialog for
/// Read-Only Gateway-Offline Sovereign Manifest Recovery (`34.4`).
///
/// Strictly distinct from the retired `2.4` fake offline sandbox: imports a
/// real committed Autonomi coordinate archive (`.s3nomi-manifest.v3`,
/// `.ndjson`, or `.json`) and mounts `BucketExplorerView` in a read-only
/// Out-of-Band session where files stream directly from Autonomi P2P.
class OfflineOobRecoveryCard extends StatefulWidget {
  final S3NomiSession session;
  final bool isBusy;
  final VoidCallback onRecoveryMounted;

  @visibleForTesting
  static Future<PickedOfflineRecoveryArchive?> Function()?
  debugArchivePickerOverride;

  /// Infers a clean bucket name stem from a recovery manifest filename (`34.4`).
  ///
  /// Checks compound `.manifest.ndjson` / `.manifest.json` extensions before bare `.ndjson` /
  /// `.json` (requiring a non-empty stem so literal `"manifest.ndjson"` still infers `"manifest"`).
  static String inferBucketFromManifestFilename(String fileName) {
    final trimmed = fileName.trim();
    const suffixes = <String>[
      '.s3nomi-manifest.v3',
      '.manifest.ndjson',
      '.manifest.json',
      '.ndjson',
      '.json',
    ];
    for (final suffix in suffixes) {
      if (trimmed.toLowerCase().endsWith(suffix)) {
        final stem = trimmed.substring(0, trimmed.length - suffix.length);
        if (stem.trim().isNotEmpty) {
          return stem.trim();
        }
      }
    }
    return '';
  }

  const OfflineOobRecoveryCard({
    super.key,
    required this.session,
    required this.isBusy,
    required this.onRecoveryMounted,
  });

  @override
  State<OfflineOobRecoveryCard> createState() => _OfflineOobRecoveryCardState();
}

class _OfflineOobRecoveryCardState extends State<OfflineOobRecoveryCard> {
  final FocusNode _openButtonFocusNode = FocusNode(
    debugLabel: 'btn_open_offline_oob_recovery_dialog',
  );

  @override
  void dispose() {
    _openButtonFocusNode.dispose();
    super.dispose();
  }

  Future<void> _openSetupDialog() async {
    if (widget.isBusy || widget.session.isDisposed) return;
    final style = context.adaptiveStyleFor(session: widget.session);
    final cfg = widget.session.getConfig();
    List<String> existingSeeds = const <String>[];
    try {
      existingSeeds = widget.session.getCustomOobBootstrapSeeds();
    } catch (_) {}

    Widget buildDialog(BuildContext dialogCtx) => _OfflineOobRecoveryDialog(
      session: widget.session,
      initialBucket: cfg.bucket.trim(),
      initialTenant: cfg.tenant.trim(),
      initialSeedsText: existingSeeds.join('\n'),
      isCupertino: style.isCupertino,
      isFluent: style.isFluent,
    );

    final OfflineManifestRecoverySummary? summary;
    if (style.isCupertino) {
      summary = await cupertino
          .showCupertinoDialog<OfflineManifestRecoverySummary>(
            context: context,
            barrierDismissible: false,
            builder: buildDialog,
          );
    } else if (style.isFluent &&
        AdaptiveShellStyle.canPresentFluentModal(context)) {
      summary = await fluent.showDialog<OfflineManifestRecoverySummary>(
        context: context,
        barrierDismissible: false,
        builder: buildDialog,
      );
    } else {
      summary = await showDialog<OfflineManifestRecoverySummary>(
        context: context,
        barrierDismissible: false,
        builder: buildDialog,
      );
    }
    if (!mounted) return;
    if (summary == null) {
      AppAccessibility.restoreFocus(_openButtonFocusNode);
      return;
    }

    final announcement = context.l10n.offlineRecoveryMountedAnnouncement(
      summary.bucket,
      summary.objectCount.toInt(),
    );
    AppAccessibility.announce(context, announcement);
    ScaffoldMessenger.maybeOf(context)
      ?..removeCurrentSnackBar()
      ..showSnackBar(SnackBar(content: Text(announcement)));
    widget.onRecoveryMounted();
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final style = context.adaptiveStyleFor(session: widget.session);
    final isDark = style.isDark;
    final accentColor = isDark
        ? const Color(0xFFBAE6FD)
        : const Color(0xFF0C4A6E);
    final borderColor = isDark
        ? const Color(0xFF38BDF8)
        : const Color(0xFF0369A1);

    final Widget openButton;
    if (style.isCupertino) {
      openButton = cupertino.CupertinoButton(
        key: AppKeys.btnOpenOfflineOobRecoveryDialog,
        focusNode: _openButtonFocusNode,
        minimumSize: const Size(48, 48),
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        color: isDark ? const Color(0xFF0B192C) : const Color(0xFFF0F9FF),
        borderRadius: BorderRadius.circular(10),
        onPressed: widget.isBusy ? null : _openSetupDialog,
        child: Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(
              cupertino.CupertinoIcons.shield_fill,
              size: 18,
              color: accentColor,
            ),
            const SizedBox(width: 8),
            Flexible(
              child: Text(
                l10n.openOfflineOobRecoveryButton,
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
          key: AppKeys.btnOpenOfflineOobRecoveryDialog,
          focusNode: _openButtonFocusNode,
          onPressed: widget.isBusy ? null : _openSetupDialog,
          child: Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Icon(fluent.FluentIcons.shield, size: 16, color: accentColor),
              const SizedBox(width: 8),
              Flexible(
                child: Text(
                  l10n.openOfflineOobRecoveryButton,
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
        key: AppKeys.btnOpenOfflineOobRecoveryDialog,
        focusNode: _openButtonFocusNode,
        style: OutlinedButton.styleFrom(
          minimumSize: const Size(double.infinity, 48),
          side: BorderSide(color: borderColor),
          foregroundColor: accentColor,
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        ),
        onPressed: widget.isBusy ? null : _openSetupDialog,
        icon: const Icon(Icons.shield_outlined, size: 18),
        label: Text(
          l10n.openOfflineOobRecoveryButton,
          textAlign: TextAlign.center,
        ),
      );
    }

    return Card(
      key: AppKeys.cardOfflineOobRecovery,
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
                Icon(Icons.cloud_sync_outlined, color: accentColor, size: 22),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Semantics(
                        header: true,
                        child: Text(
                          l10n.offlineOobRecoveryCardTitle,
                          style: theme.textTheme.titleSmall?.copyWith(
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        l10n.offlineOobRecoveryCardSubtitle,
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
                l10n.openOfflineOobRecoveryButton,
              ),
              child: openButton,
            ),
          ],
        ),
      ),
    );
  }
}

class _OfflineOobRecoveryDialog extends StatefulWidget {
  final S3NomiSession session;
  final String initialBucket;
  final String initialTenant;
  final String initialSeedsText;
  final bool isCupertino;
  final bool isFluent;

  const _OfflineOobRecoveryDialog({
    required this.session,
    required this.initialBucket,
    required this.initialTenant,
    required this.initialSeedsText,
    required this.isCupertino,
    required this.isFluent,
  });

  @override
  State<_OfflineOobRecoveryDialog> createState() =>
      _OfflineOobRecoveryDialogState();
}

class _OfflineOobRecoveryDialogState extends State<_OfflineOobRecoveryDialog> {
  late final TextEditingController _bucketCtrl;
  late final TextEditingController _tenantCtrl;
  late final TextEditingController _passphraseCtrl;
  late final TextEditingController _seedsCtrl;

  PickedOfflineRecoveryArchive? _pickedArchive;
  bool _rawCiphertextOnly = false;
  bool _isPassphraseVisible = false;
  bool _isMounting = false;
  String? _errorMessage;

  @override
  void initState() {
    super.initState();
    _bucketCtrl = TextEditingController(text: widget.initialBucket);
    _tenantCtrl = TextEditingController(text: widget.initialTenant);
    _passphraseCtrl = TextEditingController();
    _seedsCtrl = TextEditingController(text: widget.initialSeedsText);
  }

  @override
  void dispose() {
    _pickedArchive?.scrubSensitiveMemoryAndTempFile();
    _pickedArchive = null;
    _bucketCtrl.dispose();
    _tenantCtrl.dispose();
    _passphraseCtrl.dispose();
    _seedsCtrl.dispose();
    super.dispose();
  }

  static const int _maxWebManifestArchiveBytes = 32 * 1024 * 1024;

  Future<PickedOfflineRecoveryArchive?> _pickManifestArchive() async {
    final override = OfflineOobRecoveryCard.debugArchivePickerOverride;
    if (override != null) {
      return override();
    }
    if (kIsWeb) {
      final picked = await pickFilesForUploadOnWeb(allowMultiple: false);
      if (picked == null || picked.isEmpty) return null;
      final first = picked.first;
      final totalLen = await first.getLength();
      if (totalLen > _maxWebManifestArchiveBytes) {
        throw const S3nomiError(
          code: S3nomiErrorCode.objectTooLargeForBuffer,
          message: 'Recovery manifest exceeds the 32 MiB browser in-memory archive cap',
        );
      }
      final builder = BytesBuilder(copy: false);
      await for (final chunk in first.openRead()) {
        if (builder.length + chunk.length > _maxWebManifestArchiveBytes) {
          final partial = builder.takeBytes();
          partial.fillRange(0, partial.length, 0);
          throw const S3nomiError(
            code: S3nomiErrorCode.objectTooLargeForBuffer,
            message: 'Recovery manifest exceeds the 32 MiB browser in-memory archive cap',
          );
        }
        builder.add(chunk);
      }
      final leafName = first.relPath.contains('/')
          ? first.relPath.substring(first.relPath.lastIndexOf('/') + 1)
          : first.relPath;
      return PickedOfflineRecoveryArchive(
        fileName: leafName,
        bytes: builder.takeBytes(),
      );
    }
    final picked = await FilePicker.pickFile();
    if (picked == null) return null;
    final path = picked.path;
    if (path != null && path.trim().isNotEmpty) {
      return PickedOfflineRecoveryArchive(
        fileName: picked.name.isNotEmpty ? picked.name : 'manifest',
        filePath: path.trim(),
      );
    }
    final builder = BytesBuilder(copy: false);
    await for (final chunk in picked.readAsByteStream()) {
      if (builder.length + chunk.length > _maxWebManifestArchiveBytes) {
        final partial = builder.takeBytes();
        partial.fillRange(0, partial.length, 0);
        throw const S3nomiError(
          code: S3nomiErrorCode.objectTooLargeForBuffer,
          message: 'Recovery manifest exceeds the 32 MiB in-memory archive cap',
        );
      }
      builder.add(chunk);
    }
    return PickedOfflineRecoveryArchive(
      fileName: picked.name.isNotEmpty ? picked.name : 'manifest',
      bytes: builder.takeBytes(),
    );
  }

  Future<void> _handlePickArchive() async {
    if (_isMounting) return;
    try {
      final next = await _pickManifestArchive();
      if (next == null) return;
      if (!mounted) {
        next.scrubSensitiveMemoryAndTempFile();
        return;
      }
      _pickedArchive?.scrubSensitiveMemoryAndTempFile();
      setState(() {
        _pickedArchive = next;
        _errorMessage = null;
        if (_bucketCtrl.text.trim().isEmpty) {
          final inferred =
              OfflineOobRecoveryCard.inferBucketFromManifestFilename(
                next.fileName,
              );
          if (inferred.isNotEmpty) {
            _bucketCtrl.text = inferred;
          }
        }
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = S3nomiErrorFormatter.format(e, context.l10n);
      });
    }
  }

  Future<void> _handleMount() async {
    if (_isMounting || widget.session.isDisposed) return;
    final l10n = context.l10n;
    final archive = _pickedArchive;
    if (archive == null) {
      setState(() {
        _errorMessage = l10n.selectRecoveryManifestButton;
      });
      return;
    }

    final bucketName = _bucketCtrl.text.trim();
    final tenantId = _tenantCtrl.text.trim();
    // Preserve non-empty passphrase verbatim (NEVER `.trim()` a non-empty
    // passphrase before Argon2id KDF derivation!).
    final verbatimPassphrase = _rawCiphertextOnly ? '' : _passphraseCtrl.text;
    final parsedSeeds = _seedsCtrl.text
        .split(RegExp(r'[,;\r\n]+'))
        .map((line) => line.trim())
        .where((line) => line.isNotEmpty)
        .toList(growable: false);

    setState(() {
      _isMounting = true;
      _errorMessage = null;
    });

    try {
      scrubPlatformOobWebCaches();
      final savedSeeds = widget.session.setCustomOobBootstrapSeeds(
        seeds: parsedSeeds,
      );
      unawaited(
        AppPersistenceService.instance.persistCustomOobBootstrapSeeds(
          savedSeeds,
        ),
      );

      final OfflineManifestRecoverySummary summary;
      final archivePath = archive.filePath;
      if (archivePath != null && archivePath.isNotEmpty) {
        summary = await widget.session.mountOfflineManifestRecoveryFromPath(
          archivePath: archivePath,
          bucketName: bucketName,
          tenantId: tenantId,
          passphrase: verbatimPassphrase,
          rawCiphertextOnly: _rawCiphertextOnly,
        );
      } else {
        final bytes = archive.bytes ?? Uint8List(0);
        summary = await widget.session.mountOfflineManifestRecoveryFromBytes(
          archiveBytes: bytes,
          bucketName: bucketName,
          tenantId: tenantId,
          passphrase: verbatimPassphrase,
          rawCiphertextOnly: _rawCiphertextOnly,
        );
      }

      archive.scrubSensitiveMemoryAndTempFile();
      _pickedArchive = null;
      if (!mounted) return;
      Navigator.of(context).pop(summary);
    } catch (e) {
      scrubPlatformOobWebCaches();
      if (!mounted) return;
      setState(() {
        _isMounting = false;
        _errorMessage = S3nomiErrorFormatter.format(e, context.l10n);
      });
    }
  }

  void _togglePassphraseVisibility() {
    setState(() {
      _isPassphraseVisible = !_isPassphraseVisible;
    });
  }

  Widget _buildErrorCallout(Color errFg) {
    return Semantics(
      liveRegion: true,
      child: Container(
        padding: const EdgeInsets.all(10),
        decoration: BoxDecoration(
          color: Colors.red.withAlpha(26),
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: errFg),
        ),
        child: Text(
          _errorMessage!,
          style: TextStyle(
            color: errFg,
            fontSize: 12.5,
            fontWeight: FontWeight.w600,
          ),
        ),
      ),
    );
  }

  Widget _buildCupertinoDialog(
    BuildContext context,
    AppLocalizations l10n,
    AdaptiveShellStyle style,
  ) {
    final errFg = style.errorForeground;
    final secondaryColor = cupertino.CupertinoColors.secondaryLabel.resolveFrom(
      context,
    );
    final accentColor = style.isDark
        ? const Color(0xFFBAE6FD)
        : const Color(0xFF0C4A6E);

    return cupertino.CupertinoAlertDialog(
      key: AppKeys.dialogOfflineOobRecovery,
      title: Semantics(
        header: true,
        child: Text(l10n.offlineOobRecoveryCardTitle),
      ),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const SizedBox(height: 8),
            Text(
              l10n.offlineOobRecoveryCardSubtitle,
              style: TextStyle(fontSize: 12.5, color: secondaryColor),
            ),
            const SizedBox(height: 14),
            Semantics(
              button: true,
              attributedLabel: AppAccessibility.attributed(
                context,
                l10n.selectRecoveryManifestButton,
              ),
              child: cupertino.CupertinoButton(
                key: AppKeys.btnPickOfflineRecoveryManifest,
                minimumSize: const Size(48, 48),
                padding: const EdgeInsets.symmetric(
                  horizontal: 12,
                  vertical: 10,
                ),
                color: style.isDark
                    ? const Color(0xFF0B192C)
                    : const Color(0xFFF0F9FF),
                borderRadius: BorderRadius.circular(8),
                onPressed: _isMounting ? null : _handlePickArchive,
                child: Row(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: [
                    Icon(
                      cupertino.CupertinoIcons.doc_text,
                      size: 16,
                      color: accentColor,
                    ),
                    const SizedBox(width: 6),
                    Flexible(
                      child: Text(
                        l10n.selectRecoveryManifestButton,
                        textAlign: TextAlign.center,
                        style: TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w600,
                          color: accentColor,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
            if (_pickedArchive != null) ...[
              const SizedBox(height: 6),
              Text(
                l10n.selectedRecoveryManifestLabel(_pickedArchive!.fileName),
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: accentColor,
                ),
              ),
            ],
            const SizedBox(height: 12),
            Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        l10n.offlineRecoveryRawOnlyToggleTitle,
                        textAlign: TextAlign.start,
                        style: const TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        l10n.offlineRecoveryRawOnlyToggleSubtitle,
                        textAlign: TextAlign.start,
                        style: TextStyle(fontSize: 11.5, color: secondaryColor),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  child: Center(
                    child: cupertino.CupertinoSwitch(
                      key: AppKeys.switchOfflineRecoveryRawOnly,
                      value: _rawCiphertextOnly,
                      onChanged: _isMounting
                          ? null
                          : (enabled) {
                              setState(() {
                                _rawCiphertextOnly = enabled;
                                _errorMessage = null;
                              });
                            },
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Semantics(
              textField: true,
              attributedLabel: AppAccessibility.attributed(
                context,
                l10n.defaultBucketSemantic,
              ),
              child: cupertino.CupertinoTextField(
                key: AppKeys.inputOfflineRecoveryBucket,
                controller: _bucketCtrl,
                enabled: !_isMounting,
                placeholder: l10n.defaultBucketLabel,
                textInputAction: TextInputAction.next,
              ),
            ),
            const SizedBox(height: 10),
            Semantics(
              textField: true,
              attributedLabel: AppAccessibility.attributed(
                context,
                l10n.tenantIdSemantic,
              ),
              child: cupertino.CupertinoTextField(
                key: AppKeys.inputOfflineRecoveryTenant,
                controller: _tenantCtrl,
                enabled: !_isMounting && !_rawCiphertextOnly,
                placeholder: l10n.tenantIdLabel,
                textInputAction: TextInputAction.next,
              ),
            ),
            if (!_rawCiphertextOnly) ...[
              const SizedBox(height: 10),
              Semantics(
                textField: true,
                obscured: !_isPassphraseVisible,
                attributedLabel: AppAccessibility.attributed(
                  context,
                  l10n.masterPassphraseSemantic,
                ),
                child: cupertino.CupertinoTextField(
                  key: AppKeys.inputOfflineRecoveryPassphrase,
                  controller: _passphraseCtrl,
                  enabled: !_isMounting,
                  obscureText: !_isPassphraseVisible,
                  enableSuggestions: false,
                  autocorrect: false,
                  placeholder: l10n.masterPassphraseLabel,
                  textInputAction: TextInputAction.next,
                  suffix: Semantics(
                    button: true,
                    attributedLabel: AppAccessibility.attributed(
                      context,
                      _isPassphraseVisible
                          ? l10n.hidePassphraseTooltip
                          : l10n.showPassphraseTooltip,
                    ),
                    child: cupertino.CupertinoButton(
                      key: AppKeys.btnToggleOfflineRecoveryPassphraseVisibility,
                      minimumSize: const Size(48, 48),
                      padding: const EdgeInsets.symmetric(horizontal: 10),
                      onPressed: _isMounting
                          ? null
                          : _togglePassphraseVisibility,
                      child: Icon(
                        _isPassphraseVisible
                            ? cupertino.CupertinoIcons.eye_slash
                            : cupertino.CupertinoIcons.eye,
                        size: 18,
                      ),
                    ),
                  ),
                ),
              ),
            ],
            const SizedBox(height: 10),
            Semantics(
              textField: true,
              attributedLabel: AppAccessibility.attributed(
                context,
                l10n.customOobBootstrapFieldLabel,
              ),
              child: cupertino.CupertinoTextField(
                key: AppKeys.inputOfflineRecoveryBootstrapSeeds,
                controller: _seedsCtrl,
                enabled: !_isMounting,
                minLines: 2,
                maxLines: 3,
                placeholder: l10n.customOobBootstrapFieldLabel,
              ),
            ),
            if (_errorMessage != null) ...[
              const SizedBox(height: 10),
              _buildErrorCallout(errFg),
            ],
          ],
        ),
      ),
      actions: [
        ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
          child: cupertino.CupertinoDialogAction(
            key: AppKeys.btnCancelOfflineOobRecovery,
            onPressed: _isMounting ? null : () => Navigator.of(context).pop(),
            child: Text(l10n.cancelButton),
          ),
        ),
        ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
          child: cupertino.CupertinoDialogAction(
            key: AppKeys.btnMountOfflineOobRecovery,
            isDefaultAction: true,
            onPressed: _isMounting ? null : _handleMount,
            child: Text(l10n.openOfflineOobRecoveryButton),
          ),
        ),
      ],
    );
  }

  Widget _buildFluentDialog(
    BuildContext context,
    AppLocalizations l10n,
    AdaptiveShellStyle style,
  ) {
    final errFg = style.errorForeground;
    final accentColor = style.isDark
        ? const Color(0xFFBAE6FD)
        : const Color(0xFF0C4A6E);

    final maxContentHeight = (MediaQuery.sizeOf(context).height * 0.42).clamp(
      160.0,
      420.0,
    );

    return fluent.ContentDialog(
      key: AppKeys.dialogOfflineOobRecovery,
      constraints: const BoxConstraints(maxWidth: 520),
      title: Semantics(
        header: true,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxHeight: 96),
          child: SingleChildScrollView(
            child: Text(l10n.offlineOobRecoveryCardTitle),
          ),
        ),
      ),
      content: ConstrainedBox(
        constraints: BoxConstraints(maxHeight: maxContentHeight),
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                l10n.offlineOobRecoveryCardSubtitle,
                style: TextStyle(fontSize: 12.5, color: style.mutedTextColor),
              ),
              const SizedBox(height: 14),
              Semantics(
                button: true,
                attributedLabel: AppAccessibility.attributed(
                  context,
                  l10n.selectRecoveryManifestButton,
                ),
                child: ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: double.infinity,
                    minHeight: 48,
                  ),
                  child: fluent.Button(
                    key: AppKeys.btnPickOfflineRecoveryManifest,
                    onPressed: _isMounting ? null : _handlePickArchive,
                    child: Row(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        Icon(
                          fluent.FluentIcons.open_file,
                          size: 16,
                          color: accentColor,
                        ),
                        const SizedBox(width: 8),
                        Flexible(
                          child: Text(
                            l10n.selectRecoveryManifestButton,
                            textAlign: TextAlign.center,
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
              if (_pickedArchive != null) ...[
                const SizedBox(height: 6),
                Text(
                  l10n.selectedRecoveryManifestLabel(_pickedArchive!.fileName),
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: accentColor,
                  ),
                ),
              ],
              const SizedBox(height: 12),
              Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          l10n.offlineRecoveryRawOnlyToggleTitle,
                          style: const TextStyle(fontWeight: FontWeight.w600),
                        ),
                        const SizedBox(height: 2),
                        Text(
                          l10n.offlineRecoveryRawOnlyToggleSubtitle,
                          style: TextStyle(
                            fontSize: 11.5,
                            color: style.mutedTextColor,
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 8),
                  ConstrainedBox(
                    constraints: const BoxConstraints(
                      minWidth: 48,
                      minHeight: 48,
                    ),
                    child: Center(
                      child: fluent.ToggleSwitch(
                        key: AppKeys.switchOfflineRecoveryRawOnly,
                        checked: _rawCiphertextOnly,
                        onChanged: _isMounting
                            ? null
                            : (enabled) {
                                setState(() {
                                  _rawCiphertextOnly = enabled;
                                  _errorMessage = null;
                                });
                              },
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              Semantics(
                textField: true,
                attributedLabel: AppAccessibility.attributed(
                  context,
                  l10n.defaultBucketSemantic,
                ),
                child: fluent.TextBox(
                  key: AppKeys.inputOfflineRecoveryBucket,
                  controller: _bucketCtrl,
                  enabled: !_isMounting,
                  placeholder: l10n.defaultBucketLabel,
                  textInputAction: TextInputAction.next,
                ),
              ),
              const SizedBox(height: 10),
              Semantics(
                textField: true,
                attributedLabel: AppAccessibility.attributed(
                  context,
                  l10n.tenantIdSemantic,
                ),
                child: fluent.TextBox(
                  key: AppKeys.inputOfflineRecoveryTenant,
                  controller: _tenantCtrl,
                  enabled: !_isMounting && !_rawCiphertextOnly,
                  placeholder: l10n.tenantIdLabel,
                  textInputAction: TextInputAction.next,
                ),
              ),
              if (!_rawCiphertextOnly) ...[
                const SizedBox(height: 10),
                Semantics(
                  textField: true,
                  obscured: !_isPassphraseVisible,
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    l10n.masterPassphraseSemantic,
                  ),
                  child: fluent.TextBox(
                    key: AppKeys.inputOfflineRecoveryPassphrase,
                    controller: _passphraseCtrl,
                    enabled: !_isMounting,
                    obscureText: !_isPassphraseVisible,
                    enableSuggestions: false,
                    autocorrect: false,
                    placeholder: l10n.masterPassphraseLabel,
                    textInputAction: TextInputAction.next,
                    suffix: Semantics(
                      button: true,
                      attributedLabel: AppAccessibility.attributed(
                        context,
                        _isPassphraseVisible
                            ? l10n.hidePassphraseTooltip
                            : l10n.showPassphraseTooltip,
                      ),
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(
                          minWidth: 48,
                          minHeight: 48,
                        ),
                        child: fluent.IconButton(
                          key: AppKeys
                              .btnToggleOfflineRecoveryPassphraseVisibility,
                          onPressed: _isMounting
                              ? null
                              : _togglePassphraseVisibility,
                          icon: Icon(
                            _isPassphraseVisible
                                ? fluent.FluentIcons.hide3
                                : fluent.FluentIcons.view,
                            size: 16,
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ],
              const SizedBox(height: 10),
              Semantics(
                textField: true,
                attributedLabel: AppAccessibility.attributed(
                  context,
                  l10n.customOobBootstrapFieldLabel,
                ),
                child: fluent.TextBox(
                  key: AppKeys.inputOfflineRecoveryBootstrapSeeds,
                  controller: _seedsCtrl,
                  enabled: !_isMounting,
                  minLines: 2,
                  maxLines: 3,
                  placeholder: l10n.customOobBootstrapFieldLabel,
                ),
              ),
              if (_errorMessage != null) ...[
                const SizedBox(height: 10),
                _buildErrorCallout(errFg),
              ],
            ],
          ),
        ),
      ),
      actions: [
        ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
          child: fluent.Button(
            key: AppKeys.btnCancelOfflineOobRecovery,
            onPressed: _isMounting ? null : () => Navigator.of(context).pop(),
            child: Text(l10n.cancelButton, textAlign: TextAlign.center),
          ),
        ),
        ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
          child: fluent.FilledButton(
            key: AppKeys.btnMountOfflineOobRecovery,
            onPressed: _isMounting ? null : _handleMount,
            child: Text(
              l10n.openOfflineOobRecoveryButton,
              textAlign: TextAlign.center,
            ),
          ),
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(
      isCupertino: widget.isCupertino,
      isFluent: widget.isFluent,
    );
    if (widget.isCupertino) {
      return _buildCupertinoDialog(context, l10n, style);
    }
    if (widget.isFluent && AdaptiveShellStyle.canPresentFluentModal(context)) {
      return _buildFluentDialog(context, l10n, style);
    }
    final theme = Theme.of(context);
    final errFg = style.errorForeground;

    return Dialog(
      key: AppKeys.dialogOfflineOobRecovery,
      insetPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 24),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(widget.isFluent ? 8 : 16),
      ),
      child: Material(
        type: MaterialType.transparency,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 520),
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(20.0),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Semantics(
                  header: true,
                  child: Text(
                    l10n.offlineOobRecoveryCardTitle,
                    style: theme.textTheme.titleLarge?.copyWith(
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ),
                const SizedBox(height: 6),
                Text(
                  l10n.offlineOobRecoveryCardSubtitle,
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
                const SizedBox(height: 16),
                Semantics(
                  button: true,
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    l10n.selectRecoveryManifestButton,
                  ),
                  child: OutlinedButton.icon(
                    key: AppKeys.btnPickOfflineRecoveryManifest,
                    style: OutlinedButton.styleFrom(
                      minimumSize: const Size(double.infinity, 48),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 14,
                        vertical: 10,
                      ),
                    ),
                    onPressed: _isMounting ? null : _handlePickArchive,
                    icon: const Icon(Icons.file_open_outlined, size: 18),
                    label: Text(
                      l10n.selectRecoveryManifestButton,
                      textAlign: TextAlign.center,
                    ),
                  ),
                ),
                if (_pickedArchive != null) ...[
                  const SizedBox(height: 8),
                  Text(
                    l10n.selectedRecoveryManifestLabel(
                      _pickedArchive!.fileName,
                    ),
                    style: theme.textTheme.bodySmall?.copyWith(
                      fontWeight: FontWeight.w600,
                      color: theme.colorScheme.primary,
                    ),
                  ),
                ],
                const SizedBox(height: 12),
                Card(
                  elevation: 0,
                  margin: EdgeInsets.zero,
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(10),
                    side: BorderSide(color: theme.colorScheme.outlineVariant),
                  ),
                  child: SwitchListTile.adaptive(
                    key: AppKeys.switchOfflineRecoveryRawOnly,
                    title: Text(
                      l10n.offlineRecoveryRawOnlyToggleTitle,
                      style: theme.textTheme.bodyMedium?.copyWith(
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    subtitle: Text(
                      l10n.offlineRecoveryRawOnlyToggleSubtitle,
                      style: theme.textTheme.bodySmall,
                    ),
                    value: _rawCiphertextOnly,
                    onChanged: _isMounting
                        ? null
                        : (enabled) {
                            setState(() {
                              _rawCiphertextOnly = enabled;
                              _errorMessage = null;
                            });
                          },
                  ),
                ),
                const SizedBox(height: 14),
                Semantics(
                  textField: true,
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    l10n.defaultBucketSemantic,
                  ),
                  child: TextField(
                    key: AppKeys.inputOfflineRecoveryBucket,
                    controller: _bucketCtrl,
                    enabled: !_isMounting,
                    textInputAction: TextInputAction.next,
                    decoration: InputDecoration(
                      labelText: l10n.defaultBucketLabel,
                      border: const OutlineInputBorder(),
                      prefixIcon: const Icon(Icons.folder_outlined),
                    ),
                  ),
                ),
                const SizedBox(height: 12),
                Semantics(
                  textField: true,
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    l10n.tenantIdSemantic,
                  ),
                  child: TextField(
                    key: AppKeys.inputOfflineRecoveryTenant,
                    controller: _tenantCtrl,
                    enabled: !_isMounting && !_rawCiphertextOnly,
                    textInputAction: TextInputAction.next,
                    decoration: InputDecoration(
                      labelText: l10n.tenantIdLabel,
                      border: const OutlineInputBorder(),
                      prefixIcon: const Icon(Icons.person_outline),
                    ),
                  ),
                ),
                if (!_rawCiphertextOnly) ...[
                  const SizedBox(height: 12),
                  Stack(
                    alignment: AlignmentDirectional.centerEnd,
                    children: [
                      Semantics(
                        textField: true,
                        obscured: !_isPassphraseVisible,
                        attributedLabel: AppAccessibility.attributed(
                          context,
                          l10n.masterPassphraseSemantic,
                        ),
                        child: TextField(
                          key: AppKeys.inputOfflineRecoveryPassphrase,
                          controller: _passphraseCtrl,
                          enabled: !_isMounting,
                          obscureText: !_isPassphraseVisible,
                          enableSuggestions: false,
                          autocorrect: false,
                          textInputAction: TextInputAction.next,
                          decoration: InputDecoration(
                            labelText: l10n.masterPassphraseLabel,
                            border: const OutlineInputBorder(),
                            prefixIcon: const Icon(Icons.security),
                            suffixIcon: const SizedBox(width: 48, height: 48),
                          ),
                        ),
                      ),
                      PositionedDirectional(
                        top: 4,
                        end: 4,
                        child: Semantics(
                          button: true,
                          attributedLabel: AppAccessibility.attributed(
                            context,
                            _isPassphraseVisible
                                ? l10n.hidePassphraseTooltip
                                : l10n.showPassphraseTooltip,
                          ),
                          child: IconButton(
                            key: AppKeys
                                .btnToggleOfflineRecoveryPassphraseVisibility,
                            constraints: const BoxConstraints(
                              minWidth: 48,
                              minHeight: 48,
                            ),
                            tooltip: _isPassphraseVisible
                                ? l10n.hidePassphraseTooltip
                                : l10n.showPassphraseTooltip,
                            icon: Icon(
                              _isPassphraseVisible
                                  ? Icons.visibility_off_outlined
                                  : Icons.visibility_outlined,
                            ),
                            onPressed: _isMounting
                                ? null
                                : _togglePassphraseVisibility,
                          ),
                        ),
                      ),
                    ],
                  ),
                ],
                const SizedBox(height: 12),
                Semantics(
                  textField: true,
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    l10n.customOobBootstrapFieldLabel,
                  ),
                  child: TextField(
                    key: AppKeys.inputOfflineRecoveryBootstrapSeeds,
                    controller: _seedsCtrl,
                    enabled: !_isMounting,
                    minLines: 2,
                    maxLines: 3,
                    decoration: InputDecoration(
                      labelText: l10n.customOobBootstrapFieldLabel,
                      hintText: l10n.customOobBootstrapFieldHint,
                      hintMaxLines: 2,
                      border: const OutlineInputBorder(),
                    ),
                  ),
                ),
                if (_errorMessage != null) ...[
                  const SizedBox(height: 12),
                  _buildErrorCallout(errFg),
                ],
                const SizedBox(height: 18),
                Wrap(
                  alignment: WrapAlignment.end,
                  spacing: 10,
                  runSpacing: 10,
                  children: [
                    TextButton(
                      key: AppKeys.btnCancelOfflineOobRecovery,
                      style: TextButton.styleFrom(
                        minimumSize: const Size(88, 48),
                      ),
                      onPressed: _isMounting
                          ? null
                          : () => Navigator.of(context).pop(),
                      child: Text(l10n.cancelButton),
                    ),
                    FilledButton.icon(
                      key: AppKeys.btnMountOfflineOobRecovery,
                      style: FilledButton.styleFrom(
                        minimumSize: const Size(140, 48),
                      ),
                      onPressed: _isMounting ? null : _handleMount,
                      icon: _isMounting
                          ? const SizedBox(
                              width: 16,
                              height: 16,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Icon(Icons.shield_outlined, size: 18),
                      label: Text(l10n.openOfflineOobRecoveryButton),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
