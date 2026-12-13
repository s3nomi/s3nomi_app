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
import '../../utils/app_persistence.dart';
import '../../utils/apple_storage_bridge.dart';
import '../../utils/platform_io.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/secret_screen_protection.dart';
import '../../widgets/adaptive/adaptive_context.dart';

/// Unlock key source selectable inside [OfflineOobRecoveryCard] (`33.1`).
enum OfflineRecoveryUnlockMethod {
  passphrase,
  recoveryKit,
  bip39,
  sealedProfile,
  guardian,
}

/// Picked offline coordinate manifest archive (`.s3nomi-manifest.v3`,
/// `.ndjson`, or `.json`) or offline key material file selected for
/// Read-Only Out-of-Band Autonomi Recovery (`34.4`, `33.1`).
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

/// Self-contained `ConnectionView` card and adaptive 5-source modal setup dialog
/// for Read-Only Gateway-Offline Sovereign Manifest Recovery (`34.4`, `33.1`).
///
/// Supports all 5 offline unlock sources: Master Passphrase, `.s3nomi-kit`/token,
/// 24-word BIP-39 phrase, `.s3nomi-profile.v3` + Local Unlock Passphrase, and
/// 2-of-3 Family Guardian cards/kits.
class OfflineOobRecoveryCard extends StatefulWidget {
  final S3NomiSession session;
  final bool isBusy;
  final VoidCallback onRecoveryMounted;

  @visibleForTesting
  static Future<PickedOfflineRecoveryArchive?> Function()?
  debugArchivePickerOverride;

  @visibleForTesting
  static Future<PickedOfflineRecoveryArchive?> Function()?
  debugKitPickerOverride;

  @visibleForTesting
  static Future<PickedOfflineRecoveryArchive?> Function()?
  debugSealedProfilePickerOverride;

  @visibleForTesting
  static Future<List<PickedOfflineRecoveryArchive>?> Function()?
  debugGuardianSharesPickerOverride;

  /// Infers a clean bucket name stem from a recovery manifest filename (`34.4`).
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
  static const int _maxWebManifestArchiveBytes = 32 * 1024 * 1024;
  static const int _maxKeyMaterialBytes = 8 * 1024 * 1024;

  late final TextEditingController _bucketCtrl;
  late final TextEditingController _tenantCtrl;
  late final TextEditingController _passphraseCtrl;
  late final TextEditingController _kitTokenCtrl;
  late final TextEditingController _bip39Ctrl;
  late final TextEditingController _localPassphraseCtrl;
  late final TextEditingController _guardianSharesCtrl;
  late final TextEditingController _seedsCtrl;

  OfflineRecoveryUnlockMethod _unlockMethod =
      OfflineRecoveryUnlockMethod.passphrase;
  PickedOfflineRecoveryArchive? _pickedArchive;
  PickedOfflineRecoveryArchive? _pickedKitFile;
  PickedOfflineRecoveryArchive? _pickedSealedProfileFile;
  final List<PickedOfflineRecoveryArchive> _pickedGuardianFiles =
      <PickedOfflineRecoveryArchive>[];

  bool _rawCiphertextOnly = false;
  bool _isPassphraseVisible = false;
  bool _isLocalPassphraseVisible = false;
  bool _isMounting = false;
  String? _errorMessage;

  @override
  void initState() {
    super.initState();
    _bucketCtrl = TextEditingController(text: widget.initialBucket);
    _tenantCtrl = TextEditingController(text: widget.initialTenant);
    _passphraseCtrl = TextEditingController();
    _kitTokenCtrl = TextEditingController();
    _bip39Ctrl = TextEditingController();
    _localPassphraseCtrl = TextEditingController();
    _guardianSharesCtrl = TextEditingController();
    _seedsCtrl = TextEditingController(text: widget.initialSeedsText);
  }

  void _scrubGuardianFiles() {
    for (final f in _pickedGuardianFiles) {
      f.scrubSensitiveMemoryAndTempFile();
    }
    _pickedGuardianFiles.clear();
  }

  @override
  void dispose() {
    _pickedArchive?.scrubSensitiveMemoryAndTempFile();
    _pickedArchive = null;
    _pickedKitFile?.scrubSensitiveMemoryAndTempFile();
    _pickedKitFile = null;
    _pickedSealedProfileFile?.scrubSensitiveMemoryAndTempFile();
    _pickedSealedProfileFile = null;
    _scrubGuardianFiles();
    _bucketCtrl.dispose();
    _tenantCtrl.dispose();
    _passphraseCtrl.dispose();
    _kitTokenCtrl.dispose();
    _bip39Ctrl.dispose();
    _localPassphraseCtrl.dispose();
    _guardianSharesCtrl.dispose();
    _seedsCtrl.dispose();
    super.dispose();
  }

  Future<PickedOfflineRecoveryArchive?> _readPickedPlatformFile(
    PlatformFile picked, {
    required int maxBytes,
    required bool preferPath,
  }) async {
    final path = picked.path;
    if (preferPath && path != null && path.trim().isNotEmpty) {
      return PickedOfflineRecoveryArchive(
        fileName: picked.name.isNotEmpty ? picked.name : 'file',
        filePath: path.trim(),
      );
    }
    if (path != null && path.trim().isNotEmpty && !kIsWeb) {
      final cleanPath = path.trim();
      try {
        final bytes = await readVerifiedLocalSecretFile(
          path: cleanPath,
          maxBytes: BigInt.from(maxBytes),
        );
        return PickedOfflineRecoveryArchive(
          fileName: picked.name.isNotEmpty ? picked.name : 'file',
          filePath: cleanPath,
          bytes: bytes,
        );
      } finally {
        SingleFileTransferService.scrubPickedMobileTempFileIfApplicable(
          cleanPath,
        );
      }
    }
    final builder = BytesBuilder(copy: false);
    await for (final chunk in picked.readAsByteStream()) {
      if (builder.length + chunk.length > maxBytes) {
        final partial = builder.takeBytes();
        partial.fillRange(0, partial.length, 0);
        throw const S3nomiError(
          code: S3nomiErrorCode.objectTooLargeForBuffer,
          message: 'Selected recovery file exceeds maximum size limit',
        );
      }
      builder.add(chunk);
    }
    return PickedOfflineRecoveryArchive(
      fileName: picked.name.isNotEmpty ? picked.name : 'file',
      bytes: builder.takeBytes(),
    );
  }

  Future<PickedOfflineRecoveryArchive?> _readPickedWebSlice(
    WebUploadFileSliceSource slice, {
    required int maxBytes,
  }) async {
    final totalLen = await slice.getLength();
    if (totalLen > maxBytes) {
      throw const S3nomiError(
        code: S3nomiErrorCode.objectTooLargeForBuffer,
        message: 'Selected recovery file exceeds maximum size limit',
      );
    }
    final builder = BytesBuilder(copy: false);
    await for (final chunk in slice.openRead()) {
      if (builder.length + chunk.length > maxBytes) {
        final partial = builder.takeBytes();
        partial.fillRange(0, partial.length, 0);
        throw const S3nomiError(
          code: S3nomiErrorCode.objectTooLargeForBuffer,
          message: 'Selected recovery file exceeds maximum size limit',
        );
      }
      builder.add(chunk);
    }
    final leafName = slice.relPath.contains('/')
        ? slice.relPath.substring(slice.relPath.lastIndexOf('/') + 1)
        : slice.relPath;
    return PickedOfflineRecoveryArchive(
      fileName: leafName,
      bytes: builder.takeBytes(),
    );
  }

  Future<PickedOfflineRecoveryArchive?> _pickSingleFile({
    required Future<PickedOfflineRecoveryArchive?> Function()? override,
    required int maxBytes,
    required bool preferPath,
  }) async {
    if (override != null) {
      return override();
    }
    if (kIsWeb) {
      final picked = await pickFilesForUploadOnWeb(allowMultiple: false);
      if (picked == null || picked.isEmpty) return null;
      return _readPickedWebSlice(picked.first, maxBytes: maxBytes);
    }
    final picked = await FilePicker.pickFile();
    if (picked == null) return null;
    return _readPickedPlatformFile(
      picked,
      maxBytes: maxBytes,
      preferPath: preferPath,
    );
  }

  Future<List<PickedOfflineRecoveryArchive>?>
  _pickMultipleMaterialFiles() async {
    final override = OfflineOobRecoveryCard.debugGuardianSharesPickerOverride;
    if (override != null) {
      return override();
    }
    if (kIsWeb) {
      final picked = await pickFilesForUploadOnWeb(allowMultiple: true);
      if (picked == null || picked.isEmpty) return null;
      final out = <PickedOfflineRecoveryArchive>[];
      try {
        for (final s in picked) {
          final item = await _readPickedWebSlice(
            s,
            maxBytes: _maxKeyMaterialBytes,
          );
          if (item != null) out.add(item);
        }
        return out;
      } catch (_) {
        for (final item in out) {
          item.scrubSensitiveMemoryAndTempFile();
        }
        rethrow;
      }
    }
    final picked = await FilePicker.pickFiles();
    if (picked.isEmpty) return null;
    final out = <PickedOfflineRecoveryArchive>[];
    try {
      for (final f in picked) {
        final item = await _readPickedPlatformFile(
          f,
          maxBytes: _maxKeyMaterialBytes,
          preferPath: false,
        );
        if (item != null) out.add(item);
      }
      return out;
    } catch (_) {
      for (final item in out) {
        item.scrubSensitiveMemoryAndTempFile();
      }
      rethrow;
    }
  }

  Future<void> _handlePickArchive() async {
    if (_isMounting) return;
    try {
      final next = await _pickSingleFile(
        override: OfflineOobRecoveryCard.debugArchivePickerOverride,
        maxBytes: _maxWebManifestArchiveBytes,
        preferPath: true,
      );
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

  Future<void> _handlePickKit() async {
    if (_isMounting) return;
    try {
      final next = await _pickSingleFile(
        override: OfflineOobRecoveryCard.debugKitPickerOverride,
        maxBytes: _maxKeyMaterialBytes,
        preferPath: false,
      );
      if (next == null) return;
      if (!mounted) {
        next.scrubSensitiveMemoryAndTempFile();
        return;
      }
      _pickedKitFile?.scrubSensitiveMemoryAndTempFile();
      setState(() {
        _pickedKitFile = next;
        _errorMessage = null;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = S3nomiErrorFormatter.format(e, context.l10n);
      });
    }
  }

  Future<void> _handlePickSealedProfile() async {
    if (_isMounting) return;
    try {
      final next = await _pickSingleFile(
        override: OfflineOobRecoveryCard.debugSealedProfilePickerOverride,
        maxBytes: _maxKeyMaterialBytes,
        preferPath: false,
      );
      if (next == null) return;
      if (!mounted) {
        next.scrubSensitiveMemoryAndTempFile();
        return;
      }
      _pickedSealedProfileFile?.scrubSensitiveMemoryAndTempFile();
      setState(() {
        _pickedSealedProfileFile = next;
        _errorMessage = null;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = S3nomiErrorFormatter.format(e, context.l10n);
      });
    }
  }

  Future<void> _handlePickGuardianShares() async {
    if (_isMounting) return;
    try {
      final nextList = await _pickMultipleMaterialFiles();
      if (nextList == null || nextList.isEmpty) return;
      if (!mounted) {
        for (final item in nextList) {
          item.scrubSensitiveMemoryAndTempFile();
        }
        return;
      }
      _scrubGuardianFiles();
      setState(() {
        _pickedGuardianFiles.addAll(nextList);
        _errorMessage = null;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = S3nomiErrorFormatter.format(e, context.l10n);
      });
    }
  }

  Future<Uint8List> _materializeFileBytes(
    PickedOfflineRecoveryArchive item,
    List<Uint8List> scrubList,
  ) async {
    if (item.bytes != null && item.bytes!.isNotEmpty) {
      final copy = Uint8List.fromList(item.bytes!);
      scrubList.add(copy);
      return copy;
    }
    final path = item.filePath;
    if (path != null && path.trim().isNotEmpty && !kIsWeb) {
      final loaded = await readVerifiedLocalSecretFile(
        path: path.trim(),
        maxBytes: BigInt.from(_maxKeyMaterialBytes),
      );
      scrubList.add(loaded);
      return loaded;
    }
    return Uint8List(0);
  }

  Future<void> _handleMount() async {
    if (_isMounting || widget.session.isDisposed) return;
    final l10n = context.l10n;
    final archive = _pickedArchive;
    final hasGuardianInputs =
        !_rawCiphertextOnly &&
        _unlockMethod == OfflineRecoveryUnlockMethod.guardian &&
        (_pickedGuardianFiles.isNotEmpty ||
            _guardianSharesCtrl.text.trim().isNotEmpty);

    if (archive == null && !hasGuardianInputs) {
      setState(() {
        _errorMessage = l10n.selectRecoveryManifestButton;
      });
      return;
    }

    final bucketName = _bucketCtrl.text.trim();
    final tenantId = _tenantCtrl.text.trim();
    final parsedSeeds = _seedsCtrl.text
        .split(RegExp(r'[,;\r\n]+'))
        .map((line) => line.trim())
        .where((line) => line.isNotEmpty)
        .toList(growable: false);

    setState(() {
      _isMounting = true;
      _errorMessage = null;
    });

    final buffersToScrub = <Uint8List>[];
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

      var passphrase = '';
      var kitOrTokenBytes = Uint8List(0);
      var bip39Phrase = '';
      var sealedProfileBytes = Uint8List(0);
      var localProfilePassphrase = '';
      final guardianShareInputs = <Uint8List>[];

      if (!_rawCiphertextOnly) {
        switch (_unlockMethod) {
          case OfflineRecoveryUnlockMethod.passphrase:
            // Preserve non-empty passphrase verbatim (never trim!).
            passphrase = _passphraseCtrl.text;
          case OfflineRecoveryUnlockMethod.recoveryKit:
            final kitFile = _pickedKitFile;
            if (kitFile != null) {
              kitOrTokenBytes = await _materializeFileBytes(
                kitFile,
                buffersToScrub,
              );
            } else {
              final tokenText = _kitTokenCtrl.text.trim();
              if (tokenText.isNotEmpty) {
                kitOrTokenBytes = Uint8List.fromList(utf8.encode(tokenText));
                buffersToScrub.add(kitOrTokenBytes);
              }
            }
          case OfflineRecoveryUnlockMethod.bip39:
            bip39Phrase = _bip39Ctrl.text.trim();
          case OfflineRecoveryUnlockMethod.sealedProfile:
            // Preserve non-empty local passphrase verbatim!
            localProfilePassphrase = _localPassphraseCtrl.text;
            final profFile = _pickedSealedProfileFile;
            if (profFile != null) {
              sealedProfileBytes = await _materializeFileBytes(
                profFile,
                buffersToScrub,
              );
            } else if (AppPersistenceService.instance.isWebEnvironment) {
              final webProf = await AppPersistenceService.instance
                  .loadWebOptInSealedProfileBytes();
              if (webProf != null) {
                buffersToScrub.add(webProf);
                sealedProfileBytes = webProf;
              }
            }
          case OfflineRecoveryUnlockMethod.guardian:
            for (final gf in _pickedGuardianFiles) {
              final bytes = await _materializeFileBytes(gf, buffersToScrub);
              if (bytes.isNotEmpty) {
                guardianShareInputs.add(bytes);
              }
            }
            final rawLines = _guardianSharesCtrl.text.trim();
            if (rawLines.isNotEmpty) {
              if (rawLines.startsWith('{')) {
                final jsonBytes = Uint8List.fromList(utf8.encode(rawLines));
                buffersToScrub.add(jsonBytes);
                guardianShareInputs.add(jsonBytes);
              } else {
                for (final line in rawLines.split(RegExp(r'[\r\n]+'))) {
                  final trimmed = line.trim();
                  if (trimmed.isNotEmpty) {
                    final lineBytes = Uint8List.fromList(utf8.encode(trimmed));
                    buffersToScrub.add(lineBytes);
                    guardianShareInputs.add(lineBytes);
                  }
                }
              }
            }
        }
      }

      final material = OfflineRecoveryKeyMaterial(
        passphrase: passphrase,
        kitOrTokenBytes: kitOrTokenBytes,
        bip39Phrase: bip39Phrase,
        sealedProfileBytes: sealedProfileBytes,
        localProfilePassphrase: localProfilePassphrase,
        guardianShareInputs: guardianShareInputs,
      );

      final OfflineManifestRecoverySummary summary;
      final archivePath = archive?.filePath;
      if (archivePath != null && archivePath.isNotEmpty) {
        summary = await widget.session
            .mountOfflineManifestRecoveryWithMaterialFromPath(
              archivePath: archivePath,
              bucketName: bucketName,
              tenantId: tenantId,
              material: material,
              rawCiphertextOnly: _rawCiphertextOnly,
            );
      } else {
        final archiveBytes = archive?.bytes != null
            ? Uint8List.fromList(archive!.bytes!)
            : Uint8List(0);
        if (archiveBytes.isNotEmpty) {
          buffersToScrub.add(archiveBytes);
        }
        summary = await widget.session
            .mountOfflineManifestRecoveryWithMaterialFromBytes(
              archiveBytes: archiveBytes,
              bucketName: bucketName,
              tenantId: tenantId,
              material: material,
              rawCiphertextOnly: _rawCiphertextOnly,
            );
      }

      archive?.scrubSensitiveMemoryAndTempFile();
      _pickedArchive = null;
      _pickedKitFile?.scrubSensitiveMemoryAndTempFile();
      _pickedKitFile = null;
      _pickedSealedProfileFile?.scrubSensitiveMemoryAndTempFile();
      _pickedSealedProfileFile = null;
      _scrubGuardianFiles();
      if (!mounted) return;
      Navigator.of(context).pop(summary);
    } catch (e) {
      scrubPlatformOobWebCaches();
      if (!mounted) return;
      setState(() {
        _isMounting = false;
        _errorMessage = S3nomiErrorFormatter.format(e, context.l10n);
      });
    } finally {
      for (final buf in buffersToScrub) {
        if (buf.isNotEmpty) {
          buf.fillRange(0, buf.length, 0);
        }
      }
    }
  }

  void _togglePassphraseVisibility() {
    setState(() {
      _isPassphraseVisible = !_isPassphraseVisible;
    });
  }

  void _toggleLocalPassphraseVisibility() {
    setState(() {
      _isLocalPassphraseVisible = !_isLocalPassphraseVisible;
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

  Widget _buildAdaptiveActionButton({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required Key buttonKey,
    required String label,
    required IconData materialIcon,
    required IconData cupertinoIcon,
    required IconData fluentIcon,
    required Color accentColor,
    required VoidCallback? onPressed,
  }) {
    if (style.isCupertino) {
      return Semantics(
        button: true,
        attributedLabel: AppAccessibility.attributed(context, label),
        child: cupertino.CupertinoButton(
          key: buttonKey,
          minimumSize: const Size(48, 48),
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
          color: style.isDark
              ? const Color(0xFF0B192C)
              : const Color(0xFFF0F9FF),
          borderRadius: BorderRadius.circular(8),
          onPressed: onPressed,
          child: Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Icon(cupertinoIcon, size: 16, color: accentColor),
              const SizedBox(width: 6),
              Flexible(
                child: Text(
                  label,
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                    color: accentColor,
                    fontFamily: style.fontFamily,
                  ),
                ),
              ),
            ],
          ),
        ),
      );
    }
    if (style.isFluent && AdaptiveShellStyle.canPresentFluentModal(context)) {
      return Semantics(
        button: true,
        attributedLabel: AppAccessibility.attributed(context, label),
        child: ConstrainedBox(
          constraints: const BoxConstraints(
            minWidth: double.infinity,
            minHeight: 48,
          ),
          child: fluent.Button(
            key: buttonKey,
            onPressed: onPressed,
            child: Row(
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                Icon(fluentIcon, size: 16, color: accentColor),
                const SizedBox(width: 8),
                Flexible(
                  child: Text(
                    label,
                    textAlign: TextAlign.center,
                    style: TextStyle(fontFamily: style.fontFamily),
                  ),
                ),
              ],
            ),
          ),
        ),
      );
    }
    return Semantics(
      button: true,
      attributedLabel: AppAccessibility.attributed(context, label),
      child: OutlinedButton.icon(
        key: buttonKey,
        style: OutlinedButton.styleFrom(
          minimumSize: const Size(double.infinity, 48),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
        ),
        onPressed: onPressed,
        icon: Icon(materialIcon, size: 18),
        label: Text(label, textAlign: TextAlign.center),
      ),
    );
  }

  Widget _buildAdaptiveTextField({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required Key fieldKey,
    required TextEditingController controller,
    required String labelText,
    String? hintText,
    required String semanticLabel,
    required IconData prefixIcon,
    bool enabled = true,
    bool obscureText = false,
    int minLines = 1,
    int maxLines = 1,
    TextInputAction? textInputAction,
    Key? toggleKey,
    VoidCallback? onToggleVisibility,
    String? toggleTooltip,
  }) {
    if (style.isCupertino) {
      return Semantics(
        textField: true,
        obscured: obscureText,
        attributedLabel: AppAccessibility.attributed(context, semanticLabel),
        child: cupertino.CupertinoTextField(
          key: fieldKey,
          controller: controller,
          enabled: enabled,
          obscureText: obscureText,
          enableSuggestions: false,
          autocorrect: false,
          minLines: minLines,
          maxLines: maxLines,
          placeholder: hintText ?? labelText,
          textInputAction: textInputAction,
          suffix: (toggleKey != null && onToggleVisibility != null)
              ? Semantics(
                  button: true,
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    toggleTooltip ?? labelText,
                  ),
                  child: cupertino.CupertinoButton(
                    key: toggleKey,
                    minimumSize: const Size(48, 48),
                    padding: const EdgeInsets.symmetric(horizontal: 10),
                    onPressed: enabled ? onToggleVisibility : null,
                    child: Icon(
                      obscureText
                          ? cupertino.CupertinoIcons.eye
                          : cupertino.CupertinoIcons.eye_slash,
                      size: 18,
                    ),
                  ),
                )
              : null,
        ),
      );
    }
    if (style.isFluent && AdaptiveShellStyle.canPresentFluentModal(context)) {
      return Semantics(
        textField: true,
        obscured: obscureText,
        attributedLabel: AppAccessibility.attributed(context, semanticLabel),
        child: fluent.TextBox(
          key: fieldKey,
          controller: controller,
          enabled: enabled,
          obscureText: obscureText,
          enableSuggestions: false,
          autocorrect: false,
          minLines: minLines,
          maxLines: maxLines,
          placeholder: hintText ?? labelText,
          textInputAction: textInputAction,
          suffix: (toggleKey != null && onToggleVisibility != null)
              ? Semantics(
                  button: true,
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    toggleTooltip ?? labelText,
                  ),
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(
                      minWidth: 48,
                      minHeight: 48,
                    ),
                    child: fluent.IconButton(
                      key: toggleKey,
                      onPressed: enabled ? onToggleVisibility : null,
                      icon: Icon(
                        obscureText
                            ? fluent.FluentIcons.view
                            : fluent.FluentIcons.hide3,
                        size: 16,
                      ),
                    ),
                  ),
                )
              : null,
        ),
      );
    }
    final field = Semantics(
      textField: true,
      obscured: obscureText,
      attributedLabel: AppAccessibility.attributed(context, semanticLabel),
      child: TextField(
        key: fieldKey,
        controller: controller,
        enabled: enabled,
        obscureText: obscureText,
        enableSuggestions: false,
        autocorrect: false,
        minLines: minLines,
        maxLines: maxLines,
        textInputAction: textInputAction,
        decoration: InputDecoration(
          labelText: labelText,
          hintText: hintText,
          hintMaxLines: 2,
          border: const OutlineInputBorder(),
          prefixIcon: Icon(prefixIcon),
          suffixIcon: (toggleKey != null)
              ? const SizedBox(width: 48, height: 48)
              : null,
        ),
      ),
    );
    if (toggleKey == null || onToggleVisibility == null) {
      return field;
    }
    return Stack(
      alignment: AlignmentDirectional.centerEnd,
      children: [
        field,
        PositionedDirectional(
          top: 4,
          end: 4,
          child: Semantics(
            button: true,
            attributedLabel: AppAccessibility.attributed(
              context,
              toggleTooltip ?? labelText,
            ),
            child: IconButton(
              key: toggleKey,
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              tooltip: toggleTooltip,
              icon: Icon(
                obscureText
                    ? Icons.visibility_outlined
                    : Icons.visibility_off_outlined,
              ),
              onPressed: enabled ? onToggleVisibility : null,
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildMethodSelector(
    BuildContext context,
    AppLocalizations l10n,
    AdaptiveShellStyle style,
    Color accentColor,
  ) {
    final options =
        <({OfflineRecoveryUnlockMethod method, Key key, String label})>[
          (
            method: OfflineRecoveryUnlockMethod.passphrase,
            key: AppKeys.btnOfflineMethodPassphrase,
            label: l10n.offlineRecoveryMethodPassphrase,
          ),
          (
            method: OfflineRecoveryUnlockMethod.recoveryKit,
            key: AppKeys.btnOfflineMethodKit,
            label: l10n.offlineRecoveryMethodKit,
          ),
          (
            method: OfflineRecoveryUnlockMethod.bip39,
            key: AppKeys.btnOfflineMethodBip39,
            label: l10n.offlineRecoveryMethodBip39,
          ),
          (
            method: OfflineRecoveryUnlockMethod.sealedProfile,
            key: AppKeys.btnOfflineMethodSealedProfile,
            label: l10n.offlineRecoveryMethodSealedProfile,
          ),
          (
            method: OfflineRecoveryUnlockMethod.guardian,
            key: AppKeys.btnOfflineMethodGuardian,
            label: l10n.offlineRecoveryMethodGuardian,
          ),
        ];

    final selectedBg = style.isDark
        ? const Color(0xFF0C4A6E)
        : const Color(0xFFE0F2FE);
    final unselectedBg = style.isDark
        ? const Color(0xFF1E293B)
        : const Color(0xFFF8FAFC);
    final borderDefault = style.isDark
        ? const Color(0xFF475569)
        : const Color(0xFFCBD5E1);
    final selectedFg = style.isDark
        ? const Color(0xFFF0F9FF)
        : const Color(0xFF0C4A6E);
    final unselectedFg = style.isDark
        ? const Color(0xFFE2E8F0)
        : const Color(0xFF1E293B);

    return Column(
      key: AppKeys.selectorOfflineRecoveryMethod,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          l10n.offlineRecoveryUnlockMethodLabel,
          style: TextStyle(
            fontSize: 12.5,
            fontWeight: FontWeight.bold,
            color: style.mutedTextColor,
            fontFamily: style.fontFamily,
          ),
        ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            for (final opt in options)
              Semantics(
                button: true,
                selected: _unlockMethod == opt.method,
                attributedLabel: AppAccessibility.attributed(
                  context,
                  opt.label,
                ),
                child: GestureDetector(
                  key: opt.key,
                  onTap: _isMounting
                      ? null
                      : () => setState(() {
                          _unlockMethod = opt.method;
                          _errorMessage = null;
                        }),
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(
                      minWidth: 48,
                      minHeight: 48,
                    ),
                    child: Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 10,
                      ),
                      decoration: BoxDecoration(
                        color: _unlockMethod == opt.method
                            ? selectedBg
                            : unselectedBg,
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(
                          color: _unlockMethod == opt.method
                              ? accentColor
                              : borderDefault,
                          width: _unlockMethod == opt.method ? 1.5 : 1.0,
                        ),
                      ),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          if (_unlockMethod == opt.method) ...[
                            Icon(
                              Icons.check_circle,
                              size: 16,
                              color: selectedFg,
                            ),
                            const SizedBox(width: 6),
                          ],
                          Flexible(
                            child: Text(
                              opt.label,
                              style: TextStyle(
                                fontSize: 12.5,
                                fontWeight: _unlockMethod == opt.method
                                    ? FontWeight.bold
                                    : FontWeight.w500,
                                color: _unlockMethod == opt.method
                                    ? selectedFg
                                    : unselectedFg,
                                fontFamily: style.fontFamily,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
          ],
        ),
      ],
    );
  }

  Widget _buildSelectedKeySourceInputs(
    BuildContext context,
    AppLocalizations l10n,
    AdaptiveShellStyle style,
    Color accentColor,
  ) {
    switch (_unlockMethod) {
      case OfflineRecoveryUnlockMethod.passphrase:
        return _buildAdaptiveTextField(
          context: context,
          style: style,
          fieldKey: AppKeys.inputOfflineRecoveryPassphrase,
          controller: _passphraseCtrl,
          enabled: !_isMounting,
          obscureText: !_isPassphraseVisible,
          labelText: l10n.masterPassphraseLabel,
          semanticLabel: l10n.masterPassphraseSemantic,
          prefixIcon: Icons.security,
          textInputAction: TextInputAction.next,
          toggleKey: AppKeys.btnToggleOfflineRecoveryPassphraseVisibility,
          onToggleVisibility: _togglePassphraseVisibility,
          toggleTooltip: _isPassphraseVisible
              ? l10n.hidePassphraseTooltip
              : l10n.showPassphraseTooltip,
        );
      case OfflineRecoveryUnlockMethod.recoveryKit:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            _buildAdaptiveActionButton(
              context: context,
              style: style,
              buttonKey: AppKeys.btnPickOfflineRecoveryKit,
              label: l10n.importColdRecoveryKitButton,
              materialIcon: Icons.file_open_outlined,
              cupertinoIcon: cupertino.CupertinoIcons.doc_text,
              fluentIcon: fluent.FluentIcons.open_file,
              accentColor: accentColor,
              onPressed: _isMounting ? null : _handlePickKit,
            ),
            if (_pickedKitFile != null) ...[
              const SizedBox(height: 6),
              Text(
                _pickedKitFile!.fileName,
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: accentColor,
                ),
              ),
            ],
            const SizedBox(height: 10),
            _buildAdaptiveTextField(
              context: context,
              style: style,
              fieldKey: AppKeys.inputOfflineRecoveryKitToken,
              controller: _kitTokenCtrl,
              enabled: !_isMounting,
              minLines: 1,
              maxLines: 3,
              labelText: l10n.offlineRecoveryMethodKit,
              hintText: 's3nomi-kit-v1:... / .s3nomi-kit JSON',
              semanticLabel: l10n.offlineRecoveryMethodKit,
              prefixIcon: Icons.qr_code_2_outlined,
            ),
          ],
        );
      case OfflineRecoveryUnlockMethod.bip39:
        return _buildAdaptiveTextField(
          context: context,
          style: style,
          fieldKey: AppKeys.inputOfflineRecoveryBip39,
          controller: _bip39Ctrl,
          enabled: !_isMounting,
          minLines: 2,
          maxLines: 3,
          labelText: l10n.bip39RecoveryPhraseLabel,
          hintText: l10n.bip39RecoveryPhraseHint,
          semanticLabel: l10n.bip39RecoveryPhraseLabel,
          prefixIcon: Icons.format_list_numbered_outlined,
        );
      case OfflineRecoveryUnlockMethod.sealedProfile:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            _buildAdaptiveActionButton(
              context: context,
              style: style,
              buttonKey: AppKeys.btnPickOfflineRecoverySealedProfile,
              label: l10n.offlineRecoveryMethodSealedProfile,
              materialIcon: Icons.file_open_outlined,
              cupertinoIcon: cupertino.CupertinoIcons.doc_text,
              fluentIcon: fluent.FluentIcons.open_file,
              accentColor: accentColor,
              onPressed: _isMounting ? null : _handlePickSealedProfile,
            ),
            if (_pickedSealedProfileFile != null) ...[
              const SizedBox(height: 6),
              Text(
                _pickedSealedProfileFile!.fileName,
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: accentColor,
                ),
              ),
            ],
            const SizedBox(height: 10),
            _buildAdaptiveTextField(
              context: context,
              style: style,
              fieldKey: AppKeys.inputOfflineRecoveryLocalPassphrase,
              controller: _localPassphraseCtrl,
              enabled: !_isMounting,
              obscureText: !_isLocalPassphraseVisible,
              labelText: l10n.localUnlockPassphraseLabel,
              hintText: l10n.localUnlockPassphraseHint,
              semanticLabel: l10n.localUnlockPassphraseLabel,
              prefixIcon: Icons.password_outlined,
              textInputAction: TextInputAction.next,
              toggleKey:
                  AppKeys.btnToggleOfflineRecoveryLocalPassphraseVisibility,
              onToggleVisibility: _toggleLocalPassphraseVisibility,
              toggleTooltip: _isLocalPassphraseVisible
                  ? l10n.hidePassphraseTooltip
                  : l10n.showPassphraseTooltip,
            ),
          ],
        );
      case OfflineRecoveryUnlockMethod.guardian:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            _buildAdaptiveActionButton(
              context: context,
              style: style,
              buttonKey: AppKeys.btnPickOfflineRecoveryGuardianShares,
              label: l10n.offlineRecoveryMethodGuardian,
              materialIcon: Icons.group_outlined,
              cupertinoIcon: cupertino.CupertinoIcons.person_2_fill,
              fluentIcon: fluent.FluentIcons.people,
              accentColor: accentColor,
              onPressed: _isMounting ? null : _handlePickGuardianShares,
            ),
            if (_pickedGuardianFiles.isNotEmpty) ...[
              const SizedBox(height: 6),
              Text(
                _pickedGuardianFiles.map((f) => f.fileName).join(', '),
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: accentColor,
                ),
              ),
            ],
            const SizedBox(height: 10),
            _buildAdaptiveTextField(
              context: context,
              style: style,
              fieldKey: AppKeys.inputOfflineRecoveryGuardianShares,
              controller: _guardianSharesCtrl,
              enabled: !_isMounting,
              minLines: 2,
              maxLines: 4,
              labelText: l10n.offlineRecoveryMethodGuardian,
              hintText: 'S3NOMI://GUARDIAN/V1/...',
              semanticLabel: l10n.offlineRecoveryMethodGuardian,
              prefixIcon: Icons.shield_outlined,
            ),
          ],
        );
    }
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
            _buildAdaptiveActionButton(
              context: context,
              style: style,
              buttonKey: AppKeys.btnPickOfflineRecoveryManifest,
              label: l10n.selectRecoveryManifestButton,
              materialIcon: Icons.file_open_outlined,
              cupertinoIcon: cupertino.CupertinoIcons.doc_text,
              fluentIcon: fluent.FluentIcons.open_file,
              accentColor: accentColor,
              onPressed: _isMounting ? null : _handlePickArchive,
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
            _buildAdaptiveTextField(
              context: context,
              style: style,
              fieldKey: AppKeys.inputOfflineRecoveryBucket,
              controller: _bucketCtrl,
              enabled: !_isMounting,
              labelText: l10n.defaultBucketLabel,
              semanticLabel: l10n.defaultBucketSemantic,
              prefixIcon: Icons.folder_outlined,
              textInputAction: TextInputAction.next,
            ),
            const SizedBox(height: 10),
            _buildAdaptiveTextField(
              context: context,
              style: style,
              fieldKey: AppKeys.inputOfflineRecoveryTenant,
              controller: _tenantCtrl,
              enabled: !_isMounting && !_rawCiphertextOnly,
              labelText: l10n.tenantIdLabel,
              semanticLabel: l10n.tenantIdSemantic,
              prefixIcon: Icons.person_outline,
              textInputAction: TextInputAction.next,
            ),
            if (!_rawCiphertextOnly) ...[
              const SizedBox(height: 12),
              _buildMethodSelector(context, l10n, style, accentColor),
              const SizedBox(height: 10),
              _buildSelectedKeySourceInputs(context, l10n, style, accentColor),
            ],
            const SizedBox(height: 10),
            _buildAdaptiveTextField(
              context: context,
              style: style,
              fieldKey: AppKeys.inputOfflineRecoveryBootstrapSeeds,
              controller: _seedsCtrl,
              enabled: !_isMounting,
              minLines: 2,
              maxLines: 3,
              labelText: l10n.customOobBootstrapFieldLabel,
              hintText: l10n.customOobBootstrapFieldHint,
              semanticLabel: l10n.customOobBootstrapFieldLabel,
              prefixIcon: Icons.hub_outlined,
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
              _buildAdaptiveActionButton(
                context: context,
                style: style,
                buttonKey: AppKeys.btnPickOfflineRecoveryManifest,
                label: l10n.selectRecoveryManifestButton,
                materialIcon: Icons.file_open_outlined,
                cupertinoIcon: cupertino.CupertinoIcons.doc_text,
                fluentIcon: fluent.FluentIcons.open_file,
                accentColor: accentColor,
                onPressed: _isMounting ? null : _handlePickArchive,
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
              _buildAdaptiveTextField(
                context: context,
                style: style,
                fieldKey: AppKeys.inputOfflineRecoveryBucket,
                controller: _bucketCtrl,
                enabled: !_isMounting,
                labelText: l10n.defaultBucketLabel,
                semanticLabel: l10n.defaultBucketSemantic,
                prefixIcon: Icons.folder_outlined,
                textInputAction: TextInputAction.next,
              ),
              const SizedBox(height: 10),
              _buildAdaptiveTextField(
                context: context,
                style: style,
                fieldKey: AppKeys.inputOfflineRecoveryTenant,
                controller: _tenantCtrl,
                enabled: !_isMounting && !_rawCiphertextOnly,
                labelText: l10n.tenantIdLabel,
                semanticLabel: l10n.tenantIdSemantic,
                prefixIcon: Icons.person_outline,
                textInputAction: TextInputAction.next,
              ),
              if (!_rawCiphertextOnly) ...[
                const SizedBox(height: 12),
                _buildMethodSelector(context, l10n, style, accentColor),
                const SizedBox(height: 10),
                _buildSelectedKeySourceInputs(
                  context,
                  l10n,
                  style,
                  accentColor,
                ),
              ],
              const SizedBox(height: 10),
              _buildAdaptiveTextField(
                context: context,
                style: style,
                fieldKey: AppKeys.inputOfflineRecoveryBootstrapSeeds,
                controller: _seedsCtrl,
                enabled: !_isMounting,
                minLines: 2,
                maxLines: 3,
                labelText: l10n.customOobBootstrapFieldLabel,
                hintText: l10n.customOobBootstrapFieldHint,
                semanticLabel: l10n.customOobBootstrapFieldLabel,
                prefixIcon: Icons.hub_outlined,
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

  bool get _shouldProtectOfflineRecoverySecrets {
    if (_rawCiphertextOnly) return false;
    switch (_unlockMethod) {
      case OfflineRecoveryUnlockMethod.passphrase:
        return _isPassphraseVisible;
      case OfflineRecoveryUnlockMethod.sealedProfile:
        return _isLocalPassphraseVisible;
      case OfflineRecoveryUnlockMethod.recoveryKit:
      case OfflineRecoveryUnlockMethod.bip39:
      case OfflineRecoveryUnlockMethod.guardian:
        return true;
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(
      isCupertino: widget.isCupertino,
      isFluent: widget.isFluent,
    );
    final Widget dialogChild;
    if (widget.isCupertino) {
      dialogChild = _buildCupertinoDialog(context, l10n, style);
    } else if (widget.isFluent &&
        AdaptiveShellStyle.canPresentFluentModal(context)) {
      dialogChild = _buildFluentDialog(context, l10n, style);
    } else {
      final theme = Theme.of(context);
      final errFg = style.errorForeground;
      final accentColor = style.isDark
          ? const Color(0xFFBAE6FD)
          : const Color(0xFF0C4A6E);

      dialogChild = Dialog(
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
                  _buildAdaptiveActionButton(
                    context: context,
                    style: style,
                    buttonKey: AppKeys.btnPickOfflineRecoveryManifest,
                    label: l10n.selectRecoveryManifestButton,
                    materialIcon: Icons.file_open_outlined,
                    cupertinoIcon: cupertino.CupertinoIcons.doc_text,
                    fluentIcon: fluent.FluentIcons.open_file,
                    accentColor: accentColor,
                    onPressed: _isMounting ? null : _handlePickArchive,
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
                  _buildAdaptiveTextField(
                    context: context,
                    style: style,
                    fieldKey: AppKeys.inputOfflineRecoveryBucket,
                    controller: _bucketCtrl,
                    enabled: !_isMounting,
                    labelText: l10n.defaultBucketLabel,
                    semanticLabel: l10n.defaultBucketSemantic,
                    prefixIcon: Icons.folder_outlined,
                    textInputAction: TextInputAction.next,
                  ),
                  const SizedBox(height: 12),
                  _buildAdaptiveTextField(
                    context: context,
                    style: style,
                    fieldKey: AppKeys.inputOfflineRecoveryTenant,
                    controller: _tenantCtrl,
                    enabled: !_isMounting && !_rawCiphertextOnly,
                    labelText: l10n.tenantIdLabel,
                    semanticLabel: l10n.tenantIdSemantic,
                    prefixIcon: Icons.person_outline,
                    textInputAction: TextInputAction.next,
                  ),
                  if (!_rawCiphertextOnly) ...[
                    const SizedBox(height: 14),
                    _buildMethodSelector(context, l10n, style, accentColor),
                    const SizedBox(height: 12),
                    _buildSelectedKeySourceInputs(
                      context,
                      l10n,
                      style,
                      accentColor,
                    ),
                  ],
                  const SizedBox(height: 12),
                  _buildAdaptiveTextField(
                    context: context,
                    style: style,
                    fieldKey: AppKeys.inputOfflineRecoveryBootstrapSeeds,
                    controller: _seedsCtrl,
                    enabled: !_isMounting,
                    minLines: 2,
                    maxLines: 3,
                    labelText: l10n.customOobBootstrapFieldLabel,
                    hintText: l10n.customOobBootstrapFieldHint,
                    semanticLabel: l10n.customOobBootstrapFieldLabel,
                    prefixIcon: Icons.hub_outlined,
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
                                child: CircularProgressIndicator(
                                  strokeWidth: 2,
                                ),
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
    return SecretScreenProtectionScope(
      enabled: _shouldProtectOfflineRecoverySecrets,
      child: dialogChild,
    );
  }
}
