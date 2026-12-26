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
import '../../utils/diagnostic_logger.dart';
import '../../utils/platform_io.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/s3nomi_ffi_validators.dart' show isRustFfiReady;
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
  final bool hasSavedSealedProfile;
  final VoidCallback onRecoveryMounted;

  @visibleForTesting
  static List<String>? debugAutodetectSearchDirsOverride;

  @visibleForTesting
  static bool? debugHasSavedSealedProfileOverride;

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

  /// Infers a clean bucket name stem from a recovery manifest filename (`34.4`),
  /// stripping optional numbered browser/SAF duplicate suffixes like ` (1)`.
  static String inferBucketFromManifestFilename(String fileName) {
    var trimmed = fileName.trim();
    // Strip trailing ` (N)` after extension (e.g., `vault.s3nomi-manifest.v3 (1)`).
    trimmed = trimmed.replaceFirst(RegExp(r'\s*\(\d+\)$'), '');
    // Strip ` (N)` embedded before `.v3`/`.ndjson`/`.json` (e.g., `vault.s3nomi-manifest (1).v3`).
    trimmed = trimmed.replaceFirstMapped(
      RegExp(
        r'(\.s3nomi-manifest|\.manifest)\s*\(\d+\)(\.(?:v3|ndjson|json))$',
        caseSensitive: false,
      ),
      (m) => '${m.group(1)}${m.group(2)}',
    );
    const suffixes = <String>[
      '.s3nomi-manifest.v3',
      '.manifest.ndjson',
      '.manifest.json',
      '.ndjson',
      '.json',
    ];
    for (final suffix in suffixes) {
      if (trimmed.toLowerCase().endsWith(suffix)) {
        var stem = trimmed.substring(0, trimmed.length - suffix.length).trim();
        // Strip trailing ` (N)` on the stem itself (e.g., `vault (1).s3nomi-manifest.v3`).
        stem = stem.replaceFirst(RegExp(r'\s*\(\d+\)$'), '').trim();
        if (stem.isNotEmpty) {
          return stem;
        }
      }
    }
    return '';
  }

  const OfflineOobRecoveryCard({
    super.key,
    required this.session,
    required this.isBusy,
    this.hasSavedSealedProfile = false,
    required this.onRecoveryMounted,
  });

  @override
  State<OfflineOobRecoveryCard> createState() => _OfflineOobRecoveryCardState();
}

class _OfflineOobRecoveryCardState extends State<OfflineOobRecoveryCard> {
  final FocusNode _openButtonFocusNode = FocusNode(
    debugLabel: 'btn_open_offline_oob_recovery_dialog',
  );
  List<DetectedLocalOobRecoveryFile> _detectedFiles =
      const <DetectedLocalOobRecoveryFile>[];
  bool _isRefreshingLocalFiles = false;

  @override
  void initState() {
    super.initState();
    final overrideDirs =
        OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride;
    if (overrideDirs != null) {
      _detectedFiles = scanLocalOobRecoveryFiles(overrideDirs);
    } else if (isFlutterTestEnvironment()) {
      _detectedFiles = const <DetectedLocalOobRecoveryFile>[];
    } else {
      unawaited(_refreshDetectedLocalFilesAsync());
    }
  }

  (List<String>, List<String>) _collectLocalOobScanTargets() {
    final searchDirs = <String>[];
    if (!kIsWeb && isRustFfiReady) {
      try {
        final dl = getPlatformDownloadsDir().trim();
        if (dl.isNotEmpty) {
          searchDirs.add(dl);
        }
      } catch (_) {}
    }
    final extraPaths = <String>[];
    if (!kIsWeb) {
      final defaultProf = resolveDefaultLocalSealedProfilePath()?.trim() ?? '';
      if (defaultProf.isNotEmpty) {
        extraPaths.add(defaultProf);
      }
    }
    return (searchDirs, extraPaths);
  }

  Future<void> _refreshDetectedLocalFilesAsync() async {
    final overrideDirs =
        OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride;
    if (overrideDirs != null) {
      final detected = scanLocalOobRecoveryFiles(overrideDirs);
      if (!mounted) return;
      setState(() => _detectedFiles = detected);
      return;
    }
    if (isFlutterTestEnvironment()) {
      if (!mounted) return;
      setState(() => _detectedFiles = const <DetectedLocalOobRecoveryFile>[]);
      return;
    }
    final (searchDirs, extraPaths) = _collectLocalOobScanTargets();
    try {
      final detected = await scanLocalOobRecoveryFilesAsync(
        searchDirs,
        extraFilePaths: extraPaths,
      );
      if (!mounted) return;
      setState(() => _detectedFiles = detected);
    } catch (_) {
      if (!mounted) return;
      setState(() => _detectedFiles = const <DetectedLocalOobRecoveryFile>[]);
    }
  }

  bool get _hasDetectedManifest =>
      _detectedFiles.any((f) => f.isManifestOrGuardianKit);

  @override
  void dispose() {
    _openButtonFocusNode.dispose();
    super.dispose();
  }

  Future<void> _openSetupDialog() async {
    if (widget.isBusy || widget.session.isDisposed || _isRefreshingLocalFiles) {
      return;
    }
    final overrideDirs =
        OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride;
    if (overrideDirs != null) {
      _detectedFiles = scanLocalOobRecoveryFiles(overrideDirs);
    } else if (isFlutterTestEnvironment()) {
      _detectedFiles = const <DetectedLocalOobRecoveryFile>[];
    } else {
      _isRefreshingLocalFiles = true;
      try {
        await _refreshDetectedLocalFilesAsync();
      } finally {
        _isRefreshingLocalFiles = false;
      }
      if (!mounted || widget.session.isDisposed) return;
    }
    final style = context.adaptiveStyleFor(session: widget.session);
    final cfg = widget.session.getConfig();
    List<String> existingSeeds = const <String>[];
    try {
      existingSeeds = widget.session.getCustomOobBootstrapSeeds();
    } catch (_) {}

    final hasSealedProfile =
        OfflineOobRecoveryCard.debugHasSavedSealedProfileOverride ??
        widget.hasSavedSealedProfile;

    Widget buildDialog(BuildContext dialogCtx) => _OfflineOobRecoveryDialog(
      session: widget.session,
      initialBucket: cfg.bucket.trim(),
      initialTenant: cfg.tenant.trim(),
      initialSeedsText: existingSeeds.join('\n'),
      isCupertino: style.isCupertino,
      isFluent: style.isFluent,
      detectedFiles: _detectedFiles,
      hasSavedSealedProfile: hasSealedProfile,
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
                      if (_hasDetectedManifest) ...[
                        const SizedBox(height: 8),
                        Container(
                          key: AppKeys.badgeAutodetectedOobSummary,
                          padding: const EdgeInsets.symmetric(
                            horizontal: 8,
                            vertical: 4,
                          ),
                          decoration: BoxDecoration(
                            color: style.isDark
                                ? const Color(0xFF0A2917)
                                : const Color(0xFFECFDF5),
                            borderRadius: BorderRadius.circular(6),
                            border: Border.all(color: style.successForeground),
                          ),
                          child: Text(
                            l10n.offlineAutodetectedCardBadge,
                            softWrap: true,
                            style: TextStyle(
                              fontSize: 11.5,
                              fontWeight: FontWeight.w600,
                              color: style.successForeground,
                              fontFamily: style.fontFamily,
                            ),
                          ),
                        ),
                      ],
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
  final List<DetectedLocalOobRecoveryFile> detectedFiles;
  final bool hasSavedSealedProfile;

  const _OfflineOobRecoveryDialog({
    required this.session,
    required this.initialBucket,
    required this.initialTenant,
    required this.initialSeedsText,
    required this.isCupertino,
    required this.isFluent,
    this.detectedFiles = const <DetectedLocalOobRecoveryFile>[],
    this.hasSavedSealedProfile = false,
  });

  @override
  State<_OfflineOobRecoveryDialog> createState() =>
      _OfflineOobRecoveryDialogState();
}

class _OfflineOobRecoveryDialogState extends State<_OfflineOobRecoveryDialog> {
  static const int _maxWebManifestArchiveBytes = 32 * 1024 * 1024;
  static const int _maxKeyMaterialBytes = 8 * 1024 * 1024;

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
  late List<DetectedLocalOobRecoveryFile> _detectedManifests;
  late List<DetectedLocalOobRecoveryFile> _detectedCompleteKits;
  late List<DetectedLocalOobRecoveryFile> _detectedGuardianShares;
  late List<DetectedLocalOobRecoveryFile> _detectedSealedProfiles;
  int _selectedManifestIndex = 0;
  int _selectedKitIndex = 0;
  int _selectedGuardianShareIndex = 0;
  int _selectedProfileIndex = 0;
  bool _useAdvancedRecoveryMode = true;

  bool get _hasAutodetectedFiles => _detectedManifests.isNotEmpty;

  bool get _hasAutodetectedSealedProfile =>
      _detectedCompleteKits.isEmpty &&
      (_detectedSealedProfiles.isNotEmpty || widget.hasSavedSealedProfile);

  bool get _hasDetectedGuardianPair {
    if (_detectedManifests.isEmpty) return false;
    final selected = _detectedManifests[_selectedManifestIndex];
    return selected.kind == LocalOobFileKind.guardianKit &&
        _detectedGuardianShares.isNotEmpty;
  }

  bool get _useAutodetectedCompleteKit =>
      !_hasDetectedGuardianPair && _detectedCompleteKits.isNotEmpty;

  @override
  void initState() {
    super.initState();
    _tenantCtrl = TextEditingController(text: widget.initialTenant);
    _passphraseCtrl = TextEditingController();
    _kitTokenCtrl = TextEditingController();
    _bip39Ctrl = TextEditingController();
    _localPassphraseCtrl = TextEditingController();
    _guardianSharesCtrl = TextEditingController();
    _seedsCtrl = TextEditingController(text: widget.initialSeedsText);
    _detectedManifests = widget.detectedFiles
        .where((f) => f.isManifestOrGuardianKit)
        .toList(growable: false);
    _detectedCompleteKits = widget.detectedFiles
        .where((f) => f.kind == LocalOobFileKind.completeRecoveryKit)
        .toList(growable: false);
    _detectedGuardianShares = widget.detectedFiles
        .where((f) => f.kind == LocalOobFileKind.guardianShare)
        .toList(growable: false);
    _detectedSealedProfiles = widget.detectedFiles
        .where((f) => f.kind == LocalOobFileKind.sealedProfileV3)
        .toList(growable: false);
    _useAdvancedRecoveryMode = _detectedManifests.isEmpty;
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

  Future<void> _scrubMobilePickerTempPaths(Iterable<String?> paths) async {
    final nonEmpty = paths
        .where((p) => p != null && p.isNotEmpty)
        .cast<String>()
        .toList(growable: false);
    for (final p in nonEmpty) {
      SingleFileTransferService.scrubPickedMobileTempFileIfApplicable(p);
    }
    if (AndroidSafBridge.isAndroidPlatform) {
      await AndroidSafBridge.wipeAndClearAndroidPickedFiles(nonEmpty);
    } else if (AppleStorageBridge.isIOSPlatform) {
      await AppleStorageBridge.wipeAndClearIOSPickedFiles(nonEmpty);
    }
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
    PlatformFile? picked;
    PickedOfflineRecoveryArchive? result;
    try {
      picked = await FilePicker.pickFile();
      if (picked == null) return null;
      result = await _readPickedPlatformFile(
        picked,
        maxBytes: maxBytes,
        preferPath: preferPath,
      );
      return result;
    } finally {
      final keepPickedPath =
          preferPath &&
          result != null &&
          result.bytes == null &&
          result.filePath != null;
      if (!keepPickedPath) {
        await _scrubMobilePickerTempPaths(<String?>[picked?.path]);
      }
    }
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
    List<PlatformFile> picked = const <PlatformFile>[];
    final out = <PickedOfflineRecoveryArchive>[];
    try {
      picked = await FilePicker.pickFiles();
      if (picked.isEmpty) return null;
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
      out.clear();
      rethrow;
    } finally {
      await _scrubMobilePickerTempPaths(picked.map((f) => f.path));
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
      });
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'offline_oob_recovery',
        stackTrace: st,
      );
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
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'offline_oob_recovery',
        stackTrace: st,
      );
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
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'offline_oob_recovery',
        stackTrace: st,
      );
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
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'offline_oob_recovery',
        stackTrace: st,
      );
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

  bool get _showTenantField =>
      !_rawCiphertextOnly &&
      (_unlockMethod == OfflineRecoveryUnlockMethod.passphrase ||
          _unlockMethod == OfflineRecoveryUnlockMethod.sealedProfile);

  Future<void> _handleRawCiphertextModeChanged(bool enabled) async {
    if (_isMounting) return;
    if (!enabled) {
      setState(() {
        _rawCiphertextOnly = false;
        _errorMessage = null;
      });
      return;
    }
    final style = context.adaptiveStyleFor(session: widget.session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final isDark = style.isDark;
    final titleFg = isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0F172A);
    final bodyFg = isDark ? const Color(0xFFE2E8F0) : const Color(0xFF1E293B);
    final warnBg = const Color(0xFF78350F);
    final warnFg = Colors.white;
    final l10n = context.l10n;

    bool? confirmed;
    if (style.isCupertino) {
      confirmed = await cupertino.showCupertinoDialog<bool>(
        context: context,
        builder: (dialogCtx) => cupertino.CupertinoTheme(
          data: cupertino.CupertinoThemeData(
            brightness: isDark ? Brightness.dark : Brightness.light,
          ),
          child: cupertino.CupertinoAlertDialog(
            key: AppKeys.dialogConfirmOfflineCiphertextMode,
            title: Text(
              l10n.offlineCiphertextModeDialogTitle,
              style: TextStyle(fontFamily: style.fontFamily),
            ),
            content: Padding(
              padding: const EdgeInsets.only(top: 8),
              child: SingleChildScrollView(
                child: Text(
                  l10n.offlineCiphertextModeDialogBody,
                  softWrap: true,
                  style: TextStyle(fontFamily: style.fontFamily),
                ),
              ),
            ),
            actions: [
              ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: cupertino.CupertinoDialogAction(
                  key: AppKeys.btnCancelOfflineCiphertextMode,
                  isDefaultAction: true,
                  textStyle: TextStyle(
                    color: isDark
                        ? const Color(0xFFBAE6FD)
                        : const Color(0xFF0C4A6E),
                    fontWeight: FontWeight.w600,
                    fontFamily: style.fontFamily,
                  ),
                  onPressed: () => Navigator.of(dialogCtx).pop(false),
                  child: Text(l10n.offlineCiphertextModeCancelButton),
                ),
              ),
              ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: cupertino.CupertinoDialogAction(
                  key: AppKeys.btnConfirmOfflineCiphertextMode,
                  isDestructiveAction: true,
                  textStyle: TextStyle(
                    color: isDark
                        ? const Color(0xFFFDE68A)
                        : const Color(0xFF78350F),
                    fontWeight: FontWeight.w700,
                    fontFamily: style.fontFamily,
                  ),
                  onPressed: () => Navigator.of(dialogCtx).pop(true),
                  child: Text(l10n.offlineCiphertextModeConfirmButton),
                ),
              ),
            ],
          ),
        ),
      );
    } else if (useFluent) {
      confirmed = await fluent.showDialog<bool>(
        context: context,
        builder: (dialogCtx) => fluent.ContentDialog(
          key: AppKeys.dialogConfirmOfflineCiphertextMode,
          constraints: const BoxConstraints(maxWidth: 420, maxHeight: 760),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(
                  l10n.offlineCiphertextModeDialogTitle,
                  softWrap: true,
                  style: TextStyle(
                    fontSize: 18,
                    color: titleFg,
                    fontWeight: FontWeight.w700,
                    fontFamily: style.fontFamily,
                  ),
                ),
                const SizedBox(height: 12),
                Text(
                  l10n.offlineCiphertextModeDialogBody,
                  softWrap: true,
                  style: TextStyle(color: bodyFg, fontFamily: style.fontFamily),
                ),
                const SizedBox(height: 16),
                Wrap(
                  alignment: WrapAlignment.end,
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 48,
                        minHeight: 48,
                      ),
                      child: fluent.Button(
                        key: AppKeys.btnCancelOfflineCiphertextMode,
                        onPressed: () => Navigator.of(dialogCtx).pop(false),
                        child: Text(
                          l10n.offlineCiphertextModeCancelButton,
                          softWrap: true,
                        ),
                      ),
                    ),
                    ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 48,
                        minHeight: 48,
                      ),
                      child: fluent.FilledButton(
                        key: AppKeys.btnConfirmOfflineCiphertextMode,
                        style: fluent.ButtonStyle(
                          backgroundColor: fluent.WidgetStatePropertyAll(
                            warnBg,
                          ),
                          foregroundColor: fluent.WidgetStatePropertyAll(
                            warnFg,
                          ),
                        ),
                        onPressed: () => Navigator.of(dialogCtx).pop(true),
                        child: Text(
                          l10n.offlineCiphertextModeConfirmButton,
                          softWrap: true,
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      );
    } else {
      confirmed = await showDialog<bool>(
        context: context,
        builder: (dialogCtx) => AlertDialog(
          key: AppKeys.dialogConfirmOfflineCiphertextMode,
          scrollable: true,
          actionsOverflowButtonSpacing: 8,
          title: Text(
            l10n.offlineCiphertextModeDialogTitle,
            softWrap: true,
            style: TextStyle(color: titleFg, fontWeight: FontWeight.w700),
          ),
          content: Text(
            l10n.offlineCiphertextModeDialogBody,
            softWrap: true,
            style: TextStyle(color: bodyFg),
          ),
          actions: [
            TextButton(
              key: AppKeys.btnCancelOfflineCiphertextMode,
              style: TextButton.styleFrom(minimumSize: const Size(48, 48)),
              onPressed: () => Navigator.of(dialogCtx).pop(false),
              child: Text(l10n.offlineCiphertextModeCancelButton),
            ),
            FilledButton(
              key: AppKeys.btnConfirmOfflineCiphertextMode,
              style: FilledButton.styleFrom(
                minimumSize: const Size(48, 48),
                backgroundColor: warnBg,
                foregroundColor: warnFg,
              ),
              onPressed: () => Navigator.of(dialogCtx).pop(true),
              child: Text(l10n.offlineCiphertextModeConfirmButton),
            ),
          ],
        ),
      );
    }

    if (confirmed == true && mounted) {
      setState(() {
        _rawCiphertextOnly = true;
        _errorMessage = null;
      });
    }
  }

  Future<void> _handleMountAutodetected() async {
    if (_isMounting ||
        widget.session.isDisposed ||
        _detectedManifests.isEmpty) {
      return;
    }
    final selectedManifest = _detectedManifests[_selectedManifestIndex];
    setState(() {
      _isMounting = true;
      _errorMessage = null;
    });
    final buffersToScrub = <Uint8List>[];
    try {
      scrubPlatformOobWebCaches();
      var passphrase = '';
      var kitOrTokenBytes = Uint8List(0);
      var sealedProfileBytes = Uint8List(0);
      var localProfilePassphrase = '';
      final guardianShareInputs = <Uint8List>[];
      var bucketName = '';
      var tenantId = '';

      if (_hasDetectedGuardianPair) {
        final manifestBytes = await readVerifiedLocalSecretFile(
          path: selectedManifest.filePath,
          maxBytes: BigInt.from(16 * 1024 * 1024),
        );
        buffersToScrub.add(manifestBytes);
        final preferredIdx = _selectedGuardianShareIndex.clamp(
          0,
          _detectedGuardianShares.length - 1,
        );
        final orderedCandidates = <DetectedLocalOobRecoveryFile>[
          _detectedGuardianShares[preferredIdx],
          for (var i = 0; i < _detectedGuardianShares.length; i++)
            if (i != preferredIdx) _detectedGuardianShares[i],
        ];
        Object? lastGuardianErr;
        for (final candidate in orderedCandidates) {
          Uint8List? shareBytes;
          try {
            shareBytes = await readVerifiedLocalSecretFile(
              path: candidate.filePath,
              maxBytes: BigInt.from(_maxKeyMaterialBytes),
            );
            if (!mounted || widget.session.isDisposed) return;
            final material = OfflineRecoveryKeyMaterial(
              passphrase: '',
              kitOrTokenBytes: Uint8List(0),
              bip39Phrase: '',
              sealedProfileBytes: Uint8List(0),
              localProfilePassphrase: '',
              guardianShareInputs: <Uint8List>[manifestBytes, shareBytes],
            );
            final summary = await widget.session
                .mountOfflineManifestRecoveryWithMaterialFromPath(
                  archivePath: selectedManifest.filePath,
                  bucketName: '',
                  tenantId: '',
                  material: material,
                  rawCiphertextOnly: false,
                );
            if (!mounted) return;
            Navigator.of(context).pop(summary);
            return;
          } catch (err) {
            lastGuardianErr = err;
          } finally {
            if (shareBytes != null && shareBytes.isNotEmpty) {
              shareBytes.fillRange(0, shareBytes.length, 0);
            }
          }
        }
        throw lastGuardianErr ??
            StateError('Unable to reconstruct Guardian quorum');
      } else if (_detectedCompleteKits.isNotEmpty) {
        kitOrTokenBytes = await readVerifiedLocalSecretFile(
          path: _detectedCompleteKits[_selectedKitIndex].filePath,
          maxBytes: BigInt.from(_maxKeyMaterialBytes),
        );
        buffersToScrub.add(kitOrTokenBytes);
      } else if (_hasAutodetectedSealedProfile) {
        localProfilePassphrase = _localPassphraseCtrl.text;
        final typedTenant = _tenantCtrl.text.trim();
        tenantId = typedTenant.isNotEmpty
            ? typedTenant
            : await AppPersistenceService.instance
                  .loadSealedProfileTenantHint();
        if (AppPersistenceService.instance.isWebEnvironment) {
          final webProf = await AppPersistenceService.instance
              .loadWebOptInSealedProfileBytes();
          if (webProf != null) {
            buffersToScrub.add(webProf);
            sealedProfileBytes = webProf;
          }
        } else if (_detectedSealedProfiles.isNotEmpty) {
          sealedProfileBytes = await readVerifiedLocalSecretFile(
            path: _detectedSealedProfiles[_selectedProfileIndex].filePath,
            maxBytes: BigInt.from(_maxKeyMaterialBytes),
          );
          buffersToScrub.add(sealedProfileBytes);
        } else {
          final profilePath =
              AppPersistenceService.debugCustomSealedProfilePathOverride ??
              resolveDefaultLocalSealedProfilePath();
          if (profilePath != null && profilePath.trim().isNotEmpty) {
            sealedProfileBytes = await readVerifiedLocalSecretFile(
              path: profilePath.trim(),
              maxBytes: BigInt.from(_maxKeyMaterialBytes),
            );
            buffersToScrub.add(sealedProfileBytes);
          }
        }
      } else {
        passphrase = _passphraseCtrl.text;
        tenantId = _tenantCtrl.text.trim();
        bucketName = OfflineOobRecoveryCard.inferBucketFromManifestFilename(
          selectedManifest.fileName,
        );
      }

      if (!mounted || widget.session.isDisposed) return;

      final material = OfflineRecoveryKeyMaterial(
        passphrase: passphrase,
        kitOrTokenBytes: kitOrTokenBytes,
        bip39Phrase: '',
        sealedProfileBytes: sealedProfileBytes,
        localProfilePassphrase: localProfilePassphrase,
        guardianShareInputs: guardianShareInputs,
      );

      final summary = await widget.session
          .mountOfflineManifestRecoveryWithMaterialFromPath(
            archivePath: selectedManifest.filePath,
            bucketName: bucketName,
            tenantId: tenantId,
            material: material,
            rawCiphertextOnly: false,
          );
      if (!mounted) return;
      Navigator.of(context).pop(summary);
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'offline_oob_recovery',
        stackTrace: st,
      );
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

  Widget _buildSelectableFilePills({
    required List<DetectedLocalOobRecoveryFile> items,
    required int selectedIndex,
    required ValueChanged<int> onSelected,
    required AdaptiveShellStyle style,
    required Color fg,
    required Color mutedFg,
    required Color chipSelectedBg,
    required Color chipSelectedBorder,
    required Color chipBg,
    required Color chipBorder,
  }) {
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: [
        for (var i = 0; i < items.length; i++)
          Builder(
            builder: (context) {
              final isSelected = i == selectedIndex;
              final bg = isSelected ? chipSelectedBg : chipBg;
              final borderColor = isSelected ? chipSelectedBorder : chipBorder;
              final borderWidth = isSelected ? 1.8 : 1.0;
              final pillRow = Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 12,
                  vertical: 10,
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(
                      isSelected
                          ? Icons.check_circle
                          : Icons.description_outlined,
                      size: 16,
                      color: isSelected ? chipSelectedBorder : mutedFg,
                    ),
                    const SizedBox(width: 6),
                    Flexible(
                      child: Text(
                        items[i].fileName,
                        softWrap: true,
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: fg,
                          fontFamily: style.fontFamily,
                        ),
                      ),
                    ),
                  ],
                ),
              );
              final Widget interactive;
              if (style.isCupertino) {
                interactive = _CupertinoSelectableFilePill(
                  enabled: !_isMounting,
                  backgroundColor: bg,
                  borderColor: borderColor,
                  focusedBorderColor: chipSelectedBorder,
                  borderWidth: borderWidth,
                  onPressed: () => onSelected(i),
                  child: pillRow,
                );
              } else if (useFluent) {
                interactive = ConstrainedBox(
                  constraints: const BoxConstraints(minHeight: 48),
                  child: fluent.Button(
                    style: fluent.ButtonStyle(
                      backgroundColor: fluent.WidgetStatePropertyAll(bg),
                      padding: const fluent.WidgetStatePropertyAll(
                        EdgeInsets.zero,
                      ),
                      shape: fluent.WidgetStatePropertyAll(
                        RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(8),
                          side: BorderSide(
                            color: borderColor,
                            width: borderWidth,
                          ),
                        ),
                      ),
                    ),
                    onPressed: _isMounting ? null : () => onSelected(i),
                    child: pillRow,
                  ),
                );
              } else {
                interactive = Material(
                  color: bg,
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(8),
                    side: BorderSide(color: borderColor, width: borderWidth),
                  ),
                  child: InkWell(
                    borderRadius: BorderRadius.circular(8),
                    onTap: _isMounting ? null : () => onSelected(i),
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(minHeight: 48),
                      child: pillRow,
                    ),
                  ),
                );
              }
              return Semantics(
                button: true,
                selected: isSelected,
                child: interactive,
              );
            },
          ),
      ],
    );
  }

  Widget _buildAutodetectedQuickRecoveryBody(
    BuildContext context,
    AppLocalizations l10n,
    AdaptiveShellStyle style,
    Color accentColor,
  ) {
    final isDark = style.isDark;
    final fg = isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0F172A);
    final mutedFg = isDark ? const Color(0xFFCBD5E1) : const Color(0xFF334155);
    final chipSelectedBg = isDark
        ? const Color(0xFF0C4A6E)
        : const Color(0xFFE0F2FE);
    final chipSelectedBorder = isDark
        ? const Color(0xFF7DD3FC)
        : const Color(0xFF0369A1);
    final chipBg = isDark ? const Color(0xFF1E293B) : const Color(0xFFF1F5F9);
    final chipBorder = isDark
        ? const Color(0xFF475569)
        : const Color(0xFFCBD5E1);
    final showKitReady =
        _detectedCompleteKits.isNotEmpty || _hasDetectedGuardianPair;
    final showSealedProfilePrompt =
        !showKitReady && _hasAutodetectedSealedProfile;
    final showPassphrasePrompt = !showKitReady && !showSealedProfilePrompt;

    return KeyedSubtree(
      key: AppKeys.panelAutodetectedOobRecovery,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            l10n.offlineAutodetectedTitle,
            softWrap: true,
            style: TextStyle(
              fontSize: 15,
              fontWeight: FontWeight.w700,
              color: fg,
              fontFamily: style.fontFamily,
            ),
          ),
          const SizedBox(height: 6),
          Text(
            l10n.offlineAutodetectedBody,
            softWrap: true,
            style: TextStyle(
              fontSize: 12.5,
              color: mutedFg,
              fontFamily: style.fontFamily,
            ),
          ),
          const SizedBox(height: 12),
          Text(
            l10n.offlineAutodetectedManifestSection,
            softWrap: true,
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w700,
              color: accentColor,
              fontFamily: style.fontFamily,
            ),
          ),
          const SizedBox(height: 6),
          _buildSelectableFilePills(
            items: _detectedManifests,
            selectedIndex: _selectedManifestIndex,
            onSelected: (i) => setState(() => _selectedManifestIndex = i),
            style: style,
            fg: fg,
            mutedFg: mutedFg,
            chipSelectedBg: chipSelectedBg,
            chipSelectedBorder: chipSelectedBorder,
            chipBg: chipBg,
            chipBorder: chipBorder,
          ),
          const SizedBox(height: 12),
          if (showKitReady) ...[
            Text(
              l10n.offlineAutodetectedCredentialSection,
              softWrap: true,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: accentColor,
                fontFamily: style.fontFamily,
              ),
            ),
            const SizedBox(height: 4),
            if (_useAutodetectedCompleteKit && _detectedCompleteKits.length > 1)
              _buildSelectableFilePills(
                items: _detectedCompleteKits,
                selectedIndex: _selectedKitIndex,
                onSelected: (i) => setState(() => _selectedKitIndex = i),
                style: style,
                fg: fg,
                mutedFg: mutedFg,
                chipSelectedBg: chipSelectedBg,
                chipSelectedBorder: chipSelectedBorder,
                chipBg: chipBg,
                chipBorder: chipBorder,
              )
            else if (!_useAutodetectedCompleteKit &&
                _hasDetectedGuardianPair &&
                _detectedGuardianShares.length > 1)
              _buildSelectableFilePills(
                items: _detectedGuardianShares,
                selectedIndex: _selectedGuardianShareIndex.clamp(
                  0,
                  _detectedGuardianShares.length - 1,
                ),
                onSelected: (i) =>
                    setState(() => _selectedGuardianShareIndex = i),
                style: style,
                fg: fg,
                mutedFg: mutedFg,
                chipSelectedBg: chipSelectedBg,
                chipSelectedBorder: chipSelectedBorder,
                chipBg: chipBg,
                chipBorder: chipBorder,
              )
            else
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: isDark
                      ? const Color(0xFF0A2917)
                      : const Color(0xFFECFDF5),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: style.successForeground),
                ),
                child: Text(
                  _useAutodetectedCompleteKit
                      ? _detectedCompleteKits[_selectedKitIndex].fileName
                      : _detectedGuardianShares[_selectedGuardianShareIndex
                                .clamp(0, _detectedGuardianShares.length - 1)]
                            .fileName,
                  softWrap: true,
                  style: TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w600,
                    color: style.successForeground,
                    fontFamily: style.fontFamily,
                  ),
                ),
              ),
          ] else if (showSealedProfilePrompt) ...[
            Text(
              l10n.offlineAutodetectedSealedProfileLabel,
              softWrap: true,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: accentColor,
                fontFamily: style.fontFamily,
              ),
            ),
            if (_detectedSealedProfiles.isNotEmpty) ...[
              const SizedBox(height: 6),
              _buildSelectableFilePills(
                items: _detectedSealedProfiles,
                selectedIndex: _selectedProfileIndex,
                onSelected: (i) => setState(() => _selectedProfileIndex = i),
                style: style,
                fg: fg,
                mutedFg: mutedFg,
                chipSelectedBg: chipSelectedBg,
                chipSelectedBorder: chipSelectedBorder,
                chipBg: chipBg,
                chipBorder: chipBorder,
              ),
            ],
            const SizedBox(height: 8),
            _buildAdaptiveTextField(
              context: context,
              style: style,
              fieldKey: AppKeys.inputAutodetectedOobPassphrase,
              toggleKey: AppKeys.btnToggleAutodetectedOobPassphraseVisibility,
              controller: _localPassphraseCtrl,
              enabled: !_isMounting,
              obscureText: !_isLocalPassphraseVisible,
              onToggleVisibility: _toggleLocalPassphraseVisibility,
              labelText: l10n.localUnlockPassphraseLabel,
              hintText: l10n.localUnlockPassphraseHint,
              semanticLabel: l10n.localUnlockPassphraseLabel,
              prefixIcon: Icons.password_outlined,
              textInputAction: TextInputAction.next,
              toggleTooltip: _isLocalPassphraseVisible
                  ? l10n.hidePassphraseTooltip
                  : l10n.showPassphraseTooltip,
            ),
            const SizedBox(height: 10),
            _buildAdaptiveTextField(
              context: context,
              style: style,
              fieldKey: AppKeys.inputAutodetectedOobTenant,
              controller: _tenantCtrl,
              enabled: !_isMounting,
              labelText: l10n.tenantIdLabel,
              semanticLabel: l10n.tenantIdSemantic,
              prefixIcon: Icons.person_outline,
              textInputAction: TextInputAction.done,
            ),
          ] else if (showPassphrasePrompt) ...[
            _buildAdaptiveTextField(
              context: context,
              style: style,
              fieldKey: AppKeys.inputAutodetectedOobPassphrase,
              toggleKey: AppKeys.btnToggleAutodetectedOobPassphraseVisibility,
              controller: _passphraseCtrl,
              enabled: !_isMounting,
              obscureText: !_isPassphraseVisible,
              onToggleVisibility: _togglePassphraseVisibility,
              labelText: l10n.masterPassphraseLabel,
              semanticLabel: l10n.masterPassphraseSemantic,
              prefixIcon: Icons.security_outlined,
              textInputAction: TextInputAction.next,
              toggleTooltip: _isPassphraseVisible
                  ? l10n.hidePassphraseTooltip
                  : l10n.showPassphraseTooltip,
            ),
            const SizedBox(height: 10),
            _buildAdaptiveTextField(
              context: context,
              style: style,
              fieldKey: AppKeys.inputAutodetectedOobTenant,
              controller: _tenantCtrl,
              enabled: !_isMounting,
              labelText: l10n.tenantIdLabel,
              semanticLabel: l10n.tenantIdSemantic,
              prefixIcon: Icons.person_outline,
              textInputAction: TextInputAction.done,
            ),
          ],
          if (_errorMessage != null) ...[
            const SizedBox(height: 10),
            _buildErrorCallout(style.errorForeground),
          ],
          const SizedBox(height: 14),
          _buildAdaptiveActionButton(
            context: context,
            style: style,
            buttonKey: AppKeys.btnUseAutodetectedOobFiles,
            label: l10n.offlineAutodetectedUseFilesButton,
            materialIcon: Icons.bolt_outlined,
            cupertinoIcon: cupertino.CupertinoIcons.bolt_fill,
            fluentIcon: fluent.FluentIcons.unlock,
            accentColor: accentColor,
            onPressed: _isMounting
                ? null
                : () => unawaited(_handleMountAutodetected()),
          ),
          const SizedBox(height: 8),
          _buildAdaptiveActionButton(
            context: context,
            style: style,
            buttonKey: AppKeys.btnSwitchToAdvancedOobRecovery,
            label: l10n.offlineAutodetectedAdvancedButton,
            materialIcon: Icons.tune_outlined,
            cupertinoIcon: cupertino.CupertinoIcons.slider_horizontal_3,
            fluentIcon: fluent.FluentIcons.settings,
            accentColor: mutedFg,
            onPressed: _isMounting
                ? null
                : () => setState(() {
                    _useAdvancedRecoveryMode = true;
                    _errorMessage = null;
                  }),
          ),
        ],
      ),
    );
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
      final useEmbeddedBucket =
          !_rawCiphertextOnly &&
          (_unlockMethod == OfflineRecoveryUnlockMethod.recoveryKit ||
              _unlockMethod == OfflineRecoveryUnlockMethod.guardian ||
              _unlockMethod == OfflineRecoveryUnlockMethod.sealedProfile);
      final bucketName = useEmbeddedBucket
          ? ''
          : (archive != null
                ? OfflineOobRecoveryCard.inferBucketFromManifestFilename(
                    archive.fileName,
                  )
                : '');
      final String tenantId;
      if (_rawCiphertextOnly ||
          _unlockMethod == OfflineRecoveryUnlockMethod.recoveryKit ||
          _unlockMethod == OfflineRecoveryUnlockMethod.guardian) {
        tenantId = '';
      } else if (_unlockMethod == OfflineRecoveryUnlockMethod.sealedProfile) {
        final typed = _tenantCtrl.text.trim();
        tenantId = typed.isNotEmpty
            ? typed
            : await AppPersistenceService.instance
                  .loadSealedProfileTenantHint();
      } else {
        tenantId = _tenantCtrl.text.trim();
      }
      if (!mounted) return;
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

      if (!mounted || widget.session.isDisposed) return;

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
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'offline_oob_recovery',
        stackTrace: st,
      );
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
              hintText: l10n.onboardingTokenInputHint,
              semanticLabel: l10n.offlineRecoveryMethodKit,
              prefixIcon: Icons.qr_code_2_outlined,
            ),
          ],
        );
      case OfflineRecoveryUnlockMethod.bip39:
        return const SizedBox.shrink();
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
              hintText: l10n.guardianManualShareUriHint,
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
        child: (_hasAutodetectedFiles && !_useAdvancedRecoveryMode)
            ? _buildAutodetectedQuickRecoveryBody(
                context,
                l10n,
                style,
                accentColor,
              )
            : Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const SizedBox(height: 8),
                  if (_hasAutodetectedFiles) ...[
                    _buildAdaptiveActionButton(
                      context: context,
                      style: style,
                      buttonKey: AppKeys.btnBackToAutodetectedOobFiles,
                      label: l10n.offlineAutodetectedBackButton,
                      materialIcon: Icons.arrow_back_outlined,
                      cupertinoIcon: cupertino.CupertinoIcons.back,
                      fluentIcon: fluent.FluentIcons.back,
                      accentColor: accentColor,
                      onPressed: _isMounting
                          ? null
                          : () => setState(() {
                              _useAdvancedRecoveryMode = false;
                              _errorMessage = null;
                            }),
                    ),
                    const SizedBox(height: 10),
                  ],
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
                      l10n.selectedRecoveryManifestLabel(
                        _pickedArchive!.fileName,
                      ),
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
                              style: TextStyle(
                                fontSize: 11.5,
                                color: secondaryColor,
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
                          child: cupertino.CupertinoSwitch(
                            key: AppKeys.switchOfflineRecoveryRawOnly,
                            value: _rawCiphertextOnly,
                            onChanged: _isMounting
                                ? null
                                : (enabled) => unawaited(
                                    _handleRawCiphertextModeChanged(enabled),
                                  ),
                          ),
                        ),
                      ),
                    ],
                  ),
                  if (!_rawCiphertextOnly) ...[
                    const SizedBox(height: 12),
                    _buildMethodSelector(context, l10n, style, accentColor),
                    if (_showTenantField) ...[
                      const SizedBox(height: 10),
                      _buildAdaptiveTextField(
                        context: context,
                        style: style,
                        fieldKey: AppKeys.inputOfflineRecoveryTenant,
                        controller: _tenantCtrl,
                        enabled: !_isMounting,
                        labelText: l10n.tenantIdLabel,
                        semanticLabel: l10n.tenantIdSemantic,
                        prefixIcon: Icons.person_outline,
                        textInputAction: TextInputAction.next,
                      ),
                    ],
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
      actions: [
        ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
          child: cupertino.CupertinoDialogAction(
            key: AppKeys.btnCancelOfflineOobRecovery,
            onPressed: _isMounting ? null : () => Navigator.of(context).pop(),
            child: Text(l10n.cancelButton),
          ),
        ),
        if (_useAdvancedRecoveryMode)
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

    return fluent.ContentDialog(
      key: AppKeys.dialogOfflineOobRecovery,
      constraints: const BoxConstraints(maxWidth: 520, maxHeight: 760),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Semantics(
              header: true,
              child: Text(
                l10n.offlineOobRecoveryCardTitle,
                softWrap: true,
                style: TextStyle(
                  fontSize: 18,
                  fontWeight: FontWeight.w700,
                  fontFamily: style.fontFamily,
                ),
              ),
            ),
            const SizedBox(height: 12),
            if (_hasAutodetectedFiles && !_useAdvancedRecoveryMode) ...[
              _buildAutodetectedQuickRecoveryBody(
                context,
                l10n,
                style,
                accentColor,
              ),
              const SizedBox(height: 12),
              Wrap(
                alignment: WrapAlignment.end,
                spacing: 8,
                runSpacing: 8,
                children: [
                  ConstrainedBox(
                    constraints: const BoxConstraints(
                      minWidth: 48,
                      minHeight: 48,
                    ),
                    child: fluent.Button(
                      key: AppKeys.btnCancelOfflineOobRecovery,
                      onPressed: _isMounting
                          ? null
                          : () => Navigator.of(context).pop(),
                      child: Text(
                        l10n.cancelButton,
                        textAlign: TextAlign.center,
                      ),
                    ),
                  ),
                ],
              ),
            ] else ...[
              if (_hasAutodetectedFiles) ...[
                _buildAdaptiveActionButton(
                  context: context,
                  style: style,
                  buttonKey: AppKeys.btnBackToAutodetectedOobFiles,
                  label: l10n.offlineAutodetectedBackButton,
                  materialIcon: Icons.arrow_back_outlined,
                  cupertinoIcon: cupertino.CupertinoIcons.back,
                  fluentIcon: fluent.FluentIcons.back,
                  accentColor: accentColor,
                  onPressed: _isMounting
                      ? null
                      : () => setState(() {
                          _useAdvancedRecoveryMode = false;
                          _errorMessage = null;
                        }),
                ),
                const SizedBox(height: 10),
              ],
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
                            : (enabled) => unawaited(
                                _handleRawCiphertextModeChanged(enabled),
                              ),
                      ),
                    ),
                  ),
                ],
              ),
              if (!_rawCiphertextOnly) ...[
                const SizedBox(height: 12),
                _buildMethodSelector(context, l10n, style, accentColor),
                if (_showTenantField) ...[
                  const SizedBox(height: 10),
                  _buildAdaptiveTextField(
                    context: context,
                    style: style,
                    fieldKey: AppKeys.inputOfflineRecoveryTenant,
                    controller: _tenantCtrl,
                    enabled: !_isMounting,
                    labelText: l10n.tenantIdLabel,
                    semanticLabel: l10n.tenantIdSemantic,
                    prefixIcon: Icons.person_outline,
                    textInputAction: TextInputAction.next,
                  ),
                ],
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
              const SizedBox(height: 12),
              Wrap(
                alignment: WrapAlignment.end,
                spacing: 8,
                runSpacing: 8,
                children: [
                  ConstrainedBox(
                    constraints: const BoxConstraints(
                      minWidth: 48,
                      minHeight: 48,
                    ),
                    child: fluent.Button(
                      key: AppKeys.btnCancelOfflineOobRecovery,
                      onPressed: _isMounting
                          ? null
                          : () => Navigator.of(context).pop(),
                      child: Text(
                        l10n.cancelButton,
                        textAlign: TextAlign.center,
                      ),
                    ),
                  ),
                  ConstrainedBox(
                    constraints: const BoxConstraints(
                      minWidth: 48,
                      minHeight: 48,
                    ),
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
              ),
            ],
          ],
        ),
      ),
    );
  }

  bool get _shouldProtectOfflineRecoverySecrets {
    if (_rawCiphertextOnly) return false;
    if (_hasAutodetectedFiles && !_useAdvancedRecoveryMode) {
      if (_detectedCompleteKits.isNotEmpty || _hasDetectedGuardianPair) {
        return true;
      }
      if (_hasAutodetectedSealedProfile) {
        return _isLocalPassphraseVisible;
      }
      return _isPassphraseVisible;
    }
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
            constraints: const BoxConstraints(maxWidth: 520, maxHeight: 760),
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(20.0),
              child: (_hasAutodetectedFiles && !_useAdvancedRecoveryMode)
                  ? Column(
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
                        const SizedBox(height: 12),
                        _buildAutodetectedQuickRecoveryBody(
                          context,
                          l10n,
                          style,
                          accentColor,
                        ),
                        const SizedBox(height: 8),
                        Align(
                          alignment: AlignmentDirectional.centerEnd,
                          child: TextButton(
                            key: AppKeys.btnCancelOfflineOobRecovery,
                            style: TextButton.styleFrom(
                              minimumSize: const Size(88, 48),
                            ),
                            onPressed: _isMounting
                                ? null
                                : () => Navigator.of(context).pop(),
                            child: Text(l10n.cancelButton),
                          ),
                        ),
                      ],
                    )
                  : Column(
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
                        if (_hasAutodetectedFiles) ...[
                          _buildAdaptiveActionButton(
                            context: context,
                            style: style,
                            buttonKey: AppKeys.btnBackToAutodetectedOobFiles,
                            label: l10n.offlineAutodetectedBackButton,
                            materialIcon: Icons.arrow_back_outlined,
                            cupertinoIcon: cupertino.CupertinoIcons.back,
                            fluentIcon: fluent.FluentIcons.back,
                            accentColor: accentColor,
                            onPressed: _isMounting
                                ? null
                                : () => setState(() {
                                    _useAdvancedRecoveryMode = false;
                                    _errorMessage = null;
                                  }),
                          ),
                          const SizedBox(height: 10),
                        ],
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
                            side: BorderSide(
                              color: theme.colorScheme.outlineVariant,
                            ),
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
                                : (enabled) => unawaited(
                                    _handleRawCiphertextModeChanged(enabled),
                                  ),
                          ),
                        ),
                        if (!_rawCiphertextOnly) ...[
                          const SizedBox(height: 14),
                          _buildMethodSelector(
                            context,
                            l10n,
                            style,
                            accentColor,
                          ),
                          if (_showTenantField) ...[
                            const SizedBox(height: 12),
                            _buildAdaptiveTextField(
                              context: context,
                              style: style,
                              fieldKey: AppKeys.inputOfflineRecoveryTenant,
                              controller: _tenantCtrl,
                              enabled: !_isMounting,
                              labelText: l10n.tenantIdLabel,
                              semanticLabel: l10n.tenantIdSemantic,
                              prefixIcon: Icons.person_outline,
                              textInputAction: TextInputAction.next,
                            ),
                          ],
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

class _CupertinoSelectableFilePill extends StatefulWidget {
  const _CupertinoSelectableFilePill({
    required this.enabled,
    required this.backgroundColor,
    required this.borderColor,
    required this.focusedBorderColor,
    required this.borderWidth,
    required this.onPressed,
    required this.child,
  });

  final bool enabled;
  final Color backgroundColor;
  final Color borderColor;
  final Color focusedBorderColor;
  final double borderWidth;
  final VoidCallback onPressed;
  final Widget child;

  @override
  State<_CupertinoSelectableFilePill> createState() =>
      _CupertinoSelectableFilePillState();
}

class _CupertinoSelectableFilePillState
    extends State<_CupertinoSelectableFilePill> {
  bool _isFocused = false;

  @override
  Widget build(BuildContext context) {
    return FocusableActionDetector(
      enabled: widget.enabled,
      actions: <Type, Action<Intent>>{
        ActivateIntent: CallbackAction<ActivateIntent>(
          onInvoke: (_) {
            if (widget.enabled) {
              widget.onPressed();
            }
            return null;
          },
        ),
      },
      onShowFocusHighlight: (focused) {
        if (_isFocused != focused) {
          setState(() => _isFocused = focused);
        }
      },
      child: cupertino.CupertinoButton(
        padding: EdgeInsets.zero,
        minimumSize: const Size(48, 48),
        onPressed: widget.enabled ? widget.onPressed : null,
        child: Container(
          constraints: const BoxConstraints(minHeight: 48),
          decoration: BoxDecoration(
            color: widget.backgroundColor,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(
              color: _isFocused
                  ? widget.focusedBorderColor
                  : widget.borderColor,
              width: _isFocused ? 2.4 : widget.borderWidth,
            ),
          ),
          child: widget.child,
        ),
      ),
    );
  }
}
