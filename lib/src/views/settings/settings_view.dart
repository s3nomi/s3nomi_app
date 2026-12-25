import 'dart:async';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart'
    show defaultTargetPlatform, kIsWeb, visibleForTesting;
import 'package:flutter/services.dart' show PlatformException;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/android_saf_bridge.dart';
import '../../utils/app_persistence.dart';
import '../../utils/apple_storage_bridge.dart';
import '../../utils/diagnostic_logger.dart';
import '../../utils/platform_io.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/s3nomi_ffi_validators.dart' show isRustFfiReady;
import '../connection/vault_session_actions.dart';
import '../explorer/explorer_dialogs.dart';
import 'appearance_section.dart';
import 'diagnostics_card.dart';
import 'quota_card.dart';
import 'settings_category.dart';
import 'vault_security_section.dart';

class SettingsView extends StatefulWidget {
  final S3NomiSession session;
  final bool showHeader;
  final SettingsCategory initialCategory;
  final VoidCallback? onThemeChanged;
  final VoidCallback? onVaultLocked;
  final VoidCallback? onClose;
  final FocusNode? returnFocusNode;

  @visibleForTesting
  static Future<String?> Function({
    required String dialogTitle,
    required String fileName,
  })?
  debugSaveManifestPathPicker;

  @visibleForTesting
  static Future<UpdateCheckReport> Function(S3NomiSession session)?
  debugCheckForUpdatesOverride;

  @visibleForTesting
  static Future<StagedApkUpdateReport> Function(
    S3NomiSession session,
    String stagingDir,
  )?
  debugDownloadAndStageApkOverride;

  const SettingsView({
    super.key,
    required this.session,
    this.showHeader = true,
    this.initialCategory = SettingsCategory.appearance,
    this.onThemeChanged,
    this.onVaultLocked,
    this.onClose,
    this.returnFocusNode,
  });

  @override
  State<SettingsView> createState() => _SettingsViewState();
}

class _SettingsViewState extends State<SettingsView> {
  late AppDesignSystem _currentPref;
  late AppThemeMode _currentThemeMode;
  late AppColorPreset _currentColorPreset;
  late AppScreenLayoutPreference _currentLayoutPref;
  late AppLanguagePreference _currentLanguagePref;
  late bool _currentFastMode;
  ShareableUploadPreference _shareableUploadPreference =
      ShareableUploadPreference.ask;
  late bool _allowEnterpriseOsRoots;
  late bool _privacyProxyRead;
  late ObjectPathEncryptionMode _objectPathEncryptionMode;
  BucketVersioningMode _bucketVersioningMode = BucketVersioningMode.unversioned;
  bool _isUpdatingBucketVersioning = false;
  String _trackedBucket = '';
  final TextEditingController _customOobSeedsController =
      TextEditingController();
  int _sessionEpoch = 0;
  int? _syncedUtcMonthKey;
  bool _isSecurityActionInFlight = false;
  bool _isExportingManifest = false;
  ReleaseAttestationInfo? _releaseAttestationInfo;
  UpdateCheckReport? _updateCheckReport;
  String? _updateCheckError;
  bool _isCheckingForUpdates = false;
  bool _isInstallingApkUpdate = false;
  String? _apkUpdateStatusMessage;
  bool _apkUpdateStatusIsError = false;
  VoidCallback? _unsubscribeApkInstallStatus;
  FocusNode? _previousFocusNode;
  late SettingsCategory _selectedCategory;
  final ScrollController _bodyScrollController = ScrollController();

  static final RegExp _androidPrivatePathPattern = RegExp(
    r"""/(?:data/(?:user(?:/\d+)?|user_de(?:/\d+)?|data)|storage/emulated/\d+)/[^\s"')\]]+""",
  );

  static String _redactApkInstallerDiagnostic(String? raw) {
    final input = (raw ?? '').trim();
    if (input.isEmpty) return 'unknown';
    var cleaned = AppDiagnosticLogger.instance.redact(input);
    cleaned = cleaned
        .replaceAll(_androidPrivatePathPattern, '<app-private-path>')
        .replaceAll(RegExp(r'\s+'), ' ')
        .trim();
    if (cleaned.isEmpty) return 'unknown';
    if (cleaned.length > 240) {
      cleaned = '${cleaned.substring(0, 240).trimRight()}…';
    }
    return cleaned;
  }

  @override
  void initState() {
    super.initState();
    _selectedCategory = widget.initialCategory;
    _previousFocusNode =
        widget.returnFocusNode ?? FocusManager.instance.primaryFocus;
    _unsubscribeApkInstallStatus =
        AndroidSafBridge.registerApkInstallStatusListener(
          _handleApkInstallStatusEvent,
        );
    _syncFromSession();
    unawaited(_loadShareableUploadPreference());
    unawaited(_refreshGatewayTelemetry());
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _unsubscribeApkInstallStatus =
        AndroidSafBridge.registerApkInstallStatusListener(
          _handleApkInstallStatusEvent,
        );
  }

  void _handleApkInstallStatusEvent(ApkInstallStatusEvent event) {
    if (!mounted || widget.session.isDisposed) return;
    final l10n = context.l10n;
    final String message;
    final bool isError;
    switch (event.status) {
      case 'cancelled':
        message = l10n.apkUpdateInstallCancelledNotice;
        isError = false;
      case 'failed':
        message = l10n.apkUpdateInstallFailedBanner(
          _redactApkInstallerDiagnostic(event.message),
        );
        isError = true;
      case 'installed':
        message = l10n.apkUpdatePromptLaunchedNotice(
          _updateCheckReport?.latestVersion ?? '',
        );
        isError = false;
      default:
        return;
    }
    setState(() {
      _apkUpdateStatusMessage = message;
      _apkUpdateStatusIsError = isError;
    });
    AppAccessibility.announce(context, message);
  }

  Future<void> _loadShareableUploadPreference() async {
    final pref = await AppPersistenceService.instance
        .loadShareableUploadPreference();
    if (!mounted) return;
    if (_shareableUploadPreference != pref) {
      setState(() => _shareableUploadPreference = pref);
    }
  }

  Future<void> _selectShareableUploadPreference(
    ShareableUploadPreference pref,
  ) async {
    if (!mounted) return;
    setState(() => _shareableUploadPreference = pref);
    await AppPersistenceService.instance.setShareableUploadPreference(pref);
  }

  static ObjectPathEncryptionMode _safeGetObjectPathEncryptionMode(
    S3NomiSession s,
  ) {
    if (s.isDisposed) return ObjectPathEncryptionMode.encryptedSiv;
    try {
      return s.getObjectPathEncryptionMode();
    } on NoSuchMethodError {
      return ObjectPathEncryptionMode.encryptedSiv;
    }
  }

  static String? _safeVisualVaultFingerprint(S3NomiSession s) {
    if (s.isDisposed) return null;
    try {
      final raw = s.visualVaultAndBuildFingerprint()?.trim();
      return (raw != null && raw.isNotEmpty) ? raw : null;
    } on NoSuchMethodError {
      return null;
    } catch (_) {
      return null;
    }
  }

  void _syncFromSession() {
    _currentPref = widget.session.getDesignSystem();
    _currentThemeMode = widget.session.getThemeMode();
    _currentColorPreset = widget.session.getColorPreset();
    _currentLayoutPref = widget.session.getScreenLayoutPreference();
    _currentLanguagePref = widget.session.getLanguagePreference();
    _currentFastMode = widget.session.isFastMode();
    _allowEnterpriseOsRoots = widget.session.isDisposed
        ? false
        : widget.session.allowEnterpriseOsRoots();
    _privacyProxyRead = widget.session.isDisposed
        ? false
        : widget.session.privacyProxyRead();
    _objectPathEncryptionMode = _safeGetObjectPathEncryptionMode(
      widget.session,
    );
    _bucketVersioningMode = BucketVersioningMode.unversioned;
    _isUpdatingBucketVersioning = false;
    _updateCheckReport = null;
    _updateCheckError = null;
    _isCheckingForUpdates = false;
    _isInstallingApkUpdate = false;
    _apkUpdateStatusMessage = null;
    _apkUpdateStatusIsError = false;
    if (isRustFfiReady) {
      try {
        _releaseAttestationInfo = compiledReleaseAttestationInfo();
      } catch (_) {
        _releaseAttestationInfo = null;
      }
    } else {
      _releaseAttestationInfo = null;
    }
    _trackedBucket = widget.session.isDisposed
        ? ''
        : widget.session.currentBucket().trim();
    try {
      _customOobSeedsController.text = widget.session
          .getCustomOobBootstrapSeeds()
          .join('\n');
    } catch (_) {
      _customOobSeedsController.text = '';
    }
  }

  @override
  void didUpdateWidget(SettingsView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(widget.session, oldWidget.session)) {
      _sessionEpoch++;
      _syncedUtcMonthKey = null;
      _isSecurityActionInFlight = false;
      _syncFromSession();
      unawaited(_refreshGatewayTelemetry());
    } else {
      final latestFast = widget.session.isFastMode();
      if (_currentFastMode != latestFast) {
        _currentFastMode = latestFast;
      }
      final latestLang = widget.session.getLanguagePreference();
      if (_currentLanguagePref != latestLang) {
        _currentLanguagePref = latestLang;
      }
      final latestEnterpriseRoots = widget.session.isDisposed
          ? false
          : widget.session.allowEnterpriseOsRoots();
      if (_allowEnterpriseOsRoots != latestEnterpriseRoots) {
        _allowEnterpriseOsRoots = latestEnterpriseRoots;
      }
      final latestPrivacyProxy = widget.session.isDisposed
          ? false
          : widget.session.privacyProxyRead();
      if (_privacyProxyRead != latestPrivacyProxy) {
        _privacyProxyRead = latestPrivacyProxy;
      }
      final latestPathMode = _safeGetObjectPathEncryptionMode(widget.session);
      if (_objectPathEncryptionMode != latestPathMode) {
        _objectPathEncryptionMode = latestPathMode;
      }
      final latestBucket = widget.session.isDisposed
          ? ''
          : widget.session.currentBucket().trim();
      if (_trackedBucket != latestBucket) {
        _trackedBucket = latestBucket;
        _sessionEpoch++;
        _bucketVersioningMode = BucketVersioningMode.unversioned;
        _isUpdatingBucketVersioning = false;
        unawaited(_refreshGatewayTelemetry());
      }
    }
  }

  Future<void> _refreshGatewayTelemetry() async {
    final targetSession = widget.session;
    final opEpoch = _sessionEpoch;
    try {
      if (targetSession.isDisposed ||
          !targetSession.isGatewaySessionActive() ||
          targetSession.isOobRecoveryOnly()) {
        return;
      }
      final cfg = targetSession.getConfig();
      final preEndpoint = cfg.endpoint.trim();
      final preTenant = cfg.tenant.trim();
      final preAccessKey = cfg.accessKey.trim();
      final preSecretKey = cfg.secretKey;
      if (preEndpoint.isEmpty ||
          preAccessKey.isEmpty ||
          preSecretKey.trim().isEmpty) {
        return;
      }
      final activeBucket = targetSession.currentBucket().trim();
      final snapshotFuture = targetSession.fetchGatewayMetadata();
      Object? lapsedVersioningErr;
      final versioningFuture = activeBucket.isNotEmpty
          ? targetSession
                .getActiveBucketVersioning()
                .then<BucketVersioningMode?>(
                  (m) => m,
                  onError: (Object err) {
                    final code = S3nomiErrorFormatter.codeOf(err);
                    if (code == S3nomiErrorCode.notFound) {
                      return BucketVersioningMode.unversioned;
                    }
                    if (code ==
                        S3nomiErrorCode.subscriptionLapsedNaturalExpiry) {
                      lapsedVersioningErr = err;
                    }
                    return null;
                  },
                )
          : Future<BucketVersioningMode?>.value(null);
      final snapshot = await snapshotFuture;
      final fetchedVersioning = await versioningFuture;
      if (lapsedVersioningErr != null) {
        throw lapsedVersioningErr!;
      }
      if (!mounted ||
          _sessionEpoch != opEpoch ||
          !identical(widget.session, targetSession) ||
          targetSession.isDisposed ||
          !targetSession.isGatewaySessionActive()) {
        return;
      }
      final postCfg = targetSession.getConfig();
      if (postCfg.endpoint.trim() != preEndpoint ||
          postCfg.tenant.trim() != preTenant ||
          postCfg.accessKey.trim() != preAccessKey ||
          postCfg.secretKey != preSecretKey) {
        return;
      }
      final sameBucket = targetSession.currentBucket().trim() == activeBucket;
      targetSession.applyGatewaySnapshot(snapshot: snapshot);
      final nowUtc = DateTime.now().toUtc();
      setState(() {
        _syncedUtcMonthKey = nowUtc.year * 12 + nowUtc.month;
        if (sameBucket && fetchedVersioning != null) {
          _bucketVersioningMode = fetchedVersioning;
        }
      });
    } catch (e) {
      if (S3nomiErrorFormatter.codeOf(e) ==
              S3nomiErrorCode.subscriptionLapsedNaturalExpiry &&
          mounted &&
          _sessionEpoch == opEpoch &&
          identical(widget.session, targetSession) &&
          !targetSession.isDisposed) {
        final formatted = S3nomiErrorFormatter.format(e, context.l10n);
        AppAccessibility.announce(context, formatted);
        ScaffoldMessenger.maybeOf(context)
          ?..removeCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              content: Text(formatted),
              backgroundColor: Colors.red.shade800,
            ),
          );
        setState(() {});
      }
      // Other telemetry refresh failures in settings are best-effort; retain cached quota.
    }
  }

  void _handleClose() {
    widget.onClose?.call();
    AppAccessibility.restoreFocus(widget.returnFocusNode, _previousFocusNode);
  }

  @override
  void dispose() {
    _unsubscribeApkInstallStatus?.call();
    _unsubscribeApkInstallStatus = null;
    _customOobSeedsController.dispose();
    _bodyScrollController.dispose();
    final returnNode = widget.returnFocusNode;
    final prevNode = _previousFocusNode;
    super.dispose();
    AppAccessibility.restoreFocus(returnNode, prevNode);
  }

  void _selectSystem(AppDesignSystem system) {
    if (widget.session.isDisposed) return;
    final l10n = context.l10n;
    setState(() {
      _currentPref = system;
    });
    widget.session.setDesignSystem(system: system);
    unawaited(
      AppPersistenceService.instance.persistUiPreferencesFromSession(
        widget.session,
      ),
    );
    final active = widget.session.activeDesignSystem(
      osName: defaultTargetPlatform.name,
    );
    AppAccessibility.announce(
      context,
      l10n.switchedDesignSystemAnnouncement(
        SettingsAppearanceSection.localizedDesignSystemLabel(l10n, system),
        SettingsAppearanceSection.localizedDesignSystemLabel(l10n, active),
      ),
    );
    widget.onThemeChanged?.call();
    _handleClose();
  }

  void _selectThemeMode(AppThemeMode mode) {
    if (widget.session.isDisposed) return;
    final l10n = context.l10n;
    setState(() {
      _currentThemeMode = mode;
    });
    widget.session.setThemeMode(mode: mode);
    unawaited(
      AppPersistenceService.instance.persistUiPreferencesFromSession(
        widget.session,
      ),
    );
    AppAccessibility.announce(
      context,
      l10n.themeModeChangedAnnouncement(
        SettingsAppearanceSection.localizedThemeModeLabel(l10n, mode),
      ),
    );
    widget.onThemeChanged?.call();
  }

  void _selectColorPreset(AppColorPreset preset) {
    if (widget.session.isDisposed) return;
    final l10n = context.l10n;
    setState(() {
      _currentColorPreset = preset;
    });
    widget.session.setColorPreset(preset: preset);
    unawaited(
      AppPersistenceService.instance.persistUiPreferencesFromSession(
        widget.session,
      ),
    );
    final details = getPresetDetails(preset: preset);
    AppAccessibility.announce(
      context,
      l10n.appliedPresetThemeAnnouncement(
        SettingsAppearanceSection.localizedPresetName(l10n, details),
        SettingsAppearanceSection.localizedPresetWcagRating(l10n, details),
      ),
    );
    widget.onThemeChanged?.call();
  }

  void _selectLayoutPref(AppScreenLayoutPreference pref) {
    if (widget.session.isDisposed) return;
    final l10n = context.l10n;
    setState(() {
      _currentLayoutPref = pref;
    });
    widget.session.setScreenLayoutPreference(pref: pref);
    unawaited(
      AppPersistenceService.instance.persistUiPreferencesFromSession(
        widget.session,
      ),
    );
    AppAccessibility.announce(
      context,
      l10n.screenLayoutUpdatedAnnouncement(
        SettingsAppearanceSection.localizedLayoutPrefLabel(l10n, pref),
      ),
    );
    widget.onThemeChanged?.call();
  }

  void _selectLanguage(AppLanguagePreference pref) {
    if (widget.session.isDisposed) return;
    setState(() {
      _currentLanguagePref = pref;
    });
    widget.session.setLanguagePreference(preference: pref);
    unawaited(
      AppPersistenceService.instance.persistUiPreferencesFromSession(
        widget.session,
      ),
    );
    final resolvedLocale = widget.session.resolveSessionLocale(
      systemLocales: WidgetsBinding.instance.platformDispatcher.locales,
    );
    syncPlatformDocumentLocale(
      languageTag: resolvedLocale.toLanguageTag(),
      isRtl: isRtlLocale(resolvedLocale),
    );
    final nextL10n = lookupAppLocalizations(resolvedLocale);
    final label = pref == AppLanguagePreference.system
        ? '${nextL10n.languagePrefSystemTitle} (${SettingsAppearanceSection.localizedLocaleAutonym(nextL10n, resolvedLocale)})'
        : SettingsAppearanceSection.localizedLanguageLabel(nextL10n, pref);
    AppAccessibility.announce(
      context,
      nextL10n.languageChangedAnnouncement(label),
      localeOverride: resolvedLocale,
    );
    widget.onThemeChanged?.call();
  }

  void _toggleFastMode(bool enabled) {
    if (widget.session.isDisposed) return;
    final l10n = context.l10n;
    setState(() {
      _currentFastMode = enabled;
    });
    widget.session.setFastMode(enabled: enabled);
    unawaited(
      AppPersistenceService.instance.persistUiPreferencesFromSession(
        widget.session,
      ),
    );
    AppAccessibility.announce(
      context,
      enabled
          ? l10n.fastModeEnabledAnnouncement
          : l10n.syncModeEnabledAnnouncement,
    );
    widget.onThemeChanged?.call();
  }

  void _toggleAllowEnterpriseOsRoots(bool allow) {
    if (widget.session.isDisposed) return;
    final l10n = context.l10n;
    setState(() {
      _allowEnterpriseOsRoots = allow;
    });
    widget.session.setAllowEnterpriseOsRoots(allow: allow);
    unawaited(
      AppPersistenceService.instance.persistUiPreferencesFromSession(
        widget.session,
      ),
    );
    AppAccessibility.announce(
      context,
      allow
          ? l10n.enterpriseOsRootsEnabledAnnouncement
          : l10n.enterpriseOsRootsDisabledAnnouncement,
    );
    widget.onThemeChanged?.call();
  }

  void _togglePrivacyProxyRead(bool enabled) {
    if (widget.session.isDisposed) return;
    final l10n = context.l10n;
    setState(() {
      _privacyProxyRead = enabled;
    });
    widget.session.setPrivacyProxyRead(enabled: enabled);
    unawaited(
      AppPersistenceService.instance.persistUiPreferencesFromSession(
        widget.session,
      ),
    );
    AppAccessibility.announce(
      context,
      enabled
          ? l10n.privacyProxyReadEnabledAnnouncement
          : l10n.privacyProxyReadDisabledAnnouncement,
    );
    widget.onThemeChanged?.call();
  }

  void _selectObjectPathEncryptionMode(ObjectPathEncryptionMode mode) {
    if (widget.session.isDisposed) return;
    final l10n = context.l10n;
    setState(() {
      _objectPathEncryptionMode = mode;
    });
    try {
      widget.session.setObjectPathEncryptionMode(mode: mode);
    } on NoSuchMethodError {
      // Minimal test session mocks may not implement 33.2 path mode methods.
    }
    unawaited(
      AppPersistenceService.instance.persistObjectPathEncryptionMode(mode),
    );
    AppAccessibility.announce(
      context,
      mode == ObjectPathEncryptionMode.encryptedSiv
          ? l10n.objectPathModeEncryptedSivLabel
          : l10n.objectPathModeCleartextLabel,
    );
    widget.onThemeChanged?.call();
  }

  static String _localizedVersioningLabel(
    AppLocalizations l10n,
    BucketVersioningMode mode,
  ) {
    return switch (mode) {
      BucketVersioningMode.unversioned => l10n.versioningModeUnversionedTitle,
      BucketVersioningMode.economicCoalesced =>
        l10n.versioningModeEconomicCoalescedTitle,
      BucketVersioningMode.strictS3 => l10n.versioningModeStrictS3Title,
    };
  }

  Future<void> _selectBucketVersioningMode(BucketVersioningMode mode) async {
    final targetSession = widget.session;
    if (!mounted ||
        _isUpdatingBucketVersioning ||
        targetSession.isDisposed ||
        !targetSession.isGatewaySessionActive() ||
        targetSession.isOobRecoveryOnly()) {
      return;
    }
    final activeBucket = targetSession.currentBucket().trim();
    if (activeBucket.isEmpty) {
      return;
    }
    final opEpoch = _sessionEpoch;
    bool isStillValidContext() =>
        mounted &&
        _sessionEpoch == opEpoch &&
        identical(widget.session, targetSession) &&
        !targetSession.isDisposed &&
        targetSession.currentBucket().trim() == activeBucket;
    setState(() {
      _isUpdatingBucketVersioning = true;
    });
    try {
      final updated = await targetSession.setActiveBucketVersioning(mode: mode);
      if (!mounted || !isStillValidContext()) {
        return;
      }
      setState(() {
        _bucketVersioningMode = updated;
      });
      final l10n = context.l10n;
      AppAccessibility.announce(
        context,
        l10n.bucketVersioningUpdatedAnnouncement(
          _localizedVersioningLabel(l10n, updated),
        ),
      );
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'bucket_versioning',
        stackTrace: st,
      );
      if (!mounted || !isStillValidContext()) return;
      final formatted = S3nomiErrorFormatter.format(e, context.l10n);
      AppAccessibility.announce(context, formatted);
      ScaffoldMessenger.maybeOf(context)
        ?..removeCurrentSnackBar()
        ..showSnackBar(
          SnackBar(
            content: Text(formatted),
            backgroundColor: Colors.red.shade800,
          ),
        );
    } finally {
      if (mounted && isStillValidContext()) {
        setState(() {
          _isUpdatingBucketVersioning = false;
        });
      }
    }
  }

  Future<void> _handleSettingsLockVault() async {
    final targetSession = widget.session;
    if (_isSecurityActionInFlight || targetSession.isDisposed) return;
    _isSecurityActionInFlight = true;
    _sessionEpoch++;
    final opEpoch = _sessionEpoch;
    try {
      final msg = await VaultSessionActions.lockVaultWithFeedback(
        context: context,
        session: targetSession,
        shouldCommitUi: () =>
            mounted &&
            _sessionEpoch == opEpoch &&
            identical(widget.session, targetSession),
        onAfterPersistence: () => setState(() {
          _objectPathEncryptionMode = _safeGetObjectPathEncryptionMode(
            targetSession,
          );
        }),
        onVaultLocked: widget.onVaultLocked,
      );
      if (msg == null || !mounted || _sessionEpoch != opEpoch) return;
      widget.onThemeChanged?.call();
      _handleClose();
    } finally {
      if (_sessionEpoch == opEpoch) {
        _isSecurityActionInFlight = false;
      }
    }
  }

  Future<void> _handleSettingsForgetCredentials() async {
    final targetSession = widget.session;
    if (_isSecurityActionInFlight || targetSession.isDisposed) return;
    _isSecurityActionInFlight = true;
    _sessionEpoch++;
    final opEpoch = _sessionEpoch;
    try {
      final msg = await VaultSessionActions.forgetCredentialsWithFeedback(
        context: context,
        session: targetSession,
        shouldCommitUi: () =>
            mounted &&
            _sessionEpoch == opEpoch &&
            identical(widget.session, targetSession),
        onAfterPersistence: () => setState(() {
          _objectPathEncryptionMode = _safeGetObjectPathEncryptionMode(
            targetSession,
          );
        }),
        onVaultLocked: widget.onVaultLocked,
      );
      if (msg == null || !mounted || _sessionEpoch != opEpoch) return;
      widget.onThemeChanged?.call();
      _handleClose();
    } finally {
      if (_sessionEpoch == opEpoch) {
        _isSecurityActionInFlight = false;
      }
    }
  }

  String _suggestedManifestFilename(
    S3NomiSession session,
    RecoveryManifestExportFormat format,
  ) {
    final rawBucket = session.currentBucket().trim();
    final safeBucket = rawBucket.isEmpty
        ? 'bucket'
        : rawBucket.replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '_');
    final ext = format == RecoveryManifestExportFormat.sealedV3
        ? '.s3nomi-manifest.v3'
        : '.manifest.ndjson';
    return '$safeBucket$ext';
  }

  String _normalizeManifestSaveTargetPath(
    String rawPath,
    RecoveryManifestExportFormat format,
  ) {
    final trimmed = rawPath.trim();
    final lastSep = trimmed.lastIndexOf(RegExp(r'[/\\]'));
    final leaf = lastSep >= 0 ? trimmed.substring(lastSep + 1) : trimmed;
    if (leaf.isNotEmpty && !leaf.contains('.')) {
      final ext = format == RecoveryManifestExportFormat.sealedV3
          ? '.s3nomi-manifest.v3'
          : '.manifest.ndjson';
      return '$trimmed$ext';
    }
    return trimmed;
  }

  Future<void> _handleExportRecoveryManifest(
    RecoveryManifestExportFormat format,
  ) async {
    final targetSession = widget.session;
    if (_isExportingManifest || targetSession.isDisposed) return;
    final opEpoch = _sessionEpoch;
    setState(() {
      _isExportingManifest = true;
    });
    try {
      String? savedTarget;
      int exportedCount = 0;

      final debugPathPicker = SettingsView.debugSaveManifestPathPicker;
      if (debugPathPicker == null && AppleStorageBridge.isIOSPlatform) {
        final suggested = _suggestedManifestFilename(targetSession, format);
        final iosExport = await AppleStorageBridge.exportRecoveryManifestOnIOS(
          session: targetSession,
          format: format,
          suggestedFileName: suggested,
        );
        savedTarget = iosExport.savedPath;
        exportedCount = iosExport.exportedEntries;
      } else if (debugPathPicker == null && kIsWeb) {
        final suggested = _suggestedManifestFilename(targetSession, format);
        final saved = await saveProducedBytesInteractiveOnWeb<int>(
          suggestedFileName: suggested,
          produceBytes: () async {
            final bundle = await targetSession
                .exportBucketRecoveryManifestToBytes(format: format);
            return (
              bytes: bundle.archiveBytes,
              meta: bundle.exportedEntries.toInt(),
            );
          },
        );
        if (saved == null) {
          return;
        }
        savedTarget = saved.savedTarget;
        exportedCount = saved.meta;
      } else if (debugPathPicker == null &&
          AndroidSafBridge.isAndroidPlatform) {
        final suggested = _suggestedManifestFilename(targetSession, format);
        final saved =
            await AndroidSafBridge.saveProducedBytesViaSafDocument<int>(
              suggestedFileName: suggested,
              produceBytes: () async {
                final bundle = await targetSession
                    .exportBucketRecoveryManifestToBytes(format: format);
                return (
                  bytes: bundle.archiveBytes,
                  meta: bundle.exportedEntries.toInt(),
                );
              },
            );
        if (saved == null) {
          return;
        }
        savedTarget = saved.savedTarget;
        exportedCount = saved.meta;
      } else {
        final suggested = _suggestedManifestFilename(targetSession, format);
        final dialogTitle = format == RecoveryManifestExportFormat.sealedV3
            ? context.l10n.exportSealedManifestButton
            : context.l10n.exportNdjsonManifestButton;
        final picker = SettingsView.debugSaveManifestPathPicker;
        final String? chosenPath;
        if (picker != null) {
          chosenPath = await picker(
            dialogTitle: dialogTitle,
            fileName: suggested,
          );
        } else {
          // Use getDirectoryPath on Desktop so 100% of manifest writes go
          // through Rust's AtomicPartFile (O_NOFOLLOW + 0600 / NTFS DACL /
          // NonPersistentAclVolume) rather than file_picker's unguarded write.
          final selectedDir = await FilePicker.getDirectoryPath(
            dialogTitle: dialogTitle,
          );
          if (selectedDir == null || selectedDir.trim().isEmpty) {
            chosenPath = null;
          } else {
            final cleanDir = selectedDir.trim().replaceFirst(
              RegExp(r'[/\\]+$'),
              '',
            );
            chosenPath = '$cleanDir/$suggested';
          }
        }
        if (chosenPath == null || chosenPath.trim().isEmpty) {
          return;
        }
        final targetPath = _normalizeManifestSaveTargetPath(chosenPath, format);
        var allowOverwrite = false;
        if (localFileExistsSync(targetPath)) {
          if (!mounted ||
              _sessionEpoch != opEpoch ||
              !identical(widget.session, targetSession) ||
              targetSession.isDisposed) {
            return;
          }
          final active = targetSession.activeDesignSystem(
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
              !mounted ||
              _sessionEpoch != opEpoch ||
              !identical(widget.session, targetSession) ||
              targetSession.isDisposed) {
            return;
          }
          allowOverwrite = true;
        }
        final exported = await targetSession.exportBucketRecoveryManifestToPath(
          targetPath: targetPath,
          format: format,
          overwrite: allowOverwrite,
        );
        savedTarget = exported.savedPath;
        exportedCount = exported.exportedEntries.toInt();
      }

      if (!mounted ||
          _sessionEpoch != opEpoch ||
          !identical(widget.session, targetSession) ||
          savedTarget == null ||
          savedTarget.isEmpty) {
        return;
      }
      final msg = context.l10n.recoveryManifestExportedSnackbar(
        exportedCount,
        savedTarget,
      );
      AppAccessibility.announce(context, msg);
      ScaffoldMessenger.maybeOf(context)
        ?..removeCurrentSnackBar()
        ..showSnackBar(SnackBar(content: Text(msg)));
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'manifest_export',
        stackTrace: st,
      );
      if (!mounted || _sessionEpoch != opEpoch) return;
      final formatted = S3nomiErrorFormatter.format(e, context.l10n);
      AppAccessibility.announce(context, formatted);
      ScaffoldMessenger.maybeOf(context)
        ?..removeCurrentSnackBar()
        ..showSnackBar(
          SnackBar(
            content: Text(formatted),
            backgroundColor: Colors.red.shade800,
          ),
        );
    } finally {
      if (mounted && _sessionEpoch == opEpoch) {
        setState(() {
          _isExportingManifest = false;
        });
      }
    }
  }

  Future<void> _handleSaveCustomOobBootstrapSeeds() async {
    final targetSession = widget.session;
    if (targetSession.isDisposed) return;
    final parsed = _customOobSeedsController.text
        .split(RegExp(r'[,;\r\n]+'))
        .map((line) => line.trim())
        .where((line) => line.isNotEmpty)
        .toList(growable: false);
    try {
      final saved = targetSession.setCustomOobBootstrapSeeds(seeds: parsed);
      await AppPersistenceService.instance.persistCustomOobBootstrapSeeds(
        saved,
      );
      if (!mounted || !identical(widget.session, targetSession)) return;
      _customOobSeedsController.text = saved.join('\n');
      final msg = context.l10n.customOobBootstrapSavedSnackbar(saved.length);
      AppAccessibility.announce(context, msg);
      ScaffoldMessenger.maybeOf(context)
        ?..removeCurrentSnackBar()
        ..showSnackBar(SnackBar(content: Text(msg)));
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'custom_oob_seeds',
        stackTrace: st,
      );
      if (!mounted) return;
      final formatted = S3nomiErrorFormatter.format(e, context.l10n);
      AppAccessibility.announce(context, formatted);
      ScaffoldMessenger.maybeOf(context)
        ?..removeCurrentSnackBar()
        ..showSnackBar(
          SnackBar(
            content: Text(formatted),
            backgroundColor: Colors.red.shade800,
          ),
        );
    }
  }

  Future<void> _handleClearCustomOobBootstrapSeeds() async {
    _customOobSeedsController.clear();
    await _handleSaveCustomOobBootstrapSeeds();
  }

  Future<void> _handleCheckForUpdates() async {
    final targetSession = widget.session;
    if (_isCheckingForUpdates ||
        _isInstallingApkUpdate ||
        targetSession.isDisposed) {
      return;
    }
    final opEpoch = _sessionEpoch;
    setState(() {
      _isCheckingForUpdates = true;
      _updateCheckError = null;
      _apkUpdateStatusMessage = null;
      _apkUpdateStatusIsError = false;
    });
    try {
      final overrideFn = SettingsView.debugCheckForUpdatesOverride;
      final UpdateCheckReport report;
      if (overrideFn != null) {
        report = await overrideFn(targetSession);
        await AppPersistenceService.instance.persistUpdaterMaxSeenSeq(
          seqOverride: report.latestMonotonicSeq,
        );
      } else {
        report = await targetSession.checkForUpdates();
        await AppPersistenceService.instance.persistUpdaterMaxSeenSeq();
      }
      if (!mounted ||
          _sessionEpoch != opEpoch ||
          !identical(widget.session, targetSession) ||
          targetSession.isDisposed) {
        return;
      }
      final refreshedAttestation = isRustFfiReady
          ? compiledReleaseAttestationInfo()
          : _releaseAttestationInfo;
      setState(() {
        _updateCheckReport = report;
        _releaseAttestationInfo = refreshedAttestation;
      });
      final l10n = context.l10n;
      final announcement = report.updateAvailable
          ? l10n.updateAvailableTitle(report.latestVersion)
          : l10n.updateUpToDateTitle(report.compiledVersion);
      AppAccessibility.announce(context, announcement);
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'update_check',
        stackTrace: st,
      );
      if (!mounted ||
          _sessionEpoch != opEpoch ||
          !identical(widget.session, targetSession)) {
        return;
      }
      final formatted = S3nomiErrorFormatter.format(e, context.l10n);
      setState(() {
        _updateCheckReport = null;
        _updateCheckError = formatted;
      });
      AppAccessibility.announce(context, formatted);
    } finally {
      if (mounted && _sessionEpoch == opEpoch) {
        setState(() {
          _isCheckingForUpdates = false;
        });
      }
    }
  }

  Future<void> _handleInstallVerifiedApkUpdate() async {
    final targetSession = widget.session;
    if (_isInstallingApkUpdate ||
        _isCheckingForUpdates ||
        targetSession.isDisposed) {
      return;
    }
    final opEpoch = _sessionEpoch;
    setState(() {
      _isInstallingApkUpdate = true;
      _apkUpdateStatusMessage = null;
      _apkUpdateStatusIsError = false;
    });

    int? keepaliveToken;
    try {
      var canInstall = await AndroidSafBridge.canRequestPackageInstalls();
      if (!mounted ||
          _sessionEpoch != opEpoch ||
          !identical(widget.session, targetSession) ||
          targetSession.isDisposed) {
        return;
      }
      if (!canInstall) {
        canInstall = await AndroidSafBridge.openManageUnknownAppSources();
        if (!mounted ||
            _sessionEpoch != opEpoch ||
            !identical(widget.session, targetSession) ||
            targetSession.isDisposed) {
          return;
        }
      }
      if (!canInstall) {
        final notice = context.l10n.apkUpdatePermissionRequiredNotice;
        setState(() {
          _apkUpdateStatusMessage = notice;
          _apkUpdateStatusIsError = false;
        });
        AppAccessibility.announce(context, notice);
        return;
      }

      final stagingDir = await AndroidSafBridge.getApkUpdateStagingDir();
      if (!mounted ||
          _sessionEpoch != opEpoch ||
          !identical(widget.session, targetSession) ||
          targetSession.isDisposed) {
        return;
      }
      if (stagingDir == null || stagingDir.trim().isEmpty) {
        throw PlatformException(
          code: 'staging_dir_unavailable',
          message: 'Android APK update staging directory is unavailable.',
        );
      }

      keepaliveToken = await AndroidSafBridge.beginBackgroundTransfer(
        reason: 's3nomi-apk-update',
      );
      if (!mounted ||
          _sessionEpoch != opEpoch ||
          !identical(widget.session, targetSession) ||
          targetSession.isDisposed) {
        return;
      }

      final overrideFn = SettingsView.debugDownloadAndStageApkOverride;
      final StagedApkUpdateReport staged;
      if (overrideFn != null) {
        staged = await overrideFn(targetSession, stagingDir.trim());
      } else {
        staged = await targetSession.downloadAndStageAndroidApkUpdate(
          stagingRoot: stagingDir.trim(),
        );
      }
      await AppPersistenceService.instance.persistUpdaterMaxSeenSeq(
        seqOverride: staged.monotonicSeq,
      );
      if (!mounted ||
          _sessionEpoch != opEpoch ||
          !identical(widget.session, targetSession) ||
          targetSession.isDisposed) {
        return;
      }

      await AndroidSafBridge.installVerifiedStagedApk(
        apkPath: staged.stagedApkPath,
        expectedSize: staged.apkSize.toInt(),
        expectedSha256Hex: staged.apkSha256Hex,
      );
      if (!mounted ||
          _sessionEpoch != opEpoch ||
          !identical(widget.session, targetSession) ||
          targetSession.isDisposed) {
        return;
      }

      final notice = context.l10n.apkUpdatePromptLaunchedNotice(staged.version);
      setState(() {
        _apkUpdateStatusMessage = notice;
        _apkUpdateStatusIsError = false;
      });
      AppAccessibility.announce(context, notice);
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'apk_update_install',
        stackTrace: st,
      );
      if (!mounted ||
          _sessionEpoch != opEpoch ||
          !identical(widget.session, targetSession) ||
          targetSession.isDisposed) {
        return;
      }
      final l10n = context.l10n;
      final String formatted;
      if (e is PlatformException) {
        final rawMsg = e.message?.trim() ?? '';
        final combined = rawMsg.isEmpty
            ? e.code
            : (rawMsg.contains(e.code) ? rawMsg : '${e.code}: $rawMsg');
        formatted = l10n.apkUpdateInstallFailedBanner(
          _redactApkInstallerDiagnostic(combined),
        );
      } else if (S3nomiErrorFormatter.codeOf(e) != null) {
        formatted = S3nomiErrorFormatter.format(
          e,
          l10n,
        ).replaceAll(_androidPrivatePathPattern, '<app-private-path>');
      } else {
        formatted = l10n.apkUpdateInstallFailedBanner(
          _redactApkInstallerDiagnostic(S3nomiErrorFormatter.cleanMessage(e)),
        );
      }
      setState(() {
        _apkUpdateStatusMessage = formatted;
        _apkUpdateStatusIsError = true;
      });
      AppAccessibility.announce(context, formatted);
    } finally {
      final tokenToRelease = keepaliveToken;
      keepaliveToken = null;
      if (tokenToRelease != null) {
        await AndroidSafBridge.endBackgroundTransfer(tokenToRelease);
      }
      if (mounted &&
          _sessionEpoch == opEpoch &&
          identical(widget.session, targetSession)) {
        setState(() {
          _isInstallingApkUpdate = false;
        });
      }
    }
  }

  Widget _buildCloseButton(BuildContext context, AppLocalizations l10n) {
    return Semantics(
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.closeSettingsSemantic,
      ),
      button: true,
      child: IconButton(
        key: AppKeys.closeSettingsButton,
        tooltip: l10n.closeSettingsSemantic,
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        icon: const Icon(Icons.close),
        onPressed: _handleClose,
      ),
    );
  }

  void _selectCategory(SettingsCategory category) {
    if (_selectedCategory == category) return;
    setState(() {
      _selectedCategory = category;
    });
    if (_bodyScrollController.hasClients) {
      _bodyScrollController.jumpTo(0);
    }
  }

  Widget _buildCategoryBar(
    BuildContext context,
    AppLocalizations l10n,
    ThemeData theme,
  ) {
    final categories =
        <({SettingsCategory category, Key key, IconData icon, String label})>[
          (
            category: SettingsCategory.appearance,
            key: AppKeys.settingsCategoryAppearance,
            icon: Icons.palette_outlined,
            label: l10n.settingsCategoryAppearance,
          ),
          (
            category: SettingsCategory.storage,
            key: AppKeys.settingsCategoryStorage,
            icon: Icons.storage_outlined,
            label: l10n.settingsCategoryStorage,
          ),
          (
            category: SettingsCategory.security,
            key: AppKeys.settingsCategorySecurity,
            icon: Icons.shield_outlined,
            label: l10n.settingsCategorySecurity,
          ),
          (
            category: SettingsCategory.recovery,
            key: AppKeys.settingsCategoryRecovery,
            icon: Icons.vpn_key_outlined,
            label: l10n.settingsCategoryRecovery,
          ),
          (
            category: SettingsCategory.diagnostics,
            key: AppKeys.settingsCategoryDiagnostics,
            icon: Icons.monitor_heart_outlined,
            label: l10n.settingsCategoryDiagnostics,
          ),
        ];

    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: [
        for (final item in categories)
          _buildCategoryChip(
            context: context,
            theme: theme,
            category: item.category,
            chipKey: item.key,
            icon: item.icon,
            label: item.label,
          ),
      ],
    );
  }

  Widget _buildCategoryChip({
    required BuildContext context,
    required ThemeData theme,
    required SettingsCategory category,
    required Key chipKey,
    required IconData icon,
    required String label,
  }) {
    final isSelected = _selectedCategory == category;
    final bgColor = isSelected
        ? theme.colorScheme.primaryContainer
        : theme.colorScheme.surfaceContainerLow;
    final fgColor = isSelected
        ? theme.colorScheme.onPrimaryContainer
        : theme.colorScheme.onSurfaceVariant;
    final borderColor = isSelected
        ? theme.colorScheme.primary
        : theme.colorScheme.outlineVariant;

    return Semantics(
      button: true,
      selected: isSelected,
      attributedLabel: AppAccessibility.attributed(context, label),
      child: Material(
        color: bgColor,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(20),
          side: BorderSide(color: borderColor, width: isSelected ? 1.5 : 1),
        ),
        child: InkWell(
          key: chipKey,
          borderRadius: BorderRadius.circular(20),
          onTap: () => _selectCategory(category),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 48),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Icon(icon, size: 18, color: fgColor),
                  const SizedBox(width: 6),
                  Flexible(
                    child: Text(
                      label,
                      style: theme.textTheme.labelLarge?.copyWith(
                        color: fgColor,
                        fontWeight: isSelected
                            ? FontWeight.bold
                            : FontWeight.w500,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildVaultSecuritySection({SettingsCategory? categoryFilter}) {
    return SettingsVaultSecuritySection(
      session: widget.session,
      currentFastMode: _currentFastMode,
      sharesEligible:
          !widget.session.isDisposed &&
          !widget.session.isOobRecoveryOnly() &&
          widget.session.isSharesEligible(),
      shareableUploadPreference: _shareableUploadPreference,
      onShareableUploadPreferenceChanged: (pref) =>
          unawaited(_selectShareableUploadPreference(pref)),
      allowEnterpriseOsRoots: _allowEnterpriseOsRoots,
      privacyProxyRead: _privacyProxyRead,
      latestCommitDisposition: widget.session.isDisposed
          ? null
          : widget.session.latestCommitVerificationDisposition(),
      bucketVersioningMode: _bucketVersioningMode,
      isBucketVersioningEnabled:
          !widget.session.isDisposed &&
          widget.session.isGatewaySessionActive() &&
          !widget.session.isOobRecoveryOnly() &&
          widget.session.currentBucket().trim().isNotEmpty,
      isUpdatingBucketVersioning: _isUpdatingBucketVersioning,
      hasVaultKey: !widget.session.isDisposed && widget.session.hasVaultKey(),
      canExportSealedManifest:
          !widget.session.isDisposed &&
          widget.session.hasVaultKey() &&
          (widget.session.isGatewaySessionActive() ||
              widget.session.isOobRecoveryOnly()),
      canExportNdjsonManifest:
          !widget.session.isDisposed &&
          (widget.session.isGatewaySessionActive() ||
              widget.session.isOobRecoveryOnly()),
      isExportingManifest: _isExportingManifest,
      customBootstrapController: _customOobSeedsController,
      onFastModeChanged: _toggleFastMode,
      onAllowEnterpriseOsRootsChanged: _toggleAllowEnterpriseOsRoots,
      onPrivacyProxyReadChanged: _togglePrivacyProxyRead,
      objectPathEncryptionMode: _objectPathEncryptionMode,
      onObjectPathEncryptionModeChanged: _selectObjectPathEncryptionMode,
      visualVaultFingerprint: _safeVisualVaultFingerprint(widget.session),
      onBucketVersioningModeChanged: (mode) =>
          unawaited(_selectBucketVersioningMode(mode)),
      onLockVault: _handleSettingsLockVault,
      onForgetCredentials: _handleSettingsForgetCredentials,
      onExportSealedManifest: () => unawaited(
        _handleExportRecoveryManifest(RecoveryManifestExportFormat.sealedV3),
      ),
      onExportNdjsonManifest: () => unawaited(
        _handleExportRecoveryManifest(RecoveryManifestExportFormat.plainNdjson),
      ),
      onSaveCustomBootstrapSeeds: () =>
          unawaited(_handleSaveCustomOobBootstrapSeeds()),
      onClearCustomBootstrapSeeds: () =>
          unawaited(_handleClearCustomOobBootstrapSeeds()),
      releaseAttestationInfo: _releaseAttestationInfo,
      updateCheckReport: _updateCheckReport,
      updateCheckError: _updateCheckError,
      isCheckingForUpdates: _isCheckingForUpdates,
      onCheckForUpdates: () => unawaited(_handleCheckForUpdates()),
      onInstallVerifiedApkUpdate: () =>
          unawaited(_handleInstallVerifiedApkUpdate()),
      isInstallingApkUpdate: _isInstallingApkUpdate,
      apkUpdateStatusMessage: _apkUpdateStatusMessage,
      apkUpdateStatusIsError: _apkUpdateStatusIsError,
      categoryFilter: categoryFilter,
    );
  }

  Widget _buildCategoryContent({
    required BuildContext context,
    required AppLocalizations l10n,
    required ThemeData theme,
    required AppDesignSystem active,
  }) {
    switch (_selectedCategory) {
      case SettingsCategory.appearance:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              decoration: BoxDecoration(
                color: theme.colorScheme.primaryContainer.withAlpha(80),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: theme.colorScheme.primary),
              ),
              child: Text(
                l10n.detectedPlatformBanner(
                  defaultTargetPlatform.name,
                  active.name.toUpperCase(),
                ),
                style: theme.textTheme.bodySmall?.copyWith(
                  fontWeight: FontWeight.bold,
                  color: theme.colorScheme.primary,
                ),
              ),
            ),
            const SizedBox(height: 16),
            SettingsAppearanceSection(
              currentThemeMode: _currentThemeMode,
              currentColorPreset: _currentColorPreset,
              currentLayoutPref: _currentLayoutPref,
              currentDesignSystem: _currentPref,
              currentLanguagePref: _currentLanguagePref,
              onThemeModeSelected: _selectThemeMode,
              onColorPresetSelected: _selectColorPreset,
              onLayoutPrefSelected: _selectLayoutPref,
              onDesignSystemSelected: _selectSystem,
              onLanguageSelected: _selectLanguage,
            ),
          ],
        );
      case SettingsCategory.storage:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            SettingsQuotaCard(
              session: widget.session,
              activeDesignSystem: active,
              skipInitialMountRefresh: true,
              parentSyncedUtcMonthKey: _syncedUtcMonthKey,
            ),
            const SizedBox(height: 24),
            _buildVaultSecuritySection(
              categoryFilter: SettingsCategory.storage,
            ),
          ],
        );
      case SettingsCategory.security:
        return _buildVaultSecuritySection(
          categoryFilter: SettingsCategory.security,
        );
      case SettingsCategory.recovery:
        return _buildVaultSecuritySection(
          categoryFilter: SettingsCategory.recovery,
        );
      case SettingsCategory.diagnostics:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            _buildVaultSecuritySection(
              categoryFilter: SettingsCategory.diagnostics,
            ),
            const SizedBox(height: 24),
            SettingsDiagnosticsCard(session: widget.session),
          ],
        );
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final currentBucket = widget.session.isDisposed
        ? ''
        : widget.session.currentBucket().trim();
    if (currentBucket != _trackedBucket) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted || widget.session.isDisposed) return;
        final latestBucket = widget.session.currentBucket().trim();
        if (_trackedBucket != latestBucket) {
          setState(() {
            _trackedBucket = latestBucket;
            _sessionEpoch++;
            _bucketVersioningMode = BucketVersioningMode.unversioned;
            _isUpdatingBucketVersioning = false;
          });
          unawaited(_refreshGatewayTelemetry());
        }
      });
    }
    final active = widget.session.activeDesignSystem(
      osName: defaultTargetPlatform.name,
    );
    final theme = Theme.of(context);

    return Material(
      color: theme.scaffoldBackgroundColor,
      child: SafeArea(
        child: SingleChildScrollView(
          controller: _bodyScrollController,
          padding: const EdgeInsets.all(20.0),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (widget.showHeader) ...[
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Expanded(
                      child: Semantics(
                        header: true,
                        child: Text(
                          l10n.settingsAndAppearanceTitle,
                          style: theme.textTheme.headlineSmall?.copyWith(
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                      ),
                    ),
                    if (widget.onClose != null)
                      _buildCloseButton(context, l10n),
                  ],
                ),
                const SizedBox(height: 8),
              ] else if (widget.onClose != null) ...[
                Align(
                  alignment: AlignmentDirectional.centerEnd,
                  child: _buildCloseButton(context, l10n),
                ),
              ],
              Text(
                l10n.settingsSubtitle,
                style: theme.textTheme.bodyMedium?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              ),
              const SizedBox(height: 12),
              _buildCategoryBar(context, l10n, theme),
              const SizedBox(height: 12),
              const Divider(height: 1),
              const SizedBox(height: 16),
              KeyedSubtree(
                key: AppKeys.settingsCategoryContent(_selectedCategory),
                child: _buildCategoryContent(
                  context: context,
                  l10n: l10n,
                  theme: theme,
                  active: active,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
