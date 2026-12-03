import 'dart:async';

import 'package:flutter/foundation.dart' show defaultTargetPlatform;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/app_persistence.dart';
import '../../utils/platform_io.dart';
import '../connection/vault_session_actions.dart';
import 'appearance_section.dart';
import 'diagnostics_card.dart';
import 'quota_card.dart';
import 'vault_security_section.dart';

class SettingsView extends StatefulWidget {
  final S3NomiSession session;
  final bool showHeader;
  final VoidCallback? onThemeChanged;
  final VoidCallback? onVaultLocked;
  final VoidCallback? onClose;
  final FocusNode? returnFocusNode;

  const SettingsView({
    super.key,
    required this.session,
    this.showHeader = true,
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
  int _sessionEpoch = 0;
  int? _syncedUtcMonthKey;
  bool _isSecurityActionInFlight = false;
  FocusNode? _previousFocusNode;

  @override
  void initState() {
    super.initState();
    _previousFocusNode =
        widget.returnFocusNode ?? FocusManager.instance.primaryFocus;
    _syncFromSession();
    unawaited(_refreshGatewayTelemetry());
  }

  void _syncFromSession() {
    _currentPref = widget.session.getDesignSystem();
    _currentThemeMode = widget.session.getThemeMode();
    _currentColorPreset = widget.session.getColorPreset();
    _currentLayoutPref = widget.session.getScreenLayoutPreference();
    _currentLanguagePref = widget.session.getLanguagePreference();
    _currentFastMode = widget.session.isFastMode();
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
    }
  }

  Future<void> _refreshGatewayTelemetry() async {
    try {
      final targetSession = widget.session;
      final opEpoch = _sessionEpoch;
      if (targetSession.isDisposed || !targetSession.isGatewaySessionActive()) {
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
      final snapshot = await targetSession.fetchGatewayMetadata();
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
      targetSession.applyGatewaySnapshot(snapshot: snapshot);
      final nowUtc = DateTime.now().toUtc();
      setState(() {
        _syncedUtcMonthKey = nowUtc.year * 12 + nowUtc.month;
      });
    } catch (_) {
      // Telemetry refresh in settings is best-effort; retain cached quota on failure.
    }
  }

  void _handleClose() {
    widget.onClose?.call();
    AppAccessibility.restoreFocus(widget.returnFocusNode, _previousFocusNode);
  }

  @override
  void dispose() {
    final returnNode = widget.returnFocusNode;
    final prevNode = _previousFocusNode;
    super.dispose();
    AppAccessibility.restoreFocus(returnNode, prevNode);
  }

  void _selectSystem(AppDesignSystem system) {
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
        onAfterPersistence: () => setState(() {}),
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
        onAfterPersistence: () => setState(() {}),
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

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final active = widget.session.activeDesignSystem(
      osName: defaultTargetPlatform.name,
    );
    final theme = Theme.of(context);

    return Material(
      color: theme.scaffoldBackgroundColor,
      child: SafeArea(
        child: SingleChildScrollView(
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
              const SizedBox(height: 8),
              Container(
                padding: const EdgeInsets.symmetric(
                  horizontal: 12,
                  vertical: 8,
                ),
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
              SettingsQuotaCard(
                session: widget.session,
                activeDesignSystem: active,
                skipInitialMountRefresh: true,
                parentSyncedUtcMonthKey: _syncedUtcMonthKey,
              ),
              const SizedBox(height: 24),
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
              const SizedBox(height: 24),
              SettingsVaultSecuritySection(
                currentFastMode: _currentFastMode,
                hasVaultKey:
                    !widget.session.isDisposed && widget.session.hasVaultKey(),
                onFastModeChanged: _toggleFastMode,
                onLockVault: _handleSettingsLockVault,
                onForgetCredentials: _handleSettingsForgetCredentials,
              ),
              const SizedBox(height: 24),
              const SettingsDiagnosticsCard(),
            ],
          ),
        ),
      ),
    );
  }
}
