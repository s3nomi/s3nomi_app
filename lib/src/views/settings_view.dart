import 'dart:async';
import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/app_persistence.dart';
import '../utils/diagnostic_logger.dart';
import '../utils/theme_colors.dart';
import '../constants/widget_keys.dart';
import '../widgets/adaptive/adaptive_context.dart';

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
  late bool _currentFastMode;
  FocusNode? _previousFocusNode;

  @override
  void initState() {
    super.initState();
    _previousFocusNode = widget.returnFocusNode ?? FocusManager.instance.primaryFocus;
    _currentPref = widget.session.getDesignSystem();
    _currentThemeMode = widget.session.getThemeMode();
    _currentColorPreset = widget.session.getColorPreset();
    _currentLayoutPref = widget.session.getScreenLayoutPreference();
    _currentFastMode = widget.session.isFastMode();
    AppDiagnosticLogger.instance.addListener(_onDiagnosticsChanged);
    unawaited(_refreshGatewayTelemetry());
  }

  void _onDiagnosticsChanged() {
    if (mounted) {
      setState(() {});
    }
  }

  @override
  void didUpdateWidget(SettingsView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.session != oldWidget.session) {
      _currentPref = widget.session.getDesignSystem();
      _currentThemeMode = widget.session.getThemeMode();
      _currentColorPreset = widget.session.getColorPreset();
      _currentLayoutPref = widget.session.getScreenLayoutPreference();
      _currentFastMode = widget.session.isFastMode();
      unawaited(_refreshGatewayTelemetry());
    } else {
      final latestFast = widget.session.isFastMode();
      if (_currentFastMode != latestFast) {
        _currentFastMode = latestFast;
      }
    }
  }

  Future<void> _refreshGatewayTelemetry() async {
    try {
      final targetSession = widget.session;
      if (!targetSession.isGatewaySessionActive()) {
        return;
      }
      final cfg = targetSession.getConfig();
      if (cfg.endpoint.trim().isEmpty ||
          cfg.accessKey.trim().isEmpty ||
          cfg.secretKey.trim().isEmpty) {
        return;
      }
      final snapshot = await targetSession.fetchGatewayMetadata();
      if (!mounted || !identical(widget.session, targetSession)) return;
      targetSession.applyGatewaySnapshot(snapshot: snapshot);
      setState(() {});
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
    AppDiagnosticLogger.instance.removeListener(_onDiagnosticsChanged);
    final returnNode = widget.returnFocusNode;
    final prevNode = _previousFocusNode;
    super.dispose();
    AppAccessibility.restoreFocus(returnNode, prevNode);
  }

  String _localizedDesignSystemLabel(AppLocalizations l10n, AppDesignSystem system) {
    switch (system) {
      case AppDesignSystem.auto:
        return l10n.designSystemAutoTitle;
      case AppDesignSystem.material:
        return l10n.designSystemMaterialTitle;
      case AppDesignSystem.cupertino:
        return l10n.designSystemCupertinoTitle;
      case AppDesignSystem.fluent:
        return l10n.designSystemFluentTitle;
    }
  }

  String _localizedThemeModeLabel(AppLocalizations l10n, AppThemeMode mode) {
    switch (mode) {
      case AppThemeMode.system:
        return l10n.themeModeSystem;
      case AppThemeMode.light:
        return l10n.themeModeLight;
      case AppThemeMode.dark:
        return l10n.themeModeDark;
    }
  }

  String _localizedLayoutPrefLabel(AppLocalizations l10n, AppScreenLayoutPreference pref) {
    switch (pref) {
      case AppScreenLayoutPreference.auto:
        return l10n.layoutPrefAutoTitle;
      case AppScreenLayoutPreference.compactMobile:
        return l10n.layoutPrefCompactTitle;
      case AppScreenLayoutPreference.desktopTablet:
        return l10n.layoutPrefDesktopTitle;
    }
  }

  void _selectSystem(AppDesignSystem system) {
    final l10n = context.l10n;
    setState(() {
      _currentPref = system;
    });
    widget.session.setDesignSystem(system: system);
    unawaited(
      AppPersistenceService.instance.persistUiPreferencesFromSession(widget.session),
    );
    final active = widget.session.activeDesignSystem(osName: defaultTargetPlatform.name);
    AppAccessibility.announce(
      context,
      l10n.switchedDesignSystemAnnouncement(
        _localizedDesignSystemLabel(l10n, system),
        _localizedDesignSystemLabel(l10n, active),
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
      AppPersistenceService.instance.persistUiPreferencesFromSession(widget.session),
    );
    AppAccessibility.announce(
      context,
      l10n.themeModeChangedAnnouncement(_localizedThemeModeLabel(l10n, mode)),
    );
    widget.onThemeChanged?.call();
  }

  String _localizedPresetName(AppLocalizations l10n, ColorPresetDetails preset) {
    switch (preset.preset) {
      case AppColorPreset.oceanBlue:
        return l10n.presetOceanBlueName;
      case AppColorPreset.forestEmerald:
        return l10n.presetForestEmeraldName;
      case AppColorPreset.nordicSlate:
        return l10n.presetNordicSlateName;
      case AppColorPreset.sunsetAmber:
        return l10n.presetSunsetAmberName;
      case AppColorPreset.royalPurple:
        return l10n.presetRoyalPurpleName;
      case AppColorPreset.highContrastMono:
        return l10n.presetHighContrastMonoName;
    }
  }

  String _localizedPresetDescription(AppLocalizations l10n, ColorPresetDetails preset) {
    switch (preset.preset) {
      case AppColorPreset.oceanBlue:
        return l10n.presetOceanBlueDesc;
      case AppColorPreset.forestEmerald:
        return l10n.presetForestEmeraldDesc;
      case AppColorPreset.nordicSlate:
        return l10n.presetNordicSlateDesc;
      case AppColorPreset.sunsetAmber:
        return l10n.presetSunsetAmberDesc;
      case AppColorPreset.royalPurple:
        return l10n.presetRoyalPurpleDesc;
      case AppColorPreset.highContrastMono:
        return l10n.presetHighContrastMonoDesc;
    }
  }

  void _selectColorPreset(AppColorPreset preset) {
    final l10n = context.l10n;
    setState(() {
      _currentColorPreset = preset;
    });
    widget.session.setColorPreset(preset: preset);
    unawaited(
      AppPersistenceService.instance.persistUiPreferencesFromSession(widget.session),
    );
    final details = getPresetDetails(preset: preset);
    AppAccessibility.announce(
      context,
      l10n.appliedPresetThemeAnnouncement(_localizedPresetName(l10n, details), details.wcagRating),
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
      AppPersistenceService.instance.persistUiPreferencesFromSession(widget.session),
    );
    AppAccessibility.announce(
      context,
      l10n.screenLayoutUpdatedAnnouncement(_localizedLayoutPrefLabel(l10n, pref)),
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
      AppPersistenceService.instance.persistUiPreferencesFromSession(widget.session),
    );
    AppAccessibility.announce(
      context,
      enabled ? l10n.fastModeEnabledAnnouncement : l10n.syncModeEnabledAnnouncement,
    );
    widget.onThemeChanged?.call();
  }

  Future<void> _handleSettingsLockVault() async {
    await AppPersistenceService.instance.lockVault(widget.session);
    if (!mounted) return;
    final msg = context.l10n.vaultLockedAnnouncement;
    AppAccessibility.announce(context, msg);
    widget.onVaultLocked?.call();
    widget.onThemeChanged?.call();
    _handleClose();
  }

  Future<void> _handleSettingsForgetCredentials() async {
    await AppPersistenceService.instance.forgetAllCredentials(widget.session);
    if (!mounted) return;
    final msg = context.l10n.credentialsForgottenAnnouncement;
    AppAccessibility.announce(context, msg);
    widget.onVaultLocked?.call();
    widget.onThemeChanged?.call();
    _handleClose();
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final active = widget.session.activeDesignSystem(osName: defaultTargetPlatform.name);
    final theme = Theme.of(context);
    final allPresets = getAllPresetDetails();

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
                      Semantics(
                        label: l10n.closeSettingsSemantic,
                        button: true,
                        child: IconButton(
                          key: AppKeys.closeSettingsButton,
                          tooltip: l10n.closeSettingsSemantic,
                          constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                          icon: const Icon(Icons.close),
                          onPressed: _handleClose,
                        ),
                      ),
                  ],
                ),
                const SizedBox(height: 8),
              ] else if (widget.onClose != null) ...[
                Align(
                  alignment: Alignment.centerRight,
                  child: Semantics(
                    label: l10n.closeSettingsSemantic,
                    button: true,
                    child: IconButton(
                      key: AppKeys.closeSettingsButton,
                      tooltip: l10n.closeSettingsSemantic,
                      constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                      icon: const Icon(Icons.close),
                      onPressed: _handleClose,
                    ),
                  ),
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
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                decoration: BoxDecoration(
                  color: theme.colorScheme.primaryContainer.withAlpha(80),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: theme.colorScheme.primary),
                ),
                child: Text(
                  l10n.detectedPlatformBanner(defaultTargetPlatform.name, active.name.toUpperCase()),
                  style: theme.textTheme.bodySmall?.copyWith(
                    fontWeight: FontWeight.bold,
                    color: theme.colorScheme.primary,
                  ),
                ),
              ),
              const SizedBox(height: 16),

              // TENANT STORAGE QUOTA SECTION
              _buildQuotaCard(theme, active),
              const SizedBox(height: 24),

              // THEME MODE SECTION
              Semantics(
                header: true,
                child: Text(
                  l10n.themeBrightnessModeTitle,
                  style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.bold),
                ),
              ),
              const SizedBox(height: 8),
              LayoutBuilder(
                builder: (modeCtx, modeConstraints) {
                  final textScaled = MediaQuery.textScalerOf(modeCtx).scale(14.0);
                  final stackCompact =
                      modeConstraints.maxWidth < 420.0 || textScaled > 20.0;
                  if (stackCompact) {
                    return Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        _buildThemeModeOption(
                          key: AppKeys.themeModeSystem,
                          mode: AppThemeMode.system,
                          label: l10n.themeModeSystem,
                          icon: Icons.brightness_auto,
                        ),
                        const SizedBox(height: 8),
                        _buildThemeModeOption(
                          key: AppKeys.themeModeLight,
                          mode: AppThemeMode.light,
                          label: l10n.themeModeLight,
                          icon: Icons.light_mode,
                        ),
                        const SizedBox(height: 8),
                        _buildThemeModeOption(
                          key: AppKeys.themeModeDark,
                          mode: AppThemeMode.dark,
                          label: l10n.themeModeDark,
                          icon: Icons.dark_mode,
                        ),
                      ],
                    );
                  }
                  return Row(
                    children: [
                      Expanded(
                        child: _buildThemeModeOption(
                          key: AppKeys.themeModeSystem,
                          mode: AppThemeMode.system,
                          label: l10n.themeModeSystem,
                          icon: Icons.brightness_auto,
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: _buildThemeModeOption(
                          key: AppKeys.themeModeLight,
                          mode: AppThemeMode.light,
                          label: l10n.themeModeLight,
                          icon: Icons.light_mode,
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: _buildThemeModeOption(
                          key: AppKeys.themeModeDark,
                          mode: AppThemeMode.dark,
                          label: l10n.themeModeDark,
                          icon: Icons.dark_mode,
                        ),
                      ),
                    ],
                  );
                },
              ),
              const SizedBox(height: 24),

              // COLOR PRESETS SECTION
              Semantics(
                header: true,
                child: Text(
                  l10n.accessibleColorPresetsTitle,
                  style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.bold),
                ),
              ),
              const SizedBox(height: 8),
              RadioGroup<AppColorPreset>(
                groupValue: _currentColorPreset,
                onChanged: (val) {
                  if (val != null) _selectColorPreset(val);
                },
                child: Column(
                  children: allPresets.map((preset) => _buildPresetTile(preset, theme)).toList(),
                ),
              ),
              const SizedBox(height: 24),

              // SCREEN LAYOUT PREFERENCE SECTION
              Semantics(
                header: true,
                child: Text(
                  l10n.screenLayoutModeTitle,
                  style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.bold),
                ),
              ),
              const SizedBox(height: 8),
              RadioGroup<AppScreenLayoutPreference>(
                groupValue: _currentLayoutPref,
                onChanged: (val) {
                  if (val != null) _selectLayoutPref(val);
                },
                child: Column(
                  children: [
                    _buildLayoutPrefOption(
                      key: AppKeys.layoutPrefAuto,
                      pref: AppScreenLayoutPreference.auto,
                      title: l10n.layoutPrefAutoTitle,
                      subtitle: l10n.layoutPrefAutoSubtitle,
                      icon: Icons.auto_awesome,
                    ),
                    _buildLayoutPrefOption(
                      key: AppKeys.layoutPrefDesktop,
                      pref: AppScreenLayoutPreference.desktopTablet,
                      title: l10n.layoutPrefDesktopTitle,
                      subtitle: l10n.layoutPrefDesktopSubtitle,
                      icon: Icons.desktop_windows,
                    ),
                    _buildLayoutPrefOption(
                      key: AppKeys.layoutPrefCompact,
                      pref: AppScreenLayoutPreference.compactMobile,
                      title: l10n.layoutPrefCompactTitle,
                      subtitle: l10n.layoutPrefCompactSubtitle,
                      icon: Icons.phone_android,
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 24),

              // DESIGN SYSTEM SECTION
              Semantics(
                header: true,
                child: Text(
                  l10n.designSystemShellTitle,
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ),
              const SizedBox(height: 12),
              RadioGroup<AppDesignSystem>(
                groupValue: _currentPref,
                onChanged: (val) {
                  if (val != null) _selectSystem(val);
                },
                child: Column(
                  children: [
                    _buildOption(
                      key: AppKeys.designSystemAuto,
                      system: AppDesignSystem.auto,
                      title: l10n.designSystemAutoTitle,
                      subtitle: l10n.designSystemAutoSubtitle(
                        defaultTargetPlatform.name,
                        resolveDesignSystem(preference: AppDesignSystem.auto, osName: defaultTargetPlatform.name).name,
                      ),
                      icon: Icons.brightness_auto,
                    ),
                    _buildOption(
                      key: AppKeys.designSystemMaterial,
                      system: AppDesignSystem.material,
                      title: l10n.designSystemMaterialTitle,
                      subtitle: l10n.designSystemMaterialSubtitle,
                      icon: Icons.android,
                    ),
                    _buildOption(
                      key: AppKeys.designSystemCupertino,
                      system: AppDesignSystem.cupertino,
                      title: l10n.designSystemCupertinoTitle,
                      subtitle: l10n.designSystemCupertinoSubtitle,
                      icon: Icons.apple,
                    ),
                    _buildOption(
                      key: AppKeys.designSystemFluent,
                      system: AppDesignSystem.fluent,
                      title: l10n.designSystemFluentTitle,
                      subtitle: l10n.designSystemFluentSubtitle,
                      icon: Icons.window,
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 24),

              // UPLOAD DURABILITY & VAULT SECURITY SECTION
              Semantics(
                header: true,
                child: Text(
                  l10n.defaultUploadDurabilityTitle,
                  style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.bold),
                ),
              ),
              const SizedBox(height: 8),
              Card(
                elevation: 0,
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(12),
                  side: BorderSide(color: theme.colorScheme.outlineVariant),
                ),
                child: SwitchListTile.adaptive(
                  key: AppKeys.settingsFastModeToggle,
                  title: Text(
                    _currentFastMode ? l10n.fastModeLabel : l10n.syncModeLabel,
                    style: theme.textTheme.titleSmall?.copyWith(fontWeight: FontWeight.bold),
                  ),
                  subtitle: Text(
                    l10n.defaultUploadDurabilitySubtitle,
                    style: theme.textTheme.bodySmall,
                  ),
                  value: _currentFastMode,
                  onChanged: _toggleFastMode,
                ),
              ),
              const SizedBox(height: 24),

              Semantics(
                header: true,
                child: Text(
                  l10n.credentialPersistenceSectionTitle,
                  style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.bold),
                ),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 10,
                runSpacing: 10,
                children: [
                  Semantics(
                    button: true,
                    label: l10n.lockVaultSemantic,
                    child: OutlinedButton(
                      key: AppKeys.btnSettingsLockVault,
                      style: OutlinedButton.styleFrom(
                        minimumSize: const Size(140, 48),
                      ),
                      onPressed: widget.session.hasVaultKey() ? _handleSettingsLockVault : null,
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Icon(Icons.lock_clock_outlined, size: 18),
                          const SizedBox(width: 8),
                          Flexible(child: Text(l10n.lockVaultButton)),
                        ],
                      ),
                    ),
                  ),
                  Semantics(
                    button: true,
                    label: l10n.forgetCredentialsSemantic,
                    child: OutlinedButton(
                      key: AppKeys.btnSettingsForgetCredentials,
                      style: OutlinedButton.styleFrom(
                        minimumSize: const Size(160, 48),
                        foregroundColor: theme.colorScheme.error,
                      ),
                      onPressed: _handleSettingsForgetCredentials,
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Icon(Icons.delete_forever_outlined, size: 18),
                          const SizedBox(width: 8),
                          Flexible(child: Text(l10n.forgetCredentialsButton)),
                        ],
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 24),

              // LOCAL DIAGNOSTIC LOG VIEWER (ZERO-TELEMETRY)
              _buildDiagnosticsSection(theme),
            ],
          ),
        ),
      ),
    );
  }

  Future<void> _handleCopyDiagnostics() async {
    final l10n = context.l10n;
    final report = AppDiagnosticLogger.instance.exportReport(
      platform: defaultTargetPlatform.name,
    );
    await Clipboard.setData(ClipboardData(text: report));
    if (!mounted) return;
    AppAccessibility.announce(context, l10n.diagnosticReportCopiedAnnouncement);
    ScaffoldMessenger.maybeOf(context)?.showSnackBar(
      SnackBar(
        key: AppKeys.snackbarDiagnosticsCopied,
        content: Text(l10n.diagnosticReportCopiedSnackbar),
        duration: const Duration(seconds: 3),
      ),
    );
  }

  void _handleClearDiagnostics() {
    final l10n = context.l10n;
    AppDiagnosticLogger.instance.clear();
    AppAccessibility.announce(context, l10n.diagnosticLogsClearedAnnouncement);
    if (mounted) {
      setState(() {});
    }
  }

  Widget _buildDiagnosticsSection(ThemeData theme) {
    final l10n = context.l10n;
    final entries = AppDiagnosticLogger.instance.listEntries();
    final previewEntries = entries.take(20).toList(growable: false);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Semantics(
          header: true,
          child: Text(
            l10n.diagnosticsSectionTitle,
            style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.bold),
          ),
        ),
        const SizedBox(height: 4),
        Text(
          l10n.diagnosticsSectionSubtitle,
          style: theme.textTheme.bodySmall?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 8),
        Card(
          key: AppKeys.cardDiagnosticLogs,
          elevation: 0,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(12),
            side: BorderSide(color: theme.colorScheme.outlineVariant),
          ),
          child: Padding(
            padding: const EdgeInsets.all(14.0),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    Icon(
                      Icons.bug_report_outlined,
                      size: 20,
                      color: theme.colorScheme.primary,
                    ),
                    Text(
                      l10n.diagnosticsCountBadge(entries.length),
                      key: AppKeys.textDiagnosticLogCount,
                      style: theme.textTheme.labelLarge?.copyWith(
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                if (previewEntries.isEmpty)
                  Text(
                    l10n.diagnosticsEmptyMessage,
                    key: AppKeys.textDiagnosticsEmpty,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  )
                else
                  ConstrainedBox(
                    constraints: const BoxConstraints(maxHeight: 220),
                    child: SingleChildScrollView(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          for (var i = 0; i < previewEntries.length; i++)
                            Padding(
                              padding: EdgeInsets.only(
                                bottom: i + 1 < previewEntries.length ? 8.0 : 0.0,
                              ),
                              child: Semantics(
                                container: true,
                                key: AppKeys.diagnosticLogEntry(i),
                                label: l10n.diagnosticEntrySemantic(
                                  '${previewEntries[i].id}',
                                  previewEntries[i].source,
                                  previewEntries[i].timestampUtc,
                                  previewEntries[i].summary,
                                ),
                                child: Container(
                                  width: double.infinity,
                                  padding: const EdgeInsets.all(10.0),
                                  decoration: BoxDecoration(
                                    color: theme.colorScheme.surfaceContainerHighest
                                        .withAlpha(110),
                                    borderRadius: BorderRadius.circular(8),
                                    border: Border.all(
                                      color: theme.colorScheme.outlineVariant,
                                    ),
                                  ),
                                  child: Column(
                                    crossAxisAlignment: CrossAxisAlignment.start,
                                    children: [
                                      Text(
                                        '[#${previewEntries[i].id} • ${previewEntries[i].source}] ${previewEntries[i].timestampUtc}',
                                        style: theme.textTheme.labelSmall?.copyWith(
                                          fontWeight: FontWeight.bold,
                                          color: theme.colorScheme.primary,
                                        ),
                                      ),
                                      const SizedBox(height: 4),
                                      Text(
                                        previewEntries[i].summary,
                                        style: theme.textTheme.bodySmall,
                                        maxLines: 4,
                                        overflow: TextOverflow.ellipsis,
                                      ),
                                    ],
                                  ),
                                ),
                              ),
                            ),
                        ],
                      ),
                    ),
                  ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 10,
                  runSpacing: 10,
                  children: [
                    Semantics(
                      button: true,
                      label: l10n.copyDiagnosticReportSemantic,
                      child: OutlinedButton(
                        key: AppKeys.btnCopyDiagnosticLogs,
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(140, 48),
                        ),
                        onPressed: _handleCopyDiagnostics,
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            const Icon(Icons.copy_outlined, size: 18),
                            const SizedBox(width: 8),
                            Flexible(
                              child: Text(l10n.copyDiagnosticReportButton),
                            ),
                          ],
                        ),
                      ),
                    ),
                    Semantics(
                      button: true,
                      label: l10n.clearDiagnosticLogsSemantic,
                      child: OutlinedButton(
                        key: AppKeys.btnClearDiagnosticLogs,
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(120, 48),
                        ),
                        onPressed: entries.isNotEmpty ? _handleClearDiagnostics : null,
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            const Icon(Icons.cleaning_services_outlined, size: 18),
                            const SizedBox(width: 8),
                            Flexible(
                              child: Text(l10n.clearDiagnosticLogsButton),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildThemeModeOption({
    required Key key,
    required AppThemeMode mode,
    required String label,
    required IconData icon,
  }) {
    final l10n = context.l10n;
    final isSelected = _currentThemeMode == mode;
    final theme = Theme.of(context);

    return Semantics(
      key: key,
      button: true,
      selected: isSelected,
      label: l10n.themeModeOptionSemantic(
        label,
        isSelected ? l10n.selectedState : l10n.notSelectedState,
      ),
      child: OutlinedButton(
        style: OutlinedButton.styleFrom(
          minimumSize: const Size(48, 54),
          backgroundColor: isSelected ? theme.colorScheme.primaryContainer : null,
          side: BorderSide(
            color: isSelected ? theme.colorScheme.primary : theme.colorScheme.outlineVariant,
            width: isSelected ? 2 : 1,
          ),
        ),
        onPressed: () => _selectThemeMode(mode),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(
              icon,
              size: 20,
              color: isSelected ? theme.colorScheme.primary : theme.colorScheme.onSurface,
            ),
            const SizedBox(height: 4),
            Text(
              label,
              style: TextStyle(
                fontSize: 12,
                fontWeight: isSelected ? FontWeight.bold : FontWeight.normal,
                color: isSelected ? theme.colorScheme.onPrimaryContainer : theme.colorScheme.onSurface,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildPresetTile(ColorPresetDetails preset, ThemeData theme) {
    final l10n = context.l10n;
    final isSelected = _currentColorPreset == preset.preset;
    final primaryColor = ThemeColors.parseHex(preset.primaryHexLight);
    final presetName = _localizedPresetName(l10n, preset);
    final presetDesc = _localizedPresetDescription(l10n, preset);
    final wcagFg = theme.brightness == Brightness.dark
        ? Colors.greenAccent.shade200
        : Colors.green.shade900;

    return Semantics(
      key: AppKeys.colorPreset(preset.preset.name),
      button: true,
      selected: isSelected,
      label: l10n.presetOptionSemantic(
        presetName,
        presetDesc,
        preset.wcagRating,
        isSelected ? l10n.selectedState : l10n.notSelectedState,
      ),
      child: Card(
        elevation: isSelected ? 2 : 0,
        color: isSelected ? theme.colorScheme.primaryContainer : theme.colorScheme.surface,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: BorderSide(
            color: isSelected ? theme.colorScheme.primary : theme.colorScheme.outlineVariant,
            width: isSelected ? 2 : 1,
          ),
        ),
        margin: const EdgeInsets.only(bottom: 8),
        child: InkWell(
          borderRadius: BorderRadius.circular(12),
          onTap: () => _selectColorPreset(preset.preset),
          child: Padding(
            padding: const EdgeInsets.all(12.0),
            child: Row(
              children: [
                Container(
                  width: 32,
                  height: 32,
                  decoration: BoxDecoration(
                    color: primaryColor,
                    shape: BoxShape.circle,
                    border: Border.all(color: Colors.white, width: 2),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Wrap(
                        spacing: 8,
                        runSpacing: 4,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          Text(
                            presetName,
                            style: theme.textTheme.titleSmall?.copyWith(
                              fontWeight: FontWeight.bold,
                              color: isSelected
                                  ? theme.colorScheme.onPrimaryContainer
                                  : theme.colorScheme.onSurface,
                            ),
                          ),
                          Container(
                            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                            decoration: BoxDecoration(
                              color: Colors.green.withAlpha(30),
                              borderRadius: BorderRadius.circular(6),
                              border: Border.all(color: wcagFg),
                            ),
                            child: Text(
                              preset.wcagRating,
                              style: TextStyle(
                                fontSize: 10,
                                fontWeight: FontWeight.bold,
                                color: wcagFg,
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 2),
                      Text(
                        presetDesc,
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: isSelected
                              ? theme.colorScheme.onPrimaryContainer.withAlpha(200)
                              : theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ),
                ),
                Radio<AppColorPreset>(
                  value: preset.preset,
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildLayoutPrefOption({
    required Key key,
    required AppScreenLayoutPreference pref,
    required String title,
    required String subtitle,
    required IconData icon,
  }) {
    final l10n = context.l10n;
    final isSelected = _currentLayoutPref == pref;
    final theme = Theme.of(context);

    return Semantics(
      key: key,
      button: true,
      selected: isSelected,
      label: l10n.optionWithSubtitleSemantic(
        title,
        subtitle,
        isSelected ? l10n.selectedState : l10n.notSelectedState,
      ),
      child: Card(
        elevation: isSelected ? 2 : 0,
        color: isSelected ? theme.colorScheme.primaryContainer : theme.colorScheme.surface,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: BorderSide(
            color: isSelected ? theme.colorScheme.primary : theme.colorScheme.outlineVariant,
            width: isSelected ? 2 : 1,
          ),
        ),
        margin: const EdgeInsets.only(bottom: 8),
        child: InkWell(
          borderRadius: BorderRadius.circular(12),
          onTap: () => _selectLayoutPref(pref),
          child: Padding(
            padding: const EdgeInsets.all(12.0),
            child: Row(
              children: [
                Icon(
                  icon,
                  size: 24,
                  color: isSelected ? theme.colorScheme.primary : theme.colorScheme.onSurfaceVariant,
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        title,
                        style: theme.textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.bold,
                          color: isSelected
                              ? theme.colorScheme.onPrimaryContainer
                              : theme.colorScheme.onSurface,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        subtitle,
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: isSelected
                              ? theme.colorScheme.onPrimaryContainer.withAlpha(200)
                              : theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ),
                ),
                Radio<AppScreenLayoutPreference>(
                  value: pref,
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildOption({
    required Key key,
    required AppDesignSystem system,
    required String title,
    required String subtitle,
    required IconData icon,
  }) {
    final l10n = context.l10n;
    final isSelected = _currentPref == system;
    final theme = Theme.of(context);

    return Semantics(
      key: key,
      selected: isSelected,
      button: true,
      label: l10n.optionWithSubtitleSemantic(
        title,
        subtitle,
        isSelected ? l10n.selectedState : l10n.notSelectedState,
      ),
      child: Card(
        elevation: isSelected ? 2 : 0,
        color: isSelected
            ? theme.colorScheme.primaryContainer
            : theme.colorScheme.surface,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: BorderSide(
            color: isSelected
                ? theme.colorScheme.primary
                : theme.colorScheme.outlineVariant,
            width: isSelected ? 2 : 1,
          ),
        ),
        margin: const EdgeInsets.only(bottom: 8),
        child: InkWell(
          borderRadius: BorderRadius.circular(12),
          onTap: () => _selectSystem(system),
          child: Padding(
            padding: const EdgeInsets.all(12.0),
            child: Row(
              children: [
                Icon(
                  icon,
                  size: 26,
                  color: isSelected
                      ? theme.colorScheme.primary
                      : theme.colorScheme.onSurfaceVariant,
                ),
                const SizedBox(width: 14),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        title,
                        style: theme.textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.bold,
                          color: isSelected
                              ? theme.colorScheme.onPrimaryContainer
                              : theme.colorScheme.onSurface,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        subtitle,
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: isSelected
                              ? theme.colorScheme.onPrimaryContainer.withAlpha(200)
                              : theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ),
                ),
                Radio<AppDesignSystem>(
                  value: system,
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildQuotaCard(ThemeData theme, AppDesignSystem active) {
    final l10n = context.l10n;
    final quota = widget.session.getQuotaInfo();
    final tenantName = widget.session.getConfig().tenant.isNotEmpty
        ? widget.session.getConfig().tenant
        : l10n.defaultTenantName;
    final style = AdaptiveShellStyle.of(
      context,
      isCupertino: active == AppDesignSystem.cupertino,
      isFluent: active == AppDesignSystem.fluent,
    );
    final isCupertino = style.isCupertino;
    final isFluent = style.isFluent;
    final hasMonthlyQuota = quota.monthlyTotalBytes > BigInt.zero;
    final hasPendingUploads = quota.pendingUploads > BigInt.zero;
    final monthlySemantics = hasMonthlyQuota
        ? l10n.monthlyQuotaSemanticsPart(quota.monthlyUsedDisplay, quota.monthlyTotalDisplay)
        : '';
    final pendingSemantics = hasPendingUploads
        ? l10n.pendingUploadsSemanticsPart('${quota.pendingUploads}')
        : '';
    final fullSemanticsLabel = l10n.tenantQuotaFullSemantics(
      tenantName,
      quota.usedDisplay,
      quota.totalDisplay,
      (quota.ratio * 100).toStringAsFixed(1),
      monthlySemantics,
      pendingSemantics,
    );

    if (isCupertino) {
      final isDark = style.isDark;
      final secondaryColor =
          cupertino.CupertinoColors.secondaryLabel.resolveFrom(context);
      return Semantics(
        container: true,
        label: fullSemanticsLabel,
        child: Container(
          key: AppKeys.cardStorageQuota,
          padding: const EdgeInsets.all(14.0),
          decoration: BoxDecoration(
            color: isDark
                ? cupertino.CupertinoColors.systemBackground.resolveFrom(context).withAlpha(180)
                : cupertino.CupertinoColors.white,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(
              color: cupertino.CupertinoColors.systemGrey4.resolveFrom(context),
              width: 0.5,
            ),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Wrap(
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                runSpacing: 6,
                children: [
                  Text(
                    l10n.tenantStorageQuotaTitle(tenantName),
                    style: const TextStyle(
                      fontWeight: FontWeight.w600,
                      fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                    ),
                  ),
                  const SizedBox(width: 12),
                  Text(
                    '${quota.usedDisplay} / ${quota.totalDisplay}',
                    key: AppKeys.textQuotaStats,
                    style: TextStyle(
                      color: secondaryColor,
                      fontSize: 12,
                      fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Semantics(
                label: l10n.storageQuotaProgressBarSemantic,
                value: '${(quota.ratio * 100).toStringAsFixed(0)}%',
                child: ClipRRect(
                  borderRadius: BorderRadius.circular(4),
                  child: SizedBox(
                    height: 6,
                    child: LinearProgressIndicator(
                      value: quota.ratio,
                      backgroundColor: cupertino.CupertinoColors.systemGrey5.resolveFrom(context),
                      valueColor: AlwaysStoppedAnimation<Color>(theme.colorScheme.primary),
                    ),
                  ),
                ),
              ),
              if (hasMonthlyQuota || hasPendingUploads) ...[
                const SizedBox(height: 8),
                Wrap(
                  spacing: 12,
                  runSpacing: 4,
                  children: [
                    if (hasMonthlyQuota)
                      Text(
                        l10n.monthlyQuotaLabel(quota.monthlyUsedDisplay, quota.monthlyTotalDisplay),
                        key: AppKeys.textMonthlyQuotaStats,
                        style: TextStyle(
                          color: secondaryColor,
                          fontSize: 11,
                          fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                        ),
                      ),
                    if (hasPendingUploads)
                      Text(
                        l10n.pendingSpoolUploadsLabel('${quota.pendingUploads}'),
                        key: AppKeys.textPendingUploads,
                        style: TextStyle(
                          color: secondaryColor,
                          fontSize: 11,
                          fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                        ),
                      ),
                  ],
                ),
              ],
            ],
          ),
        ),
      );
    } else if (isFluent) {
      final mutedFg = style.mutedTextColor;
      return Semantics(
        container: true,
        label: fullSemanticsLabel,
        child: fluent.Card(
          key: AppKeys.cardStorageQuota,
          padding: const EdgeInsets.all(14.0),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Wrap(
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                runSpacing: 6,
                children: [
                  Text(
                    l10n.tenantStorageQuotaTitle(tenantName),
                    style: const TextStyle(
                      fontWeight: FontWeight.w600,
                      fontFamily: AdaptiveShellStyle.fluentFontFamily,
                    ),
                  ),
                  const SizedBox(width: 12),
                  Text(
                    '${quota.usedDisplay} / ${quota.totalDisplay}',
                    key: AppKeys.textQuotaStats,
                    style: TextStyle(
                      color: mutedFg,
                      fontSize: 12,
                      fontFamily: AdaptiveShellStyle.fluentFontFamily,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Semantics(
                label: l10n.storageQuotaProgressBarSemantic,
                value: '${(quota.ratio * 100).toStringAsFixed(0)}%',
                child: fluent.ProgressBar(
                  value: (quota.ratio * 100).clamp(0, 100),
                ),
              ),
              if (hasMonthlyQuota || hasPendingUploads) ...[
                const SizedBox(height: 8),
                Wrap(
                  spacing: 12,
                  runSpacing: 4,
                  children: [
                    if (hasMonthlyQuota)
                      Text(
                        l10n.monthlyQuotaLabel(quota.monthlyUsedDisplay, quota.monthlyTotalDisplay),
                        key: AppKeys.textMonthlyQuotaStats,
                        style: TextStyle(
                          color: mutedFg,
                          fontSize: 11,
                          fontFamily: AdaptiveShellStyle.fluentFontFamily,
                        ),
                      ),
                    if (hasPendingUploads)
                      Text(
                        l10n.pendingSpoolUploadsLabel('${quota.pendingUploads}'),
                        key: AppKeys.textPendingUploads,
                        style: TextStyle(
                          color: mutedFg,
                          fontSize: 11,
                          fontFamily: AdaptiveShellStyle.fluentFontFamily,
                        ),
                      ),
                  ],
                ),
              ],
            ],
          ),
        ),
      );
    } else {
      final mutedFg = style.mutedTextColor;
      return Semantics(
        container: true,
        label: fullSemanticsLabel,
        child: Card(
          key: AppKeys.cardStorageQuota,
          elevation: 1,
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
          child: Padding(
            padding: const EdgeInsets.all(16.0),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  runSpacing: 6,
                  children: [
                    Text(
                      l10n.tenantStorageQuotaTitle(tenantName),
                      style: const TextStyle(fontWeight: FontWeight.bold),
                    ),
                    const SizedBox(width: 12),
                    Text(
                      '${quota.usedDisplay} / ${quota.totalDisplay}',
                      key: AppKeys.textQuotaStats,
                      style: TextStyle(color: mutedFg, fontSize: 12),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                Semantics(
                  label: l10n.storageQuotaProgressBarSemantic,
                  value: '${(quota.ratio * 100).toStringAsFixed(0)}%',
                  child: LinearProgressIndicator(
                    value: quota.ratio,
                    minHeight: 8,
                    backgroundColor: theme.colorScheme.surfaceContainerHighest,
                    color: theme.colorScheme.primary,
                  ),
                ),
                if (hasMonthlyQuota || hasPendingUploads) ...[
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 12,
                    runSpacing: 4,
                    children: [
                      if (hasMonthlyQuota)
                        Text(
                          l10n.monthlyQuotaLabel(quota.monthlyUsedDisplay, quota.monthlyTotalDisplay),
                          key: AppKeys.textMonthlyQuotaStats,
                          style: TextStyle(color: mutedFg, fontSize: 11),
                        ),
                      if (hasPendingUploads)
                        Text(
                          l10n.pendingSpoolUploadsLabel('${quota.pendingUploads}'),
                          key: AppKeys.textPendingUploads,
                          style: TextStyle(color: mutedFg, fontSize: 11),
                        ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
      );
    }
  }
}
