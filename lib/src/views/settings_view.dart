import 'package:flutter/cupertino.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/theme_colors.dart';

class SettingsView extends StatefulWidget {
  final S3NomiSession session;
  final bool showHeader;
  final VoidCallback? onThemeChanged;
  final VoidCallback? onClose;
  final FocusNode? returnFocusNode;

  const SettingsView({
    super.key,
    required this.session,
    this.showHeader = true,
    this.onThemeChanged,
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
  FocusNode? _previousFocusNode;

  @override
  void initState() {
    super.initState();
    _previousFocusNode = widget.returnFocusNode ?? FocusManager.instance.primaryFocus;
    _currentPref = widget.session.getDesignSystem();
    _currentThemeMode = widget.session.getThemeMode();
    _currentColorPreset = widget.session.getColorPreset();
    _currentLayoutPref = widget.session.getScreenLayoutPreference();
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
    setState(() {
      _currentPref = system;
    });
    widget.session.setDesignSystem(system: system);
    final active = widget.session.activeDesignSystem(osName: defaultTargetPlatform.name);
    AppAccessibility.announce(
      context,
      'Switched design system to ${system.name} (active shell: ${active.name})',
    );
    widget.onThemeChanged?.call();
    _handleClose();
  }

  void _selectThemeMode(AppThemeMode mode) {
    setState(() {
      _currentThemeMode = mode;
    });
    widget.session.setThemeMode(mode: mode);
    AppAccessibility.announce(context, 'Theme mode changed to ${mode.name}');
    widget.onThemeChanged?.call();
  }

  void _selectColorPreset(AppColorPreset preset) {
    setState(() {
      _currentColorPreset = preset;
    });
    widget.session.setColorPreset(preset: preset);
    final details = getPresetDetails(preset: preset);
    AppAccessibility.announce(
      context,
      'Applied preset theme ${details.name}. Compliance: ${details.wcagRating}',
    );
    widget.onThemeChanged?.call();
  }

  void _selectLayoutPref(AppScreenLayoutPreference pref) {
    setState(() {
      _currentLayoutPref = pref;
    });
    widget.session.setScreenLayoutPreference(pref: pref);
    AppAccessibility.announce(context, 'Screen layout preference updated to ${pref.name}');
    widget.onThemeChanged?.call();
  }

  @override
  Widget build(BuildContext context) {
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
                          'Settings & Appearance',
                          style: theme.textTheme.headlineSmall?.copyWith(
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                      ),
                    ),
                    if (widget.onClose != null)
                      Semantics(
                        label: 'Close settings',
                        button: true,
                        child: IconButton(
                          key: const Key('close_settings_button'),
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
                    label: 'Close settings',
                    button: true,
                    child: IconButton(
                      key: const Key('close_settings_button'),
                      icon: const Icon(Icons.close),
                      onPressed: _handleClose,
                    ),
                  ),
                ),
              ],
              Text(
                'Customize design systems, accessibility preset themes, dark mode, and responsive layout behavior.',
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
                  'Detected Platform: ${defaultTargetPlatform.name} | Active Shell: ${active.name.toUpperCase()}',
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
                  'Theme Brightness Mode',
                  style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.bold),
                ),
              ),
              const SizedBox(height: 8),
              Row(
                children: [
                  Expanded(
                    child: _buildThemeModeOption(
                      key: const Key('theme_mode_system'),
                      mode: AppThemeMode.system,
                      label: 'System (Auto)',
                      icon: Icons.brightness_auto,
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: _buildThemeModeOption(
                      key: const Key('theme_mode_light'),
                      mode: AppThemeMode.light,
                      label: 'Light Mode',
                      icon: Icons.light_mode,
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: _buildThemeModeOption(
                      key: const Key('theme_mode_dark'),
                      mode: AppThemeMode.dark,
                      label: 'Dark Mode',
                      icon: Icons.dark_mode,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 24),

              // COLOR PRESETS SECTION
              Semantics(
                header: true,
                child: Text(
                  'Accessible Color Presets (WCAG AAA)',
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
                  'Screen Layout Mode',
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
                      key: const Key('layout_pref_auto'),
                      pref: AppScreenLayoutPreference.auto,
                      title: 'Auto Responsive (Adaptive Breakpoint 800 dp)',
                      subtitle: 'Switches between navigation rail and compact navigation automatically',
                      icon: Icons.auto_awesome,
                    ),
                    _buildLayoutPrefOption(
                      key: const Key('layout_pref_desktop'),
                      pref: AppScreenLayoutPreference.desktopTablet,
                      title: 'Dedicated Fullscreen Desktop / Tablet Mode',
                      subtitle: 'Spacious side navigation rail and split data views',
                      icon: Icons.desktop_windows,
                    ),
                    _buildLayoutPrefOption(
                      key: const Key('layout_pref_compact'),
                      pref: AppScreenLayoutPreference.compactMobile,
                      title: 'Compact Small Screen (Window / Phone) Mode',
                      subtitle: 'Thumb-friendly bottom navigation bar and single column cards',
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
                  'Design System Shell',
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
                      key: const Key('design_system_auto'),
                      system: AppDesignSystem.auto,
                      title: 'System Default (Auto)',
                      subtitle: 'Matches host OS (${defaultTargetPlatform.name} -> ${resolveDesignSystem(preference: AppDesignSystem.auto, osName: defaultTargetPlatform.name).name})',
                      icon: Icons.brightness_auto,
                    ),
                    _buildOption(
                      key: const Key('design_system_material'),
                      system: AppDesignSystem.material,
                      title: 'Material 3 (Android / Linux / BSD)',
                      subtitle: 'Google Material Design 3 design system with adaptive components',
                      icon: Icons.android,
                    ),
                    _buildOption(
                      key: const Key('design_system_cupertino'),
                      system: AppDesignSystem.cupertino,
                      title: 'Cupertino (macOS / iOS)',
                      subtitle: 'Apple human interface guidelines styling and navigation',
                      icon: Icons.apple,
                    ),
                    _buildOption(
                      key: const Key('design_system_fluent'),
                      system: AppDesignSystem.fluent,
                      title: 'Fluent UI (Windows)',
                      subtitle: 'Microsoft Windows 11 Fluent Design System styling and mica effects',
                      icon: Icons.window,
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildThemeModeOption({
    required Key key,
    required AppThemeMode mode,
    required String label,
    required IconData icon,
  }) {
    final isSelected = _currentThemeMode == mode;
    final theme = Theme.of(context);

    return Semantics(
      key: key,
      button: true,
      selected: isSelected,
      label: '$label theme mode. ${isSelected ? 'Selected' : 'Not selected'}',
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
    final isSelected = _currentColorPreset == preset.preset;
    final primaryColor = ThemeColors.parseHex(preset.primaryHexLight);

    return Semantics(
      key: Key('preset_${preset.preset.name}'),
      button: true,
      selected: isSelected,
      label: '${preset.name}. ${preset.description}. Compliance: ${preset.wcagRating}. ${isSelected ? 'Selected' : 'Not selected'}',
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
                      Row(
                        children: [
                          Expanded(
                            child: Text(
                              preset.name,
                              style: theme.textTheme.titleSmall?.copyWith(
                                fontWeight: FontWeight.bold,
                                color: isSelected
                                    ? theme.colorScheme.onPrimaryContainer
                                    : theme.colorScheme.onSurface,
                              ),
                            ),
                          ),
                          Container(
                            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                            decoration: BoxDecoration(
                              color: Colors.green.withAlpha(30),
                              borderRadius: BorderRadius.circular(6),
                              border: Border.all(color: Colors.green),
                            ),
                            child: Text(
                              preset.wcagRating,
                              style: const TextStyle(
                                fontSize: 10,
                                fontWeight: FontWeight.bold,
                                color: Colors.green,
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 2),
                      Text(
                        preset.description,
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
    final isSelected = _currentLayoutPref == pref;
    final theme = Theme.of(context);

    return Semantics(
      key: key,
      button: true,
      selected: isSelected,
      label: '$title. $subtitle. ${isSelected ? 'Selected' : 'Not selected'}',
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
    final isSelected = _currentPref == system;
    final theme = Theme.of(context);

    return Semantics(
      key: key,
      selected: isSelected,
      button: true,
      onTap: () => _selectSystem(system),
      label: '$title. $subtitle. ${isSelected ? 'Selected' : 'Not selected'}',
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
    final quota = widget.session.getQuotaInfo();
    final tenantName = widget.session.getConfig().tenant.isNotEmpty
        ? widget.session.getConfig().tenant
        : 'Default Tenant';
    final isCupertino = active == AppDesignSystem.cupertino;
    final isFluent = active == AppDesignSystem.fluent;
    final hasMonthlyQuota = quota.monthlyTotalBytes > BigInt.zero;
    final hasPendingUploads = quota.pendingUploads > BigInt.zero;
    final monthlySemantics = hasMonthlyQuota
        ? ', monthly quota ${quota.monthlyUsedDisplay} used out of ${quota.monthlyTotalDisplay}'
        : '';
    final pendingSemantics = hasPendingUploads
        ? ', ${quota.pendingUploads} pending spool uploads'
        : '';
    final fullSemanticsLabel =
        'Tenant storage quota for $tenantName: ${quota.usedDisplay} used out of ${quota.totalDisplay} (${(quota.ratio * 100).toStringAsFixed(1)} percent)$monthlySemantics$pendingSemantics';

    if (isCupertino) {
      final isDark = theme.brightness == Brightness.dark;
      final secondaryColor =
          cupertino.CupertinoColors.secondaryLabel.resolveFrom(context);
      return Semantics(
        container: true,
        label: fullSemanticsLabel,
        child: Container(
          key: const Key('card_storage_quota'),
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
                    'Tenant Storage Quota ($tenantName)',
                    style: const TextStyle(fontWeight: FontWeight.w600, fontFamily: '.SF Pro Text'),
                  ),
                  const SizedBox(width: 12),
                  Text(
                    '${quota.usedDisplay} / ${quota.totalDisplay}',
                    key: const Key('text_quota_stats'),
                    style: TextStyle(
                      color: secondaryColor,
                      fontSize: 12,
                      fontFamily: '.SF Pro Text',
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Semantics(
                label: 'Storage quota usage progress bar',
                value: '${(quota.ratio * 100).toStringAsFixed(0)}%',
                child: ClipRRect(
                  borderRadius: BorderRadius.circular(4),
                  child: SizedBox(
                    height: 6,
                    child: LinearProgressIndicator(
                      value: quota.ratio,
                      backgroundColor: cupertino.CupertinoColors.systemGrey5.resolveFrom(context),
                      valueColor: const AlwaysStoppedAnimation<Color>(cupertino.CupertinoColors.systemBlue),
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
                        'Monthly: ${quota.monthlyUsedDisplay} / ${quota.monthlyTotalDisplay}',
                        key: const Key('text_monthly_quota_stats'),
                        style: TextStyle(
                          color: secondaryColor,
                          fontSize: 11,
                          fontFamily: '.SF Pro Text',
                        ),
                      ),
                    if (hasPendingUploads)
                      Text(
                        'Pending Spool Uploads: ${quota.pendingUploads}',
                        key: const Key('text_pending_uploads'),
                        style: TextStyle(
                          color: secondaryColor,
                          fontSize: 11,
                          fontFamily: '.SF Pro Text',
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
      return Semantics(
        container: true,
        label: fullSemanticsLabel,
        child: fluent.Card(
          key: const Key('card_storage_quota'),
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
                    'Tenant Storage Quota ($tenantName)',
                    style: const TextStyle(fontWeight: FontWeight.w600, fontFamily: 'Segoe UI'),
                  ),
                  const SizedBox(width: 12),
                  Text(
                    '${quota.usedDisplay} / ${quota.totalDisplay}',
                    key: const Key('text_quota_stats'),
                    style: const TextStyle(color: Colors.grey, fontSize: 12, fontFamily: 'Segoe UI'),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Semantics(
                label: 'Storage quota usage progress bar',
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
                        'Monthly: ${quota.monthlyUsedDisplay} / ${quota.monthlyTotalDisplay}',
                        key: const Key('text_monthly_quota_stats'),
                        style: const TextStyle(
                          color: Colors.grey,
                          fontSize: 11,
                          fontFamily: 'Segoe UI',
                        ),
                      ),
                    if (hasPendingUploads)
                      Text(
                        'Pending Spool Uploads: ${quota.pendingUploads}',
                        key: const Key('text_pending_uploads'),
                        style: const TextStyle(
                          color: Colors.grey,
                          fontSize: 11,
                          fontFamily: 'Segoe UI',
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
      return Semantics(
        container: true,
        label: fullSemanticsLabel,
        child: Card(
          key: const Key('card_storage_quota'),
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
                      'Tenant Storage Quota ($tenantName)',
                      style: const TextStyle(fontWeight: FontWeight.bold),
                    ),
                    const SizedBox(width: 12),
                    Text(
                      '${quota.usedDisplay} / ${quota.totalDisplay}',
                      key: const Key('text_quota_stats'),
                      style: const TextStyle(color: Colors.grey, fontSize: 12),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                Semantics(
                  label: 'Storage quota usage progress bar',
                  value: '${(quota.ratio * 100).toStringAsFixed(0)}%',
                  child: LinearProgressIndicator(
                    value: quota.ratio,
                    minHeight: 8,
                    backgroundColor: Colors.grey.shade200,
                    color: Colors.blueAccent,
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
                          'Monthly: ${quota.monthlyUsedDisplay} / ${quota.monthlyTotalDisplay}',
                          key: const Key('text_monthly_quota_stats'),
                          style: const TextStyle(color: Colors.grey, fontSize: 11),
                        ),
                      if (hasPendingUploads)
                        Text(
                          'Pending Spool Uploads: ${quota.pendingUploads}',
                          key: const Key('text_pending_uploads'),
                          style: const TextStyle(color: Colors.grey, fontSize: 11),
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
