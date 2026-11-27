import 'package:flutter/foundation.dart' show defaultTargetPlatform;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/theme_colors.dart';

/// Accessible card-based radio option tile shared across Screen Layout,
/// Language, and Design System Shell sections in `SettingsView` (`30.18`).
class SettingsRadioTile<T extends Object> extends StatelessWidget {
  final Key tileKey;
  final T value;
  final bool isSelected;
  final String title;
  final String subtitle;
  final IconData icon;
  final double iconSize;
  final double iconGap;
  final ValueChanged<T> onSelected;

  const SettingsRadioTile({
    super.key,
    required this.tileKey,
    required this.value,
    required this.isSelected,
    required this.title,
    required this.subtitle,
    required this.icon,
    required this.onSelected,
    this.iconSize = 24,
    this.iconGap = 12,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);

    return Semantics(
      key: tileKey,
      button: true,
      selected: isSelected,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.optionWithSubtitleSemantic(
          title,
          subtitle,
          isSelected ? l10n.selectedState : l10n.notSelectedState,
        ),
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
          onTap: () => onSelected(value),
          child: Padding(
            padding: const EdgeInsets.all(12.0),
            child: Row(
              children: [
                Icon(
                  icon,
                  size: iconSize,
                  color: isSelected
                      ? theme.colorScheme.primary
                      : theme.colorScheme.onSurfaceVariant,
                ),
                SizedBox(width: iconGap),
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
                              ? theme.colorScheme.onPrimaryContainer.withAlpha(
                                  200,
                                )
                              : theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ),
                ),
                Radio<T>(value: value),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// Theme brightness, WCAG AAA color presets, screen layout mode, and adaptive
/// design-system shell controls for `SettingsView` (`30.18`).
class SettingsAppearanceSection extends StatelessWidget {
  final AppThemeMode currentThemeMode;
  final AppColorPreset currentColorPreset;
  final AppScreenLayoutPreference currentLayoutPref;
  final AppDesignSystem currentDesignSystem;
  final AppLanguagePreference currentLanguagePref;
  final ValueChanged<AppThemeMode> onThemeModeSelected;
  final ValueChanged<AppColorPreset> onColorPresetSelected;
  final ValueChanged<AppScreenLayoutPreference> onLayoutPrefSelected;
  final ValueChanged<AppDesignSystem> onDesignSystemSelected;
  final ValueChanged<AppLanguagePreference>? onLanguageSelected;

  const SettingsAppearanceSection({
    super.key,
    required this.currentThemeMode,
    required this.currentColorPreset,
    required this.currentLayoutPref,
    required this.currentDesignSystem,
    this.currentLanguagePref = AppLanguagePreference.system,
    required this.onThemeModeSelected,
    required this.onColorPresetSelected,
    required this.onLayoutPrefSelected,
    required this.onDesignSystemSelected,
    this.onLanguageSelected,
  });

  static String localizedLanguageLabel(
    AppLocalizations l10n,
    AppLanguagePreference preference,
  ) {
    switch (preference) {
      case AppLanguagePreference.system:
        return l10n.languagePrefSystemTitle;
      case AppLanguagePreference.en:
        return l10n.languagePrefEnglishTitle;
      case AppLanguagePreference.es:
        return l10n.languagePrefSpanishTitle;
      case AppLanguagePreference.ar:
        return l10n.languagePrefArabicTitle;
      case AppLanguagePreference.zh:
        return l10n.languagePrefMandarinTitle;
      case AppLanguagePreference.ru:
        return l10n.languagePrefRussianTitle;
      case AppLanguagePreference.hi:
        return l10n.languagePrefHindiTitle;
    }
  }

  static String localizedLocaleAutonym(AppLocalizations l10n, Locale locale) {
    switch (normalizeSupportedLanguageCode(locale.languageCode)) {
      case 'es':
        return l10n.languagePrefSpanishTitle;
      case 'ar':
        return l10n.languagePrefArabicTitle;
      case 'zh':
        return l10n.languagePrefMandarinTitle;
      case 'ru':
        return l10n.languagePrefRussianTitle;
      case 'hi':
        return l10n.languagePrefHindiTitle;
      case 'en':
      default:
        return l10n.languagePrefEnglishTitle;
    }
  }

  static String localizedPresetWcagRating(
    AppLocalizations l10n,
    ColorPresetDetails preset,
  ) {
    switch (preset.preset) {
      case AppColorPreset.highContrastMono:
        return l10n.wcagAaaMaximumRating;
      case AppColorPreset.oceanBlue:
      case AppColorPreset.forestEmerald:
      case AppColorPreset.nordicSlate:
      case AppColorPreset.sunsetAmber:
      case AppColorPreset.royalPurple:
        return l10n.wcagAaaRating;
    }
  }

  static String localizedDesignSystemLabel(
    AppLocalizations l10n,
    AppDesignSystem system,
  ) {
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

  static String localizedThemeModeLabel(
    AppLocalizations l10n,
    AppThemeMode mode,
  ) {
    switch (mode) {
      case AppThemeMode.system:
        return l10n.themeModeSystem;
      case AppThemeMode.light:
        return l10n.themeModeLight;
      case AppThemeMode.dark:
        return l10n.themeModeDark;
    }
  }

  static String localizedLayoutPrefLabel(
    AppLocalizations l10n,
    AppScreenLayoutPreference pref,
  ) {
    switch (pref) {
      case AppScreenLayoutPreference.auto:
        return l10n.layoutPrefAutoTitle;
      case AppScreenLayoutPreference.compactMobile:
        return l10n.layoutPrefCompactTitle;
      case AppScreenLayoutPreference.desktopTablet:
        return l10n.layoutPrefDesktopTitle;
    }
  }

  static String localizedPresetName(
    AppLocalizations l10n,
    ColorPresetDetails preset,
  ) {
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

  static String localizedPresetDescription(
    AppLocalizations l10n,
    ColorPresetDetails preset,
  ) {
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

  Widget _buildThemeModeOption(
    BuildContext context, {
    required Key buttonKey,
    required AppThemeMode mode,
    required String label,
    required IconData icon,
  }) {
    final l10n = context.l10n;
    final isSelected = currentThemeMode == mode;
    final theme = Theme.of(context);

    return Semantics(
      key: buttonKey,
      button: true,
      selected: isSelected,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.themeModeOptionSemantic(
          label,
          isSelected ? l10n.selectedState : l10n.notSelectedState,
        ),
      ),
      child: OutlinedButton(
        style: OutlinedButton.styleFrom(
          minimumSize: const Size(48, 54),
          backgroundColor: isSelected
              ? theme.colorScheme.primaryContainer
              : null,
          side: BorderSide(
            color: isSelected
                ? theme.colorScheme.primary
                : theme.colorScheme.outlineVariant,
            width: isSelected ? 2 : 1,
          ),
        ),
        onPressed: () => onThemeModeSelected(mode),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(
              icon,
              size: 20,
              color: isSelected
                  ? theme.colorScheme.primary
                  : theme.colorScheme.onSurface,
            ),
            const SizedBox(height: 4),
            Text(
              label,
              style: TextStyle(
                fontSize: 12,
                fontWeight: isSelected ? FontWeight.bold : FontWeight.normal,
                color: isSelected
                    ? theme.colorScheme.onPrimaryContainer
                    : theme.colorScheme.onSurface,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildPresetTile(
    BuildContext context,
    ColorPresetDetails preset,
    ThemeData theme,
  ) {
    final l10n = context.l10n;
    final isSelected = currentColorPreset == preset.preset;
    final primaryColor = ThemeColors.parseHex(preset.primaryHexLight);
    final presetName = localizedPresetName(l10n, preset);
    final presetDesc = localizedPresetDescription(l10n, preset);
    final wcagLabel = localizedPresetWcagRating(l10n, preset);
    final wcagFg = theme.brightness == Brightness.dark
        ? Colors.greenAccent.shade200
        : Colors.green.shade900;

    return Semantics(
      key: AppKeys.colorPreset(preset.preset.name),
      button: true,
      selected: isSelected,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.presetOptionSemantic(
          presetName,
          presetDesc,
          wcagLabel,
          isSelected ? l10n.selectedState : l10n.notSelectedState,
        ),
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
          onTap: () => onColorPresetSelected(preset.preset),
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
                            padding: const EdgeInsets.symmetric(
                              horizontal: 6,
                              vertical: 2,
                            ),
                            decoration: BoxDecoration(
                              color: Colors.green.withAlpha(30),
                              borderRadius: BorderRadius.circular(6),
                              border: Border.all(color: wcagFg),
                            ),
                            child: Text(
                              wcagLabel,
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
                              ? theme.colorScheme.onPrimaryContainer.withAlpha(
                                  200,
                                )
                              : theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ),
                ),
                Radio<AppColorPreset>(value: preset.preset),
              ],
            ),
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final allPresets = getAllPresetDetails();
    final themeModeButtons = <Widget>[
      _buildThemeModeOption(
        context,
        buttonKey: AppKeys.themeModeSystem,
        mode: AppThemeMode.system,
        label: l10n.themeModeSystem,
        icon: Icons.brightness_auto,
      ),
      _buildThemeModeOption(
        context,
        buttonKey: AppKeys.themeModeLight,
        mode: AppThemeMode.light,
        label: l10n.themeModeLight,
        icon: Icons.light_mode,
      ),
      _buildThemeModeOption(
        context,
        buttonKey: AppKeys.themeModeDark,
        mode: AppThemeMode.dark,
        label: l10n.themeModeDark,
        icon: Icons.dark_mode,
      ),
    ];

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Semantics(
          header: true,
          child: Text(
            l10n.themeBrightnessModeTitle,
            style: theme.textTheme.titleMedium?.copyWith(
              fontWeight: FontWeight.bold,
            ),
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
                  for (var i = 0; i < themeModeButtons.length; i++) ...[
                    if (i > 0) const SizedBox(height: 8),
                    themeModeButtons[i],
                  ],
                ],
              );
            }
            return Row(
              children: [
                for (var i = 0; i < themeModeButtons.length; i++) ...[
                  if (i > 0) const SizedBox(width: 8),
                  Expanded(child: themeModeButtons[i]),
                ],
              ],
            );
          },
        ),
        const SizedBox(height: 24),
        Semantics(
          header: true,
          child: Text(
            l10n.accessibleColorPresetsTitle,
            style: theme.textTheme.titleMedium?.copyWith(
              fontWeight: FontWeight.bold,
            ),
          ),
        ),
        const SizedBox(height: 8),
        RadioGroup<AppColorPreset>(
          groupValue: currentColorPreset,
          onChanged: (val) {
            if (val != null) onColorPresetSelected(val);
          },
          child: Column(
            children: allPresets
                .map((preset) => _buildPresetTile(context, preset, theme))
                .toList(),
          ),
        ),
        const SizedBox(height: 24),
        Semantics(
          header: true,
          child: Text(
            l10n.screenLayoutModeTitle,
            style: theme.textTheme.titleMedium?.copyWith(
              fontWeight: FontWeight.bold,
            ),
          ),
        ),
        const SizedBox(height: 8),
        RadioGroup<AppScreenLayoutPreference>(
          groupValue: currentLayoutPref,
          onChanged: (val) {
            if (val != null) onLayoutPrefSelected(val);
          },
          child: Column(
            children: [
              SettingsRadioTile<AppScreenLayoutPreference>(
                tileKey: AppKeys.layoutPrefAuto,
                value: AppScreenLayoutPreference.auto,
                isSelected: currentLayoutPref == AppScreenLayoutPreference.auto,
                title: l10n.layoutPrefAutoTitle,
                subtitle: l10n.layoutPrefAutoSubtitle,
                icon: Icons.auto_awesome,
                onSelected: onLayoutPrefSelected,
              ),
              SettingsRadioTile<AppScreenLayoutPreference>(
                tileKey: AppKeys.layoutPrefDesktop,
                value: AppScreenLayoutPreference.desktopTablet,
                isSelected:
                    currentLayoutPref ==
                    AppScreenLayoutPreference.desktopTablet,
                title: l10n.layoutPrefDesktopTitle,
                subtitle: l10n.layoutPrefDesktopSubtitle,
                icon: Icons.desktop_windows,
                onSelected: onLayoutPrefSelected,
              ),
              SettingsRadioTile<AppScreenLayoutPreference>(
                tileKey: AppKeys.layoutPrefCompact,
                value: AppScreenLayoutPreference.compactMobile,
                isSelected:
                    currentLayoutPref ==
                    AppScreenLayoutPreference.compactMobile,
                title: l10n.layoutPrefCompactTitle,
                subtitle: l10n.layoutPrefCompactSubtitle,
                icon: Icons.phone_android,
                onSelected: onLayoutPrefSelected,
              ),
            ],
          ),
        ),
        const SizedBox(height: 24),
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
          groupValue: currentDesignSystem,
          onChanged: (val) {
            if (val != null) onDesignSystemSelected(val);
          },
          child: Column(
            children: [
              SettingsRadioTile<AppDesignSystem>(
                tileKey: AppKeys.designSystemAuto,
                value: AppDesignSystem.auto,
                isSelected: currentDesignSystem == AppDesignSystem.auto,
                title: l10n.designSystemAutoTitle,
                subtitle: l10n.designSystemAutoSubtitle(
                  defaultTargetPlatform.name,
                  resolveDesignSystem(
                    preference: AppDesignSystem.auto,
                    osName: defaultTargetPlatform.name,
                  ).name,
                ),
                icon: Icons.brightness_auto,
                iconSize: 26,
                iconGap: 14,
                onSelected: onDesignSystemSelected,
              ),
              SettingsRadioTile<AppDesignSystem>(
                tileKey: AppKeys.designSystemMaterial,
                value: AppDesignSystem.material,
                isSelected: currentDesignSystem == AppDesignSystem.material,
                title: l10n.designSystemMaterialTitle,
                subtitle: l10n.designSystemMaterialSubtitle,
                icon: Icons.android,
                iconSize: 26,
                iconGap: 14,
                onSelected: onDesignSystemSelected,
              ),
              SettingsRadioTile<AppDesignSystem>(
                tileKey: AppKeys.designSystemCupertino,
                value: AppDesignSystem.cupertino,
                isSelected: currentDesignSystem == AppDesignSystem.cupertino,
                title: l10n.designSystemCupertinoTitle,
                subtitle: l10n.designSystemCupertinoSubtitle,
                icon: Icons.apple,
                iconSize: 26,
                iconGap: 14,
                onSelected: onDesignSystemSelected,
              ),
              SettingsRadioTile<AppDesignSystem>(
                tileKey: AppKeys.designSystemFluent,
                value: AppDesignSystem.fluent,
                isSelected: currentDesignSystem == AppDesignSystem.fluent,
                title: l10n.designSystemFluentTitle,
                subtitle: l10n.designSystemFluentSubtitle,
                icon: Icons.window,
                iconSize: 26,
                iconGap: 14,
                onSelected: onDesignSystemSelected,
              ),
            ],
          ),
        ),
        if (onLanguageSelected != null) ...[
          const SizedBox(height: 24),
          Semantics(
            header: true,
            child: Text(
              l10n.languageSectionTitle,
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.bold,
              ),
            ),
          ),
          const SizedBox(height: 12),
          RadioGroup<AppLanguagePreference>(
            groupValue: currentLanguagePref,
            onChanged: (val) {
              if (val != null) onLanguageSelected!(val);
            },
            child: Column(
              children: [
                SettingsRadioTile<AppLanguagePreference>(
                  tileKey: AppKeys.languagePrefSystem,
                  value: AppLanguagePreference.system,
                  isSelected:
                      currentLanguagePref == AppLanguagePreference.system,
                  title: l10n.languagePrefSystemTitle,
                  subtitle: l10n.languagePrefSystemSubtitle(
                    localizedLocaleAutonym(
                      l10n,
                      resolveSystemLocale(
                        WidgetsBinding.instance.platformDispatcher.locales,
                      ),
                    ),
                  ),
                  icon: Icons.translate,
                  onSelected: onLanguageSelected!,
                ),
                SettingsRadioTile<AppLanguagePreference>(
                  tileKey: AppKeys.languagePrefEn,
                  value: AppLanguagePreference.en,
                  isSelected: currentLanguagePref == AppLanguagePreference.en,
                  title: l10n.languagePrefEnglishTitle,
                  subtitle: l10n.languagePrefEnglishSubtitle,
                  icon: Icons.language,
                  onSelected: onLanguageSelected!,
                ),
                SettingsRadioTile<AppLanguagePreference>(
                  tileKey: AppKeys.languagePrefEs,
                  value: AppLanguagePreference.es,
                  isSelected: currentLanguagePref == AppLanguagePreference.es,
                  title: l10n.languagePrefSpanishTitle,
                  subtitle: l10n.languagePrefSpanishSubtitle,
                  icon: Icons.language,
                  onSelected: onLanguageSelected!,
                ),
                SettingsRadioTile<AppLanguagePreference>(
                  tileKey: AppKeys.languagePrefAr,
                  value: AppLanguagePreference.ar,
                  isSelected: currentLanguagePref == AppLanguagePreference.ar,
                  title: l10n.languagePrefArabicTitle,
                  subtitle: l10n.languagePrefArabicSubtitle,
                  icon: Icons.language,
                  onSelected: onLanguageSelected!,
                ),
                SettingsRadioTile<AppLanguagePreference>(
                  tileKey: AppKeys.languagePrefZh,
                  value: AppLanguagePreference.zh,
                  isSelected: currentLanguagePref == AppLanguagePreference.zh,
                  title: l10n.languagePrefMandarinTitle,
                  subtitle: l10n.languagePrefMandarinSubtitle,
                  icon: Icons.language,
                  onSelected: onLanguageSelected!,
                ),
                SettingsRadioTile<AppLanguagePreference>(
                  tileKey: AppKeys.languagePrefRu,
                  value: AppLanguagePreference.ru,
                  isSelected: currentLanguagePref == AppLanguagePreference.ru,
                  title: l10n.languagePrefRussianTitle,
                  subtitle: l10n.languagePrefRussianSubtitle,
                  icon: Icons.language,
                  onSelected: onLanguageSelected!,
                ),
                SettingsRadioTile<AppLanguagePreference>(
                  tileKey: AppKeys.languagePrefHi,
                  value: AppLanguagePreference.hi,
                  isSelected: currentLanguagePref == AppLanguagePreference.hi,
                  title: l10n.languagePrefHindiTitle,
                  subtitle: l10n.languagePrefHindiSubtitle,
                  icon: Icons.language,
                  onSelected: onLanguageSelected!,
                ),
              ],
            ),
          ),
        ],
      ],
    );
  }
}
