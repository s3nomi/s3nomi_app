import 'dart:async' show unawaited;

import 'package:fluent_ui/fluent_ui.dart';
import 'package:material_ui/material_ui.dart'
    show Material, MaterialType, Scaffold, ScaffoldMessenger, Theme;

import '../constants/widget_keys.dart';
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/theme_colors.dart';
import '../widgets/adaptive/adaptive_context.dart';
import '../widgets/adaptive/shell_chrome_widgets.dart';
import 'adaptive_settings_dialog.dart';
import 'shell_navigation_mixin.dart';

class _SafeFluentLocalizationsDelegate
    extends LocalizationsDelegate<FluentLocalizations> {
  const _SafeFluentLocalizationsDelegate();

  @override
  bool isSupported(Locale locale) => true;

  @override
  Future<FluentLocalizations> load(Locale locale) {
    if (FluentLocalizations.delegate.isSupported(locale)) {
      return FluentLocalizations.delegate.load(locale);
    }
    final baseLocale = Locale(locale.languageCode);
    if (FluentLocalizations.delegate.isSupported(baseLocale)) {
      return FluentLocalizations.delegate.load(baseLocale);
    }
    return FluentLocalizations.delegate.load(const Locale('en'));
  }

  @override
  bool shouldReload(_SafeFluentLocalizationsDelegate old) => false;
}

const LocalizationsDelegate<FluentLocalizations>
_safeFluentLocalizationsDelegate = _SafeFluentLocalizationsDelegate();

class FluentShell extends StatefulWidget {
  final S3NomiSession session;
  final VoidCallback onThemeChanged;
  final Locale? locale;

  const FluentShell({
    super.key,
    required this.session,
    required this.onThemeChanged,
    this.locale,
  });

  @override
  State<FluentShell> createState() => _FluentShellState();
}

class _FluentShellState extends State<FluentShell>
    with ShellNavigationMixin<FluentShell> {
  @override
  S3NomiSession get shellSession => widget.session;

  @override
  void didUpdateWidget(FluentShell oldWidget) {
    super.didUpdateWidget(oldWidget);
    syncShellSessionOnUpdate(oldWidget.session);
  }

  void _openSettings(BuildContext context) {
    unawaited(
      showAdaptiveSettingsSheet(
        context: context,
        session: widget.session,
        onThemeChanged: () =>
            notifyShellThemeOrSecurityChanged(widget.onThemeChanged),
        onVaultLocked: handleShellVaultLocked,
        backgroundColor: FluentTheme.of(context).scaffoldBackgroundColor,
        isFluent: true,
        returnFocusNode: settingsButtonFocusNode,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final presetDetails = getPresetDetails(
      preset: widget.session.getColorPreset(),
    );
    final themeMode = widget.session.getThemeMode();

    return Builder(
      builder: (rootCtx) {
        final brightness = ThemeColors.resolveBrightness(rootCtx, themeMode);
        final fluentTheme = ThemeColors.buildFluentTheme(
          presetDetails,
          brightness,
        );
        final materialTheme = ThemeColors.buildMaterialTheme(
          presetDetails,
          brightness,
        );
        final effectiveLocale =
            widget.locale ??
            widget.session.resolveSessionLocale(
              systemLocales: WidgetsBinding.instance.platformDispatcher.locales,
            );

        return FluentApp(
          onGenerateTitle: (ctx) => ctx.l10n.appTitle,
          locale: effectiveLocale,
          debugShowCheckedModeBanner: false,
          theme: fluentTheme,
          builder: (appCtx, child) => AdaptiveShellScope(
            designSystem: AppDesignSystem.fluent,
            child: Theme(
              data: materialTheme,
              child: ScaffoldMessenger(child: child ?? const SizedBox.shrink()),
            ),
          ),
          localizationsDelegates: const [
            _safeFluentLocalizationsDelegate,
            ...s3nomiLocalizationsDelegates,
          ],
          supportedLocales: AppLocalizations.supportedLocales,
          home: LayoutBuilder(
            builder: (homeContext, constraints) {
              final l10n = homeContext.l10n;
              final screenWidth = constraints.maxWidth.isFinite
                  ? constraints.maxWidth
                  : MediaQuery.of(homeContext).size.width;
              final screenMode = widget.session.resolveScreenLayout(
                widthDp: screenWidth,
              );
              final isDesktop = screenMode == AppScreenMode.desktopTablet;

              final bodyContent = Scaffold(
                backgroundColor: Colors.transparent,
                body: Material(
                  type: MaterialType.transparency,
                  child: buildShellIndexedStack(),
                ),
              );

              return NavigationView(
                titleBar: ShellBrandAndStatusHeader(
                  designSystem: AppDesignSystem.fluent,
                  isDesktop: isDesktop,
                  hasBucketToolbar: widget.session.listBuckets().isNotEmpty,
                  isGatewayActive: isShellGatewayActive,
                  isReadOnlyOobRecovery: isShellReadOnlyOobRecovery,
                  screenWidth: screenWidth,
                  settingsFocusNode: settingsButtonFocusNode,
                  onOpenSettings: () => _openSettings(homeContext),
                  bucketToolbarBuilder: (_, availWidth) =>
                      _buildBucketComboBox(homeContext, availWidth),
                ),
                paneBodyBuilder: (item, body) => bodyContent,
                pane: NavigationPane(
                  selected: activeNavIndex,
                  onChanged: (index) =>
                      onShellNavigationSelect(homeContext, index),
                  displayMode: isDesktop
                      ? PaneDisplayMode.expanded
                      : PaneDisplayMode.top,
                  items: [
                    PaneItem(
                      key: AppKeys.navConnection,
                      icon: const Icon(FluentIcons.lock),
                      title: Text(l10n.navConnectionVault),
                      body: const SizedBox.shrink(),
                    ),
                    PaneItem(
                      key: AppKeys.navExplorer,
                      icon: const Icon(FluentIcons.folder),
                      title: Text(l10n.navStorageExplorer),
                      body: const SizedBox.shrink(),
                    ),
                  ],
                ),
              );
            },
          ),
        );
      },
    );
  }

  Widget _buildBucketComboBox(
    BuildContext homeContext, [
    double? availableWidth,
  ]) {
    final buckets = widget.session.listBuckets();
    if (buckets.isEmpty) return const SizedBox.shrink();
    final selected = resolveSelectedBucket(buckets);

    return ShellBucketToolbar(
      designSystem: AppDesignSystem.fluent,
      buckets: buckets,
      selectedBucket: selected,
      availableWidth: availableWidth,
      isReadOnly: isShellReadOnlyOobRecovery,
      addBucketFocusNode: addBucketFocusNode,
      deleteBucketFocusNode: deleteBucketFocusNode,
      onAddBucket: () => unawaited(
        showShellAddBucketDialog(
          homeContext,
          designSystem: AppDesignSystem.fluent,
        ),
      ),
      onDeleteBucket: (bucket) => unawaited(
        showShellDeleteBucketDialog(
          homeContext,
          bucket,
          designSystem: AppDesignSystem.fluent,
        ),
      ),
      selectorBuilder: (ctx, items, activeBucket, maxLabelWidth) {
        return ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
          child: ComboBox<String>(
            key: AppKeys.dropdownBucket,
            focusNode: bucketDropdownFocusNode,
            value: activeBucket,
            items: items.map((b) {
              return ComboBoxItem<String>(
                value: b,
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Icon(FluentIcons.folder, size: 16),
                    const SizedBox(width: 6),
                    Flexible(
                      child: ConstrainedBox(
                        constraints: BoxConstraints(maxWidth: maxLabelWidth),
                        child: Text(
                          b,
                          overflow: TextOverflow.ellipsis,
                          maxLines: 1,
                          style: const TextStyle(
                            fontWeight: FontWeight.bold,
                            fontSize: 13,
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
              );
            }).toList(),
            onChanged: (val) {
              if (val != null) {
                selectBucketFromShell(homeContext, val);
              }
            },
          ),
        );
      },
    );
  }
}
