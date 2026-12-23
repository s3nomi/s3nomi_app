import 'dart:async' show unawaited;

import 'package:material_ui/material_ui.dart';

import '../constants/widget_keys.dart';
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/theme_colors.dart';
import '../widgets/adaptive/adaptive_context.dart';
import '../widgets/adaptive/shell_chrome_widgets.dart';
import 'adaptive_settings_dialog.dart';
import 'shell_navigation_mixin.dart';

class MaterialShell extends StatefulWidget {
  final S3NomiSession session;
  final VoidCallback onThemeChanged;
  final Locale? locale;

  const MaterialShell({
    super.key,
    required this.session,
    required this.onThemeChanged,
    this.locale,
  });

  @override
  State<MaterialShell> createState() => _MaterialShellState();
}

class _MaterialShellState extends State<MaterialShell>
    with ShellNavigationMixin<MaterialShell> {
  @override
  S3NomiSession get shellSession => widget.session;

  @override
  void didUpdateWidget(MaterialShell oldWidget) {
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
        backgroundColor: Theme.of(context).scaffoldBackgroundColor,
        returnFocusNode: settingsButtonFocusNode,
      ),
    );
  }

  ThemeMode _resolveFlutterThemeMode(AppThemeMode mode) {
    switch (mode) {
      case AppThemeMode.light:
        return ThemeMode.light;
      case AppThemeMode.dark:
        return ThemeMode.dark;
      case AppThemeMode.system:
        return ThemeMode.system;
    }
  }

  @override
  Widget build(BuildContext context) {
    final presetDetails = getPresetDetails(
      preset: widget.session.getColorPreset(),
    );
    final themeMode = widget.session.getThemeMode();
    final flutterThemeMode = _resolveFlutterThemeMode(themeMode);
    final effectiveLocale =
        widget.locale ??
        widget.session.resolveSessionLocale(
          systemLocales: WidgetsBinding.instance.platformDispatcher.locales,
        );

    return MaterialApp(
      onGenerateTitle: (ctx) => ctx.l10n.appTitle,
      locale: effectiveLocale,
      localizationsDelegates: s3nomiLocalizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      debugShowCheckedModeBanner: false,
      themeMode: flutterThemeMode,
      theme: ThemeColors.buildMaterialTheme(presetDetails, Brightness.light),
      darkTheme: ThemeColors.buildMaterialTheme(presetDetails, Brightness.dark),
      builder: (appCtx, child) => AdaptiveShellScope(
        designSystem: AppDesignSystem.material,
        child: child ?? const SizedBox.shrink(),
      ),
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
          final bodyViews = buildShellIndexedStack();

          return Scaffold(
            appBar: AppBar(
              titleSpacing: isDesktop ? NavigationToolbar.kMiddleSpacing : 8,
              title: ShellBrandHeaderTitle(
                designSystem: AppDesignSystem.material,
                isDesktop: isDesktop,
                hasBucketToolbar: widget.session.listBuckets().isNotEmpty,
                fallbackWidth: screenWidth,
                bucketToolbarBuilder: (_, availWidth) =>
                    _buildBucketDropdown(homeContext, availWidth),
              ),
              actions: [
                if (isShellReadOnlyOobRecovery)
                  Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 4.0),
                    child: Center(
                      child: ShellReadOnlyOobBadge(
                        designSystem: AppDesignSystem.material,
                        isDesktop: isDesktop,
                      ),
                    ),
                  )
                else if (isShellGatewayActive)
                  Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 4.0),
                    child: Center(
                      child: ShellDevnetActiveBadge(
                        designSystem: AppDesignSystem.material,
                        isDesktop: isDesktop,
                      ),
                    ),
                  ),
                ShellSettingsButton(
                  designSystem: AppDesignSystem.material,
                  focusNode: settingsButtonFocusNode,
                  onPressed: () => _openSettings(homeContext),
                ),
                const SizedBox(width: 8),
              ],
            ),
            body: isDesktop
                ? Row(
                    children: [
                      Semantics(
                        container: true,
                        attributedLabel: AppAccessibility.attributed(
                          homeContext,
                          l10n.desktopNavRailSemantic,
                        ),
                        child: NavigationRail(
                          key: AppKeys.appNavigationRail,
                          selectedIndex: activeNavIndex,
                          onDestinationSelected: (index) =>
                              onShellNavigationSelect(homeContext, index),
                          labelType: NavigationRailLabelType.all,
                          minWidth: 80,
                          destinations: [
                            NavigationRailDestination(
                              icon: const Icon(
                                Icons.vpn_key_outlined,
                                key: AppKeys.navConnection,
                              ),
                              selectedIcon: const Icon(
                                Icons.vpn_key,
                                key: AppKeys.navConnection,
                              ),
                              label: Text(l10n.navConnectionShort),
                            ),
                            NavigationRailDestination(
                              icon: const Icon(
                                Icons.folder_outlined,
                                key: AppKeys.navExplorer,
                              ),
                              selectedIcon: const Icon(
                                Icons.folder,
                                key: AppKeys.navExplorer,
                              ),
                              label: Text(l10n.navBucketsShort),
                            ),
                          ],
                        ),
                      ),
                      const VerticalDivider(width: 1, thickness: 1),
                      Expanded(child: bodyViews),
                    ],
                  )
                : bodyViews,
            bottomNavigationBar: isDesktop
                ? null
                : NavigationBar(
                    key: AppKeys.appNavigationBar,
                    selectedIndex: activeNavIndex,
                    onDestinationSelected: (index) =>
                        onShellNavigationSelect(homeContext, index),
                    destinations: [
                      NavigationDestination(
                        key: AppKeys.navConnection,
                        icon: const Icon(Icons.vpn_key_outlined),
                        selectedIcon: const Icon(Icons.vpn_key),
                        label: l10n.navConnectionVault,
                      ),
                      NavigationDestination(
                        key: AppKeys.navExplorer,
                        icon: const Icon(Icons.folder_outlined),
                        selectedIcon: const Icon(Icons.folder),
                        label: l10n.navStorageExplorer,
                      ),
                    ],
                  ),
          );
        },
      ),
    );
  }

  Widget _buildBucketDropdown(
    BuildContext homeContext, [
    double? availableWidth,
  ]) {
    final buckets = widget.session.listBuckets();
    if (buckets.isEmpty) return const SizedBox.shrink();
    final selected = resolveSelectedBucket(buckets);

    return ShellBucketToolbar(
      designSystem: AppDesignSystem.material,
      buckets: buckets,
      selectedBucket: selected,
      availableWidth: availableWidth,
      isReadOnly: isShellReadOnlyOobRecovery,
      addBucketFocusNode: addBucketFocusNode,
      deleteBucketFocusNode: deleteBucketFocusNode,
      onAddBucket: () => unawaited(
        showShellAddBucketDialog(
          homeContext,
          designSystem: AppDesignSystem.material,
        ),
      ),
      onDeleteBucket: (bucket) => unawaited(
        showShellDeleteBucketDialog(
          homeContext,
          bucket,
          designSystem: AppDesignSystem.material,
        ),
      ),
      selectorBuilder: (ctx, items, activeBucket, maxLabelWidth) {
        final colorScheme = Theme.of(homeContext).colorScheme;
        return Container(
          constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
          decoration: BoxDecoration(
            color: colorScheme.surfaceContainerHighest.withAlpha(90),
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: colorScheme.outline.withAlpha(80)),
          ),
          child: DropdownButtonHideUnderline(
            child: DropdownButton<String>(
              key: AppKeys.dropdownBucket,
              focusNode: bucketDropdownFocusNode,
              value: activeBucket,
              dropdownColor: colorScheme.surface,
              items: items.map((b) {
                return DropdownMenuItem<String>(
                  value: b,
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(
                        Icons.folder_shared,
                        size: 16,
                        color: Colors.blueAccent,
                      ),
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
          ),
        );
      },
    );
  }
}
