import 'dart:async' show unawaited;

import 'package:cupertino_ui/cupertino_ui.dart';
import 'package:material_ui/material_ui.dart'
    show Material, MaterialType, Scaffold, ScaffoldMessenger, Theme;

import '../constants/widget_keys.dart';
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/theme_colors.dart';
import '../widgets/adaptive/adaptive_context.dart';
import '../widgets/adaptive/shell_chrome_widgets.dart';
import 'adaptive_settings_dialog.dart';
import 'shell_navigation_mixin.dart';

class CupertinoShell extends StatefulWidget {
  final S3NomiSession session;
  final VoidCallback onThemeChanged;
  final Locale? locale;

  const CupertinoShell({
    super.key,
    required this.session,
    required this.onThemeChanged,
    this.locale,
  });

  @override
  State<CupertinoShell> createState() => _CupertinoShellState();
}

class _CupertinoShellState extends State<CupertinoShell>
    with ShellNavigationMixin<CupertinoShell> {
  @override
  S3NomiSession get shellSession => widget.session;

  @override
  void didUpdateWidget(CupertinoShell oldWidget) {
    super.didUpdateWidget(oldWidget);
    syncShellSessionOnUpdate(oldWidget.session);
  }

  void _openSettings(BuildContext context) {
    unawaited(
      showAdaptiveSettingsSheet(
        context: context,
        session: widget.session,
        onThemeChanged: widget.onThemeChanged,
        onVaultLocked: handleShellVaultLocked,
        backgroundColor: CupertinoTheme.of(context).scaffoldBackgroundColor,
        isCupertino: true,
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
        final cupertinoTheme = ThemeColors.buildCupertinoTheme(
          presetDetails,
          brightness,
        );
        final materialTheme = ThemeColors.buildMaterialTheme(
          presetDetails,
          brightness,
        );

        return CupertinoApp(
          onGenerateTitle: (ctx) => ctx.l10n.appTitle,
          locale: widget.locale,
          debugShowCheckedModeBanner: false,
          theme: cupertinoTheme,
          builder: (appCtx, child) => AdaptiveShellScope(
            designSystem: AppDesignSystem.cupertino,
            child: Theme(
              data: materialTheme,
              child: ScaffoldMessenger(child: child ?? const SizedBox.shrink()),
            ),
          ),
          localizationsDelegates: s3nomiLocalizationsDelegates,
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
                backgroundColor: CupertinoColors.transparent,
                body: Material(
                  type: MaterialType.transparency,
                  child: buildShellIndexedStack(),
                ),
              );

              return CupertinoPageScaffold(
                navigationBar: ShellCupertinoNavigationBar(
                  child: ShellBrandAndStatusHeader(
                    designSystem: AppDesignSystem.cupertino,
                    isDesktop: isDesktop,
                    isGatewayActive: isShellGatewayActive,
                    compactBadgeOnly: true,
                    screenWidth: screenWidth,
                    settingsFocusNode: settingsButtonFocusNode,
                    onOpenSettings: () => _openSettings(homeContext),
                    bucketToolbarBuilder: (_, availWidth) =>
                        _buildBucketPicker(homeContext, availWidth),
                  ),
                ),
                child: SafeArea(
                  child: isDesktop
                      ? Row(
                          children: [
                            Semantics(
                              container: true,
                              label: l10n.desktopNavRailSemantic,
                              child: Container(
                                width: 100,
                                decoration: BoxDecoration(
                                  border: Border(
                                    right: BorderSide(
                                      color: CupertinoColors.separator
                                          .resolveFrom(homeContext),
                                      width: 1,
                                    ),
                                  ),
                                ),
                                child: Column(
                                  children: [
                                    const SizedBox(height: 16),
                                    _buildSidebarItem(
                                      context: homeContext,
                                      key: AppKeys.navConnection,
                                      icon: CupertinoIcons.lock,
                                      label: l10n.navVaultShort,
                                      isSelected: activeNavIndex == 0,
                                      onTap: () => onShellNavigationSelect(
                                        homeContext,
                                        0,
                                      ),
                                    ),
                                    const SizedBox(height: 12),
                                    _buildSidebarItem(
                                      context: homeContext,
                                      key: AppKeys.navExplorer,
                                      icon: CupertinoIcons.folder,
                                      label: l10n.navStorageShort,
                                      isSelected: activeNavIndex == 1,
                                      onTap: () => onShellNavigationSelect(
                                        homeContext,
                                        1,
                                      ),
                                    ),
                                    const SizedBox(height: 12),
                                    _buildSidebarItem(
                                      context: homeContext,
                                      key: AppKeys.navCodeVault,
                                      icon: CupertinoIcons.shield,
                                      label: l10n.navCodeVault,
                                      isSelected: activeNavIndex == 2,
                                      onTap: () => onShellNavigationSelect(
                                        homeContext,
                                        2,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ),
                            Expanded(child: bodyContent),
                          ],
                        )
                      : Column(
                          children: [
                            Expanded(child: bodyContent),
                            CupertinoTabBar(
                              key: AppKeys.appNavigationBar,
                              height:
                                  (50.0 +
                                          (MediaQuery.textScalerOf(homeContext)
                                                      .scale(10.0) -
                                                  10.0) *
                                              1.8)
                                      .clamp(50.0, 76.0),
                              currentIndex: activeNavIndex,
                              onTap: (index) =>
                                  onShellNavigationSelect(homeContext, index),
                              items: [
                                BottomNavigationBarItem(
                                  key: AppKeys.navConnection,
                                  icon: const Icon(CupertinoIcons.lock),
                                  label: l10n.navConnectionShort,
                                ),
                                BottomNavigationBarItem(
                                  key: AppKeys.navExplorer,
                                  icon: const Icon(CupertinoIcons.folder),
                                  label: l10n.navStorageShort,
                                ),
                                BottomNavigationBarItem(
                                  key: AppKeys.navCodeVault,
                                  icon: const Icon(CupertinoIcons.shield),
                                  label: l10n.navCodeVault,
                                ),
                              ],
                            ),
                          ],
                        ),
                ),
              );
            },
          ),
        );
      },
    );
  }

  Widget _buildSidebarItem({
    required BuildContext context,
    required Key key,
    required IconData icon,
    required String label,
    required bool isSelected,
    required VoidCallback onTap,
  }) {
    final cupertinoTheme = CupertinoTheme.of(context);
    final primary = cupertinoTheme.primaryColor;
    final isDark = AdaptiveShellStyle.resolveIsDark(
      context,
      designSystem: AppDesignSystem.cupertino,
    );
    final unselectedColor = isDark
        ? const Color(0xFFAEAEB2)
        : const Color(0xFF3A3A3C);
    return Semantics(
      button: true,
      selected: isSelected,
      label: label,
      child: CupertinoButton(
        key: key,
        minimumSize: const Size(48, 48),
        padding: const EdgeInsets.symmetric(vertical: 8),
        onPressed: onTap,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, size: 26, color: isSelected ? primary : unselectedColor),
            const SizedBox(height: 4),
            Text(
              label,
              style: TextStyle(
                fontSize: 11,
                fontWeight: isSelected ? FontWeight.bold : FontWeight.normal,
                color: isSelected ? primary : unselectedColor,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildBucketPicker(
    BuildContext homeContext, [
    double? availableWidth,
  ]) {
    final buckets = widget.session.listBuckets();
    if (buckets.isEmpty) return const SizedBox.shrink();
    final selected = resolveSelectedBucket(buckets);
    final l10n = homeContext.l10n;
    final textColor = CupertinoTheme.of(homeContext).textTheme.textStyle.color;

    return ShellBucketToolbar(
      designSystem: AppDesignSystem.cupertino,
      buckets: buckets,
      selectedBucket: selected,
      availableWidth: availableWidth,
      addBucketFocusNode: addBucketFocusNode,
      deleteBucketFocusNode: deleteBucketFocusNode,
      onAddBucket: () => unawaited(
        showShellAddBucketDialog(
          homeContext,
          designSystem: AppDesignSystem.cupertino,
        ),
      ),
      onDeleteBucket: (bucket) => unawaited(
        showShellDeleteBucketDialog(
          homeContext,
          bucket,
          designSystem: AppDesignSystem.cupertino,
        ),
      ),
      selectorBuilder: (ctx, items, activeBucket, maxLabelWidth) {
        return CupertinoButton(
          key: AppKeys.dropdownBucket,
          focusNode: bucketDropdownFocusNode,
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
          minimumSize: const Size(48, 48),
          onPressed: () {
            bool didPopBucketSheet = false;
            void closeBucketSheet(BuildContext popupCtx, [String? bucket]) {
              if (didPopBucketSheet) return;
              didPopBucketSheet = true;
              if (popupCtx.mounted &&
                  (ModalRoute.of(popupCtx)?.isCurrent ?? false)) {
                Navigator.of(popupCtx).pop(bucket);
              }
            }

            unawaited(
              showCupertinoModalPopup<String>(
                    context: homeContext,
                    builder: (popupCtx) => PopScope(
                      onPopInvokedWithResult: (didPop, _) {
                        if (didPop) {
                          didPopBucketSheet = true;
                        }
                      },
                      child: CupertinoActionSheet(
                        actions: items.map((b) {
                          return CupertinoActionSheetAction(
                            onPressed: () => closeBucketSheet(popupCtx, b),
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              mainAxisAlignment: MainAxisAlignment.center,
                              children: [
                                const Icon(
                                  CupertinoIcons.folder,
                                  size: 16,
                                  color: CupertinoColors.activeBlue,
                                ),
                                const SizedBox(width: 6),
                                Flexible(
                                  child: Text(
                                    b,
                                    overflow: TextOverflow.ellipsis,
                                    maxLines: 1,
                                    style: TextStyle(
                                      fontWeight: b == activeBucket
                                          ? FontWeight.bold
                                          : FontWeight.normal,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          );
                        }).toList(),
                        cancelButton: CupertinoActionSheetAction(
                          isDefaultAction: true,
                          onPressed: () => closeBucketSheet(popupCtx),
                          child: Text(l10n.cancelUpper),
                        ),
                      ),
                    ),
                  )
                  .then((val) {
                    if (val != null && homeContext.mounted) {
                      selectBucketFromShell(homeContext, val);
                    }
                  })
                  .whenComplete(() {
                    if (mounted) {
                      AppAccessibility.restoreFocus(bucketDropdownFocusNode);
                    }
                  }),
            );
          },
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(
                CupertinoIcons.folder,
                size: 16,
                color: CupertinoColors.activeBlue,
              ),
              const SizedBox(width: 6),
              Flexible(
                child: ConstrainedBox(
                  constraints: BoxConstraints(maxWidth: maxLabelWidth),
                  child: Text(
                    activeBucket,
                    overflow: TextOverflow.ellipsis,
                    maxLines: 1,
                    style: TextStyle(
                      fontWeight: FontWeight.bold,
                      fontSize: 13,
                      color: textColor,
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 4),
              Icon(
                CupertinoIcons.chevron_down,
                size: 12,
                color: CupertinoColors.secondaryLabel.resolveFrom(homeContext),
              ),
            ],
          ),
        );
      },
    );
  }
}
