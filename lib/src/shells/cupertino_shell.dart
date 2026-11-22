import 'dart:async' show unawaited;
import 'package:cupertino_ui/cupertino_ui.dart';
import 'package:material_ui/material_ui.dart'
    show Material, MaterialType, Scaffold, ScaffoldMessenger, Theme, Tooltip;
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/theme_colors.dart';
import '../widgets/s3nomi_snake_icon.dart';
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

class _CupertinoShellState extends State<CupertinoShell> with ShellNavigationMixin<CupertinoShell> {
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
    final presetDetails = getPresetDetails(preset: widget.session.getColorPreset());
    final themeMode = widget.session.getThemeMode();

    return Builder(
      builder: (rootCtx) {
        final brightness = ThemeColors.resolveBrightness(rootCtx, themeMode);
        final cupertinoTheme = ThemeColors.buildCupertinoTheme(presetDetails, brightness);
        final materialTheme = ThemeColors.buildMaterialTheme(presetDetails, brightness);

        return CupertinoApp(
          onGenerateTitle: (ctx) => ctx.l10n.appTitle,
          locale: widget.locale,
          debugShowCheckedModeBanner: false,
          theme: cupertinoTheme,
          builder: (appCtx, child) => Theme(
            data: materialTheme,
            child: ScaffoldMessenger(
              child: child ?? const SizedBox.shrink(),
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
              final screenMode = widget.session.resolveScreenLayout(widthDp: screenWidth);
              final isDesktop = screenMode == AppScreenMode.desktopTablet;
              final bodyContent = Scaffold(
                backgroundColor: CupertinoColors.transparent,
                body: Material(
                  type: MaterialType.transparency,
                  child: buildShellIndexedStack(),
                ),
              );

              return CupertinoPageScaffold(
                navigationBar: CupertinoNavigationBar(
                  middle: Semantics(
                    header: true,
                    child: LayoutBuilder(
                      builder: (middleCtx, middleConstraints) {
                        final availWidth = middleConstraints.maxWidth.isFinite
                            ? middleConstraints.maxWidth
                            : screenWidth;
                        return Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            const S3nomiSnakeIcon(key: Key('appbar_snake_icon'), size: 24),
                            SizedBox(width: isDesktop ? 8 : 4),
                            Flexible(
                              child: Text(
                                l10n.appBarTitle,
                                overflow: TextOverflow.ellipsis,
                                maxLines: 1,
                              ),
                            ),
                            SizedBox(width: isDesktop ? 12 : 4),
                            Flexible(
                              flex: 0,
                              child: _buildBucketPicker(homeContext, availWidth),
                            ),
                          ],
                        );
                      },
                    ),
                  ),
                  trailing: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      if (isShellGatewayActive) ...[
                        Semantics(
                          label: l10n.devnetStatusSemantic,
                          child: Container(
                            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                            decoration: BoxDecoration(
                              color: CupertinoColors.activeGreen.withAlpha(30),
                              borderRadius: BorderRadius.circular(10),
                              border: Border.all(
                                color: brightness == Brightness.dark
                                    ? const Color(0xFF69F0AE)
                                    : const Color(0xFF1B5E20),
                              ),
                            ),
                            child: Text(
                              l10n.devnetActiveShortBadge,
                              style: TextStyle(
                                color: brightness == Brightness.dark
                                    ? const Color(0xFF69F0AE)
                                    : const Color(0xFF1B5E20),
                                fontSize: 11,
                                fontWeight: FontWeight.bold,
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(width: 6),
                      ],
                      Semantics(
                        button: true,
                        label: l10n.settingsTooltip,
                        child: Tooltip(
                          message: l10n.settingsTooltip,
                          child: Focus(
                            skipTraversal: true,
                            child: CupertinoButton(
                              key: const Key('open_settings_button'),
                              focusNode: settingsButtonFocusNode,
                              padding: EdgeInsets.zero,
                              minimumSize: const Size(48, 48),
                              onPressed: () => _openSettings(homeContext),
                              child: const Icon(CupertinoIcons.settings, size: 22),
                            ),
                          ),
                        ),
                      ),
                    ],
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
                                      color: CupertinoColors.separator.resolveFrom(homeContext),
                                      width: 1,
                                    ),
                                  ),
                                ),
                                child: Column(
                                  children: [
                                    const SizedBox(height: 16),
                                    _buildSidebarItem(
                                      context: homeContext,
                                      key: const Key('nav_connection'),
                                      icon: CupertinoIcons.lock,
                                      label: l10n.navVaultShort,
                                      isSelected: activeNavIndex == 0,
                                      onTap: () => onShellNavigationSelect(homeContext, 0),
                                    ),
                                    const SizedBox(height: 12),
                                    _buildSidebarItem(
                                      context: homeContext,
                                      key: const Key('nav_explorer'),
                                      icon: CupertinoIcons.folder,
                                      label: l10n.navStorageShort,
                                      isSelected: activeNavIndex == 1,
                                      onTap: () => onShellNavigationSelect(homeContext, 1),
                                    ),
                                    const SizedBox(height: 12),
                                    _buildSidebarItem(
                                      context: homeContext,
                                      key: const Key('nav_code_vault'),
                                      icon: CupertinoIcons.shield,
                                      label: l10n.navCodeVault,
                                      isSelected: activeNavIndex == 2,
                                      onTap: () => onShellNavigationSelect(homeContext, 2),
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
                              key: const Key('app_navigation_bar'),
                              currentIndex: activeNavIndex,
                              onTap: (index) => onShellNavigationSelect(homeContext, index),
                              items: [
                                BottomNavigationBarItem(
                                  key: const Key('nav_connection'),
                                  icon: const Icon(CupertinoIcons.lock),
                                  label: l10n.navConnectionShort,
                                ),
                                BottomNavigationBarItem(
                                  key: const Key('nav_explorer'),
                                  icon: const Icon(CupertinoIcons.folder),
                                  label: l10n.navStorageShort,
                                ),
                                BottomNavigationBarItem(
                                  key: const Key('nav_code_vault'),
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
    final isDark = cupertinoTheme.brightness == Brightness.dark;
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
            Icon(
              icon,
              size: 26,
              color: isSelected ? primary : unselectedColor,
            ),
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

  Widget _buildBucketPicker(BuildContext homeContext, [double? availableWidth]) {
    final l10n = homeContext.l10n;
    final buckets = widget.session.listBuckets();
    if (buckets.isEmpty) return const SizedBox.shrink();
    final selected = resolveSelectedBucket(buckets);
    final textColor = CupertinoTheme.of(homeContext).textTheme.textStyle.color;
    final screenWidth = MediaQuery.sizeOf(homeContext).width;
    final effectiveWidth = availableWidth != null && availableWidth < screenWidth - 110
        ? availableWidth
        : screenWidth - 110;
    final fixedChrome = 150.0 + (buckets.length > 1 ? 52.0 : 0.0);
    final maxLabelWidth = (effectiveWidth - fixedChrome).clamp(32.0, 200.0);

    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Flexible(
          child: Semantics(
            button: true,
            label: l10n.bucketSelectorSemantic(selected),
            child: CupertinoButton(
              key: const Key('dropdown_bucket'),
              focusNode: bucketDropdownFocusNode,
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
              minimumSize: const Size(48, 48),
              onPressed: () {
                unawaited(
                  showCupertinoModalPopup<String>(
                    context: homeContext,
                    builder: (popupCtx) => CupertinoActionSheet(
                      actions: buckets.map((b) {
                        return CupertinoActionSheetAction(
                          onPressed: () => Navigator.of(popupCtx).pop(b),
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
                                    fontWeight: b == selected ? FontWeight.bold : FontWeight.normal,
                                  ),
                                ),
                              ),
                            ],
                          ),
                        );
                      }).toList(),
                      cancelButton: CupertinoActionSheetAction(
                        isDefaultAction: true,
                        onPressed: () => Navigator.of(popupCtx).pop(),
                        child: Text(l10n.cancelUpper),
                      ),
                    ),
                  ).then((val) {
                    if (val != null && homeContext.mounted) {
                      selectBucketFromShell(homeContext, val);
                    }
                  }).whenComplete(() {
                    if (mounted) {
                      AppAccessibility.restoreFocus(bucketDropdownFocusNode);
                    }
                  }),
                );
              },
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Icon(CupertinoIcons.folder, size: 16, color: CupertinoColors.activeBlue),
                  const SizedBox(width: 6),
                  ConstrainedBox(
                    constraints: BoxConstraints(maxWidth: maxLabelWidth),
                    child: Text(
                      selected,
                      overflow: TextOverflow.ellipsis,
                      maxLines: 1,
                      style: TextStyle(
                        fontWeight: FontWeight.bold,
                        fontSize: 13,
                        color: textColor,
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
            ),
          ),
        ),
        const SizedBox(width: 4),
        Semantics(
          button: true,
          label: l10n.addNewBucketTooltip,
          child: Tooltip(
            message: l10n.addNewBucketTooltip,
            child: CupertinoButton(
              key: const Key('btn_add_bucket'),
              focusNode: addBucketFocusNode,
              padding: const EdgeInsets.all(4),
              minimumSize: const Size(48, 48),
              onPressed: () => _showAddBucketDialog(homeContext),
              child: const Icon(
                CupertinoIcons.add_circled,
                size: 18,
              ),
            ),
          ),
        ),
        if (buckets.length > 1) ...[
          const SizedBox(width: 4),
          Semantics(
            button: true,
            label: l10n.deleteBucketTooltip(selected),
            child: Tooltip(
              message: l10n.deleteBucketTooltip(selected),
              child: CupertinoButton(
                key: const Key('btn_delete_bucket'),
                focusNode: deleteBucketFocusNode,
                padding: const EdgeInsets.all(4),
                minimumSize: const Size(48, 48),
                onPressed: () => _deleteSelectedBucket(homeContext, selected),
                child: const Icon(
                  CupertinoIcons.trash,
                  color: CupertinoColors.systemRed,
                  size: 18,
                ),
              ),
            ),
          ),
        ],
      ],
    );
  }

  void _showAddBucketDialog(BuildContext homeContext) {
    final resources = DialogResourceTracker();
    final controller = resources.controller;
    final inputFocusNode = resources.focusNode;
    String? errorMessage;
    bool isSubmitting = false;
    unawaited(
      showCupertinoDialog<void>(
        context: homeContext,
        builder: (ctx) => DialogResourceScope(
          tracker: resources,
          child: StatefulBuilder(
            builder: (ctx, setDialogState) {
              final l10n = ctx.l10n;
              Future<void> submit() => submitAddBucketDialog(
                    homeContext: homeContext,
                    dialogContext: ctx,
                    controller: controller,
                    inputFocusNode: inputFocusNode,
                    setErrorMessage: (err) => setDialogState(() => errorMessage = err),
                    isSubmitting: () => isSubmitting,
                    setSubmitting: (v) => isSubmitting = v,
                  );
              return CupertinoAlertDialog(
                key: const Key('dialog_add_bucket'),
                title: Text(l10n.addStorageBucketTitle),
                content: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const SizedBox(height: 8),
                    Text(l10n.lazyBucketProvisioningHint),
                    const SizedBox(height: 12),
                    CupertinoTextField(
                      key: const Key('input_new_bucket_name'),
                      controller: controller,
                      focusNode: inputFocusNode,
                      autofocus: true,
                      textInputAction: TextInputAction.done,
                      onSubmitted: (_) => unawaited(submit()),
                      placeholder: l10n.bucketNameHint,
                      onChanged: (_) {
                        if (errorMessage != null) {
                          setDialogState(() => errorMessage = null);
                        }
                      },
                    ),
                    if (errorMessage != null) ...[
                      const SizedBox(height: 8),
                      Text(
                        errorMessage!,
                        key: const Key('text_add_bucket_error'),
                        style: const TextStyle(color: CupertinoColors.systemRed, fontSize: 12),
                      ),
                    ],
                  ],
                ),
                actions: [
                  CupertinoDialogAction(
                    key: const Key('btn_cancel_add_bucket'),
                    onPressed: () => Navigator.of(ctx).pop(),
                    child: Text(l10n.cancelUpper),
                  ),
                  CupertinoDialogAction(
                    key: const Key('btn_confirm_add_bucket'),
                    isDefaultAction: true,
                    onPressed: submit,
                    child: Text(l10n.addUpper),
                  ),
                ],
              );
            },
          ),
        ),
      ).whenComplete(() {
        resources.disposeIfNeverMounted();
        if (mounted) {
          AppAccessibility.restoreFocus(addBucketFocusNode);
        }
      }),
    );
  }

  void _deleteSelectedBucket(BuildContext homeContext, String bucketName) {
    bool isSubmitting = false;
    unawaited(
      showCupertinoDialog(
        context: homeContext,
        builder: (ctx) {
          final l10n = ctx.l10n;
          return CupertinoAlertDialog(
            key: const Key('dialog_delete_bucket'),
            title: Text(l10n.deleteBucketTitle(bucketName)),
            content: Text(l10n.deleteBucketConfirmMessage(bucketName)),
            actions: [
              CupertinoDialogAction(
                key: const Key('btn_cancel_delete_bucket'),
                onPressed: () => Navigator.of(ctx).pop(),
                child: Text(l10n.cancelUpper),
              ),
              CupertinoDialogAction(
                key: const Key('btn_confirm_delete_bucket'),
                isDestructiveAction: true,
                onPressed: () => unawaited(
                  confirmDeleteBucketDialog(
                    homeContext: homeContext,
                    dialogContext: ctx,
                    bucketName: bucketName,
                    isSubmitting: () => isSubmitting,
                    setSubmitting: (v) => isSubmitting = v,
                  ),
                ),
                child: Text(l10n.deleteUpper),
              ),
            ],
          );
        },
      ).whenComplete(() {
        if (mounted) {
          AppAccessibility.restoreFocus(deleteBucketFocusNode, addBucketFocusNode);
        }
      }),
    );
  }
}
