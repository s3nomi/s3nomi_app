import 'dart:async' show unawaited;
import 'package:flutter/material.dart';
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/theme_colors.dart';
import '../widgets/s3nomi_snake_icon.dart';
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

class _MaterialShellState extends State<MaterialShell> with ShellNavigationMixin<MaterialShell> {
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
        onThemeChanged: widget.onThemeChanged,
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
    final presetDetails = getPresetDetails(preset: widget.session.getColorPreset());
    final themeMode = widget.session.getThemeMode();
    final flutterThemeMode = _resolveFlutterThemeMode(themeMode);

    return MaterialApp(
      onGenerateTitle: (ctx) => ctx.l10n.appTitle,
      locale: widget.locale,
      localizationsDelegates: AppLocalizations.localizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      debugShowCheckedModeBanner: false,
      themeMode: flutterThemeMode,
      theme: ThemeColors.buildMaterialTheme(presetDetails, Brightness.light),
      darkTheme: ThemeColors.buildMaterialTheme(presetDetails, Brightness.dark),
      home: LayoutBuilder(
        builder: (homeContext, constraints) {
          final l10n = homeContext.l10n;
          final screenWidth = constraints.maxWidth.isFinite
              ? constraints.maxWidth
              : MediaQuery.of(homeContext).size.width;
          final screenMode = widget.session.resolveScreenLayout(widthDp: screenWidth);
          final isDesktop = screenMode == AppScreenMode.desktopTablet;
          final bodyViews = buildShellIndexedStack();

          return Scaffold(
            appBar: AppBar(
              titleSpacing: isDesktop ? NavigationToolbar.kMiddleSpacing : 8,
              title: Semantics(
                header: true,
                child: LayoutBuilder(
                  builder: (titleCtx, titleConstraints) {
                    final availWidth = titleConstraints.maxWidth.isFinite
                        ? titleConstraints.maxWidth
                        : screenWidth;
                    return Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        const S3nomiSnakeIcon(key: Key('appbar_snake_icon')),
                        SizedBox(width: isDesktop ? 10 : 6),
                        Flexible(
                          child: Text(
                            l10n.appBarTitle,
                            style: const TextStyle(fontWeight: FontWeight.bold),
                            overflow: TextOverflow.ellipsis,
                            maxLines: 1,
                          ),
                        ),
                        SizedBox(width: isDesktop ? 14 : 6),
                        Flexible(
                          flex: 0,
                          child: _buildBucketDropdown(homeContext, availWidth),
                        ),
                      ],
                    );
                  },
                ),
              ),
              actions: [
                if (isShellGatewayActive)
                  Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 4.0),
                    child: Center(
                      child: Builder(
                        builder: (badgeCtx) {
                          final isDark = Theme.of(badgeCtx).brightness == Brightness.dark;
                          final devnetFg =
                              isDark ? Colors.greenAccent.shade200 : Colors.green.shade900;
                          return Semantics(
                            label: l10n.devnetStatusSemantic,
                            child: Container(
                              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                              decoration: BoxDecoration(
                                color: Colors.green.withAlpha(30),
                                borderRadius: BorderRadius.circular(12),
                                border: Border.all(color: devnetFg),
                              ),
                              child: Text(
                                isDesktop ? l10n.devnetActiveBadge : l10n.devnetActiveShortBadge,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  color: devnetFg,
                                  fontSize: 12,
                                  fontWeight: FontWeight.bold,
                                ),
                              ),
                            ),
                          );
                        },
                      ),
                    ),
                  ),
                Semantics(
                  button: true,
                  label: l10n.settingsTooltip,
                  child: Focus(
                    skipTraversal: true,
                    child: IconButton(
                      key: const Key('open_settings_button'),
                      focusNode: settingsButtonFocusNode,
                      tooltip: l10n.settingsTooltip,
                      constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                      icon: const Icon(Icons.settings),
                      onPressed: () => _openSettings(homeContext),
                    ),
                  ),
                ),
                const SizedBox(width: 8),
              ],
            ),
            body: isDesktop
                ? Row(
                    children: [
                      Semantics(
                        container: true,
                        label: l10n.desktopNavRailSemantic,
                        child: NavigationRail(
                          key: const Key('app_navigation_rail'),
                          selectedIndex: activeNavIndex,
                          onDestinationSelected: (index) =>
                              onShellNavigationSelect(homeContext, index),
                          labelType: NavigationRailLabelType.all,
                          minWidth: 80,
                          destinations: [
                            NavigationRailDestination(
                              icon: const Icon(Icons.vpn_key_outlined, key: Key('nav_connection')),
                              selectedIcon: const Icon(Icons.vpn_key, key: Key('nav_connection')),
                              label: Text(l10n.navConnectionShort),
                            ),
                            NavigationRailDestination(
                              icon: const Icon(Icons.folder_outlined, key: Key('nav_explorer')),
                              selectedIcon: const Icon(Icons.folder, key: Key('nav_explorer')),
                              label: Text(l10n.navBucketsShort),
                            ),
                            NavigationRailDestination(
                              icon: const Icon(Icons.shield_outlined, key: Key('nav_code_vault')),
                              selectedIcon: const Icon(Icons.shield, key: Key('nav_code_vault')),
                              label: Text(l10n.navCodeVault),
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
                    key: const Key('app_navigation_bar'),
                    selectedIndex: activeNavIndex,
                    onDestinationSelected: (index) => onShellNavigationSelect(homeContext, index),
                    destinations: [
                      NavigationDestination(
                        key: const Key('nav_connection'),
                        icon: const Icon(Icons.vpn_key_outlined),
                        selectedIcon: const Icon(Icons.vpn_key),
                        label: l10n.navConnectionVault,
                      ),
                      NavigationDestination(
                        key: const Key('nav_explorer'),
                        icon: const Icon(Icons.folder_outlined),
                        selectedIcon: const Icon(Icons.folder),
                        label: l10n.navStorageExplorer,
                      ),
                      NavigationDestination(
                        key: const Key('nav_code_vault'),
                        icon: const Icon(Icons.shield_outlined),
                        selectedIcon: const Icon(Icons.shield),
                        label: l10n.navCodeVault,
                      ),
                    ],
                  ),
          );
        },
      ),
    );
  }

  Widget _buildBucketDropdown(BuildContext homeContext, [double? availableWidth]) {
    final l10n = homeContext.l10n;
    final buckets = widget.session.listBuckets();
    if (buckets.isEmpty) return const SizedBox.shrink();
    final selected = resolveSelectedBucket(buckets);
    final hostWidth = availableWidth ?? MediaQuery.sizeOf(homeContext).width;
    final fixedChrome = 160.0 + (buckets.length > 1 ? 52.0 : 0.0);
    final maxLabelWidth = (hostWidth - fixedChrome).clamp(32.0, 200.0);

    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Flexible(
          child: Semantics(
            button: true,
            label: l10n.bucketSelectorSemantic(selected),
            child: Container(
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
              decoration: BoxDecoration(
                color: Theme.of(homeContext).colorScheme.surfaceContainerHighest.withAlpha(90),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: Theme.of(homeContext).colorScheme.outline.withAlpha(80)),
              ),
              child: DropdownButtonHideUnderline(
                child: DropdownButton<String>(
                  key: const Key('dropdown_bucket'),
                  focusNode: bucketDropdownFocusNode,
                  value: selected,
                  dropdownColor: Theme.of(homeContext).colorScheme.surface,
                  items: buckets.map((b) {
                    return DropdownMenuItem<String>(
                      value: b,
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Icon(Icons.folder_shared, size: 16, color: Colors.blueAccent),
                          const SizedBox(width: 6),
                          Flexible(
                            child: ConstrainedBox(
                              constraints: BoxConstraints(maxWidth: maxLabelWidth),
                              child: Text(
                                b,
                                overflow: TextOverflow.ellipsis,
                                maxLines: 1,
                                style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 13),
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
            ),
          ),
        ),
        const SizedBox(width: 4),
        Semantics(
          button: true,
          label: l10n.addNewBucketTooltip,
          child: IconButton(
            key: const Key('btn_add_bucket'),
            focusNode: addBucketFocusNode,
            icon: const Icon(Icons.add_circle_outline, size: 20),
            tooltip: l10n.addNewBucketTooltip,
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            onPressed: () => _showAddBucketDialog(homeContext),
          ),
        ),
        if (buckets.length > 1) ...[
          const SizedBox(width: 4),
          Semantics(
            button: true,
            label: l10n.deleteBucketTooltip(selected),
            child: IconButton(
              key: const Key('btn_delete_bucket'),
              focusNode: deleteBucketFocusNode,
              icon: const Icon(Icons.delete_sweep_outlined, color: Colors.redAccent, size: 20),
              tooltip: l10n.deleteBucketTooltip(selected),
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              onPressed: () => _deleteSelectedBucket(homeContext, selected),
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
      showDialog<void>(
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
              return AlertDialog(
                key: const Key('dialog_add_bucket'),
                title: Text(l10n.addStorageBucketTitle),
                content: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(l10n.lazyBucketProvisioningHint),
                    const SizedBox(height: 12),
                    TextField(
                      key: const Key('input_new_bucket_name'),
                      controller: controller,
                      focusNode: inputFocusNode,
                      autofocus: true,
                      textInputAction: TextInputAction.done,
                      onSubmitted: (_) => unawaited(submit()),
                      decoration: InputDecoration(
                        labelText: l10n.bucketNameLabel,
                        hintText: l10n.bucketNameHint,
                        border: const OutlineInputBorder(),
                      ),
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
                        style: TextStyle(color: Theme.of(ctx).colorScheme.error, fontSize: 12),
                      ),
                    ],
                  ],
                ),
                actions: [
                  TextButton(
                    key: const Key('btn_cancel_add_bucket'),
                    onPressed: () => Navigator.of(ctx).pop(),
                    child: Text(l10n.cancelUpper),
                  ),
                  ElevatedButton(
                    key: const Key('btn_confirm_add_bucket'),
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
      showDialog(
        context: homeContext,
        builder: (ctx) {
          final l10n = ctx.l10n;
          return AlertDialog(
            key: const Key('dialog_delete_bucket'),
            title: Text(l10n.deleteBucketTitle(bucketName)),
            content: Text(l10n.deleteBucketConfirmMessage(bucketName)),
            actions: [
              TextButton(
                key: const Key('btn_cancel_delete_bucket'),
                onPressed: () => Navigator.of(ctx).pop(),
                child: Text(l10n.cancelUpper),
              ),
              ElevatedButton(
                key: const Key('btn_confirm_delete_bucket'),
                style: ElevatedButton.styleFrom(backgroundColor: Colors.redAccent),
                onPressed: () => unawaited(
                  confirmDeleteBucketDialog(
                    homeContext: homeContext,
                    dialogContext: ctx,
                    bucketName: bucketName,
                    isSubmitting: () => isSubmitting,
                    setSubmitting: (v) => isSubmitting = v,
                  ),
                ),
                child: Text(l10n.deleteUpper, style: const TextStyle(color: Colors.white)),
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
