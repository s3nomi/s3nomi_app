import 'dart:async' show unawaited;
import 'package:fluent_ui/fluent_ui.dart';
import 'package:flutter/material.dart'
    show Material, MaterialType, Scaffold, ScaffoldMessenger, Theme;
import 'package:flutter/services.dart' show TextInputAction;
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/theme_colors.dart';
import '../widgets/s3nomi_snake_icon.dart';
import 'adaptive_settings_dialog.dart';
import 'shell_navigation_mixin.dart';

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

class _FluentShellState extends State<FluentShell> with ShellNavigationMixin<FluentShell> {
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
        onThemeChanged: widget.onThemeChanged,
        onVaultLocked: handleShellVaultLocked,
        backgroundColor: FluentTheme.of(context).scaffoldBackgroundColor,
        isFluent: true,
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
        final fluentTheme = ThemeColors.buildFluentTheme(presetDetails, brightness);
        final materialTheme = ThemeColors.buildMaterialTheme(presetDetails, brightness);

        return FluentApp(
          onGenerateTitle: (ctx) => ctx.l10n.appTitle,
          locale: widget.locale,
          debugShowCheckedModeBanner: false,
          theme: fluentTheme,
          builder: (appCtx, child) => Theme(
            data: materialTheme,
            child: ScaffoldMessenger(
              child: child ?? const SizedBox.shrink(),
            ),
          ),
          localizationsDelegates: const [
            FluentLocalizations.delegate,
            ...AppLocalizations.localizationsDelegates,
          ],
          supportedLocales: AppLocalizations.supportedLocales,
          home: LayoutBuilder(
            builder: (homeContext, constraints) {
              final l10n = homeContext.l10n;
              final screenWidth = constraints.maxWidth.isFinite
                  ? constraints.maxWidth
                  : MediaQuery.of(homeContext).size.width;
              final screenMode = widget.session.resolveScreenLayout(widthDp: screenWidth);
              final isDesktop = screenMode == AppScreenMode.desktopTablet;
              final devnetFg = brightness == Brightness.dark
                  ? const Color(0xFF69F0AE)
                  : const Color(0xFF1B5E20);

              final bodyContent = Scaffold(
                backgroundColor: Colors.transparent,
                body: Material(
                  type: MaterialType.transparency,
                  child: buildShellIndexedStack(),
                ),
              );

              return NavigationView(
                titleBar: Container(
                  constraints: const BoxConstraints(minHeight: 48),
                  padding: EdgeInsets.symmetric(horizontal: isDesktop ? 16 : 8),
                  child: Row(
                    children: [
                      Expanded(
                        child: Semantics(
                          header: true,
                          child: LayoutBuilder(
                            builder: (headerCtx, headerConstraints) {
                              final availWidth = headerConstraints.maxWidth.isFinite
                                  ? headerConstraints.maxWidth
                                  : screenWidth;
                              return Row(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  const S3nomiSnakeIcon(key: Key('appbar_snake_icon'), size: 24),
                                  SizedBox(width: isDesktop ? 8 : 4),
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
                                    child: _buildBucketComboBox(homeContext, availWidth),
                                  ),
                                ],
                              );
                            },
                          ),
                        ),
                      ),
                      if (isShellGatewayActive) ...[
                        const SizedBox(width: 8),
                        Semantics(
                          label: l10n.devnetStatusSemantic,
                          child: Container(
                            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                            decoration: BoxDecoration(
                              color: Colors.green.withAlpha(30),
                              borderRadius: BorderRadius.circular(6),
                              border: Border.all(color: devnetFg),
                            ),
                            child: Text(
                              isDesktop ? l10n.devnetActiveBadge : l10n.devnetActiveShortBadge,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                color: devnetFg,
                                fontSize: 11,
                                fontWeight: FontWeight.bold,
                              ),
                            ),
                          ),
                        ),
                      ],
                      const SizedBox(width: 8),
                      Semantics(
                        button: true,
                        label: l10n.settingsTooltip,
                        child: Tooltip(
                          message: l10n.settingsTooltip,
                          child: Focus(
                            skipTraversal: true,
                            child: ConstrainedBox(
                              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                              child: IconButton(
                                key: const Key('open_settings_button'),
                                focusNode: settingsButtonFocusNode,
                                icon: const Icon(FluentIcons.settings, size: 18),
                                onPressed: () => _openSettings(homeContext),
                              ),
                            ),
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
                paneBodyBuilder: (item, body) => bodyContent,
                pane: NavigationPane(
                  selected: activeNavIndex,
                  onChanged: (index) => onShellNavigationSelect(homeContext, index),
                  displayMode: isDesktop ? PaneDisplayMode.expanded : PaneDisplayMode.top,
                  items: [
                    PaneItem(
                      key: const Key('nav_connection'),
                      icon: const Icon(FluentIcons.lock),
                      title: Text(l10n.navConnectionVault),
                      body: const SizedBox.shrink(),
                    ),
                    PaneItem(
                      key: const Key('nav_explorer'),
                      icon: const Icon(FluentIcons.folder),
                      title: Text(l10n.navStorageExplorer),
                      body: const SizedBox.shrink(),
                    ),
                    PaneItem(
                      key: const Key('nav_code_vault'),
                      icon: const Icon(FluentIcons.security_group),
                      title: Text(l10n.navCodeVault),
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

  Widget _buildBucketComboBox(BuildContext homeContext, [double? availableWidth]) {
    final l10n = homeContext.l10n;
    final buckets = widget.session.listBuckets();
    if (buckets.isEmpty) return const SizedBox.shrink();
    final selected = resolveSelectedBucket(buckets);
    final hostWidth = availableWidth ?? MediaQuery.sizeOf(homeContext).width;
    final fixedChrome = 175.0 + (buckets.length > 1 ? 52.0 : 0.0);
    final maxLabelWidth = (hostWidth - fixedChrome).clamp(32.0, 200.0);

    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Flexible(
          child: Semantics(
            button: true,
            label: l10n.bucketSelectorSemantic(selected),
            child: ConstrainedBox(
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              child: ComboBox<String>(
                key: const Key('dropdown_bucket'),
                focusNode: bucketDropdownFocusNode,
                value: selected,
                items: buckets.map((b) {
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
        const SizedBox(width: 4),
        Semantics(
          button: true,
          label: l10n.addNewBucketTooltip,
          child: Tooltip(
            message: l10n.addNewBucketTooltip,
            child: ConstrainedBox(
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              child: IconButton(
                key: const Key('btn_add_bucket'),
                focusNode: addBucketFocusNode,
                icon: const Icon(FluentIcons.add, size: 16),
                onPressed: () => _showAddBucketDialog(homeContext),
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
              child: ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: IconButton(
                  key: const Key('btn_delete_bucket'),
                  focusNode: deleteBucketFocusNode,
                  icon: Icon(FluentIcons.delete, color: Colors.red, size: 16),
                  onPressed: () => _deleteSelectedBucket(homeContext, selected),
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
              return ContentDialog(
                key: const Key('dialog_add_bucket'),
                title: Text(l10n.addStorageBucketTitle),
                content: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(l10n.lazyBucketProvisioningHint),
                    const SizedBox(height: 12),
                    TextBox(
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
                        style: TextStyle(color: Colors.red, fontSize: 12),
                      ),
                    ],
                  ],
                ),
                actions: [
                  Button(
                    key: const Key('btn_cancel_add_bucket'),
                    onPressed: () => Navigator.of(ctx).pop(),
                    child: Text(l10n.cancelUpper),
                  ),
                  FilledButton(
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
          return ContentDialog(
            key: const Key('dialog_delete_bucket'),
            title: Text(l10n.deleteBucketTitle(bucketName)),
            content: Text(l10n.deleteBucketConfirmMessage(bucketName)),
            actions: [
              Button(
                key: const Key('btn_cancel_delete_bucket'),
                onPressed: () => Navigator.of(ctx).pop(),
                child: Text(l10n.cancelUpper),
              ),
              FilledButton(
                key: const Key('btn_confirm_delete_bucket'),
                style: ButtonStyle(
                  backgroundColor: WidgetStatePropertyAll(Colors.red),
                ),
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
