import 'package:flutter/material.dart';
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/theme_colors.dart';
import '../views/bucket_explorer_view.dart';
import '../views/connection_view.dart';
import '../views/durability_inspector_view.dart';
import '../views/secure_code_view.dart';
import '../widgets/s3nomi_snake_icon.dart';
import 'adaptive_settings_dialog.dart';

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

class _MaterialShellState extends State<MaterialShell> {
  int _currentIndex = 0;
  ObjectMetadata? _inspectingItem;
  String? _drmFilePath;
  String? _drmTitle;
  String? _drmBucket;
  final FocusNode _settingsButtonFocusNode = FocusNode(debugLabel: 'open_settings_button');
  final FocusNode _addBucketFocusNode = FocusNode(debugLabel: 'btn_add_bucket');
  final FocusNode _deleteBucketFocusNode = FocusNode(debugLabel: 'btn_delete_bucket');

  void _openSettings(BuildContext context) {
    showAdaptiveSettingsSheet(
      context: context,
      session: widget.session,
      onThemeChanged: widget.onThemeChanged,
      backgroundColor: Theme.of(context).scaffoldBackgroundColor,
      returnFocusNode: _settingsButtonFocusNode,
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

  String _selectedBucket = '';
  int _connectionRevision = 0;

  @override
  void initState() {
    super.initState();
    _selectedBucket = widget.session.currentBucket();
  }

  @override
  void dispose() {
    _settingsButtonFocusNode.dispose();
    _addBucketFocusNode.dispose();
    _deleteBucketFocusNode.dispose();
    super.dispose();
  }

  void _onNavigationSelect(BuildContext context, int index) {
    final l10n = context.l10n;
    setState(() {
      _inspectingItem = null;
      _drmFilePath = null;
      _drmTitle = null;
      _drmBucket = null;
      _selectedBucket = widget.session.currentBucket();
      _currentIndex = index;
    });
    final names = [
      l10n.navConnectionVault,
      l10n.navStorageExplorer,
      l10n.navCodeVault,
    ];
    if (index < names.length && mounted) {
      AppAccessibility.announce(
        context,
        l10n.navigatedToAnnouncement(names[index]),
      );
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
          final activeNavIndex = _inspectingItem != null ? 1 : _currentIndex;

          final Widget bodyViews = IndexedStack(
            index: _inspectingItem != null ? 3 : _currentIndex,
            children: [
              ConnectionView(
                session: widget.session,
                onConnected: () {
                  setState(() {
                    _selectedBucket = widget.session.currentBucket();
                    _connectionRevision++;
                    _currentIndex = 1;
                  });
                },
              ),
              BucketExplorerView(
                key: ValueKey('explorer_$_connectionRevision'),
                session: widget.session,
                isActive: _inspectingItem == null && _currentIndex == 1,
                selectedBucket: _selectedBucket.isNotEmpty ? _selectedBucket : null,
                onBucketsUpdated: () {
                  if (mounted) {
                    setState(() {
                      _selectedBucket = widget.session.currentBucket();
                    });
                  }
                },
                onInspectDurability: (item) {
                  setState(() {
                    _inspectingItem = item;
                  });
                },
                onOpenCodeVault: ({String? filePath, String? title, String? bucket}) {
                  setState(() {
                    _drmFilePath = filePath;
                    _drmTitle = title;
                    _drmBucket = bucket ?? widget.session.currentBucket();
                    _inspectingItem = null;
                    _currentIndex = 2;
                  });
                },
              ),
              SecureCodeView(
                session: widget.session,
                initialFilePath: _drmFilePath,
                customTitle: _drmTitle,
                initialBucket: _drmBucket,
                onBack: () {
                  setState(() {
                    _drmFilePath = null;
                    _drmTitle = null;
                    _drmBucket = null;
                    _currentIndex = 1;
                  });
                },
              ),
              if (_inspectingItem != null)
                DurabilityInspectorView(
                  item: _inspectingItem,
                  onBack: () {
                    setState(() {
                      _inspectingItem = null;
                    });
                  },
                ),
            ],
          );

          final cfg = widget.session.getConfig();
          final isGatewayActive = cfg.endpoint.trim().isNotEmpty &&
              cfg.accessKey.trim().isNotEmpty &&
              cfg.secretKey.trim().isNotEmpty;

          return Scaffold(
            appBar: AppBar(
              title: Semantics(
                header: true,
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const S3nomiSnakeIcon(key: Key('appbar_snake_icon')),
                    const SizedBox(width: 10),
                    Flexible(
                      child: Text(
                        l10n.appBarTitle,
                        style: const TextStyle(fontWeight: FontWeight.bold),
                        overflow: TextOverflow.ellipsis,
                        maxLines: 1,
                      ),
                    ),
                    const SizedBox(width: 14),
                    _buildBucketDropdown(homeContext),
                  ],
                ),
              ),
              actions: [
                if (isGatewayActive)
                  Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 4.0),
                    child: Center(
                      child: Builder(
                        builder: (badgeCtx) {
                          final isDark = Theme.of(badgeCtx).brightness == Brightness.dark;
                          final devnetFg = isDark ? Colors.greenAccent.shade200 : Colors.green.shade900;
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
                                l10n.devnetActiveBadge,
                                style: TextStyle(color: devnetFg, fontSize: 12, fontWeight: FontWeight.bold),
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
                      focusNode: _settingsButtonFocusNode,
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
                          onDestinationSelected: (index) => _onNavigationSelect(homeContext, index),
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
                    onDestinationSelected: (index) => _onNavigationSelect(homeContext, index),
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

  Widget _buildBucketDropdown(BuildContext homeContext) {
    final l10n = homeContext.l10n;
    final buckets = widget.session.listBuckets();
    if (buckets.isEmpty) return const SizedBox.shrink();

    final current = widget.session.currentBucket();
    final selected = buckets.contains(_selectedBucket)
        ? _selectedBucket
        : (buckets.contains(current) ? current : buckets.first);

    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
          decoration: BoxDecoration(
            color: Theme.of(homeContext).colorScheme.surfaceContainerHighest.withAlpha(90),
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: Theme.of(homeContext).colorScheme.outline.withAlpha(80)),
          ),
          child: DropdownButtonHideUnderline(
            child: DropdownButton<String>(
              key: const Key('dropdown_bucket'),
              value: selected,
              isDense: true,
              dropdownColor: Theme.of(homeContext).colorScheme.surface,
              items: buckets.map((b) {
                return DropdownMenuItem<String>(
                  value: b,
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(Icons.folder_shared, size: 16, color: Colors.blueAccent),
                      const SizedBox(width: 6),
                      Text(
                        b,
                        style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 13),
                      ),
                    ],
                  ),
                );
              }).toList(),
              onChanged: (val) {
                if (val != null) {
                  widget.session.selectBucket(name: val);
                  setState(() {
                    _inspectingItem = null;
                    _selectedBucket = widget.session.currentBucket();
                  });
                  AppAccessibility.announce(
                    homeContext,
                    l10n.switchedToBucketAnnouncement(val),
                  );
                }
              },
            ),
          ),
        ),
        const SizedBox(width: 4),
        Semantics(
          button: true,
          label: l10n.addNewBucketTooltip,
          child: IconButton(
            key: const Key('btn_add_bucket'),
            focusNode: _addBucketFocusNode,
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
              focusNode: _deleteBucketFocusNode,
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
    showDialog<void>(
      context: homeContext,
      builder: (ctx) => DialogResourceScope(
        tracker: resources,
        child: StatefulBuilder(
          builder: (ctx, setDialogState) {
            final l10n = ctx.l10n;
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
                  onPressed: () async {
                    if (isSubmitting) return;
                    final candidate = controller.text.trim();
                    try {
                      validateBucketName(name: candidate);
                    } catch (e) {
                      setDialogState(() {
                        errorMessage = e.toString().replaceAll('AnyhowException(', '').replaceAll(')', '');
                      });
                      inputFocusNode.requestFocus();
                      return;
                    }
                    if (widget.session.listBuckets().contains(candidate)) {
                      setDialogState(() {
                        errorMessage = l10n.bucketAlreadyExistsError(candidate);
                      });
                      inputFocusNode.requestFocus();
                      return;
                    }
                    isSubmitting = true;
                    try {
                      final added = await widget.session.addBucket(name: candidate);
                      if (!added) {
                        isSubmitting = false;
                        if (ctx.mounted) {
                          setDialogState(() {
                            errorMessage = l10n.bucketAlreadyExistsError(candidate);
                          });
                          inputFocusNode.requestFocus();
                        }
                        return;
                      }
                    } catch (e) {
                      isSubmitting = false;
                      if (ctx.mounted) {
                        setDialogState(() {
                          errorMessage = e.toString().replaceAll('AnyhowException(', '').replaceAll(')', '');
                        });
                        inputFocusNode.requestFocus();
                      }
                      return;
                    }
                    if (ctx.mounted) {
                      Navigator.of(ctx).pop();
                    }
                    if (!mounted) return;
                    setState(() {
                      _inspectingItem = null;
                      _selectedBucket = widget.session.currentBucket();
                    });
                    if (homeContext.mounted) {
                      final homeL10n = homeContext.l10n;
                      ScaffoldMessenger.of(homeContext)
                        ..removeCurrentSnackBar()
                        ..showSnackBar(
                          SnackBar(
                            key: const Key('snackbar_bucket_added'),
                            content: Text(homeL10n.bucketAddedSnackbar(candidate)),
                          ),
                        );
                      AppAccessibility.announce(
                        homeContext,
                        homeL10n.bucketAddedAnnouncement(candidate),
                      );
                    }
                  },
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
        AppAccessibility.restoreFocus(_addBucketFocusNode);
      }
    });
  }

  void _deleteSelectedBucket(BuildContext homeContext, String bucketName) {
    bool isSubmitting = false;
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
              onPressed: () async {
                if (isSubmitting) return;
                isSubmitting = true;
                Navigator.of(ctx).pop();
                try {
                  final deleted = await widget.session.deleteBucket(name: bucketName);
                  if (!mounted) return;
                  if (deleted) {
                    final nextBucket = widget.session.currentBucket();
                    setState(() {
                      _inspectingItem = null;
                      _selectedBucket = nextBucket;
                    });
                    if (homeContext.mounted) {
                      final homeL10n = homeContext.l10n;
                      ScaffoldMessenger.of(homeContext)
                        ..removeCurrentSnackBar()
                        ..showSnackBar(
                          SnackBar(
                            key: const Key('snackbar_bucket_deleted'),
                            content: Text(homeL10n.bucketDeletedSnackbar(bucketName)),
                          ),
                        );
                      AppAccessibility.announce(
                        homeContext,
                        homeL10n.bucketDeletedAnnouncement(bucketName),
                      );
                    }
                  } else if (homeContext.mounted) {
                    final homeL10n = homeContext.l10n;
                    ScaffoldMessenger.of(homeContext)
                      ..removeCurrentSnackBar()
                      ..showSnackBar(
                        SnackBar(
                          key: const Key('snackbar_bucket_delete_error'),
                          content: Text(homeL10n.bucketDeleteGatewayFailedSnackbar(bucketName)),
                        ),
                      );
                    AppAccessibility.announce(
                      homeContext,
                      homeL10n.bucketDeleteGatewayFailedAnnouncement(bucketName),
                    );
                  }
                } catch (e) {
                  if (mounted && homeContext.mounted) {
                    final homeL10n = homeContext.l10n;
                    final cleanErr = e
                        .toString()
                        .replaceAll('AnyhowException(', '')
                        .replaceAll(')', '');
                    ScaffoldMessenger.of(homeContext)
                      ..removeCurrentSnackBar()
                      ..showSnackBar(
                        SnackBar(
                          key: const Key('snackbar_bucket_delete_error'),
                          content: Text(
                            homeL10n.bucketDeleteFailedWithReasonSnackbar(bucketName, cleanErr),
                          ),
                        ),
                      );
                    AppAccessibility.announce(
                      homeContext,
                      homeL10n.bucketDeleteFailedWithReasonAnnouncement(bucketName, cleanErr),
                    );
                  }
                }
              },
              child: Text(l10n.deleteUpper, style: const TextStyle(color: Colors.white)),
            ),
          ],
        );
      },
    ).whenComplete(() {
      if (mounted) {
        AppAccessibility.restoreFocus(_deleteBucketFocusNode, _addBucketFocusNode);
      }
    });
  }
}
