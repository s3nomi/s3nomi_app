import 'package:flutter/material.dart';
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

  const MaterialShell({
    super.key,
    required this.session,
    required this.onThemeChanged,
  });

  @override
  State<MaterialShell> createState() => _MaterialShellState();
}

class _MaterialShellState extends State<MaterialShell> {
  int _currentIndex = 0;
  ObjectMetadata? _inspectingItem;
  String? _drmFilePath;
  String? _drmTitle;
  final FocusNode _settingsButtonFocusNode = FocusNode(debugLabel: 'open_settings_button');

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
    super.dispose();
  }

  void _onNavigationSelect(BuildContext context, int index) {
    setState(() {
      _inspectingItem = null;
      _drmFilePath = null;
      _drmTitle = null;
      _selectedBucket = widget.session.currentBucket();
      _currentIndex = index;
    });
    final names = ['Connection & Vault', 'Storage Explorer', 'Code Vault'];
    if (index < names.length && mounted) {
      AppAccessibility.announce(context, 'Navigated to ${names[index]}');
    }
  }

  @override
  Widget build(BuildContext context) {
    final presetDetails = getPresetDetails(preset: widget.session.getColorPreset());
    final themeMode = widget.session.getThemeMode();
    final flutterThemeMode = _resolveFlutterThemeMode(themeMode);

    return MaterialApp(
      title: 'S3nomi Zero-Knowledge Client',
      debugShowCheckedModeBanner: false,
      themeMode: flutterThemeMode,
      theme: ThemeColors.buildMaterialTheme(presetDetails, Brightness.light),
      darkTheme: ThemeColors.buildMaterialTheme(presetDetails, Brightness.dark),
      home: Builder(
        builder: (homeContext) {
          final screenWidth = MediaQuery.of(homeContext).size.width;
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
                key: ValueKey('explorer_${_selectedBucket}_$_connectionRevision'),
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
                onOpenCodeVault: ({String? filePath, String? title}) {
                  setState(() {
                    _drmFilePath = filePath;
                    _drmTitle = title;
                    _inspectingItem = null;
                    _currentIndex = 2;
                  });
                },
              ),
              SecureCodeView(
                session: widget.session,
                initialFilePath: _drmFilePath,
                customTitle: _drmTitle,
                onBack: () {
                  setState(() {
                    _drmFilePath = null;
                    _drmTitle = null;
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

          return Scaffold(
            appBar: AppBar(
              title: Semantics(
                header: true,
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const S3nomiSnakeIcon(key: Key('appbar_snake_icon')),
                    const SizedBox(width: 10),
                    const Text('S3nomi Client', style: TextStyle(fontWeight: FontWeight.bold)),
                    const SizedBox(width: 14),
                    _buildBucketDropdown(homeContext),
                  ],
                ),
              ),
              actions: [
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 4.0),
                  child: Center(
                    child: Semantics(
                      label: 'Autonomi Devnet status: Active',
                      child: Container(
                        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                        decoration: BoxDecoration(
                          color: Colors.green.withAlpha(30),
                          borderRadius: BorderRadius.circular(12),
                          border: Border.all(color: Colors.green),
                        ),
                        child: const Text(
                          'Autonomi Devnet Active',
                          style: TextStyle(color: Colors.green, fontSize: 12, fontWeight: FontWeight.bold),
                        ),
                      ),
                    ),
                  ),
                ),
                Focus(
                  skipTraversal: true,
                  child: IconButton(
                    key: const Key('open_settings_button'),
                    focusNode: _settingsButtonFocusNode,
                    tooltip: 'Settings & Appearance',
                    icon: const Icon(Icons.settings),
                    onPressed: () => _openSettings(homeContext),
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
                        label: 'Desktop navigation rail',
                        child: NavigationRail(
                          key: const Key('app_navigation_rail'),
                          selectedIndex: activeNavIndex,
                          onDestinationSelected: (index) => _onNavigationSelect(homeContext, index),
                          labelType: NavigationRailLabelType.all,
                          minWidth: 80,
                          destinations: const [
                            NavigationRailDestination(
                              icon: Icon(Icons.vpn_key_outlined, key: Key('nav_connection')),
                              selectedIcon: Icon(Icons.vpn_key, key: Key('nav_connection')),
                              label: Text('Connection'),
                            ),
                            NavigationRailDestination(
                              icon: Icon(Icons.folder_outlined, key: Key('nav_explorer')),
                              selectedIcon: Icon(Icons.folder, key: Key('nav_explorer')),
                              label: Text('Buckets'),
                            ),
                            NavigationRailDestination(
                              icon: Icon(Icons.shield_outlined, key: Key('nav_code_vault')),
                              selectedIcon: Icon(Icons.shield, key: Key('nav_code_vault')),
                              label: Text('Code Vault'),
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
                    destinations: const [
                      NavigationDestination(
                        key: Key('nav_connection'),
                        icon: Icon(Icons.vpn_key_outlined),
                        selectedIcon: Icon(Icons.vpn_key),
                        label: 'Connection & Vault',
                      ),
                      NavigationDestination(
                        key: Key('nav_explorer'),
                        icon: Icon(Icons.folder_outlined),
                        selectedIcon: Icon(Icons.folder),
                        label: 'Storage Explorer',
                      ),
                      NavigationDestination(
                        key: Key('nav_code_vault'),
                        icon: Icon(Icons.shield_outlined),
                        selectedIcon: Icon(Icons.shield),
                        label: 'Code Vault',
                      ),
                    ],
                  ),
          );
        },
      ),
    );
  }

  Widget _buildBucketDropdown(BuildContext homeContext) {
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
                  AppAccessibility.announce(homeContext, 'Switched to bucket $val');
                }
              },
            ),
          ),
        ),
        const SizedBox(width: 4),
        IconButton(
          key: const Key('btn_add_bucket'),
          icon: const Icon(Icons.add_circle_outline, size: 20),
          tooltip: 'Add new bucket',
          onPressed: () => _showAddBucketDialog(homeContext),
        ),
        if (buckets.length > 1) ...[
          const SizedBox(width: 4),
          IconButton(
            key: const Key('btn_delete_bucket'),
            icon: const Icon(Icons.delete_sweep_outlined, color: Colors.redAccent, size: 20),
            tooltip: 'Delete bucket $selected',
            onPressed: () => _deleteSelectedBucket(homeContext, selected),
          ),
        ],
      ],
    );
  }

  void _showAddBucketDialog(BuildContext homeContext) {
    final controller = TextEditingController();
    final inputFocusNode = FocusNode();
    String? errorMessage;
    showDialog(
      context: homeContext,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          key: const Key('dialog_add_bucket'),
          title: const Text('Add Storage Bucket'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'Buckets are provisioned lazily on s3nomi upon the first object upload.',
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('input_new_bucket_name'),
                controller: controller,
                focusNode: inputFocusNode,
                autofocus: true,
                decoration: const InputDecoration(
                  labelText: 'Bucket Name',
                  hintText: 'e.g. archive-vault',
                  border: OutlineInputBorder(),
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
              child: const Text('CANCEL'),
            ),
            ElevatedButton(
              key: const Key('btn_confirm_add_bucket'),
              onPressed: () async {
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
                    errorMessage = 'Bucket "$candidate" already exists';
                  });
                  inputFocusNode.requestFocus();
                  return;
                }
                try {
                  final added = await widget.session.addBucket(name: candidate);
                  if (!added) {
                    if (ctx.mounted) {
                      setDialogState(() {
                        errorMessage = 'Bucket "$candidate" already exists';
                      });
                      inputFocusNode.requestFocus();
                    }
                    return;
                  }
                } catch (e) {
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
                  ScaffoldMessenger.of(homeContext)
                    ..removeCurrentSnackBar()
                    ..showSnackBar(
                      SnackBar(
                        key: const Key('snackbar_bucket_added'),
                        content: Text('Bucket "$candidate" added'),
                      ),
                    );
                  AppAccessibility.announce(homeContext, 'Bucket $candidate added');
                }
              },
              child: const Text('ADD'),
            ),
          ],
        ),
      ),
    );
  }

  void _deleteSelectedBucket(BuildContext homeContext, String bucketName) {
    showDialog(
      context: homeContext,
      builder: (ctx) => AlertDialog(
        key: const Key('dialog_delete_bucket'),
        title: Text('Delete Bucket $bucketName?'),
        content: Text('Are you sure you want to delete bucket "$bucketName" and all its objects?'),
        actions: [
          TextButton(
            key: const Key('btn_cancel_delete_bucket'),
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('CANCEL'),
          ),
          ElevatedButton(
            key: const Key('btn_confirm_delete_bucket'),
            style: ElevatedButton.styleFrom(backgroundColor: Colors.redAccent),
            onPressed: () async {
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
                    ScaffoldMessenger.of(homeContext)
                      ..removeCurrentSnackBar()
                      ..showSnackBar(
                        SnackBar(
                          key: const Key('snackbar_bucket_deleted'),
                          content: Text('Bucket "$bucketName" deleted'),
                        ),
                      );
                    AppAccessibility.announce(homeContext, 'Bucket $bucketName deleted');
                  }
                } else if (homeContext.mounted) {
                  ScaffoldMessenger.of(homeContext)
                    ..removeCurrentSnackBar()
                    ..showSnackBar(
                      SnackBar(
                        key: const Key('snackbar_bucket_delete_error'),
                        content: Text('Failed to delete bucket "$bucketName" on gateway'),
                      ),
                    );
                  AppAccessibility.announce(
                    homeContext,
                    'Failed to delete bucket $bucketName on gateway',
                  );
                }
              } catch (e) {
                if (mounted && homeContext.mounted) {
                  final cleanErr = e
                      .toString()
                      .replaceAll('AnyhowException(', '')
                      .replaceAll(')', '');
                  ScaffoldMessenger.of(homeContext)
                    ..removeCurrentSnackBar()
                    ..showSnackBar(
                      SnackBar(
                        key: const Key('snackbar_bucket_delete_error'),
                        content: Text('Failed to delete bucket "$bucketName": $cleanErr'),
                      ),
                    );
                  AppAccessibility.announce(
                    homeContext,
                    'Failed to delete bucket $bucketName: $cleanErr',
                  );
                }
              }
            },
            child: const Text('DELETE', style: TextStyle(color: Colors.white)),
          ),
        ],
      ),
    );
  }
}
