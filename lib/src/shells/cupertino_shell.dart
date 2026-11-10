import 'package:flutter/cupertino.dart';
import 'package:flutter/material.dart'
    show
        DefaultMaterialLocalizations,
        DropdownButton,
        DropdownButtonHideUnderline,
        DropdownMenuItem,
        Material,
        MaterialType,
        ScaffoldMessenger,
        SnackBar,
        Theme;
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/theme_colors.dart';
import '../views/bucket_explorer_view.dart';
import '../views/connection_view.dart';
import '../views/durability_inspector_view.dart';
import '../views/secure_code_view.dart';
import '../widgets/s3nomi_snake_icon.dart';
import 'adaptive_settings_dialog.dart';

class CupertinoShell extends StatefulWidget {
  final S3NomiSession session;
  final VoidCallback onThemeChanged;

  const CupertinoShell({
    super.key,
    required this.session,
    required this.onThemeChanged,
  });

  @override
  State<CupertinoShell> createState() => _CupertinoShellState();
}

class _CupertinoShellState extends State<CupertinoShell> {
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
      backgroundColor: CupertinoTheme.of(context).scaffoldBackgroundColor,
      isCupertino: true,
      returnFocusNode: _settingsButtonFocusNode,
    );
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

    return Builder(
      builder: (rootCtx) {
        final brightness = ThemeColors.resolveBrightness(rootCtx, themeMode);
        final cupertinoTheme = ThemeColors.buildCupertinoTheme(presetDetails, brightness);
        final materialTheme = ThemeColors.buildMaterialTheme(presetDetails, brightness);

        return CupertinoApp(
          title: 'S3nomi Zero-Knowledge Client',
          debugShowCheckedModeBanner: false,
          theme: cupertinoTheme,
          builder: (appCtx, child) => Theme(
            data: materialTheme,
            child: child ?? const SizedBox.shrink(),
          ),
          localizationsDelegates: const [
            DefaultMaterialLocalizations.delegate,
            DefaultCupertinoLocalizations.delegate,
            DefaultWidgetsLocalizations.delegate,
          ],
          home: ScaffoldMessenger(
            child: Builder(
              builder: (homeContext) {
              final screenWidth = MediaQuery.of(homeContext).size.width;
              final screenMode = widget.session.resolveScreenLayout(widthDp: screenWidth);
              final isDesktop = screenMode == AppScreenMode.desktopTablet;
              final activeNavIndex = _inspectingItem != null ? 1 : _currentIndex;

              final Widget bodyContent = Material(
                type: MaterialType.transparency,
                child: IndexedStack(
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
                ),
              );

              return CupertinoPageScaffold(
                  navigationBar: CupertinoNavigationBar(
                  middle: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const S3nomiSnakeIcon(key: Key('appbar_snake_icon'), size: 24),
                      const SizedBox(width: 8),
                      const Text('S3nomi Client'),
                      const SizedBox(width: 12),
                      _buildBucketDropdown(homeContext),
                    ],
                  ),
                  trailing: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                        decoration: BoxDecoration(
                          color: CupertinoColors.activeGreen.withAlpha(30),
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: CupertinoColors.activeGreen),
                        ),
                        child: const Text(
                          'Devnet Active',
                          style: TextStyle(
                            color: CupertinoColors.activeGreen,
                            fontSize: 11,
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                      ),
                      const SizedBox(width: 6),
                      Focus(
                        skipTraversal: true,
                        child: CupertinoButton(
                          key: const Key('open_settings_button'),
                          focusNode: _settingsButtonFocusNode,
                          padding: EdgeInsets.zero,
                          onPressed: () => _openSettings(homeContext),
                          child: const Icon(CupertinoIcons.settings, size: 22),
                        ),
                      ),
                    ],
                  ),
                ),
                child: SafeArea(
                  child: isDesktop
                      ? Row(
                          children: [
                            Container(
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
                                    key: const Key('nav_connection'),
                                    icon: CupertinoIcons.lock,
                                    label: 'Vault',
                                    isSelected: activeNavIndex == 0,
                                    onTap: () => _onNavigationSelect(homeContext, 0),
                                  ),
                                  const SizedBox(height: 12),
                                  _buildSidebarItem(
                                    key: const Key('nav_explorer'),
                                    icon: CupertinoIcons.folder,
                                    label: 'Storage',
                                    isSelected: activeNavIndex == 1,
                                    onTap: () => _onNavigationSelect(homeContext, 1),
                                  ),
                                  const SizedBox(height: 12),
                                  _buildSidebarItem(
                                    key: const Key('nav_code_vault'),
                                    icon: CupertinoIcons.shield,
                                    label: 'Code Vault',
                                    isSelected: activeNavIndex == 2,
                                    onTap: () => _onNavigationSelect(homeContext, 2),
                                  ),
                                ],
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
                              onTap: (index) => _onNavigationSelect(homeContext, index),
                              items: const [
                                BottomNavigationBarItem(
                                  key: Key('nav_connection'),
                                  icon: Icon(CupertinoIcons.lock),
                                  label: 'Connection',
                                ),
                                BottomNavigationBarItem(
                                  key: Key('nav_explorer'),
                                  icon: Icon(CupertinoIcons.folder),
                                  label: 'Storage',
                                ),
                                BottomNavigationBarItem(
                                  key: Key('nav_code_vault'),
                                  icon: Icon(CupertinoIcons.shield),
                                  label: 'Code Vault',
                                ),
                              ],
                            ),
                          ],
                        ),
                ),
              );
            },
            ),
          ),
        );
      },
    );
  }

  Widget _buildSidebarItem({
    required Key key,
    required IconData icon,
    required String label,
    required bool isSelected,
    required VoidCallback onTap,
  }) {
    return CupertinoButton(
      key: key,
      padding: const EdgeInsets.symmetric(vertical: 8),
      onPressed: onTap,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(
            icon,
            size: 26,
            color: isSelected ? CupertinoTheme.of(context).primaryColor : CupertinoColors.inactiveGray,
          ),
          const SizedBox(height: 4),
          Text(
            label,
            style: TextStyle(
              fontSize: 11,
              fontWeight: isSelected ? FontWeight.bold : FontWeight.normal,
              color: isSelected ? CupertinoTheme.of(context).primaryColor : CupertinoColors.inactiveGray,
            ),
          ),
        ],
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

    return Material(
      type: MaterialType.transparency,
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          DropdownButtonHideUnderline(
            child: DropdownButton<String>(
              key: const Key('dropdown_bucket'),
              value: selected,
              isDense: true,
              items: buckets.map((b) {
                return DropdownMenuItem<String>(
                  value: b,
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(CupertinoIcons.folder, size: 16, color: CupertinoColors.activeBlue),
                      const SizedBox(width: 6),
                      Text(b, style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 13)),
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
          const SizedBox(width: 4),
          CupertinoButton(
            key: const Key('btn_add_bucket'),
            padding: const EdgeInsets.all(4),
            minimumSize: const Size(28, 28),
            onPressed: () => _showAddBucketDialog(homeContext),
            child: const Icon(
              CupertinoIcons.add_circled,
              size: 18,
            ),
          ),
          if (buckets.length > 1) ...[
            const SizedBox(width: 4),
            CupertinoButton(
              key: const Key('btn_delete_bucket'),
              padding: const EdgeInsets.all(4),
              minimumSize: const Size(28, 28),
              onPressed: () => _deleteSelectedBucket(homeContext, selected),
              child: const Icon(
                CupertinoIcons.trash,
                color: CupertinoColors.systemRed,
                size: 18,
              ),
            ),
          ],
        ],
      ),
    );
  }

  void _showAddBucketDialog(BuildContext homeContext) {
    final controller = TextEditingController();
    final inputFocusNode = FocusNode();
    String? errorMessage;
    showCupertinoDialog(
      context: homeContext,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => CupertinoAlertDialog(
          key: const Key('dialog_add_bucket'),
          title: const Text('Add Storage Bucket'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const SizedBox(height: 8),
              const Text(
                'Buckets are provisioned lazily on s3nomi upon the first object upload.',
              ),
              const SizedBox(height: 12),
              CupertinoTextField(
                key: const Key('input_new_bucket_name'),
                controller: controller,
                focusNode: inputFocusNode,
                autofocus: true,
                placeholder: 'e.g. archive-vault',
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
              child: const Text('CANCEL'),
            ),
            CupertinoDialogAction(
              key: const Key('btn_confirm_add_bucket'),
              isDefaultAction: true,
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
    showCupertinoDialog(
      context: homeContext,
      builder: (ctx) => CupertinoAlertDialog(
        key: const Key('dialog_delete_bucket'),
        title: Text('Delete Bucket $bucketName?'),
        content: Text('Are you sure you want to delete bucket "$bucketName" and all its objects?'),
        actions: [
          CupertinoDialogAction(
            key: const Key('btn_cancel_delete_bucket'),
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('CANCEL'),
          ),
          CupertinoDialogAction(
            key: const Key('btn_confirm_delete_bucket'),
            isDestructiveAction: true,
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
            child: const Text('DELETE'),
          ),
        ],
      ),
    );
  }
}
