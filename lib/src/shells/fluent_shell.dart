import 'package:fluent_ui/fluent_ui.dart';
import 'package:flutter/cupertino.dart' show DefaultCupertinoLocalizations;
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

class FluentShell extends StatefulWidget {
  final S3NomiSession session;
  final VoidCallback onThemeChanged;

  const FluentShell({
    super.key,
    required this.session,
    required this.onThemeChanged,
  });

  @override
  State<FluentShell> createState() => _FluentShellState();
}

class _FluentShellState extends State<FluentShell> {
  int _currentIndex = 0;
  String _selectedBucket = '';
  int _connectionRevision = 0;
  ObjectMetadata? _inspectingItem;
  String? _drmFilePath;
  String? _drmTitle;
  final FocusNode _settingsButtonFocusNode = FocusNode(debugLabel: 'open_settings_button');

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

  void _openSettings(BuildContext context) {
    showAdaptiveSettingsSheet(
      context: context,
      session: widget.session,
      onThemeChanged: widget.onThemeChanged,
      backgroundColor: FluentTheme.of(context).scaffoldBackgroundColor,
      isFluent: true,
      returnFocusNode: _settingsButtonFocusNode,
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
          title: 'S3nomi Zero-Knowledge Client',
          debugShowCheckedModeBanner: false,
          theme: fluentTheme,
          builder: (appCtx, child) => Theme(
            data: materialTheme,
            child: child ?? const SizedBox.shrink(),
          ),
          localizationsDelegates: const [
            FluentLocalizations.delegate,
            DefaultMaterialLocalizations.delegate,
            DefaultCupertinoLocalizations.delegate,
          ],
          home: ScaffoldMessenger(
            child: Builder(
              builder: (homeContext) {
              final screenWidth = MediaQuery.of(homeContext).size.width;
              final screenMode = widget.session.resolveScreenLayout(widthDp: screenWidth);
              final isDesktop = screenMode == AppScreenMode.desktopTablet;

              return NavigationView(
                  titleBar: Container(
                  height: 44,
                  padding: const EdgeInsets.symmetric(horizontal: 16),
                  child: Row(
                    children: [
                      const S3nomiSnakeIcon(key: Key('appbar_snake_icon'), size: 24),
                      const SizedBox(width: 8),
                      const Text(
                        'S3nomi Client',
                        style: TextStyle(fontWeight: FontWeight.bold),
                      ),
                      const SizedBox(width: 14),
                      _buildBucketDropdown(homeContext),
                      const Spacer(),
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                        decoration: BoxDecoration(
                          color: Colors.green.withAlpha(30),
                          borderRadius: BorderRadius.circular(6),
                          border: Border.all(color: Colors.green),
                        ),
                        child: Text(
                          'Autonomi Devnet Active',
                          style: TextStyle(
                            color: Colors.green,
                            fontSize: 11,
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Focus(
                        skipTraversal: true,
                        child: IconButton(
                          key: const Key('open_settings_button'),
                          focusNode: _settingsButtonFocusNode,
                          icon: const Icon(FluentIcons.settings, size: 18),
                          onPressed: () => _openSettings(homeContext),
                        ),
                      ),
                    ],
                  ),
                ),
                pane: NavigationPane(
                  selected: _inspectingItem != null ? 1 : _currentIndex,
                  onChanged: (index) {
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
                  },
                  displayMode: isDesktop ? PaneDisplayMode.expanded : PaneDisplayMode.top,
                  items: [
                    PaneItem(
                      key: const Key('nav_connection'),
                      icon: const Icon(FluentIcons.lock),
                      title: const Text('Connection & Vault'),
                      body: Material(
                        type: MaterialType.transparency,
                        child: ConnectionView(
                          session: widget.session,
                          onConnected: () {
                            setState(() {
                              _selectedBucket = widget.session.currentBucket();
                              _connectionRevision++;
                              _currentIndex = 1;
                            });
                          },
                        ),
                      ),
                    ),
                    PaneItem(
                      key: const Key('nav_explorer'),
                      icon: const Icon(FluentIcons.folder),
                      title: const Text('Storage Explorer'),
                      body: Material(
                        type: MaterialType.transparency,
                        child: IndexedStack(
                          index: _inspectingItem != null ? 1 : 0,
                          children: [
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
                      ),
                    ),
                    PaneItem(
                      key: const Key('nav_code_vault'),
                      icon: const Icon(FluentIcons.security_group),
                      title: const Text('Code Vault'),
                      body: Material(
                        type: MaterialType.transparency,
                        child: SecureCodeView(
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
                      ),
                    ),
                  ],
                ),
              );
            },
            ),
          ),
        );
      },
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
                      const Icon(FluentIcons.folder, size: 16),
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
          IconButton(
            key: const Key('btn_add_bucket'),
            icon: const Icon(FluentIcons.add, size: 16),
            onPressed: () => _showAddBucketDialog(homeContext),
          ),
          if (buckets.length > 1) ...[
            const SizedBox(width: 4),
            IconButton(
              key: const Key('btn_delete_bucket'),
              icon: Icon(FluentIcons.delete, color: Colors.red, size: 16),
              onPressed: () => _deleteSelectedBucket(homeContext, selected),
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
    showDialog(
      context: homeContext,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => ContentDialog(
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
              TextBox(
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
                  style: TextStyle(color: Colors.red, fontSize: 12),
                ),
              ],
            ],
          ),
          actions: [
            Button(
              key: const Key('btn_cancel_add_bucket'),
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('CANCEL'),
            ),
            FilledButton(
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
      builder: (ctx) => ContentDialog(
        key: const Key('dialog_delete_bucket'),
        title: Text('Delete Bucket $bucketName?'),
        content: Text('Are you sure you want to delete bucket "$bucketName" and all its objects?'),
        actions: [
          Button(
            key: const Key('btn_cancel_delete_bucket'),
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('CANCEL'),
          ),
          FilledButton(
            key: const Key('btn_confirm_delete_bucket'),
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
