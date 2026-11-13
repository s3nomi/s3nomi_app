import 'package:fluent_ui/fluent_ui.dart';
import 'package:flutter/material.dart'
    show
        DropdownButton,
        DropdownButtonHideUnderline,
        DropdownMenuItem,
        Material,
        MaterialType,
        ScaffoldMessenger,
        SnackBar,
        Theme;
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

class _FluentShellState extends State<FluentShell> {
  int _currentIndex = 0;
  String _selectedBucket = '';
  int _connectionRevision = 0;
  ObjectMetadata? _inspectingItem;
  String? _drmFilePath;
  String? _drmTitle;
  String? _drmBucket;
  final FocusNode _settingsButtonFocusNode = FocusNode(debugLabel: 'open_settings_button');
  final FocusNode _addBucketFocusNode = FocusNode(debugLabel: 'btn_add_bucket');
  final FocusNode _deleteBucketFocusNode = FocusNode(debugLabel: 'btn_delete_bucket');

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
          onGenerateTitle: (ctx) => ctx.l10n.appTitle,
          locale: widget.locale,
          debugShowCheckedModeBanner: false,
          theme: fluentTheme,
          builder: (appCtx, child) => Theme(
            data: materialTheme,
            child: child ?? const SizedBox.shrink(),
          ),
          localizationsDelegates: const [
            FluentLocalizations.delegate,
            ...AppLocalizations.localizationsDelegates,
          ],
          supportedLocales: AppLocalizations.supportedLocales,
          home: ScaffoldMessenger(
            child: LayoutBuilder(
              builder: (homeContext, constraints) {
              final l10n = homeContext.l10n;
              final screenWidth = constraints.maxWidth.isFinite
                  ? constraints.maxWidth
                  : MediaQuery.of(homeContext).size.width;
              final screenMode = widget.session.resolveScreenLayout(widthDp: screenWidth);
              final isDesktop = screenMode == AppScreenMode.desktopTablet;

              final cfg = widget.session.getConfig();
              final isGatewayActive = cfg.endpoint.trim().isNotEmpty &&
                  cfg.accessKey.trim().isNotEmpty &&
                  cfg.secretKey.trim().isNotEmpty;
              final devnetFg = brightness == Brightness.dark
                  ? const Color(0xFF69F0AE)
                  : const Color(0xFF1B5E20);

              final bodyContent = Material(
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
                ),
              );

              return NavigationView(
                titleBar: Container(
                  height: 48,
                  padding: const EdgeInsets.symmetric(horizontal: 16),
                  child: Row(
                    children: [
                      Expanded(
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            const S3nomiSnakeIcon(key: Key('appbar_snake_icon'), size: 24),
                            const SizedBox(width: 8),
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
                      if (isGatewayActive) ...[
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
                              l10n.devnetActiveBadge,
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
                                focusNode: _settingsButtonFocusNode,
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
                  selected: _inspectingItem != null ? 1 : _currentIndex,
                  onChanged: (index) {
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
                        homeContext,
                        l10n.navigatedToAnnouncement(names[index]),
                      );
                    }
                  },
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
          ),
        );
      },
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
                  AppAccessibility.announce(
                    homeContext,
                    l10n.switchedToBucketAnnouncement(val),
                  );
                }
              },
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
                  focusNode: _addBucketFocusNode,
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
                    focusNode: _deleteBucketFocusNode,
                    icon: Icon(FluentIcons.delete, color: Colors.red, size: 16),
                    onPressed: () => _deleteSelectedBucket(homeContext, selected),
                  ),
                ),
              ),
            ),
          ],
        ],
      ),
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
