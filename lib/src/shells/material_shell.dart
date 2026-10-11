import 'package:flutter/material.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/theme_colors.dart';
import '../views/bucket_explorer_view.dart';
import '../views/connection_view.dart';
import '../views/durability_inspector_view.dart';
import '../views/secure_code_view.dart';
import '../views/settings_view.dart';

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
  String? _drmCode;
  String? _drmTitle;

  void _openSettings(BuildContext context) {
    final width = MediaQuery.of(context).size.width;
    final isLarge = width >= 720;

    if (isLarge) {
      showGeneralDialog(
        context: context,
        barrierDismissible: true,
        barrierLabel: 'Dismiss Settings',
        barrierColor: Colors.black54,
        transitionDuration: const Duration(milliseconds: 250),
        pageBuilder: (dialogCtx, anim1, anim2) {
          return Align(
            alignment: Alignment.centerRight,
            child: Material(
              color: Theme.of(context).scaffoldBackgroundColor,
              elevation: 16,
              child: SizedBox(
                width: 440,
                height: double.infinity,
                child: SettingsView(
                  session: widget.session,
                  showHeader: true,
                  onThemeChanged: widget.onThemeChanged,
                  onClose: () => Navigator.of(dialogCtx).pop(),
                ),
              ),
            ),
          );
        },
        transitionBuilder: (dialogCtx, anim, secondaryAnim, child) {
          return SlideTransition(
            position: Tween<Offset>(
              begin: const Offset(1.0, 0.0),
              end: Offset.zero,
            ).animate(CurvedAnimation(parent: anim, curve: Curves.easeOutCubic)),
            child: child,
          );
        },
      );
    } else {
      showModalBottomSheet(
        context: context,
        isScrollControlled: true,
        backgroundColor: Colors.transparent,
        builder: (sheetContext) => Container(
          height: MediaQuery.of(sheetContext).size.height * 0.85,
          decoration: BoxDecoration(
            color: Theme.of(context).scaffoldBackgroundColor,
            borderRadius: const BorderRadius.vertical(top: Radius.circular(20)),
          ),
          child: SettingsView(
            session: widget.session,
            showHeader: true,
            onThemeChanged: widget.onThemeChanged,
            onClose: () => Navigator.of(sheetContext).pop(),
          ),
        ),
      );
    }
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

  void _onNavigationSelect(BuildContext context, int index) {
    setState(() {
      _inspectingItem = null;
      _currentIndex = index;
    });
    final names = ['Connection & Vault', 'Storage Explorer', 'Durability Inspector', 'Code Vault'];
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
          final activeNavIndex = _inspectingItem != null ? 2 : _currentIndex;

          final bodyViews = IndexedStack(
            index: activeNavIndex,
            children: [
              ConnectionView(
                session: widget.session,
                onConnected: () {
                  setState(() => _currentIndex = 1);
                },
              ),
              BucketExplorerView(
                session: widget.session,
                onInspectDurability: (item) {
                  setState(() {
                    _inspectingItem = item;
                  });
                },
                onOpenCodeVault: ({String? filePath, String? code, String? title}) {
                  setState(() {
                    _drmFilePath = filePath;
                    _drmCode = code;
                    _drmTitle = title;
                    _inspectingItem = null;
                    _currentIndex = 3;
                  });
                },
              ),
              DurabilityInspectorView(
                item: _inspectingItem,
                onBack: () {
                  setState(() {
                    _inspectingItem = null;
                  });
                },
              ),
              SecureCodeView(
                session: widget.session,
                initialFilePath: _drmFilePath,
                initialCode: _drmCode,
                customTitle: _drmTitle,
                onBack: () {
                  setState(() {
                    _currentIndex = 1;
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
                    const Icon(Icons.cloud_sync, color: Colors.blueAccent),
                    const SizedBox(width: 10),
                    Flexible(
                      child: Text(
                        isDesktop ? 'S3nomi Client • Multi-Tier Secure Vault' : 'S3nomi Client',
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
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
                IconButton(
                  key: const Key('open_settings_button'),
                  tooltip: 'Settings & Appearance',
                  icon: const Icon(Icons.settings),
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
                              selectedIcon: Icon(Icons.vpn_key),
                              label: Text('Connection'),
                            ),
                            NavigationRailDestination(
                              icon: Icon(Icons.folder_outlined, key: Key('nav_explorer')),
                              selectedIcon: Icon(Icons.folder),
                              label: Text('Buckets'),
                            ),
                            NavigationRailDestination(
                              icon: Icon(Icons.verified_outlined, key: Key('nav_durability')),
                              selectedIcon: Icon(Icons.verified),
                              label: Text('Durability'),
                            ),
                            NavigationRailDestination(
                              icon: Icon(Icons.shield_outlined, key: Key('nav_code_vault')),
                              selectedIcon: Icon(Icons.shield),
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
                        key: Key('nav_durability'),
                        icon: Icon(Icons.verified_outlined),
                        selectedIcon: Icon(Icons.verified),
                        label: 'Durability Inspector',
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
}
