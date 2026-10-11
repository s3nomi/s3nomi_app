import 'package:flutter/cupertino.dart';
import 'package:flutter/material.dart'
    show DefaultMaterialLocalizations, Material, MaterialType;
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/theme_colors.dart';
import '../views/bucket_explorer_view.dart';
import '../views/connection_view.dart';
import '../views/durability_inspector_view.dart';
import '../views/secure_code_view.dart';
import '../views/settings_view.dart';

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
        barrierColor: CupertinoColors.black.withAlpha(120),
        transitionDuration: const Duration(milliseconds: 250),
        pageBuilder: (dialogCtx, anim1, anim2) {
          return Align(
            alignment: Alignment.centerRight,
            child: Material(
              color: CupertinoTheme.of(context).scaffoldBackgroundColor,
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
      showCupertinoModalPopup(
        context: context,
        builder: (modalCtx) => Container(
          height: MediaQuery.of(modalCtx).size.height * 0.85,
          decoration: BoxDecoration(
            color: CupertinoTheme.of(context).scaffoldBackgroundColor,
            borderRadius: const BorderRadius.vertical(top: Radius.circular(20)),
          ),
          child: Material(
            type: MaterialType.transparency,
            child: SettingsView(
              session: widget.session,
              showHeader: true,
              onThemeChanged: widget.onThemeChanged,
              onClose: () => Navigator.of(modalCtx).pop(),
            ),
          ),
        ),
      );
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

    return Builder(
      builder: (rootCtx) {
        final brightness = ThemeColors.resolveBrightness(rootCtx, themeMode);
        final cupertinoTheme = ThemeColors.buildCupertinoTheme(presetDetails, brightness);

        return CupertinoApp(
          title: 'S3nomi Zero-Knowledge Client',
          debugShowCheckedModeBanner: false,
          theme: cupertinoTheme,
          localizationsDelegates: const [
            DefaultMaterialLocalizations.delegate,
            DefaultCupertinoLocalizations.delegate,
            DefaultWidgetsLocalizations.delegate,
          ],
          home: Builder(
            builder: (homeContext) {
              final screenWidth = MediaQuery.of(homeContext).size.width;
              final screenMode = widget.session.resolveScreenLayout(widthDp: screenWidth);
              final isDesktop = screenMode == AppScreenMode.desktopTablet;
              final activeNavIndex = _inspectingItem != null ? 2 : _currentIndex;

              final bodyContent = Material(
                type: MaterialType.transparency,
                child: IndexedStack(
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
                ),
              );

              return CupertinoPageScaffold(
                navigationBar: CupertinoNavigationBar(
                  middle: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(CupertinoIcons.cloud_upload, color: cupertinoTheme.primaryColor),
                      const SizedBox(width: 8),
                      Text(isDesktop ? 'S3nomi Client • macOS Workstation' : 'S3nomi Client'),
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
                      CupertinoButton(
                        key: const Key('open_settings_button'),
                        padding: EdgeInsets.zero,
                        onPressed: () => _openSettings(homeContext),
                        child: const Icon(CupertinoIcons.settings, size: 22),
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
                                    key: const Key('nav_durability'),
                                    icon: CupertinoIcons.shield_lefthalf_fill,
                                    label: 'Durability',
                                    isSelected: activeNavIndex == 2,
                                    onTap: () => _onNavigationSelect(homeContext, 2),
                                  ),
                                  const SizedBox(height: 12),
                                  _buildSidebarItem(
                                    key: const Key('nav_code_vault'),
                                    icon: CupertinoIcons.shield,
                                    label: 'Code Vault',
                                    isSelected: activeNavIndex == 3,
                                    onTap: () => _onNavigationSelect(homeContext, 3),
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
                                  key: Key('nav_durability'),
                                  icon: Icon(CupertinoIcons.shield_lefthalf_fill),
                                  label: 'Durability',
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
}
