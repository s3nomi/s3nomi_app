import 'package:fluent_ui/fluent_ui.dart';
import 'package:flutter/cupertino.dart' show DefaultCupertinoLocalizations;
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
        barrierColor: Colors.black.withAlpha(140),
        transitionDuration: const Duration(milliseconds: 250),
        pageBuilder: (dialogCtx, anim1, anim2) {
          return Align(
            alignment: Alignment.centerRight,
            child: Material(
              color: FluentTheme.of(context).scaffoldBackgroundColor,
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
      showDialog(
        context: context,
        builder: (dialogCtx) => ContentDialog(
          title: const Text('Settings & Appearance'),
          content: SizedBox(
            width: 540,
            height: 520,
            child: Material(
              type: MaterialType.transparency,
              child: SettingsView(
                session: widget.session,
                showHeader: false,
                onThemeChanged: widget.onThemeChanged,
                onClose: () => Navigator.of(dialogCtx).pop(),
              ),
            ),
          ),
          actions: [
            Button(
              child: const Text('Done'),
              onPressed: () => Navigator.of(dialogCtx).pop(),
            ),
          ],
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final presetDetails = getPresetDetails(preset: widget.session.getColorPreset());
    final themeMode = widget.session.getThemeMode();

    return Builder(
      builder: (rootCtx) {
        final brightness = ThemeColors.resolveBrightness(rootCtx, themeMode);
        final fluentTheme = ThemeColors.buildFluentTheme(presetDetails, brightness);

        return FluentApp(
          title: 'S3nomi Zero-Knowledge Client',
          debugShowCheckedModeBanner: false,
          theme: fluentTheme,
          localizationsDelegates: const [
            FluentLocalizations.delegate,
            DefaultMaterialLocalizations.delegate,
            DefaultCupertinoLocalizations.delegate,
          ],
          home: Builder(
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
                      Icon(FluentIcons.cloud, color: fluentTheme.accentColor),
                      const SizedBox(width: 8),
                      Text(
                        isDesktop
                            ? 'S3nomi Client • Windows Fluent Workstation'
                            : 'S3nomi Client',
                        style: const TextStyle(fontWeight: FontWeight.bold),
                      ),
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
                      IconButton(
                        key: const Key('open_settings_button'),
                        icon: const Icon(FluentIcons.settings, size: 18),
                        onPressed: () => _openSettings(homeContext),
                      ),
                    ],
                  ),
                ),
                pane: NavigationPane(
                  selected: _inspectingItem != null ? 2 : _currentIndex,
                  onChanged: (index) {
                    setState(() {
                      _inspectingItem = null;
                      _currentIndex = index;
                    });
                    final names = ['Connection & Vault', 'Storage Explorer', 'Durability Inspector', 'Code Vault'];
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
                            setState(() => _currentIndex = 1);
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
                        child: BucketExplorerView(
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
                      ),
                    ),
                    PaneItem(
                      key: const Key('nav_durability'),
                      icon: const Icon(FluentIcons.shield),
                      title: const Text('Durability Inspector'),
                      body: Material(
                        type: MaterialType.transparency,
                        child: DurabilityInspectorView(
                          item: _inspectingItem,
                          onBack: () {
                            setState(() {
                              _inspectingItem = null;
                            });
                          },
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
                          initialCode: _drmCode,
                          customTitle: _drmTitle,
                          onBack: () {
                            setState(() {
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
        );
      },
    );
  }
}
