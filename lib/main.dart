import 'dart:async';
import 'dart:ui';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'src/l10n/l10n.dart';
import 'src/models/folder_transfer_models.dart';
import 'src/rust/api/client.dart';
import 'src/rust/frb_generated.dart';
import 'src/shells/cupertino_shell.dart';
import 'src/shells/fluent_shell.dart';
import 'src/shells/material_shell.dart';
import 'src/utils/android_saf_bridge.dart';
import 'src/utils/app_persistence.dart';
import 'src/utils/apple_storage_bridge.dart';
import 'src/utils/platform_io.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();

  // Exhaustive framework and async error boundaries
  FlutterError.onError = (FlutterErrorDetails details) {
    FlutterError.presentError(details);
    debugPrint('S3nomi App Global FlutterError: ${details.exceptionAsString()}');
  };

  PlatformDispatcher.instance.onError = (error, stack) {
    debugPrint('S3nomi App Global Async Error: $error\n$stack');
    return true; // Prevents crash
  };

  // Accessible fallback widget if a component fails to render
  ErrorWidget.builder = (FlutterErrorDetails errorDetails) {
    return Directionality(
      textDirection: TextDirection.ltr,
      child: Builder(
        builder: (context) {
          final l10n = AppLocalizations.of(context);
          final semanticLabel =
              l10n?.componentErrorSemanticLabel ?? 'Component rendering notice';
          final noticeTitle =
              l10n?.componentDisplayNoticeTitle ?? 'Component Display Notice';
          return Material(
            color: const Color(0xFF1E1E1E),
            child: Center(
              child: Padding(
                padding: const EdgeInsets.all(24.0),
                child: Semantics(
                  container: true,
                  label: semanticLabel,
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(Icons.warning_amber_rounded, color: Colors.amber, size: 48),
                      const SizedBox(height: 12),
                      Text(
                        noticeTitle,
                        style: const TextStyle(
                          fontSize: 18,
                          fontWeight: FontWeight.bold,
                          color: Colors.white,
                        ),
                      ),
                      const SizedBox(height: 8),
                      Text(
                        errorDetails.exceptionAsString(),
                        textAlign: TextAlign.center,
                        style: const TextStyle(color: Colors.white70, fontSize: 13),
                        maxLines: 3,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ],
                  ),
                ),
              ),
            ),
          );
        },
      ),
    );
  };

  if (kIsWeb) {
    TransferWorkerPoolLimiter.maxGlobalWorkers = getEffectiveWebTransferWorkers();
  }
  await RustLib.init();
  await AndroidSafBridge.initAndroidDownloadsDirBridge();
  await AppleStorageBridge.initAppleDownloadsDirBridge();
  final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
  await AppPersistenceService.instance.restoreIntoSession(session);

  // Gracefully clean up database and shutdown server on process signals
  if (!kIsWeb) {
    registerProcessSignalHandlers(session.shutdownAndCleanupServer);
  }

  runApp(S3nomiApp(session: session));
}

class S3nomiApp extends StatefulWidget {
  final S3NomiSession session;
  final Locale? locale;

  const S3nomiApp({super.key, required this.session, this.locale});

  @override
  State<S3nomiApp> createState() => _S3nomiAppState();
}

class _S3nomiAppState extends State<S3nomiApp> {
  late final AppLifecycleListener _lifecycleListener;

  @override
  void initState() {
    super.initState();
    _lifecycleListener = AppLifecycleListener(
      onExitRequested: () async {
        widget.session.shutdownAndCleanupServer();
        return AppExitResponse.exit;
      },
    );
  }

  @override
  void dispose() {
    widget.session.shutdownAndCleanupServer();
    _lifecycleListener.dispose();
    super.dispose();
  }

  void _onThemeChanged() {
    setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    // Resolve the active design system via Rust domain logic
    final active = widget.session.activeDesignSystem(osName: defaultTargetPlatform.name);
    switch (active) {
      case AppDesignSystem.fluent:
        return FluentShell(
          key: const ValueKey('fluent_shell'),
          session: widget.session,
          onThemeChanged: _onThemeChanged,
          locale: widget.locale,
        );
      case AppDesignSystem.cupertino:
        return CupertinoShell(
          key: const ValueKey('cupertino_shell'),
          session: widget.session,
          onThemeChanged: _onThemeChanged,
          locale: widget.locale,
        );
      case AppDesignSystem.material:
      case AppDesignSystem.auto:
        return MaterialShell(
          key: const ValueKey('material_shell'),
          session: widget.session,
          onThemeChanged: _onThemeChanged,
          locale: widget.locale,
        );
    }
  }
}
