import 'dart:async';
import 'dart:convert' show jsonEncode;
import 'dart:developer' as developer;
import 'dart:ui';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'src/l10n/l10n.dart';
import 'src/rust/api/client.dart';
import 'src/rust/frb_generated.dart';
import 'src/shells/cupertino_shell.dart';
import 'src/shells/fluent_shell.dart';
import 'src/shells/material_shell.dart';
import 'src/utils/live_driver_walkthrough.dart';
import 'src/utils/platform_io.dart';

Future<void> main() async {
  final binding = WidgetsFlutterBinding.ensureInitialized();
  final firstFrameRendered = Completer<void>();
  final bootErrors = <String>[];
  S3NomiSession? activeSession;

  // Register the Flutter Driver / integration_test VM service extension when
  // launched directly via `flutter drive` (default target `lib/main.dart`,
  // driver `test_driver/main_test.dart`) so VMServiceFlutterDriver connects
  // and drives a full live end-to-end functional walkthrough on screen.
  if (!kIsWeb &&
      !kReleaseMode &&
      !binding.runtimeType.toString().contains('IntegrationTestWidgetsFlutterBinding')) {
    developer.registerExtension(
      'ext.flutter.driver',
      (String method, Map<String, String> parameters) async {
        final String? command = parameters['command'];
        switch (command) {
          case 'get_health':
            return developer.ServiceExtensionResponse.result(
              jsonEncode(<String, Object?>{
                'isError': false,
                'response': <String, String>{'status': 'ok'},
              }),
            );
          case 'request_data':
            await firstFrameRendered.future;
            final List<String> failures = await runLiveDriverWalkthrough(
              session: activeSession!,
              bootErrors: bootErrors,
            );
            final Map<String, Object?> report = failures.isEmpty
                ? <String, Object?>{'result': 'true', 'failureDetails': <String>[]}
                : <String, Object?>{
                    'result': 'false',
                    'failureDetails': failures
                        .map(
                          (msg) => jsonEncode(<String, String>{
                            'methodName': 'live_driver_walkthrough',
                            'details': msg,
                          }),
                        )
                        .toList(),
                  };
            return developer.ServiceExtensionResponse.result(
              jsonEncode(<String, Object?>{
                'isError': false,
                'response': <String, String>{'message': jsonEncode(report)},
              }),
            );
          default:
            return developer.ServiceExtensionResponse.result(
              jsonEncode(<String, Object?>{
                'isError': false,
                'response': <String, String>{'status': 'ok'},
              }),
            );
        }
      },
    );
  }

  // Exhaustive framework and async error boundaries
  FlutterError.onError = (FlutterErrorDetails details) {
    if (!firstFrameRendered.isCompleted) {
      bootErrors.add(details.exceptionAsString());
    }
    FlutterError.presentError(details);
    debugPrint('S3nomi App Global FlutterError: ${details.exceptionAsString()}');
  };

  PlatformDispatcher.instance.onError = (error, stack) {
    if (!firstFrameRendered.isCompleted) {
      bootErrors.add('$error\n$stack');
    }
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

  await RustLib.init();
  final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
  activeSession = session;

  // Gracefully clean up database and shutdown server on process signals
  if (!kIsWeb) {
    registerProcessSignalHandlers(session.shutdownAndCleanupServer);
  }

  runApp(S3nomiApp(session: session));
  binding.addPostFrameCallback((_) {
    if (!firstFrameRendered.isCompleted) {
      firstFrameRendered.complete();
    }
  });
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
