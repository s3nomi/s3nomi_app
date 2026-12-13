import 'dart:async';
import 'dart:ui';

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import 'src/l10n/l10n.dart';
import 'src/models/folder_transfer_models.dart';
import 'src/rust/api/client.dart';
import 'src/rust/frb_generated.dart';
import 'src/shells/cupertino_shell.dart';
import 'src/shells/fluent_shell.dart';
import 'src/shells/material_shell.dart';
import 'src/utils/accessibility.dart';
import 'src/utils/android_saf_bridge.dart';
import 'src/utils/app_persistence.dart';
import 'src/utils/apple_storage_bridge.dart';
import 'src/utils/csp_rust_lib_loader.dart';
import 'src/utils/diagnostic_logger.dart';
import 'src/utils/platform_io.dart';
import 'src/constants/widget_keys.dart';

/// Builds the accessible, secret-redacted fallback UI when a widget fails to build.
Widget buildSanitizedErrorFallbackWidget(FlutterErrorDetails errorDetails) {
  AppDiagnosticLogger.instance.recordFlutterError(
    errorDetails,
    source: 'error_widget',
  );
  final safeException = AppDiagnosticLogger.instance.redact(
    errorDetails.exceptionAsString(),
  );
  return Builder(
    builder: (context) {
      final ambientLocale = Localizations.maybeLocaleOf(context);
      final fallbackLocale =
          ambientLocale ??
          resolveSystemLocale(
            WidgetsBinding.instance.platformDispatcher.locales,
          );
      final l10n =
          AppLocalizations.of(context) ??
          lookupAppLocalizations(fallbackLocale);
      final textDir =
          Directionality.maybeOf(context) ??
          textDirectionForLocale(fallbackLocale);
      return Directionality(
        textDirection: textDir,
        child: Material(
          color: const Color(0xFF1E1E1E),
          child: Center(
            child: Padding(
              padding: const EdgeInsets.all(24.0),
              child: Semantics(
                container: true,
                attributedLabel: AppAccessibility.attributed(
                  context,
                  l10n.componentErrorSemanticLabel,
                  fallbackLocale: fallbackLocale,
                ),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Icon(
                      Icons.warning_amber_rounded,
                      color: Colors.amber,
                      size: 48,
                    ),
                    const SizedBox(height: 12),
                    Text(
                      l10n.componentDisplayNoticeTitle,
                      style: const TextStyle(
                        fontSize: 18,
                        fontWeight: FontWeight.bold,
                        color: Colors.white,
                      ),
                    ),
                    const SizedBox(height: 8),
                    Text(
                      safeException,
                      key: AppKeys.errorWidgetRedactedMessage,
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        color: Colors.white70,
                        fontSize: 13,
                      ),
                      maxLines: 3,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      );
    },
  );
}

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();

  // Exhaustive sanitized framework and async error boundaries
  AppDiagnosticLogger.instance.installGlobalErrorHandlers();
  ErrorWidget.builder = buildSanitizedErrorFallbackWidget;

  if (kIsWeb) {
    TransferWorkerPoolLimiter.maxGlobalWorkers =
        getEffectiveWebTransferWorkers();
  }
  final webExternalLib = kIsWeb ? await loadCspSafeWebRustLib() : null;
  await RustLib.init(externalLibrary: webExternalLib);
  AppDiagnosticLogger.instance.flushPreInitToRust();
  await AndroidSafBridge.initAndroidDownloadsDirBridge();
  await AppleStorageBridge.initAppleDownloadsDirBridge();
  final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
  final initialSnapshot = await AppPersistenceService.instance
      .restorePreferencesIntoSession(session);

  // Gracefully stop any spawned local daemon on process signals while preserving s3nomi.db & spool/ (29.9)
  if (!kIsWeb) {
    registerProcessSignalHandlers(() {
      if (!session.isDisposed) {
        try {
          session.stopSpawnedServer();
        } catch (_) {}
      }
    });
  }

  runApp(S3nomiApp(session: session));

  if (AppPersistenceService.instance.isOsKeychainSupported() &&
      initialSnapshot.rememberCredentials) {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!session.isDisposed) {
        unawaited(
          AppPersistenceService.instance.hydrateKeychainSecretsIntoSession(
            session,
            snapshot: initialSnapshot,
          ),
        );
      }
    });
  }
}

class S3nomiApp extends StatefulWidget {
  final S3NomiSession session;
  final Locale? locale;

  const S3nomiApp({super.key, required this.session, this.locale});

  @override
  State<S3nomiApp> createState() => _S3nomiAppState();
}

class _S3nomiAppState extends State<S3nomiApp> with WidgetsBindingObserver {
  late final AppLifecycleListener _lifecycleListener;
  VoidCallback? _webUnloadCancelDisposer;

  static void _stopSessionServerPreservingData(S3NomiSession targetSession) {
    if (targetSession.isDisposed) return;
    try {
      targetSession.stopSpawnedServer();
    } catch (_) {}
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _webUnloadCancelDisposer = registerWebUnloadCancelHook(widget.session);
    _lifecycleListener = AppLifecycleListener(
      onExitRequested: () async {
        _stopSessionServerPreservingData(widget.session);
        return AppExitResponse.exit;
      },
    );
  }

  @override
  void didChangeLocales(List<Locale>? locales) {
    if (mounted &&
        widget.locale == null &&
        widget.session.getLanguagePreference() ==
            AppLanguagePreference.system) {
      setState(() {});
    }
  }

  @override
  void didUpdateWidget(S3nomiApp oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(widget.session, oldWidget.session)) {
      _webUnloadCancelDisposer?.call();
      _webUnloadCancelDisposer = registerWebUnloadCancelHook(widget.session);
      _stopSessionServerPreservingData(oldWidget.session);
    }
  }

  @override
  void dispose() {
    _webUnloadCancelDisposer?.call();
    _webUnloadCancelDisposer = null;
    WidgetsBinding.instance.removeObserver(this);
    _stopSessionServerPreservingData(widget.session);
    _lifecycleListener.dispose();
    super.dispose();
  }

  void _onThemeChanged() {
    setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    final effectiveLocale =
        widget.locale ??
        widget.session.resolveSessionLocale(
          systemLocales: WidgetsBinding.instance.platformDispatcher.locales,
        );
    syncPlatformDocumentLocale(
      languageTag: effectiveLocale.toLanguageTag(),
      isRtl: isRtlLocale(effectiveLocale),
    );
    // Resolve the active design system via Rust domain logic
    final active = widget.session.activeDesignSystem(
      osName: defaultTargetPlatform.name,
    );
    switch (active) {
      case AppDesignSystem.fluent:
        return FluentShell(
          key: AppKeys.fluentShell,
          session: widget.session,
          onThemeChanged: _onThemeChanged,
          locale: effectiveLocale,
        );
      case AppDesignSystem.cupertino:
        return CupertinoShell(
          key: AppKeys.cupertinoShell,
          session: widget.session,
          onThemeChanged: _onThemeChanged,
          locale: effectiveLocale,
        );
      case AppDesignSystem.material:
      case AppDesignSystem.auto:
        return MaterialShell(
          key: AppKeys.materialShell,
          session: widget.session,
          onThemeChanged: _onThemeChanged,
          locale: effectiveLocale,
        );
    }
  }
}
