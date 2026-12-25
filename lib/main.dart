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
import 'src/utils/deep_link_bridge.dart';
import 'src/utils/diagnostic_logger.dart';
import 'src/utils/platform_io.dart';
import 'src/utils/web_runtime_config.dart';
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

/// Default bounded startup timeout for loading and initializing shared-memory
/// WebAssembly on Web before presenting the pure-Flutter recovery screen.
const Duration kWebWasmStartupTimeout = Duration(seconds: 25);

/// Outcome returned by [initializeRustWithRecoveryGuard].
class RustStartupOutcome {
  final bool succeeded;
  final bool timedOut;
  final String? redactedError;

  const RustStartupOutcome._({
    required this.succeeded,
    this.timedOut = false,
    this.redactedError,
  });

  const RustStartupOutcome.success() : this._(succeeded: true);

  const RustStartupOutcome.failure({
    required bool timedOut,
    required String redactedError,
  }) : this._(
         succeeded: false,
         timedOut: timedOut,
         redactedError: redactedError,
       );
}

String _safeUriWithoutFragment(Uri? uri) {
  if (uri == null) return '';
  return Uri(
    scheme: uri.scheme,
    host: uri.host,
    port: uri.hasPort ? uri.port : null,
    path: uri.path,
  ).toString();
}

String _scrubStartupDiagnosticText(
  String raw, {
  required AppDiagnosticLogger logger,
  Uri? baseUri,
}) {
  var sanitized = raw;
  if (baseUri != null && baseUri.hasFragment && baseUri.fragment.isNotEmpty) {
    final frag = baseUri.fragment;
    sanitized = sanitized.replaceAll('#$frag', '#[REDACTED]');
    if (frag.length >= 6) {
      sanitized = sanitized.replaceAll(frag, '[REDACTED]');
    }
  }
  sanitized = sanitized.replaceAllMapped(
    RegExp(r'((?:https?://|/s/|/_s3nomi/shares/)[^\s#]+)#[^\s"\x27<>)]+'),
    (m) => '${m[1]}#[REDACTED]',
  );
  sanitized = sanitized.replaceAllMapped(
    RegExp(r'(^|[\s(\[{])#(?!(?:\d+)(?:[\s)\]}:,]|$))[^\s"\x27<>)]+'),
    (m) => '${m[1]}#[REDACTED]',
  );
  return logger.redact(sanitized);
}

/// Loads WebAssembly (on Web) and initializes [RustLib] within a bounded
/// timeout, catching OOM/worker failures so the app can mount a pure-Flutter
/// recovery screen without touching Rust FFI or leaking URL `#fragment` secrets.
Future<RustStartupOutcome> initializeRustWithRecoveryGuard({
  required bool isWeb,
  Duration webTimeout = kWebWasmStartupTimeout,
  Future<void> Function()? initializeOverride,
  Uri? baseUri,
  AppDiagnosticLogger? diagnosticLogger,
}) async {
  final logger = diagnosticLogger ?? AppDiagnosticLogger.instance;
  try {
    final Future<void> startupTask = initializeOverride != null
        ? initializeOverride()
        : () async {
            final webExternalLib = isWeb ? await loadCspSafeWebRustLib() : null;
            await RustLib.init(externalLibrary: webExternalLib);
          }();
    if (isWeb) {
      await startupTask.timeout(webTimeout);
    } else {
      await startupTask;
    }
    return const RustStartupOutcome.success();
  } on TimeoutException catch (e, st) {
    final safeOrigin = _safeUriWithoutFragment(baseUri);
    final rawSummary =
        'WebAssembly startup timed out after ${webTimeout.inSeconds}s'
        '${safeOrigin.isNotEmpty ? ' at $safeOrigin' : ''}: $e';
    final scrubbedSummary = _scrubStartupDiagnosticText(
      rawSummary,
      logger: logger,
      baseUri: baseUri,
    );
    final scrubbedDetails = _scrubStartupDiagnosticText(
      st.toString(),
      logger: logger,
      baseUri: baseUri,
    );
    logger.record(
      source: 'web_wasm_startup',
      summary: scrubbedSummary,
      details: scrubbedDetails,
    );
    return RustStartupOutcome.failure(
      timedOut: true,
      redactedError: scrubbedSummary,
    );
  } catch (e, st) {
    final safeOrigin = _safeUriWithoutFragment(baseUri);
    final rawSummary =
        'WebAssembly startup failed'
        '${safeOrigin.isNotEmpty ? ' at $safeOrigin' : ''}: $e';
    final scrubbedSummary = _scrubStartupDiagnosticText(
      rawSummary,
      logger: logger,
      baseUri: baseUri,
    );
    final scrubbedDetails = _scrubStartupDiagnosticText(
      st.toString(),
      logger: logger,
      baseUri: baseUri,
    );
    logger.record(
      source: 'web_wasm_startup',
      summary: scrubbedSummary,
      details: scrubbedDetails,
    );
    return RustStartupOutcome.failure(
      timedOut: false,
      redactedError: scrubbedSummary,
    );
  }
}

bool _startupRetryInFlight = false;

/// Pure-Flutter recovery screen mounted when WebAssembly startup fails or times
/// out on memory-constrained or non-isolated browser tabs (zero Rust FFI calls).
class WebWasmStartupRecoveryApp extends StatefulWidget {
  final bool timedOut;
  final String redactedError;
  final FutureOr<void> Function() onRetry;
  final Locale? locale;
  final Uri? baseUri;

  const WebWasmStartupRecoveryApp({
    super.key,
    required this.timedOut,
    required this.redactedError,
    required this.onRetry,
    this.locale,
    this.baseUri,
  });

  @override
  State<WebWasmStartupRecoveryApp> createState() =>
      _WebWasmStartupRecoveryAppState();
}

class _WebWasmStartupRecoveryAppState extends State<WebWasmStartupRecoveryApp> {
  bool _retryInFlight = false;

  Future<void> _handleRetry() async {
    if (_retryInFlight) return;
    setState(() {
      _retryInFlight = true;
    });
    try {
      await widget.onRetry();
    } finally {
      if (mounted) {
        setState(() {
          _retryInFlight = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final effectiveLocale =
        widget.locale ??
        resolveSystemLocale(WidgetsBinding.instance.platformDispatcher.locales);
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      locale: effectiveLocale,
      localizationsDelegates: AppLocalizations.localizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      onGenerateTitle: (ctx) => AppLocalizations.of(ctx)!.appTitle,
      theme: ThemeData.dark(useMaterial3: true)
          .copyWith(scaffoldBackgroundColor: const Color(0xFF0F172A)),
      home: Builder(
        builder: (ctx) {
          final l10n =
              AppLocalizations.of(ctx) ??
              lookupAppLocalizations(effectiveLocale);
          final safeMessage = _scrubStartupDiagnosticText(
            widget.redactedError,
            logger: AppDiagnosticLogger.instance,
            baseUri: widget.baseUri,
          );
          final summaryText = widget.timedOut
              ? l10n.errorStreamInterrupted
              : l10n.errorInternal;
          final guidanceText = l10n.diagnosticsSectionSubtitle;
          return Scaffold(
            backgroundColor: const Color(0xFF0F172A),
            body: SafeArea(
              child: Center(
                child: SingleChildScrollView(
                  padding: const EdgeInsets.all(20),
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 520),
                    child: Semantics(
                      container: true,
                      liveRegion: true,
                      attributedLabel: AppAccessibility.attributed(
                        ctx,
                        l10n.componentErrorSemanticLabel,
                        fallbackLocale: effectiveLocale,
                      ),
                      child: Container(
                        width: double.infinity,
                        padding: const EdgeInsets.all(20),
                        decoration: BoxDecoration(
                          color: const Color(0xFF1E293B),
                          borderRadius: BorderRadius.circular(14),
                          border: Border.all(
                            color: const Color(0xFF38BDF8),
                            width: 1.5,
                          ),
                        ),
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [
                            const Center(
                              child: Icon(
                                Icons.warning_amber_rounded,
                                color: Color(0xFFFBBF24),
                                size: 48,
                              ),
                            ),
                            const SizedBox(height: 12),
                            Text(
                              l10n.componentDisplayNoticeTitle,
                              textAlign: TextAlign.center,
                              softWrap: true,
                              style: const TextStyle(
                                color: Color(0xFFF8FAFC),
                                fontSize: 20,
                                fontWeight: FontWeight.bold,
                              ),
                            ),
                            const SizedBox(height: 10),
                            Text(
                              summaryText,
                              textAlign: TextAlign.center,
                              softWrap: true,
                              style: const TextStyle(
                                color: Color(0xFFE2E8F0),
                                fontSize: 15,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(height: 10),
                            Text(
                              guidanceText,
                              textAlign: TextAlign.center,
                              softWrap: true,
                              style: const TextStyle(
                                color: Color(0xFFE2E8F0),
                                fontSize: 14,
                              ),
                            ),
                            if (safeMessage.isNotEmpty) ...[
                              const SizedBox(height: 14),
                              Container(
                                width: double.infinity,
                                padding: const EdgeInsets.all(12),
                                decoration: BoxDecoration(
                                  color: const Color(0xFF0F172A),
                                  borderRadius: BorderRadius.circular(8),
                                  border: Border.all(
                                    color: const Color(0xFF94A3B8),
                                    width: 1,
                                  ),
                                ),
                                child: Text(
                                  safeMessage,
                                  key: AppKeys.errorWidgetRedactedMessage,
                                  textAlign: TextAlign.center,
                                  softWrap: true,
                                  style: const TextStyle(
                                    color: Color(0xFFE2E8F0),
                                    fontSize: 13,
                                  ),
                                ),
                              ),
                            ],
                            const SizedBox(height: 18),
                            Align(
                              alignment: Alignment.center,
                              child: ConstrainedBox(
                                constraints: const BoxConstraints(
                                  minWidth: 120,
                                  minHeight: 48,
                                ),
                                child: FilledButton.icon(
                                  onPressed: _retryInFlight
                                      ? null
                                      : _handleRetry,
                                  style: FilledButton.styleFrom(
                                    backgroundColor: const Color(0xFFBAE6FD),
                                    foregroundColor: const Color(0xFF0F172A),
                                    disabledBackgroundColor: const Color(
                                      0xFFCBD5E1,
                                    ),
                                    disabledForegroundColor: const Color(
                                      0xFF0F172A,
                                    ),
                                    minimumSize: const Size(120, 48),
                                    padding: const EdgeInsets.symmetric(
                                      horizontal: 20,
                                      vertical: 12,
                                    ),
                                  ),
                                  icon: const Icon(Icons.refresh, size: 20),
                                  label: Text(
                                    l10n.retryUpper,
                                    softWrap: true,
                                    style: const TextStyle(
                                      fontWeight: FontWeight.bold,
                                    ),
                                  ),
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          );
        },
      ),
    );
  }
}

Future<void> main([List<String> args = const []]) async {
  WidgetsFlutterBinding.ensureInitialized();

  // Exhaustive sanitized framework and async error boundaries
  AppDiagnosticLogger.instance.installGlobalErrorHandlers();
  ErrorWidget.builder = buildSanitizedErrorFallbackWidget;

  if (kIsWeb) {
    TransferWorkerPoolLimiter.maxGlobalWorkers =
        getEffectiveWebTransferWorkers();
  }
  final startupOutcome = await initializeRustWithRecoveryGuard(
    isWeb: kIsWeb,
    baseUri: kIsWeb ? Uri.base : null,
  );
  if (!startupOutcome.succeeded) {
    runApp(
      WebWasmStartupRecoveryApp(
        timedOut: startupOutcome.timedOut,
        redactedError: startupOutcome.redactedError ?? '',
        baseUri: kIsWeb ? Uri.base : null,
        onRetry: () async {
          if (_startupRetryInFlight) return;
          _startupRetryInFlight = true;
          try {
            await main(args);
          } finally {
            _startupRetryInFlight = false;
          }
        },
      ),
    );
    return;
  }
  AppDiagnosticLogger.instance.flushPreInitToRust();
  await AndroidSafBridge.initAndroidDownloadsDirBridge();
  await AppleStorageBridge.initAppleDownloadsDirBridge();
  await DeepLinkBridge.instance.init(args);
  final baseConfig = ConnectionConfig.defaultConfig();
  final initialConfig = kIsWeb
      ? ConnectionConfig(
          endpoint: resolveDefaultWebS3Endpoint(Uri.base),
          tenant: baseConfig.tenant,
          bucket: baseConfig.bucket,
          accessKey: baseConfig.accessKey,
          secretKey: baseConfig.secretKey,
          passphrase: baseConfig.passphrase,
        )
      : baseConfig;
  final session = S3NomiSession(config: initialConfig);
  await AppPersistenceService.instance.restorePreferencesIntoSession(session);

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
