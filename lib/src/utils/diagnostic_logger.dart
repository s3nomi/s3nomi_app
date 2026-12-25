import 'dart:collection';

import 'package:flutter/foundation.dart';

import '../rust/api/client.dart';
import '../rust/frb_generated.dart';
import 'qr_camera_bridge.dart';
import 's3nomi_error_formatter.dart';
import 's3nomi_ffi_validators.dart';

/// Local, zero-telemetry diagnostic ring-buffer coordinator backed by Pure-Rust
/// secret redaction (`redact_diagnostic_text` / `record_diagnostic_error` in
/// `rust/src/api/client/diagnostics.rs`).
///
/// If an unhandled error fires before `RustLib.init()` completes (or inside an
/// uninitialized pure-Dart test), sanitized entries are queued in a bounded
/// pre-init fallback ring buffer and flushed into Rust once initialized.
class AppDiagnosticLogger extends ChangeNotifier {
  static const int maxEntries = 100;
  static const int maxFieldChars = 4096;
  static const int _operationalDedupWindowMs = 500;
  static const String appVersion = '1.0.3+4';

  static AppDiagnosticLogger _instance = AppDiagnosticLogger();
  static AppDiagnosticLogger get instance => _instance;

  /// Optional isolation scope (`null` in production -> default ring buffer;
  /// unique scope in parallel tests so isolates sharing an FFI dylib never collide).
  final String? scope;

  AppDiagnosticLogger({this.scope});

  @visibleForTesting
  static void debugSetInstance(AppDiagnosticLogger? override) {
    _instance = override ?? AppDiagnosticLogger();
  }

  final ListQueue<DiagnosticLogEntry> _preInitEntries =
      ListQueue<DiagnosticLogEntry>();
  int _nextFallbackId = 1;
  Object? _lastRecordedFlutterException;
  DateTime? _lastRecordedFlutterAt;
  String? _lastOperationalSource;
  String? _lastOperationalSummary;
  DateTime? _lastOperationalAt;

  bool get _isRustReady {
    try {
      return RustLib.instance.initialized;
    } catch (_) {
      return false;
    }
  }

  /// Scrubs credentials, passphrases, Authorization/Bearer tokens, AWS keys,
  /// URL userinfo, and 256-bit hex secrets from [raw].
  String redact(String raw) {
    if (raw.isEmpty) return '';
    if (_isRustReady) {
      try {
        return redactDiagnosticText(input: raw);
      } catch (_) {}
    }
    return _fallbackRedactDart(raw);
  }

  static String _neutralizeDetailsForging(String details) {
    if (details.isEmpty || !details.contains('[#')) {
      return details;
    }
    final lines = details.split('\n');
    for (int i = 0; i < lines.length; i++) {
      final line = lines[i];
      final trimmedLeft = line.trimLeft();
      if (trimmedLeft.startsWith('[#')) {
        final wsLen = line.length - trimmedLeft.length;
        lines[i] = '${line.substring(0, wsLen)}\\$trimmedLeft';
      }
    }
    return lines.join('\n');
  }

  static String _fallbackRedactDart(String input, {bool singleLine = false}) {
    if (input.isEmpty) return '';
    // Strip ANSI/C1 escapes, C0/C1 controls, bidi overrides, zero-width spoofing,
    // invisible `Cf`, and Unicode Tag characters BEFORE secret regexes so split
    // secrets like `AKIA\u{200b}IOSFODNN7EXAMPLE` or `AKIA\u{e0041}...` cannot
    // evade redaction prior to `RustLib.init()`.
    var out = s3SanitizeUntrustedControlText(
      input,
      mode: singleLine
          ? DartControlSanitizeMode.singleLineSpace
          : DartControlSanitizeMode.multilinePreserveNewlineTab,
    );
    out = out.replaceAllMapped(
      RegExp(r'(https?://)([^/\s:@]+:[^/\s@]+)@', caseSensitive: false),
      (m) => '${m[1]}[REDACTED]@',
    );
    out = out.replaceAllMapped(
      RegExp(
        r'''(#[A-Za-z0-9_-]{22,})|((?:https?://[^\s#]+|/s/[^\s#]+|/_s3nomi/shares/[^\s#]+)#[A-Za-z0-9_-]+)''',
        caseSensitive: false,
      ),
      (m) {
        final full = m[0]!;
        final hashIdx = full.indexOf('#');
        if (hashIdx < 0) return full;
        final frag = full.substring(hashIdx + 1);
        if (frag.isEmpty || frag == '[REDACTED]') return full;
        return '${full.substring(0, hashIdx + 1)}[REDACTED]';
      },
    );
    out = out.replaceAllMapped(
      RegExp(
        r'''(\bauthorization["']?\s*[:=]\s*)(["']?)([^"'\r\n,;}\)]+)''',
        caseSensitive: false,
      ),
      (m) => '${m[1]}${m[2]}[REDACTED]',
    );
    out = out.replaceAllMapped(
      RegExp(
        r'''(\b(?:secret[_-]?key|aws[_-]?secret[_-]?access[_-]?key|secretaccesskey|access[_-]?key(?:[_-]?id)?|aws[_-]?access[_-]?key[_-]?id|passphrase|master[_-]?passphrase|confirm[_-]?passphrase|derived[_-]?key(?:[_-]?hex)?|vault[_-]?key|capsule[_-]?key|share[_-]?capsule[_-]?key|fragment[_-]?token|share[_-]?fragment|payload[_-]?key|capsule[_-]?b64|metrics[_-]?token|password|passwd|private[_-]?key|api[_-]?key|session[_-]?token|x-amz-signature|x-amz-credential|x-amz-security-token|signature)["']?\s*[:=]\s*)(["']?)([^"'\s&,\r\n;}\)\]]+)''',
        caseSensitive: false,
      ),
      (m) => '${m[1]}${m[2]}[REDACTED]',
    );
    out = out.replaceAllMapped(
      RegExp(r'\b(Bearer\s+)([^\s"\x27,;}\)\]]+)', caseSensitive: false),
      (m) => '${m[1]}[REDACTED]',
    );
    out = out.replaceAll(
      RegExp(r'\b(?:AKIA|ASIA)[A-Z0-9_]{8,}\b'),
      '[REDACTED_ACCESS_KEY]',
    );
    out = out.replaceAllMapped(
      RegExp(r'(?<!autonomi://)\b[0-9a-fA-F]{64}\b'),
      (_) => '[REDACTED_HEX_KEY]',
    );
    return out;
  }

  static String _truncate(String input, int maxLen) {
    if (input.length <= maxLen) return input;
    return '${input.substring(0, maxLen)}...[truncated]';
  }

  /// Flushes any early-boot entries captured prior to `RustLib.init()` into Rust.
  void flushPreInitToRust() {
    if (!_isRustReady || _preInitEntries.isEmpty) return;
    final pending = _preInitEntries.toList(growable: false);
    _preInitEntries.clear();
    final activeScope = scope;
    for (final item in pending) {
      try {
        if (activeScope != null && activeScope.isNotEmpty) {
          recordDiagnosticErrorScoped(
            source: item.source,
            summary: item.summary,
            details: item.details,
            scope: activeScope,
          );
        } else {
          recordDiagnosticError(
            source: item.source,
            summary: item.summary,
            details: item.details,
          );
        }
      } catch (_) {}
    }
    notifyListeners();
  }

  /// Records an unhandled error into the bounded local ring buffer after secret redaction.
  DiagnosticLogEntry record({
    required String source,
    required String summary,
    String details = '',
  }) {
    if (_isRustReady) {
      flushPreInitToRust();
      final activeScope = scope;
      final entry = (activeScope != null && activeScope.isNotEmpty)
          ? recordDiagnosticErrorScoped(
              source: source,
              summary: summary,
              details: details,
              scope: activeScope,
            )
          : recordDiagnosticError(
              source: source,
              summary: summary,
              details: details,
            );
      notifyListeners();
      return entry;
    }

    final cleanSource = _truncate(
      _fallbackRedactDart(
        source.trim().isEmpty ? 'runtime' : source.trim(),
        singleLine: true,
      ).trim(),
      64,
    );
    final cleanSummary = _truncate(
      _fallbackRedactDart(
        summary.trim().isEmpty ? 'Unhandled application error' : summary.trim(),
        singleLine: true,
      ).trim(),
      maxFieldChars,
    );
    final cleanDetails = _truncate(
      _neutralizeDetailsForging(_fallbackRedactDart(details.trim()).trim()),
      maxFieldChars,
    );
    final nowUtc = DateTime.now().toUtc().toIso8601String();
    final entry = DiagnosticLogEntry(
      id: BigInt.from(_nextFallbackId++),
      timestampUtc: nowUtc,
      source: cleanSource,
      summary: cleanSummary,
      details: cleanDetails,
    );
    while (_preInitEntries.length >= maxEntries) {
      _preInitEntries.removeFirst();
    }
    _preInitEntries.addLast(entry);
    notifyListeners();
    return entry;
  }

  /// Records a [FlutterErrorDetails] event while deduplicating back-to-back
  /// `FlutterError.onError` + `ErrorWidget.builder` invocations for the same exception.
  DiagnosticLogEntry? recordFlutterError(
    FlutterErrorDetails details, {
    String source = 'flutter_framework',
  }) {
    final now = DateTime.now();
    if (identical(_lastRecordedFlutterException, details.exception) &&
        _lastRecordedFlutterAt != null &&
        now.difference(_lastRecordedFlutterAt!).inMilliseconds < 250) {
      return null;
    }
    _lastRecordedFlutterException = details.exception;
    _lastRecordedFlutterAt = now;

    final contextDesc = details.context?.toDescription();
    final summary = contextDesc != null && contextDesc.isNotEmpty
        ? '[$contextDesc] ${details.exceptionAsString()}'
        : details.exceptionAsString();
    final stackText = details.stack?.toString() ?? '';
    return record(source: source, summary: summary, details: stackText);
  }

  /// Records a caught operational error (camera, S3 transfer, delete, share,
  /// onboarding, updater, etc.) into the local redacted ring buffer.
  ///
  /// Benign user cancellations are ignored and back-to-back duplicate
  /// `(source, summary)` bursts within 500 ms are deduplicated so an error
  /// caught in both a service and a UI handler is recorded once.
  DiagnosticLogEntry? recordOperationalError(
    Object error, {
    required String source,
    StackTrace? stackTrace,
  }) {
    if (error is QrCameraException &&
        error.kind == QrCameraFailureKind.cancelled) {
      return null;
    }
    if (S3nomiErrorFormatter.isCancelled(error)) {
      return null;
    }

    final rawSummary = error is QrCameraException
        ? error.message
        : S3nomiErrorFormatter.cleanMessage(error);
    final summary = rawSummary.trim().isNotEmpty
        ? rawSummary.trim()
        : error.toString();

    final dedupSource = _truncate(
      redact(source.trim().isEmpty ? 'runtime' : source.trim()).trim(),
      64,
    );
    final dedupSummary = _truncate(redact(summary).trim(), maxFieldChars);
    final now = DateTime.now();
    if (_lastOperationalSource == dedupSource &&
        _lastOperationalSummary == dedupSummary &&
        _lastOperationalAt != null &&
        now.difference(_lastOperationalAt!).inMilliseconds <
            _operationalDedupWindowMs) {
      return null;
    }
    _lastOperationalSource = dedupSource;
    _lastOperationalSummary = dedupSummary;
    _lastOperationalAt = now;

    final detailParts = <String>[];
    final code = S3nomiErrorFormatter.codeOf(error);
    if (code != null) {
      detailParts.add('[code=${code.name}]');
    } else if (error is QrCameraException) {
      detailParts.add('[kind=${error.kind.name}]');
    }
    if (stackTrace != null) {
      final stackText = stackTrace.toString().trim();
      if (stackText.isNotEmpty) {
        detailParts.add(stackText);
      }
    }
    return record(
      source: source,
      summary: summary,
      details: detailParts.join('\n'),
    );
  }

  /// Records an uncaught asynchronous [PlatformDispatcher.onError] exception.
  DiagnosticLogEntry recordAsyncError(Object error, StackTrace stack) {
    return record(
      source: 'async_dispatcher',
      summary: error.toString(),
      details: stack.toString(),
    );
  }

  /// Returns all recorded entries ordered newest-first.
  List<DiagnosticLogEntry> listEntries() {
    if (_isRustReady) {
      flushPreInitToRust();
      final activeScope = scope;
      return (activeScope != null && activeScope.isNotEmpty)
          ? listDiagnosticLogsScoped(scope: activeScope)
          : listDiagnosticLogs();
    }
    return _preInitEntries.toList().reversed.toList(growable: false);
  }

  int get count {
    if (_isRustReady) {
      flushPreInitToRust();
      final activeScope = scope;
      return (activeScope != null && activeScope.isNotEmpty)
          ? diagnosticLogCountScoped(scope: activeScope)
          : diagnosticLogCount();
    }
    return _preInitEntries.length;
  }

  void clear() {
    _preInitEntries.clear();
    _lastRecordedFlutterException = null;
    _lastRecordedFlutterAt = null;
    _lastOperationalSource = null;
    _lastOperationalSummary = null;
    _lastOperationalAt = null;
    if (_isRustReady) {
      final activeScope = scope;
      if (activeScope != null && activeScope.isNotEmpty) {
        clearDiagnosticLogsScoped(scope: activeScope);
      } else {
        clearDiagnosticLogs();
      }
    }
    notifyListeners();
  }

  /// Exports a sanitized plain-text report suitable for clipboard bug reporting.
  String exportReport({String version = appVersion, String? platform}) {
    final effectivePlatform = platform ?? defaultTargetPlatform.name;
    if (_isRustReady) {
      flushPreInitToRust();
      final activeScope = scope;
      return (activeScope != null && activeScope.isNotEmpty)
          ? exportDiagnosticReportScoped(
              appVersion: version,
              platform: effectivePlatform,
              scope: activeScope,
            )
          : exportDiagnosticReport(
              appVersion: version,
              platform: effectivePlatform,
            );
    }
    final entries = listEntries();
    final cleanVer = _fallbackRedactDart(version, singleLine: true).trim();
    final cleanPlat = _fallbackRedactDart(
      effectivePlatform,
      singleLine: true,
    ).trim();
    final buf = StringBuffer()
      ..writeln(
        '=== s3nomi Local Diagnostic Report (Zero-Telemetry / Secrets Redacted) ===',
      )
      ..writeln('Version: ${cleanVer.isEmpty ? '1.0.0' : cleanVer}')
      ..writeln('Platform: ${cleanPlat.isEmpty ? 'unknown' : cleanPlat}')
      ..writeln('Generated: ${DateTime.now().toUtc().toIso8601String()}')
      ..writeln('Recorded Events: ${entries.length}')
      ..writeln();
    if (entries.isEmpty) {
      buf.writeln(
        'No unhandled framework or async errors recorded in this session.',
      );
      return buf.toString();
    }
    for (final entry in entries) {
      buf.writeln(
        '[#${entry.id} | ${entry.timestampUtc} | ${entry.source}] ${entry.summary}',
      );
      if (entry.details.isNotEmpty) {
        buf.writeln(_neutralizeDetailsForging(entry.details));
      }
      buf.writeln();
    }
    return buf.toString();
  }

  /// Installs sanitized framework and async error boundaries on [FlutterError]
  /// and [PlatformDispatcher.instance].
  void installGlobalErrorHandlers({bool presentFlutterErrors = true}) {
    FlutterError.onError = (FlutterErrorDetails details) {
      final recorded = recordFlutterError(details);
      if (presentFlutterErrors && kDebugMode) {
        FlutterError.presentError(details);
      }
      final safeSummary =
          recorded?.summary ?? redact(details.exceptionAsString());
      debugPrint('s3nomi App Global FlutterError: $safeSummary');
    };

    PlatformDispatcher.instance.onError = (Object error, StackTrace stack) {
      final recorded = recordAsyncError(error, stack);
      debugPrint(
        's3nomi App Global Async Error: ${recorded.summary}\n${recorded.details}',
      );
      return true;
    };
  }
}
