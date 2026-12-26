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
  static const int _maxOperationalDedupEntries = 16;
  static const String appVersion = '1.0.5+6';

  static const List<String> _posixRoots = <String>[
    'volumes',
    'applications',
    'library',
    'home',
    'users',
    'tmp',
    'var',
    'private',
    'data',
    'storage',
    'sdcard',
    'mnt',
    'media',
    'run',
    'opt',
    'etc',
    'root',
    'proc',
    'sys',
    'dev',
    'srv',
  ];

  static const Set<String> _urlSchemes = <String>{
    'http',
    'https',
    's3nomi',
    'autonomi',
    'ws',
    'wss',
    'ftp',
    'ftps',
    's3',
    'file',
    'mailto',
    'data',
    'blob',
    'about',
  };

  static const Set<String> _mimeTopLevelTypes = <String>{
    'application',
    'text',
    'image',
    'audio',
    'video',
    'multipart',
    'font',
    'model',
    'message',
    'chemical',
  };

  static const Set<String> _slashPairStopWords = <String>{
    'and/or',
    'read/write',
    'yes/no',
    'true/false',
    'pass/fail',
    'on/off',
    'get/put',
    'in/out',
    'up/down',
    'min/max',
    'req/res',
    'r/w',
    'http/1.0',
    'http/1.1',
    'http/2',
    'http/3',
  };

  static const Set<String> _pathHardStopWords = <String>{
    'and',
    'or',
    'but',
    'with',
    'without',
    'at',
    'to',
    'from',
    'into',
    'onto',
    'is',
    'was',
    'were',
    'are',
    'be',
    'been',
    'being',
    'has',
    'have',
    'had',
    'do',
    'does',
    'did',
    'not',
    'cannot',
    'could',
    'will',
    'would',
    'should',
    'failed',
    'error',
    'errors',
    'exception',
    'returned',
    'received',
    'got',
    'found',
    'missing',
    'denied',
    'rejected',
    'refused',
    'forbidden',
    'unauthorized',
    'timeout',
    'timed',
    'expired',
    'invalid',
    'corrupt',
    'corrupted',
    'empty',
    'exists',
    'existing',
    'exceeded',
    'exceeds',
    'expected',
    'unexpected',
    'unable',
    'status',
    'code',
    'http',
    'bytes',
    'line',
    'column',
    'offset',
    'see',
    'using',
    'after',
    'before',
    'during',
    'since',
    'until',
    'against',
    'between',
    'already',
    'because',
    'when',
    'while',
    'where',
    'which',
    'that',
    'than',
    'then',
    'content-type',
    'mime',
    'header',
    'reason',
    'detail',
    'details',
    'cause',
    'message',
    'note',
  };

  static const Set<String> _pathSoftPrepositions = <String>{
    'of',
    'for',
    'in',
    'on',
    'by',
    'as',
    'via',
  };

  static const Set<String> _structuredPathPrefixKeywords = <String>{
    'file',
    'path',
    'paths',
    'dir',
    'directory',
    'folder',
    'symlink',
    'link',
    'target',
    'source',
    'src',
    'dest',
    'dst',
    'destination',
    'overwrite',
    'location',
    'entry',
    'output',
    'input',
    'archive',
    'backup',
    'vault',
    'root',
    'open',
    'read',
    'write',
    'create',
    'delete',
    'remove',
    'stat',
    'access',
    'save',
    'load',
    'missing',
    'found',
    'denied',
    'rejected',
    'refused',
    'invalid',
  };

  static final RegExp _mimeSubtypeRegex = RegExp(
    r'^[a-z0-9][a-z0-9.+_-]*$',
    caseSensitive: false,
  );
  static final RegExp _fileExtensionRegex = RegExp(
    r'\.(?=[^.\s/\\]{0,11}[A-Za-z])[A-Za-z0-9]{1,12}$',
  );
  static final RegExp _urlPrefixRegex = RegExp(
    r'^[a-z][a-z0-9+.-]*://',
    caseSensitive: false,
  );
  static final RegExp _hardAuthorityDelimRegex = RegExp(
    r'''[/?#\s"'\)\]\}>]''',
  );
  static const List<String> _standaloneSecretUriPrefixes = <String>[
    's3nomi://guardian/v1/',
    's3nomi://guardian/v1#',
    's3nomi://guardian/v1?',
    's3nomi://claim/v1#',
    's3nomi://claim/v1/',
    's3nomi://claim/v1?',
    's3nomi-kit-v1:',
  ];
  // Exact 70 normalized sensitive field identifiers matching Rust
  // `is_sensitive_field_name` in `rust/src/api/client/diagnostics.rs`.
  static const Set<String> _normalizedSensitiveFieldNames = <String>{
    'secretkey',
    'awssecretaccesskey',
    'secretaccesskey',
    'accesskey',
    'awsaccesskeyid',
    'accesskeyid',
    'passphrase',
    'masterpassphrase',
    'confirmpassphrase',
    'derivedkey',
    'derivedkeyhex',
    'vaultkey',
    'capsulekey',
    'sharecapsulekey',
    'fragmenttoken',
    'sharefragment',
    'payloadkey',
    'capsuleb64',
    'metricstoken',
    'password',
    'passwd',
    'privatekey',
    'apikey',
    'sessiontoken',
    'xamzsignature',
    'xamzcredential',
    'xamzsecuritytoken',
    'signature',
    'ak',
    'sk',
    'vk',
    'vkb64',
    'vaultkeyb64',
    'vaultkeyhex',
    'secretkeyb64',
    'masterkey',
    'masterkeyb64',
    'localpassphrase',
    'localunlockpassphrase',
    'localprofilepassphrase',
    'bip39',
    'bip39phrase',
    'bip39words',
    'mnemonic',
    'seedphrase',
    'recoveryphrase',
    'shareb64',
    'manifestb64',
    'sealedmanifestb64',
    'shareqruri',
    'fragmenturi',
    'qruri',
    'krec',
    'setuptoken',
    'claimqruri',
    'kitjson',
    'kitortokenbytes',
    'sealedprofilebytes',
    'guardianshareinputs',
    'consumetoken',
    'pin4',
    'pairingcode',
    'code12',
    'mlkem768dk',
    'appmlkem768dk',
    'x25519sk',
    'appx25519sk',
    'receivedguardianshareb64',
    'receivedguardianmanifestb64',
    'proxyauthorization',
  };
  static final RegExp _awsAccessKeyRegex = RegExp(
    r'(?<![A-Za-z0-9_])(?:AKIA|ASIA)[A-Z0-9_]{8,}',
  );
  static final RegExp _pairCodeRegex = RegExp(
    r'(?<![A-Za-z0-9_-])[0-9A-HJ-KM-NP-TV-Za-hj-km-np-tv-z]{4}-[0-9A-HJ-KM-NP-TV-Za-hj-km-np-tv-z]{4}-[0-9A-HJ-KM-NP-TV-Za-hj-km-np-tv-z]{4}(?![A-Za-z0-9_-])',
  );
  static final RegExp _bip39ShapeWordRegex = RegExp(r'^[a-z]{3,8}$');
  // Verified non-BIP-39 prose/diagnostic words excluded so ordinary lowercase
  // diagnostic sentences never false-positive in the pre-init Dart fallback.
  static const Set<String> _nonBip39ProseWords = <String>{
    'the',
    'and',
    'for',
    'with',
    'not',
    'was',
    'were',
    'are',
    'from',
    'has',
    'had',
    'been',
    'would',
    'could',
    'should',
    'but',
    'onto',
    'than',
    'while',
    'which',
    'their',
    'them',
    'your',
    'our',
    'its',
    'does',
    'did',
    'failed',
    'errors',
    'missing',
    'denied',
    'invalid',
    'http',
    'bytes',
    'line',
    'null',
    'none',
    'some',
    'data',
    'json',
    'log',
    'logs',
    'port',
    'url',
    'uri',
    'req',
    'res',
    'get',
    'sync',
    'read',
    'send',
    'recv',
    'stat',
    'user',
    'app',
    'msg',
    'keys',
    'hash',
    'nonce',
    'mode',
    'value',
    'info',
    'warn',
    'debug',
    'stack',
    'trace',
    'bucket',
    'stream',
    'server',
    'socket',
    'packet',
    'buffer',
    'string',
    'array',
    'remote',
    'active',
    'closed',
    'queued',
    'stop',
    'clear',
    'reset',
    'saved',
    'loaded',
    'parsed',
    'cannot',
    'after',
    'without',
    'exists',
    'exceeds',
    'timeout',
    'timed',
    'refused',
    'abort',
    'aborted',
    'canceled',
  };
  static final RegExp _hexKeyRegex = RegExp(
    r'(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])',
  );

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
  final LinkedHashMap<(String, String, String), DateTime>
  _recentOperationalErrors =
      LinkedHashMap<(String, String, String), DateTime>();
  int _nextFallbackId = 1;
  Object? _lastRecordedFlutterException;
  DateTime? _lastRecordedFlutterAt;

  bool get _isRustReady {
    try {
      return RustLib.instance.initialized;
    } catch (_) {
      return false;
    }
  }

  /// Scrubs credentials, passphrases, Authorization/Bearer tokens, AWS keys,
  /// URL userinfo, 256-bit hex secrets, and local filesystem paths from [raw].
  String redact(String raw) => _redactPipeline(raw);

  @visibleForTesting
  static String debugFallbackRedactForTest(
    String input, {
    bool singleLine = false,
  }) => _fallbackRedactDart(input, singleLine: singleLine);

  /// Unified 4-step redaction pipeline shared across `redact()`, `record()`,
  /// and `_fallbackRedactDart()`:
  ///   1. Strip invisible/control/bidi/tag chars preserving line boundaries.
  ///   2. Redact secrets (Rust `redactDiagnosticText` when ready, else Dart's
  ///      pre-init fallback including fail-closed BIP-39 shape scrubbing).
  ///   3. Scrub local filesystem paths strictly line-by-line (intentionally
  ///      enforced at the `AppDiagnosticLogger` UI/report boundary so
  ///      `s3nomi-cli` operator stderr retains local file paths while scrubbing
  ///      secrets via `redact_diagnostic_text`).
  ///   4. Optionally collapse newlines/tabs for single-line summary/source fields.
  String _redactPipeline(String raw, {bool singleLine = false}) {
    if (raw.isEmpty) return '';
    final sanitized = s3SanitizeUntrustedControlText(
      raw,
      mode: DartControlSanitizeMode.multilinePreserveNewlineTab,
    );
    if (sanitized.isEmpty) return '';
    String secretsRedacted;
    if (_isRustReady) {
      try {
        secretsRedacted = redactDiagnosticText(input: sanitized);
      } catch (_) {
        secretsRedacted = _redactSecretsDart(sanitized);
      }
    } else {
      secretsRedacted = _redactSecretsDart(sanitized);
    }
    final pathScrubbed = _scrubLocalFilesystemPaths(secretsRedacted);
    if (!singleLine) return pathScrubbed;
    return s3SanitizeUntrustedControlText(
      pathScrubbed,
      mode: DartControlSanitizeMode.singleLineSpace,
    );
  }

  static String _fallbackRedactDart(String input, {bool singleLine = false}) {
    if (input.isEmpty) return '';
    final sanitized = s3SanitizeUntrustedControlText(
      input,
      mode: DartControlSanitizeMode.multilinePreserveNewlineTab,
    );
    if (sanitized.isEmpty) return '';
    final secretsRedacted = _redactSecretsDart(sanitized);
    final pathScrubbed = _scrubLocalFilesystemPaths(secretsRedacted);
    if (!singleLine) return pathScrubbed;
    return s3SanitizeUntrustedControlText(
      pathScrubbed,
      mode: DartControlSanitizeMode.singleLineSpace,
    );
  }

  static bool _isAsciiLetter(int code) =>
      (code >= 0x41 && code <= 0x5A) || (code >= 0x61 && code <= 0x7A);

  static bool _isAsciiDigit(int code) => code >= 0x30 && code <= 0x39;

  static bool _isAsciiAlnum(int code) =>
      _isAsciiLetter(code) || _isAsciiDigit(code);

  static bool _isWordChar(int code) => _isAsciiAlnum(code) || code == 0x5F; // _

  static bool _isHorizontalSpace(int code) => code == 0x20 || code == 0x09;

  static bool _isUncHostChar(int code) =>
      _isAsciiAlnum(code) || code == 0x2E || code == 0x5F || code == 0x2D;

  static bool _isHardPathDelimiter(int code) =>
      code == 0x22 || // "
      code == 0x3C || // <
      code == 0x3E || // >
      code == 0x7D || // }
      code == 0x3B || // ;
      code == 0x2C; // ,

  static bool _startsWithIgnoreCase(String s, int offset, String needle) {
    final n = needle.length;
    if (offset + n > s.length) return false;
    for (int k = 0; k < n; k++) {
      var a = s.codeUnitAt(offset + k);
      var b = needle.codeUnitAt(k);
      if (a >= 0x41 && a <= 0x5A) a += 0x20;
      if (b >= 0x41 && b <= 0x5A) b += 0x20;
      if (a != b) return false;
    }
    return true;
  }

  static int _skipHorizontalSpace(String line, int index) {
    var i = index;
    while (i < line.length && _isHorizontalSpace(line.codeUnitAt(i))) {
      i++;
    }
    return i;
  }

  static bool _isPrecededByUrlSchemeColon(String line, int colonIdx) {
    var start = colonIdx;
    while (start > 0) {
      final c = line.codeUnitAt(start - 1);
      if (_isAsciiAlnum(c) || c == 0x2B || c == 0x2E || c == 0x2D) {
        start--;
      } else {
        break;
      }
    }
    if (start == colonIdx) return false;
    final scheme = line.substring(start, colonIdx).toLowerCase();
    return _urlSchemes.contains(scheme);
  }

  static bool _isPrecededByIpv6UrlAuthorityBracket(
    String line,
    int closeBracketIdx,
  ) {
    var openIdx = closeBracketIdx;
    while (openIdx > 0) {
      final c = line.codeUnitAt(openIdx - 1);
      if (c == 0x5B) {
        openIdx--;
        break;
      }
      if (_isAsciiAlnum(c) || c == 0x3A || c == 0x2E || c == 0x25) {
        openIdx--;
      } else {
        return false;
      }
    }
    if (openIdx >= closeBracketIdx || line.codeUnitAt(openIdx) != 0x5B) {
      return false;
    }
    if (openIdx >= 3 && line.startsWith('://', openIdx - 3)) {
      return true;
    }
    if (openIdx > 0 && line.codeUnitAt(openIdx - 1) == 0x40) {
      var k = openIdx - 1;
      while (k >= 3) {
        final kc = line.codeUnitAt(k - 1);
        if (_isHorizontalSpace(kc) || kc == 0x2F) break;
        if (line.startsWith('://', k - 3)) return true;
        k--;
      }
    }
    return false;
  }

  /// Returns `({int contentStart, bool isFileUri})` if a local filesystem path
  /// prefix starts at [start] in [line], otherwise `null`.
  static ({int contentStart, bool isFileUri})? _matchPathPrefix(
    String line,
    int start, {
    required bool quoted,
  }) {
    final len = line.length;
    if (start >= len) return null;

    // 1. file: URI (`file:///...`, `file://localhost/...`, `file:/...`).
    if (_startsWithIgnoreCase(line, start, 'file:')) {
      if (!quoted && start > 0 && _isWordChar(line.codeUnitAt(start - 1))) {
        return null;
      }
      final afterScheme = start + 5;
      if (afterScheme + 1 < len &&
          line.codeUnitAt(afterScheme) == 0x2F &&
          line.codeUnitAt(afterScheme + 1) == 0x2F) {
        var idx = afterScheme + 2;
        while (idx < len) {
          final c = line.codeUnitAt(idx);
          if (c == 0x2F) {
            return (contentStart: idx + 1, isFileUri: true);
          }
          if (_isHorizontalSpace(c) || c == 0x22 || c == 0x27) {
            return null;
          }
          idx++;
        }
        return null;
      }
      if (afterScheme < len && line.codeUnitAt(afterScheme) == 0x2F) {
        return (contentStart: afterScheme + 1, isFileUri: true);
      }
      return null;
    }

    // 2. Extended Windows UNC: `\\?\UNC\...` or JSON-escaped `\\\\?\\UNC\\...`.
    if (_startsWithIgnoreCase(line, start, r'\\?\UNC\')) {
      if (!quoted && start > 0) {
        final prev = line.codeUnitAt(start - 1);
        if (_isWordChar(prev) || prev == 0x5C) return null;
      }
      return (contentStart: start + 8, isFileUri: false);
    }
    if (_startsWithIgnoreCase(line, start, r'\\\\?\\UNC\\')) {
      if (!quoted && start > 0) {
        final prev = line.codeUnitAt(start - 1);
        if (_isWordChar(prev) || prev == 0x5C) return null;
      }
      return (contentStart: start + 12, isFileUri: false);
    }

    // 3. Extended Windows drive: `\\?\C:\...`, `\\?\C:/...`, or JSON-escaped `\\\\?\\C:\\...`.
    if (start + 6 < len &&
        line.codeUnitAt(start) == 0x5C &&
        line.codeUnitAt(start + 1) == 0x5C &&
        line.codeUnitAt(start + 2) == 0x3F &&
        line.codeUnitAt(start + 3) == 0x5C &&
        _isAsciiLetter(line.codeUnitAt(start + 4)) &&
        line.codeUnitAt(start + 5) == 0x3A &&
        (line.codeUnitAt(start + 6) == 0x5C ||
            line.codeUnitAt(start + 6) == 0x2F)) {
      if (!quoted && start > 0) {
        final prev = line.codeUnitAt(start - 1);
        if (_isWordChar(prev) || prev == 0x5C) return null;
      }
      return (contentStart: start + 7, isFileUri: false);
    }
    if (start + 9 < len &&
        _startsWithIgnoreCase(line, start, r'\\\\?\\') &&
        _isAsciiLetter(line.codeUnitAt(start + 7)) &&
        line.codeUnitAt(start + 8) == 0x3A) {
      int? afterExtendedDrive;
      if (line.codeUnitAt(start + 9) == 0x2F) {
        afterExtendedDrive = start + 10;
      } else if (start + 10 < len &&
          line.codeUnitAt(start + 9) == 0x5C &&
          line.codeUnitAt(start + 10) == 0x5C) {
        afterExtendedDrive = start + 11;
      }
      if (afterExtendedDrive != null) {
        if (!quoted && start > 0) {
          final prev = line.codeUnitAt(start - 1);
          if (_isWordChar(prev) || prev == 0x5C) return null;
        }
        return (contentStart: afterExtendedDrive, isFileUri: false);
      }
    }

    // 4. Standard Windows UNC: `\\server\share...` or JSON-escaped `\\\\server\\share...`.
    if (start + 5 < len &&
        line.codeUnitAt(start) == 0x5C &&
        line.codeUnitAt(start + 1) == 0x5C &&
        line.codeUnitAt(start + 2) == 0x5C &&
        line.codeUnitAt(start + 3) == 0x5C &&
        _isAsciiAlnum(line.codeUnitAt(start + 4))) {
      if (!quoted && start > 0) {
        final prev = line.codeUnitAt(start - 1);
        if (_isWordChar(prev) || prev == 0x5C) return null;
      }
      var idx = start + 5;
      while (idx < len && _isUncHostChar(line.codeUnitAt(idx))) {
        idx++;
      }
      if (idx + 1 < len &&
          line.codeUnitAt(idx) == 0x5C &&
          line.codeUnitAt(idx + 1) == 0x5C) {
        final afterHost = idx + 2;
        if (quoted ||
            (afterHost < len &&
                !_isHorizontalSpace(line.codeUnitAt(afterHost)) &&
                !_isHardPathDelimiter(line.codeUnitAt(afterHost)))) {
          return (contentStart: afterHost, isFileUri: false);
        }
      }
    }
    if (start + 3 < len &&
        line.codeUnitAt(start) == 0x5C &&
        line.codeUnitAt(start + 1) == 0x5C &&
        _isAsciiAlnum(line.codeUnitAt(start + 2))) {
      if (!quoted && start > 0) {
        final prev = line.codeUnitAt(start - 1);
        if (_isWordChar(prev) || prev == 0x5C) return null;
      }
      var idx = start + 3;
      while (idx < len && _isUncHostChar(line.codeUnitAt(idx))) {
        idx++;
      }
      if (idx < len && line.codeUnitAt(idx) == 0x5C) {
        final afterHost = idx + 1;
        if (quoted ||
            (afterHost < len &&
                !_isHorizontalSpace(line.codeUnitAt(afterHost)) &&
                !_isHardPathDelimiter(line.codeUnitAt(afterHost)))) {
          return (contentStart: afterHost, isFileUri: false);
        }
      }
    }

    // 5. Windows drive letter: `C:\...` or `D:/...` (single slash, not `://`).
    if (start + 2 < len &&
        _isAsciiLetter(line.codeUnitAt(start)) &&
        line.codeUnitAt(start + 1) == 0x3A) {
      final sep = line.codeUnitAt(start + 2);
      final isBackslash = sep == 0x5C;
      final isSingleForwardSlash =
          sep == 0x2F &&
          (start + 3 >= len || line.codeUnitAt(start + 3) != 0x2F);
      if (isBackslash || isSingleForwardSlash) {
        if (!quoted && start > 0 && _isWordChar(line.codeUnitAt(start - 1))) {
          return null;
        }
        final afterSep = start + 3;
        if (quoted ||
            (afterSep < len &&
                !_isHorizontalSpace(line.codeUnitAt(afterSep)) &&
                !_isHardPathDelimiter(line.codeUnitAt(afterSep)))) {
          return (contentStart: afterSep, isFileUri: false);
        }
      }
    }

    // 5b. Home-relative path: `~/...` or `~\...`.
    if (start + 1 < len &&
        line.codeUnitAt(start) == 0x7E &&
        (line.codeUnitAt(start + 1) == 0x2F ||
            line.codeUnitAt(start + 1) == 0x5C)) {
      if (!quoted && start > 0) {
        final prev = line.codeUnitAt(start - 1);
        final isAllowedDelim =
            _isHorizontalSpace(prev) ||
            prev == 0x22 || // "
            prev == 0x27 || // '
            prev == 0x28 || // (
            prev == 0x5B || // [
            prev == 0x7B || // {
            prev == 0x3D || // =
            prev == 0x3A || // :
            prev == 0x2C || // ,
            prev == 0x3B; // ;
        if (!isAllowedDelim) return null;
      }
      final afterSep = start + 2;
      if (quoted) {
        return (contentStart: afterSep, isFileUri: false);
      }
      if (afterSep < len &&
          !_isHorizontalSpace(line.codeUnitAt(afterSep)) &&
          !_isHardPathDelimiter(line.codeUnitAt(afterSep))) {
        return (contentStart: afterSep, isFileUri: false);
      }
    }

    // 6. Case-insensitive POSIX roots: `/home/`, `/Users/`, `/Volumes/`, etc.
    if (line.codeUnitAt(start) == 0x2F) {
      if (!quoted && start > 0) {
        final prev = line.codeUnitAt(start - 1);
        if (_isWordChar(prev) ||
            prev == 0x2E || // .
            prev == 0x2F || // /
            prev == 0x2D) {
          // -
          return null;
        }
        if (prev == 0x3A && _isPrecededByUrlSchemeColon(line, start - 1)) {
          return null;
        }
        if (prev == 0x5D &&
            _isPrecededByIpv6UrlAuthorityBracket(line, start - 1)) {
          return null;
        }
      }
      for (final root in _posixRoots) {
        final afterRoot = start + 1 + root.length;
        if (afterRoot < len &&
            _startsWithIgnoreCase(line, start + 1, root) &&
            line.codeUnitAt(afterRoot) == 0x2F) {
          final afterSlash = afterRoot + 1;
          if (quoted) {
            return (contentStart: afterSlash, isFileUri: false);
          }
          if (afterSlash < len &&
              !_isHorizontalSpace(line.codeUnitAt(afterSlash)) &&
              !_isHardPathDelimiter(line.codeUnitAt(afterSlash))) {
            return (contentStart: afterSlash, isFileUri: false);
          }
        }
      }
    }

    return null;
  }

  static bool _isStructuredPathPrefix(String line, int startIdx) {
    var end = startIdx;
    while (end > 0 && _isHorizontalSpace(line.codeUnitAt(end - 1))) {
      end--;
    }
    if (end == 0 ||
        (line.codeUnitAt(end - 1) != 0x3A &&
            line.codeUnitAt(end - 1) != 0x3D)) {
      return false;
    }
    end--;
    while (end > 0 && _isHorizontalSpace(line.codeUnitAt(end - 1))) {
      end--;
    }
    var wordStart = end;
    while (wordStart > 0) {
      final c = line.codeUnitAt(wordStart - 1);
      if (_isWordChar(c) || c == 0x2D) {
        wordStart--;
      } else {
        break;
      }
    }
    if (wordStart == end) return false;
    final keyword = line.substring(wordStart, end).toLowerCase();
    return _structuredPathPrefixKeywords.contains(keyword);
  }

  static String _stripTrailingPunct(String token) {
    var end = token.length;
    while (end > 0) {
      final c = token.codeUnitAt(end - 1);
      if (c == 0x2E || c == 0x3A) {
        end--;
      } else {
        break;
      }
    }
    return end == token.length ? token : token.substring(0, end);
  }

  static bool _isMimeTypeToken(String rawToken) {
    final token = _stripTrailingPunct(rawToken);
    final slashIdx = token.indexOf('/');
    if (slashIdx <= 0 || slashIdx == token.length - 1) return false;
    if (token.indexOf('/', slashIdx + 1) != -1 || token.contains('\\')) {
      return false;
    }
    final top = token.substring(0, slashIdx).toLowerCase();
    if (!_mimeTopLevelTypes.contains(top) && !top.startsWith('x-')) {
      return false;
    }
    final sub = token.substring(slashIdx + 1);
    return _mimeSubtypeRegex.hasMatch(sub);
  }

  static bool _endsWithFileExtension(String rawToken) {
    final token = _stripTrailingPunct(rawToken);
    if (token.isEmpty) return false;
    return _fileExtensionRegex.hasMatch(token);
  }

  static bool _looksLikePathLookaheadBeforeNextQuote(String line, int start) {
    final firstTokenStart = _skipHorizontalSpace(line, start);
    if (firstTokenStart >= line.length) return false;
    final firstChar = line.codeUnitAt(firstTokenStart);
    if (!_isWordChar(firstChar)) return false;

    var wEnd = firstTokenStart;
    while (wEnd < line.length) {
      final c = line.codeUnitAt(wEnd);
      if (_isHorizontalSpace(c) || c == 0x27 || c == 0x22) break;
      wEnd++;
    }
    final firstWord = _stripTrailingPunct(line.substring(firstTokenStart, wEnd))
        .toLowerCase();
    if (firstWord == 'and' ||
        firstWord == 'or' ||
        firstWord == 'but' ||
        _isMimeTypeToken(firstWord)) {
      return false;
    }

    var idx = firstTokenStart;
    var hasPathSep = false;
    while (idx < line.length) {
      final c = line.codeUnitAt(idx);
      if (c == 0x27) {
        if (idx > firstTokenStart) {
          final prev = line.codeUnitAt(idx - 1);
          if (_isHorizontalSpace(prev) ||
              prev == 0x28 ||
              prev == 0x5B ||
              prev == 0x7B ||
              prev == 0x3D ||
              prev == 0x3A ||
              prev == 0x2C) {
            return false;
          }
        }
        if (hasPathSep) return true;
        final span = line.substring(firstTokenStart, idx).trimRight();
        return _endsWithFileExtension(span);
      }
      if (c == 0x22 || c == 0x3D || c == 0x3B) return false;
      if (c == 0x2F || c == 0x5C) {
        hasPathSep = true;
      }
      idx++;
    }
    return false;
  }

  static bool _looksLikeUnquotedPossessiveContinuation(
    String line,
    int afterQuoteIdx,
  ) {
    final firstTokenStart = _skipHorizontalSpace(line, afterQuoteIdx);
    if (firstTokenStart >= line.length) return false;
    final firstChar = line.codeUnitAt(firstTokenStart);
    if (!_isWordChar(firstChar)) return false;
    final scan = _scanUnquotedToken(line, firstTokenStart, 0, 0);
    final tok = line.substring(firstTokenStart, scan.end);
    if (tok.isEmpty) return false;
    final lower = _stripTrailingPunct(tok).toLowerCase();
    if (_pathHardStopWords.contains(lower) || _isMimeTypeToken(tok)) {
      return false;
    }
    if (tok.contains('/') || tok.contains('\\')) {
      return !_slashPairStopWords.contains(lower);
    }
    return _endsWithFileExtension(tok);
  }

  static ({int end, int parenDepth, int bracketDepth}) _scanUnquotedToken(
    String line,
    int start,
    int initialParenDepth,
    int initialBracketDepth,
  ) {
    var i = start;
    var parenDepth = initialParenDepth;
    var bracketDepth = initialBracketDepth;
    while (i < line.length) {
      final c = line.codeUnitAt(i);
      if (_isHorizontalSpace(c)) break;
      if (_isHardPathDelimiter(c)) {
        if (c == 0x2C && (parenDepth > 0 || bracketDepth > 0)) {
          i++;
          continue;
        }
        break;
      }
      if (c == 0x28) {
        // (
        parenDepth++;
        i++;
        continue;
      }
      if (c == 0x29) {
        // )
        if (parenDepth == 0) break;
        parenDepth--;
        i++;
        continue;
      }
      if (c == 0x5B) {
        // [
        bracketDepth++;
        i++;
        continue;
      }
      if (c == 0x5D) {
        // ]
        if (bracketDepth == 0) break;
        bracketDepth--;
        i++;
        continue;
      }
      if (c == 0x27) {
        // '
        if (i + 1 < line.length) {
          final next = line.codeUnitAt(i + 1);
          if (_isAsciiAlnum(next) || next == 0x2F || next == 0x5C) {
            i++;
            continue;
          }
          if (_isHorizontalSpace(next) && i > start) {
            final prev = line.codeUnitAt(i - 1);
            if ((prev == 0x73 || prev == 0x53) &&
                _looksLikeUnquotedPossessiveContinuation(line, i + 1)) {
              i++;
              continue;
            }
          }
        }
        break;
      }
      i++;
    }
    return (end: i, parenDepth: parenDepth, bracketDepth: bracketDepth);
  }

  static bool _isExactRedactedPathMarker(String rawToken) =>
      _stripTrailingPunct(rawToken) == '[REDACTED_PATH]';

  static bool _isCandidateHardStop(String line, int tokStart, String tok) {
    if (tok.isEmpty) return true;
    final lower = _stripTrailingPunct(tok).toLowerCase();
    if (_pathHardStopWords.contains(lower)) return true;
    if (_isMimeTypeToken(tok)) return true;
    if (_slashPairStopWords.contains(lower)) return true;
    final eqIdx = tok.indexOf('=');
    if (eqIdx >= 0) {
      final afterEq = tok.substring(eqIdx + 1);
      final isPathVal =
          _matchPathPrefix(line, tokStart + eqIdx + 1, quoted: false) != null;
      final isUrlVal = _urlPrefixRegex.hasMatch(afterEq);
      final isMimeVal = _isMimeTypeToken(afterEq);
      if (isPathVal ||
          isUrlVal ||
          isMimeVal ||
          (!tok.contains('/') && !tok.contains('\\'))) {
        return true;
      }
    }
    if (tok.endsWith(':') &&
        _matchPathPrefix(line, tokStart, quoted: false) == null) {
      return true;
    }
    if (tok == '->' ||
        tok == '=>' ||
        tok == '::' ||
        tok == '|' ||
        tok == '&&' ||
        tok == '||' ||
        tok == '!=' ||
        tok == '==' ||
        tok == '<=' ||
        tok == '>=' ||
        tok == '+' ||
        tok == '/' ||
        tok == '\\') {
      return true;
    }
    if (_urlPrefixRegex.hasMatch(tok)) return true;
    if (_isExactRedactedPathMarker(tok)) return true;
    if (_matchPathPrefix(line, tokStart, quoted: false) != null) return true;
    return false;
  }

  static bool _isNonFilesystemSlashRoute(String raw) {
    var clean = raw;
    while (clean.isNotEmpty &&
        (clean.startsWith('(') ||
            clean.startsWith('[') ||
            clean.startsWith('{'))) {
      clean = clean.substring(1);
    }
    clean = _stripTrailingPunct(clean);
    while (clean.isNotEmpty &&
        (clean.endsWith(')') || clean.endsWith(']') || clean.endsWith('}'))) {
      clean = _stripTrailingPunct(clean.substring(0, clean.length - 1));
    }
    final lower = clean.toLowerCase();
    return lower == '/_s3nomi' ||
        lower.startsWith('/_s3nomi/') ||
        lower == '/api' ||
        lower.startsWith('/api/') ||
        lower.startsWith('/s/') ||
        lower.startsWith('package:');
  }

  static ({String text, int end, int paren, int bracket})?
  _findPathSeparatorLookahead(
    String line,
    int wsEnd,
    int initialParenDepth,
    int initialBracketDepth,
  ) {
    final len = line.length;
    var cur = wsEnd;
    var curParen = initialParenDepth;
    var curBracket = initialBracketDepth;
    ({String text, int end, int paren, int bracket})? lastSepMatch;

    while (cur < len) {
      final c = line.codeUnitAt(cur);
      if (_isHardPathDelimiter(c) &&
          !(c == 0x2C && (curParen > 0 || curBracket > 0))) {
        break;
      }
      final tScan = _scanUnquotedToken(line, cur, curParen, curBracket);
      if (tScan.end == cur) break;
      final tok = line.substring(cur, tScan.end);
      final lower = _stripTrailingPunct(tok).toLowerCase();

      if (_urlPrefixRegex.hasMatch(tok) ||
          _isNonFilesystemSlashRoute(tok) ||
          _matchPathPrefix(line, cur, quoted: false) != null ||
          _isExactRedactedPathMarker(tok) ||
          (tok.endsWith(':') &&
              _matchPathPrefix(line, cur, quoted: false) == null) ||
          tok == '->' ||
          tok == '=>' ||
          tok == '|' ||
          tok == '&&' ||
          tok == '||') {
        break;
      }
      final eqIdx = tok.indexOf('=');
      if (eqIdx >= 0) {
        final afterEq = tok.substring(eqIdx + 1);
        final isPathVal =
            _matchPathPrefix(line, cur + eqIdx + 1, quoted: false) != null;
        final isUrlVal = _urlPrefixRegex.hasMatch(afterEq);
        if (isPathVal || isUrlVal || _isNonFilesystemSlashRoute(afterEq)) {
          break;
        }
      }

      if ((tok.contains('/') || tok.contains('\\')) &&
          tok != '/' &&
          tok != '\\' &&
          !_isMimeTypeToken(tok) &&
          !_slashPairStopWords.contains(lower) &&
          !(eqIdx >= 0 && _isMimeTypeToken(tok.substring(eqIdx + 1)))) {
        lastSepMatch = (
          text: tok,
          end: tScan.end,
          paren: tScan.parenDepth,
          bracket: tScan.bracketDepth,
        );
      }

      curParen = tScan.parenDepth;
      curBracket = tScan.bracketDepth;
      final nextWs = _skipHorizontalSpace(line, tScan.end);
      if (nextWs == tScan.end || nextWs >= len) break;
      cur = nextWs;
    }

    return lastSepMatch;
  }

  static int _scanSingleQuotedPathEnd(String line, int contentStart) {
    var i = contentStart;
    while (i < line.length) {
      final c = line.codeUnitAt(i);
      if (c == 0x27) {
        if (i + 1 >= line.length) {
          return i + 1;
        }
        final next = line.codeUnitAt(i + 1);
        if (next == 0x27) {
          i += 2;
          continue;
        }
        // Embedded apostrophe inside a word or before path slash:
        // e.g. `'/home/alice/Dr O'Brien/chart.pdf'` or `'/home/alice/Kids'/chart.pdf'`.
        if (_isAsciiAlnum(next) || next == 0x2F || next == 0x5C) {
          i++;
          continue;
        }
        // Plural possessive directory/file name before space:
        // e.g. `'/home/alice/Patients' Records/chart.pdf'`, while stopping at
        // closing quote on `'/home/alice/a.pdf' and 'other'`.
        if (_isHorizontalSpace(next) && i > contentStart) {
          final prev = line.codeUnitAt(i - 1);
          if ((prev == 0x73 || prev == 0x53) &&
              _looksLikePathLookaheadBeforeNextQuote(line, i + 1)) {
            i++;
            continue;
          }
        }
        return i + 1;
      }
      i++;
    }
    return line.length;
  }

  static String _scrubLocalFilesystemPathsLine(String line) {
    if (line.isEmpty) return '';
    final out = StringBuffer();
    var i = 0;
    final len = line.length;

    while (i < len) {
      final ch = line.codeUnitAt(i);

      // 1. Double-quoted local path or file: URI (skipping `\\` and non-raw-Windows `\"`).
      if (ch == 0x22) {
        final prefix = _matchPathPrefix(line, i + 1, quoted: true);
        if (prefix != null) {
          final isRawWinPath =
              (i + 1 < len &&
                  line.codeUnitAt(i + 1) == 0x5C &&
                  !(i + 3 < len &&
                      line.codeUnitAt(i + 2) == 0x5C &&
                      line.codeUnitAt(i + 3) == 0x5C)) ||
              (i + 3 < len &&
                  _isAsciiLetter(line.codeUnitAt(i + 1)) &&
                  line.codeUnitAt(i + 2) == 0x3A &&
                  line.codeUnitAt(i + 3) == 0x5C &&
                  !(i + 4 < len && line.codeUnitAt(i + 4) == 0x5C));
          var closeIdx = -1;
          var k = prefix.contentStart;
          while (k < len) {
            final qc = line.codeUnitAt(k);
            if (qc == 0x5C && k + 1 < len) {
              final nextQc = line.codeUnitAt(k + 1);
              if (nextQc == 0x5C || (!isRawWinPath && nextQc == 0x22)) {
                k += 2;
                continue;
              }
            }
            if (qc == 0x22) {
              closeIdx = k;
              break;
            }
            k++;
          }
          if (closeIdx >= 0) {
            out.write('"[REDACTED_PATH]"');
            i = closeIdx + 1;
          } else {
            out.write('"[REDACTED_PATH]');
            i = len;
          }
          continue;
        }
      }

      // 2. Single-quoted local path or file: URI (allowing interior apostrophes).
      if (ch == 0x27) {
        final prefix = _matchPathPrefix(line, i + 1, quoted: true);
        if (prefix != null) {
          final endIdx = _scanSingleQuotedPathEnd(line, prefix.contentStart);
          if (endIdx > i + 1 &&
              endIdx <= len &&
              line.codeUnitAt(endIdx - 1) == 0x27) {
            out.write("'[REDACTED_PATH]'");
          } else {
            out.write("'[REDACTED_PATH]");
          }
          i = endIdx;
          continue;
        }
      }

      // 3. Unquoted file: URI, Windows/UNC path, or case-insensitive POSIX path.
      final prefix = _matchPathPrefix(line, i, quoted: false);
      if (prefix != null) {
        final isStructured = _isStructuredPathPrefix(line, i);
        var scan = _scanUnquotedToken(line, prefix.contentStart, 0, 0);
        var end = scan.end;
        var parenDepth = scan.parenDepth;
        var bracketDepth = scan.bracketDepth;
        var lastToken = line.substring(prefix.contentStart, end);

        // Two-phase linear continuation across horizontal spaces `[ \t]+` only.
        while (end < len && !_isExactRedactedPathMarker(lastToken)) {
          final wsEnd = _skipHorizontalSpace(line, end);
          if (wsEnd == end || wsEnd >= len) break;

          // Rule 1: Look ahead across horizontal spaces on the same line for a
          // subsequent token containing `/` or `\` before any hard delimiter,
          // URI scheme, or new standalone path root — continuing past stop words
          // and segments that contain a dot.
          final sepLookahead = _findPathSeparatorLookahead(
            line,
            wsEnd,
            parenDepth,
            bracketDepth,
          );
          if (sepLookahead != null) {
            end = sepLookahead.end;
            parenDepth = sepLookahead.paren;
            bracketDepth = sepLookahead.bracket;
            lastToken = sepLookahead.text;
            continue;
          }

          final candidates =
              <({String text, int start, int end, int paren, int bracket})>[];
          var cur = wsEnd;
          var curParen = parenDepth;
          var curBracket = bracketDepth;
          while (cur < len) {
            final tScan = _scanUnquotedToken(line, cur, curParen, curBracket);
            if (tScan.end == cur) break;
            final tText = line.substring(cur, tScan.end);
            if (_isCandidateHardStop(line, cur, tText)) break;
            candidates.add((
              text: tText,
              start: cur,
              end: tScan.end,
              paren: tScan.parenDepth,
              bracket: tScan.bracketDepth,
            ));
            curParen = tScan.parenDepth;
            curBracket = tScan.bracketDepth;
            final nextWs = _skipHorizontalSpace(line, tScan.end);
            if (nextWs == tScan.end || nextWs >= len) break;
            cur = nextWs;
          }
          if (candidates.isEmpty) break;

          final lastHasExt = _endsWithFileExtension(lastToken);

          // Rule 2: Commit up through the last token ending with a file extension.
          if (!lastHasExt) {
            var extCommitIdx = -1;
            for (var cIdx = 0; cIdx < candidates.length; cIdx++) {
              if (_endsWithFileExtension(candidates[cIdx].text)) {
                extCommitIdx = cIdx;
              }
            }
            if (extCommitIdx >= 0) {
              final committed = candidates[extCommitIdx];
              end = committed.end;
              parenDepth = committed.paren;
              bracketDepth = committed.bracket;
              lastToken = committed.text;
              break;
            }

            // Rule 3: Structured path prefix (e.g. `Refusing to overwrite existing file: /home/.../patient john doe`).
            if (isStructured) {
              var stopIdx = candidates.length;
              for (var cIdx = 0; cIdx < candidates.length; cIdx++) {
                final lower = _stripTrailingPunct(candidates[cIdx].text)
                    .toLowerCase();
                if (_pathSoftPrepositions.contains(lower)) {
                  stopIdx = cIdx;
                  break;
                }
              }
              if (stopIdx > 0) {
                final committed = candidates[stopIdx - 1];
                end = committed.end;
                parenDepth = committed.paren;
                bracketDepth = committed.bracket;
                lastToken = committed.text;
              }
            }
          }
          break;
        }

        // Preserve a single trailing sentence period `.` or colon `:` outside the path.
        var trimmedEnd = end;
        while (trimmedEnd > prefix.contentStart) {
          final lastCode = line.codeUnitAt(trimmedEnd - 1);
          if (lastCode == 0x2E || lastCode == 0x3A) {
            trimmedEnd--;
          } else {
            break;
          }
        }
        if (trimmedEnd < end) {
          end = trimmedEnd;
        }

        out.write(
          prefix.isFileUri ? 'file:///[REDACTED_PATH]' : '[REDACTED_PATH]',
        );
        i = end;
        continue;
      }

      out.writeCharCode(ch);
      i++;
    }

    return out.toString();
  }

  static String _scrubLocalFilesystemPaths(String input) {
    if (input.isEmpty) return '';
    final out = StringBuffer();
    var lineStart = 0;
    final len = input.length;
    for (var i = 0; i < len; i++) {
      final c = input.codeUnitAt(i);
      if (c == 0x0A || c == 0x0D) {
        if (i > lineStart) {
          out.write(
            _scrubLocalFilesystemPathsLine(input.substring(lineStart, i)),
          );
        }
        out.writeCharCode(c);
        if (c == 0x0D && i + 1 < len && input.codeUnitAt(i + 1) == 0x0A) {
          out.writeCharCode(0x0A);
          i++;
        }
        lineStart = i + 1;
      }
    }
    if (lineStart < len) {
      out.write(_scrubLocalFilesystemPathsLine(input.substring(lineStart)));
    }
    return out.toString();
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

  static bool _isKeyIdentCode(int c) =>
      (c >= 0x30 && c <= 0x39) ||
      (c >= 0x41 && c <= 0x5A) ||
      (c >= 0x61 && c <= 0x7A) ||
      c == 0x5F || // _
      c == 0x2D; // -

  static bool _isSensitiveFieldNameDart(String rawIdent) {
    final sb = StringBuffer();
    var normLen = 0;
    for (var i = 0; i < rawIdent.length; i++) {
      final c = rawIdent.codeUnitAt(i);
      if (c == 0x5F || c == 0x2D) continue;
      if (normLen >= 32) return false;
      normLen++;
      if (c >= 0x41 && c <= 0x5A) {
        sb.writeCharCode(c + 0x20);
      } else {
        sb.writeCharCode(c);
      }
    }
    return _normalizedSensitiveFieldNames.contains(sb.toString());
  }

  static bool _isUriSecretDelimCode(int c) =>
      c == 0x20 ||
      c == 0x09 ||
      c == 0x0D ||
      c == 0x0A ||
      c == 0x22 || // "
      c == 0x27 || // '
      c == 0x2C || // ,
      c == 0x3B || // ;
      c == 0x29 || // )
      c == 0x7D || // }
      c == 0x5D || // ]
      c == 0x3E; // >

  static bool _looksLikePlainHostPort(String prefix) {
    if (prefix.isEmpty) return false;
    if (prefix.startsWith('[')) {
      final close = prefix.indexOf(']');
      if (close <= 1) return false;
      for (var k = 1; k < close; k++) {
        final c = prefix.codeUnitAt(k);
        final isHex =
            (c >= 0x30 && c <= 0x39) ||
            (c >= 0x41 && c <= 0x46) ||
            (c >= 0x61 && c <= 0x66);
        if (!isHex && c != 0x3A && c != 0x2E) return false;
      }
      final after = prefix.substring(close + 1);
      if (after.isEmpty) return true;
      if (!after.startsWith(':') || after.length <= 1) return false;
      for (var k = 1; k < after.length; k++) {
        final c = after.codeUnitAt(k);
        if (c < 0x30 || c > 0x39) return false;
      }
      return true;
    }
    final colon = prefix.indexOf(':');
    String host = prefix;
    if (colon >= 0) {
      final port = prefix.substring(colon + 1);
      if (port.isEmpty) return false;
      for (var k = 0; k < port.length; k++) {
        final c = port.codeUnitAt(k);
        if (c < 0x30 || c > 0x39) return false;
      }
      host = prefix.substring(0, colon);
    }
    if (host.isEmpty) return false;
    for (var k = 0; k < host.length; k++) {
      final c = host.codeUnitAt(k);
      if (!_isAsciiAlnum(c) && c != 0x2E && c != 0x2D) return false;
    }
    return host.contains('.') || host.toLowerCase() == 'localhost';
  }

  static const Set<String> _emailLikeKvKeys = <String>{
    'email',
    'mail',
    'mailto',
    'useremail',
    'owneremail',
    'contact',
    'from',
    'to',
    'sender',
    'recipient',
  };

  static bool _isEmailLikeKvKey(String rawIdent) {
    final sb = StringBuffer();
    for (var i = 0; i < rawIdent.length; i++) {
      final c = rawIdent.codeUnitAt(i);
      if (c == 0x5F || c == 0x2D || c == 0x2E) continue;
      if (sb.length >= 24) return false;
      if (c >= 0x41 && c <= 0x5A) {
        sb.writeCharCode(c + 0x20);
      } else {
        sb.writeCharCode(c);
      }
    }
    return _emailLikeKvKeys.contains(sb.toString());
  }

  static bool _startsWithEmailKvAssignment(String rawTail) {
    var s = 0;
    while (s < rawTail.length && _isHorizontalSpace(rawTail.codeUnitAt(s))) {
      s++;
    }
    final tail = rawTail.substring(s);
    if (tail.isEmpty) return false;
    final first = tail.codeUnitAt(0);
    final isAlphaOrUnderscore =
        (first >= 0x41 && first <= 0x5A) ||
        (first >= 0x61 && first <= 0x7A) ||
        first == 0x5F;
    if (!isAlphaOrUnderscore) return false;
    var k = 1;
    while (k < tail.length) {
      final c = tail.codeUnitAt(k);
      if (_isKeyIdentCode(c) || c == 0x2E) {
        k++;
      } else {
        break;
      }
    }
    return k < tail.length &&
        tail.codeUnitAt(k) == 0x3D &&
        k + 1 < tail.length &&
        tail.codeUnitAt(k + 1) != 0x3D &&
        _isEmailLikeKvKey(tail.substring(0, k));
  }

  static int? _findKvBoundaryBeforeAt(
    String candidate,
    String domainAfterAt,
    String trailingAfterRawAuthority, {
    required bool precededByKvEq,
  }) {
    if (domainAfterAt.isEmpty ||
        domainAfterAt.contains(':') ||
        trailingAfterRawAuthority.startsWith('/') ||
        trailingAfterRawAuthority.startsWith('?') ||
        trailingAfterRawAuthority.startsWith('#')) {
      return null;
    }
    for (var idx = 0; idx < candidate.length; idx++) {
      final c = candidate.codeUnitAt(idx);
      if (c != 0x2C && c != 0x3B && c != 0x26) continue;
      if (!_startsWithEmailKvAssignment(candidate.substring(idx + 1))) {
        continue;
      }
      final prefix = candidate.substring(0, idx);
      final prevAt = prefix.lastIndexOf('@');
      if (prevAt >= 0) {
        if (prevAt > 0 &&
            _looksLikePlainHostPort(prefix.substring(prevAt + 1))) {
          return idx;
        }
      } else if (precededByKvEq &&
          !prefix.contains(':') &&
          _looksLikePlainHostPort(prefix)) {
        // Note: `host:port` prefixes without an existing `@` intentionally fail
        // closed (not splitting) because `url=https://user:1234,email=SECRET@host`
        // is ambiguous.
        return idx;
      }
    }
    return null;
  }

  static bool _isPrecededByKvEquals(String beforeSchemeSep) {
    var k = beforeSchemeSep.length;
    while (k > 0) {
      final c = beforeSchemeSep.codeUnitAt(k - 1);
      if (_isAsciiAlnum(c) || c == 0x2B || c == 0x2D || c == 0x2E) {
        k--;
      } else {
        break;
      }
    }
    return k < beforeSchemeSep.length &&
        k > 0 &&
        beforeSchemeSep.codeUnitAt(k - 1) == 0x3D;
  }

  static String _redactUrlUserinfoDart(String input) {
    if (!input.contains('://') || !input.contains('@')) return input;
    final out = StringBuffer();
    var rest = input;

    while (true) {
      final schemePos = rest.indexOf('://');
      if (schemePos < 0) break;
      final precededByKvEq = _isPrecededByKvEquals(
        rest.substring(0, schemePos),
      );
      final afterSchemeIdx = schemePos + 3;
      out.write(rest.substring(0, afterSchemeIdx));
      final afterScheme = rest.substring(afterSchemeIdx);
      final delimMatch = _hardAuthorityDelimRegex.firstMatch(afterScheme);
      final rawAuthorityEnd = delimMatch?.start ?? afterScheme.length;
      final rawAuthority = afterScheme.substring(0, rawAuthorityEnd);
      final trailing = afterScheme.substring(rawAuthorityEnd);

      var authorityEnd = rawAuthorityEnd;
      final rawAtPos = rawAuthority.lastIndexOf('@');
      if (rawAtPos >= 0) {
        authorityEnd =
            _findKvBoundaryBeforeAt(
              rawAuthority.substring(0, rawAtPos),
              rawAuthority.substring(rawAtPos + 1),
              trailing,
              precededByKvEq: precededByKvEq,
            ) ??
            rawAuthorityEnd;
      } else {
        for (var k = 0; k < rawAuthority.length; k++) {
          final rc = rawAuthority.codeUnitAt(k);
          if (rc == 0x2C || rc == 0x3B || rc == 0x26) {
            authorityEnd = k;
            break;
          }
        }
      }

      final authority = afterScheme.substring(0, authorityEnd);
      final atPos = authority.lastIndexOf('@');
      if (atPos > 0) {
        out.write('[REDACTED]@');
        out.write(authority.substring(atPos + 1));
      } else {
        out.write(authority);
      }
      rest = afterScheme.substring(authorityEnd);
    }
    out.write(rest);
    return out.toString();
  }

  static int _scanUnclosedBracketTailEndDart(String input, int start) {
    final len = input.length;
    var end = start;
    while (end < len) {
      final c = input.codeUnitAt(end);
      if (c == 0x20 || c == 0x09 || c == 0x0D || c == 0x0A) {
        break;
      }
      if (c == 0x7D) {
        if (end + 1 >= len) break;
        final next = input.codeUnitAt(end + 1);
        if (next == 0x20 ||
            next == 0x09 ||
            next == 0x0D ||
            next == 0x0A ||
            next == 0x2C ||
            next == 0x3B ||
            next == 0x7D ||
            next == 0x5D ||
            next == 0x29) {
          break;
        }
      }
      end++;
    }
    return end;
  }

  static bool _isNonQuoteUriDelimCode(int c) =>
      c == 0x20 || // space
      c == 0x09 || // tab
      c == 0x0D || // \r
      c == 0x0A || // \n
      c == 0x2C || // ,
      c == 0x3B || // ;
      c == 0x29 || // )
      c == 0x7D || // }
      c == 0x5D || // ]
      c == 0x3E; // >

  static int _scanUriSecretValueEnd(
    String input,
    int start, {
    int openQuote = 0,
  }) {
    final len = input.length;
    var end = start;
    while (end < len) {
      final c = input.codeUnitAt(end);
      if (c == 0x5C && end + 1 < len) {
        final next = input.codeUnitAt(end + 1);
        if (next == 0x22 || next == 0x27 || next == 0x5C) {
          end += 2;
          continue;
        }
      }
      if (c == 0x5B) {
        var probe = end + 1;
        var depth = 1;
        while (probe < len && depth > 0) {
          final pb = input.codeUnitAt(probe);
          if (pb == 0x0D || pb == 0x0A) {
            break;
          }
          if (pb == 0x5B) {
            depth++;
          } else if (pb == 0x5D) {
            depth--;
          }
          probe++;
        }
        if (depth == 0) {
          end = probe;
          continue;
        }
        return _scanUnclosedBracketTailEndDart(input, end + 1);
      }
      if (c == 0x22 || c == 0x27) {
        if (openQuote == c) {
          if (c == 0x27 && end + 1 < len && input.codeUnitAt(end + 1) == 0x27) {
            end += 2;
            continue;
          }
          break;
        }
        if (end > start && input.codeUnitAt(end - 1) == 0x3D) {
          var qEnd = end + 1;
          while (qEnd < len) {
            final qb = input.codeUnitAt(qEnd);
            if (qb == 0x0D || qb == 0x0A) break;
            if (qb == 0x5C && qEnd + 1 < len) {
              final qNext = input.codeUnitAt(qEnd + 1);
              if (qNext != 0x0D && qNext != 0x0A) {
                qEnd += 2;
                continue;
              }
            }
            if (openQuote != 0 && qb == openQuote) break;
            if (qb == c) {
              if (c == 0x27 &&
                  qEnd + 1 < len &&
                  input.codeUnitAt(qEnd + 1) == 0x27) {
                qEnd += 2;
                continue;
              }
              qEnd++;
              break;
            }
            qEnd++;
          }
          end = qEnd;
          continue;
        }
        if (end + 1 < len) {
          final nextC = input.codeUnitAt(end + 1);
          if (nextC == c) {
            end += 2;
            continue;
          }
          if (!_isNonQuoteUriDelimCode(nextC) &&
              nextC != 0x22 &&
              nextC != 0x27) {
            end++;
            continue;
          }
        }
        break;
      }
      if (_isNonQuoteUriDelimCode(c)) break;
      end++;
    }
    return end;
  }

  static String _redactShareFragmentsDart(String input) {
    if (!input.contains('#')) return input;
    final len = input.length;
    StringBuffer? out;
    var lastCopied = 0;
    var i = 0;

    bool isB64UrlCode(int c) =>
        (c >= 0x30 && c <= 0x39) ||
        (c >= 0x41 && c <= 0x5A) ||
        (c >= 0x61 && c <= 0x7A) ||
        c == 0x5F ||
        c == 0x2D;

    while (i < len) {
      if (input.codeUnitAt(i) == 0x23) {
        var tokStart = i;
        while (tokStart > 0 &&
            !_isUriSecretDelimCode(input.codeUnitAt(tokStart - 1))) {
          tokStart--;
        }
        var openQuote = 0;
        if (tokStart > 0) {
          final qc = input.codeUnitAt(tokStart - 1);
          if (qc == 0x22 || qc == 0x27) openQuote = qc;
        }
        final fragStart = i + 1;
        final fragEnd = _scanUriSecretValueEnd(
          input,
          fragStart,
          openQuote: openQuote,
        );
        if (fragEnd > fragStart &&
            input.substring(fragStart, fragEnd) != '[REDACTED]') {
          final prefix = input.substring(tokStart, i).toLowerCase();
          final isUrlOrSharePath =
              prefix.contains('://') ||
              prefix.contains('/s/') ||
              prefix.startsWith('s/') ||
              prefix.contains('/_s3nomi/shares/') ||
              prefix.startsWith('_s3nomi/shares/') ||
              prefix.endsWith('share.html');
          var isHighEntropyB64Url = (fragEnd - fragStart) >= 22;
          if (isHighEntropyB64Url) {
            for (var k = fragStart; k < fragEnd; k++) {
              if (!isB64UrlCode(input.codeUnitAt(k))) {
                isHighEntropyB64Url = false;
                break;
              }
            }
          }
          if (isUrlOrSharePath || isHighEntropyB64Url) {
            final buf = out ??= StringBuffer();
            buf.write(input.substring(lastCopied, fragStart));
            buf.write('[REDACTED]');
            lastCopied = fragEnd;
            i = fragEnd;
            continue;
          }
        }
      }
      i++;
    }

    final buf = out;
    if (buf == null) return input;
    buf.write(input.substring(lastCopied));
    return buf.toString();
  }

  static String _redactStandaloneSecretUrisDart(String input) {
    final len = input.length;
    StringBuffer? out;
    var lastCopied = 0;
    var i = 0;

    while (i < len) {
      String? matchedPrefix;
      for (final prefix in _standaloneSecretUriPrefixes) {
        if (i + prefix.length < len &&
            _startsWithIgnoreCase(input, i, prefix)) {
          matchedPrefix = prefix;
          break;
        }
      }
      if (matchedPrefix != null) {
        var openQuote = 0;
        if (i > 0) {
          final qc = input.codeUnitAt(i - 1);
          if (qc == 0x22 || qc == 0x27) openQuote = qc;
        }
        final cursor = i + matchedPrefix.length;
        final end = _scanUriSecretValueEnd(input, cursor, openQuote: openQuote);
        if (end > cursor && input.substring(cursor, end) != '[REDACTED]') {
          final buf = out ??= StringBuffer();
          buf.write(input.substring(lastCopied, cursor));
          buf.write('[REDACTED]');
          lastCopied = end;
          i = end;
          continue;
        }
      }
      i++;
    }

    final buf = out;
    if (buf == null) return input;
    buf.write(input.substring(lastCopied));
    return buf.toString();
  }

  static int _scanBareKvValueEndDart(String input, int start) {
    final len = input.length;
    var end = start;
    while (end < len) {
      final c = input.codeUnitAt(end);
      if (c == 0x5B) {
        var probe = end + 1;
        var depth = 1;
        while (probe < len && depth > 0) {
          final pb = input.codeUnitAt(probe);
          if (pb == 0x0D || pb == 0x0A) {
            break;
          }
          if (pb == 0x5B) {
            depth++;
          } else if (pb == 0x5D) {
            depth--;
          }
          probe++;
        }
        if (depth == 0) {
          end = probe;
          continue;
        }
        return _scanUnclosedBracketTailEndDart(input, end + 1);
      }
      if (c == 0x20 ||
          c == 0x09 ||
          c == 0x0D ||
          c == 0x0A ||
          c == 0x26 || // &
          c == 0x2C || // ,
          c == 0x3B || // ;
          c == 0x7D || // }
          c == 0x29 || // )
          c == 0x5D || // ]
          c == 0x22 || // "
          c == 0x27) {
        break;
      }
      end++;
    }
    return end;
  }

  static String _redactSensitiveFieldsDart(String input) {
    if (input.isEmpty) return '';
    final out = StringBuffer();
    final len = input.length;
    var lastCopied = 0;
    var i = 0;

    while (i < len) {
      if (!_isKeyIdentCode(input.codeUnitAt(i))) {
        i++;
        continue;
      }
      final start = i;
      while (i < len && _isKeyIdentCode(input.codeUnitAt(i))) {
        i++;
      }
      final ident = input.substring(start, i);
      if (!_isSensitiveFieldNameDart(ident)) {
        continue;
      }
      var cursor = i;
      if (cursor < len &&
          (input.codeUnitAt(cursor) == 0x22 ||
              input.codeUnitAt(cursor) == 0x27)) {
        cursor++;
      }
      while (cursor < len && _isHorizontalSpace(input.codeUnitAt(cursor))) {
        cursor++;
      }
      if (cursor >= len ||
          (input.codeUnitAt(cursor) != 0x3A &&
              input.codeUnitAt(cursor) != 0x3D)) {
        continue;
      }
      cursor++;
      while (cursor < len && _isHorizontalSpace(input.codeUnitAt(cursor))) {
        cursor++;
      }
      if (cursor >= len) break;

      final first = input.codeUnitAt(cursor);
      if (first == 0x22 || first == 0x27) {
        // Double- or single-quoted value (closed or unclosed to EOL/EOF).
        var end = cursor + 1;
        while (end < len) {
          final c = input.codeUnitAt(end);
          if (c == 0x5C && end + 1 < len) {
            final next = input.codeUnitAt(end + 1);
            if (next != 0x0A && next != 0x0D) {
              end += 2;
              continue;
            }
          }
          if (c == 0x0A || c == 0x0D) break;
          if (c == first) {
            if (first == 0x27 && end + 1 < len) {
              final next = input.codeUnitAt(end + 1);
              if (next == 0x27) {
                end += 2;
                continue;
              }
              if (_isWordChar(next)) {
                end++;
                continue;
              }
            }
            break;
          }
          end++;
        }
        final q = String.fromCharCode(first);
        final closed = end < len && input.codeUnitAt(end) == first;
        out.write(input.substring(lastCopied, cursor));
        out.write(closed ? '$q[REDACTED]$q' : '$q[REDACTED]');
        lastCopied = closed ? end + 1 : end;
        i = lastCopied;
        continue;
      }

      if (first == 0x5B) {
        // JSON array value or `[REDACTED...]` marker (handles nesting, quoted brackets, and unclosed arrays).
        var end = cursor + 1;
        var depth = 1;
        var inQuote = 0;
        final limit = (cursor + 16 * 1024) < len ? (cursor + 16 * 1024) : len;
        while (end < limit && depth > 0) {
          final c = input.codeUnitAt(end);
          if (c == 0x0D || c == 0x0A) {
            break;
          }
          if (inQuote != 0) {
            if (c == 0x5C && end + 1 < limit) {
              final next = input.codeUnitAt(end + 1);
              if (next != 0x0D && next != 0x0A) {
                end += 2;
                continue;
              }
            }
            if (c == inQuote) {
              if (inQuote == 0x27 && end + 1 < limit) {
                final next = input.codeUnitAt(end + 1);
                if (next == 0x27) {
                  end += 2;
                  continue;
                }
                if (_isWordChar(next)) {
                  end++;
                  continue;
                }
              }
              inQuote = 0;
            }
          } else if (c == 0x22 || c == 0x27) {
            inQuote = c;
          } else if (c == 0x5B) {
            depth++;
          } else if (c == 0x5D) {
            depth--;
          }
          end++;
        }
        if (depth == 0) {
          end = _scanBareKvValueEndDart(input, end);
        } else {
          end = cursor + 1;
          while (end < len) {
            final c = input.codeUnitAt(end);
            if (c == 0x0D || c == 0x0A) break;
            if (c == 0x7D) {
              if (end + 1 >= len) break;
              final next = input.codeUnitAt(end + 1);
              if (next == 0x20 ||
                  next == 0x09 ||
                  next == 0x0D ||
                  next == 0x0A ||
                  next == 0x2C ||
                  next == 0x3B ||
                  next == 0x7D ||
                  next == 0x5D ||
                  next == 0x29) {
                break;
              }
            }
            end++;
          }
        }
        out.write(input.substring(lastCopied, cursor));
        out.write('[REDACTED]');
        lastCopied = end;
        i = end;
        continue;
      }

      // Bare unquoted value (supporting interior `[...]` brackets after a prefix).
      final end = _scanBareKvValueEndDart(input, cursor);
      if (end == cursor) {
        continue;
      }
      out.write(input.substring(lastCopied, cursor));
      out.write('[REDACTED]');
      lastCopied = end;
      i = end;
    }

    if (lastCopied == 0) return input;
    out.write(input.substring(lastCopied));
    return out.toString();
  }

  static bool _isBip39DelimCode(int c) =>
      c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D || c == 0x2C; // ,

  static bool _isBip39OuterPunctCode(int c) =>
      c == 0x22 || // "
      c == 0x27 || // '
      c == 0x60 || // `
      c == 0x5C || // \
      c == 0x5B || // [
      c == 0x5D || // ]
      c == 0x28 || // (
      c == 0x29 || // )
      c == 0x7B || // {
      c == 0x7D || // }
      c == 0x3C || // <
      c == 0x3E || // >
      c == 0x3B || // ;
      c == 0x3A || // :
      c == 0x2E || // .
      c == 0x21 || // !
      c == 0x3F; // ?

  static bool _isBip39ShapeWord(String word) {
    final lower = word.toLowerCase();
    return _bip39ShapeWordRegex.hasMatch(lower) &&
        !_nonBip39ProseWords.contains(lower);
  }

  static String _redactBip39ShapeDart(String input) {
    const minRun = 12;
    if (input.isEmpty) return '';
    final len = input.length;
    StringBuffer? out;
    var lastCopied = 0;
    var runStart = 0;
    var runEnd = 0;
    var runCount = 0;

    void flushRun() {
      if (runCount >= minRun && runEnd > runStart) {
        final buf = out ??= StringBuffer();
        buf.write(input.substring(lastCopied, runStart));
        buf.write('[REDACTED_BIP39_MNEMONIC]');
        lastCopied = runEnd;
      }
    }

    var idx = 0;
    while (idx < len) {
      while (idx < len && _isBip39DelimCode(input.codeUnitAt(idx))) {
        idx++;
      }
      if (idx >= len) break;
      final chunkStart = idx;
      while (idx < len && !_isBip39DelimCode(input.codeUnitAt(idx))) {
        idx++;
      }
      final chunkEnd = idx;
      final chunk = input.substring(chunkStart, chunkEnd);

      var sepIdx = -1;
      for (var k = chunk.length - 1; k >= 0; k--) {
        final cc = chunk.codeUnitAt(k);
        if (cc == 0x3D || cc == 0x3A) {
          sepIdx = k;
          break;
        }
      }

      var tokenStart = chunkStart;
      var tokenEnd = chunkEnd;
      if (sepIdx >= 0) {
        flushRun();
        runCount = 0;
        tokenStart = chunkStart + sepIdx + 1;
      }

      while (tokenStart < tokenEnd &&
          _isBip39OuterPunctCode(input.codeUnitAt(tokenStart))) {
        tokenStart++;
      }
      while (tokenEnd > tokenStart &&
          _isBip39OuterPunctCode(input.codeUnitAt(tokenEnd - 1))) {
        tokenEnd--;
      }
      final word = tokenEnd > tokenStart
          ? input.substring(tokenStart, tokenEnd)
          : '';
      if (_isBip39ShapeWord(word)) {
        if (runCount == 0) {
          runStart = tokenStart;
        }
        runEnd = tokenEnd;
        runCount++;
      } else {
        flushRun();
        runCount = 0;
      }
    }

    flushRun();
    final buf = out;
    if (buf == null) return input;
    buf.write(input.substring(lastCopied));
    return buf.toString();
  }

  static int _scanQuotedSecretEndDart(String input, int openQuoteIdx) {
    final len = input.length;
    final quote = input.codeUnitAt(openQuoteIdx);
    var end = openQuoteIdx + 1;
    while (end < len) {
      final c = input.codeUnitAt(end);
      if (c == 0x5C && end + 1 < len) {
        final next = input.codeUnitAt(end + 1);
        if (next != 0x0A && next != 0x0D) {
          end += 2;
          continue;
        }
      }
      if (c == 0x0A || c == 0x0D) break;
      if (c == quote) {
        if (quote == 0x27 && end + 1 < len) {
          final next = input.codeUnitAt(end + 1);
          if (next == 0x27) {
            end += 2;
            continue;
          }
          if (_isWordChar(next)) {
            end++;
            continue;
          }
        }
        break;
      }
      end++;
    }
    return end;
  }

  static const Set<String> _outerLogWrapperKvKeys = <String>{
    'next',
    'ok',
    'status',
    'statuscode',
    'httpstatus',
    'code',
    'err',
    'error',
    'msg',
    'message',
    'reason',
    'retry',
    'attempt',
    'elapsed',
    'duration',
    'bucket',
    'endpoint',
    'url',
    'host',
    'path',
    'file',
    'method',
    'line',
    'source',
  };

  static bool _isOuterLogWrapperKvKey(String rawIdent) {
    final sb = StringBuffer();
    for (var i = 0; i < rawIdent.length; i++) {
      final c = rawIdent.codeUnitAt(i);
      if (c == 0x5F || c == 0x2D) continue;
      if (sb.length >= 24) return false;
      if (c >= 0x41 && c <= 0x5A) {
        sb.writeCharCode(c + 0x20);
      } else {
        sb.writeCharCode(c);
      }
    }
    return _outerLogWrapperKvKeys.contains(sb.toString());
  }

  static int? _parseAuthParamAssignmentDart(String input, int from) {
    final len = input.length;
    var s = from;
    while (s < len && _isHorizontalSpace(input.codeUnitAt(s))) {
      s++;
    }
    if (s >= len) return null;
    final first = input.codeUnitAt(s);
    if (!_isAsciiLetter(first) && first != 0x5F) return null;
    var k = s + 1;
    while (k < len && _isKeyIdentCode(input.codeUnitAt(k))) {
      k++;
    }
    if (k >= len ||
        input.codeUnitAt(k) != 0x3D ||
        _isOuterLogWrapperKvKey(input.substring(s, k))) {
      return null;
    }
    return k;
  }

  static int _scanUnquotedAuthAtomEndDart(
    String input,
    int start, {
    required bool allowSemicolonInAtom,
  }) {
    final len = input.length;
    var end = start;
    while (end < len) {
      final c = input.codeUnitAt(end);
      if (c == 0x5B) {
        var probe = end + 1;
        var depth = 1;
        while (probe < len && depth > 0) {
          final pb = input.codeUnitAt(probe);
          if (pb == 0x0D || pb == 0x0A) {
            break;
          }
          if (pb == 0x5B) {
            depth++;
          } else if (pb == 0x5D) {
            depth--;
          }
          probe++;
        }
        if (depth == 0) {
          end = probe;
          continue;
        }
        return _scanUnclosedBracketTailEndDart(input, end + 1);
      }
      if (c == 0x20 ||
          c == 0x09 ||
          c == 0x0D ||
          c == 0x0A ||
          c == 0x2C ||
          c == 0x7D ||
          c == 0x29 ||
          c == 0x5D ||
          c == 0x7B) {
        break;
      }
      if (c == 0x3B) {
        if (!allowSemicolonInAtom || end + 1 >= len) break;
        final nextC = input.codeUnitAt(end + 1);
        if (_isHorizontalSpace(nextC) ||
            nextC == 0x0D ||
            nextC == 0x0A ||
            _parseAuthParamAssignmentDart(input, end + 1) != null) {
          break;
        }
        end++;
        continue;
      }
      if (c == 0x22 || c == 0x27) {
        if (end + 1 < len) {
          final nextC = input.codeUnitAt(end + 1);
          if (nextC == c) {
            end += 2;
            continue;
          }
          if (!_isHorizontalSpace(nextC) &&
              nextC != 0x0D &&
              nextC != 0x0A &&
              nextC != 0x2C &&
              nextC != 0x3B &&
              nextC != 0x7D &&
              nextC != 0x29 &&
              nextC != 0x5D &&
              nextC != 0x7B) {
            end++;
            continue;
          }
        }
        break;
      }
      end++;
    }
    return end;
  }

  static int _scanAuthParamValueEndDart(String input, int afterEq) {
    final len = input.length;
    var p = afterEq;
    while (p < len && _isHorizontalSpace(input.codeUnitAt(p))) {
      p++;
    }
    if (p < len &&
        (input.codeUnitAt(p) == 0x22 || input.codeUnitAt(p) == 0x27)) {
      final q = input.codeUnitAt(p);
      final qEnd = _scanQuotedSecretEndDart(input, p);
      return (qEnd < len && input.codeUnitAt(qEnd) == q) ? qEnd + 1 : qEnd;
    }
    return _scanUnquotedAuthAtomEndDart(input, p, allowSemicolonInAtom: true);
  }

  static int _scanUnquotedAuthHeaderEndDart(String input, int cursor) {
    final len = input.length;
    int end;
    var allowSpaceParamContinuation = false;
    final directEq = _parseAuthParamAssignmentDart(input, cursor);
    if (directEq != null) {
      allowSpaceParamContinuation = true;
      end = _scanAuthParamValueEndDart(input, directEq + 1);
    } else {
      final firstEnd = _scanUnquotedAuthAtomEndDart(
        input,
        cursor,
        allowSemicolonInAtom: true,
      );
      if (firstEnd == cursor) return cursor;
      var ws = firstEnd;
      while (ws < len && _isHorizontalSpace(input.codeUnitAt(ws))) {
        ws++;
      }
      if (ws == firstEnd || ws >= len) {
        end = firstEnd;
      } else {
        final paramEq = _parseAuthParamAssignmentDart(input, ws);
        if (paramEq != null) {
          allowSpaceParamContinuation = true;
          end = _scanAuthParamValueEndDart(input, paramEq + 1);
        } else {
          final wsFirst = input.codeUnitAt(ws);
          if (_isAsciiLetter(wsFirst) || wsFirst == 0x5F) {
            var k = ws + 1;
            while (k < len && _isKeyIdentCode(input.codeUnitAt(k))) {
              k++;
            }
            if (k < len && input.codeUnitAt(k) == 0x3D) {
              return firstEnd;
            }
          }
          if (wsFirst == 0x22 || wsFirst == 0x27) {
            final qEnd = _scanQuotedSecretEndDart(input, ws);
            end = (qEnd < len && input.codeUnitAt(qEnd) == wsFirst)
                ? qEnd + 1
                : qEnd;
          } else {
            final credEnd = _scanUnquotedAuthAtomEndDart(
              input,
              ws,
              allowSemicolonInAtom: true,
            );
            end = credEnd > ws ? credEnd : firstEnd;
          }
        }
      }
    }

    while (true) {
      var ws = end;
      while (ws < len && _isHorizontalSpace(input.codeUnitAt(ws))) {
        ws++;
      }
      if (ws < len &&
          (input.codeUnitAt(ws) == 0x2C || input.codeUnitAt(ws) == 0x3B)) {
        final nextEq = _parseAuthParamAssignmentDart(input, ws + 1);
        if (nextEq != null) {
          end = _scanAuthParamValueEndDart(input, nextEq + 1);
          continue;
        }
        break;
      }
      if (allowSpaceParamContinuation && ws > end) {
        final nextEq = _parseAuthParamAssignmentDart(input, ws);
        if (nextEq != null) {
          end = _scanAuthParamValueEndDart(input, nextEq + 1);
          continue;
        }
      }
      break;
    }
    return end;
  }

  static String _redactAuthorizationHeadersDart(String input) {
    const needle = 'authorization';
    final len = input.length;
    StringBuffer? out;
    var lastCopied = 0;
    var idx = 0;

    while (idx + needle.length <= len) {
      final prevIsDelimOrStart =
          idx == 0 ||
          !_isKeyIdentCode(input.codeUnitAt(idx - 1)) ||
          input.codeUnitAt(idx - 1) == 0x2D ||
          input.codeUnitAt(idx - 1) == 0x5F;
      final hasProxyCamel =
          idx >= 5 &&
          _startsWithIgnoreCase(input, idx - 5, 'proxy') &&
          (idx == 5 ||
              !_isKeyIdentCode(input.codeUnitAt(idx - 6)) ||
              input.codeUnitAt(idx - 6) == 0x2D ||
              input.codeUnitAt(idx - 6) == 0x5F);
      if ((prevIsDelimOrStart || hasProxyCamel) &&
          _startsWithIgnoreCase(input, idx, needle)) {
        var cursor = idx + needle.length;
        if (cursor < len &&
            (input.codeUnitAt(cursor) == 0x22 ||
                input.codeUnitAt(cursor) == 0x27)) {
          cursor++;
        }
        while (cursor < len && _isHorizontalSpace(input.codeUnitAt(cursor))) {
          cursor++;
        }
        if (cursor < len &&
            (input.codeUnitAt(cursor) == 0x3A ||
                input.codeUnitAt(cursor) == 0x3D)) {
          cursor++;
          while (cursor < len && _isHorizontalSpace(input.codeUnitAt(cursor))) {
            cursor++;
          }
          if (cursor >= len) break;
          final first = input.codeUnitAt(cursor);
          if (first == 0x22 || first == 0x27) {
            final buf = out ??= StringBuffer();
            buf.write(input.substring(lastCopied, cursor));
            final end = _scanQuotedSecretEndDart(input, cursor);
            final q = String.fromCharCode(first);
            final closed = end < len && input.codeUnitAt(end) == first;
            buf.write(closed ? '$q[REDACTED]$q' : '$q[REDACTED]');
            final nextPos = closed ? end + 1 : end;
            lastCopied = nextPos;
            idx = nextPos;
            continue;
          }
          final end = _scanUnquotedAuthHeaderEndDart(input, cursor);
          final trimmedLen = input.substring(cursor, end).trimRight().length;
          final valEnd = cursor + trimmedLen;
          if (valEnd == cursor) {
            idx = cursor;
            continue;
          }
          if (input.substring(cursor, valEnd) == '[REDACTED]') {
            idx = valEnd;
            continue;
          }
          final buf = out ??= StringBuffer();
          buf.write(input.substring(lastCopied, cursor));
          buf.write('[REDACTED]');
          lastCopied = valEnd;
          idx = valEnd;
          continue;
        }
      }
      idx++;
    }

    final buf = out;
    if (buf == null) return input;
    buf.write(input.substring(lastCopied));
    return buf.toString();
  }

  static String _redactBearerTokensDart(String input) {
    final len = input.length;
    StringBuffer? out;
    var lastCopied = 0;
    var i = 0;

    while (i + 7 <= len) {
      final prevIsAlnum =
          i > 0 &&
          ((input.codeUnitAt(i - 1) >= 0x30 &&
                  input.codeUnitAt(i - 1) <= 0x39) ||
              (input.codeUnitAt(i - 1) >= 0x41 &&
                  input.codeUnitAt(i - 1) <= 0x5A) ||
              (input.codeUnitAt(i - 1) >= 0x61 &&
                  input.codeUnitAt(i - 1) <= 0x7A));
      if (!prevIsAlnum &&
          _startsWithIgnoreCase(input, i, 'bearer') &&
          _isHorizontalSpace(input.codeUnitAt(i + 6))) {
        var cursor = i + 6;
        while (cursor < len && _isHorizontalSpace(input.codeUnitAt(cursor))) {
          cursor++;
        }
        if (cursor < len &&
            (input.codeUnitAt(cursor) == 0x22 ||
                input.codeUnitAt(cursor) == 0x27)) {
          final qCode = input.codeUnitAt(cursor);
          final end = _scanQuotedSecretEndDart(input, cursor);
          final inner = input.substring(cursor + 1, end);
          final closed = end < len && input.codeUnitAt(end) == qCode;
          final nextPos = closed ? end + 1 : end;
          if (inner != '[REDACTED]') {
            final q = String.fromCharCode(qCode);
            final buf = out ??= StringBuffer();
            buf.write(input.substring(lastCopied, cursor));
            buf.write(closed ? '$q[REDACTED]$q' : '$q[REDACTED]');
            lastCopied = nextPos;
          }
          i = nextPos;
          continue;
        }
        final end = _scanUnquotedAuthAtomEndDart(
          input,
          cursor,
          allowSemicolonInAtom: false,
        );
        if (end > cursor && input.substring(cursor, end) != '[REDACTED]') {
          final buf = out ??= StringBuffer();
          buf.write(input.substring(lastCopied, cursor));
          buf.write('[REDACTED]');
          lastCopied = end;
          i = end;
          continue;
        }
      }
      i++;
    }

    final buf = out;
    if (buf == null) return input;
    buf.write(input.substring(lastCopied));
    return buf.toString();
  }

  static const int _opaqueQrMinBase32Len = 128;

  static bool _isBase32QrByte(int c) =>
      (c >= 0x41 && c <= 0x5A) ||
      (c >= 0x61 && c <= 0x7A) ||
      (c >= 0x32 && c <= 0x37);

  static bool _isWordCharByte(int c) =>
      (c >= 0x41 && c <= 0x5A) ||
      (c >= 0x61 && c <= 0x7A) ||
      (c >= 0x30 && c <= 0x39) ||
      c == 0x5F;

  static String _redactOpaqueBase32QrTokensDart(String input) {
    final len = input.length;
    if (len < _opaqueQrMinBase32Len) return input;
    StringBuffer? out;
    var lastCopied = 0;
    var i = 0;

    while (i + _opaqueQrMinBase32Len <= len) {
      if ((i == 0 || !_isWordCharByte(input.codeUnitAt(i - 1))) &&
          _isBase32QrByte(input.codeUnitAt(i))) {
        var end = i;
        var hasNonHex = false;
        var hasUpperHexLetter = false;
        var hasLowerHexLetter = false;
        while (end < len && _isBase32QrByte(input.codeUnitAt(end))) {
          final c = input.codeUnitAt(end);
          if ((c >= 0x47 && c <= 0x5A) || (c >= 0x67 && c <= 0x7A)) {
            hasNonHex = true;
          } else if (c >= 0x41 && c <= 0x46) {
            hasUpperHexLetter = true;
          } else if (c >= 0x61 && c <= 0x66) {
            hasLowerHexLetter = true;
          }
          end++;
        }
        final tokLen = end - i;
        final boundedEnd =
            end == len || !_isWordCharByte(input.codeUnitAt(end));
        final looksOpaqueQr =
            tokLen > 128 ||
            hasNonHex ||
            (hasUpperHexLetter && !hasLowerHexLetter);
        if (tokLen >= _opaqueQrMinBase32Len && looksOpaqueQr && boundedEnd) {
          final buf = out ??= StringBuffer();
          buf.write(input.substring(lastCopied, i));
          buf.write('[REDACTED_QR_TOKEN]');
          lastCopied = end;
          i = end;
          continue;
        }
        if (end > i) {
          i = end;
          continue;
        }
      }
      i++;
    }

    final buf = out;
    if (buf == null) return input;
    buf.write(input.substring(lastCopied));
    return buf.toString();
  }

  static String _redactSecretsDart(String input) {
    if (input.isEmpty) return '';
    var out = _redactUrlUserinfoDart(input);
    out = _redactShareFragmentsDart(out);
    out = _redactStandaloneSecretUrisDart(out);
    out = _redactAuthorizationHeadersDart(out);
    out = _redactBip39ShapeDart(out);
    out = _redactSensitiveFieldsDart(out);
    out = _redactBearerTokensDart(out);
    out = out.replaceAll(_awsAccessKeyRegex, '[REDACTED_ACCESS_KEY]');
    out = _redactOpaqueBase32QrTokensDart(out);
    out = out.replaceAllMapped(_pairCodeRegex, (m) {
      final token = m[0]!;
      var hasDigit = false;
      var allUpper = true;
      for (var i = 0; i < token.length; i++) {
        final c = token.codeUnitAt(i);
        if (c == 0x2D) continue;
        if (c >= 0x30 && c <= 0x39) {
          hasDigit = true;
        } else if (c < 0x41 || c > 0x5A) {
          allUpper = false;
        }
      }
      return (allUpper || hasDigit) ? '[REDACTED_PAIRING_CODE]' : token;
    });
    out = out.replaceAllMapped(_hexKeyRegex, (m) {
      final start = m.start;
      final minStart = start > 32 ? start - 32 : 0;
      var tokStart = start;
      while (tokStart > minStart) {
        final pc = out.codeUnitAt(tokStart - 1);
        if (_isAsciiAlnum(pc) ||
            pc == 0x2F ||
            pc == 0x3A ||
            pc == 0x2E ||
            pc == 0x5F ||
            pc == 0x2D) {
          tokStart--;
        } else {
          break;
        }
      }
      if (start - tokStart >= 11 &&
          _startsWithIgnoreCase(out, tokStart, 'autonomi://')) {
        return m[0]!;
      }
      return '[REDACTED_HEX_KEY]';
    });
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

  DiagnosticLogEntry _recordPreRedacted({
    required String cleanSource,
    required String cleanSummary,
    required String rawDetails,
  }) {
    final cleanDetails = _redactPipeline(rawDetails, singleLine: false);
    if (_isRustReady) {
      flushPreInitToRust();
      final activeScope = scope;
      final entry = (activeScope != null && activeScope.isNotEmpty)
          ? recordDiagnosticErrorScoped(
              source: cleanSource,
              summary: cleanSummary,
              details: cleanDetails,
              scope: activeScope,
            )
          : recordDiagnosticError(
              source: cleanSource,
              summary: cleanSummary,
              details: cleanDetails,
            );
      notifyListeners();
      return entry;
    }

    final finalSource = _truncate(
      cleanSource.trim().isEmpty ? 'runtime' : cleanSource.trim(),
      64,
    );
    final finalSummary = _truncate(
      cleanSummary.trim().isEmpty
          ? 'Unhandled application error'
          : cleanSummary.trim(),
      maxFieldChars,
    );
    final finalDetails = _truncate(
      _neutralizeDetailsForging(cleanDetails.trim()),
      maxFieldChars,
    );
    final nowUtc = DateTime.now().toUtc().toIso8601String();
    final entry = DiagnosticLogEntry(
      id: BigInt.from(_nextFallbackId++),
      timestampUtc: nowUtc,
      source: finalSource,
      summary: finalSummary,
      details: finalDetails,
    );
    while (_preInitEntries.length >= maxEntries) {
      _preInitEntries.removeFirst();
    }
    _preInitEntries.addLast(entry);
    notifyListeners();
    return entry;
  }

  /// Records an unhandled error into the bounded local ring buffer after secret redaction.
  DiagnosticLogEntry record({
    required String source,
    required String summary,
    String details = '',
  }) {
    final normalizedSource = source.trim().isEmpty ? 'runtime' : source.trim();
    final normalizedSummary = summary.trim().isEmpty
        ? 'Unhandled application error'
        : summary.trim();
    return _recordPreRedacted(
      cleanSource: _redactPipeline(normalizedSource, singleLine: true),
      cleanSummary: _redactPipeline(normalizedSummary, singleLine: true),
      rawDetails: details,
    );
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
  /// Benign user cancellations are ignored and duplicate
  /// `(source, code, summary)` bursts within 500 ms are deduplicated across a
  /// bounded recent-event map so interleaved bursts are recorded once while
  /// distinct error codes sharing a summary are retained.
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
    final normalizedSource = source.trim().isEmpty ? 'runtime' : source.trim();

    final cleanSource = _redactPipeline(normalizedSource, singleLine: true);
    final cleanSummary = _redactPipeline(summary, singleLine: true);
    final dedupSource = _truncate(cleanSource.trim(), 64);
    final dedupSummary = _truncate(cleanSummary.trim(), maxFieldChars);

    final code = S3nomiErrorFormatter.codeOf(error);
    final dedupCode =
        code?.name ?? (error is QrCameraException ? error.kind.name : '');
    final dedupKey = (dedupSource, dedupCode, dedupSummary);

    final now = DateTime.now();
    _recentOperationalErrors.removeWhere(
      (_, ts) => now.difference(ts).inMilliseconds >= _operationalDedupWindowMs,
    );
    if (_recentOperationalErrors.containsKey(dedupKey)) {
      return null;
    }
    while (_recentOperationalErrors.length >= _maxOperationalDedupEntries) {
      _recentOperationalErrors.remove(_recentOperationalErrors.keys.first);
    }
    _recentOperationalErrors[dedupKey] = now;

    final detailParts = <String>[];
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
    return _recordPreRedacted(
      cleanSource: cleanSource,
      cleanSummary: cleanSummary,
      rawDetails: detailParts.join('\n'),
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

  /// Returns all recorded entries ordered newest-first, ensuring local
  /// filesystem paths are scrubbed even on entries recorded directly by Rust
  /// subsystems (`record_diagnostic_error`).
  List<DiagnosticLogEntry> listEntries() {
    if (_isRustReady) {
      flushPreInitToRust();
      final activeScope = scope;
      final rawEntries = (activeScope != null && activeScope.isNotEmpty)
          ? listDiagnosticLogsScoped(scope: activeScope)
          : listDiagnosticLogs();
      return [
        for (final entry in rawEntries)
          DiagnosticLogEntry(
            id: entry.id,
            timestampUtc: entry.timestampUtc,
            source: _scrubLocalFilesystemPaths(entry.source),
            summary: _scrubLocalFilesystemPaths(entry.summary),
            details: _scrubLocalFilesystemPaths(entry.details),
          ),
      ];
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
    _recentOperationalErrors.clear();
    _lastRecordedFlutterException = null;
    _lastRecordedFlutterAt = null;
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

  /// Exports a sanitized plain-text report suitable for clipboard bug reporting,
  /// scrubbing local filesystem paths across both Dart- and Rust-recorded events.
  String exportReport({String version = appVersion, String? platform}) {
    final effectivePlatform = platform ?? defaultTargetPlatform.name;
    if (_isRustReady) {
      flushPreInitToRust();
      final activeScope = scope;
      final rawReport = (activeScope != null && activeScope.isNotEmpty)
          ? exportDiagnosticReportScoped(
              appVersion: version,
              platform: effectivePlatform,
              scope: activeScope,
            )
          : exportDiagnosticReport(
              appVersion: version,
              platform: effectivePlatform,
            );
      return _scrubLocalFilesystemPaths(rawReport);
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
