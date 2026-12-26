import 'dart:convert';

import '../rust/api/client.dart';
import '../rust/frb_generated.dart';

/// Centralized Dart facade for synchronous Pure-Rust key, folder-prefix, DataMap,
/// and filename validators (`rust/src/api/client/config.rs`, Item `30.8`).
///
/// Delegates directly to `#[frb(sync)]` Rust functions whenever `RustLib` is
/// initialized, while providing parity-tested pre-init fallbacks so spawned
/// worker isolates (`compute` / `Isolate.run`) and standalone pure-Dart widget or
/// `MethodChannel` tests never crash with `StateError`.
bool get isRustFfiReady {
  try {
    return RustLib.instance.initialized;
  } catch (_) {
    return false;
  }
}

/// Replaces any unpaired UTF-16 surrogates (`0xD800..0xDFFF`) with `U+FFFD` so
/// pre-init Dart fallbacks match `flutter_rust_bridge` UTF-8 string marshaling.
String _toValidUtf8String(String input) {
  final len = input.length;
  StringBuffer? out;
  for (int i = 0; i < len; i++) {
    final cu = input.codeUnitAt(i);
    if (cu >= 0xD800 && cu <= 0xDBFF) {
      if (i + 1 < len) {
        final low = input.codeUnitAt(i + 1);
        if (low >= 0xDC00 && low <= 0xDFFF) {
          if (out != null) {
            out.writeCharCode(cu);
            out.writeCharCode(low);
          }
          i++;
          continue;
        }
      }
      out ??= StringBuffer(input.substring(0, i));
      out.writeCharCode(0xFFFD);
    } else if (cu >= 0xDC00 && cu <= 0xDFFF) {
      out ??= StringBuffer(input.substring(0, i));
      out.writeCharCode(0xFFFD);
    } else if (out != null) {
      out.writeCharCode(cu);
    }
  }
  return out?.toString() ?? input;
}

/// Returns `true` if and only if [datamap] is a committed `autonomi://` or
/// tenant-sealed `autonomi-sealed://s3dm1:` / `s3dm1:` DataMap URI.
bool s3IsCommittedDatamap(String datamap) {
  if (isRustFfiReady) {
    try {
      return isCommittedDatamap(datamap: datamap);
    } on StateError {
      // Fall through when RustLib is uninitialized.
    } on UnimplementedError {
      // Fall through under partial RustLib.initMock.
    }
  }
  final trimmed = _toValidUtf8String(datamap).trim();
  if (trimmed.isEmpty || trimmed == 'spooled' || trimmed.contains('\uFEFF')) {
    return false;
  }
  const sealedUriPrefix = 'autonomi-sealed://s3dm1:';
  const sealedBarePrefix = 's3dm1:';
  if (trimmed.startsWith(sealedUriPrefix)) {
    return trimmed.length > sealedUriPrefix.length;
  }
  if (trimmed.startsWith(sealedBarePrefix)) {
    return trimmed.length > sealedBarePrefix.length;
  }
  return trimmed.startsWith('autonomi://') &&
      trimmed.length > 'autonomi://'.length &&
      !trimmed.startsWith('autonomi://datamap/') &&
      !trimmed.startsWith('autonomi://folder-marker/');
}

/// Normalizes an S3 folder prefix (`""` when empty or whitespace/slash-only;
/// otherwise strips leading `'/'` and `U+FEFF` and ensures a trailing `'/'`).
String s3NormalizeFolderPrefix(String prefix) {
  if (isRustFfiReady) {
    try {
      return normalizeS3FolderPrefix(prefix: prefix);
    } on StateError {
      // Fall through when RustLib is uninitialized.
    } on UnimplementedError {
      // Fall through under partial RustLib.initMock.
    }
  }
  final clean = _toValidUtf8String(prefix)
      .replaceFirst(RegExp(r'^[/\uFEFF]+'), '');
  if (clean.replaceAll('/', '').trim().isEmpty) {
    return '';
  }
  return clean.endsWith('/') ? clean : '$clean/';
}

/// Validates and normalizes an S3 file object key for payload upload, rejecting
/// trailing `'/'` folder markers and `.s3nomi-vault-canary.v3`.
String s3ValidateUploadFileKey(String key) {
  if (isRustFfiReady) {
    try {
      return validateUploadFileKey(key: key);
    } on S3nomiError {
      rethrow;
    } on StateError {
      // Fall through when RustLib is uninitialized.
    } on UnimplementedError {
      // Fall through under partial RustLib.initMock.
    }
  }
  final utf8Key = _toValidUtf8String(key);
  if (utf8Key.contains('\x00')) {
    throw const S3nomiError(
      code: S3nomiErrorCode.invalidObjectKey,
      message: 'Object key cannot contain null bytes',
    );
  }
  for (final unit in utf8Key.runes) {
    if (unit < 0x20 || unit == 0x7f || unit == 0xFEFF) {
      throw const S3nomiError(
        code: S3nomiErrorCode.invalidObjectKey,
        message: 'Object key cannot contain control characters',
      );
    }
  }
  final clean = utf8Key.replaceFirst(RegExp(r'^[/\uFEFF]+'), '');
  if (clean.replaceAll('/', '').trim().isEmpty) {
    throw const S3nomiError(
      code: S3nomiErrorCode.invalidObjectKey,
      message: 'Object key cannot be empty',
    );
  }
  if (utf8.encode(clean).length > 1024) {
    throw const S3nomiError(
      code: S3nomiErrorCode.invalidObjectKey,
      message: 'Object key cannot exceed 1024 bytes',
    );
  }
  if (clean.replaceAll('.', '').isEmpty) {
    throw const S3nomiError(
      code: S3nomiErrorCode.invalidObjectKey,
      message: 'Object key cannot consist solely of dots',
    );
  }
  if (clean.split(RegExp(r'[/\\]')).any((seg) => seg == '.' || seg == '..') ||
      clean.contains('..')) {
    throw const S3nomiError(
      code: S3nomiErrorCode.invalidObjectKey,
      message: "Object key cannot contain '.' or '..' path traversal sequences",
    );
  }
  if (clean.endsWith('/')) {
    throw const S3nomiError(
      code: S3nomiErrorCode.invalidObjectKey,
      message: 'Object key cannot end with "/" when uploading a file payload',
    );
  }
  if (clean == '.s3nomi-vault-canary.v3') {
    throw const S3nomiError(
      code: S3nomiErrorCode.invalidObjectKey,
      message: "Object key '.s3nomi-vault-canary.v3' is reserved for s3nomi vault key verification",
    );
  }
  if (clean == '.s3nomi-vault-epoch.v3') {
    throw const S3nomiError(
      code: S3nomiErrorCode.invalidObjectKey,
      message: "Object key '.s3nomi-vault-epoch.v3' is reserved for s3nomi vault anti-rollback epoch tracking",
    );
  }
  return clean;
}

/// Returns `true` when [key] normalizes to a reserved internal vault sentinel
/// (`.s3nomi-vault-canary.v3` or `.s3nomi-vault-epoch.v3`) (`38.1`).
bool s3IsReservedVaultSentinelKey(String key) {
  final clean = _toValidUtf8String(key)
      .trim()
      .replaceFirst(RegExp(r'^[/\uFEFF]+'), '');
  return clean == '.s3nomi-vault-canary.v3' ||
      clean == '.s3nomi-vault-epoch.v3';
}

bool _isWindowsReservedDeviceStem(String stem) {
  final trimmed = stem.trim();
  if (trimmed.isEmpty) return false;
  switch (trimmed.toUpperCase()) {
    case 'CON':
    case 'PRN':
    case 'AUX':
    case 'NUL':
    case 'COM1':
    case 'COM2':
    case 'COM3':
    case 'COM4':
    case 'COM5':
    case 'COM6':
    case 'COM7':
    case 'COM8':
    case 'COM9':
    case 'COM\u00B9':
    case 'COM\u00B2':
    case 'COM\u00B3':
    case 'LPT1':
    case 'LPT2':
    case 'LPT3':
    case 'LPT4':
    case 'LPT5':
    case 'LPT6':
    case 'LPT7':
    case 'LPT8':
    case 'LPT9':
    case 'LPT\u00B9':
    case 'LPT\u00B2':
    case 'LPT\u00B3':
      return true;
    default:
      return false;
  }
}

bool _isUnicodeControl(int rune) =>
    rune <= 0x1F || (rune >= 0x7F && rune <= 0x9F);

/// Returns `true` for Unicode bidirectional formatting/override/isolate/mark
/// codepoints (`U+061C`, `U+200E`, `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`).
bool isUnicodeBidiControlRune(int rune) =>
    rune == 0x061C ||
    rune == 0x200E ||
    rune == 0x200F ||
    (rune >= 0x202A && rune <= 0x202E) ||
    (rune >= 0x2066 && rune <= 0x2069);

/// Returns `true` for zero-width spoofing, invisible Unicode `Cf` format chars,
/// and Unicode Tag codepoints (`U+00AD`, `U+034F`, `U+180E`, `U+200B..=U+200D`,
/// `U+2060..=U+2064`, `U+206A..=U+206F`, `U+FEFF`, `U+FFF9..=U+FFFB`,
/// `U+E0000..=U+E007F`).
bool isZeroWidthOrInvisibleTagRune(int rune) =>
    rune == 0x00AD ||
    rune == 0x034F ||
    rune == 0x180E ||
    (rune >= 0x200B && rune <= 0x200D) ||
    (rune >= 0x2060 && rune <= 0x2064) ||
    (rune >= 0x206A && rune <= 0x206F) ||
    rune == 0xFEFF ||
    (rune >= 0xFFF9 && rune <= 0xFFFB) ||
    (rune >= 0xE0000 && rune <= 0xE007F);

/// Sanitization mode mirroring Rust `ControlSanitizeMode` in `s3_utils.rs`.
enum DartControlSanitizeMode {
  escapesOnly,
  stripAllControls,
  singleLineSpace,
  multilinePreserveNewlineTab,
}

int _skipCsiRunes(List<int> runes, int i) {
  while (i < runes.length && runes[i] >= 0x20 && runes[i] <= 0x3F) {
    i++;
  }
  if (i < runes.length && runes[i] >= 0x40 && runes[i] <= 0x7E) {
    i++;
  }
  return i;
}

int _skipStringEscapeRunes(List<int> runes, int i) {
  while (i < runes.length) {
    final r = runes[i];
    if (r == 0x07 || r == 0x18 || r == 0x1A || r == 0x009C) {
      return i + 1;
    }
    if (r == 0x0A || r == 0x0D) {
      return i;
    }
    if (r == 0x1B) {
      if (i + 1 < runes.length && runes[i + 1] == 0x5C) {
        return i + 2;
      }
      return i;
    }
    i++;
  }
  return i;
}

int _skipEscRunes(List<int> runes, int i) {
  i++; // skip 0x1B
  if (i >= runes.length) return i;
  final next = runes[i];
  if (next == 0x5B) {
    return _skipCsiRunes(runes, i + 1);
  }
  if (next == 0x5D ||
      next == 0x50 ||
      next == 0x58 ||
      next == 0x5E ||
      next == 0x5F) {
    return _skipStringEscapeRunes(runes, i + 1);
  }
  if (next >= 0x20 && next <= 0x2F) {
    while (i < runes.length && runes[i] >= 0x20 && runes[i] <= 0x2F) {
      i++;
    }
    if (i < runes.length && runes[i] >= 0x30 && runes[i] <= 0x7E) {
      i++;
    }
    return i;
  }
  if (next >= 0x30 && next <= 0x7E) {
    return i + 1;
  }
  return i;
}

/// Pure-Dart pre-init parity sanitizer stripping 7-bit ANSI/ECMA-48 and 8-bit C1
/// escape sequences, C0/C1 controls, Unicode bidi overrides/isolates/marks, and
/// zero-width/invisible `Cf`/Unicode Tag characters in O(n) time.
String s3SanitizeUntrustedControlText(
  String input, {
  DartControlSanitizeMode mode = DartControlSanitizeMode.stripAllControls,
}) {
  if (input.isEmpty) return '';
  final valid = _toValidUtf8String(input);
  final runes = valid.runes.toList(growable: false);
  final sb = StringBuffer();
  int lastWritten = -1;
  int i = 0;

  while (i < runes.length) {
    final r = runes[i];
    if (r == 0x1B) {
      i = _skipEscRunes(runes, i);
      continue;
    }
    if (r == 0x009B) {
      i = _skipCsiRunes(runes, i + 1);
      continue;
    }
    if (r == 0x009D ||
        r == 0x0090 ||
        r == 0x0098 ||
        r == 0x009E ||
        r == 0x009F) {
      i = _skipStringEscapeRunes(runes, i + 1);
      continue;
    }

    if (mode != DartControlSanitizeMode.escapesOnly &&
        (isUnicodeBidiControlRune(r) || isZeroWidthOrInvisibleTagRune(r))) {
      i++;
      continue;
    }

    switch (mode) {
      case DartControlSanitizeMode.escapesOnly:
        sb.writeCharCode(r);
        lastWritten = r;
        i++;
      case DartControlSanitizeMode.stripAllControls:
        if (!_isUnicodeControl(r)) {
          sb.writeCharCode(r);
          lastWritten = r;
        }
        i++;
      case DartControlSanitizeMode.singleLineSpace:
        if (r == 0x0D || r == 0x0A || r == 0x09) {
          if (lastWritten != 0x20) {
            sb.writeCharCode(0x20);
            lastWritten = 0x20;
          }
        } else if (!_isUnicodeControl(r)) {
          sb.writeCharCode(r);
          lastWritten = r;
        }
        i++;
      case DartControlSanitizeMode.multilinePreserveNewlineTab:
        if (r == 0x0D) {
          if (i + 1 < runes.length && runes[i + 1] == 0x0A) {
            sb.writeCharCode(0x0A);
            lastWritten = 0x0A;
            i += 2;
            continue;
          }
          if (lastWritten != 0x20) {
            sb.writeCharCode(0x20);
            lastWritten = 0x20;
          }
          i++;
        } else if (r == 0x0A || r == 0x09) {
          sb.writeCharCode(r);
          lastWritten = r;
          i++;
        } else {
          if (!_isUnicodeControl(r)) {
            sb.writeCharCode(r);
            lastWritten = r;
          }
          i++;
        }
    }
  }
  return sb.toString();
}

String _replaceUnsafeLocalChars(String input) {
  final sb = StringBuffer();
  for (final rune in input.runes) {
    if (rune == 0x2F || // /
        rune == 0x5C || // \
        rune == 0x3A || // :
        rune == 0x2A || // *
        rune == 0x3F || // ?
        rune == 0x22 || // "
        rune == 0x3C || // <
        rune == 0x3E || // >
        rune == 0x7C) {
      sb.write('_');
    } else {
      sb.writeCharCode(rune);
    }
  }
  return sb.toString();
}

String _fallbackSanitizeLocalSegment(String segment, String fallback) {
  final cleanFallbackRaw = s3SanitizeUntrustedControlText(
    fallback,
    mode: DartControlSanitizeMode.stripAllControls,
  ).trim();
  final cleanFallbackReplaced = _replaceUnsafeLocalChars(cleanFallbackRaw);
  final effFallbackSlice = cleanFallbackReplaced
      .replaceFirst(RegExp(r'[. ]+$'), '')
      .trimLeft();
  final effFallback =
      (effFallbackSlice.isEmpty ||
          effFallbackSlice == '.' ||
          effFallbackSlice == '..')
      ? 'downloaded_object'
      : (_isWindowsReservedDeviceStem(effFallbackSlice.split('.').first)
            ? '_$effFallbackSlice'
            : effFallbackSlice);

  final stripped = s3SanitizeUntrustedControlText(
    segment,
    mode: DartControlSanitizeMode.stripAllControls,
  ).trim();
  if (stripped.isEmpty || stripped == '.' || stripped == '..') {
    return effFallback;
  }
  final replaced = _replaceUnsafeLocalChars(stripped);
  final cleaned = replaced.replaceFirst(RegExp(r'[. ]+$'), '').trimLeft();
  if (cleaned.isEmpty || cleaned == '.' || cleaned == '..') {
    return effFallback;
  }
  final stem = cleaned.split('.').first;
  return _isWindowsReservedDeviceStem(stem) ? '_$cleaned' : cleaned;
}

/// Sanitizes a single local directory or file path segment across POSIX and Windows.
String s3SanitizeLocalSegment(String segment, {String fallback = 'folder'}) {
  if (isRustFfiReady) {
    try {
      return sanitizeLocalPathSegment(segment: segment, fallback: fallback);
    } on StateError {
      // Fall through when RustLib is uninitialized.
    } on UnimplementedError {
      // Fall through under partial RustLib.initMock.
    }
  }
  return _fallbackSanitizeLocalSegment(segment, fallback);
}

/// Extracts and sanitizes a safe local download filename from an S3 object key,
/// stripping ANSI/C1 escapes, C0/C1 controls, bidi, and zero-width/Tag/Cf chars
/// BEFORE splitting on `'/'` while keeping canonical remote `s3_key` addressing intact.
String s3SanitizeDownloadFilename(String key) {
  if (isRustFfiReady) {
    try {
      return sanitizeDownloadFilename(key: key);
    } on StateError {
      // Fall through when RustLib is uninitialized.
    } on UnimplementedError {
      // Fall through under partial RustLib.initMock.
    }
  }
  var clean = s3SanitizeUntrustedControlText(
    key,
    mode: DartControlSanitizeMode.stripAllControls,
  ).trim();
  clean = clean.replaceFirst(RegExp(r'^[/\uFEFF]+'), '');
  clean = clean.replaceFirst(RegExp(r'/+$'), '');
  final parts = clean.split('/');
  String leaf = '';
  for (int i = parts.length - 1; i >= 0; i--) {
    final s = parts[i];
    if (s.isNotEmpty && s != '.' && s != '..') {
      leaf = s;
      break;
    }
  }
  return _fallbackSanitizeLocalSegment(leaf, 'downloaded_object');
}

/// Sanitizes a relative download path for [osName], stripping ANSI/C1 escapes,
/// C0/C1 controls, bidi, zero-width, invisible `Cf`, and Unicode Tag characters
/// on ALL OSes while normalizing `..` segments and applying Win32 sanitization
/// on `'windows'`.
String s3SanitizeDownloadPathForOs({
  required String relPath,
  required String osName,
}) {
  if (isRustFfiReady) {
    try {
      return sanitizeDownloadPathForOs(relPath: relPath, osName: osName);
    } on StateError {
      // Fall through when RustLib is uninitialized.
    } on UnimplementedError {
      // Fall through under partial RustLib.initMock.
    }
  }
  final isWin = osName.trim().toLowerCase() == 'windows';
  final escapeStripped = s3SanitizeUntrustedControlText(
    relPath,
    mode: DartControlSanitizeMode.escapesOnly,
  );
  final normalized = escapeStripped.replaceAll('\\', '/');
  final outSegments = <String>[];
  for (final rawSeg in normalized.split('/')) {
    final segClean = s3SanitizeUntrustedControlText(
      rawSeg,
      mode: DartControlSanitizeMode.stripAllControls,
    );
    if (segClean.isEmpty || segClean == '.' || segClean == '..') {
      continue;
    }
    outSegments.add(
      isWin ? _fallbackSanitizeLocalSegment(segClean, 'unnamed') : segClean,
    );
  }
  return outSegments.join('/');
}

/// Sanitizes a suggested local download filename or host path (`/` or `\`) for
/// mobile and browser export bridges, defaulting to [fallback] (`'download.bin'`).
String s3SanitizeBridgeFilename(
  String pathOrName, {
  String fallback = 'download.bin',
}) {
  if (isRustFfiReady) {
    try {
      return sanitizeBridgeDownloadFilename(
        pathOrName: pathOrName,
        fallback: fallback,
      );
    } on StateError {
      // Fall through when RustLib is uninitialized.
    } on UnimplementedError {
      // Fall through under partial RustLib.initMock.
    }
  }
  final cleanFallback = s3SanitizeUntrustedControlText(
    fallback,
    mode: DartControlSanitizeMode.stripAllControls,
  ).trim();
  final effFallback = cleanFallback.isEmpty ? 'download.bin' : fallback;
  final clean = s3SanitizeUntrustedControlText(
    pathOrName,
    mode: DartControlSanitizeMode.stripAllControls,
  );
  final parts = clean.split(RegExp(r'[/\\]'));
  String leaf = '';
  for (int i = parts.length - 1; i >= 0; i--) {
    final s = parts[i];
    if (s.isNotEmpty && s != '.' && s != '..') {
      leaf = s;
      break;
    }
  }
  return _fallbackSanitizeLocalSegment(leaf, effFallback);
}
