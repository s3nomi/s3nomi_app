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

/// Returns `true` if and only if [datamap] is a committed `autonomi://` DataMap URI.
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
  return trimmed.isNotEmpty &&
      trimmed != 'spooled' &&
      !trimmed.contains('\uFEFF') &&
      trimmed.startsWith('autonomi://') &&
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
      message: "Object key '.s3nomi-vault-canary.v3' is reserved for S3nomi vault key verification",
    );
  }
  return clean;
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

String _fallbackSanitizeLocalSegment(String segment, String fallback) {
  final safeFallback = _toValidUtf8String(fallback)
      .replaceFirst(RegExp(r'^\uFEFF+'), '');
  final trimmed = _toValidUtf8String(segment).trim();
  if (trimmed.isEmpty || trimmed == '.' || trimmed == '..') {
    return safeFallback;
  }
  final sb = StringBuffer();
  for (final rune in trimmed.runes) {
    if (_isUnicodeControl(rune) ||
        rune == 0xFEFF ||
        rune == 0x2F || // /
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
  final cleaned = sb.toString().replaceFirst(RegExp(r'[. ]+$'), '').trimLeft();
  if (cleaned.isEmpty || cleaned == '.' || cleaned == '..') {
    return safeFallback;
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
  final safeFallback = _toValidUtf8String(fallback);
  final effFallback = safeFallback.trim().isEmpty
      ? 'download.bin'
      : safeFallback.replaceFirst(RegExp(r'^\uFEFF+'), '');
  final parts = _toValidUtf8String(pathOrName).split(RegExp(r'[/\\]'));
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
