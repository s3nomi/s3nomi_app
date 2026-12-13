import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 's3nomi_ffi_validators.dart';

/// Table-driven IEEE 802.3 CRC-32 accumulator (`0xEDB88320` reflected polynomial)
/// operating incrementally on streamed byte slices without retaining payload buffers.
class Crc32Accumulator {
  static final Uint32List _table = _buildTable();

  static Uint32List _buildTable() {
    final table = Uint32List(256);
    for (int i = 0; i < 256; i++) {
      int c = i;
      for (int k = 0; k < 8; k++) {
        if ((c & 1) != 0) {
          c = 0xEDB88320 ^ (c >>> 1);
        } else {
          c = c >>> 1;
        }
      }
      table[i] = c;
    }
    return table;
  }

  int _crc = 0xFFFFFFFF;

  void add(Uint8List bytes, [int start = 0, int? end]) {
    final limit = end ?? bytes.length;
    int c = _crc;
    for (int i = start; i < limit; i++) {
      c = _table[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
    }
    _crc = c;
  }

  int get value => (_crc ^ 0xFFFFFFFF) & 0xFFFFFFFF;
}

class _ZipCentralDirEntry {
  final Uint8List utf8Name;
  final int crc32;
  final int uncompressedSize;
  final int localHeaderOffset;
  final int dosTime;
  final int dosDate;
  final bool isDirectory;
  final bool localUsedZip64;

  const _ZipCentralDirEntry({
    required this.utf8Name,
    required this.crc32,
    required this.uncompressedSize,
    required this.localHeaderOffset,
    required this.dosTime,
    required this.dosDate,
    required this.isDirectory,
    required this.localUsedZip64,
  });
}

/// Normalizes and validates a relative path inside a ZIP archive, stripping
/// ANSI CSI/OSC/C1 sequences, C0/C1 controls, Unicode bidi overrides/isolates,
/// zero-width spoofing, invisible `Cf`, and Unicode Tag characters BEFORE
/// normalizing slashes and rejecting traversal segments (`.` / `..`).
String sanitizeZipEntryPath(String rawPath, {required bool isDirectory}) {
  final stripped = s3SanitizeUntrustedControlText(
    rawPath,
    mode: DartControlSanitizeMode.stripAllControls,
  );
  var norm = stripped.replaceAll(r'\', '/');
  while (norm.startsWith('/')) {
    norm = norm.substring(1);
  }
  while (norm.contains('//')) {
    norm = norm.replaceAll('//', '/');
  }
  while (norm.endsWith('/')) {
    norm = norm.substring(0, norm.length - 1);
  }
  if (norm.isEmpty) {
    throw ArgumentError.value(
      rawPath,
      'rawPath',
      'ZIP entry path cannot be empty',
    );
  }
  final segments = norm.split('/');
  final cleanedSegments = <String>[];
  for (final seg in segments) {
    final trimmedSeg = seg.trim();
    if (trimmedSeg.isEmpty || trimmedSeg == '.' || trimmedSeg == '..') {
      throw ArgumentError.value(
        rawPath,
        'rawPath',
        'Unsafe path segment "$seg" in ZIP entry path',
      );
    }
    cleanedSegments.add(seg);
  }
  final joined = cleanedSegments.join('/');
  return isDirectory ? '$joined/' : joined;
}

/// Deduplicates sanitized relative download paths within a folder download batch
/// (`stem (1).ext`, `stem (2).ext`) so distinct remote S3 keys whose sanitized
/// local paths collapse (such as `docs/invoice_fdp.exe` and
/// `docs/invoice_\u{202e}fdp.exe`) never clobber one another or trigger spurious
/// `AlreadyExists` errors (`36.2`).
///
/// Uses case-insensitive tracking on Windows, macOS, iOS, Android, and Web,
/// and exact comparison on native Linux.
String deduplicateCleanRelativeDownloadPath(
  String cleanRelPath,
  Set<String> usedKeys, {
  required bool caseInsensitive,
}) {
  var cand = cleanRelPath;
  String lookupKey(String path) => caseInsensitive ? path.toLowerCase() : path;
  for (int n = 1; !usedKeys.add(lookupKey(cand)); n++) {
    final slash = cleanRelPath.lastIndexOf('/');
    final dir = slash >= 0 ? cleanRelPath.substring(0, slash + 1) : '';
    final leaf = slash >= 0 ? cleanRelPath.substring(slash + 1) : cleanRelPath;
    final dot = leaf.lastIndexOf('.');
    cand = dot > 0
        ? '$dir${leaf.substring(0, dot)} ($n)${leaf.substring(dot)}'
        : '$dir$leaf ($n)';
  }
  return cand;
}

/// Streaming PKWARE APPNOTE 6.3.10 `STORE` (`method = 0`) ZIP / ZIP64 archive writer.
///
/// Emits archive segments sequentially via [onChunk] as 8 MiB file chunks arrive so
/// multi-gigabyte folder downloads never buffer whole files in memory and preserve
/// nested subdirectory hierarchies in a single browser download.
class ZipStreamWriter {
  static const int _sigLocalFileHeader = 0x04034b50;
  static const int _sigDataDescriptor = 0x08074b50;
  static const int _sigCentralDirHeader = 0x02014b50;
  static const int _sigZip64EndOfCentralDir = 0x06064b50;
  static const int _sigZip64EndOfCentralDirLocator = 0x07064b50;
  static const int _sigEndOfCentralDir = 0x06054b50;

  static const int _flagDataDescriptor = 0x0008;
  static const int _flagUtf8 = 0x0800;
  static const int _zip32Max = 0xFFFFFFFF;
  static const int _zip16Max = 0xFFFF;

  final FutureOr<void> Function(Uint8List chunk) onChunk;
  final List<_ZipCentralDirEntry> _entries = <_ZipCentralDirEntry>[];
  final Set<String> _addedDirectories = <String>{};
  int _offset = 0;
  bool _finished = false;

  ZipStreamWriter({required this.onChunk});

  int get bytesWritten => _offset;
  int get entryCount => _entries.length;

  Future<void> _emit(Uint8List bytes) async {
    if (bytes.isEmpty) return;
    await onChunk(bytes);
    _offset += bytes.length;
  }

  static (int dosTime, int dosDate) _encodeDosDateTime(DateTime dt) {
    final local = dt.toLocal();
    final year = local.year.clamp(1980, 2107);
    final dosTime =
        ((local.hour & 0x1F) << 11) |
        ((local.minute & 0x3F) << 5) |
        ((local.second ~/ 2) & 0x1F);
    final dosDate =
        (((year - 1980) & 0x7F) << 9) |
        ((local.month & 0x0F) << 5) |
        (local.day & 0x1F);
    return (dosTime, dosDate);
  }

  static void _setUint64Le(ByteData bd, int byteOffset, int value) {
    final lo = value & 0xFFFFFFFF;
    // Use integer division `~/ 0x100000000` so 53-bit JS numbers work identically on Web and VM!
    final hi = (value ~/ 0x100000000) & 0xFFFFFFFF;
    bd.setUint32(byteOffset, lo, Endian.little);
    bd.setUint32(byteOffset + 4, hi, Endian.little);
  }

  /// Adds an explicit 0-byte directory entry (`path/`) to the ZIP archive (idempotent).
  Future<void> addDirectory(
    String relativeDirPath, {
    DateTime? modified,
  }) async {
    if (_finished) {
      throw StateError('Cannot add directory after ZipStreamWriter.finish()');
    }
    final cleanDir = sanitizeZipEntryPath(relativeDirPath, isDirectory: true);
    if (!_addedDirectories.add(cleanDir)) {
      return;
    }

    final nameBytes = Uint8List.fromList(utf8.encode(cleanDir));
    final (dosTime, dosDate) = _encodeDosDateTime(modified ?? DateTime.now());
    final localHeaderOffset = _offset;

    final header = Uint8List(30 + nameBytes.length);
    final bd = ByteData.sublistView(header);
    bd.setUint32(0, _sigLocalFileHeader, Endian.little);
    bd.setUint16(4, 20, Endian.little); // version needed: 2.0
    bd.setUint16(6, _flagUtf8, Endian.little);
    bd.setUint16(8, 0, Endian.little); // STORE
    bd.setUint16(10, dosTime, Endian.little);
    bd.setUint16(12, dosDate, Endian.little);
    bd.setUint32(14, 0, Endian.little); // crc32
    bd.setUint32(18, 0, Endian.little); // compressed size
    bd.setUint32(22, 0, Endian.little); // uncompressed size
    bd.setUint16(26, nameBytes.length, Endian.little);
    bd.setUint16(28, 0, Endian.little); // extra len
    header.setRange(30, 30 + nameBytes.length, nameBytes);

    await _emit(header);

    _entries.add(
      _ZipCentralDirEntry(
        utf8Name: nameBytes,
        crc32: 0,
        uncompressedSize: 0,
        localHeaderOffset: localHeaderOffset,
        dosTime: dosTime,
        dosDate: dosDate,
        isDirectory: true,
        localUsedZip64: false,
      ),
    );
  }

  /// Streams a single file entry into the ZIP archive by pulling chunks from [readNextChunk]
  /// until it returns `null`, computing CRC-32 on the fly and emitting a trailing Data Descriptor.
  Future<void> writeFileFromChunkReader({
    required String relativeFilePath,
    required int expectedUncompressedSize,
    required Future<Uint8List?> Function() readNextChunk,
    void Function(Uint8List chunk)? onPlaintextChunkConsumed,
    DateTime? modified,
  }) async {
    if (_finished) {
      throw StateError('Cannot add file after ZipStreamWriter.finish()');
    }
    if (expectedUncompressedSize < 0) {
      throw ArgumentError.value(
        expectedUncompressedSize,
        'expectedUncompressedSize',
        'Uncompressed size must be non-negative',
      );
    }

    final cleanPath = sanitizeZipEntryPath(
      relativeFilePath,
      isDirectory: false,
    );
    // Ensure parent directories exist as explicit directory entries for clean extraction.
    int slashIdx = cleanPath.indexOf('/');
    while (slashIdx != -1) {
      final parentDir = cleanPath.substring(0, slashIdx + 1);
      if (!_addedDirectories.contains(parentDir)) {
        await addDirectory(parentDir, modified: modified);
      }
      slashIdx = cleanPath.indexOf('/', slashIdx + 1);
    }

    final nameBytes = Uint8List.fromList(utf8.encode(cleanPath));
    final (dosTime, dosDate) = _encodeDosDateTime(modified ?? DateTime.now());
    final localHeaderOffset = _offset;
    final useZip64Local = expectedUncompressedSize >= _zip32Max;
    final extraLen = useZip64Local ? 20 : 0;

    final header = Uint8List(30 + nameBytes.length + extraLen);
    final bd = ByteData.sublistView(header);
    bd.setUint32(0, _sigLocalFileHeader, Endian.little);
    bd.setUint16(4, useZip64Local ? 45 : 20, Endian.little);
    bd.setUint16(6, _flagUtf8 | _flagDataDescriptor, Endian.little);
    bd.setUint16(8, 0, Endian.little); // STORE
    bd.setUint16(10, dosTime, Endian.little);
    bd.setUint16(12, dosDate, Endian.little);
    bd.setUint32(
      14,
      0,
      Endian.little,
    ); // crc32 written in Data Descriptor + Central Dir
    bd.setUint32(18, useZip64Local ? _zip32Max : 0, Endian.little);
    bd.setUint32(22, useZip64Local ? _zip32Max : 0, Endian.little);
    bd.setUint16(26, nameBytes.length, Endian.little);
    bd.setUint16(28, extraLen, Endian.little);
    header.setRange(30, 30 + nameBytes.length, nameBytes);
    if (useZip64Local) {
      final extraOff = 30 + nameBytes.length;
      bd.setUint16(extraOff, 0x0001, Endian.little); // ZIP64 extra tag
      bd.setUint16(extraOff + 2, 16, Endian.little);
      _setUint64Le(bd, extraOff + 4, expectedUncompressedSize);
      _setUint64Le(bd, extraOff + 12, expectedUncompressedSize);
    }
    await _emit(header);

    final crc = Crc32Accumulator();
    int actualSize = 0;
    while (true) {
      final chunk = await readNextChunk();
      if (chunk == null) break;
      try {
        if (chunk.isNotEmpty) {
          crc.add(chunk);
          actualSize += chunk.length;
          // Emit a detached copy before caller/hook zeroizes `chunk`.
          await _emit(Uint8List.fromList(chunk));
        }
        onPlaintextChunkConsumed?.call(chunk);
      } finally {
        chunk.fillRange(0, chunk.length, 0);
      }
    }

    if (useZip64Local && actualSize != expectedUncompressedSize) {
      throw StateError(
        'Streaming ZIP64 size mismatch for "$cleanPath": expected $expectedUncompressedSize bytes, got $actualSize bytes',
      );
    }

    final finalZip64Descriptor = useZip64Local || actualSize >= _zip32Max;
    final descriptor = Uint8List(finalZip64Descriptor ? 24 : 16);
    final descBd = ByteData.sublistView(descriptor);
    descBd.setUint32(0, _sigDataDescriptor, Endian.little);
    descBd.setUint32(4, crc.value, Endian.little);
    if (finalZip64Descriptor) {
      _setUint64Le(descBd, 8, actualSize);
      _setUint64Le(descBd, 16, actualSize);
    } else {
      descBd.setUint32(8, actualSize, Endian.little);
      descBd.setUint32(12, actualSize, Endian.little);
    }
    await _emit(descriptor);

    _entries.add(
      _ZipCentralDirEntry(
        utf8Name: nameBytes,
        crc32: crc.value,
        uncompressedSize: actualSize,
        localHeaderOffset: localHeaderOffset,
        dosTime: dosTime,
        dosDate: dosDate,
        isDirectory: false,
        localUsedZip64: finalZip64Descriptor,
      ),
    );
  }

  /// Writes the Central Directory and End of Central Directory (including ZIP64 EOCD
  /// records when entry count, archive offset, or directory size requires 64-bit fields).
  Future<void> finish() async {
    if (_finished) return;
    _finished = true;

    final cdStartOffset = _offset;
    for (final entry in _entries) {
      final needs64Size = entry.uncompressedSize >= _zip32Max;
      final needs64Offset = entry.localHeaderOffset >= _zip32Max;
      final extraPayloadLen = (needs64Size ? 16 : 0) + (needs64Offset ? 8 : 0);
      final cdExtraLen = extraPayloadLen > 0 ? (4 + extraPayloadLen) : 0;
      final versionNeeded = (entry.localUsedZip64 || extraPayloadLen > 0)
          ? 45
          : 20;
      final versionMadeBy = (3 << 8) | versionNeeded; // 3 = Unix
      final flags = entry.isDirectory
          ? _flagUtf8
          : (_flagUtf8 | _flagDataDescriptor);
      // Unix mode + MS-DOS attr: 0755 dir (`0x41ED0010`) vs 0644 file (`0x81A40000`)
      final externalAttrs = entry.isDirectory ? 0x41ED0010 : 0x81A40000;

      final cdHeader = Uint8List(46 + entry.utf8Name.length + cdExtraLen);
      final bd = ByteData.sublistView(cdHeader);
      bd.setUint32(0, _sigCentralDirHeader, Endian.little);
      bd.setUint16(4, versionMadeBy, Endian.little);
      bd.setUint16(6, versionNeeded, Endian.little);
      bd.setUint16(8, flags, Endian.little);
      bd.setUint16(10, 0, Endian.little); // STORE
      bd.setUint16(12, entry.dosTime, Endian.little);
      bd.setUint16(14, entry.dosDate, Endian.little);
      bd.setUint32(16, entry.crc32, Endian.little);
      bd.setUint32(
        20,
        needs64Size ? _zip32Max : entry.uncompressedSize,
        Endian.little,
      );
      bd.setUint32(
        24,
        needs64Size ? _zip32Max : entry.uncompressedSize,
        Endian.little,
      );
      bd.setUint16(28, entry.utf8Name.length, Endian.little);
      bd.setUint16(30, cdExtraLen, Endian.little);
      bd.setUint16(32, 0, Endian.little); // file comment length
      bd.setUint16(34, 0, Endian.little); // disk number start
      bd.setUint16(36, 0, Endian.little); // internal file attrs
      bd.setUint32(38, externalAttrs, Endian.little);
      bd.setUint32(
        42,
        needs64Offset ? _zip32Max : entry.localHeaderOffset,
        Endian.little,
      );
      cdHeader.setRange(46, 46 + entry.utf8Name.length, entry.utf8Name);

      if (cdExtraLen > 0) {
        int cursor = 46 + entry.utf8Name.length;
        bd.setUint16(cursor, 0x0001, Endian.little);
        bd.setUint16(cursor + 2, extraPayloadLen, Endian.little);
        cursor += 4;
        if (needs64Size) {
          _setUint64Le(bd, cursor, entry.uncompressedSize);
          _setUint64Le(bd, cursor + 8, entry.uncompressedSize);
          cursor += 16;
        }
        if (needs64Offset) {
          _setUint64Le(bd, cursor, entry.localHeaderOffset);
        }
      }
      await _emit(cdHeader);
    }

    final cdSize = _offset - cdStartOffset;
    final totalEntries = _entries.length;
    final needsZip64Eocd =
        totalEntries >= _zip16Max ||
        cdSize >= _zip32Max ||
        cdStartOffset >= _zip32Max;

    if (needsZip64Eocd) {
      final zip64EocdOffset = _offset;
      final zip64Eocd = Uint8List(56);
      final bd64 = ByteData.sublistView(zip64Eocd);
      bd64.setUint32(0, _sigZip64EndOfCentralDir, Endian.little);
      _setUint64Le(bd64, 4, 44); // size of remaining ZIP64 EOCD record
      bd64.setUint16(12, (3 << 8) | 45, Endian.little);
      bd64.setUint16(14, 45, Endian.little);
      bd64.setUint32(16, 0, Endian.little); // disk number
      bd64.setUint32(20, 0, Endian.little); // disk with CD start
      _setUint64Le(bd64, 24, totalEntries);
      _setUint64Le(bd64, 32, totalEntries);
      _setUint64Le(bd64, 40, cdSize);
      _setUint64Le(bd64, 48, cdStartOffset);
      await _emit(zip64Eocd);

      final locator = Uint8List(20);
      final locBd = ByteData.sublistView(locator);
      locBd.setUint32(0, _sigZip64EndOfCentralDirLocator, Endian.little);
      locBd.setUint32(4, 0, Endian.little); // disk with ZIP64 EOCD
      _setUint64Le(locBd, 8, zip64EocdOffset);
      locBd.setUint32(16, 1, Endian.little); // total disks
      await _emit(locator);
    }

    final eocd = Uint8List(22);
    final eocdBd = ByteData.sublistView(eocd);
    eocdBd.setUint32(0, _sigEndOfCentralDir, Endian.little);
    eocdBd.setUint16(4, 0, Endian.little); // disk number
    eocdBd.setUint16(6, 0, Endian.little); // disk with CD
    eocdBd.setUint16(
      8,
      totalEntries >= _zip16Max ? _zip16Max : totalEntries,
      Endian.little,
    );
    eocdBd.setUint16(
      10,
      totalEntries >= _zip16Max ? _zip16Max : totalEntries,
      Endian.little,
    );
    eocdBd.setUint32(
      12,
      cdSize >= _zip32Max ? _zip32Max : cdSize,
      Endian.little,
    );
    eocdBd.setUint32(
      16,
      cdStartOffset >= _zip32Max ? _zip32Max : cdStartOffset,
      Endian.little,
    );
    eocdBd.setUint16(20, 0, Endian.little); // comment len
    await _emit(eocd);
  }
}
