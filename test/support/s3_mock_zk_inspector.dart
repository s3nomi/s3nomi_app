import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

/// Result returned by [S3MockZkInspector.inspectPayload].
class S3MockZkInspectionResult {
  final bool ok;
  final String? reason;
  final String? format;

  const S3MockZkInspectionResult._({
    required this.ok,
    this.reason,
    this.format,
  });

  static const S3MockZkInspectionResult accepted = S3MockZkInspectionResult._(
    ok: true,
  );

  factory S3MockZkInspectionResult.rejected(String reason, {String? format}) {
    return S3MockZkInspectionResult._(
      ok: false,
      reason: reason,
      format: format,
    );
  }
}

/// Pure-Dart zero-knowledge payload inspector mirroring `s3nomi_inspection` and
/// `s3nomi::gateway::inspection` (`HEAD_INSPECTION_BYTES` + continuous `64 KiB`
/// window Shannon entropy / chi-square / unique-byte / prose / magic scans +
/// `64 KiB` EOF tail ring check).
class S3MockZkInspector {
  S3MockZkInspector._();

  static const int headInspectionBytes = 262144; // 256 KiB
  static const int windowBytes = 65536; // 64 KiB
  static const int tailRingBytes = 65536; // 64 KiB
  static const double baseEntropyThreshold = 7.9;
  static const double tailMinEntropyThreshold = 7.0;
  static const int minWindowUniqueBytes = 248;
  static const double maxWindowChiSquare = 1200.0;

  static const List<String> _leadingAsciiMagics = <String>[
    '%PDF-',
    'PK\x03\x04',
    'PK\x05\x06',
    'SQLite format 3\x00',
    'GIF87a',
    'GIF89a',
    'RIFF',
    'OggS',
    'fLaC',
    'BZh',
    'Rar!',
    '<?xml',
    '<!DOCTYPE',
    '<!doctype',
    '<html',
    '<HTML',
    '-----BEGIN ',
    '{"',
    '[{"',
  ];

  static const List<List<int>> _leadingBinaryMagics = <List<int>>[
    <int>[0x7F, 0x45, 0x4C, 0x46], // ELF
    <int>[0x00, 0x61, 0x73, 0x6D], // WASM
    <int>[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A], // PNG
    <int>[0xFF, 0xD8, 0xFF], // JPEG
    <int>[0x1F, 0x8B, 0x08], // gzip
    <int>[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], // 7z
    <int>[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1], // OLE2
  ];

  // Longer unaligned magic signatures scanned across every 64 KiB window and seam.
  static const List<List<int>> _interiorUnalignedMagics = <List<int>>[
    <int>[
      0x53,
      0x51,
      0x4C,
      0x69,
      0x74,
      0x65,
      0x20,
      0x66,
      0x6F,
      0x72,
      0x6D,
      0x61,
      0x74,
      0x20,
      0x33,
      0x00,
    ], // SQLite format 3\0
    <int>[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A], // PNG
    <int>[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], // 7z
    <int>[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1], // OLE2
    <int>[
      0x2D,
      0x2D,
      0x2D,
      0x2D,
      0x2D,
      0x42,
      0x45,
      0x47,
      0x49,
      0x4E,
      0x20,
    ], // -----BEGIN
    <int>[0x3C, 0x21, 0x44, 0x4F, 0x43, 0x54, 0x59, 0x50, 0x45], // <!DOCTYPE
    <int>[0x3C, 0x21, 0x64, 0x6F, 0x63, 0x74, 0x79, 0x70, 0x65], // <!doctype
    <int>[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07], // Rar!\x1a\x07
    <int>[0x25, 0x50, 0x44, 0x46, 0x2D, 0x31, 0x2E], // %PDF-1.
    <int>[0x25, 0x50, 0x44, 0x46, 0x2D, 0x32, 0x2E], // %PDF-2.
    <int>[0x47, 0x49, 0x46, 0x38, 0x39, 0x61], // GIF89a
    <int>[0x47, 0x49, 0x46, 0x38, 0x37, 0x61], // GIF87a
  ];

  /// Returns `true` if [headerName] is any AWS Server-Side Encryption header
  /// rejected by zero-knowledge `s3nomi` with `400 InvalidArgument`.
  static bool isServerSideEncryptionHeaderName(String headerName) {
    final lower = headerName.toLowerCase();
    return lower.startsWith('x-amz-server-side-encryption') ||
        lower.startsWith('x-amz-copy-source-server-side-encryption');
  }

  /// Returns `true` when [bytes] starts with a structurally valid 32-byte
  /// `S3N\x03` envelope header (`[4B magic | 1B kdf | 1B shift | 2B 0 | 16B salt | 8B base_nonce]`).
  static bool hasValidS3nV3Header(Uint8List bytes) {
    if (bytes.length < 48) return false;
    if (bytes[0] != 0x53 || // S
        bytes[1] != 0x33 || // 3
        bytes[2] != 0x4E || // N
        bytes[3] != 0x03) {
      return false;
    }
    final kdfProfile = bytes[4];
    final chunkShift = bytes[5];
    return kdfProfile == 0x01 &&
        chunkShift >= 16 &&
        chunkShift <= 24 &&
        bytes[6] == 0 &&
        bytes[7] == 0;
  }

  /// Inspects an entire `PutObject` or `UploadPart` payload across its header,
  /// every continuous `64 KiB` window, and its trailing `64 KiB` EOF ring.
  static S3MockZkInspectionResult inspectPayload(
    Uint8List rawBytes, {
    int partNumber = 1,
    bool hasCse = false,
  }) {
    final isContinuation = partNumber >= 2;
    if (rawBytes.isEmpty) {
      if (hasCse) return S3MockZkInspectionResult.accepted;
      return S3MockZkInspectionResult.rejected(
        'Empty payload requires client-side encryption metadata',
      );
    }

    final isS3nV3 = !isContinuation && hasValidS3nV3Header(rawBytes);
    final body = isS3nV3 ? Uint8List.sublistView(rawBytes, 32) : rawBytes;

    if (body.length < 10) {
      if (hasCse && !isContinuation && _matchesLeadingMagic(body) == null) {
        return S3MockZkInspectionResult.accepted;
      }
      return S3MockZkInspectionResult.rejected(
        'Payload too short to pass zero-knowledge entropy verification',
      );
    }

    // 1. Offset-0 magic header scan (both PutObject/Part 1 and continuation parts).
    final magic = _matchesLeadingMagic(body);
    if (magic != null) {
      return S3MockZkInspectionResult.rejected(
        'Unencrypted plaintext format detected: $magic',
        format: magic,
      );
    }

    // 2. Small (< 256 B) printable ASCII plaintext rejection.
    if (body.length < 256 && _isAllPrintableAscii(body)) {
      return S3MockZkInspectionResult.rejected(
        'Small printable ASCII plaintext rejected',
      );
    }

    // 3. 512-byte plaintext header-smuggling check on PutObject / Part 1 (`>= 768 B`).
    if (!isContinuation && !isS3nV3 && body.length >= 768) {
      final prefix = Uint8List.sublistView(body, 0, 512);
      final isSaltedOpenSsl = _startsWithAscii(body, 'Salted__');
      var validUtf8Prefix = false;
      try {
        utf8.decode(prefix, allowMalformed: false);
        validUtf8Prefix = true;
      } on FormatException {
        validUtf8Prefix = false;
      }
      final prefixIsText =
          !isSaltedOpenSsl && !_hasWhatwgBinaryBytes(prefix) && validUtf8Prefix;
      final prefixLowEntropy =
          body.length < 2048 && _shannonEntropy(prefix) < 5.0;
      if (prefixIsText || prefixLowEntropy) {
        return S3MockZkInspectionResult.rejected(
          'Header-smuggled plaintext or low-entropy 512-byte prefix rejected',
        );
      }
    }

    // 4. Head window check (<= 256 KiB; skip 512 B header if non-v3 >= 768 B for head entropy).
    final headLen = math.min(body.length, headInspectionBytes);
    final headEvalStart = (!isContinuation && !isS3nV3 && body.length >= 768)
        ? 512
        : 0;
    final headEval = Uint8List.sublistView(body, headEvalStart, headLen);
    if (headEval.length >= 10) {
      final headThreshold = effectiveEntropyThreshold(headEval.length);
      final headEntropy = _shannonEntropy(headEval);
      if (headEntropy < headThreshold) {
        return S3MockZkInspectionResult.rejected(
          'Leading payload entropy ${headEntropy.toStringAsFixed(3)} below $headThreshold',
        );
      }
    }

    // 5. Continuous 64 KiB window scan across the entire stream (catches hollow interiors).
    final seamLen = 32;
    var prevSeam = Uint8List(0);
    if (body.length >= windowBytes) {
      for (var off = 0; off + windowBytes <= body.length; off += windowBytes) {
        final win = Uint8List.sublistView(body, off, off + windowBytes);
        final winErr = _evaluate64kWindow(
          win,
          prevSeam,
          checkOffset0Magic: off > 0,
        );
        if (winErr != null) {
          return S3MockZkInspectionResult.rejected(winErr);
        }
        prevSeam = Uint8List.fromList(
          Uint8List.sublistView(win, win.length - seamLen, win.length),
        );
      }
    } else if (body.length >= 64) {
      if (_hasZeroByteRun(body, 32) ||
          _hasIdenticalByteRun(body, 48) ||
          _hasLongAsciiProseRun(body, 64)) {
        return S3MockZkInspectionResult.rejected(
          'Low-entropy run or ASCII prose detected in payload',
        );
      }
    }

    // 6. Trailing 64 KiB EOF ring check (always runs, including exact 64 KiB / 256 KiB multiples).
    final tailStart = body.length > tailRingBytes
        ? body.length - tailRingBytes
        : 0;
    final tailSlice = Uint8List.sublistView(body, tailStart, body.length);
    final remLen = body.length % windowBytes;
    if (body.length >= windowBytes && remLen > 0) {
      final tailWinErr = _evaluate64kWindow(
        tailSlice,
        Uint8List(0),
        checkOffset0Magic: false,
      );
      if (tailWinErr != null) {
        return S3MockZkInspectionResult.rejected(tailWinErr);
      }
      final remTail = Uint8List.sublistView(
        body,
        body.length - remLen,
        body.length,
      );
      if (_containsInteriorMagic(remTail, prevSeam)) {
        return S3MockZkInspectionResult.rejected(
          'Unaligned plaintext magic signature detected in EOF remainder',
        );
      }
      if (_hasLongAsciiProseRun(remTail, 64)) {
        return S3MockZkInspectionResult.rejected(
          'Plaintext ASCII prose run detected in EOF remainder',
        );
      }
    }
    final tailErr = _validateTailSample(
      tailSlice,
      body.length,
      remLen,
      isS3nV3: isS3nV3,
    );
    if (tailErr != null) {
      return S3MockZkInspectionResult.rejected(tailErr);
    }

    // 7. Whole-stream entropy check when stream exceeds HEAD_INSPECTION_BYTES.
    if (body.length > headInspectionBytes) {
      final wholeEntropy = _shannonEntropy(body);
      if (wholeEntropy < baseEntropyThreshold) {
        return S3MockZkInspectionResult.rejected(
          'Whole-stream entropy ${wholeEntropy.toStringAsFixed(3)} below $baseEntropyThreshold',
        );
      }
    }

    return S3MockZkInspectionResult.accepted;
  }

  static String? _evaluate64kWindow(
    Uint8List win,
    Uint8List prevSeam, {
    required bool checkOffset0Magic,
  }) {
    if (checkOffset0Magic) {
      final offsetMagic = _matchesLeadingMagic(win);
      if (offsetMagic != null) {
        return 'Unencrypted plaintext format detected inside interior window: $offsetMagic';
      }
    }
    if (_containsInteriorMagic(win, prevSeam)) {
      return 'Unaligned plaintext magic signature detected inside 64 KiB window';
    }
    if (_hasZeroByteRun(win, 32)) {
      return 'Zero-byte run detected inside 64 KiB window';
    }
    if (_hasIdenticalByteRun(win, 48)) {
      return 'Repeated identical-byte run detected inside 64 KiB window';
    }
    if (_hasLongAsciiProseRun(win, 64)) {
      return 'Plaintext ASCII prose run detected inside 64 KiB window';
    }

    final counts = Uint32List(256);
    for (var i = 0; i < win.length; i++) {
      counts[win[i]]++;
    }
    var unique = 0;
    final expected = win.length / 256.0;
    var chiSquare = 0.0;
    var entropy = 0.0;
    for (var b = 0; b < 256; b++) {
      final c = counts[b];
      if (c > 0) {
        unique++;
        final p = c / win.length;
        entropy -= p * (math.log(p) / math.ln2);
      }
      final diff = c - expected;
      chiSquare += (diff * diff) / expected;
    }
    if (entropy < baseEntropyThreshold) {
      return 'Interior 64 KiB window entropy ${entropy.toStringAsFixed(3)} below $baseEntropyThreshold';
    }
    if (unique < minWindowUniqueBytes) {
      return 'Interior 64 KiB window unique byte count $unique below $minWindowUniqueBytes';
    }
    if (chiSquare > maxWindowChiSquare) {
      return 'Interior 64 KiB window chi-square ${chiSquare.toStringAsFixed(1)} exceeds $maxWindowChiSquare';
    }
    return null;
  }

  static String? _validateTailSample(
    Uint8List tail,
    int totalLen,
    int remLen, {
    required bool isS3nV3,
  }) {
    final sample4kStart = tail.length > 4096 ? tail.length - 4096 : 0;
    final sample4k = Uint8List.sublistView(tail, sample4kStart, tail.length);

    if (sample4k.length >= 512) {
      if (_hasZeroByteRun(sample4k, 32) ||
          _hasIdenticalByteRun(sample4k, 32) ||
          _hasLongAsciiProseRun(sample4k, 64)) {
        return 'Unencrypted or low-entropy pattern in trailing 4 KiB EOF window';
      }
      final ent4k = _shannonEntropy(sample4k);
      final thresh4k = effectiveEntropyThresholdWithCap(
        sample4k.length,
        tailMinEntropyThreshold,
      );
      if (ent4k < thresh4k) {
        return 'Trailing 4 KiB entropy ${ent4k.toStringAsFixed(3)} below $thresh4k';
      }
      final sample512 = Uint8List.sublistView(
        sample4k,
        sample4k.length - 512,
        sample4k.length,
      );
      if (_hasZeroByteRun(sample512, 32) ||
          _hasIdenticalByteRun(sample512, 32) ||
          _hasLongAsciiProseRun(sample512, 48)) {
        return 'Unencrypted or low-entropy pattern in trailing 512 B EOF window';
      }
      final ent512 = _shannonEntropy(sample512);
      final thresh512 = effectiveEntropyThresholdWithCap(
        512,
        tailMinEntropyThreshold,
      );
      if (ent512 < thresh512) {
        return 'Trailing 512 B entropy ${ent512.toStringAsFixed(3)} below $thresh512';
      }
    } else if (sample4k.length >= 32) {
      if (_isAllPrintableAscii(sample4k) ||
          _hasIdenticalByteRun(sample4k, 32) ||
          _hasZeroByteRun(sample4k, 32)) {
        return 'Unencrypted trailing EOF remainder detected';
      }
      if (sample4k.length >= 48 && _hasLongAsciiProseRun(sample4k, 48)) {
        return 'Plaintext ASCII prose run in trailing EOF remainder';
      }
      if (sample4k.length >= 64) {
        final ent = _shannonEntropy(sample4k);
        final thresh = effectiveEntropyThresholdWithCap(
          sample4k.length,
          tailMinEntropyThreshold,
        );
        if (ent < thresh) {
          return 'Trailing EOF remainder entropy ${ent.toStringAsFixed(3)} below $thresh';
        }
      }
    }

    if (totalLen >= windowBytes && remLen >= 32) {
      final checkLen = math.min(remLen, tail.length);
      final remTail = Uint8List.sublistView(
        tail,
        tail.length - checkLen,
        tail.length,
      );
      if (_isAllPrintableAscii(remTail) ||
          _hasZeroByteRun(remTail, 32) ||
          _hasIdenticalByteRun(remTail, 32)) {
        return 'Unencrypted remainder after last 64 KiB window';
      }
      if (remTail.length >= 64) {
        final ent = _shannonEntropy(remTail);
        final thresh = effectiveEntropyThresholdWithCap(
          remTail.length,
          tailMinEntropyThreshold,
        );
        if (ent < thresh) {
          return 'Remainder window entropy ${ent.toStringAsFixed(3)} below $thresh';
        }
      }
      if (remTail.length >= 256 && !isS3nV3) {
        final unique = _countUniqueBytes(remTail);
        final minUnique = remTail.length >= 4096 ? 200 : 100;
        if (unique < minUnique) {
          return 'Low unique byte count ($unique) in EOF remainder';
        }
      }
    }
    return null;
  }

  /// Size-scaled Shannon entropy threshold matching `s3nomi_inspection`.
  static double effectiveEntropyThreshold(int evalLen) =>
      effectiveEntropyThresholdWithCap(evalLen, baseEntropyThreshold);

  static double effectiveEntropyThresholdWithCap(int evalLen, double cap) {
    if (evalLen < 10) return cap;
    if (evalLen < 256) {
      final scaled = (math.log(evalLen) / math.ln2) * 0.82;
      return scaled < cap ? scaled : cap;
    }
    if (evalLen < 512) return math.min(cap, 6.6);
    if (evalLen < 1024) return math.min(cap, 7.1);
    if (evalLen < 2048) return math.min(cap, 7.5);
    if (evalLen < 4096) return math.min(cap, 7.75);
    if (evalLen < 8192) return math.min(cap, 7.85);
    return cap;
  }

  static String? _matchesLeadingMagic(Uint8List bytes) {
    for (final p in _leadingAsciiMagics) {
      if (_startsWithAscii(bytes, p)) return p;
    }
    for (final p in _leadingBinaryMagics) {
      if (_startsWithBytes(bytes, p)) return 'binary-magic';
    }
    return null;
  }

  static bool _containsInteriorMagic(Uint8List win, Uint8List prevSeam) {
    for (final needle in _interiorUnalignedMagics) {
      if (_indexOfBytes(win, needle) >= 0) return true;
      if (prevSeam.isNotEmpty && needle.length > 1) {
        final headCount = math.min(win.length, needle.length - 1);
        final bridge = Uint8List(prevSeam.length + headCount);
        bridge.setRange(0, prevSeam.length, prevSeam);
        bridge.setRange(prevSeam.length, bridge.length, win, 0);
        if (_indexOfBytes(bridge, needle) >= 0) return true;
      }
    }
    return false;
  }

  static int _indexOfBytes(Uint8List haystack, List<int> needle) {
    if (needle.isEmpty || needle.length > haystack.length) return -1;
    final first = needle[0];
    final limit = haystack.length - needle.length;
    for (var i = 0; i <= limit; i++) {
      if (haystack[i] != first) continue;
      var matched = true;
      for (var j = 1; j < needle.length; j++) {
        if (haystack[i + j] != needle[j]) {
          matched = false;
          break;
        }
      }
      if (matched) return i;
    }
    return -1;
  }

  static bool _startsWithAscii(Uint8List bytes, String prefix) {
    if (bytes.length < prefix.length) return false;
    for (var i = 0; i < prefix.length; i++) {
      if (bytes[i] != prefix.codeUnitAt(i)) return false;
    }
    return true;
  }

  static bool _startsWithBytes(Uint8List bytes, List<int> prefix) {
    if (bytes.length < prefix.length) return false;
    for (var i = 0; i < prefix.length; i++) {
      if (bytes[i] != prefix[i]) return false;
    }
    return true;
  }

  static bool _isAllPrintableAscii(Uint8List bytes) {
    for (var i = 0; i < bytes.length; i++) {
      final b = bytes[i];
      if (!((b >= 0x20 && b <= 0x7E) || b == 0x09 || b == 0x0A || b == 0x0D)) {
        return false;
      }
    }
    return true;
  }

  static bool _hasWhatwgBinaryBytes(Uint8List bytes) {
    for (var i = 0; i < bytes.length; i++) {
      final b = bytes[i];
      if (b <= 0x08 ||
          b == 0x0B ||
          (b >= 0x0E && b <= 0x1A) ||
          (b >= 0x1C && b <= 0x1F)) {
        return true;
      }
    }
    return false;
  }

  static bool _hasZeroByteRun(Uint8List bytes, int minRun) {
    var run = 0;
    for (var i = 0; i < bytes.length; i++) {
      if (bytes[i] == 0) {
        run++;
        if (run >= minRun) return true;
      } else {
        run = 0;
      }
    }
    return false;
  }

  static bool _hasIdenticalByteRun(Uint8List bytes, int minRun) {
    if (bytes.isEmpty) return false;
    var run = 1;
    var prev = bytes[0];
    for (var i = 1; i < bytes.length; i++) {
      final b = bytes[i];
      if (b == prev) {
        run++;
        if (run >= minRun) return true;
      } else {
        prev = b;
        run = 1;
      }
    }
    return false;
  }

  static bool _hasLongAsciiProseRun(Uint8List bytes, int minRun) {
    var run = 0;
    for (var i = 0; i < bytes.length; i++) {
      final b = bytes[i];
      if ((b >= 0x20 && b <= 0x7E) || b == 0x09 || b == 0x0A || b == 0x0D) {
        run++;
        if (run >= minRun) return true;
      } else {
        run = 0;
      }
    }
    return false;
  }

  static int _countUniqueBytes(Uint8List bytes) {
    final seen = Uint8List(256);
    var count = 0;
    for (var i = 0; i < bytes.length; i++) {
      final b = bytes[i];
      if (seen[b] == 0) {
        seen[b] = 1;
        count++;
      }
    }
    return count;
  }

  static double _shannonEntropy(Uint8List bytes) {
    if (bytes.isEmpty) return 0.0;
    final counts = Uint32List(256);
    for (var i = 0; i < bytes.length; i++) {
      counts[bytes[i]]++;
    }
    var entropy = 0.0;
    final invLen = 1.0 / bytes.length;
    for (var b = 0; b < 256; b++) {
      final c = counts[b];
      if (c > 0) {
        final p = c * invLen;
        entropy -= p * (math.log(p) / math.ln2);
      }
    }
    return entropy;
  }
}
