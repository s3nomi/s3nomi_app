import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

/// Pure-Dart cryptographic helpers matching `s3nomi` server and `s3nomi_app` Rust
/// wire formats for:
/// - BLAKE3 full tree hashing, `derive_key`, and arbitrary-length XOF output.
/// - Keccak-f[1600] (`SHA3-256`, `SHA3-512`, `SHAKE-128`, `SHAKE-256`).
/// - FIPS 203 `ML-KEM-768` key validation, deterministic `keygenFromSeed`,
///   `encaps`, and `decaps`.
/// - RFC 7748 `X25519` Montgomery ladder and non-low-order key validation.
/// - RFC 8439 `ChaCha20-Poly1305` AEAD.
/// - Hybrid-PQ `s3dm1:` tenant `DataMap` keypair derivation, sealing, and opening.
/// - Content-addressed `self_encryption` chunking (with valid RFC 7932 Brotli
///   uncompressed framing) for `GET /_s3nomi/chunks/{xorname_hex}`.
abstract final class S3MockDatamapCrypto {
  static const String sealDomain = 's3nomi-tenant-datamap-seal-v1';
  static const String sealedPrefix = 's3dm1:';
  static const String sealedUriPrefix = 'autonomi-sealed://';

  static const String x25519KdfCtxV1 = 's3nomi-v3-tenant-datamap-x25519-sk-v1';
  static const String mlkemDKdfCtxV1 = 's3nomi-v3-tenant-datamap-mlkem768-d-v1';
  static const String mlkemZKdfCtxV1 = 's3nomi-v3-tenant-datamap-mlkem768-z-v1';

  static const int x25519KeyLen = 32;
  static const int mlkemEkLen = 1184;
  static const int mlkemDkLen = 2400;
  static const int mlkemCtLen = 1088;
  static const int pubkeyBytes = x25519KeyLen + mlkemEkLen; // 1216
  static const int sealedOverheadBytes = x25519KeyLen + mlkemCtLen + 16; // 1136
  static const int maxJsonBytes = 65536;
  static const int minSealedBytes = sealedOverheadBytes + 2;
  static const int maxSealedBytes = sealedOverheadBytes + maxJsonBytes;

  static final math.Random _csprng = math.Random.secure();

  // ---------------------------------------------------------------------------
  // Canonical unpadded RFC 4648 base64url
  // ---------------------------------------------------------------------------

  static const String _b64UrlAlphabet =
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

  static final List<int> _b64UrlDecodeTable = () {
    final t = List<int>.filled(128, -1);
    for (var i = 0; i < _b64UrlAlphabet.length; i++) {
      t[_b64UrlAlphabet.codeUnitAt(i)] = i;
    }
    return t;
  }();

  static String encodeBase64UrlNoPad(Uint8List bytes) {
    final out = StringBuffer();
    var i = 0;
    while (i + 3 <= bytes.length) {
      final n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out.write(_b64UrlAlphabet[(n >> 18) & 0x3F]);
      out.write(_b64UrlAlphabet[(n >> 12) & 0x3F]);
      out.write(_b64UrlAlphabet[(n >> 6) & 0x3F]);
      out.write(_b64UrlAlphabet[n & 0x3F]);
      i += 3;
    }
    final rem = bytes.length - i;
    if (rem == 1) {
      final n = bytes[i] << 16;
      out.write(_b64UrlAlphabet[(n >> 18) & 0x3F]);
      out.write(_b64UrlAlphabet[(n >> 12) & 0x3F]);
    } else if (rem == 2) {
      final n = (bytes[i] << 16) | (bytes[i + 1] << 8);
      out.write(_b64UrlAlphabet[(n >> 18) & 0x3F]);
      out.write(_b64UrlAlphabet[(n >> 12) & 0x3F]);
      out.write(_b64UrlAlphabet[(n >> 6) & 0x3F]);
    }
    return out.toString();
  }

  /// Strict canonical unpadded base64url decoder rejecting padding, whitespace,
  /// invalid symbols, impossible lengths, and non-zero unused trailing bits.
  static Uint8List? decodeBase64UrlNoPad(String input, {int? maxBytes}) {
    if (input.isEmpty) return Uint8List(0);
    final rem = input.length % 4;
    if (rem == 1) return null;
    final outLen = (input.length * 3) ~/ 4;
    if (maxBytes != null && outLen > maxBytes) return null;

    int lookup(int idx) {
      final cu = input.codeUnitAt(idx);
      if (cu >= 128) return -1;
      return _b64UrlDecodeTable[cu];
    }

    final out = Uint8List(outLen);
    var oi = 0;
    var i = 0;
    while (i + 4 <= input.length) {
      final a = lookup(i);
      final b = lookup(i + 1);
      final c = lookup(i + 2);
      final d = lookup(i + 3);
      if ((a | b | c | d) < 0) return null;
      final n = (a << 18) | (b << 12) | (c << 6) | d;
      out[oi++] = (n >> 16) & 0xFF;
      out[oi++] = (n >> 8) & 0xFF;
      out[oi++] = n & 0xFF;
      i += 4;
    }
    if (rem == 2) {
      final a = lookup(i);
      final b = lookup(i + 1);
      if ((a | b) < 0) return null;
      if ((b & 0x0F) != 0) return null; // Non-zero trailing bits
      out[oi++] = ((a << 2) | (b >> 4)) & 0xFF;
    } else if (rem == 3) {
      final a = lookup(i);
      final b = lookup(i + 1);
      final c = lookup(i + 2);
      if ((a | b | c) < 0) return null;
      if ((c & 0x03) != 0) return null; // Non-zero trailing bits
      final n = (a << 18) | (b << 12) | (c << 6);
      out[oi++] = (n >> 16) & 0xFF;
      out[oi++] = (n >> 8) & 0xFF;
    }
    return out;
  }

  static bool constantTimeEquals(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  static bool _isAllZero(List<int> bytes) {
    var acc = 0;
    for (var i = 0; i < bytes.length; i++) {
      acc |= bytes[i];
    }
    return acc == 0;
  }

  static String bytesToHex(List<int> bytes) {
    const digits = '0123456789abcdef';
    final sb = StringBuffer();
    for (var i = 0; i < bytes.length; i++) {
      final b = bytes[i];
      sb.write(digits[(b >> 4) & 0x0F]);
      sb.write(digits[b & 0x0F]);
    }
    return sb.toString();
  }

  static Uint8List randomBytes(int len) {
    final out = Uint8List(len);
    for (var i = 0; i < len; i++) {
      out[i] = _csprng.nextInt(256);
    }
    return out;
  }

  // ---------------------------------------------------------------------------
  // Full BLAKE3 (arbitrary-length hashing, derive_key, XOF)
  // ---------------------------------------------------------------------------

  static final Uint32List _b3Iv = Uint32List.fromList(<int>[
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
  ]);

  static const List<int> _b3MsgPerm = <int>[
    2,
    6,
    3,
    10,
    7,
    0,
    4,
    13,
    1,
    11,
    12,
    5,
    9,
    14,
    15,
    8,
  ];

  static const int _b3ChunkStart = 1;
  static const int _b3ChunkEnd = 2;
  static const int _b3Parent = 4;
  static const int _b3Root = 8;
  static const int _b3DeriveKeyContext = 32;
  static const int _b3DeriveKeyMaterial = 64;

  static int _rotr32(int x, int n) =>
      ((x >>> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF;

  static void _b3G(Uint32List s, int a, int b, int c, int d, int mx, int my) {
    s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF;
    s[d] = _rotr32(s[d] ^ s[a], 16);
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF;
    s[b] = _rotr32(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF;
    s[d] = _rotr32(s[d] ^ s[a], 8);
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF;
    s[b] = _rotr32(s[b] ^ s[c], 7);
  }

  static Uint32List _b3Compress(
    Uint32List cv,
    Uint32List blockWords,
    int counter,
    int blockLen,
    int flags,
  ) {
    final s = Uint32List(16);
    for (var i = 0; i < 8; i++) {
      s[i] = cv[i];
      s[8 + i] = _b3Iv[i];
    }
    s[12] = counter & 0xFFFFFFFF;
    s[13] = (counter ~/ 0x100000000) & 0xFFFFFFFF;
    s[14] = blockLen & 0xFFFFFFFF;
    s[15] = flags & 0xFFFFFFFF;

    var msg = Uint32List.fromList(blockWords);
    for (var r = 0; r < 7; r++) {
      _b3G(s, 0, 4, 8, 12, msg[0], msg[1]);
      _b3G(s, 1, 5, 9, 13, msg[2], msg[3]);
      _b3G(s, 2, 6, 10, 14, msg[4], msg[5]);
      _b3G(s, 3, 7, 11, 15, msg[6], msg[7]);
      _b3G(s, 0, 5, 10, 15, msg[8], msg[9]);
      _b3G(s, 1, 6, 11, 12, msg[10], msg[11]);
      _b3G(s, 2, 7, 8, 13, msg[12], msg[13]);
      _b3G(s, 3, 4, 9, 14, msg[14], msg[15]);
      if (r < 6) {
        final perm = Uint32List(16);
        for (var i = 0; i < 16; i++) {
          perm[i] = msg[_b3MsgPerm[i]];
        }
        msg = perm;
      }
    }
    for (var i = 0; i < 8; i++) {
      s[i] ^= s[i + 8];
      s[i + 8] ^= cv[i];
    }
    return s;
  }

  static Uint32List _b3BlockWords(List<int> input, int start, int length) {
    final m = Uint32List(16);
    for (var i = 0; i < length; i++) {
      m[i >> 2] |= (input[start + i] & 0xFF) << ((i & 3) << 3);
    }
    return m;
  }

  static Uint32List _b3ParentCv(
    Uint32List left,
    Uint32List right,
    Uint32List key,
    int flags,
  ) {
    final m = Uint32List(16);
    for (var i = 0; i < 8; i++) {
      m[i] = left[i];
      m[8 + i] = right[i];
    }
    final out = _b3Compress(key, m, 0, 64, _b3Parent | flags);
    return Uint32List.fromList(out.sublist(0, 8));
  }

  static Uint8List _b3HashInternal(
    List<int> input,
    Uint32List key,
    int baseFlags,
    int outputLength,
  ) {
    final totalChunks = input.isEmpty ? 1 : (input.length + 1023) ~/ 1024;
    final cvStack = <Uint32List>[];

    Uint32List? rootCv;
    Uint32List? rootBlock;
    var rootBlockLen = 0;
    var rootFlags = 0;

    for (var chunkIdx = 0; chunkIdx < totalChunks; chunkIdx++) {
      final chunkStart = chunkIdx * 1024;
      final chunkLen = input.isEmpty
          ? 0
          : math.min(1024, input.length - chunkStart);
      final blockCount = chunkLen == 0 ? 1 : (chunkLen + 63) ~/ 64;
      var cv = Uint32List.fromList(key);
      for (var b = 0; b < blockCount; b++) {
        final bStart = chunkStart + b * 64;
        final bLen = chunkLen == 0 ? 0 : math.min(64, chunkLen - b * 64);
        final m = _b3BlockWords(input, bStart, bLen);
        var flags = baseFlags;
        if (b == 0) flags |= _b3ChunkStart;
        if (b == blockCount - 1) flags |= _b3ChunkEnd;
        if (totalChunks == 1 && b == blockCount - 1) {
          rootCv = cv;
          rootBlock = m;
          rootBlockLen = bLen;
          rootFlags = flags | _b3Root;
          break;
        }
        final full = _b3Compress(cv, m, chunkIdx, bLen, flags);
        cv = Uint32List.fromList(full.sublist(0, 8));
      }
      if (totalChunks == 1) break;

      var newCv = cv;
      var total = chunkIdx + 1;
      if (chunkIdx < totalChunks - 1) {
        while ((total & 1) == 0) {
          final left = cvStack.removeLast();
          newCv = _b3ParentCv(left, newCv, key, baseFlags);
          total >>= 1;
        }
        cvStack.add(newCv);
      } else {
        while (cvStack.length > 1) {
          final left = cvStack.removeLast();
          newCv = _b3ParentCv(left, newCv, key, baseFlags);
        }
        final left = cvStack.removeLast();
        final m = Uint32List(16);
        for (var i = 0; i < 8; i++) {
          m[i] = left[i];
          m[8 + i] = newCv[i];
        }
        rootCv = key;
        rootBlock = m;
        rootBlockLen = 64;
        rootFlags = baseFlags | _b3Parent | _b3Root;
      }
    }

    final out = Uint8List(outputLength);
    var offset = 0;
    var blockCounter = 0;
    while (offset < outputLength) {
      final words = _b3Compress(
        rootCv!,
        rootBlock!,
        blockCounter,
        rootBlockLen,
        rootFlags,
      );
      for (var i = 0; i < 16 && offset < outputLength; i++) {
        final w = words[i];
        if (offset < outputLength) out[offset++] = w & 0xFF;
        if (offset < outputLength) out[offset++] = (w >>> 8) & 0xFF;
        if (offset < outputLength) out[offset++] = (w >>> 16) & 0xFF;
        if (offset < outputLength) out[offset++] = (w >>> 24) & 0xFF;
      }
      blockCounter++;
    }
    return out;
  }

  static Uint8List blake3Hash(List<int> input, {int outputLength = 32}) =>
      _b3HashInternal(input, _b3Iv, 0, outputLength);

  static String blake3Hex(List<int> input) => bytesToHex(blake3Hash(input));

  static Uint8List blake3DeriveKey(
    String context,
    List<int> keyMaterial, {
    int outputLength = 32,
  }) {
    final ctxBytes = utf8.encode(context);
    final ctxKeyBytes = _b3HashInternal(
      ctxBytes,
      _b3Iv,
      _b3DeriveKeyContext,
      32,
    );
    final ctxKey = Uint32List(8);
    for (var i = 0; i < 8; i++) {
      ctxKey[i] =
          ctxKeyBytes[i * 4] |
          (ctxKeyBytes[i * 4 + 1] << 8) |
          (ctxKeyBytes[i * 4 + 2] << 16) |
          (ctxKeyBytes[i * 4 + 3] << 24);
    }
    return _b3HashInternal(
      keyMaterial,
      ctxKey,
      _b3DeriveKeyMaterial,
      outputLength,
    );
  }

  // ---------------------------------------------------------------------------
  // Keccak-f[1600] (SHA3-256, SHA3-512, SHAKE-128, SHAKE-256)
  // ---------------------------------------------------------------------------

  static final BigInt _u64Mask = (BigInt.one << 64) - BigInt.one;

  static final List<BigInt> _keccakRc = <BigInt>[
    BigInt.parse('0000000000000001', radix: 16),
    BigInt.parse('0000000000008082', radix: 16),
    BigInt.parse('800000000000808a', radix: 16),
    BigInt.parse('8000000080008000', radix: 16),
    BigInt.parse('000000000000808b', radix: 16),
    BigInt.parse('0000000080000001', radix: 16),
    BigInt.parse('8000000080008081', radix: 16),
    BigInt.parse('8000000000008009', radix: 16),
    BigInt.parse('000000000000008a', radix: 16),
    BigInt.parse('0000000000000088', radix: 16),
    BigInt.parse('0000000080008009', radix: 16),
    BigInt.parse('000000008000000a', radix: 16),
    BigInt.parse('000000008000808b', radix: 16),
    BigInt.parse('800000000000008b', radix: 16),
    BigInt.parse('8000000000008089', radix: 16),
    BigInt.parse('8000000000008003', radix: 16),
    BigInt.parse('8000000000008002', radix: 16),
    BigInt.parse('8000000000000080', radix: 16),
    BigInt.parse('000000000000800a', radix: 16),
    BigInt.parse('800000008000000a', radix: 16),
    BigInt.parse('8000000080008081', radix: 16),
    BigInt.parse('8000000000008080', radix: 16),
    BigInt.parse('0000000080000001', radix: 16),
    BigInt.parse('8000000080008008', radix: 16),
  ];

  static const List<int> _keccakRotc = <int>[
    1,
    3,
    6,
    10,
    15,
    21,
    28,
    36,
    45,
    55,
    2,
    14,
    27,
    41,
    56,
    8,
    25,
    43,
    62,
    18,
    39,
    61,
    20,
    44,
  ];

  static const List<int> _keccakPiln = <int>[
    10,
    7,
    11,
    17,
    18,
    3,
    5,
    16,
    8,
    21,
    24,
    4,
    15,
    23,
    19,
    13,
    12,
    2,
    20,
    14,
    22,
    9,
    6,
    1,
  ];

  static BigInt _rotl64(BigInt x, int n) =>
      n == 0 ? x : (((x << n) | (x >> (64 - n))) & _u64Mask);

  static void _keccakF1600(List<BigInt> st) {
    final bc = List<BigInt>.filled(5, BigInt.zero);
    for (var round = 0; round < 24; round++) {
      for (var i = 0; i < 5; i++) {
        bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
      }
      for (var i = 0; i < 5; i++) {
        final t = bc[(i + 4) % 5] ^ _rotl64(bc[(i + 1) % 5], 1);
        for (var j = 0; j < 25; j += 5) {
          st[j + i] = (st[j + i] ^ t) & _u64Mask;
        }
      }
      var t = st[1];
      for (var i = 0; i < 24; i++) {
        final j = _keccakPiln[i];
        bc[0] = st[j];
        st[j] = _rotl64(t, _keccakRotc[i]);
        t = bc[0];
      }
      for (var j = 0; j < 25; j += 5) {
        for (var i = 0; i < 5; i++) {
          bc[i] = st[j + i];
        }
        for (var i = 0; i < 5; i++) {
          st[j + i] =
              (bc[i] ^ ((~bc[(i + 1) % 5] & _u64Mask) & bc[(i + 2) % 5])) &
              _u64Mask;
        }
      }
      st[0] = (st[0] ^ _keccakRc[round]) & _u64Mask;
    }
  }

  static Uint8List _keccakSponge({
    required List<int> input,
    required int rateBytes,
    required int domainByte,
    required int outputLength,
  }) {
    final st = List<BigInt>.filled(25, BigInt.zero);
    var offset = 0;
    while (offset + rateBytes <= input.length) {
      for (var i = 0; i < rateBytes; i += 8) {
        var lane = BigInt.zero;
        for (var b = 0; b < 8; b++) {
          lane |= BigInt.from(input[offset + i + b] & 0xFF) << (b * 8);
        }
        st[i >> 3] ^= lane;
      }
      _keccakF1600(st);
      offset += rateBytes;
    }
    final pad = Uint8List(rateBytes);
    final rem = input.length - offset;
    for (var i = 0; i < rem; i++) {
      pad[i] = input[offset + i] & 0xFF;
    }
    pad[rem] ^= domainByte;
    pad[rateBytes - 1] ^= 0x80;
    for (var i = 0; i < rateBytes; i += 8) {
      var lane = BigInt.zero;
      for (var b = 0; b < 8; b++) {
        lane |= BigInt.from(pad[i + b]) << (b * 8);
      }
      st[i >> 3] ^= lane;
    }
    _keccakF1600(st);

    final out = Uint8List(outputLength);
    var oi = 0;
    while (oi < outputLength) {
      for (var i = 0; i < rateBytes && oi < outputLength; i++) {
        final lane = st[i >> 3];
        final shift = (i & 7) * 8;
        out[oi++] = ((lane >> shift) & BigInt.from(0xFF)).toInt();
      }
      if (oi < outputLength) _keccakF1600(st);
    }
    return out;
  }

  static Uint8List sha3_256(List<int> input) => _keccakSponge(
    input: input,
    rateBytes: 136,
    domainByte: 0x06,
    outputLength: 32,
  );

  static Uint8List sha3_512(List<int> input) => _keccakSponge(
    input: input,
    rateBytes: 72,
    domainByte: 0x06,
    outputLength: 64,
  );

  static Uint8List shake128(List<int> input, int outputLength) => _keccakSponge(
    input: input,
    rateBytes: 168,
    domainByte: 0x1F,
    outputLength: outputLength,
  );

  static Uint8List shake256(List<int> input, int outputLength) => _keccakSponge(
    input: input,
    rateBytes: 136,
    domainByte: 0x1F,
    outputLength: outputLength,
  );

  // ---------------------------------------------------------------------------
  // RFC 7748 X25519
  // ---------------------------------------------------------------------------

  static final BigInt _x25519P = (BigInt.one << 255) - BigInt.from(19);
  static final BigInt _x25519A24 = BigInt.from(121665);
  static final Uint8List _x25519Basepoint = Uint8List(32)..[0] = 9;

  // Canonical low-order Curve25519 u-coordinates (MSB masked to 0), matching
  // `rust/src/claim_pairing/relay.rs`.
  static final List<List<int>> _lowOrderX25519Points = <List<int>>[
    List<int>.filled(32, 0),
    <int>[1, ...List<int>.filled(31, 0)],
    <int>[
      0xE0,
      0xEB,
      0x7A,
      0x7C,
      0x3B,
      0x41,
      0xB8,
      0xAE,
      0x16,
      0x56,
      0xE3,
      0xFA,
      0xF1,
      0x9F,
      0xC4,
      0x6A,
      0xDA,
      0x09,
      0x8D,
      0xEB,
      0x9C,
      0x32,
      0xB1,
      0xFD,
      0x86,
      0x62,
      0x05,
      0x16,
      0x5F,
      0x49,
      0xB8,
      0x00,
    ],
    <int>[
      0x5F,
      0x9C,
      0x95,
      0xBC,
      0xA3,
      0x50,
      0x8C,
      0x24,
      0xB1,
      0xD0,
      0xB1,
      0x55,
      0x9C,
      0x83,
      0xEF,
      0x5B,
      0x04,
      0x44,
      0x5C,
      0xC4,
      0x58,
      0x1C,
      0x8E,
      0x86,
      0xD8,
      0x22,
      0x4E,
      0xDD,
      0xD0,
      0x9F,
      0x11,
      0x57,
    ],
    <int>[0xEC, ...List<int>.filled(30, 0xFF), 0x7F],
    <int>[0xED, ...List<int>.filled(30, 0xFF), 0x7F],
    <int>[0xEE, ...List<int>.filled(30, 0xFF), 0x7F],
    <int>[
      0xCD,
      0xEB,
      0x7A,
      0x7C,
      0x3B,
      0x41,
      0xB8,
      0xAE,
      0x16,
      0x56,
      0xE3,
      0xFA,
      0xF1,
      0x9F,
      0xC4,
      0x6A,
      0xDA,
      0x09,
      0x8D,
      0xEB,
      0x9C,
      0x32,
      0xB1,
      0xFD,
      0x86,
      0x62,
      0x05,
      0x16,
      0x5F,
      0x49,
      0xB8,
      0x00,
    ],
    <int>[
      0x4C,
      0x9C,
      0x95,
      0xBC,
      0xA3,
      0x50,
      0x8C,
      0x24,
      0xB1,
      0xD0,
      0xB1,
      0x55,
      0x9C,
      0x83,
      0xEF,
      0x5B,
      0x04,
      0x44,
      0x5C,
      0xC4,
      0x58,
      0x1C,
      0x8E,
      0x86,
      0xD8,
      0x22,
      0x4E,
      0xDD,
      0xD0,
      0x9F,
      0x11,
      0x57,
    ],
    <int>[0xD9, ...List<int>.filled(30, 0xFF), 0x7F],
    <int>[0xDA, ...List<int>.filled(30, 0xFF), 0x7F],
    <int>[0xDB, ...List<int>.filled(30, 0xFF), 0x7F],
  ];

  static BigInt _decodeLeBigInt(Uint8List bytes, {bool maskTopBit = false}) {
    var acc = BigInt.zero;
    for (var i = bytes.length - 1; i >= 0; i--) {
      var b = bytes[i];
      if (maskTopBit && i == bytes.length - 1) b &= 0x7F;
      acc = (acc << 8) | BigInt.from(b);
    }
    return acc;
  }

  static Uint8List _encodeLeBigInt32(BigInt value) {
    final out = Uint8List(32);
    var v = value;
    final mask = BigInt.from(0xFF);
    for (var i = 0; i < 32; i++) {
      out[i] = (v & mask).toInt();
      v >>= 8;
    }
    return out;
  }

  static BigInt _feMod(BigInt x) {
    final r = x % _x25519P;
    return r.isNegative ? r + _x25519P : r;
  }

  static Uint8List x25519(Uint8List scalarBytes, Uint8List uBytes) {
    final clamped = Uint8List.fromList(scalarBytes);
    try {
      clamped[0] &= 248;
      clamped[31] &= 127;
      clamped[31] |= 64;
      final k = _decodeLeBigInt(clamped);
      final x1 = _feMod(_decodeLeBigInt(uBytes, maskTopBit: true));

      var x2 = BigInt.one;
      var z2 = BigInt.zero;
      var x3 = x1;
      var z3 = BigInt.one;
      var swap = BigInt.zero;

      for (var t = 254; t >= 0; t--) {
        final kt = (k >> t) & BigInt.one;
        swap ^= kt;
        if (swap == BigInt.one) {
          final tx = x2;
          x2 = x3;
          x3 = tx;
          final tz = z2;
          z2 = z3;
          z3 = tz;
        }
        swap = kt;

        final a = _feMod(x2 + z2);
        final aa = _feMod(a * a);
        final b = _feMod(x2 - z2);
        final bb = _feMod(b * b);
        final e = _feMod(aa - bb);
        final c = _feMod(x3 + z3);
        final d = _feMod(x3 - z3);
        final da = _feMod(d * a);
        final cb = _feMod(c * b);
        final sum = _feMod(da + cb);
        final diff = _feMod(da - cb);
        x3 = _feMod(sum * sum);
        z3 = _feMod(x1 * _feMod(diff * diff));
        x2 = _feMod(aa * bb);
        z2 = _feMod(e * _feMod(aa + _feMod(_x25519A24 * e)));
      }
      if (swap == BigInt.one) {
        final tx = x2;
        x2 = x3;
        x3 = tx;
        final tz = z2;
        z2 = z3;
        z3 = tz;
      }
      final inv = z2.modPow(_x25519P - BigInt.two, _x25519P);
      return _encodeLeBigInt32(_feMod(x2 * inv));
    } finally {
      clamped.fillRange(0, clamped.length, 0);
    }
  }

  static bool validateX25519PublicKey(Uint8List pk) {
    if (pk.length != x25519KeyLen) return false;
    if (_isAllZero(pk)) return false;
    final masked = Uint8List.fromList(pk);
    masked[31] &= 0x7F;
    for (final low in _lowOrderX25519Points) {
      if (constantTimeEquals(masked, low)) return false;
    }
    // Additional defense: ensure multiplication by a non-trivial scalar isn't 0.
    final probe = Uint8List(32)..[0] = 0x42;
    return !_isAllZero(x25519(probe, pk));
  }

  // ---------------------------------------------------------------------------
  // FIPS 203 ML-KEM-768
  // ---------------------------------------------------------------------------

  static const int _q = 3329;
  static const int _k = 3;
  static const int _n = 256;

  static int _bitRev7(int x) {
    var r = 0;
    for (var i = 0; i < 7; i++) {
      r = (r << 1) | ((x >> i) & 1);
    }
    return r;
  }

  static int _modPowInt(int base, int exp, int mod) {
    var res = 1;
    var b = base % mod;
    var e = exp;
    while (e > 0) {
      if ((e & 1) == 1) res = (res * b) % mod;
      b = (b * b) % mod;
      e >>= 1;
    }
    return res;
  }

  static final List<int> _zetas = List<int>.generate(
    128,
    (i) => _modPowInt(17, _bitRev7(i), _q),
  );

  static final List<int> _gammas = List<int>.generate(
    128,
    (i) => _modPowInt(17, 2 * _bitRev7(i) + 1, _q),
  );

  static int _modQ(int x) {
    final r = x % _q;
    return r < 0 ? r + _q : r;
  }

  static int _compress(int x, int d) =>
      (((x << d) + 1664) ~/ _q) & ((1 << d) - 1);

  static int _decompress(int y, int d) => ((y * _q) + (1 << (d - 1))) >> d;

  static Uint8List _byteEncode(List<int> coeffs, int d) {
    final out = Uint8List(32 * d);
    var bitPos = 0;
    for (var i = 0; i < _n; i++) {
      var a = coeffs[i];
      for (var j = 0; j < d; j++) {
        if ((a & 1) == 1) {
          out[bitPos >> 3] |= 1 << (bitPos & 7);
        }
        a >>= 1;
        bitPos++;
      }
    }
    return out;
  }

  static List<int> _byteDecode(Uint8List bytes, int offset, int d) {
    final out = List<int>.filled(_n, 0);
    var bitPos = offset * 8;
    for (var i = 0; i < _n; i++) {
      var val = 0;
      for (var j = 0; j < d; j++) {
        final bit = (bytes[bitPos >> 3] >> (bitPos & 7)) & 1;
        val |= bit << j;
        bitPos++;
      }
      out[i] = val;
    }
    return out;
  }

  /// Validates a FIPS 203 ML-KEM-768 encapsulation key (`1,184` bytes,
  /// every 12-bit decoded coefficient strictly `< 3329` per FIPS 203 §7.2).
  static bool validateMlKem768EncapsKey(Uint8List ek) {
    if (ek.length != mlkemEkLen) return false;
    for (var poly = 0; poly < _k; poly++) {
      final coeffs = _byteDecode(ek, poly * 384, 12);
      for (var i = 0; i < _n; i++) {
        if (coeffs[i] >= _q) return false;
      }
    }
    return true;
  }

  static List<int> _ntt(List<int> f) {
    final a = List<int>.from(f);
    var i = 1;
    for (var len = 128; len >= 2; len >>= 1) {
      for (var start = 0; start < _n; start += 2 * len) {
        final zeta = _zetas[i++];
        for (var j = start; j < start + len; j++) {
          final t = (zeta * a[j + len]) % _q;
          a[j + len] = _modQ(a[j] - t);
          a[j] = _modQ(a[j] + t);
        }
      }
    }
    return a;
  }

  static List<int> _invNtt(List<int> f) {
    final a = List<int>.from(f);
    var i = 127;
    for (var len = 2; len <= 128; len <<= 1) {
      for (var start = 0; start < _n; start += 2 * len) {
        final zeta = _zetas[i--];
        for (var j = start; j < start + len; j++) {
          final t = a[j];
          a[j] = _modQ(t + a[j + len]);
          a[j + len] = (zeta * _modQ(a[j + len] - t)) % _q;
        }
      }
    }
    for (var j = 0; j < _n; j++) {
      a[j] = (a[j] * 3303) % _q;
    }
    return a;
  }

  static List<int> _multiplyNtts(List<int> f, List<int> g) {
    final h = List<int>.filled(_n, 0);
    for (var i = 0; i < 128; i++) {
      final a0 = f[2 * i];
      final a1 = f[2 * i + 1];
      final b0 = g[2 * i];
      final b1 = g[2 * i + 1];
      final gamma = _gammas[i];
      h[2 * i] = (a0 * b0 + ((a1 * b1) % _q) * gamma) % _q;
      h[2 * i + 1] = (a0 * b1 + a1 * b0) % _q;
    }
    return h;
  }

  static List<int> _polyAdd(List<int> a, List<int> b) =>
      List<int>.generate(_n, (i) => _modQ(a[i] + b[i]));

  static List<int> _polySub(List<int> a, List<int> b) =>
      List<int>.generate(_n, (i) => _modQ(a[i] - b[i]));

  static List<int> _sampleNtt(Uint8List rho, int jByte, int iByte) {
    final seed = Uint8List(34)
      ..setRange(0, 32, rho)
      ..[32] = jByte
      ..[33] = iByte;
    // 504 bytes = 3 SHAKE-128 blocks; practically always yields 256 coeffs.
    var streamLen = 504;
    while (true) {
      final stream = shake128(seed, streamLen);
      final out = List<int>.filled(_n, 0);
      var oi = 0;
      var si = 0;
      while (oi < _n && si + 2 < stream.length) {
        final d1 = stream[si] + ((stream[si + 1] & 0x0F) << 8);
        final d2 = (stream[si + 1] >> 4) + (stream[si + 2] << 4);
        if (d1 < _q) out[oi++] = d1;
        if (d2 < _q && oi < _n) out[oi++] = d2;
        si += 3;
      }
      if (oi == _n) return out;
      streamLen += 168;
    }
  }

  static List<int> _samplePolyCbd2(Uint8List bytes) {
    final out = List<int>.filled(_n, 0);
    for (var i = 0; i < _n; i++) {
      final bitStart = i * 4;
      int bit(int off) {
        final p = bitStart + off;
        return (bytes[p >> 3] >> (p & 7)) & 1;
      }

      final x = bit(0) + bit(1);
      final y = bit(2) + bit(3);
      out[i] = _modQ(x - y);
    }
    return out;
  }

  static Uint8List _prf2(Uint8List sigma, int counter) {
    final buf = Uint8List(33)
      ..setRange(0, 32, sigma)
      ..[32] = counter;
    return shake256(buf, 128);
  }

  static ({Uint8List ek, Uint8List dk}) mlkem768KeygenFromSeed(
    Uint8List d32,
    Uint8List z32,
  ) {
    final gIn = Uint8List(33)
      ..setRange(0, 32, d32)
      ..[32] = _k;
    final gOut = sha3_512(gIn);
    final rho = Uint8List.fromList(gOut.sublist(0, 32));
    final sigma = Uint8List.fromList(gOut.sublist(32, 64));

    final aHat = List<List<List<int>>>.generate(
      _k,
      (i) => List<List<int>>.generate(_k, (j) => _sampleNtt(rho, j, i)),
    );
    final sHat = List<List<int>>.generate(
      _k,
      (i) => _ntt(_samplePolyCbd2(_prf2(sigma, i))),
    );
    final eHat = List<List<int>>.generate(
      _k,
      (i) => _ntt(_samplePolyCbd2(_prf2(sigma, _k + i))),
    );

    final ek = Uint8List(mlkemEkLen);
    final dkPke = Uint8List(_k * 384);
    for (var i = 0; i < _k; i++) {
      var acc = eHat[i];
      for (var j = 0; j < _k; j++) {
        acc = _polyAdd(acc, _multiplyNtts(aHat[i][j], sHat[j]));
      }
      ek.setRange(i * 384, (i + 1) * 384, _byteEncode(acc, 12));
      dkPke.setRange(i * 384, (i + 1) * 384, _byteEncode(sHat[i], 12));
    }
    ek.setRange(1152, 1184, rho);

    final ekHash = sha3_256(ek);
    final dk = Uint8List(mlkemDkLen)
      ..setRange(0, 1152, dkPke)
      ..setRange(1152, 2336, ek)
      ..setRange(2336, 2368, ekHash)
      ..setRange(2368, 2400, z32);
    return (ek: ek, dk: dk);
  }

  static Uint8List _kpkeEncrypt(Uint8List ek, Uint8List m32, Uint8List r32) {
    final tHat = List<List<int>>.generate(
      _k,
      (i) => _byteDecode(ek, i * 384, 12),
    );
    final rho = Uint8List.fromList(ek.sublist(1152, 1184));
    final yHat = List<List<int>>.generate(
      _k,
      (i) => _ntt(_samplePolyCbd2(_prf2(r32, i))),
    );
    final e1 = List<List<int>>.generate(
      _k,
      (i) => _samplePolyCbd2(_prf2(r32, _k + i)),
    );
    final e2 = _samplePolyCbd2(_prf2(r32, 2 * _k));

    final ct = Uint8List(mlkemCtLen);
    for (var i = 0; i < _k; i++) {
      var acc = List<int>.filled(_n, 0);
      for (var j = 0; j < _k; j++) {
        // Transpose A_hat^T[i][j] = SampleNTT(rho || i || j)
        final aji = _sampleNtt(rho, i, j);
        acc = _polyAdd(acc, _multiplyNtts(aji, yHat[j]));
      }
      final u = _polyAdd(_invNtt(acc), e1[i]);
      final uComp = List<int>.generate(_n, (idx) => _compress(u[idx], 10));
      ct.setRange(i * 320, (i + 1) * 320, _byteEncode(uComp, 10));
    }

    var vAcc = List<int>.filled(_n, 0);
    for (var j = 0; j < _k; j++) {
      vAcc = _polyAdd(vAcc, _multiplyNtts(tHat[j], yHat[j]));
    }
    final mBits = _byteDecode(m32, 0, 1);
    final mu = List<int>.generate(_n, (idx) => _decompress(mBits[idx], 1));
    final v = _polyAdd(_polyAdd(_invNtt(vAcc), e2), mu);
    final vComp = List<int>.generate(_n, (idx) => _compress(v[idx], 4));
    ct.setRange(960, 1088, _byteEncode(vComp, 4));
    return ct;
  }

  static ({Uint8List sharedSecret, Uint8List ciphertext})?
  mlkem768EncapsWithRandomness(Uint8List ek, Uint8List m32) {
    if (!validateMlKem768EncapsKey(ek)) return null;
    final hEk = sha3_256(ek);
    final gIn = Uint8List(64)
      ..setRange(0, 32, m32)
      ..setRange(32, 64, hEk);
    final gOut = sha3_512(gIn);
    final ss = Uint8List.fromList(gOut.sublist(0, 32));
    final r = Uint8List.fromList(gOut.sublist(32, 64));
    final ct = _kpkeEncrypt(ek, m32, r);
    return (sharedSecret: ss, ciphertext: ct);
  }

  static Uint8List mlkem768Decaps(Uint8List dk, Uint8List ct) {
    final dkPke = Uint8List.fromList(dk.sublist(0, 1152));
    final ekPke = Uint8List.fromList(dk.sublist(1152, 2336));
    final h = Uint8List.fromList(dk.sublist(2336, 2368));
    final z = Uint8List.fromList(dk.sublist(2368, 2400));

    final sHat = List<List<int>>.generate(
      _k,
      (i) => _byteDecode(dkPke, i * 384, 12),
    );
    var acc = List<int>.filled(_n, 0);
    for (var i = 0; i < _k; i++) {
      final uComp = _byteDecode(ct, i * 320, 10);
      final u = List<int>.generate(_n, (idx) => _decompress(uComp[idx], 10));
      acc = _polyAdd(acc, _multiplyNtts(sHat[i], _ntt(u)));
    }
    final vComp = _byteDecode(ct, 960, 4);
    final v = List<int>.generate(_n, (idx) => _decompress(vComp[idx], 4));
    final w = _polySub(v, _invNtt(acc));
    final mPrimeBits = List<int>.generate(_n, (idx) => _compress(w[idx], 1));
    final mPrime = _byteEncode(mPrimeBits, 1);

    final gIn = Uint8List(64)
      ..setRange(0, 32, mPrime)
      ..setRange(32, 64, h);
    final gOut = sha3_512(gIn);
    final kPrime = Uint8List.fromList(gOut.sublist(0, 32));
    final rPrime = Uint8List.fromList(gOut.sublist(32, 64));

    final jIn = Uint8List(32 + ct.length)
      ..setRange(0, 32, z)
      ..setRange(32, 32 + ct.length, ct);
    final kBar = shake256(jIn, 32);

    final ctPrime = _kpkeEncrypt(ekPke, mPrime, rPrime);
    final eq = constantTimeEquals(ct, ctPrime);
    final out = Uint8List(32);
    for (var i = 0; i < 32; i++) {
      out[i] = eq ? kPrime[i] : kBar[i];
    }
    return out;
  }

  // ---------------------------------------------------------------------------
  // RFC 8439 ChaCha20-Poly1305
  // ---------------------------------------------------------------------------

  static int _rotl32(int x, int n) =>
      (((x << n) & 0xFFFFFFFF) | (x >>> (32 - n))) & 0xFFFFFFFF;

  static int _readLe32(List<int> b, int o) =>
      (b[o] & 0xFF) |
      ((b[o + 1] & 0xFF) << 8) |
      ((b[o + 2] & 0xFF) << 16) |
      ((b[o + 3] & 0xFF) << 24);

  static void _ccQuarter(Uint32List s, int a, int b, int c, int d) {
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF;
    s[d] = _rotl32(s[d] ^ s[a], 16);
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF;
    s[b] = _rotl32(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF;
    s[d] = _rotl32(s[d] ^ s[a], 8);
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF;
    s[b] = _rotl32(s[b] ^ s[c], 7);
  }

  static Uint8List _chacha20Block(Uint8List key32, int counter, Uint8List n12) {
    final init = Uint32List(16)
      ..[0] = 0x61707865
      ..[1] = 0x3320646E
      ..[2] = 0x79622D32
      ..[3] = 0x6B206574;
    for (var i = 0; i < 8; i++) {
      init[4 + i] = _readLe32(key32, i * 4);
    }
    init[12] = counter & 0xFFFFFFFF;
    init[13] = _readLe32(n12, 0);
    init[14] = _readLe32(n12, 4);
    init[15] = _readLe32(n12, 8);

    final s = Uint32List.fromList(init);
    for (var i = 0; i < 10; i++) {
      _ccQuarter(s, 0, 4, 8, 12);
      _ccQuarter(s, 1, 5, 9, 13);
      _ccQuarter(s, 2, 6, 10, 14);
      _ccQuarter(s, 3, 7, 11, 15);
      _ccQuarter(s, 0, 5, 10, 15);
      _ccQuarter(s, 1, 6, 11, 12);
      _ccQuarter(s, 2, 7, 8, 13);
      _ccQuarter(s, 3, 4, 9, 14);
    }
    final out = Uint8List(64);
    for (var i = 0; i < 16; i++) {
      final w = (s[i] + init[i]) & 0xFFFFFFFF;
      out[i * 4] = w & 0xFF;
      out[i * 4 + 1] = (w >>> 8) & 0xFF;
      out[i * 4 + 2] = (w >>> 16) & 0xFF;
      out[i * 4 + 3] = (w >>> 24) & 0xFF;
    }
    return out;
  }

  static Uint8List _chacha20Xor(
    Uint8List key32,
    int initialCounter,
    Uint8List nonce12,
    Uint8List data,
  ) {
    final out = Uint8List(data.length);
    var counter = initialCounter;
    for (var i = 0; i < data.length; i += 64) {
      final ks = _chacha20Block(key32, counter++, nonce12);
      final end = math.min(i + 64, data.length);
      for (var j = i; j < end; j++) {
        out[j] = data[j] ^ ks[j - i];
      }
    }
    return out;
  }

  static final BigInt _polyP = (BigInt.one << 130) - BigInt.from(5);
  static final BigInt _polyRClamp = BigInt.parse(
    '0ffffffc0ffffffc0ffffffc0fffffff',
    radix: 16,
  );
  static final BigInt _u128Mask = (BigInt.one << 128) - BigInt.one;

  static Uint8List _poly1305Tag(Uint8List otk32, Uint8List msg) {
    var r = BigInt.zero;
    var s = BigInt.zero;
    for (var i = 15; i >= 0; i--) {
      r = (r << 8) | BigInt.from(otk32[i]);
      s = (s << 8) | BigInt.from(otk32[16 + i]);
    }
    r &= _polyRClamp;
    var acc = BigInt.zero;
    for (var i = 0; i < msg.length; i += 16) {
      final end = math.min(i + 16, msg.length);
      var n = BigInt.one;
      for (var j = end - 1; j >= i; j--) {
        n = (n << 8) | BigInt.from(msg[j]);
      }
      acc = ((acc + n) * r) % _polyP;
    }
    final tagVal = (acc + s) & _u128Mask;
    final tag = Uint8List(16);
    var v = tagVal;
    final ff = BigInt.from(0xFF);
    for (var i = 0; i < 16; i++) {
      tag[i] = (v & ff).toInt();
      v >>= 8;
    }
    return tag;
  }

  static Uint8List _buildPolyInput(Uint8List aad, Uint8List ct) {
    int pad16(int n) => (16 - (n & 15)) & 15;
    final total =
        aad.length + pad16(aad.length) + ct.length + pad16(ct.length) + 16;
    final buf = Uint8List(total);
    var off = 0;
    buf.setRange(off, off + aad.length, aad);
    off += aad.length + pad16(aad.length);
    buf.setRange(off, off + ct.length, ct);
    off += ct.length + pad16(ct.length);
    void writeLe64(int v) {
      var x = BigInt.from(v);
      final ff = BigInt.from(0xFF);
      for (var i = 0; i < 8; i++) {
        buf[off++] = (x & ff).toInt();
        x >>= 8;
      }
    }

    writeLe64(aad.length);
    writeLe64(ct.length);
    return buf;
  }

  static Uint8List chacha20Poly1305Encrypt(
    Uint8List key32,
    Uint8List nonce12,
    Uint8List aad,
    Uint8List plaintext,
  ) {
    final block = _chacha20Block(key32, 0, nonce12);
    final otk = Uint8List.fromList(block.sublist(0, 32));
    try {
      final ct = _chacha20Xor(key32, 1, nonce12, plaintext);
      final tag = _poly1305Tag(otk, _buildPolyInput(aad, ct));
      final out = Uint8List(ct.length + 16)
        ..setRange(0, ct.length, ct)
        ..setRange(ct.length, ct.length + 16, tag);
      return out;
    } finally {
      block.fillRange(0, block.length, 0);
      otk.fillRange(0, otk.length, 0);
    }
  }

  static Uint8List? chacha20Poly1305Decrypt(
    Uint8List key32,
    Uint8List nonce12,
    Uint8List aad,
    Uint8List ciphertextAndTag,
  ) {
    if (ciphertextAndTag.length < 16) return null;
    final ctLen = ciphertextAndTag.length - 16;
    final ct = Uint8List.fromList(ciphertextAndTag.sublist(0, ctLen));
    final providedTag = ciphertextAndTag.sublist(ctLen);
    final block = _chacha20Block(key32, 0, nonce12);
    final otk = Uint8List.fromList(block.sublist(0, 32));
    try {
      final expectedTag = _poly1305Tag(otk, _buildPolyInput(aad, ct));
      if (!constantTimeEquals(providedTag, expectedTag)) return null;
      return _chacha20Xor(key32, 1, nonce12, ct);
    } finally {
      block.fillRange(0, block.length, 0);
      otk.fillRange(0, otk.length, 0);
    }
  }

  // ---------------------------------------------------------------------------
  // Tenant hybrid-PQ DataMap keypair & `s3dm1:` sealed-box codec
  // ---------------------------------------------------------------------------

  static ({
    Uint8List x25519Sk,
    Uint8List x25519Pk,
    Uint8List mlkemEk,
    Uint8List mlkemDk,
    Uint8List pubkey,
    String pubkeyB64,
    String fingerprintHex,
  })
  deriveTenantDatamapKeypairV1(Uint8List masterKey) {
    if (masterKey.length != 32 || _isAllZero(masterKey)) {
      throw ArgumentError('Tenant master key must be 32 non-zero bytes');
    }
    final xSk = blake3DeriveKey(x25519KdfCtxV1, masterKey);
    final xPk = x25519(xSk, _x25519Basepoint);
    final dSeed = blake3DeriveKey(mlkemDKdfCtxV1, masterKey);
    final zSeed = blake3DeriveKey(mlkemZKdfCtxV1, masterKey);
    final ({Uint8List ek, Uint8List dk}) mlkem;
    try {
      mlkem = mlkem768KeygenFromSeed(dSeed, zSeed);
    } finally {
      dSeed.fillRange(0, dSeed.length, 0);
      zSeed.fillRange(0, zSeed.length, 0);
    }

    final pk = Uint8List(pubkeyBytes)
      ..setRange(0, x25519KeyLen, xPk)
      ..setRange(x25519KeyLen, pubkeyBytes, mlkem.ek);
    return (
      x25519Sk: xSk,
      x25519Pk: xPk,
      mlkemEk: mlkem.ek,
      mlkemDk: mlkem.dk,
      pubkey: pk,
      pubkeyB64: encodeBase64UrlNoPad(pk),
      fingerprintHex: fingerprintHexForPubkey(pk),
    );
  }

  static String fingerprintHexForPubkey(Uint8List pk) =>
      bytesToHex(blake3Hash(pk).sublist(0, 16));

  static bool validateTenantDatamapPubkey(Uint8List pk) {
    if (pk.length != pubkeyBytes) return false;
    final xPk = Uint8List.fromList(pk.sublist(0, x25519KeyLen));
    final ek = Uint8List.fromList(pk.sublist(x25519KeyLen, pubkeyBytes));
    return validateX25519PublicKey(xPk) && validateMlKem768EncapsKey(ek);
  }

  static ({Uint8List pubkey, String canonicalB64, String fingerprintHex})?
  decodeAndValidatePubkeyB64(String rawB64) {
    if (rawB64.isEmpty || rawB64 != rawB64.trim()) return null;
    final bytes = decodeBase64UrlNoPad(rawB64, maxBytes: pubkeyBytes);
    if (bytes == null || bytes.length != pubkeyBytes) return null;
    if (!validateTenantDatamapPubkey(bytes)) return null;
    return (
      pubkey: bytes,
      canonicalB64: encodeBase64UrlNoPad(bytes),
      fingerprintHex: fingerprintHexForPubkey(bytes),
    );
  }

  static Uint8List _deriveHybridBoxKey({
    required Uint8List ssMlkem,
    required Uint8List ssX25519,
    required Uint8List mlkemCt,
    required Uint8List ephemeralX25519Pk,
    required Uint8List recipientX25519Pk,
    required Uint8List recipientMlkemEk,
  }) {
    final ekHash = blake3Hash(recipientMlkemEk);
    final material = BytesBuilder(copy: false)
      ..add(ssMlkem)
      ..add(ssX25519)
      ..add(mlkemCt)
      ..add(ephemeralX25519Pk)
      ..add(recipientX25519Pk)
      ..add(ekHash);
    return blake3DeriveKey(sealDomain, material.takeBytes());
  }

  static bool isValidSealedDatamapRaw(String raw) {
    if (!raw.startsWith(sealedPrefix)) return false;
    final b64 = raw.substring(sealedPrefix.length);
    final minB64Len = (minSealedBytes * 4 + 2) ~/ 3;
    final maxB64Len = (maxSealedBytes * 4 + 2) ~/ 3;
    if (b64.length < minB64Len || b64.length > maxB64Len) return false;
    final decoded = decodeBase64UrlNoPad(b64, maxBytes: maxSealedBytes);
    if (decoded == null) return false;
    return decoded.length >= minSealedBytes && decoded.length <= maxSealedBytes;
  }

  static String? stripSealedDatamapUri(String s) {
    final candidate = s.startsWith(sealedUriPrefix)
        ? s.substring(sealedUriPrefix.length)
        : s;
    return isValidSealedDatamapRaw(candidate) ? candidate : null;
  }

  /// Seals a UTF-8 JSON `DataMap` payload (`<= 64 KiB`) into `s3dm1:<base64url_no_pad>`.
  static String sealTenantDatamapV1(Uint8List recipientPk, String datamapJson) {
    if (!validateTenantDatamapPubkey(recipientPk)) {
      throw ArgumentError('Invalid hybrid-PQ tenant DataMap public key');
    }
    final jsonBytes = Uint8List.fromList(utf8.encode(datamapJson));
    try {
      if (jsonBytes.length > maxJsonBytes) {
        throw ArgumentError(
          'DataMap JSON exceeds maximum $maxJsonBytes bytes (got ${jsonBytes.length})',
        );
      }
      final recipientX = Uint8List.fromList(
        recipientPk.sublist(0, x25519KeyLen),
      );
      final recipientEk = Uint8List.fromList(
        recipientPk.sublist(x25519KeyLen, pubkeyBytes),
      );
      final ephSk = randomBytes(x25519KeyLen);
      late final Uint8List ephPk;
      late final Uint8List ssX;
      try {
        ephPk = x25519(ephSk, _x25519Basepoint);
        ssX = x25519(ephSk, recipientX);
      } finally {
        ephSk.fillRange(0, ephSk.length, 0);
      }
      if (!validateX25519PublicKey(ephPk) || _isAllZero(ssX)) {
        ssX.fillRange(0, ssX.length, 0);
        throw StateError('Generated low-order ephemeral X25519 key');
      }
      final encapsRand = randomBytes(32);
      late final ({Uint8List ciphertext, Uint8List sharedSecret}) encaps;
      try {
        encaps = mlkem768EncapsWithRandomness(recipientEk, encapsRand)!;
      } finally {
        encapsRand.fillRange(0, encapsRand.length, 0);
      }
      late final Uint8List boxKey;
      try {
        boxKey = _deriveHybridBoxKey(
          ssMlkem: encaps.sharedSecret,
          ssX25519: ssX,
          mlkemCt: encaps.ciphertext,
          ephemeralX25519Pk: ephPk,
          recipientX25519Pk: recipientX,
          recipientMlkemEk: recipientEk,
        );
      } finally {
        ssX.fillRange(0, ssX.length, 0);
        encaps.sharedSecret.fillRange(0, encaps.sharedSecret.length, 0);
      }
      late final Uint8List ctAndTag;
      try {
        ctAndTag = chacha20Poly1305Encrypt(
          boxKey,
          Uint8List(12),
          Uint8List(0),
          jsonBytes,
        );
      } finally {
        boxKey.fillRange(0, boxKey.length, 0);
      }
      final wire = BytesBuilder(copy: false)
        ..add(ephPk)
        ..add(encaps.ciphertext)
        ..add(ctAndTag);
      return '$sealedPrefix${encodeBase64UrlNoPad(wire.takeBytes())}';
    } finally {
      jsonBytes.fillRange(0, jsonBytes.length, 0);
    }
  }

  /// Opens an `s3dm1:<base64url>` or `autonomi-sealed://s3dm1:<base64url>` box
  /// using the tenant's 32-byte `master_key`. Returns `null` on any failure.
  static String? openTenantSealedDatamapV1(
    Uint8List masterKey,
    String sealedStr,
  ) {
    if (masterKey.length != 32 || _isAllZero(masterKey)) return null;
    final canonical = sealedStr.startsWith(sealedUriPrefix)
        ? sealedStr.substring(sealedUriPrefix.length)
        : sealedStr;
    if (!canonical.startsWith(sealedPrefix)) return null;
    final b64 = canonical.substring(sealedPrefix.length);
    final sealed = decodeBase64UrlNoPad(b64, maxBytes: maxSealedBytes);
    if (sealed == null ||
        sealed.length < minSealedBytes ||
        sealed.length > maxSealedBytes) {
      return null;
    }
    final ephPk = Uint8List.fromList(sealed.sublist(0, x25519KeyLen));
    if (!validateX25519PublicKey(ephPk)) return null;
    final ctEnd = x25519KeyLen + mlkemCtLen;
    final mlkemCt = Uint8List.fromList(sealed.sublist(x25519KeyLen, ctEnd));
    final aeadCt = Uint8List.fromList(sealed.sublist(ctEnd));

    final kp = deriveTenantDatamapKeypairV1(masterKey);
    late final Uint8List ssX;
    late final Uint8List ssMl;
    try {
      ssX = x25519(kp.x25519Sk, ephPk);
      if (_isAllZero(ssX)) {
        ssX.fillRange(0, ssX.length, 0);
        return null;
      }
      ssMl = mlkem768Decaps(kp.mlkemDk, mlkemCt);
    } finally {
      kp.x25519Sk.fillRange(0, kp.x25519Sk.length, 0);
      kp.mlkemDk.fillRange(0, kp.mlkemDk.length, 0);
    }
    late final Uint8List boxKey;
    try {
      boxKey = _deriveHybridBoxKey(
        ssMlkem: ssMl,
        ssX25519: ssX,
        mlkemCt: mlkemCt,
        ephemeralX25519Pk: ephPk,
        recipientX25519Pk: kp.x25519Pk,
        recipientMlkemEk: kp.mlkemEk,
      );
    } finally {
      ssX.fillRange(0, ssX.length, 0);
      ssMl.fillRange(0, ssMl.length, 0);
    }

    Uint8List? plain;
    try {
      try {
        plain = chacha20Poly1305Decrypt(
          boxKey,
          Uint8List(12),
          Uint8List(0),
          aeadCt,
        );
      } finally {
        boxKey.fillRange(0, boxKey.length, 0);
      }
      if (plain == null || plain.length > maxJsonBytes) return null;
      try {
        return utf8.decode(plain, allowMalformed: false);
      } on FormatException {
        return null;
      }
    } finally {
      plain?.fillRange(0, plain.length, 0);
    }
  }

  // ---------------------------------------------------------------------------
  // Content-addressed `self_encryption` v0.36.2 chunking (with valid RFC 7932
  // uncompressed Brotli meta-block framing)
  // ---------------------------------------------------------------------------

  static const int _seMaxChunkSize = 4190208;
  static const int _seMinChunkSize = 1;

  /// Wraps [data] into a valid RFC 7932 Brotli stream using uncompressed
  /// meta-blocks (`<= 65,536` bytes per block) so Rust `brotli::BrotliDecompress`
  /// recovers [data] byte-for-byte identically.
  static Uint8List encodeUncompressedBrotli(Uint8List data) {
    final bb = _BitWriter();
    // WBITS = 16 -> single 0 bit (RFC 7932 §9.1).
    bb.writeBits(0, 1);
    if (data.isEmpty) {
      // ISLAST = 1, ISLASTEMPTY = 1
      bb.writeBits(1, 1);
      bb.writeBits(1, 1);
      return bb.finish();
    }
    var off = 0;
    while (off < data.length) {
      final blockLen = math.min(65536, data.length - off);
      // RFC 7932 §9.2: ISUNCOMPRESSED is only valid when ISLAST == 0; emit each
      // chunk as a non-final uncompressed meta-block and terminate with an empty
      // final meta-block (ISLAST = 1, ISLASTEMPTY = 1).
      bb.writeBits(0, 1); // ISLAST = 0
      bb.writeBits(0, 2); // MNIBBLES = 4 (encoded as 00)
      bb.writeBits(blockLen - 1, 16); // MLEN - 1
      bb.writeBits(1, 1); // ISUNCOMPRESSED = 1
      bb.alignToByte();
      bb.writeBytes(data, off, blockLen);
      off += blockLen;
    }
    bb.writeBits(1, 1); // ISLAST = 1
    bb.writeBits(1, 1); // ISLASTEMPTY = 1
    return bb.finish();
  }

  static ({String dataMapJson, Map<String, Uint8List> chunksByXornameHex})
  selfEncryptBytes(Uint8List input) {
    final effective = input.length >= 3
        ? input
        : (Uint8List(3)..setRange(0, input.length, input));
    final fileSize = effective.length;
    final numChunks = fileSize < 3 * _seMaxChunkSize
        ? 3
        : (fileSize % _seMaxChunkSize == 0
              ? fileSize ~/ _seMaxChunkSize
              : (fileSize ~/ _seMaxChunkSize) + 1);

    final rawChunks = <Uint8List>[];
    final srcHashes = <Uint8List>[];
    var pos = 0;
    for (var i = 0; i < numChunks; i++) {
      final int sz;
      if (fileSize < 3 * _seMaxChunkSize) {
        sz = i < 2 ? fileSize ~/ 3 : fileSize - 2 * (fileSize ~/ 3);
      } else if (i < numChunks - 2) {
        sz = _seMaxChunkSize;
      } else {
        final rem = fileSize % _seMaxChunkSize;
        if (rem == 0) {
          sz = _seMaxChunkSize;
        } else if (rem < _seMinChunkSize) {
          sz = (i == numChunks - 2)
              ? _seMaxChunkSize - _seMinChunkSize
              : _seMinChunkSize + rem;
        } else {
          sz = (i == numChunks - 2) ? _seMaxChunkSize : rem;
        }
      }
      final slice = Uint8List.fromList(effective.sublist(pos, pos + sz));
      pos += sz;
      rawChunks.add(slice);
      srcHashes.add(blake3Hash(slice));
    }

    final chunkInfos = <Map<String, Object?>>[];
    final chunksByHex = <String, Uint8List>{};
    for (var i = 0; i < numChunks; i++) {
      final (n1, n2) = switch (i) {
        0 => (numChunks - 1, numChunks - 2),
        1 => (0, numChunks - 1),
        _ => (i - 1, i - 2),
      };
      final ctx = BytesBuilder(copy: false)
        ..add(srcHashes[i])
        ..add(srcHashes[n1])
        ..add(srcHashes[n2])
        ..add(_u64Le(i))
        ..add(_u64Le(0)); // child_level = 0
      final pki = blake3DeriveKey(
        'self_encryption/chunk/v2',
        ctx.takeBytes(),
        outputLength: 96,
      );
      final pad = pki.sublist(0, 52);
      final key = Uint8List.fromList(pki.sublist(52, 84));
      final nonce = Uint8List.fromList(pki.sublist(84, 96));

      final compressed = encodeUncompressedBrotli(rawChunks[i]);
      final encrypted = chacha20Poly1305Encrypt(
        key,
        nonce,
        Uint8List(0),
        compressed,
      );
      final obfuscated = Uint8List(encrypted.length);
      for (var j = 0; j < encrypted.length; j++) {
        obfuscated[j] = encrypted[j] ^ pad[j % 52];
      }
      final dstHash = blake3Hash(obfuscated);
      final dstHex = bytesToHex(dstHash);
      chunksByHex[dstHex] = obfuscated;
      chunkInfos.add(<String, Object?>{
        'index': i,
        'dst_hash': dstHex,
        'src_hash': bytesToHex(srcHashes[i]),
        'src_size': rawChunks[i].length,
      });
    }
    final dmJson = jsonEncode(<String, Object?>{
      'chunk_identifiers': chunkInfos,
      'child': null,
    });
    return (dataMapJson: dmJson, chunksByXornameHex: chunksByHex);
  }

  static Uint8List _u64Le(int v) {
    final b = Uint8List(8);
    var x = v;
    for (var i = 0; i < 8; i++) {
      b[i] = x & 0xFF;
      x >>= 8;
    }
    return b;
  }
}

class _BitWriter {
  final BytesBuilder _bytes = BytesBuilder(copy: false);
  int _acc = 0;
  int _bits = 0;

  void writeBits(int value, int count) {
    var v = value;
    for (var i = 0; i < count; i++) {
      _acc |= (v & 1) << _bits;
      _bits++;
      v >>= 1;
      if (_bits == 8) {
        _bytes.addByte(_acc);
        _acc = 0;
        _bits = 0;
      }
    }
  }

  void alignToByte() {
    if (_bits > 0) {
      _bytes.addByte(_acc);
      _acc = 0;
      _bits = 0;
    }
  }

  void writeBytes(Uint8List data, int offset, int length) {
    _bytes.add(Uint8List.sublistView(data, offset, offset + length));
  }

  Uint8List finish() {
    alignToByte();
    return _bytes.takeBytes();
  }
}
