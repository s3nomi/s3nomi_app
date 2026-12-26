import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 's3_mock_datamap_crypto.dart';
import 's3_mock_models.dart';
import 's3_mock_zk_inspector.dart';
export 's3_mock_datamap_crypto.dart';
export 's3_mock_models.dart';
export 's3_mock_zk_inspector.dart';

class S3MockStoredObject {
  final String key;
  final Uint8List bytes;
  final int size;
  final String dataMap;
  final int batchOffset;
  final int fileLength;
  final bool standalone;
  final String? etagOverride;
  final String lastModifiedIso8601;
  final String? s3nBind;
  final Map<String, String> customMeta;

  const S3MockStoredObject({
    required this.key,
    required this.bytes,
    required this.size,
    required this.dataMap,
    this.batchOffset = 0,
    int? fileLength,
    this.standalone = false,
    this.etagOverride,
    this.lastModifiedIso8601 = '2026-10-11T00:00:00.000Z',
    this.s3nBind,
    this.customMeta = const <String, String>{},
  }) : fileLength = fileLength ?? size;

  String get etag => etagOverride ?? S3MockEngine.blake3Hex(bytes);

  S3MockStoredObject copyWith({
    Uint8List? bytes,
    int? size,
    String? dataMap,
    int? batchOffset,
    int? fileLength,
    bool? standalone,
    String? etagOverride,
    String? lastModifiedIso8601,
    String? s3nBind,
    bool clearS3nBind = false,
    Map<String, String>? customMeta,
  }) {
    return S3MockStoredObject(
      key: key,
      bytes: bytes ?? this.bytes,
      size: size ?? this.size,
      dataMap: dataMap ?? this.dataMap,
      batchOffset: batchOffset ?? this.batchOffset,
      fileLength: fileLength ?? this.fileLength,
      standalone: standalone ?? this.standalone,
      etagOverride: etagOverride ?? this.etagOverride,
      lastModifiedIso8601: lastModifiedIso8601 ?? this.lastModifiedIso8601,
      s3nBind: clearS3nBind ? null : (s3nBind ?? this.s3nBind),
      customMeta: customMeta ?? this.customMeta,
    );
  }
}

class S3MockMultipartMeta {
  final String bucket;
  final String key;
  final String initiatedIso8601;
  final bool standalone;
  final String? s3nBind;
  final Map<String, String> customMeta;

  const S3MockMultipartMeta({
    required this.bucket,
    required this.key,
    required this.initiatedIso8601,
    this.standalone = false,
    this.s3nBind,
    this.customMeta = const <String, String>{},
  });
}

class S3MockStoredShare {
  final String shareId;
  final String bucket;
  final String key;
  final String? ownerTenant;
  final String? revokeVerifierB64;
  final Uint8List sealedBytes;
  final int createdAtMs;
  final int? expiresAtMs;
  final int? maxOpens;
  int openCount;
  bool adminDisabledLegal;
  bool strikeApplied;
  String? takedownReasonCode;
  int? restoreEligibleAfterMs;

  S3MockStoredShare({
    required this.shareId,
    required this.bucket,
    required this.key,
    this.ownerTenant,
    this.revokeVerifierB64,
    required this.sealedBytes,
    required this.createdAtMs,
    this.expiresAtMs,
    this.maxOpens,
    this.openCount = 0,
    this.adminDisabledLegal = false,
    this.strikeApplied = false,
    this.takedownReasonCode,
    this.restoreEligibleAfterMs,
  });

  Map<String, Object?> toJsonRecord() => <String, Object?>{
    'share_id': shareId,
    'created_day_utc': createdAtMs ~/ 86400000,
    'expires_at_ms': expiresAtMs,
    'max_opens': maxOpens,
    'open_count': openCount,
  };
}

class S3MockEngine {
  final Uint8List defaultEnvelopeBytes;
  final Set<String> _initialPersistentBuckets = <String>{};
  final Set<String> _initialExtraListedBuckets = <String>{};
  bool _initialVerifySigV4;
  bool _initialAutoCommitSpooledOnManifest;
  bool _initialSyncCommitTimeoutMode;
  bool _initialTimeoutPresetServer;
  bool _initialEnforceZeroKnowledge;
  bool _initialSharesEligible;
  final String? _initialAdminBearerToken;

  static const int kSigV4MaxClockSkewSecs = 900;
  static const int kSigV4ReplayWindowMs = 1200000;

  final Map<String, Map<String, S3MockStoredObject>> buckets =
      <String, Map<String, S3MockStoredObject>>{};
  final Map<String, String> bucketOwners = <String, String>{};
  final Map<String, S3MockBucketDataMapPolicy> bucketDatamapPolicies =
      <String, S3MockBucketDataMapPolicy>{};
  final Map<String, Uint8List> chunksByXornameHex = <String, Uint8List>{};
  final Map<String, int> chunkRawBytesByTenant = <String, int>{};
  final Map<String, int> chunkEgressBytesByTenant = <String, int>{};
  final Map<String, int> objectEgressBytesByTenant = <String, int>{};
  final Map<String, String> tenantByAccessKey = <String, String>{};
  final Set<String> deactivatedTenants = <String>{};
  final Map<String, String> tenantDeactivationReasons = <String, String>{};
  final Map<String, int> tenantTakedownStrikes = <String, int>{};
  final Map<String, int> manifestRescueBytesByTenant = <String, int>{};
  final Map<String, int> _replayCache = <String, int>{};
  final Map<String, Map<int, Uint8List>> multipartUploads =
      <String, Map<int, Uint8List>>{};
  final Map<String, Map<int, String>> multipartPartEtags =
      <String, Map<int, String>>{};
  final Map<String, S3MockMultipartMeta> multipartUploadMeta =
      <String, S3MockMultipartMeta>{};
  final List<String> abortedUploadIds = <String>[];
  final Set<String> completedUploadIds = <String>{};
  final Set<String> persistentBuckets = <String>{};
  final Set<String> extraListedBuckets = <String>{};
  final Map<String, String> credentials = <String, String>{};
  final Set<String> knownTenants = <String>{};
  final Map<String, Set<String>> spooledSyncKeysByBucket =
      <String, Set<String>>{};
  final Map<String, Set<String>> spooledStandaloneKeysByBucket =
      <String, Set<String>>{};
  final Map<String, S3MockStoredShare> shares = <String, S3MockStoredShare>{};
  final Map<String, String> manifestOverrides = <String, String>{};
  final Map<String, String> tenantQuotaHeaders = <String, String>{};
  final Set<String> forbiddenMetricsTokens = <String>{};
  final Map<String, Map<String, String>> bucketVersioning =
      <String, Map<String, String>>{};
  final List<Map<String, Object?>> accountNotices = <Map<String, Object?>>[];
  final List<S3MockFaultRule> faultRules = <S3MockFaultRule>[];
  final List<S3MockRecordedRequest> recordedRequests =
      <S3MockRecordedRequest>[];

  bool verifySigV4;
  bool autoCommitSpooledOnManifest;
  bool syncCommitTimeoutMode;
  bool timeoutPresetServer;
  bool enforceZeroKnowledgeInspection;
  bool lapsedNaturalExpiryMode = false;
  bool sharesEligible;
  int? pendingNoticesHeaderOverride;
  int putDelayMs = 0;
  int defaultPutBatchOffset = 0;
  int? listPageSize;
  int? manifestPageSize;
  Map<String, Object?>? manifestNdjsonStreamError;
  int _mpuCounter = 0;
  int _reqCounter = 0;
  int? mockNowMsOverride;
  String? activeMetricsToken;
  String? adminBearerToken;
  Map<String, Object?>? publishedReleaseWitness;
  S3MockMaintenanceNotice? systemMaintenanceNotice;
  String? metricsBodyOverride;
  String? gatewayTenantHeader;
  String? gatewayOwnerId;

  S3MockEngine({
    Uint8List? defaultEnvelopeBytes,
    Set<String> initialPersistentBuckets = const <String>{},
    Set<String> initialExtraListedBuckets = const <String>{},
    bool verifySigV4 = true,
    bool autoCommitSpooledOnManifest = false,
    bool syncCommitTimeoutMode = false,
    bool timeoutPresetServer = false,
    bool enforceZeroKnowledgeInspection = true,
    bool sharesEligible = false,
    this.adminBearerToken,
  }) : defaultEnvelopeBytes = defaultEnvelopeBytes ?? Uint8List(0),
       _initialVerifySigV4 = verifySigV4,
       _initialAutoCommitSpooledOnManifest = autoCommitSpooledOnManifest,
       _initialSyncCommitTimeoutMode = syncCommitTimeoutMode,
       _initialTimeoutPresetServer = timeoutPresetServer,
       _initialEnforceZeroKnowledge = enforceZeroKnowledgeInspection,
       _initialSharesEligible = sharesEligible,
       _initialAdminBearerToken = adminBearerToken,
       verifySigV4 = verifySigV4,
       autoCommitSpooledOnManifest = autoCommitSpooledOnManifest,
       syncCommitTimeoutMode = syncCommitTimeoutMode,
       timeoutPresetServer = timeoutPresetServer,
       enforceZeroKnowledgeInspection = enforceZeroKnowledgeInspection,
       sharesEligible = sharesEligible {
    _initialPersistentBuckets.addAll(initialPersistentBuckets);
    _initialExtraListedBuckets.addAll(initialExtraListedBuckets);
    reset();
  }

  static Map<String, String> defaultTenantByAccessKey() => <String, String>{
    'AKIA_MOCK_TEST': 'test-tenant',
    'AKIA_TEST': 'test-tenant',
    'AKIA_DRIVER_TEST_KEY': 'test-tenant',
    'AKIA_FIXTURE_S3NOMI': 'test-tenant',
    'AKIA_S3NOMI_LIVE_DRIVER': 'test-tenant',
    'AKIA_UNIT_TEST_KEY': 'test-tenant',
    'AKIA_UPLOAD_DIALOG': 'test-tenant',
    'AKIA_SYNC_TEST': 'test-tenant',
    'AKIA_TEST_KEY': 'test-tenant',
    'AK_DRV': 'test-tenant',
    'ak': 'test-tenant',
    'ak-test': 'test-tenant',
    'ak1': 'tenant-1',
    'ak2': 'tenant-2',
  };

  static Map<String, String> defaultCredentials() => <String, String>{
    'AKIA_MOCK_TEST': 'SECRET_MOCK_TEST_KEY',
    'AKIA_TEST': 'SECRET_TEST',
    'AKIA_DRIVER_TEST_KEY': 'SECRET_DRIVER_TEST_KEY_S3NOMI',
    'AKIA_FIXTURE_S3NOMI': 'SECRET_FIXTURE_KEY_S3NOMI',
    'AKIA_S3NOMI_LIVE_DRIVER': 'SECRET_S3NOMI_LIVE_DRIVER_KEY_2026',
    'AKIA_UNIT_TEST_KEY': 'SECRET_UNIT_TEST_KEY_3dqSUgSg4JECIdmEvA5',
    'AKIA_UPLOAD_DIALOG': 'SECRET_UPLOAD_DIALOG',
    'AKIA_SYNC_TEST': 'SECRET_SYNC_TEST',
    'AKIA_TEST_KEY': 'SECRET_TEST_KEY',
    'AK_DRV': 'SK_DRV',
    'ak': 'sk',
    'ak-test': 'sk-test',
    'ak1': 'sk1',
    'ak2': 'sk2',
  };

  static Set<String> defaultKnownTenants() => <String>{
    'test-tenant',
    'driver-tenant',
    'shell-tenant',
    'autonomi-enterprise',
  };

  void reset() {
    verifySigV4 = _initialVerifySigV4;
    autoCommitSpooledOnManifest = _initialAutoCommitSpooledOnManifest;
    syncCommitTimeoutMode = _initialSyncCommitTimeoutMode;
    timeoutPresetServer = _initialTimeoutPresetServer;
    enforceZeroKnowledgeInspection = _initialEnforceZeroKnowledge;
    sharesEligible = _initialSharesEligible;
    putDelayMs = 0;
    defaultPutBatchOffset = 0;
    listPageSize = null;
    manifestPageSize = null;
    manifestNdjsonStreamError = null;
    mockNowMsOverride = null;
    activeMetricsToken = null;
    adminBearerToken = _initialAdminBearerToken;
    publishedReleaseWitness = null;
    systemMaintenanceNotice = null;
    metricsBodyOverride = null;
    gatewayTenantHeader = null;
    gatewayOwnerId = null;
    buckets.clear();
    bucketOwners.clear();
    bucketDatamapPolicies.clear();
    chunksByXornameHex.clear();
    chunkRawBytesByTenant.clear();
    chunkEgressBytesByTenant.clear();
    objectEgressBytesByTenant.clear();
    deactivatedTenants.clear();
    tenantDeactivationReasons.clear();
    tenantTakedownStrikes.clear();
    manifestRescueBytesByTenant.clear();
    _replayCache.clear();
    multipartUploads.clear();
    multipartPartEtags.clear();
    multipartUploadMeta.clear();
    abortedUploadIds.clear();
    completedUploadIds.clear();
    spooledSyncKeysByBucket.clear();
    spooledStandaloneKeysByBucket.clear();
    for (final s in shares.values) {
      s.sealedBytes.fillRange(0, s.sealedBytes.length, 0);
    }
    shares.clear();
    manifestOverrides.clear();
    tenantQuotaHeaders.clear();
    forbiddenMetricsTokens.clear();
    bucketVersioning.clear();
    accountNotices.clear();
    pendingNoticesHeaderOverride = null;
    lapsedNaturalExpiryMode = false;
    faultRules.clear();
    recordedRequests.clear();
    persistentBuckets
      ..clear()
      ..addAll(_initialPersistentBuckets);
    extraListedBuckets
      ..clear()
      ..addAll(_initialExtraListedBuckets);
    for (final b in persistentBuckets) {
      buckets[b] = <String, S3MockStoredObject>{};
    }
    knownTenants
      ..clear()
      ..addAll(defaultKnownTenants());
    credentials
      ..clear()
      ..addAll(defaultCredentials());
    tenantByAccessKey
      ..clear()
      ..addAll(defaultTenantByAccessKey());
  }

  static void applyCorsHeaders(HttpRequest req) {
    final reqHeaders = req.headers.value('access-control-request-headers');
    final defaultAllowed = kS3MockCorsAllowedHeaders.join(', ');
    final allowHeaders = (reqHeaders != null && reqHeaders.isNotEmpty)
        ? '$reqHeaders, $defaultAllowed'
        : defaultAllowed;
    req.response.headers
      ..set('Access-Control-Allow-Origin', '*')
      ..set(
        'Access-Control-Allow-Methods',
        'GET, PUT, HEAD, DELETE, POST, OPTIONS',
      )
      ..set('Access-Control-Allow-Headers', allowHeaders)
      ..set(
        'Access-Control-Expose-Headers',
        kS3MockCorsExposedHeaders.join(', '),
      )
      ..set('Cross-Origin-Resource-Policy', 'cross-origin');
  }

  static String xmlEscape(String input) {
    return input
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&apos;');
  }

  static bool _isRfc3986Unreserved(int byte) {
    return (byte >= 0x41 && byte <= 0x5A) ||
        (byte >= 0x61 && byte <= 0x7A) ||
        (byte >= 0x30 && byte <= 0x39) ||
        byte == 0x2D ||
        byte == 0x5F ||
        byte == 0x2E ||
        byte == 0x7E;
  }

  static String uriEncodeSigV4(String input) {
    final bytes = utf8.encode(input);
    final sb = StringBuffer();
    const hexChars = '0123456789ABCDEF';
    for (final b in bytes) {
      if (_isRfc3986Unreserved(b)) {
        sb.writeCharCode(b);
      } else {
        sb
          ..write('%')
          ..write(hexChars[(b >> 4) & 0x0F])
          ..write(hexChars[b & 0x0F]);
      }
    }
    return sb.toString();
  }

  static String? rfc3986PercentDecode(String raw) {
    final bytes = utf8.encode(raw);
    final out = <int>[];
    for (var i = 0; i < bytes.length; i++) {
      final b = bytes[i];
      if (b == 0x25) {
        if (i + 2 >= bytes.length) return null;
        final hi = _hexNibble(bytes[i + 1]);
        final lo = _hexNibble(bytes[i + 2]);
        if (hi < 0 || lo < 0) return null;
        out.add((hi << 4) | lo);
        i += 2;
      } else {
        out.add(b);
      }
    }
    try {
      return utf8.decode(out, allowMalformed: false);
    } on FormatException {
      return null;
    }
  }

  static int _hexNibble(int byte) {
    if (byte >= 0x30 && byte <= 0x39) return byte - 0x30;
    if (byte >= 0x41 && byte <= 0x46) return byte - 0x41 + 10;
    if (byte >= 0x61 && byte <= 0x66) return byte - 0x61 + 10;
    return -1;
  }

  static String trimallHeaderValue(String raw) {
    bool isAsciiHttpWs(int cu) =>
        cu == 0x20 || cu == 0x09 || cu == 0x0D || cu == 0x0A;
    var start = 0;
    var end = raw.length;
    while (start < end && isAsciiHttpWs(raw.codeUnitAt(start))) {
      start++;
    }
    while (end > start && isAsciiHttpWs(raw.codeUnitAt(end - 1))) {
      end--;
    }
    final sb = StringBuffer();
    var prevWs = false;
    for (var i = start; i < end; i++) {
      final cu = raw.codeUnitAt(i);
      if (isAsciiHttpWs(cu)) {
        if (!prevWs) {
          sb.write(' ');
          prevWs = true;
        }
      } else {
        sb.writeCharCode(cu);
        prevWs = false;
      }
    }
    return sb.toString();
  }

  static bool _isLowercaseHex64(String value) {
    if (value.length != 64) return false;
    for (var i = 0; i < 64; i++) {
      final c = value.codeUnitAt(i);
      final ok = (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66);
      if (!ok) return false;
    }
    return true;
  }

  static bool _isMutatingMethod(String method) {
    return method == 'PUT' ||
        method == 'POST' ||
        method == 'DELETE' ||
        method == 'PATCH';
  }

  static int _floorDivSecs(int epochMs) {
    return epochMs >= 0 ? epochMs ~/ 1000 : ((epochMs - 999) ~/ 1000);
  }

  static int? _parseSigV4TimestampSeconds(String amzDate) {
    if (!RegExp(r'^\d{8}T\d{6}Z$').hasMatch(amzDate)) return null;
    final year = int.parse(amzDate.substring(0, 4));
    final month = int.parse(amzDate.substring(4, 6));
    final day = int.parse(amzDate.substring(6, 8));
    final hour = int.parse(amzDate.substring(9, 11));
    final minute = int.parse(amzDate.substring(11, 13));
    final second = int.parse(amzDate.substring(13, 15));
    if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) {
      return null;
    }
    final dt = DateTime.utc(year, month, day, hour, minute, second);
    if (dt.year != year ||
        dt.month != month ||
        dt.day != day ||
        dt.hour != hour ||
        dt.minute != minute ||
        dt.second != second) {
      return null;
    }
    return _floorDivSecs(dt.millisecondsSinceEpoch);
  }

  static String? canonicalizeQueryStrict(String rawQuery) {
    if (rawQuery.isEmpty) return '';
    final encodedPairs = <({String key, String value})>[];
    for (final seg in rawQuery.split('&')) {
      if (seg.isEmpty) continue;
      final eq = seg.indexOf('=');
      final rawKey = eq >= 0 ? seg.substring(0, eq) : seg;
      final rawVal = eq >= 0 ? seg.substring(eq + 1) : '';
      final decKey = rfc3986PercentDecode(rawKey);
      final decVal = rfc3986PercentDecode(rawVal);
      if (decKey == null || decVal == null) return null;
      encodedPairs.add((
        key: uriEncodeSigV4(decKey),
        value: uriEncodeSigV4(decVal),
      ));
    }
    encodedPairs.sort((a, b) {
      final cmp = a.key.compareTo(b.key);
      return cmp != 0 ? cmp : a.value.compareTo(b.value);
    });
    return encodedPairs.map((p) => '${p.key}=${p.value}').join('&');
  }

  static String canonicalizeQuery(String rawQuery) {
    final strict = canonicalizeQueryStrict(rawQuery);
    if (strict != null) return strict;
    if (rawQuery.isEmpty) return '';
    final normalized = <String>[
      for (final p in rawQuery.split('&'))
        if (p.isNotEmpty) p.contains('=') ? p : '$p=',
    ];
    normalized.sort((a, b) {
      final eqA = a.indexOf('=');
      final eqB = b.indexOf('=');
      final cmp = a.substring(0, eqA).compareTo(b.substring(0, eqB));
      if (cmp != 0) return cmp;
      return a.substring(eqA + 1).compareTo(b.substring(eqB + 1));
    });
    return normalized.join('&');
  }

  static S3SigV4VerifyResult verifyRequestSigV4Detailed({
    required HttpRequest req,
    required Uint8List bodyBytes,
    required Map<String, String> credentials,
    int? nowMs,
    bool isControlPlane = false,
  }) {
    final authValues = req.headers['authorization'];
    if (authValues == null || authValues.length != 1) {
      return const S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.invalidAccessKeyId,
        message: 'Missing or duplicate SigV4 Authorization header.',
      );
    }
    final authHeader = authValues.first.trim();
    final match = RegExp(
      r'^AWS4-HMAC-SHA256\s+Credential=([^/]+)/([^/]+)/([^/]+)/([^/]+)/aws4_request,\s*SignedHeaders=([^,\s]+),\s*Signature=([0-9a-fA-F]+)$',
    ).firstMatch(authHeader);
    if (match == null) {
      return const S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.invalidAccessKeyId,
        message: 'Malformed SigV4 Authorization header.',
      );
    }

    final accessKey = match.group(1)!;
    final dateStamp = match.group(2)!;
    final region = match.group(3)!;
    final service = match.group(4)!;
    final signedHeadersRaw = match.group(5)!;
    final providedSignature = match.group(6)!;

    // Validate structural SignedHeaders, timestamp, clock skew, payload hash, and query
    // BEFORE probing credentials so malformed/skewed requests fail closed pre-lookup.
    final signedHeaderNames = signedHeadersRaw.split(';');
    final signedSet = <String>{};
    String? prevHeader;
    final canonicalHeadersBuf = StringBuffer();
    for (final hName in signedHeaderNames) {
      if (hName.isEmpty ||
          hName != hName.toLowerCase() ||
          hName.contains(RegExp(r'[\s\x00-\x1F\x7F]'))) {
        return S3SigV4VerifyResult(
          status: S3SigV4AuthStatus.accessDenied,
          accessKey: accessKey,
          message: 'Invalid header name in SignedHeaders.',
        );
      }
      if (!signedSet.add(hName)) {
        return S3SigV4VerifyResult(
          status: S3SigV4AuthStatus.accessDenied,
          accessKey: accessKey,
          message: "Duplicate signed header '$hName'.",
        );
      }
      if (prevHeader != null && hName.compareTo(prevHeader) <= 0) {
        return S3SigV4VerifyResult(
          status: S3SigV4AuthStatus.accessDenied,
          accessKey: accessKey,
          message: 'SignedHeaders must be sorted in ascending ASCII order.',
        );
      }
      prevHeader = hName;
      final vals = req.headers[hName];
      if (vals == null || vals.isEmpty) {
        return S3SigV4VerifyResult(
          status: S3SigV4AuthStatus.accessDenied,
          accessKey: accessKey,
          message: "Missing signed header '$hName'.",
        );
      }
      if (hName == 'host' &&
          (vals.length > 1 || trimallHeaderValue(vals.first).isEmpty)) {
        return S3SigV4VerifyResult(
          status: S3SigV4AuthStatus.accessDenied,
          accessKey: accessKey,
          message: 'Invalid or duplicate Host header.',
        );
      }
      final val = vals.map(trimallHeaderValue).join(',');
      canonicalHeadersBuf.write('$hName:$val\n');
    }

    if (!signedSet.contains('host')) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message: 'SignedHeaders must include host.',
      );
    }
    if (!signedSet.contains('x-amz-date')) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message: 'SignedHeaders must include x-amz-date.',
      );
    }
    if (!signedSet.contains('x-amz-content-sha256')) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message: 'SignedHeaders must include x-amz-content-sha256.',
      );
    }

    String? unsignedAmzHeader;
    req.headers.forEach((name, _) {
      final lower = name.toLowerCase();
      if (lower.startsWith('x-amz-') && !signedSet.contains(lower)) {
        unsignedAmzHeader ??= lower;
      }
    });
    if (unsignedAmzHeader != null) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message:
            "Unsigned header '$unsignedAmzHeader' must be included in SignedHeaders.",
      );
    }

    final amzDateValues = req.headers['x-amz-date'];
    if (amzDateValues == null || amzDateValues.length != 1) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message: 'Missing or duplicate x-amz-date header.',
      );
    }
    final dateIso = trimallHeaderValue(amzDateValues.first);
    final reqTsSecs = _parseSigV4TimestampSeconds(dateIso);
    if (reqTsSecs == null) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message: 'Invalid x-amz-date format; expected YYYYMMDDTHHMMSSZ.',
      );
    }
    if (dateIso.substring(0, 8) != dateStamp) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message: 'x-amz-date does not match credential scope date.',
      );
    }

    final effectiveNowMs =
        nowMs ?? DateTime.now().toUtc().millisecondsSinceEpoch;
    final nowSecs = _floorDivSecs(effectiveNowMs);
    if (reqTsSecs < nowSecs - kSigV4MaxClockSkewSecs ||
        reqTsSecs > nowSecs + kSigV4MaxClockSkewSecs) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.requestTimeTooSkewed,
        accessKey: accessKey,
        requestTimestampSeconds: reqTsSecs,
        message: 'The difference between the request time and the current time is too large.',
      );
    }

    final shaValues = req.headers['x-amz-content-sha256'];
    if (shaValues == null || shaValues.length != 1) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message: 'Missing or duplicate x-amz-content-sha256 header.',
      );
    }
    final payloadHash = trimallHeaderValue(shaValues.first);
    final computedBodyHash = sha256.convert(bodyBytes).toString();
    if (payloadHash == 'UNSIGNED-PAYLOAD') {
      if (isControlPlane && bodyBytes.isNotEmpty) {
        return S3SigV4VerifyResult(
          status: S3SigV4AuthStatus.accessDenied,
          accessKey: accessKey,
          message: 'UNSIGNED-PAYLOAD is not permitted for non-empty control-plane bodies.',
        );
      }
    } else if (!_isLowercaseHex64(payloadHash) ||
        payloadHash != computedBodyHash) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message: 'x-amz-content-sha256 does not match the SHA-256 digest of the request body.',
      );
    }

    final canonicalQuery = canonicalizeQueryStrict(req.requestedUri.query);
    if (canonicalQuery == null) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message: 'Invalid percent-encoding in query string.',
      );
    }

    if (accessKey.contains('INVALID') || accessKey.contains('REVOKED')) {
      return const S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.invalidAccessKeyId,
        message:
            'The AWS Access Key Id you provided does not exist in our records.',
      );
    }
    final secretKey = credentials[accessKey];
    if (secretKey == null) {
      return const S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.invalidAccessKeyId,
        message:
            'The AWS Access Key Id you provided does not exist in our records.',
      );
    }

    if (!_isLowercaseHex64(providedSignature)) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.signatureDoesNotMatch,
        accessKey: accessKey,
        message: 'SigV4 signature must be 64 lowercase hexadecimal characters.',
      );
    }

    final method = req.method.toUpperCase();
    // Use requestedUri.path so percent-encoded characters (such as `%20`) match
    // the exact canonical URI signed by the Rust SigV4 client.
    final rawUriPath = req.requestedUri.path;
    final canonicalUri = rawUriPath.isEmpty ? '/' : rawUriPath;

    final canonicalRequest =
        '$method\n'
        '$canonicalUri\n'
        '$canonicalQuery\n'
        '${canonicalHeadersBuf.toString()}\n'
        '$signedHeadersRaw\n'
        '$payloadHash';

    final canonicalRequestHash = sha256
        .convert(utf8.encode(canonicalRequest))
        .toString();
    final credentialScope = '$dateStamp/$region/$service/aws4_request';
    final stringToSign =
        'AWS4-HMAC-SHA256\n'
        '$dateIso\n'
        '$credentialScope\n'
        '$canonicalRequestHash';

    final kDate = Hmac(
      sha256,
      utf8.encode('AWS4$secretKey'),
    ).convert(utf8.encode(dateStamp)).bytes;
    final kRegion = Hmac(sha256, kDate).convert(utf8.encode(region)).bytes;
    final kService = Hmac(sha256, kRegion).convert(utf8.encode(service)).bytes;
    final kSigning = Hmac(
      sha256,
      kService,
    ).convert(utf8.encode('aws4_request')).bytes;
    final expectedSignature = Hmac(
      sha256,
      kSigning,
    ).convert(utf8.encode(stringToSign)).toString().toLowerCase();

    if (!_constantTimeEquals(providedSignature, expectedSignature)) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.signatureDoesNotMatch,
        accessKey: accessKey,
        requestTimestampSeconds: reqTsSecs,
        message: 'The request signature we calculated does not match the signature you provided.',
      );
    }

    return S3SigV4VerifyResult(
      status: S3SigV4AuthStatus.valid,
      accessKey: accessKey,
      requestTimestampSeconds: reqTsSecs,
      signatureHex: providedSignature,
    );
  }

  static bool _constantTimeEquals(String a, String b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
    }
    return diff == 0;
  }

  static S3SigV4AuthStatus verifyRequestSigV4({
    required HttpRequest req,
    required Uint8List bodyBytes,
    required Map<String, String> credentials,
    int? nowMs,
    bool isControlPlane = false,
  }) {
    return verifyRequestSigV4Detailed(
      req: req,
      bodyBytes: bodyBytes,
      credentials: credentials,
      nowMs: nowMs,
      isControlPlane: isControlPlane,
    ).status;
  }

  bool _checkAndRecordReplay({
    required String accessKey,
    required int requestTimestampSeconds,
    required String signatureHex,
    required int nowMs,
  }) {
    _replayCache.removeWhere((_, expiresAtMs) => expiresAtMs <= nowMs);
    final keyMaterial =
        's3nomi-sigv4-mutating-replay-v1\x00$accessKey\x00$requestTimestampSeconds\x00$signatureHex';
    final digest = sha256.convert(utf8.encode(keyMaterial)).toString();
    final existingExpiry = _replayCache[digest];
    if (existingExpiry != null && existingExpiry > nowMs) {
      return false;
    }
    final reqTsMs = requestTimestampSeconds * 1000;
    _replayCache[digest] = math.max(
      nowMs + kSigV4ReplayWindowMs,
      reqTsMs + (kSigV4MaxClockSkewSecs * 1000),
    );
    return true;
  }

  String? _resolveTenantForAccessKey(String? accessKey) {
    if (accessKey == null || accessKey.isEmpty) return null;
    return tenantByAccessKey[accessKey] ?? 'test-tenant';
  }

  bool _isBucketOwnedByOtherTenant(String? callerTenant, String bucket) {
    if (callerTenant == null || callerTenant.isEmpty) return false;
    final owner = bucketOwners[bucket];
    return owner != null && owner != callerTenant;
  }

  void _commitBucketOwner(String? callerTenant, String bucket) {
    if (callerTenant != null && callerTenant.isNotEmpty) {
      bucketOwners.putIfAbsent(bucket, () => callerTenant);
    }
  }

  void _cleanupEphemeralBucketIfEmpty(String bucket) {
    final spooledSync = spooledSyncKeysByBucket[bucket];
    if (spooledSync != null && spooledSync.isEmpty) {
      spooledSyncKeysByBucket.remove(bucket);
    }
    final spooledStandalone = spooledStandaloneKeysByBucket[bucket];
    if (spooledStandalone != null && spooledStandalone.isEmpty) {
      spooledStandaloneKeysByBucket.remove(bucket);
    }
    final hasObjects = buckets[bucket]?.isNotEmpty ?? false;
    final hasSpooledSync = spooledSyncKeysByBucket[bucket]?.isNotEmpty ?? false;
    final hasSpooledStandalone =
        spooledStandaloneKeysByBucket[bucket]?.isNotEmpty ?? false;
    final hasMultipart = multipartUploadMeta.values.any(
      (m) => m.bucket == bucket,
    );
    final hasVersioning = bucketVersioning.containsKey(bucket);
    if (!persistentBuckets.contains(bucket) &&
        !hasObjects &&
        !hasSpooledSync &&
        !hasSpooledStandalone &&
        !hasMultipart &&
        !hasVersioning) {
      buckets.remove(bucket);
      bucketOwners.remove(bucket);
    }
  }

  Future<void> _sendJsonError(
    HttpRequest req,
    int statusCode,
    String message,
  ) async {
    req.response
      ..statusCode = statusCode
      ..headers.contentType = ContentType.json
      ..write(jsonEncode(<String, Object?>{'error': message}));
    await req.response.close();
  }

  Map<String, Object?> handleControlCommand(
    String action,
    Map<Object?, Object?> payload,
  ) {
    switch (action) {
      case 'ping':
        return const <String, Object?>{'ok': true};

      case 'reset':
        reset();
        return const <String, Object?>{'ok': true};

      case 'configure_engine':
        final rawBuckets = payload['initialPersistentBuckets'];
        if (rawBuckets is List) {
          _initialPersistentBuckets
            ..clear()
            ..addAll(
              rawBuckets.map((b) => '$b'.trim()).where((b) => b.isNotEmpty),
            );
        }
        if (payload.containsKey('verifySigV4')) {
          _initialVerifySigV4 = payload['verifySigV4'] as bool? ?? true;
        }
        if (payload.containsKey('autoCommitSpooledOnManifest')) {
          _initialAutoCommitSpooledOnManifest =
              payload['autoCommitSpooledOnManifest'] as bool? ?? false;
        }
        if (payload.containsKey('syncCommitTimeoutMode')) {
          _initialSyncCommitTimeoutMode =
              payload['syncCommitTimeoutMode'] as bool? ?? false;
        }
        if (payload.containsKey('timeoutPresetServer')) {
          _initialTimeoutPresetServer =
              payload['timeoutPresetServer'] as bool? ?? false;
        }
        if (payload.containsKey('enforceZeroKnowledgeInspection')) {
          _initialEnforceZeroKnowledge =
              payload['enforceZeroKnowledgeInspection'] as bool? ?? false;
        }
        if (payload.containsKey('sharesEligible')) {
          _initialSharesEligible = payload['sharesEligible'] as bool? ?? false;
        }
        reset();
        return const <String, Object?>{'ok': true};

      case 'set_enforce_zero_knowledge':
        final enabled = payload['enabled'] as bool? ?? false;
        _initialEnforceZeroKnowledge = enabled;
        enforceZeroKnowledgeInspection = enabled;
        return const <String, Object?>{'ok': true};

      case 'register_key':
        final ak = (payload['accessKey'] as String? ?? '').trim();
        final sk = (payload['secretKey'] as String? ?? '').trim();
        final tenant = (payload['tenant'] as String? ?? '').trim();
        if (ak.isNotEmpty && sk.isNotEmpty) {
          credentials[ak] = sk;
          if (tenant.isNotEmpty) {
            tenantByAccessKey[ak] = tenant;
            knownTenants.add(tenant);
          } else {
            tenantByAccessKey.putIfAbsent(ak, () => 'test-tenant');
          }
        }
        return const <String, Object?>{'ok': true};

      case 'delete_object':
        final bucket = (payload['bucket'] as String? ?? '').trim();
        final key = (payload['key'] as String? ?? '').replaceAll(
          RegExp(r'^/+'),
          '',
        );
        final removed = buckets[bucket]?.remove(key) != null;
        return <String, Object?>{'ok': true, 'removed': removed};

      case 'seed':
        final bucket = (payload['bucket'] as String? ?? 'test-bucket').trim();
        final rawKey = payload['key'] as String? ?? '';
        final key = rawKey.replaceAll(RegExp(r'^/+'), '');
        final seedOwnerTenant =
            (payload['ownerTenant'] as String? ??
                    payload['tenant'] as String? ??
                    '')
                .trim();
        if (seedOwnerTenant.isNotEmpty && bucket.isNotEmpty) {
          bucketOwners[bucket] = seedOwnerTenant;
          knownTenants.add(seedOwnerTenant);
        }
        if (key.trim().isNotEmpty && bucket.isNotEmpty) {
          final size = (payload['size'] as num?)?.toInt() ?? 0;
          final dataMap = payload['dataMap'] as String? ?? 'spooled';
          final batchOffset = (payload['batchOffset'] as num?)?.toInt() ?? 0;
          final fileLength = (payload['fileLength'] as num?)?.toInt();
          final standalone = payload['standalone'] as bool? ?? false;
          final etagOverride = payload['etagOverride'] as String?;
          final s3nBind = payload['s3nBind'] as String?;
          final rawCustomMeta = payload['customMeta'];
          final customMeta = <String, String>{
            if (rawCustomMeta is Map)
              for (final e in rawCustomMeta.entries)
                '${e.key}'.toLowerCase(): '${e.value}',
          };
          Uint8List bytes;
          final directBytes = payload['bytes'];
          final rawB64 = payload['bytesBase64'] as String?;
          if (directBytes is Uint8List) {
            bytes = directBytes;
          } else if (directBytes is List<int>) {
            bytes = Uint8List.fromList(directBytes);
          } else if (rawB64 != null && rawB64.isNotEmpty) {
            bytes = Uint8List.fromList(base64Decode(rawB64));
          } else {
            bytes = Uint8List(0);
          }
          buckets.putIfAbsent(
            bucket,
            () => <String, S3MockStoredObject>{},
          )[key] = S3MockStoredObject(
            key: key,
            bytes: bytes,
            size: size,
            dataMap: dataMap,
            batchOffset: batchOffset,
            fileLength: fileLength,
            standalone: standalone,
            etagOverride: etagOverride,
            s3nBind: s3nBind,
            customMeta: customMeta,
          );
        }
        return const <String, Object?>{'ok': true};

      case 'update_object_metadata':
        final bucket = (payload['bucket'] as String? ?? '').trim();
        final key = (payload['key'] as String? ?? '').replaceAll(
          RegExp(r'^/+'),
          '',
        );
        final existing = buckets[bucket]?[key];
        if (existing != null) {
          final rawCustomMeta = payload['customMeta'];
          final customMeta = rawCustomMeta is Map
              ? <String, String>{
                  for (final e in rawCustomMeta.entries)
                    '${e.key}'.toLowerCase(): '${e.value}',
                }
              : null;
          buckets[bucket]![key] = existing.copyWith(
            dataMap: payload['dataMap'] as String?,
            batchOffset: (payload['batchOffset'] as num?)?.toInt(),
            fileLength: (payload['fileLength'] as num?)?.toInt(),
            standalone: payload['standalone'] as bool?,
            etagOverride: payload['etagOverride'] as String?,
            s3nBind: payload['s3nBind'] as String?,
            clearS3nBind: payload['clearS3nBind'] == true,
            customMeta: customMeta,
          );
        }
        return const <String, Object?>{'ok': true};

      case 'get_stored_object':
        final bucket = (payload['bucket'] as String? ?? '').trim();
        final key = payload['key'] as String? ?? '';
        final obj = buckets[bucket]?[key];
        if (obj == null) {
          return const <String, Object?>{'ok': true, 'exists': false};
        }
        final encodeBase64 = payload['encodeBase64'] as bool? ?? false;
        return <String, Object?>{
          'ok': true,
          'exists': true,
          'size': obj.size,
          'dataMap': obj.dataMap,
          'batchOffset': obj.batchOffset,
          'fileLength': obj.fileLength,
          'standalone': obj.standalone,
          if (obj.s3nBind != null) 's3nBind': obj.s3nBind,
          if (obj.customMeta.isNotEmpty) 'customMeta': obj.customMeta,
          if (encodeBase64)
            'bytesBase64': base64Encode(obj.bytes)
          else
            'bytes': obj.bytes,
        };

      case 'set_mock_now_ms':
        mockNowMsOverride = (payload['nowMs'] as num?)?.toInt();
        return const <String, Object?>{'ok': true};

      case 'set_put_delay':
        putDelayMs = ((payload['delayMs'] as num?)?.toInt() ?? 0).clamp(
          0,
          10000,
        );
        return const <String, Object?>{'ok': true};

      case 'set_default_put_batch_offset':
        defaultPutBatchOffset = (payload['batchOffset'] as num?)?.toInt() ?? 0;
        return const <String, Object?>{'ok': true};

      case 'set_list_page_size':
        final rawSize = (payload['pageSize'] as num?)?.toInt();
        listPageSize = (rawSize != null && rawSize > 0) ? rawSize : null;
        return const <String, Object?>{'ok': true};

      case 'set_manifest_page_size':
        final rawSize = (payload['pageSize'] as num?)?.toInt();
        manifestPageSize = (rawSize != null && rawSize > 0) ? rawSize : null;
        return const <String, Object?>{'ok': true};

      case 'set_manifest_ndjson_error':
        final rawErr = payload['error'];
        if (rawErr is Map) {
          manifestNdjsonStreamError = <String, Object?>{
            for (final entry in rawErr.entries) '${entry.key}': entry.value,
          };
        } else {
          manifestNdjsonStreamError = null;
        }
        return const <String, Object?>{'ok': true};

      case 'set_gateway_tenant':
        final rawHdr = payload['tenantHeader'] as String?;
        final rawOwner = payload['ownerId'] as String?;
        gatewayTenantHeader = (rawHdr != null && rawHdr.trim().isNotEmpty)
            ? rawHdr.trim()
            : null;
        gatewayOwnerId = (rawOwner != null && rawOwner.trim().isNotEmpty)
            ? rawOwner.trim()
            : null;
        if (gatewayTenantHeader != null) {
          knownTenants.add(gatewayTenantHeader!);
        }
        if (gatewayOwnerId != null) {
          knownTenants.add(gatewayOwnerId!);
        }
        tenantQuotaHeaders.clear();
        final rawQuotaHdrs = payload['quotaHeaders'];
        if (rawQuotaHdrs is Map) {
          for (final entry in rawQuotaHdrs.entries) {
            tenantQuotaHeaders['${entry.key}'] = '${entry.value}';
          }
        }
        return const <String, Object?>{'ok': true};

      case 'set_metrics_auth':
        final rawToken = payload['activeToken'] as String?;
        activeMetricsToken = (rawToken != null && rawToken.isNotEmpty)
            ? rawToken
            : null;
        forbiddenMetricsTokens.clear();
        final rawForbidden = payload['forbiddenTokens'];
        if (rawForbidden is List) {
          for (final t in rawForbidden) {
            final clean = '$t';
            if (clean.isNotEmpty) forbiddenMetricsTokens.add(clean);
          }
        }
        metricsBodyOverride = payload['metricsBodyOverride'] as String?;
        return const <String, Object?>{'ok': true};

      case 'set_extra_listed_buckets':
        extraListedBuckets.clear();
        final rawBuckets = payload['buckets'];
        if (rawBuckets is List) {
          for (final b in rawBuckets) {
            final clean = '$b'.trim();
            if (clean.isNotEmpty) extraListedBuckets.add(clean);
          }
        }
        return const <String, Object?>{'ok': true};

      case 'commit_spooled':
        final targetBucket = (payload['bucket'] as String?)?.trim();
        var committedCount = 0;
        for (final bucketEntry in buckets.entries) {
          if (targetBucket != null &&
              targetBucket.isNotEmpty &&
              bucketEntry.key != targetBucket) {
            continue;
          }
          for (final objEntry in bucketEntry.value.entries.toList()) {
            final obj = objEntry.value;
            if (obj.dataMap.isEmpty || obj.dataMap == 'spooled') {
              bucketEntry.value[objEntry.key] = obj.copyWith(
                dataMap: _buildCommittedDatamap(bucketEntry.key, obj.key),
              );
              committedCount++;
            }
          }
        }
        return <String, Object?>{'ok': true, 'committed': committedCount};

      case 'set_persistent_buckets':
        final rawBuckets = payload['buckets'];
        if (rawBuckets is List) {
          for (final b in rawBuckets) {
            final clean = '$b'.trim();
            if (clean.isNotEmpty) {
              persistentBuckets.add(clean);
              buckets.putIfAbsent(clean, () => <String, S3MockStoredObject>{});
            }
          }
        }
        return const <String, Object?>{'ok': true};

      case 'set_manifest_override':
        final bucket = (payload['bucket'] as String? ?? '').trim();
        final jsonBody = payload['jsonBody'] as String?;
        if (bucket.isNotEmpty) {
          if (jsonBody == null) {
            manifestOverrides.remove(bucket);
          } else {
            manifestOverrides[bucket] = jsonBody;
          }
        }
        return const <String, Object?>{'ok': true};

      case 'add_fault_rule':
        faultRules.add(S3MockFaultRule.fromJson(payload));
        return const <String, Object?>{'ok': true};

      case 'clear_fault_rules':
        faultRules.clear();
        return const <String, Object?>{'ok': true};

      case 'get_recorded_requests':
        return <String, Object?>{
          'ok': true,
          'requests': recordedRequests.map((r) => r.toJson()).toList(),
        };

      case 'clear_recorded_requests':
        recordedRequests.clear();
        return const <String, Object?>{'ok': true};

      case 'seed_multipart_upload':
        final bucket = (payload['bucket'] as String? ?? 'test-bucket').trim();
        final rawKey = payload['key'] as String? ?? '';
        final key = rawKey.replaceAll(RegExp(r'^/+'), '');
        final seedOwnerTenant =
            (payload['ownerTenant'] as String? ??
                    payload['tenant'] as String? ??
                    '')
                .trim();
        if (seedOwnerTenant.isNotEmpty && bucket.isNotEmpty) {
          bucketOwners[bucket] = seedOwnerTenant;
          knownTenants.add(seedOwnerTenant);
        }
        final uploadId = (payload['uploadId'] as String? ?? '').trim();
        final initiated =
            (payload['initiatedIso8601'] as String? ?? '').trim().isNotEmpty
            ? (payload['initiatedIso8601'] as String).trim()
            : DateTime.now().toUtc().toIso8601String();
        if (bucket.isNotEmpty && key.isNotEmpty && uploadId.isNotEmpty) {
          buckets.putIfAbsent(bucket, () => <String, S3MockStoredObject>{});
          multipartUploads[uploadId] = <int, Uint8List>{};
          multipartUploadMeta[uploadId] = S3MockMultipartMeta(
            bucket: bucket,
            key: key,
            initiatedIso8601: initiated,
          );
        }
        return const <String, Object?>{'ok': true};

      case 'get_active_multipart_uploads':
        final filterBucket = (payload['bucket'] as String? ?? '').trim();
        final list = <Map<String, Object?>>[];
        for (final entry in multipartUploadMeta.entries) {
          final meta = entry.value;
          if (filterBucket.isNotEmpty && meta.bucket != filterBucket) {
            continue;
          }
          list.add(<String, Object?>{
            'bucket': meta.bucket,
            'key': meta.key,
            'uploadId': entry.key,
            'initiated': meta.initiatedIso8601,
          });
        }
        list.sort((a, b) {
          final cmpKey = '${a['key']}'.compareTo('${b['key']}');
          if (cmpKey != 0) return cmpKey;
          return '${a['uploadId']}'.compareTo('${b['uploadId']}');
        });
        return <String, Object?>{'ok': true, 'uploads': list};

      case 'mode':
      case 'set_timeout_mode':
        final timeout = payload['timeout'] as bool? ?? true;
        syncCommitTimeoutMode = timeout;
        if (timeout) {
          spooledSyncKeysByBucket.clear();
          spooledStandaloneKeysByBucket.clear();
        }
        return const <String, Object?>{'ok': true};

      case 'set_shares_eligible':
        sharesEligible = payload['eligible'] as bool? ?? false;
        return const <String, Object?>{'ok': true};

      case 'init_fixture':
        final bucket = (payload['bucket'] as String? ?? 'driver-bucket').trim();
        final tenant = (payload['tenant'] as String? ?? 'driver-tenant').trim();
        final ak = (payload['accessKey'] as String? ?? 'AKIA_FIXTURE_S3NOMI')
            .trim();
        final sk =
            (payload['secretKey'] as String? ?? 'SECRET_FIXTURE_KEY_S3NOMI')
                .trim();
        final token = payload['metricsToken'] as String?;
        reset();
        for (final b in <String>{
          'b.test',
          'b_test',
          if (bucket.isNotEmpty) bucket,
        }) {
          persistentBuckets.add(b);
          buckets.putIfAbsent(b, () => <String, S3MockStoredObject>{});
        }
        if (tenant.isNotEmpty) {
          knownTenants.add(tenant);
          for (final b in <String>{if (bucket.isNotEmpty) bucket}) {
            bucketOwners[b] = tenant;
          }
        }
        if (token != null) {
          activeMetricsToken = token.isEmpty ? null : token;
        }
        if (ak.isNotEmpty && sk.isNotEmpty) {
          credentials[ak] = sk;
          if (tenant.isNotEmpty) {
            tenantByAccessKey[ak] = tenant;
          }
        }
        return const <String, Object?>{'ok': true};

      case 'onboard_tenant':
        final bucket = (payload['bucket'] as String? ?? 'driver-bucket').trim();
        final tenant = (payload['tenant'] as String? ?? 'driver-tenant').trim();
        final ak = (payload['accessKey'] as String? ?? '').trim();
        final sk = (payload['secretKey'] as String? ?? '').trim();
        final token = payload['metricsToken'] as String?;
        if (token != null) {
          activeMetricsToken = token.isEmpty ? null : token;
        }
        if (bucket.isNotEmpty) {
          persistentBuckets.add(bucket);
          buckets.putIfAbsent(bucket, () => <String, S3MockStoredObject>{});
          if (tenant.isNotEmpty) {
            bucketOwners[bucket] = tenant;
          }
        }
        if (tenant.isNotEmpty) {
          knownTenants.add(tenant);
        }
        if (ak.isNotEmpty && sk.isNotEmpty) {
          credentials[ak] = sk;
          if (tenant.isNotEmpty) {
            tenantByAccessKey[ak] = tenant;
          }
        }
        return const <String, Object?>{'ok': true};

      case 'disable_share_legal':
        final shareId = (payload['shareId'] ?? payload['share_id'] ?? '')
            .toString()
            .trim();
        final disabled = payload['disabled'] as bool? ?? true;
        final share = shares[shareId];
        if (share != null) {
          share.adminDisabledLegal = disabled;
          if (disabled) {
            share.restoreEligibleAfterMs = _nowMs() + 14 * 86400000;
            share.sealedBytes.fillRange(0, share.sealedBytes.length, 0);
          } else {
            share.restoreEligibleAfterMs = null;
          }
        }
        return <String, Object?>{
          'ok': share != null,
          'shareId': shareId,
          'disabled': disabled,
        };

      case 'set_admin_token':
        final tok = (payload['token'] as String?)?.trim();
        adminBearerToken = (tok == null || tok.isEmpty) ? null : tok;
        return const <String, Object?>{'ok': true};

      case 'set_tenant_deactivation':
        final tenant = (payload['tenant'] as String? ?? 'test-tenant').trim();
        final reason = (payload['reason'] as String?)?.trim();
        if (reason == null || reason.isEmpty) {
          deactivatedTenants.remove(tenant);
          tenantDeactivationReasons.remove(tenant);
        } else {
          deactivatedTenants.add(tenant);
          tenantDeactivationReasons[tenant] = reason;
        }
        return <String, Object?>{
          'ok': true,
          'tenant': tenant,
          'reason': reason,
        };

      case 'get_manifest_rescue_bytes':
        final tenant = (payload['tenant'] as String? ?? 'test-tenant').trim();
        return <String, Object?>{
          'ok': true,
          'tenant': tenant,
          'bytes': manifestRescueBytesByTenant[tenant] ?? 0,
        };

      case 'get_published_release_witness':
        return <String, Object?>{
          'ok': true,
          'witness': publishedReleaseWitness,
        };

      case 'seed_account_notices':
        final rawList = payload['notices'];
        accountNotices.clear();
        if (rawList is List) {
          for (final item in rawList) {
            if (item is Map) {
              accountNotices.add(item.map((k, v) => MapEntry('$k', v)));
            }
          }
        }
        return <String, Object?>{'ok': true, 'count': accountNotices.length};

      case 'set_pending_notices_count':
        final rawCount = (payload['count'] as num?)?.toInt();
        pendingNoticesHeaderOverride = rawCount;
        return <String, Object?>{
          'ok': true,
          'count': pendingNoticesHeaderOverride,
        };

      case 'set_lapsed_natural_expiry':
        lapsedNaturalExpiryMode = payload['enabled'] == true;
        return <String, Object?>{
          'ok': true,
          'enabled': lapsedNaturalExpiryMode,
        };

      case 'set_bucket_versioning':
        final bucket = (payload['bucket'] as String? ?? '').trim();
        final status = (payload['status'] as String? ?? 'Suspended').trim();
        final mode = (payload['mode'] as String? ?? 'economic').trim();
        if (bucket.isNotEmpty) {
          bucketVersioning[bucket] = <String, String>{
            'status': status,
            'mode': mode,
          };
        }
        return <String, Object?>{'ok': true, 'bucket': bucket};

      case 'get_bucket_versioning':
        final bucket = (payload['bucket'] as String? ?? '').trim();
        return <String, Object?>{
          'ok': true,
          'versioning': bucketVersioning[bucket],
        };

      case 'get_chunk_egress_stats':
        final tenant = (payload['tenant'] as String? ?? 'test-tenant').trim();
        return <String, Object?>{
          'ok': true,
          'tenant': tenant,
          'rawBytes': chunkRawBytesByTenant[tenant] ?? 0,
          'accountedBytes': chunkEgressBytesByTenant[tenant] ?? 0,
        };

      case 'get_object_egress_bytes':
        final tenant = (payload['tenant'] as String? ?? 'test-tenant').trim();
        return <String, Object?>{
          'ok': true,
          'tenant': tenant,
          'bytes': objectEgressBytesByTenant[tenant] ?? 0,
        };

      case 'put_raw_chunk':
        final xornameHex = (payload['xornameHex'] as String? ?? '')
            .trim()
            .toLowerCase();
        final rawB64 = payload['bytesBase64'] as String? ?? '';
        if (xornameHex.isNotEmpty) {
          chunksByXornameHex[xornameHex] = base64Decode(rawB64);
        }
        return <String, Object?>{'ok': true, 'xornameHex': xornameHex};

      case 'set_bucket_datamap_policy':
        final bucket = (payload['bucket'] as String? ?? '').trim();
        final mode = (payload['mode'] as String? ?? 'unconfigured').trim();
        final nowIso = DateTime.fromMillisecondsSinceEpoch(
          _nowMs(),
          isUtc: true,
        ).toIso8601String();
        if (bucket.isNotEmpty) {
          if (mode == 'unconfigured') {
            bucketDatamapPolicies.remove(bucket);
          } else if (mode == 'gateway_interop') {
            bucketDatamapPolicies[bucket] =
                S3MockBucketDataMapPolicy.gatewayInterop(
                  updatedAtIso8601: nowIso,
                );
          } else if (mode == 'tenant_sealed') {
            final pkB64 = (payload['pubkey'] as String? ?? '').trim();
            final decoded = S3MockDatamapCrypto.decodeAndValidatePubkeyB64(
              pkB64,
            );
            if (decoded == null) {
              return const <String, Object?>{
                'ok': false,
                'error': 'Invalid tenant DataMap public key',
              };
            }
            bucketDatamapPolicies[bucket] =
                S3MockBucketDataMapPolicy.tenantSealed(
                  pubkeyB64: decoded.canonicalB64,
                  fingerprintHex: decoded.fingerprintHex,
                  updatedAtIso8601: nowIso,
                );
          }
        }
        return <String, Object?>{'ok': true, 'bucket': bucket, 'mode': mode};

      default:
        return <String, Object?>{
          'ok': false,
          'error': 'Unknown control action: $action',
        };
    }
  }

  Future<void> handleHttpRequest(
    HttpRequest req, {
    bool enableHttpControlEndpoint = false,
  }) async {
    try {
      applyCorsHeaders(req);
      if (req.method == 'OPTIONS') {
        req.response.statusCode = 204;
        await req.response.close();
        return;
      }

      Uri effectiveUri;
      try {
        effectiveUri = req.requestedUri;
      } on HttpException {
        effectiveUri = req.uri;
      }
      final path = effectiveUri.path;
      final segments = effectiveUri.pathSegments
          .where((s) => s.isNotEmpty)
          .toList();

      final bodyBuilder = BytesBuilder(copy: false);
      await for (final chunk in req) {
        bodyBuilder.add(chunk);
      }
      final bodyBytes = bodyBuilder.takeBytes();

      if (enableHttpControlEndpoint && path.startsWith('/__test_control/')) {
        final action = path.substring('/__test_control/'.length);
        final Map<Object?, Object?> payload = bodyBytes.isNotEmpty
            ? (jsonDecode(utf8.decode(bodyBytes)) as Map<Object?, Object?>)
            : const <Object?, Object?>{};
        final result = handleControlCommand(action, payload);
        final encoded = utf8.encode(jsonEncode(result));
        req.response
          ..statusCode = (result['ok'] == true) ? 200 : 400
          ..headers.contentType = ContentType.json
          ..headers.set(HttpHeaders.connectionHeader, 'close')
          ..contentLength = encoded.length
          ..add(encoded);
        await req.response.close();
        return;
      }

      if (!_isMaintenanceExemptSegments(req.method.toUpperCase(), segments)) {
        _maybeAttachMaintenanceHeader(req);
      }

      _reqCounter++;
      final capturedHeaders = <String, String>{};
      req.headers.forEach((name, values) {
        capturedHeaders[name.toLowerCase()] = values.join(', ');
      });
      recordedRequests.add(
        S3MockRecordedRequest(
          method: req.method.toUpperCase(),
          path: path,
          rawPath: effectiveUri.path,
          query: effectiveUri.query,
          headers: capturedHeaders,
          bodyLength: bodyBytes.length,
        ),
      );

      // Decode bucket and object key upfront so fault rules can inspect object keys.
      // `req.uri.pathSegments` is already percent-decoded once by `dart:io` `Uri`,
      // so do not call `Uri.decodeComponent` a second time (which throws on non-ASCII UTF-8).
      String? decodedBucket;
      String? decodedObjectKey;
      if (segments.isNotEmpty && segments.first != '_s3nomi') {
        decodedBucket = segments.first;
        final rawKey = segments.skip(1).join('/');
        decodedObjectKey = (rawKey.isNotEmpty && path.endsWith('/'))
            ? '$rawKey/'
            : rawKey;
      }

      // Check non-truncation fault rules before /metrics or S3 dispatch
      S3MockFaultRule? matchedFault;
      for (final rule in faultRules) {
        if (rule.matchesRequest(
          reqMethod: req.method,
          reqPath: path,
          decodedObjectKey: decodedObjectKey,
          lookupHeader: req.headers.value,
        )) {
          matchedFault = rule;
          break;
        }
      }

      if (matchedFault != null &&
          !matchedFault.truncateHalfBody &&
          matchedFault.truncateAfterBytes == null) {
        matchedFault.consumeUse();
        if (matchedFault.delayMs > 0) {
          await Future<void>.delayed(
            Duration(milliseconds: matchedFault.delayMs),
          );
        }
        req.response.statusCode = matchedFault.statusCode;
        for (final h in matchedFault.responseHeaders.entries) {
          req.response.headers.set(h.key, h.value);
        }
        if (matchedFault.s3ErrorCode != null) {
          req.response.headers.contentType = ContentType('application', 'xml');
          final errMsg =
              matchedFault.s3ErrorMessage ?? matchedFault.s3ErrorCode!;
          req.response.write(
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Error><Code>${xmlEscape(matchedFault.s3ErrorCode!)}</Code>'
            '<Message>${xmlEscape(errMsg)}</Message>'
            '<Resource>${xmlEscape(path)}</Resource>'
            '<RequestId>tx-mock-fault-$_reqCounter</RequestId></Error>',
          );
        } else if (matchedFault.rawBody != null) {
          if (matchedFault.contentType != null) {
            req.response.headers.set('content-type', matchedFault.contentType!);
          }
          req.response.write(matchedFault.rawBody!);
        }
        await req.response.close();
        return;
      }

      if (req.method.toUpperCase() == 'GET' &&
          segments.length == 1 &&
          segments[0] == 'metrics') {
        await _handleMetrics(req);
        return;
      }

      // Loopback Bearer-authenticated `/_s3nomi/admin/*` control endpoints.
      if (segments.length >= 3 &&
          segments[0] == '_s3nomi' &&
          segments[1] == 'admin') {
        await _handleAdminRoute(req, segments, bodyBytes);
        return;
      }

      // Public pre-unlock `GET`/`HEAD /_s3nomi/maintenance` status endpoint.
      if (segments.length == 2 &&
          segments[0] == '_s3nomi' &&
          segments[1] == 'maintenance' &&
          (req.method == 'GET' || req.method == 'HEAD')) {
        await _handlePublicMaintenance(req, effectiveUri.query);
        return;
      }

      // Public / capability-only `/_s3nomi/shares/*` routes do not carry tenant SigV4 auth
      // (`HEAD`, `GET`, `POST /_s3nomi/shares/status`, `DELETE /_s3nomi/shares/{id}`).
      if (segments.length == 3 &&
          segments[0] == '_s3nomi' &&
          segments[1] == 'shares' &&
          (req.method == 'GET' ||
              req.method == 'HEAD' ||
              req.method == 'DELETE' ||
              (req.method == 'POST' && segments[2] == 'status'))) {
        _applySharesSecurityHeaders(req);
        final shareId = segments[2];
        if (req.method == 'HEAD') {
          await _handlePublicHeadShare(req, shareId);
        } else if (req.method == 'GET') {
          await _handlePublicGetShare(req, shareId);
        } else {
          await _handleAuthenticatedShares(req, segments, bodyBytes);
        }
        return;
      }

      // `/_s3nomi/datamap-key/{bucket}` handles its own strict SigV4 (401/403) JSON contract.
      if (segments.length >= 2 &&
          segments[0] == '_s3nomi' &&
          segments[1] == 'datamap-key') {
        await _handleDatamapKeyRoute(req, segments, bodyBytes);
        return;
      }

      // `/_s3nomi/chunks/{xorname}` handles its own strict SigV4 (401/403) JSON contract.
      if (segments.length >= 2 &&
          segments[0] == '_s3nomi' &&
          segments[1] == 'chunks') {
        await _handleBlindChunkRoute(req, segments);
        return;
      }

      final isControlPlaneRoute =
          segments.isNotEmpty && segments[0] == '_s3nomi';
      final isJsonControlRoute =
          segments.length >= 2 &&
          segments[0] == '_s3nomi' &&
          (segments[1] == 'shares' || segments[1] == 'notices');
      if (isJsonControlRoute) {
        _applySharesSecurityHeaders(req);
      }
      final methodUpper = req.method.toUpperCase();
      final nowMs = _nowMs();
      String? callerTenant;

      if (verifySigV4) {
        final authResult = verifyRequestSigV4Detailed(
          req: req,
          bodyBytes: bodyBytes,
          credentials: credentials,
          nowMs: nowMs,
          isControlPlane: isControlPlaneRoute,
        );
        if (authResult.status != S3SigV4AuthStatus.valid) {
          if (isJsonControlRoute) {
            await _sendJsonError(req, 403, authResult.message);
          } else {
            final code = switch (authResult.status) {
              S3SigV4AuthStatus.invalidAccessKeyId => 'InvalidAccessKeyId',
              S3SigV4AuthStatus.signatureDoesNotMatch =>
                'SignatureDoesNotMatch',
              S3SigV4AuthStatus.requestTimeTooSkewed => 'RequestTimeTooSkewed',
              S3SigV4AuthStatus.accessDenied => 'AccessDenied',
              S3SigV4AuthStatus.valid => 'AccessDenied',
            };
            await _sendS3ErrorXml(req, 403, code, authResult.message);
          }
          return;
        }
        final verifiedAk = authResult.accessKey!;
        final reqTsSecs = authResult.requestTimestampSeconds!;
        final sigHex = authResult.signatureHex!;
        if (_isMutatingMethod(methodUpper)) {
          final fresh = _checkAndRecordReplay(
            accessKey: verifiedAk,
            requestTimestampSeconds: reqTsSecs,
            signatureHex: sigHex,
            nowMs: nowMs,
          );
          if (!fresh) {
            const msg = 'Forbidden: Replayed SigV4 mutating request signature';
            if (isJsonControlRoute) {
              await _sendJsonError(req, 403, msg);
            } else {
              await _sendS3ErrorXml(req, 403, 'AccessDenied', msg);
            }
            return;
          }
        }
        callerTenant = _resolveTenantForAccessKey(verifiedAk);
      }

      final effectiveDeactReason = _effectiveDeactivationReason(callerTenant);
      _applyAdvisoryHeaders(
        req,
        callerTenant: callerTenant,
        includeSharesEligible: false,
      );

      if (req.method == 'GET' && segments.isEmpty) {
        if (effectiveDeactReason != null) {
          await _sendDeactivatedS3Error(req, effectiveDeactReason);
          return;
        }
        await _handleListBuckets(req, callerTenant: callerTenant);
        return;
      }

      if ((req.method == 'GET' || req.method == 'HEAD') &&
          segments.length >= 3 &&
          segments[0] == '_s3nomi' &&
          segments[1] == 'manifest') {
        if (effectiveDeactReason == 'payment_revoked' ||
            effectiveDeactReason == 'suspended_abuse') {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Account is deactivated ($effectiveDeactReason); manifest rescue is disabled',
          );
          return;
        }
        final targetBucket = segments[2];
        await _handleManifest(
          req,
          targetBucket,
          callerTenant: callerTenant,
          deactivationReason: effectiveDeactReason,
        );
        return;
      }

      if (segments.length >= 2 &&
          segments[0] == '_s3nomi' &&
          segments[1] == 'shares') {
        await _handleAuthenticatedShares(
          req,
          segments,
          bodyBytes,
          callerTenant: callerTenant,
        );
        return;
      }

      if (segments.length >= 2 &&
          segments[0] == '_s3nomi' &&
          segments[1] == 'notices') {
        await _handleAccountNotices(req, segments, callerTenant: callerTenant);
        return;
      }

      if (effectiveDeactReason != null) {
        await _sendDeactivatedS3Error(req, effectiveDeactReason);
        return;
      }

      if (segments.isEmpty || decodedBucket == null) {
        req.response.statusCode = 404;
        await req.response.close();
        return;
      }

      final bucket = decodedBucket;
      final key = decodedObjectKey ?? '';

      if (key.isEmpty && req.uri.queryParameters.containsKey('versioning')) {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        await _handleBucketVersioning(
          req,
          bucket,
          bodyBytes,
          callerTenant: callerTenant,
        );
        return;
      }

      // CreateBucket supports optional inline `x-s3nomi-datamap-pubkey` bootstrap.
      if (req.method == 'PUT' && key.isEmpty) {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        if (!_isValidS3BucketName(bucket)) {
          await _sendS3ErrorXml(
            req,
            400,
            'InvalidBucketName',
            'The specified bucket is not valid',
          );
          return;
        }
        final parsedPk = await _parseAndRejectDatamapPubkeyHeader(req);
        if (parsedPk.failed) return;
        if (parsedPk.policy != null) {
          final existing = bucketDatamapPolicies[bucket];
          final conflict = _validateDatamapPolicyTransition(
            bucket: bucket,
            current: existing ?? const S3MockBucketDataMapPolicy.unconfigured(),
            next: parsedPk.policy!,
            inlineBootstrap: true,
          );
          if (conflict != null) {
            await _sendS3ErrorXml(
              req,
              409,
              'BucketDataMapPolicyConflict',
              conflict,
            );
            return;
          }
          bucketDatamapPolicies[bucket] = parsedPk.policy!;
          req.response.headers.set(
            'x-s3nomi-datamap-encryption',
            'tenant-sealed-v1',
          );
        }
        buckets.putIfAbsent(bucket, () => <String, S3MockStoredObject>{});
        _commitBucketOwner(callerTenant, bucket);
        req.response.statusCode = 200;
        req.response.headers.set('location', '/$bucket');
        await req.response.close();
        return;
      }

      if (req.method == 'DELETE' && key.isEmpty) {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        req.response.statusCode = 501;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.write(
          '<Error><Code>NotImplemented</Code>'
          '<Message>Bucket operations are not implemented; buckets are provisioned lazily on PutObject</Message></Error>',
        );
        await req.response.close();
        return;
      }

      if (req.method == 'POST' &&
          key.isEmpty &&
          req.uri.queryParameters.containsKey('delete')) {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        await _sendS3ErrorXml(
          req,
          501,
          'NotImplemented',
          'Batch DeleteObjects is not implemented; delete objects individually via DELETE /{bucket}/{key}',
        );
        return;
      }

      if (req.method == 'HEAD' && key.isEmpty) {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        final exists =
            buckets.containsKey(bucket) || persistentBuckets.contains(bucket);
        if (!exists) {
          await _sendS3ErrorXml(
            req,
            404,
            'NoSuchBucket',
            'The specified bucket does not exist',
          );
          return;
        }
        req.response.statusCode = 200;
        _maybeAttachSharesEligibleHeader(req, callerTenant: callerTenant);
        await req.response.close();
        return;
      }

      if (req.method == 'GET' && key.isEmpty) {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        if (req.uri.queryParameters.containsKey('location')) {
          if (!buckets.containsKey(bucket) &&
              !persistentBuckets.contains(bucket)) {
            await _sendS3ErrorXml(
              req,
              404,
              'NoSuchBucket',
              'The specified bucket does not exist',
            );
            return;
          }
          req.response.statusCode = 200;
          req.response.headers.contentType = ContentType('application', 'xml');
          req.response.write(
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>',
          );
          await req.response.close();
          return;
        }
        if (req.uri.queryParameters.containsKey('uploads')) {
          await _handleListMultipartUploads(req, bucket);
          return;
        }
        await _handleListObjectsV2(req, bucket, callerTenant: callerTenant);
        return;
      }

      if (req.method == 'POST' &&
          key.isNotEmpty &&
          req.uri.queryParameters.containsKey('uploads')) {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        if (_hasUnsupportedSseHeader(req)) {
          await _sendUnsupportedSseError(req);
          return;
        }
        final parsedPk = await _parseAndRejectDatamapPubkeyHeader(req);
        if (parsedPk.failed) return;
        if (parsedPk.policy != null) {
          final existing = bucketDatamapPolicies[bucket];
          final conflict = _validateDatamapPolicyTransition(
            bucket: bucket,
            current: existing ?? const S3MockBucketDataMapPolicy.unconfigured(),
            next: parsedPk.policy!,
            inlineBootstrap: true,
          );
          if (conflict != null) {
            await _sendS3ErrorXml(
              req,
              409,
              'BucketDataMapPolicyConflict',
              conflict,
            );
            return;
          }
          bucketDatamapPolicies[bucket] = parsedPk.policy!;
        }
        final uploadId = 'mpu-${++_mpuCounter}';
        final standalone =
            !key.endsWith('/') && _isStandaloneCommitRequested(req);
        final s3nBind = _extractS3nBindHeader(req);
        final customMeta = _extractCustomMeta(req);
        multipartUploads[uploadId] = <int, Uint8List>{};
        multipartPartEtags[uploadId] = <int, String>{};
        multipartUploadMeta[uploadId] = S3MockMultipartMeta(
          bucket: bucket,
          key: key,
          initiatedIso8601: DateTime.now().toUtc().toIso8601String(),
          standalone: standalone,
          s3nBind: s3nBind,
          customMeta: customMeta,
        );
        _commitBucketOwner(callerTenant, bucket);
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.write(
          '<InitiateMultipartUploadResult>'
          '<Bucket>${xmlEscape(bucket)}</Bucket>'
          '<Key>${xmlEscape(key)}</Key>'
          '<UploadId>$uploadId</UploadId>'
          '</InitiateMultipartUploadResult>',
        );
        await req.response.close();
        return;
      }

      if (req.method == 'PUT' &&
          key.isNotEmpty &&
          req.uri.queryParameters.containsKey('uploadId')) {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        if (_hasUnsupportedSseHeader(req)) {
          await _sendUnsupportedSseError(req);
          return;
        }
        if (putDelayMs > 0) {
          await Future<void>.delayed(Duration(milliseconds: putDelayMs));
        }
        final uploadId = req.uri.queryParameters['uploadId']!;
        if (abortedUploadIds.contains(uploadId) ||
            completedUploadIds.contains(uploadId)) {
          await _sendS3ErrorXml(
            req,
            404,
            'NoSuchUpload',
            'Upload ID not found',
          );
          return;
        }
        final meta = multipartUploadMeta[uploadId];
        final parts = (meta != null && meta.bucket == bucket && meta.key == key)
            ? multipartUploads[uploadId]
            : null;
        if (parts == null) {
          await _sendS3ErrorXml(
            req,
            404,
            'NoSuchUpload',
            'Upload ID not found',
          );
          return;
        }
        final partNum =
            int.tryParse(req.uri.queryParameters['partNumber'] ?? '') ?? 0;
        if (partNum < 1 || partNum > 10000) {
          await _sendS3ErrorXml(
            req,
            400,
            'InvalidArgument',
            'Part number must be an integer between 1 and 10000, inclusive',
          );
          return;
        }
        final rawCopySource = req.headers.value('x-amz-copy-source');
        if (rawCopySource != null && rawCopySource.trim().isNotEmpty) {
          await _handleUploadPartCopy(
            req,
            bucket: bucket,
            key: key,
            uploadId: uploadId,
            partNum: partNum,
            rawCopySource: rawCopySource,
            callerTenant: callerTenant,
          );
          return;
        }
        if (enforceZeroKnowledgeInspection && !key.endsWith('/')) {
          final result = S3MockZkInspector.inspectPayload(
            bodyBytes,
            partNumber: partNum,
          );
          if (!result.ok) {
            await _sendS3ErrorXml(
              req,
              403,
              'AccessDenied',
              'Zero-knowledge enforcement: ${result.reason ?? "unencrypted or low-entropy upload part rejected"}',
            );
            return;
          }
        }
        // NOTE: Real s3nomi captures custom `x-amz-meta-*` strictly on PutObject and
        // CreateMultipartUpload — any `x-amz-meta-*` sent on UploadPart is ignored.
        final partEtag = blake3Hex(bodyBytes);
        parts[partNum] = bodyBytes;
        multipartPartEtags.putIfAbsent(
          uploadId,
          () => <int, String>{},
        )[partNum] = partEtag;
        req.response.statusCode = 200;
        req.response.headers.set('etag', '"$partEtag"');
        await req.response.close();
        return;
      }

      if (req.method == 'GET' &&
          key.isNotEmpty &&
          req.uri.queryParameters.containsKey('uploadId')) {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        final uploadId = req.uri.queryParameters['uploadId']!;
        if (abortedUploadIds.contains(uploadId) ||
            completedUploadIds.contains(uploadId)) {
          await _sendS3ErrorXml(
            req,
            404,
            'NoSuchUpload',
            'Upload ID not found',
          );
          return;
        }
        final meta = multipartUploadMeta[uploadId];
        final partsMap =
            (meta != null && meta.bucket == bucket && meta.key == key)
            ? multipartUploads[uploadId]
            : null;
        if (partsMap == null) {
          await _sendS3ErrorXml(
            req,
            404,
            'NoSuchUpload',
            'Upload ID not found',
          );
          return;
        }
        final partNumberMarker =
            int.tryParse(req.uri.queryParameters['part-number-marker'] ?? '') ??
            0;
        final rawMaxParts = int.tryParse(
          req.uri.queryParameters['max-parts'] ?? '',
        );
        final maxParts = (rawMaxParts != null && rawMaxParts >= 0)
            ? math.min(rawMaxParts, 1000)
            : 1000;
        final filteredPartNums =
            partsMap.keys.where((pn) => pn > partNumberMarker).toList()..sort();
        final isTruncated = filteredPartNums.length > maxParts;
        final pagePartNums = isTruncated
            ? filteredPartNums.sublist(0, maxParts)
            : filteredPartNums;
        final etagMap = multipartPartEtags[uploadId] ?? const <int, String>{};
        final sb = StringBuffer(
          '<?xml version="1.0" encoding="UTF-8"?><ListPartsResult>',
        );
        sb.write('<Bucket>${xmlEscape(bucket)}</Bucket>');
        sb.write('<Key>${xmlEscape(key)}</Key>');
        sb.write('<UploadId>${xmlEscape(uploadId)}</UploadId>');
        sb.write('<PartNumberMarker>$partNumberMarker</PartNumberMarker>');
        if (isTruncated && pagePartNums.isNotEmpty) {
          sb.write(
            '<NextPartNumberMarker>${pagePartNums.last}</NextPartNumberMarker>',
          );
        }
        sb.write('<MaxParts>$maxParts</MaxParts>');
        sb.write('<IsTruncated>$isTruncated</IsTruncated>');
        for (final pn in pagePartNums) {
          final bytes = partsMap[pn]!;
          final etag = etagMap[pn] ?? blake3Hex(bytes);
          sb.write(
            '<Part>'
            '<PartNumber>$pn</PartNumber>'
            '<ETag>"$etag"</ETag>'
            '<Size>${bytes.length}</Size>'
            '</Part>',
          );
        }
        sb.write('</ListPartsResult>');
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.write(sb.toString());
        await req.response.close();
        return;
      }

      if (req.method == 'POST' &&
          key.isNotEmpty &&
          req.uri.queryParameters.containsKey('uploadId')) {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        if (_hasUnsupportedSseHeader(req)) {
          await _sendUnsupportedSseError(req);
          return;
        }
        final uploadId = req.uri.queryParameters['uploadId']!;
        if (abortedUploadIds.contains(uploadId) ||
            completedUploadIds.contains(uploadId)) {
          await _sendS3ErrorXml(
            req,
            404,
            'NoSuchUpload',
            'Upload ID not found',
          );
          return;
        }
        final meta = multipartUploadMeta[uploadId];
        if (meta == null ||
            meta.bucket != bucket ||
            meta.key != key ||
            !multipartUploads.containsKey(uploadId)) {
          await _sendS3ErrorXml(
            req,
            404,
            'NoSuchUpload',
            'Upload ID not found',
          );
          return;
        }
        final partsMap = multipartUploads[uploadId]!;
        final etagMap = multipartPartEtags[uploadId] ?? const <int, String>{};
        final reqXml = utf8.decode(bodyBytes, allowMalformed: true);
        final partBlocks = RegExp(r'<Part>([\s\S]*?)</Part>')
            .allMatches(reqXml)
            .toList();
        final requestedParts = <int>[];
        if (partBlocks.isNotEmpty) {
          var prevPn = 0;
          for (final blockMatch in partBlocks) {
            final block = blockMatch.group(1)!;
            final pnMatch = RegExp(r'<PartNumber>\s*(-?\d+)\s*</PartNumber>')
                .firstMatch(block);
            final etagMatch = RegExp(r'<ETag>([\s\S]*?)</ETag>')
                .firstMatch(block);
            if (pnMatch == null || etagMatch == null) {
              await _sendS3ErrorXml(
                req,
                400,
                'MalformedXML',
                'The XML you provided was not well-formed or did not validate against our published schema.',
              );
              return;
            }
            final pn = int.parse(pnMatch.group(1)!);
            if (pn < 1 || pn > 10000) {
              await _sendS3ErrorXml(
                req,
                400,
                'InvalidPart',
                'Part number must be between 1 and 10000, inclusive.',
              );
              return;
            }
            if (pn <= prevPn) {
              await _sendS3ErrorXml(
                req,
                400,
                'InvalidPartOrder',
                'The list of parts was not in ascending order. Parts list must be specified in order by part number.',
              );
              return;
            }
            prevPn = pn;
            var submittedEtag = _xmlUnescape(etagMatch.group(1)!).trim();
            if (submittedEtag.startsWith('"') &&
                submittedEtag.endsWith('"') &&
                submittedEtag.length >= 2) {
              submittedEtag = submittedEtag.substring(
                1,
                submittedEtag.length - 1,
              );
            }
            final partBytes = partsMap[pn];
            final expectedEtag = partBytes == null
                ? null
                : (etagMap[pn] ?? blake3Hex(partBytes));
            if (partBytes == null || submittedEtag != expectedEtag) {
              await _sendS3ErrorXml(
                req,
                400,
                'InvalidPart',
                'One or more of the specified parts could not be found, or the specified entity tag might not have matched.',
              );
              return;
            }
            requestedParts.add(pn);
          }
        } else {
          var prevPn = 0;
          for (final m in RegExp(
            r'<PartNumber>\s*(-?\d+)\s*</PartNumber>',
          ).allMatches(reqXml)) {
            final pn = int.parse(m.group(1)!);
            if (pn < 1 || pn > 10000) {
              await _sendS3ErrorXml(
                req,
                400,
                'InvalidPart',
                'Part number must be between 1 and 10000, inclusive.',
              );
              return;
            }
            if (pn <= prevPn) {
              await _sendS3ErrorXml(
                req,
                400,
                'InvalidPartOrder',
                'The list of parts was not in ascending order. Parts list must be specified in order by part number.',
              );
              return;
            }
            prevPn = pn;
            requestedParts.add(pn);
          }
        }
        final partNumsToAssemble = requestedParts.isNotEmpty
            ? requestedParts
            : (partsMap.keys.toList()..sort());
        if (partNumsToAssemble.isEmpty) {
          await _sendS3ErrorXml(
            req,
            400,
            'InvalidPart',
            'At least one part is required to complete a multipart upload.',
          );
          return;
        }
        const minNonFinalPartBytes = 5 * 1024 * 1024; // 5 MiB
        final assembledBuilder = BytesBuilder(copy: false);
        final rawPartDigestConcat = BytesBuilder(copy: false);
        for (var i = 0; i < partNumsToAssemble.length; i++) {
          final pn = partNumsToAssemble[i];
          final chunk = partsMap[pn];
          if (chunk == null) {
            await _sendS3ErrorXml(
              req,
              400,
              'InvalidPart',
              'One or more of the specified parts could not be found.',
            );
            return;
          }
          if (i < partNumsToAssemble.length - 1 &&
              chunk.length < minNonFinalPartBytes) {
            await _sendS3ErrorXml(
              req,
              400,
              'EntityTooSmall',
              'Your proposed upload is smaller than the minimum allowed object size (5 MiB per non-final part).',
            );
            return;
          }
          assembledBuilder.add(chunk);
          final partHex = etagMap[pn] ?? blake3Hex(chunk);
          rawPartDigestConcat.add(_hexToBytes(partHex));
        }
        final assembled = assembledBuilder.takeBytes();
        if (enforceZeroKnowledgeInspection && !key.endsWith('/')) {
          final result = S3MockZkInspector.inspectPayload(
            assembled,
            partNumber: 1,
          );
          if (!result.ok) {
            await _sendS3ErrorXml(
              req,
              403,
              'AccessDenied',
              'Zero-knowledge enforcement: ${result.reason ?? "assembled multipart payload appears unencrypted or low-entropy"}',
            );
            return;
          }
        }
        final multipartEtag =
            '${blake3Hex(rawPartDigestConcat.takeBytes())}-${partNumsToAssemble.length}';
        final removedMeta = multipartUploadMeta.remove(uploadId);
        multipartUploads.remove(uploadId);
        multipartPartEtags.remove(uploadId);
        completedUploadIds.add(uploadId);
        final isStandalone =
            !key.endsWith('/') &&
            ((removedMeta?.standalone ?? false) ||
                _isStandaloneCommitRequested(req));
        final isSync = isStandalone || _isSyncCommitRequested(req);
        final batchOffset = isStandalone ? 0 : defaultPutBatchOffset;
        final dataMap = isSync
            ? _buildCommittedDatamap(
                bucket,
                key,
                objectSize: assembled.length,
                batchOffset: batchOffset,
                payloadBytes: assembled,
              )
            : 'spooled';
        // Real s3nomi persists custom x-amz-meta-* strictly from CreateMultipartUpload.
        final finalS3nBind = removedMeta?.s3nBind;
        final finalCustomMeta = Map<String, String>.of(
          removedMeta?.customMeta ?? const <String, String>{},
        );
        final stored = S3MockStoredObject(
          key: key,
          bytes: assembled,
          size: assembled.length,
          dataMap: dataMap,
          batchOffset: batchOffset,
          fileLength: assembled.length,
          standalone: isStandalone,
          etagOverride: multipartEtag,
          lastModifiedIso8601: DateTime.now().toUtc().toIso8601String(),
          s3nBind: finalS3nBind,
          customMeta: finalCustomMeta,
        );
        buckets.putIfAbsent(bucket, () => <String, S3MockStoredObject>{})[key] =
            stored;
        _commitBucketOwner(callerTenant, bucket);
        final etag = stored.etag;
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.headers.set('etag', '"$etag"');
        if (stored.s3nBind != null && stored.s3nBind!.isNotEmpty) {
          req.response.headers.set('x-amz-meta-s3n-bind', stored.s3nBind!);
        }
        if (isSync) {
          _emitDatamapHeaders(req, dataMap);
        }
        req.response.headers.set(
          'x-amz-meta-batch-offset',
          '${stored.batchOffset}',
        );
        req.response.headers.set(
          'x-amz-meta-file-length',
          '${assembled.length}',
        );
        req.response.headers.set(
          'x-amz-meta-standalone',
          isStandalone ? 'true' : 'false',
        );
        req.response.write(
          '<CompleteMultipartUploadResult><ETag>"$etag"</ETag></CompleteMultipartUploadResult>',
        );
        await req.response.close();
        return;
      }

      if (req.method == 'DELETE' &&
          key.isNotEmpty &&
          req.uri.queryParameters.containsKey('uploadId')) {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        final uploadId = req.uri.queryParameters['uploadId'];
        if (uploadId == null ||
            uploadId.isEmpty ||
            abortedUploadIds.contains(uploadId) ||
            completedUploadIds.contains(uploadId)) {
          await _sendS3ErrorXml(
            req,
            404,
            'NoSuchUpload',
            'Upload ID not found',
          );
          return;
        }
        final meta = multipartUploadMeta[uploadId];
        if (meta == null || meta.bucket != bucket || meta.key != key) {
          await _sendS3ErrorXml(
            req,
            404,
            'NoSuchUpload',
            'Upload ID not found',
          );
          return;
        }
        abortedUploadIds.add(uploadId);
        multipartUploads.remove(uploadId);
        multipartPartEtags.remove(uploadId);
        multipartUploadMeta.remove(uploadId);
        _cleanupEphemeralBucketIfEmpty(bucket);
        req.response.statusCode = 204;
        await req.response.close();
        return;
      }

      if (req.method == 'PUT' && key.isNotEmpty) {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        await _handlePutObject(
          req,
          bucket,
          key,
          bodyBytes,
          callerTenant: callerTenant,
        );
        return;
      }

      if (req.method == 'HEAD' && key.isNotEmpty) {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        await _handleHeadObject(req, bucket, key, callerTenant: callerTenant);
        return;
      }

      if (req.method == 'GET' && key.isNotEmpty) {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        await _handleGetObject(
          req,
          bucket,
          key,
          matchedFault,
          callerTenant: callerTenant,
        );
        return;
      }

      if (req.method == 'DELETE') {
        if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
          await _sendS3ErrorXml(
            req,
            403,
            'AccessDenied',
            'Access Denied: Bucket belongs to another tenant',
          );
          return;
        }
        buckets[bucket]?.remove(key);
        spooledSyncKeysByBucket[bucket]?.remove(key);
        spooledStandaloneKeysByBucket[bucket]?.remove(key);
        _cleanupEphemeralBucketIfEmpty(bucket);
        req.response.statusCode = 204;
        await req.response.close();
        return;
      }

      req.response.statusCode = 200;
      await req.response.close();
    } catch (_) {
      try {
        req.response.statusCode = 500;
        await req.response.close();
      } catch (_) {}
    }
  }

  bool _isSyncCommitRequested(HttpRequest req) {
    return req.headers.value('x-s3nomi-sync')?.toLowerCase() == 'true' ||
        req.headers.value('x-amz-meta-sync')?.toLowerCase() == 'true' ||
        req.uri.queryParameters['sync'] == 'true';
  }

  bool _isStandaloneCommitRequested(HttpRequest req) {
    return req.headers.value('x-s3nomi-standalone')?.trim().toLowerCase() ==
            'true' ||
        req.headers.value('x-amz-meta-standalone')?.trim().toLowerCase() ==
            'true' ||
        req.uri.queryParameters['standalone'] == 'true';
  }

  static int _decodeBase64UrlSextet(int byte) {
    if (byte >= 0x41 && byte <= 0x5A) return byte - 0x41; // A-Z
    if (byte >= 0x61 && byte <= 0x7A) return byte - 0x61 + 26; // a-z
    if (byte >= 0x30 && byte <= 0x39) return byte - 0x30 + 52; // 0-9
    if (byte == 0x2D) return 62; // -
    if (byte == 0x5F) return 63; // _
    return -1;
  }

  static Uint8List? _decodeCanonicalBase64UrlNoPad(
    String encoded, {
    required int maxBytes,
  }) {
    final units = encoded.codeUnits;
    final rem = units.length % 4;
    if (rem == 1) return null;
    final decodedLen =
        (units.length ~/ 4) * 3 + (rem == 0 ? 0 : (rem == 2 ? 1 : 2));
    if (decodedLen > maxBytes) return null;
    final out = Uint8List(decodedLen);
    var outIdx = 0;
    final fullQuads = units.length ~/ 4;
    for (var q = 0; q < fullQuads; q++) {
      final base = q * 4;
      final s0 = _decodeBase64UrlSextet(units[base]);
      final s1 = _decodeBase64UrlSextet(units[base + 1]);
      final s2 = _decodeBase64UrlSextet(units[base + 2]);
      final s3 = _decodeBase64UrlSextet(units[base + 3]);
      if (s0 < 0 || s1 < 0 || s2 < 0 || s3 < 0) return null;
      out[outIdx++] = (s0 << 2) | (s1 >> 4);
      out[outIdx++] = ((s1 & 0x0F) << 4) | (s2 >> 2);
      out[outIdx++] = ((s2 & 0x03) << 6) | s3;
    }
    final tail = fullQuads * 4;
    if (rem == 2) {
      final s0 = _decodeBase64UrlSextet(units[tail]);
      final s1 = _decodeBase64UrlSextet(units[tail + 1]);
      if (s0 < 0 || s1 < 0 || (s1 & 0x0F) != 0) return null;
      out[outIdx++] = (s0 << 2) | (s1 >> 4);
    } else if (rem == 3) {
      final s0 = _decodeBase64UrlSextet(units[tail]);
      final s1 = _decodeBase64UrlSextet(units[tail + 1]);
      final s2 = _decodeBase64UrlSextet(units[tail + 2]);
      if (s0 < 0 || s1 < 0 || s2 < 0 || (s2 & 0x03) != 0) return null;
      out[outIdx++] = (s0 << 2) | (s1 >> 4);
      out[outIdx++] = ((s1 & 0x0F) << 4) | (s2 >> 2);
    }
    return out;
  }

  static final Uint32List _blake3Iv = Uint32List.fromList(<int>[
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
  ]);

  static const List<int> _blake3MsgPerm = <int>[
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

  static const int _blake3ChunkStart = 1;
  static const int _blake3ChunkEnd = 2;
  static const int _blake3Parent = 4;
  static const int _blake3Root = 8;
  static const int _blake3DeriveKeyContext = 32;
  static const int _blake3DeriveKeyMaterial = 64;

  static int _rotr32(int x, int n) {
    final u = x & 0xFFFFFFFF;
    return (((u >>> n) | (u << (32 - n))) & 0xFFFFFFFF);
  }

  static void _blake3G(
    Uint32List v,
    int a,
    int b,
    int c,
    int d,
    int mx,
    int my,
  ) {
    v[a] = (v[a] + v[b] + mx) & 0xFFFFFFFF;
    v[d] = _rotr32(v[d] ^ v[a], 16);
    v[c] = (v[c] + v[d]) & 0xFFFFFFFF;
    v[b] = _rotr32(v[b] ^ v[c], 12);
    v[a] = (v[a] + v[b] + my) & 0xFFFFFFFF;
    v[d] = _rotr32(v[d] ^ v[a], 8);
    v[c] = (v[c] + v[d]) & 0xFFFFFFFF;
    v[b] = _rotr32(v[b] ^ v[c], 7);
  }

  static Uint32List _blake3Compress(
    Uint32List cv,
    Uint32List m,
    int counter,
    int blockLen,
    int flags,
  ) {
    final s = Uint32List(16);
    for (var i = 0; i < 8; i++) {
      s[i] = cv[i];
    }
    for (var i = 0; i < 4; i++) {
      s[8 + i] = _blake3Iv[i];
    }
    s[12] = counter & 0xFFFFFFFF;
    s[13] = (counter >>> 32) & 0xFFFFFFFF;
    s[14] = blockLen & 0xFFFFFFFF;
    s[15] = flags & 0xFFFFFFFF;

    final msg = Uint32List.fromList(m);
    for (var r = 0; r < 7; r++) {
      _blake3G(s, 0, 4, 8, 12, msg[0], msg[1]);
      _blake3G(s, 1, 5, 9, 13, msg[2], msg[3]);
      _blake3G(s, 2, 6, 10, 14, msg[4], msg[5]);
      _blake3G(s, 3, 7, 11, 15, msg[6], msg[7]);
      _blake3G(s, 0, 5, 10, 15, msg[8], msg[9]);
      _blake3G(s, 1, 6, 11, 12, msg[10], msg[11]);
      _blake3G(s, 2, 7, 8, 13, msg[12], msg[13]);
      _blake3G(s, 3, 4, 9, 14, msg[14], msg[15]);
      if (r < 6) {
        final permuted = Uint32List(16);
        for (var i = 0; i < 16; i++) {
          permuted[i] = msg[_blake3MsgPerm[i]];
        }
        msg.setAll(0, permuted);
      }
    }

    final out = Uint32List(8);
    for (var i = 0; i < 8; i++) {
      out[i] = (s[i] ^ s[i + 8]) & 0xFFFFFFFF;
    }
    return out;
  }

  static Uint32List _blake3HashShortChunk(
    List<int> input,
    Uint32List initCv,
    int baseFlags,
  ) {
    if (input.length > 1024) {
      throw ArgumentError.value(
        input.length,
        'input.length',
        'Compact BLAKE3 helper supports inputs <= 1024 bytes',
      );
    }
    var cv = Uint32List.fromList(initCv);
    final blockCount = input.isEmpty ? 1 : (input.length + 63) ~/ 64;
    for (var b = 0; b < blockCount; b++) {
      final start = b * 64;
      final end = math.min(start + 64, input.length);
      final blockBytes = Uint8List(64);
      for (var i = start; i < end; i++) {
        blockBytes[i - start] = input[i] & 0xFF;
      }
      final m = Uint32List(16);
      for (var w = 0; w < 16; w++) {
        final o = w * 4;
        m[w] =
            blockBytes[o] |
            (blockBytes[o + 1] << 8) |
            (blockBytes[o + 2] << 16) |
            (blockBytes[o + 3] << 24);
      }
      var flags = baseFlags;
      if (b == 0) flags |= _blake3ChunkStart;
      if (b == blockCount - 1) flags |= _blake3ChunkEnd | _blake3Root;
      cv = _blake3Compress(cv, m, 0, end - start, flags);
    }
    return cv;
  }

  static Uint8List _hexToBytes(String hex) {
    final len = hex.length ~/ 2;
    final out = Uint8List(len);
    for (var i = 0; i < len; i++) {
      out[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return out;
  }

  static String _bytesToHex(Uint8List bytes) {
    final sb = StringBuffer();
    for (var i = 0; i < bytes.length; i++) {
      sb.write(bytes[i].toRadixString(16).padLeft(2, '0'));
    }
    return sb.toString();
  }

  static Uint32List _blake3BlockWords(Uint8List input, int start, int length) {
    final block = Uint8List(64);
    for (var i = 0; i < length; i++) {
      block[i] = input[start + i];
    }
    final m = Uint32List(16);
    for (var w = 0; w < 16; w++) {
      final o = w * 4;
      m[w] =
          block[o] |
          (block[o + 1] << 8) |
          (block[o + 2] << 16) |
          (block[o + 3] << 24);
    }
    return m;
  }

  static Uint32List _blake3ParentCv(
    Uint32List leftCv,
    Uint32List rightCv,
    int flags,
  ) {
    final m = Uint32List(16);
    for (var i = 0; i < 8; i++) {
      m[i] = leftCv[i];
      m[8 + i] = rightCv[i];
    }
    return _blake3Compress(_blake3Iv, m, 0, 64, _blake3Parent | flags);
  }

  /// Full pure-Dart RFC/spec BLAKE3 32-byte digest for arbitrarily large inputs.
  static Uint8List blake3HashBytes(Uint8List input) {
    final totalChunks = input.isEmpty ? 1 : (input.length + 1023) ~/ 1024;
    final cvStack = <Uint32List>[];
    Uint32List? lastRootWords;

    for (var chunkIdx = 0; chunkIdx < totalChunks; chunkIdx++) {
      final chunkStart = chunkIdx * 1024;
      final chunkLen = input.isEmpty
          ? 0
          : math.min(1024, input.length - chunkStart);
      final blockCount = chunkLen == 0 ? 1 : (chunkLen + 63) ~/ 64;
      var cv = Uint32List.fromList(_blake3Iv);
      for (var b = 0; b < blockCount; b++) {
        final bStart = chunkStart + b * 64;
        final bLen = chunkLen == 0 ? 0 : math.min(64, chunkLen - b * 64);
        final m = _blake3BlockWords(input, bStart, bLen);
        var flags = 0;
        if (b == 0) flags |= _blake3ChunkStart;
        if (b == blockCount - 1) flags |= _blake3ChunkEnd;
        if (totalChunks == 1 && b == blockCount - 1) {
          flags |= _blake3Root;
          lastRootWords = _blake3Compress(cv, m, chunkIdx, bLen, flags);
          break;
        }
        cv = _blake3Compress(cv, m, chunkIdx, bLen, flags);
      }
      if (totalChunks == 1) break;

      var newCv = cv;
      var total = chunkIdx + 1;
      if (chunkIdx < totalChunks - 1) {
        while ((total & 1) == 0) {
          final left = cvStack.removeLast();
          newCv = _blake3ParentCv(left, newCv, 0);
          total >>= 1;
        }
        cvStack.add(newCv);
      } else {
        while (cvStack.length > 1) {
          final left = cvStack.removeLast();
          newCv = _blake3ParentCv(left, newCv, 0);
        }
        final left = cvStack.removeLast();
        final m = Uint32List(16);
        for (var i = 0; i < 8; i++) {
          m[i] = left[i];
          m[8 + i] = newCv[i];
        }
        lastRootWords = _blake3Compress(
          _blake3Iv,
          m,
          0,
          64,
          _blake3Parent | _blake3Root,
        );
      }
    }

    final words = lastRootWords!;
    final out = Uint8List(32);
    for (var i = 0; i < 8; i++) {
      final w = words[i];
      out[i * 4] = w & 0xFF;
      out[i * 4 + 1] = (w >>> 8) & 0xFF;
      out[i * 4 + 2] = (w >>> 16) & 0xFF;
      out[i * 4 + 3] = (w >>> 24) & 0xFF;
    }
    return out;
  }

  /// Lowercase 64-hex BLAKE3 digest matching `s3nomi` ETags.
  static String blake3Hex(Uint8List input) =>
      _bytesToHex(blake3HashBytes(input));

  static const int kDefaultShareTtlSecs = 2592000; // 30 days
  static const int _kOneHourMs = 3600000;
  static const int _kOneMinuteMs = 60000;

  /// Validates exact 35-char `sh_<32 base64url chars>` share ID matching `s3nomi/src/shares.rs`.
  static bool isValidShareId(String shareId) {
    if (shareId.length != 35 || !shareId.startsWith('sh_')) return false;
    for (var i = 3; i < 35; i++) {
      final c = shareId.codeUnitAt(i);
      final isAlphaNum =
          (c >= 0x41 && c <= 0x5A) ||
          (c >= 0x61 && c <= 0x7A) ||
          (c >= 0x30 && c <= 0x39);
      if (!isAlphaNum && c != 0x2D && c != 0x5F) return false;
    }
    return true;
  }

  /// Coarsens `nowMs + ttlSecs * 1000` upward to the next hour boundary when `ttlSecs >= 3600`,
  /// or upward to the next minute boundary when `ttlSecs < 3600` (`s3nomi/src/shares.rs`).
  static int coarsenExpiryMs(int nowMs, int ttlSecs) {
    final raw = nowMs + ttlSecs * 1000;
    final granularity = ttlSecs >= 3600 ? _kOneHourMs : _kOneMinuteMs;
    final rem = raw % granularity;
    final normRem = rem < 0 ? rem + granularity : rem;
    return normRem == 0 ? raw : raw + (granularity - normRem);
  }

  static void _applySharesSecurityHeaders(HttpRequest req) {
    req.response.headers.set('X-Content-Type-Options', 'nosniff');
    req.response.headers.set('Cache-Control', 'no-store');
    req.response.headers.set('Referrer-Policy', 'no-referrer');
  }

  /// Pure-Dart byte-for-byte match of `blake3::derive_key(context, keyMaterial)` (`35.2`).
  static Uint8List blake3DeriveKey(String context, List<int> keyMaterial) {
    final contextKey = _blake3HashShortChunk(
      utf8.encode(context),
      _blake3Iv,
      _blake3DeriveKeyContext,
    );
    final derivedWords = _blake3HashShortChunk(
      keyMaterial,
      contextKey,
      _blake3DeriveKeyMaterial,
    );
    final out = Uint8List(32);
    for (var i = 0; i < 8; i++) {
      final w = derivedWords[i];
      out[i * 4] = w & 0xFF;
      out[i * 4 + 1] = (w >>> 8) & 0xFF;
      out[i * 4 + 2] = (w >>> 16) & 0xFF;
      out[i * 4 + 3] = (w >>> 24) & 0xFF;
    }
    return out;
  }

  /// Computes deterministic `sh_<32-char-base64url>` from 24-byte `capsule_id_token` (`35.2`).
  static String deriveShareIdFromToken(Uint8List token24) {
    if (token24.length != 24) {
      throw ArgumentError.value(token24.length, 'token24', 'Must be 24 bytes');
    }
    final digest = blake3DeriveKey('s3nomi-v3-share-id-v1', token24);
    final suffix = base64Url.encode(digest.sublist(0, 24)).replaceAll('=', '');
    return 'sh_$suffix';
  }

  void disableShareLegal(String shareId, {bool disabled = true}) {
    final share = shares[shareId];
    if (share != null) {
      share.adminDisabledLegal = disabled;
      if (disabled) {
        share.restoreEligibleAfterMs = _nowMs() + 14 * 86400000;
        share.sealedBytes.fillRange(0, share.sealedBytes.length, 0);
      } else {
        share.restoreEligibleAfterMs = null;
      }
    }
  }

  static bool _isValidSealedShareCapsuleEnvelope(Uint8List bytes) {
    return bytes.length >= 48 &&
        bytes.length <= 4096 &&
        bytes[0] == 0x53 && // 'S'
        bytes[1] == 0x33 && // '3'
        bytes[2] == 0x53 && // 'S'
        bytes[3] == 0x01;
  }

  int _nowMs() =>
      mockNowMsOverride ?? DateTime.now().toUtc().millisecondsSinceEpoch;

  static String deriveShareRevokeVerifierB64(Uint8List token32) {
    final digest = blake3DeriveKey(
      's3nomi-v3-share-revoke-verifier-v2',
      token32,
    );
    return base64Url.encode(digest).replaceAll('=', '');
  }

  Future<void> _handlePublicHeadShare(HttpRequest req, String shareId) async {
    _applySharesSecurityHeaders(req);
    if (!isValidShareId(shareId)) {
      req.response.statusCode = 400;
      await req.response.close();
      return;
    }
    final share = shares[shareId];
    if (share == null) {
      req.response.statusCode = 404;
      await req.response.close();
      return;
    }
    if (share.adminDisabledLegal) {
      req.response.statusCode = 451;
      await req.response.close();
      return;
    }
    final nowMs = _nowMs();
    final expired = share.expiresAtMs != null && nowMs >= share.expiresAtMs!;
    final exhausted =
        share.maxOpens != null && share.openCount >= share.maxOpens!;
    if (expired || exhausted) {
      req.response.statusCode = 410;
      await req.response.close();
      return;
    }
    final remaining = share.maxOpens != null
        ? '${share.maxOpens! - share.openCount}'
        : 'unlimited';
    req.response
      ..statusCode = 200
      ..headers.contentType = ContentType.binary
      ..headers.set('x-s3nomi-share-remaining-opens', remaining)
      ..contentLength = share.sealedBytes.length;
    if (share.expiresAtMs != null) {
      req.response.headers.set(
        'x-s3nomi-share-expires-at-ms',
        '${share.expiresAtMs!}',
      );
    }
    await req.response.close();
  }

  Future<void> _handlePublicGetShare(HttpRequest req, String shareId) async {
    _applySharesSecurityHeaders(req);
    if (!isValidShareId(shareId)) {
      await _sendJsonError(req, 400, 'Invalid share_id format');
      return;
    }
    final share = shares[shareId];
    if (share == null) {
      req.response
        ..statusCode = 404
        ..headers.contentType = ContentType.json
        ..write(
          jsonEncode(<String, Object?>{
            'error': 'Share link not found or revoked',
            'code': 'ShareLinkExpiredOrRevoked',
            'message': 'Share link not found or revoked',
          }),
        );
      await req.response.close();
      return;
    }
    if (share.adminDisabledLegal) {
      req.response
        ..statusCode = 451
        ..headers.contentType = ContentType.json
        ..write(
          jsonEncode(<String, Object?>{
            'error': 'Share link unavailable for legal reasons',
            'code': 'ShareLinkDisabledLegal',
            'message': 'Share link unavailable for legal reasons',
          }),
        );
      await req.response.close();
      return;
    }
    final nowMs = _nowMs();
    final expired = share.expiresAtMs != null && nowMs >= share.expiresAtMs!;
    final exhausted =
        share.maxOpens != null && share.openCount >= share.maxOpens!;
    if (expired || exhausted) {
      req.response
        ..statusCode = 410
        ..headers.contentType = ContentType.json
        ..write(
          jsonEncode(<String, Object?>{
            'error': 'Share link expired or reached max_opens',
            'code': 'ShareLinkExpiredOrRevoked',
            'message': 'Share link expired or reached max_opens',
          }),
        );
      await req.response.close();
      return;
    }
    final responseCopy = Uint8List.fromList(share.sealedBytes);
    share.openCount++;
    if (share.maxOpens != null && share.openCount >= share.maxOpens!) {
      share.sealedBytes.fillRange(0, share.sealedBytes.length, 0);
    }
    req.response
      ..statusCode = 200
      ..headers.contentType = ContentType.binary
      ..contentLength = responseCopy.length
      ..add(responseCopy);
    await req.response.close();
  }

  Future<void> _handleAuthenticatedShares(
    HttpRequest req,
    List<String> segments,
    Uint8List bodyBytes, {
    String? callerTenant,
  }) async {
    final subId = segments.length >= 3 ? segments[2] : null;
    final nowMs = _nowMs();

    // Capability-only endpoints (`POST /_s3nomi/shares/status` and `DELETE /_s3nomi/shares/{id}`)
    // do not accept or require tenant SigV4 headers on the real server (`s3nomi/src/shutdown.rs`).
    if (req.method == 'POST' && segments.length == 3 && subId == 'status') {
      Map<String, dynamic> parsed;
      try {
        final decoded = jsonDecode(utf8.decode(bodyBytes));
        if (decoded is! Map) {
          throw const FormatException('Expected JSON object');
        }
        parsed = decoded.map((k, v) => MapEntry('$k', v));
      } catch (_) {
        req.response
          ..statusCode = 400
          ..headers.contentType = ContentType.json
          ..write(jsonEncode(<String, Object?>{'error': 'Invalid JSON body'}));
        await req.response.close();
        return;
      }
      final rawProbes = parsed['probes'];
      if (rawProbes is! List || rawProbes.isEmpty || rawProbes.length > 32) {
        req.response
          ..statusCode = 400
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'error': 'probes must contain 1..=32 items',
            }),
          );
        await req.response.close();
        return;
      }
      final results = <Map<String, Object?>>[];
      for (final item in rawProbes) {
        if (item is! Map) {
          results.add(<String, Object?>{'share_id': '', 'status': 'not_found'});
          continue;
        }
        final sid = '${item['share_id'] ?? ''}';
        final tokB64 = '${item['revoke_token_b64'] ?? ''}';
        final share = shares[sid];
        final tok = _decodeCanonicalBase64UrlNoPad(tokB64, maxBytes: 32);
        final ok =
            share != null &&
            share.revokeVerifierB64 != null &&
            tok != null &&
            tok.length == 32 &&
            deriveShareRevokeVerifierB64(tok) == share.revokeVerifierB64;
        if (!ok) {
          results.add(<String, Object?>{
            'share_id': sid,
            'status': 'not_found',
          });
          continue;
        }
        if (share.adminDisabledLegal) {
          results.add(<String, Object?>{
            'share_id': share.shareId,
            'status': 'admin_disabled',
            'created_day_utc': share.createdAtMs ~/ 86400000,
            'expires_at_ms': share.expiresAtMs,
            'max_opens': share.maxOpens,
            'open_count': share.openCount,
            'reason_code': share.takedownReasonCode ?? 'dmca',
            'restore_eligible_after_ms':
                share.restoreEligibleAfterMs ??
                (share.createdAtMs + 14 * 86400000),
          });
        } else {
          final statusStr =
              share.expiresAtMs != null && nowMs >= share.expiresAtMs!
              ? 'expired'
              : (share.maxOpens != null && share.openCount >= share.maxOpens!
                    ? 'exhausted'
                    : 'active');
          results.add(<String, Object?>{
            'share_id': share.shareId,
            'status': statusStr,
            'created_day_utc': share.createdAtMs ~/ 86400000,
            'expires_at_ms': share.expiresAtMs,
            'max_opens': share.maxOpens,
            'open_count': share.openCount,
          });
        }
      }
      req.response
        ..statusCode = 200
        ..headers.contentType = ContentType.json
        ..write(jsonEncode(<String, Object?>{'results': results}));
      await req.response.close();
      return;
    }

    if (req.method == 'DELETE' && segments.length == 3 && subId != null) {
      if (!isValidShareId(subId)) {
        await _sendJsonError(req, 400, 'Invalid share_id format');
        return;
      }
      final existing = shares[subId];
      if (existing == null) {
        req.response
          ..statusCode = 404
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'error': 'Share link not found',
              'code': 'ShareLinkExpiredOrRevoked',
              'message': 'Share link not found',
            }),
          );
        await req.response.close();
        return;
      }
      if (existing.revokeVerifierB64 != null) {
        final rawTok = (req.headers.value('x-s3nomi-share-revoke-token') ?? '')
            .trim();
        final tok = _decodeCanonicalBase64UrlNoPad(rawTok, maxBytes: 32);
        if (tok == null ||
            tok.length != 32 ||
            deriveShareRevokeVerifierB64(tok) != existing.revokeVerifierB64) {
          req.response
            ..statusCode = 404
            ..headers.contentType = ContentType.json
            ..write(
              jsonEncode(<String, Object?>{
                'error': 'Invalid revoke token',
                'code': 'ShareLinkExpiredOrRevoked',
                'message': 'Invalid revoke token',
              }),
            );
          await req.response.close();
          return;
        }
      }
      if (!existing.adminDisabledLegal) {
        existing.sealedBytes.fillRange(0, existing.sealedBytes.length, 0);
        shares.remove(subId);
      }
      req.response.statusCode = 204;
      await req.response.close();
      return;
    }

    if (req.method == 'POST' && segments.length == 2) {
      final deactReason = _effectiveDeactivationReason(callerTenant);
      if (deactReason != null) {
        req.response.headers.set('x-s3nomi-deactivation-reason', deactReason);
        await _sendJsonError(
          req,
          403,
          'Account is deactivated; link sharing is unavailable',
        );
        return;
      }
      if (!sharesEligible) {
        await _sendJsonError(
          req,
          403,
          'Link sharing is not enabled for this account',
        );
        return;
      }
      Map<String, dynamic> parsed;
      try {
        final decoded = jsonDecode(utf8.decode(bodyBytes));
        if (decoded is! Map) {
          throw const FormatException('Expected JSON object');
        }
        parsed = decoded.map((k, v) => MapEntry('$k', v));
      } catch (_) {
        req.response
          ..statusCode = 400
          ..headers.contentType = ContentType.json
          ..write(jsonEncode(<String, Object?>{'error': 'Invalid JSON body'}));
        await req.response.close();
        return;
      }

      // Enforce strict tenant-blind / object-blind schema (`#[serde(deny_unknown_fields)]`):
      // reject legacy `bucket`, `key`, `revoke_token`, `revoke_token_b64`, or any unknown key
      // unconditionally without inspecting bucket ownership (preventing existence oracles).
      const allowedFields = <String>{
        'capsule_id_token_b64',
        'revoke_verifier_b64',
        'capsule_b64',
        'ttl_secs',
        'max_opens',
      };
      for (final field in parsed.keys) {
        if (!allowedFields.contains(field)) {
          req.response
            ..statusCode = 400
            ..headers.contentType = ContentType.json
            ..write(
              jsonEncode(<String, Object?>{
                'error':
                    'Unknown or forbidden field in object-blind POST /_s3nomi/shares: $field',
              }),
            );
          await req.response.close();
          return;
        }
      }

      final rawTok = parsed['capsule_id_token_b64'];
      if (rawTok is! String || rawTok.isEmpty) {
        req.response
          ..statusCode = 400
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'error': 'Missing or invalid capsule_id_token_b64',
            }),
          );
        await req.response.close();
        return;
      }
      final decodedTok = _decodeCanonicalBase64UrlNoPad(rawTok, maxBytes: 24);
      if (decodedTok == null || decodedTok.length != 24) {
        req.response
          ..statusCode = 400
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'error': 'Malformed 24-byte capsule_id_token_b64',
            }),
          );
        await req.response.close();
        return;
      }
      if (!decodedTok.any((b) => b != 0)) {
        req.response
          ..statusCode = 400
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'error': 'Invalid all-zero capsule_id_token_b64',
            }),
          );
        await req.response.close();
        return;
      }
      final shareId = deriveShareIdFromToken(decodedTok);

      final rawRv = parsed['revoke_verifier_b64'];
      if (rawRv is! String || rawRv.isEmpty) {
        req.response
          ..statusCode = 400
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'error': 'Missing or invalid revoke_verifier_b64',
            }),
          );
        await req.response.close();
        return;
      }
      final decodedRv = _decodeCanonicalBase64UrlNoPad(rawRv, maxBytes: 32);
      if (decodedRv == null ||
          decodedRv.length != 32 ||
          !decodedRv.any((b) => b != 0)) {
        req.response
          ..statusCode = 400
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'error': 'revoke_verifier_b64 must decode to 32 non-zero bytes',
            }),
          );
        await req.response.close();
        return;
      }
      final revokeVerifierB64 = rawRv;

      final rawCapsule = parsed['capsule_b64'];
      if (rawCapsule is! String || rawCapsule.isEmpty) {
        req.response
          ..statusCode = 400
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'error': 'Missing or invalid capsule_b64',
            }),
          );
        await req.response.close();
        return;
      }
      final decodedCapsule = _decodeCanonicalBase64UrlNoPad(
        rawCapsule,
        maxBytes: 4096,
      );
      if (decodedCapsule == null ||
          !_isValidSealedShareCapsuleEnvelope(decodedCapsule)) {
        req.response
          ..statusCode = 400
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'error': 'Invalid S3S\\x01 share capsule envelope',
            }),
          );
        await req.response.close();
        return;
      }

      final int ttlSecs;
      if (!parsed.containsKey('ttl_secs') || parsed['ttl_secs'] == null) {
        ttlSecs = kDefaultShareTtlSecs;
      } else {
        final rawTtl = parsed['ttl_secs'];
        if (rawTtl is! int || rawTtl <= 0 || rawTtl > 31536000) {
          req.response
            ..statusCode = 400
            ..headers.contentType = ContentType.json
            ..write(
              jsonEncode(<String, Object?>{
                'error': 'ttl_secs must be an integer within 1..=31536000',
              }),
            );
          await req.response.close();
          return;
        }
        ttlSecs = rawTtl;
      }

      final rawMaxOpens = parsed['max_opens'];
      int? maxOpens;
      if (rawMaxOpens != null) {
        if (rawMaxOpens is! int || rawMaxOpens <= 0) {
          req.response
            ..statusCode = 400
            ..headers.contentType = ContentType.json
            ..write(
              jsonEncode(<String, Object?>{
                'error': 'max_opens must be a positive integer',
              }),
            );
          await req.response.close();
          return;
        }
        maxOpens = rawMaxOpens;
      }

      if (shares.containsKey(shareId)) {
        req.response
          ..statusCode = 409
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'error': 'Share ID collision',
              'code': 'ShareAlreadyExists',
              'message': 'Share ID collision',
            }),
          );
        await req.response.close();
        return;
      }

      final expiresAtMs = coarsenExpiryMs(nowMs, ttlSecs);
      final rec = S3MockStoredShare(
        shareId: shareId,
        bucket: '',
        key: '',
        ownerTenant: callerTenant,
        revokeVerifierB64: revokeVerifierB64,
        sealedBytes: decodedCapsule,
        createdAtMs: nowMs,
        expiresAtMs: expiresAtMs,
        maxOpens: maxOpens,
      );
      shares[shareId] = rec;
      req.response
        ..statusCode = 201
        ..headers.contentType = ContentType.json
        ..write(jsonEncode(rec.toJsonRecord()));
      await req.response.close();
      return;
    }

    // Legacy `GET /_s3nomi/shares` collection listing is strictly disabled (405).
    req.response.statusCode = 405;
    await req.response.close();
  }

  /// Emits canonical `autonomi://<json>` conforming to `self_encryption::DataMap`
  /// (`chunk_identifiers` with `>= 3` deterministic `ChunkInfo` entries summing to
  /// `max(batchOffset + objectSize, 3)` and `child: null`).
  String _buildCommittedDatamap(
    String bucket,
    String key, {
    int objectSize = 0,
    int batchOffset = 0,
    Uint8List? payloadBytes,
  }) {
    final String dmJson;
    if (payloadBytes != null && payloadBytes.isNotEmpty) {
      final Uint8List containerBytes;
      if (batchOffset > 0) {
        containerBytes = Uint8List(batchOffset + payloadBytes.length)
          ..setRange(
            batchOffset,
            batchOffset + payloadBytes.length,
            payloadBytes,
          );
      } else {
        containerBytes = payloadBytes;
      }
      final res = S3MockDatamapCrypto.selfEncryptBytes(containerBytes);
      chunksByXornameHex.addAll(res.chunksByXornameHex);
      dmJson = res.dataMapJson;
    } else {
      final totalSize = math.max(batchOffset + objectSize, 3);
      const int targetChunkSize = 4 * 1024 * 1024; // 4 MiB nominal chunking
      final chunkCount = math.max(
        3,
        (totalSize + targetChunkSize - 1) ~/ targetChunkSize,
      );
      final baseChunkSize = totalSize ~/ chunkCount;
      final remainder = totalSize % chunkCount;
      final chunks = <Map<String, Object?>>[];
      for (var i = 0; i < chunkCount; i++) {
        final sz = baseChunkSize + (i < remainder ? 1 : 0);
        final srcHash = blake3Hex(
          Uint8List.fromList(
            utf8.encode('s3nomi-mock-src:$bucket:$key:$i:$sz'),
          ),
        );
        final dstHash = blake3Hex(
          Uint8List.fromList(
            utf8.encode('s3nomi-mock-dst:$bucket:$key:$i:$srcHash'),
          ),
        );
        chunks.add(<String, Object?>{
          'index': i,
          'dst_hash': dstHash,
          'src_hash': srcHash,
          'src_size': sz,
        });
      }
      dmJson = jsonEncode(<String, Object?>{
        'chunk_identifiers': chunks,
        'child': null,
      });
    }
    final policy = bucketDatamapPolicies[bucket];
    if (policy != null &&
        policy.mode == S3MockBucketDataMapMode.tenantSealed &&
        policy.pubkeyB64 != null) {
      final pk = S3MockDatamapCrypto.decodeBase64UrlNoPad(policy.pubkeyB64!);
      if (pk != null) {
        return S3MockDatamapCrypto.sealTenantDatamapV1(pk, dmJson);
      }
    }
    return 'autonomi://$dmJson';
  }

  static const int _kLapsedRescueManifestMaxBytes = 64 * 1024 * 1024;

  static bool _hasUnsupportedSseHeader(HttpRequest req) {
    var found = false;
    req.headers.forEach((name, _) {
      if (S3MockZkInspector.isServerSideEncryptionHeaderName(name)) {
        found = true;
      }
    });
    return found;
  }

  Future<void> _sendUnsupportedSseError(HttpRequest req) async {
    await _sendS3ErrorXml(
      req,
      400,
      'InvalidArgument',
      'Server-side encryption (SSE-C, SSE-S3, SSE-KMS) is not supported by zero-knowledge s3nomi. Encrypt payloads client-side prior to upload.',
    );
  }

  String? _effectiveDeactivationReason(String? callerTenant) {
    if (callerTenant != null) {
      final explicit = tenantDeactivationReasons[callerTenant];
      if (explicit != null && explicit.isNotEmpty) return explicit;
      if (deactivatedTenants.contains(callerTenant)) {
        return 'suspended_abuse';
      }
    }
    if (lapsedNaturalExpiryMode) {
      return 'lapsed_natural_expiry';
    }
    return null;
  }

  Future<void> _sendDeactivatedS3Error(HttpRequest req, String reason) async {
    req.response.headers.set('x-s3nomi-deactivation-reason', reason);
    final code = switch (reason) {
      'lapsed_natural_expiry' => 'SubscriptionLapsedNaturalExpiry',
      'payment_revoked' => 'AccessDenied',
      _ => 'AccessDenied',
    };
    final message = switch (reason) {
      'lapsed_natural_expiry' => 'Subscription has lapsed; read-only manifest rescue up to 64 MiB remains available via /_s3nomi/manifest',
      'payment_revoked' => 'Account deactivated due to payment revocation',
      _ => 'Account suspended due to policy or abuse enforcement',
    };
    await _sendS3ErrorXml(req, 403, code, message);
  }

  bool _isLoopbackAddress(InternetAddress? addr) {
    if (addr == null) return false;
    return addr.isLoopback;
  }

  Future<void> _handleAdminRoute(
    HttpRequest req,
    List<String> segments,
    Uint8List bodyBytes,
  ) async {
    _applySharesSecurityHeaders(req);
    final remoteAddr = req.connectionInfo?.remoteAddress;
    if (!_isLoopbackAddress(remoteAddr)) {
      await _sendJsonError(req, 403, 'Admin API is restricted to loopback');
      return;
    }
    if (req.headers['x-forwarded-for'] != null ||
        req.headers['x-real-ip'] != null ||
        req.headers['forwarded'] != null) {
      await _sendJsonError(
        req,
        403,
        'Forwarded headers are forbidden on loopback admin routes',
      );
      return;
    }
    final expectedToken = adminBearerToken;
    if (expectedToken == null || expectedToken.isEmpty) {
      await _sendJsonError(req, 401, 'Admin bearer token not configured');
      return;
    }
    final authHeaders = req.headers[HttpHeaders.authorizationHeader];
    if (authHeaders == null || authHeaders.length != 1) {
      await _sendJsonError(req, 401, 'Missing Bearer authorization header');
      return;
    }
    final bearerMatch = RegExp(
      r'^bearer\s+(.+)$',
      caseSensitive: false,
    ).firstMatch(authHeaders.first.trim());
    if (bearerMatch == null) {
      await _sendJsonError(req, 401, 'Missing Bearer authorization header');
      return;
    }
    final provided = bearerMatch.group(1)!.trim();
    if (!_constantTimeEquals(provided, expectedToken)) {
      await _sendJsonError(req, 401, 'Invalid admin bearer token');
      return;
    }

    final subPath = segments.skip(2).join('/');
    Map<String, dynamic> parseBody() {
      if (bodyBytes.isEmpty) return <String, dynamic>{};
      final decoded = jsonDecode(utf8.decode(bodyBytes));
      if (decoded is! Map) {
        throw const FormatException('Expected JSON object');
      }
      return decoded.map((k, v) => MapEntry('$k', v));
    }

    // POST /_s3nomi/admin/onboard
    if (req.method == 'POST' && subPath == 'onboard') {
      Map<String, dynamic> body;
      try {
        body = parseBody();
      } catch (_) {
        await _sendJsonError(req, 400, 'Invalid JSON body');
        return;
      }
      final tenantId = '${body['tenant_id'] ?? body['tenant'] ?? ''}'.trim();
      final ak = '${body['access_key'] ?? ''}'.trim();
      final sk = '${body['secret_key'] ?? ''}'.trim();
      final bucket = '${body['bucket'] ?? ''}'.trim();
      final orderType = '${body['order_type'] ?? ''}'.trim().toLowerCase();
      if (tenantId.isEmpty) {
        await _sendJsonError(req, 400, 'tenant_id is required');
        return;
      }
      final explicitReason = tenantDeactivationReasons[tenantId];
      final isSuspendedAbuse =
          explicitReason == 'suspended_abuse' ||
          ((explicitReason == null || explicitReason.isEmpty) &&
              deactivatedTenants.contains(tenantId));
      if (isSuspendedAbuse) {
        await _sendJsonError(
          req,
          403,
          'Tenant is suspended for abuse and cannot be modified via onboard',
        );
        return;
      }
      final reason = '${body['reason'] ?? ''}'.trim().toLowerCase();
      final effectiveOrderType = orderType == 'deactivate' ? reason : orderType;
      knownTenants.add(tenantId);
      if (effectiveOrderType == 'dispute_created') {
        deactivatedTenants.add(tenantId);
        tenantDeactivationReasons[tenantId] = 'payment_revoked';
      } else if (effectiveOrderType == 'subscription_deleted') {
        deactivatedTenants.add(tenantId);
        if (tenantDeactivationReasons[tenantId] != 'payment_revoked') {
          tenantDeactivationReasons[tenantId] = 'lapsed_natural_expiry';
        }
      } else if (orderType == 'deactivate') {
        await _sendJsonError(
          req,
          400,
          'Unsupported deactivate reason: $reason',
        );
        return;
      } else {
        deactivatedTenants.remove(tenantId);
        tenantDeactivationReasons.remove(tenantId);
      }
      if (ak.isNotEmpty && sk.isNotEmpty) {
        credentials[ak] = sk;
        tenantByAccessKey[ak] = tenantId;
      }
      if (bucket.isNotEmpty) {
        persistentBuckets.add(bucket);
        buckets.putIfAbsent(bucket, () => <String, S3MockStoredObject>{});
        bucketOwners[bucket] = tenantId;
      }
      final activeNow = !deactivatedTenants.contains(tenantId);
      req.response
        ..statusCode = 200
        ..headers.contentType = ContentType.json
        ..write(
          jsonEncode(<String, Object?>{
            'status': 'ok',
            'tenant_id': tenantId,
            if (ak.isNotEmpty) 'access_key': ak,
            if (bucket.isNotEmpty) 'bucket': bucket,
            'is_active': activeNow,
            if (!activeNow)
              'deactivation_reason': tenantDeactivationReasons[tenantId],
          }),
        );
      await req.response.close();
      return;
    }

    // POST /_s3nomi/admin/tenant/suspend
    if (req.method == 'POST' && subPath == 'tenant/suspend') {
      Map<String, dynamic> body;
      try {
        body = parseBody();
      } catch (_) {
        await _sendJsonError(req, 400, 'Invalid JSON body');
        return;
      }
      var tenantId = '${body['tenant_id'] ?? body['tenant'] ?? ''}'.trim();
      final ak = '${body['access_key'] ?? ''}'.trim();
      if (tenantId.isEmpty && ak.isNotEmpty) {
        tenantId = _resolveTenantForAccessKey(ak) ?? '';
      }
      if (tenantId.isEmpty) {
        await _sendJsonError(req, 400, 'tenant_id or access_key is required');
        return;
      }
      final isActive = body['is_active'] == true;
      if (isActive) {
        deactivatedTenants.remove(tenantId);
        tenantDeactivationReasons.remove(tenantId);
      } else {
        // Real s3nomi DeactivationReason::from_suspend_reason_str always stamps
        // suspended_abuse so operator suspensions never downgrade to rescue/billing states.
        deactivatedTenants.add(tenantId);
        tenantDeactivationReasons[tenantId] = 'suspended_abuse';
      }
      req.response
        ..statusCode = 200
        ..headers.contentType = ContentType.json
        ..write(
          jsonEncode(<String, Object?>{
            'status': 'ok',
            'tenant_id': tenantId,
            'is_active': isActive,
            'deactivation_reason': isActive
                ? null
                : tenantDeactivationReasons[tenantId],
          }),
        );
      await req.response.close();
      return;
    }

    // POST /_s3nomi/admin/shares/{share_id}/takedown
    if (req.method == 'POST' &&
        segments.length == 5 &&
        segments[2] == 'shares' &&
        segments[4] == 'takedown') {
      final shareId = segments[3];
      if (!isValidShareId(shareId)) {
        await _sendJsonError(req, 400, 'Invalid share_id format');
        return;
      }
      Map<String, dynamic> body;
      try {
        body = parseBody();
      } catch (_) {
        await _sendJsonError(req, 400, 'Invalid JSON body');
        return;
      }
      final share = shares[shareId];
      if (share == null) {
        await _sendJsonError(req, 404, 'Share capsule not found');
        return;
      }
      final rawReason = body['reason'];
      if (rawReason is! String) {
        await _sendJsonError(
          req,
          400,
          'reason is required (expected dmca|aup|malware|phishing|csam)',
        );
        return;
      }
      final normalizedReason = rawReason.trim().toLowerCase();
      final (
        int defaultThreshold,
        String noticeKind,
      ) = switch (normalizedReason) {
        'dmca' => (3, 'share_takedown_dmca'),
        'aup' => (3, 'share_takedown_aup'),
        'malware' => (1, 'share_takedown_aup'),
        'phishing' => (1, 'share_takedown_aup'),
        'csam' => (1, 'share_takedown_aup'),
        _ => (-1, ''),
      };
      if (defaultThreshold < 0) {
        await _sendJsonError(
          req,
          400,
          "Unsupported takedown reason '$normalizedReason' (expected dmca|aup|malware|phishing|csam)",
        );
        return;
      }
      final rawNoticeRef = body['notice_ref'];
      if (rawNoticeRef is! String) {
        await _sendJsonError(req, 400, 'notice_ref must be 1..=256 characters');
        return;
      }
      final noticeRef = rawNoticeRef.trim();
      if (noticeRef.isEmpty || noticeRef.length > 256) {
        await _sendJsonError(req, 400, 'notice_ref must be 1..=256 characters');
        return;
      }
      final rawThreshold = body['strike_threshold'];
      if (rawThreshold != null && (rawThreshold is! int || rawThreshold < 0)) {
        await _sendJsonError(
          req,
          400,
          'strike_threshold must be a non-negative integer',
        );
        return;
      }
      final threshold = rawThreshold is int
          ? (rawThreshold < 1 ? 1 : rawThreshold)
          : defaultThreshold;

      // Resolve optional target tenant for Pass 2.
      final rawTenantId = body['tenant_id'] is String
          ? (body['tenant_id'] as String).trim()
          : '';
      final rawAccessKey = body['access_key'] is String
          ? (body['access_key'] as String).trim()
          : '';
      final rawBucket = body['bucket'] is String
          ? (body['bucket'] as String).trim()
          : '';
      String? resolvedTenant;
      if (rawTenantId.isNotEmpty) {
        resolvedTenant = rawTenantId;
      } else if (rawAccessKey.isNotEmpty) {
        resolvedTenant = tenantByAccessKey[rawAccessKey];
      } else if (rawBucket.isNotEmpty) {
        resolvedTenant = bucketOwners[rawBucket];
      }

      final nowMs = _nowMs();
      final restoreEligibleAfterMs = nowMs + 14 * 86400000;
      var appliedNow = share.strikeApplied;
      int? strikesOut;
      var accountSuspended = false;
      if (!share.strikeApplied && resolvedTenant != null) {
        final tenantExists =
            knownTenants.contains(resolvedTenant) ||
            tenantByAccessKey.values.contains(resolvedTenant) ||
            bucketOwners.values.contains(resolvedTenant);
        if (!tenantExists) {
          await _sendJsonError(
            req,
            404,
            "Target tenant '$resolvedTenant' not found",
          );
          return;
        }
        final nextStrikes = (tenantTakedownStrikes[resolvedTenant] ?? 0) + 1;
        tenantTakedownStrikes[resolvedTenant] = nextStrikes;
        strikesOut = nextStrikes;
        accountSuspended = nextStrikes >= threshold;
        if (accountSuspended) {
          deactivatedTenants.add(resolvedTenant);
          tenantDeactivationReasons[resolvedTenant] = 'suspended_abuse';
        }
        appliedNow = true;
        share.strikeApplied = true;
        final noticeId = 'ntc-td-${++_reqCounter}';
        accountNotices.add(<String, Object?>{
          'notice_id': noticeId,
          'created_at_ms': nowMs,
          'kind': noticeKind,
          'share_id': shareId,
          '_owner_tenant': resolvedTenant,
          if (rawBucket.isNotEmpty) 'bucket': rawBucket,
          'reason_code': normalizedReason,
          'restore_eligible_after_ms': restoreEligibleAfterMs,
          'acknowledged': false,
        });
      }

      share.adminDisabledLegal = true;
      share.takedownReasonCode = normalizedReason;
      share.restoreEligibleAfterMs = restoreEligibleAfterMs;
      share.sealedBytes.fillRange(0, share.sealedBytes.length, 0);
      req.response
        ..statusCode = 200
        ..headers.contentType = ContentType.json
        ..write(
          jsonEncode(<String, Object?>{
            'share_id': shareId,
            'status': 'admin_disabled',
            'reason_code': normalizedReason,
            'sealed_issuer_box_hex': '',
            'strike_applied': appliedNow,
            'takedown_strikes': strikesOut,
            'account_suspended': accountSuspended,
            'restore_eligible_after_ms': restoreEligibleAfterMs,
          }),
        );
      await req.response.close();
      return;
    }

    // GET / HEAD / POST /_s3nomi/admin/maintenance
    if (subPath == 'maintenance') {
      if (req.method == 'GET' || req.method == 'HEAD') {
        req.response
          ..statusCode = 200
          ..headers.contentType = ContentType.json;
        if (req.method == 'GET') {
          req.response.write(
            jsonEncode(<String, Object?>{
              'status': 'ok',
              'maintenance': systemMaintenanceNotice?.toJson(),
            }),
          );
        }
        await req.response.close();
        return;
      }
      if (req.method == 'POST') {
        await _handleAdminMaintenancePost(req, bodyBytes);
        return;
      }
      req.response.headers.set('allow', 'GET,HEAD,POST');
      await _sendJsonError(req, 405, 'Method not allowed');
      return;
    }

    // POST /_s3nomi/admin/release-witness/publish
    if (req.method == 'POST' && subPath == 'release-witness/publish') {
      if (bodyBytes.length > 8192) {
        await _sendJsonError(
          req,
          413,
          'Release witness payload exceeds 8192 bytes',
        );
        return;
      }
      Map<String, dynamic> body;
      try {
        body = parseBody();
      } catch (_) {
        await _sendJsonError(req, 400, 'Invalid JSON body');
        return;
      }
      publishedReleaseWitness = Map<String, Object?>.of(body);
      final pointerAddress =
          '${body['pointer_address'] ?? blake3Hex(bodyBytes)}';
      final seq = body['monotonic_seq'];
      req.response
        ..statusCode = 200
        ..headers.contentType = ContentType.json
        ..write(
          jsonEncode(<String, Object?>{
            'status': 'published',
            'pointer_address': pointerAddress,
            'monotonic_seq': ?seq,
          }),
        );
      await req.response.close();
      return;
    }

    await _sendJsonError(req, 404, 'Unknown admin endpoint');
  }

  static bool _isMaintenanceExemptSegments(
    String method,
    List<String> segments,
  ) {
    return (method == 'GET' &&
            segments.length == 1 &&
            segments[0] == 'metrics') ||
        (segments.length >= 2 &&
            segments[0] == '_s3nomi' &&
            segments[1] == 'admin');
  }

  void _maybeAttachMaintenanceHeader(HttpRequest req) {
    final notice = systemMaintenanceNotice;
    if (notice == null) return;
    req.response.headers.set(kS3MockMaintenanceHeader, notice.headerValue);
  }

  static String formatZuluTimestampMs(int unixMs) {
    final dt = DateTime.fromMillisecondsSinceEpoch(unixMs, isUtc: true);
    String pad(int n, int width) => n.toString().padLeft(width, '0');
    return '${pad(dt.year, 4)}-${pad(dt.month, 2)}-${pad(dt.day, 2)}'
        'T${pad(dt.hour, 2)}:${pad(dt.minute, 2)}:${pad(dt.second, 2)}Z';
  }

  static bool _isLeapYear(int year) =>
      (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);

  static int _daysInMonth(int year, int month) {
    switch (month) {
      case 1:
      case 3:
      case 5:
      case 7:
      case 8:
      case 10:
      case 12:
        return 31;
      case 4:
      case 6:
      case 9:
      case 11:
        return 30;
      case 2:
        return _isLeapYear(year) ? 29 : 28;
      default:
        return 0;
    }
  }

  static int? parseStrictZuluTimestampMs(String raw) {
    if (raw.length != 20) return null;
    for (var i = 0; i < raw.length; i++) {
      if (raw.codeUnitAt(i) > 0x7F) return null;
    }
    if (raw.codeUnitAt(4) != 0x2D || // '-'
        raw.codeUnitAt(7) != 0x2D || // '-'
        raw.codeUnitAt(10) != 0x54 || // 'T'
        raw.codeUnitAt(13) != 0x3A || // ':'
        raw.codeUnitAt(16) != 0x3A || // ':'
        raw.codeUnitAt(19) != 0x5A) {
      // 'Z'
      return null;
    }
    int? parseDigits(int start, int end) {
      var val = 0;
      for (var i = start; i < end; i++) {
        final cu = raw.codeUnitAt(i);
        if (cu < 0x30 || cu > 0x39) return null;
        val = val * 10 + (cu - 0x30);
      }
      return val;
    }

    final year = parseDigits(0, 4);
    final month = parseDigits(5, 7);
    final day = parseDigits(8, 10);
    final hour = parseDigits(11, 13);
    final minute = parseDigits(14, 16);
    final second = parseDigits(17, 19);
    if (year == null ||
        month == null ||
        day == null ||
        hour == null ||
        minute == null ||
        second == null) {
      return null;
    }
    if (year < 1970) return null;
    if (month < 1 || month > 12) return null;
    if (day < 1 || day > _daysInMonth(year, month)) return null;
    if (hour > 23 || minute > 59 || second > 59) return null;
    return DateTime.utc(
      year,
      month,
      day,
      hour,
      minute,
      second,
    ).millisecondsSinceEpoch;
  }

  static String? validateMaintenanceWindow(
    String startsAtZulu,
    String endsAtZulu,
  ) {
    final startsMs = parseStrictZuluTimestampMs(startsAtZulu);
    if (startsMs == null) {
      return 'Timestamp must use exact canonical UTC Zulu format YYYY-MM-DDTHH:MM:SSZ';
    }
    final endsMs = parseStrictZuluTimestampMs(endsAtZulu);
    if (endsMs == null) {
      return 'Timestamp must use exact canonical UTC Zulu format YYYY-MM-DDTHH:MM:SSZ';
    }
    if (endsMs <= startsMs) {
      return 'Maintenance ends_at_zulu must be strictly later than starts_at_zulu';
    }
    if (endsMs - startsMs > kS3MockMaintenanceMaxWindowMs) {
      return 'Maintenance window duration must not exceed 7 days';
    }
    return null;
  }

  static ({String? value, String? error}) validateMaintenanceReasonCode(
    String? raw,
  ) {
    if (raw == null) {
      return (value: kS3MockDefaultMaintenanceReasonCode, error: null);
    }
    final trimmed = raw.trim();
    if (trimmed.isEmpty) {
      return (value: kS3MockDefaultMaintenanceReasonCode, error: null);
    }
    if (kS3MockMaintenanceAllowedReasonCodes.contains(trimmed)) {
      return (value: trimmed, error: null);
    }
    return (
      value: null,
      error:
          "Unsupported maintenance reason_code '$trimmed'; allowed values: ${kS3MockMaintenanceAllowedReasonCodes.join(', ')}",
    );
  }

  static ({String? value, String? error}) validateMaintenanceOperatorNote(
    String? raw,
  ) {
    if (raw == null) return (value: null, error: null);
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return (value: null, error: null);
    if (trimmed.runes.length > kS3MockMaintenanceMaxOperatorNoteChars) {
      return (
        value: null,
        error:
            'Maintenance operator_note must not exceed $kS3MockMaintenanceMaxOperatorNoteChars characters',
      );
    }
    for (final rune in trimmed.runes) {
      final isControl = rune <= 0x1F || (rune >= 0x7F && rune <= 0x9F);
      if (isControl || rune == 0x3C || rune == 0x3E || rune == 0x3B) {
        return (
          value: null,
          error: "Maintenance operator_note must be single-line plain text without control characters, '<', '>', or ';'",
        );
      }
    }
    return (value: trimmed, error: null);
  }

  static String _buildActiveMaintenanceSummary(
    String startsAtZulu,
    String endsAtZulu,
    String? operatorNote,
  ) {
    final base =
        'Scheduled maintenance window ($startsAtZulu to $endsAtZulu UTC): export and back up your bucket coordinate manifests (.s3nomi-manifest.v3 or /_s3nomi/manifest/{bucket} .ndjson) in a safe offline location before maintenance begins.';
    if (operatorNote == null) return base;
    return '$base Note: $operatorNote';
  }

  static String _buildAllClearMaintenanceSummary(
    String startsAtZulu,
    String endsAtZulu,
    String clearedAtZulu,
    String? operatorNote,
  ) {
    final base =
        'All clear ($clearedAtZulu UTC): scheduled maintenance ($startsAtZulu to $endsAtZulu UTC) has completed and gateway services have resumed.';
    if (operatorNote == null) return base;
    return '$base Note: $operatorNote';
  }

  static ({int status, String message})? _validateEmptyPublicMaintenanceQuery(
    String rawQuery,
  ) {
    if (rawQuery.isEmpty) return null;
    for (final seg in rawQuery.split('&')) {
      if (seg.isEmpty) continue;
      final eqIdx = seg.indexOf('=');
      final rawKey = eqIdx >= 0 ? seg.substring(0, eqIdx) : seg;
      final decKey = rfc3986PercentDecode(rawKey);
      if (decKey == null) {
        return (status: 400, message: 'Invalid query parameter encoding');
      }
      if (decKey.toLowerCase() == 'secret_key') {
        return (
          status: 403,
          message: 'Query secret_key authentication is not permitted on this endpoint',
        );
      }
    }
    return (
      status: 400,
      message: 'Unexpected query parameters on maintenance status endpoint',
    );
  }

  Future<void> _handlePublicMaintenance(
    HttpRequest req,
    String rawQuery,
  ) async {
    _applySharesSecurityHeaders(req);
    final queryErr = _validateEmptyPublicMaintenanceQuery(rawQuery);
    if (queryErr != null) {
      if (req.method == 'HEAD') {
        req.response
          ..statusCode = queryErr.status
          ..headers.contentType = ContentType.json;
        await req.response.close();
      } else {
        await _sendJsonError(req, queryErr.status, queryErr.message);
      }
      return;
    }
    req.response
      ..statusCode = 200
      ..headers.contentType = ContentType.json;
    if (req.method == 'GET') {
      req.response.write(
        jsonEncode(<String, Object?>{
          'maintenance': systemMaintenanceNotice?.toJson(),
        }),
      );
    }
    await req.response.close();
  }

  Future<void> _handleAdminMaintenancePost(
    HttpRequest req,
    Uint8List bodyBytes,
  ) async {
    if (bodyBytes.length > 65536) {
      await _sendJsonError(
        req,
        413,
        'Invalid request body on /_s3nomi/admin/maintenance: body length limit exceeded',
      );
      return;
    }
    if (bodyBytes.isEmpty) {
      await _sendJsonError(
        req,
        400,
        'Invalid JSON payload for /_s3nomi/admin/maintenance: empty body',
      );
      return;
    }
    Map<String, dynamic> body;
    try {
      final decoded = jsonDecode(utf8.decode(bodyBytes));
      if (decoded is! Map) {
        throw const FormatException('Expected JSON object');
      }
      body = decoded.map((k, v) => MapEntry('$k', v));
    } catch (_) {
      await _sendJsonError(
        req,
        400,
        'Invalid JSON payload for /_s3nomi/admin/maintenance',
      );
      return;
    }

    const allowedKeys = <String>{
      'action',
      'starts_at_zulu',
      'ends_at_zulu',
      'reason_code',
      'note',
      'operator_note',
    };
    for (final key in body.keys) {
      if (!allowedKeys.contains(key)) {
        await _sendJsonError(
          req,
          400,
          "Invalid JSON payload for /_s3nomi/admin/maintenance: unknown field '$key'",
        );
        return;
      }
    }
    if (body.containsKey('note') && body.containsKey('operator_note')) {
      await _sendJsonError(
        req,
        400,
        "Invalid JSON payload for /_s3nomi/admin/maintenance: duplicate field 'note'",
      );
      return;
    }

    final rawAction = body['action'];
    if (rawAction is! String) {
      await _sendJsonError(
        req,
        400,
        "Invalid JSON payload for /_s3nomi/admin/maintenance: missing or invalid field 'action'",
      );
      return;
    }
    String? readOptionalString(String field) {
      final v = body[field];
      if (v == null) return null;
      if (v is String) return v;
      throw FormatException("Field '$field' must be a string");
    }

    String? startsAtZulu;
    String? endsAtZulu;
    String? reasonCodeRaw;
    String? noteRaw;
    try {
      startsAtZulu = readOptionalString('starts_at_zulu');
      endsAtZulu = readOptionalString('ends_at_zulu');
      reasonCodeRaw = readOptionalString('reason_code');
      noteRaw = body.containsKey('note')
          ? readOptionalString('note')
          : readOptionalString('operator_note');
    } on FormatException catch (e) {
      await _sendJsonError(
        req,
        400,
        'Invalid JSON payload for /_s3nomi/admin/maintenance: ${e.message}',
      );
      return;
    }

    switch (rawAction) {
      case 'announce':
        if (startsAtZulu == null) {
          await _sendJsonError(
            req,
            400,
            "Missing required field 'starts_at_zulu' for action 'announce'",
          );
          return;
        }
        if (endsAtZulu == null) {
          await _sendJsonError(
            req,
            400,
            "Missing required field 'ends_at_zulu' for action 'announce'",
          );
          return;
        }
        final windowErr = validateMaintenanceWindow(startsAtZulu, endsAtZulu);
        if (windowErr != null) {
          await _sendJsonError(req, 400, windowErr);
          return;
        }
        final reasonRes = validateMaintenanceReasonCode(reasonCodeRaw);
        if (reasonRes.error != null) {
          await _sendJsonError(req, 400, reasonRes.error!);
          return;
        }
        final noteRes = validateMaintenanceOperatorNote(noteRaw);
        if (noteRes.error != null) {
          await _sendJsonError(req, 400, noteRes.error!);
          return;
        }
        final announcedMs = _nowMs();
        final announcedAtZulu = formatZuluTimestampMs(announcedMs);
        final nextRevision = (systemMaintenanceNotice?.revision ?? 0) + 1;
        final notice = S3MockMaintenanceNotice(
          state: S3MockMaintenanceBannerState.active,
          noticeId: 'maint_${announcedMs}_$nextRevision',
          revision: nextRevision,
          startsAtZulu: startsAtZulu,
          endsAtZulu: endsAtZulu,
          announcedAtZulu: announcedAtZulu,
          clearedAtZulu: null,
          reasonCode: reasonRes.value!,
          operatorNote: noteRes.value,
          backupManifestsReminder: true,
          summary: _buildActiveMaintenanceSummary(
            startsAtZulu,
            endsAtZulu,
            noteRes.value,
          ),
          manifestBackupGuidance: kS3MockMaintenanceManifestBackupGuidance,
        );
        systemMaintenanceNotice = notice;
        req.response
          ..statusCode = 200
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'status': 'ok',
              'maintenance': notice.toJson(),
            }),
          );
        await req.response.close();
        return;

      case 'all_clear':
      case 'clear':
        if (startsAtZulu != null ||
            endsAtZulu != null ||
            reasonCodeRaw != null) {
          await _sendJsonError(
            req,
            400,
            "Unexpected window fields (starts_at_zulu, ends_at_zulu, reason_code) for action 'all_clear'",
          );
          return;
        }
        final noteRes = validateMaintenanceOperatorNote(noteRaw);
        if (noteRes.error != null) {
          await _sendJsonError(req, 400, noteRes.error!);
          return;
        }
        final existing = systemMaintenanceNotice;
        if (existing == null) {
          req.response
            ..statusCode = 200
            ..headers.contentType = ContentType.json
            ..write(
              jsonEncode(<String, Object?>{
                'status': 'ok',
                'maintenance': null,
              }),
            );
          await req.response.close();
          return;
        }
        if (existing.state == S3MockMaintenanceBannerState.allClear) {
          req.response
            ..statusCode = 200
            ..headers.contentType = ContentType.json
            ..write(
              jsonEncode(<String, Object?>{
                'status': 'ok',
                'maintenance': existing.toJson(),
              }),
            );
          await req.response.close();
          return;
        }
        final clearedMs = _nowMs();
        final clearedAtZulu = formatZuluTimestampMs(clearedMs);
        final nextRevision = existing.revision + 1;
        final finalNote = noteRes.value ?? existing.operatorNote;
        final updated = S3MockMaintenanceNotice(
          state: S3MockMaintenanceBannerState.allClear,
          noticeId: existing.noticeId,
          revision: nextRevision,
          startsAtZulu: existing.startsAtZulu,
          endsAtZulu: existing.endsAtZulu,
          announcedAtZulu: existing.announcedAtZulu,
          clearedAtZulu: clearedAtZulu,
          reasonCode: existing.reasonCode,
          operatorNote: finalNote,
          backupManifestsReminder: false,
          summary: _buildAllClearMaintenanceSummary(
            existing.startsAtZulu,
            existing.endsAtZulu,
            clearedAtZulu,
            finalNote,
          ),
          manifestBackupGuidance: kS3MockMaintenanceManifestBackupGuidance,
        );
        systemMaintenanceNotice = updated;
        req.response
          ..statusCode = 200
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'status': 'ok',
              'maintenance': updated.toJson(),
            }),
          );
        await req.response.close();
        return;

      default:
        await _sendJsonError(
          req,
          400,
          "Unsupported maintenance action '$rawAction'; expected 'announce' or 'all_clear'",
        );
        return;
    }
  }

  static const Set<String> _kInternalMetaHeaders = <String>{
    'x-amz-meta-datamap',
    'x-amz-meta-batch-offset',
    'x-amz-meta-file-length',
    'x-amz-meta-sync',
    'x-amz-meta-standalone',
    'x-amz-meta-s3n-bind',
  };

  static String? _extractS3nBindHeader(HttpRequest req) {
    final raw = req.headers.value('x-amz-meta-s3n-bind')?.trim();
    if (raw == null || raw.isEmpty) return null;
    return raw;
  }

  static const Set<String> _kNonJsonCseFields = <String>{
    'x-amz-key',
    'x-amz-key-v2',
    'x-amz-key-v3',
    'x-amz-3',
    'x-amz-iv',
    'x-amz-i',
    'x-amz-d',
    'x-amz-cek-alg',
    'x-amz-c',
    'x-amz-wrap-alg',
    'x-amz-w',
    'x-amz-tag-len',
  };

  static List<String> _expandCustomMetaValues(
    String headerName,
    List<String> values,
  ) {
    final short = _stripXAmzMetaPrefix(headerName).toLowerCase();
    if (!_kNonJsonCseFields.contains(short)) {
      return values.map((v) => v.trim()).toList();
    }
    final out = <String>[];
    for (final v in values) {
      if (v.contains(',')) {
        out.addAll(v.split(',').map((p) => p.trim()));
      } else {
        out.add(v.trim());
      }
    }
    return out;
  }

  static Map<String, String> _extractCustomMeta(HttpRequest req) {
    final out = <String, String>{};
    req.headers.forEach((name, values) {
      final lower = name.toLowerCase();
      if (lower.startsWith('x-amz-meta-') &&
          !_kInternalMetaHeaders.contains(lower)) {
        final expanded = _expandCustomMetaValues(lower, values);
        if (expanded.isEmpty) {
          out[lower] = '';
        } else if (expanded.every((v) => v == expanded.first)) {
          out[lower] = expanded.first;
        } else {
          out[lower] = expanded.join(',');
        }
      }
    });
    return out;
  }

  static Iterable<MapEntry<String, String>> _rawCustomMetaEntries(
    HttpRequest req,
  ) {
    final entries = <MapEntry<String, String>>[];
    req.headers.forEach((name, values) {
      final lower = name.toLowerCase();
      if (lower.startsWith('x-amz-meta-') &&
          !_kInternalMetaHeaders.contains(lower)) {
        for (final v in _expandCustomMetaValues(lower, values)) {
          entries.add(MapEntry<String, String>(lower, v));
        }
      }
    });
    return entries;
  }

  static void _emitObjectCustomHeaders(
    HttpRequest req,
    S3MockStoredObject obj,
  ) {
    if (obj.s3nBind != null && obj.s3nBind!.isNotEmpty) {
      req.response.headers.set('x-amz-meta-s3n-bind', obj.s3nBind!);
    }
    obj.customMeta.forEach((k, v) {
      req.response.headers.set(k, v);
    });
  }

  bool _noticeVisibleToTenant(
    Map<String, Object?> notice,
    String? callerTenant,
  ) {
    final owner = notice['_owner_tenant'] ?? notice['tenant_id'];
    if (owner is! String || owner.isEmpty) {
      return true;
    }
    if (callerTenant == null || callerTenant.isEmpty) {
      return owner == 'test-tenant' || owner == (gatewayTenantHeader ?? '');
    }
    return owner == callerTenant;
  }

  static Map<String, Object?> _serializeWireNotice(
    Map<String, Object?> notice,
  ) {
    return <String, Object?>{
      for (final entry in notice.entries)
        if (entry.key != '_owner_tenant' && entry.key != 'tenant_id')
          entry.key: entry.value,
    };
  }

  void _applyAdvisoryHeaders(
    HttpRequest req, {
    String? callerTenant,
    bool includeSharesEligible = false,
  }) {
    final unacked = accountNotices
        .where(
          (n) =>
              _noticeVisibleToTenant(n, callerTenant) &&
              n['acknowledged'] != true,
        )
        .length;
    final pendingCount = pendingNoticesHeaderOverride ?? unacked;
    if (pendingCount > 0) {
      req.response.headers.set('x-s3nomi-pending-notices', '$pendingCount');
    } else {
      req.response.headers.removeAll('x-s3nomi-pending-notices');
    }
    final deactReason = _effectiveDeactivationReason(callerTenant);
    if (deactReason != null) {
      req.response.headers.set('x-s3nomi-deactivation-reason', deactReason);
    } else {
      req.response.headers.removeAll('x-s3nomi-deactivation-reason');
    }
    if (includeSharesEligible &&
        sharesEligible &&
        deactReason == null &&
        req.response.statusCode >= 200 &&
        req.response.statusCode < 300) {
      req.response.headers.set('x-s3nomi-shares-eligible', 'true');
    } else {
      req.response.headers.removeAll('x-s3nomi-shares-eligible');
    }
  }

  void _maybeAttachSharesEligibleHeader(
    HttpRequest req, {
    String? callerTenant,
  }) {
    final status = req.response.statusCode;
    if (sharesEligible &&
        _effectiveDeactivationReason(callerTenant) == null &&
        status >= 200 &&
        status < 300) {
      req.response.headers.set('x-s3nomi-shares-eligible', 'true');
    } else {
      req.response.headers.removeAll('x-s3nomi-shares-eligible');
    }
  }

  void seedAccountNotices(List<Map<String, Object?>> notices) {
    accountNotices
      ..clear()
      ..addAll(notices.map((m) => Map<String, Object?>.of(m)));
  }

  void setLapsedNaturalExpiryMode(bool enabled) {
    lapsedNaturalExpiryMode = enabled;
  }

  Future<void> _handleAccountNotices(
    HttpRequest req,
    List<String> segments, {
    String? callerTenant,
  }) async {
    _applySharesSecurityHeaders(req);
    if (req.method == 'GET' && segments.length == 2) {
      final visibleNotices = accountNotices
          .where((n) => _noticeVisibleToTenant(n, callerTenant))
          .toList(growable: false);
      final unacked = visibleNotices
          .where((n) => n['acknowledged'] != true)
          .length;
      _applyAdvisoryHeaders(req, callerTenant: callerTenant);
      req.response
        ..statusCode = 200
        ..headers.contentType = ContentType.json
        ..write(
          jsonEncode(<String, Object?>{
            'pending_notices': unacked,
            'notices': visibleNotices
                .map(_serializeWireNotice)
                .toList(growable: false),
            'maintenance': systemMaintenanceNotice?.toJson(),
          }),
        );
      await req.response.close();
      return;
    }

    if (req.method == 'POST' &&
        segments.length == 4 &&
        segments[2].isNotEmpty &&
        segments[3] == 'ack') {
      final noticeId = segments[2];
      var found = false;
      var newlyAcked = false;
      for (final notice in accountNotices) {
        if ('${notice['notice_id'] ?? ''}' == noticeId &&
            _noticeVisibleToTenant(notice, callerTenant)) {
          if (notice['acknowledged'] != true) {
            newlyAcked = true;
          }
          notice['acknowledged'] = true;
          found = true;
        }
      }
      if (!found) {
        req.response
          ..statusCode = 404
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'error': 'Notice not found',
              'code': 'NoticeNotFound',
              'message': 'Notice not found',
            }),
          );
        await req.response.close();
        return;
      }
      if (newlyAcked &&
          pendingNoticesHeaderOverride != null &&
          pendingNoticesHeaderOverride! > 0) {
        pendingNoticesHeaderOverride = pendingNoticesHeaderOverride! - 1;
      }
      req.response.headers.removeAll('x-s3nomi-pending-notices');
      _applyAdvisoryHeaders(req, callerTenant: callerTenant);
      req.response
        ..statusCode = 200
        ..headers.contentType = ContentType.json
        ..write(
          jsonEncode(<String, Object?>{
            'status': 'acknowledged',
            'notice_id': noticeId,
          }),
        );
      await req.response.close();
      return;
    }

    req.response.statusCode = 405;
    await req.response.close();
  }

  Future<void> _handleBucketVersioning(
    HttpRequest req,
    String bucket,
    Uint8List bodyBytes, {
    String? callerTenant,
  }) async {
    if (req.method == 'GET') {
      final exists =
          buckets.containsKey(bucket) ||
          persistentBuckets.contains(bucket) ||
          bucketVersioning.containsKey(bucket);
      if (!exists) {
        await _sendS3ErrorXml(
          req,
          404,
          'NoSuchBucket',
          'The specified bucket does not exist',
        );
        return;
      }
      final entry = bucketVersioning[bucket];
      final status = entry?['status'];
      final mode = entry?['mode'] ?? 'economic';
      req.response.statusCode = 200;
      req.response.headers.contentType = ContentType('application', 'xml');
      if (status == 'Enabled') {
        req.response.headers.set('x-s3nomi-versioning-mode', mode);
        req.response.write(
          '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
          '<Status>Enabled</Status>'
          '</VersioningConfiguration>',
        );
      } else if (status == 'Suspended') {
        req.response.write(
          '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
          '<Status>Suspended</Status>'
          '</VersioningConfiguration>',
        );
      } else {
        req.response.write(
          '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>',
        );
      }
      await req.response.close();
      return;
    }

    if (req.method == 'PUT') {
      final xmlText = utf8.decode(bodyBytes, allowMalformed: true);
      final statusMatch = RegExp(
        r'<(?:\w+:)?Status>\s*(Enabled|Suspended)\s*</(?:\w+:)?Status>',
      ).firstMatch(xmlText);
      final rawHeaderMode =
          (req.headers.value('x-s3nomi-versioning-mode') ?? '')
              .trim()
              .toLowerCase();
      if (statusMatch == null) {
        await _sendS3ErrorXml(
          req,
          400,
          'MalformedXML',
          'VersioningConfiguration must include <Status>Enabled</Status> or <Status>Suspended</Status>',
        );
        return;
      }
      final status = statusMatch.group(1)!;
      final String normalizedMode;
      if (rawHeaderMode.isEmpty ||
          rawHeaderMode == 'economic' ||
          rawHeaderMode == 'economic_coalesced' ||
          rawHeaderMode == 'economic-coalesced' ||
          rawHeaderMode == 'economiccoalesced') {
        normalizedMode = 'economic';
      } else if (rawHeaderMode == 'strict' ||
          rawHeaderMode == 'strict_s3' ||
          rawHeaderMode == 'strict-s3' ||
          rawHeaderMode == 'stricts3') {
        normalizedMode = 'strict';
      } else {
        await _sendS3ErrorXml(
          req,
          400,
          'InvalidArgument',
          'Unsupported x-s3nomi-versioning-mode: $rawHeaderMode',
        );
        return;
      }
      bucketVersioning[bucket] = <String, String>{
        'status': status,
        'mode': normalizedMode,
      };
      _commitBucketOwner(callerTenant, bucket);
      req.response.statusCode = 200;
      await req.response.close();
      return;
    }

    req.response.statusCode = 405;
    await req.response.close();
  }

  Future<void> _handleMetrics(HttpRequest req) async {
    final authHeader = req.headers.value(HttpHeaders.authorizationHeader) ?? '';
    if (authHeader.startsWith('Bearer ')) {
      final provided = authHeader.substring('Bearer '.length);
      if (forbiddenMetricsTokens.contains(provided)) {
        req.response.statusCode = 403;
        req.response.write('Forbidden');
        await req.response.close();
        return;
      }
    }
    if (activeMetricsToken != null && activeMetricsToken!.isNotEmpty) {
      if (authHeader != 'Bearer $activeMetricsToken') {
        req.response.statusCode = 401;
        req.response.write('Unauthorized');
        await req.response.close();
        return;
      }
    }

    if (metricsBodyOverride != null) {
      req.response.statusCode = 200;
      req.response.headers.contentType = ContentType.text;
      req.response.write(metricsBodyOverride!);
      await req.response.close();
      return;
    }

    int totalUsedBytes = 0;
    int spooledCount = 0;
    for (final bucketMap in buckets.values) {
      for (final obj in bucketMap.values) {
        if (obj.key == '.s3nomi-vault-canary.v3' ||
            obj.key == '.s3nomi-vault-epoch.v3') {
          continue;
        }
        totalUsedBytes += obj.size;
        if (obj.dataMap.isEmpty || obj.dataMap == 'spooled') {
          spooledCount++;
        }
      }
    }
    for (final spooledSet in spooledSyncKeysByBucket.values) {
      spooledCount += spooledSet.length;
    }

    final spoolUsed = totalUsedBytes > 0 ? totalUsedBytes : 4096;
    final tenantUsed = syncCommitTimeoutMode
        ? (totalUsedBytes > 0 ? totalUsedBytes : 1048576)
        : totalUsedBytes;
    final sb = StringBuffer()
      ..write('s3nomi_spool_used_bytes $spoolUsed\n')
      ..write('s3nomi_spool_max_bytes 21474836480\n')
      ..write('s3nomi_pending_uploads $spooledCount\n');
    for (final t in knownTenants) {
      sb
        ..write('s3nomi_tenant_used_bytes{tenant_id="$t"} $tenantUsed\n')
        ..write('s3nomi_tenant_quota_bytes{tenant_id="$t"} 107374182400\n')
        ..write(
          's3nomi_tenant_monthly_used_bytes{tenant_id="$t"} $tenantUsed\n',
        )
        ..write(
          's3nomi_tenant_monthly_quota_bytes{tenant_id="$t"} 107374182400\n',
        );
    }
    req.response.statusCode = 200;
    req.response.headers.contentType = ContentType.text;
    req.response.write(sb.toString());
    await req.response.close();
  }

  Future<void> _handleListBuckets(
    HttpRequest req, {
    String? callerTenant,
  }) async {
    final sb = StringBuffer('<ListAllMyBucketsResult>');
    if (gatewayOwnerId != null && gatewayOwnerId!.isNotEmpty) {
      sb.write(
        '<Owner><ID>${xmlEscape(gatewayOwnerId!)}</ID>'
        '<DisplayName>${xmlEscape(gatewayOwnerId!)}</DisplayName></Owner>',
      );
    }
    sb.write('<Buckets>');
    final allNames = <String>{
      ...buckets.keys,
      ...extraListedBuckets,
    }.where((b) => !_isBucketOwnedByOtherTenant(callerTenant, b));
    for (final b in allNames) {
      sb.write('<Bucket><Name>${xmlEscape(b)}</Name></Bucket>');
    }
    sb.write('</Buckets></ListAllMyBucketsResult>');
    req.response.statusCode = 200;
    req.response.headers.contentType = ContentType('application', 'xml');
    if (gatewayTenantHeader != null && gatewayTenantHeader!.isNotEmpty) {
      req.response.headers.set('x-s3nomi-tenant-id', gatewayTenantHeader!);
    }
    for (final entry in tenantQuotaHeaders.entries) {
      req.response.headers.set(entry.key, entry.value);
    }
    _maybeAttachSharesEligibleHeader(req, callerTenant: callerTenant);
    req.response.write(sb.toString());
    await req.response.close();
  }

  Future<void> _handleManifest(
    HttpRequest req,
    String bucket, {
    String? callerTenant,
    String? deactivationReason,
  }) async {
    if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
      await _sendS3ErrorXml(
        req,
        403,
        'AccessDenied',
        'Access Denied: Bucket belongs to another tenant',
      );
      return;
    }
    final tenantKey = callerTenant ?? 'test-tenant';
    final isLapsedRescue = deactivationReason == 'lapsed_natural_expiry';
    final isHead = req.method == 'HEAD';

    Future<bool> chargeRescueBytesIfLapsed(String payloadText) async {
      if (isHead || !isLapsedRescue) return true;
      final wireLen = utf8.encode(payloadText).length;
      final alreadyUsed = manifestRescueBytesByTenant[tenantKey] ?? 0;
      if (alreadyUsed + wireLen > _kLapsedRescueManifestMaxBytes) {
        req.response.headers.set(
          'x-s3nomi-deactivation-reason',
          'lapsed_natural_expiry',
        );
        await _sendJsonError(
          req,
          429,
          'Lapsed natural expiry 64 MiB manifest rescue reserve exceeded',
        );
        return false;
      }
      manifestRescueBytesByTenant[tenantKey] = alreadyUsed + wireLen;
      return true;
    }

    final overrideBody = manifestOverrides[bucket];
    if (overrideBody != null) {
      if (!await chargeRescueBytesIfLapsed(overrideBody)) return;
      req.response.statusCode = 200;
      req.response.headers.contentType = ContentType.json;
      _maybeAttachSharesEligibleHeader(req, callerTenant: callerTenant);
      if (!isHead) {
        req.response.write(overrideBody);
      }
      await req.response.close();
      return;
    }

    final bucketMap = buckets[bucket];
    final spooledTimeoutKeys = spooledSyncKeysByBucket[bucket];
    if (bucketMap == null &&
        (spooledTimeoutKeys == null || spooledTimeoutKeys.isEmpty)) {
      req.response.statusCode = 404;
      req.response.headers.contentType = ContentType('application', 'xml');
      req.response.write(
        '<Error><Code>NoSuchBucket</Code>'
        '<Message>The specified bucket does not exist</Message></Error>',
      );
      await req.response.close();
      return;
    }

    if (spooledTimeoutKeys != null && spooledTimeoutKeys.isNotEmpty) {
      final standaloneTimeoutKeys = spooledStandaloneKeysByBucket[bucket];
      final entries = spooledTimeoutKeys.map((k) {
        final wasStandalone = standaloneTimeoutKeys?.contains(k) ?? false;
        final batchOff = (syncCommitTimeoutMode || wasStandalone) ? 0 : 64;
        final canonicalDm = _buildCommittedDatamap(
          bucket,
          k,
          objectSize: 1024,
          batchOffset: batchOff,
        );
        final isSealed = canonicalDm.startsWith(
          S3MockDatamapCrypto.sealedPrefix,
        );
        final rawDmJson = isSealed
            ? canonicalDm
            : canonicalDm.substring('autonomi://'.length);
        return <String, Object?>{
          'key': k,
          'size': 128,
          'etag': blake3Hex(Uint8List.fromList(utf8.encode('$bucket/$k'))),
          'datamap': syncCommitTimeoutMode ? '' : rawDmJson,
          if (!isSealed)
            'datamap_json': syncCommitTimeoutMode
                ? null
                : jsonDecode(rawDmJson),
          if (isSealed && !syncCommitTimeoutMode) 'datamap_sealed': true,
          'batch_offset': batchOff,
          'file_length': 1024,
          'standalone': wasStandalone,
          'created_at': '2026-10-11 00:00:00',
        };
      }).toList();
      final payloadText = jsonEncode(entries);
      if (!await chargeRescueBytesIfLapsed(payloadText)) return;
      req.response.statusCode = 200;
      req.response.headers.contentType = ContentType.json;
      _maybeAttachSharesEligibleHeader(req, callerTenant: callerTenant);
      if (!isHead) {
        req.response.write(payloadText);
      }
      await req.response.close();
      return;
    }

    final effectiveMap = bucketMap!;
    if (autoCommitSpooledOnManifest) {
      for (final entry in effectiveMap.entries.toList()) {
        final existing = entry.value;
        if (existing.dataMap.isEmpty || existing.dataMap == 'spooled') {
          effectiveMap[entry.key] = existing.copyWith(
            dataMap: _buildCommittedDatamap(
              bucket,
              existing.key,
              objectSize: existing.fileLength,
              batchOffset: existing.batchOffset,
              payloadBytes: existing.bytes.isNotEmpty ? existing.bytes : null,
            ),
          );
        }
      }
    }

    final prefix = req.uri.queryParameters['prefix'] ?? '';
    final formatParam = (req.uri.queryParameters['format'] ?? '').toLowerCase();
    final acceptHeader = (req.headers.value('accept') ?? '').toLowerCase();
    final wantNdjson =
        formatParam == 'ndjson' ||
        acceptHeader.contains('application/x-ndjson');

    int startOffset = 0;
    final cursorRaw = req.uri.queryParameters['cursor'];
    if (cursorRaw != null && cursorRaw.isNotEmpty) {
      if (!cursorRaw.startsWith('sn1:')) {
        req.response.statusCode = 400;
        req.response.headers.contentType = ContentType.json;
        req.response.write(
          jsonEncode(<String, Object?>{'error': 'Invalid manifest cursor'}),
        );
        await req.response.close();
        return;
      }
      final parsed = int.tryParse(cursorRaw.substring(4));
      if (parsed == null || parsed < 0) {
        req.response.statusCode = 400;
        req.response.headers.contentType = ContentType.json;
        req.response.write(
          jsonEncode(<String, Object?>{
            'error': 'Invalid manifest cursor offset',
          }),
        );
        await req.response.close();
        return;
      }
      startOffset = parsed;
    }

    final limitRaw = req.uri.queryParameters['limit'];
    int effectiveLimit = manifestPageSize ?? 1000;
    if (limitRaw != null && limitRaw.isNotEmpty) {
      final parsedLimit = int.tryParse(limitRaw);
      if (parsedLimit == null || parsedLimit <= 0) {
        req.response.statusCode = 400;
        req.response.headers.contentType = ContentType.json;
        req.response.write(
          jsonEncode(<String, Object?>{'error': 'Invalid manifest limit'}),
        );
        await req.response.close();
        return;
      }
      effectiveLimit = parsedLimit > 10000 ? 10000 : parsedLimit;
    }

    final sortedObjects =
        effectiveMap.values
            .where((o) => prefix.isEmpty || o.key.startsWith(prefix))
            .toList()
          ..sort((a, b) => a.key.compareTo(b.key));

    final allItems = sortedObjects.map((o) {
      final isSealed = o.dataMap.startsWith(S3MockDatamapCrypto.sealedPrefix);
      final rawDm = (o.dataMap.isEmpty || o.dataMap == 'spooled')
          ? ''
          : (o.dataMap.startsWith('autonomi://')
                ? o.dataMap.substring('autonomi://'.length)
                : o.dataMap);
      return <String, Object?>{
        'key': o.key,
        'size': o.size,
        'etag': '"${o.etag}"',
        'datamap': rawDm,
        if (isSealed) 'datamap_sealed': true,
        'batch_offset': o.batchOffset,
        'file_length': o.fileLength,
        'standalone': o.standalone && o.batchOffset == 0,
        if (o.s3nBind != null && o.s3nBind!.isNotEmpty) 's3n_bind': o.s3nBind,
        'is_latest': true,
      };
    }).toList();

    final safeStart = startOffset > allItems.length
        ? allItems.length
        : startOffset;
    final endOffset = (safeStart + effectiveLimit) > allItems.length
        ? allItems.length
        : (safeStart + effectiveLimit);
    final pageList = allItems.sublist(safeStart, endOffset);
    final hasMore = endOffset < allItems.length;

    if (wantNdjson) {
      final sb = StringBuffer();
      for (final item in pageList) {
        sb.writeln(jsonEncode(item));
      }
      if (manifestNdjsonStreamError != null) {
        sb.writeln(jsonEncode(manifestNdjsonStreamError));
      }
      final payloadText = sb.toString();
      if (!await chargeRescueBytesIfLapsed(payloadText)) return;
      req.response.statusCode = 200;
      req.response.headers.set('x-s3nomi-has-more', hasMore ? 'true' : 'false');
      if (hasMore) {
        req.response.headers.set('x-s3nomi-next-cursor', 'sn1:$endOffset');
      }
      req.response.headers.contentType = ContentType('application', 'x-ndjson');
      req.response.headers.set('x-s3nomi-stream', 'ndjson');
      _maybeAttachSharesEligibleHeader(req, callerTenant: callerTenant);
      if (!isHead) {
        req.response.write(payloadText);
      }
    } else {
      final payloadText = jsonEncode(pageList);
      if (!await chargeRescueBytesIfLapsed(payloadText)) return;
      req.response.statusCode = 200;
      req.response.headers.set('x-s3nomi-has-more', hasMore ? 'true' : 'false');
      if (hasMore) {
        req.response.headers.set('x-s3nomi-next-cursor', 'sn1:$endOffset');
      }
      req.response.headers.contentType = ContentType.json;
      _maybeAttachSharesEligibleHeader(req, callerTenant: callerTenant);
      if (!isHead) {
        req.response.write(payloadText);
      }
    }
    await req.response.close();
  }

  Future<void> _handleListMultipartUploads(
    HttpRequest req,
    String bucket,
  ) async {
    final hasMultipartInBucket = multipartUploadMeta.values.any(
      (m) => m.bucket == bucket,
    );
    if (!buckets.containsKey(bucket) && !hasMultipartInBucket) {
      req.response.statusCode = 404;
      req.response.headers.contentType = ContentType('application', 'xml');
      req.response.write(
        '<Error><Code>NoSuchBucket</Code>'
        '<Message>The specified bucket does not exist</Message></Error>',
      );
      await req.response.close();
      return;
    }

    final prefix = req.uri.queryParameters['prefix'] ?? '';
    final keyMarker = req.uri.queryParameters['key-marker'];
    final uidMarker = req.uri.queryParameters['upload-id-marker'];
    final maxUploadsParam = int.tryParse(
      req.uri.queryParameters['max-uploads'] ?? '',
    );
    final entries =
        multipartUploadMeta.entries
            .where(
              (e) => e.value.bucket == bucket && e.value.key.startsWith(prefix),
            )
            .toList()
          ..sort((a, b) {
            final keyCmp = a.value.key.compareTo(b.value.key);
            if (keyCmp != 0) return keyCmp;
            return a.key.compareTo(b.key);
          });

    final filtered = entries.where((e) {
      if (keyMarker != null &&
          keyMarker.isNotEmpty &&
          uidMarker != null &&
          uidMarker.isNotEmpty) {
        final keyCmp = e.value.key.compareTo(keyMarker);
        if (keyCmp != 0) return keyCmp > 0;
        return e.key.compareTo(uidMarker) > 0;
      }
      if (keyMarker != null && keyMarker.isNotEmpty) {
        return e.value.key.compareTo(keyMarker) > 0;
      }
      if (uidMarker != null && uidMarker.isNotEmpty) {
        return e.key.compareTo(uidMarker) > 0;
      }
      return true;
    }).toList();

    final maxPerPage = (maxUploadsParam != null && maxUploadsParam > 0)
        ? maxUploadsParam
        : (listPageSize ?? filtered.length);
    final pageCount = maxPerPage.clamp(0, filtered.length);
    final pageSlice = filtered.sublist(0, pageCount);
    final isTruncated = pageCount < filtered.length;

    final sb = StringBuffer('<ListMultipartUploadsResult>');
    sb.write('<Bucket>${xmlEscape(bucket)}</Bucket>');
    sb.write('<IsTruncated>$isTruncated</IsTruncated>');
    if (isTruncated && pageSlice.isNotEmpty) {
      final last = pageSlice.last;
      sb.write('<NextKeyMarker>${xmlEscape(last.value.key)}</NextKeyMarker>');
      sb.write(
        '<NextUploadIdMarker>${xmlEscape(last.key)}</NextUploadIdMarker>',
      );
    }
    for (final e in pageSlice) {
      sb.write(
        '<Upload>'
        '<Key>${xmlEscape(e.value.key)}</Key>'
        '<UploadId>${xmlEscape(e.key)}</UploadId>'
        '<Initiated>${xmlEscape(e.value.initiatedIso8601)}</Initiated>'
        '</Upload>',
      );
    }
    sb.write('</ListMultipartUploadsResult>');
    req.response.statusCode = 200;
    req.response.headers.contentType = ContentType('application', 'xml');
    req.response.write(sb.toString());
    await req.response.close();
  }

  Future<void> _sendS3ErrorXml(
    HttpRequest req,
    int statusCode,
    String code,
    String message,
  ) async {
    req.response.statusCode = statusCode;
    req.response.headers.contentType = ContentType('application', 'xml');
    if (req.method.toUpperCase() != 'HEAD') {
      req.response.write(
        '<Error>'
        '<Code>${xmlEscape(code)}</Code>'
        '<Message>${xmlEscape(message)}</Message>'
        '</Error>',
      );
    }
    await req.response.close();
  }

  static String _xmlUnescape(String input) {
    return input
        .replaceAll('&lt;', '<')
        .replaceAll('&gt;', '>')
        .replaceAll('&quot;', '"')
        .replaceAll('&apos;', "'")
        .replaceAll('&amp;', '&');
  }

  Future<void> _handleListObjectsV2(
    HttpRequest req,
    String bucket, {
    String? callerTenant,
  }) async {
    final bucketMap = buckets[bucket];
    final timeoutSpooled = spooledSyncKeysByBucket[bucket];
    if (bucketMap == null &&
        (timeoutSpooled == null || timeoutSpooled.isEmpty)) {
      await _sendS3ErrorXml(
        req,
        404,
        'NoSuchBucket',
        'The specified bucket does not exist',
      );
      return;
    }

    final prefix = req.uri.queryParameters['prefix'] ?? '';
    final delimiter = req.uri.queryParameters['delimiter'] ?? '';
    final maxKeysParam = int.tryParse(
      req.uri.queryParameters['max-keys'] ?? '',
    );
    final matching = <S3MockStoredObject>[
      if (bucketMap != null)
        for (final o in bucketMap.values)
          if (prefix.isEmpty || o.key.startsWith(prefix)) o,
      if (timeoutSpooled != null)
        for (final k in timeoutSpooled)
          if ((bucketMap == null || !bucketMap.containsKey(k)) &&
              (prefix.isEmpty || k.startsWith(prefix)))
            S3MockStoredObject(
              key: k,
              bytes: Uint8List(0),
              size: 128,
              dataMap: 'spooled',
              etagOverride: 'spooled-etag',
            ),
    ]..sort((a, b) => a.key.compareTo(b.key));

    // Partition into Contents and CommonPrefixes when delimiter is requested, preserving lexicographic order.
    final contentsList = <S3MockStoredObject>[];
    final commonPrefixes = <String>[];
    final seenCommonPrefixes = <String>{};
    if (delimiter.isEmpty) {
      contentsList.addAll(matching);
    } else {
      for (final o in matching) {
        final rest = o.key.substring(prefix.length);
        final idx = rest.indexOf(delimiter);
        if (idx >= 0) {
          final cp = prefix + rest.substring(0, idx + delimiter.length);
          if (seenCommonPrefixes.add(cp)) {
            commonPrefixes.add(cp);
          }
        } else {
          contentsList.add(o);
        }
      }
      commonPrefixes.sort();
    }

    // Interleave Contents and CommonPrefixes in unified lexicographic cursor space.
    final entries = <({String sortKey, S3MockStoredObject? obj, String? cp})>[
      for (final o in contentsList) (sortKey: o.key, obj: o, cp: null),
      for (final cp in commonPrefixes) (sortKey: cp, obj: null, cp: cp),
    ]..sort((a, b) => a.sortKey.compareTo(b.sortKey));

    int startIndex = 0;
    final token = req.uri.queryParameters['continuation-token'];
    if (token != null && token.startsWith('tok-offset-')) {
      startIndex = int.tryParse(token.substring('tok-offset-'.length)) ?? 0;
    }
    final requestedMax = (maxKeysParam != null && maxKeysParam > 0)
        ? maxKeysParam
        : (listPageSize ?? (entries.isEmpty ? 1000 : entries.length));
    final safeStart = startIndex.clamp(0, entries.length);
    final endIndex = (safeStart + requestedMax).clamp(0, entries.length);
    final isTruncated = endIndex < entries.length;
    final pageSlice = entries.sublist(safeStart, endIndex);

    final sb = StringBuffer('<ListBucketResult>');
    sb.write('<Name>${xmlEscape(bucket)}</Name>');
    sb.write('<Prefix>${xmlEscape(prefix)}</Prefix>');
    if (delimiter.isNotEmpty) {
      sb.write('<Delimiter>${xmlEscape(delimiter)}</Delimiter>');
    }
    sb.write('<KeyCount>${pageSlice.length}</KeyCount>');
    sb.write('<MaxKeys>$requestedMax</MaxKeys>');
    sb.write('<IsTruncated>$isTruncated</IsTruncated>');
    if (isTruncated) {
      sb.write(
        '<NextContinuationToken>tok-offset-$endIndex</NextContinuationToken>',
      );
    }
    for (final entry in pageSlice) {
      final o = entry.obj;
      if (o != null) {
        sb.write(
          '<Contents>'
          '<Key>${xmlEscape(o.key)}</Key>'
          '<LastModified>${xmlEscape(o.lastModifiedIso8601)}</LastModified>'
          '<Size>${o.size}</Size>'
          '<ETag>"${o.etag}"</ETag>'
          '</Contents>',
        );
      }
    }
    for (final entry in pageSlice) {
      final cp = entry.cp;
      if (cp != null) {
        sb.write(
          '<CommonPrefixes>'
          '<Prefix>${xmlEscape(cp)}</Prefix>'
          '</CommonPrefixes>',
        );
      }
    }
    sb.write('</ListBucketResult>');
    req.response.statusCode = 200;
    req.response.headers.contentType = ContentType('application', 'xml');
    _maybeAttachSharesEligibleHeader(req, callerTenant: callerTenant);
    req.response.write(sb.toString());
    await req.response.close();
  }

  Future<void> _handlePutObject(
    HttpRequest req,
    String bucket,
    String key,
    Uint8List bodyBytes, {
    String? callerTenant,
  }) async {
    if (_hasUnsupportedSseHeader(req)) {
      await _sendUnsupportedSseError(req);
      return;
    }
    if (putDelayMs > 0) {
      await Future<void>.delayed(Duration(milliseconds: putDelayMs));
    }

    final rawCopySource = req.headers.value('x-amz-copy-source');
    if (rawCopySource != null && rawCopySource.trim().isNotEmpty) {
      var trimmedSource = rawCopySource.trim();
      final qIdx = trimmedSource.indexOf('?');
      if (qIdx >= 0) {
        trimmedSource = trimmedSource.substring(0, qIdx);
      }
      if (trimmedSource.startsWith('/')) {
        trimmedSource = trimmedSource.substring(1);
      }
      final slashIdx = trimmedSource.indexOf('/');
      if (slashIdx <= 0 || slashIdx == trimmedSource.length - 1) {
        await _sendS3ErrorXml(
          req,
          400,
          'InvalidArgument',
          'Invalid x-amz-copy-source header',
        );
        return;
      }
      final String srcBucket;
      final String srcKey;
      try {
        srcBucket = Uri.decodeComponent(trimmedSource.substring(0, slashIdx));
        srcKey = trimmedSource
            .substring(slashIdx + 1)
            .split('/')
            .map(Uri.decodeComponent)
            .join('/');
      } on FormatException {
        await _sendS3ErrorXml(
          req,
          400,
          'InvalidArgument',
          'Invalid percent-encoding in x-amz-copy-source header',
        );
        return;
      }
      if (_isBucketOwnedByOtherTenant(callerTenant, srcBucket)) {
        await _sendS3ErrorXml(
          req,
          403,
          'AccessDenied',
          'Access Denied: Source bucket belongs to another tenant',
        );
        return;
      }
      final srcBucketMap = buckets[srcBucket];
      if (srcBucketMap == null) {
        await _sendS3ErrorXml(
          req,
          404,
          'NoSuchBucket',
          'The specified source bucket does not exist',
        );
        return;
      }
      final srcObj = srcBucketMap[srcKey];
      if (srcObj == null) {
        await _sendS3ErrorXml(
          req,
          404,
          'NoSuchKey',
          'The specified source key does not exist',
        );
        return;
      }
      final copyIfMatch = req.headers
          .value('x-amz-copy-source-if-match')
          ?.trim()
          .replaceAll('"', '');
      if (copyIfMatch != null &&
          copyIfMatch.isNotEmpty &&
          copyIfMatch != '*' &&
          copyIfMatch != srcObj.etag) {
        await _sendS3ErrorXml(
          req,
          412,
          'PreconditionFailed',
          'At least one of the pre-conditions you specified did not hold',
        );
        return;
      }
      final directive =
          (req.headers.value('x-amz-metadata-directive') ?? 'COPY')
              .toUpperCase();
      final srcIsSealed = srcObj.dataMap.startsWith(
        S3MockDatamapCrypto.sealedPrefix,
      );
      final srcPolicy =
          bucketDatamapPolicies[srcBucket] ??
          const S3MockBucketDataMapPolicy.unconfigured();
      final dstPolicy =
          bucketDatamapPolicies[bucket] ??
          const S3MockBucketDataMapPolicy.unconfigured();
      final copiedCustomMeta = directive == 'REPLACE'
          ? _extractCustomMeta(req)
          : <String, String>{...srcObj.customMeta, ..._extractCustomMeta(req)};
      final copiedS3nBind = directive == 'REPLACE'
          ? _extractS3nBindHeader(req)
          : (_extractS3nBindHeader(req) ?? srcObj.s3nBind);

      if (srcIsSealed ||
          dstPolicy.mode == S3MockBucketDataMapMode.tenantSealed) {
        final sameKeyTenantSealed =
            srcIsSealed &&
            srcPolicy.mode == S3MockBucketDataMapMode.tenantSealed &&
            dstPolicy.mode == S3MockBucketDataMapMode.tenantSealed &&
            srcPolicy.fingerprintHex != null &&
            srcPolicy.fingerprintHex == dstPolicy.fingerprintHex;
        final rawEntries = _rawCustomMetaEntries(req);
        final preservesCse =
            directive != 'REPLACE' ||
            _hasCseMetadataEntries(rawEntries) ||
            _preservesNativeV3EnvelopeCseMeta(srcObj, rawEntries);
        if (!sameKeyTenantSealed || !preservesCse) {
          await _sendS3ErrorXml(
            req,
            403,
            'TenantSealedDataMap',
            'Cannot copy between incompatible DataMap encryption policies or strip CSE metadata from a tenant-sealed object',
          );
          return;
        }
      }

      final isStandalone =
          !key.endsWith('/') &&
          (directive == 'REPLACE'
              ? _isStandaloneCommitRequested(req)
              : (_isStandaloneCommitRequested(req) || srcObj.standalone));
      final isSync = isStandalone || _isSyncCommitRequested(req);
      final nowIso = DateTime.now().toUtc().toIso8601String();
      final copied = S3MockStoredObject(
        key: key,
        bytes: Uint8List.fromList(srcObj.bytes),
        size: srcObj.size,
        dataMap: srcIsSealed
            ? srcObj.dataMap
            : (isSync
                  ? _buildCommittedDatamap(
                      bucket,
                      key,
                      objectSize: srcObj.fileLength,
                      batchOffset: isStandalone ? 0 : srcObj.batchOffset,
                      payloadBytes: srcObj.bytes.isNotEmpty
                          ? srcObj.bytes
                          : null,
                    )
                  : (srcObj.dataMap == 'spooled' || directive == 'REPLACE'
                        ? 'spooled'
                        : srcObj.dataMap)),
        batchOffset: srcIsSealed
            ? srcObj.batchOffset
            : (isStandalone ? 0 : srcObj.batchOffset),
        fileLength: srcObj.fileLength,
        standalone: isStandalone,
        etagOverride: blake3Hex(srcObj.bytes),
        lastModifiedIso8601: nowIso,
        s3nBind: copiedS3nBind,
        customMeta: copiedCustomMeta,
      );
      buckets.putIfAbsent(bucket, () => <String, S3MockStoredObject>{})[key] =
          copied;
      _commitBucketOwner(callerTenant, bucket);
      req.response.statusCode = 200;
      req.response.headers.contentType = ContentType('application', 'xml');
      req.response.headers.set('etag', '"${copied.etag}"');
      req.response.write(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<CopyObjectResult>'
        '<LastModified>${xmlEscape(copied.lastModifiedIso8601)}</LastModified>'
        '<ETag>"${copied.etag}"</ETag>'
        '</CopyObjectResult>',
      );
      await req.response.close();
      return;
    }

    final parsedPk = await _parseAndRejectDatamapPubkeyHeader(req);
    if (parsedPk.failed) return;
    if (parsedPk.policy != null) {
      final existingPolicy = bucketDatamapPolicies[bucket];
      final conflict = _validateDatamapPolicyTransition(
        bucket: bucket,
        current:
            existingPolicy ?? const S3MockBucketDataMapPolicy.unconfigured(),
        next: parsedPk.policy!,
        inlineBootstrap: true,
      );
      if (conflict != null) {
        await _sendS3ErrorXml(
          req,
          409,
          'BucketDataMapPolicyConflict',
          conflict,
        );
        return;
      }
    }

    if (enforceZeroKnowledgeInspection && !key.endsWith('/')) {
      final result = S3MockZkInspector.inspectPayload(bodyBytes, partNumber: 1);
      if (!result.ok) {
        await _sendS3ErrorXml(
          req,
          403,
          'AccessDenied',
          'Zero-knowledge enforcement: ${result.reason ?? "unencrypted or low-entropy payload rejected"}',
        );
        return;
      }
    }

    final existingObj = buckets[bucket]?[key];
    final rawIfNoneMatch = req.headers.value('if-none-match')?.trim();
    if (rawIfNoneMatch != null && rawIfNoneMatch.isNotEmpty) {
      final isWildcard = rawIfNoneMatch == '*';
      final cleanTag = rawIfNoneMatch.replaceAll('"', '');
      if ((isWildcard && existingObj != null) ||
          (!isWildcard &&
              existingObj != null &&
              cleanTag == existingObj.etag)) {
        await _sendS3ErrorXml(
          req,
          412,
          'PreconditionFailed',
          'At least one pre-condition failed (If-None-Match)',
        );
        return;
      }
    }
    final rawIfMatch = req.headers.value('if-match')?.trim();
    if (rawIfMatch != null && rawIfMatch.isNotEmpty) {
      final isWildcard = rawIfMatch == '*';
      final cleanTag = rawIfMatch.replaceAll('"', '');
      if (existingObj == null ||
          (!isWildcard && cleanTag != existingObj.etag)) {
        await _sendS3ErrorXml(
          req,
          412,
          'PreconditionFailed',
          'At least one pre-condition failed (If-Match)',
        );
        return;
      }
    }

    final isVaultSentinel =
        key == '.s3nomi-vault-canary.v3' || key == '.s3nomi-vault-epoch.v3';
    final isStandalone =
        !isVaultSentinel &&
        !key.endsWith('/') &&
        _isStandaloneCommitRequested(req);
    if (syncCommitTimeoutMode && !isVaultSentinel) {
      if (isStandalone || _isSyncCommitRequested(req)) {
        spooledSyncKeysByBucket.putIfAbsent(bucket, () => <String>{}).add(key);
        _commitBucketOwner(callerTenant, bucket);
        if (isStandalone) {
          spooledStandaloneKeysByBucket
              .putIfAbsent(bucket, () => <String>{})
              .add(key);
        } else {
          spooledStandaloneKeysByBucket[bucket]?.remove(key);
        }
      }
      req.response
        ..statusCode = HttpStatus.badRequest
        ..headers.contentType = ContentType('application', 'xml')
        ..headers.set('x-amz-request-id', 'tx-autonomi-timeout-$_reqCounter')
        ..headers.set(HttpHeaders.connectionHeader, 'close')
        ..write(
          '<?xml version="1.0" encoding="UTF-8"?>\n'
          '<Error>\n'
          '  <Code>RequestTimeout</Code>\n'
          '  <Message>Upload spooled but timed out waiting for decentralized Autonomi commit</Message>\n'
          '  <Resource>${xmlEscape(req.uri.path)}</Resource>\n'
          '  <RequestId>tx-autonomi-timeout-$_reqCounter</RequestId>\n'
          '</Error>',
        );
      await req.response.close();
      return;
    }

    if (timeoutPresetServer) {
      final dataMap = _buildCommittedDatamap(
        bucket,
        key,
        objectSize: 1024,
        batchOffset: 0,
      );
      final stored = S3MockStoredObject(
        key: key,
        bytes: bodyBytes,
        size: bodyBytes.length,
        dataMap: dataMap,
        batchOffset: 0,
        fileLength: 1024,
        standalone: isStandalone,
        lastModifiedIso8601: DateTime.now().toUtc().toIso8601String(),
      );
      buckets.putIfAbsent(bucket, () => <String, S3MockStoredObject>{})[key] =
          stored;
      _commitBucketOwner(callerTenant, bucket);
      req.response
        ..statusCode = 200
        ..headers.set('etag', '"${stored.etag}"')
        ..headers.set('x-amz-meta-datamap', dataMap)
        ..headers.set('x-amz-meta-batch-offset', '0')
        ..headers.set('x-amz-meta-file-length', '1024')
        ..headers.set('x-amz-meta-standalone', isStandalone ? 'true' : 'false')
        ..headers.set(HttpHeaders.connectionHeader, 'close');
      await req.response.close();
      return;
    }

    if (parsedPk.policy != null) {
      bucketDatamapPolicies[bucket] = parsedPk.policy!;
    }
    final isSync = isStandalone || _isSyncCommitRequested(req);
    final batchOffset = isStandalone ? 0 : defaultPutBatchOffset;
    final dataMap = isSync
        ? _buildCommittedDatamap(
            bucket,
            key,
            objectSize: bodyBytes.length,
            batchOffset: batchOffset,
            payloadBytes: bodyBytes,
          )
        : 'spooled';
    final s3nBind = _extractS3nBindHeader(req);
    final customMeta = _extractCustomMeta(req);
    final stored = S3MockStoredObject(
      key: key,
      bytes: bodyBytes,
      size: bodyBytes.length,
      dataMap: dataMap,
      batchOffset: batchOffset,
      fileLength: bodyBytes.length,
      standalone: isStandalone,
      lastModifiedIso8601: DateTime.now().toUtc().toIso8601String(),
      s3nBind: s3nBind,
      customMeta: customMeta,
    );
    buckets.putIfAbsent(bucket, () => <String, S3MockStoredObject>{})[key] =
        stored;
    _commitBucketOwner(callerTenant, bucket);
    req.response.statusCode = 200;
    req.response.headers.set('etag', '"${stored.etag}"');
    if (isSync) {
      _emitDatamapHeaders(req, dataMap);
    }
    req.response.headers.set(
      'x-amz-meta-batch-offset',
      '${stored.batchOffset}',
    );
    req.response.headers.set('x-amz-meta-file-length', '${bodyBytes.length}');
    req.response.headers.set(
      'x-amz-meta-standalone',
      isStandalone ? 'true' : 'false',
    );
    _emitObjectCustomHeaders(req, stored);
    await req.response.close();
  }

  Future<void> _handleHeadObject(
    HttpRequest req,
    String bucket,
    String key, {
    String? callerTenant,
  }) async {
    final spooledTimeout = spooledSyncKeysByBucket[bucket];
    if (spooledTimeout != null && spooledTimeout.contains(key)) {
      final wasStandalone =
          spooledStandaloneKeysByBucket[bucket]?.contains(key) ?? false;
      req.response.statusCode = 200;
      req.response.headers.set(
        'etag',
        '"${blake3Hex(Uint8List.fromList(utf8.encode('$bucket/$key')))}"',
      );
      req.response.headers.set(
        'x-amz-meta-standalone',
        wasStandalone ? 'true' : 'false',
      );
      if (!syncCommitTimeoutMode) {
        final dm = _buildCommittedDatamap(
          bucket,
          key,
          objectSize: 1024,
          batchOffset: wasStandalone ? 0 : 64,
        );
        _emitDatamapHeaders(req, dm);
        req.response.headers
          ..set('x-amz-meta-batch-offset', wasStandalone ? '0' : '64')
          ..set('x-amz-meta-file-length', '1024');
      }
      _maybeAttachSharesEligibleHeader(req, callerTenant: callerTenant);
      await req.response.close();
      return;
    }

    final bucketMap = buckets[bucket];
    if (bucketMap == null) {
      req.response.statusCode = 404;
      await req.response.close();
      return;
    }
    final obj = bucketMap[key];
    if (obj == null) {
      req.response.statusCode = 404;
      await req.response.close();
      return;
    }
    final ifMatch = req.headers.value('if-match')?.trim().replaceAll('"', '');
    if (ifMatch != null &&
        ifMatch.isNotEmpty &&
        ifMatch != '*' &&
        ifMatch != obj.etag) {
      req.response.statusCode = 412;
      await req.response.close();
      return;
    }
    final declaredLen = obj.bytes.isNotEmpty ? obj.bytes.length : obj.size;
    req.response.statusCode = 200;
    req.response.headers.set('etag', '"${obj.etag}"');
    req.response.headers.set(HttpHeaders.contentLengthHeader, '$declaredLen');
    req.response.headers.set('accept-ranges', 'bytes');
    if (obj.dataMap.isNotEmpty && obj.dataMap != 'spooled') {
      _emitDatamapHeaders(req, obj.dataMap);
    }
    req.response.headers.set('x-amz-meta-batch-offset', '${obj.batchOffset}');
    req.response.headers.set('x-amz-meta-file-length', '${obj.fileLength}');
    req.response.headers.set(
      'x-amz-meta-standalone',
      (obj.standalone && obj.batchOffset == 0) ? 'true' : 'false',
    );
    _emitObjectCustomHeaders(req, obj);
    _maybeAttachSharesEligibleHeader(req, callerTenant: callerTenant);
    await req.response.close();
  }

  Future<void> _handleGetObject(
    HttpRequest req,
    String bucket,
    String key,
    S3MockFaultRule? truncationFault, {
    String? callerTenant,
  }) async {
    final bucketMap = buckets[bucket];
    if (bucketMap == null) {
      await _sendS3ErrorXml(
        req,
        404,
        'NoSuchBucket',
        'The specified bucket does not exist',
      );
      return;
    }
    final obj = bucketMap[key];
    if (obj == null) {
      await _sendS3ErrorXml(
        req,
        404,
        'NoSuchKey',
        'The specified key does not exist',
      );
      return;
    }

    if (obj.dataMap.startsWith(S3MockDatamapCrypto.sealedPrefix)) {
      await _sendS3ErrorXml(
        req,
        403,
        'TenantSealedDataMap',
        'Object DataMap is sealed under the tenant public key and cannot be decrypted by the gateway',
      );
      return;
    }

    final payloadBytes = obj.bytes.isNotEmpty
        ? obj.bytes
        : (obj.size > 0 && defaultEnvelopeBytes.isNotEmpty
              ? defaultEnvelopeBytes
              : obj.bytes);

    if (truncationFault != null &&
        (truncationFault.truncateHalfBody ||
            truncationFault.truncateAfterBytes != null)) {
      truncationFault.consumeUse();
      final cutLen = truncationFault.truncateAfterBytes != null
          ? truncationFault.truncateAfterBytes!.clamp(0, payloadBytes.length)
          : (payloadBytes.length ~/ 2);
      final socket = await req.response.detachSocket(writeHeaders: false);
      socket.write(
        'HTTP/1.1 200 OK\r\n'
        'Content-Type: application/octet-stream\r\n'
        'ETag: "${obj.etag}"\r\n'
        'Content-Length: ${payloadBytes.length}\r\n'
        'Connection: close\r\n\r\n',
      );
      socket.add(payloadBytes.sublist(0, cutLen));
      await socket.flush();
      await socket.close();
      return;
    }

    final objEtag = obj.etag;
    final ifMatch = req.headers.value('if-match')?.trim().replaceAll('"', '');
    if (ifMatch != null &&
        ifMatch.isNotEmpty &&
        ifMatch != '*' &&
        ifMatch != objEtag) {
      await _sendS3ErrorXml(
        req,
        412,
        'PreconditionFailed',
        'At least one of the pre-conditions you specified did not hold',
      );
      return;
    }

    req.response.headers.set('etag', '"$objEtag"');
    req.response.headers.set('accept-ranges', 'bytes');
    if (obj.dataMap.isNotEmpty && obj.dataMap != 'spooled') {
      _emitDatamapHeaders(req, obj.dataMap);
    }
    req.response.headers.set('x-amz-meta-batch-offset', '${obj.batchOffset}');
    req.response.headers.set('x-amz-meta-file-length', '${obj.fileLength}');
    req.response.headers.set(
      'x-amz-meta-standalone',
      (obj.standalone && obj.batchOffset == 0) ? 'true' : 'false',
    );
    _emitObjectCustomHeaders(req, obj);

    final ifNoneMatch = req.headers
        .value('if-none-match')
        ?.trim()
        .replaceAll('"', '');
    if (ifNoneMatch != null &&
        ifNoneMatch.isNotEmpty &&
        (ifNoneMatch == '*' || ifNoneMatch == objEtag)) {
      req.response.statusCode = 304;
      await req.response.close();
      return;
    }

    final rangeHdr = req.headers.value('range');
    if (rangeHdr != null && rangeHdr.startsWith('bytes=')) {
      final spec = rangeHdr.substring('bytes='.length);
      final dash = spec.indexOf('-');
      if (dash > 0) {
        final start = int.tryParse(spec.substring(0, dash));
        final endRawStr = spec.substring(dash + 1).trim();
        final endRaw = endRawStr.isEmpty ? null : int.tryParse(endRawStr);
        if (start == null ||
            payloadBytes.isEmpty ||
            start >= payloadBytes.length ||
            (endRawStr.isNotEmpty && (endRaw == null || endRaw < start))) {
          req.response.statusCode = 416;
          req.response.headers.set(
            'content-range',
            'bytes */${payloadBytes.length}',
          );
          await req.response.close();
          return;
        }
        final endIncl = (endRaw ?? (payloadBytes.length - 1)).clamp(
          start,
          payloadBytes.length - 1,
        );
        final slice = payloadBytes.sublist(start, endIncl + 1);
        final egressTenant = callerTenant ?? 'test-tenant';
        objectEgressBytesByTenant[egressTenant] =
            (objectEgressBytesByTenant[egressTenant] ?? 0) + slice.length;
        req.response.statusCode = 206;
        req.response.headers.set(
          'content-range',
          'bytes $start-$endIncl/${payloadBytes.length}',
        );
        req.response.contentLength = slice.length;
        req.response.add(slice);
        await req.response.close();
        return;
      }
    }

    final egressTenant = callerTenant ?? 'test-tenant';
    objectEgressBytesByTenant[egressTenant] =
        (objectEgressBytesByTenant[egressTenant] ?? 0) + payloadBytes.length;
    req.response.statusCode = 200;
    req.response.contentLength = payloadBytes.length;
    req.response.add(payloadBytes);
    await req.response.close();
  }

  static const int _kMaxDatamapKeyBodyBytes = 16 * 1024;
  static const String _kDatamapPubkeyHeader = 'x-s3nomi-datamap-pubkey';
  static const String _kDatamapEncryptionHeader = 'x-s3nomi-datamap-encryption';
  static const String _kDatamapEncryptionValue = 'tenant-sealed-v1';

  static void _emitDatamapHeaders(HttpRequest req, String storedDataMap) {
    if (storedDataMap.startsWith(S3MockDatamapCrypto.sealedPrefix)) {
      req.response.headers.set(
        'x-amz-meta-datamap',
        '${S3MockDatamapCrypto.sealedUriPrefix}$storedDataMap',
      );
      req.response.headers.set(
        _kDatamapEncryptionHeader,
        _kDatamapEncryptionValue,
      );
    } else {
      req.response.headers.set('x-amz-meta-datamap', storedDataMap);
    }
  }

  static bool _isValidS3BucketName(String name) {
    if (name.length < 3 || name.length > 63) return false;
    if (name.contains('..')) return false;
    if (!RegExp(r'^[a-z0-9][a-z0-9.-]*[a-z0-9]$').hasMatch(name)) {
      return false;
    }
    if (RegExp(r'^\d{1,3}(\.\d{1,3}){3}$').hasMatch(name)) {
      return false;
    }
    return true;
  }

  static const String _kEmptyPayloadSha256 =
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

  static const List<String> _kSigV4QueryKeys = <String>[
    'X-Amz-Algorithm',
    'X-Amz-Credential',
    'X-Amz-Date',
    'X-Amz-Expires',
    'X-Amz-SignedHeaders',
    'X-Amz-Signature',
    'X-Amz-Security-Token',
  ];

  static String? _matchSigV4QueryKeyCi(String key) {
    final lower = key.toLowerCase();
    for (final cand in _kSigV4QueryKeys) {
      if (lower == cand.toLowerCase()) return cand;
    }
    return null;
  }

  static ({
    int? errorStatus,
    String? errorCode,
    String? errorMessage,
    String? xAmzAlgorithm,
    String? xAmzCredential,
    String? xAmzDate,
    String? xAmzExpires,
    String? xAmzSignedHeaders,
    String? xAmzSignature,
    bool hasDirectCredential,
    List<({String rawKey, String rawVal, String decKey, String decVal})>
    rawQueryPairs,
  })
  _parseControlPlaneQueryAuth(String rawQuery, {required bool isBlindChunk}) {
    final pairs =
        <({String rawKey, String rawVal, String decKey, String decVal})>[];
    if (rawQuery.isEmpty) {
      return (
        errorStatus: null,
        errorCode: null,
        errorMessage: null,
        xAmzAlgorithm: null,
        xAmzCredential: null,
        xAmzDate: null,
        xAmzExpires: null,
        xAmzSignedHeaders: null,
        xAmzSignature: null,
        hasDirectCredential: false,
        rawQueryPairs: pairs,
      );
    }
    final seenSigV4Keys = <String>{};
    var hasDirectCredential = false;
    String? xAmzAlgorithm;
    String? xAmzCredential;
    String? xAmzDate;
    String? xAmzExpires;
    String? xAmzSignedHeaders;
    String? xAmzSignature;

    for (final seg in rawQuery.split('&')) {
      if (seg.isEmpty) continue;
      final eq = seg.indexOf('=');
      final rawK = eq >= 0 ? seg.substring(0, eq) : seg;
      final rawV = eq >= 0 ? seg.substring(eq + 1) : '';
      final decK = rfc3986PercentDecode(rawK);
      final decV = rfc3986PercentDecode(rawV);
      if (decK == null || decV == null) {
        return (
          errorStatus: 400,
          errorCode: 'InvalidArgument',
          errorMessage: 'Invalid URL-encoded query parameter',
          xAmzAlgorithm: null,
          xAmzCredential: null,
          xAmzDate: null,
          xAmzExpires: null,
          xAmzSignedHeaders: null,
          xAmzSignature: null,
          hasDirectCredential: false,
          rawQueryPairs: const [],
        );
      }
      final lowerK = decK.toLowerCase();
      if (isBlindChunk && lowerK == 'secret_key') {
        return (
          errorStatus: 403,
          errorCode: 'AccessDenied',
          errorMessage: 'Query secret_key authentication is not permitted on this endpoint',
          xAmzAlgorithm: null,
          xAmzCredential: null,
          xAmzDate: null,
          xAmzExpires: null,
          xAmzSignedHeaders: null,
          xAmzSignature: null,
          hasDirectCredential: true,
          rawQueryPairs: const [],
        );
      }
      if (!isBlindChunk && (decK == 'access_key' || decK == 'secret_key')) {
        hasDirectCredential = true;
        pairs.add((rawKey: rawK, rawVal: rawV, decKey: decK, decVal: decV));
        continue;
      }
      final canonicalAmz = _matchSigV4QueryKeyCi(decK);
      if (canonicalAmz == null) {
        return (
          errorStatus: 400,
          errorCode: 'InvalidArgument',
          errorMessage: isBlindChunk
              ? 'Unexpected query parameter on blind chunk proxy endpoint'
              : 'Unsupported query parameter on datamap-key control endpoint',
          xAmzAlgorithm: null,
          xAmzCredential: null,
          xAmzDate: null,
          xAmzExpires: null,
          xAmzSignedHeaders: null,
          xAmzSignature: null,
          hasDirectCredential: false,
          rawQueryPairs: const [],
        );
      }
      if (decK != canonicalAmz) {
        return (
          errorStatus: 400,
          errorCode: 'InvalidArgument',
          errorMessage: 'Invalid SigV4 query parameter casing',
          xAmzAlgorithm: null,
          xAmzCredential: null,
          xAmzDate: null,
          xAmzExpires: null,
          xAmzSignedHeaders: null,
          xAmzSignature: null,
          hasDirectCredential: false,
          rawQueryPairs: const [],
        );
      }
      if (canonicalAmz == 'X-Amz-Security-Token') {
        return (
          errorStatus: 400,
          errorCode: 'InvalidArgument',
          errorMessage:
              'X-Amz-Security-Token is not supported on this endpoint',
          xAmzAlgorithm: null,
          xAmzCredential: null,
          xAmzDate: null,
          xAmzExpires: null,
          xAmzSignedHeaders: null,
          xAmzSignature: null,
          hasDirectCredential: false,
          rawQueryPairs: const [],
        );
      }
      if (!seenSigV4Keys.add(canonicalAmz)) {
        return (
          errorStatus: 400,
          errorCode: 'InvalidArgument',
          errorMessage: 'Duplicate SigV4 query parameter',
          xAmzAlgorithm: null,
          xAmzCredential: null,
          xAmzDate: null,
          xAmzExpires: null,
          xAmzSignedHeaders: null,
          xAmzSignature: null,
          hasDirectCredential: false,
          rawQueryPairs: const [],
        );
      }
      switch (canonicalAmz) {
        case 'X-Amz-Algorithm':
          xAmzAlgorithm = decV;
        case 'X-Amz-Credential':
          xAmzCredential = decV;
        case 'X-Amz-Date':
          xAmzDate = decV;
        case 'X-Amz-Expires':
          xAmzExpires = decV;
        case 'X-Amz-SignedHeaders':
          xAmzSignedHeaders = decV;
        case 'X-Amz-Signature':
          xAmzSignature = decV;
      }
      pairs.add((rawKey: rawK, rawVal: rawV, decKey: decK, decVal: decV));
    }
    return (
      errorStatus: null,
      errorCode: null,
      errorMessage: null,
      xAmzAlgorithm: xAmzAlgorithm,
      xAmzCredential: xAmzCredential,
      xAmzDate: xAmzDate,
      xAmzExpires: xAmzExpires,
      xAmzSignedHeaders: xAmzSignedHeaders,
      xAmzSignature: xAmzSignature,
      hasDirectCredential: hasDirectCredential,
      rawQueryPairs: pairs,
    );
  }

  static S3SigV4VerifyResult verifyRequestSigV4PresignedQueryDetailed({
    required HttpRequest req,
    required ({
      int? errorStatus,
      String? errorCode,
      String? errorMessage,
      String? xAmzAlgorithm,
      String? xAmzCredential,
      String? xAmzDate,
      String? xAmzExpires,
      String? xAmzSignedHeaders,
      String? xAmzSignature,
      bool hasDirectCredential,
      List<({String rawKey, String rawVal, String decKey, String decVal})>
      rawQueryPairs,
    })
    queryAuth,
    required Map<String, String> credentials,
    int? nowMs,
  }) {
    final algorithm = queryAuth.xAmzAlgorithm;
    final credential = queryAuth.xAmzCredential;
    final dateIso = queryAuth.xAmzDate;
    final expiresRaw = queryAuth.xAmzExpires;
    final signedHeadersRaw = queryAuth.xAmzSignedHeaders;
    final providedSignature = queryAuth.xAmzSignature;

    if (algorithm == null ||
        credential == null ||
        dateIso == null ||
        expiresRaw == null ||
        signedHeadersRaw == null ||
        providedSignature == null ||
        algorithm != 'AWS4-HMAC-SHA256') {
      return const S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        message: 'Incomplete or unsupported SigV4 presigned query parameters.',
      );
    }

    final credParts = credential.split('/');
    if (credParts.length != 5 ||
        credParts[0].isEmpty ||
        credParts[1].isEmpty ||
        credParts[2].isEmpty ||
        credParts[3].isEmpty ||
        credParts[4] != 'aws4_request') {
      return const S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        message: 'Malformed X-Amz-Credential parameter.',
      );
    }
    final accessKey = credParts[0];
    final dateStamp = credParts[1];
    final region = credParts[2];
    final service = credParts[3];

    final reqTsSecs = _parseSigV4TimestampSeconds(dateIso);
    if (reqTsSecs == null || dateIso.substring(0, 8) != dateStamp) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message: 'Invalid X-Amz-Date or mismatched credential scope date.',
      );
    }

    if (!RegExp(r'^[0-9]+$').hasMatch(expiresRaw)) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message: 'Invalid X-Amz-Expires parameter.',
      );
    }
    final expiresSecs = int.tryParse(expiresRaw);
    if (expiresSecs == null || expiresSecs < 1 || expiresSecs > 604800) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message: 'X-Amz-Expires must be between 1 and 604800 seconds.',
      );
    }

    final effectiveNowMs =
        nowMs ?? DateTime.now().toUtc().millisecondsSinceEpoch;
    final nowSecs = _floorDivSecs(effectiveNowMs);
    if (reqTsSecs > nowSecs + kSigV4MaxClockSkewSecs) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.requestTimeTooSkewed,
        accessKey: accessKey,
        requestTimestampSeconds: reqTsSecs,
        message: 'Presigned request timestamp is too far in the future.',
      );
    }
    if (nowSecs > reqTsSecs + expiresSecs) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        requestTimestampSeconds: reqTsSecs,
        message: 'Request has expired.',
      );
    }

    final signedHeaderNames = signedHeadersRaw.split(';');
    final signedSet = <String>{};
    String? prevHeader;
    final canonicalHeadersBuf = StringBuffer();
    for (final hName in signedHeaderNames) {
      if (hName.isEmpty ||
          hName != hName.toLowerCase() ||
          hName.contains(RegExp(r'[\s\x00-\x1F\x7F]'))) {
        return S3SigV4VerifyResult(
          status: S3SigV4AuthStatus.accessDenied,
          accessKey: accessKey,
          message: 'Invalid header name in X-Amz-SignedHeaders.',
        );
      }
      if (!signedSet.add(hName)) {
        return S3SigV4VerifyResult(
          status: S3SigV4AuthStatus.accessDenied,
          accessKey: accessKey,
          message: "Duplicate signed header '$hName'.",
        );
      }
      if (prevHeader != null && hName.compareTo(prevHeader) <= 0) {
        return S3SigV4VerifyResult(
          status: S3SigV4AuthStatus.accessDenied,
          accessKey: accessKey,
          message:
              'X-Amz-SignedHeaders must be sorted in ascending ASCII order.',
        );
      }
      prevHeader = hName;
      final vals = req.headers[hName];
      if (vals == null || vals.isEmpty) {
        return S3SigV4VerifyResult(
          status: S3SigV4AuthStatus.accessDenied,
          accessKey: accessKey,
          message: "Missing signed header '$hName'.",
        );
      }
      if (hName == 'host' &&
          (vals.length > 1 || trimallHeaderValue(vals.first).isEmpty)) {
        return S3SigV4VerifyResult(
          status: S3SigV4AuthStatus.accessDenied,
          accessKey: accessKey,
          message: 'Invalid or duplicate Host header.',
        );
      }
      final val = vals.map(trimallHeaderValue).join(',');
      canonicalHeadersBuf.write('$hName:$val\n');
    }

    if (!signedSet.contains('host')) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message: 'X-Amz-SignedHeaders must include host.',
      );
    }

    String? unsignedAmzHeader;
    req.headers.forEach((name, _) {
      final lower = name.toLowerCase();
      if (lower.startsWith('x-amz-') && !signedSet.contains(lower)) {
        unsignedAmzHeader ??= lower;
      }
    });
    if (unsignedAmzHeader != null) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.accessDenied,
        accessKey: accessKey,
        message:
            "Unsigned header '$unsignedAmzHeader' must be included in X-Amz-SignedHeaders.",
      );
    }

    final shaValues = req.headers['x-amz-content-sha256'];
    final List<String> payloadCandidates;
    if (shaValues != null && shaValues.isNotEmpty) {
      if (shaValues.length != 1) {
        return S3SigV4VerifyResult(
          status: S3SigV4AuthStatus.accessDenied,
          accessKey: accessKey,
          message: 'Duplicate x-amz-content-sha256 header.',
        );
      }
      final shaVal = trimallHeaderValue(shaValues.first);
      if (shaVal != 'UNSIGNED-PAYLOAD' && shaVal != _kEmptyPayloadSha256) {
        return S3SigV4VerifyResult(
          status: S3SigV4AuthStatus.accessDenied,
          accessKey: accessKey,
          message:
              'Invalid x-amz-content-sha256 value for empty presigned request.',
        );
      }
      payloadCandidates = <String>[shaVal];
    } else {
      payloadCandidates = const <String>[
        'UNSIGNED-PAYLOAD',
        _kEmptyPayloadSha256,
      ];
    }

    if (accessKey.contains('INVALID') || accessKey.contains('REVOKED')) {
      return const S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.invalidAccessKeyId,
        message:
            'The AWS Access Key Id you provided does not exist in our records.',
      );
    }
    final secretKey = credentials[accessKey];
    if (secretKey == null) {
      return const S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.invalidAccessKeyId,
        message:
            'The AWS Access Key Id you provided does not exist in our records.',
      );
    }
    if (!_isLowercaseHex64(providedSignature)) {
      return S3SigV4VerifyResult(
        status: S3SigV4AuthStatus.signatureDoesNotMatch,
        accessKey: accessKey,
        message: 'SigV4 signature must be 64 lowercase hexadecimal characters.',
      );
    }

    final canonicalQueryPairs =
        <({String key, String value})>[
          for (final p in queryAuth.rawQueryPairs)
            if (p.decKey != 'X-Amz-Signature')
              (key: uriEncodeSigV4(p.decKey), value: uriEncodeSigV4(p.decVal)),
        ]..sort((a, b) {
          final cmp = a.key.compareTo(b.key);
          return cmp != 0 ? cmp : a.value.compareTo(b.value);
        });
    final canonicalQuery = canonicalQueryPairs
        .map((p) => '${p.key}=${p.value}')
        .join('&');

    final rawUriPath = req.requestedUri.path;
    final canonicalUri = rawUriPath.isEmpty ? '/' : rawUriPath;
    final method = req.method.toUpperCase();
    final credentialScope = '$dateStamp/$region/$service/aws4_request';

    final kDate = Hmac(
      sha256,
      utf8.encode('AWS4$secretKey'),
    ).convert(utf8.encode(dateStamp)).bytes;
    final kRegion = Hmac(sha256, kDate).convert(utf8.encode(region)).bytes;
    final kService = Hmac(sha256, kRegion).convert(utf8.encode(service)).bytes;
    final kSigning = Hmac(
      sha256,
      kService,
    ).convert(utf8.encode('aws4_request')).bytes;

    for (final payloadHash in payloadCandidates) {
      final canonicalRequest =
          '$method\n'
          '$canonicalUri\n'
          '$canonicalQuery\n'
          '${canonicalHeadersBuf.toString()}\n'
          '$signedHeadersRaw\n'
          '$payloadHash';
      final canonicalRequestHash = sha256
          .convert(utf8.encode(canonicalRequest))
          .toString();
      final stringToSign =
          'AWS4-HMAC-SHA256\n'
          '$dateIso\n'
          '$credentialScope\n'
          '$canonicalRequestHash';
      final expectedSignature = Hmac(
        sha256,
        kSigning,
      ).convert(utf8.encode(stringToSign)).toString().toLowerCase();
      if (_constantTimeEquals(providedSignature, expectedSignature)) {
        return S3SigV4VerifyResult(
          status: S3SigV4AuthStatus.valid,
          accessKey: accessKey,
          requestTimestampSeconds: reqTsSecs,
          signatureHex: providedSignature,
        );
      }
    }

    return S3SigV4VerifyResult(
      status: S3SigV4AuthStatus.signatureDoesNotMatch,
      accessKey: accessKey,
      requestTimestampSeconds: reqTsSecs,
      message: 'The request signature we calculated does not match the signature you provided.',
    );
  }

  static String _stripXAmzMetaPrefix(String name) {
    final trimmed = name.trim();
    if (trimmed.length >= 11 &&
        trimmed.substring(0, 11).toLowerCase() == 'x-amz-meta-') {
      return trimmed.substring(11);
    }
    return trimmed;
  }

  static int? _decodedCseBase64Len(String raw) {
    final s = raw.trim();
    if (s.isEmpty) return null;
    var pad = 0;
    while (pad < 2 &&
        s.length > pad &&
        s.codeUnitAt(s.length - 1 - pad) == 0x3D) {
      pad++;
    }
    final bodyLen = s.length - pad;
    if (bodyLen == 0) return null;
    if (pad > 0 && (bodyLen + pad) % 4 != 0) return null;
    final rem = bodyLen % 4;
    if (rem == 1) return null;
    if ((pad == 2 && rem != 2) || (pad == 1 && rem != 3)) return null;

    var sawStd = false;
    var sawUrl = false;
    var lastSextet = 0;
    for (var i = 0; i < bodyLen; i++) {
      final b = s.codeUnitAt(i);
      if (b >= 0x41 && b <= 0x5A) {
        lastSextet = b - 0x41;
      } else if (b >= 0x61 && b <= 0x7A) {
        lastSextet = b - 0x61 + 26;
      } else if (b >= 0x30 && b <= 0x39) {
        lastSextet = b - 0x30 + 52;
      } else if (b == 0x2B) {
        sawStd = true;
        lastSextet = 62;
      } else if (b == 0x2F) {
        sawStd = true;
        lastSextet = 63;
      } else if (b == 0x2D) {
        sawUrl = true;
        lastSextet = 62;
      } else if (b == 0x5F) {
        sawUrl = true;
        lastSextet = 63;
      } else {
        return null;
      }
    }
    if (sawStd && sawUrl) return null;
    if ((rem == 2 && (lastSextet & 0x0F) != 0) ||
        (rem == 3 && (lastSextet & 0x03) != 0)) {
      return null;
    }
    final extra = switch (rem) {
      0 => 0,
      2 => 1,
      3 => 2,
      _ => -1,
    };
    if (extra < 0) return null;
    return (bodyLen ~/ 4) * 3 + extra;
  }

  static bool _isValidCseBase64(String raw, int minBytes, int maxBytes) {
    final len = _decodedCseBase64Len(raw);
    return len != null && len >= minBytes && len <= maxBytes;
  }

  static bool _isValidCseJsonObject(String raw) {
    final s = raw.trim();
    if (s.length < 2 ||
        s.length > 8192 ||
        !s.startsWith('{') ||
        !s.endsWith('}')) {
      return false;
    }
    try {
      return jsonDecode(s) is Map<String, Object?>;
    } on FormatException {
      return false;
    }
  }

  static bool _isValidCseCekAlg(String raw) {
    final lower = raw.trim().toLowerCase();
    return lower == 'aes/gcm/nopadding' ||
        lower == 'aes/cbc/pkcs5padding' ||
        lower == 'aes/cbc/pkcs7padding' ||
        lower == 'aes/ctr/nopadding' ||
        lower == 'aes/gcm' ||
        lower == 'aes-256-gcm' ||
        lower == 'aes-192-gcm' ||
        lower == 'aes-128-gcm' ||
        lower == 'chacha20-poly1305' ||
        lower == 'xchacha20-poly1305' ||
        lower == '115' ||
        lower == '114';
  }

  static bool _isValidCseWrapAlg(String raw) {
    final s = raw.trim();
    if (s.isEmpty || s.length > 128) return false;
    for (var i = 0; i < s.length; i++) {
      final c = s.codeUnitAt(i);
      if (c < 0x20 || c > 0x7E) return false;
    }
    final lower = s.toLowerCase();
    return lower != 'none' &&
        lower != 'null' &&
        lower != 'identity' &&
        lower != 'plain' &&
        lower != 'plaintext' &&
        lower != 'unencrypted';
  }

  static bool _isValidCseTagLen(String raw) {
    final s = raw.trim();
    return s == '96' || s == '104' || s == '112' || s == '120' || s == '128';
  }

  static bool _preservesNativeV3EnvelopeCseMeta(
    S3MockStoredObject srcObj,
    Iterable<MapEntry<String, String>> rawEntries,
  ) {
    if (srcObj.bytes.length < 48 ||
        srcObj.bytes[0] != 0x53 ||
        srcObj.bytes[1] != 0x33 ||
        srcObj.bytes[2] != 0x4E ||
        srcObj.bytes[3] != 0x03) {
      return false;
    }
    if (srcObj.customMeta['x-amz-meta-x-amz-key'] != 'chacha20-poly1305' ||
        srcObj.customMeta['x-amz-meta-x-amz-key-v2'] != 'chacha20-poly1305') {
      return false;
    }
    const disallowedCseFields = <String>{
      'x-amz-key-v3',
      'x-amz-3',
      'x-amz-iv',
      'x-amz-i',
      'x-amz-d',
      'x-amz-matdesc',
      'x-amz-m',
      'x-amz-t',
      'x-amz-cek-alg',
      'x-amz-c',
      'x-amz-wrap-alg',
      'x-amz-w',
      'x-amz-tag-len',
    };
    for (final k in srcObj.customMeta.keys) {
      if (disallowedCseFields.contains(_stripXAmzMetaPrefix(k).toLowerCase())) {
        return false;
      }
    }
    var sawKey = false;
    var sawKeyV2 = false;
    for (final entry in rawEntries) {
      final short = _stripXAmzMetaPrefix(entry.key).toLowerCase();
      final val = entry.value.trim();
      if (short == 'x-amz-key') {
        if (val != 'chacha20-poly1305') return false;
        sawKey = true;
      } else if (short == 'x-amz-key-v2') {
        if (val != 'chacha20-poly1305') return false;
        sawKeyV2 = true;
      } else if (disallowedCseFields.contains(short)) {
        return false;
      }
    }
    return sawKey && sawKeyV2;
  }

  static bool _hasCseMetadataEntries(
    Iterable<MapEntry<String, String>> entries,
  ) {
    final slots = <String, String>{};
    for (final entry in entries) {
      final short = _stripXAmzMetaPrefix(entry.key).toLowerCase();
      final val = entry.value.trim();
      final String? field;
      final bool valid;
      switch (short) {
        case 'x-amz-key':
        case 'x-amz-key-v2':
        case 'x-amz-key-v3':
        case 'x-amz-3':
          field = short;
          valid = val.isNotEmpty && _isValidCseBase64(val, 16, 8192);
        case 'x-amz-iv':
          field = short;
          valid = val.isNotEmpty && _isValidCseBase64(val, 12, 32);
        case 'x-amz-i':
          field = short;
          valid = val.isNotEmpty && _isValidCseBase64(val, 12, 64);
        case 'x-amz-d':
          field = short;
          valid = val.isNotEmpty && _isValidCseBase64(val, 16, 64);
        case 'x-amz-matdesc':
        case 'x-amz-m':
        case 'x-amz-t':
          field = short;
          valid = val.isNotEmpty && _isValidCseJsonObject(val);
        case 'x-amz-cek-alg':
        case 'x-amz-c':
          field = short;
          valid = val.isNotEmpty && _isValidCseCekAlg(val);
        case 'x-amz-wrap-alg':
        case 'x-amz-w':
          field = short;
          valid = val.isNotEmpty && _isValidCseWrapAlg(val);
        case 'x-amz-tag-len':
          field = short;
          valid = val.isNotEmpty && _isValidCseTagLen(val);
        default:
          field = null;
          valid = true;
      }
      if (field == null) continue;
      if (!valid) return false;
      final prev = slots[field];
      if (prev != null && prev != val) return false;
      slots[field] = val;
    }

    final keyV1 = slots['x-amz-key'];
    final keyV2 = slots['x-amz-key-v2'];
    final keyV3 = slots['x-amz-key-v3'];
    final key3 = slots['x-amz-3'];
    final iv = slots['x-amz-iv'];
    final matdesc = slots['x-amz-matdesc'];
    final cekAlg = slots['x-amz-cek-alg'];
    final wrapAlg = slots['x-amz-wrap-alg'];
    final cipherV3 = slots['x-amz-c'];
    final commitmentV3 = slots['x-amz-d'];
    final messageIdV3 = slots['x-amz-i'];
    final wrapAlgV3 = slots['x-amz-w'];

    final v1Ok = keyV1 != null && iv != null;
    final v2Ok =
        keyV2 != null &&
        iv != null &&
        (cekAlg != null || matdesc != null || wrapAlg != null);
    final v3EdkOk = keyV3 != null || key3 != null;
    final v3Ok =
        cipherV3 != null &&
        messageIdV3 != null &&
        (cipherV3 == '115'
            ? commitmentV3 != null
            : (commitmentV3 != null || (v3EdkOk && wrapAlgV3 != null)));

    return v1Ok || v2Ok || v3Ok;
  }

  static bool _hasDirectCredentialInputs(HttpRequest req) {
    for (final h in const <String>[
      'x-api-key',
      'x-access-key',
      'x-secret-key',
      'access-key',
      'secret-key',
    ]) {
      if (req.headers[h] != null) return true;
    }
    final authVals = req.headers['authorization'];
    if (authVals != null) {
      for (final v in authVals) {
        if (v.trim().toLowerCase().startsWith('bearer')) return true;
      }
    }
    final rawQ = req.requestedUri.query;
    if (rawQ.isNotEmpty) {
      for (final seg in rawQ.split('&')) {
        if (seg.isEmpty) continue;
        final eq = seg.indexOf('=');
        final rawK = eq >= 0 ? seg.substring(0, eq) : seg;
        final decK = rfc3986PercentDecode(rawK);
        if (decK == null) continue;
        if (decK == 'access_key' || decK == 'secret_key') {
          return true;
        }
      }
    }
    return false;
  }

  Future<({bool failed, S3MockBucketDataMapPolicy? policy})>
  _parseAndRejectDatamapPubkeyHeader(HttpRequest req) async {
    final values = req.headers[_kDatamapPubkeyHeader];
    if (values == null || values.isEmpty) {
      return (failed: false, policy: null);
    }
    if (values.length > 1) {
      await _sendS3ErrorXml(
        req,
        400,
        'InvalidArgument',
        'Multiple x-s3nomi-datamap-pubkey headers are not allowed',
      );
      return (failed: true, policy: null);
    }
    final raw = values.first;
    final decoded = S3MockDatamapCrypto.decodeAndValidatePubkeyB64(raw);
    if (decoded == null) {
      await _sendS3ErrorXml(
        req,
        400,
        'InvalidArgument',
        'Invalid x-s3nomi-datamap-pubkey header value',
      );
      return (failed: true, policy: null);
    }
    final nowIso = DateTime.fromMillisecondsSinceEpoch(
      _nowMs(),
      isUtc: true,
    ).toIso8601String();
    return (
      failed: false,
      policy: S3MockBucketDataMapPolicy.tenantSealed(
        pubkeyB64: decoded.canonicalB64,
        fingerprintHex: decoded.fingerprintHex,
        updatedAtIso8601: nowIso,
      ),
    );
  }

  String? _validateDatamapPolicyTransition({
    required String bucket,
    required S3MockBucketDataMapPolicy current,
    required S3MockBucketDataMapPolicy next,
    required bool inlineBootstrap,
  }) {
    final objs = buckets[bucket];
    final hasCommittedObjs = objs != null && objs.isNotEmpty;
    final hasSpooled = spooledSyncKeysByBucket[bucket]?.isNotEmpty ?? false;
    final hasMpu = multipartUploadMeta.values.any((m) => m.bucket == bucket);
    final isNonEmpty = hasCommittedObjs || hasSpooled || hasMpu;
    final hasSealed =
        objs != null &&
        objs.values.any(
          (o) => o.dataMap.startsWith(S3MockDatamapCrypto.sealedPrefix),
        );

    if (current.mode == S3MockBucketDataMapMode.tenantSealed &&
        next.mode == S3MockBucketDataMapMode.tenantSealed) {
      if (current.fingerprintHex != next.fingerprintHex &&
          (isNonEmpty || inlineBootstrap)) {
        return 'Cannot change tenant DataMap public key '
            '(current=${current.fingerprintHex}, requested=${next.fingerprintHex})';
      }
      return null;
    }
    if (current.mode == S3MockBucketDataMapMode.gatewayInterop &&
        next.mode == S3MockBucketDataMapMode.tenantSealed &&
        inlineBootstrap) {
      return 'Cannot override explicit gateway_interop bucket policy via x-s3nomi-datamap-pubkey header';
    }
    if ((current.mode == S3MockBucketDataMapMode.unconfigured ||
            current.mode == S3MockBucketDataMapMode.gatewayInterop) &&
        next.mode == S3MockBucketDataMapMode.tenantSealed &&
        isNonEmpty) {
      return 'Cannot enable TenantSealed policy on a non-empty bucket containing unsealed objects, active spools, or multipart uploads';
    }
    if (current.mode == S3MockBucketDataMapMode.tenantSealed &&
        next.mode == S3MockBucketDataMapMode.gatewayInterop &&
        (isNonEmpty || hasSealed)) {
      return 'Cannot downgrade TenantSealed bucket to gateway_interop while non-empty or containing sealed DataMaps';
    }
    if (next.mode == S3MockBucketDataMapMode.gatewayInterop && hasSealed) {
      return 'Cannot set gateway_interop on bucket containing sealed DataMaps';
    }
    return null;
  }

  Future<void> _sendDatamapKeyJsonError(
    HttpRequest req,
    int statusCode,
    String code,
    String message,
  ) async {
    req.response.statusCode = statusCode;
    req.response.headers.contentType = ContentType.json;
    req.response.headers.set('cache-control', 'no-store');
    req.response.write(
      jsonEncode(<String, Object?>{'error': message, 'code': code}),
    );
    await req.response.close();
  }

  Future<void> _sendBlindChunkJsonError(
    HttpRequest req,
    int statusCode,
    String code,
    String message, {
    String? deactivationReason,
  }) async {
    req.response.statusCode = statusCode;
    req.response.headers.contentType = ContentType.json;
    req.response.headers.set('cache-control', 'no-store');
    req.response.headers.set('x-content-type-options', 'nosniff');
    req.response.headers.set('referrer-policy', 'no-referrer');
    if (deactivationReason != null && deactivationReason.isNotEmpty) {
      req.response.headers.set(
        'x-s3nomi-deactivation-reason',
        deactivationReason,
      );
    }
    req.response.write(
      jsonEncode(<String, Object?>{'code': code, 'message': message}),
    );
    await req.response.close();
  }

  Future<void> _handleDatamapKeyRoute(
    HttpRequest req,
    List<String> segments,
    Uint8List bodyBytes,
  ) async {
    if (segments.length != 3) {
      await _sendDatamapKeyJsonError(
        req,
        404,
        'NotFound',
        'Datamap key route requires /{bucket}',
      );
      return;
    }
    final method = req.method.toUpperCase();
    if (method != 'PUT' && method != 'GET' && method != 'HEAD') {
      await _sendDatamapKeyJsonError(
        req,
        405,
        'MethodNotAllowed',
        'Method Not Allowed',
      );
      return;
    }
    final bucket = segments[2];
    if (method == 'PUT' && req.requestedUri.query.isNotEmpty) {
      await _sendDatamapKeyJsonError(
        req,
        400,
        'InvalidArgument',
        'Query parameters are not allowed on datamap-key control endpoint',
      );
      return;
    }
    final queryAuth = _parseControlPlaneQueryAuth(
      req.requestedUri.query,
      isBlindChunk: false,
    );
    if (method != 'PUT' && queryAuth.errorStatus != null) {
      await _sendDatamapKeyJsonError(
        req,
        queryAuth.errorStatus!,
        queryAuth.errorCode!,
        queryAuth.errorMessage!,
      );
      return;
    }
    if (!_isValidS3BucketName(bucket)) {
      await _sendDatamapKeyJsonError(
        req,
        400,
        'InvalidBucketName',
        'The specified bucket is not valid',
      );
      return;
    }
    if (method == 'PUT' && bodyBytes.length > _kMaxDatamapKeyBodyBytes) {
      await _sendDatamapKeyJsonError(
        req,
        413,
        'EntityTooLarge',
        'Request body exceeds 16 KiB limit',
      );
      return;
    }
    final nowMs = _nowMs();
    String? callerTenant;
    if (verifySigV4) {
      if (_hasDirectCredentialInputs(req) || queryAuth.hasDirectCredential) {
        await _sendDatamapKeyJsonError(
          req,
          401,
          'Unauthorized',
          'SigV4 authentication is required; direct credentials are not permitted',
        );
        return;
      }
      final authVals = req.headers['authorization'];
      if (authVals != null && authVals.length > 1) {
        await _sendDatamapKeyJsonError(
          req,
          401,
          'Unauthorized',
          'Multiple authorization headers are not allowed',
        );
        return;
      }
      final hasSigv4Header =
          authVals != null &&
          authVals.length == 1 &&
          authVals.first.trim().startsWith('AWS4-HMAC-SHA256');
      final hasSigv4Query =
          method != 'PUT' &&
          queryAuth.xAmzAlgorithm != null &&
          queryAuth.xAmzSignature != null;
      if ((authVals != null && !hasSigv4Header) ||
          (!hasSigv4Header && !hasSigv4Query) ||
          (hasSigv4Header && hasSigv4Query)) {
        await _sendDatamapKeyJsonError(
          req,
          401,
          'Unauthorized',
          'SigV4 AWS4-HMAC-SHA256 header or presigned query authentication is required',
        );
        return;
      }
      final authResult = hasSigv4Header
          ? verifyRequestSigV4Detailed(
              req: req,
              bodyBytes: bodyBytes,
              credentials: credentials,
              nowMs: nowMs,
              isControlPlane: true,
            )
          : verifyRequestSigV4PresignedQueryDetailed(
              req: req,
              queryAuth: queryAuth,
              credentials: credentials,
              nowMs: nowMs,
            );
      if (authResult.status != S3SigV4AuthStatus.valid) {
        await _sendDatamapKeyJsonError(
          req,
          403,
          'AccessDenied',
          authResult.message,
        );
        return;
      }
      if (method == 'PUT') {
        final fresh = _checkAndRecordReplay(
          accessKey: authResult.accessKey!,
          requestTimestampSeconds: authResult.requestTimestampSeconds!,
          signatureHex: authResult.signatureHex!,
          nowMs: nowMs,
        );
        if (!fresh) {
          await _sendDatamapKeyJsonError(
            req,
            403,
            'AccessDenied',
            'Forbidden: Replayed SigV4 mutating request signature',
          );
          return;
        }
      }
      callerTenant = _resolveTenantForAccessKey(authResult.accessKey!);
    }

    final deactReason = _effectiveDeactivationReason(callerTenant);
    if (deactReason != null) {
      await _sendDatamapKeyJsonError(
        req,
        403,
        'AccessDenied',
        'Access Denied: Tenant account is deactivated ($deactReason)',
      );
      return;
    }

    final exists =
        buckets.containsKey(bucket) || persistentBuckets.contains(bucket);
    if (!exists) {
      await _sendDatamapKeyJsonError(
        req,
        404,
        'NoSuchBucket',
        'Bucket not found',
      );
      return;
    }
    if (_isBucketOwnedByOtherTenant(callerTenant, bucket)) {
      await _sendDatamapKeyJsonError(
        req,
        403,
        'AccessDenied',
        'Access denied: bucket belongs to another tenant',
      );
      return;
    }

    if (method == 'GET' || method == 'HEAD') {
      final policy =
          bucketDatamapPolicies[bucket] ??
          const S3MockBucketDataMapPolicy.unconfigured();
      req.response.statusCode = 200;
      req.response.headers.contentType = ContentType.json;
      req.response.headers.set('cache-control', 'no-store');
      if (policy.mode == S3MockBucketDataMapMode.tenantSealed) {
        req.response.headers.set(
          _kDatamapEncryptionHeader,
          _kDatamapEncryptionValue,
        );
      }
      if (method == 'GET') {
        req.response.write(jsonEncode(policy.toJson(bucket)));
      }
      await req.response.close();
      return;
    }

    // PUT
    final Map<String, Object?> decodedJson;
    try {
      final raw = jsonDecode(utf8.decode(bodyBytes));
      if (raw is! Map<String, Object?>) {
        await _sendDatamapKeyJsonError(
          req,
          400,
          'InvalidArgument',
          'JSON body must be an object',
        );
        return;
      }
      decodedJson = raw;
    } on FormatException catch (e) {
      await _sendDatamapKeyJsonError(
        req,
        400,
        'InvalidArgument',
        'Invalid JSON payload: ${e.message}',
      );
      return;
    }
    for (final k in decodedJson.keys) {
      if (k != 'mode' && k != 'pubkey' && k != 'fingerprint_hex') {
        await _sendDatamapKeyJsonError(
          req,
          400,
          'InvalidArgument',
          'Unknown field "$k" in datamap-key payload',
        );
        return;
      }
    }
    final modeRaw = decodedJson['mode'];
    final pubkeyRaw = decodedJson['pubkey'];
    final fpRaw = decodedJson['fingerprint_hex'];
    if (modeRaw != null && modeRaw is! String) {
      await _sendDatamapKeyJsonError(
        req,
        400,
        'InvalidArgument',
        'Field "mode" must be a string',
      );
      return;
    }
    final modeStr = modeRaw as String?;
    final nowIso = DateTime.fromMillisecondsSinceEpoch(
      nowMs,
      isUtc: true,
    ).toIso8601String();
    final S3MockBucketDataMapPolicy nextPolicy;
    if (modeStr == null || modeStr == 'tenant_sealed') {
      if (pubkeyRaw is! String || pubkeyRaw.isEmpty) {
        await _sendDatamapKeyJsonError(
          req,
          400,
          'InvalidArgument',
          "Missing required 'pubkey' field for tenant_sealed mode",
        );
        return;
      }
      final parsedPk = S3MockDatamapCrypto.decodeAndValidatePubkeyB64(
        pubkeyRaw,
      );
      if (parsedPk == null) {
        await _sendDatamapKeyJsonError(
          req,
          400,
          'InvalidArgument',
          'Invalid tenant DataMap public key',
        );
        return;
      }
      if (fpRaw != null) {
        if (fpRaw is! String ||
            !S3MockDatamapCrypto.constantTimeEquals(
              utf8.encode(parsedPk.fingerprintHex),
              utf8.encode(fpRaw),
            )) {
          await _sendDatamapKeyJsonError(
            req,
            400,
            'InvalidArgument',
            'Provided fingerprint_hex does not match the public key',
          );
          return;
        }
      }
      nextPolicy = S3MockBucketDataMapPolicy.tenantSealed(
        pubkeyB64: parsedPk.canonicalB64,
        fingerprintHex: parsedPk.fingerprintHex,
        updatedAtIso8601: nowIso,
      );
    } else if (modeStr == 'gateway_interop') {
      if (pubkeyRaw != null || fpRaw != null) {
        await _sendDatamapKeyJsonError(
          req,
          400,
          'InvalidArgument',
          'gateway_interop mode must not specify pubkey or fingerprint_hex',
        );
        return;
      }
      nextPolicy = S3MockBucketDataMapPolicy.gatewayInterop(
        updatedAtIso8601: nowIso,
      );
    } else if (modeStr == 'unconfigured') {
      await _sendDatamapKeyJsonError(
        req,
        400,
        'InvalidArgument',
        'Cannot explicitly set bucket DataMap policy to unconfigured',
      );
      return;
    } else {
      await _sendDatamapKeyJsonError(
        req,
        400,
        'InvalidArgument',
        "Unsupported DataMap policy mode '$modeStr'",
      );
      return;
    }

    final currentPolicy =
        bucketDatamapPolicies[bucket] ??
        const S3MockBucketDataMapPolicy.unconfigured();
    final conflict = _validateDatamapPolicyTransition(
      bucket: bucket,
      current: currentPolicy,
      next: nextPolicy,
      inlineBootstrap: false,
    );
    if (conflict != null) {
      await _sendDatamapKeyJsonError(
        req,
        409,
        'BucketDataMapPolicyConflict',
        conflict,
      );
      return;
    }

    bucketDatamapPolicies[bucket] = nextPolicy;
    req.response.statusCode = 200;
    req.response.headers.contentType = ContentType.json;
    req.response.headers.set('cache-control', 'no-store');
    if (nextPolicy.mode == S3MockBucketDataMapMode.tenantSealed) {
      req.response.headers.set(
        _kDatamapEncryptionHeader,
        _kDatamapEncryptionValue,
      );
    }
    req.response.write(jsonEncode(nextPolicy.toJson(bucket)));
    await req.response.close();
  }

  Future<void> _handleBlindChunkRoute(
    HttpRequest req,
    List<String> segments,
  ) async {
    if (req.method.toUpperCase() != 'GET') {
      await _sendBlindChunkJsonError(
        req,
        405,
        'MethodNotAllowed',
        'Only GET is allowed on blind chunk proxy endpoint',
      );
      return;
    }
    if (segments.length != 3) {
      await _sendBlindChunkJsonError(
        req,
        404,
        'NotFound',
        'Blind chunk route requires /{xorname}',
      );
      return;
    }
    final queryAuth = _parseControlPlaneQueryAuth(
      req.requestedUri.query,
      isBlindChunk: true,
    );
    if (queryAuth.errorStatus != null) {
      await _sendBlindChunkJsonError(
        req,
        queryAuth.errorStatus!,
        queryAuth.errorCode!,
        queryAuth.errorMessage!,
      );
      return;
    }
    if (req.headers['x-amz-security-token'] != null) {
      await _sendBlindChunkJsonError(
        req,
        400,
        'InvalidArgument',
        'X-Amz-Security-Token is not supported on blind chunk proxy endpoint',
      );
      return;
    }

    String? callerTenant;
    if (verifySigV4) {
      if (_hasDirectCredentialInputs(req)) {
        await _sendBlindChunkJsonError(
          req,
          401,
          'Unauthorized',
          'Strict AWS SigV4 authentication is required',
        );
        return;
      }
      final authVals = req.headers['authorization'];
      if (authVals != null && authVals.length > 1) {
        await _sendBlindChunkJsonError(
          req,
          401,
          'Unauthorized',
          'Strict AWS SigV4 authentication is required',
        );
        return;
      }
      final hasSigv4Header =
          authVals != null &&
          authVals.length == 1 &&
          authVals.first.startsWith('AWS4-HMAC-SHA256 ');
      final hasSigv4Query =
          queryAuth.xAmzAlgorithm != null && queryAuth.xAmzSignature != null;
      if ((authVals != null && !hasSigv4Header) ||
          (!hasSigv4Header && !hasSigv4Query) ||
          (hasSigv4Header && hasSigv4Query)) {
        await _sendBlindChunkJsonError(
          req,
          401,
          'Unauthorized',
          'Strict AWS SigV4 authentication is required',
        );
        return;
      }
      final authResult = hasSigv4Header
          ? verifyRequestSigV4Detailed(
              req: req,
              bodyBytes: Uint8List(0),
              credentials: credentials,
              nowMs: _nowMs(),
              isControlPlane: true,
            )
          : verifyRequestSigV4PresignedQueryDetailed(
              req: req,
              queryAuth: queryAuth,
              credentials: credentials,
              nowMs: _nowMs(),
            );
      if (authResult.status != S3SigV4AuthStatus.valid) {
        await _sendBlindChunkJsonError(
          req,
          403,
          'AccessDenied',
          authResult.message,
        );
        return;
      }
      callerTenant = _resolveTenantForAccessKey(authResult.accessKey!);
    }

    final deactReason = _effectiveDeactivationReason(callerTenant);
    if (deactReason != null) {
      await _sendBlindChunkJsonError(
        req,
        403,
        'AccessDenied',
        'Tenant account is deactivated or subscription has expired',
        deactivationReason: deactReason,
      );
      return;
    }

    final xornameRaw = segments[2];
    if (xornameRaw.length != 64 ||
        !RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(xornameRaw)) {
      await _sendBlindChunkJsonError(
        req,
        400,
        'InvalidChunkAddress',
        'Chunk address must be an exact 64-character ASCII hexadecimal XorName',
      );
      return;
    }
    final xornameHex = xornameRaw.toLowerCase();
    final chunkBytes = chunksByXornameHex[xornameHex];
    if (chunkBytes == null) {
      await _sendBlindChunkJsonError(
        req,
        404,
        'ChunkNotFound',
        'Chunk not found on network',
      );
      return;
    }
    if (S3MockDatamapCrypto.blake3Hex(chunkBytes) != xornameHex) {
      await _sendBlindChunkJsonError(
        req,
        502,
        'ChunkIntegrityError',
        'Retrieved chunk failed content-address integrity check',
      );
      return;
    }
    final egressTenant = callerTenant ?? 'test-tenant';
    chunkRawBytesByTenant[egressTenant] =
        (chunkRawBytesByTenant[egressTenant] ?? 0) + chunkBytes.length;
    chunkEgressBytesByTenant[egressTenant] =
        (chunkEgressBytesByTenant[egressTenant] ?? 0) + chunkBytes.length;

    req.response.statusCode = 200;
    req.response.headers.contentType = ContentType(
      'application',
      'octet-stream',
    );
    req.response.headers.set('cache-control', 'no-store');
    req.response.headers.set('x-content-type-options', 'nosniff');
    req.response.headers.set('referrer-policy', 'no-referrer');
    req.response.contentLength = chunkBytes.length;
    req.response.add(chunkBytes);
    await req.response.close();
  }

  Future<void> _handleUploadPartCopy(
    HttpRequest req, {
    required String bucket,
    required String key,
    required String uploadId,
    required int partNum,
    required String rawCopySource,
    String? callerTenant,
  }) async {
    if (abortedUploadIds.contains(uploadId) ||
        completedUploadIds.contains(uploadId)) {
      await _sendS3ErrorXml(req, 404, 'NoSuchUpload', 'Upload ID not found');
      return;
    }
    final meta = multipartUploadMeta[uploadId];
    final parts = multipartUploads[uploadId];
    if (meta == null || parts == null) {
      await _sendS3ErrorXml(req, 404, 'NoSuchUpload', 'Upload ID not found');
      return;
    }
    if (_isBucketOwnedByOtherTenant(callerTenant, meta.bucket)) {
      await _sendS3ErrorXml(
        req,
        403,
        'AccessDenied',
        'Access Denied: Bucket belongs to another tenant',
      );
      return;
    }
    if (meta.bucket != bucket || meta.key != key) {
      await _sendS3ErrorXml(req, 404, 'NoSuchUpload', 'Upload ID not found');
      return;
    }
    if (partNum < 1 || partNum > 10000) {
      await _sendS3ErrorXml(
        req,
        400,
        'InvalidArgument',
        'Part number must be an integer between 1 and 10000, inclusive',
      );
      return;
    }
    var trimmedSource = rawCopySource.trim();
    final qIdx = trimmedSource.indexOf('?');
    if (qIdx >= 0) trimmedSource = trimmedSource.substring(0, qIdx);
    if (trimmedSource.startsWith('/')) {
      trimmedSource = trimmedSource.substring(1);
    }
    final slashIdx = trimmedSource.indexOf('/');
    if (slashIdx <= 0 || slashIdx == trimmedSource.length - 1) {
      await _sendS3ErrorXml(
        req,
        400,
        'InvalidArgument',
        'Invalid x-amz-copy-source header',
      );
      return;
    }
    final String srcBucket;
    final String srcKey;
    try {
      srcBucket = Uri.decodeComponent(trimmedSource.substring(0, slashIdx));
      srcKey = trimmedSource
          .substring(slashIdx + 1)
          .split('/')
          .map(Uri.decodeComponent)
          .join('/');
    } on FormatException {
      await _sendS3ErrorXml(
        req,
        400,
        'InvalidArgument',
        'Invalid percent-encoding in x-amz-copy-source header',
      );
      return;
    }
    if (_isBucketOwnedByOtherTenant(callerTenant, srcBucket)) {
      await _sendS3ErrorXml(
        req,
        403,
        'AccessDenied',
        'Access Denied: Source bucket belongs to another tenant',
      );
      return;
    }
    final srcBucketMap = buckets[srcBucket];
    if (srcBucketMap == null) {
      await _sendS3ErrorXml(
        req,
        404,
        'NoSuchBucket',
        'The specified source bucket does not exist',
      );
      return;
    }
    final srcObj = srcBucketMap[srcKey];
    if (srcObj == null) {
      await _sendS3ErrorXml(
        req,
        404,
        'NoSuchKey',
        'The specified source key does not exist',
      );
      return;
    }
    if (srcObj.dataMap.startsWith(S3MockDatamapCrypto.sealedPrefix)) {
      await _sendS3ErrorXml(
        req,
        403,
        'TenantSealedDataMap',
        'UploadPartCopy is not permitted from a tenant-sealed object',
      );
      return;
    }
    var partBytes = srcObj.bytes;
    final copyRange = req.headers.value('x-amz-copy-source-range');
    if (copyRange != null) {
      final trimmedRange = copyRange.trim();
      if (!trimmedRange.startsWith('bytes=')) {
        await _sendS3ErrorXml(
          req,
          400,
          'InvalidArgument',
          'Invalid x-amz-copy-source-range header',
        );
        return;
      }
      final rangeParts = trimmedRange.substring(6).split('-');
      if (rangeParts.length != 2) {
        await _sendS3ErrorXml(
          req,
          400,
          'InvalidArgument',
          'Invalid x-amz-copy-source-range header',
        );
        return;
      }
      final start = int.tryParse(rangeParts[0]);
      final end = int.tryParse(rangeParts[1]);
      if (start == null || end == null || start < 0 || end < 0) {
        await _sendS3ErrorXml(
          req,
          400,
          'InvalidArgument',
          'Invalid x-amz-copy-source-range header',
        );
        return;
      }
      if (start > end || end >= partBytes.length) {
        await _sendS3ErrorXml(
          req,
          400,
          'InvalidArgument',
          'Range specified is not valid for source object of size ${partBytes.length}',
        );
        return;
      }
      partBytes = Uint8List.fromList(partBytes.sublist(start, end + 1));
    }
    final partEtag = blake3Hex(partBytes);
    parts[partNum] = partBytes;
    multipartPartEtags.putIfAbsent(uploadId, () => <int, String>{})[partNum] =
        partEtag;
    req.response.statusCode = 200;
    req.response.headers.contentType = ContentType('application', 'xml');
    req.response.write(
      '<?xml version="1.0" encoding="UTF-8"?>'
      '<CopyPartResult>'
      '<LastModified>${xmlEscape(DateTime.now().toUtc().toIso8601String())}</LastModified>'
      '<ETag>"$partEtag"</ETag>'
      '</CopyPartResult>',
    );
    await req.response.close();
  }
}

class S3MockHttpServer {
  final HttpServer server;
  final S3MockEngine engine;

  const S3MockHttpServer._({required this.server, required this.engine});

  int get port => server.port;
  InternetAddress get address => server.address;
  String get endpoint => 'http://${server.address.address}:${server.port}';

  static Future<S3MockHttpServer> bind({
    InternetAddress? address,
    int port = 0,
    S3MockEngine? engine,
    bool enableHttpControlEndpoint = false,
  }) async {
    final resolvedEngine = engine ?? S3MockEngine();
    final httpServer = await HttpServer.bind(
      address ?? InternetAddress.loopbackIPv4,
      port,
    );
    httpServer.listen(
      (req) => resolvedEngine.handleHttpRequest(
        req,
        enableHttpControlEndpoint: enableHttpControlEndpoint,
      ),
    );
    return S3MockHttpServer._(server: httpServer, engine: resolvedEngine);
  }

  Future<void> close() async {
    await server.close(force: true);
  }
}
