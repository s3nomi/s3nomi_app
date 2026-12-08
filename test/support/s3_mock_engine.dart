import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 's3_mock_models.dart';
export 's3_mock_models.dart';

class S3MockStoredObject {
  final String key;
  final Uint8List bytes;
  final int size;
  final String dataMap;
  final int batchOffset;
  final int fileLength;
  final bool standalone;
  final String? etagOverride;

  const S3MockStoredObject({
    required this.key,
    required this.bytes,
    required this.size,
    required this.dataMap,
    this.batchOffset = 0,
    int? fileLength,
    this.standalone = false,
    this.etagOverride,
  }) : fileLength = fileLength ?? size;

  String get etag => etagOverride ?? 'etag-${key.hashCode.abs()}';

  S3MockStoredObject copyWith({
    Uint8List? bytes,
    int? size,
    String? dataMap,
    int? batchOffset,
    int? fileLength,
    bool? standalone,
    String? etagOverride,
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
    );
  }
}

enum S3SigV4AuthStatus { valid, invalidAccessKeyId, signatureDoesNotMatch }

class S3MockMultipartMeta {
  final String bucket;
  final String key;
  final String initiatedIso8601;
  final bool standalone;

  const S3MockMultipartMeta({
    required this.bucket,
    required this.key,
    required this.initiatedIso8601,
    this.standalone = false,
  });
}

class S3MockStoredShare {
  final String shareId;
  final String bucket;
  final String key;
  final Uint8List sealedBytes;
  final int createdAtMs;
  final int? expiresAtMs;
  final int? maxOpens;
  int openCount;

  S3MockStoredShare({
    required this.shareId,
    required this.bucket,
    required this.key,
    required this.sealedBytes,
    required this.createdAtMs,
    this.expiresAtMs,
    this.maxOpens,
    this.openCount = 0,
  });

  Map<String, Object?> toJsonRecord() => <String, Object?>{
    'share_id': shareId,
    'bucket': bucket,
    'key': key,
    'created_at_ms': createdAtMs,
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

  final Map<String, Map<String, S3MockStoredObject>> buckets =
      <String, Map<String, S3MockStoredObject>>{};
  final Map<String, Map<int, Uint8List>> multipartUploads =
      <String, Map<int, Uint8List>>{};
  final Map<String, S3MockMultipartMeta> multipartUploadMeta =
      <String, S3MockMultipartMeta>{};
  final List<String> abortedUploadIds = <String>[];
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
  final List<S3MockFaultRule> faultRules = <S3MockFaultRule>[];
  final List<S3MockRecordedRequest> recordedRequests =
      <S3MockRecordedRequest>[];

  bool verifySigV4;
  bool autoCommitSpooledOnManifest;
  bool syncCommitTimeoutMode;
  bool timeoutPresetServer;
  int putDelayMs = 0;
  int defaultPutBatchOffset = 0;
  int? listPageSize;
  int? manifestPageSize;
  Map<String, Object?>? manifestNdjsonStreamError;
  int _mpuCounter = 0;
  int _shareCounter = 0;
  int _reqCounter = 0;
  int? mockNowMsOverride;
  String? activeMetricsToken;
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
  }) : defaultEnvelopeBytes = defaultEnvelopeBytes ?? Uint8List(0),
       _initialVerifySigV4 = verifySigV4,
       _initialAutoCommitSpooledOnManifest = autoCommitSpooledOnManifest,
       _initialSyncCommitTimeoutMode = syncCommitTimeoutMode,
       _initialTimeoutPresetServer = timeoutPresetServer,
       verifySigV4 = verifySigV4,
       autoCommitSpooledOnManifest = autoCommitSpooledOnManifest,
       syncCommitTimeoutMode = syncCommitTimeoutMode,
       timeoutPresetServer = timeoutPresetServer {
    _initialPersistentBuckets.addAll(initialPersistentBuckets);
    _initialExtraListedBuckets.addAll(initialExtraListedBuckets);
    reset();
  }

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
    putDelayMs = 0;
    defaultPutBatchOffset = 0;
    listPageSize = null;
    manifestPageSize = null;
    manifestNdjsonStreamError = null;
    mockNowMsOverride = null;
    _shareCounter = 0;
    activeMetricsToken = null;
    metricsBodyOverride = null;
    gatewayTenantHeader = null;
    gatewayOwnerId = null;
    buckets.clear();
    multipartUploads.clear();
    multipartUploadMeta.clear();
    abortedUploadIds.clear();
    spooledSyncKeysByBucket.clear();
    spooledStandaloneKeysByBucket.clear();
    shares.clear();
    manifestOverrides.clear();
    tenantQuotaHeaders.clear();
    forbiddenMetricsTokens.clear();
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
  }

  static void applyCorsHeaders(HttpRequest req) {
    final reqHeaders = req.headers.value('access-control-request-headers');
    final allowHeaders = (reqHeaders != null && reqHeaders.isNotEmpty)
        ? '$reqHeaders, authorization, cache-control, pragma, x-amz-date, '
              'x-amz-content-sha256, x-amz-meta-x-amz-key, x-amz-meta-x-amz-key-v2, '
              'x-s3nomi-sync, x-amz-meta-sync, x-s3nomi-standalone, range, if-match, if-none-match, '
              'if-range, content-type'
        : 'authorization, cache-control, pragma, x-amz-date, x-amz-content-sha256, '
              'x-amz-meta-x-amz-key, x-amz-meta-x-amz-key-v2, x-s3nomi-sync, '
              'x-amz-meta-sync, x-s3nomi-standalone, range, if-match, if-none-match, if-range, content-type';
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

  static String canonicalizeQuery(String rawQuery) {
    if (rawQuery.isEmpty) return '';
    final parts = rawQuery.split('&').where((p) => p.isNotEmpty).toList();
    parts.sort((a, b) {
      final eqA = a.indexOf('=');
      final eqB = b.indexOf('=');
      final kA = eqA >= 0 ? a.substring(0, eqA) : a;
      final kB = eqB >= 0 ? b.substring(0, eqB) : b;
      final cmp = kA.compareTo(kB);
      if (cmp != 0) return cmp;
      final vA = eqA >= 0 ? a.substring(eqA + 1) : '';
      final vB = eqB >= 0 ? b.substring(eqB + 1) : '';
      return vA.compareTo(vB);
    });
    return parts.join('&');
  }

  static S3SigV4AuthStatus verifyRequestSigV4({
    required HttpRequest req,
    required Uint8List bodyBytes,
    required Map<String, String> credentials,
  }) {
    final authHeader = req.headers.value('authorization') ?? '';
    final match = RegExp(
      r'^AWS4-HMAC-SHA256\s+Credential=([^/]+)/([^/]+)/([^/]+)/([^/]+)/aws4_request,\s*SignedHeaders=([^,\s]+),\s*Signature=([0-9a-fA-F]+)$',
    ).firstMatch(authHeader.trim());
    if (match == null) {
      return S3SigV4AuthStatus.invalidAccessKeyId;
    }

    final accessKey = match.group(1)!;
    final dateStamp = match.group(2)!;
    final region = match.group(3)!;
    final service = match.group(4)!;
    final signedHeadersRaw = match.group(5)!;
    final providedSignature = match.group(6)!.toLowerCase();

    if (accessKey.contains('INVALID') || accessKey.contains('REVOKED')) {
      return S3SigV4AuthStatus.invalidAccessKeyId;
    }
    final secretKey = credentials[accessKey];
    if (secretKey == null) {
      return S3SigV4AuthStatus.invalidAccessKeyId;
    }

    final method = req.method.toUpperCase();
    // Use requestedUri.path so percent-encoded characters (such as `%20`) match
    // the exact canonical URI signed by the Rust SigV4 client.
    final rawUriPath = req.requestedUri.path;
    final canonicalUri = rawUriPath.isEmpty ? '/' : rawUriPath;
    final canonicalQuery = canonicalizeQuery(req.requestedUri.query);

    final signedHeaderNames = signedHeadersRaw.split(';');
    final canonicalHeadersBuf = StringBuffer();
    for (final hName in signedHeaderNames) {
      final val = (req.headers.value(hName) ?? '').trim();
      canonicalHeadersBuf.write('$hName:$val\n');
    }

    final computedBodyHash = sha256.convert(bodyBytes).toString();
    final payloadHash =
        req.headers.value('x-amz-content-sha256') ?? computedBodyHash;
    if (payloadHash != 'UNSIGNED-PAYLOAD' && payloadHash != computedBodyHash) {
      return S3SigV4AuthStatus.signatureDoesNotMatch;
    }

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
    final dateIso = req.headers.value('x-amz-date') ?? '';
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

    if (providedSignature != expectedSignature) {
      return S3SigV4AuthStatus.signatureDoesNotMatch;
    }
    return S3SigV4AuthStatus.valid;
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
        reset();
        return const <String, Object?>{'ok': true};

      case 'register_key':
        final ak = (payload['accessKey'] as String? ?? '').trim();
        final sk = (payload['secretKey'] as String? ?? '').trim();
        if (ak.isNotEmpty && sk.isNotEmpty) {
          credentials[ak] = sk;
        }
        return const <String, Object?>{'ok': true};

      case 'seed':
        final bucket = (payload['bucket'] as String? ?? 'test-bucket').trim();
        final rawKey = payload['key'] as String? ?? '';
        final key = rawKey.replaceAll(RegExp(r'^/+'), '');
        if (key.trim().isNotEmpty && bucket.isNotEmpty) {
          final size = (payload['size'] as num?)?.toInt() ?? 0;
          final dataMap = payload['dataMap'] as String? ?? 'spooled';
          final batchOffset = (payload['batchOffset'] as num?)?.toInt() ?? 0;
          final fileLength = (payload['fileLength'] as num?)?.toInt();
          final standalone = payload['standalone'] as bool? ?? false;
          final etagOverride = payload['etagOverride'] as String?;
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
          buckets[bucket]![key] = existing.copyWith(
            dataMap: payload['dataMap'] as String?,
            batchOffset: (payload['batchOffset'] as num?)?.toInt(),
            fileLength: (payload['fileLength'] as num?)?.toInt(),
            standalone: payload['standalone'] as bool?,
            etagOverride: payload['etagOverride'] as String?,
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
        }
        if (token != null) {
          activeMetricsToken = token.isEmpty ? null : token;
        }
        if (ak.isNotEmpty && sk.isNotEmpty) {
          credentials[ak] = sk;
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
        }
        if (tenant.isNotEmpty) {
          knownTenants.add(tenant);
        }
        if (ak.isNotEmpty && sk.isNotEmpty) {
          credentials[ak] = sk;
        }
        return const <String, Object?>{'ok': true};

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

      final path = req.uri.path;
      final segments = req.uri.pathSegments.where((s) => s.isNotEmpty).toList();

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

      _reqCounter++;
      final capturedHeaders = <String, String>{};
      req.headers.forEach((name, values) {
        capturedHeaders[name.toLowerCase()] = values.join(', ');
      });
      recordedRequests.add(
        S3MockRecordedRequest(
          method: req.method.toUpperCase(),
          path: path,
          rawPath: req.requestedUri.path,
          query: req.uri.query,
          headers: capturedHeaders,
          bodyLength: bodyBytes.length,
        ),
      );

      // Decode bucket and object key upfront so fault rules can inspect object keys.
      String? decodedBucket;
      String? decodedObjectKey;
      if (segments.isNotEmpty && segments.first != '_s3nomi') {
        decodedBucket = Uri.decodeComponent(segments.first);
        final rawKey = segments.skip(1).map(Uri.decodeComponent).join('/');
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

      if (req.method == 'GET' && path == '/metrics') {
        await _handleMetrics(req);
        return;
      }

      // Public unauthenticated `GET /_s3nomi/shares/{share_id}` (`35.1`)
      if (req.method == 'GET' &&
          segments.length == 3 &&
          segments[0] == '_s3nomi' &&
          segments[1] == 'shares') {
        final shareId = Uri.decodeComponent(segments[2]);
        await _handlePublicGetShare(req, shareId);
        return;
      }

      if (verifySigV4 && !syncCommitTimeoutMode) {
        final authStatus = verifyRequestSigV4(
          req: req,
          bodyBytes: bodyBytes,
          credentials: credentials,
        );
        if (authStatus == S3SigV4AuthStatus.invalidAccessKeyId) {
          req.response.statusCode = 403;
          req.response.headers.contentType = ContentType('application', 'xml');
          req.response.write(
            '<Error><Code>InvalidAccessKeyId</Code>'
            '<Message>The AWS Access Key Id you provided does not exist in our records.</Message></Error>',
          );
          await req.response.close();
          return;
        }
        if (authStatus == S3SigV4AuthStatus.signatureDoesNotMatch) {
          req.response.statusCode = 403;
          req.response.headers.contentType = ContentType('application', 'xml');
          req.response.write(
            '<Error><Code>SignatureDoesNotMatch</Code>'
            '<Message>The request signature we calculated does not match the signature you provided.</Message></Error>',
          );
          await req.response.close();
          return;
        }
      }

      if (req.method == 'GET' && segments.isEmpty) {
        await _handleListBuckets(req);
        return;
      }

      if (req.method == 'GET' &&
          segments.length >= 3 &&
          segments[0] == '_s3nomi' &&
          segments[1] == 'manifest') {
        final targetBucket = Uri.decodeComponent(segments[2]);
        await _handleManifest(req, targetBucket);
        return;
      }

      if (segments.length >= 2 &&
          segments[0] == '_s3nomi' &&
          segments[1] == 'shares') {
        await _handleAuthenticatedShares(req, segments, bodyBytes);
        return;
      }

      if (segments.isEmpty || decodedBucket == null) {
        req.response.statusCode = 404;
        await req.response.close();
        return;
      }

      final bucket = decodedBucket;
      final key = decodedObjectKey ?? '';

      // s3nomi provisions buckets lazily on PutObject; bucket-level PUT/DELETE return 501.
      if ((req.method == 'PUT' || req.method == 'DELETE') && key.isEmpty) {
        req.response.statusCode = 501;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.write(
          '<Error><Code>NotImplemented</Code>'
          '<Message>Bucket operations are not implemented; buckets are provisioned lazily on PutObject</Message></Error>',
        );
        await req.response.close();
        return;
      }

      if (req.method == 'GET' && key.isEmpty) {
        if (req.uri.queryParameters.containsKey('uploads')) {
          await _handleListMultipartUploads(req, bucket);
          return;
        }
        await _handleListObjectsV2(req, bucket);
        return;
      }

      if (req.method == 'POST' &&
          key.isNotEmpty &&
          req.uri.queryParameters.containsKey('uploads')) {
        final uploadId = 'mpu-${++_mpuCounter}';
        final standalone =
            !key.endsWith('/') && _isStandaloneCommitRequested(req);
        multipartUploads[uploadId] = <int, Uint8List>{};
        multipartUploadMeta[uploadId] = S3MockMultipartMeta(
          bucket: bucket,
          key: key,
          initiatedIso8601: DateTime.now().toUtc().toIso8601String(),
          standalone: standalone,
        );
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
        if (putDelayMs > 0) {
          await Future<void>.delayed(Duration(milliseconds: putDelayMs));
        }
        final uploadId = req.uri.queryParameters['uploadId']!;
        final partNum =
            int.tryParse(req.uri.queryParameters['partNumber'] ?? '0') ?? 0;
        multipartUploads.putIfAbsent(
          uploadId,
          () => <int, Uint8List>{},
        )[partNum] = bodyBytes;
        req.response.statusCode = 200;
        req.response.headers.set('etag', '"part-etag-$partNum"');
        await req.response.close();
        return;
      }

      if (req.method == 'POST' &&
          key.isNotEmpty &&
          req.uri.queryParameters.containsKey('uploadId')) {
        final uploadId = req.uri.queryParameters['uploadId']!;
        final removedMeta = multipartUploadMeta.remove(uploadId);
        final partsMap =
            multipartUploads.remove(uploadId) ?? const <int, Uint8List>{};
        final sortedNums = partsMap.keys.toList()..sort();
        final assembledBuilder = BytesBuilder(copy: false);
        for (final pn in sortedNums) {
          assembledBuilder.add(partsMap[pn]!);
        }
        final assembled = assembledBuilder.takeBytes();
        final isStandalone =
            !key.endsWith('/') &&
            ((removedMeta?.standalone ?? false) ||
                _isStandaloneCommitRequested(req));
        final isSync = isStandalone || _isSyncCommitRequested(req);
        final dataMap = isSync
            ? _buildCommittedDatamap(bucket, key)
            : 'spooled';
        final stored = S3MockStoredObject(
          key: key,
          bytes: assembled,
          size: assembled.length,
          dataMap: dataMap,
          batchOffset: isStandalone ? 0 : defaultPutBatchOffset,
          fileLength: assembled.length,
          standalone: isStandalone,
        );
        buckets.putIfAbsent(bucket, () => <String, S3MockStoredObject>{})[key] =
            stored;
        final etag = stored.etag;
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.headers.set('etag', '"$etag"');
        if (isSync) {
          req.response.headers.set('x-amz-meta-datamap', dataMap);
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
        final uploadId = req.uri.queryParameters['uploadId'];
        if (uploadId != null) {
          abortedUploadIds.add(uploadId);
          multipartUploads.remove(uploadId);
          multipartUploadMeta.remove(uploadId);
        }
        req.response.statusCode = 204;
        await req.response.close();
        return;
      }

      if (req.method == 'PUT' && key.isNotEmpty) {
        await _handlePutObject(req, bucket, key, bodyBytes);
        return;
      }

      if (req.method == 'HEAD' && key.isNotEmpty) {
        await _handleHeadObject(req, bucket, key);
        return;
      }

      if (req.method == 'GET' && key.isNotEmpty) {
        await _handleGetObject(req, bucket, key, matchedFault);
        return;
      }

      if (req.method == 'DELETE') {
        final bucketMap = buckets[bucket];
        if (bucketMap != null) {
          bucketMap.remove(key);
          if (bucketMap.isEmpty && !persistentBuckets.contains(bucket)) {
            buckets.remove(bucket);
          }
        }
        spooledSyncKeysByBucket[bucket]?.remove(key);
        spooledStandaloneKeysByBucket[bucket]?.remove(key);
        shares.removeWhere((_, s) => s.bucket == bucket && s.key == key);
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

  static bool _isCommittedDatamap(String dataMap) {
    final trimmed = dataMap.trim();
    return trimmed.isNotEmpty && trimmed.toLowerCase() != 'spooled';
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

  Future<void> _handlePublicGetShare(HttpRequest req, String shareId) async {
    final share = shares[shareId];
    if (share == null) {
      req.response
        ..statusCode = 404
        ..headers.contentType = ContentType.json
        ..write(
          jsonEncode(<String, Object?>{
            'code': 'ShareLinkExpiredOrRevoked',
            'message': 'Share link not found or revoked',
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
            'code': 'ShareLinkExpiredOrRevoked',
            'message': 'Share link expired or reached max_opens',
          }),
        );
      await req.response.close();
      return;
    }
    share.openCount++;
    req.response
      ..statusCode = 200
      ..headers.contentType = ContentType.binary
      ..contentLength = share.sealedBytes.length
      ..add(share.sealedBytes);
    await req.response.close();
  }

  Future<void> _handleAuthenticatedShares(
    HttpRequest req,
    List<String> segments,
    Uint8List bodyBytes,
  ) async {
    final authHeader = (req.headers.value('authorization') ?? '').trim();
    if (authHeader.isEmpty) {
      req.response
        ..statusCode = 403
        ..headers.contentType = ContentType('application', 'xml')
        ..write(
          '<Error><Code>AccessDenied</Code>'
          '<Message>SigV4 Authorization header required for /_s3nomi/shares</Message></Error>',
        );
      await req.response.close();
      return;
    }

    final subId = segments.length >= 3
        ? Uri.decodeComponent(segments[2])
        : null;
    final nowMs = _nowMs();

    if (req.method == 'POST' && segments.length == 2) {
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

      final bucket = '${parsed['bucket'] ?? ''}'.trim();
      final key = '${parsed['key'] ?? ''}'.replaceAll(RegExp(r'^/+'), '');
      final capsuleB64 = '${parsed['capsule_b64'] ?? ''}';
      final rawTtl = parsed['ttl_secs'];
      final rawMaxOpens = parsed['max_opens'];
      int? ttlSecs;
      if (rawTtl != null) {
        if (rawTtl is! int || rawTtl <= 0) {
          req.response
            ..statusCode = 400
            ..headers.contentType = ContentType.json
            ..write(
              jsonEncode(<String, Object?>{
                'error': 'ttl_secs and max_opens must be > 0',
              }),
            );
          await req.response.close();
          return;
        }
        ttlSecs = rawTtl;
      }
      int? maxOpens;
      if (rawMaxOpens != null) {
        if (rawMaxOpens is! int || rawMaxOpens <= 0) {
          req.response
            ..statusCode = 400
            ..headers.contentType = ContentType.json
            ..write(
              jsonEncode(<String, Object?>{
                'error': 'ttl_secs and max_opens must be > 0',
              }),
            );
          await req.response.close();
          return;
        }
        maxOpens = rawMaxOpens;
      }

      final decodedCapsule = _decodeCanonicalBase64UrlNoPad(
        capsuleB64,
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

      final obj = buckets[bucket]?[key];
      if (obj == null) {
        req.response
          ..statusCode = 404
          ..headers.contentType = ContentType('application', 'xml')
          ..write(
            '<Error><Code>NoSuchKey</Code>'
            '<Message>The specified key does not exist</Message></Error>',
          );
        await req.response.close();
        return;
      }
      if (!_isCommittedDatamap(obj.dataMap)) {
        req.response
          ..statusCode = 409
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'code': 'OutOfBandNotCommitted',
              'message':
                  'Object is still spooled and not yet committed to Autonomi',
            }),
          );
        await req.response.close();
        return;
      }
      if (!obj.standalone || obj.batchOffset != 0) {
        req.response
          ..statusCode = 409
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'code': 'ShareRequiresStandaloneCommit',
              'message': 'Object was not committed with standalone link-sharing opt-in',
            }),
          );
        await req.response.close();
        return;
      }

      final shareId = 'sh_mock_${++_shareCounter}';
      final expiresAtMs = ttlSecs != null ? nowMs + ttlSecs * 1000 : null;
      final rec = S3MockStoredShare(
        shareId: shareId,
        bucket: bucket,
        key: key,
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

    if (req.method == 'GET' && segments.length == 2) {
      final filterBucket = (req.uri.queryParameters['bucket'] ?? '').trim();
      final filterKey = req.uri.queryParameters['key'];
      final active = shares.values
          .where((s) {
            final expired = s.expiresAtMs != null && nowMs >= s.expiresAtMs!;
            final exhausted = s.maxOpens != null && s.openCount >= s.maxOpens!;
            if (expired || exhausted) return false;
            if (filterBucket.isNotEmpty && s.bucket != filterBucket) {
              return false;
            }
            if (filterKey != null &&
                filterKey.isNotEmpty &&
                s.key != filterKey) {
              return false;
            }
            return true;
          })
          .map((s) => s.toJsonRecord())
          .toList();
      req.response
        ..statusCode = 200
        ..headers.contentType = ContentType.json
        ..write(jsonEncode(active));
      await req.response.close();
      return;
    }

    if (req.method == 'DELETE' && segments.length == 3 && subId != null) {
      final removed = shares.remove(subId);
      if (removed != null) {
        req.response.statusCode = 204;
      } else {
        req.response
          ..statusCode = 404
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'code': 'ShareLinkExpiredOrRevoked',
              'message': 'Share link not found',
            }),
          );
      }
      await req.response.close();
      return;
    }

    req.response.statusCode = 405;
    await req.response.close();
  }

  String _buildCommittedDatamap(String bucket, String key) {
    return 'autonomi://${jsonEncode({
      'chunks': ['8f9d2a7b4c1e6f03a5d8e2b9c4f1a0e7d6c5b4a39281706f5e4d3c2b1a09f8e7'],
      'bucket': bucket,
      'key': key,
    })}';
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
        if (obj.key == '.s3nomi-vault-canary.v3') {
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

  Future<void> _handleListBuckets(HttpRequest req) async {
    final sb = StringBuffer('<ListAllMyBucketsResult>');
    if (gatewayOwnerId != null && gatewayOwnerId!.isNotEmpty) {
      sb.write(
        '<Owner><ID>${xmlEscape(gatewayOwnerId!)}</ID>'
        '<DisplayName>${xmlEscape(gatewayOwnerId!)}</DisplayName></Owner>',
      );
    }
    sb.write('<Buckets>');
    final allNames = <String>{...buckets.keys, ...extraListedBuckets};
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
    req.response.write(sb.toString());
    await req.response.close();
  }

  Future<void> _handleManifest(HttpRequest req, String bucket) async {
    final overrideBody = manifestOverrides[bucket];
    if (overrideBody != null) {
      req.response.statusCode = 200;
      req.response.headers.contentType = ContentType.json;
      req.response.write(overrideBody);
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
        return <String, Object?>{
          'key': k,
          'size': 128,
          'etag': 'spooled-etag',
          'datamap': syncCommitTimeoutMode ? '' : 'mock-datamap/$bucket/$k',
          'datamap_json': syncCommitTimeoutMode
              ? null
              : <String, Object?>{
                  'chunks': <String>[k],
                },
          'batch_offset': (syncCommitTimeoutMode || wasStandalone) ? 0 : 64,
          'file_length': 1024,
          'standalone': wasStandalone,
          'created_at': '2026-10-11 00:00:00',
        };
      }).toList();
      req.response.statusCode = 200;
      req.response.headers.contentType = ContentType.json;
      req.response.write(jsonEncode(entries));
      await req.response.close();
      return;
    }

    final effectiveMap = bucketMap!;
    if (autoCommitSpooledOnManifest) {
      for (final entry in effectiveMap.entries.toList()) {
        final existing = entry.value;
        if (existing.dataMap.isEmpty || existing.dataMap == 'spooled') {
          effectiveMap[entry.key] = existing.copyWith(
            dataMap: _buildCommittedDatamap(bucket, existing.key),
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
        'batch_offset': o.batchOffset,
        'file_length': o.fileLength,
        'standalone': o.standalone && o.batchOffset == 0,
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

    req.response.statusCode = 200;
    req.response.headers.set('x-s3nomi-has-more', hasMore ? 'true' : 'false');
    if (hasMore) {
      req.response.headers.set('x-s3nomi-next-cursor', 'sn1:$endOffset');
    }
    if (wantNdjson) {
      req.response.headers.contentType = ContentType('application', 'x-ndjson');
      req.response.headers.set('x-s3nomi-stream', 'ndjson');
      final sb = StringBuffer();
      for (final item in pageList) {
        sb.writeln(jsonEncode(item));
      }
      if (manifestNdjsonStreamError != null) {
        sb.writeln(jsonEncode(manifestNdjsonStreamError));
      }
      req.response.write(sb.toString());
    } else {
      req.response.headers.contentType = ContentType.json;
      req.response.write(jsonEncode(pageList));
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

  Future<void> _handleListObjectsV2(HttpRequest req, String bucket) async {
    final bucketMap = buckets[bucket];
    final timeoutSpooled = spooledSyncKeysByBucket[bucket];
    if (bucketMap == null &&
        (timeoutSpooled == null || timeoutSpooled.isEmpty)) {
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
    ];

    int startIndex = 0;
    final token = req.uri.queryParameters['continuation-token'];
    if (token != null && token.startsWith('tok-offset-')) {
      startIndex = int.tryParse(token.substring('tok-offset-'.length)) ?? 0;
    }
    final maxPerPage = listPageSize ?? matching.length;
    final endIndex = (startIndex + maxPerPage).clamp(0, matching.length);
    final isTruncated = endIndex < matching.length;

    final sb = StringBuffer('<ListBucketResult>');
    sb.write('<Name>${xmlEscape(bucket)}</Name>');
    sb.write('<IsTruncated>$isTruncated</IsTruncated>');
    if (isTruncated) {
      sb.write(
        '<NextContinuationToken>tok-offset-$endIndex</NextContinuationToken>',
      );
    }
    for (int i = startIndex; i < endIndex; i++) {
      final o = matching[i];
      sb.write(
        '<Contents>'
        '<Key>${xmlEscape(o.key)}</Key>'
        '<Size>${o.size}</Size>'
        '<ETag>"${o.etag}"</ETag>'
        '</Contents>',
      );
    }
    sb.write('</ListBucketResult>');
    req.response.statusCode = 200;
    req.response.headers.contentType = ContentType('application', 'xml');
    req.response.write(sb.toString());
    await req.response.close();
  }

  Future<void> _handlePutObject(
    HttpRequest req,
    String bucket,
    String key,
    Uint8List bodyBytes,
  ) async {
    if (putDelayMs > 0) {
      await Future<void>.delayed(Duration(milliseconds: putDelayMs));
    }
    final isVaultCanary = key == '.s3nomi-vault-canary.v3';
    final isStandalone =
        !isVaultCanary &&
        !key.endsWith('/') &&
        _isStandaloneCommitRequested(req);
    if (syncCommitTimeoutMode && !isVaultCanary) {
      if (isStandalone || _isSyncCommitRequested(req)) {
        spooledSyncKeysByBucket.putIfAbsent(bucket, () => <String>{}).add(key);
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
      final dataMap = 'autonomi://mock-datamap/$bucket/$_reqCounter';
      final stored = S3MockStoredObject(
        key: key,
        bytes: bodyBytes,
        size: bodyBytes.length,
        dataMap: dataMap,
        batchOffset: 0,
        fileLength: 1024,
        standalone: isStandalone,
        etagOverride: 'mock-etag-hash-$_reqCounter',
      );
      buckets.putIfAbsent(bucket, () => <String, S3MockStoredObject>{})[key] =
          stored;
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

    final isSync = isStandalone || _isSyncCommitRequested(req);
    final dataMap = isSync ? _buildCommittedDatamap(bucket, key) : 'spooled';
    final stored = S3MockStoredObject(
      key: key,
      bytes: bodyBytes,
      size: bodyBytes.length,
      dataMap: dataMap,
      batchOffset: isStandalone ? 0 : defaultPutBatchOffset,
      fileLength: bodyBytes.length,
      standalone: isStandalone,
    );
    buckets.putIfAbsent(bucket, () => <String, S3MockStoredObject>{})[key] =
        stored;
    req.response.statusCode = 200;
    req.response.headers.set('etag', '"${stored.etag}"');
    if (isSync) {
      req.response.headers.set('x-amz-meta-datamap', dataMap);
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
    await req.response.close();
  }

  Future<void> _handleHeadObject(
    HttpRequest req,
    String bucket,
    String key,
  ) async {
    final spooledTimeout = spooledSyncKeysByBucket[bucket];
    if (spooledTimeout != null && spooledTimeout.contains(key)) {
      final wasStandalone =
          spooledStandaloneKeysByBucket[bucket]?.contains(key) ?? false;
      req.response.statusCode = 200;
      req.response.headers.set('etag', '"mock-etag-head-$_reqCounter"');
      req.response.headers.set(
        'x-amz-meta-standalone',
        wasStandalone ? 'true' : 'false',
      );
      if (!syncCommitTimeoutMode) {
        req.response.headers
          ..set('x-amz-meta-datamap', 'autonomi://mock-datamap${req.uri.path}')
          ..set('x-amz-meta-batch-offset', wasStandalone ? '0' : '64')
          ..set('x-amz-meta-file-length', '1024');
      }
      await req.response.close();
      return;
    }

    final obj = buckets[bucket]?[key];
    if (obj == null) {
      req.response.statusCode = 404;
      await req.response.close();
      return;
    }
    req.response.statusCode = 200;
    req.response.headers.set('etag', '"${obj.etag}"');
    req.response.headers.set('accept-ranges', 'bytes');
    if (obj.dataMap.isNotEmpty && obj.dataMap != 'spooled') {
      req.response.headers.set('x-amz-meta-datamap', obj.dataMap);
    }
    req.response.headers.set('x-amz-meta-batch-offset', '${obj.batchOffset}');
    req.response.headers.set('x-amz-meta-file-length', '${obj.fileLength}');
    req.response.headers.set(
      'x-amz-meta-standalone',
      (obj.standalone && obj.batchOffset == 0) ? 'true' : 'false',
    );
    await req.response.close();
  }

  Future<void> _handleGetObject(
    HttpRequest req,
    String bucket,
    String key,
    S3MockFaultRule? truncationFault,
  ) async {
    final obj = buckets[bucket]?[key];
    if (obj == null) {
      req.response.statusCode = 404;
      req.response.headers.contentType = ContentType('application', 'xml');
      req.response.write('<Error><Code>NoSuchKey</Code></Error>');
      await req.response.close();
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
    if (ifMatch != null && ifMatch.isNotEmpty && ifMatch != objEtag) {
      req.response.statusCode = 412;
      await req.response.close();
      return;
    }

    req.response.headers.set('etag', '"$objEtag"');
    req.response.headers.set('accept-ranges', 'bytes');
    if (obj.dataMap.isNotEmpty && obj.dataMap != 'spooled') {
      req.response.headers.set('x-amz-meta-datamap', obj.dataMap);
    }
    req.response.headers.set('x-amz-meta-batch-offset', '${obj.batchOffset}');
    req.response.headers.set('x-amz-meta-file-length', '${obj.fileLength}');
    req.response.headers.set(
      'x-amz-meta-standalone',
      (obj.standalone && obj.batchOffset == 0) ? 'true' : 'false',
    );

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
        final start = int.tryParse(spec.substring(0, dash)) ?? 0;
        final endRaw = int.tryParse(spec.substring(dash + 1));
        if (payloadBytes.isEmpty || start >= payloadBytes.length) {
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

    req.response.statusCode = 200;
    req.response.contentLength = payloadBytes.length;
    req.response.add(payloadBytes);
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
