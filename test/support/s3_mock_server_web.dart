import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';

import 's3_mock_models.dart';
import 'web_test_control_client.dart';
export 's3_mock_models.dart';

class MockS3Server {
  final int port;
  final String defaultPassphrase;
  int _bucketCounter = 0;
  final Map<String, String> _cachedEnvelopesByPassphrase = <String, String>{};

  MockS3Server._({required this.port, required this.defaultPassphrase});

  String get host => '127.0.0.1';
  String get endpoint => 'http://127.0.0.1:$port';

  static Future<MockS3Server> start({
    String defaultPassphrase = 'TestVaultPassphrase!2026',
    Object? bindAddress,
    Set<String> initialPersistentBuckets = const <String>{},
    bool verifySigV4 = true,
    bool autoCommitSpooledOnManifest = false,
    bool syncCommitTimeoutMode = false,
    bool timeoutPresetServer = false,
  }) async {
    final port = (syncCommitTimeoutMode || timeoutPresetServer) ? 39200 : 39100;
    await WebTestControlClient.waitForPortReady(port);
    WebTestControlClient.sendPortCommand(
      port,
      'configure_engine',
      <String, Object?>{
        'initialPersistentBuckets': initialPersistentBuckets.toList(),
        'verifySigV4': verifySigV4,
        'autoCommitSpooledOnManifest': autoCommitSpooledOnManifest,
        'syncCommitTimeoutMode': syncCommitTimeoutMode,
        'timeoutPresetServer': timeoutPresetServer,
      },
    );
    return MockS3Server._(port: port, defaultPassphrase: defaultPassphrase);
  }

  void registerKey(String accessKey, String secretKey) {
    WebTestControlClient.sendPortCommand(
      port,
      'register_key',
      <String, Object?>{'accessKey': accessKey, 'secretKey': secretKey},
    );
  }

  ConnectionConfig config({
    String? bucket,
    String tenant = 'test-tenant',
    String accessKey = 'AKIA_MOCK_TEST',
    String secretKey = 'SECRET_MOCK_TEST_KEY',
    String? passphrase,
    bool reset = true,
  }) {
    if (reset) {
      this.reset();
    }
    if (!accessKey.contains('INVALID') &&
        !accessKey.contains('REVOKED') &&
        !secretKey.toLowerCase().startsWith('wrong')) {
      registerKey(accessKey, secretKey);
    }
    final resolvedBucket = bucket ?? 'test-bucket-${++_bucketCounter}';
    return ConnectionConfig(
      endpoint: endpoint,
      tenant: tenant,
      bucket: resolvedBucket,
      accessKey: accessKey,
      secretKey: secretKey,
      passphrase: passphrase ?? defaultPassphrase,
    );
  }

  String _envelopeBase64ForSession(S3NomiSession session) {
    final cfg = session.getConfig();
    final effectivePassphrase = cfg.passphrase.isNotEmpty
        ? cfg.passphrase
        : defaultPassphrase;
    final effectiveTenant = cfg.tenant.trim().isNotEmpty
        ? cfg.tenant.trim()
        : 'test-tenant';
    final cacheKey = '$effectiveTenant::$effectivePassphrase';
    final existing = _cachedEnvelopesByPassphrase[cacheKey];
    if (existing != null &&
        session.hasVaultKey() &&
        cfg.passphrase.isNotEmpty) {
      return existing;
    }
    final payload = S3NomiPayload(
      data: Uint8List.fromList(utf8.encode('Mock decrypted S3nomi object')),
    );
    try {
      if (session.hasVaultKey()) {
        session.encryptPayloadEnvelope(payload: payload);
      } else {
        final fallbackSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: endpoint,
            tenant: effectiveTenant,
            bucket: 'seed-bucket',
            accessKey: 'ak',
            secretKey: 'sk',
            passphrase: effectivePassphrase,
          ),
        );
        try {
          fallbackSession.encryptPayloadEnvelope(payload: payload);
        } finally {
          fallbackSession.dispose();
        }
      }
      final encoded = base64Encode(payload.intoBytes());
      if (cfg.passphrase.isNotEmpty) {
        _cachedEnvelopesByPassphrase[cacheKey] = encoded;
      }
      return encoded;
    } finally {
      payload.dispose();
    }
  }

  void seedObject(
    S3NomiSession session,
    ObjectMetadata item, {
    String? bucket,
    bool addToSession = true,
    Uint8List? rawCiphertextBytes,
  }) {
    if (addToSession) {
      session.addObject(item: item, bucket: bucket);
    }
    final targetBucket = bucket ?? session.currentBucket();
    String bytesBase64 = '';
    if (rawCiphertextBytes != null) {
      bytesBase64 = base64Encode(rawCiphertextBytes);
    } else if (!item.key.endsWith('/')) {
      try {
        bytesBase64 = _envelopeBase64ForSession(session);
      } catch (_) {}
    }
    var wireKey = item.key;
    if (session.hasVaultKey() &&
        session.getObjectPathEncryptionMode() ==
            ObjectPathEncryptionMode.encryptedSiv) {
      try {
        if (!session.hasCachedVaultKey()) {
          session.deriveVaultKey();
        }
        wireKey = session.encodeWireObjectKey(
          key: item.key,
          bucket: targetBucket,
        );
      } catch (_) {}
    }
    WebTestControlClient.sendPortCommand(port, 'seed', <String, Object?>{
      'bucket': targetBucket,
      'key': wireKey,
      'size': item.sizeBytes.toInt(),
      'dataMap': item.dataMap,
      'batchOffset': item.batchOffset.toInt(),
      'fileLength': item.fileLength.toInt(),
      'standalone': item.isStandalone,
      'bytesBase64': bytesBase64,
    });
  }

  void seedRawObject({
    required String bucket,
    required String key,
    required int size,
    String dataMap = 'spooled',
    int batchOffset = 0,
    int? fileLength,
    bool standalone = false,
    String? etagOverride,
    Uint8List? bytes,
  }) {
    WebTestControlClient.sendPortCommand(port, 'seed', <String, Object?>{
      'bucket': bucket,
      'key': key,
      'size': size,
      'dataMap': dataMap,
      'batchOffset': batchOffset,
      'fileLength': fileLength,
      'standalone': standalone,
      'etagOverride': etagOverride,
      'bytesBase64': bytes != null ? base64Encode(bytes) : '',
    });
  }

  void updateObjectMetadata({
    required String bucket,
    required String key,
    String? dataMap,
    int? batchOffset,
    int? fileLength,
    bool? standalone,
    String? etagOverride,
  }) {
    WebTestControlClient.sendPortCommand(
      port,
      'update_object_metadata',
      <String, Object?>{
        'bucket': bucket,
        'key': key,
        'dataMap': dataMap,
        'batchOffset': batchOffset,
        'fileLength': fileLength,
        'standalone': standalone,
        'etagOverride': etagOverride,
      },
    );
  }

  Future<Uint8List?> getStoredObjectBytes(String bucket, String key) async {
    final res = WebTestControlClient.sendPortQuery(
      port,
      'get_stored_object',
      <String, Object?>{'bucket': bucket, 'key': key, 'encodeBase64': true},
    );
    if (res == null || res['exists'] != true) return null;
    final b64 = res['bytesBase64'] as String?;
    if (b64 == null) return null;
    return Uint8List.fromList(base64Decode(b64));
  }

  void setPutDelayMs(int delayMs) {
    WebTestControlClient.sendPortCommand(
      port,
      'set_put_delay',
      <String, Object?>{'delayMs': delayMs},
    );
  }

  void setDefaultPutBatchOffset(int batchOffset) {
    WebTestControlClient.sendPortCommand(
      port,
      'set_default_put_batch_offset',
      <String, Object?>{'batchOffset': batchOffset},
    );
  }

  void setListPageSize(int? pageSize) {
    WebTestControlClient.sendPortCommand(
      port,
      'set_list_page_size',
      <String, Object?>{'pageSize': pageSize},
    );
  }

  void setManifestPageSize(int? pageSize) {
    WebTestControlClient.sendPortCommand(
      port,
      'set_manifest_page_size',
      <String, Object?>{'pageSize': pageSize},
    );
  }

  void setManifestNdjsonStreamError(Map<String, Object?>? errorRecord) {
    WebTestControlClient.sendPortCommand(
      port,
      'set_manifest_ndjson_error',
      <String, Object?>{'error': errorRecord},
    );
  }

  void setGatewayTenantIdentity({
    String? tenantHeader,
    String? ownerId,
    Map<String, String> quotaHeaders = const <String, String>{},
  }) {
    WebTestControlClient.sendPortCommand(
      port,
      'set_gateway_tenant',
      <String, Object?>{
        'tenantHeader': tenantHeader,
        'ownerId': ownerId,
        'quotaHeaders': quotaHeaders,
      },
    );
  }

  void setMetricsAuth({
    String? activeToken,
    Iterable<String> forbiddenTokens = const <String>[],
    String? metricsBodyOverride,
  }) {
    WebTestControlClient.sendPortCommand(
      port,
      'set_metrics_auth',
      <String, Object?>{
        'activeToken': activeToken,
        'forbiddenTokens': forbiddenTokens.toList(),
        'metricsBodyOverride': metricsBodyOverride,
      },
    );
  }

  void setExtraListedBuckets(Iterable<String> buckets) {
    WebTestControlClient.sendPortCommand(
      port,
      'set_extra_listed_buckets',
      <String, Object?>{'buckets': buckets.toList()},
    );
  }

  void setPersistentBuckets(Iterable<String> buckets) {
    WebTestControlClient.sendPortCommand(
      port,
      'set_persistent_buckets',
      <String, Object?>{'buckets': buckets.toList()},
    );
  }

  void setManifestOverride(String bucket, String? jsonBody) {
    WebTestControlClient.sendPortCommand(
      port,
      'set_manifest_override',
      <String, Object?>{'bucket': bucket, 'jsonBody': jsonBody},
    );
  }

  void addFaultRule(S3MockFaultRule rule) {
    WebTestControlClient.sendPortCommand(port, 'add_fault_rule', rule.toJson());
  }

  void clearFaultRules() {
    WebTestControlClient.sendPortCommand(port, 'clear_fault_rules');
  }

  Future<List<S3MockRecordedRequest>> getRecordedRequests() async {
    final res = WebTestControlClient.sendPortQuery(
      port,
      'get_recorded_requests',
    );
    final list = res?['requests'];
    if (list is! List) return const <S3MockRecordedRequest>[];
    return list
        .whereType<Map>()
        .map((m) => S3MockRecordedRequest.fromJson(m))
        .toList();
  }

  void clearRecordedRequests() {
    WebTestControlClient.sendPortCommand(port, 'clear_recorded_requests');
  }

  void seedMultipartUpload({
    required String bucket,
    required String key,
    required String uploadId,
    String? initiatedIso8601,
  }) {
    WebTestControlClient.sendPortCommand(
      port,
      'seed_multipart_upload',
      <String, Object?>{
        'bucket': bucket,
        'key': key,
        'uploadId': uploadId,
        'initiatedIso8601': initiatedIso8601,
      },
    );
  }

  Future<List<Map<String, Object?>>> getActiveMultipartUploads({
    String? bucket,
  }) async {
    final res = WebTestControlClient.sendPortQuery(
      port,
      'get_active_multipart_uploads',
      <String, Object?>{'bucket': ?bucket},
    );
    final raw = res?['uploads'];
    if (raw is! List) return const <Map<String, Object?>>[];
    return raw
        .whereType<Map>()
        .map((m) => m.map((k, v) => MapEntry('$k', v)))
        .toList();
  }

  void setSyncCommitTimeoutMode({required bool timeout}) {
    WebTestControlClient.sendPortCommand(
      port,
      'set_timeout_mode',
      <String, Object?>{'timeout': timeout},
    );
  }

  void setSharesEligible({required bool eligible}) {
    WebTestControlClient.sendPortCommand(
      port,
      'set_shares_eligible',
      <String, Object?>{'eligible': eligible},
    );
  }

  void reset() {
    WebTestControlClient.sendPortCommand(port, 'reset');
    if (RustLib.instance.initialized) {
      try {
        S3NomiSession.restorePersistedVaultEpochStateJson(
          rawJson: jsonEncode(<String, Object?>{
            'v': 1,
            'client_instance_id': '',
            'clocks': const <Object>[],
            'clear_endpoint': endpoint,
          }),
        );
      } catch (_) {}
    }
  }

  Future<void> stop() async {
    if (port == 39200) {
      WebTestControlClient.sendPortCommand(
        port,
        'configure_engine',
        const <String, Object?>{
          'initialPersistentBuckets': <String>['driver-bucket'],
          'verifySigV4': false,
          'autoCommitSpooledOnManifest': false,
          'syncCommitTimeoutMode': true,
          'timeoutPresetServer': true,
        },
      );
    } else {
      WebTestControlClient.sendPortCommand(
        port,
        'configure_engine',
        const <String, Object?>{
          'initialPersistentBuckets': <String>[],
          'verifySigV4': true,
          'autoCommitSpooledOnManifest': false,
          'syncCommitTimeoutMode': false,
          'timeoutPresetServer': false,
        },
      );
    }
  }
}
