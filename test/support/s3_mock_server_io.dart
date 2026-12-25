import 'dart:async' show unawaited;
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';

import 's3_mock_engine.dart';
export 's3_mock_models.dart';

class _MockServerInit {
  final SendPort replyPort;
  final Uint8List defaultEnvelopeBytes;
  final String? bindHost;
  final List<String> initialPersistentBuckets;
  final bool verifySigV4;
  final bool autoCommitSpooledOnManifest;
  final bool syncCommitTimeoutMode;
  final bool timeoutPresetServer;
  final bool enforceZeroKnowledgeInspection;
  final bool sharesEligible;

  const _MockServerInit({
    required this.replyPort,
    required this.defaultEnvelopeBytes,
    this.bindHost,
    this.initialPersistentBuckets = const <String>[],
    this.verifySigV4 = true,
    this.autoCommitSpooledOnManifest = false,
    this.syncCommitTimeoutMode = false,
    this.timeoutPresetServer = false,
    this.enforceZeroKnowledgeInspection = false,
    this.sharesEligible = false,
  });
}

Future<void> _mockS3ServerIsolate(_MockServerInit init) async {
  final engine = S3MockEngine(
    defaultEnvelopeBytes: init.defaultEnvelopeBytes,
    initialPersistentBuckets: init.initialPersistentBuckets.toSet(),
    verifySigV4: init.verifySigV4,
    autoCommitSpooledOnManifest: init.autoCommitSpooledOnManifest,
    syncCommitTimeoutMode: init.syncCommitTimeoutMode,
    timeoutPresetServer: init.timeoutPresetServer,
    enforceZeroKnowledgeInspection: init.enforceZeroKnowledgeInspection,
    sharesEligible: init.sharesEligible,
  );
  final address = init.bindHost != null
      ? InternetAddress(init.bindHost!)
      : InternetAddress.loopbackIPv4;
  final mockHttp = await S3MockHttpServer.bind(
    address: address,
    port: 0,
    engine: engine,
    enableHttpControlEndpoint: true,
  );
  final commandPort = ReceivePort();

  commandPort.listen((msg) {
    if (msg is Map && '${msg['cmd'] ?? ''}' == 'stop') {
      commandPort.close();
      unawaited(mockHttp.close());
    }
  });

  init.replyPort.send([
    mockHttp.address.address,
    mockHttp.port,
    commandPort.sendPort,
  ]);
}

/// Isolate-backed s3nomi mock gateway powered by [S3MockEngine].
/// Runs in its own Dart Isolate outside `FakeAsync`, and executes all control
/// commands synchronously over a loopback `RawSynchronousSocket` to
/// `/__test_control/<action>` so mutations strictly happen-before subsequent
/// Rust worker-thread HTTP calls without deadlocking `testWidgets`.
class MockS3Server {
  final String host;
  final int port;
  final SendPort _commandPort;
  final Isolate _isolate;
  final String defaultPassphrase;
  int _bucketCounter = 0;
  bool _stopped = false;

  MockS3Server._({
    required this.host,
    required this.port,
    required this._commandPort,
    required this._isolate,
    required this.defaultPassphrase,
  });

  String get endpoint => 'http://$host:$port';

  static Future<MockS3Server> start({
    String defaultPassphrase = 'TestVaultPassphrase!2026',
    InternetAddress? bindAddress,
    Set<String> initialPersistentBuckets = const <String>{},
    bool verifySigV4 = true,
    bool autoCommitSpooledOnManifest = false,
    bool syncCommitTimeoutMode = false,
    bool timeoutPresetServer = false,
    bool enforceZeroKnowledgeInspection = false,
    bool sharesEligible = false,
  }) async {
    Uint8List defaultEnvelopeBytes = Uint8List(0);
    if (defaultPassphrase.isNotEmpty) {
      final defaultPayload = S3NomiPayload(
        data: Uint8List.fromList(utf8.encode('Mock decrypted s3nomi object')),
      );
      try {
        await defaultPayload.encryptEnvelope(
          passphrase: defaultPassphrase,
          tenantId: 'test-tenant',
        );
        defaultEnvelopeBytes = defaultPayload.intoBytes();
      } finally {
        defaultPayload.dispose();
      }
    }

    final receivePort = ReceivePort();
    final isolate = await Isolate.spawn(
      _mockS3ServerIsolate,
      _MockServerInit(
        replyPort: receivePort.sendPort,
        defaultEnvelopeBytes: defaultEnvelopeBytes,
        bindHost: bindAddress?.address,
        initialPersistentBuckets: initialPersistentBuckets.toList(),
        verifySigV4: verifySigV4,
        autoCommitSpooledOnManifest: autoCommitSpooledOnManifest,
        syncCommitTimeoutMode: syncCommitTimeoutMode,
        timeoutPresetServer: timeoutPresetServer,
        enforceZeroKnowledgeInspection: enforceZeroKnowledgeInspection,
        sharesEligible: sharesEligible,
      ),
    );
    final first = await receivePort.first as List;
    receivePort.close();
    return MockS3Server._(
      host: first[0] as String,
      port: first[1] as int,
      commandPort: first[2] as SendPort,
      isolate: isolate,
      defaultPassphrase: defaultPassphrase,
    );
  }

  Map<String, Object?>? _sendControlSync(
    String action, [
    Map<String, Object?> payload = const <String, Object?>{},
  ]) {
    if (_stopped) return null;
    final bodyBytes = utf8.encode(jsonEncode(payload));
    final headerBytes = ascii.encode(
      'POST /__test_control/$action HTTP/1.1\r\n'
      'Host: $host:$port\r\n'
      'Content-Type: application/json\r\n'
      'Content-Length: ${bodyBytes.length}\r\n'
      'Connection: close\r\n'
      '\r\n',
    );
    final RawSynchronousSocket sock;
    try {
      sock = RawSynchronousSocket.connectSync(host, port);
    } catch (_) {
      return null;
    }
    try {
      sock.writeFromSync(headerBytes);
      if (bodyBytes.isNotEmpty) {
        sock.writeFromSync(bodyBytes);
      }
      final respBuilder = BytesBuilder(copy: false);
      while (true) {
        final chunk = sock.readSync(65536);
        if (chunk == null || chunk.isEmpty) break;
        respBuilder.add(chunk);
      }
      final respBytes = respBuilder.takeBytes();
      int bodyStart = -1;
      for (int i = 0; i + 3 < respBytes.length; i++) {
        if (respBytes[i] == 13 &&
            respBytes[i + 1] == 10 &&
            respBytes[i + 2] == 13 &&
            respBytes[i + 3] == 10) {
          bodyStart = i + 4;
          break;
        }
      }
      if (bodyStart < 0 || bodyStart >= respBytes.length) {
        return null;
      }
      final decoded = jsonDecode(utf8.decode(respBytes.sublist(bodyStart)));
      if (decoded is Map<String, Object?>) return decoded;
      if (decoded is Map) {
        return decoded.map((k, v) => MapEntry('$k', v));
      }
      return null;
    } catch (_) {
      return null;
    } finally {
      try {
        sock.closeSync();
      } catch (_) {}
    }
  }

  void registerKey(String accessKey, String secretKey, {String? tenant}) {
    _sendControlSync('register_key', <String, Object?>{
      'accessKey': accessKey,
      'secretKey': secretKey,
      if (tenant != null && tenant.isNotEmpty) 'tenant': tenant,
    });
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
      registerKey(accessKey, secretKey, tenant: tenant);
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

  /// Adds [item] to [session] and seeds the same object key in the mock server
  /// so gateway object syncs (`ListObjectsV2`) preserve it.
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
    Uint8List? seededBytes = rawCiphertextBytes;
    if (seededBytes == null && !item.key.endsWith('/')) {
      try {
        if (session.hasVaultKey()) {
          final p = S3NomiPayload(
            data: Uint8List.fromList(
              utf8.encode('Mock decrypted s3nomi object'),
            ),
          );
          try {
            session.encryptPayloadEnvelope(payload: p);
            seededBytes = p.intoBytes();
          } finally {
            p.dispose();
          }
        }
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
    _sendControlSync('seed', <String, Object?>{
      'bucket': targetBucket,
      'key': wireKey,
      'size': item.sizeBytes.toInt(),
      'dataMap': item.dataMap,
      'batchOffset': item.batchOffset.toInt(),
      'fileLength': item.fileLength.toInt(),
      'standalone': item.isStandalone,
      'bytesBase64': seededBytes != null ? base64Encode(seededBytes) : '',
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
    _sendControlSync('seed', <String, Object?>{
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
    _sendControlSync('update_object_metadata', <String, Object?>{
      'bucket': bucket,
      'key': key,
      'dataMap': dataMap,
      'batchOffset': batchOffset,
      'fileLength': fileLength,
      'standalone': standalone,
      'etagOverride': etagOverride,
    });
  }

  Future<Uint8List?> getStoredObjectBytes(String bucket, String key) async {
    final res = _sendControlSync('get_stored_object', <String, Object?>{
      'bucket': bucket,
      'key': key,
      'encodeBase64': true,
    });
    if (res == null || res['exists'] != true) return null;
    final b64 = res['bytesBase64'] as String?;
    if (b64 == null) return null;
    return Uint8List.fromList(base64Decode(b64));
  }

  void setPutDelayMs(int delayMs) {
    _sendControlSync('set_put_delay', <String, Object?>{'delayMs': delayMs});
  }

  void setDefaultPutBatchOffset(int batchOffset) {
    _sendControlSync('set_default_put_batch_offset', <String, Object?>{
      'batchOffset': batchOffset,
    });
  }

  void setListPageSize(int? pageSize) {
    _sendControlSync('set_list_page_size', <String, Object?>{
      'pageSize': pageSize,
    });
  }

  void setManifestPageSize(int? pageSize) {
    _sendControlSync('set_manifest_page_size', <String, Object?>{
      'pageSize': pageSize,
    });
  }

  void setManifestNdjsonStreamError(Map<String, Object?>? errorRecord) {
    _sendControlSync('set_manifest_ndjson_error', <String, Object?>{
      'error': errorRecord,
    });
  }

  void setGatewayTenantIdentity({
    String? tenantHeader,
    String? ownerId,
    Map<String, String> quotaHeaders = const <String, String>{},
  }) {
    _sendControlSync('set_gateway_tenant', <String, Object?>{
      'tenantHeader': tenantHeader,
      'ownerId': ownerId,
      'quotaHeaders': quotaHeaders,
    });
  }

  void setMetricsAuth({
    String? activeToken,
    Iterable<String> forbiddenTokens = const <String>[],
    String? metricsBodyOverride,
  }) {
    _sendControlSync('set_metrics_auth', <String, Object?>{
      'activeToken': activeToken,
      'forbiddenTokens': forbiddenTokens.toList(),
      'metricsBodyOverride': metricsBodyOverride,
    });
  }

  void setExtraListedBuckets(Iterable<String> buckets) {
    _sendControlSync('set_extra_listed_buckets', <String, Object?>{
      'buckets': buckets.toList(),
    });
  }

  void setPersistentBuckets(Iterable<String> buckets) {
    _sendControlSync('set_persistent_buckets', <String, Object?>{
      'buckets': buckets.toList(),
    });
  }

  void setManifestOverride(String bucket, String? jsonBody) {
    _sendControlSync('set_manifest_override', <String, Object?>{
      'bucket': bucket,
      'jsonBody': jsonBody,
    });
  }

  void addFaultRule(S3MockFaultRule rule) {
    _sendControlSync('add_fault_rule', rule.toJson());
  }

  void clearFaultRules() {
    _sendControlSync('clear_fault_rules');
  }

  Future<List<S3MockRecordedRequest>> getRecordedRequests() async {
    final res = _sendControlSync('get_recorded_requests');
    final list = res?['requests'];
    if (list is! List) return const <S3MockRecordedRequest>[];
    return list
        .whereType<Map>()
        .map((m) => S3MockRecordedRequest.fromJson(m))
        .toList();
  }

  void clearRecordedRequests() {
    _sendControlSync('clear_recorded_requests');
  }

  void seedMultipartUpload({
    required String bucket,
    required String key,
    required String uploadId,
    String? initiatedIso8601,
  }) {
    _sendControlSync('seed_multipart_upload', <String, Object?>{
      'bucket': bucket,
      'key': key,
      'uploadId': uploadId,
      'initiatedIso8601': initiatedIso8601,
    });
  }

  Future<List<Map<String, Object?>>> getActiveMultipartUploads({
    String? bucket,
  }) async {
    final res = _sendControlSync(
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
    _sendControlSync('set_timeout_mode', <String, Object?>{'timeout': timeout});
  }

  void setSharesEligible({required bool eligible}) {
    _sendControlSync('set_shares_eligible', <String, Object?>{
      'eligible': eligible,
    });
  }

  void reset() {
    _sendControlSync('reset');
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
    if (_stopped) return;
    _stopped = true;
    _commandPort.send(const <String, Object?>{'cmd': 'stop'});
    _isolate.kill(priority: Isolate.immediate);
  }
}
