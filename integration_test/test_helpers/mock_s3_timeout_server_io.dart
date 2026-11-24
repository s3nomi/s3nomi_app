import 'dart:async' show unawaited;
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

class MockS3TimeoutServer {
  static final List<Directory> _ephemeralTempRoots = <Directory>[];

  final SendPort commandPort;
  final int port;
  final Isolate isolate;

  MockS3TimeoutServer({
    required this.commandPort,
    required this.port,
    required this.isolate,
  });

  String get endpoint => 'http://127.0.0.1:$port';

  static Future<MockS3TimeoutServer> start() async {
    final initPort = ReceivePort();
    final isolate = await Isolate.spawn(_runServerIsolate, initPort.sendPort);
    final initData = await initPort.first as List;
    final port = initData[0] as int;
    final cmdPort = initData[1] as SendPort;
    return MockS3TimeoutServer(
      commandPort: cmdPort,
      port: port,
      isolate: isolate,
    );
  }

  void setMode({required bool timeout}) {
    commandPort.send(timeout ? 'mode_timeout' : 'mode_success');
  }

  Future<void> stop() async {
    commandPort.send('stop');
    isolate.kill(priority: Isolate.immediate);
    while (_ephemeralTempRoots.isNotEmpty) {
      final root = _ephemeralTempRoots.removeLast();
      try {
        if (root.existsSync()) {
          root.deleteSync(recursive: true);
        }
      } catch (_) {}
    }
  }

  static String prepareNoStdHttpDir() {
    final envDir = Platform.environment['NO_STD_HTTP_DIR'];
    if (envDir != null && envDir.isNotEmpty) {
      final candidate = Directory(envDir);
      if (candidate.existsSync()) {
        return candidate.path;
      }
    }
    final tempRoot = Directory.systemTemp.createTempSync('s3nomi_no_std_http_');
    _ephemeralTempRoots.add(tempRoot);
    final dir = Directory('${tempRoot.path}/no-std-http')
      ..createSync(recursive: true);
    File('${dir.path}/Cargo.toml')
        .writeAsStringSync('[package]\nname = "no-std-http"\nversion = "0.1.0"\n');
    File('${dir.path}/Cargo.lock').writeAsStringSync('# Lockfile\n');
    final srcDir = Directory('${dir.path}/src')..createSync(recursive: true);
    File('${srcDir.path}/lib.rs').writeAsStringSync('//! no-std-http core\n');
    return dir.path;
  }
}

void _runServerIsolate(SendPort sendPort) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final cmdPort = ReceivePort();
  sendPort.send([server.port, cmdPort.sendPort]);

  bool returnTimeout = true;
  int reqCount = 0;
  final spooledSyncKeys = <String>{};
  final storedObjects = <String, Uint8List>{};

  cmdPort.listen((msg) {
    if (msg == 'stop') {
      unawaited(server.close(force: true));
    } else if (msg == 'mode_timeout') {
      returnTimeout = true;
      spooledSyncKeys.clear();
    } else if (msg == 'mode_success') {
      returnTimeout = false;
    }
  });

  await for (final request in server) {
    final method = request.method;
    final path = request.uri.path;
    final bodyBuilder = BytesBuilder(copy: false);
    await for (final chunk in request) {
      bodyBuilder.add(chunk);
    }
    final bodyBytes = bodyBuilder.takeBytes();
    reqCount++;

    if (path == '/metrics') {
      request.response
        ..statusCode = HttpStatus.ok
        ..headers.contentType = ContentType.text
        ..write(
          's3nomi_spool_max_bytes 53687091200\n'
          's3nomi_spool_used_bytes 1048576\n'
          's3nomi_pending_uploads ${spooledSyncKeys.length}\n'
          's3nomi_tenant_used_bytes{tenant_id="driver-tenant"} 1048576\n'
          's3nomi_tenant_quota_bytes{tenant_id="driver-tenant"} 53687091200\n'
          's3nomi_tenant_monthly_used_bytes{tenant_id="driver-tenant"} 1048576\n'
          's3nomi_tenant_monthly_quota_bytes{tenant_id="driver-tenant"} 107374182400\n',
        );
      await request.response.close();
      continue;
    }

    if (method == 'GET' && (path == '/' || path == '')) {
      request.response
        ..statusCode = HttpStatus.ok
        ..headers.contentType = ContentType('application', 'xml')
        ..write('''<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <Buckets>
    <Bucket>
      <Name>driver-bucket</Name>
      <CreationDate>2026-10-11T00:00:00.000Z</CreationDate>
    </Bucket>
  </Buckets>
</ListAllMyBucketsResult>''');
      await request.response.close();
      continue;
    }

    if (method == 'GET' && path == '/_s3nomi/manifest/driver-bucket') {
      final entries = spooledSyncKeys
          .map(
            (k) => {
              'key': k,
              'size': 128,
              'etag': 'spooled-etag',
              'datamap': returnTimeout ? '' : 'mock-datamap/driver-bucket/$k',
              'datamap_json': returnTimeout ? null : {'chunks': [k]},
              'batch_offset': returnTimeout ? 0 : 64,
              'file_length': 1024,
              'created_at': '2026-10-11 00:00:00',
            },
          )
          .toList();
      request.response
        ..statusCode = HttpStatus.ok
        ..headers.contentType = ContentType.json
        ..write(jsonEncode(entries));
      await request.response.close();
      continue;
    }

    if (method == 'GET' && (path == '/driver-bucket' || path == '/driver-bucket/')) {
      final allKeys = <String>{...storedObjects.keys, ...spooledSyncKeys};
      final contentsXml = allKeys
          .map(
            (k) =>
                '  <Contents><Key>${_xmlEscape(k)}</Key><Size>${storedObjects[k]?.length ?? 128}</Size><ETag>"spooled-etag"</ETag></Contents>',
          )
          .join('\n');
      request.response
        ..statusCode = HttpStatus.ok
        ..headers.contentType = ContentType('application', 'xml')
        ..write('''<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <Name>driver-bucket</Name>
  <Prefix></Prefix>
  <KeyCount>${allKeys.length}</KeyCount>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>false</IsTruncated>
$contentsXml
</ListBucketResult>''');
      await request.response.close();
      continue;
    }

    if (method == 'GET' && path.startsWith('/driver-bucket/')) {
      final objKey = Uri.decodeComponent(path.substring('/driver-bucket/'.length));
      final bytes = storedObjects[objKey];
      if (bytes == null) {
        request.response
          ..statusCode = HttpStatus.notFound
          ..headers.contentType = ContentType('application', 'xml')
          ..write('<Error><Code>NoSuchKey</Code></Error>');
      } else {
        request.response
          ..statusCode = HttpStatus.ok
          ..contentLength = bytes.length
          ..add(bytes);
      }
      await request.response.close();
      continue;
    }

    if (method == 'PUT') {
      final isSyncHeader = request.headers.value('x-s3nomi-sync') == 'true';
      final key = path.startsWith('/driver-bucket/')
          ? Uri.decodeComponent(path.substring('/driver-bucket/'.length))
          : '';
      final isVaultCanary = key == '.s3nomi-vault-canary.v3';
      if (isVaultCanary || (!returnTimeout && key.isNotEmpty)) {
        storedObjects[key] = bodyBytes;
      }
      if (returnTimeout && !isVaultCanary) {
        if (isSyncHeader && key.isNotEmpty) {
          spooledSyncKeys.add(key);
        }
        request.response
          ..statusCode = HttpStatus.badRequest
          ..headers.contentType = ContentType('application', 'xml')
          ..headers.add('x-amz-request-id', 'tx-autonomi-timeout-$reqCount')
          ..headers.set(HttpHeaders.connectionHeader, 'close')
          ..write('''<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>RequestTimeout</Code>
  <Message>Upload spooled but timed out waiting for decentralized Autonomi commit</Message>
  <Resource>${_xmlEscape(path)}</Resource>
  <RequestId>tx-autonomi-timeout-$reqCount</RequestId>
</Error>''');
        await request.response.close();
      } else {
        request.response
          ..statusCode = HttpStatus.ok
          ..headers.add('etag', '"mock-etag-hash-$reqCount"')
          ..headers.add('x-amz-meta-datamap', 'autonomi://mock-datamap/driver-bucket/$reqCount')
          ..headers.add('x-amz-meta-batch-offset', '0')
          ..headers.add('x-amz-meta-file-length', '1024')
          ..headers.set(HttpHeaders.connectionHeader, 'close');
        await request.response.close();
      }
      continue;
    }

    if (method == 'HEAD') {
      request.response
        ..statusCode = HttpStatus.ok
        ..headers.add('etag', '"mock-etag-head-$reqCount"');
      if (!returnTimeout) {
        request.response
          ..headers.add('x-amz-meta-datamap', 'autonomi://mock-datamap$path')
          ..headers.add('x-amz-meta-batch-offset', '64')
          ..headers.add('x-amz-meta-file-length', '1024');
      }
      await request.response.close();
      continue;
    }

    request.response
      ..statusCode = HttpStatus.ok
      ..write('OK');
    await request.response.close();
  }
}

String _xmlEscape(String input) {
  return input
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&apos;');
}

