/// Canonical list of s3nomi response headers exposed via CORS (`Access-Control-Expose-Headers`).
/// Note: `x-s3nomi-datamap-encryption` is added in 5-way lockstep with gateway, reverse-proxy,
/// Rust transport, and Web E2E configs so repository CORS parity tests remain satisfied.
const List<String> kS3MockCorsExposedHeaders = <String>[
  'etag',
  'date',
  'retry-after',
  'content-range',
  'accept-ranges',
  'content-length',
  'x-amz-request-id',
  'x-amz-meta-datamap',
  'x-amz-meta-batch-offset',
  'x-amz-meta-file-length',
  'x-amz-meta-standalone',
  'x-amz-meta-s3n-bind',
  'x-s3nomi-tenant-id',
  'x-s3nomi-tenant-used-bytes',
  'x-s3nomi-tenant-quota-bytes',
  'x-s3nomi-tenant-monthly-used-bytes',
  'x-s3nomi-tenant-monthly-quota-bytes',
  'x-s3nomi-has-more',
  'x-s3nomi-next-cursor',
  'x-s3nomi-stream',
  'x-s3nomi-pending-notices',
  'x-s3nomi-deactivation-reason',
  'x-s3nomi-versioning-mode',
  'x-s3nomi-spooled',
  'x-s3nomi-share-expires-at-ms',
  'x-s3nomi-share-remaining-opens',
  'x-s3nomi-shares-eligible',
  'x-s3nomi-devnet',
];

/// Canonical list of request headers allowed in mock CORS preflight responses.
const List<String> kS3MockCorsAllowedHeaders = <String>[
  'authorization',
  'amz-sdk-invocation-id',
  'cache-control',
  'pragma',
  'x-amz-date',
  'x-amz-content-sha256',
  'x-amz-meta-x-amz-key',
  'x-amz-meta-x-amz-key-v2',
  'x-amz-meta-s3n-bind',
  'x-s3nomi-sync',
  'x-amz-meta-sync',
  'x-s3nomi-standalone',
  'x-amz-meta-standalone',
  'x-s3nomi-versioning-mode',
  'x-s3nomi-datamap-pubkey',
  'x-amz-copy-source',
  'x-amz-metadata-directive',
  'x-amz-copy-source-if-match',
  'range',
  'if-match',
  'if-none-match',
  'if-range',
  'content-type',
];

enum S3SigV4AuthStatus {
  valid,
  invalidAccessKeyId,
  signatureDoesNotMatch,
  requestTimeTooSkewed,
  accessDenied,
}

class S3SigV4VerifyResult {
  final S3SigV4AuthStatus status;
  final String? accessKey;
  final int? requestTimestampSeconds;
  final String? signatureHex;
  final String message;

  const S3SigV4VerifyResult({
    required this.status,
    this.accessKey,
    this.requestTimestampSeconds,
    this.signatureHex,
    this.message = '',
  });
}

class S3MockRecordedRequest {
  final String method;
  final String path;
  final String rawPath;
  final String query;
  final Map<String, String> headers;
  final int bodyLength;

  const S3MockRecordedRequest({
    required this.method,
    required this.path,
    required this.rawPath,
    required this.query,
    required this.headers,
    required this.bodyLength,
  });

  String get pathWithQuery => query.isEmpty ? path : '$path?$query';

  Map<String, Object?> toJson() => <String, Object?>{
    'method': method,
    'path': path,
    'rawPath': rawPath,
    'query': query,
    'headers': headers,
    'bodyLength': bodyLength,
  };

  factory S3MockRecordedRequest.fromJson(Map<Object?, Object?> raw) {
    final rawHeaders = raw['headers'];
    final parsedHeaders = <String, String>{};
    if (rawHeaders is Map) {
      for (final entry in rawHeaders.entries) {
        parsedHeaders['${entry.key}'] = '${entry.value}';
      }
    }
    return S3MockRecordedRequest(
      method: '${raw['method'] ?? ''}',
      path: '${raw['path'] ?? ''}',
      rawPath: '${raw['rawPath'] ?? raw['path'] ?? ''}',
      query: '${raw['query'] ?? ''}',
      headers: parsedHeaders,
      bodyLength: (raw['bodyLength'] as num?)?.toInt() ?? 0,
    );
  }
}

class S3MockFaultRule {
  final String? method;
  final String? pathPrefix;
  final String? pathSuffix;
  final String? exactPath;
  final String? excludeKey;
  final String? requireHeaderName;
  final String? requireHeaderValue;
  final int statusCode;
  final String? s3ErrorCode;
  final String? s3ErrorMessage;
  final String? rawBody;
  final String? contentType;
  final Map<String, String> responseHeaders;
  final int delayMs;
  final bool truncateHalfBody;
  final int? truncateAfterBytes;
  int? remainingUses;

  S3MockFaultRule({
    this.method,
    this.pathPrefix,
    this.pathSuffix,
    this.exactPath,
    this.excludeKey,
    this.requireHeaderName,
    this.requireHeaderValue,
    this.statusCode = 500,
    this.s3ErrorCode,
    this.s3ErrorMessage,
    this.rawBody,
    this.contentType,
    this.responseHeaders = const <String, String>{},
    this.delayMs = 0,
    this.truncateHalfBody = false,
    this.truncateAfterBytes,
    this.remainingUses,
  });

  Map<String, Object?> toJson() => <String, Object?>{
    'method': method,
    'pathPrefix': pathPrefix,
    'pathSuffix': pathSuffix,
    'exactPath': exactPath,
    'excludeKey': excludeKey,
    'requireHeaderName': requireHeaderName,
    'requireHeaderValue': requireHeaderValue,
    'statusCode': statusCode,
    's3ErrorCode': s3ErrorCode,
    's3ErrorMessage': s3ErrorMessage,
    'rawBody': rawBody,
    'contentType': contentType,
    'responseHeaders': responseHeaders,
    'delayMs': delayMs,
    'truncateHalfBody': truncateHalfBody,
    'truncateAfterBytes': truncateAfterBytes,
    'remainingUses': remainingUses,
  };

  factory S3MockFaultRule.fromJson(Map<Object?, Object?> raw) {
    final hdrs = <String, String>{};
    final rawHdrs = raw['responseHeaders'];
    if (rawHdrs is Map) {
      for (final entry in rawHdrs.entries) {
        hdrs['${entry.key}'] = '${entry.value}';
      }
    }
    return S3MockFaultRule(
      method: raw['method'] as String?,
      pathPrefix: raw['pathPrefix'] as String?,
      pathSuffix: raw['pathSuffix'] as String?,
      exactPath: raw['exactPath'] as String?,
      excludeKey: raw['excludeKey'] as String?,
      requireHeaderName: raw['requireHeaderName'] as String?,
      requireHeaderValue: raw['requireHeaderValue'] as String?,
      statusCode: (raw['statusCode'] as num?)?.toInt() ?? 500,
      s3ErrorCode: raw['s3ErrorCode'] as String?,
      s3ErrorMessage: raw['s3ErrorMessage'] as String?,
      rawBody: raw['rawBody'] as String?,
      contentType: raw['contentType'] as String?,
      responseHeaders: hdrs,
      delayMs: (raw['delayMs'] as num?)?.toInt() ?? 0,
      truncateHalfBody: raw['truncateHalfBody'] as bool? ?? false,
      truncateAfterBytes: (raw['truncateAfterBytes'] as num?)?.toInt(),
      remainingUses: (raw['remainingUses'] as num?)?.toInt(),
    );
  }

  bool matchesRequest({
    required String reqMethod,
    required String reqPath,
    required String? decodedObjectKey,
    required String? Function(String lowerHeaderName) lookupHeader,
  }) {
    if (remainingUses != null && remainingUses! <= 0) {
      return false;
    }
    if (method != null && method!.toUpperCase() != reqMethod.toUpperCase()) {
      return false;
    }
    if (exactPath != null && reqPath != exactPath) {
      return false;
    }
    if (pathPrefix != null && !reqPath.startsWith(pathPrefix!)) {
      return false;
    }
    if (pathSuffix != null && !reqPath.endsWith(pathSuffix!)) {
      return false;
    }
    if (excludeKey != null && decodedObjectKey == excludeKey) {
      return false;
    }
    if (requireHeaderName != null) {
      final actual = lookupHeader(requireHeaderName!.toLowerCase());
      if (requireHeaderValue != null) {
        if (actual != requireHeaderValue) return false;
      } else if (actual == null) {
        return false;
      }
    }
    return true;
  }

  void consumeUse() {
    if (remainingUses != null) {
      remainingUses = remainingUses! - 1;
    }
  }
}

enum S3MockBucketDataMapMode {
  unconfigured('unconfigured'),
  gatewayInterop('gateway_interop'),
  tenantSealed('tenant_sealed');

  final String wireValue;
  const S3MockBucketDataMapMode(this.wireValue);
}

class S3MockBucketDataMapPolicy {
  final S3MockBucketDataMapMode mode;
  final String? pubkeyB64;
  final String? fingerprintHex;
  final String updatedAtIso8601;

  const S3MockBucketDataMapPolicy.unconfigured({
    this.updatedAtIso8601 = '2026-10-11T00:00:00.000Z',
  }) : mode = S3MockBucketDataMapMode.unconfigured,
       pubkeyB64 = null,
       fingerprintHex = null;

  const S3MockBucketDataMapPolicy.gatewayInterop({
    required this.updatedAtIso8601,
  }) : mode = S3MockBucketDataMapMode.gatewayInterop,
       pubkeyB64 = null,
       fingerprintHex = null;

  const S3MockBucketDataMapPolicy.tenantSealed({
    required String this.pubkeyB64,
    required String this.fingerprintHex,
    required this.updatedAtIso8601,
  }) : mode = S3MockBucketDataMapMode.tenantSealed;

  Map<String, Object?> toJson(String bucket) => <String, Object?>{
    'bucket': bucket,
    'mode': mode.wireValue,
    'pubkey': pubkeyB64,
    'fingerprint_hex': fingerprintHex,
  };
}
