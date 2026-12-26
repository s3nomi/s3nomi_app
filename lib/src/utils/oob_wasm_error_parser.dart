import '../rust/api/client/config.dart';
import '../rust/errors.dart';
import 's3nomi_error_formatter.dart';

/// Platform-independent helpers for decoding structured `[s3nomi:<code>]` exceptions and
/// normalizing custom certificate-pinned WebRTC Direct seed overrides for the standalone
/// `web/pkg-oob/s3nomi_oob_wasm` sidecar (`34.3`).
abstract final class OobWasmInteropCodec {
  static final RegExp _embeddedWireTagPattern = RegExp(
    r'\[s3nomi:([A-Za-z0-9_]+)\]\s*',
  );
  static final RegExp _leadingWireTagPattern = RegExp(
    r'^\[s3nomi:[A-Za-z0-9_]+\]\s*',
  );
  static final RegExp _structuredHttpStatusPattern = RegExp(
    r'(?:^|\s)returned status (\d{3})',
  );
  static final RegExp _httpReasonPhrasePattern = RegExp(r"^[A-Za-z0-9 _'-]*$");
  static final RegExp _httpErrorCodePattern = RegExp(r'^[A-Za-z0-9_-]{1,64}$');
  static final RegExp _udpBlockedPolicyPattern = RegExp(
    r'disable_non_proxied_udp|(?:zero|no)\s+local\s+ice\s+candidates|ice\s+candidate\s+gathering\s+blocked|non-proxied\s+udp\s+(?:is\s+)?blocked',
    caseSensitive: false,
  );

  /// Parses ONLY the trusted structured HTTP status prefix before the first `": "`
  /// (after stripping any leading `[s3nomi:<code>]` wire tags), mirroring Rust's
  /// `parse_structured_http_error_prefix` (including optional `http::StatusCode`
  /// reason phrases such as `"404 Not Found (ChunkNotFound)"` or `"404 Not Found"`).
  /// Untrusted server text after `": "` is never inspected.
  static ({int status, String? code})? parseStructuredBlindChunkHttpErrorPrefix(
    String message,
  ) {
    var stripped = message.trimLeft();
    while (true) {
      final tagMatch = _leadingWireTagPattern.firstMatch(stripped);
      if (tagMatch == null) break;
      stripped = stripped.substring(tagMatch.end);
    }
    final colonIdx = stripped.indexOf(': ');
    final prefix = colonIdx >= 0 ? stripped.substring(0, colonIdx) : stripped;
    final matches = _structuredHttpStatusPattern.allMatches(prefix);
    if (matches.isEmpty) return null;
    final statusMatch = matches.last;
    final status = int.tryParse(statusMatch.group(1)!);
    if (status == null || status < 100 || status > 599) return null;
    final rest = prefix.substring(statusMatch.end);
    if (rest.isEmpty) {
      return (status: status, code: null);
    }
    if (!rest.startsWith(' ')) {
      return null;
    }
    final trimmedRest = rest.trimRight();
    if (trimmedRest.isEmpty) {
      return (status: status, code: null);
    }
    final parenIdx = rest.lastIndexOf(' (');
    if (parenIdx >= 0) {
      final reasonPhrase = rest.substring(0, parenIdx).trim();
      if (reasonPhrase.contains('(') ||
          reasonPhrase.contains(')') ||
          !_httpReasonPhrasePattern.hasMatch(reasonPhrase) ||
          !trimmedRest.endsWith(')')) {
        return (status: status, code: '');
      }
      final inner = trimmedRest.substring(parenIdx + 2, trimmedRest.length - 1);
      if (_httpErrorCodePattern.hasMatch(inner)) {
        return (status: status, code: inner);
      }
      return (status: status, code: '');
    }
    if (trimmedRest.contains('(') || trimmedRest.contains(')')) {
      return (status: status, code: '');
    }
    final bareReason = trimmedRest.trim();
    if (bareReason.length <= 64 &&
        _httpReasonPhrasePattern.hasMatch(bareReason)) {
      return (status: status, code: null);
    }
    return (status: status, code: '');
  }

  /// Returns a structured [S3nomiErrorCode.outOfBandUdpBlocked] error when [privacyProxyActive]
  /// is enabled so Web OOB WebRTC callers fail closed before loading `web/pkg-oob/` or opening
  /// direct UDP sockets.
  static S3nomiError? privacyProxyWebrtcGuardError({
    required bool privacyProxyActive,
  }) {
    if (!privacyProxyActive) return null;
    return const S3nomiError(
      code: S3nomiErrorCode.outOfBandUdpBlocked,
      message: 'Privacy Proxy Read is active; direct WebRTC UDP suppressed',
    );
  }

  /// Splits a comma-, semicolon-, or newline-delimited custom WebRTC Direct bootstrap seed input
  /// into trimmed non-empty multiaddress strings.
  static List<String> normalizeCustomWebrtcSeeds(Iterable<String>? rawSeeds) {
    if (rawSeeds == null) return const <String>[];
    final seen = <String>{};
    final out = <String>[];
    for (final raw in rawSeeds) {
      for (final part in raw.split(RegExp(r'[,;\n\r]+'))) {
        final trimmed = part.trim();
        if (trimmed.isEmpty) continue;
        if (seen.add(trimmed)) {
          out.add(trimmed);
        }
      }
    }
    return out;
  }

  /// Resolves `./pkg-oob/s3nomi_oob_wasm.js` and `./pkg-oob/s3nomi_oob_wasm_bg.wasm` relative to
  /// `baseUri` (honoring `<base href="$FLUTTER_BASE_HREF">` subpath deployments).
  static ({String jsModuleUrl, String wasmBinaryUrl}) resolvePkgOobAssetUrls({
    String? documentBaseUri,
  }) {
    final trimmed = documentBaseUri?.trim() ?? '';
    if (trimmed.isNotEmpty) {
      final parsed = Uri.tryParse(trimmed);
      if (parsed != null && parsed.hasScheme) {
        return (
          jsModuleUrl: parsed.resolve('pkg-oob/s3nomi_oob_wasm.js').toString(),
          wasmBinaryUrl: parsed
              .resolve('pkg-oob/s3nomi_oob_wasm_bg.wasm')
              .toString(),
        );
      }
    }
    return (
      jsModuleUrl: './pkg-oob/s3nomi_oob_wasm.js',
      wasmBinaryUrl: './pkg-oob/s3nomi_oob_wasm_bg.wasm',
    );
  }

  /// Maps a raw JS exception message/name thrown by `s3nomi_oob_wasm` into a structured
  /// [S3nomiError] or [TransferCancelledException] (`34.3`).
  static Object decodeOobWasmException({
    String? errorName,
    required String rawMessage,
  }) {
    final trimmed = rawMessage.trim();
    if (errorName == 'AbortError' || trimmed.startsWith('AbortError:')) {
      return const TransferCancelledException();
    }

    S3nomiErrorCode? wireCode = S3nomiErrorFormatter.codeOf(trimmed);
    String cleanedMessage = S3nomiErrorFormatter.cleanMessage(trimmed);

    if (wireCode == null) {
      final embedded = _embeddedWireTagPattern.firstMatch(trimmed);
      if (embedded != null) {
        wireCode = S3nomiErrorFormatter.tryParseCodeName(embedded.group(1));
        if (wireCode != null) {
          cleanedMessage = S3nomiErrorFormatter.cleanMessage(
            trimmed.substring(embedded.end),
          );
        }
      }
    }

    if (wireCode != null) {
      if (wireCode == S3nomiErrorCode.cancelled) {
        return TransferCancelledException(
          cleanedMessage.isEmpty ? 'Transfer cancelled' : cleanedMessage,
        );
      }
      return S3nomiError(
        code: wireCode,
        message: cleanedMessage.isEmpty ? trimmed : cleanedMessage,
      );
    }

    if (_udpBlockedPolicyPattern.hasMatch(trimmed)) {
      return S3nomiError(
        code: S3nomiErrorCode.outOfBandUdpBlocked,
        message: cleanedMessage.isEmpty ? trimmed : cleanedMessage,
      );
    }

    return S3nomiError(
      code: S3nomiErrorCode.outOfBandP2PFailed,
      message: cleanedMessage.isEmpty ? trimmed : cleanedMessage,
    );
  }

  /// Maps the JS disposition string returned by `s3nomi_oob_wasm`'s
  /// `verifyCommittedDatamapSpotCheck` into [CommitVerificationDisposition] (`38.1`).
  static CommitVerificationDisposition parseCommitVerificationDisposition(
    String raw,
  ) {
    switch (raw.trim()) {
      case 'spooledPendingCommit':
        return CommitVerificationDisposition.spooledPendingCommit;
      case 'verifiedViaOutOfBandP2p':
      case 'verifiedViaOutOfBandP2P':
      case 'committedVerifiedP2P':
        return CommitVerificationDisposition.committedVerifiedP2P;
      case 'skippedPrivacyProxyActive':
      case 'committedSkippedPrivacyProxy':
        return CommitVerificationDisposition.committedSkippedPrivacyProxy;
      case 'committedUnverifiedNoUdp':
        return CommitVerificationDisposition.committedUnverifiedNoUdp;
      default:
        throw S3nomiError(
          code: S3nomiErrorCode.serverFakeCommitDetected,
          message:
              'Unrecognized Verify-on-Commit disposition from Web OOB sidecar: $raw',
        );
    }
  }
}
