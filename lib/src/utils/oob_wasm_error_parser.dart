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
  static final RegExp _udpBlockedPolicyPattern = RegExp(
    r'disable_non_proxied_udp|(?:zero|no)\s+local\s+ice\s+candidates|ice\s+candidate\s+gathering\s+blocked|non-proxied\s+udp\s+(?:is\s+)?blocked',
    caseSensitive: false,
  );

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
