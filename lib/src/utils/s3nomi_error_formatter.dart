import '../l10n/app_localizations.dart';
import '../rust/errors.dart';
import 's3nomi_ffi_validators.dart';

/// Typed Dart-side cancellation exception replacing stringly-typed
/// `StateError('Transfer cancelled')` across Web FSA/ZIP and Android SAF streams (`30.6`).
class TransferCancelledException implements Exception {
  final String message;

  const TransferCancelledException([this.message = 'Transfer cancelled']);

  @override
  String toString() => message;
}

/// Centralized structured error classifier and localized user-facing formatter (`30.6`).
///
/// Maps Rust [S3nomiError] / [S3nomiErrorCode] and [TransferCancelledException] to
/// typed predicates and localized [AppLocalizations] summaries while stripping raw
/// `AnyhowException(...)` / `Exception: ` wrappers from fallback runtime errors.
abstract final class S3nomiErrorFormatter {
  static final RegExp _wireTagPrefixPattern = RegExp(
    r'^\[s3nomi:([A-Za-z0-9_]+)\]\s*',
  );

  static ({S3nomiErrorCode? wireCode, String message}) _unwrapDecorations(
    String input,
  ) {
    var raw = input.trim();
    S3nomiErrorCode? wireCode;
    var changed = true;
    while (changed && raw.isNotEmpty) {
      changed = false;
      if (raw.startsWith('AnyhowException(')) {
        if (raw.endsWith(')')) {
          raw = raw.substring('AnyhowException('.length, raw.length - 1).trim();
        } else {
          raw = raw.substring('AnyhowException('.length).trim();
        }
        changed = true;
        continue;
      }
      final tagMatch = _wireTagPrefixPattern.firstMatch(raw);
      if (tagMatch != null) {
        final parsed = tryParseCodeName(tagMatch.group(1));
        if (parsed != null) {
          wireCode ??= parsed;
          raw = raw.substring(tagMatch.end).trim();
          changed = true;
          continue;
        }
      }
      for (final prefix in const [
        'JavaScriptError:',
        'FormatException:',
        'DOMException:',
        'RangeError:',
        'TypeError:',
        'Exception:',
        'Bad state:',
        'Error:',
      ]) {
        if (raw.startsWith(prefix)) {
          raw = raw.substring(prefix.length).trim();
          changed = true;
          break;
        }
      }
    }
    return (wireCode: wireCode, message: raw);
  }

  /// Extracts the structured [S3nomiErrorCode] from [error] when available
  /// (including `[s3nomi:<code>]` stream errors emitted via FRB `StreamSink.addError`).
  static S3nomiErrorCode? codeOf(Object? error) {
    if (error == null) return null;
    if (error is S3nomiError) return error.code;
    if (error is S3nomiErrorCode) return error;
    if (error is TransferCancelledException) return S3nomiErrorCode.cancelled;
    return _unwrapDecorations(error.toString()).wireCode;
  }

  /// Re-throws [error] preserving structured [S3nomiError], [Exception], and [Error]
  /// types instead of flattening them into `Exception('...: $error')` (`30.6`).
  static Never throwPreservingStructuredError(Object? error) {
    if (error is S3nomiError) throw error;
    if (error is Exception) throw error;
    if (error is Error) throw error;
    final cleaned = cleanMessage(error);
    throw Exception(cleaned.isEmpty ? 'Unknown error' : cleaned);
  }

  /// Parses a serialized [S3nomiErrorCode.name] sent across isolate `SendPort` messages.
  static S3nomiErrorCode? tryParseCodeName(String? rawName) {
    if (rawName == null || rawName.isEmpty) return null;
    for (final candidate in S3nomiErrorCode.values) {
      if (candidate.name == rawName) {
        return candidate;
      }
    }
    return null;
  }

  /// Returns `true` when [error] represents a cooperative transfer cancellation.
  static bool isCancelled(Object? error) =>
      codeOf(error) == S3nomiErrorCode.cancelled;

  /// Returns `true` when [error] represents S3 gateway rate limiting (`SlowDown` / `429` / `503`).
  static bool isRateLimited(Object? error) =>
      codeOf(error) == S3nomiErrorCode.rateLimited;

  /// Returns `true` when [error] indicates an object has not yet committed to Autonomi (`34.2`).
  static bool isOutOfBandNotCommitted(Object? error) =>
      codeOf(error) == S3nomiErrorCode.outOfBandNotCommitted;

  /// Returns `true` when [error] indicates 100% of direct Autonomi UDP/WebRTC peers failed handshake (`34.2`).
  static bool isOutOfBandUdpBlocked(Object? error) =>
      codeOf(error) == S3nomiErrorCode.outOfBandUdpBlocked;

  /// Returns `true` when [error] indicates a direct out-of-band Autonomi P2P chunk fetch failed (`34.2`).
  static bool isOutOfBandP2pFailed(Object? error) =>
      codeOf(error) == S3nomiErrorCode.outOfBandP2PFailed;

  /// Returns `true` when [error] indicates malformed or out-of-bounds Autonomi coordinates (`34.2`).
  static bool isOutOfBandCoordinateInvalid(Object? error) =>
      codeOf(error) == S3nomiErrorCode.outOfBandCoordinateInvalid;

  /// Returns `true` when [error] indicates bespoke non-`S3N\x03` external pre-encryption (`34.2`).
  static bool isNonV3BespokeCiphertext(Object? error) =>
      codeOf(error) == S3nomiErrorCode.nonV3BespokeCiphertext;

  /// Returns `true` when [error] indicates link sharing was attempted on a non-standalone or co-batched object (`35.1`).
  static bool isShareRequiresStandaloneCommit(Object? error) =>
      codeOf(error) == S3nomiErrorCode.shareRequiresStandaloneCommit;

  /// Returns `true` when [error] indicates a share link expired, reached `max_opens`, or was revoked (`35.1`).
  static bool isShareLinkExpiredOrRevoked(Object? error) =>
      codeOf(error) == S3nomiErrorCode.shareLinkExpiredOrRevoked;

  /// Returns `true` when [error] indicates a malformed or unauthenticated `S3S\x01` share capsule (`35.1`).
  static bool isShareCapsuleInvalid(Object? error) =>
      codeOf(error) == S3nomiErrorCode.shareCapsuleInvalid;

  /// Returns `true` when [error] indicates strict WebPKI or TLS 1.3 `X25519MLKEM768` post-quantum verification failed (`37.1`).
  static bool isTlsPostQuantumDowngraded(Object? error) =>
      codeOf(error) == S3nomiErrorCode.tlsPostQuantumDowngraded;

  /// Returns `true` when [error] indicates an `x-amz-meta-s3n-bind` key-to-header swap attack (`38.1`).
  static bool isServerObjectSwapDetected(Object? error) =>
      codeOf(error) == S3nomiErrorCode.serverObjectSwapDetected;

  /// Returns `true` when [error] indicates an out-of-band `Verify-on-Commit` chunk mismatch (`38.1`).
  static bool isServerFakeCommitDetected(Object? error) =>
      codeOf(error) == S3nomiErrorCode.serverFakeCommitDetected;

  /// Returns `true` when [error] indicates a `.s3nomi-vault-epoch.v3` vector-clock regression (`38.1`).
  static bool isServerRollbackDetected(Object? error) =>
      codeOf(error) == S3nomiErrorCode.serverRollbackDetected;

  /// Returns `true` when [error] indicates HTTP 403 `lapsed_natural_expiry` (`38.2`).
  static bool isSubscriptionLapsedNaturalExpiry(Object? error) =>
      codeOf(error) == S3nomiErrorCode.subscriptionLapsedNaturalExpiry;

  /// Returns `true` when [error] indicates a release manifest or P2P witness rollback (`39.2`).
  static bool isUpdateRollbackRejected(Object? error) =>
      codeOf(error) == S3nomiErrorCode.updateRollbackRejected;

  /// Returns `true` when [error] indicates an invalid 2-of-2 release signature (`39.2`).
  static bool isUpdateSignatureInvalid(Object? error) =>
      codeOf(error) == S3nomiErrorCode.updateSignatureInvalid;

  /// Returns `true` when [error] indicates an Autonomi `Pointer` witness mismatch or fork (`39.2`).
  static bool isUpdateWitnessMismatch(Object? error) =>
      codeOf(error) == S3nomiErrorCode.updateWitnessMismatch;

  /// Returns `true` when [error] indicates a tampered update archive or unsafe path/link (`39.2`).
  static bool isUpdateArchiveTampered(Object? error) =>
      codeOf(error) == S3nomiErrorCode.updateArchiveTampered;

  /// Returns `true` when [error] indicates an `S3G\x01` guardian share failed MAC or AEAD verification (`40.1`).
  static bool isGuardianShareCorrupt(Object? error) =>
      codeOf(error) == S3nomiErrorCode.guardianShareCorrupt;

  /// Returns `true` when [error] indicates guardian shares belong to mismatched sets or parameters (`40.1`).
  static bool isGuardianSetMismatch(Object? error) =>
      codeOf(error) == S3nomiErrorCode.guardianSetMismatch;

  /// Returns `true` when [error] indicates a duplicate guardian `share_index` coordinate (`40.1`).
  static bool isGuardianDuplicateShare(Object? error) =>
      codeOf(error) == S3nomiErrorCode.guardianDuplicateShare;

  /// Returns `true` when [error] indicates fewer than `threshold` valid guardian shares were provided (`40.1`).
  static bool isGuardianInsufficientShares(Object? error) =>
      codeOf(error) == S3nomiErrorCode.guardianInsufficientShares;

  /// Returns `true` when [error] indicates a sealed `.s3nomi-profile.v3` security epoch downgrade or future-epoch incompatibility (`33.1`).
  static bool isProfileSecurityEpochDowngrade(Object? error) =>
      codeOf(error) == S3nomiErrorCode.profileSecurityEpochDowngrade;

  /// Returns `true` when [error] indicates `"m": "conn"` detected an existing `.s3nomi-vault-canary.v3` (`33.1`).
  static bool isConnKitCanaryAlreadyExists(Object? error) =>
      codeOf(error) == S3nomiErrorCode.connKitCanaryAlreadyExists;

  /// Returns `true` when [error] indicates uploads are locked until Complete Recovery Kit backup is confirmed (`33.1`).
  static bool isRecoveryKitBackupRequired(Object? error) =>
      codeOf(error) == S3nomiErrorCode.recoveryKitBackupRequired;

  /// Returns `true` when [error] indicates the Local Unlock Passphrase failed the minimum length/entropy floor (`33.1`).
  static bool isWeakLocalProfilePassphrase(Object? error) =>
      codeOf(error) == S3nomiErrorCode.weakLocalProfilePassphrase;

  /// Returns `true` when [error] indicates a malformed or invalid Crockford Base32 `SLOT4-SAS4-PIN4` pairing code (`33.2`).
  static bool isPairingCodeInvalid(Object? error) =>
      codeOf(error) == S3nomiErrorCode.pairingCodeInvalid;

  /// Returns `true` when [error] indicates `sas4` verification or `X-Wing` honeypot/wrong-`pin4` AEAD rejection (`33.2`).
  static bool isPairingSasMismatch(Object? error) =>
      codeOf(error) == S3nomiErrorCode.pairingSasMismatch;

  /// Returns `true` when [error] indicates an expired, already-consumed, or already-sealed `120s` pairing slot (`33.2`).
  static bool isPairingSlotExpired(Object? error) =>
      codeOf(error) == S3nomiErrorCode.pairingSlotExpired;

  /// Returns `true` when [error] indicates a stale OS Keychain vault key or gateway
  /// tenant mismatch requiring cached vault key eviction (`29.34`, `29.39`, `30.6`).
  static bool isStaleVaultOrTenantMismatch(Object? error) {
    return switch (codeOf(error)) {
      S3nomiErrorCode.vaultPassphraseMismatch ||
      S3nomiErrorCode.vaultTenantMismatch ||
      S3nomiErrorCode.tenantIdMismatch ||
      S3nomiErrorCode.tenantIdCaseMismatch => true,
      _ => false,
    };
  }

  /// Exhaustive localized summary for every [S3nomiErrorCode] variant (`app_en.arb` / `app_es.arb`).
  static String localizedSummary(S3nomiErrorCode code, AppLocalizations l10n) {
    return switch (code) {
      S3nomiErrorCode.cancelled => l10n.errorCancelled,
      S3nomiErrorCode.rateLimited => l10n.errorRateLimited,
      S3nomiErrorCode.notFound => l10n.errorNotFound,
      S3nomiErrorCode.alreadyExists => l10n.errorAlreadyExists,
      S3nomiErrorCode.objectTooLargeForBuffer =>
        l10n.errorObjectTooLargeForBuffer,
      S3nomiErrorCode.streamInterrupted => l10n.errorStreamInterrupted,
      S3nomiErrorCode.aeadDecryptionFailed => l10n.errorAeadDecryptionFailed,
      S3nomiErrorCode.vaultPassphraseMismatch =>
        l10n.errorVaultPassphraseMismatch,
      S3nomiErrorCode.vaultTenantMismatch => l10n.errorVaultTenantMismatch,
      S3nomiErrorCode.tenantIdMismatch => l10n.errorTenantIdMismatch,
      S3nomiErrorCode.tenantIdCaseMismatch => l10n.errorTenantIdCaseMismatch,
      S3nomiErrorCode.insecureEndpoint => l10n.errorInsecureEndpoint,
      S3nomiErrorCode.invalidEndpoint => l10n.errorInvalidEndpoint,
      S3nomiErrorCode.invalidBucketName => l10n.errorInvalidBucketName,
      S3nomiErrorCode.invalidObjectKey => l10n.errorInvalidObjectKey,
      S3nomiErrorCode.invalidTenantName => l10n.errorInvalidTenantName,
      S3nomiErrorCode.missingVaultKey => l10n.errorMissingVaultKey,
      S3nomiErrorCode.authFailed => l10n.errorAuthFailed,
      S3nomiErrorCode.clockSkewed => l10n.errorClockSkewed,
      S3nomiErrorCode.corsHeaderMissing => l10n.errorCorsHeaderMissing,
      S3nomiErrorCode.filesystemSecurity => l10n.errorFilesystemSecurity,
      S3nomiErrorCode.localDaemon => l10n.errorLocalDaemon,
      S3nomiErrorCode.outOfBandNotCommitted => l10n.errorOutOfBandNotCommitted,
      S3nomiErrorCode.outOfBandUdpBlocked => l10n.errorOutOfBandUdpBlocked,
      S3nomiErrorCode.outOfBandP2PFailed => l10n.errorOutOfBandP2pFailed,
      S3nomiErrorCode.outOfBandCoordinateInvalid =>
        l10n.errorOutOfBandCoordinateInvalid,
      S3nomiErrorCode.nonV3BespokeCiphertext =>
        l10n.errorNonV3BespokeCiphertext,
      S3nomiErrorCode.shareRequiresStandaloneCommit =>
        l10n.errorShareRequiresStandaloneCommit,
      S3nomiErrorCode.shareLinkExpiredOrRevoked =>
        l10n.errorShareLinkExpiredOrRevoked,
      S3nomiErrorCode.shareCapsuleInvalid => l10n.errorShareCapsuleInvalid,
      S3nomiErrorCode.tlsPostQuantumDowngraded =>
        l10n.errorTlsPostQuantumDowngraded('TLS 1.3'),
      S3nomiErrorCode.serverObjectSwapDetected =>
        l10n.errorServerObjectSwapDetected('x-amz-meta-s3n-bind'),
      S3nomiErrorCode.serverFakeCommitDetected =>
        l10n.errorServerFakeCommitDetected('Verify-on-Commit'),
      S3nomiErrorCode.serverRollbackDetected =>
        l10n.errorServerRollbackDetected('.s3nomi-vault-epoch.v3'),
      S3nomiErrorCode.subscriptionLapsedNaturalExpiry =>
        l10n.errorSubscriptionLapsedNaturalExpiry('lapsed_natural_expiry'),
      S3nomiErrorCode.updateRollbackRejected =>
        l10n.errorUpdateRollbackRejected,
      S3nomiErrorCode.updateSignatureInvalid =>
        l10n.errorUpdateSignatureInvalid,
      S3nomiErrorCode.updateWitnessMismatch => l10n.errorUpdateWitnessMismatch,
      S3nomiErrorCode.updateArchiveTampered => l10n.errorUpdateArchiveTampered,
      S3nomiErrorCode.guardianShareCorrupt => l10n.errorGuardianShareCorrupt,
      S3nomiErrorCode.guardianSetMismatch => l10n.errorGuardianSetMismatch,
      S3nomiErrorCode.guardianDuplicateShare =>
        l10n.errorGuardianDuplicateShare,
      S3nomiErrorCode.guardianInsufficientShares =>
        l10n.errorGuardianInsufficientShares,
      S3nomiErrorCode.profileSecurityEpochDowngrade =>
        l10n.errorProfileSecurityEpochDowngrade,
      S3nomiErrorCode.connKitCanaryAlreadyExists =>
        l10n.errorConnKitCanaryAlreadyExists,
      S3nomiErrorCode.recoveryKitBackupRequired =>
        l10n.errorRecoveryKitBackupRequired,
      S3nomiErrorCode.weakLocalProfilePassphrase =>
        l10n.errorWeakLocalProfilePassphrase,
      S3nomiErrorCode.pairingCodeInvalid => l10n.errorPairingCodeInvalid,
      S3nomiErrorCode.pairingSasMismatch => l10n.errorPairingSasMismatch,
      S3nomiErrorCode.pairingSlotExpired => l10n.errorPairingSlotExpired,
      S3nomiErrorCode.internal => l10n.errorInternal,
    };
  }

  /// Unwraps [S3nomiError], [TransferCancelledException], [FormatException], `[s3nomi:<code>]`
  /// stream tags, and nested `AnyhowException(...)` / `Exception:` / `Bad state:` prefixes
  /// without corrupting balanced inner parentheses.
  static String cleanMessage(Object? error) {
    if (error == null) return '';
    final String raw;
    if (error is S3nomiError) {
      raw = _unwrapDecorations(error.message).message;
    } else if (error is TransferCancelledException) {
      raw = error.message.trim();
    } else if (error is FormatException) {
      raw = _unwrapDecorations(error.message).message;
    } else {
      raw = _unwrapDecorations(error.toString()).message;
    }
    return s3SanitizeUntrustedControlText(
      raw,
      mode: DartControlSanitizeMode.multilinePreserveNewlineTab,
    );
  }

  /// Formats [error] for user-facing snackbars, banners, and screen-reader announcements.
  ///
  /// - In English (`en`), preserves detailed [S3nomiError.message] diagnostics verbatim
  ///   (falling back to [localizedSummary] when empty).
  /// - In non-English locales (e.g. `es`), leads with the localized [AppLocalizations]
  ///   summary for [S3nomiErrorCode] while retaining concise diagnostic context when distinct.
  static String format(
    Object? error,
    AppLocalizations l10n, {
    S3nomiErrorCode? errorCode,
    bool singleLine = false,
  }) {
    final code = codeOf(error) ?? errorCode;
    var detail = cleanMessage(error);
    if (singleLine) {
      if (detail.contains('\n')) {
        detail = detail.split('\n').first.trim();
      }
      detail = s3SanitizeUntrustedControlText(
        detail,
        mode: DartControlSanitizeMode.singleLineSpace,
      );
    }
    if (code == null) {
      return detail;
    }
    final summary = localizedSummary(code, l10n);
    if (detail.isEmpty) {
      return summary;
    }
    final detailLower = detail.toLowerCase();
    final summaryLower = summary.toLowerCase();
    final isEnglish = l10n.localeName.toLowerCase().startsWith('en');
    if (code == S3nomiErrorCode.cancelled) {
      return isEnglish ? detail : summary;
    }
    if (detailLower == summaryLower) {
      return summary;
    }
    if (code == S3nomiErrorCode.tlsPostQuantumDowngraded) {
      return l10n.errorTlsPostQuantumDowngraded(detail);
    }
    if (code == S3nomiErrorCode.serverObjectSwapDetected) {
      return l10n.errorServerObjectSwapDetected(detail);
    }
    if (code == S3nomiErrorCode.serverFakeCommitDetected) {
      return l10n.errorServerFakeCommitDetected(detail);
    }
    if (code == S3nomiErrorCode.serverRollbackDetected) {
      return l10n.errorServerRollbackDetected(detail);
    }
    if (code == S3nomiErrorCode.subscriptionLapsedNaturalExpiry) {
      return l10n.errorSubscriptionLapsedNaturalExpiry(detail);
    }
    // `32.12`: `clockSkewed` guidance (NTP / valid-credentials) must lead in
    // BOTH `en` and non-`en` locales whenever the detail is distinct text.
    // `S3HttpClient::classify_s3_http_error` populates `detail` with raw
    // `"ListObjectsV2 returned status 403 Forbidden: <Error><Code>...` XML,
    // which is never actionable for English users on its own.
    final summaryFirst =
        !isEnglish ||
        (code == S3nomiErrorCode.clockSkewed &&
            !detailLower.contains(summaryLower));
    if (!summaryFirst) {
      return detail;
    }
    return '$summary ($detail)';
  }
}
