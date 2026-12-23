/// Pure-Dart Web runtime policy helpers shared across `platform_io_web.dart`
/// and headless VM unit tests (`flutter test`).
library;

/// Default official pairing relay origin outside localhost Web dev servers.
const String kDefaultPairingRelayOrigin = 'https://s3nomi.net';

/// Default official S3 gateway endpoint for hosted Web Vault origins.
const String kDefaultHostedWebS3Endpoint = 'https://s3.s3nomi.net';

/// Default local S3 gateway endpoint outside hosted Web Vault / `:18088` dev.
const String kDefaultLocalS3Endpoint = 'http://127.0.0.1:8080';

/// Resolves the default S3 gateway endpoint URL for Web Vault based on [pageUri].
///
/// - `https://app.s3nomi.net` or any `*.s3nomi.net` host -> `https://s3.s3nomi.net`
/// - Loopback (`127.0.0.1`, `localhost`, `::1`, `[::1]`) on port `18088` -> `http://<host>:18090`
/// - Everything else -> `http://127.0.0.1:8080`
String resolveDefaultWebS3Endpoint(Uri pageUri) {
  var host = pageUri.host.trim();
  while (host.endsWith('.')) {
    host = host.substring(0, host.length - 1);
  }
  final lower = host.toLowerCase();
  if (lower == 'app.s3nomi.net' || lower.endsWith('.s3nomi.net')) {
    return kDefaultHostedWebS3Endpoint;
  }
  if (pageUri.port == 18088) {
    if (lower == '127.0.0.1' || lower == 'localhost' || lower == '[::1]') {
      return 'http://$host:18090';
    }
    if (lower == '::1') {
      return 'http://[::1]:18090';
    }
  }
  return kDefaultLocalS3Endpoint;
}

/// Resolves the initial pairing relay origin URL.
///
/// On Web served from a loopback host (`127.0.0.1`, `localhost`, `::1`, or
/// `[::1]`), defaults to `http://<host>:13000` (bracketing bare `::1`) while
/// remaining editable by the user. Everywhere else (non-loopback Web and all
/// native platforms), returns `https://s3nomi.net`.
String resolveDefaultPairingRelayOrigin({required bool isWeb, Uri? baseUri}) {
  if (!isWeb) return kDefaultPairingRelayOrigin;
  final host = (baseUri ?? Uri.base).host.trim();
  final lower = host.toLowerCase();
  if (lower == '127.0.0.1' || lower == 'localhost' || lower == '[::1]') {
    return 'http://$host:13000';
  }
  if (lower == '::1') {
    return 'http://[::1]:13000';
  }
  return kDefaultPairingRelayOrigin;
}

bool _isIpv4LoopbackOctets(int a, int b, int c, int d) =>
    a == 127 && b >= 0 && b <= 255 && c >= 0 && c <= 255 && d >= 0 && d <= 255;

bool _tryParseIpv4Loopback(String raw) {
  final parts = raw.split('.');
  if (parts.length != 4) return false;
  final octets = <int>[];
  for (final part in parts) {
    if (part.isEmpty || !RegExp(r'^\d{1,3}$').hasMatch(part)) return false;
    final val = int.tryParse(part);
    if (val == null || val < 0 || val > 255) return false;
    octets.add(val);
  }
  return _isIpv4LoopbackOctets(octets[0], octets[1], octets[2], octets[3]);
}

bool _isIpv6LoopbackHost(String rawHost) {
  var h = rawHost.trim().toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) {
    h = h.substring(1, h.length - 1);
  }
  if (!h.contains(':')) return false;

  // Handle trailing dotted-quad IPv4 (e.g. `::ffff:127.0.0.1`, `64:ff9b::127.0.0.1`).
  String expanded = h;
  final lastColon = h.lastIndexOf(':');
  if (lastColon >= 0) {
    final tail = h.substring(lastColon + 1);
    if (tail.contains('.')) {
      final parts = tail.split('.');
      if (parts.length != 4) return false;
      final octets = <int>[];
      for (final p in parts) {
        if (p.isEmpty || !RegExp(r'^\d{1,3}$').hasMatch(p)) return false;
        final v = int.tryParse(p);
        if (v == null || v < 0 || v > 255) return false;
        octets.add(v);
      }
      final hi = ((octets[0] << 8) | octets[1]).toRadixString(16);
      final lo = ((octets[2] << 8) | octets[3]).toRadixString(16);
      expanded = '${h.substring(0, lastColon + 1)}$hi:$lo';
    }
  }

  final halves = expanded.split('::');
  if (halves.length > 2) return false;
  List<String> splitSide(String s) =>
      s.isEmpty ? const <String>[] : s.split(':');
  final left = splitSide(halves[0]);
  final right = halves.length == 2 ? splitSide(halves[1]) : const <String>[];
  final missing = halves.length == 2 ? 8 - (left.length + right.length) : 0;
  if (halves.length == 2 ? missing < 1 : left.length != 8) return false;
  final tokens = <String>[
    ...left,
    for (int i = 0; i < missing; i++) '0',
    ...right,
  ];
  if (tokens.length != 8) return false;
  final hextets = <int>[];
  for (final tok in tokens) {
    if (tok.isEmpty || tok.length > 4) return false;
    final v = int.tryParse(tok, radix: 16);
    if (v == null) return false;
    hextets.add(v);
  }
  final prefixZero =
      hextets[0] == 0 &&
      hextets[1] == 0 &&
      hextets[2] == 0 &&
      hextets[3] == 0 &&
      hextets[4] == 0;
  final isNativeLoopback =
      prefixZero && hextets[5] == 0 && hextets[6] == 0 && hextets[7] == 1;
  if (isNativeLoopback) return true;

  // Embedded IPv4 loopback: IPv4-mapped (`::ffff:127.0.0.0/8`), IPv4-compatible
  // (`::127.0.0.0/8`), SIIT (`::ffff:0:127.0.0.0/8`), or NAT64 (`64:ff9b::127.0.0.0/8`).
  final isIpv4Mapped = prefixZero && hextets[5] == 0xffff;
  final isIpv4Compatible = prefixZero && hextets[5] == 0;
  final isSiit =
      hextets[0] == 0 &&
      hextets[1] == 0 &&
      hextets[2] == 0 &&
      hextets[3] == 0 &&
      hextets[4] == 0xffff &&
      hextets[5] == 0;
  final isNat64 =
      hextets[0] == 0x0064 &&
      hextets[1] == 0xff9b &&
      hextets[2] == 0 &&
      hextets[3] == 0 &&
      hextets[4] == 0 &&
      hextets[5] == 0;
  if (isIpv4Mapped || isIpv4Compatible || isSiit || isNat64) {
    final firstOctet = (hextets[6] >> 8) & 0xff;
    return firstOctet == 127;
  }
  return false;
}

/// Returns `true` when [endpoint] targets a loopback host (`127.0.0.0/8`,
/// `localhost` / `localhost.`, `[::1]`, or mapped/SIIT/NAT64 embedded-IPv4
/// loopback), matching `rust/src/transfer_engine/oob_router.rs`.
bool isLoopbackEndpointUrl(String endpoint) {
  final trimmed = endpoint.trim();
  if (trimmed.isEmpty) return false;
  final parsed = Uri.tryParse(trimmed);
  if (parsed == null || parsed.host.isEmpty) return false;
  final rawHost = parsed.host.trim();
  var domain = rawHost;
  while (domain.endsWith('.')) {
    domain = domain.substring(0, domain.length - 1);
  }
  if (domain.toLowerCase() == 'localhost') return true;
  if (_tryParseIpv4Loopback(rawHost)) return true;
  if (_isIpv6LoopbackHost(rawHost)) return true;
  return false;
}

/// Returns `true` when Web Out-of-Band WebRTC Direct should be skipped because
/// [endpoint] targets a loopback devnet/mock server (or a remote `--devnet`
/// gateway reporting `x-s3nomi-devnet: 1`) and no custom WebRTC bootstrap seeds
/// are configured (matching `check_oob_bootstrap_available` in
/// `rust/src/transfer_engine/oob_router.rs`).
bool shouldSkipWebOobForLoopback({
  required String endpoint,
  Iterable<String>? customWebrtcSeeds,
  bool isDevnetGateway = false,
}) {
  if (!isLoopbackEndpointUrl(endpoint) && !isDevnetGateway) return false;
  if (customWebrtcSeeds == null) return true;
  for (final raw in customWebrtcSeeds) {
    for (final part in raw.split(RegExp(r'[,;\n\r]+'))) {
      if (part.trim().isNotEmpty) return false;
    }
  }
  return true;
}

/// Shared WebAssembly linear memory ceiling in 64 KiB pages (`4096 * 64 KiB = 256 MiB`),
/// matching `tool/build_web_wasm.sh` (`--max-memory=268435456`).
const int kExpectedSharedWasmMaxPages = 4096;

/// Returns `true` when browser `navigator` signals a mobile/tablet WebKit or Chromium
/// environment (including iPadOS desktop-mode Safari reporting `"Macintosh"` with
/// `maxTouchPoints > 1`) or a memory-constrained device (`deviceMemoryGb <= 4.0`).
bool isMobileOrLowMemoryWebEnvironment({
  required String userAgent,
  double? deviceMemoryGb,
  int maxTouchPoints = 0,
}) {
  final ua = userAgent.toLowerCase();
  final isIpadDesktopMode = ua.contains('macintosh') && maxTouchPoints > 1;
  final isMobileUa =
      ua.contains('iphone') ||
      ua.contains('ipad') ||
      ua.contains('ipod') ||
      ua.contains('android') ||
      ua.contains('mobile') ||
      ua.contains('crios') ||
      ua.contains('fxios') ||
      isIpadDesktopMode;
  final isLowMemory =
      deviceMemoryGb != null && deviceMemoryGb > 0 && deviceMemoryGb <= 4.0;
  return isMobileUa || isLowMemory;
}

/// Resolves the maximum number of concurrent folder transfer workers on Web,
/// mirroring `rust::api::resolve_wasm_worker_pool_size`:
/// - Mobile / iPadOS / `<= 4 GiB` RAM devices: capped to `1..=2` workers.
/// - Desktop browsers: capped to `2..=4` workers (default `4` when `hardwareConcurrency` is hidden).
int resolveRecommendedWebWorkerCount({
  required String userAgent,
  int? hardwareConcurrency,
  double? deviceMemoryGb,
  int maxTouchPoints = 0,
}) {
  final validCores = (hardwareConcurrency != null && hardwareConcurrency > 0)
      ? hardwareConcurrency
      : null;
  if (isMobileOrLowMemoryWebEnvironment(
    userAgent: userAgent,
    deviceMemoryGb: deviceMemoryGb,
    maxTouchPoints: maxTouchPoints,
  )) {
    return (validCores ?? 2).clamp(1, 2);
  }
  return (validCores ?? 4).clamp(2, 4);
}

/// Classification of File System Access API (`showOpenFilePicker` / `showSaveFilePicker` /
/// `showDirectoryPicker`) rejection errors in browsers.
enum WebPickerFailureKind {
  /// User clicked Cancel / Escape (`AbortError` `DOMException`): clean no-op, never show error UI.
  userCancelled,

  /// Browser blocked or lacks File System Access (`SecurityError`, `NotSupportedError`,
  /// `NotAllowedError`, cross-origin iframe, or disabled by browser policy): fall back to
  /// standard `<input type="file">` / `<a download>` / `<input webkitdirectory>` seamlessly.
  unsupportedOrBlocked,

  /// Unexpected I/O or runtime failure after handle acquisition.
  otherError,
}

/// Classifies an error name and message from `showOpenFilePicker` / `showSaveFilePicker` /
/// `showDirectoryPicker`.
WebPickerFailureKind classifyWebPickerFailure({
  String? errorName,
  required String errorMessage,
}) {
  final cleanName = (errorName ?? '').trim();
  final lowerName = cleanName.toLowerCase();
  final lowerMsg = errorMessage.toLowerCase();

  if (lowerName == 'aborterror' ||
      lowerMsg.contains('aborterror') ||
      lowerMsg.contains('the user aborted a request') ||
      lowerMsg.contains('user aborted')) {
    return WebPickerFailureKind.userCancelled;
  }

  if (lowerName == 'securityerror' ||
      lowerName == 'notsupportederror' ||
      lowerName == 'notallowederror' ||
      lowerName == 'typeerror' ||
      lowerMsg.contains('securityerror') ||
      lowerMsg.contains('notsupportederror') ||
      lowerMsg.contains('notallowederror') ||
      lowerMsg.contains('request is not allowed by the user agent') ||
      lowerMsg.contains('user gesture') ||
      lowerMsg.contains('user activation') ||
      lowerMsg.contains('not supported') ||
      lowerMsg.contains('showopenfilepicker is not a function') ||
      lowerMsg.contains('showsavefilepicker is not a function') ||
      lowerMsg.contains('showdirectorypicker is not a function')) {
    return WebPickerFailureKind.unsupportedOrBlocked;
  }

  return WebPickerFailureKind.otherError;
}
