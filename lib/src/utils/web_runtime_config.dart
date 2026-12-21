/// Pure-Dart Web runtime policy helpers shared across `platform_io_web.dart`
/// and headless VM unit tests (`flutter test`).
library;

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
