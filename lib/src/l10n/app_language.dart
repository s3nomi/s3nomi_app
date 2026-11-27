import 'dart:ui' show Locale, PlatformDispatcher, TextDirection;

import '../rust/api/client.dart';

/// User-selectable UI language preference (`system` resolves from the host
/// platform's preferred locale list on first start, matching `AppThemeMode.system`).
enum AppLanguagePreference { system, en, es, ar, zh, ru, hi }

/// Canonical supported UI locales across S3nomi (`en`, `es`, `ar`, `zh`, `ru`, `hi`).
const List<Locale> s3nomiSupportedLocales = <Locale>[
  Locale('en'),
  Locale('es'),
  Locale('ar'),
  Locale('zh'),
  Locale('ru'),
  Locale('hi'),
];

const Set<String> _supportedLanguageCodes = <String>{
  'en',
  'es',
  'ar',
  'zh',
  'ru',
  'hi',
};

const Set<String> _rtlLanguageCodes = <String>{
  'ar',
  'dv',
  'fa',
  'he',
  'iw',
  'ps',
  'ug',
  'ur',
  'yi',
};

/// Normalizes a raw BCP-47 / ISO-639 language tag (e.g. `es-MX`, `zh_Hans_CN`,
/// `cmn`, `ar-SA`, `hi-IN`, `ru-RU`) to one of the supported base language codes,
/// or returns `''` when unsupported.
String normalizeSupportedLanguageCode(String? rawCode) {
  if (rawCode == null || rawCode.trim().isEmpty) return '';
  final primary = rawCode.trim().split(RegExp(r'[-_]')).first.toLowerCase();
  if (primary == 'cmn' || primary == 'yue') {
    return 'zh';
  }
  return _supportedLanguageCodes.contains(primary) ? primary : '';
}

/// Resolves the best matching supported [Locale] from the platform's ordered
/// system locale preferences, falling back to English (`Locale('en')`) when no
/// preferred system language is supported.
Locale resolveSystemLocale([Iterable<Locale>? systemLocales]) {
  final candidates = systemLocales != null && systemLocales.isNotEmpty
      ? systemLocales
      : (PlatformDispatcher.instance.locales.isNotEmpty
            ? PlatformDispatcher.instance.locales
            : <Locale>[PlatformDispatcher.instance.locale]);
  for (final candidate in candidates) {
    final matched = normalizeSupportedLanguageCode(candidate.languageCode);
    if (matched.isNotEmpty) {
      return Locale(matched);
    }
  }
  return const Locale('en');
}

/// Resolves the effective [Locale] for [preference], consulting [systemLocales]
/// when [preference] is [AppLanguagePreference.system].
Locale resolveEffectiveLocale({
  required AppLanguagePreference preference,
  Iterable<Locale>? systemLocales,
}) {
  switch (preference) {
    case AppLanguagePreference.system:
      return resolveSystemLocale(systemLocales);
    case AppLanguagePreference.en:
      return const Locale('en');
    case AppLanguagePreference.es:
      return const Locale('es');
    case AppLanguagePreference.ar:
      return const Locale('ar');
    case AppLanguagePreference.zh:
      return const Locale('zh');
    case AppLanguagePreference.ru:
      return const Locale('ru');
    case AppLanguagePreference.hi:
      return const Locale('hi');
  }
}

/// Returns `true` when [locale] uses right-to-left script directionality (e.g. Arabic `ar`).
bool isRtlLocale(Locale? locale) {
  if (locale == null) return false;
  final primary = locale.languageCode
      .trim()
      .split(RegExp(r'[-_]'))
      .first
      .toLowerCase();
  return _rtlLanguageCodes.contains(primary);
}

/// Resolves [TextDirection.rtl] for RTL locales (Arabic) and [TextDirection.ltr] otherwise.
TextDirection textDirectionForLocale(Locale? locale) =>
    isRtlLocale(locale) ? TextDirection.rtl : TextDirection.ltr;

final Expando<AppLanguagePreference> _sessionLanguagePrefs =
    Expando<AppLanguagePreference>('s3nomiLanguagePreference');

/// Attaches non-sensitive UI language preference state to [S3NomiSession]
/// without altering Rust FFI / WASM session signatures, defaulting to
/// [AppLanguagePreference.system] on first start.
extension S3NomiSessionLanguageX on S3NomiSession {
  AppLanguagePreference getLanguagePreference() =>
      _sessionLanguagePrefs[this] ?? AppLanguagePreference.system;

  void setLanguagePreference({required AppLanguagePreference preference}) {
    _sessionLanguagePrefs[this] = preference;
  }

  Locale resolveSessionLocale({Iterable<Locale>? systemLocales}) =>
      resolveEffectiveLocale(
        preference: getLanguagePreference(),
        systemLocales: systemLocales,
      );
}
