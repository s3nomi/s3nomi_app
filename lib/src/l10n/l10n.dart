import 'package:cupertino_ui/cupertino_ui.dart'
    show GlobalCupertinoLocalizations;
import 'package:flutter/widgets.dart';
import 'package:flutter_localizations/flutter_localizations.dart'
    show GlobalWidgetsLocalizations;
import 'package:material_ui/material_ui.dart' show GlobalMaterialLocalizations;

import 'app_localizations.dart';
import 'app_localizations_en.dart';

export 'app_language.dart';
export 'app_localizations.dart';
export 'app_localizations_ar.dart';
export 'app_localizations_en.dart';
export 'app_localizations_es.dart';
export 'app_localizations_hi.dart';
export 'app_localizations_ru.dart';
export 'app_localizations_zh.dart';

/// Localization delegates aligned with decoupled `package:material_ui` and
/// `package:cupertino_ui` plus `AppLocalizations` across all supported locales.
const List<LocalizationsDelegate<dynamic>> s3nomiLocalizationsDelegates =
    <LocalizationsDelegate<dynamic>>[
      AppLocalizations.delegate,
      GlobalMaterialLocalizations.delegate,
      GlobalCupertinoLocalizations.delegate,
      GlobalWidgetsLocalizations.delegate,
    ];

final AppLocalizations _fallbackLocalizations = AppLocalizationsEn();

extension AppLocalizationsX on BuildContext {
  AppLocalizations get l10n =>
      AppLocalizations.of(this) ?? _fallbackLocalizations;
}
