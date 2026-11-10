import 'package:flutter/widgets.dart';
import 'app_localizations.dart';
import 'app_localizations_en.dart';

export 'app_localizations.dart';
export 'app_localizations_en.dart';
export 'app_localizations_es.dart';

final AppLocalizations _fallbackLocalizations = AppLocalizationsEn();

extension AppLocalizationsX on BuildContext {
  AppLocalizations get l10n => AppLocalizations.of(this) ?? _fallbackLocalizations;
}
