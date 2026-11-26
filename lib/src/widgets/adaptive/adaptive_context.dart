import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart' show defaultTargetPlatform, immutable;
import 'package:material_ui/material_ui.dart';

import '../../rust/api/client.dart';

/// Inherited shell scope injected above the root [Navigator] by [MaterialShell],
/// [CupertinoShell], and [FluentShell] so descendant views, dialogs, and modal
/// sheets can resolve the active [AppDesignSystem] without carrying a session
/// reference or duplicating platform checks.
class AdaptiveShellScope extends InheritedWidget {
  final AppDesignSystem designSystem;

  const AdaptiveShellScope({
    super.key,
    required this.designSystem,
    required super.child,
  });

  static AppDesignSystem? maybeOf(BuildContext context) {
    return context
        .dependOnInheritedWidgetOfExactType<AdaptiveShellScope>()
        ?.designSystem;
  }

  @override
  bool updateShouldNotify(AdaptiveShellScope oldWidget) =>
      designSystem != oldWidget.designSystem;
}

/// Resolved design-system tokens, typography, brightness, high-contrast status
/// colors, and extension-aware file iconography for the active shell.
@immutable
class AdaptiveShellStyle {
  static const String cupertinoFontFamily = '.SF Pro Text';
  static const String fluentFontFamily = 'Segoe UI';
  static const String cupertinoMonoFontFamily = 'Menlo';
  static const String fluentMonoFontFamily = 'Cascadia Code';
  static const String materialMonoFontFamily = 'monospace';

  /// WCAG AAA destructive button background (`#991B1B`, `8.31:1` contrast with white).
  static const Color destructiveButtonBackground = Color(0xFF991B1B);

  final AppDesignSystem designSystem;
  final bool isDark;

  const AdaptiveShellStyle({required this.designSystem, required this.isDark});

  bool get isCupertino => designSystem == AppDesignSystem.cupertino;
  bool get isFluent => designSystem == AppDesignSystem.fluent;
  bool get isMaterial => !isCupertino && !isFluent;

  /// Native UI proportional font family (`'.SF Pro Text'` on Cupertino,
  /// `'Segoe UI'` on Fluent, `null` / platform default on Material).
  String? get fontFamily =>
      fontFamilyFor(isCupertino: isCupertino, isFluent: isFluent);

  /// Native UI monospace font family (`'Menlo'` on Cupertino,
  /// `'Cascadia Code'` on Fluent, `'monospace'` on Material).
  String get monoFontFamily =>
      monoFontFamilyFor(isCupertino: isCupertino, isFluent: isFluent);

  static String? fontFamilyFor({
    required bool isCupertino,
    required bool isFluent,
  }) {
    if (isCupertino) return cupertinoFontFamily;
    if (isFluent) return fluentFontFamily;
    return null;
  }

  static String monoFontFamilyFor({
    required bool isCupertino,
    required bool isFluent,
  }) {
    if (isCupertino) return cupertinoMonoFontFamily;
    if (isFluent) return fluentMonoFontFamily;
    return materialMonoFontFamily;
  }

  /// WCAG AAA (`>= 7.0:1`) high-contrast foreground for the active gateway / devnet pill.
  Color get devnetBadgeForeground =>
      isDark ? const Color(0xFF69F0AE) : const Color(0xFF0A4719);

  /// WCAG AAA (`>= 7.0:1` on list/scaffold surfaces) high-contrast foreground for spooled / amber status badges.
  Color get spooledBadgeForeground =>
      isDark ? Colors.amber.shade300 : const Color(0xFF78350F);

  /// High-contrast border color for spooled badges.
  Color get spooledBadgeBorder =>
      isDark ? Colors.amber.shade400 : Colors.amber.shade700;

  /// WCAG AAA (`>= 7.0:1`) high-contrast foreground for error banners and inline error text.
  Color get errorForeground =>
      isDark ? const Color(0xFFFECACA) : const Color(0xFF7F1D1D);

  /// WCAG AAA (`>= 7.0:1`) high-contrast foreground for warning/confirmation banners.
  Color get warningForeground =>
      isDark ? Colors.amber.shade200 : const Color(0xFF5C2808);

  /// WCAG AAA (`>= 7.0:1`) high-contrast foreground for verified/success badges.
  Color get successForeground =>
      isDark ? const Color(0xFF86EFAC) : const Color(0xFF0A4719);

  /// WCAG AAA (`>= 7.0:1`) high-contrast muted secondary text color.
  Color get mutedTextColor =>
      isDark ? const Color(0xFFE5E7EB) : const Color(0xFF374151);

  /// Shell-appropriate border radius for compact toolbar pills.
  BorderRadius get pillBorderRadius => isCupertino
      ? BorderRadius.circular(8)
      : (isFluent ? BorderRadius.circular(4) : BorderRadius.circular(6));

  /// Subtle translucent background for compact toolbar pills.
  Color get subtlePillBackground => isCupertino
      ? (isDark ? const Color(0x1F2C2C2E) : const Color(0x0F000000))
      : (isFluent
            ? (isDark ? const Color(0x1F2B2B2B) : const Color(0x0A000000))
            : Colors.transparent);

  /// Extension-aware object icon matching the active design system.
  IconData fileIconForKey(String key) {
    final lower = key.toLowerCase();
    final isDoc =
        lower.endsWith('.txt') ||
        lower.endsWith('.md') ||
        lower.endsWith('.doc');
    final isImage =
        lower.endsWith('.png') ||
        lower.endsWith('.jpg') ||
        lower.endsWith('.svg');
    final isCodeOrStructured =
        lower.endsWith('.json') ||
        lower.endsWith('.yaml') ||
        lower.endsWith('.xml') ||
        lower.endsWith('.rs') ||
        lower.endsWith('.dart') ||
        lower.endsWith('.js');
    final isArchive =
        lower.endsWith('.zip') ||
        lower.endsWith('.tar') ||
        lower.endsWith('.gz');

    if (isCupertino) {
      if (isDoc) return cupertino.CupertinoIcons.doc_text;
      if (isImage) return cupertino.CupertinoIcons.photo;
      if (isCodeOrStructured) {
        return cupertino.CupertinoIcons.chevron_left_slash_chevron_right;
      }
      if (isArchive) return cupertino.CupertinoIcons.archivebox;
      return cupertino.CupertinoIcons.lock_fill;
    }
    if (isFluent) {
      if (isDoc) return fluent.FluentIcons.page;
      if (isImage) return fluent.FluentIcons.photo2;
      if (isCodeOrStructured) return fluent.FluentIcons.code;
      if (isArchive) return fluent.FluentIcons.archive;
      return fluent.FluentIcons.lock;
    }
    if (isDoc) return Icons.description_outlined;
    if (isImage) return Icons.image_outlined;
    if (isCodeOrStructured) return Icons.data_object_outlined;
    if (isArchive) return Icons.folder_zip_outlined;
    return Icons.lock;
  }

  /// Builds the leading [Icon] widget for an S3 object row.
  Widget buildFileLeadingIcon(String key) {
    final iconData = fileIconForKey(key);
    if (isCupertino) {
      return Icon(
        iconData,
        color: cupertino.CupertinoColors.activeBlue,
        size: 26,
      );
    }
    if (isFluent) {
      return Icon(iconData, color: Colors.blueAccent, size: 24);
    }
    return Icon(iconData, color: Colors.blueAccent);
  }

  /// Returns `true` when both [fluent.FluentTheme] and [fluent.FluentLocalizations]
  /// are mounted above [context], allowing `fluent.showDialog` / `ContentDialog`
  /// to be presented safely without failing framework assertions in bare
  /// `MaterialApp` test harnesses.
  static bool canPresentFluentModal(BuildContext context) {
    return fluent.FluentTheme.maybeOf(context) != null &&
        Localizations.of<fluent.FluentLocalizations>(
              context,
              fluent.FluentLocalizations,
            ) !=
            null;
  }

  static AppDesignSystem _resolveAmbientOrSessionSystem(
    BuildContext context, {
    S3NomiSession? session,
  }) {
    if (session != null && !session.isDisposed) {
      final active = session.activeDesignSystem(
        osName: defaultTargetPlatform.name,
      );
      return active == AppDesignSystem.auto ? AppDesignSystem.material : active;
    }
    final scoped = AdaptiveShellScope.maybeOf(context);
    if (scoped != null) {
      return scoped == AppDesignSystem.auto ? AppDesignSystem.material : scoped;
    }
    if (fluent.FluentTheme.maybeOf(context) != null) {
      return AppDesignSystem.fluent;
    }
    final inheritedCupertino = context
        .dependOnInheritedWidgetOfExactType<
          cupertino.InheritedCupertinoTheme
        >();
    if (context.findAncestorWidgetOfExactType<cupertino.CupertinoApp>() !=
            null ||
        (inheritedCupertino != null &&
            inheritedCupertino.theme.data
                is! MaterialBasedCupertinoThemeData)) {
      return AppDesignSystem.cupertino;
    }
    return AppDesignSystem.material;
  }

  /// Resolves the active [AppDesignSystem] from explicit overrides, [session],
  /// an ancestor [AdaptiveShellScope], or ambient theme widgets.
  static AppDesignSystem resolveDesignSystem(
    BuildContext context, {
    S3NomiSession? session,
    bool? isCupertino,
    bool? isFluent,
  }) {
    if (isCupertino == true) return AppDesignSystem.cupertino;
    if (isFluent == true) return AppDesignSystem.fluent;
    if (isCupertino == false && isFluent == false) {
      return AppDesignSystem.material;
    }
    final candidate = _resolveAmbientOrSessionSystem(context, session: session);
    if (isCupertino == false && candidate == AppDesignSystem.cupertino) {
      return AppDesignSystem.material;
    }
    if (isFluent == false && candidate == AppDesignSystem.fluent) {
      return AppDesignSystem.material;
    }
    return candidate;
  }

  /// Resolves whether [context] is currently rendering in dark mode across
  /// Material, Cupertino, and Fluent theme hierarchies.
  static bool resolveIsDark(
    BuildContext context, {
    AppDesignSystem? designSystem,
    bool? isCupertino,
    bool? isFluent,
  }) {
    final effective =
        designSystem ??
        resolveDesignSystem(
          context,
          isCupertino: isCupertino,
          isFluent: isFluent,
        );
    final hasExplicitMaterialTheme =
        context.findAncestorWidgetOfExactType<Theme>() != null;
    final materialDark = hasExplicitMaterialTheme
        ? Theme.of(context).brightness == Brightness.dark
        : Theme.maybeBrightnessOf(context) == Brightness.dark;
    if (effective == AppDesignSystem.cupertino) {
      final cupertinoBrightness = cupertino.CupertinoTheme.of(context)
          .brightness;
      if (cupertinoBrightness != null) {
        return cupertinoBrightness == Brightness.dark;
      }
      if (hasExplicitMaterialTheme) {
        return materialDark;
      }
      return cupertino.CupertinoTheme.maybeBrightnessOf(context) ==
          Brightness.dark;
    }
    if (effective == AppDesignSystem.fluent) {
      final fluentBrightness = fluent.FluentTheme.maybeOf(context)?.brightness;
      if (fluentBrightness != null) {
        return fluentBrightness == fluent.Brightness.dark;
      }
      return materialDark;
    }
    return materialDark;
  }

  /// Resolves the complete [AdaptiveShellStyle] for [context].
  static AdaptiveShellStyle of(
    BuildContext context, {
    S3NomiSession? session,
    bool? isCupertino,
    bool? isFluent,
  }) {
    final system = resolveDesignSystem(
      context,
      session: session,
      isCupertino: isCupertino,
      isFluent: isFluent,
    );
    final dark = resolveIsDark(context, designSystem: system);
    return AdaptiveShellStyle(designSystem: system, isDark: dark);
  }
}

/// Ergonomic [BuildContext] accessors for [AdaptiveShellStyle].
extension AdaptiveContext on BuildContext {
  AdaptiveShellStyle get adaptiveStyle => AdaptiveShellStyle.of(this);

  AdaptiveShellStyle adaptiveStyleFor({
    S3NomiSession? session,
    bool? isCupertino,
    bool? isFluent,
  }) => AdaptiveShellStyle.of(
    this,
    session: session,
    isCupertino: isCupertino,
    isFluent: isFluent,
  );

  bool get isDarkMode => AdaptiveShellStyle.resolveIsDark(this);

  String? get nativeFontFamily => adaptiveStyle.fontFamily;
}
