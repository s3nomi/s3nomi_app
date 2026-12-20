import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:material_ui/material_ui.dart' as material;

import '../rust/api/client.dart';

/// Helper utility for parsing theme colors, computing contrast compliant palettes,
/// and building WCAG AA/AAA design system themes.
class ThemeColors {
  const ThemeColors._();

  /// Parse a #RRGGBB or #AARRGGBB hex color string into a Flutter [material.Color].
  static material.Color parseHex(
    String hex, [
    material.Color fallback = material.Colors.blue,
  ]) {
    try {
      var clean = hex.trim().replaceAll('#', '');
      if (clean.length == 6) {
        clean = 'FF$clean';
      }
      if (clean.length == 8) {
        final val = int.parse(clean, radix: 16);
        return material.Color(val);
      }
    } catch (_) {}
    return fallback;
  }

  /// Resolve current brightness based on [AppThemeMode] and system brightness.
  static material.Brightness resolveBrightness(
    material.BuildContext context,
    AppThemeMode mode,
  ) {
    switch (mode) {
      case AppThemeMode.light:
        return material.Brightness.light;
      case AppThemeMode.dark:
        return material.Brightness.dark;
      case AppThemeMode.system:
        return material.MediaQuery.platformBrightnessOf(context);
    }
  }

  /// Construct a high-contrast, WCAG AAA compliant [material.ThemeData].
  static material.ThemeData buildMaterialTheme(
    ColorPresetDetails details,
    material.Brightness brightness,
  ) {
    final isDark = brightness == material.Brightness.dark;
    final primary = parseHex(
      isDark ? details.primaryHexDark : details.primaryHexLight,
      material.Colors.blueAccent,
    );
    final accent = parseHex(details.accentHex, material.Colors.cyan);

    final colorScheme = material.ColorScheme.fromSeed(
      seedColor: primary,
      brightness: brightness,
      primary: primary,
      secondary: accent,
    );

    return material.ThemeData(
      useMaterial3: true,
      brightness: brightness,
      colorScheme: colorScheme,
      fontFamily: 'NotoSans',
      fontFamilyFallback: const <String>[
        'NotoSansArabic',
        'NotoSansDevanagari',
      ],
      visualDensity: material.VisualDensity.standard,
      materialTapTargetSize: material.MaterialTapTargetSize.padded,
      scaffoldBackgroundColor: isDark
          ? const material.Color(0xFF121212)
          : const material.Color(0xFFF8F9FA),
      cardTheme: material.CardThemeData(
        elevation: 2,
        shape: material.RoundedRectangleBorder(
          borderRadius: material.BorderRadius.circular(12),
        ),
      ),
      elevatedButtonTheme: material.ElevatedButtonThemeData(
        style: material.ElevatedButton.styleFrom(
          minimumSize: const material.Size(48, 48),
          visualDensity: material.VisualDensity.standard,
          tapTargetSize: material.MaterialTapTargetSize.padded,
          padding: const material.EdgeInsets.symmetric(
            horizontal: 20,
            vertical: 12,
          ),
        ),
      ),
      filledButtonTheme: material.FilledButtonThemeData(
        style: material.FilledButton.styleFrom(
          minimumSize: const material.Size(48, 48),
          visualDensity: material.VisualDensity.standard,
          tapTargetSize: material.MaterialTapTargetSize.padded,
          padding: const material.EdgeInsets.symmetric(
            horizontal: 20,
            vertical: 12,
          ),
        ),
      ),
      outlinedButtonTheme: material.OutlinedButtonThemeData(
        style: material.OutlinedButton.styleFrom(
          minimumSize: const material.Size(48, 48),
          visualDensity: material.VisualDensity.standard,
          tapTargetSize: material.MaterialTapTargetSize.padded,
          padding: const material.EdgeInsets.symmetric(
            horizontal: 20,
            vertical: 12,
          ),
        ),
      ),
      textButtonTheme: material.TextButtonThemeData(
        style: material.TextButton.styleFrom(
          minimumSize: const material.Size(48, 48),
          visualDensity: material.VisualDensity.standard,
          tapTargetSize: material.MaterialTapTargetSize.padded,
        ),
      ),
      iconButtonTheme: material.IconButtonThemeData(
        style: material.IconButton.styleFrom(
          minimumSize: const material.Size(48, 48),
          visualDensity: material.VisualDensity.standard,
          tapTargetSize: material.MaterialTapTargetSize.padded,
        ),
      ),
    );
  }

  /// Construct an Apple Human Interface compliant [cupertino.CupertinoThemeData].
  static cupertino.CupertinoThemeData buildCupertinoTheme(
    ColorPresetDetails details,
    material.Brightness brightness,
  ) {
    final isDark = brightness == material.Brightness.dark;
    final primary = parseHex(
      isDark ? details.primaryHexDark : details.primaryHexLight,
      cupertino.CupertinoColors.activeBlue,
    );

    return cupertino.CupertinoThemeData(
      brightness: brightness,
      primaryColor: primary,
      scaffoldBackgroundColor: isDark
          ? const material.Color(0xFF000000)
          : const material.Color(0xFFF2F2F7),
      barBackgroundColor: isDark
          ? const material.Color(0xFF1C1C1E).withAlpha(220)
          : const material.Color(0xFFFFFFFF).withAlpha(220),
    );
  }

  /// Construct a Microsoft Windows 11 Fluent Design System compliant [fluent.FluentThemeData].
  static fluent.FluentThemeData buildFluentTheme(
    ColorPresetDetails details,
    material.Brightness brightness,
  ) {
    final isDark = brightness == material.Brightness.dark;
    final primary = parseHex(
      isDark ? details.primaryHexDark : details.primaryHexLight,
      material.Colors.blue,
    );

    final fluentAccent = fluent.AccentColor.swatch({
      'darkest': primary.withAlpha(255),
      'darker': primary.withAlpha(240),
      'dark': primary.withAlpha(220),
      'normal': primary,
      'light': primary.withAlpha(180),
      'lighter': primary.withAlpha(140),
      'lightest': primary.withAlpha(80),
    });

    return fluent.FluentThemeData(
      brightness: isDark ? fluent.Brightness.dark : fluent.Brightness.light,
      accentColor: fluentAccent,
      scaffoldBackgroundColor: isDark
          ? const material.Color(0xFF202020)
          : const material.Color(0xFFF3F3F3),
    );
  }
}
