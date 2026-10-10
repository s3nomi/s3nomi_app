import 'package:flutter/material.dart';
import 'package:flutter/semantics.dart';

/// Helper utility for accessible screen reader announcements and semantic events.
/// Uses the modern multi-window compatible [SemanticsService.sendAnnouncement].
class AppAccessibility {
  const AppAccessibility._();

  static void announce(
    BuildContext context,
    String message, {
    Assertiveness assertiveness = Assertiveness.polite,
    TextDirection textDirection = TextDirection.ltr,
  }) {
    final view = View.maybeOf(context);
    if (view != null) {
      SemanticsService.sendAnnouncement(
        view,
        message,
        textDirection,
        assertiveness: assertiveness,
      );
    }
  }
}
