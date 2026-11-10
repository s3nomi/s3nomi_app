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

  static FocusNode? _pendingTriggerFocus;

  /// Records the [FocusNode] of the control that triggered a dialog, popup menu,
  /// or view transition so focus can be restored when returning.
  static void recordTriggerFocus(FocusNode? node) {
    if (node != null) {
      _pendingTriggerFocus = node;
    }
  }

  /// Consumes and returns the most recently recorded trigger [FocusNode].
  static FocusNode? consumeTriggerFocus() {
    final node = _pendingTriggerFocus;
    _pendingTriggerFocus = null;
    return node;
  }

  /// Restores keyboard focus to [node] (or [fallback] if [node] cannot accept focus),
  /// attempting both immediately and in a post-frame callback so focus survives
  /// modal route pop transitions and IndexedStack view switches.
  static void restoreFocus(FocusNode? node, [FocusNode? fallback]) {
    bool tryRequest(FocusNode? target) {
      if (target == null) return false;
      try {
        if (target.context != null && target.canRequestFocus) {
          target.requestFocus();
          return true;
        }
      } catch (_) {}
      return false;
    }

    void attempt() {
      if (!tryRequest(node)) {
        tryRequest(fallback);
      }
    }

    attempt();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      attempt();
    });
  }
}
