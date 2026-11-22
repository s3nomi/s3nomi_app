import 'dart:async' show unawaited;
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
      unawaited(
        SemanticsService.sendAnnouncement(
          view,
          message,
          textDirection,
          assertiveness: assertiveness,
        ),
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
        final ctx = target.context;
        if (ctx != null &&
            ctx.mounted &&
            target.enclosingScope != null &&
            target.canRequestFocus) {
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

/// Tracks a dialog-scoped [TextEditingController] and [FocusNode] so they are
/// deterministically disposed once the dialog route unmounts (after descendant
/// [EditableText] widgets have detached their listeners), or immediately if the
/// dialog never mounted.
class DialogResourceTracker {
  final TextEditingController controller;
  final FocusNode focusNode;
  bool _mounted = false;
  bool _disposed = false;

  DialogResourceTracker({
    TextEditingController? controller,
    FocusNode? focusNode,
  }) : controller = controller ?? TextEditingController(),
       focusNode = focusNode ?? FocusNode();

  bool get isDisposed => _disposed;

  void markMounted() {
    _mounted = true;
  }

  void disposeNow() {
    if (_disposed) return;
    _disposed = true;
    controller.dispose();
    focusNode.dispose();
  }

  void disposeIfNeverMounted() {
    if (!_mounted) {
      disposeNow();
    }
  }
}

/// Wraps a dialog widget tree and disposes [tracker] when the dialog route
/// finishes its exit transition and unmounts after all descendant inputs.
class DialogResourceScope extends StatefulWidget {
  final DialogResourceTracker tracker;
  final Widget child;

  const DialogResourceScope({
    super.key,
    required this.tracker,
    required this.child,
  });

  @override
  State<DialogResourceScope> createState() => _DialogResourceScopeState();
}

class _DialogResourceScopeState extends State<DialogResourceScope> {
  @override
  void initState() {
    super.initState();
    widget.tracker.markMounted();
  }

  @override
  void dispose() {
    widget.tracker.disposeNow();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
