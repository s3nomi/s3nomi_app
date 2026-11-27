import 'package:flutter_test/flutter_test.dart';

/// Pumps real async event-loop callbacks and widget frames until [finder]
/// matches at least one widget (or [maxIterations] elapses).
Future<void> pumpUntilFound(
  WidgetTester tester,
  Finder finder, {
  int maxIterations = 60,
  Duration step = const Duration(milliseconds: 50),
}) async {
  for (var i = 0; i < maxIterations; i++) {
    await tester.runAsync(() => Future<void>.delayed(step));
    await tester.pump(step);
    if (finder.evaluate().isNotEmpty) {
      return;
    }
  }
}

extension AsyncPump on WidgetTester {
  /// Like [pumpAndSettle], but also lets real (non-fake-async) futures such as
  /// flutter_rust_bridge calls running on Rust worker threads complete.
  /// Interleaves real-time waits with frame pumps until no frames are pending.
  Future<void> pumpAndSettleAsync({int maxIterations = 100}) async {
    for (var i = 0; i < maxIterations; i++) {
      await runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 50)),
      );
      await pump(const Duration(milliseconds: 100));
      if (i >= 2 && !binding.hasScheduledFrame) return;
    }
  }

  Future<void> pumpUntilWidgetFound(
    Finder finder, {
    int maxIterations = 60,
    Duration step = const Duration(milliseconds: 50),
  }) {
    return pumpUntilFound(
      this,
      finder,
      maxIterations: maxIterations,
      step: step,
    );
  }
}
