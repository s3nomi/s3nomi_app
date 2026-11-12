import 'package:flutter_test/flutter_test.dart';

extension AsyncPump on WidgetTester {
  /// Like [pumpAndSettle], but also lets real (non-fake-async) futures such as
  /// flutter_rust_bridge calls running on Rust worker threads complete.
  /// Interleaves real-time waits with frame pumps until no frames are pending.
  Future<void> pumpAndSettleAsync({int maxIterations = 100}) async {
    for (var i = 0; i < maxIterations; i++) {
      await runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
      await pump(const Duration(milliseconds: 100));
      if (i >= 2 && !binding.hasScheduledFrame) return;
    }
  }
}
