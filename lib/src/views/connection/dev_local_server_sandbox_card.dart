import 'package:flutter/foundation.dart' show ValueListenable;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';

/// Developer-only local `s3nomi --devnet` sandbox launcher card rendered on
/// desktop debug/test builds (`29.9`, `30.18`).
class DevLocalServerSandboxCard extends StatelessWidget {
  final S3NomiSession session;
  final ValueListenable<bool> hasTrackedServerListenable;
  final bool isStartingServer;
  final bool isBusy;
  final FocusNode startButtonFocusNode;
  final FocusNode resetButtonFocusNode;
  final VoidCallback onStartLocalServer;
  final VoidCallback onResetLocalDevSandbox;

  const DevLocalServerSandboxCard({
    super.key,
    required this.session,
    required this.hasTrackedServerListenable,
    required this.isStartingServer,
    required this.isBusy,
    required this.startButtonFocusNode,
    required this.resetButtonFocusNode,
    required this.onStartLocalServer,
    required this.onResetLocalDevSandbox,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final isDark = theme.brightness == Brightness.dark;
    final accentFg = isDark ? Colors.tealAccent.shade100 : Colors.teal.shade900;

    return Card(
      key: AppKeys.cardDevLocalServerSandbox,
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: accentFg.withAlpha(140)),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14.0),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Semantics(
              header: true,
              child: Row(
                children: [
                  Icon(Icons.science_outlined, size: 18, color: accentFg),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l10n.devServerSandboxSectionTitle,
                      style: theme.textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.bold,
                        color: accentFg,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 8),
            Text(
              l10n.devServerSandboxNotice,
              key: AppKeys.noticeDevServerSandbox,
              style: TextStyle(
                fontSize: 12,
                color: isDark ? Colors.grey.shade300 : Colors.grey.shade800,
              ),
            ),
            const SizedBox(height: 12),
            Semantics(
              key: AppKeys.btnStartLocalServer,
              button: true,
              attributedLabel: AppAccessibility.attributed(
                context,
                isStartingServer
                    ? l10n.startingLocalServerSemantic
                    : l10n.startLocalServerSemantic,
              ),
              child: FilledButton(
                focusNode: startButtonFocusNode,
                style: FilledButton.styleFrom(
                  backgroundColor: Colors.teal.shade700,
                  foregroundColor: Colors.white,
                  minimumSize: const Size(double.infinity, 48),
                  visualDensity: VisualDensity.standard,
                  tapTargetSize: MaterialTapTargetSize.padded,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 16,
                    vertical: 12,
                  ),
                ),
                onPressed: isBusy ? null : onStartLocalServer,
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    isStartingServer
                        ? const SizedBox(
                            width: 18,
                            height: 18,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              color: Colors.white,
                            ),
                          )
                        : const Icon(Icons.rocket_launch_outlined),
                    const SizedBox(width: 8),
                    Flexible(
                      child: Text(
                        isStartingServer
                            ? l10n.startingLocalServerButton
                            : l10n.startLocalServerButton,
                        textAlign: TextAlign.center,
                        style: const TextStyle(fontWeight: FontWeight.bold),
                      ),
                    ),
                  ],
                ),
              ),
            ),
            ValueListenableBuilder<bool>(
              valueListenable: hasTrackedServerListenable,
              builder: (context, _, _) {
                final hasTracked =
                    !session.isDisposed && session.getSpawnedServer() != null;
                if (!hasTracked) {
                  return const SizedBox.shrink();
                }
                return Padding(
                  padding: const EdgeInsets.only(top: 10),
                  child: Semantics(
                    button: true,
                    attributedLabel: AppAccessibility.attributed(
                      context,
                      l10n.resetLocalDevSandboxSemantic,
                    ),
                    child: OutlinedButton(
                      key: AppKeys.btnResetLocalDevSandbox,
                      focusNode: resetButtonFocusNode,
                      style: OutlinedButton.styleFrom(
                        minimumSize: const Size(double.infinity, 48),
                        visualDensity: VisualDensity.standard,
                        tapTargetSize: MaterialTapTargetSize.padded,
                        padding: const EdgeInsets.symmetric(
                          horizontal: 14,
                          vertical: 10,
                        ),
                        foregroundColor: theme.colorScheme.error,
                      ),
                      onPressed: isBusy ? null : onResetLocalDevSandbox,
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Icon(Icons.delete_sweep_outlined, size: 18),
                          const SizedBox(width: 8),
                          Flexible(
                            child: Text(
                              l10n.resetLocalDevSandboxButton,
                              textAlign: TextAlign.center,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                );
              },
            ),
          ],
        ),
      ),
    );
  }
}
