import 'package:flutter/foundation.dart' show defaultTargetPlatform;
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/diagnostic_logger.dart';

/// Zero-telemetry local diagnostic ring-buffer viewer, Out-of-Band P2P read
/// routing telemetry summary (`34.4`), and clipboard exporter for `SettingsView`
/// (`30.18`), scoped via [ListenableBuilder] so log updates never rebuild
/// unrelated appearance or quota sections.
class SettingsDiagnosticsCard extends StatelessWidget {
  final S3NomiSession? session;

  const SettingsDiagnosticsCard({super.key, this.session});

  OobReadTelemetrySnapshot? _readOobTelemetry() {
    final activeSession = session;
    if (activeSession == null || activeSession.isDisposed) return null;
    try {
      return activeSession.getOobReadTelemetry();
    } catch (_) {
      return null;
    }
  }

  Widget _buildTelemetryStatTile(
    BuildContext context, {
    required Key statKey,
    required String label,
    required BigInt count,
    required ThemeData theme,
  }) {
    final valueText = '$count';
    return Semantics(
      container: true,
      key: statKey,
      attributedLabel: AppAccessibility.attributed(
        context,
        '$label: $valueText',
      ),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        decoration: BoxDecoration(
          color: theme.colorScheme.surfaceContainerHighest.withAlpha(110),
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: theme.colorScheme.outlineVariant),
        ),
        child: Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 12,
          runSpacing: 4,
          children: [
            Text(
              label,
              style: theme.textTheme.bodySmall?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            Text(
              valueText,
              style: theme.textTheme.titleSmall?.copyWith(
                fontFamily: 'monospace',
                fontWeight: FontWeight.bold,
                color: theme.colorScheme.primary,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Future<void> _handleCopyDiagnostics(BuildContext context) async {
    final l10n = context.l10n;
    final report = AppDiagnosticLogger.instance.exportReport(
      platform: defaultTargetPlatform.name,
    );
    await Clipboard.setData(ClipboardData(text: report));
    if (!context.mounted) return;
    AppAccessibility.announce(context, l10n.diagnosticReportCopiedAnnouncement);
    ScaffoldMessenger.maybeOf(context)?.showSnackBar(
      SnackBar(
        key: AppKeys.snackbarDiagnosticsCopied,
        content: Text(l10n.diagnosticReportCopiedSnackbar),
        duration: const Duration(seconds: 3),
      ),
    );
  }

  void _handleClearDiagnostics(BuildContext context) {
    final l10n = context.l10n;
    AppDiagnosticLogger.instance.clear();
    AppAccessibility.announce(context, l10n.diagnosticLogsClearedAnnouncement);
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);

    return ListenableBuilder(
      listenable: AppDiagnosticLogger.instance,
      builder: (context, _) {
        final entries = AppDiagnosticLogger.instance.listEntries();
        final previewEntries = entries.take(20).toList(growable: false);
        final oobTelemetry = _readOobTelemetry();

        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (oobTelemetry != null) ...[
              Semantics(
                header: true,
                child: Text(
                  l10n.oobTelemetrySectionTitle,
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ),
              const SizedBox(height: 8),
              Card(
                key: AppKeys.cardOobReadTelemetry,
                elevation: 0,
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(12),
                  side: BorderSide(color: theme.colorScheme.outlineVariant),
                ),
                child: Padding(
                  padding: const EdgeInsets.all(14.0),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      _buildTelemetryStatTile(
                        context,
                        statKey: AppKeys.statOobReadsCompleted,
                        label: l10n.oobReadsCompletedLabel,
                        count: oobTelemetry.oobReadsCompleted,
                        theme: theme,
                      ),
                      const SizedBox(height: 8),
                      _buildTelemetryStatTile(
                        context,
                        statKey: AppKeys.statGatewaySpooledFallbacks,
                        label: l10n.gatewaySpooledFallbacksLabel,
                        count: oobTelemetry.gatewaySpooledFallbacks,
                        theme: theme,
                      ),
                      const SizedBox(height: 8),
                      _buildTelemetryStatTile(
                        context,
                        statKey: AppKeys.statGatewayUdpBlockedFallbacks,
                        label: l10n.gatewayUdpBlockedFallbacksLabel,
                        count: oobTelemetry.gatewayUdpBlockedFallbacks,
                        theme: theme,
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 20),
            ],
            Semantics(
              header: true,
              child: Text(
                l10n.diagnosticsSectionTitle,
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.bold,
                ),
              ),
            ),
            const SizedBox(height: 4),
            Text(
              l10n.diagnosticsSectionSubtitle,
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 8),
            Card(
              key: AppKeys.cardDiagnosticLogs,
              elevation: 0,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(12),
                side: BorderSide(color: theme.colorScheme.outlineVariant),
              ),
              child: Padding(
                padding: const EdgeInsets.all(14.0),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        Icon(
                          Icons.bug_report_outlined,
                          size: 20,
                          color: theme.colorScheme.primary,
                        ),
                        Text(
                          l10n.diagnosticsCountBadge(entries.length),
                          key: AppKeys.textDiagnosticLogCount,
                          style: theme.textTheme.labelLarge?.copyWith(
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 10),
                    if (previewEntries.isEmpty)
                      Text(
                        l10n.diagnosticsEmptyMessage,
                        key: AppKeys.textDiagnosticsEmpty,
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: theme.colorScheme.onSurfaceVariant,
                        ),
                      )
                    else
                      ConstrainedBox(
                        constraints: const BoxConstraints(maxHeight: 220),
                        child: SingleChildScrollView(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              for (var i = 0; i < previewEntries.length; i++)
                                Padding(
                                  padding: EdgeInsets.only(
                                    bottom: i + 1 < previewEntries.length
                                        ? 8.0
                                        : 0.0,
                                  ),
                                  child: Semantics(
                                    container: true,
                                    key: AppKeys.diagnosticLogEntry(i),
                                    attributedLabel:
                                        AppAccessibility.attributed(
                                          context,
                                          l10n.diagnosticEntrySemantic(
                                            '${previewEntries[i].id}',
                                            previewEntries[i].source,
                                            previewEntries[i].timestampUtc,
                                            previewEntries[i].summary,
                                          ),
                                        ),
                                    child: Container(
                                      width: double.infinity,
                                      padding: const EdgeInsets.all(10.0),
                                      decoration: BoxDecoration(
                                        color: theme
                                            .colorScheme
                                            .surfaceContainerHighest
                                            .withAlpha(110),
                                        borderRadius: BorderRadius.circular(8),
                                        border: Border.all(
                                          color:
                                              theme.colorScheme.outlineVariant,
                                        ),
                                      ),
                                      child: Column(
                                        crossAxisAlignment:
                                            CrossAxisAlignment.start,
                                        children: [
                                          Text(
                                            '[#${previewEntries[i].id} • ${previewEntries[i].source}] ${previewEntries[i].timestampUtc}',
                                            style: theme.textTheme.labelSmall
                                                ?.copyWith(
                                                  fontWeight: FontWeight.bold,
                                                  color:
                                                      theme.colorScheme.primary,
                                                ),
                                          ),
                                          const SizedBox(height: 4),
                                          Text(
                                            previewEntries[i].summary,
                                            style: theme.textTheme.bodySmall,
                                            maxLines: 4,
                                            overflow: TextOverflow.ellipsis,
                                          ),
                                        ],
                                      ),
                                    ),
                                  ),
                                ),
                            ],
                          ),
                        ),
                      ),
                    const SizedBox(height: 12),
                    Wrap(
                      spacing: 10,
                      runSpacing: 10,
                      children: [
                        Semantics(
                          button: true,
                          attributedLabel: AppAccessibility.attributed(
                            context,
                            l10n.copyDiagnosticReportSemantic,
                          ),
                          child: OutlinedButton(
                            key: AppKeys.btnCopyDiagnosticLogs,
                            style: OutlinedButton.styleFrom(
                              minimumSize: const Size(140, 48),
                            ),
                            onPressed: () => _handleCopyDiagnostics(context),
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                const Icon(Icons.copy_outlined, size: 18),
                                const SizedBox(width: 8),
                                Flexible(
                                  child: Text(l10n.copyDiagnosticReportButton),
                                ),
                              ],
                            ),
                          ),
                        ),
                        Semantics(
                          button: true,
                          attributedLabel: AppAccessibility.attributed(
                            context,
                            l10n.clearDiagnosticLogsSemantic,
                          ),
                          child: OutlinedButton(
                            key: AppKeys.btnClearDiagnosticLogs,
                            style: OutlinedButton.styleFrom(
                              minimumSize: const Size(120, 48),
                            ),
                            onPressed: entries.isNotEmpty
                                ? () => _handleClearDiagnostics(context)
                                : null,
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                const Icon(
                                  Icons.cleaning_services_outlined,
                                  size: 18,
                                ),
                                const SizedBox(width: 8),
                                Flexible(
                                  child: Text(l10n.clearDiagnosticLogsButton),
                                ),
                              ],
                            ),
                          ),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ],
        );
      },
    );
  }
}
