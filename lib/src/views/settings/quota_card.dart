import 'dart:async';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../widgets/adaptive/adaptive_context.dart';

/// Adaptive Tenant Storage Quota card unifying Material, Cupertino, and Fluent
/// shell chrome around a single shared quota-metrics body (`30.18`).
///
/// Also fires a non-blocking, once-per-UTC-month-key `/metrics` refresh
/// (`fetchGatewayMetadata` -> `applyGatewaySnapshot`) on mount/update across a
/// UTC month rollover so opening Settings while Explorer polling is inactive
/// never keeps displaying the previous month's quota baseline (`32.11`).
class SettingsQuotaCard extends StatefulWidget {
  final S3NomiSession session;
  final AppDesignSystem activeDesignSystem;

  const SettingsQuotaCard({
    super.key,
    required this.session,
    required this.activeDesignSystem,
    @visibleForTesting DateTime Function()? clock,
  }) : _clockOverride = clock;

  final DateTime Function()? _clockOverride;

  @override
  State<SettingsQuotaCard> createState() => _SettingsQuotaCardState();

  Widget _buildQuotaMetricsBody({
    required BuildContext context,
    required AppLocalizations l10n,
    required StorageQuotaInfo quota,
    required String tenantName,
    required bool hasMonthlyQuota,
    required bool hasPendingUploads,
    required Color secondaryColor,
    required String? fontFamily,
    required FontWeight titleWeight,
    required Widget progressBar,
  }) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          runSpacing: 6,
          children: [
            Text(
              l10n.tenantStorageQuotaTitle(tenantName),
              style: TextStyle(fontWeight: titleWeight, fontFamily: fontFamily),
            ),
            const SizedBox(width: 12),
            Text(
              '${quota.usedDisplay} / ${quota.totalDisplay}',
              key: AppKeys.textQuotaStats,
              style: TextStyle(
                color: secondaryColor,
                fontSize: 12,
                fontFamily: fontFamily,
              ),
            ),
          ],
        ),
        const SizedBox(height: 10),
        Semantics(
          attributedLabel: AppAccessibility.attributed(
            context,
            l10n.storageQuotaProgressBarSemantic,
          ),
          attributedValue: AppAccessibility.attributed(
            context,
            '${(quota.ratio * 100).toStringAsFixed(0)}%',
          ),
          child: progressBar,
        ),
        if (hasMonthlyQuota || hasPendingUploads) ...[
          const SizedBox(height: 8),
          Wrap(
            spacing: 12,
            runSpacing: 4,
            children: [
              if (hasMonthlyQuota)
                Text(
                  l10n.monthlyQuotaLabel(
                    quota.monthlyUsedDisplay,
                    quota.monthlyTotalDisplay,
                  ),
                  key: AppKeys.textMonthlyQuotaStats,
                  style: TextStyle(
                    color: secondaryColor,
                    fontSize: 11,
                    fontFamily: fontFamily,
                  ),
                ),
              if (hasPendingUploads)
                Text(
                  l10n.pendingSpoolUploadsLabel('${quota.pendingUploads}'),
                  key: AppKeys.textPendingUploads,
                  style: TextStyle(
                    color: secondaryColor,
                    fontSize: 11,
                    fontFamily: fontFamily,
                  ),
                ),
            ],
          ),
        ],
      ],
    );
  }

  Widget _buildCard(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final quota = session.getQuotaInfo();
    final cfgTenant = session.getConfig().tenant;
    final tenantName = cfgTenant.isNotEmpty
        ? cfgTenant
        : l10n.defaultTenantName;
    final style = AdaptiveShellStyle.of(
      context,
      isCupertino: activeDesignSystem == AppDesignSystem.cupertino,
      isFluent: activeDesignSystem == AppDesignSystem.fluent,
    );
    final hasMonthlyQuota = quota.monthlyTotalBytes > BigInt.zero;
    final hasPendingUploads = quota.pendingUploads > BigInt.zero;
    final monthlySemantics = hasMonthlyQuota
        ? l10n.monthlyQuotaSemanticsPart(
            quota.monthlyUsedDisplay,
            quota.monthlyTotalDisplay,
          )
        : '';
    final pendingSemantics = hasPendingUploads
        ? l10n.pendingUploadsSemanticsPart('${quota.pendingUploads}')
        : '';
    final fullSemanticsLabel = l10n.tenantQuotaFullSemantics(
      tenantName,
      quota.usedDisplay,
      quota.totalDisplay,
      (quota.ratio * 100).toStringAsFixed(1),
      monthlySemantics,
      pendingSemantics,
    );

    if (style.isCupertino) {
      final secondaryColor = cupertino.CupertinoColors.secondaryLabel
          .resolveFrom(context);
      final body = _buildQuotaMetricsBody(
        context: context,
        l10n: l10n,
        quota: quota,
        tenantName: tenantName,
        hasMonthlyQuota: hasMonthlyQuota,
        hasPendingUploads: hasPendingUploads,
        secondaryColor: secondaryColor,
        fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
        titleWeight: FontWeight.w600,
        progressBar: ClipRRect(
          borderRadius: BorderRadius.circular(4),
          child: SizedBox(
            height: 6,
            child: LinearProgressIndicator(
              value: quota.ratio,
              backgroundColor: cupertino.CupertinoColors.systemGrey5
                  .resolveFrom(context),
              valueColor: AlwaysStoppedAnimation<Color>(
                theme.colorScheme.primary,
              ),
            ),
          ),
        ),
      );
      return Semantics(
        container: true,
        attributedLabel: AppAccessibility.attributed(
          context,
          fullSemanticsLabel,
        ),
        child: Container(
          key: AppKeys.cardStorageQuota,
          padding: const EdgeInsets.all(14.0),
          decoration: BoxDecoration(
            color: style.isDark
                ? cupertino.CupertinoColors.systemBackground
                      .resolveFrom(context)
                      .withAlpha(180)
                : cupertino.CupertinoColors.white,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(
              color: cupertino.CupertinoColors.systemGrey4.resolveFrom(context),
              width: 0.5,
            ),
          ),
          child: body,
        ),
      );
    }

    if (style.isFluent && fluent.FluentTheme.maybeOf(context) != null) {
      final body = _buildQuotaMetricsBody(
        context: context,
        l10n: l10n,
        quota: quota,
        tenantName: tenantName,
        hasMonthlyQuota: hasMonthlyQuota,
        hasPendingUploads: hasPendingUploads,
        secondaryColor: style.mutedTextColor,
        fontFamily: AdaptiveShellStyle.fluentFontFamily,
        titleWeight: FontWeight.w600,
        progressBar: fluent.ProgressBar(
          value: (quota.ratio * 100).clamp(0, 100),
        ),
      );
      return Semantics(
        container: true,
        attributedLabel: AppAccessibility.attributed(
          context,
          fullSemanticsLabel,
        ),
        child: fluent.Card(
          key: AppKeys.cardStorageQuota,
          padding: const EdgeInsets.all(14.0),
          child: body,
        ),
      );
    }

    final body = _buildQuotaMetricsBody(
      context: context,
      l10n: l10n,
      quota: quota,
      tenantName: tenantName,
      hasMonthlyQuota: hasMonthlyQuota,
      hasPendingUploads: hasPendingUploads,
      secondaryColor: style.mutedTextColor,
      fontFamily: style.isFluent ? AdaptiveShellStyle.fluentFontFamily : null,
      titleWeight: FontWeight.bold,
      progressBar: LinearProgressIndicator(
        value: quota.ratio,
        minHeight: 8,
        backgroundColor: theme.colorScheme.surfaceContainerHighest,
        color: theme.colorScheme.primary,
      ),
    );
    return Semantics(
      container: true,
      attributedLabel: AppAccessibility.attributed(context, fullSemanticsLabel),
      child: Card(
        key: AppKeys.cardStorageQuota,
        elevation: 1,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
        child: Padding(padding: const EdgeInsets.all(16.0), child: body),
      ),
    );
  }
}

class _SettingsQuotaCardState extends State<SettingsQuotaCard> {
  /// UTC `(year, month)` key (`year * 12 + month`) this card instance last
  /// processed for a quota-metadata refresh (`32.11`).
  int? _lastProcessedUtcMonthKey;
  bool _refreshInFlight = false;

  int _currentUtcMonthKey() {
    final nowUtc = (widget._clockOverride ?? DateTime.now)().toUtc();
    return nowUtc.year * 12 + nowUtc.month;
  }

  @override
  void initState() {
    super.initState();
    _maybeTriggerMonthRolloverRefresh();
  }

  @override
  void didUpdateWidget(SettingsQuotaCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    final monthKey = _currentUtcMonthKey();
    if (!identical(oldWidget.session, widget.session)) {
      _lastProcessedUtcMonthKey = null;
      _maybeTriggerMonthRolloverRefresh();
    } else if (_lastProcessedUtcMonthKey == null ||
        monthKey > _lastProcessedUtcMonthKey!) {
      _maybeTriggerMonthRolloverRefresh();
    }
  }

  void _maybeTriggerMonthRolloverRefresh() {
    if (_refreshInFlight) return;
    final session = widget.session;
    if (session.isDisposed || !session.isGatewaySessionActive()) return;
    _refreshInFlight = true;
    unawaited(_refreshQuotaMetadata(session));
  }

  Future<void> _refreshQuotaMetadata(S3NomiSession session) async {
    try {
      final meta = await session.fetchGatewayMetadata();
      if (!mounted ||
          !identical(session, widget.session) ||
          session.isDisposed) {
        return;
      }
      session.applyGatewaySnapshot(snapshot: meta);
      _lastProcessedUtcMonthKey = _currentUtcMonthKey();
      setState(() {});
    } catch (e) {
      debugPrint('SettingsQuotaCard month-rollover metadata refresh error: $e');
    } finally {
      if (identical(session, widget.session)) {
        _refreshInFlight = false;
      }
    }
  }

  @override
  Widget build(BuildContext context) => widget._buildCard(context);
}
