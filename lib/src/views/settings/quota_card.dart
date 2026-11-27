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
class SettingsQuotaCard extends StatelessWidget {
  final S3NomiSession session;
  final AppDesignSystem activeDesignSystem;

  const SettingsQuotaCard({
    super.key,
    required this.session,
    required this.activeDesignSystem,
  });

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

  @override
  Widget build(BuildContext context) {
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
