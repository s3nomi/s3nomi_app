import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../s3nomi_snake_icon.dart';
import 'adaptive_context.dart';

/// Builder for the shell-specific bucket dropdown / action-sheet picker / combo-box
/// widget inside [ShellBucketToolbar].
typedef ShellBucketSelectorBuilder = Widget Function(
  BuildContext context,
  List<String> buckets,
  String selectedBucket,
  double maxLabelWidth,
);

/// Shared top-bar brand mark, localized title, and responsive bucket toolbar
/// slot used across [MaterialShell], [CupertinoShell], and [FluentShell].
class ShellBrandHeaderTitle extends StatelessWidget {
  final AppDesignSystem designSystem;
  final bool isDesktop;
  final bool hasBucketToolbar;
  final double fallbackWidth;
  final Widget Function(BuildContext context, double availableWidth)
  bucketToolbarBuilder;

  const ShellBrandHeaderTitle({
    super.key,
    required this.designSystem,
    required this.isDesktop,
    this.hasBucketToolbar = true,
    required this.fallbackWidth,
    required this.bucketToolbarBuilder,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final isCupertino = designSystem == AppDesignSystem.cupertino;
    final isMaterial =
        designSystem != AppDesignSystem.cupertino &&
        designSystem != AppDesignSystem.fluent;

    return LayoutBuilder(
      builder: (titleCtx, titleConstraints) {
        final availWidth = titleConstraints.maxWidth.isFinite
            ? titleConstraints.maxWidth
            : fallbackWidth;
        final ultraCompact = availWidth < 250.0;
        final double snakeSize = ultraCompact
            ? 20.0
            : (isMaterial ? 28.0 : 24.0);
        final double iconGap = isMaterial
            ? (isDesktop ? 10.0 : 6.0)
            : (isDesktop ? 8.0 : 4.0);
        final double bucketGap = !hasBucketToolbar
            ? 0.0
            : (ultraCompact
                  ? 4.0
                  : (isCupertino
                        ? (isDesktop ? 12.0 : 4.0)
                        : (isDesktop ? 14.0 : 6.0)));
        final double reservedBucketWidth = !hasBucketToolbar
            ? 0.0
            : (isDesktop ? 160.0 : 90.0);
        final maxTitleWidth =
            availWidth - snakeSize - iconGap - bucketGap - reservedBucketWidth;
        final showTitleText = maxTitleWidth >= 48.0;

        return Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Semantics(
              container: true,
              header: true,
              attributedLabel: showTitleText
                  ? null
                  : AppAccessibility.attributed(titleCtx, l10n.appBarTitle),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  S3nomiSnakeIcon(
                    key: AppKeys.appbarSnakeIcon,
                    size: snakeSize,
                  ),
                  if (showTitleText) ...[
                    SizedBox(width: iconGap),
                    ConstrainedBox(
                      constraints: BoxConstraints(
                        maxWidth: maxTitleWidth.clamp(48.0, 240.0),
                      ),
                      child: Text(
                        l10n.appBarTitle,
                        style: isCupertino
                            ? TextStyle(
                                height: 1.15,
                                fontSize: isDesktop ? null : 14.5,
                              )
                            : TextStyle(
                                fontWeight: FontWeight.bold,
                                fontSize: isDesktop ? null : 14.5,
                              ),
                        overflow: TextOverflow.ellipsis,
                        maxLines: 1,
                      ),
                    ),
                  ],
                ],
              ),
            ),
            if (hasBucketToolbar) ...[
              SizedBox(width: bucketGap),
              Flexible(child: bucketToolbarBuilder(titleCtx, availWidth)),
            ],
          ],
        );
      },
    );
  }
}

/// Shared high-contrast WCAG AAA active gateway / Autonomi devnet status pill.
class ShellDevnetActiveBadge extends StatelessWidget {
  final AppDesignSystem designSystem;
  final bool isDesktop;
  final bool compactOnly;

  const ShellDevnetActiveBadge({
    super.key,
    required this.designSystem,
    required this.isDesktop,
    this.compactOnly = false,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = AdaptiveShellStyle(
      designSystem: designSystem,
      isDark: AdaptiveShellStyle.resolveIsDark(
        context,
        designSystem: designSystem,
      ),
    );
    final fg = style.devnetBadgeForeground;
    final isCupertino = style.isCupertino;
    final isFluent = style.isFluent;
    final useFullBadge = isDesktop && !compactOnly;
    final label = useFullBadge
        ? l10n.devnetActiveBadge
        : l10n.devnetActiveShortBadge;

    return Semantics(
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.devnetStatusSemantic,
      ),
      child: ConstrainedBox(
        constraints: BoxConstraints(maxWidth: useFullBadge ? 220.0 : 72.0),
        child: Container(
          padding: EdgeInsets.symmetric(
            horizontal: style.isMaterial ? 10 : 8,
            vertical: isCupertino ? 2 : 4,
          ),
          decoration: BoxDecoration(
            color:
                (isCupertino
                        ? cupertino.CupertinoColors.activeGreen
                        : Colors.green)
                    .withAlpha(30),
            borderRadius: BorderRadius.circular(
              isCupertino ? 10 : (isFluent ? 6 : 12),
            ),
            border: Border.all(color: fg),
          ),
          child: Text(
            label,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              color: fg,
              fontSize: style.isMaterial ? 12 : 11,
              fontWeight: FontWeight.bold,
              height: 1.15,
            ),
          ),
        ),
      ),
    );
  }
}

/// Shared high-contrast WCAG 2.1 AAA (`>= 8.9:1` light / `>= 16.8:1` dark)
/// shell chrome pill indicating the session is mounted in Read-Only Out-of-Band
/// Autonomi Recovery mode (`34.4`).
class ShellReadOnlyOobBadge extends StatelessWidget {
  final AppDesignSystem designSystem;
  final bool isDesktop;
  final bool compactOnly;

  const ShellReadOnlyOobBadge({
    super.key,
    required this.designSystem,
    required this.isDesktop,
    this.compactOnly = false,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final isDark = AdaptiveShellStyle.resolveIsDark(
      context,
      designSystem: designSystem,
    );
    final isCupertino = designSystem == AppDesignSystem.cupertino;
    final isFluent = designSystem == AppDesignSystem.fluent;
    final isMaterial = !isCupertino && !isFluent;
    final useFullBadge = isDesktop && !compactOnly;
    final bgColor = isDark ? const Color(0xFF0B192C) : const Color(0xFFF0F9FF);
    final fgColor = isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0C4A6E);
    final borderColor = isDark
        ? const Color(0xFF38BDF8)
        : const Color(0xFF0369A1);

    return Semantics(
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.readOnlyOobRecoveryBadgeLabel,
      ),
      child: ConstrainedBox(
        constraints: BoxConstraints(maxWidth: useFullBadge ? 230.0 : 88.0),
        child: Container(
          key: AppKeys.badgeShellReadOnlyOob,
          padding: EdgeInsets.symmetric(
            horizontal: isMaterial ? 10 : 8,
            vertical: isCupertino ? 2 : 4,
          ),
          decoration: BoxDecoration(
            color: bgColor,
            borderRadius: BorderRadius.circular(
              isCupertino ? 10 : (isFluent ? 6 : 12),
            ),
            border: Border.all(color: borderColor),
          ),
          child: Text(
            l10n.readOnlyOobRecoveryBadgeLabel,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              color: fgColor,
              fontSize: isMaterial ? 11.5 : 11,
              fontWeight: FontWeight.bold,
              height: 1.15,
            ),
          ),
        ),
      ),
    );
  }
}

/// Shared 48×48 dp accessible Settings launcher button tailored to the active shell.
class ShellSettingsButton extends StatelessWidget {
  final AppDesignSystem designSystem;
  final FocusNode focusNode;
  final VoidCallback onPressed;

  const ShellSettingsButton({
    super.key,
    required this.designSystem,
    required this.focusNode,
    required this.onPressed,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    if (designSystem == AppDesignSystem.cupertino) {
      return Tooltip(
        message: l10n.settingsTooltip,
        excludeFromSemantics: true,
        child: Focus(
          skipTraversal: true,
          child: Semantics(
            button: true,
            attributedLabel: AppAccessibility.attributed(
              context,
              l10n.settingsTooltip,
            ),
            child: cupertino.CupertinoButton(
              key: AppKeys.openSettingsButton,
              focusNode: focusNode,
              padding: EdgeInsets.zero,
              minimumSize: const Size(48, 48),
              onPressed: onPressed,
              child: const Icon(cupertino.CupertinoIcons.settings, size: 22),
            ),
          ),
        ),
      );
    }
    if (designSystem == AppDesignSystem.fluent) {
      return Tooltip(
        message: l10n.settingsTooltip,
        excludeFromSemantics: true,
        child: Focus(
          skipTraversal: true,
          child: Semantics(
            button: true,
            attributedLabel: AppAccessibility.attributed(
              context,
              l10n.settingsTooltip,
            ),
            child: ConstrainedBox(
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              child: fluent.IconButton(
                key: AppKeys.openSettingsButton,
                focusNode: focusNode,
                icon: const Icon(fluent.FluentIcons.settings, size: 18),
                onPressed: onPressed,
              ),
            ),
          ),
        ),
      );
    }
    return Focus(
      skipTraversal: true,
      child: Semantics(
        button: true,
        attributedLabel: AppAccessibility.attributed(
          context,
          l10n.settingsTooltip,
        ),
        child: IconButton(
          key: AppKeys.openSettingsButton,
          focusNode: focusNode,
          tooltip: l10n.settingsTooltip,
          constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
          icon: const Icon(Icons.settings),
          onPressed: onPressed,
        ),
      ),
    );
  }
}

/// WCAG AAA `48 dp`-height Cupertino top bar implementing
/// [cupertino.ObstructingPreferredSizeWidget] so all top-bar actions satisfy
/// `>= 48x48 dp` touch targets (avoiding `CupertinoNavigationBar`'s hardcoded
/// `44 dp` persistent height clamp).
class ShellCupertinoNavigationBar extends StatelessWidget
    implements cupertino.ObstructingPreferredSizeWidget {
  final Color? backgroundColor;
  final Widget child;

  const ShellCupertinoNavigationBar({
    super.key,
    this.backgroundColor,
    required this.child,
  });

  @override
  Size get preferredSize => const Size.fromHeight(48.0);

  @override
  bool shouldFullyObstruct(BuildContext context) {
    final bg =
        cupertino.CupertinoDynamicColor.maybeResolve(
          backgroundColor,
          context,
        ) ??
        cupertino.CupertinoTheme.of(context).barBackgroundColor;
    return (bg.a * 255.0).round() == 0xFF;
  }

  @override
  Widget build(BuildContext context) {
    final cupertinoTheme = cupertino.CupertinoTheme.of(context);
    final bg =
        cupertino.CupertinoDynamicColor.maybeResolve(
          backgroundColor,
          context,
        ) ??
        cupertinoTheme.barBackgroundColor;
    return DecoratedBox(
      decoration: BoxDecoration(
        color: bg,
        border: Border(
          bottom: BorderSide(
            color: cupertino.CupertinoColors.separator.resolveFrom(context),
            width: 0.0,
          ),
        ),
      ),
      child: SafeArea(
        bottom: false,
        child: DefaultTextStyle(
          style: cupertinoTheme.textTheme.navTitleTextStyle,
          child: SizedBox(height: 48.0, child: child),
        ),
      ),
    );
  }
}

/// Complete top title-bar row combining [ShellBrandHeaderTitle], optional
/// [ShellDevnetActiveBadge], and [ShellSettingsButton] (used directly by
/// [CupertinoShell] and [FluentShell]).
class ShellBrandAndStatusHeader extends StatelessWidget {
  final AppDesignSystem designSystem;
  final bool isDesktop;
  final bool hasBucketToolbar;
  final bool isGatewayActive;
  final bool isReadOnlyOobRecovery;
  final bool compactBadgeOnly;
  final double screenWidth;
  final FocusNode settingsFocusNode;
  final VoidCallback onOpenSettings;
  final Widget Function(BuildContext context, double availableWidth)
  bucketToolbarBuilder;

  const ShellBrandAndStatusHeader({
    super.key,
    required this.designSystem,
    required this.isDesktop,
    this.hasBucketToolbar = true,
    required this.isGatewayActive,
    this.isReadOnlyOobRecovery = false,
    this.compactBadgeOnly = false,
    required this.screenWidth,
    required this.settingsFocusNode,
    required this.onOpenSettings,
    required this.bucketToolbarBuilder,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      constraints: const BoxConstraints(minHeight: 48),
      padding: EdgeInsets.symmetric(horizontal: isDesktop ? 16 : 8),
      child: Row(
        children: [
          Expanded(
            child: ShellBrandHeaderTitle(
              designSystem: designSystem,
              isDesktop: isDesktop,
              hasBucketToolbar: hasBucketToolbar,
              fallbackWidth: screenWidth,
              bucketToolbarBuilder: bucketToolbarBuilder,
            ),
          ),
          if (isReadOnlyOobRecovery) ...[
            SizedBox(width: isDesktop ? 8 : 4),
            ShellReadOnlyOobBadge(
              designSystem: designSystem,
              isDesktop: isDesktop,
              compactOnly: compactBadgeOnly,
            ),
          ] else if (isGatewayActive) ...[
            SizedBox(width: isDesktop ? 8 : 4),
            ShellDevnetActiveBadge(
              designSystem: designSystem,
              isDesktop: isDesktop,
              compactOnly: compactBadgeOnly,
            ),
          ],
          SizedBox(width: isDesktop ? 8 : 4),
          ShellSettingsButton(
            designSystem: designSystem,
            focusNode: settingsFocusNode,
            onPressed: onOpenSettings,
          ),
        ],
      ),
    );
  }
}

/// Shared bucket selector + Add Bucket + Delete Bucket toolbar parameterized
/// solely by the shell's native [selectorBuilder].
class ShellBucketToolbar extends StatelessWidget {
  final AppDesignSystem designSystem;
  final List<String> buckets;
  final String selectedBucket;
  final double? availableWidth;
  final bool isReadOnly;
  final FocusNode addBucketFocusNode;
  final FocusNode deleteBucketFocusNode;
  final VoidCallback onAddBucket;
  final ValueChanged<String> onDeleteBucket;
  final ShellBucketSelectorBuilder selectorBuilder;

  const ShellBucketToolbar({
    super.key,
    required this.designSystem,
    required this.buckets,
    required this.selectedBucket,
    required this.availableWidth,
    this.isReadOnly = false,
    required this.addBucketFocusNode,
    required this.deleteBucketFocusNode,
    required this.onAddBucket,
    required this.onDeleteBucket,
    required this.selectorBuilder,
  });

  @override
  Widget build(BuildContext context) {
    if (buckets.isEmpty) return const SizedBox.shrink();
    final l10n = context.l10n;
    final screenWidth = MediaQuery.sizeOf(context).width;
    final isCupertino = designSystem == AppDesignSystem.cupertino;
    final isFluent = designSystem == AppDesignSystem.fluent;

    return LayoutBuilder(
      builder: (toolbarCtx, toolbarConstraints) {
        final double fallbackHostWidth = isCupertino
            ? ((availableWidth != null && availableWidth! < screenWidth - 110)
                  ? availableWidth!
                  : screenWidth - 110)
            : (availableWidth ?? screenWidth);
        final double toolbarMaxWidth = toolbarConstraints.maxWidth.isFinite
            ? toolbarConstraints.maxWidth
            : fallbackHostWidth;
        final double buttonsAndGaps = isReadOnly
            ? 0.0
            : (52.0 + (buckets.length > 1 ? 52.0 : 0.0));
        final double selectorChrome = isCupertino ? 58.0 : 68.0;
        final bool fitsWithoutScroll =
            toolbarMaxWidth >= buttonsAndGaps + selectorChrome;
        final double maxSelectorWidth = fitsWithoutScroll
            ? (toolbarMaxWidth - buttonsAndGaps).clamp(selectorChrome, 260.0)
            : selectorChrome;
        final double maxLabelWidth = (maxSelectorWidth - selectorChrome).clamp(
          0.0,
          200.0,
        );

        Widget selector = Semantics(
          attributedLabel: AppAccessibility.attributed(
            toolbarCtx,
            l10n.bucketSelectorSemantic(selectedBucket),
          ),
          child: ConstrainedBox(
            constraints: BoxConstraints(maxWidth: maxSelectorWidth),
            child: selectorBuilder(
              toolbarCtx,
              buckets,
              selectedBucket,
              maxLabelWidth,
            ),
          ),
        );

        final children = <Widget>[
          if (fitsWithoutScroll) Flexible(child: selector) else selector,
          if (!isReadOnly) ...[
            const SizedBox(width: 4),
            _buildAddBucketButton(toolbarCtx, l10n, isCupertino, isFluent),
            if (buckets.length > 1) ...[
              const SizedBox(width: 4),
              _buildDeleteBucketButton(toolbarCtx, l10n, isCupertino, isFluent),
            ],
          ],
        ];

        final row = Row(mainAxisSize: MainAxisSize.min, children: children);
        if (fitsWithoutScroll) {
          return row;
        }
        return SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          child: row,
        );
      },
    );
  }

  Widget _buildAddBucketButton(
    BuildContext context,
    AppLocalizations l10n,
    bool isCupertino,
    bool isFluent,
  ) {
    if (isCupertino) {
      return Tooltip(
        message: l10n.addNewBucketTooltip,
        excludeFromSemantics: true,
        child: Semantics(
          button: true,
          attributedLabel: AppAccessibility.attributed(
            context,
            l10n.addNewBucketTooltip,
          ),
          child: cupertino.CupertinoButton(
            key: AppKeys.btnAddBucket,
            focusNode: addBucketFocusNode,
            padding: const EdgeInsets.all(4),
            minimumSize: const Size(48, 48),
            onPressed: onAddBucket,
            child: const Icon(cupertino.CupertinoIcons.add_circled, size: 18),
          ),
        ),
      );
    }
    if (isFluent) {
      return Tooltip(
        message: l10n.addNewBucketTooltip,
        excludeFromSemantics: true,
        child: Semantics(
          button: true,
          attributedLabel: AppAccessibility.attributed(
            context,
            l10n.addNewBucketTooltip,
          ),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            child: fluent.IconButton(
              key: AppKeys.btnAddBucket,
              focusNode: addBucketFocusNode,
              icon: const Icon(fluent.FluentIcons.add, size: 16),
              onPressed: onAddBucket,
            ),
          ),
        ),
      );
    }
    return Semantics(
      button: true,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.addNewBucketTooltip,
      ),
      child: IconButton(
        key: AppKeys.btnAddBucket,
        focusNode: addBucketFocusNode,
        icon: const Icon(Icons.add_circle_outline, size: 20),
        tooltip: l10n.addNewBucketTooltip,
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        onPressed: onAddBucket,
      ),
    );
  }

  Widget _buildDeleteBucketButton(
    BuildContext context,
    AppLocalizations l10n,
    bool isCupertino,
    bool isFluent,
  ) {
    final tooltip = l10n.deleteBucketTooltip(selectedBucket);
    if (isCupertino) {
      return Tooltip(
        message: tooltip,
        excludeFromSemantics: true,
        child: Semantics(
          button: true,
          attributedLabel: AppAccessibility.attributed(context, tooltip),
          child: cupertino.CupertinoButton(
            key: AppKeys.btnDeleteBucket,
            focusNode: deleteBucketFocusNode,
            padding: const EdgeInsets.all(4),
            minimumSize: const Size(48, 48),
            onPressed: () => onDeleteBucket(selectedBucket),
            child: const Icon(
              cupertino.CupertinoIcons.trash,
              color: cupertino.CupertinoColors.systemRed,
              size: 18,
            ),
          ),
        ),
      );
    }
    if (isFluent) {
      return Tooltip(
        message: tooltip,
        excludeFromSemantics: true,
        child: Semantics(
          button: true,
          attributedLabel: AppAccessibility.attributed(context, tooltip),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            child: fluent.IconButton(
              key: AppKeys.btnDeleteBucket,
              focusNode: deleteBucketFocusNode,
              icon: Icon(
                fluent.FluentIcons.delete,
                color: fluent.Colors.red,
                size: 16,
              ),
              onPressed: () => onDeleteBucket(selectedBucket),
            ),
          ),
        ),
      );
    }
    return Semantics(
      button: true,
      attributedLabel: AppAccessibility.attributed(context, tooltip),
      child: IconButton(
        key: AppKeys.btnDeleteBucket,
        focusNode: deleteBucketFocusNode,
        icon: const Icon(
          Icons.delete_sweep_outlined,
          color: Colors.redAccent,
          size: 20,
        ),
        tooltip: tooltip,
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        onPressed: () => onDeleteBucket(selectedBucket),
      ),
    );
  }
}

/// Persistent shell-wide WCAG 2.1 AAA warning banner displayed across
/// [MaterialShell], [CupertinoShell], and [FluentShell] whenever OS enterprise
/// root CAs are opted in (`37.1`).
class ShellTlsInspectionActiveBanner extends StatelessWidget {
  const ShellTlsInspectionActiveBanner({super.key});

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final isDark = AdaptiveShellStyle.resolveIsDark(context);
    final warningBg = isDark
        ? const Color(0xFF271A06)
        : const Color(0xFFFFFBEB);
    final warningFg = isDark
        ? const Color(0xFFFDE68A)
        : const Color(0xFF5C2808);
    final warningBorder = isDark
        ? const Color(0xFFFBBF24)
        : const Color(0xFFB45309);

    return Semantics(
      container: true,
      liveRegion: true,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.tlsInspectionActiveWarningBadge,
      ),
      child: Container(
        key: AppKeys.bannerShellTlsInspectionActive,
        width: double.infinity,
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
        decoration: BoxDecoration(
          color: warningBg,
          border: Border(bottom: BorderSide(color: warningBorder, width: 1.5)),
        ),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.center,
          children: [
            Icon(Icons.warning_amber_rounded, size: 18, color: warningFg),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                l10n.tlsInspectionActiveWarningBadge,
                style: TextStyle(
                  color: warningFg,
                  fontWeight: FontWeight.bold,
                  fontSize: 12,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
