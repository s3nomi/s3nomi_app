import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:material_ui/material_ui.dart';

import '../../l10n/l10n.dart';
import '../../constants/widget_keys.dart';
import '../../utils/accessibility.dart';
import '../../widgets/adaptive/adaptive_context.dart';

/// Renders the breadcrumb navigation bar and "New Folder" action
/// tailored to Cupertino, Fluent, and Material shells.
class ExplorerBreadcrumbBar extends StatelessWidget {
  final String currentPrefix;
  final String selectedBucket;
  final bool isCupertino;
  final bool isFluent;
  final bool isReadOnly;
  final VoidCallback onNavigateUp;
  final ValueChanged<String> onNavigateToPrefix;
  final VoidCallback onNewFolder;
  final FocusNode? upButtonFocusNode;
  final FocusNode? newFolderFocusNode;

  const ExplorerBreadcrumbBar({
    super.key,
    required this.currentPrefix,
    required this.selectedBucket,
    required this.isCupertino,
    required this.isFluent,
    this.isReadOnly = false,
    required this.onNavigateUp,
    required this.onNavigateToPrefix,
    required this.onNewFolder,
    this.upButtonFocusNode,
    this.newFolderFocusNode,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(
      isCupertino: isCupertino,
      isFluent: isFluent,
    );
    final isDark = style.isDark;
    final fontFamily = style.fontFamily;
    final activeCrumbColor = isCupertino
        ? cupertino.CupertinoTheme.of(context).primaryColor
        : Theme.of(context).colorScheme.primary;
    final segments = <MapEntry<String, String>>[];
    if (currentPrefix.isNotEmpty) {
      final parts = currentPrefix
          .split('/')
          .where((p) => p.isNotEmpty)
          .toList();
      String accumulated = '';
      for (final p in parts) {
        accumulated += '$p/';
        segments.add(MapEntry(p, accumulated));
      }
    }

    final containerDecoration = isCupertino
        ? BoxDecoration(
            color: isDark ? const Color(0xFF1C1C1E) : const Color(0xFFE5E5EA),
            borderRadius: BorderRadius.circular(10),
            border: Border.all(
              color: isDark ? const Color(0x33FFFFFF) : const Color(0x1F000000),
              width: 0.5,
            ),
          )
        : (isFluent
              ? BoxDecoration(
                  color: isDark
                      ? const Color(0xFF2B2B2B)
                      : const Color(0xFFF3F3F3),
                  borderRadius: BorderRadius.circular(4),
                  border: Border.all(
                    color: isDark
                        ? const Color(0x26FFFFFF)
                        : const Color(0x1A000000),
                    width: 1.0,
                  ),
                )
              : BoxDecoration(
                  color: Theme.of(context).colorScheme.surfaceContainerHighest
                      .withAlpha(50),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(
                    color: Theme.of(context).colorScheme.outlineVariant,
                  ),
                ));

    Widget upButton;
    if (isCupertino) {
      upButton = Tooltip(
        message: l10n.upToParentFolderTooltip,
        child: cupertino.CupertinoButton(
          key: AppKeys.btnNavigateUp,
          focusNode: upButtonFocusNode,
          padding: EdgeInsets.zero,
          minimumSize: const Size(48, 48),
          onPressed: onNavigateUp,
          child: const Icon(cupertino.CupertinoIcons.arrow_up, size: 18),
        ),
      );
    } else if (isFluent) {
      upButton = ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: Tooltip(
          message: l10n.upToParentFolderTooltip,
          child: fluent.IconButton(
            key: AppKeys.btnNavigateUp,
            focusNode: upButtonFocusNode,
            icon: const Icon(fluent.FluentIcons.up, size: 14),
            onPressed: onNavigateUp,
          ),
        ),
      );
    } else {
      upButton = IconButton(
        key: AppKeys.btnNavigateUp,
        focusNode: upButtonFocusNode,
        icon: const Icon(Icons.arrow_upward, size: 20),
        tooltip: l10n.upToParentFolderTooltip,
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        onPressed: onNavigateUp,
      );
    }
    upButton = Focus(skipTraversal: true, child: upButton);

    final rootIcon = isCupertino
        ? Icon(
            cupertino.CupertinoIcons.archivebox,
            size: 18,
            color: activeCrumbColor,
          )
        : (isFluent
              ? const Icon(
                  fluent.FluentIcons.package,
                  size: 16,
                  color: Colors.blueAccent,
                )
              : const Icon(
                  Icons.inventory_2_outlined,
                  size: 18,
                  color: Colors.blueAccent,
                ));

    final isRtl = Directionality.of(context) == TextDirection.rtl;
    final chevronIcon = isCupertino
        ? Icon(
            isRtl
                ? cupertino.CupertinoIcons.chevron_left
                : cupertino.CupertinoIcons.chevron_right,
            size: 14,
            color: cupertino.CupertinoColors.systemGrey,
          )
        : (isFluent
              ? Icon(
                  isRtl
                      ? fluent.FluentIcons.chevron_left
                      : fluent.FluentIcons.chevron_right,
                  size: 12,
                  color: Colors.grey,
                )
              : const Icon(Icons.chevron_right, size: 16, color: Colors.grey));

    Widget newFolderButton;
    if (isCupertino) {
      newFolderButton = Tooltip(
        message: l10n.createNewFolderSemantic,
        child: cupertino.CupertinoButton(
          key: AppKeys.btnNewFolder,
          focusNode: newFolderFocusNode,
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
          minimumSize: const Size(120, 48),
          color: isDark ? const Color(0xFF2C2C2E) : const Color(0xFFD1D1D6),
          borderRadius: BorderRadius.circular(8),
          onPressed: onNewFolder,
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                cupertino.CupertinoIcons.folder_badge_plus,
                size: 16,
                color: isDark ? Colors.white : Colors.black87,
              ),
              const SizedBox(width: 6),
              Flexible(
                child: Text(
                  l10n.newFolderButton,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                    color: isDark ? Colors.white : Colors.black87,
                  ),
                ),
              ),
            ],
          ),
        ),
      );
    } else if (isFluent) {
      newFolderButton = ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 120, minHeight: 48),
        child: Tooltip(
          message: l10n.createNewFolderSemantic,
          child: fluent.Button(
            key: AppKeys.btnNewFolder,
            focusNode: newFolderFocusNode,
            onPressed: onNewFolder,
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(fluent.FluentIcons.new_folder, size: 14),
                const SizedBox(width: 6),
                Flexible(
                  child: Text(
                    l10n.newFolderButton,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontFamily: AdaptiveShellStyle.fluentFontFamily,
                      fontSize: 13,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      );
    } else {
      newFolderButton = Tooltip(
        message: l10n.createNewFolderSemantic,
        child: OutlinedButton.icon(
          key: AppKeys.btnNewFolder,
          focusNode: newFolderFocusNode,
          style: OutlinedButton.styleFrom(
            minimumSize: const Size(120, 48),
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
          ),
          onPressed: onNewFolder,
          icon: const Icon(Icons.create_new_folder_outlined, size: 16),
          label: Text(l10n.newFolderButton),
        ),
      );
    }
    newFolderButton = Focus(skipTraversal: true, child: newFolderButton);

    final seenSegmentNames = <String>{'root'};

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: containerDecoration,
      child: LayoutBuilder(
        builder: (context, barConstraints) {
          final maxNewFolderWidth = barConstraints.maxWidth.isFinite
              ? (barConstraints.maxWidth * 0.52).clamp(96.0, 240.0)
              : 240.0;
          return Row(
            children: [
              if (currentPrefix.isNotEmpty)
                Semantics(
                  button: true,
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    l10n.navigateToParentFolderSemantic,
                  ),
                  child: upButton,
                ),
              Expanded(
                child: SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Semantics(
                        button: true,
                        selected: currentPrefix.isEmpty,
                        attributedLabel: AppAccessibility.attributed(
                          context,
                          selectedBucket.isNotEmpty
                              ? selectedBucket
                              : l10n.rootCrumbLabel,
                        ),
                        child: InkWell(
                          key: AppKeys.crumbRoot,
                          onTap: () => onNavigateToPrefix(''),
                          borderRadius: BorderRadius.circular(4),
                          child: ConstrainedBox(
                            constraints: const BoxConstraints(
                              minWidth: 48,
                              minHeight: 48,
                            ),
                            child: Padding(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 6,
                                vertical: 4,
                              ),
                              child: Row(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  rootIcon,
                                  const SizedBox(width: 4),
                                  Text(
                                    selectedBucket.isNotEmpty
                                        ? selectedBucket
                                        : l10n.rootCrumbLabel,
                                    style: TextStyle(
                                      fontFamily: fontFamily,
                                      fontWeight: currentPrefix.isEmpty
                                          ? FontWeight.bold
                                          : FontWeight.normal,
                                      color: currentPrefix.isEmpty
                                          ? activeCrumbColor
                                          : Theme.of(context)
                                                .colorScheme
                                                .onSurface,
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ),
                        ),
                      ),
                      for (final seg in segments) ...[
                        chevronIcon,
                        Semantics(
                          button: true,
                          selected: seg.value == currentPrefix,
                          attributedLabel: AppAccessibility.attributed(
                            context,
                            seg.key,
                          ),
                          child: InkWell(
                            key: AppKeys.breadcrumbSegment(
                              seenSegmentNames.add(seg.key)
                                  ? seg.key
                                  : seg.value,
                            ),
                            onTap: () => onNavigateToPrefix(seg.value),
                            borderRadius: BorderRadius.circular(4),
                            child: ConstrainedBox(
                              constraints: const BoxConstraints(
                                minWidth: 48,
                                minHeight: 48,
                              ),
                              child: Padding(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 6,
                                  vertical: 4,
                                ),
                                child: Center(
                                  child: Text(
                                    seg.key,
                                    style: TextStyle(
                                      fontFamily: fontFamily,
                                      fontWeight: seg.value == currentPrefix
                                          ? FontWeight.bold
                                          : FontWeight.normal,
                                      color: seg.value == currentPrefix
                                          ? activeCrumbColor
                                          : Theme.of(context)
                                                .colorScheme
                                                .onSurface,
                                    ),
                                  ),
                                ),
                              ),
                            ),
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
              ),
              if (!isReadOnly) ...[
                const SizedBox(width: 8),
                ConstrainedBox(
                  constraints: BoxConstraints(maxWidth: maxNewFolderWidth),
                  child: Semantics(
                    button: true,
                    attributedLabel: AppAccessibility.attributed(
                      context,
                      l10n.createNewFolderSemantic,
                    ),
                    child: newFolderButton,
                  ),
                ),
              ],
            ],
          );
        },
      ),
    );
  }
}

/// High-contrast WCAG 2.1 AAA (`>= 8.9:1` light / `>= 13.5:1` dark) read-only
/// Out-of-Band Autonomi recovery banner rendered at the top of Storage Explorer
/// across Material, Cupertino, and Fluent shells (`34.4`).
class ExplorerReadOnlyOobBanner extends StatelessWidget {
  final bool isRawOnly;
  final bool isCupertino;
  final bool isFluent;
  final VoidCallback onExitRecovery;

  const ExplorerReadOnlyOobBanner({
    super.key,
    required this.isRawOnly,
    required this.isCupertino,
    required this.isFluent,
    required this.onExitRecovery,
  });

  Widget _buildExitButton(
    BuildContext context, {
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required Color buttonBg,
    required Color buttonFg,
  }) {
    final label = l10n.exitOfflineRecoveryButton;
    final Widget button;
    if (isCupertino) {
      button = cupertino.CupertinoButton(
        key: AppKeys.btnExitReadOnlyOobRecovery,
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
        minimumSize: const Size(48, 48),
        color: buttonBg,
        borderRadius: BorderRadius.circular(8),
        onPressed: onExitRecovery,
        child: Text(
          label,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(
            fontWeight: FontWeight.bold,
            fontSize: 13,
            color: buttonFg,
            fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
          ),
        ),
      );
    } else if (isFluent) {
      button = ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: fluent.Button(
          key: AppKeys.btnExitReadOnlyOobRecovery,
          style: fluent.ButtonStyle(
            backgroundColor: fluent.WidgetStateProperty.all(buttonBg),
            foregroundColor: fluent.WidgetStateProperty.all(buttonFg),
          ),
          onPressed: onExitRecovery,
          child: Text(
            label,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              fontWeight: FontWeight.bold,
              fontSize: 13,
              color: buttonFg,
              fontFamily: AdaptiveShellStyle.fluentFontFamily,
            ),
          ),
        ),
      );
    } else {
      button = FilledButton(
        key: AppKeys.btnExitReadOnlyOobRecovery,
        style: FilledButton.styleFrom(
          backgroundColor: buttonBg,
          foregroundColor: buttonFg,
          minimumSize: const Size(48, 48),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
        ),
        onPressed: onExitRecovery,
        child: Text(
          label,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 13),
        ),
      );
    }
    return Semantics(
      button: true,
      attributedLabel: AppAccessibility.attributed(context, label),
      child: button,
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(
      isCupertino: isCupertino,
      isFluent: isFluent,
    );
    final isDark = style.isDark;

    // Opaque WCAG 2.1 AAA palette (`16.8:1` dark / `16.1:1` light primary text;
    // `13.5:1` dark / `8.92:1` light accent; `13.5:1` / `9.4:1` action button).
    final bgColor = isDark ? const Color(0xFF0B192C) : const Color(0xFFF0F9FF);
    final borderColor = isDark
        ? const Color(0xFF38BDF8)
        : const Color(0xFF0369A1);
    final titleColor = isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final accentColor = isDark
        ? const Color(0xFFBAE6FD)
        : const Color(0xFF0C4A6E);
    final buttonBg = isDark ? const Color(0xFFBAE6FD) : const Color(0xFF0C4A6E);
    final buttonFg = isDark ? const Color(0xFF0B192C) : const Color(0xFFFFFFFF);

    final leadingIcon = isCupertino
        ? Icon(
            cupertino.CupertinoIcons.shield_fill,
            color: accentColor,
            size: 20,
          )
        : (isFluent
              ? Icon(fluent.FluentIcons.shield, color: accentColor, size: 18)
              : Icon(Icons.shield_outlined, color: accentColor, size: 20));
    final scaledFontSize = MediaQuery.textScalerOf(context).scale(14.0);
    final semanticSummary = isRawOnly
        ? '${l10n.readOnlyOobRecoveryBannerTitle}. ${l10n.readOnlyOobRecoveryBannerBody} ${l10n.readOnlyOobRecoveryRawModeBannerNote}'
        : '${l10n.readOnlyOobRecoveryBannerTitle}. ${l10n.readOnlyOobRecoveryBannerBody}';

    return Semantics(
      container: true,
      attributedLabel: AppAccessibility.attributed(context, semanticSummary),
      child: Container(
        key: AppKeys.bannerReadOnlyOobRecovery,
        margin: const EdgeInsets.only(bottom: 10),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
        decoration: BoxDecoration(
          color: bgColor,
          borderRadius: BorderRadius.circular(isFluent ? 6 : 10),
          border: Border.all(color: borderColor, width: 1.5),
        ),
        child: LayoutBuilder(
          builder: (context, bannerConstraints) {
            final useStackedLayout =
                !bannerConstraints.maxWidth.isFinite ||
                bannerConstraints.maxWidth < 560 ||
                scaledFontSize > 18.0;
            final maxActionWidth = bannerConstraints.maxWidth.isFinite
                ? bannerConstraints.maxWidth
                : 320.0;

            final textColumn = Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  l10n.readOnlyOobRecoveryBannerTitle,
                  style: TextStyle(
                    fontWeight: FontWeight.bold,
                    fontSize: 14,
                    color: titleColor,
                    fontFamily: style.fontFamily,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  l10n.readOnlyOobRecoveryBannerBody,
                  style: TextStyle(
                    fontSize: 12.5,
                    color: titleColor,
                    fontFamily: style.fontFamily,
                  ),
                ),
                if (isRawOnly) ...[
                  const SizedBox(height: 4),
                  Text(
                    l10n.readOnlyOobRecoveryRawModeBannerNote,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: accentColor,
                      fontFamily: style.fontFamily,
                    ),
                  ),
                ],
              ],
            );

            final exitButton = ConstrainedBox(
              constraints: BoxConstraints(maxWidth: maxActionWidth),
              child: _buildExitButton(
                context,
                l10n: l10n,
                style: style,
                buttonBg: buttonBg,
                buttonFg: buttonFg,
              ),
            );

            if (useStackedLayout) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Padding(
                        padding: const EdgeInsets.only(top: 2),
                        child: leadingIcon,
                      ),
                      const SizedBox(width: 10),
                      Expanded(child: textColumn),
                    ],
                  ),
                  const SizedBox(height: 10),
                  Align(
                    alignment: AlignmentDirectional.centerEnd,
                    child: exitButton,
                  ),
                ],
              );
            }

            return Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: [
                leadingIcon,
                const SizedBox(width: 12),
                Expanded(child: textColumn),
                const SizedBox(width: 12),
                Flexible(child: exitButton),
              ],
            );
          },
        ),
      ),
    );
  }
}
