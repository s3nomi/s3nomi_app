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
          );
        },
      ),
    );
  }
}
