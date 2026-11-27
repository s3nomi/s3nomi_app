import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/drm.dart';
import '../../widgets/adaptive/adaptive_context.dart';
import 'drm_pane_controller.dart';
import 'drm_pane_viewport.dart';

/// Shared zoom & split-pane state and callbacks passed to DRM toolbars.
typedef DrmZoomSplitState = ({
  int zoomPercent,
  bool canZoomOut,
  bool canZoomIn,
  int totalPanes,
  bool canSplitMore,
  bool canUnsplit,
  ValueChanged<int> onAdjustZoom,
  VoidCallback onResetZoom,
  VoidCallback onAddSplitPane,
  VoidCallback onRemoveLastSplitPane,
});

Widget _drmHeaderTitle(
  String titleText, {
  required Color color,
  required double fontSize,
  required FontWeight fontWeight,
  String? fontFamily,
  bool ellipsis = false,
}) => Semantics(
  header: true,
  label: titleText,
  excludeSemantics: true,
  child: Text(
    titleText,
    maxLines: ellipsis ? 1 : null,
    overflow: ellipsis ? TextOverflow.ellipsis : null,
    style: TextStyle(
      fontSize: fontSize,
      fontWeight: fontWeight,
      fontFamily: fontFamily,
      color: color,
    ),
  ),
);

Widget _drmActionBtn({
  required Key key,
  required String label,
  required VoidCallback? onTap,
  required Widget child,
  bool? enabled,
  double minWidth = 48.0,
}) => Semantics(
  button: true,
  enabled: enabled,
  label: label,
  child: Tooltip(
    message: label,
    child: InkWell(
      key: key,
      borderRadius: BorderRadius.circular(4),
      onTap: onTap,
      child: ConstrainedBox(
        constraints: BoxConstraints(minWidth: minWidth, minHeight: 48),
        child: Center(widthFactor: 1.0, child: child),
      ),
    ),
  ),
);

Widget _drmPill(DrmPaletteColors colors, List<Widget> children) => Container(
  padding: const EdgeInsets.symmetric(horizontal: 2),
  decoration: BoxDecoration(
    color: colors.style.subtlePillBackground,
    borderRadius: colors.style.pillBorderRadius,
    border: Border.all(
      color: colors.style.isCupertino
          ? colors.borderColor.withAlpha(150)
          : colors.borderColor,
    ),
  ),
  child: Row(mainAxisSize: MainAxisSize.min, children: children),
);

Widget _drmVaultDropdown({
  required Key key,
  required List<VaultFileInfo> vaultFiles,
  required String selectedFilePath,
  required DrmPaletteColors colors,
  required ValueChanged<String> onSelectFile,
  required double fontSize,
  bool isExpanded = false,
  double? itemMaxWidth,
}) {
  final style = colors.style;
  final fontName = style.fontFamily;
  final selectedValue = vaultFiles.any((f) => f.path == selectedFilePath)
      ? selectedFilePath
      : (vaultFiles.isNotEmpty ? vaultFiles.first.path : null);
  final iconSize = style.isCupertino || style.isFluent
      ? (isExpanded ? 11.0 : 12.0)
      : (isExpanded ? 18.0 : 24.0);
  return DropdownButtonHideUnderline(
    child: DropdownButton<String>(
      key: key,
      value: selectedValue,
      isExpanded: isExpanded,
      dropdownColor: colors.barBg,
      style: TextStyle(
        color: colors.textColor,
        fontSize: fontSize,
        fontFamily: fontName,
      ),
      icon: Icon(
        style.isCupertino
            ? cupertino.CupertinoIcons.chevron_down
            : (style.isFluent
                  ? fluent.FluentIcons.chevron_down
                  : Icons.arrow_drop_down),
        size: iconSize,
        color: colors.subtextColor,
      ),
      onChanged: (val) {
        if (val != null) onSelectFile(val);
      },
      items: vaultFiles.map((f) {
        final text = Text(
          f.path,
          overflow: TextOverflow.ellipsis,
          maxLines: 1,
          style: TextStyle(
            color: colors.textColor,
            fontSize: fontSize,
            fontFamily: fontName,
          ),
        );
        return DropdownMenuItem<String>(
          value: f.path,
          child: itemMaxWidth != null
              ? ConstrainedBox(
                  constraints: BoxConstraints(maxWidth: itemMaxWidth),
                  child: text,
                )
              : text,
        );
      }).toList(),
    ),
  );
}

Widget _buildZoomAndSplitControls({
  required BuildContext context,
  required DrmPaletteColors colors,
  required DrmZoomSplitState state,
  required bool showSplitControls,
}) {
  final l10n = context.l10n;
  final style = colors.style;
  final monoFont = style.monoFontFamily;
  final disabledColor = colors.subtextColor.withAlpha(100);

  return Wrap(
    spacing: 8,
    runSpacing: 4,
    crossAxisAlignment: WrapCrossAlignment.center,
    children: [
      _drmPill(colors, [
        _drmActionBtn(
          key: AppKeys.btnDrmZoomOut,
          enabled: state.canZoomOut,
          label: l10n.drmZoomOutTooltip,
          onTap: state.canZoomOut ? () => state.onAdjustZoom(-1) : null,
          child: Icon(
            style.isCupertino
                ? cupertino.CupertinoIcons.zoom_out
                : (style.isFluent ? fluent.FluentIcons.remove : Icons.zoom_out),
            size: 15,
            color: state.canZoomOut ? colors.textColor : disabledColor,
          ),
        ),
        _drmActionBtn(
          key: AppKeys.btnDrmZoomReset,
          label: l10n.drmZoomResetTooltip,
          onTap: state.onResetZoom,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 4),
            child: Text(
              '${state.zoomPercent}%',
              key: AppKeys.drmZoomPercentageLabel,
              style: TextStyle(
                color: colors.textColor,
                fontSize: 11,
                fontWeight: FontWeight.w600,
                fontFamily: monoFont,
              ),
            ),
          ),
        ),
        _drmActionBtn(
          key: AppKeys.btnDrmZoomIn,
          enabled: state.canZoomIn,
          label: l10n.drmZoomInTooltip,
          onTap: state.canZoomIn ? () => state.onAdjustZoom(1) : null,
          child: Icon(
            style.isCupertino
                ? cupertino.CupertinoIcons.zoom_in
                : (style.isFluent ? fluent.FluentIcons.add : Icons.zoom_in),
            size: 15,
            color: state.canZoomIn ? colors.textColor : disabledColor,
          ),
        ),
      ]),
      if (showSplitControls)
        _drmPill(colors, [
          _drmActionBtn(
            key: AppKeys.btnDrmSplitAdd,
            enabled: state.canSplitMore,
            label: l10n.drmOpenSplitPaneTooltip,
            onTap: state.canSplitMore ? state.onAddSplitPane : null,
            child: Icon(
              style.isCupertino
                  ? cupertino.CupertinoIcons.rectangle_split_3x1
                  : Icons.vertical_split,
              size: 15,
              color: state.canSplitMore ? colors.primaryColor : disabledColor,
            ),
          ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 4),
            child: Text(
              '${state.totalPanes}x',
              key: AppKeys.drmSplitCountLabel,
              style: TextStyle(
                color: colors.textColor,
                fontSize: 11,
                fontWeight: FontWeight.w600,
                fontFamily: monoFont,
              ),
            ),
          ),
          if (state.canUnsplit)
            _drmActionBtn(
              key: AppKeys.btnDrmSplitRemove,
              label: l10n.drmCloseSplitPaneTooltip,
              onTap: state.onRemoveLastSplitPane,
              child: Icon(
                style.isCupertino
                    ? cupertino.CupertinoIcons.xmark_rectangle
                    : (style.isFluent
                          ? fluent.FluentIcons.chrome_close
                          : Icons.close_fullscreen),
                size: 14,
                color: colors.textColor,
              ),
            ),
        ]),
    ],
  );
}

/// Shell-adaptive scaffold and top header bar across Material 3, Cupertino, and Fluent UI.
Widget buildDrmShellScaffold({
  required BuildContext context,
  required DrmPaletteColors colors,
  required String? customTitle,
  required VoidCallback? onBack,
  required Widget body,
}) {
  final l10n = context.l10n;
  final style = colors.style;
  final titleText = customTitle ?? 's3nomi';

  if (style.isCupertino || style.isFluent) {
    final header = style.isCupertino
        ? Container(
            constraints: const BoxConstraints(minHeight: 48),
            padding: const EdgeInsets.symmetric(horizontal: 8),
            decoration: BoxDecoration(
              color: colors.barBg,
              border: Border(
                bottom: BorderSide(
                  color: colors.borderColor.withAlpha(128),
                  width: 0.5,
                ),
              ),
            ),
            child: Stack(
              alignment: Alignment.center,
              children: [
                Align(
                  alignment: Alignment.centerLeft,
                  child: onBack != null
                      ? Semantics(
                          button: true,
                          label: l10n.backButton,
                          child: cupertino.CupertinoButton(
                            key: AppKeys.btnDrmBack,
                            minimumSize: const Size(48, 48),
                            padding: const EdgeInsets.symmetric(horizontal: 8),
                            onPressed: onBack,
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                Icon(
                                  cupertino.CupertinoIcons.chevron_left,
                                  size: 20,
                                  color: colors.textColor,
                                ),
                                const SizedBox(width: 4),
                                Flexible(
                                  child: Text(
                                    l10n.backButton,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      color: colors.textColor,
                                      fontSize: 15,
                                      fontFamily: AdaptiveShellStyle
                                          .cupertinoFontFamily,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          ),
                        )
                      : Padding(
                          padding: const EdgeInsets.only(left: 8.0),
                          child: Icon(
                            cupertino.CupertinoIcons.shield_fill,
                            size: 20,
                            color: colors.primaryColor,
                          ),
                        ),
                ),
                Center(
                  child: _drmHeaderTitle(
                    titleText,
                    color: colors.textColor,
                    fontSize: 16,
                    fontWeight: FontWeight.w600,
                    fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                    ellipsis: true,
                  ),
                ),
              ],
            ),
          )
        : Container(
            constraints: const BoxConstraints(minHeight: 48),
            padding: const EdgeInsets.symmetric(horizontal: 12),
            decoration: BoxDecoration(
              color: colors.barBg,
              border: Border(
                bottom: BorderSide(
                  color: colors.borderColor.withAlpha(180),
                  width: 1.0,
                ),
              ),
            ),
            child: Row(
              children: [
                if (onBack != null)
                  Semantics(
                    button: true,
                    label: l10n.backButton,
                    child: Tooltip(
                      message: l10n.backButton,
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(
                          minWidth: 48,
                          minHeight: 48,
                        ),
                        child: fluent.IconButton(
                          key: AppKeys.btnDrmBack,
                          icon: Icon(
                            fluent.FluentIcons.back,
                            size: 14,
                            color: colors.textColor,
                          ),
                          onPressed: onBack,
                        ),
                      ),
                    ),
                  )
                else
                  Icon(
                    fluent.FluentIcons.security_group,
                    size: 16,
                    color: colors.primaryColor,
                  ),
                const SizedBox(width: 10),
                Flexible(
                  child: _drmHeaderTitle(
                    titleText,
                    color: colors.textColor,
                    fontSize: 15,
                    fontWeight: FontWeight.w600,
                    fontFamily: AdaptiveShellStyle.fluentFontFamily,
                    ellipsis: true,
                  ),
                ),
              ],
            ),
          );

    return Scaffold(
      backgroundColor: colors.scaffoldBg,
      body: SafeArea(
        child: Column(
          children: [
            header,
            Expanded(child: body),
          ],
        ),
      ),
    );
  }

  return Scaffold(
    backgroundColor: colors.scaffoldBg,
    appBar: AppBar(
      backgroundColor: colors.barBg,
      elevation: style.isDark ? 2 : 1,
      iconTheme: IconThemeData(color: colors.textColor),
      leading: onBack != null
          ? IconButton(
              key: AppKeys.btnDrmBack,
              icon: Icon(Icons.arrow_back, color: colors.textColor),
              tooltip: l10n.backButton,
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              onPressed: onBack,
            )
          : Icon(Icons.shield_outlined, color: colors.primaryColor),
      title: _drmHeaderTitle(
        titleText,
        color: colors.textColor,
        fontSize: 16,
        fontWeight: FontWeight.bold,
      ),
    ),
    body: body,
  );
}

/// Top vault file selector and zoom/split toolbar strip.
Widget buildDrmVaultFileToolbar({
  required BuildContext context,
  required List<VaultFileInfo> vaultFiles,
  required String selectedFilePath,
  required DrmPaletteColors colors,
  required DrmZoomSplitState zoomSplit,
  required ValueChanged<String> onSelectFile,
}) {
  final style = colors.style;
  final selectedValue = vaultFiles.any((f) => f.path == selectedFilePath)
      ? selectedFilePath
      : (vaultFiles.isNotEmpty ? vaultFiles.first.path : selectedFilePath);

  return Container(
    padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
    decoration: BoxDecoration(
      color: colors.barBg,
      border: Border(
        bottom: BorderSide(
          color: style.isCupertino
              ? colors.borderColor.withAlpha(128)
              : colors.borderColor,
        ),
      ),
    ),
    child: LayoutBuilder(
      builder: (barCtx, barConstraints) {
        final maxBarWidth = barConstraints.maxWidth.isFinite
            ? barConstraints.maxWidth
            : MediaQuery.sizeOf(barCtx).width;
        final maxFileLabelWidth = (maxBarWidth - 52.0).clamp(
          24.0,
          (maxBarWidth * 0.45).clamp(72.0, 260.0),
        );
        return Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 12,
          runSpacing: 6,
          children: [
            Wrap(
              spacing: 8,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                ConstrainedBox(
                  constraints: BoxConstraints(maxWidth: maxBarWidth),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(
                        style.isCupertino
                            ? cupertino.CupertinoIcons.doc_text
                            : (style.isFluent
                                  ? fluent.FluentIcons.code
                                  : Icons.source),
                        size: style.isFluent ? 16 : 18,
                        color: colors.primaryColor,
                      ),
                      const SizedBox(width: 8),
                      Flexible(
                        child: Text(
                          context.l10n.sourceVaultLabel,
                          overflow: TextOverflow.ellipsis,
                          maxLines: 1,
                          style: TextStyle(
                            color: colors.textColor,
                            fontSize: 13,
                            fontWeight: FontWeight.bold,
                            fontFamily: style.fontFamily,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
                Semantics(
                  button: true,
                  label: context.l10n.vaultFileSelectorSemantic(selectedValue),
                  child: Container(
                    constraints: BoxConstraints(
                      minWidth: maxBarWidth < 48 ? maxBarWidth : 48,
                      maxWidth: maxBarWidth,
                      minHeight: 48,
                    ),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 2,
                    ),
                    decoration: BoxDecoration(
                      color: style.subtlePillBackground,
                      borderRadius: style.pillBorderRadius,
                      border: Border.all(
                        color: style.isCupertino
                            ? colors.borderColor.withAlpha(150)
                            : colors.borderColor,
                      ),
                    ),
                    child: _drmVaultDropdown(
                      key: AppKeys.vaultFileDropdown,
                      vaultFiles: vaultFiles,
                      selectedFilePath: selectedFilePath,
                      colors: colors,
                      fontSize: 13,
                      itemMaxWidth: maxFileLabelWidth,
                      onSelectFile: onSelectFile,
                    ),
                  ),
                ),
              ],
            ),
            _buildZoomAndSplitControls(
              context: context,
              colors: colors,
              state: zoomSplit,
              showSplitControls: true,
            ),
          ],
        );
      },
    ),
  );
}

/// Compact responsive header for secondary split panes (`paneIndex` `1..3`).
class DrmSplitPaneHeader extends StatelessWidget {
  final int paneIndex;
  final DrmPaneController pane;
  final bool isActive;
  final List<VaultFileInfo> vaultFiles;
  final DrmPaletteColors colors;
  final ValueChanged<String> onSelectFile;
  final VoidCallback onClosePane;

  const DrmSplitPaneHeader({
    super.key,
    required this.paneIndex,
    required this.pane,
    required this.isActive,
    required this.vaultFiles,
    required this.colors,
    required this.onSelectFile,
    required this.onClosePane,
  });

  @override
  Widget build(BuildContext context) {
    final style = colors.style;
    return LayoutBuilder(
      builder: (hdrCtx, hdrConstraints) {
        final availWidth = hdrConstraints.maxWidth.isFinite
            ? hdrConstraints.maxWidth
            : 240.0;
        final compactHeader = availWidth < 180.0;
        final horizPad = compactHeader ? 4.0 : 8.0;
        final innerWidth = (availWidth - (horizPad * 2)).clamp(0.0, 4096.0);
        final minInteractiveWidth = innerWidth < 48.0 ? innerWidth : 48.0;

        Widget buildDropdown({double? maxWidth}) => Semantics(
          button: true,
          label: context.l10n.vaultFileSelectorSemantic(pane.filePath),
          child: ConstrainedBox(
            constraints: BoxConstraints(
              minWidth: minInteractiveWidth,
              maxWidth: maxWidth ?? double.infinity,
              minHeight: 48,
            ),
            child: _drmVaultDropdown(
              key: AppKeys.drmPaneVaultFileDropdown(paneIndex),
              vaultFiles: vaultFiles,
              selectedFilePath: pane.filePath,
              colors: colors,
              fontSize: 12,
              isExpanded: true,
              onSelectFile: onSelectFile,
            ),
          ),
        );

        final lineLabelWidget = Text(
          context.l10n.drmCompactLinePosition(
            pane.displayLine,
            pane.totalLinesLabel,
          ),
          key: AppKeys.drmPaneLineLabel(paneIndex),
          overflow: TextOverflow.ellipsis,
          maxLines: 1,
          style: TextStyle(
            color: colors.secondaryTextColor,
            fontSize: 11,
            fontFamily: style.monoFontFamily,
          ),
        );

        final closeButtonWidget = _drmActionBtn(
          key: AppKeys.drmClosePane(paneIndex),
          label: context.l10n.drmClosePaneTooltip,
          minWidth: minInteractiveWidth,
          onTap: onClosePane,
          child: Icon(
            style.isCupertino
                ? cupertino.CupertinoIcons.xmark
                : (style.isFluent
                      ? fluent.FluentIcons.chrome_close
                      : Icons.close),
            size: 13,
            color: colors.subtextColor,
          ),
        );

        return Container(
          padding: EdgeInsets.symmetric(horizontal: horizPad, vertical: 4),
          decoration: BoxDecoration(
            color: colors.barBg,
            border: Border(
              bottom: BorderSide(
                color: isActive
                    ? colors.primaryColor.withAlpha(180)
                    : colors.borderColor,
                width: isActive ? 1.5 : 1.0,
              ),
            ),
          ),
          child: compactHeader
              ? Wrap(
                  spacing: 4,
                  runSpacing: 2,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    buildDropdown(maxWidth: innerWidth),
                    ConstrainedBox(
                      constraints: BoxConstraints(maxWidth: innerWidth),
                      child: lineLabelWidget,
                    ),
                    closeButtonWidget,
                  ],
                )
              : Row(
                  children: [
                    if (availWidth >= 220) ...[
                      Icon(
                        style.isCupertino
                            ? cupertino.CupertinoIcons.doc_text
                            : (style.isFluent
                                  ? fluent.FluentIcons.code
                                  : Icons.description_outlined),
                        size: 14,
                        color: isActive
                            ? colors.primaryColor
                            : colors.subtextColor,
                      ),
                      const SizedBox(width: 6),
                    ],
                    Expanded(flex: 3, child: buildDropdown()),
                    const SizedBox(width: 6),
                    Flexible(flex: 1, child: lineLabelWidget),
                    const SizedBox(width: 4),
                    closeButtonWidget,
                  ],
                ),
        );
      },
    );
  }
}

/// Accessible column-resize divider between adjacent split panes.
Widget buildDrmSplitResizeDivider({
  required BuildContext context,
  required int dividerIndex,
  required DrmPaletteColors colors,
  required ValueChanged<double> onDragDeltaDx,
  required VoidCallback onEqualizeWidths,
}) {
  final dividerLabel = context.l10n.drmSplitDividerSemantic(
    dividerIndex + 1,
    dividerIndex + 2,
  );
  return Semantics(
    button: true,
    label: dividerLabel,
    child: Tooltip(
      message: dividerLabel,
      child: MouseRegion(
        cursor: SystemMouseCursors.resizeColumn,
        child: GestureDetector(
          key: AppKeys.drmSplitDivider(dividerIndex),
          behavior: HitTestBehavior.opaque,
          onHorizontalDragUpdate: (details) => onDragDeltaDx(details.delta.dx),
          onDoubleTap: onEqualizeWidths,
          child: Container(
            width: 6,
            color: colors.barBg,
            child: Center(
              child: Container(width: 1.5, color: colors.borderColor),
            ),
          ),
        ),
      ),
    ),
  );
}

/// Bottom DRM telemetry and S3-preview zoom bar.
Widget buildDrmSecurityStatusBar({
  required BuildContext context,
  required DrmPaneController primaryPane,
  required DrmPaneController? activeSecondaryPane,
  required int activePaneIndex,
  required bool isS3ObjectPreview,
  required DrmPaletteColors colors,
  required DrmZoomSplitState zoomSplit,
}) {
  if (primaryPane.currentFrame == null) return const SizedBox.shrink();

  final style = colors.style;
  final textSize = style.isCupertino || style.isFluent ? 11.0 : 12.0;
  final monoFont = style.monoFontFamily;

  return Container(
    padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
    decoration: BoxDecoration(
      color: colors.barBg,
      border: Border(
        top: BorderSide(
          color: style.isCupertino
              ? colors.borderColor.withAlpha(150)
              : colors.borderColor,
          width: style.isCupertino ? 0.5 : 1.0,
        ),
      ),
    ),
    child: Wrap(
      alignment: isS3ObjectPreview
          ? WrapAlignment.spaceBetween
          : WrapAlignment.end,
      crossAxisAlignment: WrapCrossAlignment.center,
      spacing: 12,
      runSpacing: 4,
      children: [
        if (isS3ObjectPreview)
          _buildZoomAndSplitControls(
            context: context,
            colors: colors,
            state: zoomSplit,
            showSplitControls: false,
          ),
        Wrap(
          spacing: 12,
          runSpacing: 4,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            if (activeSecondaryPane != null &&
                activeSecondaryPane.currentFrame != null)
              Text(
                context.l10n.drmSplitPaneLineTelemetry(
                  context.l10n.drmSplitPaneLabel(activePaneIndex + 1),
                  activeSecondaryPane.displayLine,
                  activeSecondaryPane.totalLinesLabel,
                ),
                key: AppKeys.drmSecurityBarActivePaneLine,
                style: TextStyle(
                  color: colors.secondaryTextColor,
                  fontSize: textSize,
                  fontFamily: monoFont,
                ),
              ),
            Text(
              context.l10n.drmLinePosition(
                primaryPane.displayLine,
                primaryPane.totalLinesLabel,
              ),
              style: TextStyle(
                color: colors.secondaryTextColor,
                fontSize: textSize,
                fontFamily: monoFont,
              ),
            ),
          ],
        ),
      ],
    ),
  );
}
