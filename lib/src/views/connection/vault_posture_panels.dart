import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:file_picker/file_picker.dart';
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart' show MissingPluginException;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../transfers/single_file_transfer_service.dart';
import '../../utils/accessibility.dart';
import '../../utils/android_saf_bridge.dart';
import '../../utils/app_persistence.dart';
import '../../utils/apple_storage_bridge.dart';
import '../../utils/diagnostic_logger.dart';
import '../../utils/platform_io.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/s3nomi_ffi_validators.dart' show s3SanitizeBridgeFilename;
import '../../utils/secret_screen_protection.dart';
import '../../widgets/adaptive/adaptive_context.dart';

/// Adaptive Tri-Shell action button honoring WCAG AAA contrast (`>= 7.0:1`),
/// `>= 48x48 dp` hit targets, and explicit `Semantics` (`33.1`).
Widget buildAdaptivePostureButton({
  required BuildContext context,
  required AdaptiveShellStyle style,
  required bool useFluent,
  required Key buttonKey,
  required String label,
  String? semanticLabel,
  required IconData materialIcon,
  required IconData cupertinoIcon,
  required IconData fluentIcon,
  required VoidCallback? onPressed,
  bool primary = false,
  bool destructive = false,
  bool fullWidth = false,
}) {
  final enabled = onPressed != null;
  final effectiveSemantic = semanticLabel ?? label;

  final Widget buttonWidget;
  if (style.isCupertino) {
    final Color bgColor;
    final Color fgColor;
    if (primary) {
      bgColor = style.isDark
          ? const Color(0xFF7DD3FC)
          : const Color(0xFF0C4A6E);
      fgColor = style.isDark ? const Color(0xFF082F49) : Colors.white;
    } else if (destructive) {
      bgColor = style.isDark
          ? const Color(0xFF3B1219)
          : const Color(0xFFFEF2F2);
      fgColor = style.errorForeground;
    } else {
      bgColor = style.isDark
          ? const Color(0xFF1E293B)
          : const Color(0xFFE2E8F0);
      fgColor = style.isDark
          ? const Color(0xFFF8FAFC)
          : const Color(0xFF0F172A);
    }
    final disabledBg = style.isDark
        ? const Color(0xFF1E293B)
        : const Color(0xFFE2E8F0);
    final disabledFg = style.isDark
        ? const Color(0xFF94A3B8)
        : const Color(0xFF475569);
    final effectiveFg = enabled ? fgColor : disabledFg;

    final inner = cupertino.CupertinoButton(
      key: buttonKey,
      minimumSize: const Size(48, 48),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      color: bgColor,
      disabledColor: disabledBg,
      borderRadius: BorderRadius.circular(8),
      onPressed: onPressed,
      child: Row(
        mainAxisSize: fullWidth ? MainAxisSize.max : MainAxisSize.min,
        mainAxisAlignment: fullWidth
            ? MainAxisAlignment.center
            : MainAxisAlignment.start,
        children: [
          Icon(cupertinoIcon, size: 16, color: effectiveFg),
          const SizedBox(width: 8),
          Flexible(
            child: Text(
              label,
              textAlign: fullWidth ? TextAlign.center : TextAlign.start,
              style: TextStyle(
                fontWeight: FontWeight.w600,
                color: effectiveFg,
                fontFamily: style.fontFamily,
              ),
            ),
          ),
        ],
      ),
    );
    buttonWidget = fullWidth
        ? SizedBox(width: double.infinity, child: inner)
        : inner;
  } else if (useFluent) {
    final child = Row(
      mainAxisSize: fullWidth ? MainAxisSize.max : MainAxisSize.min,
      mainAxisAlignment: fullWidth
          ? MainAxisAlignment.center
          : MainAxisAlignment.start,
      children: [
        Icon(
          fluentIcon,
          size: 16,
          color: (destructive && enabled) ? style.errorForeground : null,
        ),
        const SizedBox(width: 8),
        Flexible(
          child: Text(
            label,
            textAlign: fullWidth ? TextAlign.center : TextAlign.start,
            style: TextStyle(
              fontFamily: style.fontFamily,
              color: (destructive && enabled) ? style.errorForeground : null,
            ),
          ),
        ),
      ],
    );
    buttonWidget = ConstrainedBox(
      constraints: BoxConstraints(
        minWidth: fullWidth ? double.infinity : 48,
        minHeight: 48,
      ),
      child: primary
          ? fluent.FilledButton(
              key: buttonKey,
              onPressed: onPressed,
              child: child,
            )
          : fluent.Button(key: buttonKey, onPressed: onPressed, child: child),
    );
  } else if (primary) {
    buttonWidget = FilledButton.icon(
      key: buttonKey,
      style: FilledButton.styleFrom(
        minimumSize: Size(fullWidth ? double.infinity : 48, 48),
        padding: EdgeInsets.symmetric(
          horizontal: fullWidth ? 16 : 14,
          vertical: fullWidth ? 12 : 10,
        ),
      ),
      onPressed: onPressed,
      icon: Icon(materialIcon, size: 18),
      label: Text(
        label,
        textAlign: fullWidth ? TextAlign.center : TextAlign.start,
      ),
    );
  } else {
    final theme = Theme.of(context);
    buttonWidget = OutlinedButton(
      key: buttonKey,
      style: OutlinedButton.styleFrom(
        minimumSize: Size(fullWidth ? double.infinity : 48, 48),
        foregroundColor: destructive ? theme.colorScheme.error : null,
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      ),
      onPressed: onPressed,
      child: Row(
        mainAxisSize: fullWidth ? MainAxisSize.max : MainAxisSize.min,
        mainAxisAlignment: fullWidth
            ? MainAxisAlignment.center
            : MainAxisAlignment.start,
        children: [
          Icon(materialIcon, size: 18),
          const SizedBox(width: 8),
          Flexible(
            child: Text(
              label,
              textAlign: fullWidth ? TextAlign.center : TextAlign.start,
            ),
          ),
        ],
      ),
    );
  }

  return Semantics(
    button: true,
    enabled: enabled,
    attributedLabel: AppAccessibility.attributed(context, effectiveSemantic),
    child: buttonWidget,
  );
}

/// Adaptive Tri-Shell text input (`TextField` / `CupertinoTextField` / `fluent.TextBox`)
/// with visible label, WCAG AAA dark/light contrast, and optional obscured visibility toggle (`33.1`).
Widget buildAdaptivePostureTextField({
  required BuildContext context,
  required AdaptiveShellStyle style,
  required bool useFluent,
  required Key fieldKey,
  required TextEditingController controller,
  FocusNode? focusNode,
  required String labelText,
  String? hintText,
  String? semanticLabel,
  required IconData materialIcon,
  bool enabled = true,
  bool obscureText = false,
  int minLines = 1,
  int maxLines = 1,
  Key? toggleKey,
  VoidCallback? onToggleVisibility,
  String? toggleTooltip,
}) {
  final effectiveMinLines = obscureText ? 1 : minLines;
  final effectiveMaxLines = obscureText ? 1 : maxLines;
  final effectiveSemantic = semanticLabel ?? labelText;
  final labelColor = style.isDark
      ? const Color(0xFFF8FAFC)
      : const Color(0xFF0F172A);

  if (style.isCupertino) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(
          labelText,
          style: TextStyle(
            fontSize: 12.5,
            fontWeight: FontWeight.w600,
            color: labelColor,
            fontFamily: style.fontFamily,
          ),
        ),
        const SizedBox(height: 6),
        Semantics(
          textField: true,
          obscured: obscureText,
          enabled: enabled,
          attributedLabel: AppAccessibility.attributed(
            context,
            effectiveSemantic,
          ),
          child: cupertino.CupertinoTextField(
            key: fieldKey,
            controller: controller,
            focusNode: focusNode,
            enabled: enabled,
            obscureText: obscureText,
            enableSuggestions: false,
            autocorrect: false,
            minLines: effectiveMinLines,
            maxLines: effectiveMaxLines,
            placeholder: hintText ?? labelText,
            style: TextStyle(color: labelColor, fontFamily: style.fontFamily),
            placeholderStyle: TextStyle(
              color: style.mutedTextColor,
              fontFamily: style.fontFamily,
            ),
            decoration: BoxDecoration(
              color: style.isDark ? const Color(0xFF1E293B) : Colors.white,
              border: Border.all(
                color: style.isDark
                    ? const Color(0xFF475569)
                    : const Color(0xFF94A3B8),
              ),
              borderRadius: BorderRadius.circular(8),
            ),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            suffix: (toggleKey != null && onToggleVisibility != null)
                ? Semantics(
                    button: true,
                    enabled: enabled,
                    attributedLabel: AppAccessibility.attributed(
                      context,
                      toggleTooltip ?? labelText,
                    ),
                    child: cupertino.CupertinoButton(
                      key: toggleKey,
                      minimumSize: const Size(48, 48),
                      padding: const EdgeInsets.symmetric(horizontal: 10),
                      onPressed: enabled ? onToggleVisibility : null,
                      child: Icon(
                        obscureText
                            ? cupertino.CupertinoIcons.eye
                            : cupertino.CupertinoIcons.eye_slash,
                        size: 18,
                        color: labelColor,
                      ),
                    ),
                  )
                : null,
          ),
        ),
      ],
    );
  }

  if (useFluent) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(
          labelText,
          style: TextStyle(
            fontSize: 12.5,
            fontWeight: FontWeight.w600,
            color: labelColor,
            fontFamily: style.fontFamily,
          ),
        ),
        const SizedBox(height: 6),
        Semantics(
          textField: true,
          obscured: obscureText,
          enabled: enabled,
          attributedLabel: AppAccessibility.attributed(
            context,
            effectiveSemantic,
          ),
          child: fluent.TextBox(
            key: fieldKey,
            controller: controller,
            focusNode: focusNode,
            enabled: enabled,
            obscureText: obscureText,
            enableSuggestions: false,
            autocorrect: false,
            minLines: effectiveMinLines,
            maxLines: effectiveMaxLines,
            placeholder: hintText ?? labelText,
            suffix: (toggleKey != null && onToggleVisibility != null)
                ? Semantics(
                    button: true,
                    enabled: enabled,
                    attributedLabel: AppAccessibility.attributed(
                      context,
                      toggleTooltip ?? labelText,
                    ),
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 48,
                        minHeight: 48,
                      ),
                      child: fluent.IconButton(
                        key: toggleKey,
                        onPressed: enabled ? onToggleVisibility : null,
                        icon: Icon(
                          obscureText
                              ? fluent.FluentIcons.view
                              : fluent.FluentIcons.hide3,
                          size: 16,
                        ),
                      ),
                    ),
                  )
                : null,
          ),
        ),
      ],
    );
  }

  final field = Semantics(
    textField: true,
    obscured: obscureText,
    enabled: enabled,
    attributedLabel: AppAccessibility.attributed(context, effectiveSemantic),
    child: TextField(
      key: fieldKey,
      controller: controller,
      focusNode: focusNode,
      enabled: enabled,
      obscureText: obscureText,
      enableSuggestions: false,
      autocorrect: false,
      minLines: effectiveMinLines,
      maxLines: effectiveMaxLines,
      decoration: InputDecoration(
        labelText: labelText,
        hintText: hintText,
        hintMaxLines: 2,
        border: const OutlineInputBorder(),
        prefixIcon: Icon(materialIcon),
        suffixIcon: toggleKey != null
            ? const SizedBox(width: 48, height: 48)
            : null,
      ),
    ),
  );
  if (toggleKey == null || onToggleVisibility == null) {
    return field;
  }
  return Stack(
    alignment: AlignmentDirectional.centerEnd,
    children: [
      field,
      PositionedDirectional(
        top: 4,
        end: 4,
        child: Semantics(
          button: true,
          enabled: enabled,
          attributedLabel: AppAccessibility.attributed(
            context,
            toggleTooltip ?? labelText,
          ),
          child: IconButton(
            key: toggleKey,
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            tooltip: toggleTooltip,
            icon: Icon(
              obscureText
                  ? Icons.visibility_outlined
                  : Icons.visibility_off_outlined,
            ),
            onPressed: enabled ? onToggleVisibility : null,
          ),
        ),
      ),
    ],
  );
}

/// Adaptive Tri-Shell switch row (`SwitchListTile.adaptive` / `CupertinoSwitch` / `fluent.ToggleSwitch`)
/// with `>= 48 dp` tap targets and full-row toggling (`33.1`).
Widget buildAdaptivePostureSwitchRow({
  required BuildContext context,
  required AdaptiveShellStyle style,
  required bool useFluent,
  required Key switchKey,
  required String title,
  String? subtitle,
  required bool value,
  required ValueChanged<bool>? onChanged,
}) {
  if (!style.isCupertino && !useFluent) {
    final theme = Theme.of(context);
    return SwitchListTile.adaptive(
      key: switchKey,
      contentPadding: EdgeInsets.zero,
      title: Text(
        title,
        style: theme.textTheme.bodySmall?.copyWith(
          fontWeight: FontWeight.w600,
          fontSize: subtitle != null ? 13 : null,
        ),
      ),
      subtitle: subtitle != null
          ? Text(subtitle, style: const TextStyle(fontSize: 12))
          : null,
      value: value,
      onChanged: onChanged,
    );
  }

  final titleColor = style.isDark
      ? const Color(0xFFF8FAFC)
      : const Color(0xFF0F172A);
  final Widget control = style.isCupertino
      ? cupertino.CupertinoSwitch(value: value, onChanged: onChanged)
      : fluent.ToggleSwitch(checked: value, onChanged: onChanged);

  return Semantics(
    toggled: value,
    enabled: onChanged != null,
    attributedLabel: AppAccessibility.attributed(context, title),
    child: GestureDetector(
      key: switchKey,
      behavior: HitTestBehavior.opaque,
      onTap: onChanged == null ? null : () => onChanged(!value),
      child: ConstrainedBox(
        constraints: const BoxConstraints(minHeight: 48),
        child: Padding(
          padding: const EdgeInsets.symmetric(vertical: 4),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(
                      title,
                      style: TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w600,
                        color: titleColor,
                        fontFamily: style.fontFamily,
                      ),
                    ),
                    if (subtitle != null) ...[
                      const SizedBox(height: 2),
                      Text(
                        subtitle,
                        style: TextStyle(
                          fontSize: 12,
                          color: style.mutedTextColor,
                          fontFamily: style.fontFamily,
                        ),
                      ),
                    ],
                  ],
                ),
              ),
              const SizedBox(width: 10),
              ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: Center(child: ExcludeSemantics(child: control)),
              ),
            ],
          ),
        ),
      ),
    ),
  );
}

/// Adaptive Tri-Shell card container (`Card` / Cupertino `Container` / `fluent.Card`) (`33.1`).
Widget buildAdaptivePostureCard({
  required BuildContext context,
  required AdaptiveShellStyle style,
  required bool useFluent,
  required Key cardKey,
  required EdgeInsetsGeometry padding,
  Color? backgroundColor,
  Color? borderColor,
  double borderWidth = 1.0,
  required Widget child,
}) {
  if (style.isCupertino) {
    final bg =
        backgroundColor ??
        (style.isDark ? const Color(0xFF1C1C1E) : const Color(0xFFFFFFFF));
    final border =
        borderColor ??
        (style.isDark ? const Color(0xFF38383A) : const Color(0xFFD1D5DB));
    return Container(
      key: cardKey,
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: border, width: borderWidth),
      ),
      child: Padding(padding: padding, child: child),
    );
  }
  if (useFluent) {
    final fluentTheme = fluent.FluentTheme.of(context);
    final bg = backgroundColor ?? fluentTheme.cardColor;
    final border =
        borderColor ??
        (style.isDark ? const Color(0xFF475569) : const Color(0xFFCBD5E1));
    return Container(
      key: cardKey,
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: border, width: borderWidth),
      ),
      child: Padding(padding: padding, child: child),
    );
  }
  final theme = Theme.of(context);
  return Card(
    key: cardKey,
    elevation: 0,
    color: backgroundColor,
    shape: RoundedRectangleBorder(
      borderRadius: BorderRadius.circular(12),
      side: BorderSide(
        color: borderColor ?? theme.colorScheme.outlineVariant,
        width: borderWidth,
      ),
    ),
    child: Padding(padding: padding, child: child),
  );
}

/// Picked `.s3nomi-kit` / token file selected for Cold Recovery Kit unlock (`33.1`).
class PickedColdRecoveryKitFile {
  final String fileName;
  final String? filePath;
  final Uint8List? bytes;

  const PickedColdRecoveryKitFile({
    required this.fileName,
    this.filePath,
    this.bytes,
  });

  void scrubSensitiveMemoryAndTempFile() {
    final buf = bytes;
    if (buf != null && buf.isNotEmpty) {
      buf.fillRange(0, buf.length, 0);
    }
    final path = filePath;
    if (path != null && path.isNotEmpty) {
      SingleFileTransferService.scrubPickedMobileTempFileIfApplicable(path);
      if (AndroidSafBridge.isAndroidPlatform) {
        unawaited(
          AndroidSafBridge.wipeAndClearAndroidPickedFiles(<String?>[path]),
        );
      } else if (AppleStorageBridge.isIOSPlatform) {
        unawaited(
          AppleStorageBridge.wipeAndClearIOSPickedFiles(<String?>[path]),
        );
      }
    }
  }
}

/// Posture 1 panel: Cold `.s3nomi-kit` file / token import, 24-word BIP-39 unlock,
/// and 2-of-3 Family Guardian cards (`.s3nomi-guardian`) unlock (`33.1`).
class ColdRecoveryKitPosturePanel extends StatefulWidget {
  @visibleForTesting
  static Future<List<Uint8List>?> Function()? debugGuardianSharesPickerOverride;

  final S3NomiSession session;
  final bool isBusy;
  final Future<PickedColdRecoveryKitFile?> Function()? filePickerOverride;
  final Future<List<Uint8List>?> Function()? guardianSharesPickerOverride;
  final Future<void> Function(String kitPath) onImportKitPath;
  final Future<void> Function(Uint8List kitBytes) onImportKitBytes;
  final Future<void> Function(String bip39Phrase) onUnlockWithBip39;
  final Future<void> Function(List<Uint8List> shareInputs)
  onUnlockWithGuardianShares;
  final void Function(String message) onLocalError;

  const ColdRecoveryKitPosturePanel({
    super.key,
    required this.session,
    required this.isBusy,
    this.filePickerOverride,
    this.guardianSharesPickerOverride,
    required this.onImportKitPath,
    required this.onImportKitBytes,
    required this.onUnlockWithBip39,
    required this.onUnlockWithGuardianShares,
    required this.onLocalError,
  });

  @override
  State<ColdRecoveryKitPosturePanel> createState() =>
      _ColdRecoveryKitPosturePanelState();
}

class _ColdRecoveryKitPosturePanelState
    extends State<ColdRecoveryKitPosturePanel> {
  static const int _maxKitFileBytes = 1024 * 1024;
  final TextEditingController _kitTokenCtrl = TextEditingController();
  final TextEditingController _guardianSharesCtrl = TextEditingController();
  final List<Uint8List> _pickedGuardianShares = <Uint8List>[];
  final List<String> _pickedGuardianFileNames = <String>[];

  void _scrubPickedGuardianShares() {
    for (final buf in _pickedGuardianShares) {
      if (buf.isNotEmpty) {
        buf.fillRange(0, buf.length, 0);
      }
    }
    _pickedGuardianShares.clear();
    _pickedGuardianFileNames.clear();
  }

  @override
  void dispose() {
    _scrubPickedGuardianShares();
    _kitTokenCtrl.dispose();
    _guardianSharesCtrl.dispose();
    super.dispose();
  }

  static Future<Uint8List> _readBoundedByteStream(
    Stream<List<int>> stream, {
    required int maxBytes,
    required String tooLargeMessage,
  }) async {
    final builder = BytesBuilder(copy: false);
    await for (final chunk in stream) {
      if (builder.length + chunk.length > maxBytes) {
        final partial = builder.takeBytes();
        partial.fillRange(0, partial.length, 0);
        throw S3nomiError(
          code: S3nomiErrorCode.objectTooLargeForBuffer,
          message: tooLargeMessage,
        );
      }
      builder.add(chunk);
    }
    return builder.takeBytes();
  }

  Future<PickedColdRecoveryKitFile?> _pickKitFile() async {
    final override = widget.filePickerOverride;
    if (override != null) {
      return override();
    }
    if (kIsWeb) {
      final picked = await pickFilesForUploadOnWeb(allowMultiple: false);
      if (picked == null || picked.isEmpty) return null;
      final first = picked.first;
      final len = await first.getLength();
      if (len > _maxKitFileBytes) {
        throw const S3nomiError(
          code: S3nomiErrorCode.objectTooLargeForBuffer,
          message: 'Recovery kit file exceeds 1 MiB limit',
        );
      }
      final builder = BytesBuilder(copy: false);
      await for (final chunk in first.openRead()) {
        if (builder.length + chunk.length > _maxKitFileBytes) {
          final partial = builder.takeBytes();
          partial.fillRange(0, partial.length, 0);
          throw const S3nomiError(
            code: S3nomiErrorCode.objectTooLargeForBuffer,
            message: 'Recovery kit file exceeds 1 MiB limit',
          );
        }
        builder.add(chunk);
      }
      return PickedColdRecoveryKitFile(
        fileName: first.relPath,
        bytes: builder.takeBytes(),
      );
    }

    final picked = await FilePicker.pickFile();
    if (picked == null) return null;
    final path = picked.path;
    if (path != null && path.trim().isNotEmpty) {
      return PickedColdRecoveryKitFile(
        fileName: picked.name.isNotEmpty ? picked.name : 'kit',
        filePath: path.trim(),
      );
    }
    final bytes = await _readBoundedByteStream(
      picked.readAsByteStream(),
      maxBytes: _maxKitFileBytes,
      tooLargeMessage: 'Recovery kit file exceeds 1 MiB limit',
    );
    return PickedColdRecoveryKitFile(
      fileName: picked.name.isNotEmpty ? picked.name : 'kit',
      bytes: bytes,
    );
  }

  Future<({List<Uint8List> buffers, List<String> names})?>
  _pickGuardianShareFiles() async {
    final override =
        widget.guardianSharesPickerOverride ??
        ColdRecoveryKitPosturePanel.debugGuardianSharesPickerOverride;
    if (override != null) {
      final list = await override();
      if (list == null || list.isEmpty) return null;
      final buffers = <Uint8List>[];
      final names = <String>[];
      for (var i = 0; i < list.length; i++) {
        buffers.add(Uint8List.fromList(list[i]));
        names.add('guardian-${i + 1}.s3nomi-guardian');
      }
      return (buffers: buffers, names: names);
    }

    if (kIsWeb) {
      final picked = await pickFilesForUploadOnWeb(allowMultiple: true);
      if (picked == null || picked.isEmpty) return null;
      final outBuffers = <Uint8List>[];
      final outNames = <String>[];
      try {
        for (final slice in picked) {
          final len = await slice.getLength();
          if (len > _maxKitFileBytes) {
            throw const S3nomiError(
              code: S3nomiErrorCode.objectTooLargeForBuffer,
              message: 'Guardian share file exceeds 1 MiB limit',
            );
          }
          outBuffers.add(
            await _readBoundedByteStream(
              slice.openRead(),
              maxBytes: _maxKitFileBytes,
              tooLargeMessage: 'Guardian share file exceeds 1 MiB limit',
            ),
          );
          final leaf = slice.relPath.contains('/')
              ? slice.relPath.substring(slice.relPath.lastIndexOf('/') + 1)
              : slice.relPath;
          outNames.add(leaf.isNotEmpty ? leaf : 'guardian');
        }
        return (buffers: outBuffers, names: outNames);
      } catch (_) {
        for (final buf in outBuffers) {
          if (buf.isNotEmpty) buf.fillRange(0, buf.length, 0);
        }
        rethrow;
      }
    }

    final picked = await FilePicker.pickFiles();
    if (picked.isEmpty) return null;
    final outBuffers = <Uint8List>[];
    final outNames = <String>[];
    try {
      for (final f in picked) {
        final name = f.name.isNotEmpty ? f.name : 'guardian';
        final path = f.path;
        if (path != null && path.trim().isNotEmpty) {
          final cleanPath = path.trim();
          try {
            final bytes = await readVerifiedLocalSecretFile(
              path: cleanPath,
              maxBytes: BigInt.from(_maxKitFileBytes),
            );
            outBuffers.add(bytes);
            outNames.add(name);
          } finally {
            SingleFileTransferService.scrubPickedMobileTempFileIfApplicable(
              cleanPath,
            );
            if (AndroidSafBridge.isAndroidPlatform) {
              unawaited(
                AndroidSafBridge.wipeAndClearAndroidPickedFiles(<String?>[
                  cleanPath,
                ]),
              );
            } else if (AppleStorageBridge.isIOSPlatform) {
              unawaited(
                AppleStorageBridge.wipeAndClearIOSPickedFiles(<String?>[
                  cleanPath,
                ]),
              );
            }
          }
        } else {
          outBuffers.add(
            await _readBoundedByteStream(
              f.readAsByteStream(),
              maxBytes: _maxKitFileBytes,
              tooLargeMessage: 'Guardian share file exceeds 1 MiB limit',
            ),
          );
          outNames.add(name);
        }
      }
      return (buffers: outBuffers, names: outNames);
    } catch (_) {
      for (final buf in outBuffers) {
        if (buf.isNotEmpty) buf.fillRange(0, buf.length, 0);
      }
      rethrow;
    }
  }

  Future<void> _handlePickGuardianShares() async {
    if (widget.isBusy) return;
    try {
      final result = await _pickGuardianShareFiles();
      if (result == null || result.buffers.isEmpty) return;
      if (!mounted) {
        for (final buf in result.buffers) {
          if (buf.isNotEmpty) buf.fillRange(0, buf.length, 0);
        }
        return;
      }
      setState(() {
        _scrubPickedGuardianShares();
        _pickedGuardianShares.addAll(result.buffers);
        _pickedGuardianFileNames.addAll(result.names);
      });
    } catch (e, st) {
      if (S3nomiErrorFormatter.isCancelled(e)) return;
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'vault_posture',
        stackTrace: st,
      );
      if (mounted) {
        widget.onLocalError(S3nomiErrorFormatter.format(e, context.l10n));
      }
    }
  }

  Future<void> _handlePickAndImportFile() async {
    if (widget.isBusy) return;
    PickedColdRecoveryKitFile? picked;
    try {
      picked = await _pickKitFile();
      if (picked == null || !mounted) return;
      final path = picked.filePath;
      if (path != null && path.isNotEmpty) {
        await widget.onImportKitPath(path);
      } else {
        final bytes = Uint8List.fromList(picked.bytes ?? const <int>[]);
        try {
          await widget.onImportKitBytes(bytes);
        } finally {
          bytes.fillRange(0, bytes.length, 0);
        }
      }
    } catch (e, st) {
      if (S3nomiErrorFormatter.isCancelled(e)) return;
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'vault_posture',
        stackTrace: st,
      );
      if (mounted) {
        widget.onLocalError(S3nomiErrorFormatter.format(e, context.l10n));
      }
    } finally {
      picked?.scrubSensitiveMemoryAndTempFile();
    }
  }

  Future<void> _handleImportButtonPressed() async {
    if (widget.isBusy) return;
    final pasted = _kitTokenCtrl.text.trim();
    if (pasted.isEmpty) {
      await _handlePickAndImportFile();
      return;
    }
    final bytes = Uint8List.fromList(utf8.encode(pasted));
    try {
      await widget.onImportKitBytes(bytes);
      if (mounted) {
        _kitTokenCtrl.clear();
      }
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  Future<void> _handleUnlockGuardianShares() async {
    if (widget.isBusy) return;
    final shareInputs = <Uint8List>[];
    try {
      for (final buf in _pickedGuardianShares) {
        if (buf.isNotEmpty) {
          shareInputs.add(Uint8List.fromList(buf));
        }
      }
      final rawText = _guardianSharesCtrl.text.trim();
      if (rawText.isNotEmpty) {
        if (rawText.startsWith('{')) {
          shareInputs.add(Uint8List.fromList(utf8.encode(rawText)));
        } else {
          for (final line in rawText.split(RegExp(r'[\r\n]+'))) {
            final trimmed = line.trim();
            if (trimmed.isNotEmpty) {
              shareInputs.add(Uint8List.fromList(utf8.encode(trimmed)));
            }
          }
        }
      }
      await widget.onUnlockWithGuardianShares(shareInputs);
      if (mounted &&
          !widget.session.isDisposed &&
          widget.session.hasVaultKey()) {
        _guardianSharesCtrl.clear();
        setState(_scrubPickedGuardianShares);
      }
    } finally {
      for (final buf in shareInputs) {
        if (buf.isNotEmpty) {
          buf.fillRange(0, buf.length, 0);
        }
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(session: widget.session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final headerColor = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final dividerColor = style.isDark
        ? const Color(0xFF334155)
        : const Color(0xFFCBD5E1);

    Widget buildActionBtn({
      required Key key,
      required String label,
      required IconData materialIcon,
      required IconData cupertinoIcon,
      required IconData fluentIcon,
      required VoidCallback? onPressed,
      bool primary = false,
    }) {
      return buildAdaptivePostureButton(
        context: context,
        style: style,
        useFluent: useFluent,
        buttonKey: key,
        label: label,
        materialIcon: materialIcon,
        cupertinoIcon: cupertinoIcon,
        fluentIcon: fluentIcon,
        onPressed: onPressed,
        primary: primary,
      );
    }

    return SecretScreenProtectionScope(
      enabled: true,
      child: Padding(
        padding: const EdgeInsets.only(top: 10, left: 6, right: 6, bottom: 4),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            buildAdaptivePostureTextField(
              context: context,
              style: style,
              useFluent: useFluent,
              fieldKey: AppKeys.inputColdRecoveryKitToken,
              controller: _kitTokenCtrl,
              enabled: !widget.isBusy,
              minLines: 1,
              maxLines: 3,
              labelText: l10n.importColdRecoveryKitButton,
              hintText: l10n.onboardingTokenInputHint,
              materialIcon: Icons.qr_code_2_outlined,
            ),
            const SizedBox(height: 10),
            Wrap(
              spacing: 10,
              runSpacing: 10,
              children: [
                buildActionBtn(
                  key: AppKeys.btnImportColdRecoveryKit,
                  label: l10n.importColdRecoveryKitButton,
                  materialIcon: Icons.vpn_key_outlined,
                  cupertinoIcon: cupertino.CupertinoIcons.lock_open,
                  fluentIcon: fluent.FluentIcons.permissions,
                  onPressed: widget.isBusy ? null : _handleImportButtonPressed,
                  primary: true,
                ),
                buildActionBtn(
                  key: AppKeys.btnPickColdRecoveryKitFile,
                  label: l10n.pickColdRecoveryKitFileButton,
                  materialIcon: Icons.file_open_outlined,
                  cupertinoIcon: cupertino.CupertinoIcons.doc_text,
                  fluentIcon: fluent.FluentIcons.open_file,
                  onPressed: widget.isBusy ? null : _handlePickAndImportFile,
                ),
              ],
            ),
            const SizedBox(height: 14),
            Container(height: 1, color: dividerColor),
            const SizedBox(height: 12),
            Semantics(
              header: true,
              child: Text(
                l10n.postureGuardianSharesSectionTitle,
                style: TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.w700,
                  color: headerColor,
                  fontFamily: style.fontFamily,
                ),
              ),
            ),
            const SizedBox(height: 8),
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: buildActionBtn(
                key: AppKeys.btnPickColdGuardianShares,
                label: l10n.pickColdGuardianSharesButton,
                materialIcon: Icons.group_outlined,
                cupertinoIcon: cupertino.CupertinoIcons.person_2_fill,
                fluentIcon: fluent.FluentIcons.people,
                onPressed: widget.isBusy ? null : _handlePickGuardianShares,
              ),
            ),
            if (_pickedGuardianFileNames.isNotEmpty) ...[
              const SizedBox(height: 6),
              Text(
                _pickedGuardianFileNames.join(', '),
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: style.mutedTextColor,
                  fontFamily: style.fontFamily,
                ),
              ),
            ],
            const SizedBox(height: 10),
            buildAdaptivePostureTextField(
              context: context,
              style: style,
              useFluent: useFluent,
              fieldKey: AppKeys.inputColdGuardianShares,
              controller: _guardianSharesCtrl,
              enabled: !widget.isBusy,
              minLines: 2,
              maxLines: 4,
              labelText: l10n.coldGuardianSharesInputLabel,
              hintText: l10n.coldGuardianSharesInputHint,
              materialIcon: Icons.shield_outlined,
            ),
            const SizedBox(height: 10),
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: buildActionBtn(
                key: AppKeys.btnUnlockColdGuardianShares,
                label: l10n.unlockWithGuardianSharesButton,
                materialIcon: Icons.verified_user_outlined,
                cupertinoIcon: cupertino.CupertinoIcons.checkmark_shield,
                fluentIcon: fluent.FluentIcons.shield,
                onPressed: widget.isBusy ? null : _handleUnlockGuardianShares,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Display mode for [SealedLocalProfilePosturePanel].
enum SealedLocalProfilePanelMode { full, resealOnly, unlockOnly }

/// Shared feedback banner rendered after wiping `.s3nomi-profile.v3`.
Widget buildSealedProfileWipeFeedbackBanner({
  required BuildContext context,
  required AdaptiveShellStyle style,
  required bool useFluent,
  required String message,
  required bool succeeded,
  VoidCallback? onDismiss,
}) {
  final l10n = context.l10n;
  final fg = succeeded ? style.successForeground : style.errorForeground;
  final bg = succeeded
      ? (style.isDark ? const Color(0xFF0A2917) : const Color(0xFFECFDF5))
      : (style.isDark ? const Color(0xFF3A1212) : const Color(0xFFFEF2F2));
  return Semantics(
    liveRegion: true,
    child: Container(
      key: AppKeys.bannerSealedProfileWipeFeedback,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: fg, width: 1.5),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(
            succeeded
                ? (style.isCupertino
                      ? cupertino.CupertinoIcons.checkmark_circle
                      : (useFluent
                            ? fluent.FluentIcons.check_mark
                            : Icons.check_circle_outline))
                : (style.isCupertino
                      ? cupertino.CupertinoIcons.exclamationmark_circle
                      : (useFluent
                            ? fluent.FluentIcons.error_badge
                            : Icons.error_outline)),
            size: 18,
            color: fg,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              message,
              softWrap: true,
              style: TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w600,
                color: fg,
                fontFamily: style.fontFamily,
              ),
            ),
          ),
          if (onDismiss != null)
            Semantics(
              button: true,
              attributedLabel: AppAccessibility.attributed(
                context,
                l10n.dismissErrorTooltip,
              ),
              child: style.isCupertino
                  ? cupertino.CupertinoButton(
                      key: AppKeys.btnDismissSealedProfileWipeFeedback,
                      minimumSize: const Size(48, 48),
                      padding: EdgeInsets.zero,
                      onPressed: onDismiss,
                      child: Icon(
                        cupertino.CupertinoIcons.xmark,
                        size: 16,
                        color: fg,
                      ),
                    )
                  : (useFluent
                        ? ConstrainedBox(
                            constraints: const BoxConstraints(
                              minWidth: 48,
                              minHeight: 48,
                            ),
                            child: fluent.IconButton(
                              key: AppKeys.btnDismissSealedProfileWipeFeedback,
                              icon: Icon(
                                fluent.FluentIcons.chrome_close,
                                size: 14,
                                color: fg,
                              ),
                              onPressed: onDismiss,
                            ),
                          )
                        : IconButton(
                            key: AppKeys.btnDismissSealedProfileWipeFeedback,
                            constraints: const BoxConstraints(
                              minWidth: 48,
                              minHeight: 48,
                            ),
                            tooltip: l10n.dismissErrorTooltip,
                            icon: Icon(Icons.close, size: 18, color: fg),
                            onPressed: onDismiss,
                          )),
            ),
        ],
      ),
    ),
  );
}

/// Posture 2 panel: `.s3nomi-profile.v3` Local Unlock Passphrase, low-entropy
/// tablet PIN warning, Web opt-in disclosure, and Unlock/Seal/Wipe controls (`33.1`).
class SealedLocalProfilePosturePanel extends StatefulWidget {
  final S3NomiSession session;
  final SealedLocalProfilePanelMode mode;
  final bool showResealControls;
  final bool isBusy;
  final ValueListenable<bool> canSaveSealedProfileListenable;
  final bool allowLowEntropyTabletPin;
  final bool lowEntropyPinWarningActive;
  final bool webSealedProfileConsent;
  final bool hasSavedSealedProfile;
  final String? wipeFeedbackMessage;
  final bool wipeFeedbackSucceeded;
  final VoidCallback? onDismissWipeFeedback;
  final FocusNode? localUnlockPassphraseFocusNode;
  final ValueChanged<bool> onAllowLowEntropyTabletPinChanged;
  final ValueChanged<bool> onWebSealedProfileConsentChanged;
  final Future<void> Function(String localPassphrase) onUnlockSealedProfile;
  final Future<bool> Function(String localPassphrase) onSealAndSaveLocalProfile;
  final Future<void> Function() onWipeSealedLocalProfile;

  const SealedLocalProfilePosturePanel({
    super.key,
    required this.session,
    this.mode = SealedLocalProfilePanelMode.full,
    this.showResealControls = true,
    required this.isBusy,
    required this.canSaveSealedProfileListenable,
    required this.allowLowEntropyTabletPin,
    required this.lowEntropyPinWarningActive,
    required this.webSealedProfileConsent,
    required this.hasSavedSealedProfile,
    this.wipeFeedbackMessage,
    this.wipeFeedbackSucceeded = false,
    this.onDismissWipeFeedback,
    this.localUnlockPassphraseFocusNode,
    required this.onAllowLowEntropyTabletPinChanged,
    required this.onWebSealedProfileConsentChanged,
    required this.onUnlockSealedProfile,
    required this.onSealAndSaveLocalProfile,
    required this.onWipeSealedLocalProfile,
  });

  @override
  State<SealedLocalProfilePosturePanel> createState() =>
      _SealedLocalProfilePosturePanelState();
}

class _SealedLocalProfilePosturePanelState
    extends State<SealedLocalProfilePosturePanel> {
  final TextEditingController _localPassCtrl = TextEditingController();
  final ValueNotifier<bool> _hasPassText = ValueNotifier<bool>(false);
  bool _showLocalPass = false;

  @override
  void initState() {
    super.initState();
    _localPassCtrl.addListener(_onLocalPassChanged);
  }

  void _onLocalPassChanged() {
    final hasNonEmpty = _localPassCtrl.text.trim().isNotEmpty;
    if (_hasPassText.value != hasNonEmpty) {
      _hasPassText.value = hasNonEmpty;
    }
  }

  @override
  void dispose() {
    _localPassCtrl.removeListener(_onLocalPassChanged);
    _localPassCtrl.dispose();
    _hasPassText.dispose();
    super.dispose();
  }

  Future<void> _handleUnlock() async {
    if (widget.isBusy) return;
    // Preserve non-empty passphrase verbatim (never trim intentional outer spaces!).
    final raw = _localPassCtrl.text;
    await widget.onUnlockSealedProfile(raw);
    if (mounted && !widget.session.isDisposed && widget.session.hasVaultKey()) {
      _localPassCtrl.clear();
    }
  }

  Future<void> _handleSave() async {
    if (widget.isBusy) return;
    final raw = _localPassCtrl.text;
    final saved = await widget.onSealAndSaveLocalProfile(raw);
    if (saved && mounted) {
      _localPassCtrl.clear();
    }
  }

  Future<void> _confirmAndWipeLocalProfile() async {
    if (widget.isBusy || !mounted) return;
    final style = context.adaptiveStyleFor(session: widget.session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final isDark = style.isDark;
    final titleFg = isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0F172A);
    final bodyFg = isDark ? const Color(0xFFE2E8F0) : const Color(0xFF1E293B);
    final destructiveBg = isDark
        ? const Color(0xFF7F1D1D)
        : const Color(0xFF991B1B);
    final destructiveFg = Colors.white;
    final l10n = context.l10n;

    bool? confirmed;
    if (style.isCupertino) {
      confirmed = await cupertino.showCupertinoDialog<bool>(
        context: context,
        builder: (dialogCtx) => cupertino.CupertinoTheme(
          data: cupertino.CupertinoThemeData(
            brightness: isDark ? Brightness.dark : Brightness.light,
          ),
          child: cupertino.CupertinoAlertDialog(
            key: AppKeys.dialogConfirmWipeSealedLocalProfile,
            title: Text(
              l10n.wipeSealedProfileDialogTitle,
              style: TextStyle(fontFamily: style.fontFamily),
            ),
            content: Padding(
              padding: const EdgeInsets.only(top: 8),
              child: SingleChildScrollView(
                child: Text(
                  l10n.wipeSealedProfileDialogBody,
                  softWrap: true,
                  style: TextStyle(fontFamily: style.fontFamily),
                ),
              ),
            ),
            actions: [
              ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: cupertino.CupertinoDialogAction(
                  key: AppKeys.btnCancelWipeSealedLocalProfile,
                  isDefaultAction: true,
                  textStyle: TextStyle(
                    color: isDark
                        ? const Color(0xFFBAE6FD)
                        : const Color(0xFF0C4A6E),
                    fontWeight: FontWeight.w600,
                    fontFamily: style.fontFamily,
                  ),
                  onPressed: () => Navigator.of(dialogCtx).pop(false),
                  child: Text(l10n.wipeSealedProfileCancelButton),
                ),
              ),
              ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: cupertino.CupertinoDialogAction(
                  key: AppKeys.btnConfirmWipeSealedLocalProfile,
                  isDestructiveAction: true,
                  textStyle: TextStyle(
                    color: isDark
                        ? const Color(0xFFFECACA)
                        : const Color(0xFF7F1D1D),
                    fontWeight: FontWeight.w700,
                    fontFamily: style.fontFamily,
                  ),
                  onPressed: () => Navigator.of(dialogCtx).pop(true),
                  child: Text(l10n.wipeSealedProfileConfirmButton),
                ),
              ),
            ],
          ),
        ),
      );
    } else if (useFluent) {
      confirmed = await fluent.showDialog<bool>(
        context: context,
        builder: (dialogCtx) => fluent.ContentDialog(
          key: AppKeys.dialogConfirmWipeSealedLocalProfile,
          constraints: const BoxConstraints(maxWidth: 420, maxHeight: 760),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(
                  l10n.wipeSealedProfileDialogTitle,
                  softWrap: true,
                  style: TextStyle(
                    fontSize: 18,
                    color: titleFg,
                    fontWeight: FontWeight.w700,
                    fontFamily: style.fontFamily,
                  ),
                ),
                const SizedBox(height: 12),
                Text(
                  l10n.wipeSealedProfileDialogBody,
                  softWrap: true,
                  style: TextStyle(color: bodyFg, fontFamily: style.fontFamily),
                ),
                const SizedBox(height: 16),
                Wrap(
                  alignment: WrapAlignment.end,
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 48,
                        minHeight: 48,
                      ),
                      child: fluent.Button(
                        key: AppKeys.btnCancelWipeSealedLocalProfile,
                        onPressed: () => Navigator.of(dialogCtx).pop(false),
                        child: Text(
                          l10n.wipeSealedProfileCancelButton,
                          softWrap: true,
                        ),
                      ),
                    ),
                    ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 48,
                        minHeight: 48,
                      ),
                      child: fluent.FilledButton(
                        key: AppKeys.btnConfirmWipeSealedLocalProfile,
                        style: fluent.ButtonStyle(
                          backgroundColor: fluent.WidgetStatePropertyAll(
                            destructiveBg,
                          ),
                          foregroundColor: fluent.WidgetStatePropertyAll(
                            destructiveFg,
                          ),
                        ),
                        onPressed: () => Navigator.of(dialogCtx).pop(true),
                        child: Text(
                          l10n.wipeSealedProfileConfirmButton,
                          softWrap: true,
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      );
    } else {
      confirmed = await showDialog<bool>(
        context: context,
        builder: (dialogCtx) => AlertDialog(
          key: AppKeys.dialogConfirmWipeSealedLocalProfile,
          scrollable: true,
          actionsOverflowButtonSpacing: 8,
          title: Text(
            l10n.wipeSealedProfileDialogTitle,
            softWrap: true,
            style: TextStyle(color: titleFg, fontWeight: FontWeight.w700),
          ),
          content: Text(
            l10n.wipeSealedProfileDialogBody,
            softWrap: true,
            style: TextStyle(color: bodyFg),
          ),
          actions: [
            TextButton(
              key: AppKeys.btnCancelWipeSealedLocalProfile,
              style: TextButton.styleFrom(minimumSize: const Size(48, 48)),
              onPressed: () => Navigator.of(dialogCtx).pop(false),
              child: Text(l10n.wipeSealedProfileCancelButton),
            ),
            FilledButton(
              key: AppKeys.btnConfirmWipeSealedLocalProfile,
              style: FilledButton.styleFrom(
                minimumSize: const Size(48, 48),
                backgroundColor: destructiveBg,
                foregroundColor: destructiveFg,
              ),
              onPressed: () => Navigator.of(dialogCtx).pop(true),
              child: Text(l10n.wipeSealedProfileConfirmButton),
            ),
          ],
        ),
      );
    }

    if (confirmed == true && mounted) {
      await widget.onWipeSealedLocalProfile();
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(session: widget.session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final isWebEnv = AppPersistenceService.instance.isWebEnvironment;
    final warnFg = style.warningForeground;
    final warnBg = style.isDark
        ? const Color(0xFF2B210B)
        : const Color(0xFFFFFBEB);
    final warnBorder = style.isDark
        ? const Color(0xFFFBBF24)
        : const Color(0xFFB45309);
    final warnIcon = style.isCupertino
        ? cupertino.CupertinoIcons.exclamationmark_triangle
        : (useFluent
              ? fluent.FluentIcons.warning
              : Icons.warning_amber_rounded);
    final shieldIcon = style.isCupertino
        ? cupertino.CupertinoIcons.shield
        : (useFluent ? fluent.FluentIcons.shield : Icons.security_outlined);
    final showResealControls =
        widget.mode != SealedLocalProfilePanelMode.resealOnly ||
        widget.showResealControls;
    final showWipeButton =
        widget.mode != SealedLocalProfilePanelMode.unlockOnly;

    return SecretScreenProtectionScope(
      enabled: showResealControls && _showLocalPass,
      child: Padding(
        padding: const EdgeInsets.only(top: 10, left: 6, right: 6, bottom: 4),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (showResealControls) ...[
              buildAdaptivePostureTextField(
                context: context,
                style: style,
                useFluent: useFluent,
                fieldKey: AppKeys.inputLocalUnlockPassphrase,
                controller: _localPassCtrl,
                focusNode: widget.localUnlockPassphraseFocusNode,
                enabled: !widget.isBusy,
                obscureText: !_showLocalPass,
                labelText: l10n.localUnlockPassphraseLabel,
                hintText: l10n.localUnlockPassphraseHint,
                materialIcon: Icons.password_outlined,
                toggleKey: AppKeys.btnToggleLocalUnlockPassphraseVisibility,
                onToggleVisibility: () =>
                    setState(() => _showLocalPass = !_showLocalPass),
                toggleTooltip: _showLocalPass
                    ? l10n.hidePassphraseTooltip
                    : l10n.showPassphraseTooltip,
              ),
              const SizedBox(height: 8),
              buildAdaptivePostureSwitchRow(
                context: context,
                style: style,
                useFluent: useFluent,
                switchKey: AppKeys.switchAllowLowEntropyTabletPin,
                title: l10n.allowLowEntropyTabletPinSwitchLabel,
                value: widget.allowLowEntropyTabletPin,
                onChanged: widget.isBusy
                    ? null
                    : widget.onAllowLowEntropyTabletPinChanged,
              ),
              if (widget.allowLowEntropyTabletPin ||
                  widget.lowEntropyPinWarningActive) ...[
                const SizedBox(height: 6),
                Semantics(
                  liveRegion: true,
                  child: Container(
                    key: AppKeys.bannerLowEntropyTabletPinWarning,
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: warnBg,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: warnBorder),
                    ),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Icon(warnIcon, color: warnFg, size: 18),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            l10n.lowEntropyTabletPinWarning,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w600,
                              color: warnFg,
                              fontFamily: style.fontFamily,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ],
              if (isWebEnv &&
                  widget.mode != SealedLocalProfilePanelMode.unlockOnly) ...[
                const SizedBox(height: 8),
                Container(
                  key: AppKeys.bannerWebSealedProfileDisclosure,
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: warnBg,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: warnBorder),
                  ),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(shieldIcon, color: warnFg, size: 18),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          l10n.webSealedProfileOptInDisclosure,
                          style: TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w600,
                            color: warnFg,
                            fontFamily: style.fontFamily,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 6),
                buildAdaptivePostureSwitchRow(
                  context: context,
                  style: style,
                  useFluent: useFluent,
                  switchKey: AppKeys.switchWebSealedProfileOptIn,
                  title: l10n.webSealedProfileOptInSwitchLabel,
                  value: widget.webSealedProfileConsent,
                  onChanged: widget.isBusy
                      ? null
                      : widget.onWebSealedProfileConsentChanged,
                ),
              ],
              const SizedBox(height: 10),
            ],
            ListenableBuilder(
              listenable: Listenable.merge(<Listenable>[
                _hasPassText,
                widget.canSaveSealedProfileListenable,
              ]),
              builder: (context, _) {
                final hasPass = _hasPassText.value;
                final canSave =
                    !widget.isBusy &&
                    hasPass &&
                    widget.canSaveSealedProfileListenable.value;
                final canUnlock = !widget.isBusy && hasPass;
                final showUnlock =
                    widget.mode != SealedLocalProfilePanelMode.resealOnly;
                final showSave =
                    showResealControls &&
                    widget.mode != SealedLocalProfilePanelMode.unlockOnly;
                return Wrap(
                  spacing: 10,
                  runSpacing: 10,
                  children: [
                    if (showUnlock)
                      buildAdaptivePostureButton(
                        context: context,
                        style: style,
                        useFluent: useFluent,
                        buttonKey: AppKeys.btnUnlockSealedLocalProfile,
                        label: l10n.unlockSealedLocalProfileButton,
                        materialIcon: Icons.lock_open_outlined,
                        cupertinoIcon: cupertino.CupertinoIcons.lock_open,
                        fluentIcon: fluent.FluentIcons.unlock,
                        onPressed: canUnlock ? _handleUnlock : null,
                        primary: true,
                      ),
                    if (showSave)
                      buildAdaptivePostureButton(
                        context: context,
                        style: style,
                        useFluent: useFluent,
                        buttonKey: AppKeys.btnSaveSealedLocalProfile,
                        label: l10n.saveSealedLocalProfileButton,
                        materialIcon: Icons.save_outlined,
                        cupertinoIcon: cupertino.CupertinoIcons.tray_arrow_down,
                        fluentIcon: fluent.FluentIcons.save,
                        onPressed: canSave ? _handleSave : null,
                        primary: !showUnlock,
                      ),
                    if (showWipeButton)
                      buildAdaptivePostureButton(
                        context: context,
                        style: style,
                        useFluent: useFluent,
                        buttonKey: AppKeys.btnDeleteSealedLocalProfile,
                        label: l10n.deleteSealedLocalProfileButton,
                        materialIcon: Icons.delete_outline,
                        cupertinoIcon: cupertino.CupertinoIcons.trash,
                        fluentIcon: fluent.FluentIcons.delete,
                        onPressed: widget.isBusy
                            ? null
                            : () => unawaited(_confirmAndWipeLocalProfile()),
                        destructive: true,
                      ),
                  ],
                );
              },
            ),
            if (widget.wipeFeedbackMessage != null) ...[
              const SizedBox(height: 10),
              buildSealedProfileWipeFeedbackBanner(
                context: context,
                style: style,
                useFluent: useFluent,
                message: widget.wipeFeedbackMessage!,
                succeeded: widget.wipeFeedbackSucceeded,
                onDismiss: widget.onDismissWipeFeedback,
              ),
            ],
          ],
        ),
      ),
    );
  }
}

/// Mandatory blocking gate card surfaced whenever `"m": "conn"` minted a fresh
/// 256-bit vault key that has not yet been exported and confirmed offline (`33.1`).
class SaveCompleteRecoveryKitGateCard extends StatefulWidget {
  @visibleForTesting
  static Future<String?> Function(String suggestedName)?
  debugSaveCompleteKitPathOverride;

  @visibleForTesting
  static bool? debugNonPersistentAclVolumeOverride;

  final S3NomiSession session;
  final bool isBusy;
  final Future<String?> Function(String suggestedName)? savePathOverride;
  final Future<void> Function() onConfirmAndUnlock;

  const SaveCompleteRecoveryKitGateCard({
    super.key,
    required this.session,
    required this.isBusy,
    this.savePathOverride,
    required this.onConfirmAndUnlock,
  });

  @override
  State<SaveCompleteRecoveryKitGateCard> createState() =>
      _SaveCompleteRecoveryKitGateCardState();
}

class _SaveCompleteRecoveryKitGateCardState
    extends State<SaveCompleteRecoveryKitGateCard> {
  bool _confirmedSaved = false;
  bool _isExporting = false;
  String? _gateFeedback;
  bool _gateFeedbackIsError = false;
  bool _nonPersistentAclWarning = false;

  bool _resolveNonPersistentAclWarning() {
    final forced =
        SaveCompleteRecoveryKitGateCard.debugNonPersistentAclVolumeOverride;
    if (forced != null) return forced;
    if (widget.session.isDisposed) return false;
    return widget.session.lastPrivateSaveNonPersistentAclVolume();
  }

  Future<String?> _fallbackSaveCompleteRecoveryKitToDownloads({
    required String suggestedName,
  }) async {
    if (widget.session.isDisposed) return null;
    final dlDir = widget.session.getDownloadsDir().trim().replaceFirst(
      RegExp(r'[/\\]+$'),
      '',
    );
    if (dlDir.isEmpty) return null;
    return await widget.session.saveCompleteRecoveryKitToPath(
      targetPath: '$dlDir/$suggestedName',
      overwrite: true,
    );
  }

  Future<void> _downloadCompleteKit() async {
    if (_isExporting || widget.isBusy || widget.session.isDisposed) return;
    final l10n = context.l10n;
    setState(() {
      _isExporting = true;
      _gateFeedback = null;
      _gateFeedbackIsError = false;
      _nonPersistentAclWarning = false;
    });
    try {
      final rawBucket = widget.session.currentBucket().trim();
      final prefix = rawBucket.isEmpty ? 's3nomi-vault' : rawBucket;
      final suggestedName = s3SanitizeBridgeFilename(
        '$prefix.complete.s3nomi-kit',
      );
      final override =
          widget.savePathOverride ??
          SaveCompleteRecoveryKitGateCard.debugSaveCompleteKitPathOverride;
      if (override != null) {
        final targetPath = await override(suggestedName);
        if (targetPath != null && targetPath.trim().isNotEmpty) {
          final savedPath = await widget.session.saveCompleteRecoveryKitToPath(
            targetPath: targetPath.trim(),
            overwrite: true,
          );
          final warnNonAcl = _resolveNonPersistentAclWarning();
          if (mounted) {
            setState(() {
              _gateFeedback = savedPath;
              _gateFeedbackIsError = false;
              _nonPersistentAclWarning = warnNonAcl;
            });
          }
        }
        return;
      }

      if (kIsWeb) {
        final bundle = widget.session.exportCompleteRecoveryKitBundle();
        final bytes = Uint8List.fromList(utf8.encode(bundle.kitJson));
        try {
          final savedLabel = await saveBytesInteractiveOnWeb(
            suggestedFileName: suggestedName,
            bytes: bytes,
          );
          if (mounted && savedLabel != null) {
            setState(() {
              _gateFeedback = savedLabel;
              _gateFeedbackIsError = false;
            });
          }
        } finally {
          bytes.fillRange(0, bytes.length, 0);
        }
        return;
      }

      if (defaultTargetPlatform == TargetPlatform.android ||
          defaultTargetPlatform == TargetPlatform.iOS) {
        final bundle = widget.session.exportCompleteRecoveryKitBundle();
        final bytes = Uint8List.fromList(utf8.encode(bundle.kitJson));
        var warnNonAcl = false;
        try {
          String? savedTarget;
          if (defaultTargetPlatform == TargetPlatform.iOS) {
            try {
              savedTarget = await AppleStorageBridge.exportBytesOnIOS(
                suggestedFileName: suggestedName,
                bytes: bytes,
              );
            } on MissingPluginException {
              savedTarget = await _fallbackSaveCompleteRecoveryKitToDownloads(
                suggestedName: suggestedName,
              );
              warnNonAcl =
                  savedTarget != null &&
                  savedTarget.trim().isNotEmpty &&
                  _resolveNonPersistentAclWarning();
            }
          } else {
            try {
              savedTarget = await AndroidSafBridge.saveBytesViaSafDocument(
                suggestedFileName: suggestedName,
                bytes: bytes,
              );
            } on MissingPluginException {
              savedTarget = await _fallbackSaveCompleteRecoveryKitToDownloads(
                suggestedName: suggestedName,
              );
              warnNonAcl =
                  savedTarget != null &&
                  savedTarget.trim().isNotEmpty &&
                  _resolveNonPersistentAclWarning();
            }
          }
          final trimmed = savedTarget?.trim() ?? '';
          if (trimmed.isNotEmpty && mounted) {
            setState(() {
              _gateFeedback = trimmed;
              _gateFeedbackIsError = false;
              _nonPersistentAclWarning = warnNonAcl;
            });
          }
        } finally {
          if (bytes.isNotEmpty) {
            bytes.fillRange(0, bytes.length, 0);
          }
        }
        return;
      }

      final selectedDir = await FilePicker.getDirectoryPath(
        dialogTitle: l10n.downloadCompleteRecoveryKitButton,
      );
      if (selectedDir != null && selectedDir.trim().isNotEmpty) {
        final cleanDir = selectedDir.trim().replaceFirst(
          RegExp(r'[/\\]+$'),
          '',
        );
        final sep = cleanDir.isEmpty ? '' : '/';
        final savedPath = await widget.session.saveCompleteRecoveryKitToPath(
          targetPath: '$cleanDir$sep$suggestedName',
          overwrite: true,
        );
        final warnNonAcl = _resolveNonPersistentAclWarning();
        if (mounted) {
          setState(() {
            _gateFeedback = savedPath;
            _gateFeedbackIsError = false;
            _nonPersistentAclWarning = warnNonAcl;
          });
        }
      }
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'recovery_kit_export',
        stackTrace: st,
      );
      if (mounted) {
        setState(() {
          _gateFeedback = S3nomiErrorFormatter.format(e, context.l10n);
          _gateFeedbackIsError = true;
        });
      }
    } finally {
      if (mounted) {
        setState(() => _isExporting = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final style = context.adaptiveStyleFor(session: widget.session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final warnFg = style.warningForeground;
    final warnBg = style.isDark
        ? const Color(0xFF2B210B)
        : const Color(0xFFFFFBEB);
    final warnBorder = style.isDark
        ? const Color(0xFFFBBF24)
        : const Color(0xFFB45309);
    final shieldIcon = style.isCupertino
        ? cupertino.CupertinoIcons.shield
        : (useFluent ? fluent.FluentIcons.shield : Icons.shield_outlined);

    Widget buildConfirmCheckbox() {
      if (!style.isCupertino && !useFluent) {
        return CheckboxListTile(
          key: AppKeys.checkboxConfirmRecoveryKitSaved,
          contentPadding: EdgeInsets.zero,
          controlAffinity: ListTileControlAffinity.leading,
          title: Text(
            l10n.confirmRecoveryKitSavedCheckbox,
            style: TextStyle(
              fontSize: 13,
              fontWeight: FontWeight.w600,
              color: warnFg,
            ),
          ),
          value: _confirmedSaved,
          onChanged: widget.isBusy
              ? null
              : (checked) => setState(() => _confirmedSaved = checked ?? false),
        );
      }

      final checkboxWidget = style.isCupertino
          ? cupertino.CupertinoCheckbox(
              value: _confirmedSaved,
              activeColor: style.isDark
                  ? const Color(0xFF7DD3FC)
                  : const Color(0xFF0C4A6E),
              checkColor: style.isDark ? const Color(0xFF082F49) : Colors.white,
              onChanged: widget.isBusy
                  ? null
                  : (checked) =>
                        setState(() => _confirmedSaved = checked ?? false),
            )
          : fluent.Checkbox(
              checked: _confirmedSaved,
              onChanged: widget.isBusy
                  ? null
                  : (checked) =>
                        setState(() => _confirmedSaved = checked ?? false),
            );

      return Semantics(
        checked: _confirmedSaved,
        enabled: !widget.isBusy,
        attributedLabel: AppAccessibility.attributed(
          context,
          l10n.confirmRecoveryKitSavedCheckbox,
        ),
        child: GestureDetector(
          key: AppKeys.checkboxConfirmRecoveryKitSaved,
          behavior: HitTestBehavior.opaque,
          onTap: widget.isBusy
              ? null
              : () => setState(() => _confirmedSaved = !_confirmedSaved),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 48),
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 4),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: [
                  ConstrainedBox(
                    constraints: const BoxConstraints(
                      minWidth: 48,
                      minHeight: 48,
                    ),
                    child: Center(
                      child: ExcludeSemantics(child: checkboxWidget),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l10n.confirmRecoveryKitSavedCheckbox,
                      style: TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w600,
                        color: warnFg,
                        fontFamily: style.fontFamily,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      );
    }

    return SecretScreenProtectionScope(
      enabled: true,
      child: buildAdaptivePostureCard(
        context: context,
        style: style,
        useFluent: useFluent,
        cardKey: AppKeys.cardSaveCompleteRecoveryKitGate,
        padding: const EdgeInsets.all(16.0),
        backgroundColor: warnBg,
        borderColor: warnBorder,
        borderWidth: 1.5,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(shieldIcon, color: warnFg, size: 22),
                const SizedBox(width: 10),
                Expanded(
                  child: Semantics(
                    header: true,
                    liveRegion: true,
                    child: Text(
                      l10n.saveCompleteRecoveryKitGateTitle,
                      style: theme.textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.bold,
                        color: warnFg,
                        fontFamily: style.fontFamily,
                      ),
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              l10n.saveCompleteRecoveryKitGateBody,
              style: TextStyle(
                fontSize: 13,
                color: warnFg,
                fontFamily: style.fontFamily,
              ),
            ),
            const SizedBox(height: 10),
            Container(
              key: AppKeys.bannerRecoveryKitPlaintextNotice,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: style.isDark
                    ? const Color(0xFF1E293B)
                    : const Color(0xFFFFFFFF),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: warnBorder),
              ),
              child: Text(
                l10n.recoveryKitPlaintextKeyNotice,
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: warnFg,
                  fontFamily: style.fontFamily,
                ),
              ),
            ),
            const SizedBox(height: 14),
            Wrap(
              spacing: 10,
              runSpacing: 10,
              children: [
                buildAdaptivePostureButton(
                  context: context,
                  style: style,
                  useFluent: useFluent,
                  buttonKey: AppKeys.btnDownloadCompleteRecoveryKit,
                  label: l10n.downloadCompleteRecoveryKitButton,
                  materialIcon: Icons.download_outlined,
                  cupertinoIcon: cupertino.CupertinoIcons.cloud_download,
                  fluentIcon: fluent.FluentIcons.download,
                  onPressed: (_isExporting || widget.isBusy)
                      ? null
                      : _downloadCompleteKit,
                  primary: true,
                ),
              ],
            ),
            if (_gateFeedback != null) ...[
              const SizedBox(height: 10),
              Text(
                _gateFeedback!,
                style: TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w600,
                  fontFamily: style.fontFamily,
                  color: _gateFeedbackIsError
                      ? style.errorForeground
                      : style.successForeground,
                ),
              ),
            ],
            if (_nonPersistentAclWarning) ...[
              const SizedBox(height: 10),
              Semantics(
                liveRegion: true,
                child: Container(
                  key: AppKeys.bannerNonPersistentAclWarning,
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: warnBg,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: warnBorder),
                  ),
                  child: Text(
                    l10n.nonPersistentAclVolumeWarning,
                    softWrap: true,
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w600,
                      fontFamily: style.fontFamily,
                      color: warnFg,
                    ),
                  ),
                ),
              ),
            ],
            const SizedBox(height: 12),
            buildConfirmCheckbox(),
            const SizedBox(height: 10),
            buildAdaptivePostureButton(
              context: context,
              style: style,
              useFluent: useFluent,
              buttonKey: AppKeys.btnConfirmAndUnlockUploads,
              label: l10n.confirmAndUnlockUploadsButton,
              materialIcon: Icons.verified_user_outlined,
              cupertinoIcon: cupertino.CupertinoIcons.checkmark_shield,
              fluentIcon: fluent.FluentIcons.shield,
              onPressed: (_confirmedSaved && !widget.isBusy)
                  ? () => unawaited(widget.onConfirmAndUnlock())
                  : null,
              primary: true,
              fullWidth: true,
            ),
          ],
        ),
      ),
    );
  }
}
