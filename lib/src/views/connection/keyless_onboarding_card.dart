import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:file_picker/file_picker.dart';
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart' show Clipboard, ClipboardData;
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
import '../../utils/qr_camera_bridge.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/secret_screen_protection.dart';
import '../../utils/web_runtime_config.dart';
import '../../widgets/adaptive/adaptive_context.dart';
import 'vault_posture_panels.dart';

/// Active tab inside [KeylessOnboardingCard] (`33.2`).
enum KeylessOnboardingOption { scanQr, importKit, pairCode }

/// Deterministic 3-word Visual Vault & Binary Build Fingerprint badge (`33.2.2`).
class VisualVaultFingerprintBadge extends StatelessWidget {
  final String words;
  final AdaptiveShellStyle style;

  const VisualVaultFingerprintBadge({
    super.key,
    required this.words,
    required this.style,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final label = l10n.visualVaultFingerprintLabel(words);
    const tokenMarker = '__S3NOMI_FP_TOKEN__';
    final template = l10n.visualVaultFingerprintLabel(tokenMarker);
    final markerIdx = template.indexOf(tokenMarker);
    final prefix = markerIdx >= 0 ? template.substring(0, markerIdx) : template;
    final suffix = markerIdx >= 0
        ? template.substring(markerIdx + tokenMarker.length)
        : '';
    final isDark = style.isDark;
    final bg = isDark ? const Color(0xFF0B192C) : const Color(0xFFF0F9FF);
    final fg = isDark ? const Color(0xFFBAE6FD) : const Color(0xFF0C4A6E);
    final border = isDark ? const Color(0xFF38BDF8) : const Color(0xFF0369A1);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final iconData = style.isCupertino
        ? cupertino.CupertinoIcons.checkmark_shield
        : (useFluent
              ? fluent.FluentIcons.fingerprint
              : Icons.fingerprint_outlined);
    final labelStyle = TextStyle(
      fontFamily: style.fontFamily,
      color: fg,
      fontWeight: FontWeight.bold,
      fontSize: 12.5,
    );
    final tokenStyle = TextStyle(
      fontFamily: style.monoFontFamily,
      color: fg,
      fontWeight: FontWeight.bold,
      fontSize: 12.5,
    );

    return Semantics(
      container: true,
      attributedLabel: AppAccessibility.attributed(context, label),
      child: Container(
        key: AppKeys.badgeVisualVaultFingerprint,
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: border, width: 1.5),
        ),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.center,
          children: [
            Icon(iconData, size: 20, color: fg),
            const SizedBox(width: 10),
            Expanded(
              child: Text.rich(
                TextSpan(
                  style: labelStyle,
                  children: [
                    if (prefix.isNotEmpty) TextSpan(text: prefix),
                    if (markerIdx >= 0)
                      WidgetSpan(
                        alignment: PlaceholderAlignment.baseline,
                        baseline: TextBaseline.alphabetic,
                        child: Directionality(
                          textDirection: TextDirection.ltr,
                          child: Text(words, softWrap: true, style: tokenStyle),
                        ),
                      ),
                    if (suffix.isNotEmpty) TextSpan(text: suffix),
                  ],
                ),
                softWrap: true,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Adaptive Tri-Shell selector for [ObjectPathEncryptionMode] (`EncryptedSiv` vs `Cleartext`) (`33.2.3`).
class ObjectPathEncryptionModeSelector extends StatelessWidget {
  final Key selectorKey;
  final Key sivOptionKey;
  final Key cleartextOptionKey;
  final ObjectPathEncryptionMode selectedMode;
  final bool isEnabled;
  final ValueChanged<ObjectPathEncryptionMode>? onChanged;

  const ObjectPathEncryptionModeSelector({
    super.key,
    required this.selectorKey,
    required this.sivOptionKey,
    required this.cleartextOptionKey,
    required this.selectedMode,
    this.isEnabled = true,
    required this.onChanged,
  });

  Widget _buildOption({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required Key optionKey,
    required ObjectPathEncryptionMode mode,
    required String title,
    required String subtitle,
  }) {
    final isDark = style.isDark;
    final selected = selectedMode == mode;
    final isCleartext = mode == ObjectPathEncryptionMode.cleartext;
    final bg = selected
        ? (isCleartext
              ? (isDark ? const Color(0xFF271A06) : const Color(0xFFFFFBEB))
              : (isDark ? const Color(0xFF0B192C) : const Color(0xFFE0F2FE)))
        : (isDark ? const Color(0xFF0F172A) : const Color(0xFFFFFFFF));
    final fg = selected
        ? (isCleartext
              ? style.warningForeground
              : (isDark ? const Color(0xFFBAE6FD) : const Color(0xFF0C4A6E)))
        : (isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0F172A));
    final subFg = selected ? fg : style.mutedTextColor;
    final borderColor = selected
        ? (isCleartext
              ? (isDark ? const Color(0xFFFBBF24) : const Color(0xFFB45309))
              : (isDark ? const Color(0xFF38BDF8) : const Color(0xFF0369A1)))
        : Theme.of(context).colorScheme.outlineVariant;
    final onTap = (isEnabled && onChanged != null)
        ? () => onChanged!(mode)
        : null;

    final rowContent = Padding(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 2),
            child: Icon(
              style.isCupertino
                  ? (selected
                        ? cupertino.CupertinoIcons.check_mark_circled_solid
                        : cupertino.CupertinoIcons.circle)
                  : (useFluent
                        ? (selected
                              ? fluent.FluentIcons.radio_btn_on
                              : fluent.FluentIcons.radio_btn_off)
                        : (selected
                              ? Icons.radio_button_checked
                              : Icons.radio_button_unchecked)),
              size: useFluent ? 18 : 20,
              color: fg,
            ),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  title,
                  softWrap: true,
                  style: TextStyle(
                    fontFamily: style.fontFamily,
                    color: fg,
                    fontWeight: FontWeight.bold,
                    fontSize: 13.5,
                  ),
                ),
                const SizedBox(height: 3),
                Text(
                  subtitle,
                  softWrap: true,
                  style: TextStyle(
                    fontFamily: style.fontFamily,
                    color: subFg,
                    fontSize: 12,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );

    final Widget interactiveControl;
    if (style.isCupertino) {
      interactiveControl = Container(
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: borderColor, width: selected ? 1.5 : 1.0),
        ),
        child: cupertino.CupertinoButton(
          key: optionKey,
          minimumSize: const Size(48, 48),
          padding: EdgeInsets.zero,
          color: Colors.transparent,
          borderRadius: BorderRadius.circular(10),
          onPressed: onTap,
          child: rowContent,
        ),
      );
    } else if (useFluent) {
      interactiveControl = ConstrainedBox(
        constraints: const BoxConstraints(
          minWidth: double.infinity,
          minHeight: 48,
        ),
        child: fluent.Button(
          key: optionKey,
          style: fluent.ButtonStyle(
            backgroundColor: fluent.WidgetStateProperty.all(bg),
            foregroundColor: fluent.WidgetStateProperty.all(fg),
            padding: fluent.WidgetStateProperty.all(EdgeInsets.zero),
            shape: fluent.WidgetStateProperty.all(
              RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(6),
                side: BorderSide(
                  color: borderColor,
                  width: selected ? 1.5 : 1.0,
                ),
              ),
            ),
          ),
          onPressed: onTap,
          child: rowContent,
        ),
      );
    } else {
      interactiveControl = Material(
        color: bg,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(10),
          side: BorderSide(color: borderColor, width: selected ? 1.5 : 1.0),
        ),
        child: InkWell(
          key: optionKey,
          borderRadius: BorderRadius.circular(10),
          onTap: onTap,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 48),
            child: rowContent,
          ),
        ),
      );
    }

    return Semantics(
      button: true,
      selected: selected,
      enabled: onTap != null,
      inMutuallyExclusiveGroup: true,
      attributedLabel: AppAccessibility.attributed(
        context,
        '$title. $subtitle',
      ),
      child: interactiveControl,
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final style = AdaptiveShellStyle.of(context);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Semantics(
          header: true,
          child: Text(
            l10n.objectPathEncryptionModeTitle,
            style: theme.textTheme.titleSmall?.copyWith(
              fontWeight: FontWeight.bold,
              fontFamily: style.fontFamily,
            ),
          ),
        ),
        const SizedBox(height: 8),
        Column(
          key: selectorKey,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            _buildOption(
              context: context,
              style: style,
              useFluent: useFluent,
              optionKey: sivOptionKey,
              mode: ObjectPathEncryptionMode.encryptedSiv,
              title: l10n.objectPathModeEncryptedSivLabel,
              subtitle: l10n.objectPathModeEncryptedSivSubtitle,
            ),
            const SizedBox(height: 8),
            _buildOption(
              context: context,
              style: style,
              useFluent: useFluent,
              optionKey: cleartextOptionKey,
              mode: ObjectPathEncryptionMode.cleartext,
              title: l10n.objectPathModeCleartextLabel,
              subtitle: l10n.objectPathModeCleartextSubtitle,
            ),
          ],
        ),
      ],
    );
  }
}

/// One-tap prompt surfaced when `"m": "rotate"` updates S3 credentials while
/// Posture 2 (`VaultUnlockPosture.sealedLocalProfile`) is active (`33.2.1`).
class ResealProfileAfterRotationBanner extends StatefulWidget {
  final S3NomiSession session;
  final bool isBusy;
  final Future<bool> Function(String localPassphrase) onConfirmReseal;

  const ResealProfileAfterRotationBanner({
    super.key,
    required this.session,
    required this.isBusy,
    required this.onConfirmReseal,
  });

  @override
  State<ResealProfileAfterRotationBanner> createState() =>
      _ResealProfileAfterRotationBannerState();
}

class _ResealProfileAfterRotationBannerState
    extends State<ResealProfileAfterRotationBanner> {
  final TextEditingController _passCtrl = TextEditingController();
  bool _obscurePass = true;

  @override
  void dispose() {
    _passCtrl.dispose();
    super.dispose();
  }

  Widget _buildPassphraseInput({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required AppLocalizations l10n,
  }) {
    final labelColor = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    if (style.isCupertino) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(
            l10n.localUnlockPassphraseLabel,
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
            obscured: _obscurePass,
            enabled: !widget.isBusy,
            attributedLabel: AppAccessibility.attributed(
              context,
              l10n.localUnlockPassphraseLabel,
            ),
            child: cupertino.CupertinoTextField(
              controller: _passCtrl,
              enabled: !widget.isBusy,
              obscureText: _obscurePass,
              enableSuggestions: false,
              autocorrect: false,
              placeholder: l10n.localUnlockPassphraseHint,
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
              suffix: cupertino.CupertinoButton(
                minimumSize: const Size(48, 48),
                padding: const EdgeInsets.symmetric(horizontal: 10),
                onPressed: widget.isBusy
                    ? null
                    : () => setState(() => _obscurePass = !_obscurePass),
                child: Icon(
                  _obscurePass
                      ? cupertino.CupertinoIcons.eye
                      : cupertino.CupertinoIcons.eye_slash,
                  size: 18,
                  color: labelColor,
                ),
              ),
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
            l10n.localUnlockPassphraseLabel,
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
            obscured: _obscurePass,
            enabled: !widget.isBusy,
            attributedLabel: AppAccessibility.attributed(
              context,
              l10n.localUnlockPassphraseLabel,
            ),
            child: fluent.TextBox(
              controller: _passCtrl,
              enabled: !widget.isBusy,
              obscureText: _obscurePass,
              enableSuggestions: false,
              autocorrect: false,
              placeholder: l10n.localUnlockPassphraseHint,
              suffix: ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: fluent.IconButton(
                  onPressed: widget.isBusy
                      ? null
                      : () => setState(() => _obscurePass = !_obscurePass),
                  icon: Icon(
                    _obscurePass
                        ? fluent.FluentIcons.view
                        : fluent.FluentIcons.hide3,
                    size: 16,
                  ),
                ),
              ),
            ),
          ),
        ],
      );
    }

    return Stack(
      alignment: AlignmentDirectional.centerEnd,
      children: [
        Semantics(
          textField: true,
          obscured: _obscurePass,
          enabled: !widget.isBusy,
          attributedLabel: AppAccessibility.attributed(
            context,
            l10n.localUnlockPassphraseLabel,
          ),
          child: TextField(
            controller: _passCtrl,
            enabled: !widget.isBusy,
            obscureText: _obscurePass,
            enableSuggestions: false,
            autocorrect: false,
            decoration: InputDecoration(
              labelText: l10n.localUnlockPassphraseLabel,
              hintText: l10n.localUnlockPassphraseHint,
              border: const OutlineInputBorder(),
              prefixIcon: const Icon(Icons.lock_outline),
              suffixIcon: const SizedBox(width: 48, height: 48),
            ),
          ),
        ),
        PositionedDirectional(
          top: 4,
          end: 4,
          child: IconButton(
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            tooltip: _obscurePass
                ? l10n.showPassphraseTooltip
                : l10n.hidePassphraseTooltip,
            icon: Icon(
              _obscurePass
                  ? Icons.visibility_outlined
                  : Icons.visibility_off_outlined,
            ),
            onPressed: widget.isBusy
                ? null
                : () => setState(() => _obscurePass = !_obscurePass),
          ),
        ),
      ],
    );
  }

  Future<void> _submitReseal() async {
    if (widget.isBusy) return;
    final ok = await widget.onConfirmReseal(_passCtrl.text);
    if (ok && mounted) {
      _passCtrl.clear();
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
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
    final iconData = style.isCupertino
        ? cupertino.CupertinoIcons.arrow_2_circlepath
        : (useFluent ? fluent.FluentIcons.sync : Icons.sync_lock_outlined);

    return SecretScreenProtectionScope(
      enabled: !_obscurePass,
      child: Semantics(
        container: true,
        liveRegion: true,
        attributedLabel: AppAccessibility.attributed(
          context,
          l10n.rotationAppliedResealPrompt,
        ),
        child: buildAdaptivePostureCard(
          context: context,
          style: style,
          useFluent: useFluent,
          cardKey: AppKeys.bannerResealProfileAfterRotationPrompt,
          padding: const EdgeInsets.all(14),
          backgroundColor: warnBg,
          borderColor: warnBorder,
          borderWidth: 1.5,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(iconData, color: warnFg, size: 22),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      l10n.rotationAppliedResealPrompt,
                      softWrap: true,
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
              const SizedBox(height: 12),
              _buildPassphraseInput(
                context: context,
                style: style,
                useFluent: useFluent,
                l10n: l10n,
              ),
              const SizedBox(height: 10),
              buildAdaptivePostureButton(
                context: context,
                style: style,
                useFluent: useFluent,
                buttonKey: AppKeys.btnConfirmResealProfileAfterRotation,
                label: l10n.resealProfileAfterRotationButton,
                materialIcon: Icons.save_outlined,
                cupertinoIcon: cupertino.CupertinoIcons.lock_shield,
                fluentIcon: fluent.FluentIcons.save,
                onPressed: widget.isBusy
                    ? null
                    : () => unawaited(_submitReseal()),
                primary: true,
                fullWidth: true,
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// Adaptive tri-shell prompt surfaced immediately after QR scan or pasted setup token
/// import (when defaulting to `VaultUnlockPosture.sealedLocalProfile`) so users seal
/// `.s3nomi-profile.v3` before closing the app, or explicitly opt into RAM-only mode.
class InitialProfileSealPromptBanner extends StatefulWidget {
  final S3NomiSession session;
  final bool isBusy;
  final bool allowLowEntropyTabletPin;
  final bool webSealedProfileConsent;
  final ValueChanged<bool> onAllowLowEntropyTabletPinChanged;
  final ValueChanged<bool> onWebSealedProfileConsentChanged;
  final Future<bool> Function(String localPassphrase) onConfirmSeal;
  final Future<bool> Function() onSkipSeal;

  const InitialProfileSealPromptBanner({
    super.key,
    required this.session,
    required this.isBusy,
    required this.allowLowEntropyTabletPin,
    required this.webSealedProfileConsent,
    required this.onAllowLowEntropyTabletPinChanged,
    required this.onWebSealedProfileConsentChanged,
    required this.onConfirmSeal,
    required this.onSkipSeal,
  });

  @override
  State<InitialProfileSealPromptBanner> createState() =>
      _InitialProfileSealPromptBannerState();
}

class _InitialProfileSealPromptBannerState
    extends State<InitialProfileSealPromptBanner> {
  final TextEditingController _passCtrl = TextEditingController();
  bool _obscurePass = true;

  @override
  void dispose() {
    _passCtrl.dispose();
    super.dispose();
  }

  Widget _buildPassphraseInput({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required AppLocalizations l10n,
  }) {
    final labelColor = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    if (style.isCupertino) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(
            l10n.localUnlockPassphraseLabel,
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
            obscured: _obscurePass,
            enabled: !widget.isBusy,
            attributedLabel: AppAccessibility.attributed(
              context,
              l10n.localUnlockPassphraseLabel,
            ),
            child: cupertino.CupertinoTextField(
              key: AppKeys.inputInitialProfileSealPassphrase,
              controller: _passCtrl,
              enabled: !widget.isBusy,
              obscureText: _obscurePass,
              enableSuggestions: false,
              autocorrect: false,
              placeholder: l10n.localUnlockPassphraseHint,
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
              suffix: cupertino.CupertinoButton(
                key: AppKeys.btnToggleInitialProfileSealPassphraseVisibility,
                minimumSize: const Size(48, 48),
                padding: const EdgeInsets.symmetric(horizontal: 10),
                onPressed: widget.isBusy
                    ? null
                    : () => setState(() => _obscurePass = !_obscurePass),
                child: Icon(
                  _obscurePass
                      ? cupertino.CupertinoIcons.eye
                      : cupertino.CupertinoIcons.eye_slash,
                  size: 18,
                  color: labelColor,
                ),
              ),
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
            l10n.localUnlockPassphraseLabel,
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
            obscured: _obscurePass,
            enabled: !widget.isBusy,
            attributedLabel: AppAccessibility.attributed(
              context,
              l10n.localUnlockPassphraseLabel,
            ),
            child: fluent.TextBox(
              key: AppKeys.inputInitialProfileSealPassphrase,
              controller: _passCtrl,
              enabled: !widget.isBusy,
              obscureText: _obscurePass,
              enableSuggestions: false,
              autocorrect: false,
              placeholder: l10n.localUnlockPassphraseHint,
              suffix: ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: fluent.IconButton(
                  key: AppKeys.btnToggleInitialProfileSealPassphraseVisibility,
                  onPressed: widget.isBusy
                      ? null
                      : () => setState(() => _obscurePass = !_obscurePass),
                  icon: Icon(
                    _obscurePass
                        ? fluent.FluentIcons.view
                        : fluent.FluentIcons.hide3,
                    size: 16,
                  ),
                ),
              ),
            ),
          ),
        ],
      );
    }

    return Stack(
      alignment: AlignmentDirectional.centerEnd,
      children: [
        Semantics(
          textField: true,
          obscured: _obscurePass,
          enabled: !widget.isBusy,
          attributedLabel: AppAccessibility.attributed(
            context,
            l10n.localUnlockPassphraseLabel,
          ),
          child: TextField(
            key: AppKeys.inputInitialProfileSealPassphrase,
            controller: _passCtrl,
            enabled: !widget.isBusy,
            obscureText: _obscurePass,
            enableSuggestions: false,
            autocorrect: false,
            decoration: InputDecoration(
              labelText: l10n.localUnlockPassphraseLabel,
              hintText: l10n.localUnlockPassphraseHint,
              border: const OutlineInputBorder(),
              prefixIcon: const Icon(Icons.lock_outline),
              suffixIcon: const SizedBox(width: 48, height: 48),
            ),
          ),
        ),
        PositionedDirectional(
          top: 4,
          end: 4,
          child: IconButton(
            key: AppKeys.btnToggleInitialProfileSealPassphraseVisibility,
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            tooltip: _obscurePass
                ? l10n.showPassphraseTooltip
                : l10n.hidePassphraseTooltip,
            icon: Icon(
              _obscurePass
                  ? Icons.visibility_outlined
                  : Icons.visibility_off_outlined,
            ),
            onPressed: widget.isBusy
                ? null
                : () => setState(() => _obscurePass = !_obscurePass),
          ),
        ),
      ],
    );
  }

  Future<void> _submitSeal() async {
    if (widget.isBusy) return;
    final ok = await widget.onConfirmSeal(_passCtrl.text);
    if (ok && mounted) {
      _passCtrl.clear();
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(session: widget.session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final isWebEnv = AppPersistenceService.instance.isWebEnvironment;
    final accentFg = style.isDark
        ? const Color(0xFF93C5FD)
        : const Color(0xFF1D4ED8);
    final bgColor = style.isDark
        ? const Color(0xFF0F223D)
        : const Color(0xFFEFF6FF);
    final borderColor = style.isDark
        ? const Color(0xFF60A5FA)
        : const Color(0xFF2563EB);
    final warnFg = style.warningForeground;
    final warnBg = style.isDark
        ? const Color(0xFF2B210B)
        : const Color(0xFFFFFBEB);
    final warnBorder = style.isDark
        ? const Color(0xFFFBBF24)
        : const Color(0xFFB45309);
    final textColor = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final iconData = style.isCupertino
        ? cupertino.CupertinoIcons.lock_shield
        : (useFluent ? fluent.FluentIcons.shield : Icons.enhanced_encryption);

    return SecretScreenProtectionScope(
      enabled: !_obscurePass,
      child: Semantics(
        container: true,
        liveRegion: true,
        attributedLabel: AppAccessibility.attributed(
          context,
          l10n.initialProfileSealPromptTitle,
        ),
        child: buildAdaptivePostureCard(
          context: context,
          style: style,
          useFluent: useFluent,
          cardKey: AppKeys.bannerInitialProfileSealPrompt,
          padding: const EdgeInsets.all(14),
          backgroundColor: bgColor,
          borderColor: borderColor,
          borderWidth: 1.5,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(iconData, color: accentFg, size: 22),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          l10n.initialProfileSealPromptTitle,
                          softWrap: true,
                          style: TextStyle(
                            fontSize: 14,
                            fontWeight: FontWeight.w700,
                            color: textColor,
                            fontFamily: style.fontFamily,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          l10n.initialProfileSealPromptDescription,
                          softWrap: true,
                          style: TextStyle(
                            fontSize: 12.5,
                            color: textColor,
                            fontFamily: style.fontFamily,
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 12),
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
              const SizedBox(height: 12),
              _buildPassphraseInput(
                context: context,
                style: style,
                useFluent: useFluent,
                l10n: l10n,
              ),
              const SizedBox(height: 8),
              buildAdaptivePostureSwitchRow(
                context: context,
                style: style,
                useFluent: useFluent,
                switchKey: AppKeys.switchInitialProfileSealLowEntropyPin,
                title: l10n.allowLowEntropyTabletPinSwitchLabel,
                value: widget.allowLowEntropyTabletPin,
                onChanged: widget.isBusy
                    ? null
                    : widget.onAllowLowEntropyTabletPinChanged,
              ),
              if (widget.allowLowEntropyTabletPin) ...[
                const SizedBox(height: 6),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: warnBg,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: warnBorder),
                  ),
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
              if (isWebEnv) ...[
                const SizedBox(height: 8),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: warnBg,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: warnBorder),
                  ),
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
                const SizedBox(height: 6),
                buildAdaptivePostureSwitchRow(
                  context: context,
                  style: style,
                  useFluent: useFluent,
                  switchKey: AppKeys.switchInitialProfileSealWebOptIn,
                  title: l10n.webSealedProfileOptInSwitchLabel,
                  value: widget.webSealedProfileConsent,
                  onChanged: widget.isBusy
                      ? null
                      : widget.onWebSealedProfileConsentChanged,
                ),
              ],
              const SizedBox(height: 12),
              buildAdaptivePostureButton(
                context: context,
                style: style,
                useFluent: useFluent,
                buttonKey: AppKeys.btnConfirmInitialProfileSeal,
                label: l10n.initialProfileSealConfirmButton,
                materialIcon: Icons.save_outlined,
                cupertinoIcon: cupertino.CupertinoIcons.lock_shield,
                fluentIcon: fluent.FluentIcons.save,
                onPressed: widget.isBusy
                    ? null
                    : () => unawaited(_submitSeal()),
                primary: true,
                fullWidth: true,
              ),
              const SizedBox(height: 8),
              buildAdaptivePostureButton(
                context: context,
                style: style,
                useFluent: useFluent,
                buttonKey: AppKeys.btnSkipInitialProfileSeal,
                label: l10n.initialProfileSealSkipButton,
                materialIcon: Icons.memory_outlined,
                cupertinoIcon: cupertino.CupertinoIcons.bolt,
                fluentIcon: fluent.FluentIcons.unlock,
                onPressed: widget.isBusy
                    ? null
                    : () => unawaited(widget.onSkipSeal()),
                primary: false,
                fullWidth: true,
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// Adaptive tri-shell inline Vault Passphrase Setup / Unlock card shown on the
/// Sign-In tab immediately after importing connection-only (`m: conn`) details
/// via QR scan, pasted setup token, file import, or direct pairing.
class ConnVaultPassphraseSetupCard extends StatefulWidget {
  final S3NomiSession session;
  final String bucket;
  final String endpoint;
  final VaultUnlockPosture unlockPosture;
  final bool allowLowEntropyTabletPin;
  final bool saveProfile;
  final bool isProbing;
  final BucketVaultStatus? probeStatus;
  final bool probeFailed;
  final bool isBusy;
  final ValueChanged<bool> onAllowLowEntropyTabletPinChanged;
  final ValueChanged<bool>? onSaveProfileChanged;
  final Future<bool> Function(String passphrase, String confirmPassphrase)
  onSubmit;
  final VoidCallback onCancel;

  const ConnVaultPassphraseSetupCard({
    super.key,
    required this.session,
    required this.bucket,
    required this.endpoint,
    required this.unlockPosture,
    required this.allowLowEntropyTabletPin,
    this.saveProfile = true,
    required this.isProbing,
    required this.probeStatus,
    required this.probeFailed,
    required this.isBusy,
    required this.onAllowLowEntropyTabletPinChanged,
    this.onSaveProfileChanged,
    required this.onSubmit,
    required this.onCancel,
  });

  @override
  State<ConnVaultPassphraseSetupCard> createState() =>
      _ConnVaultPassphraseSetupCardState();
}

class _ConnVaultPassphraseSetupCardState
    extends State<ConnVaultPassphraseSetupCard> {
  final TextEditingController _passCtrl = TextEditingController();
  final TextEditingController _confirmCtrl = TextEditingController();
  bool _obscurePass = true;
  bool _obscureConfirm = true;

  @override
  void dispose() {
    _passCtrl.dispose();
    _confirmCtrl.dispose();
    super.dispose();
  }

  Future<void> _handleSubmit() async {
    if (widget.isBusy) return;
    final ok = await widget.onSubmit(_passCtrl.text, _confirmCtrl.text);
    if (ok && mounted) {
      _passCtrl.clear();
      _confirmCtrl.clear();
    }
  }

  Future<void> _confirmAndSwitchToEphemeralMode() async {
    if (widget.isBusy || !mounted) return;
    final style = context.adaptiveStyleFor(session: widget.session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final isDark = style.isDark;
    final titleFg = isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0F172A);
    final bodyFg = isDark ? const Color(0xFFE2E8F0) : const Color(0xFF1E293B);
    const warnBg = Color(0xFF78350F);
    const warnFg = Colors.white;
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
            key: AppKeys.dialogConfirmConnEphemeralMode,
            title: Text(
              l10n.connEphemeralWarnDialogTitle,
              style: TextStyle(fontFamily: style.fontFamily),
            ),
            content: Padding(
              padding: const EdgeInsets.only(top: 8),
              child: SingleChildScrollView(
                child: Text(
                  l10n.connEphemeralWarnDialogBody,
                  softWrap: true,
                  style: TextStyle(fontFamily: style.fontFamily),
                ),
              ),
            ),
            actions: [
              ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: cupertino.CupertinoDialogAction(
                  key: AppKeys.btnCancelConnEphemeralMode,
                  isDefaultAction: true,
                  textStyle: TextStyle(
                    color: isDark
                        ? const Color(0xFFBAE6FD)
                        : const Color(0xFF0C4A6E),
                    fontWeight: FontWeight.w600,
                    fontFamily: style.fontFamily,
                  ),
                  onPressed: () => Navigator.of(dialogCtx).pop(false),
                  child: Text(l10n.connEphemeralWarnCancelButton),
                ),
              ),
              ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: cupertino.CupertinoDialogAction(
                  key: AppKeys.btnConfirmConnEphemeralMode,
                  isDestructiveAction: true,
                  textStyle: TextStyle(
                    color: isDark
                        ? const Color(0xFFFDE68A)
                        : const Color(0xFF78350F),
                    fontWeight: FontWeight.w700,
                    fontFamily: style.fontFamily,
                  ),
                  onPressed: () => Navigator.of(dialogCtx).pop(true),
                  child: Text(l10n.connEphemeralWarnConfirmButton),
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
          key: AppKeys.dialogConfirmConnEphemeralMode,
          constraints: const BoxConstraints(maxWidth: 440, maxHeight: 760),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(
                  l10n.connEphemeralWarnDialogTitle,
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
                  l10n.connEphemeralWarnDialogBody,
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
                        key: AppKeys.btnCancelConnEphemeralMode,
                        onPressed: () => Navigator.of(dialogCtx).pop(false),
                        child: Text(
                          l10n.connEphemeralWarnCancelButton,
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
                        key: AppKeys.btnConfirmConnEphemeralMode,
                        style: const fluent.ButtonStyle(
                          backgroundColor: fluent.WidgetStatePropertyAll(
                            warnBg,
                          ),
                          foregroundColor: fluent.WidgetStatePropertyAll(
                            warnFg,
                          ),
                        ),
                        onPressed: () => Navigator.of(dialogCtx).pop(true),
                        child: Text(
                          l10n.connEphemeralWarnConfirmButton,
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
          key: AppKeys.dialogConfirmConnEphemeralMode,
          scrollable: true,
          actionsOverflowButtonSpacing: 8,
          title: Text(
            l10n.connEphemeralWarnDialogTitle,
            softWrap: true,
            style: TextStyle(color: titleFg, fontWeight: FontWeight.w700),
          ),
          content: Text(
            l10n.connEphemeralWarnDialogBody,
            softWrap: true,
            style: TextStyle(color: bodyFg),
          ),
          actions: [
            TextButton(
              key: AppKeys.btnCancelConnEphemeralMode,
              style: TextButton.styleFrom(minimumSize: const Size(48, 48)),
              onPressed: () => Navigator.of(dialogCtx).pop(false),
              child: Text(l10n.connEphemeralWarnCancelButton),
            ),
            FilledButton(
              key: AppKeys.btnConfirmConnEphemeralMode,
              style: FilledButton.styleFrom(
                minimumSize: const Size(48, 48),
                backgroundColor: warnBg,
                foregroundColor: warnFg,
              ),
              onPressed: () => Navigator.of(dialogCtx).pop(true),
              child: Text(l10n.connEphemeralWarnConfirmButton),
            ),
          ],
        ),
      );
    }

    if (confirmed == true && mounted) {
      widget.onSaveProfileChanged?.call(false);
    }
  }

  Widget _buildSpinner(AdaptiveShellStyle style, bool useFluent, Color color) {
    if (style.isCupertino) {
      return cupertino.CupertinoActivityIndicator(color: color);
    }
    if (useFluent) {
      return const SizedBox(
        width: 18,
        height: 18,
        child: fluent.ProgressRing(strokeWidth: 2),
      );
    }
    return SizedBox(
      width: 18,
      height: 18,
      child: CircularProgressIndicator(strokeWidth: 2, color: color),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(session: widget.session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final isDark = style.isDark;
    final isNewVault =
        widget.probeStatus == BucketVaultStatus.uninitializedEmptyVault;
    final titleColor = isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final bodyColor = isDark
        ? const Color(0xFFE2E8F0)
        : const Color(0xFF1E293B);
    final cardBg = isDark ? const Color(0xFF0F172A) : const Color(0xFFF8FAFC);
    final accentBorder = isDark
        ? const Color(0xFF38BDF8)
        : const Color(0xFF0369A1);
    final warnBg = isDark ? const Color(0xFF2B210B) : const Color(0xFFFFFBEB);
    final warnFg = isDark ? const Color(0xFFFDE68A) : const Color(0xFF78350F);
    final warnBorder = isDark
        ? const Color(0xFFFBBF24)
        : const Color(0xFFB45309);
    final shieldIcon = style.isCupertino
        ? cupertino.CupertinoIcons.lock_shield
        : (useFluent ? fluent.FluentIcons.lock : Icons.lock_outline);
    final bucketLabel = widget.bucket.trim().isNotEmpty
        ? widget.bucket.trim()
        : l10n.defaultVaultLabel;
    final endpointLabel = widget.endpoint.trim();

    return SecretScreenProtectionScope(
      enabled: !_obscurePass || (isNewVault && !_obscureConfirm),
      child: buildAdaptivePostureCard(
        context: context,
        style: style,
        useFluent: useFluent,
        cardKey: AppKeys.cardConnVaultPassphraseSetup,
        padding: const EdgeInsets.all(16),
        backgroundColor: cardBg,
        borderColor: accentBorder,
        borderWidth: 1.5,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(shieldIcon, color: accentBorder, size: 22),
                const SizedBox(width: 10),
                Expanded(
                  child: Semantics(
                    header: true,
                    liveRegion: true,
                    child: Text(
                      isNewVault
                          ? l10n.connVaultPassphraseSetupNewTitle
                          : l10n.connVaultPassphraseSetupTitle,
                      softWrap: true,
                      style: TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.w700,
                        color: titleColor,
                        fontFamily: style.fontFamily,
                      ),
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              isNewVault
                  ? l10n.connVaultPassphraseSetupNewBody(
                      bucketLabel,
                      endpointLabel,
                    )
                  : l10n.connVaultPassphraseSetupBody(
                      bucketLabel,
                      endpointLabel,
                    ),
              softWrap: true,
              style: TextStyle(
                fontSize: 13,
                color: bodyColor,
                fontFamily: style.fontFamily,
              ),
            ),
            if (widget.isProbing) ...[
              const SizedBox(height: 10),
              Row(
                children: [
                  _buildSpinner(style, useFluent, accentBorder),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      l10n.connVaultPassphraseProbingLabel,
                      softWrap: true,
                      style: TextStyle(
                        fontSize: 12.5,
                        color: bodyColor,
                        fontFamily: style.fontFamily,
                      ),
                    ),
                  ),
                ],
              ),
            ],
            if (widget.probeFailed && !widget.isProbing) ...[
              const SizedBox(height: 10),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: warnBg,
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: warnBorder),
                ),
                child: Text(
                  l10n.connVaultPassphraseProbeOfflineNotice,
                  softWrap: true,
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: warnFg,
                    fontFamily: style.fontFamily,
                  ),
                ),
              ),
            ],
            const SizedBox(height: 14),
            buildAdaptivePostureTextField(
              context: context,
              style: style,
              useFluent: useFluent,
              fieldKey: AppKeys.inputConnVaultPassphrase,
              controller: _passCtrl,
              enabled: !widget.isBusy,
              obscureText: _obscurePass,
              labelText: l10n.masterPassphraseLabel,
              hintText: l10n.masterPassphraseHelper,
              materialIcon: Icons.password_outlined,
              toggleKey: AppKeys.btnToggleConnVaultPassphraseVisibility,
              onToggleVisibility: () =>
                  setState(() => _obscurePass = !_obscurePass),
              toggleTooltip: _obscurePass
                  ? l10n.showPassphraseTooltip
                  : l10n.hidePassphraseTooltip,
            ),
            if (isNewVault) ...[
              const SizedBox(height: 12),
              buildAdaptivePostureTextField(
                context: context,
                style: style,
                useFluent: useFluent,
                fieldKey: AppKeys.inputConnVaultConfirmPassphrase,
                controller: _confirmCtrl,
                enabled: !widget.isBusy,
                obscureText: _obscureConfirm,
                labelText: l10n.confirmMasterPassphraseLabel,
                hintText: l10n.confirmMasterPassphraseHelper,
                materialIcon: Icons.verified_user_outlined,
                toggleKey:
                    AppKeys.btnToggleConnVaultConfirmPassphraseVisibility,
                onToggleVisibility: () =>
                    setState(() => _obscureConfirm = !_obscureConfirm),
                toggleTooltip: _obscureConfirm
                    ? l10n.showPassphraseTooltip
                    : l10n.hidePassphraseTooltip,
              ),
            ],
            const SizedBox(height: 10),
            Builder(
              builder: (context) {
                final trackBg = isDark
                    ? const Color(0xFF1E293B)
                    : const Color(0xFFF1F5F9);
                final trackBorder = isDark
                    ? const Color(0xFF475569)
                    : const Color(0xFF94A3B8);
                final unselectedFg = isDark
                    ? const Color(0xFFE2E8F0)
                    : const Color(0xFF0F172A);
                final saveSelectedBg = isDark
                    ? const Color(0xFF7DD3FC)
                    : const Color(0xFF0C4A6E);
                final saveSelectedFg = isDark
                    ? const Color(0xFF082F49)
                    : Colors.white;
                final ephSelectedBg = isDark
                    ? const Color(0xFFFDE68A)
                    : const Color(0xFF78350F);
                final ephSelectedFg = isDark
                    ? const Color(0xFF451A03)
                    : Colors.white;

                void handleSelectSaveProfile(bool targetSave) {
                  if (widget.isBusy || targetSave == widget.saveProfile) return;
                  if (!targetSave) {
                    unawaited(_confirmAndSwitchToEphemeralMode());
                  } else {
                    widget.onSaveProfileChanged?.call(true);
                  }
                }

                Widget buildSegment({
                  required String label,
                  required bool selected,
                  required Color selectedBg,
                  required Color selectedFg,
                  required VoidCallback onTap,
                }) {
                  return Expanded(
                    child: Semantics(
                      button: true,
                      selected: selected,
                      enabled: !widget.isBusy,
                      child: Material(
                        color: selected ? selectedBg : Colors.transparent,
                        borderRadius: BorderRadius.circular(8),
                        child: InkWell(
                          borderRadius: BorderRadius.circular(8),
                          onTap: widget.isBusy ? null : onTap,
                          child: ConstrainedBox(
                            constraints: const BoxConstraints(minHeight: 48),
                            child: Padding(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 6,
                                vertical: 8,
                              ),
                              child: Center(
                                child: Text(
                                  label,
                                  textAlign: TextAlign.center,
                                  softWrap: true,
                                  style: TextStyle(
                                    fontSize: 12.5,
                                    fontWeight: selected
                                        ? FontWeight.w700
                                        : FontWeight.w600,
                                    color: selected ? selectedFg : unselectedFg,
                                    fontFamily: style.fontFamily,
                                  ),
                                ),
                              ),
                            ),
                          ),
                        ),
                      ),
                    ),
                  );
                }

                final thumbColor = widget.saveProfile
                    ? saveSelectedBg
                    : ephSelectedBg;
                final toggleCenter = Semantics(
                  toggled: widget.saveProfile,
                  enabled: !widget.isBusy,
                  label: l10n.connSaveProfileSwitchTitle,
                  value: widget.saveProfile
                      ? l10n.connSaveProfileSwitchTitle
                      : l10n.vaultPostureEphemeralTitle,
                  child: Material(
                    color: Colors.transparent,
                    child: InkWell(
                      key: AppKeys.switchConnVaultSaveProfile,
                      borderRadius: BorderRadius.circular(24),
                      onTap: widget.isBusy
                          ? null
                          : () => handleSelectSaveProfile(!widget.saveProfile),
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(
                          minWidth: 48,
                          minHeight: 48,
                        ),
                        child: Center(
                          child: AnimatedContainer(
                            duration: const Duration(milliseconds: 160),
                            width: 44,
                            height: 24,
                            padding: const EdgeInsets.all(3),
                            decoration: BoxDecoration(
                              color: isDark
                                  ? const Color(0xFF0F172A)
                                  : const Color(0xFFE2E8F0),
                              borderRadius: BorderRadius.circular(12),
                              border: Border.all(color: trackBorder),
                            ),
                            child: AnimatedAlign(
                              duration: const Duration(milliseconds: 160),
                              alignment: widget.saveProfile
                                  ? AlignmentDirectional.centerStart
                                  : AlignmentDirectional.centerEnd,
                              child: Container(
                                width: 16,
                                height: 16,
                                decoration: BoxDecoration(
                                  color: thumbColor,
                                  shape: BoxShape.circle,
                                ),
                              ),
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                );

                return Container(
                  padding: const EdgeInsets.all(4),
                  decoration: BoxDecoration(
                    color: trackBg,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: trackBorder),
                  ),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.center,
                    children: [
                      buildSegment(
                        label: l10n.connSaveProfileSwitchTitle,
                        selected: widget.saveProfile,
                        selectedBg: saveSelectedBg,
                        selectedFg: saveSelectedFg,
                        onTap: () => handleSelectSaveProfile(true),
                      ),
                      const SizedBox(width: 2),
                      toggleCenter,
                      const SizedBox(width: 2),
                      buildSegment(
                        label: l10n.vaultPostureEphemeralTitle,
                        selected: !widget.saveProfile,
                        selectedBg: ephSelectedBg,
                        selectedFg: ephSelectedFg,
                        onTap: () => handleSelectSaveProfile(false),
                      ),
                    ],
                  ),
                );
              },
            ),
            const SizedBox(height: 4),
            Text(
              widget.saveProfile
                  ? l10n.connSaveProfileSwitchSubtitle
                  : l10n.connEphemeralModeActiveSubtitle,
              softWrap: true,
              style: TextStyle(
                fontSize: 12,
                color: bodyColor,
                fontFamily: style.fontFamily,
              ),
            ),
            if (widget.saveProfile &&
                AppPersistenceService.instance.isWebEnvironment) ...[
              const SizedBox(height: 8),
              Container(
                key: AppKeys.bannerWebSealedProfileDisclosure,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: warnBg,
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: warnBorder),
                ),
                child: Text(
                  l10n.webSealedProfileOptInDisclosure,
                  softWrap: true,
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: warnFg,
                    fontFamily: style.fontFamily,
                  ),
                ),
              ),
            ],
            if (widget.saveProfile) ...[
              const SizedBox(height: 8),
              buildAdaptivePostureSwitchRow(
                context: context,
                style: style,
                useFluent: useFluent,
                switchKey: AppKeys.switchConnVaultLowEntropyPin,
                title: l10n.allowLowEntropyTabletPinSwitchLabel,
                value: widget.allowLowEntropyTabletPin,
                onChanged: widget.isBusy
                    ? null
                    : widget.onAllowLowEntropyTabletPinChanged,
              ),
              if (widget.allowLowEntropyTabletPin) ...[
                const SizedBox(height: 6),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: warnBg,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: warnBorder),
                  ),
                  child: Text(
                    l10n.lowEntropyTabletPinWarning,
                    softWrap: true,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: warnFg,
                      fontFamily: style.fontFamily,
                    ),
                  ),
                ),
              ],
            ],
            const SizedBox(height: 14),
            buildAdaptivePostureButton(
              context: context,
              style: style,
              useFluent: useFluent,
              buttonKey: AppKeys.btnSubmitConnVaultPassphrase,
              label: isNewVault
                  ? l10n.connVaultInitializeSubmitButton
                  : l10n.connVaultUnlockSubmitButton,
              materialIcon: isNewVault
                  ? Icons.verified_user_outlined
                  : Icons.lock_open_outlined,
              cupertinoIcon: isNewVault
                  ? cupertino.CupertinoIcons.checkmark_shield
                  : cupertino.CupertinoIcons.lock_open,
              fluentIcon: isNewVault
                  ? fluent.FluentIcons.shield
                  : fluent.FluentIcons.unlock,
              onPressed: widget.isBusy
                  ? null
                  : () => unawaited(_handleSubmit()),
              primary: true,
              fullWidth: true,
            ),
            const SizedBox(height: 8),
            buildAdaptivePostureButton(
              context: context,
              style: style,
              useFluent: useFluent,
              buttonKey: AppKeys.btnCancelConnVaultPassphrase,
              label: l10n.connVaultCancelButton,
              materialIcon: Icons.arrow_back_outlined,
              cupertinoIcon: cupertino.CupertinoIcons.back,
              fluentIcon: fluent.FluentIcons.cancel,
              onPressed: widget.isBusy ? null : widget.onCancel,
              primary: false,
              fullWidth: true,
            ),
          ],
        ),
      ),
    );
  }
}

/// Primary 3-way Keyless Onboarding & Key Rotation hero card for `ConnectionView` (`33.2.2`).
class KeylessOnboardingCard extends StatefulWidget {
  @visibleForTesting
  static Future<String?> Function()? debugQrFilePickerOverride;

  @visibleForTesting
  static Future<PickedColdRecoveryKitFile?> Function()?
  debugKitFilePickerOverride;

  @visibleForTesting
  static Future<String?> Function()? debugClipboardReadOverride;

  @visibleForTesting
  static Future<void> Function(String text)? debugClipboardWriteOverride;

  final S3NomiSession session;
  final bool isBusy;
  final bool isStartingPairing;
  final bool isPollingPairing;
  final StartedPairingCodeInfo? activePairingInfo;
  final int pairingRemainingSeconds;
  final bool clipboardScrubbedNoticeVisible;
  final Future<String?> Function()? qrFilePickerOverride;
  final Future<PickedColdRecoveryKitFile?> Function()? kitFilePickerOverride;
  final Future<String?> Function()? clipboardReadOverride;
  final Future<void> Function(String text)? clipboardWriteOverride;
  final Future<void> Function(String rawQrInput) onImportClaimQr;
  final Future<void> Function(QrLumaFrame frame)? onImportClaimQrLumaFrame;
  final Future<bool> Function(
    QrLumaFrame frame, {
    bool Function()? isCancelled,
  })?
  onTryImportClaimQrLumaFrame;
  final Future<void> Function(String kitPath) onImportKitPath;
  final Future<void> Function(Uint8List kitBytes) onImportKitBytes;
  final Future<void> Function(Uint8List tokenBytes)? onPasteSetupTokenBytes;
  final Future<void> Function(Uint8List claimBytes)? onImportGuardianClaimBytes;
  final Future<void> Function(String bip39Phrase)? onUnlockWithBip39;
  final Future<void> Function(String siteOrigin) onStartPairingSession;
  final Future<void> Function() onPollPairingNow;
  final VoidCallback onCancelPairingSession;
  final VoidCallback onClipboardScrubbed;
  final void Function(String message) onLocalError;
  final ValueNotifier<KeylessOnboardingOption>? optionNotifier;

  /// Selects the initial onboarding tab by device class:
  /// - Mobile (`Android`, `iOS`, or iPadOS desktop-mode Safari on Web): [KeylessOnboardingOption.scanQr].
  /// - Desktop (`Linux`, `macOS`, `Windows`, `Fuchsia`, including Desktop Web): [KeylessOnboardingOption.importKit].
  static KeylessOnboardingOption resolveDefaultOnboardingOption({
    required TargetPlatform platform,
    required bool isWeb,
    int maxTouchPoints = 0,
  }) {
    final isMobilePlatform =
        platform == TargetPlatform.android || platform == TargetPlatform.iOS;
    final isIpadDesktopWeb =
        isWeb && platform == TargetPlatform.macOS && maxTouchPoints > 1;
    return (isMobilePlatform || isIpadDesktopWeb)
        ? KeylessOnboardingOption.scanQr
        : KeylessOnboardingOption.importKit;
  }

  const KeylessOnboardingCard({
    super.key,
    required this.session,
    required this.isBusy,
    required this.isStartingPairing,
    required this.isPollingPairing,
    required this.activePairingInfo,
    required this.pairingRemainingSeconds,
    required this.clipboardScrubbedNoticeVisible,
    this.qrFilePickerOverride,
    this.kitFilePickerOverride,
    this.clipboardReadOverride,
    this.clipboardWriteOverride,
    required this.onImportClaimQr,
    this.onImportClaimQrLumaFrame,
    this.onTryImportClaimQrLumaFrame,
    required this.onImportKitPath,
    required this.onImportKitBytes,
    this.onPasteSetupTokenBytes,
    this.onImportGuardianClaimBytes,
    this.onUnlockWithBip39,
    required this.onStartPairingSession,
    required this.onPollPairingNow,
    required this.onCancelPairingSession,
    required this.onClipboardScrubbed,
    required this.onLocalError,
    this.optionNotifier,
  });

  @override
  State<KeylessOnboardingCard> createState() => _KeylessOnboardingCardState();
}

class _KeylessOnboardingCardState extends State<KeylessOnboardingCard> {
  static const int _maxOnboardingFileBytes = 1024 * 1024;
  static String get _defaultPairingSiteOrigin =>
      resolveDefaultPairingRelayOrigin(isWeb: kIsWeb);

  late KeylessOnboardingOption _selectedOption;
  bool _hasQrPayloadText = false;
  final TextEditingController _qrPayloadCtrl = TextEditingController();
  final TextEditingController _kitTokenCtrl = TextEditingController();
  final TextEditingController _relayOriginCtrl = TextEditingController(
    text: _defaultPairingSiteOrigin,
  );

  @override
  void initState() {
    super.initState();
    _selectedOption = widget.activePairingInfo != null
        ? KeylessOnboardingOption.pairCode
        : (widget.optionNotifier?.value ??
              KeylessOnboardingCard.resolveDefaultOnboardingOption(
                platform: defaultTargetPlatform,
                isWeb: kIsWeb,
                maxTouchPoints: getWebNavigatorMaxTouchPoints(),
              ));
    widget.optionNotifier?.addListener(_onExternalOptionChanged);
    _qrPayloadCtrl.addListener(_onQrPayloadChanged);
  }

  void _onExternalOptionChanged() {
    final next = widget.optionNotifier?.value;
    if (next != null && next != _selectedOption && mounted) {
      setState(() => _selectedOption = next);
    }
  }

  void _onQrPayloadChanged() {
    final hasText = _qrPayloadCtrl.text.trim().isNotEmpty;
    if (hasText != _hasQrPayloadText && mounted) {
      setState(() => _hasQrPayloadText = hasText);
    }
  }

  @override
  void didUpdateWidget(KeylessOnboardingCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.optionNotifier != widget.optionNotifier) {
      oldWidget.optionNotifier?.removeListener(_onExternalOptionChanged);
      widget.optionNotifier?.addListener(_onExternalOptionChanged);
      final next = widget.optionNotifier?.value;
      if (next != null) {
        _selectedOption = next;
      }
    }
    if (oldWidget.activePairingInfo == null &&
        widget.activePairingInfo != null) {
      _selectedOption = KeylessOnboardingOption.pairCode;
    }
  }

  @override
  void dispose() {
    widget.optionNotifier?.removeListener(_onExternalOptionChanged);
    _qrPayloadCtrl.removeListener(_onQrPayloadChanged);
    _qrPayloadCtrl.dispose();
    _kitTokenCtrl.dispose();
    _relayOriginCtrl.dispose();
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

  static void _scrubMobileTempPath(String path) {
    SingleFileTransferService.scrubPickedMobileTempFileIfApplicable(path);
    if (AndroidSafBridge.isAndroidPlatform) {
      unawaited(
        AndroidSafBridge.wipeAndClearAndroidPickedFiles(<String?>[path]),
      );
    } else if (AppleStorageBridge.isIOSPlatform) {
      unawaited(AppleStorageBridge.wipeAndClearIOSPickedFiles(<String?>[path]));
    }
  }

  static bool _looksLikeInlineQrPayload(String value) {
    final lower = value.trim().toLowerCase();
    return lower.startsWith('<') ||
        lower.startsWith('s3nomi://') ||
        lower.startsWith('s3nomi-kit-v1:') ||
        lower.startsWith('{');
  }

  Future<String?> _pickQrPayloadText() async {
    final override =
        widget.qrFilePickerOverride ??
        KeylessOnboardingCard.debugQrFilePickerOverride;
    if (override != null) {
      final raw = await override();
      if (raw == null || raw.trim().isEmpty) return null;
      final trimmed = raw.trim();
      if (_looksLikeInlineQrPayload(trimmed)) {
        return trimmed;
      }
      final bytes = await readVerifiedLocalSecretFile(
        path: trimmed,
        maxBytes: BigInt.from(_maxOnboardingFileBytes),
      );
      try {
        return utf8.decode(bytes);
      } finally {
        if (bytes.isNotEmpty) {
          bytes.fillRange(0, bytes.length, 0);
        }
      }
    }

    if (kIsWeb) {
      final picked = await pickFilesForUploadOnWeb(allowMultiple: false);
      if (picked == null || picked.isEmpty) return null;
      final first = picked.first;
      final len = await first.getLength();
      if (len > _maxOnboardingFileBytes) {
        throw const S3nomiError(
          code: S3nomiErrorCode.objectTooLargeForBuffer,
          message: 'Claim QR SVG file exceeds 1 MiB limit',
        );
      }
      final bytes = await _readBoundedByteStream(
        first.openRead(),
        maxBytes: _maxOnboardingFileBytes,
        tooLargeMessage: 'Claim QR SVG file exceeds 1 MiB limit',
      );
      try {
        return utf8.decode(bytes);
      } finally {
        if (bytes.isNotEmpty) {
          bytes.fillRange(0, bytes.length, 0);
        }
      }
    }

    final picked = await FilePicker.pickFile();
    if (picked == null) return null;
    final path = picked.path?.trim();
    if (path != null && path.isNotEmpty) {
      Uint8List? bytes;
      try {
        bytes = await readVerifiedLocalSecretFile(
          path: path,
          maxBytes: BigInt.from(_maxOnboardingFileBytes),
        );
        return utf8.decode(bytes);
      } finally {
        if (bytes != null && bytes.isNotEmpty) {
          bytes.fillRange(0, bytes.length, 0);
        }
        _scrubMobileTempPath(path);
      }
    }
    final bytes = await _readBoundedByteStream(
      picked.readAsByteStream(),
      maxBytes: _maxOnboardingFileBytes,
      tooLargeMessage: 'Claim QR SVG file exceeds 1 MiB limit',
    );
    try {
      return utf8.decode(bytes);
    } finally {
      if (bytes.isNotEmpty) {
        bytes.fillRange(0, bytes.length, 0);
      }
    }
  }

  Future<void> _handlePickAndUnlockQrFile() async {
    if (widget.isBusy || widget.session.isDisposed) return;
    try {
      final payload = await _pickQrPayloadText();
      if (payload == null || payload.trim().isEmpty || !mounted) return;
      await widget.onImportClaimQr(payload);
      if (mounted &&
          !widget.session.isDisposed &&
          widget.session.hasVaultKey()) {
        _qrPayloadCtrl.clear();
      }
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'onboarding_qr_file',
        stackTrace: st,
      );
      if (mounted) {
        widget.onLocalError(S3nomiErrorFormatter.format(e, context.l10n));
      }
    }
  }

  Future<void> _handleScanQrCamera() async {
    if (widget.isBusy || widget.session.isDisposed) return;
    final tryHandler = widget.onTryImportClaimQrLumaFrame;
    final legacyHandler = widget.onImportClaimQrLumaFrame;
    if (tryHandler == null && legacyHandler == null) return;
    final viewfinderLabels = QrScannerViewfinderLabels.fromL10n(context.l10n);
    final cancelToken = QrScanCancellationToken();
    var errorHandledInsideFrame = false;
    try {
      final scanned = await QrCameraBridge.scanQrWithLiveViewfinder(
        labels: viewfinderLabels,
        cancelToken: cancelToken,
        onFrame: (frame) async {
          if (tryHandler != null) {
            try {
              return await tryHandler(
                frame,
                isCancelled: () => cancelToken.isCancelled,
              );
            } catch (_) {
              errorHandledInsideFrame = true;
              rethrow;
            }
          }
          await legacyHandler!(frame);
          return true;
        },
      );
      if (scanned && mounted && !cancelToken.isCancelled) {
        _qrPayloadCtrl.clear();
      }
    } on QrCameraException catch (e, st) {
      if (e.kind == QrCameraFailureKind.cancelled) {
        return;
      }
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'qr_camera',
        stackTrace: st,
      );
      if (!mounted) return;
      final l10n = context.l10n;
      final msg = switch (e.kind) {
        QrCameraFailureKind.permissionDenied =>
          l10n.errorCameraPermissionDenied,
        QrCameraFailureKind.unavailable => l10n.errorCameraUnavailable,
        QrCameraFailureKind.cancelled => null,
      };
      if (msg != null) {
        widget.onLocalError(msg);
      }
    } catch (e, st) {
      if (!errorHandledInsideFrame) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'qr_camera',
          stackTrace: st,
        );
        if (mounted) {
          widget.onLocalError(S3nomiErrorFormatter.format(e, context.l10n));
        }
      }
    }
  }

  Future<void> _handleSubmitQrText() async {
    if (widget.isBusy || widget.session.isDisposed) return;
    final payload = _qrPayloadCtrl.text;
    await widget.onImportClaimQr(payload);
    if (mounted && !widget.session.isDisposed && widget.session.hasVaultKey()) {
      _qrPayloadCtrl.clear();
    }
  }

  Future<String?> _readClipboardText() async {
    final override =
        widget.clipboardReadOverride ??
        KeylessOnboardingCard.debugClipboardReadOverride;
    if (override != null) {
      return override();
    }
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    return data?.text;
  }

  Future<void> _clearOsClipboard() async {
    final override =
        widget.clipboardWriteOverride ??
        KeylessOnboardingCard.debugClipboardWriteOverride;
    if (override != null) {
      await override('');
      return;
    }
    await Clipboard.setData(const ClipboardData(text: ''));
  }

  Future<void> _handlePasteTokenAndScrubClipboard() async {
    if (widget.isBusy || widget.session.isDisposed) return;
    final l10n = context.l10n;
    Uint8List? bytes;
    try {
      final clip = await _readClipboardText();
      await _clearOsClipboard();
      if (!mounted) return;
      widget.onClipboardScrubbed();
      final trimmed = clip?.trim() ?? '';
      if (trimmed.isEmpty) {
        widget.onLocalError(
          S3nomiErrorFormatter.format(
            const S3nomiError(
              code: S3nomiErrorCode.internal,
              message: 'Clipboard is empty',
            ),
            l10n,
          ),
        );
        return;
      }
      bytes = Uint8List.fromList(utf8.encode(trimmed));
      final pasteHandler =
          widget.onPasteSetupTokenBytes ?? widget.onImportKitBytes;
      await pasteHandler(bytes);
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'onboarding_paste_token',
        stackTrace: st,
      );
      if (mounted) {
        widget.onLocalError(S3nomiErrorFormatter.format(e, context.l10n));
      }
    } finally {
      if (bytes != null && bytes.isNotEmpty) {
        bytes.fillRange(0, bytes.length, 0);
      }
    }
  }

  Future<PickedColdRecoveryKitFile?> _pickKitFile({
    bool preferBytes = false,
  }) async {
    final override =
        widget.kitFilePickerOverride ??
        KeylessOnboardingCard.debugKitFilePickerOverride;
    if (override != null) {
      return override();
    }
    if (kIsWeb) {
      final picked = await pickFilesForUploadOnWeb(allowMultiple: false);
      if (picked == null || picked.isEmpty) return null;
      final first = picked.first;
      final len = await first.getLength();
      if (len > _maxOnboardingFileBytes) {
        throw const S3nomiError(
          code: S3nomiErrorCode.objectTooLargeForBuffer,
          message: 'Recovery kit file exceeds 1 MiB limit',
        );
      }
      final bytes = await _readBoundedByteStream(
        first.openRead(),
        maxBytes: _maxOnboardingFileBytes,
        tooLargeMessage: 'Recovery kit file exceeds 1 MiB limit',
      );
      return PickedColdRecoveryKitFile(fileName: first.relPath, bytes: bytes);
    }

    final picked = await FilePicker.pickFile();
    if (picked == null) return null;
    final path = picked.path;
    if (!preferBytes && path != null && path.trim().isNotEmpty) {
      return PickedColdRecoveryKitFile(
        fileName: picked.name.isNotEmpty ? picked.name : 'kit',
        filePath: path.trim(),
      );
    }
    final bytes = await _readBoundedByteStream(
      picked.readAsByteStream(),
      maxBytes: _maxOnboardingFileBytes,
      tooLargeMessage: 'Recovery kit file exceeds 1 MiB limit',
    );
    return PickedColdRecoveryKitFile(
      fileName: picked.name.isNotEmpty ? picked.name : 'kit',
      bytes: bytes,
    );
  }

  Future<void> _handlePickKitFile() async {
    if (widget.isBusy || widget.session.isDisposed) return;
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
          if (bytes.isNotEmpty) {
            bytes.fillRange(0, bytes.length, 0);
          }
        }
      }
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'onboarding_kit_file',
        stackTrace: st,
      );
      if (mounted) {
        widget.onLocalError(S3nomiErrorFormatter.format(e, context.l10n));
      }
    } finally {
      picked?.scrubSensitiveMemoryAndTempFile();
    }
  }

  Future<void> _handleImportKitTokenText() async {
    if (widget.isBusy || widget.session.isDisposed) return;
    final raw = _kitTokenCtrl.text.trim();
    if (raw.isEmpty) {
      await _handlePickKitFile();
      return;
    }
    final bytes = Uint8List.fromList(utf8.encode(raw));
    try {
      final pasteHandler =
          widget.onPasteSetupTokenBytes ?? widget.onImportKitBytes;
      await pasteHandler(bytes);
      if (mounted &&
          !widget.session.isDisposed &&
          widget.session.hasVaultKey()) {
        _kitTokenCtrl.clear();
      }
    } finally {
      if (bytes.isNotEmpty) {
        bytes.fillRange(0, bytes.length, 0);
      }
    }
  }

  Future<void> _handleImportGuardianClaim() async {
    final cb = widget.onImportGuardianClaimBytes;
    if (cb == null || widget.isBusy || widget.session.isDisposed) return;
    final raw = _kitTokenCtrl.text.trim();
    if (raw.isNotEmpty) {
      final bytes = Uint8List.fromList(utf8.encode(raw));
      try {
        await cb(bytes);
        if (mounted &&
            !widget.session.isDisposed &&
            widget.session.hasVaultKey()) {
          _kitTokenCtrl.clear();
        }
      } finally {
        if (bytes.isNotEmpty) {
          bytes.fillRange(0, bytes.length, 0);
        }
      }
      return;
    }
    PickedColdRecoveryKitFile? picked;
    try {
      picked = await _pickKitFile(preferBytes: true);
      if (picked == null || !mounted) return;
      Uint8List? bytes;
      try {
        final rawBytes = picked.bytes;
        final filePath = picked.filePath;
        if (rawBytes != null && rawBytes.isNotEmpty) {
          bytes = Uint8List.fromList(rawBytes);
        } else if (!kIsWeb && filePath != null && filePath.trim().isNotEmpty) {
          final normalizedPath = filePath.trim();
          final len = localFileLengthSync(normalizedPath);
          if (len > _maxOnboardingFileBytes) {
            throw const S3nomiError(
              code: S3nomiErrorCode.objectTooLargeForBuffer,
              message: 'Guardian claim file exceeds 1 MiB limit',
            );
          }
          bytes = Uint8List.fromList(readLocalFileBytesSync(normalizedPath));
        } else {
          throw const S3nomiError(
            code: S3nomiErrorCode.internal,
            message: 'Selected Guardian claim file is empty or unreadable',
          );
        }
        if (bytes.isEmpty) {
          throw const S3nomiError(
            code: S3nomiErrorCode.internal,
            message: 'Selected Guardian claim file is empty',
          );
        }
        await cb(bytes);
      } finally {
        if (bytes != null && bytes.isNotEmpty) {
          bytes.fillRange(0, bytes.length, 0);
        }
      }
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'onboarding_guardian_claim',
        stackTrace: st,
      );
      if (mounted) {
        widget.onLocalError(S3nomiErrorFormatter.format(e, context.l10n));
      }
    } finally {
      picked?.scrubSensitiveMemoryAndTempFile();
    }
  }

  Widget _buildOptionTab({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required Key tabKey,
    required KeylessOnboardingOption option,
    required String label,
    required IconData materialIcon,
    required IconData cupertinoIcon,
    required IconData fluentIcon,
  }) {
    final isDark = style.isDark;
    final selected = _selectedOption == option;
    final bg = selected
        ? (isDark ? const Color(0xFF0B192C) : const Color(0xFFE0F2FE))
        : (isDark ? const Color(0xFF0F172A) : const Color(0xFFFFFFFF));
    final fg = selected
        ? (isDark ? const Color(0xFFBAE6FD) : const Color(0xFF0C4A6E))
        : (isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0F172A));
    final border = selected
        ? (isDark ? const Color(0xFF38BDF8) : const Color(0xFF0369A1))
        : Theme.of(context).colorScheme.outlineVariant;
    final iconData = style.isCupertino
        ? cupertinoIcon
        : (useFluent ? fluentIcon : materialIcon);

    final rowContent = Padding(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          Icon(iconData, size: 18, color: fg),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              label,
              softWrap: true,
              style: TextStyle(
                fontFamily: style.fontFamily,
                color: fg,
                fontWeight: selected ? FontWeight.bold : FontWeight.w600,
                fontSize: 13.5,
              ),
            ),
          ),
          if (selected) ...[
            const SizedBox(width: 8),
            Icon(
              style.isCupertino
                  ? cupertino.CupertinoIcons.check_mark_circled_solid
                  : (useFluent
                        ? fluent.FluentIcons.check_mark
                        : Icons.check_circle),
              size: 18,
              color: fg,
            ),
          ],
        ],
      ),
    );

    void onTap() {
      if (!mounted) return;
      widget.optionNotifier?.value = option;
      setState(() => _selectedOption = option);
    }

    final Widget control;
    if (style.isCupertino) {
      control = Container(
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: border, width: selected ? 1.5 : 1.0),
        ),
        child: cupertino.CupertinoButton(
          key: tabKey,
          minimumSize: const Size(48, 48),
          padding: EdgeInsets.zero,
          color: Colors.transparent,
          borderRadius: BorderRadius.circular(10),
          onPressed: onTap,
          child: rowContent,
        ),
      );
    } else if (useFluent) {
      control = ConstrainedBox(
        constraints: const BoxConstraints(
          minWidth: double.infinity,
          minHeight: 48,
        ),
        child: fluent.Button(
          key: tabKey,
          style: fluent.ButtonStyle(
            backgroundColor: fluent.WidgetStateProperty.all(bg),
            foregroundColor: fluent.WidgetStateProperty.all(fg),
            padding: fluent.WidgetStateProperty.all(EdgeInsets.zero),
            shape: fluent.WidgetStateProperty.all(
              RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(6),
                side: BorderSide(color: border, width: selected ? 1.5 : 1.0),
              ),
            ),
          ),
          onPressed: onTap,
          child: rowContent,
        ),
      );
    } else {
      control = Material(
        color: bg,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(10),
          side: BorderSide(color: border, width: selected ? 1.5 : 1.0),
        ),
        child: InkWell(
          key: tabKey,
          borderRadius: BorderRadius.circular(10),
          onTap: onTap,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 48),
            child: rowContent,
          ),
        ),
      );
    }

    return Semantics(
      button: true,
      selected: selected,
      inMutuallyExclusiveGroup: true,
      attributedLabel: AppAccessibility.attributed(context, label),
      child: control,
    );
  }

  Widget _buildScanQrBody({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
  }) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Directionality(
          textDirection: TextDirection.ltr,
          child: _buildOnboardingTextField(
            context: context,
            style: style,
            useFluent: useFluent,
            fieldKey: AppKeys.inputOnboardingQrPayload,
            controller: _qrPayloadCtrl,
            enabled: !widget.isBusy,
            minLines: 1,
            maxLines: 3,
            labelText: l10n.onboardingQrInputLabel,
            hintText: l10n.onboardingQrInputHint,
            materialIcon: Icons.qr_code_scanner_outlined,
          ),
        ),
        const SizedBox(height: 10),
        if (QrCameraBridge.isSupported &&
            widget.onImportClaimQrLumaFrame != null) ...[
          buildAdaptivePostureButton(
            context: context,
            style: style,
            useFluent: useFluent,
            buttonKey: AppKeys.btnScanOnboardingQrCamera,
            label: l10n.scanOnboardingQrCameraButton,
            materialIcon: Icons.photo_camera_outlined,
            cupertinoIcon: cupertino.CupertinoIcons.camera_viewfinder,
            fluentIcon: fluent.FluentIcons.camera,
            onPressed: widget.isBusy
                ? null
                : () => unawaited(_handleScanQrCamera()),
            primary: true,
            fullWidth: true,
          ),
          const SizedBox(height: 8),
        ],
        buildAdaptivePostureButton(
          context: context,
          style: style,
          useFluent: useFluent,
          buttonKey: AppKeys.btnSubmitOnboardingQr,
          label: l10n.onboardingUnlockFromQrButton,
          materialIcon: Icons.verified_user_outlined,
          cupertinoIcon: cupertino.CupertinoIcons.qrcode_viewfinder,
          fluentIcon: fluent.FluentIcons.permissions,
          onPressed: widget.isBusy
              ? null
              : () => unawaited(_handleSubmitQrText()),
          primary:
              !(QrCameraBridge.isSupported &&
                  widget.onImportClaimQrLumaFrame != null),
          fullWidth: true,
        ),
        const SizedBox(height: 8),
        buildAdaptivePostureButton(
          context: context,
          style: style,
          useFluent: useFluent,
          buttonKey: AppKeys.btnPickOnboardingQrFile,
          label: l10n.onboardingPickQrFileButton,
          materialIcon: Icons.file_open_outlined,
          cupertinoIcon: cupertino.CupertinoIcons.doc_text,
          fluentIcon: fluent.FluentIcons.open_file,
          onPressed: widget.isBusy
              ? null
              : () => unawaited(_handlePickAndUnlockQrFile()),
          fullWidth: true,
        ),
      ],
    );
  }

  Widget _buildImportKitBody({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
  }) {
    final isDark = style.isDark;
    final scrubbedFg = style.successForeground;
    final scrubbedBg = isDark
        ? const Color(0xFF0A2917)
        : const Color(0xFFECFDF5);
    final scrubbedBorder = isDark
        ? const Color(0xFF34D399)
        : const Color(0xFF059669);
    final labelColor = isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        buildAdaptivePostureButton(
          context: context,
          style: style,
          useFluent: useFluent,
          buttonKey: AppKeys.btnPasteSetupTokenAndScrubClipboard,
          label: l10n.pasteSetupTokenAndClearClipboardButton,
          materialIcon: Icons.content_paste_go_outlined,
          cupertinoIcon: cupertino.CupertinoIcons.doc_on_clipboard,
          fluentIcon: fluent.FluentIcons.paste,
          onPressed: widget.isBusy
              ? null
              : () => unawaited(_handlePasteTokenAndScrubClipboard()),
          primary: true,
          fullWidth: true,
        ),
        if (widget.clipboardScrubbedNoticeVisible) ...[
          const SizedBox(height: 10),
          Semantics(
            container: true,
            liveRegion: true,
            attributedLabel: AppAccessibility.attributed(
              context,
              l10n.clipboardClearedAfterPasteNotice,
            ),
            child: Container(
              key: AppKeys.bannerClipboardScrubbedNotice,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              decoration: BoxDecoration(
                color: scrubbedBg,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: scrubbedBorder, width: 1.5),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(
                    Icons.cleaning_services_outlined,
                    size: 18,
                    color: scrubbedFg,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l10n.clipboardClearedAfterPasteNotice,
                      softWrap: true,
                      style: TextStyle(
                        fontFamily: style.fontFamily,
                        color: scrubbedFg,
                        fontWeight: FontWeight.w600,
                        fontSize: 12.5,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
        const SizedBox(height: 12),
        _buildUnkeyedTextField(
          context: context,
          style: style,
          useFluent: useFluent,
          controller: _kitTokenCtrl,
          labelText: l10n.importColdRecoveryKitButton,
          hintText: l10n.onboardingTokenInputHint,
          materialIcon: Icons.key_outlined,
          labelColor: labelColor,
          minLines: 1,
          maxLines: 3,
        ),
        const SizedBox(height: 8),
        _buildUnkeyedActionButton(
          context: context,
          style: style,
          useFluent: useFluent,
          label: l10n.importColdRecoveryKitButton,
          materialIcon: Icons.vpn_key_outlined,
          cupertinoIcon: cupertino.CupertinoIcons.lock_open,
          fluentIcon: fluent.FluentIcons.permissions,
          onPressed: widget.isBusy
              ? null
              : () => unawaited(_handleImportKitTokenText()),
        ),
        if (widget.onImportGuardianClaimBytes != null) ...[
          const SizedBox(height: 8),
          _buildUnkeyedActionButton(
            context: context,
            style: style,
            useFluent: useFluent,
            label: l10n.importGuardianClaimButton,
            materialIcon: Icons.shield_outlined,
            cupertinoIcon: cupertino.CupertinoIcons.shield_lefthalf_fill,
            fluentIcon: fluent.FluentIcons.shield,
            onPressed: widget.isBusy
                ? null
                : () => unawaited(_handleImportGuardianClaim()),
          ),
        ],
        const SizedBox(height: 12),
        Container(
          key: AppKeys.bannerRecoveryKitPlaintextNotice,
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: isDark ? const Color(0xFF2B210B) : const Color(0xFFFFFBEB),
            borderRadius: BorderRadius.circular(8),
            border: Border.all(
              color: isDark ? const Color(0xFFFBBF24) : const Color(0xFFB45309),
            ),
          ),
          child: Text(
            l10n.recoveryKitPlaintextKeyNotice,
            softWrap: true,
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w600,
              color: isDark ? const Color(0xFFFDE68A) : const Color(0xFF78350F),
              fontFamily: style.fontFamily,
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildPairCodeBody({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
  }) {
    final activeInfo = widget.activePairingInfo;
    final isDark = style.isDark;
    final codeBg = isDark ? const Color(0xFF0F172A) : const Color(0xFFF8FAFC);
    final codeFg = isDark ? const Color(0xFF7DD3FC) : const Color(0xFF0C4A6E);
    final codeBorder = isDark
        ? const Color(0xFF38BDF8)
        : const Color(0xFF0369A1);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Directionality(
          textDirection: TextDirection.ltr,
          child: _buildOnboardingTextField(
            context: context,
            style: style,
            useFluent: useFluent,
            fieldKey: AppKeys.inputPairRelaySiteOrigin,
            controller: _relayOriginCtrl,
            enabled: !widget.isBusy && !widget.isStartingPairing,
            labelText: l10n.pairingRelayOriginLabel,
            hintText: l10n.pairingRelayOriginHint,
            materialIcon: Icons.dns_outlined,
          ),
        ),
        const SizedBox(height: 12),
        if (activeInfo == null)
          buildAdaptivePostureButton(
            context: context,
            style: style,
            useFluent: useFluent,
            buttonKey: AppKeys.btnStartPairingCodeSession,
            label: l10n.startPairingCodeButton,
            materialIcon: Icons.phonelink_lock_outlined,
            cupertinoIcon: cupertino.CupertinoIcons.device_phone_portrait,
            fluentIcon: fluent.FluentIcons.devices3,
            onPressed: (widget.isBusy || widget.isStartingPairing)
                ? null
                : () => unawaited(
                    widget.onStartPairingSession(_relayOriginCtrl.text),
                  ),
            primary: true,
            fullWidth: true,
          )
        else ...[
          Container(
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: codeBg,
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: codeBorder, width: 1.5),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Center(
                    child: FittedBox(
                      fit: BoxFit.scaleDown,
                      child: Semantics(
                        readOnly: true,
                        attributedLabel: AppAccessibility.attributed(
                          context,
                          activeInfo.formattedCode,
                        ),
                        child: Text(
                          activeInfo.formattedCode,
                          key: AppKeys.textActivePairingCode,
                          softWrap: false,
                          textAlign: TextAlign.center,
                          style: TextStyle(
                            fontFamily: style.monoFontFamily,
                            fontSize: 28,
                            fontWeight: FontWeight.w800,
                            letterSpacing: 2.0,
                            color: codeFg,
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 10),
                Text(
                  l10n.pairingCodeInstructions(widget.pairingRemainingSeconds),
                  softWrap: true,
                  style: TextStyle(
                    fontFamily: style.fontFamily,
                    color: isDark
                        ? const Color(0xFFE2E8F0)
                        : const Color(0xFF1E293B),
                    fontSize: 12.5,
                  ),
                ),
                const SizedBox(height: 8),
                Semantics(
                  liveRegion: true,
                  child: Text(
                    l10n.pairingCodeCountdownLabel(
                      widget.pairingRemainingSeconds,
                    ),
                    key: AppKeys.textPairingCountdown,
                    softWrap: true,
                    style: TextStyle(
                      fontFamily: style.fontFamily,
                      color: codeFg,
                      fontWeight: FontWeight.bold,
                      fontSize: 13,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 10),
          buildAdaptivePostureButton(
            context: context,
            style: style,
            useFluent: useFluent,
            buttonKey: AppKeys.btnPollPairingSlotNow,
            label: l10n.checkPairingCodeNowButton,
            materialIcon: Icons.refresh_outlined,
            cupertinoIcon: cupertino.CupertinoIcons.refresh,
            fluentIcon: fluent.FluentIcons.refresh,
            onPressed: (widget.isBusy || widget.isPollingPairing)
                ? null
                : () => unawaited(widget.onPollPairingNow()),
            primary: true,
            fullWidth: true,
          ),
          const SizedBox(height: 8),
          buildAdaptivePostureButton(
            context: context,
            style: style,
            useFluent: useFluent,
            buttonKey: AppKeys.btnCancelPairingCodeSession,
            label: l10n.cancelPairingCodeButton,
            materialIcon: Icons.cancel_outlined,
            cupertinoIcon: cupertino.CupertinoIcons.clear_circled,
            fluentIcon: fluent.FluentIcons.cancel,
            onPressed: widget.isBusy ? null : widget.onCancelPairingSession,
            destructive: true,
            fullWidth: true,
          ),
        ],
      ],
    );
  }

  Widget _buildOnboardingTextField({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required Key fieldKey,
    required TextEditingController controller,
    required String labelText,
    required String hintText,
    required IconData materialIcon,
    bool enabled = true,
    int minLines = 1,
    int maxLines = 1,
  }) {
    return buildAdaptivePostureTextField(
      context: context,
      style: style,
      useFluent: useFluent,
      fieldKey: fieldKey,
      controller: controller,
      enabled: enabled,
      minLines: minLines,
      maxLines: maxLines,
      labelText: labelText,
      hintText: hintText,
      materialIcon: materialIcon,
    );
  }

  Widget _buildUnkeyedTextField({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required TextEditingController controller,
    required String labelText,
    required String hintText,
    required IconData materialIcon,
    required Color labelColor,
    int minLines = 1,
    int maxLines = 1,
  }) {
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
            enabled: !widget.isBusy,
            attributedLabel: AppAccessibility.attributed(context, labelText),
            child: cupertino.CupertinoTextField(
              controller: controller,
              enabled: !widget.isBusy,
              enableSuggestions: false,
              autocorrect: false,
              minLines: minLines,
              maxLines: maxLines,
              placeholder: hintText,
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
            enabled: !widget.isBusy,
            attributedLabel: AppAccessibility.attributed(context, labelText),
            child: fluent.TextBox(
              controller: controller,
              enabled: !widget.isBusy,
              enableSuggestions: false,
              autocorrect: false,
              minLines: minLines,
              maxLines: maxLines,
              placeholder: hintText,
            ),
          ),
        ],
      );
    }
    return Semantics(
      textField: true,
      enabled: !widget.isBusy,
      attributedLabel: AppAccessibility.attributed(context, labelText),
      child: TextField(
        controller: controller,
        enabled: !widget.isBusy,
        enableSuggestions: false,
        autocorrect: false,
        minLines: minLines,
        maxLines: maxLines,
        decoration: InputDecoration(
          labelText: labelText,
          hintText: hintText,
          hintMaxLines: 2,
          border: const OutlineInputBorder(),
          prefixIcon: Icon(materialIcon),
        ),
      ),
    );
  }

  Widget _buildUnkeyedActionButton({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required String label,
    required IconData materialIcon,
    required IconData cupertinoIcon,
    required IconData fluentIcon,
    required VoidCallback? onPressed,
  }) {
    final Widget control;
    if (style.isCupertino) {
      final bgColor = style.isDark
          ? const Color(0xFF1E293B)
          : const Color(0xFFE2E8F0);
      final fgColor = onPressed != null
          ? (style.isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0F172A))
          : (style.isDark ? const Color(0xFF94A3B8) : const Color(0xFF475569));
      control = SizedBox(
        width: double.infinity,
        child: cupertino.CupertinoButton(
          minimumSize: const Size(48, 48),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          color: bgColor,
          borderRadius: BorderRadius.circular(8),
          onPressed: onPressed,
          child: Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Icon(cupertinoIcon, size: 16, color: fgColor),
              const SizedBox(width: 8),
              Flexible(
                child: Text(
                  label,
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    fontWeight: FontWeight.w600,
                    color: fgColor,
                    fontFamily: style.fontFamily,
                  ),
                ),
              ),
            ],
          ),
        ),
      );
    } else if (useFluent) {
      control = ConstrainedBox(
        constraints: const BoxConstraints(
          minWidth: double.infinity,
          minHeight: 48,
        ),
        child: fluent.Button(
          onPressed: onPressed,
          child: Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Icon(fluentIcon, size: 16),
              const SizedBox(width: 8),
              Flexible(
                child: Text(
                  label,
                  textAlign: TextAlign.center,
                  style: TextStyle(fontFamily: style.fontFamily),
                ),
              ),
            ],
          ),
        ),
      );
    } else {
      control = OutlinedButton(
        style: OutlinedButton.styleFrom(
          minimumSize: const Size(double.infinity, 48),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
        ),
        onPressed: onPressed,
        child: Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(materialIcon, size: 18),
            const SizedBox(width: 8),
            Flexible(child: Text(label, textAlign: TextAlign.center)),
          ],
        ),
      );
    }

    return Semantics(
      button: true,
      enabled: onPressed != null,
      attributedLabel: AppAccessibility.attributed(context, label),
      child: control,
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final style = context.adaptiveStyleFor(session: widget.session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final headerFg = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final iconColor = style.isDark
        ? const Color(0xFF7DD3FC)
        : const Color(0xFF0369A1);
    final heroIcon = style.isCupertino
        ? cupertino.CupertinoIcons.bolt_fill
        : (useFluent ? fluent.FluentIcons.rocket : Icons.key_outlined);
    final protectScreen = switch (_selectedOption) {
      KeylessOnboardingOption.pairCode => widget.activePairingInfo != null,
      KeylessOnboardingOption.importKit => true,
      KeylessOnboardingOption.scanQr => _hasQrPayloadText,
    };

    return SecretScreenProtectionScope(
      enabled: protectScreen,
      child: buildAdaptivePostureCard(
        context: context,
        style: style,
        useFluent: useFluent,
        cardKey: AppKeys.cardKeylessOnboarding,
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(heroIcon, size: 22, color: iconColor),
                const SizedBox(width: 10),
                Expanded(
                  child: Semantics(
                    header: true,
                    child: Text(
                      l10n.keylessOnboardingCardTitle,
                      softWrap: true,
                      style: theme.textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.bold,
                        color: headerFg,
                        fontFamily: style.fontFamily,
                      ),
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              l10n.keylessOnboardingCardSubtitle,
              softWrap: true,
              style: TextStyle(
                fontFamily: style.fontFamily,
                fontSize: 12.5,
                color: style.mutedTextColor,
              ),
            ),
            const SizedBox(height: 14),
            _buildOptionTab(
              context: context,
              style: style,
              useFluent: useFluent,
              tabKey: AppKeys.btnOnboardingTabScanQr,
              option: KeylessOnboardingOption.scanQr,
              label: l10n.onboardingOptionScanQrTitle,
              materialIcon: Icons.qr_code_scanner_outlined,
              cupertinoIcon: cupertino.CupertinoIcons.qrcode_viewfinder,
              fluentIcon: fluent.FluentIcons.q_r_code,
            ),
            const SizedBox(height: 8),
            _buildOptionTab(
              context: context,
              style: style,
              useFluent: useFluent,
              tabKey: AppKeys.btnOnboardingTabImportKit,
              option: KeylessOnboardingOption.importKit,
              label: l10n.onboardingOptionImportKitTitle,
              materialIcon: Icons.vpn_key_outlined,
              cupertinoIcon: cupertino.CupertinoIcons.doc_on_clipboard,
              fluentIcon: fluent.FluentIcons.permissions,
            ),
            const SizedBox(height: 8),
            _buildOptionTab(
              context: context,
              style: style,
              useFluent: useFluent,
              tabKey: AppKeys.btnOnboardingTabPairCode,
              option: KeylessOnboardingOption.pairCode,
              label: l10n.onboardingOptionPairCodeTitle,
              materialIcon: Icons.phonelink_lock_outlined,
              cupertinoIcon: cupertino.CupertinoIcons.device_phone_portrait,
              fluentIcon: fluent.FluentIcons.devices3,
            ),
            const SizedBox(height: 14),
            switch (_selectedOption) {
              KeylessOnboardingOption.scanQr => _buildScanQrBody(
                context: context,
                l10n: l10n,
                style: style,
                useFluent: useFluent,
              ),
              KeylessOnboardingOption.importKit => _buildImportKitBody(
                context: context,
                l10n: l10n,
                style: style,
                useFluent: useFluent,
              ),
              KeylessOnboardingOption.pairCode => _buildPairCodeBody(
                context: context,
                l10n: l10n,
                style: style,
                useFluent: useFluent,
              ),
            },
          ],
        ),
      ),
    );
  }
}
