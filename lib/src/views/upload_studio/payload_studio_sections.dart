import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../utils/accessibility.dart';

/// Responsive local-file browse & path loader section for `UploadDialog` (`30.18`).
class PayloadLocalFileLoaderSection extends StatelessWidget {
  final TextEditingController localFileController;
  final FocusNode browseButtonFocusNode;
  final bool isBusy;
  final VoidCallback onBrowseFile;
  final VoidCallback onLoadFile;

  const PayloadLocalFileLoaderSection({
    super.key,
    required this.localFileController,
    required this.browseButtonFocusNode,
    required this.isBusy,
    required this.onBrowseFile,
    required this.onLoadFile,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    return LayoutBuilder(
      builder: (loaderCtx, loaderConstraints) {
        final scaledFont = MediaQuery.textScalerOf(loaderCtx).scale(14.0);
        final stackFieldAboveButtons =
            loaderConstraints.maxWidth < 520 || scaledFont > 18.0;
        final stackButtonsVertically =
            loaderConstraints.maxWidth < 360 || scaledFont > 20.0;
        final buttonMinHeight = stackFieldAboveButtons ? 48.0 : 56.0;

        final pathField = Semantics(
          attributedLabel: AppAccessibility.attributed(
            loaderCtx,
            l10n.loadLocalFileSemantic,
          ),
          textField: true,
          child: TextField(
            key: AppKeys.inputLocalFilePath,
            controller: localFileController,
            enabled: !isBusy,
            textInputAction: TextInputAction.done,
            onSubmitted: isBusy ? null : (_) => onLoadFile(),
            decoration: InputDecoration(
              labelText: l10n.localFilePathLabel,
              hintText: l10n.localFilePathHint,
              border: const OutlineInputBorder(),
              prefixIcon: const Icon(Icons.folder_open),
            ),
          ),
        );
        final browseButton = Semantics(
          button: true,
          attributedLabel: AppAccessibility.attributed(
            loaderCtx,
            l10n.browseLocalFileSemantic,
          ),
          child: OutlinedButton(
            key: AppKeys.btnBrowseLocalFile,
            focusNode: browseButtonFocusNode,
            style: OutlinedButton.styleFrom(
              minimumSize: Size(120, buttonMinHeight),
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
            ),
            onPressed: isBusy ? null : onBrowseFile,
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(Icons.folder_open_outlined),
                const SizedBox(width: 8),
                Flexible(child: Text(l10n.browseFileButton)),
              ],
            ),
          ),
        );
        final loadButton = Semantics(
          button: true,
          attributedLabel: AppAccessibility.attributed(
            loaderCtx,
            l10n.loadLocalFileActionSemantic,
          ),
          child: ElevatedButton(
            key: AppKeys.btnLoadLocalFile,
            style: ElevatedButton.styleFrom(
              minimumSize: Size(120, buttonMinHeight),
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
            ),
            onPressed: isBusy ? null : onLoadFile,
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(Icons.file_open),
                const SizedBox(width: 8),
                Flexible(child: Text(l10n.loadFileButton)),
              ],
            ),
          ),
        );

        if (stackFieldAboveButtons) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              pathField,
              const SizedBox(height: 8),
              if (stackButtonsVertically) ...[
                browseButton,
                const SizedBox(height: 8),
                loadButton,
              ] else
                Row(
                  children: [
                    Expanded(child: browseButton),
                    const SizedBox(width: 8),
                    Expanded(child: loadButton),
                  ],
                ),
            ],
          );
        }
        return Row(
          children: [
            Expanded(child: pathField),
            const SizedBox(width: 8),
            browseButton,
            const SizedBox(width: 8),
            loadButton,
          ],
        );
      },
    );
  }
}

/// Live Shannon entropy ($H \ge 7.9$ bits/byte) compliance gauge for `UploadDialog`.
class PayloadEntropyGaugeCard extends StatelessWidget {
  final double entropy;
  final bool isEntropyValid;

  const PayloadEntropyGaugeCard({
    super.key,
    required this.entropy,
    required this.isEntropyValid,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final validFg = isDark
        ? Colors.greenAccent.shade200
        : Colors.green.shade900;
    final warnFg = isDark
        ? Colors.orangeAccent.shade100
        : Colors.deepOrange.shade900;

    return Semantics(
      container: true,
      liveRegion: true,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.entropyInspectionSemantic(
          entropy.toStringAsFixed(4),
          isEntropyValid
              ? l10n.entropyCompliantSemanticSuffix
              : l10n.entropyWarningSemanticSuffix,
        ),
      ),
      child: Container(
        key: AppKeys.entropyGauge,
        padding: const EdgeInsets.all(16),
        decoration: BoxDecoration(
          color: isEntropyValid
              ? Colors.green.withAlpha(25)
              : Colors.orange.withAlpha(25),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: isEntropyValid ? validFg : warnFg),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              runSpacing: 4,
              children: [
                Text(
                  l10n.shannonEntropyInspectionLabel,
                  style: const TextStyle(fontWeight: FontWeight.bold),
                ),
                Text(
                  l10n.entropyBitsPerByteValue(entropy.toStringAsFixed(4)),
                  key: AppKeys.entropyValueText,
                  style: TextStyle(
                    fontWeight: FontWeight.bold,
                    color: isEntropyValid ? validFg : warnFg,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Semantics(
              attributedLabel: AppAccessibility.attributed(
                context,
                l10n.entropyProgressMeterSemantic,
              ),
              attributedValue: AppAccessibility.attributed(
                context,
                '${((entropy / 8.0) * 100).toStringAsFixed(0)}%',
              ),
              child: LinearProgressIndicator(
                key: AppKeys.entropyProgressBar,
                value: (entropy / 8.0).clamp(0.0, 1.0),
                backgroundColor: Colors.grey.shade300,
                color: isEntropyValid ? validFg : warnFg,
                minHeight: 10,
              ),
            ),
            const SizedBox(height: 12),
            if (!isEntropyValid)
              Row(
                key: AppKeys.entropyWarningBadge,
                children: [
                  Icon(Icons.warning_amber_rounded, color: warnFg),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l10n.entropyBelowThresholdWarning,
                      style: TextStyle(color: warnFg, fontSize: 12),
                    ),
                  ),
                ],
              )
            else
              Row(
                key: AppKeys.entropySuccessBadge,
                children: [
                  Icon(Icons.check_circle, color: validFg),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l10n.entropyCompliantSuccess,
                      style: TextStyle(color: validFg, fontSize: 12),
                    ),
                  ),
                ],
              ),
          ],
        ),
      ),
    );
  }
}

/// Rust cryptographic studio action buttons (`Encrypt`, `Generate Random`,
/// `Slice Chunk`) and BLAKE3 digest display for `UploadDialog`.
class PayloadCryptoControlsSection extends StatelessWidget {
  final bool isBusy;
  final String? sliceInfo;
  final String? blake3Hash;
  final VoidCallback onEncryptInPlace;
  final VoidCallback onGenerateRandom;
  final VoidCallback onSliceChunk;

  const PayloadCryptoControlsSection({
    super.key,
    required this.isBusy,
    required this.sliceInfo,
    required this.blake3Hash,
    required this.onEncryptInPlace,
    required this.onGenerateRandom,
    required this.onSliceChunk,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final isDark = Theme.of(context).brightness == Brightness.dark;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        Wrap(
          spacing: 12,
          runSpacing: 12,
          children: [
            Semantics(
              button: true,
              attributedLabel: AppAccessibility.attributed(
                context,
                l10n.encryptInRustSemantic,
              ),
              child: ElevatedButton(
                key: AppKeys.btnEncrypt,
                style: ElevatedButton.styleFrom(
                  minimumSize: const Size(180, 48),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 16,
                    vertical: 10,
                  ),
                ),
                onPressed: isBusy ? null : onEncryptInPlace,
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Icon(Icons.enhanced_encryption),
                    const SizedBox(width: 8),
                    Flexible(child: Text(l10n.encryptInRustButton)),
                  ],
                ),
              ),
            ),
            Semantics(
              button: true,
              attributedLabel: AppAccessibility.attributed(
                context,
                l10n.generateRandomBinarySemantic,
              ),
              child: OutlinedButton(
                key: AppKeys.btnGenerateRandom,
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(180, 48),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 16,
                    vertical: 10,
                  ),
                ),
                onPressed: isBusy ? null : onGenerateRandom,
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Icon(Icons.casino_outlined),
                    const SizedBox(width: 8),
                    Flexible(child: Text(l10n.generateRandomBinaryButton)),
                  ],
                ),
              ),
            ),
            Semantics(
              button: true,
              attributedLabel: AppAccessibility.attributed(
                context,
                l10n.sliceOpaqueChunkSemantic,
              ),
              child: OutlinedButton(
                key: AppKeys.btnSliceChunk,
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(180, 48),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 16,
                    vertical: 10,
                  ),
                ),
                onPressed: isBusy ? null : onSliceChunk,
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Icon(Icons.content_cut),
                    const SizedBox(width: 8),
                    Flexible(child: Text(l10n.sliceOpaqueChunkButton)),
                  ],
                ),
              ),
            ),
          ],
        ),
        if (sliceInfo != null) ...[
          const SizedBox(height: 12),
          Semantics(
            attributedLabel: AppAccessibility.attributed(context, sliceInfo!),
            child: Text(
              sliceInfo!,
              key: AppKeys.textSliceChunkInfo,
              style: TextStyle(
                fontSize: 12,
                color: isDark
                    ? Colors.tealAccent.shade200
                    : Colors.teal.shade800,
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
        ],
        const SizedBox(height: 20),
        if (blake3Hash != null)
          Semantics(
            attributedLabel: AppAccessibility.attributed(
              context,
              l10n.payloadBlake3HashSemantic(blake3Hash!),
            ),
            child: Text(
              l10n.blake3HashLabel(blake3Hash!),
              key: AppKeys.textBlake3Hash,
              style: TextStyle(
                fontSize: 11,
                fontFamily: 'monospace',
                color: isDark ? Colors.grey.shade300 : Colors.grey.shade800,
              ),
            ),
          ),
      ],
    );
  }
}
