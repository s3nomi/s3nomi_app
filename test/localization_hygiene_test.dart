import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/models/folder_transfer_models.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/transfers/explorer_transfer_controller.dart';
import 'package:s3nomi_app/src/transfers/single_file_transfer_service.dart';
import 'package:s3nomi_app/src/views/connection/connection_auth_controller.dart';
import 'package:s3nomi_app/src/views/explorer/transfer_folder_tiles.dart';
import 'package:s3nomi_app/src/views/upload_studio/upload_dialog.dart';

import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

const Set<String> _excludedStaticReceivers = {
  'AppKeys',
  'FolderTransferPhase',
  'S3nomiErrorCode',
  'AppDesignSystem',
  'AppThemeMode',
  'AppColorPreset',
  'AppScreenLayoutPreference',
  'AppLanguagePreference',
  'PresetTheme',
  'PassphraseRating',
  'BucketVaultStatus',
  'TargetPlatform',
  'Brightness',
  'Icons',
  'CupertinoIcons',
  'FluentIcons',
  'Colors',
  'CupertinoColors',
};

class _StringFrame {
  final String quote;
  final bool isRaw;
  int braceDepth = 0;

  _StringFrame({required this.quote, required this.isRaw});
}

bool _isIdentStart(int cu) =>
    (cu >= 0x41 && cu <= 0x5A) ||
    (cu >= 0x61 && cu <= 0x7A) ||
    cu == 0x5F ||
    cu == 0x24;

bool _isIdentPart(int cu) => _isIdentStart(cu) || (cu >= 0x30 && cu <= 0x39);

/// Lexes Dart source into `(isIdent, text)` code tokens while stripping `//`
/// line comments, nested `/* /* ... */ */` block comments, and string literal
/// bodies (preserving `$ident` and `${...}` interpolations).
List<({bool isIdent, String text})> _lexDartCodeTokens(String src) {
  final tokens = <({bool isIdent, String text})>[];
  final stack = <_StringFrame>[];
  final n = src.length;
  var i = 0;

  if (src.startsWith('#!')) {
    i += 2;
    while (i < n && src.codeUnitAt(i) != 0x0A && src.codeUnitAt(i) != 0x0D) {
      i++;
    }
  }

  while (i < n) {
    if (stack.isNotEmpty && stack.last.braceDepth == 0) {
      final active = stack.last;
      if (src.startsWith(active.quote, i)) {
        i += active.quote.length;
        stack.removeLast();
        continue;
      }
      final cu = src.codeUnitAt(i);
      if (active.quote.length == 1 && (cu == 0x0A || cu == 0x0D)) {
        stack.removeLast();
        continue;
      }
      if (!active.isRaw && cu == 0x5C) {
        i += 2;
        continue;
      }
      if (!active.isRaw && cu == 0x24 && i + 1 < n) {
        final next = src.codeUnitAt(i + 1);
        if (next == 0x7B) {
          tokens.add((isIdent: false, text: r'${'));
          stack.last.braceDepth = 1;
          i += 2;
          continue;
        }
        if (_isIdentStart(next) && next != 0x24) {
          var end = i + 2;
          while (end < n &&
              _isIdentPart(src.codeUnitAt(end)) &&
              src.codeUnitAt(end) != 0x24) {
            end++;
          }
          tokens
            ..add((isIdent: false, text: r'${'))
            ..add((isIdent: true, text: src.substring(i + 1, end)))
            ..add((isIdent: false, text: '}'));
          i = end;
          continue;
        }
      }
      i++;
      continue;
    }

    final cu = src.codeUnitAt(i);
    if (cu == 0x20 ||
        cu == 0x09 ||
        cu == 0x0A ||
        cu == 0x0D ||
        cu == 0x0B ||
        cu == 0x0C) {
      i++;
      continue;
    }
    if (cu == 0x2F && i + 1 < n && src.codeUnitAt(i + 1) == 0x2F) {
      i += 2;
      while (i < n && src.codeUnitAt(i) != 0x0A && src.codeUnitAt(i) != 0x0D) {
        i++;
      }
      continue;
    }
    if (cu == 0x2F && i + 1 < n && src.codeUnitAt(i + 1) == 0x2A) {
      i += 2;
      var depth = 1;
      while (i < n && depth > 0) {
        if (i + 1 < n &&
            src.codeUnitAt(i) == 0x2F &&
            src.codeUnitAt(i + 1) == 0x2A) {
          depth++;
          i += 2;
        } else if (i + 1 < n &&
            src.codeUnitAt(i) == 0x2A &&
            src.codeUnitAt(i + 1) == 0x2F) {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
      continue;
    }
    if (cu == 0x72 &&
        i + 1 < n &&
        (src.codeUnitAt(i + 1) == 0x27 || src.codeUnitAt(i + 1) == 0x22)) {
      final q = src[i + 1];
      final quote = (i + 4 <= n && src.substring(i + 1, i + 4) == q * 3)
          ? q * 3
          : q;
      stack.add(_StringFrame(quote: quote, isRaw: true));
      i += 1 + quote.length;
      continue;
    }
    if (cu == 0x27 || cu == 0x22) {
      final q = src[i];
      final quote = (i + 3 <= n && src.substring(i, i + 3) == q * 3)
          ? q * 3
          : q;
      stack.add(_StringFrame(quote: quote, isRaw: false));
      i += quote.length;
      continue;
    }
    if (cu == 0x7B) {
      if (stack.isNotEmpty && stack.last.braceDepth > 0) {
        stack.last.braceDepth++;
      }
      tokens.add((isIdent: false, text: '{'));
      i++;
      continue;
    }
    if (cu == 0x7D) {
      if (stack.isNotEmpty && stack.last.braceDepth > 0) {
        stack.last.braceDepth--;
      }
      tokens.add((isIdent: false, text: '}'));
      i++;
      continue;
    }
    if (src.startsWith('...?', i)) {
      tokens.add((isIdent: false, text: '...?'));
      i += 4;
      continue;
    }
    if (src.startsWith('...', i)) {
      tokens.add((isIdent: false, text: '...'));
      i += 3;
      continue;
    }
    if (src.startsWith('?..', i)) {
      tokens.add((isIdent: false, text: '?..'));
      i += 3;
      continue;
    }
    if (src.startsWith('?.', i) ||
        src.startsWith('..', i) ||
        src.startsWith('=>', i)) {
      tokens.add((isIdent: false, text: src.substring(i, i + 2)));
      i += 2;
      continue;
    }
    if (_isIdentStart(cu)) {
      final start = i;
      i++;
      while (i < n && _isIdentPart(src.codeUnitAt(i))) {
        i++;
      }
      tokens.add((isIdent: true, text: src.substring(start, i)));
      continue;
    }
    tokens.add((isIdent: false, text: src[i]));
    i++;
  }
  return tokens;
}

enum _CascadeReceiverState { none, allowed, excluded }

/// Extracts candidate `AppLocalizations` member references (`foo` preceded by
/// `.`, `?.`, `..`, or `?..` whose receiver is NOT `AppKeys` or a static enum/icon
/// namespace), ignoring bare local variables, parameters, declarations, spread
/// operators (`...` / `...?`), comments, and string literals.
Set<String> _extractL10nMemberReferences(String src) {
  final tokens = _lexDartCodeTokens(src);
  final refs = <String>{};
  final cascadeStates = <_CascadeReceiverState>[_CascadeReceiverState.none];

  for (var i = 0; i < tokens.length; i++) {
    final tok = tokens[i];
    if (!tok.isIdent) {
      switch (tok.text) {
        case '(' || '[' || '{' || r'${':
          cascadeStates.add(_CascadeReceiverState.none);
        case ')' || ']' || '}':
          if (cascadeStates.length > 1) cascadeStates.removeLast();
        case ';' || ',':
          cascadeStates[cascadeStates.length - 1] = _CascadeReceiverState.none;
      }
      continue;
    }
    if (tok.text == 'return') {
      cascadeStates[cascadeStates.length - 1] = _CascadeReceiverState.none;
      continue;
    }
    if (i == 0 || tokens[i - 1].isIdent) continue;

    final op = tokens[i - 1].text;
    if (op == '.' || op == '?.') {
      if (i >= 2 &&
          tokens[i - 2].isIdent &&
          _excludedStaticReceivers.contains(tokens[i - 2].text)) {
        continue;
      }
      refs.add(tok.text);
    } else if (op == '..' || op == '?..') {
      var state = cascadeStates.last;
      if (state == _CascadeReceiverState.none) {
        final isExcluded =
            i >= 2 &&
            tokens[i - 2].isIdent &&
            _excludedStaticReceivers.contains(tokens[i - 2].text);
        state = isExcluded
            ? _CascadeReceiverState.excluded
            : _CascadeReceiverState.allowed;
        cascadeStates[cascadeStates.length - 1] = state;
      }
      if (state == _CascadeReceiverState.excluded) {
        continue;
      }
      refs.add(tok.text);
    }
  }
  return refs;
}

class _EmptyBucketUninitializedSession implements S3NomiSession {
  ConnectionConfig _config;

  _EmptyBucketUninitializedSession(this._config);

  @override
  bool get isDisposed => false;

  @override
  ConnectionConfig getConfig() => _config;

  @override
  String currentBucket() => '';

  @override
  bool hasVaultKey() => false;

  @override
  bool isOobRecoveryOnly() => false;

  @override
  bool isOobRecoveryRawOnly() => false;

  @override
  LocalServerInfo? getSpawnedServer() => null;

  @override
  void updateConfig({required ConnectionConfig config}) {
    _config = config;
  }

  @override
  Future<BucketVaultStatus> probeBucketVaultStatus() async =>
      BucketVaultStatus.uninitializedEmptyVault;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

Widget _buildLocalizedHarness({
  required Locale locale,
  required Widget child,
  double textScale = 2.0,
  bool isCupertino = false,
  bool isFluent = false,
}) {
  Widget body = Scaffold(body: SingleChildScrollView(child: child));
  if (isFluent) {
    body = fluent.FluentTheme(
      data: fluent.FluentThemeData.light(),
      child: body,
    );
  } else if (isCupertino) {
    body = cupertino.CupertinoTheme(
      data: const cupertino.CupertinoThemeData(brightness: Brightness.light),
      child: body,
    );
  }
  return MaterialApp(
    locale: locale,
    localizationsDelegates: s3nomiLocalizationsDelegates,
    supportedLocales: AppLocalizations.supportedLocales,
    builder: (ctx, appChild) => MediaQuery(
      data: MediaQuery.of(ctx)
          .copyWith(textScaler: TextScaler.linear(textScale)),
      child: appChild!,
    ),
    home: body,
  );
}

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('ARB Hygiene & Static Localization Invariants', () {
    test('EN & ES ARBs maintain 100% key parity/order, 100% @key descriptions, placeholder parity, guardrails, and zero dead keys', () {
      // Self-check member-access scanner: bare vars, parameters, spreads, AppKeys.*, cascade assignments, enums, comments, and literals MUST NOT mask dead ARB keys
      final sampleRefs = _extractL10nMemberReferences('''
          // deadCommentKey
          /* outer /* nestedBlockKey */ still comment */
          const s1 = 'literalStringKey';
          const s2 = r"rawLiteralKey \${l10n.ignoredRawInterp}";
          final cancelButton = 1;
          void helper(String newFolderButton, {int? themeModeDark}) {
            final spreadList = [...doneButton, ...?pauseTooltip, ...l10n.liveSpreadMemberKey, ...?maybeL10n?.liveNullSpreadMemberKey];
            final k1 = AppKeys.insecureEndpointWarning;
            final k2 = AppKeys..navExplorer..themeModeSystem;
            AppKeys..a = 1..deadCascadeAssignKey;
            AppKeys..a = cond ? 1 : 2..deadCascadeTernaryKey;
            AppKeys..a = localVar..deadCascadeVarRhsKey;
            AppKeys..a = (() => localVar)..deadCascadeClosureRhsKey;
            final p = FolderTransferPhase.preparing;
            final c = S3nomiErrorCode.cancelled;
            final interp = "bare \$bareVarInterp vs \${context.l10n.liveBraceInterp}";
            final a = l10n.directMemberKey;
            final b = resolveL10n().chainedCallKey;
            final d = maybeL10n?.nullAwareKey;
            l10n..cascadeFirstKey..cascadeSecondKey;
            l10n..prop = AppKeys.insecureEndpointWarning..liveCascadeAfterAssignKey;
            resolveL10n()..prop = Colors..liveCallCascadeAfterAssignKey;
          }
        ''');
      expect(
        sampleRefs,
        containsAll([
          'liveSpreadMemberKey',
          'liveNullSpreadMemberKey',
          'liveBraceInterp',
          'directMemberKey',
          'chainedCallKey',
          'nullAwareKey',
          'cascadeFirstKey',
          'cascadeSecondKey',
          'liveCascadeAfterAssignKey',
          'liveCallCascadeAfterAssignKey',
        ]),
      );
      expect(sampleRefs, isNot(contains('deadCommentKey')));
      expect(sampleRefs, isNot(contains('nestedBlockKey')));
      expect(sampleRefs, isNot(contains('literalStringKey')));
      expect(sampleRefs, isNot(contains('rawLiteralKey')));
      expect(sampleRefs, isNot(contains('ignoredRawInterp')));
      expect(sampleRefs, isNot(contains('cancelButton')));
      expect(sampleRefs, isNot(contains('newFolderButton')));
      expect(sampleRefs, isNot(contains('themeModeDark')));
      expect(sampleRefs, isNot(contains('doneButton')));
      expect(sampleRefs, isNot(contains('pauseTooltip')));
      expect(sampleRefs, isNot(contains('insecureEndpointWarning')));
      expect(sampleRefs, isNot(contains('navExplorer')));
      expect(sampleRefs, isNot(contains('themeModeSystem')));
      expect(sampleRefs, isNot(contains('deadCascadeAssignKey')));
      expect(sampleRefs, isNot(contains('deadCascadeTernaryKey')));
      expect(sampleRefs, isNot(contains('deadCascadeVarRhsKey')));
      expect(sampleRefs, isNot(contains('deadCascadeClosureRhsKey')));
      expect(sampleRefs, isNot(contains('preparing')));
      expect(sampleRefs, isNot(contains('cancelled')));
      expect(sampleRefs, isNot(contains('bareVarInterp')));

      const supportedCodes = <String>['en', 'es', 'ar', 'zh', 'ru', 'hi'];
      final arbByLang = <String, Map<String, dynamic>>{
        for (final code in supportedCodes)
          code: jsonDecode(
            File('lib/src/l10n/app_$code.arb').readAsStringSync(),
          ) as Map<String, dynamic>,
      };
      final enJson = arbByLang['en']!;
      for (final code in supportedCodes) {
        expect(arbByLang[code]!['@@locale'], equals(code));
      }

      final enKeys = enJson.keys.where((k) => !k.startsWith('@')).toList();
      expect(enKeys.length, equals(785));

      // 1. Exact key-set AND key-order parity across all 6 ARB files (en, es, ar, zh, ru, hi)
      for (final code in supportedCodes.skip(1)) {
        final langKeys = arbByLang[code]!.keys
            .where((k) => !k.startsWith('@'))
            .toList();
        expect(
          langKeys.toSet(),
          equals(enKeys.toSet()),
          reason: 'Key-set mismatch between app_en.arb and app_$code.arb',
        );
        expect(
          langKeys,
          orderedEquals(enKeys),
          reason: 'Key-order mismatch between app_en.arb and app_$code.arb',
        );
      }

      // 2. 100% @<key> metadata with non-empty, unique, meaningful descriptions + placeholder parity across all 6 locales
      final placeholderPattern = RegExp(r'\{([A-Za-z0-9_]+)\}');
      final seenDescriptions = <String, String>{};
      for (final key in enKeys) {
        final enVal = enJson[key] as String;
        expect(enVal.trim(), isNotEmpty, reason: 'Empty EN value on $key');

        final meta = enJson['@$key'];
        expect(
          meta,
          isA<Map<String, dynamic>>(),
          reason: 'Missing @$key metadata block in app_en.arb',
        );
        final metaMap = meta as Map<String, dynamic>;
        final description = (metaMap['description'] as String? ?? '').trim();
        expect(
          description.length,
          greaterThanOrEqualTo(10),
          reason: '@$key.description must be at least 10 chars',
        );
        expect(
          description.toLowerCase(),
          isNot(contains('no description provided')),
          reason: '@$key.description must not contain boilerplate filler',
        );
        final duplicateOwner = seenDescriptions[description];
        expect(
          duplicateOwner,
          isNull,
          reason:
              '@$key.description duplicates @$duplicateOwner.description: "$description"',
        );
        seenDescriptions[description] = key;

        final enPlaceholders = placeholderPattern
            .allMatches(enVal)
            .map((m) => m.group(1)!)
            .toSet();
        for (final code in supportedCodes.skip(1)) {
          final langVal = arbByLang[code]![key] as String;
          expect(
            langVal.trim(),
            isNotEmpty,
            reason: 'Empty $code value on $key',
          );
          final langPlaceholders = placeholderPattern
              .allMatches(langVal)
              .map((m) => m.group(1)!)
              .toSet();
          expect(
            langPlaceholders,
            equals(enPlaceholders),
            reason: 'Placeholder mismatch between EN and $code on $key',
          );
        }

        final metaPlaceholders = metaMap['placeholders'];
        if (enPlaceholders.isEmpty) {
          expect(
            metaPlaceholders == null ||
                (metaPlaceholders is Map && metaPlaceholders.isEmpty),
            isTrue,
            reason: 'Unparameterized key $key has stale @placeholders',
          );
        } else {
          expect(
            metaPlaceholders,
            isA<Map<String, dynamic>>(),
            reason: 'Parameterized key $key missing @$key.placeholders',
          );
          expect(
            (metaPlaceholders as Map<String, dynamic>).keys.toSet(),
            equals(enPlaceholders),
            reason: '@$key.placeholders keys mismatch EN template tokens',
          );
        }
      }

      // 3. Zero unreferenced ARB keys across hand-written lib/**/*.dart files
      final generatedL10nPattern = RegExp(
        r'^lib/src/l10n/app_localizations.*\.dart$',
      );
      final referencedMembers = <String>{};
      for (final entity in Directory('lib').listSync(recursive: true)) {
        if (entity is! File || !entity.path.endsWith('.dart')) continue;
        final normPath = entity.path.replaceAll('\\', '/');
        if (normPath.startsWith('lib/src/rust/') ||
            normPath == 'lib/src/constants/widget_keys.dart' ||
            generatedL10nPattern.hasMatch(normPath)) {
          continue;
        }
        referencedMembers.addAll(
          _extractL10nMemberReferences(entity.readAsStringSync()),
        );
      }

      final unreferencedArbKeys = [
        for (final key in enKeys)
          if (!referencedMembers.contains(key)) key,
      ];
      expect(
        unreferencedArbKeys,
        isEmpty,
        reason: 'Found unreferenced dead ARB keys: $unreferencedArbKeys',
      );

      // 4. Mandatory security & UX guardrails across all 6 languages
      expect(
        AppLocalizations.supportedLocales.map((l) => l.languageCode).toSet(),
        equals(supportedCodes.toSet()),
      );
      final en = lookupAppLocalizations(const Locale('en'));
      final es = lookupAppLocalizations(const Locale('es'));
      final ar = lookupAppLocalizations(const Locale('ar'));
      final zh = lookupAppLocalizations(const Locale('zh'));
      final ru = lookupAppLocalizations(const Locale('ru'));
      final hi = lookupAppLocalizations(const Locale('hi'));

      expect(es.navBucketsShort, equals('Cubos'));
      expect(ar.navBucketsShort, isNot(equals('Buckets')));
      expect(zh.navBucketsShort, isNot(equals('Buckets')));
      expect(ru.navBucketsShort, isNot(equals('Buckets')));
      expect(hi.navBucketsShort, isNot(equals('Buckets')));

      for (final l10n in <AppLocalizations>[en, es, ar, zh, ru, hi]) {
        expect(l10n.zeroKnowledgeNotice, contains('PII/PHI'));
        expect(l10n.objectKeyMetadataWarningHelper, contains('PII/PHI'));
      }
      expect(
        en.synchronizingWithAutonomiStatus,
        equals('Synchronizing with Autonomi...'),
      );
      expect(
        es.synchronizingWithAutonomiStatus,
        equals('Sincronizando con Autonomi...'),
      );
      expect(
        en.payloadStudioSamplePlaintext,
        equals(
          'This is plaintext company data that must never be sent in the clear.',
        ),
      );
      for (final l10n in <AppLocalizations>[es, ar, zh, ru, hi]) {
        expect(
          l10n.payloadStudioSamplePlaintext,
          isNot(equals(en.payloadStudioSamplePlaintext)),
        );
        expect(
          l10n.wcagAaaMaximumRating,
          isNot(equals(en.wcagAaaMaximumRating)),
        );
        expect(
          ConnectionAuthController.localizeGatewayStatusMessage(
            l10n,
            'Connected to s3nomi Gateway! Spool cache active.',
          ),
          equals(l10n.gatewayConnectedSpoolActiveStatus),
        );
        expect(
          ConnectionAuthController.localizeGatewayStatusMessage(
            l10n,
            'Gateway returned HTTP error status: 502',
          ),
          equals(l10n.gatewayHttpErrorStatusDetail('502')),
        );
        expect(
          ConnectionAuthController.localizeLocalServerMessage(
            l10n,
            's3nomi daemon active on port 9120 (PID 4242)',
          ),
          equals(l10n.localServerDaemonActiveDetail('9120', '4242')),
        );
        expect(
          ConnectionAuthController.localizeLocalServerMessage(
            l10n,
            'custom-mock-daemon-status',
          ),
          equals('custom-mock-daemon-status'),
        );
      }
    });
  });

  group('Typed FolderTransferPhase & Localized Transfer Tile Widget Coverage', () {
    testWidgets(
      'UploadingFolderTile, DownloadingFolderTile, and DeletingFolderTile localize all FolderTransferPhase variants in EN & ES across Material/Cupertino/Fluent at 375dp 2.0x text scale',
      (tester) async {
        tester.view.physicalSize = const Size(375, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final allLocalePairs = <(Locale, AppLocalizations)>[
          for (final locale in s3nomiSupportedLocales)
            (locale, lookupAppLocalizations(locale)),
        ];

        final coveredPhases = <FolderTransferPhase>{};

        for (final phase in FolderTransferPhase.values) {
          coveredPhases.add(phase);

          final uploadItem = UploadingFolderItem(
            key: 'docs/reports/',
            totalFiles:
                (phase == FolderTransferPhase.preparing ||
                    phase == FolderTransferPhase.synchronizingAutonomi)
                ? 0
                : 4,
            completedFiles:
                (phase == FolderTransferPhase.completedSpooled ||
                    phase == FolderTransferPhase.completedCommitted ||
                    phase == FolderTransferPhase.completed)
                ? 4
                : 2,
            failedFiles: phase == FolderTransferPhase.failed ? 1 : 0,
            progress:
                (phase == FolderTransferPhase.completedSpooled ||
                    phase == FolderTransferPhase.completedCommitted ||
                    phase == FolderTransferPhase.completed ||
                    phase == FolderTransferPhase.folderSpooled ||
                    phase == FolderTransferPhase.datamapConfirmed)
                ? 1.0
                : 0.5,
            phase: phase,
            targetFolderName: 'reports',
            latestDatamap: phase == FolderTransferPhase.datamapConfirmed
                ? 'dmap_abcdef123456'
                : null,
            currentFileName: phase == FolderTransferPhase.inProgress
                ? 'q4.pdf (12 KB)'
                : null,
            errorDetail: phase == FolderTransferPhase.failed
                ? const FolderTransferErrorDetail(
                    fileName: 'secret.pdf',
                    error: S3nomiError(
                      code: S3nomiErrorCode.rateLimited,
                      message: 'SlowDown',
                    ),
                  )
                : null,
          );

          final downloadItem = DownloadingFolderItem(
            key: 'docs/reports/',
            totalFiles:
                (phase == FolderTransferPhase.preparing ||
                    phase == FolderTransferPhase.completedEmpty)
                ? 0
                : 4,
            completedFiles: switch (phase) {
              FolderTransferPhase.completed => 4,
              FolderTransferPhase.inProgress ||
              FolderTransferPhase.synchronizingAutonomi => 1,
              _ => 2,
            },
            failedFiles: switch (phase) {
              FolderTransferPhase.failed ||
              FolderTransferPhase.inProgress ||
              FolderTransferPhase.synchronizingAutonomi => 1,
              _ => 0,
            },
            progress:
                (phase == FolderTransferPhase.completed ||
                    phase == FolderTransferPhase.completedEmpty ||
                    phase == FolderTransferPhase.failed)
                ? 1.0
                : 0.5,
            phase: phase,
            destinationPath: phase == FolderTransferPhase.preparing
                ? null
                : '/tmp/vault_out',
            currentFileName: phase == FolderTransferPhase.inProgress
                ? 'q4.pdf'
                : null,
            errorDetail: phase == FolderTransferPhase.failed
                ? const FolderTransferErrorDetail(
                    error: 'SlowDown',
                    errorCode: S3nomiErrorCode.rateLimited,
                  )
                : null,
          );
          if (phase == FolderTransferPhase.inProgress ||
              phase == FolderTransferPhase.failed) {
            expect(
              downloadItem.processedFiles,
              equals(downloadItem.completedFiles + downloadItem.failedFiles),
            );
          }

          final deleteItem = DeletingFolderItem(
            key: 'docs/reports/',
            totalFiles: phase == FolderTransferPhase.preparing ? 0 : 4,
            deletedFiles: phase == FolderTransferPhase.completed ? 4 : 2,
            progress: phase == FolderTransferPhase.completed ? 1.0 : 0.5,
            phase: phase,
            currentFileName: phase == FolderTransferPhase.inProgress
                ? 'q4.pdf'
                : null,
            errorDetail: phase == FolderTransferPhase.failed
                ? const FolderTransferErrorDetail(
                    error: S3nomiError(
                      code: S3nomiErrorCode.authFailed,
                      message: 'AccessDenied',
                    ),
                  )
                : null,
          );

          String expectedUploadStatus(AppLocalizations l10n) => switch (phase) {
            FolderTransferPhase.preparing ||
            FolderTransferPhase.synchronizingAutonomi =>
              l10n.synchronizingWithAutonomiStatus,
            FolderTransferPhase.inProgress => l10n.filesConfirmedProgress(
              2,
              4,
              50,
            ),
            FolderTransferPhase.completed => l10n.filesConfirmedProgress(
              4,
              4,
              100,
            ),
            FolderTransferPhase.folderSpooled ||
            FolderTransferPhase.completedEmpty => l10n.folderSpooledStatus,
            FolderTransferPhase.datamapConfirmed => l10n.datamapConfirmedStatus(
              'dmap_abcdef123456',
            ),
            FolderTransferPhase.completedSpooled =>
              l10n.uploadedFilesToDiskStatus(4),
            FolderTransferPhase.completedCommitted =>
              l10n.uploadedFilesIntoFolderStatus(4, 'reports'),
            FolderTransferPhase.failed =>
              l10n.localeName.startsWith('en')
                  ? l10n.uploadingFolderFileError('secret.pdf', 'SlowDown')
                  : l10n.uploadingFolderFileError(
                      'secret.pdf',
                      '${l10n.errorRateLimited} (SlowDown)',
                    ),
          };

          String expectedDownloadStatus(AppLocalizations l10n) =>
              switch (phase) {
                FolderTransferPhase.preparing => l10n.preparingDownloadStatus,
                FolderTransferPhase.inProgress ||
                FolderTransferPhase.synchronizingAutonomi =>
                  l10n.filesDownloadedProgress(2, 4, 50),
                FolderTransferPhase.completed => l10n.filesDownloadedProgress(
                  4,
                  4,
                  100,
                ),
                FolderTransferPhase.folderSpooled ||
                FolderTransferPhase.datamapConfirmed ||
                FolderTransferPhase.completedSpooled ||
                FolderTransferPhase.completedCommitted =>
                  l10n.filesDownloadedProgress(2, 4, 100),
                FolderTransferPhase.completedEmpty =>
                  l10n.downloadedEmptyFolderStatus,
                FolderTransferPhase.failed => l10n.downloadedWithFailuresStatus(
                  2,
                  1,
                ),
              };

          String expectedDeleteStatus(AppLocalizations l10n) => switch (phase) {
            FolderTransferPhase.preparing => l10n.preparingDeletionStatus,
            FolderTransferPhase.completed => l10n.itemsDeletedProgress(
              4,
              4,
              100,
            ),
            FolderTransferPhase.failed =>
              l10n.localeName.startsWith('en')
                  ? 'AccessDenied'
                  : '${l10n.errorAuthFailed} (AccessDenied)',
            _ => l10n.itemsDeletedProgress(2, 4, 50),
          };

          // Pump SAME item instances in EN then ES across Material, Cupertino, and Fluent shells
          final shellConfigs = const [
            (isCupertino: false, isFluent: false),
            (isCupertino: true, isFluent: false),
            (isCupertino: false, isFluent: true),
          ];

          for (final shell in shellConfigs) {
            for (final (locale, l10n) in allLocalePairs) {
              await tester.pumpWidget(
                _buildLocalizedHarness(
                  locale: locale,
                  isCupertino: shell.isCupertino,
                  isFluent: shell.isFluent,
                  child: Padding(
                    padding: const EdgeInsets.all(8),
                    child: Column(
                      children: [
                        UploadingFolderTile(
                          item: uploadItem,
                          currentPrefix: 'docs/',
                          isCupertino: shell.isCupertino,
                          isFluent: shell.isFluent,
                          onTap: () {},
                        ),
                        DownloadingFolderTile(
                          item: downloadItem,
                          currentPrefix: 'docs/',
                          isCupertino: shell.isCupertino,
                          isFluent: shell.isFluent,
                        ),
                        DeletingFolderTile(
                          item: deleteItem,
                          currentPrefix: 'docs/',
                          isCupertino: shell.isCupertino,
                          isFluent: shell.isFluent,
                        ),
                      ],
                    ),
                  ),
                ),
              );
              await tester.pump();
              expect(
                tester.takeException(),
                isNull,
                reason:
                    'Zero overflow/errors at 375dp 2.0x for $phase ($locale, $shell)',
              );

              expect(find.text(expectedUploadStatus(l10n)), findsOneWidget);
              expect(find.text(expectedDownloadStatus(l10n)), findsOneWidget);
              expect(find.text(expectedDeleteStatus(l10n)), findsOneWidget);

              if (phase == FolderTransferPhase.preparing) {
                // Verify destinationPath == null resolves localized 'disk' vs 'disco' semantics
                final dlSemNode = tester.getSemantics(
                  find
                      .ancestor(
                        of: find.byKey(
                          AppKeys.downloadingFolderTile('docs/reports/'),
                        ),
                        matching: find.byType(Semantics),
                      )
                      .first,
                );
                expect(
                  dlSemNode.label,
                  contains(l10n.defaultDownloadDestinationDisk),
                );
              }
            }
          }
        }

        expect(coveredPhases, equals(FolderTransferPhase.values.toSet()));

        // Also cover failed download with failedFiles == 0 && structured errorDetail
        final zeroFileErrDownload = DownloadingFolderItem(
          key: 'docs/err_only/',
          phase: FolderTransferPhase.failed,
          failedFiles: 0,
          errorDetail: const FolderTransferErrorDetail(
            error: S3nomiError(code: S3nomiErrorCode.notFound, message: ''),
          ),
        );
        final es = lookupAppLocalizations(const Locale('es'));
        await tester.pumpWidget(
          _buildLocalizedHarness(
            locale: const Locale('es'),
            child: DownloadingFolderTile(
              item: zeroFileErrDownload,
              currentPrefix: 'docs/',
              isCupertino: false,
              isFluent: false,
            ),
          ),
        );
        await tester.pump();
        expect(tester.takeException(), isNull);
        expect(find.text(es.errorNotFound), findsOneWidget);

        // Finding 2 regressions: default FolderTransferPhase.preparing renders Preparing status when totalFiles == 0,
        // and renders HEAD-compatible progress text when totalFiles > 0!
        final defaultDownloadEmpty = DownloadingFolderItem(key: 'docs/dl0/');
        final defaultDownloadActive = DownloadingFolderItem(
          key: 'docs/dl_prog/',
          totalFiles: 3,
          completedFiles: 1,
          failedFiles: 1,
          progress: 0.66,
        );
        final defaultDeleteEmpty = DeletingFolderItem(key: 'docs/del0/');
        final defaultDeleteActive = DeletingFolderItem(
          key: 'docs/del_prog/',
          totalFiles: 2,
          deletedFiles: 1,
          progress: 0.5,
        );
        expect(
          defaultDownloadActive.phase,
          equals(FolderTransferPhase.preparing),
        );
        expect(defaultDownloadActive.processedFiles, equals(2));
        expect(
          defaultDeleteActive.phase,
          equals(FolderTransferPhase.preparing),
        );

        for (final (locale, l10n) in allLocalePairs) {
          await tester.pumpWidget(
            _buildLocalizedHarness(
              locale: locale,
              child: Column(
                children: [
                  DownloadingFolderTile(
                    item: defaultDownloadEmpty,
                    currentPrefix: 'docs/',
                    isCupertino: false,
                    isFluent: false,
                  ),
                  DownloadingFolderTile(
                    item: defaultDownloadActive,
                    currentPrefix: 'docs/',
                    isCupertino: false,
                    isFluent: false,
                  ),
                  DeletingFolderTile(
                    item: defaultDeleteEmpty,
                    currentPrefix: 'docs/',
                    isCupertino: false,
                    isFluent: false,
                  ),
                  DeletingFolderTile(
                    item: defaultDeleteActive,
                    currentPrefix: 'docs/',
                    isCupertino: false,
                    isFluent: false,
                  ),
                ],
              ),
            ),
          );
          await tester.pump();
          expect(tester.takeException(), isNull);
          expect(find.text(l10n.preparingDownloadStatus), findsOneWidget);
          expect(
            find.text(l10n.filesDownloadedProgress(2, 3, 66)),
            findsOneWidget,
          );
          expect(find.text(l10n.preparingDeletionStatus), findsOneWidget);
          expect(
            find.text(l10n.itemsDeletedProgress(1, 2, 50)),
            findsOneWidget,
          );
        }

        // Finding 3 regressions: FolderTransferPhase.failed with errorDetail == null (and failedFiles == 0 on download)
        // consistently renders l10n.errorInternal across all 3 tiles in EN & ES
        final nullErrUpload = UploadingFolderItem(
          key: 'docs/u_fail/',
          totalFiles: 3,
          completedFiles: 1,
          phase: FolderTransferPhase.failed,
        );
        final nullErrDownload = DownloadingFolderItem(
          key: 'docs/d_fail/',
          totalFiles: 3,
          completedFiles: 0,
          failedFiles: 0,
          phase: FolderTransferPhase.failed,
        );
        final nullErrDelete = DeletingFolderItem(
          key: 'docs/x_fail/',
          totalFiles: 3,
          deletedFiles: 1,
          phase: FolderTransferPhase.failed,
        );
        for (final (locale, l10n) in allLocalePairs) {
          await tester.pumpWidget(
            _buildLocalizedHarness(
              locale: locale,
              child: Column(
                children: [
                  UploadingFolderTile(
                    item: nullErrUpload,
                    currentPrefix: 'docs/',
                    isCupertino: false,
                    isFluent: false,
                    onTap: () {},
                  ),
                  DownloadingFolderTile(
                    item: nullErrDownload,
                    currentPrefix: 'docs/',
                    isCupertino: false,
                    isFluent: false,
                  ),
                  DeletingFolderTile(
                    item: nullErrDelete,
                    currentPrefix: 'docs/',
                    isCupertino: false,
                    isFluent: false,
                  ),
                ],
              ),
            ),
          );
          await tester.pump();
          expect(tester.takeException(), isNull);
          expect(find.text(l10n.errorInternal), findsNWidgets(3));
        }

        // Finding 2 service regression: SingleFileTransferService.deleteFolder initializes DeletingFolderItem
        // with FolderTransferPhase.inProgress ('0 of 1 items deleted (0%)') even while syncInProgress is true
        final delSession = S3NomiSession(
          config: mockServer.config(passphrase: 'DeleteSyncInProg!2026'),
        );
        addTearDown(delSession.dispose);
        final delCtrl = ExplorerTransferController();
        addTearDown(delCtrl.dispose);
        final syncStarted = Completer<void>();
        final allowSyncFinish = Completer<void>();
        var mountedFlag = true;
        final delHost = ExplorerTransferHost(
          getSession: () => delSession,
          getBucketSwitchGeneration: () => 0,
          getCurrentPrefix: () => '',
          setCurrentPrefixRaw: (_) {},
          getSubfolders: () => const <String>[],
          getFastMode: () => true,
          getSyncInProgress: () => true,
          getMaxWorkers: () => 2,
          isMounted: () => mountedFlag,
          isSameBucketSession: (_, _) => true,
          refreshLocalState: () {},
          loadStateFromRust: ({bool syncGateway = true}) async {},
          syncRemotePrefixIntoSession: (_, _) async {
            if (!syncStarted.isCompleted) syncStarted.complete();
            await allowSyncFinish.future;
          },
        );
        final singleFileSvc = SingleFileTransferService(
          host: delHost,
          controller: delCtrl,
        );
        late BuildContext delHostCtx;
        await tester.pumpWidget(
          _buildLocalizedHarness(
            locale: const Locale('en'),
            child: Builder(
              builder: (ctx) {
                delHostCtx = ctx;
                return const SizedBox.shrink();
              },
            ),
          ),
        );
        final deleteFuture = singleFileSvc.deleteFolder(
          delHostCtx,
          'sync_pending_dir/',
        );
        await syncStarted.future;
        expect(delCtrl.deletingFolders, hasLength(1));
        expect(
          delCtrl.deletingFolders.single.phase,
          equals(FolderTransferPhase.inProgress),
        );
        expect(delCtrl.deletingFolders.single.totalFiles, equals(1));
        mountedFlag = false;
        allowSyncFinish.complete();
        await tester.runAsync(() => deleteFuture);
      },
    );

    testWidgets(
      'UploadDialog localizes payloadStudioSamplePlaintext on init, updates on untouched locale switch, and preserves user edits across locale switches',
      (tester) async {
        tester.view.physicalSize = const Size(375, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final en = lookupAppLocalizations(const Locale('en'));
        final es = lookupAppLocalizations(const Locale('es'));
        final session = S3NomiSession(
          config: mockServer.config(passphrase: 'LocaleHygienePass!2026'),
        );
        addTearDown(session.dispose);

        final localeNotifier = ValueNotifier<Locale>(const Locale('en'));
        addTearDown(localeNotifier.dispose);

        await tester.pumpWidget(
          ValueListenableBuilder<Locale>(
            valueListenable: localeNotifier,
            builder: (context, activeLocale, _) {
              return MaterialApp(
                locale: activeLocale,
                localizationsDelegates: s3nomiLocalizationsDelegates,
                supportedLocales: AppLocalizations.supportedLocales,
                builder: (ctx, child) => MediaQuery(
                  data: MediaQuery.of(ctx)
                      .copyWith(textScaler: const TextScaler.linear(2.0)),
                  child: child!,
                ),
                home: Scaffold(
                  body: UploadDialog(
                    bucket: 'test-bucket',
                    session: session,
                    onUploaded: (_) {},
                  ),
                ),
              );
            },
          ),
        );
        await tester.pump();
        expect(tester.takeException(), isNull);

        TextField payloadField() =>
            tester.widget<TextField>(find.byKey(AppKeys.inputPayloadContent));
        String blake3Label() =>
            tester.widget<Text>(find.byKey(AppKeys.textBlake3Hash)).data!;
        String blake3Hex() => blake3Label().split(': ').last;

        expect(
          payloadField().controller!.text,
          equals(en.payloadStudioSamplePlaintext),
        );
        final enHex = blake3Hex();

        // Untouched sample text updates automatically when switching Locale('en') -> Locale('es')
        localeNotifier.value = const Locale('es');
        await tester.pump();
        expect(tester.takeException(), isNull);
        expect(
          payloadField().controller!.text,
          equals(es.payloadStudioSamplePlaintext),
        );
        expect(blake3Hex(), isNot(equals(enHex)));

        // Switching back to Locale('en') while still untouched restores EN sample text & hash
        localeNotifier.value = const Locale('en');
        await tester.pump();
        expect(tester.takeException(), isNull);
        expect(
          payloadField().controller!.text,
          equals(en.payloadStudioSamplePlaintext),
        );
        expect(blake3Hex(), equals(enHex));

        // User-typed text must NEVER be clobbered on subsequent locale switches
        const customUserNote = 'Custom user confidential draft #42';
        await tester.enterText(
          find.byKey(AppKeys.inputPayloadContent),
          customUserNote,
        );
        await tester.pump();
        final customHex = blake3Hex();

        localeNotifier.value = const Locale('es');
        await tester.pump();
        expect(tester.takeException(), isNull);
        expect(payloadField().controller!.text, equals(customUserNote));
        expect(blake3Hex(), equals(customHex));
        expect(blake3Label(), equals(es.blake3HashLabel(customHex)));
      },
    );

    test('ConnectionAuthController localizes defaultVaultLabel when bucket is empty on uninitialized vault across all 6 languages', () async {
      for (final locale in s3nomiSupportedLocales) {
        final l10n = lookupAppLocalizations(locale);
        final expectedVaultLabel = l10n.defaultVaultLabel;
        if (locale.languageCode == 'en') {
          expect(expectedVaultLabel, equals('default'));
        } else if (locale.languageCode == 'es') {
          expect(expectedVaultLabel, equals('predeterminada'));
        } else {
          expect(expectedVaultLabel, isNot(equals('default')));
        }
        final fakeSession = _EmptyBucketUninitializedSession(
          ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'acme-tenant',
            bucket: '',
            accessKey: 'AKIA_TEST',
            secretKey: 'SECRET_TEST',
            passphrase: 'StrongMasterPassphrase!2026',
          ),
        );
        final auth = ConnectionAuthController(
          session: fakeSession,
          areDevBinariesAvailableOverride: () => false,
        );
        addTearDown(auth.dispose);

        final announced = <String>[];
        await auth.verifyConnection(
          resolveL10n: () => l10n,
          isMounted: () => true,
          announce: announced.add,
          onConnected: () {},
        );

        final expectedPrompt = l10n.newVaultConfirmPassphrasePrompt(
          expectedVaultLabel,
        );
        expect(auth.awaitingNewVaultConfirmation, isTrue);
        expect(auth.isConfirmPromptBanner, isTrue);
        expect(auth.statusMessage, equals(expectedPrompt));
        expect(auth.statusMessage, contains(expectedVaultLabel));
        expect(announced.last, equals(expectedPrompt));
      }
    });
  });
}
